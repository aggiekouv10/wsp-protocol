package wsp

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
)

// CurveX25519MLKEM768 is the IANA TLS NamedGroup codepoint (0x11EC) for hybrid
// Post-Quantum X25519 + ML-KEM-768 key exchange (RFC 10024 / Go 1.24+ tls.X25519MLKEM768).
const CurveX25519MLKEM768 tls.CurveID = 0x11EC

// DefaultClientTLSConfig returns a strict TLS 1.3 configuration advertising ALPN "wsp/1"
// and preferring Post-Quantum hybrid X25519MLKEM768 (falling back gracefully to X25519
// on Go toolchains prior to 1.24).
func DefaultClientTLSConfig(serverName string, rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       serverName,
		RootCAs:          rootCAs,
		NextProtos:       []string{AlpnWspV1},
		CurvePreferences: []tls.CurveID{CurveX25519MLKEM768, tls.X25519},
	}
}

// WspFrameConn provides concurrency-safe, self-delimiting `wsp/1` binary frame I/O
// with optional HKDF-SHA256 / 16-byte direction-bound HMAC-SHA256 authentication
// over any net.Conn (such as a TLS 1.3 *tls.Conn).
type WspFrameConn struct {
	conn    net.Conn
	reader  *bufio.Reader
	limits  Limits
	sendMAC *FrameMacContext
	recvMAC *FrameMacContext
	readMu  sync.Mutex
	writeMu sync.Mutex
}

// NewWspFrameConn wraps an established net.Conn for framed `wsp/1` communication.
func NewWspFrameConn(conn net.Conn, limits Limits) *WspFrameConn {
	if limits.MaxFrameBytes <= 0 {
		limits = DefaultLimits()
	}
	return &WspFrameConn{
		conn:   conn,
		reader: bufio.NewReaderSize(conn, 16*1024),
		limits: limits,
	}
}

// HandshakeWspTLS upgrades an established net.Conn to strict TLS 1.3 with ALPN "wsp/1"
// and Post-Quantum hybrid X25519MLKEM768 key exchange, returning a ready WspFrameConn.
func HandshakeWspTLS(ctx context.Context, rawConn net.Conn, tlsCfg *tls.Config, limits Limits) (*WspFrameConn, error) {
	cfg := tlsCfg
	if cfg == nil {
		cfg = DefaultClientTLSConfig("", nil)
	} else {
		cfg = cfg.Clone()
		if cfg.MinVersion < tls.VersionTLS13 {
			cfg.MinVersion = tls.VersionTLS13
		}
		if len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{AlpnWspV1}
		}
		if len(cfg.CurvePreferences) == 0 {
			cfg.CurvePreferences = []tls.CurveID{CurveX25519MLKEM768, tls.X25519}
		}
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("wsp tls handshake: %w", err)
	}
	return NewWspFrameConn(tlsConn, limits), nil
}

// DialWspTLS dials a TLS 1.3 `wsp/1` server and returns a ready WspFrameConn.
// If tlsCfg is nil, DefaultClientTLSConfig is used with the host portion of addr.
func DialWspTLS(ctx context.Context, addr string, tlsCfg *tls.Config, limits Limits) (*WspFrameConn, error) {
	cfg := tlsCfg
	if cfg == nil {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		cfg = DefaultClientTLSConfig(host, nil)
	}
	var dialer net.Dialer
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("wsp tls dial %s: %w", addr, err)
	}
	return HandshakeWspTLS(ctx, rawConn, cfg, limits)
}

// SetMACSession derives the 32-byte HKDF-SHA256 session frame MAC key and enables
// direction-bound 16-byte HMAC-SHA256 authentication on subsequent frames.
// When isClient is true, outbound frames use ClientToServer and inbound frames use ServerToClient.
func (c *WspFrameConn) SetMACSession(ikm, sessionID []byte, authEpoch uint64, isClient bool) {
	key := DeriveFrameMacKey(ikm, sessionID, authEpoch)
	sidCopy := append([]byte(nil), sessionID...)
	sendDir := MacDirServerToClient
	recvDir := MacDirClientToServer
	if isClient {
		sendDir = MacDirClientToServer
		recvDir = MacDirServerToClient
	}

	c.writeMu.Lock()
	c.sendMAC = &FrameMacContext{
		Key:       key,
		SessionID: sidCopy,
		AuthEpoch: authEpoch,
		Direction: sendDir,
	}
	c.writeMu.Unlock()

	c.readMu.Lock()
	c.recvMAC = &FrameMacContext{
		Key:       key,
		SessionID: sidCopy,
		AuthEpoch: authEpoch,
		Direction: recvDir,
	}
	c.readMu.Unlock()
}

// TLSConnectionState returns the negotiated TLS state if the underlying conn is a *tls.Conn.
func (c *WspFrameConn) TLSConnectionState() (tls.ConnectionState, bool) {
	if tc, ok := c.conn.(*tls.Conn); ok {
		return tc.ConnectionState(), true
	}
	return tls.ConnectionState{}, false
}

// WriteFrame encodes and writes a single `wsp/1` binary frame to the connection.
func (c *WspFrameConn) WriteFrame(frame FrameV1) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	wire, err := EncodeFrameV1WithMAC(frame, c.limits, c.sendMAC)
	if err != nil {
		return err
	}
	if _, err := c.conn.Write(wire); err != nil {
		return fmt.Errorf("wsp write frame: %w", err)
	}
	return nil
}

// WriteRawBytes writes raw wire bytes directly (useful for testing malformed or tampered frames).
func (c *WspFrameConn) WriteRawBytes(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.conn.Write(raw)
	return err
}

// ReadFrame reads one self-delimiting `wsp/1` binary frame from the stream,
// enforcing pre-allocation limits and verifying any active frame MAC context.
func (c *WspFrameConn) ReadFrame() (FrameV1, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var zero FrameV1
	var raw []byte

	// Fixed 5-byte v1 prefix: Magic(2) + Version(1) + MsgType(1) + Flags(1)
	var prefix [5]byte
	if _, err := io.ReadFull(c.reader, prefix[:]); err != nil {
		return zero, err
	}
	raw = append(raw, prefix[:]...)

	if prefix[0] != EnvelopeMagic[0] || prefix[1] != EnvelopeMagic[1] {
		return zero, fmt.Errorf("%w: bad envelope magic", ErrInvalidFrame)
	}
	if prefix[2] != WireVersionV1 {
		return zero, fmt.Errorf("%w: unsupported wire version %d", ErrUnsupportedRequiredFeature, prefix[2])
	}
	flags := prefix[4]
	if (flags & V1ReservedFlagsMask) != 0 {
		return zero, fmt.Errorf("%w: reserved v1 flag bits set", ErrInvalidFrame)
	}

	readVarint := func() (uint64, error) {
		var tmp [10]byte
		for i := 0; i < 10; i++ {
			b, err := c.reader.ReadByte()
			if err != nil {
				return 0, err
			}
			tmp[i] = b
			raw = append(raw, b)
			if len(raw) > c.limits.MaxFrameBytes {
				return 0, fmt.Errorf("%w: header exceeds max_frame_bytes", ErrFrameTooLarge)
			}
			if (b & 0x80) == 0 {
				v, _, err := DecodeUleb128(tmp[:i+1])
				return v, err
			}
		}
		return 0, fmt.Errorf("%w: uleb128 exceeds 10 bytes", ErrInvalidFrame)
	}

	// stream_op_id and epoch_seq
	if _, err := readVarint(); err != nil {
		return zero, err
	}
	if _, err := readVarint(); err != nil {
		return zero, err
	}

	// Optional extensions
	if (flags & FlagHasExtensions) != 0 {
		extCount, err := readVarint()
		if err != nil {
			return zero, err
		}
		if extCount > uint64(c.limits.MaxExtensionsPerFrame) {
			return zero, fmt.Errorf("%w: ext_count %d exceeds limit %d", ErrExtensionLimitExceeded, extCount, c.limits.MaxExtensionsPerFrame)
		}
		for i := uint64(0); i < extCount; i++ {
			var idBuf [2]byte
			if _, err := io.ReadFull(c.reader, idBuf[:]); err != nil {
				return zero, err
			}
			_ = binary.BigEndian.Uint16(idBuf[:])
			raw = append(raw, idBuf[:]...)
			extLen, err := readVarint()
			if err != nil {
				return zero, err
			}
			if extLen > uint64(c.limits.MaxExtensionValueBytes) {
				return zero, fmt.Errorf("%w: ext value len %d exceeds limit %d", ErrExtensionLimitExceeded, extLen, c.limits.MaxExtensionValueBytes)
			}
			if len(raw)+int(extLen) > c.limits.MaxFrameBytes {
				return zero, fmt.Errorf("%w: frame exceeds max_frame_bytes", ErrFrameTooLarge)
			}
			if extLen > 0 {
				valBuf := make([]byte, int(extLen))
				if _, err := io.ReadFull(c.reader, valBuf); err != nil {
					return zero, err
				}
				raw = append(raw, valBuf...)
			}
		}
	}

	// Payload length + payload + optional 16-byte MAC
	payloadLen, err := readVarint()
	if err != nil {
		return zero, err
	}
	if payloadLen > uint64(c.limits.MaxDecodedBytes) {
		return zero, fmt.Errorf("%w: payload len %d exceeds limit %d", ErrPayloadTooLarge, payloadLen, c.limits.MaxDecodedBytes)
	}
	macLen := 0
	if (flags & FlagAuthenticatedMac) != 0 {
		macLen = FrameMacTagLen
	}
	tailLen := int(payloadLen) + macLen
	if len(raw)+tailLen > c.limits.MaxFrameBytes {
		return zero, fmt.Errorf("%w: frame exceeds max_frame_bytes", ErrFrameTooLarge)
	}
	if tailLen > 0 {
		tail := make([]byte, tailLen)
		if _, err := io.ReadFull(c.reader, tail); err != nil {
			return zero, err
		}
		raw = append(raw, tail...)
	}

	return DecodeFrameV1WithMAC(raw, c.limits, c.recvMAC)
}

// Close closes the underlying network connection.
func (c *WspFrameConn) Close() error {
	return c.conn.Close()
}
