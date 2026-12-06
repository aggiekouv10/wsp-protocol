package wsp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func generateLoopbackTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return tlsCert, pool
}

func TestWspFrameConnTLS13LoopbackAndMAC(t *testing.T) {
	serverCert, rootCAs := generateLoopbackTLS(t)

	serverTLSCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{serverCert},
		NextProtos:       []string{AlpnWspV1},
		CurvePreferences: []tls.CurveID{CurveX25519MLKEM768, tls.X25519},
	}

	clientPipe, serverPipe := net.Pipe()
	defer clientPipe.Close()
	defer serverPipe.Close()

	ikm := []byte("wsp1-go-tls13-loopback-ikm-32bytes")
	sessionID := []byte("go-session-0123456789abcdef")
	const authEpoch uint64 = 7

	prevQuote := QuoteRecord{
		Symbol:    "SYM000",
		BidCents:  10_000,
		AskCents:  10_004,
		LastCents: 10_002,
		Volume:    1_000,
		TsMs:      1_700_000_000_000,
		Seq:       10,
		Note:      QuoteFixedNote,
	}
	nextQuote := QuoteRecord{
		Symbol:    "SYM000",
		BidCents:  10_005,
		AskCents:  10_009,
		LastCents: 10_007,
		Volume:    1_125,
		TsMs:      1_700_000_000_050,
		Seq:       11,
		Note:      QuoteFixedNote,
	}

	serverErrCh := make(chan error, 1)
	go func() {
		rawConn := tls.Server(serverPipe, serverTLSCfg)
		defer serverPipe.Close()
		if err := rawConn.Handshake(); err != nil {
			serverErrCh <- err
			return
		}

		srv := NewWspFrameConn(rawConn, DefaultLimits())

		// 1. Receive initial Auth frame (pre-MAC)
		authFrame, err := srv.ReadFrame()
		if err != nil {
			serverErrCh <- err
			return
		}
		if authFrame.MsgType != MsgAuth {
			serverErrCh <- errors.New("expected MsgAuth")
			return
		}

		// Reply AuthOk (pre-MAC), then activate HKDF/HMAC-SHA256 frame MAC on both sides
		if err := srv.WriteFrame(FrameV1{
			MsgType:    MsgAuthOk,
			Flags:      FlagBinaryPayload,
			StreamOpID: authFrame.StreamOpID,
			EpochSeq:   1,
			Payload:    []byte(`{"session_id":"go-session-0123456789abcdef","auth_epoch":7}`),
		}); err != nil {
			serverErrCh <- err
			return
		}

		srv.SetMACSession(ikm, sessionID, authEpoch, false)

		// 2. Receive authenticated Heartbeat and reply with QuoteDelta Patch
		hb, err := srv.ReadFrame()
		if err != nil {
			serverErrCh <- err
			return
		}
		if hb.MsgType != MsgHeartbeat || !bytes.Equal(hb.Payload, []byte("ping-pq")) {
			serverErrCh <- errors.New("unexpected authenticated heartbeat frame")
			return
		}

		deltaBytes := EncodeQuoteDelta(nextQuote, prevQuote)
		if err := srv.WriteFrame(FrameV1{
			MsgType:    MsgPatch,
			Flags:      FlagBinaryPayload | FlagDeltaRecord,
			StreamOpID: 99,
			EpochSeq:   2,
			Payload:    deltaBytes,
		}); err != nil {
			serverErrCh <- err
			return
		}

		// 3. Receive tampered MAC frame and expect ErrUnauthorized
		_, err = srv.ReadFrame()
		if !errors.Is(err, ErrUnauthorized) {
			serverErrCh <- errors.New("expected ErrUnauthorized on forged MAC frame")
			return
		}

		serverErrCh <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientCfg := DefaultClientTLSConfig("127.0.0.1", rootCAs)
	client, err := HandshakeWspTLS(ctx, clientPipe, clientCfg, DefaultLimits())
	if err != nil {
		t.Fatalf("HandshakeWspTLS: %v", err)
	}
	defer client.Close()

	state, ok := client.TLSConnectionState()
	if !ok {
		t.Fatal("expected *tls.Conn state")
	}
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x%04x), got 0x%04x", tls.VersionTLS13, state.Version)
	}
	if state.NegotiatedProtocol != AlpnWspV1 {
		t.Fatalf("expected ALPN %q, got %q", AlpnWspV1, state.NegotiatedProtocol)
	}
	t.Logf("TLS 1.3 connected: ALPN=%s cipher=0x%04x", state.NegotiatedProtocol, state.CipherSuite)

	// 1. Auth handshake
	if err := client.WriteFrame(FrameV1{
		MsgType:    MsgAuth,
		Flags:      FlagBinaryPayload,
		StreamOpID: 1,
		EpochSeq:   0,
		Payload:    []byte(`{"token":"demo-pq-token"}`),
	}); err != nil {
		t.Fatalf("write Auth: %v", err)
	}
	authOk, err := client.ReadFrame()
	if err != nil {
		t.Fatalf("read AuthOk: %v", err)
	}
	if authOk.MsgType != MsgAuthOk {
		t.Fatalf("expected MsgAuthOk, got 0x%02x", uint8(authOk.MsgType))
	}

	// Activate HKDF-SHA256 / HMAC-SHA256 direction-bound MAC
	client.SetMACSession(ikm, sessionID, authEpoch, true)

	// 2. Authenticated Heartbeat -> authenticated binary QuoteDelta Patch
	if err := client.WriteFrame(FrameV1{
		MsgType:    MsgHeartbeat,
		Flags:      FlagInteractivePriority,
		StreamOpID: 2,
		EpochSeq:   1,
		Payload:    []byte("ping-pq"),
	}); err != nil {
		t.Fatalf("write authenticated Heartbeat: %v", err)
	}

	patchFrame, err := client.ReadFrame()
	if err != nil {
		t.Fatalf("read authenticated Patch: %v", err)
	}
	if patchFrame.MsgType != MsgPatch || (patchFrame.Flags&FlagAuthenticatedMac) == 0 || (patchFrame.Flags&FlagDeltaRecord) == 0 {
		t.Fatalf("unexpected patch frame header: %+v", patchFrame)
	}
	decodedQuote, err := DecodeQuoteDelta(patchFrame.Payload, prevQuote)
	if err != nil {
		t.Fatalf("DecodeQuoteDelta: %v", err)
	}
	if decodedQuote != nextQuote {
		t.Fatalf("decoded quote mismatch: got %+v, want %+v", decodedQuote, nextQuote)
	}

	// 3. Send a single-bit-tampered authenticated frame -> server must reject with ErrUnauthorized
	c2s := &FrameMacContext{
		Key:       DeriveFrameMacKey(ikm, sessionID, authEpoch),
		SessionID: sessionID,
		AuthEpoch: authEpoch,
		Direction: MacDirClientToServer,
	}
	forged, err := EncodeFrameV1WithMAC(FrameV1{
		MsgType:    MsgHeartbeat,
		StreamOpID: 3,
		EpochSeq:   2,
		Payload:    []byte("tamper-me"),
	}, DefaultLimits(), c2s)
	if err != nil {
		t.Fatalf("encode forged frame: %v", err)
	}
	forged[len(forged)-1] ^= 0x01
	if err := client.WriteRawBytes(forged); err != nil {
		t.Fatalf("write forged bytes: %v", err)
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("server loopback verification failed: %v", err)
	}
}
