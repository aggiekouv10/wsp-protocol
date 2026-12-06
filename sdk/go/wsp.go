// Package wsp implements a zero-dependency pure-Go wire-compatible codec for WSP (`wsp/1`).
//
// Matches `src/contract.rs`, `src/auth.rs`, `src/codec/varint.rs`, and `src/codec/binary.rs`
// bit-for-bit:
//   - Wire envelope v1 (`magic = 0x57 0x53`, `version = 0x02`)
//   - Canonical ULEB128 & ZigZag 64-bit varints (rejecting overlong/overflow encodings)
//   - Field-level binary Quote delta & full codecs
//   - HKDF-SHA256 frame MAC key derivation & 16-byte direction-bound HMAC-SHA256 frame authentication
//   - Bounded RFC 1951 raw deflate compression/decompression
package wsp

import (
	"bytes"
	"compress/flate"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"unicode/utf8"
)

const (
	AlpnWspV1        = "wsp/1"
	WireVersionV1    = uint8(0x02)
	FrameMacTagLen   = 16
	FrameMacKeyLen   = 32
	ExtRequiredBit   = uint16(0x8000)
	QuoteFixedNote   = "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001"
	hkdfFrameMacInfo = "wsp1-frame-mac"

	// Universal C-ABI v1.3 version & capability bitflags (matching `sdk/c/wsp.h`).
	WspAbiVersion       uint32 = 0x00010003
	WspCapCodec         uint64 = 1 << 0
	WspCapPqTokens      uint64 = 1 << 1
	WspCapQuicClient    uint64 = 1 << 2
	WspCapBatchDelta    uint64 = 1 << 3
	WspCapWspTp         uint64 = 1 << 4
	WspCapHyperFrontier uint64 = 1 << 5
	WspAbiCapabilities  uint64 = WspCapCodec | WspCapPqTokens | WspCapQuicClient | WspCapBatchDelta | WspCapWspTp | WspCapHyperFrontier
)

// EnvelopeMagic is the 2-byte ASCII "WS" preamble for all WSP binary frames.
var EnvelopeMagic = [2]byte{0x57, 0x53}

// Header flag bits for `wsp/1` (`WIRE_VERSION_V1 = 0x02`).
const (
	FlagHasExtensions       uint8 = 0x01
	FlagBinaryPayload       uint8 = 0x02
	FlagCompressed          uint8 = 0x04
	FlagDeltaRecord         uint8 = 0x08
	FlagInteractivePriority uint8 = 0x10
	FlagAuthenticatedMac    uint8 = 0x20
	V1ReservedFlagsMask     uint8 = 0xC0
)

// MsgType represents all 19 `wsp/1` wire message types (`0x01..0x13`).
type MsgType uint8

const (
	MsgAuth          MsgType = 0x01
	MsgAuthOk        MsgType = 0x02
	MsgSubscribe     MsgType = 0x03
	MsgSnapshot      MsgType = 0x04
	MsgPatch         MsgType = 0x05
	MsgReset         MsgType = 0x06
	MsgUnsubscribe   MsgType = 0x07
	MsgInvoke        MsgType = 0x08
	MsgActionStatus  MsgType = 0x09
	MsgAiContextOp   MsgType = 0x0A
	MsgAiInvoke      MsgType = 0x0B
	MsgAiEvent       MsgType = 0x0C
	MsgAiCancel      MsgType = 0x0D
	MsgCursorAck     MsgType = 0x0E
	MsgError         MsgType = 0x0F
	MsgHeartbeat     MsgType = 0x10
	MsgFlowCredit    MsgType = 0x11
	MsgSessionResume MsgType = 0x12
	MsgSnapshotChunk MsgType = 0x13
)

// Valid reports whether m is one of the 19 defined `wsp/1` message types.
func (m MsgType) Valid() bool {
	return m >= MsgAuth && m <= MsgSnapshotChunk
}

// MacDirection binds a frame MAC tag to its transmission direction to prevent reflection.
type MacDirection uint8

const (
	MacDirClientToServer MacDirection = 0x01
	MacDirServerToClient MacDirection = 0x02
)

// Sentinel errors matching `src/contract.rs::ErrorCode`.
var (
	ErrInvalidFrame               = errors.New("INVALID_FRAME")
	ErrFrameTooLarge              = errors.New("FRAME_TOO_LARGE")
	ErrPayloadTooLarge            = errors.New("PAYLOAD_TOO_LARGE")
	ErrExtensionLimitExceeded     = errors.New("EXTENSION_LIMIT_EXCEEDED")
	ErrUnsupportedRequiredFeature = errors.New("UNSUPPORTED_REQUIRED_FEATURE")
	ErrUnauthorized               = errors.New("UNAUTHORIZED")
)

// Limits bounds frame, payload, and extension allocations (matching `Limits::default()`).
type Limits struct {
	MaxFrameBytes          int
	MaxDecodedBytes        int
	MaxExtensionsPerFrame  int
	MaxExtensionValueBytes int
}

// DefaultLimits returns the frozen Phase 0 / wsp/1 safety bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxFrameBytes:          262_144,
		MaxDecodedBytes:        262_144,
		MaxExtensionsPerFrame:  16,
		MaxExtensionValueBytes: 1_024,
	}
}

// ExtensionTLV is a length-delimited header extension. Bit 15 of ID marks required extensions.
type ExtensionTLV struct {
	ID    uint16
	Value []byte
}

// IsRequired reports whether bit 15 (`0x8000`) is set.
func (e ExtensionTLV) IsRequired() bool {
	return (e.ID & ExtRequiredBit) != 0
}

// FrameMacContext holds the derived key and session binding for 16-byte frame MAC tags.
type FrameMacContext struct {
	Key       [FrameMacKeyLen]byte
	SessionID []byte
	AuthEpoch uint64
	Direction MacDirection
}

// DeriveFrameMacKey derives a 32-byte key using HKDF-SHA256 matching `src/auth.rs::derive_frame_mac_key`:
// `salt = session_id || be64(auth_epoch)`, `info = "wsp1-frame-mac"`.
func DeriveFrameMacKey(ikm, sessionID []byte, authEpoch uint64) [FrameMacKeyLen]byte {
	salt := make([]byte, len(sessionID)+8)
	copy(salt, sessionID)
	binary.BigEndian.PutUint64(salt[len(sessionID):], authEpoch)

	// RFC 5869 HKDF-Extract: PRK = HMAC-SHA256(salt, ikm)
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	// RFC 5869 HKDF-Expand for 32 bytes (single block T(1))
	expand := hmac.New(sha256.New, prk)
	expand.Write([]byte(hkdfFrameMacInfo))
	expand.Write([]byte{0x01})
	okm := expand.Sum(nil)

	var out [FrameMacKeyLen]byte
	copy(out[:], okm)
	return out
}

// ComputeTag computes the 16-byte truncated HMAC-SHA256 tag over
// `direction || header_and_payload || session_id || be64(auth_epoch)`.
func (c *FrameMacContext) ComputeTag(headerAndPayload []byte) [FrameMacTagLen]byte {
	return FrameMacTag(c.Key, c.SessionID, c.AuthEpoch, c.Direction, headerAndPayload)
}

// VerifyTag performs a constant-time comparison against the expected 16-byte tag.
func (c *FrameMacContext) VerifyTag(headerAndPayload, tag []byte) error {
	return FrameMacVerify(c.Key, c.SessionID, c.AuthEpoch, c.Direction, headerAndPayload, tag)
}

// FrameMacTag computes the 16-byte direction-bound HMAC-SHA256 frame MAC tag.
func FrameMacTag(key [FrameMacKeyLen]byte, sessionID []byte, authEpoch uint64, direction MacDirection, headerAndPayload []byte) [FrameMacTagLen]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte{byte(direction)})
	mac.Write(headerAndPayload)
	mac.Write(sessionID)
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], authEpoch)
	mac.Write(epochBuf[:])
	sum := mac.Sum(nil)
	var tag [FrameMacTagLen]byte
	copy(tag[:], sum[:FrameMacTagLen])
	return tag
}

// FrameMacVerify verifies a 16-byte frame MAC tag in constant time.
func FrameMacVerify(key [FrameMacKeyLen]byte, sessionID []byte, authEpoch uint64, direction MacDirection, headerAndPayload, tag []byte) error {
	if len(tag) != FrameMacTagLen {
		return fmt.Errorf("%w: invalid frame MAC tag length %d", ErrUnauthorized, len(tag))
	}
	expected := FrameMacTag(key, sessionID, authEpoch, direction, headerAndPayload)
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		return fmt.Errorf("%w: frame MAC verification failed", ErrUnauthorized)
	}
	return nil
}

// ============================================================================
// Canonical ULEB128 & ZigZag 64-bit (`src/codec/varint.rs` parity)
// ============================================================================

// Uleb128Len returns the exact canonical ULEB128 byte length (`1..=10`).
func Uleb128Len(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

// AppendUleb128 appends the canonical ULEB128 encoding of v to dst.
func AppendUleb128(dst []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7F)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if v == 0 {
			break
		}
	}
	return dst
}

// EncodeUleb128 returns the canonical ULEB128 encoding of v.
func EncodeUleb128(v uint64) []byte {
	return AppendUleb128(make([]byte, 0, Uleb128Len(v)), v)
}

// DecodeUleb128 decodes a canonical ULEB128 uint64, rejecting truncated, >10-byte,
// overflowing (>0x01 on 10th byte), and non-minimal (overlong) encodings.
func DecodeUleb128(buf []byte) (uint64, int, error) {
	var result uint64
	var shift uint
	for idx, b := range buf {
		if idx >= 10 {
			return 0, 0, fmt.Errorf("%w: uleb128 exceeds maximum 10 bytes", ErrInvalidFrame)
		}
		if idx == 9 && b > 0x01 {
			return 0, 0, fmt.Errorf("%w: uleb128 overflows uint64", ErrInvalidFrame)
		}
		if idx > 0 && b == 0x00 {
			return 0, 0, fmt.Errorf("%w: non-minimal (overlong) uleb128 encoding", ErrInvalidFrame)
		}
		result |= uint64(b&0x7F) << shift
		if (b & 0x80) == 0 {
			return result, idx + 1, nil
		}
		shift += 7
	}
	return 0, 0, fmt.Errorf("%w: truncated uleb128 encoding", ErrInvalidFrame)
}

// ZigZagEncode maps signed int64 to uint64 (`0->0, -1->1, 1->2, -2->3, ...`).
func ZigZagEncode(n int64) uint64 {
	return uint64((n << 1) ^ (n >> 63))
}

// ZigZagDecode maps ZigZag-encoded uint64 back to signed int64.
func ZigZagDecode(u uint64) int64 {
	return int64(u>>1) ^ -int64(u&1)
}

// ============================================================================
// WireFrameV1 (`wsp/1`, version 0x02)
// ============================================================================

// FrameV1 represents a decoded or to-be-encoded `wsp/1` wire frame.
type FrameV1 struct {
	Version    uint8
	MsgType    MsgType
	Flags      uint8
	StreamOpID uint64
	EpochSeq   uint64
	Extensions []ExtensionTLV
	Payload    []byte
	MacTag     *[FrameMacTagLen]byte
}

func validateExtensions(exts []ExtensionTLV, limits Limits) error {
	if len(exts) > limits.MaxExtensionsPerFrame {
		return fmt.Errorf("%w: extension count %d exceeds %d", ErrExtensionLimitExceeded, len(exts), limits.MaxExtensionsPerFrame)
	}
	for _, ext := range exts {
		if len(ext.Value) > limits.MaxExtensionValueBytes {
			return fmt.Errorf("%w: extension 0x%04x length %d exceeds %d", ErrExtensionLimitExceeded, ext.ID, len(ext.Value), limits.MaxExtensionValueBytes)
		}
		if ext.IsRequired() {
			return fmt.Errorf("%w: unsupported required extension 0x%04x", ErrUnsupportedRequiredFeature, ext.ID)
		}
	}
	return nil
}

// EncodeFrameV1 encodes a `wsp/1` frame without a MAC context using default limits.
func EncodeFrameV1(frame FrameV1) ([]byte, error) {
	return EncodeFrameV1WithMAC(frame, DefaultLimits(), nil)
}

// EncodeFrameV1WithMAC encodes a `wsp/1` frame with explicit bounds and optional frame MAC authentication.
func EncodeFrameV1WithMAC(frame FrameV1, limits Limits, macCtx *FrameMacContext) ([]byte, error) {
	ver := frame.Version
	if ver == 0 {
		ver = WireVersionV1
	}
	if ver != WireVersionV1 {
		return nil, fmt.Errorf("%w: unsupported v1 wire version %d", ErrUnsupportedRequiredFeature, ver)
	}
	if !frame.MsgType.Valid() {
		return nil, fmt.Errorf("%w: unknown msg_type 0x%02x", ErrInvalidFrame, uint8(frame.MsgType))
	}
	if (frame.Flags & V1ReservedFlagsMask) != 0 {
		return nil, fmt.Errorf("%w: reserved v1 header flag bits must be zero", ErrInvalidFrame)
	}
	if frame.MsgType == MsgAuth && (frame.Flags&FlagCompressed) != 0 {
		return nil, fmt.Errorf("%w: Auth frames must never be compressed", ErrInvalidFrame)
	}
	if len(frame.Extensions) > limits.MaxExtensionsPerFrame {
		return nil, fmt.Errorf("%w: too many extensions", ErrExtensionLimitExceeded)
	}

	extBytes := 0
	if len(frame.Extensions) > 0 {
		extBytes += Uleb128Len(uint64(len(frame.Extensions)))
		for _, ext := range frame.Extensions {
			if len(ext.Value) > limits.MaxExtensionValueBytes {
				return nil, fmt.Errorf("%w: extension value too large", ErrExtensionLimitExceeded)
			}
			extBytes += 2 + Uleb128Len(uint64(len(ext.Value))) + len(ext.Value)
		}
	}
	if len(frame.Payload) > limits.MaxDecodedBytes {
		return nil, fmt.Errorf("%w: payload %d exceeds %d", ErrPayloadTooLarge, len(frame.Payload), limits.MaxDecodedBytes)
	}

	flags := frame.Flags &^ FlagHasExtensions
	if len(frame.Extensions) > 0 {
		flags |= FlagHasExtensions
	}
	hasMac := macCtx != nil || (flags&FlagAuthenticatedMac) != 0
	if hasMac {
		flags |= FlagAuthenticatedMac
	}
	macLen := 0
	if hasMac {
		macLen = FrameMacTagLen
	}

	total := 5 +
		Uleb128Len(frame.StreamOpID) +
		Uleb128Len(frame.EpochSeq) +
		extBytes +
		Uleb128Len(uint64(len(frame.Payload))) +
		len(frame.Payload) +
		macLen
	if total > limits.MaxFrameBytes {
		return nil, fmt.Errorf("%w: encoded v1 frame %d exceeds limit %d", ErrFrameTooLarge, total, limits.MaxFrameBytes)
	}

	buf := make([]byte, 0, total)
	buf = append(buf, EnvelopeMagic[0], EnvelopeMagic[1], ver, byte(frame.MsgType), flags)
	buf = AppendUleb128(buf, frame.StreamOpID)
	buf = AppendUleb128(buf, frame.EpochSeq)
	if len(frame.Extensions) > 0 {
		buf = AppendUleb128(buf, uint64(len(frame.Extensions)))
		for _, ext := range frame.Extensions {
			buf = append(buf, byte(ext.ID>>8), byte(ext.ID))
			buf = AppendUleb128(buf, uint64(len(ext.Value)))
			buf = append(buf, ext.Value...)
		}
	}
	buf = AppendUleb128(buf, uint64(len(frame.Payload)))
	buf = append(buf, frame.Payload...)

	if macCtx != nil {
		tag := macCtx.ComputeTag(buf)
		buf = append(buf, tag[:]...)
	} else if (flags & FlagAuthenticatedMac) != 0 {
		if frame.MacTag == nil {
			return nil, fmt.Errorf("%w: FlagAuthenticatedMac set without MacTag or FrameMacContext", ErrInvalidFrame)
		}
		buf = append(buf, frame.MacTag[:]...)
	}
	return buf, nil
}

// DecodeFrameV1 decodes a `wsp/1` wire frame using default limits and no MAC verification.
func DecodeFrameV1(data []byte) (FrameV1, error) {
	return DecodeFrameV1WithMAC(data, DefaultLimits(), nil)
}

// DecodeFrameV1WithMAC decodes and validates a `wsp/1` wire frame, enforcing bounds before allocation
// and verifying the 16-byte direction-bound MAC tag when macCtx is non-nil.
func DecodeFrameV1WithMAC(data []byte, limits Limits, macCtx *FrameMacContext) (FrameV1, error) {
	var zero FrameV1
	if len(data) > limits.MaxFrameBytes {
		return zero, fmt.Errorf("%w: frame size %d exceeds limit %d", ErrFrameTooLarge, len(data), limits.MaxFrameBytes)
	}
	if len(data) < 5 {
		return zero, fmt.Errorf("%w: truncated v1 frame header", ErrInvalidFrame)
	}
	if data[0] != EnvelopeMagic[0] || data[1] != EnvelopeMagic[1] {
		return zero, fmt.Errorf("%w: bad envelope magic", ErrInvalidFrame)
	}
	version := data[2]
	if version != WireVersionV1 {
		return zero, fmt.Errorf("%w: unsupported wire version %d", ErrUnsupportedRequiredFeature, version)
	}
	msgType := MsgType(data[3])
	if !msgType.Valid() {
		return zero, fmt.Errorf("%w: unknown msg_type 0x%02x", ErrInvalidFrame, data[3])
	}
	flags := data[4]
	if (flags & V1ReservedFlagsMask) != 0 {
		return zero, fmt.Errorf("%w: reserved v1 flag bits set", ErrInvalidFrame)
	}
	if msgType == MsgAuth && (flags&FlagCompressed) != 0 {
		return zero, fmt.Errorf("%w: compressed Auth frame rejected", ErrInvalidFrame)
	}
	if macCtx != nil && (flags&FlagAuthenticatedMac) == 0 {
		return zero, fmt.Errorf("%w: missing required authenticated frame MAC", ErrUnauthorized)
	}

	pos := 5
	streamOpID, n, err := DecodeUleb128(data[pos:])
	if err != nil {
		return zero, err
	}
	pos += n

	epochSeq, n, err := DecodeUleb128(data[pos:])
	if err != nil {
		return zero, err
	}
	pos += n

	var extensions []ExtensionTLV
	if (flags & FlagHasExtensions) != 0 {
		extCountU64, n, err := DecodeUleb128(data[pos:])
		if err != nil {
			return zero, err
		}
		pos += n
		if extCountU64 > uint64(limits.MaxExtensionsPerFrame) {
			return zero, fmt.Errorf("%w: ext_count %d exceeds limit %d", ErrExtensionLimitExceeded, extCountU64, limits.MaxExtensionsPerFrame)
		}
		extCount := int(extCountU64)
		extensions = make([]ExtensionTLV, 0, extCount)
		for i := 0; i < extCount; i++ {
			if pos+2 > len(data) {
				return zero, fmt.Errorf("%w: truncated extension header", ErrInvalidFrame)
			}
			id := binary.BigEndian.Uint16(data[pos : pos+2])
			pos += 2
			extLenU64, n, err := DecodeUleb128(data[pos:])
			if err != nil {
				return zero, err
			}
			pos += n
			if extLenU64 > uint64(limits.MaxExtensionValueBytes) {
				return zero, fmt.Errorf("%w: ext value len %d exceeds limit %d", ErrExtensionLimitExceeded, extLenU64, limits.MaxExtensionValueBytes)
			}
			extLen := int(extLenU64)
			if pos+extLen > len(data) {
				return zero, fmt.Errorf("%w: truncated extension value", ErrInvalidFrame)
			}
			val := make([]byte, extLen)
			copy(val, data[pos:pos+extLen])
			extensions = append(extensions, ExtensionTLV{ID: id, Value: val})
			pos += extLen
		}
	}

	plenU64, n, err := DecodeUleb128(data[pos:])
	if err != nil {
		return zero, err
	}
	pos += n
	if plenU64 > uint64(limits.MaxDecodedBytes) {
		return zero, fmt.Errorf("%w: payload len %d exceeds limit %d", ErrPayloadTooLarge, plenU64, limits.MaxDecodedBytes)
	}
	plen := int(plenU64)
	macLen := 0
	if (flags & FlagAuthenticatedMac) != 0 {
		macLen = FrameMacTagLen
	}
	if pos+plen+macLen > limits.MaxFrameBytes {
		return zero, fmt.Errorf("%w: frame exceeds max_frame_bytes", ErrFrameTooLarge)
	}
	if pos+plen+macLen != len(data) {
		return zero, fmt.Errorf("%w: v1 frame length mismatch or trailing bytes", ErrInvalidFrame)
	}

	payload := make([]byte, plen)
	copy(payload, data[pos:pos+plen])
	headerAndPayloadEnd := pos + plen

	var macTag *[FrameMacTagLen]byte
	if (flags & FlagAuthenticatedMac) != 0 {
		tagSlice := data[headerAndPayloadEnd : headerAndPayloadEnd+FrameMacTagLen]
		if macCtx != nil {
			if err := macCtx.VerifyTag(data[:headerAndPayloadEnd], tagSlice); err != nil {
				return zero, err
			}
		}
		var tag [FrameMacTagLen]byte
		copy(tag[:], tagSlice)
		macTag = &tag
	}

	if err := validateExtensions(extensions, limits); err != nil {
		return zero, err
	}

	return FrameV1{
		Version:    version,
		MsgType:    msgType,
		Flags:      flags,
		StreamOpID: streamOpID,
		EpochSeq:   epochSeq,
		Extensions: extensions,
		Payload:    payload,
		MacTag:     macTag,
	}, nil
}

// ============================================================================
// Binary Quote Record Full & Field-Level Delta Codec (`src/codec/binary.rs`)
// ============================================================================

// QuoteRecord mirrors `src/contract.rs::QuoteRecord`.
type QuoteRecord struct {
	Symbol    string
	BidCents  int64
	AskCents  int64
	LastCents int64
	Volume    uint64
	TsMs      uint64
	Seq       uint64
	Note      string
}

func parseSymFast(s string) (uint64, bool) {
	if len(s) != 6 || s[0] != 'S' || s[1] != 'Y' || s[2] != 'M' {
		return 0, false
	}
	for i := 3; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	idx := uint64(s[3]-'0')*100 + uint64(s[4]-'0')*10 + uint64(s[5]-'0')
	return idx, true
}

func appendQuoteSymbol(dst []byte, sym string) []byte {
	if idx, ok := parseSymFast(sym); ok {
		dst = append(dst, 0x01)
		return AppendUleb128(dst, idx)
	}
	dst = append(dst, 0x00)
	dst = AppendUleb128(dst, uint64(len(sym)))
	return append(dst, sym...)
}

func readQuoteSymbol(buf []byte, pos int) (string, int, error) {
	if pos >= len(buf) {
		return "", pos, fmt.Errorf("%w: unexpected EOF reading quote symbol", ErrInvalidFrame)
	}
	tag := buf[pos]
	pos++
	switch tag {
	case 0x01:
		idx, n, err := DecodeUleb128(buf[pos:])
		if err != nil {
			return "", pos, err
		}
		if idx > 999 {
			return "", pos, fmt.Errorf("%w: SYM fast tag index > 999", ErrInvalidFrame)
		}
		return fmt.Sprintf("SYM%03d", idx), pos + n, nil
	case 0x00:
		return readStr(buf, pos)
	default:
		return "", pos, fmt.Errorf("%w: invalid quote symbol tag 0x%02x", ErrInvalidFrame, tag)
	}
}

func appendQuoteNote(dst []byte, note string) []byte {
	if note == QuoteFixedNote {
		return append(dst, 0x01)
	}
	dst = append(dst, 0x00)
	dst = AppendUleb128(dst, uint64(len(note)))
	return append(dst, note...)
}

func readQuoteNote(buf []byte, pos int) (string, int, error) {
	if pos >= len(buf) {
		return "", pos, fmt.Errorf("%w: unexpected EOF reading quote note", ErrInvalidFrame)
	}
	tag := buf[pos]
	pos++
	switch tag {
	case 0x01:
		return QuoteFixedNote, pos, nil
	case 0x00:
		return readStr(buf, pos)
	default:
		return "", pos, fmt.Errorf("%w: invalid quote note tag 0x%02x", ErrInvalidFrame, tag)
	}
}

func readStr(buf []byte, pos int) (string, int, error) {
	slenU64, n, err := DecodeUleb128(buf[pos:])
	if err != nil {
		return "", pos, err
	}
	pos += n
	if slenU64 > uint64(len(buf)-pos) {
		return "", pos, fmt.Errorf("%w: truncated string in binary payload", ErrInvalidFrame)
	}
	slen := int(slenU64)
	s := buf[pos : pos+slen]
	if !utf8.Valid(s) {
		return "", pos, fmt.Errorf("%w: invalid utf-8 string", ErrInvalidFrame)
	}
	return string(s), pos + slen, nil
}

// EncodeQuoteFull encodes a full QuoteRecord matching `src/codec/binary.rs::encode_quote_full`.
func EncodeQuoteFull(q QuoteRecord) []byte {
	out := make([]byte, 0, 32)
	out = appendQuoteSymbol(out, q.Symbol)
	out = AppendUleb128(out, ZigZagEncode(q.BidCents))
	out = AppendUleb128(out, ZigZagEncode(q.AskCents-q.BidCents))
	out = AppendUleb128(out, ZigZagEncode(q.LastCents-q.BidCents))
	out = AppendUleb128(out, q.Volume)
	out = AppendUleb128(out, q.TsMs)
	out = AppendUleb128(out, q.Seq)
	out = appendQuoteNote(out, q.Note)
	return out
}

// DecodeQuoteFull decodes a full binary QuoteRecord.
func DecodeQuoteFull(data []byte) (QuoteRecord, error) {
	var q QuoteRecord
	var err error
	pos := 0
	if q.Symbol, pos, err = readQuoteSymbol(data, pos); err != nil {
		return q, err
	}
	var u uint64
	var n int
	if u, n, err = DecodeUleb128(data[pos:]); err != nil {
		return q, err
	}
	q.BidCents = ZigZagDecode(u)
	pos += n
	if u, n, err = DecodeUleb128(data[pos:]); err != nil {
		return q, err
	}
	q.AskCents = q.BidCents + ZigZagDecode(u)
	pos += n
	if u, n, err = DecodeUleb128(data[pos:]); err != nil {
		return q, err
	}
	q.LastCents = q.BidCents + ZigZagDecode(u)
	pos += n
	if q.Volume, n, err = DecodeUleb128(data[pos:]); err != nil {
		return q, err
	}
	pos += n
	if q.TsMs, n, err = DecodeUleb128(data[pos:]); err != nil {
		return q, err
	}
	pos += n
	if q.Seq, n, err = DecodeUleb128(data[pos:]); err != nil {
		return q, err
	}
	pos += n
	if q.Note, pos, err = readQuoteNote(data, pos); err != nil {
		return q, err
	}
	if pos != len(data) {
		return q, fmt.Errorf("%w: trailing bytes in quote full payload", ErrInvalidFrame)
	}
	return q, nil
}

// EncodeQuoteDelta encodes a field-level binary delta matching `src/codec/binary.rs::encode_quote_delta` bit-for-bit.
func EncodeQuoteDelta(curr, prev QuoteRecord) []byte {
	out := make([]byte, 0, 16)
	out = appendQuoteSymbol(out, curr.Symbol)

	var mask uint8
	if curr.BidCents != prev.BidCents {
		mask |= 0x01
	}
	if curr.AskCents != prev.AskCents {
		mask |= 0x02
	}
	if curr.LastCents != prev.LastCents {
		mask |= 0x04
	}
	if curr.Volume != prev.Volume {
		mask |= 0x08
	}
	if curr.TsMs != prev.TsMs {
		mask |= 0x10
	}
	if curr.Seq != prev.Seq {
		mask |= 0x20
	}
	if curr.Note != prev.Note {
		mask |= 0x40
	}
	out = append(out, mask)

	if (mask & 0x01) != 0 {
		out = AppendUleb128(out, ZigZagEncode(curr.BidCents-prev.BidCents))
	}
	if (mask & 0x02) != 0 {
		out = AppendUleb128(out, ZigZagEncode(curr.AskCents-prev.AskCents))
	}
	if (mask & 0x04) != 0 {
		out = AppendUleb128(out, ZigZagEncode(curr.LastCents-prev.LastCents))
	}
	if (mask & 0x08) != 0 {
		out = AppendUleb128(out, ZigZagEncode(int64(curr.Volume-prev.Volume)))
	}
	if (mask & 0x10) != 0 {
		out = AppendUleb128(out, ZigZagEncode(int64(curr.TsMs-prev.TsMs)))
	}
	if (mask & 0x20) != 0 {
		out = AppendUleb128(out, ZigZagEncode(int64(curr.Seq-prev.Seq)))
	}
	if (mask & 0x40) != 0 {
		out = appendQuoteNote(out, curr.Note)
	}
	return out
}

// DecodeQuoteDelta decodes a field-level binary quote delta against prev.
func DecodeQuoteDelta(data []byte, prev QuoteRecord) (QuoteRecord, error) {
	out := prev
	var err error
	pos := 0
	if out.Symbol, pos, err = readQuoteSymbol(data, pos); err != nil {
		return out, err
	}
	if pos >= len(data) {
		return out, fmt.Errorf("%w: unexpected EOF reading quote delta mask", ErrInvalidFrame)
	}
	mask := data[pos]
	pos++

	var u uint64
	var n int
	if (mask & 0x01) != 0 {
		if u, n, err = DecodeUleb128(data[pos:]); err != nil {
			return out, err
		}
		out.BidCents = prev.BidCents + ZigZagDecode(u)
		pos += n
	}
	if (mask & 0x02) != 0 {
		if u, n, err = DecodeUleb128(data[pos:]); err != nil {
			return out, err
		}
		out.AskCents = prev.AskCents + ZigZagDecode(u)
		pos += n
	}
	if (mask & 0x04) != 0 {
		if u, n, err = DecodeUleb128(data[pos:]); err != nil {
			return out, err
		}
		out.LastCents = prev.LastCents + ZigZagDecode(u)
		pos += n
	}
	if (mask & 0x08) != 0 {
		if u, n, err = DecodeUleb128(data[pos:]); err != nil {
			return out, err
		}
		out.Volume = prev.Volume + uint64(ZigZagDecode(u))
		pos += n
	}
	if (mask & 0x10) != 0 {
		if u, n, err = DecodeUleb128(data[pos:]); err != nil {
			return out, err
		}
		out.TsMs = prev.TsMs + uint64(ZigZagDecode(u))
		pos += n
	}
	if (mask & 0x20) != 0 {
		if u, n, err = DecodeUleb128(data[pos:]); err != nil {
			return out, err
		}
		out.Seq = prev.Seq + uint64(ZigZagDecode(u))
		pos += n
	}
	if (mask & 0x40) != 0 {
		if out.Note, pos, err = readQuoteNote(data, pos); err != nil {
			return out, err
		}
	}
	if pos != len(data) {
		return out, fmt.Errorf("%w: trailing bytes in quote delta payload", ErrInvalidFrame)
	}
	return out, nil
}

// ============================================================================
// Bounded RFC 1951 Raw Deflate Compression / Decompression
// ============================================================================

// DeflateCompress compresses payload with RFC 1951 raw deflate unless msgType is MsgAuth
// or compression does not shrink the payload. Returns `(bytes, wasCompressed, err)`.
func DeflateCompress(msgType MsgType, input []byte) ([]byte, bool, error) {
	if msgType == MsgAuth || len(input) < 32 {
		out := make([]byte, len(input))
		copy(out, input)
		return out, false, nil
	}
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return nil, false, err
	}
	if _, err := w.Write(input); err != nil {
		return nil, false, err
	}
	if err := w.Close(); err != nil {
		return nil, false, err
	}
	if buf.Len() >= len(input) {
		out := make([]byte, len(input))
		copy(out, input)
		return out, false, nil
	}
	return buf.Bytes(), true, nil
}

// DeflateDecompress decompresses RFC 1951 raw deflate data with a continuous decompression bomb guard.
func DeflateDecompress(input []byte, maxDecodedBytes int) ([]byte, error) {
	if maxDecodedBytes <= 0 {
		maxDecodedBytes = DefaultLimits().MaxDecodedBytes
	}
	r := flate.NewReader(bytes.NewReader(input))
	defer r.Close()

	limited := io.LimitReader(r, int64(maxDecodedBytes)+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: deflate decompress error: %v", ErrInvalidFrame, err)
	}
	if len(out) > maxDecodedBytes {
		return nil, fmt.Errorf("%w: decompressed size exceeds %d bytes", ErrPayloadTooLarge, maxDecodedBytes)
	}
	return out, nil
}

// ============================================================================
// Hyper-Frontier ABI v1.3: AiTokenFrame, PrivacyShaper & CancelEpochFrame
// Pure-Go, zero-allocation hot paths matching Rust bit-for-bit.
// ============================================================================

const (
	// MaxAiPayloadBytes is the fail-closed ceiling (64 KiB) for AI token deltas.
	MaxAiPayloadBytes = 64 * 1024

	tagMagicAiToken   uint8 = 0xA0
	tagFlagHasLogprob uint8 = 1 << 3

	// CancelEpochWireLen is the exact fixed wire size of a Lane-0 CancelEpochFrame.
	CancelEpochWireLen = 12
	// CancelEpochFlagPreemptLane0 requests immediate Lane-0 flush of prior generations.
	CancelEpochFlagPreemptLane0 uint16 = 0x0001
)

// CancelEpochMagic is the 2-byte ASCII "WE" preamble for CancelEpochFrame.
var CancelEpochMagic = [2]byte{0x57, 0x45}

// AiLane identifies the priority scheduling lane for WSP-TP AI & agent multiplexing.
type AiLane uint8

const (
	AiLaneCriticalControl AiLane = 0
	AiLaneTokenStream     AiLane = 1
	AiLaneAgentRpc        AiLane = 2
	AiLaneBulkTensor      AiLane = 3
)

// Valid reports whether l is a defined WSP-TP AI lane (`0..=3`).
func (l AiLane) Valid() bool {
	return l <= AiLaneBulkTensor
}

// FinishReason represents the continuation or terminal state of an AiTokenFrame.
type FinishReason uint8

const (
	FinishNone      FinishReason = 0
	FinishStop      FinishReason = 1
	FinishLength    FinishReason = 2
	FinishToolCall  FinishReason = 3
	FinishCancelled FinishReason = 4
	FinishError     FinishReason = 5
)

// Valid reports whether r is a defined FinishReason (`0..=5`).
func (r FinishReason) Valid() bool {
	return r <= FinishError
}

// AiTokenFrame mirrors `crates/wsp-transport/src/ai_stream.rs::AiTokenFrame` byte-for-byte.
//
// Wire layout:
//   - Byte 0: `0xA0 | (has_logprob << 3) | uint8(Finish)`
//   - Canonical ULEB128: `StreamID`, `Seq`, `TokenID`
//   - Optional 2-byte big-endian `LogprobQ16` (present iff `LogprobQ16 != 0`)
//   - Canonical ULEB128: `len(DeltaUTF8)` (`<= 65536`)
//   - Raw UTF-8 bytes: `DeltaUTF8`
type AiTokenFrame struct {
	StreamID   uint32
	Seq        uint32
	TokenID    uint32
	LogprobQ16 int16
	Finish     FinishReason
	DeltaUTF8  []byte
}

// AppendAiTokenFrame appends the canonical binary encoding of f into dst.
// Performs zero heap allocations when cap(dst)-len(dst) fits the encoded frame.
func AppendAiTokenFrame(dst []byte, f AiTokenFrame) ([]byte, error) {
	if !f.Finish.Valid() {
		return nil, fmt.Errorf("%w: invalid AI finish reason %d", ErrInvalidFrame, f.Finish)
	}
	if len(f.DeltaUTF8) > MaxAiPayloadBytes {
		return nil, fmt.Errorf("%w: AI token delta %d exceeds %d", ErrPayloadTooLarge, len(f.DeltaUTF8), MaxAiPayloadBytes)
	}
	if !utf8.Valid(f.DeltaUTF8) {
		return nil, fmt.Errorf("%w: invalid UTF-8 in AI token delta", ErrInvalidFrame)
	}

	tag := tagMagicAiToken | uint8(f.Finish)
	if f.LogprobQ16 != 0 {
		tag |= tagFlagHasLogprob
	}
	dst = append(dst, tag)
	dst = AppendUleb128(dst, uint64(f.StreamID))
	dst = AppendUleb128(dst, uint64(f.Seq))
	dst = AppendUleb128(dst, uint64(f.TokenID))
	if f.LogprobQ16 != 0 {
		lp := uint16(f.LogprobQ16)
		dst = append(dst, byte(lp>>8), byte(lp))
	}
	dst = AppendUleb128(dst, uint64(len(f.DeltaUTF8)))
	dst = append(dst, f.DeltaUTF8...)
	return dst, nil
}

// EncodeAiTokenFrame encodes f into a freshly sized canonical byte slice.
func EncodeAiTokenFrame(f AiTokenFrame) ([]byte, error) {
	extra := 0
	if f.LogprobQ16 != 0 {
		extra = 2
	}
	size := 1 +
		Uleb128Len(uint64(f.StreamID)) +
		Uleb128Len(uint64(f.Seq)) +
		Uleb128Len(uint64(f.TokenID)) +
		extra +
		Uleb128Len(uint64(len(f.DeltaUTF8))) +
		len(f.DeltaUTF8)
	return AppendAiTokenFrame(make([]byte, 0, size), f)
}

// DecodeAiTokenFrame decodes one canonical AiTokenFrame from the front of wire
// with zero heap allocations (DeltaUTF8 aliases wire). Returns `(frame, consumed, err)`.
func DecodeAiTokenFrame(wire []byte) (AiTokenFrame, int, error) {
	var zero AiTokenFrame
	if len(wire) == 0 {
		return zero, 0, fmt.Errorf("%w: truncated AI token frame", ErrInvalidFrame)
	}
	tag := wire[0]
	if (tag & 0xF0) != tagMagicAiToken {
		return zero, 0, fmt.Errorf("%w: invalid AI token tag 0x%02x", ErrInvalidFrame, tag)
	}
	hasLogprob := (tag & tagFlagHasLogprob) != 0
	finish := FinishReason(tag & 0x07)
	if !finish.Valid() {
		return zero, 0, fmt.Errorf("%w: invalid AI finish reason %d", ErrInvalidFrame, finish)
	}

	off := 1
	streamU64, n, err := DecodeUleb128(wire[off:])
	if err != nil {
		return zero, 0, err
	}
	if streamU64 > math.MaxUint32 {
		return zero, 0, fmt.Errorf("%w: AI stream_id overflows uint32", ErrInvalidFrame)
	}
	off += n

	seqU64, n, err := DecodeUleb128(wire[off:])
	if err != nil {
		return zero, 0, err
	}
	if seqU64 > math.MaxUint32 {
		return zero, 0, fmt.Errorf("%w: AI token seq overflows uint32", ErrInvalidFrame)
	}
	off += n

	tokU64, n, err := DecodeUleb128(wire[off:])
	if err != nil {
		return zero, 0, err
	}
	if tokU64 > math.MaxUint32 {
		return zero, 0, fmt.Errorf("%w: AI token_id overflows uint32", ErrInvalidFrame)
	}
	off += n

	var logprob int16
	if hasLogprob {
		if len(wire)-off < 2 {
			return zero, 0, fmt.Errorf("%w: truncated AI token logprob", ErrInvalidFrame)
		}
		logprob = int16(binary.BigEndian.Uint16(wire[off : off+2]))
		off += 2
	}

	deltaLenU64, n, err := DecodeUleb128(wire[off:])
	if err != nil {
		return zero, 0, err
	}
	off += n
	if deltaLenU64 > MaxAiPayloadBytes {
		return zero, 0, fmt.Errorf("%w: AI token delta %d exceeds %d", ErrPayloadTooLarge, deltaLenU64, MaxAiPayloadBytes)
	}
	deltaLen := int(deltaLenU64)
	if len(wire)-off < deltaLen {
		return zero, 0, fmt.Errorf("%w: truncated AI token delta", ErrInvalidFrame)
	}
	deltaSlice := wire[off : off+deltaLen]
	if !utf8.Valid(deltaSlice) {
		return zero, 0, fmt.Errorf("%w: invalid UTF-8 in AI token delta", ErrInvalidFrame)
	}
	off += deltaLen

	return AiTokenFrame{
		StreamID:   uint32(streamU64),
		Seq:        uint32(seqU64),
		TokenID:    uint32(tokU64),
		LogprobQ16: logprob,
		Finish:     finish,
		DeltaUTF8:  deltaSlice,
	}, off, nil
}

// QuantizePrivacyLength computes the exact Padmé-Geodesic bucket size matching
// Rust `PrivacyShaper::quantize_length(raw_len, cfg)`.
// Guaranteed monotonic non-decreasing and `>= rawLen`.
func QuantizePrivacyLength(rawLen int, kMinShift, sigBits uint32) int {
	const maxShift = bits.UintSize - 2
	kMin := kMinShift
	if kMin > maxShift {
		kMin = maxShift
	}
	effLen := rawLen
	if effLen < 1 {
		effLen = 1
	}
	floorLog2 := uint32(bits.Len(uint(effLen)) - 1)
	var shifted uint32
	if floorLog2 > sigBits {
		shifted = floorLog2 - sigBits
	}
	k := kMin
	if shifted > k {
		k = shifted
	}
	if k > maxShift {
		k = maxShift
	}
	step := 1 << k
	if rawLen <= 0 {
		return step
	}
	return ((rawLen-1)/step + 1) * step
}

// AppendPadPrivacyFrame appends a Padmé-Geodesic privacy frame
// `[u16 LE orig_len][payload][0x00 padding]` of exact length
// `QuantizePrivacyLength(len(payload)+2, kMinShift, sigBits)` into dst.
// Performs zero heap allocations when cap(dst)-len(dst) >= targetLen.
func AppendPadPrivacyFrame(dst, payload []byte, kMinShift, sigBits uint32) ([]byte, error) {
	if len(payload) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: privacy payload %d exceeds 65535", ErrPayloadTooLarge, len(payload))
	}
	targetLen := QuantizePrivacyLength(len(payload)+2, kMinShift, sigBits)
	start := len(dst)
	if cap(dst)-start >= targetLen {
		dst = dst[:start+targetLen]
	} else {
		grown := make([]byte, start+targetLen)
		copy(grown, dst)
		dst = grown
	}
	frame := dst[start:]
	binary.LittleEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)
	clear(frame[2+len(payload):])
	return dst, nil
}

// PadPrivacyFrame pads payload into a freshly allocated Padmé-Geodesic privacy frame.
func PadPrivacyFrame(payload []byte, kMinShift, sigBits uint32) ([]byte, error) {
	if len(payload) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: privacy payload %d exceeds 65535", ErrPayloadTooLarge, len(payload))
	}
	targetLen := QuantizePrivacyLength(len(payload)+2, kMinShift, sigBits)
	return AppendPadPrivacyFrame(make([]byte, 0, targetLen), payload, kMinShift, sigBits)
}

// UnpadPrivacyFrame performs fail-closed, zero-allocation unpadding of a Padmé-Geodesic
// privacy frame. Rejects truncated headers, out-of-bounds lengths, and any non-zero
// padding tamper byte. The returned slice aliases padded[2:2+origLen].
func UnpadPrivacyFrame(padded []byte) ([]byte, error) {
	if len(padded) < 2 {
		return nil, fmt.Errorf("%w: truncated privacy frame header", ErrInvalidFrame)
	}
	origLen := int(binary.LittleEndian.Uint16(padded[0:2]))
	end := 2 + origLen
	if end > len(padded) {
		return nil, fmt.Errorf("%w: privacy frame orig_len %d exceeds frame len %d", ErrInvalidFrame, origLen, len(padded))
	}
	for _, b := range padded[end:] {
		if b != 0 {
			return nil, fmt.Errorf("%w: non-zero privacy padding tamper byte 0x%02x", ErrInvalidFrame, b)
		}
	}
	return padded[2:end], nil
}

// CancelEpochFrame mirrors `crates/wsp-transport/src/ide_frontier.rs::CancelEpochFrame`.
// Fixed 12-byte big-endian Lane-0 preemptive cancellation control frame:
// `[0x57, 0x45][stream_id: u32 BE][new_gen_epoch: u32 BE][flags: u16 BE]`.
type CancelEpochFrame struct {
	StreamID    uint32
	NewGenEpoch uint32
	Flags       uint16
}

// EncodeCancelEpoch encodes frame into its exact 12-byte big-endian wire array (0 heap allocs).
func EncodeCancelEpoch(frame CancelEpochFrame) [CancelEpochWireLen]byte {
	var out [CancelEpochWireLen]byte
	out[0] = CancelEpochMagic[0]
	out[1] = CancelEpochMagic[1]
	binary.BigEndian.PutUint32(out[2:6], frame.StreamID)
	binary.BigEndian.PutUint32(out[6:10], frame.NewGenEpoch)
	binary.BigEndian.PutUint16(out[10:12], frame.Flags)
	return out
}

// DecodeCancelEpoch fail-closed decodes an exact 12-byte CancelEpochFrame (0 heap allocs).
func DecodeCancelEpoch(wire []byte) (CancelEpochFrame, error) {
	var zero CancelEpochFrame
	if len(wire) != CancelEpochWireLen {
		return zero, fmt.Errorf("%w: CancelEpochFrame requires exactly %d bytes, got %d", ErrInvalidFrame, CancelEpochWireLen, len(wire))
	}
	if wire[0] != CancelEpochMagic[0] || wire[1] != CancelEpochMagic[1] {
		return zero, fmt.Errorf("%w: bad CancelEpochFrame magic %02x%02x", ErrInvalidFrame, wire[0], wire[1])
	}
	return CancelEpochFrame{
		StreamID:    binary.BigEndian.Uint32(wire[2:6]),
		NewGenEpoch: binary.BigEndian.Uint32(wire[6:10]),
		Flags:       binary.BigEndian.Uint16(wire[10:12]),
	}, nil
}
