package wsp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestVarintAndZigZag(t *testing.T) {
	cases := []uint64{0, 1, 127, 128, 16383, 16384, 0xFFFFFFFF, (1 << 63) - 1, math.MaxUint64}
	for _, v := range cases {
		enc := EncodeUleb128(v)
		if len(enc) != Uleb128Len(v) || len(enc) > 10 {
			t.Fatalf("unexpected uleb128 length for %d: %d", v, len(enc))
		}
		got, n, err := DecodeUleb128(enc)
		if err != nil || got != v || n != len(enc) {
			t.Fatalf("uleb128 roundtrip failed for %d: got=%d n=%d err=%v", v, got, n, err)
		}
	}

	// Reject overlong, overflow, truncated, >10B
	bad := [][]byte{
		{},
		{0x80},
		{0x80, 0x00},
		{0x81, 0x80, 0x00},
		{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02},
		{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01},
	}
	for _, b := range bad {
		if _, _, err := DecodeUleb128(b); !errors.Is(err, ErrInvalidFrame) {
			t.Fatalf("expected ErrInvalidFrame for %x, got %v", b, err)
		}
	}

	zcases := []int64{0, -1, 1, -2, 2, -123456789, 123456789, math.MinInt64, math.MaxInt64}
	for _, n := range zcases {
		if got := ZigZagDecode(ZigZagEncode(n)); got != n {
			t.Fatalf("zigzag roundtrip failed for %d: got %d", n, got)
		}
	}
}

func TestFrameV1RoundTripAndPolicy(t *testing.T) {
	hb, err := EncodeFrameV1(FrameV1{
		MsgType:    MsgHeartbeat,
		StreamOpID: 1,
		EpochSeq:   0,
		Payload:    []byte{1, 2, 3},
	})
	if err != nil {
		t.Fatalf("encode heartbeat: %v", err)
	}
	if len(hb) != 11 {
		t.Fatalf("expected 11-byte minimal frame, got %d", len(hb))
	}
	dec, err := DecodeFrameV1(hb)
	if err != nil {
		t.Fatalf("decode heartbeat: %v", err)
	}
	if dec.Version != WireVersionV1 || dec.MsgType != MsgHeartbeat || !bytes.Equal(dec.Payload, []byte{1, 2, 3}) {
		t.Fatalf("unexpected decoded frame: %+v", dec)
	}

	// All 19 MsgTypes with optional GREASE extension
	for mt := MsgAuth; mt <= MsgSnapshotChunk; mt++ {
		wire, err := EncodeFrameV1(FrameV1{
			MsgType:    mt,
			StreamOpID: 500 + uint64(mt),
			EpochSeq:   uint64(mt),
			Extensions: []ExtensionTLV{{ID: 0x0A0A, Value: []byte{byte(mt)}}},
			Payload:    []byte{0xAA, byte(mt)},
		})
		if err != nil {
			t.Fatalf("encode msg_type 0x%02x: %v", uint8(mt), err)
		}
		got, err := DecodeFrameV1(wire)
		if err != nil {
			t.Fatalf("decode msg_type 0x%02x: %v", uint8(mt), err)
		}
		if got.MsgType != mt || got.StreamOpID != 500+uint64(mt) || !bytes.Equal(got.Payload, []byte{0xAA, byte(mt)}) {
			t.Fatalf("mismatch for msg_type 0x%02x: %+v", uint8(mt), got)
		}
	}

	// Compressed Auth rejected
	if _, err := EncodeFrameV1(FrameV1{MsgType: MsgAuth, Flags: FlagCompressed, Payload: []byte("{}")}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame for compressed Auth, got %v", err)
	}
}

func TestQuoteDeltaCompressionAndParity(t *testing.T) {
	prev := QuoteRecord{
		Symbol:    "SYM000",
		BidCents:  9998,
		AskCents:  10002,
		LastCents: 10000,
		Volume:    1000,
		TsMs:      1700000000000,
		Seq:       0,
		Note:      QuoteFixedNote,
	}
	curr := QuoteRecord{
		Symbol:    "SYM000",
		BidCents:  10001,
		AskCents:  10005,
		LastCents: 10003,
		Volume:    1050,
		TsMs:      1700000000050,
		Seq:       1,
		Note:      QuoteFixedNote,
	}

	delta := EncodeQuoteDelta(curr, prev)
	// Exact wire bytes from vectors/wire_vectors.json (v1_quote_patch_delta_binary tail: 01003f060606646402)
	const expectedHex = "01003f060606646402"
	if gotHex := hex.EncodeToString(delta); gotHex != expectedHex {
		t.Fatalf("quote delta wire mismatch: got %s, want %s", gotHex, expectedHex)
	}
	decoded, err := DecodeQuoteDelta(delta, prev)
	if err != nil {
		t.Fatalf("decode quote delta: %v", err)
	}
	if decoded != curr {
		t.Fatalf("quote delta roundtrip mismatch: got %+v, want %+v", decoded, curr)
	}

	// Full quote round-trip
	full := EncodeQuoteFull(curr)
	decFull, err := DecodeQuoteFull(full)
	if err != nil || decFull != curr {
		t.Fatalf("quote full roundtrip failed: got %+v err=%v", decFull, err)
	}
}

func TestHKDFAndFrameMAC(t *testing.T) {
	ikm := []byte("wsp1-test-ikm-material-0123456789")
	sid := []byte("00112233445566778899aabbccddeeff")
	key := DeriveFrameMacKey(ikm, sid, 7)
	key2 := DeriveFrameMacKey(ikm, sid, 8)
	if key == key2 {
		t.Fatal("HKDF keys for different auth epochs must differ")
	}

	c2s := &FrameMacContext{Key: key, SessionID: sid, AuthEpoch: 7, Direction: MacDirClientToServer}
	s2c := &FrameMacContext{Key: key, SessionID: sid, AuthEpoch: 7, Direction: MacDirServerToClient}

	wire, err := EncodeFrameV1WithMAC(FrameV1{
		MsgType:    MsgHeartbeat,
		StreamOpID: 1,
		EpochSeq:   0,
		Payload:    []byte("ping"),
	}, DefaultLimits(), c2s)
	if err != nil {
		t.Fatalf("encode with MAC: %v", err)
	}
	if _, err := DecodeFrameV1WithMAC(wire, DefaultLimits(), c2s); err != nil {
		t.Fatalf("verify valid MAC failed: %v", err)
	}

	// Cross-direction reflection rejected
	if _, err := DecodeFrameV1WithMAC(wire, DefaultLimits(), s2c); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for reflected MAC, got %v", err)
	}

	// Bit flip rejected
	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := DecodeFrameV1WithMAC(tampered, DefaultLimits(), c2s); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bit-flipped MAC, got %v", err)
	}
}

func TestCrossCheckRustWireVectors(t *testing.T) {
	vecPath := filepath.Join("..", "..", "vectors", "wire_vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Skipf("vectors/wire_vectors.json not found: %v", err)
	}

	type macParams struct {
		AuthEpoch uint64 `json:"auth_epoch"`
		Direction uint8  `json:"direction"`
		KeyHex    string `json:"key_hex"`
		SessionID string `json:"session_id"`
	}
	type posVec struct {
		Name            string     `json:"name"`
		EncodedHex      string     `json:"encoded_hex"`
		MsgType         uint8      `json:"msg_type"`
		Flags           uint8      `json:"flags"`
		MacParams       *macParams `json:"mac_params"`
		CompressionMode string     `json:"compression_mode"`
	}
	type negVec struct {
		Name            string     `json:"name"`
		EncodedHex      string     `json:"encoded_hex"`
		ExpectedError   string     `json:"expected_error"`
		MacParams       *macParams `json:"mac_params"`
		CompressionMode string     `json:"compression_mode"`
	}
	type rootDoc struct {
		V1Vectors struct {
			Positive []posVec `json:"positive_vectors"`
			Negative []negVec `json:"negative_vectors"`
		} `json:"v1_vectors"`
	}

	var doc rootDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse wire_vectors.json: %v", err)
	}

	toMac := func(mp *macParams) *FrameMacContext {
		if mp == nil {
			return nil
		}
		kb, err := hex.DecodeString(mp.KeyHex)
		if err != nil || len(kb) != FrameMacKeyLen {
			t.Fatalf("bad key_hex in vector")
		}
		var k [FrameMacKeyLen]byte
		copy(k[:], kb)
		return &FrameMacContext{
			Key:       k,
			SessionID: []byte(mp.SessionID),
			AuthEpoch: mp.AuthEpoch,
			Direction: MacDirection(mp.Direction),
		}
	}

	checkedPos := 0
	for _, v := range doc.V1Vectors.Positive {
		if v.EncodedHex == "" {
			continue
		}
		wire, err := hex.DecodeString(v.EncodedHex)
		if err != nil {
			t.Fatalf("hex decode %s: %v", v.Name, err)
		}
		macCtx := toMac(v.MacParams)
		frame, err := DecodeFrameV1WithMAC(wire, DefaultLimits(), macCtx)
		if err != nil {
			t.Fatalf("positive vector %s failed decode: %v", v.Name, err)
		}
		if uint8(frame.MsgType) != v.MsgType || frame.Flags != v.Flags {
			t.Fatalf("positive vector %s header mismatch", v.Name)
		}
		reenc, err := EncodeFrameV1WithMAC(frame, DefaultLimits(), macCtx)
		if err != nil {
			t.Fatalf("positive vector %s failed re-encode: %v", v.Name, err)
		}
		if !bytes.Equal(reenc, wire) {
			t.Fatalf("positive vector %s bit-for-bit re-encode mismatch:\ngot:  %x\nwant: %x", v.Name, reenc, wire)
		}
		if v.CompressionMode == "deflate-frame" && (frame.Flags&FlagCompressed) != 0 {
			if _, err := DeflateDecompress(frame.Payload, DefaultLimits().MaxDecodedBytes); err != nil {
				t.Fatalf("positive vector %s deflate decompress failed: %v", v.Name, err)
			}
		}
		checkedPos++
	}

	checkedNeg := 0
	for _, v := range doc.V1Vectors.Negative {
		wire, err := hex.DecodeString(v.EncodedHex)
		if err != nil {
			t.Fatalf("hex decode %s: %v", v.Name, err)
		}
		macCtx := toMac(v.MacParams)
		frame, err := DecodeFrameV1WithMAC(wire, DefaultLimits(), macCtx)
		if err == nil && (frame.Flags&FlagCompressed) != 0 {
			_, err = DeflateDecompress(frame.Payload, DefaultLimits().MaxDecodedBytes)
		}
		if err == nil {
			t.Fatalf("negative vector %s unexpectedly succeeded (expected %s)", v.Name, v.ExpectedError)
		}
		checkedNeg++
	}

	if checkedPos < 5 || checkedNeg < 6 {
		t.Fatalf("expected >=5 positive and >=6 negative v1 vectors, got %d / %d", checkedPos, checkedNeg)
	}
	t.Logf("Verified Rust wire_vectors.json bit-for-bit: %d positive, %d negative v1 vectors", checkedPos, checkedNeg)
}

func TestAbiV13Constants(t *testing.T) {
	if WspAbiVersion != 0x00010003 {
		t.Fatalf("expected WspAbiVersion 0x00010003, got 0x%08x", WspAbiVersion)
	}
	if WspCapHyperFrontier != (1 << 5) {
		t.Fatalf("expected WspCapHyperFrontier = 1<<5, got 0x%x", WspCapHyperFrontier)
	}
	if WspAbiCapabilities != 0x3F {
		t.Fatalf("expected WspAbiCapabilities = 0x3F, got 0x%x", WspAbiCapabilities)
	}
}

func TestAiTokenFrameParityAndFailClosed(t *testing.T) {
	// Canonical 9-byte vector matching Rust `ai_stream.rs` test `ai_token_frame_compact_roundtrip_and_9_byte_typical_size`
	compact := AiTokenFrame{
		StreamID:   1,
		Seq:        42,
		TokenID:    99,
		LogprobQ16: 0,
		Finish:     FinishNone,
		DeltaUTF8:  []byte(" the"),
	}
	wire, err := EncodeAiTokenFrame(compact)
	if err != nil {
		t.Fatalf("EncodeAiTokenFrame compact: %v", err)
	}
	expectedCompact := []byte{0xA0, 0x01, 42, 99, 4, ' ', 't', 'h', 'e'}
	if !bytes.Equal(wire, expectedCompact) {
		t.Fatalf("compact AiTokenFrame wire mismatch: got %x, want %x", wire, expectedCompact)
	}
	dec, consumed, err := DecodeAiTokenFrame(wire)
	if err != nil || consumed != 9 {
		t.Fatalf("DecodeAiTokenFrame compact: consumed=%d err=%v", consumed, err)
	}
	if dec.StreamID != compact.StreamID || dec.Seq != compact.Seq || dec.TokenID != compact.TokenID ||
		dec.LogprobQ16 != 0 || dec.Finish != FinishNone || !bytes.Equal(dec.DeltaUTF8, compact.DeltaUTF8) {
		t.Fatalf("compact AiTokenFrame mismatch: got %+v", dec)
	}

	// Non-zero logprob_q16 + FinishToolCall + UTF-8 emoji + trailing bytes untouched
	withLP := AiTokenFrame{
		StreamID:   12_345,
		Seq:        987_654,
		TokenID:    128_000,
		LogprobQ16: -4321,
		Finish:     FinishToolCall,
		DeltaUTF8:  []byte("hello \"world\"\n\t\\🚀"),
	}
	wire2, err := EncodeAiTokenFrame(withLP)
	if err != nil {
		t.Fatalf("EncodeAiTokenFrame withLP: %v", err)
	}
	// Byte 0 must be 0xA0 | (1<<3) | 3 = 0xAB
	if wire2[0] != 0xAB {
		t.Fatalf("expected tag 0xAB, got 0x%02x", wire2[0])
	}
	withTrailing := append(append([]byte(nil), wire2...), 0xDE, 0xAD, 0xBE, 0xEF)
	dec2, c2, err := DecodeAiTokenFrame(withTrailing)
	if err != nil || c2 != len(wire2) {
		t.Fatalf("DecodeAiTokenFrame withLP: consumed=%d want=%d err=%v", c2, len(wire2), err)
	}
	if dec2.StreamID != withLP.StreamID || dec2.Seq != withLP.Seq || dec2.TokenID != withLP.TokenID ||
		dec2.LogprobQ16 != withLP.LogprobQ16 || dec2.Finish != withLP.Finish || !bytes.Equal(dec2.DeltaUTF8, withLP.DeltaUTF8) {
		t.Fatalf("withLP AiTokenFrame mismatch: got %+v, want %+v", dec2, withLP)
	}

	// Fail-closed checks: bad tag, bad finish (6, 7), overlong varint, u32 overflow, invalid UTF-8, oversized payload
	badCases := [][]byte{
		{},
		{0xB0, 0x01, 0x01, 0x01, 0x00},                         // wrong magic nibble
		{0xA6, 0x01, 0x01, 0x01, 0x00},                         // invalid FinishReason=6
		{0xAF, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00},             // invalid FinishReason=7
		{0xA0, 0x80, 0x00, 0x01, 0x01, 0x00},                   // overlong varint
		{0xA0, 0x80, 0x80, 0x80, 0x80, 0x10, 0x00, 0x00, 0x00}, // u32 overflow (2^32)
		{0xA0, 0x01, 0x01, 0x01, 0x02, 0xFF, 0xFE},             // invalid UTF-8
		{0xA0, 0x01, 0x01, 0x01, 0x81, 0x80, 0x04},             // delta_len = 65537 > MaxAiPayloadBytes
	}
	for i, tc := range badCases {
		if _, _, err := DecodeAiTokenFrame(tc); err == nil {
			t.Fatalf("bad AiTokenFrame case %d (%x) unexpectedly decoded", i, tc)
		}
	}
}

func TestPrivacyShaperPadmeParityAndTamperRejection(t *testing.T) {
	// Exact power-of-2 Padme buckets (kMinShift=4, sigBits=0): 16, 32, 64, 128, 256...
	exactCases := [][2]int{
		{0, 16}, {1, 16}, {16, 16}, {17, 32}, {20, 32}, {32, 32}, {33, 64}, {64, 64}, {65, 128}, {129, 256},
	}
	for _, tc := range exactCases {
		if got := QuantizePrivacyLength(tc[0], 4, 0); got != tc[1] {
			t.Fatalf("QuantizePrivacyLength(%d, 4, 0) = %d, want %d", tc[0], got, tc[1])
		}
	}

	// Global monotonicity & B(L) >= L across sigBits=0..3
	for sig := uint32(0); sig <= 3; sig++ {
		prev := 0
		for l := 0; l <= 2048; l++ {
			q := QuantizePrivacyLength(l, 4, sig)
			if q < l || q < prev {
				t.Fatalf("Padme monotonicity/bound failed for l=%d sig=%d: prev=%d got=%d", l, sig, prev, q)
			}
			prev = q
		}
	}

	// Pad + unpad round-trip and fail-closed non-zero tamper rejection
	payload := []byte("hyper-frontier-token")
	padded, err := PadPrivacyFrame(payload, 4, 0)
	if err != nil {
		t.Fatalf("PadPrivacyFrame: %v", err)
	}
	if len(padded) != 32 {
		t.Fatalf("expected 32-byte Padme bucket for 20B payload (+2B header = 22B -> 32B), got %d", len(padded))
	}
	unpadded, err := UnpadPrivacyFrame(padded)
	if err != nil || !bytes.Equal(unpadded, payload) {
		t.Fatalf("UnpadPrivacyFrame mismatch: got=%q err=%v", unpadded, err)
	}

	// Non-zero tamper byte in padding must fail closed!
	tampered := append([]byte(nil), padded...)
	tampered[len(tampered)-1] = 0x42
	if _, err := UnpadPrivacyFrame(tampered); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on non-zero padding tamper, got %v", err)
	}

	// Truncated header & out-of-bounds orig_len must fail closed
	if _, err := UnpadPrivacyFrame([]byte{0x00}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on 1-byte truncated privacy frame, got %v", err)
	}
	if _, err := UnpadPrivacyFrame([]byte{0x10, 0x00, 0x01, 0x02}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on out-of-bounds orig_len, got %v", err)
	}
}

func TestCancelEpochFrameParityAndFailClosed(t *testing.T) {
	f := CancelEpochFrame{
		StreamID:    0x01020304,
		NewGenEpoch: 0x05060708,
		Flags:       CancelEpochFlagPreemptLane0,
	}
	wire := EncodeCancelEpoch(f)
	expected := [CancelEpochWireLen]byte{
		0x57, 0x45,
		0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x07, 0x08,
		0x00, 0x01,
	}
	if wire != expected {
		t.Fatalf("CancelEpochFrame wire mismatch: got %x, want %x", wire, expected)
	}
	dec, err := DecodeCancelEpoch(wire[:])
	if err != nil || dec != f {
		t.Fatalf("DecodeCancelEpoch mismatch: got %+v err=%v", dec, err)
	}

	// Fail-closed: wrong length, bad magic
	if _, err := DecodeCancelEpoch(wire[:11]); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on 11-byte CancelEpochFrame, got %v", err)
	}
	badMagic := wire
	badMagic[0] = 0x00
	if _, err := DecodeCancelEpoch(badMagic[:]); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on bad CancelEpochFrame magic, got %v", err)
	}
}

func BenchmarkEncodeAiTokenFrame(b *testing.B) {
	frame := AiTokenFrame{
		StreamID:   1,
		Seq:        42,
		TokenID:    99,
		LogprobQ16: 0,
		Finish:     FinishNone,
		DeltaUTF8:  []byte(" the"),
	}
	buf := make([]byte, 0, 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frame.Seq = uint32(i)
		var err error
		buf, err = AppendAiTokenFrame(buf[:0], frame)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeAiTokenFrame(b *testing.B) {
	wire, err := EncodeAiTokenFrame(AiTokenFrame{
		StreamID:   1,
		Seq:        42,
		TokenID:    99,
		LogprobQ16: 0,
		Finish:     FinishNone,
		DeltaUTF8:  []byte(" the"),
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := DecodeAiTokenFrame(wire); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPadPrivacyFrame(b *testing.B) {
	payload := []byte("hyper-frontier-token")
	buf := make([]byte, 0, 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var err error
		buf, err = AppendPadPrivacyFrame(buf[:0], payload, 4, 0)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnpadPrivacyFrame(b *testing.B) {
	padded, err := PadPrivacyFrame([]byte("hyper-frontier-token"), 4, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := UnpadPrivacyFrame(padded); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeCancelEpoch(b *testing.B) {
	f := CancelEpochFrame{StreamID: 7, NewGenEpoch: 1, Flags: CancelEpochFlagPreemptLane0}
	var sink byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f.NewGenEpoch = uint32(i)
		w := EncodeCancelEpoch(f)
		sink ^= w[11]
	}
	_ = sink
}
