#!/usr/bin/env python3
"""Live verification suite for the Hyper-Frontier Universal C-ABI v1.3 (32 exports).

Exercises all 8 new C-ABI v1.3 exports live against `wsp.dll` / `libwsp.so` / `libwsp.dylib`:
  25. `wsp_supercodec_encode`
  26. `wsp_supercodec_decode`
  27. `wsp_privacy_quantize_len`
  28. `wsp_privacy_pad_frame`
  29. `wsp_privacy_unpad_frame`
  30. `wsp_ai_encode_token`
  31. `wsp_ai_decode_token`
  32. `wsp_pq_ratchet_self_test`

Usage:
    cargo build --release --lib
    python sdk/python/test_hyper_frontier_abi.py
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from wsp_sdk import (  # noqa: E402
    WSP_ABI_VERSION,
    WSP_CAP_BATCH_DELTA,
    WSP_CAP_CODEC,
    WSP_CAP_HYPER_FRONTIER,
    WSP_CAP_PQ_TOKENS,
    WSP_CAP_QUIC_CLIENT,
    WSP_CAP_WSP_TP,
    WSP_ERR_CAP_TOO_SMALL,
    WSP_ERR_INVALID_INPUT,
    AiFinishReason,
    AiLane,
    SuperCodecMode,
    WspError,
    WspNative,
)


def _run_test(name: str, fn) -> bool:
    try:
        fn()
        print(f"  [PASS] {name}")
        return True
    except Exception as exc:
        print(f"  [FAIL] {name}: {exc}")
        return False


def _deterministic_random_bytes(n: int, seed: bytes = b"wsp-v1.3-incompressible") -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        h = hashlib.sha256(seed + struct.pack("<I", counter)).digest()
        out.extend(h)
        counter += 1
    return bytes(out[:n])


def _splitmix64_stream(seed: int):
    state = seed & 0xFFFF_FFFF_FFFF_FFFF
    while True:
        state = (state + 0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF_FFFF
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & 0xFFFF_FFFF_FFFF_FFFF
        z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & 0xFFFF_FFFF_FFFF_FFFF
        yield (z ^ (z >> 31)) & 0xFFFF_FFFF_FFFF_FFFF


def main() -> int:
    parser = argparse.ArgumentParser(description="WSP C-ABI v1.3 Hyper-Frontier verification suite")
    parser.add_argument(
        "--lib-path",
        default=None,
        help="Optional explicit path to wsp.dll / libwsp.so / libwsp.dylib",
    )
    args = parser.parse_args()

    print("=== WSP Universal C-ABI v1.3 (32 Exports) Hyper-Frontier Verification ===")
    native = WspNative(lib_path=args.lib_path)
    print(f"  Loaded library: {native.lib_path}")

    passed = 0
    failed = 0

    def check(name: str, fn) -> None:
        nonlocal passed, failed
        if _run_test(name, fn):
            passed += 1
        else:
            failed += 1

    # 1. ABI v1.3 version & 0x3F capability bitmask
    def test_abi_v13_version_and_caps() -> None:
        ver = native.abi_version()
        caps = native.abi_capabilities()
        expected_caps = (
            WSP_CAP_CODEC
            | WSP_CAP_PQ_TOKENS
            | WSP_CAP_QUIC_CLIENT
            | WSP_CAP_BATCH_DELTA
            | WSP_CAP_WSP_TP
            | WSP_CAP_HYPER_FRONTIER
        )
        assert WSP_ABI_VERSION == 0x00010003, f"constant mismatch: 0x{WSP_ABI_VERSION:08x}"
        assert expected_caps == 0x3F, f"expected_caps mismatch: 0x{expected_caps:x}"
        assert ver == 0x00010003, f"expected ABI 0x00010003, got 0x{ver:08x}"
        assert caps == 0x3F, f"expected capabilities 0x3F, got 0x{caps:x}"
        assert (caps & WSP_CAP_HYPER_FRONTIER) != 0
        assert native.supports_hyper_frontier() is True
        print(f"    abi_version=0x{ver:08x}, abi_capabilities=0x{caps:02x}")

    check("ABI version == 0x00010003 & capabilities == 0x3F", test_abi_v13_version_and_caps)

    # 2. LzRansSuperCodec across all 4 MDL modes + empty + NULL out_mode + 2 GiB bomb rejection
    def test_supercodec_all_4_modes_and_bomb_guard() -> None:
        # Empty roundtrip
        wire_empty, mode_empty = native.supercodec_encode(b"")
        assert mode_empty == SuperCodecMode.RAW_BYPASS
        assert native.supercodec_decode(wire_empty, max_out_len=0) == b""

        # Mode 0: RawBypass on incompressible SHA-256 stream (strictly 1-byte mode tag overhead)
        incomp = _deterministic_random_bytes(4096)
        wire0, mode0 = native.supercodec_encode(incomp)
        assert mode0 == SuperCodecMode.RAW_BYPASS, f"expected mode 0, got {mode0}"
        assert len(wire0) == len(incomp) + 1, f"expected 0B payload expansion, got {len(wire0)}"
        assert native.supercodec_decode(wire0, max_out_len=len(incomp)) == incomp

        # Mode 1: Order0Rans on skewed quantized AI logprobs (86% 0, 9% 1, 3% 2, 2% 3)
        rng = _splitmix64_stream(0xA110_69B5)
        logprobs = bytearray(16_384)
        for i in range(16_384):
            r = next(rng) % 1000
            logprobs[i] = 0 if r < 860 else (1 if r < 950 else (2 if r < 980 else 3))
        logprobs_b = bytes(logprobs)
        wire1, mode1 = native.supercodec_encode(logprobs_b)
        assert mode1 == SuperCodecMode.ORDER0_RANS, f"expected mode 1 (Order0Rans), got {mode1}"
        assert len(wire1) < 2_000, f"expected fractional-bit rANS (<2000B), got {len(wire1)}B"
        assert native.supercodec_decode(wire1, max_out_len=len(logprobs_b)) == logprobs_b

        # Mode 2: DeltaZigZagRans on smooth market-tick byte & LE i16 walks
        rng2 = _splitmix64_stream(0xD317_A900)
        cur = 128
        smooth_bytes = bytearray(8_192)
        for i in range(8_192):
            step = int(next(rng2) % 5) - 2
            cur = (cur + step) & 0xFF
            smooth_bytes[i] = cur
        smooth_b = bytes(smooth_bytes)
        wire2, mode2 = native.supercodec_encode(smooth_b)
        assert mode2 == SuperCodecMode.DELTA_ZIGZAG_RANS, f"expected mode 2, got {mode2}"
        assert len(wire2) < len(smooth_b) // 3, f"expected >3x compression, got {len(wire2)}/{len(smooth_b)}"
        assert native.supercodec_decode(wire2, max_out_len=len(smooth_b)) == smooth_b

        px = 14_250
        smooth_i16 = bytearray()
        for _ in range(4_096):
            px += int(next(rng2) % 5) - 2
            smooth_i16.extend(struct.pack("<h", px))
        smooth_i16_b = bytes(smooth_i16)
        wire2b, mode2b = native.supercodec_encode(smooth_i16_b)
        assert mode2b == SuperCodecMode.DELTA_ZIGZAG_RANS, f"expected mode 2 (i16), got {mode2b}"
        assert len(wire2b) < len(smooth_i16_b) // 4
        assert native.supercodec_decode(wire2b, max_out_len=len(smooth_i16_b)) == smooth_i16_b

        # Mode 3: Lz77MultiRans on structured repetitive JSON (>10x compression)
        entries = []
        syms = ("NVDA", "AAPL", "MSFT", "GOOG")
        for i in range(160):
            entries.append(
                f'{{"seq":{10000 + i},"symbol":"{syms[i % 4]}","bid":{140 + (i % 9)}.{(i * 7) % 100:02d},'
                f'"ask":{140 + (i % 9)}.{(i * 7 + 3) % 100:02d},"venue":"WSP-X","status":"OPEN"}}'
            )
        json_b = ("[" + ",".join(entries) + "]").encode("utf-8")
        wire3, mode3 = native.supercodec_encode(json_b)
        assert mode3 == SuperCodecMode.LZ77_MULTI_RANS, f"expected mode 3 (Lz77MultiRans), got {mode3}"
        ratio3 = len(json_b) / len(wire3)
        assert ratio3 > 10.0, f"expected >10x JSON compression, got {ratio3:.2f}x"
        assert native.supercodec_decode(wire3, max_out_len=len(json_b)) == json_b

        # Raw C-ABI check: out_mode == NULL is explicitly supported
        sample = b"hello-null-out-mode"
        in_arr = (ctypes.c_uint8 * len(sample)).from_buffer_copy(sample)
        out_arr = (ctypes.c_uint8 * 64)()
        rc_null_mode = int(
            native._fn_supercodec_encode(in_arr, len(sample), out_arr, 64, None)
        )
        assert rc_null_mode == len(sample) + 1

        # 2 GiB decompression bomb header in Mode 3 MUST fail closed immediately!
        bomb = bytes([SuperCodecMode.LZ77_MULTI_RANS]) + struct.pack("<I", 2_000_000_000) + (b"\x00" * 20)
        try:
            native.supercodec_decode(bomb, max_out_len=65_536)
            raise AssertionError("expected 2 GiB bomb to fail closed")
        except WspError as err:
            assert err.code == WSP_ERR_CAP_TOO_SMALL, f"expected -2 on 2 GiB bomb, got {err.code}"

        # Corrupt mode tag MUST fail closed with WSP_ERR_INVALID_INPUT (-3)
        try:
            native.supercodec_decode(b"\xFF\x01\x02\x03", max_out_len=64)
            raise AssertionError("expected corrupt mode tag to fail closed")
        except WspError as err:
            assert err.code == WSP_ERR_INVALID_INPUT, f"expected -3 on corrupt tag, got {err.code}"

        print(
            f"    Modes verified: M0={len(wire0)}/{len(incomp)}B, "
            f"M1={len(wire1)}/{len(logprobs_b)}B, "
            f"M2={len(wire2)}/{len(smooth_b)}B, "
            f"M3={len(wire3)}/{len(json_b)}B ({ratio3:.1f}x), 2 GiB bomb rejected (-2)"
        )

    check("LzRansSuperCodec (Modes 0..3 + NULL out_mode + 2 GiB bomb rejection)", test_supercodec_all_4_modes_and_bomb_guard)

    # 3. PrivacyShaper Padmé-Geodesic quantize / pad / unpad + tamper rejection
    def test_privacy_shaper() -> None:
        expected_pairs = [(0, 16), (1, 16), (16, 16), (17, 32), (32, 32), (33, 64), (1024, 1024)]
        for raw_len, exp in expected_pairs:
            got = native.privacy_quantize_len(raw_len, k_min_shift=4, sig_bits=0)
            assert got == exp, f"quantize({raw_len}) = {got}, expected {exp}"

        # Monotonicity sweep across multiple (k_min_shift, sig_bits) settings
        for k_min in (3, 4, 5):
            for sig in (0, 1, 2):
                prev = 0
                for n in range(0, 513):
                    q = native.privacy_quantize_len(n, k_min_shift=k_min, sig_bits=sig)
                    assert q >= n, f"bucket {q} < {n}"
                    assert q >= prev, f"non-monotonic at {n}: {q} < {prev}"
                    prev = q

        # Pad / unpad roundtrips + non-zero padding tamper rejection
        for n in (0, 1, 7, 14, 15, 30, 31, 100, 300):
            payload = bytes((i * 13) & 0xFF for i in range(n))
            padded = native.privacy_pad_frame(payload, k_min_shift=4, sig_bits=0)
            exp_len = native.privacy_quantize_len(n + 2, k_min_shift=4, sig_bits=0)
            assert len(padded) == exp_len, f"padded len {len(padded)} != {exp_len}"
            restored = native.privacy_unpad_frame(padded)
            assert restored == payload, f"unpad mismatch for len {n}"

            if len(padded) > n + 2:
                tampered = bytearray(padded)
                tampered[-1] ^= 0x01
                try:
                    native.privacy_unpad_frame(bytes(tampered))
                    raise AssertionError(f"expected tamper rejection on padding byte (len={n})")
                except WspError as err:
                    assert err.code == WSP_ERR_INVALID_INPUT, f"expected -3 on tamper, got {err.code}"

        # Truncated frame & undersized out_cap fail closed
        try:
            native.privacy_unpad_frame(b"\x01")
            raise AssertionError("expected truncated privacy frame to fail")
        except WspError as err:
            assert err.code == WSP_ERR_INVALID_INPUT

        try:
            native.privacy_pad_frame(b"hello", k_min_shift=4, sig_bits=0, out_cap=4)
            raise AssertionError("expected undersized out_cap to fail")
        except WspError as err:
            assert err.code == WSP_ERR_CAP_TOO_SMALL

        print("    Padme-Geodesic monotonicity, pad/unpad roundtrip, and tamper rejection verified")

    check("PrivacyShaper quantize / pad / unpad & tamper rejection", test_privacy_shaper)

    # 4. AiTokenFrame binary encode / decode (>85% smaller than SSE JSON)
    def test_ai_token_frame() -> None:
        # Typical 4-byte token encodes into exact 9 bytes
        wire = native.ai_encode_token(
            stream_id=1,
            token_seq=42,
            token_id=99,
            lane=AiLane.TOKEN_STREAM,
            flags=AiFinishReason.NONE,
            text=b" the",
        )
        assert len(wire) == 9, f"expected 9B canonical AiTokenFrame, got {len(wire)}B"
        assert wire[0] == 0xA0, f"expected magic tag 0xA0, got 0x{wire[0]:02x}"
        dec = native.ai_decode_token(wire)
        assert dec.stream_id == 1
        assert dec.token_seq == 42
        assert dec.token_id == 99
        assert dec.lane == AiLane.TOKEN_STREAM
        assert dec.flags == AiFinishReason.NONE
        assert dec.text == b" the"

        # Unicode + ToolCall finish reason
        uni = 'hello "world"\n🚀'.encode("utf-8")
        wire_u = native.ai_encode_token(12_345, 987_654, 128_000, AiLane.TOKEN_STREAM, AiFinishReason.TOOL_CALL, uni)
        dec_u = native.ai_decode_token(wire_u)
        assert dec_u.stream_id == 12_345
        assert dec_u.token_seq == 987_654
        assert dec_u.token_id == 128_000
        assert dec_u.flags == AiFinishReason.TOOL_CALL
        assert dec_u.text == uni

        # 200-token stream wire comparison vs OpenAI/Gemini SSE JSON
        sample_tokens = [
            ("The", 791),
            (" post", 1775),
            ("-quantum", 31204),
            (" transport", 6815),
            (" streams", 12194),
            (" tokens", 11460),
            (" with", 449),
            (" minimal", 12056),
            (" wire", 7406),
            (" overhead", 21803),
        ]
        total_wsp = 0
        total_sse = 0
        for seq in range(200):
            txt, tid = sample_tokens[seq % len(sample_tokens)]
            finish = AiFinishReason.STOP if seq == 199 else AiFinishReason.NONE
            w = native.ai_encode_token(1, seq, tid, AiLane.TOKEN_STREAM, finish, txt)
            d = native.ai_decode_token(w)
            assert d.text.decode("utf-8") == txt and d.token_seq == seq and d.token_id == tid
            total_wsp += len(w)

            sse_obj = {
                "id": "chatcmpl-wsp",
                "object": "chat.completion.chunk",
                "stream": 1,
                "seq": seq,
                "token_id": tid,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": txt},
                        "finish_reason": "stop" if finish == AiFinishReason.STOP else None,
                    }
                ],
            }
            sse_line = ("data: " + json.dumps(sse_obj, separators=(",", ":")) + "\n\n").encode("utf-8")
            total_sse += len(sse_line)

        reduction_pct = (1.0 - (total_wsp / total_sse)) * 100.0
        assert reduction_pct > 85.0, (
            f"expected >85% wire reduction vs SSE JSON, got {reduction_pct:.2f}% "
            f"({total_wsp}B vs {total_sse}B)"
        )

        # Fail-closed invalid inputs
        for bad_call in (
            lambda: native.ai_encode_token(1, 0, 1, 9, 0, b"ok"),      # invalid lane
            lambda: native.ai_encode_token(1, 0, 1, 1, 6, b"ok"),      # invalid FinishReason
            lambda: native.ai_encode_token(1, 0, 1, 1, 0, b"\xff\xfe"), # invalid UTF-8
            lambda: native.ai_decode_token(b"\x50\x01\x01\x01\x00"),   # invalid tag magic
        ):
            try:
                bad_call()
                raise AssertionError("expected invalid AiTokenFrame input to fail closed")
            except WspError as err:
                assert err.code == WSP_ERR_INVALID_INPUT, f"expected -3, got {err.code}"

        print(
            f"    200-token stream: WSP={total_wsp}B vs SSE JSON={total_sse}B "
            f"({reduction_pct:.1f}% wire reduction)"
        )

    check("AiTokenFrame binary encode/decode (>85% smaller than SSE JSON)", test_ai_token_frame)

    # 5. Live PqDoubleRatchet (X25519 + ML-KEM-768) 3-epoch Forward Secrecy & Self-Healing self-test
    def test_pq_ratchet_self_test() -> None:
        # Undersized buffer check on raw C-ABI
        tiny = (ctypes.c_uint8 * 8)()
        rc_tiny = int(native._fn_pq_ratchet_self_test(tiny, 8))
        assert rc_tiny == WSP_ERR_CAP_TOO_SMALL, f"expected -2 for tiny buffer, got {rc_tiny}"

        report = native.pq_ratchet_self_test()
        assert report.get("passed") is True, f"PQ ratchet self-test failed: {report}"
        kem = str(report.get("kem", ""))
        assert "X25519" in kem and "ML-KEM-768" in kem, f"unexpected kem: {kem!r}"
        assert report.get("aead") == "AES-256-GCM"
        assert report.get("epochs_completed") == 2
        assert report.get("compromised_epoch") == 1
        assert report.get("mlkem768_ct_bytes") == 1088
        assert report.get("mlkem768_ek_bytes") == 1184
        assert report.get("forward_secrecy_epoch0_unbreakable") is True
        assert report.get("forward_secrecy_epoch1_past_unbreakable") is True
        assert report.get("compromise_reality_epoch1_unhealed_exposed") is True
        assert report.get("post_compromise_epoch2_healed_unbreakable") is True
        assert report.get("post_compromise_epoch2_followup_unbreakable") is True
        assert report.get("tamper_rejected") is True
        print(
            f"    PQ Double Ratchet ({kem}): epochs={report['epochs_completed']}, "
            f"FS_e0=True, PCS_e2_healed=True, tamper_rejected=True, elapsed={report.get('elapsed_us')}us"
        )

    check("PqDoubleRatchet live X25519+ML-KEM-768 FS + 1-Step Quantum Self-Healing", test_pq_ratchet_self_test)

    print(f"\n=== Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
