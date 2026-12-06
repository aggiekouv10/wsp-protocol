#!/usr/bin/env python3
"""Comprehensive verification suite for the Python `wsp_sdk` ctypes bindings.

Run from the repository root:
    python sdk/python/test_sdk.py
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from wsp_sdk import (  # noqa: E402
    ENVELOPE_MAGIC,
    FLAG_BINARY_PAYLOAD,
    FLAG_COMPRESSED,
    FLAG_DELTA_RECORD,
    FLAG_INTERACTIVE_PRIORITY,
    FRAME_MAC_KEY_LEN,
    FRAME_MAC_TAG_LEN,
    MAC_DIR_CLIENT_TO_SERVER,
    MAC_DIR_SERVER_TO_CLIENT,
    MAC_ERR_FORGED,
    WIRE_VERSION_V1,
    WSP_ABI_VERSION,
    MsgType,
    WspCodec,
    WspError,
)


def run_test(name: str, fn) -> bool:
    try:
        fn()
        print(f"  [PASS] {name}")
        return True
    except Exception as exc:
        print(f"  [FAIL] {name}: {exc}")
        return False


def main() -> int:
    print("=== WSP/1 Python ctypes SDK Verification Suite ===")
    codec = WspCodec()
    print(f"  Loaded library: {codec.lib_path}")

    passed = 0
    failed = 0

    def check(name: str, fn) -> None:
        nonlocal passed, failed
        if run_test(name, fn):
            passed += 1
        else:
            failed += 1

    # 1. ABI version
    def test_abi_version() -> None:
        ver = codec.abi_version()
        assert ver == WSP_ABI_VERSION, f"expected 0x{WSP_ABI_VERSION:08x}, got 0x{ver:08x}"

    check("wsp_abi_version() == 0x00010003", test_abi_version)

    # 2. Frame v1 encode/decode round-trip
    def test_frame_v1() -> None:
        cases = [
            (MsgType.HEARTBEAT, 0, 1, 0, b"\x01\x02\x03"),
            (MsgType.SUBSCRIBE, FLAG_BINARY_PAYLOAD | FLAG_INTERACTIVE_PRIORITY, 42, 7, b"quotes"),
            (MsgType.PATCH, FLAG_BINARY_PAYLOAD | FLAG_DELTA_RECORD, 1_000_000, 999, b""),
            (MsgType.INVOKE, FLAG_BINARY_PAYLOAD, (1 << 50) + 123, 456_789, b'{"op":"buy","qty":10}'),
        ]
        for msg_type, flags, op_id, epoch_seq, payload in cases:
            wire = codec.encode_frame_v1(msg_type, flags, op_id, epoch_seq, payload)
            assert wire[:2] == ENVELOPE_MAGIC, f"bad magic: {wire[:2]!r}"
            assert wire[2] == WIRE_VERSION_V1, f"bad wire version: {wire[2]}"
            assert wire[3] == int(msg_type), f"bad msg_type byte: {wire[3]}"
            dec = codec.decode_frame_v1(wire)
            assert dec.msg_type == int(msg_type)
            assert dec.flags == flags
            assert dec.stream_op_id == op_id
            assert dec.epoch_seq == epoch_seq
            assert dec.payload == payload

        # Minimal 8B header + 3B payload == 11 bytes
        hb = codec.encode_frame_v1(MsgType.HEARTBEAT, 0, 1, 0, b"\x01\x02\x03")
        assert len(hb) == 11, f"expected 11B heartbeat frame, got {len(hb)}B"

        # Compressed Auth must be rejected
        try:
            codec.encode_frame_v1(MsgType.AUTH, FLAG_COMPRESSED, 1, 0, b"{}")
            raise AssertionError("expected compressed Auth frame to fail")
        except WspError:
            pass

    check("wsp_encode_frame_v1 / wsp_decode_frame_v1 round-trip & policy", test_frame_v1)

    # 3. Quote delta compression & JSON size comparison
    def test_quote_delta() -> None:
        prev = (10_000, 10_004, 10_002, 1_000, 1_700_000_000_000, 100)
        curr = (10_003, 10_007, 10_005, 1_050, 1_700_000_000_050, 101)
        delta = codec.encode_quote_delta(*prev, *curr)
        decoded = codec.decode_quote_delta(delta, *prev)
        assert decoded == curr, f"decoded {decoded} != expected {curr}"
        assert decoded.bid == 10_003 and decoded.seq == 101

        json_equivalent = json.dumps(
            {
                "kind": "quote",
                "symbol": "SYM000",
                "bid_cents": curr[0],
                "ask_cents": curr[1],
                "last_cents": curr[2],
                "volume": curr[3],
                "ts_ms": curr[4],
                "seq": curr[5],
                "note": "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        savings_pct = (1.0 - (len(delta) / len(json_equivalent))) * 100.0
        assert len(delta) < len(json_equivalent) // 4, (
            f"expected >75% savings, got delta={len(delta)}B vs json={len(json_equivalent)}B"
        )
        print(
            f"    Quote delta: {len(delta)}B vs JSON {len(json_equivalent)}B "
            f"({savings_pct:.1f}% bandwidth reduction)"
        )

        # Negative price delta + unchanged fields
        curr2 = (9_995, 10_007, 9_998, 1_050, 1_700_000_000_050, 102)
        delta2 = codec.encode_quote_delta(*curr, *curr2)
        decoded2 = codec.decode_quote_delta(delta2, *curr)
        assert decoded2 == curr2, f"negative delta mismatch: {decoded2} != {curr2}"

    check("wsp_encode_quote_delta / wsp_decode_quote_delta & JSON size comparison", test_quote_delta)

    # 4. Deflate compress / decompress
    def test_deflate() -> None:
        raw = (b'{"symbol":"SYM000","bid_cents":10000,"ask_cents":10004,"note":"WSP_FIXED_PAD"}|' * 16)
        compressed, was_compressed = codec.deflate_compress(MsgType.SNAPSHOT, raw)
        assert was_compressed, "expected repetitive Snapshot payload to compress"
        assert len(compressed) < len(raw) // 2, f"expected >50% deflate ratio, got {len(compressed)}/{len(raw)}"
        restored = codec.deflate_decompress(compressed)
        assert restored == raw, "deflate round-trip mismatch"
        print(f"    Deflate snapshot: {len(raw)}B -> {len(compressed)}B ({100.0 * (1 - len(compressed)/len(raw)):.1f}% saved)")

        # Auth must never be compressed
        auth_payload = b'{"token":"' + (b"A" * 256) + b'"}'
        auth_out, auth_comp = codec.deflate_compress(MsgType.AUTH, auth_payload)
        assert not auth_comp, "Auth payload must never be compressed"
        assert auth_out == auth_payload

    check("wsp_deflate_compress / wsp_deflate_decompress round-trip & Auth policy", test_deflate)

    # 5. HKDF-SHA256 + HMAC-SHA256 Frame MAC + bit-flip rejection (-4)
    def test_frame_mac() -> None:
        ikm = b"wsp1-master-ikm-material-32bytes"
        sid = b"00112233445566778899aabbccddeeff"
        epoch = 7
        key = codec.derive_frame_mac_key(ikm, sid, epoch)
        assert len(key) == FRAME_MAC_KEY_LEN

        # Deterministic derivation & epoch separation
        assert codec.derive_frame_mac_key(ikm, sid, epoch) == key
        assert codec.derive_frame_mac_key(ikm, sid, epoch + 1) != key

        frame = codec.encode_frame_v1(MsgType.HEARTBEAT, 0, 1, 0, b"ping-wsp1")
        tag = codec.frame_mac_tag(key, sid, epoch, MAC_DIR_CLIENT_TO_SERVER, frame)
        assert len(tag) == FRAME_MAC_TAG_LEN

        # Valid verification -> 1 / True
        rc_ok = codec.frame_mac_verify_raw(key, sid, epoch, MAC_DIR_CLIENT_TO_SERVER, frame, tag)
        assert rc_ok == 1, f"expected 1 for valid MAC, got {rc_ok}"
        assert codec.frame_mac_verify(key, sid, epoch, MAC_DIR_CLIENT_TO_SERVER, frame, tag) is True

        # Single bit-flip in payload -> exact -4
        tampered_frame = bytearray(frame)
        tampered_frame[-1] ^= 0x01
        rc_flip_payload = codec.frame_mac_verify_raw(
            key, sid, epoch, MAC_DIR_CLIENT_TO_SERVER, bytes(tampered_frame), tag
        )
        assert rc_flip_payload == MAC_ERR_FORGED, f"expected -4 on payload bit-flip, got {rc_flip_payload}"
        assert codec.frame_mac_verify(key, sid, epoch, MAC_DIR_CLIENT_TO_SERVER, bytes(tampered_frame), tag) is False

        # Single bit-flip in tag -> exact -4
        tampered_tag = bytearray(tag)
        tampered_tag[0] ^= 0x80
        rc_flip_tag = codec.frame_mac_verify_raw(
            key, sid, epoch, MAC_DIR_CLIENT_TO_SERVER, frame, bytes(tampered_tag)
        )
        assert rc_flip_tag == MAC_ERR_FORGED, f"expected -4 on tag bit-flip, got {rc_flip_tag}"

        # Cross-direction reflection -> exact -4
        rc_dir = codec.frame_mac_verify_raw(key, sid, epoch, MAC_DIR_SERVER_TO_CLIENT, frame, tag)
        assert rc_dir == MAC_ERR_FORGED, f"expected -4 on direction reflection, got {rc_dir}"

        # Wrong auth_epoch -> exact -4
        rc_epoch = codec.frame_mac_verify_raw(key, sid, epoch + 1, MAC_DIR_CLIENT_TO_SERVER, frame, tag)
        assert rc_epoch == MAC_ERR_FORGED, f"expected -4 on wrong epoch, got {rc_epoch}"

    check("HKDF-SHA256 + 16B HMAC-SHA256 frame MAC & bit-flip rejection (-4)", test_frame_mac)

    # 6. Post-Quantum FIPS 204 ML-DSA-65 + Hybrid self-check
    def test_pq_selfcheck() -> None:
        ok = codec.pq_selfcheck()
        assert ok is True, "wsp_pq_selfcheck() did not return 1"

    check("wsp_pq_selfcheck() NIST FIPS 204 ML-DSA-65 + Hybrid self-check", test_pq_selfcheck)

    # 7. Cross-check sdk/TEST_VECTORS.json if present
    test_vectors_path = REPO_ROOT / "sdk" / "TEST_VECTORS.json"
    if test_vectors_path.is_file():
        def test_sdk_vectors() -> None:
            data = json.loads(test_vectors_path.read_text(encoding="utf-8"))
            checked = 0

            # Frame v1 vectors (supports single object or list)
            frame_vecs = data.get("frame_v1") or data.get("frames") or []
            if isinstance(frame_vecs, dict):
                frame_vecs = [frame_vecs]
            for vec in frame_vecs:
                if "wire_hex" in vec or "encoded_hex" in vec:
                    wire_hex = vec.get("wire_hex") or vec.get("encoded_hex")
                    expected_wire = bytes.fromhex(wire_hex)
                    payload = (
                        bytes.fromhex(vec["payload_hex"])
                        if "payload_hex" in vec
                        else vec.get("payload_utf8", "").encode("utf-8")
                    )
                    reenc = codec.encode_frame_v1(
                        int(vec["msg_type"]),
                        int(vec.get("flags", 0)),
                        int(vec["stream_op_id"]),
                        int(vec.get("epoch_seq", 0)),
                        payload,
                    )
                    assert reenc == expected_wire, f"frame_v1 vector mismatch: {reenc.hex()} != {wire_hex}"
                    dec = codec.decode_frame_v1(expected_wire)
                    assert dec.payload == payload
                    checked += 1

            # Quote delta vectors
            qd_vecs = data.get("quote_delta") or data.get("quote_deltas") or []
            if isinstance(qd_vecs, dict):
                qd_vecs = [qd_vecs]
            for vec in qd_vecs:
                prev_v = vec["prev"]
                curr_v = vec.get("next") or vec["curr"]
                pb = prev_v.get("bid_cents", prev_v.get("bid"))
                pa = prev_v.get("ask_cents", prev_v.get("ask"))
                pl = prev_v.get("last_cents", prev_v.get("last"))
                pv = prev_v.get("volume", prev_v.get("vol"))
                pt = prev_v.get("ts_ms", prev_v.get("ts"))
                ps = prev_v["seq"]
                cb = curr_v.get("bid_cents", curr_v.get("bid"))
                ca = curr_v.get("ask_cents", curr_v.get("ask"))
                cl = curr_v.get("last_cents", curr_v.get("last"))
                cv = curr_v.get("volume", curr_v.get("vol"))
                ct = curr_v.get("ts_ms", curr_v.get("ts"))
                cs = curr_v["seq"]
                delta = codec.encode_quote_delta(pb, pa, pl, pv, pt, ps, cb, ca, cl, cv, ct, cs)
                if "delta_hex" in vec or "encoded_hex" in vec:
                    exp_hex = vec.get("delta_hex") or vec.get("encoded_hex")
                    assert delta.hex() == exp_hex, f"quote_delta mismatch: {delta.hex()} != {exp_hex}"
                dec = codec.decode_quote_delta(delta, pb, pa, pl, pv, pt, ps)
                assert dec == (cb, ca, cl, cv, ct, cs)
                checked += 1

            # HKDF / MAC vectors
            mac_vecs = data.get("frame_mac") or data.get("mac") or []
            if isinstance(mac_vecs, dict):
                mac_vecs = [mac_vecs]
            for vec in mac_vecs:
                sid = bytes.fromhex(vec["session_id_hex"]) if "session_id_hex" in vec else vec["session_id"].encode("utf-8")
                epoch = int(vec["auth_epoch"])
                exp_key_hex = vec.get("derived_key32_hex") or vec.get("key_hex")
                if "ikm_hex" in vec:
                    key = codec.derive_frame_mac_key(bytes.fromhex(vec["ikm_hex"]), sid, epoch)
                    if exp_key_hex:
                        assert key.hex() == exp_key_hex, f"HKDF key mismatch: {key.hex()} != {exp_key_hex}"
                else:
                    key = bytes.fromhex(exp_key_hex)
                exp_tag_hex = vec.get("tag16_hex") or vec.get("tag_hex")
                if "header_and_payload_hex" in vec and exp_tag_hex:
                    hp = bytes.fromhex(vec["header_and_payload_hex"])
                    direction = int(vec.get("direction", MAC_DIR_CLIENT_TO_SERVER))
                    tag = codec.frame_mac_tag(key, sid, epoch, direction, hp)
                    assert tag.hex() == exp_tag_hex, f"MAC tag mismatch: {tag.hex()} != {exp_tag_hex}"
                    assert codec.frame_mac_verify(key, sid, epoch, direction, hp, tag) is True
                checked += 1

            print(f"    Verified {checked} vector(s) from sdk/TEST_VECTORS.json")

        check("Cross-check sdk/TEST_VECTORS.json", test_sdk_vectors)
    else:
        print(f"  [INFO] sdk/TEST_VECTORS.json not present at {test_vectors_path}; skipping.")

    # 8. Cross-check vectors/wire_vectors.json (v1_heartbeat_with_mac) if present
    wire_vectors_path = REPO_ROOT / "vectors" / "wire_vectors.json"
    if wire_vectors_path.is_file():
        def test_wire_vectors() -> None:
            root = json.loads(wire_vectors_path.read_text(encoding="utf-8"))
            v1 = root.get("v1_vectors", {})
            checked = 0
            for vec in v1.get("positive_vectors", []):
                if vec.get("name") == "v1_heartbeat_with_mac":
                    raw = bytes.fromhex(vec["encoded_hex"])
                    mp = vec["mac_params"]
                    key = bytes.fromhex(mp["key_hex"])
                    sid = mp["session_id"].encode("utf-8")
                    epoch = int(mp["auth_epoch"])
                    direction = int(mp["direction"])
                    hp, tag = raw[:-FRAME_MAC_TAG_LEN], raw[-FRAME_MAC_TAG_LEN:]
                    assert codec.frame_mac_tag(key, sid, epoch, direction, hp) == tag
                    assert codec.frame_mac_verify(key, sid, epoch, direction, hp, tag) is True
                    checked += 1
            for vec in v1.get("negative_vectors", []):
                if vec.get("name") == "v1_bad_mac_tag":
                    raw = bytes.fromhex(vec["encoded_hex"])
                    mp = vec["mac_params"]
                    key = bytes.fromhex(mp["key_hex"])
                    sid = mp["session_id"].encode("utf-8")
                    epoch = int(mp["auth_epoch"])
                    direction = int(mp["direction"])
                    hp, tag = raw[:-FRAME_MAC_TAG_LEN], raw[-FRAME_MAC_TAG_LEN:]
                    assert codec.frame_mac_verify_raw(key, sid, epoch, direction, hp, tag) == MAC_ERR_FORGED
                    checked += 1
            assert checked >= 2, "expected to verify MAC vectors in vectors/wire_vectors.json"
            print(f"    Verified {checked} MAC vector(s) from vectors/wire_vectors.json")

        check("Cross-check vectors/wire_vectors.json MAC vectors", test_wire_vectors)

    print(f"\n=== Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
