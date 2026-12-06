#!/usr/bin/env python3
"""Live greenfield `WSP-TP` integration test for the Python `wsp_sdk`.

Spins up a live `WspTpServer` (`X25519 + ML-KEM-768` + Adaptive Cauchy GF(256) FEC + GDVC)
directly from Python over `wsp.dll` / `libwsp.so` / `libwsp.dylib`, connects with
`WspTpClient`, verifies NIST FIPS 203 PQ handshake diagnostics (`handshake_wire_bytes == 2484`),
echoes 50 messages over live `WSP-TP` UDP asserting byte-for-byte identity, and closes cleanly.

Usage:
    cargo build --release --lib
    python sdk/python/test_live_wsp_tp.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from wsp_sdk import (  # noqa: E402
    WSP_ABI_VERSION,
    WSP_CAP_WSP_TP,
    WspCodec,
    WspTpClient,
    WspTpServer,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live greenfield WSP-TP Python SDK test")
    parser.add_argument(
        "--lib-path",
        default=None,
        help="Optional explicit path to wsp.dll / libwsp.so / libwsp.dylib",
    )
    parser.add_argument(
        "--messages",
        type=int,
        default=50,
        help="Number of live UDP echo roundtrips to verify (default: 50)",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=5000,
        help="WSP-TP connect/op timeout in milliseconds (default: 5000)",
    )
    args = parser.parse_args()

    print("=== WSP-TP Python Live Post-Quantum UDP Transport Verification ===")
    codec = WspCodec(lib_path=args.lib_path)
    abi_ver = codec.abi_version()
    abi_caps = codec.abi_capabilities()
    print(f"  Library: {codec.lib_path}")
    print(f"  ABI version: 0x{abi_ver:08x}, capabilities: 0x{abi_caps:016x}")
    assert abi_ver == WSP_ABI_VERSION, (
        f"expected ABI 0x{WSP_ABI_VERSION:08x}, got 0x{abi_ver:08x}"
    )
    assert (abi_caps & WSP_CAP_WSP_TP) != 0, (
        f"expected WSP_CAP_WSP_TP (0x{WSP_CAP_WSP_TP:x}) in capabilities 0x{abi_caps:x}"
    )
    assert codec.supports_wsp_tp(), (
        "Loaded native library does not export wsp_tp_* symbols; rebuild with `cargo build --release --lib`."
    )

    with WspTpServer.start(
        bind_addr="127.0.0.1:0",
        fec_enabled=True,
        coalescing=True,
        codec=codec,
    ) as server:
        addr = server.local_addr()
        assert addr.startswith("127.0.0.1:"), f"unexpected server local_addr: {addr!r}"
        print(f"  Started live WSP-TP server on {addr}")

        with WspTpClient.connect(
            addr=addr,
            fec_enabled=True,
            coalescing=True,
            timeout_ms=args.timeout_ms,
            codec=codec,
        ) as client:
            diag = client.diagnostics()
            print(f"  PQ diagnostics: {json.dumps(diag)}")

            pq_kem = str(diag.get("pq_kem", ""))
            assert "X25519" in pq_kem and "ML-KEM-768" in pq_kem, (
                f"expected X25519+ML-KEM-768 in pq_kem, got {pq_kem!r}"
            )
            assert diag.get("handshake_wire_bytes") == 2484, (
                f"expected handshake_wire_bytes == 2484, got {diag.get('handshake_wire_bytes')!r}"
            )
            assert diag.get("is_0rtt") is False, f"expected 1-RTT connect, got {diag}"
            tx_before = int(diag.get("wire_bytes_tx", 0))
            rx_before = int(diag.get("wire_bytes_rx", 0))
            assert tx_before > 0 and rx_before > 0
            print(
                f"  [PASS] 1-RTT PQ handshake verified: pq_kem={pq_kem}, "
                f"handshake_wire_bytes={diag['handshake_wire_bytes']}, "
                f"handshake_us={diag.get('handshake_us')}"
            )

            for i in range(args.messages):
                payload = f"py-wsp-tp-echo-{i:03d}:".encode("utf-8") + bytes(
                    (i * 13 + j * 7) & 0xFF for j in range(i * 9)
                )
                reply = client.echo(payload)
                assert reply == payload, (
                    f"echo #{i} mismatch: sent {len(payload)}B, received {len(reply)}B"
                )

            post_diag = client.diagnostics()
            assert int(post_diag["wire_bytes_tx"]) > tx_before
            assert int(post_diag["wire_bytes_rx"]) > rx_before
            print(
                f"  [PASS] Echoed {args.messages}/{args.messages} messages byte-for-byte "
                f"(wire_tx={post_diag['wire_bytes_tx']}B, wire_rx={post_diag['wire_bytes_rx']}B, "
                f"fec_repair_sent={post_diag['fec_repair_sent']}, "
                f"fec_recovered={post_diag['fec_recovered']}, "
                f"arq_retransmits={post_diag['arq_retransmits']})"
            )

        # Idempotent close check after client context manager exit
        client.close()

    # Idempotent close check after server context manager exit
    server.close()
    print("  [PASS] WSP-TP client and server closed cleanly")
    print("\n=== ALL LIVE WSP-TP PYTHON SDK CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
