#!/usr/bin/env python3
"""Live Post-Quantum QUIC `wsp/1` integration test for the Python `wsp_sdk`.

Connects over real Post-Quantum QUIC (`X25519MLKEM768` + TLS 1.3, ALPN `wsp/1`) to a
running `wsp demo` server:
  1. Reads `ca_cert_pem` and endpoint address from `http://127.0.0.1:8090/api/state`
     (defaulting QUIC to `127.0.0.1:4433`).
  2. Mints a live `Hybrid-Ed25519-ML-DSA-65` capability token from
     `http://127.0.0.1:8090/api/token`.
  3. Opens a native PQ QUIC `wsp/1` connection via `WspQuicClient.connect(...)`.
  4. Verifies `key_exchange_group` contains `X25519MLKEM768` and `alpn == "wsp/1"`.
  5. Invokes a live durable action twice with the same `operation_id`, proving
     idempotent `effect_count == 1`.
  6. Fetches a live snapshot of 100 quotes.
  7. Closes the QUIC client cleanly.

Usage:
    wsp demo --dashboard-addr 127.0.0.1:8090 --quic-addr 127.0.0.1:4433
    python sdk/python/test_live_quic.py
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import urllib.parse
import urllib.request
import uuid

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from wsp_sdk import WSP_ABI_VERSION, WspCodec, WspQuicClient  # noqa: E402


def http_get_json(url: str, timeout: float = 5.0) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Post-Quantum QUIC wsp/1 Python SDK test")
    parser.add_argument(
        "--dashboard-url",
        default=os.environ.get("WSP_DASHBOARD_URL", "http://127.0.0.1:8090"),
        help="Local wsp demo dashboard HTTP bridge URL (default: http://127.0.0.1:8090)",
    )
    parser.add_argument(
        "--quic-addr",
        default=os.environ.get("WSP_QUIC_ADDR", "127.0.0.1:4433"),
        help="QUIC wsp/1 server address (default: 127.0.0.1:4433)",
    )
    parser.add_argument(
        "--ca-cert",
        default=os.environ.get("WSP_CA_CERT"),
        help="Optional path to CA certificate (PEM or DER); defaults to ca_cert_pem from /api/state",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=5000,
        help="QUIC connect timeout in milliseconds (default: 5000)",
    )
    parser.add_argument(
        "--lib-path",
        default=None,
        help="Optional explicit path to wsp.dll / libwsp.so / libwsp.dylib",
    )
    args = parser.parse_args()

    dashboard_base = args.dashboard_url.rstrip("/")

    print("=== WSP/1 Python Live Post-Quantum QUIC Verification ===")
    codec = WspCodec(lib_path=args.lib_path)
    abi_ver = codec.abi_version()
    abi_caps = codec.abi_capabilities()
    print(f"  Library: {codec.lib_path}")
    print(f"  ABI version: 0x{abi_ver:08x}, capabilities: 0x{abi_caps:016x}")
    assert abi_ver == WSP_ABI_VERSION, f"expected ABI 0x{WSP_ABI_VERSION:08x}, got 0x{abi_ver:08x}"
    assert codec.supports_quic_client(), (
        "Loaded native library does not export wsp_client_connect_quic; rebuild with `cargo build --release --lib`."
    )

    # 1. Fetch server state (for ca_cert_pem & active quic_addr)
    state = http_get_json(f"{dashboard_base}/api/state")
    endpoints = state.get("endpoints", {})
    quic_addr = args.quic_addr
    if "--quic-addr" not in sys.argv and "WSP_QUIC_ADDR" not in os.environ:
        discovered_quic = endpoints.get("quic_wsp", {}).get("addr")
        if discovered_quic:
            quic_addr = discovered_quic

    if args.ca_cert:
        ca_bytes = Path(args.ca_cert).read_bytes()
    else:
        ca_pem = endpoints.get("ca_cert_pem")
        assert ca_pem, f"ca_cert_pem not found in {dashboard_base}/api/state"
        ca_bytes = ca_pem.encode("utf-8")

    # 2. Mint a live Hybrid-Ed25519-ML-DSA-65 capability token
    token_query = urllib.parse.urlencode(
        {"client_idx": 0, "alg": "Hybrid-Ed25519-ML-DSA-65"}
    )
    token_resp = http_get_json(f"{dashboard_base}/api/token?{token_query}")
    token = token_resp["token"]
    alg = token_resp.get("alg", "")
    print(f"  Minted PQ token: alg={alg}, len={len(token)} chars")
    assert "ML-DSA-65" in alg or "Hybrid" in alg, f"unexpected token algorithm: {alg}"

    # 3. Connect over real Post-Quantum QUIC wsp/1
    print(f"  Connecting via QUIC wsp/1 to {quic_addr}...")
    with WspQuicClient.connect(
        addr=quic_addr,
        token=token,
        ca_bytes=ca_bytes,
        timeout_ms=args.timeout_ms,
        codec=codec,
    ) as client:
        # 4. Verify Post-Quantum TLS 1.3 handshake + ALPN
        tls = client.tls_info()
        print(f"  TLS diagnostics: {json.dumps(tls)}")
        kex = str(tls.get("key_exchange_group", ""))
        alpn = tls.get("alpn")
        assert "X25519MLKEM768" in kex, f"expected X25519MLKEM768 key exchange, got: {kex!r}"
        assert alpn == "wsp/1", f"expected ALPN 'wsp/1', got: {alpn!r}"
        print(f"  [PASS] PQ QUIC handshake verified: key_exchange_group={kex}, alpn={alpn}")

        # 5. Invoke a live durable action twice -> idempotent effect_count == 1
        op_id = f"py-quic-idemp-{uuid.uuid4().hex[:12]}"
        payload = {"symbol": "POS00", "delta_qty": 10}
        first = client.invoke_action(op_id, "place_simulated_order", payload)
        second = client.invoke_action(op_id, "place_simulated_order", payload)
        ec1 = first.get("effect_count")
        ec2 = second.get("effect_count")
        assert ec1 == 1, f"expected first effect_count == 1, got {first}"
        assert ec2 == 1, f"expected second effect_count == 1 (idempotent), got {second}"
        assert first.get("operation_id") == op_id and second.get("operation_id") == op_id
        print(f"  [PASS] Durable idempotent action verified: op_id={op_id}, effect_count={ec1} -> {ec2}")

        # 6. Fetch 100 live quotes
        snap = client.snapshot_quotes()
        records = snap.get("records", []) if isinstance(snap, dict) else snap
        assert len(records) == 100, f"expected 100 live quotes, got {len(records)}"
        print(f"  [PASS] Live quote snapshot verified: {len(records)} quotes (revision={snap.get('revision')})")

    # 7. Idempotent close check after context manager exit
    client.close()
    print("  [PASS] QUIC client closed cleanly")
    print("\n=== ALL LIVE POST-QUANTUM QUIC CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
