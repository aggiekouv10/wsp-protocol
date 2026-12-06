# WSP v1 (`wsp/1`) + Phase 0 — Chromium MV3 Developer Prototype & Inspector

> **Truthful Scope Notice:** This is a **Stock-Chromium Manifest V3 Developer Prototype & Unified WSP Inspector**. It is **NOT** a compiled native Chromium C++ protocol handler and does **NOT** implement raw QUIC ALPN (`wsp/1` or `wsp-lab/0`) inside Blink or Chromium's Network Service. Browser-native live sessions connect over **WebTransport** (`serverCertificateHashes` + HTTP/3 Extended CONNECT), **Secure WebSocket** (`wss-bin` / `wss.v1.bin` or `wss-json`), or **HTTP/3+SSE**. See [`native-track/CHROMIUM_INTEGRATION_PLAN.md`](./native-track/CHROMIUM_INTEGRATION_PLAN.md) for the native Chromium C++ subsystem plan.

## What It Does

1. **Loads directly in stock Chrome/Chromium** as an unpacked Manifest V3 extension (`manifest.json`), registering a toolbar **Popup** (`popup.html`) and a **DevTools Panel** (`WSP Inspector` via `devtools.html` -> `panel.html`), strictly MV3 CSP compliant with zero external dependencies.
2. **Live `WebTransport`, `wss-bin`, `wss-json`, and `h3-sse` Session Tester (`panel.js` + `wsp-codec.mjs`):**
   - Connects directly from browser JS using the unified `WspBrowserClient` (`wsp-codec.mjs`, byte-for-byte synced with `sdk/ts/wsp-codec.mjs`).
   - Auto-populates ephemeral `<= 14-day` ECDSA P-256 `serverCertificateHashes` for `WebTransport` from the local dev bridge `/api/state`.
   - Exercises live capability negotiation (`compact_binary_delta`, `deflate-stream` / `deflate-frame`, `stream_isolation`, `auth_mac`), `Heartbeat`, durable `Invoke`, and snapshot-to-patch streaming.
3. **`wsp1.*` Capability Token & Wire-Byte Savings Inspector:**
   - Mints signed `HS256` / `EdDSA` `wsp1.<claims>.<sig>` tokens via `POST /api/token` and inspects claims, TTL, algorithm pinning, and live revocation status.
   - Compares `wsp-lab/0` JSON vs `wss-json` vs `wsp/1` Binary+Delta vs `wsp/1` Binary+Delta+Deflate both in-browser and via live Rust `GET /api/metrics`.
4. **Inspects the local WSP dev bridge** (`http://127.0.0.1:8080`, excluded from all transport benchmarks):
   - Live shared quotes (`SYM000..SYM011`), tenant-scoped private positions (`POS00..POS09`), durable action reconciliation (`OPERATION_CONFLICT` + duplicate `op_id`), instant revocation/restoration, and simulated AI replay (`"simulated": true`).
5. **In-Browser `wsp/1` + `wsp-lab/0` Conformance Suite:**
   - Interactive binary encoder/decoder for `0x02` (`wsp/1`) and `0x01` (`wsp-lab/0`) frames and one-click conformance checks (LEB128/ZigZag, HKDF+HMAC-SHA256 anti-reflection, pure-JS RFC 1951 deflate/inflate + bomb guard, `SnapshotReassembler`, and Phase 0 vectors).

## How to Run & Load in Chrome/Chromium

1. Start the unified WSP demo server from the repository root:
   ```powershell
   .\target\release\wsp.exe demo
   ```
   This starts all 4 endpoints — native QUIC (`127.0.0.1:4433`, ALPNs `wsp/1` + `wsp-lab/0`), Secure WebSocket (`127.0.0.1:8443`, `wss-bin` + `wss-json`), HTTP/3+SSE (`127.0.0.1:8444`), WebTransport (`127.0.0.1:8445`, printing its `wt_cert_sha256_base64`) — plus the local dev bridge (`http://127.0.0.1:8080`).
2. Open Chrome/Chromium and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top right), click **Load unpacked**, and select `chromium-prototype/`.
4. Click the toolbar icon for the quick popup, or open **Chrome DevTools (`F12`)** -> **WSP Inspector**.
