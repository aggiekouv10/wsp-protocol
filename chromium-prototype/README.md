# WSP Phase 0 — Chromium MV3 Developer Prototype & Bridge Inspector

> **Truthful Scope Notice:** This is a **Stock-Chromium Manifest V3 Developer Prototype & Local Bridge Inspector**. It is **NOT** a compiled native Chromium C++ protocol handler and does **NOT** implement raw QUIC ALPN (`wsp-lab/0`) inside Blink or Chromium's Network Service. See [`native-track/CHROMIUM_INTEGRATION_PLAN.md`](./native-track/CHROMIUM_INTEGRATION_PLAN.md) for the Phase 1+ native Chromium C++ subsystem plan.

## What It Does Today

1. **Loads directly in stock Chrome/Chromium** as an unpacked Manifest V3 extension (`manifest.json`), registering both a toolbar **Popup** (`popup.html`) and a **DevTools Panel** (`WSP Inspector` via `devtools.html` -> `panel.html`).
2. **Inspects the local WSP dev dashboard bridge** (`http://127.0.0.1:8080`, excluded from all Phase 0 transport benchmarks):
   - Live shared quotes (`SYM000..SYM011`) and tenant-scoped private positions (`POS00..POS09`)
   - Durable action invocation (`POST /api/action`), duplicate `operation_id` reconciliation check, and `OPERATION_CONFLICT` check
   - Principal revocation (`POST /api/revoke`) and restoration (`POST /api/restore`) showing immediate withholding of private projections
   - Simulated deterministic AI context upload/append + ordered replay demo (`POST /api/ai-demo`, explicitly tagged `"simulated": true`)
3. **Runs the independent JS/TS `wsp-lab/0` wire codec (`wsp-codec.mjs`) directly inside Chromium**:
   - Interactive binary envelope encoder/decoder with hex output and GREASE-style optional vs. unknown required extension toggles
   - One-click in-browser conformance suite verifying Rust-generated wire vectors, pre-allocation length bounds, JSON depth limits, and extension rules
   - Honest `WebTransport` / `WebSocket` capability inspection without fabricating TLS parameters in browser JS

## How to Run & Load in Chrome/Chromium

1. Start the local WSP Phase 0 demo server from the repository root:
   ```powershell
   cargo run -- demo
   ```
   This starts the native QUIC (`127.0.0.1:4433`), Secure WebSocket (`127.0.0.1:8443`), HTTP/3+SSE (`127.0.0.1:8444`), and the local dev bridge (`http://127.0.0.1:8080`).
2. Open Chrome/Chromium and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the `chromium-prototype/` directory.
5. Click the extension toolbar icon for the quick popup, or open **Chrome DevTools (`F12`)** on any tab and switch to the **WSP Inspector** panel.
