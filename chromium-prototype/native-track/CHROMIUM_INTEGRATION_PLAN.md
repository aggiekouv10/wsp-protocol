# WSP Phase 1+ Native Chromium Integration Plan

**Status:** Architectural Plan (Proposed Design — Not Yet Built)  
**Prerequisite:** Phase 0 Go/No-Go gate decision (`docs/research/GATE_DECISION.md`) and a pinned Chromium source checkout (`depot_tools` / `gclient`).  
**Scope Notice:** The companion extension in `chromium-prototype/` is a **Stock-Chromium MV3 Developer Prototype & Local Bridge Inspector** — NOT a compiled native Chromium C++ protocol handler. This document specifies the exact Chromium C++ subsystems, security invariants, feature flags, and Blink Launch Process gates required if WSP proceeds to a Phase 1+ native browser integration track.

---

## 1. Honest Boundary: Today's MV3 Prototype vs. Pinned Chromium C++ Fork

| Capability | Stock-Chromium MV3 Prototype (`chromium-prototype/`) | Phase 1+ Native Chromium C++ Integration (Requires Pinned Checkout) |
| --- | --- | --- |
| **Execution context** | Standard Chrome Extension (Manifest V3) running JS/ESM | Compiled C++ inside Chromium Network Service, Browser, and Blink Renderer processes |
| **Wire codec** | Independent JS/TS `wsp-lab/0` binary encoder/decoder (`wsp-codec.mjs`) tested in-browser | Native C++ bounded frame parser (`net/quic/` or `services/network/`) differential-tested against Rust & TS vectors |
| **Raw QUIC ALPN (`wsp-lab/0`)** | **Not possible** in stock browser JS (WebTransport requires HTTPS/HTTP/3) | Negotiated in `net/quic/` + BoringSSL behind `--enable-features=WspProtocol` |
| **TLS / Hybrid PQ diagnostics** | Reports `"unknown"` honestly in browser JS (`browser_js_unavailable`); distinguishes server-reported `AuthOk.tls` | Direct BoringSSL inspection of negotiated TLS 1.3 version, AEAD, key exchange group (e.g., `X25519MLKEM768` per RFC 10024), and peer certificate chain |
| **Navigation / subresource loading** | None (inspects local HTTP dev bridge + compatibility bindings) | Requires `content/browser/loader/` & `services/network/` integration after navigation security semantics are frozen |
| **DevTools visibility** | Custom MV3 DevTools panel (`WSP Inspector`) | Native CDP domain (`chrome/browser/devtools/` + `third_party/devtools-frontend/`) showing live streams, replay cursors, revocation, and negotiated TLS |
| **Browser adoption / shipping** | Zero browser changes required; runs on unmodified Chromium today | Requires Blink Launch Process (Intent to Prototype -> Experiment -> Ship), WPT suite, and standards review |

---

## 2. Target Chromium C++ Subsystems (Pinned Revision Map)

Before making any C++ edits, pin an explicit Chromium git commit SHA and build configuration (`gn args`) in `chromium-prototype/native-track/PINNED_REVISION.md`. Chromium isolates low-level networking inside the sandboxed Network Service (`services/network/README.md`), separating transport from Blink/Browser security policies:

```mermaid
flowchart TB
    R["Blink Renderer (third_party/blink/renderer/modules/wsp/)"] -->|Mojo IPC| B["Browser Process (content/browser/loader/ & content/browser/wsp/)"]
    B -->|Policy-Checked Mojo| N["Network Service (services/network/wsp/ & URLLoaderFactory)"]
    N --> Q["QUIC & TLS Layer (net/quic/ + BoringSSL)"]
    B --> D["DevTools Protocol (content/browser/devtools/ & devtools-frontend)"]
```

### 2.1 `net/quic/` (Transport, ALPN, and Cryptography)
- **Scope:** Implement an experimental QUIC session adapter reusing Chromium's existing `quic::QuicSession` (QUICHE) and BoringSSL stack.
- **Rules:**
  - Never implement custom cryptography, custom TLS combiners, or custom certificate verification.
  - Reuse BoringSSL's TLS 1.3 handshake, root store, Certificate Transparency checks, and hybrid PQ key agreement (`X25519MLKEM768`) where supported by the pinned revision.
  - Expose read-only negotiated transport telemetry (TLS version, cipher suite, key exchange group, ALPN, certificate verification status) upward to the Network Service and DevTools — never fabricate properties.
  - Enforce the frozen Phase 0/1 finite limits table (`max_frame_bytes`, `max_extensions_per_frame`, `max_extension_value_bytes`, `max_concurrent_streams`) strictly **before** buffer allocation inside the C++ parser.
  - Disable 0-RTT early data for any mutating (`INVOKE`) or unverified operations.

### 2.2 `services/network/` (Network Service & Isolation)
- **Scope:** Introduce a `network::mojom::WspSession` Mojo interface mediated by `NetworkContext` (modeled cleanly alongside `services/network/web_transport.cc`, NOT bypassing it).
- **Isolation & Connection Partitioning:**
  - Key connection pooling strictly by `net::NetworkIsolationKey` and `net::NetworkAnonymizationKey` (top-level site, frame site, nonce) so cross-site tracking or unauthorized connection sharing is impossible.
  - Treat single-connection reuse as an optimization bounded by origin, credential mode, and congestion isolation — never an invariant across unrelated origins.
  - Enforce bounded per-client send/receive queues (`max_client_queue_bytes`) and explicit backpressure over Mojo data pipes.
  - Return explicit typed errors (`TRANSPORT_UDP_BLOCKED_UNSUPPORTED`, `UNSUPPORTED_REQUIRED_FEATURE`, `REVOKED`, `FRAME_TOO_LARGE`) with zero silent security downgrade.

### 2.3 `content/browser/loader/` and Browser Security Mediation
- **Scope:** Mediate renderer requests to open WSP sessions (or later experimental subresource/navigation fetches) inside the privileged browser process.
- **Security Invariants (Non-Negotiable):**
  - **Origin Isolation & Site Isolation:** Bind every session, subscription, and durable action handle to the verified `url::Origin` and `RenderFrameHost` / `WorkerHost` security principal.
  - **Secure Contexts:** Gate all native WSP APIs on `[SecureContext]`; disallow insecure `http://` or unencrypted origins.
  - **Content Security Policy (CSP):** Enforce `connect-src` (and navigation directives if native navigation is ever prototyped) before handing connection parameters to the Network Service.
  - **Storage Partitioning:** Scope any persisted recovery cursors, durable `operation_id` caches, or resume tokens strictly to partitioned storage (`blink::StorageKey`) so a cleared/reloaded origin never claims restoration from a stale cursor lacking local state.
  - **Cross-Origin Checks:** Preserve CORS, CORP, COEP, and Permissions Policy checks. Never place long-lived credentials in URLs; enforce explicit authenticated WSP handshakes (analogous to WebTransport's omitted-credentials model).
  - **No Native Navigation Prematurely:** Native `wsp://` or navigation-level integration MUST remain out of scope until subresource/API transport, origin/CSP semantics, HTTP fallback, and caching behavior are fully specified and verified under an experimental flag.

### 2.4 `third_party/blink/renderer/modules/` (Web-Exposed API Surface)
- **Scope:** Expose a minimal experimental JS interface gated by `RuntimeEnabledFeatures::WspProtocolEnabled()` and `[SecureContext]` mapping directly to `READ`, `OBSERVE`, `INVOKE`, `STREAM`, status lookup, cancellation, and honest diagnostics.
- **Requirement:** Keep the API strictly aligned with the independent TypeScript SDK (`sdk/ts/wsp-codec.mjs`) so applications degrade cleanly to stock browsers without requiring a Chromium fork.

### 2.5 `chrome/browser/devtools/` & `third_party/devtools-frontend/`
- **Scope:** Add an experimental CDP domain emitting real Network Service events (negotiated TLS/ALPN, active streams, snapshot/patch/reset transitions, replay cursors, durable `operation_id` states, revocation boundaries) to replace the local HTTP bridge inspected by the Phase 0 MV3 extension.

---

## 3. Feature Flag & Experiment Gating

All native C++ code MUST be disabled by default and guarded behind:
1. A Chromium base feature flag in `services/network/public/cpp/features.cc`:
   - `BASE_FEATURE(kWspProtocol, "WspProtocol", base::FEATURE_DISABLED_BY_DEFAULT);`
   - Enabled explicitly via CLI: `--enable-features=WspProtocol`
2. A matching Blink runtime flag in `third_party/blink/renderer/platform/runtime_enabled_features.json5`:
   - `name: "WspProtocol", status: "experimental"`
3. A kill-switch / strict fail-closed configuration ensuring that when `--enable-features=WspProtocol` is absent, zero WSP network code paths are reachable.

---

## 4. Verification & Blink Feature Launch Process

Building a Chromium fork is an **engineering deliverable**, NOT browser vendor adoption. Any path toward upstream or multi-browser standardization must follow the [Chromium Blink Feature Launch Process](https://www.chromium.org/blink/launching-features/):

1. **Pre-Prototype (Phase 0 -> Phase 1 Gate):**
   - Pass the Phase 0 empirical benchmark and correctness gates (`docs/research/GATE_DECISION.md`).
   - Prove clear, reproducible benefits over stock HTTP/3+SSE and WebTransport before writing Chromium C++ patches.
   - Maintain Rust, TypeScript, and C++ differential parser tests against shared conformance vectors (`vectors/wire_vectors.json`) plus libFuzzer targets (`net/quic/` wire fuzzer).
2. **Explainer & Intent to Prototype:**
   - Publish a problem statement, security/privacy questionnaire (W3C TAG), and protocol explainer comparing WSP directly against WebTransport, HTTP/3, and SSE.
   - Recheck IANA ALPN registration requirements before moving off the lab-only `wsp-lab/0` identifier.
3. **Web Platform Tests (WPT) & Origin Trial (Intent to Experiment):**
   - Ship automated WPT conformance tests covering limits, unknown optional/required extensions, revocation, CSP, and storage partitioning.
   - Collect real-world telemetry from controlled opt-in trials.
4. **Standards Review & Intent to Ship:**
   - Obtain independent security/privacy reviews, multi-engine signals (Gecko/WebKit), and Blink API Owners approval (LGTMs). None of these external outcomes can be promised by this repository.
