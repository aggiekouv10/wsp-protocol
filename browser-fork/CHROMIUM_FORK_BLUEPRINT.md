# Helium-WSP Chromium C++ Fork & Native `net/` Integration Blueprint

**Status:** Engineering Architecture Blueprint (Future Full C++ Source Track)  
**Target Upstream Base:** [`imputnet/helium`](https://github.com/imputnet/helium) + [`ungoogled-chromium`](https://github.com/ungoogled-software/ungoogled-chromium) patch queue  
**Rust Core Artifact:** `wsp` crate compiled as a C-ABI static library (`libwsp.a` / `wsp.lib`)

---

## 1. Honest Architectural Contrast: Today (`HeliumWSP.exe`) vs. Full C++ Chromium Fork

It is essential to distinguish what **runs right now on this machine** from what requires a **dedicated full Chromium C++ source build pipeline**:

| Capability | Today: `HeliumWSP.exe` (`helium-browser/`) | Future Track: Full C++ `imputnet/helium` Chromium Fork |
| --- | --- | --- |
| **Rendering & JS Engine** | **Real Chromium Blink + V8 + Network Stack** via Electron `WebContentsView` | Real Chromium Blink + V8 + Network Stack compiled from source |
| **Helium-Grade UI & Privacy** | Minimal / Classic / Vertical layouts, Dark/Light themes, `!bangs`, cookie-isolated containers, tracker/ad shield, tab hibernation | Native Chromium Views (`chrome/browser/ui/views/`) + Helium patch queue |
| **WSP/1 & Post-Quantum Engine** | Embedded local Rust `wsp.exe` sidecar enforcing RFC 10024 `X25519MLKEM768`, 256-bit AEAD, FIPS 204 `ML-DSA-65`, and `wsp/1` QUIC/WebTransport/WSS-Bin | Linked directly into Chromium's sandboxed Network Service (`services/network/`) via Rust `staticlib` (`libwsp.a` / `wsp.lib`) + BoringSSL |
| **Native `wsp/1` Raw QUIC ALPN in `net/`** | Mediated through local PQ bridge & WebTransport / WSS-Bin bindings | First-class `net/quic/` session adapter behind `--enable-features=WspProtocol` |
| **Build Footprint & Time** | **~150 MB** local workspace, **< 10 seconds** UI/JS reload, **~15 s** Rust rebuild | **~100 GB** Chromium source checkout (`depot_tools` / `gclient`), **200+ GB NVMe SSD**, **32–64 GB RAM**, **6–12 hours** initial MSVC/Clang CI build |

**Why this two-track strategy works:** `HeliumWSP.exe` ships the exact Helium-grade Chromium UX, real web browsing, privacy shield, containers, and live Rust PQ WSP/1 transport verification *today* — while the clean IPC boundary and Rust C-ABI blueprint below allow porting the exact same protocol core onto an `imputnet/helium` C++ build without rewriting protocol semantics.

---

## 2. High-Level C++ Chromium Integration Architecture

Chromium enforces strict process isolation: renderer processes never touch sockets, and all low-level networking executes inside the sandboxed **Network Service** (`services/network/`).

```mermaid
flowchart TB
    UI["Helium Views UI (chrome/browser/ui/views/ & omnibox)"] -->|Browser Policy| BP["Browser Process (content/browser/loader/ & content/browser/wsp/)"]
    R["Blink Renderer (third_party/blink/renderer/modules/wsp/)"] -->|Mojo IPC| BP
    BP -->|NetworkIsolationKey + CSP Checked Mojo| NS["Sandboxed Network Service (services/network/wsp/)"]
    NS -->|C-ABI Framing, Delta & Priority Codec| RUST["Rust WSP Staticlib (third_party/wsp/ -> libwsp.a / wsp.lib)"]
    NS -->|QUIC Streams & BoringSSL PQ TLS 1.3| NET["Chromium net/quic/ (QUICHE + BoringSSL X25519MLKEM768)"]
    BP --> DEV["DevTools CDP Domain (chrome/browser/devtools/)"]
```

---

## 3. Exporting the Rust `wsp` Core as a C-ABI Static Library

Rather than re-implementing WSP's canonical ULEB128/ZigZag binary delta codec, RFC 1951 bounded deflate-stream/deflate-frame guards, 3-lane priority chunker, and capability token parser in C++, we expose a thin, zero-panic C-ABI boundary from Rust and link it into `services/network/`:

### 3.1 Cargo Target & Header Generation
1. Add a dedicated FFI crate (e.g., `ffi/wsp_cabi/Cargo.toml`) depending on `wsp`:
   ```toml
   [lib]
   name = "wsp_cabi"
   crate-type = ["staticlib"]
   ```
2. Generate `third_party/wsp/include/wsp_cabi.h` deterministically using `cbindgen`.
3. Enforce strict FFI safety invariants:
   - Wrap every `extern "C"` entrypoint in `std::panic::catch_unwind` (never unwind across FFI into C++).
   - Enforce finite `Limits` (`max_frame_bytes`, `max_extensions_per_frame`, `max_decompressed_bytes`) **before** allocating any Rust `Vec`.
   - Pass explicit caller-owned output buffers or return opaque handles freed strictly via `wsp_buf_free(ptr, len)`.
   - **Never duplicate TLS cryptography in FFI when running inside Chromium:** reuse Chromium's **BoringSSL** for TLS 1.3 (`X25519MLKEM768`), root store, and Certificate Transparency, while using `libwsp` for wire framing, binary delta state, priority scheduling, and `wsp1.*` capability/MAC logic.

### 3.2 Chromium GN Build Integration (`third_party/wsp/BUILD.gn`)
Modern Chromium natively ships Rust toolchain support (`build/rust/rust_static_library.gni`), allowing two clean paths:
- **Path A (Preferred — First-party GN Rust target):** Build `wsp` directly with Chromium's pinned `rustc` via `rust_static_library("wsp_core")` + `cxx` bridge (`//third_party/rust/cxx`), keeping sanitizer (`ASan`/`MSan`/`UBSan`) and LTO flags 100% consistent with Chromium.
- **Path B (Prebuilt Staticlib):** Link pre-compiled `wsp.lib` (Windows MSVC/clang-cl) or `libwsp.a` (Linux/macOS) into `//services/network:network_service` via a `prebuilt_static_library` GN target.

---

## 4. Exact Chromium & `imputnet/helium` Patch Queue Map

To maintain clean rebases against upstream Chromium releases (mirroring `imputnet/helium` and `ungoogled-chromium`), all WSP changes should live as an ordered Quilt/Git patch series layered cleanly on top of Helium's existing privacy/UI patches:

### 4.1 `net/quic/` — QUIC Session & BoringSSL PQ Telemetry
- Add `net/quic/wsp_quic_session.h/.cc` extending `quic::QuicSession` (QUICHE) with ALPN negotiation for `wsp/1`.
- Reuse BoringSSL's TLS 1.3 configuration directly (Chromium already supports hybrid PQ `X25519MLKEM768` in BoringSSL).
- Enforce `early_data_enabled = false` for mutating (`INVOKE`) and auth operations.
- Surface read-only `WspTransportInfo` (`tls_version`, `cipher_suite`, `key_exchange_group`, `alpn`, `cert_verified`) upward so the omnibox pill and DevTools display genuine BoringSSL-negotiated values.

### 4.2 `services/network/` — Mojo Interface & Isolation
- Add `services/network/public/mojom/wsp_session.mojom` alongside `web_transport.mojom`.
- Add `services/network/wsp/wsp_session_impl.cc` backed by `third_party/wsp/`.
- Partition all WSP connection pools strictly by `net::NetworkIsolationKey` and `net::NetworkAnonymizationKey` to prevent cross-site correlation.
- Enforce bounded per-client send/receive queues over Mojo data pipes with typed error codes (`REVOKED`, `FRAME_TOO_LARGE`, `UNSUPPORTED_REQUIRED_FEATURE`).

### 4.3 `content/browser/loader/` — Browser Security Mediation
- Mediate renderer session creation inside `content/browser/wsp/wsp_connector_impl.cc`.
- Enforce:
  - `[SecureContext]` only (reject insecure origins).
  - Content Security Policy `connect-src` enforcement before dialing `services/network/`.
  - `blink::StorageKey` partitioning for any cached replay cursors or durable `operation_id` state.
  - Preservation of CORS, CORP, COEP, and Site Isolation boundaries.

### 4.4 `chrome/browser/ui/views/` & `components/omnibox/` — Helium UI Parity
- **Clean Omnibox Pill (`LocationIconView`):** Display clean hostnames without forcing a `wsp://` prefix; render the calm emerald `PQ · WSP/1` badge when `WspTransportInfo` confirms an active `wsp/1` + `X25519MLKEM768` session.
- **Minimal / Vertical Chrome:** Build directly on `imputnet/helium`'s minimalist toolbar & vertical tab strip patches, adding container-dot indicators (`StoragePartition` profiles) and the right-side Inspector `SidePanel` (`chrome/browser/ui/views/side_panel/wsp_inspector_side_panel_coordinator.cc`).
- **Built-in WebUI Pages (`chrome://wsp-proof` & `chrome://wsp-security`):** Port `ui/proof.html` and `ui/security.html` directly into `chrome/browser/resources/wsp/` backed by Mojo WebUI handlers (`content::WebUIController`).

### 4.5 Feature Flag & Kill-Switch Gating
All native C++ WSP paths MUST remain disabled by default until stabilized:
- `services/network/public/cpp/features.cc`:
  ```cpp
  BASE_FEATURE(kWspProtocol, "WspProtocol", base::FEATURE_DISABLED_BY_DEFAULT);
  ```
- `third_party/blink/renderer/platform/runtime_enabled_features.json5`:
  ```json5
  { name: "WspProtocol", status: "experimental" }
  ```
- Launch flag: `--enable-features=WspProtocol`

---

## 5. Reproducible CI Build Pipeline Requirements

Building a full `imputnet/helium` + WSP C++ binary is intended for dedicated CI build runners (e.g., GitHub Actions large runners or bare-metal build servers), not interactive developer laptops:

1. **Hardware Envelope:** 16–64 CPU cores, 32–64 GB RAM, 250+ GB free NVMe SSD.
2. **Source Sync:** Pin exact Chromium milestone tag + `imputnet/helium` commit SHA in `PINNED_REVISION.md`.
3. **Patch Application:**
   - Apply `ungoogled-chromium` patch series.
   - Apply `imputnet/helium` UI/privacy patch series.
   - Apply `wsp-protocol` `net/` + `services/network/` + `chrome/browser/ui/` patch series.
4. **Build Configuration (`args.gn`):**
   ```gn
   is_official_build = true
   is_debug = false
   symbol_level = 0
   enable_nacl = false
   proprietary_codecs = false
   enable_rust = true
   ```
5. **Verification Gates Before Release:**
   - Differential conformance test suite: Rust `wsp` vs. C++ `services/network/wsp` vs. TS `sdk/ts/wsp-codec.mjs` against `vectors/wire_vectors.json`.
   - ClusterFuzz / `libFuzzer` target on `WireFrameV1` + `DeflateStream` C-ABI entrypoints (0 crashes, 0 OOMs).
   - Automated Browser Tests verifying `X25519MLKEM768` observation, `NetworkIsolationKey` partitioning, CSP `connect-src` blocking, and `chrome://wsp-proof` / `chrome://wsp-security` WebUI rendering.
   - Note: A custom fork is an independent engineering deliverable and does not imply upstream Chromium / Blink vendor adoption (which requires the full W3C / Blink Launch Process: Intent to Prototype → Origin Trial → Intent to Ship).
