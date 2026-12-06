# Security Policy — WSP Protocol (`wsp/1` & `WSP-TP`)

## 1. Supported Versions & Security Scope

Security fixes are actively maintained for the following components in this repository:

| Component | Version / ABI | Security Status |
| --- | --- | --- |
| Core Rust Crates (`wsp-varint`, `wsp-wire`, `wsp-compress`, `wsp-sec`, `wsp-scheduler`, `wsp-transport`) | `0.1.x` | Supported (`#![forbid(unsafe_code)]`) |
| Reference Rust Engine & C-ABI Shared Library (`wsp.dll` / `libwsp.so` / `libwsp.dylib`) | `wsp/1` (`0x02`), C-ABI `0x00010002` | Supported |
| Universal 14-Language SDKs (`sdk/*`) | `1.0.x` | Supported |
| WSP Desktop Browser (`helium-browser/`) | `1.0.x` (Electron 45 / Chromium) | Supported |
| Frozen Phase 0 Compatibility Wire Format (`wsp-lab/0`, `0x01`) | `0x01` | Security fixes only |

---

## 2. Cryptographic Guarantees

All cryptographic primitives in WSP rely on standardized, audited algorithms and fail-closed verification:

1. **Post-Quantum Hybrid Transport Key Exchange:**
   - **QUIC (`wsp/1`) & Browser TLS 1.3:** Hybrid `X25519MLKEM768` (NIST FIPS 203 ML-KEM-768 combined with X25519) paired with TLS 1.3 `TLS13_AES_256_GCM_SHA384` via `rustls` + `aws-lc-rs` (fail-closed PQ provider).
   - **Greenfield UDP Transport (`WSP-TP`):** 1-RTT hybrid `X25519 + ML-KEM-768` key exchange with AEAD per-packet encryption and key-epoch rotation.
2. **Post-Quantum & Classical Capability Tokens (`wsp1.*`):**
   - Supports NIST FIPS 204 **`ML-DSA-65`** and **`Hybrid-Ed25519-ML-DSA-65`** (via `fips204` + `ring`), as well as `EdDSA` and `HS256`.
   - Enforces token expiration, tenant/principal binding, `jti` anti-replay tracking, and immediate epoch-based revocation (`REVOKED`).
3. **Per-Frame Authenticated MAC:**
   - Derives a 32-byte session frame key via HKDF-SHA256: `salt = session_id || auth_epoch_be`, `info = "wsp1-frame-mac"`.
   - Computes a 16-byte truncated HMAC-SHA256 tag bound to transmission direction (`ClientToServer = 0x01`, `ServerToClient = 0x02`) and verifies tags in constant time to block forgery, cross-direction reflection, and MAC-stripping downgrades.
4. **Compression & Parser Hardening:**
   - **CRIME/BREACH Defense:** `MsgType::Auth` (`0x01`) frames are **forbidden** from compression on both encode and decode (`INVALID_FRAME`).
   - **Decompression-Bomb Guard:** Pure-Rust and pure-JS RFC 1951 (`deflate-raw`) decoders enforce continuous `maxDecodedBytes` (default `262,144` bytes) limits *during* inflation — never allocating unbounded buffers.
   - **Pre-Allocation Bounds & Canonical Wire Parsing:** Length headers are validated before allocation (rejecting malicious 2 GiB headers immediately with `FRAME_TOO_LARGE` / `PAYLOAD_TOO_LARGE`), ULEB128 varints reject overlong/non-minimal/overflow/`>10`-byte encodings, nonzero reserved flag bits (`0x40`/`0x80`) are rejected, JSON nesting depth is capped at `16`, and unknown required extensions (bit 15 set) fail closed with `UNSUPPORTED_REQUIRED_FEATURE`.

---

## 3. Memory Safety & Zero-`unsafe` Guarantee

We maintain a strict, compiler-enforced boundary around memory safety:

- **100% `#![forbid(unsafe_code)]` Core Crates:** All six standalone protocol crates (`wsp-varint`, `wsp-wire`, `wsp-compress`, `wsp-sec`, `wsp-scheduler`, and `wsp-transport`) compile with `#![forbid(unsafe_code)]`. No unsafe Rust exists anywhere in varint parsing, wire framing, quote/position delta encoding, RFC 1951 compression/decompression, capability/MAC security primitives, anti-HOL scheduling, Cauchy GF(256) FEC, or GDVC congestion control.
- **Zero `unsafe` in Root Rust Protocol Modules:** All pure-Rust modules under `src/` (`src/codec/`, `src/bindings/`, `src/auth.rs`, `src/tls.rs`, `src/engine.rs`, `src/storage.rs`, `src/contract.rs`, `src/dashboard.rs`) contain zero `unsafe` blocks.
- **Isolated C-ABI FFI Boundary (`src/ffi.rs`):** The **only** `unsafe` blocks in the entire Rust codebase reside inside `src/ffi.rs` to bridge the 24 `extern "C"` symbols declared in `sdk/c/wsp.h`. Every C-ABI entry point enforces:
  1. Explicit `NULL` pointer rejection (`WSP_ERR_NULL_PTR = -1`),
  2. Caller output-buffer capacity checks (`WSP_ERR_CAP_TOO_SMALL = -2`) before writing,
  3. Strict opaque pointer ownership (`Box::into_raw` / `Box::from_raw` paired `*_close` functions, safe on `NULL`), and
  4. `std::panic::catch_unwind` panic fences so a Rust panic can never unwind across the C ABI boundary.
- **Managed SDK Safety:** The C# / .NET 8 SDK (`sdk/csharp/Wsp.Sdk.csproj`) compiles with `<AllowUnsafeBlocks>false</AllowUnsafeBlocks>` and `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.

---

## 4. Honest Threat Model & Non-Goals

### In Scope (Defended)
- **Harvest-Now, Decrypt-Later (HNDL) Quantum Adversaries:** Mitigated by hybrid `X25519MLKEM768` transport key exchange and `Hybrid-Ed25519-ML-DSA-65` capability signatures (security holds if *either* classical or post-quantum assumptions remain unbroken).
- **Active Network MITM, Tampering, Replay, and Reflection:** Mitigated by strict fail-closed TLS/QUIC certificate verification, per-frame direction-bound HMAC-SHA256 tags, `jti` replay caches, and `allowFallback: false` no-silent-downgrade enforcement.
- **Untrusted / Adversarial Wire Inputs & DoS:** Mitigated by zero-`unsafe` parsing, pre-allocation frame limits, streaming decompression-bomb guards, JSON depth caps, and 3-lane preemptive scheduling (Control > Interactive > Bulk) preventing bulk snapshot starvation.
- **Desktop Browser Isolation (`helium-browser/`):** Every content tab runs in an isolated `WebContentsView` with `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, container session partitioning (including ephemeral memory-only `pq-vault`), trusted-sender IPC gating, and SPKI SHA-256 certificate pinning **restricted exclusively to loopback `127.0.0.1:<tlsPort>`** while all public websites remain under full Chromium WebPKI verification.

### Out of Scope / Honest Limitations (Not Defended)
- **Compromised Host OS, Kernel, or Local Root Attacker:** WSP cannot protect secrets held in process memory if the host OS or user account is already compromised.
- **Stolen Active Credentials Prior to Revocation:** A leaked `wsp1.*` token remains valid until expiry or explicit epoch revocation by the issuer.
- **Global Passive Traffic Analysis:** WSP does not implement constant-rate dummy traffic or onion routing; packet sizes and inter-arrival timing on the wire are observable to network-level observers.
- **Third-Party Native Cryptographic Implementation Bugs:** Hardware microarchitectural side channels or defects inside upstream crypto primitives (`aws-lc-rs`, `ring`, `fips204`, BoringSSL) are inherited from upstream and tracked via timely dependency updates.
- **Local Development Loopback HTTP Bridge (`127.0.0.1:8090`):** The demo dashboard HTTP bridge is strictly bound to loopback (`127.0.0.1`) for local developer telemetry and fallback; production deployments must terminate exclusively on authenticated PQ TLS 1.3 / QUIC / `WSP-TP` endpoints.
- **Formal Machine-Checked Proofs:** Protocol invariants are validated by extensive unit, property, fuzz, fault-injection, and scale tests, not yet by machine-checked formal verification (e.g., Tamarin/ProVerif/Coq).

---

## 5. Vulnerability Disclosure & Reporting

**Please do NOT open public GitHub issues for suspected security vulnerabilities.**

### How to Report
- **Preferred:** Submit a private report via **GitHub Security Advisories** ("Report a vulnerability" under the repository **Security** tab).
- **Email:** Send an encrypted or plain report to `security@wsp-protocol.org` with subject `[WSP Security] <concise summary>`.

### What to Include
- Affected component(s) (crate name, C-ABI symbol, SDK language, or browser module) and commit/version.
- Clear reproduction steps, minimal proof-of-concept (or hex-encoded wire vector), and observed vs. expected behavior.
- Impact assessment (e.g., auth bypass, DoS/OOM, panic across FFI, downgrade, information leak).

### Response Timeline & Coordinated Disclosure
- **Acknowledgement:** Within **48 hours** of receipt.
- **Initial Triage & Severity Assessment:** Within **7 calendar days**.
- **Fix & Advisory Coordination:** Target remediation within **30 days** for critical/high issues and coordinated public disclosure within **90 days** (or earlier once patched releases are available).
- **Safe Harbor:** Good-faith security research conducted against local or self-hosted instances of WSP in accordance with this policy will be treated as authorized research and credited in release advisories (unless anonymity is requested).
