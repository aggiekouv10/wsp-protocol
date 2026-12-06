<div align="center">

# WSP-TP (`wsp-transport`) & WSP/1

### Post-Quantum, Zero-Drop, Erasure-Coded Transport Protocol & Universal HTTP / AI-Streaming Replacement

[![CI](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/ci.yml)
[![Security Audit](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/security.yml/badge.svg)](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/aggiekouv10/wsp-protocol?style=flat-square&color=0ea5e9)](https://github.com/aggiekouv10/wsp-protocol/releases/latest)
[![Safety](https://img.shields.io/badge/unsafe__code-forbid%20(6%2F6%20crates)-10b981?style=flat-square)](#security--formal-verification)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-FIPS%20203%20ML--KEM--768%20%2B%20FIPS%20204%20ML--DSA--65-6366f1?style=flat-square)](#security--formal-verification)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-f59e0b?style=flat-square)](LICENSE)

[**Download Latest Release**](https://github.com/aggiekouv10/wsp-protocol/releases/latest) · [**60-Second Quickstart**](#60-second-quickstart) · [**14-Language SDKs**](sdk/README.md) · [**Auditor's Guide**](AUDIT_GUIDE.md) · [**Formal Specs**](docs/formal/) · [**Security Policy**](SECURITY.md)

</div>

---

## Overview

**WSP-TP** is a greenfield, **`#![forbid(unsafe_code)]`** Rust transport protocol, **universal HTTP/gRPC/SSE/WebSocket drop-in replacement**, and **32-export C-ABI v1.3 native library** built to eliminate the structural bottlenecks of TCP, HTTP/2, HTTP/3, QUIC v1, and SSE:

- **Zero-Drop Connection Immortality (`ImmortalSessionMesh` + `WIT2` KMS Tickets):** Predictive 2-state HMM blackout detection (`PredictiveMultipathBlackoutOracle`) triggers Make-Before-Break dual-path mirroring across primary/backup UDP and zero-downgrade **Post-Quantum encrypted TCP fallback** (`X25519 + ML-KEM-768 + AES-256-GCM`). Stateless AEAD-sealed `WIT2` tickets with rolling KMS key rotation (`ImmortalKeyRing`) resume active sessions seamlessly across server pod crashes.
- **Zero-RTT-Wait Erasure Recovery:** Systematic **Cauchy GF(256) FEC**, **HM-BFEC**, and **SW-RLNC** reconstruct lost packets in zero extra RTTs rather than stalling for 1–2 RTTs on wireless/5G drops.
- **Full Post-Quantum & AI Privacy Stack:** 1-RTT hybrid **`X25519 + NIST FIPS 203 ML-KEM-768`**, **`NIST FIPS 204 ML-DSA-65`** server identity authentication, continuous **`PqDoubleRatchet`** 1-step quantum self-healing, and **`PrivacyShaper`** (Padmé-Geodesic length quantization + $\varepsilon$-DP Laplace timing jitter defending against token-length side channels).
- **Built for AI IDEs, Autonomous Agents & Universal HTTP:** 4-lane preemptive **`UnifiedAgentMux`** (16–32 concurrent agents over one PQ connection with zero HoL blocking), **`ContextMerkleDeltaCodec`** (Gear CDC + KV-block wire cache), 12-byte Lane-0 **`CancelEpoch`**, **`ZipfBpeRansCodec`**, **`LzRansSuperCodec`** (4-mode MDL beating DEFLATE across all 4 data classes), and **`UniversalHttpBridge`** (64-header semantic framing with built-in HTTP request smuggling & CRLF rejection).

---

## Install Production Builds

Pre-built production archives with SHA-256 checksums (`SHA256SUMS.txt`) are published on [**GitHub Releases**](https://github.com/aggiekouv10/wsp-protocol/releases/latest) for **Linux x64**, **macOS (Apple Silicon & Intel)**, and **Windows x64**:

- **CLI + Native C-ABI Library (`wsp` + `libwsp` / `wsp.dll` + `wsp.h`):** `wsp-{linux-x64,macos-arm64,macos-x64}.tar.gz` / `wsp-windows-x64.zip`
- **Desktop Browser (`WSP`):** `WSP-Browser-{linux-x64,macos-arm64,macos-x64}.tar.gz` / `WSP-Browser-windows-x64.zip`
- **Packaged SDKs:** Python wheel (`wsp_protocol-*.whl`), npm/ESM (`wsp-protocol-sdk-*.tgz`), Java 22 Panama JAR (`wsp-sdk-*.jar`), C#/.NET NuGet (`Wsp.Protocol.Sdk.*.nupkg`), plus Go, C99, C++20, Kotlin, Swift, Dart/Flutter, Zig, Ruby, and PHP in [`sdk/`](sdk/).

### Build From Source (Rust Stable)

```bash
git clone https://github.com/aggiekouv10/wsp-protocol.git
cd wsp-protocol
cargo build --release
```

---

## 60-Second Quickstart

Drop `wsp` in front of any existing HTTP, REST, gRPC, WebSocket, or OpenAI-compatible AI stack with **zero application rewrites**:

```bash
# 1. Run built-in Post-Quantum, Codec, Privacy, Kalman, and Shannon self-diagnostics
wsp doctor

# 2. Accelerate ANY existing HTTP / REST / gRPC / TCP service (UDP + PQ-TCP fallback)
# Server edge:
wsp serve --listen 0.0.0.0:4430 --tcp-fallback 0.0.0.0:4431 --upstream 127.0.0.1:8000
# Client edge (point any unmodified client to 127.0.0.1:9000):
wsp tunnel --listen 127.0.0.1:9000 --remote <host>:4430 --tcp-fallback <host>:4431

# 3. Drop-in OpenAI `/v1/chat/completions` SSE gateway with Whisper-Leak protection
wsp ai-gateway --listen 127.0.0.1:11434 --remote local --privacy-shaper
```

---

## Architecture

```mermaid
flowchart LR
    subgraph Apps["Unmodified HTTP Apps, AI IDEs & 14-Language SDKs"]
        HTTP["HTTP/1.1 · HTTP/2 · REST · gRPC · WebSocket"] --> Bridge["UniversalHttpBridge\n(64-Header Dict + Smuggling Guard)"]
        AI["OpenAI SDK · Cursor · Antigravity · Multi-Agent Swarms"] --> Mux["UnifiedAgentMux\n(4-Lane Preemptive + ContextMerkleDelta + 12B CancelEpoch)"]
    end

    subgraph Core["WSP-TP Safe-Rust Core (#![forbid(unsafe_code)])"]
        Bridge --> Codec["LzRansSuperCodec (4-Mode MDL)\n+ PrivacyShaper (Padme + eps-DP)"]
        Mux --> Codec
        Codec --> Crypto["1-RTT X25519+ML-KEM-768 · ML-DSA-65\n+ PqDoubleRatchet + WIT2 KMS KeyRing"]
        Crypto --> Wire["Cauchy GF(256) FEC · SW-RLNC\n+ KalmanPade RTT · H-GDVC"]
    end

    subgraph Mesh["Zero-Drop ImmortalSessionMesh"]
        Wire --> Oracle["PredictiveMultipathBlackoutOracle\n(2-State HMM Make-Before-Break)"]
        Oracle -->|Primary / Backup| UDP["Native WSP-TP UDP"]
        Oracle -->|Firewall Fallback| PQTCP["Zero-Downgrade PQ-Encrypted TCP\n(X25519 + ML-KEM-768 + AES-256-GCM)"]
        UDP --> Exit["Edge Pod A / Stateless Pod B Failover\n(100B WIT2 AEAD Ticket)"]
        PQTCP --> Exit
    end
```

---

## Reproducible Benchmarks & Chaos Verification

Every benchmark below is reproducible locally via `cargo test --release --test <suite> -- --nocapture` (see [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md)).

### Head-to-Head vs `quinn` QUIC v1 & `h3` HTTP/3+SSE
*(Paired through identical deterministic `UdpImpairmentProxy` including strictly matched RFC `IW = 10`)*

| Scenario | `WSP-TP` | `quinn` QUIC v1 / `h3` SSE | Result |
|---|---:|---:|---|
| **Fair Matched `IW = 10` (`12,000 B`) — Clean 30 ms WAN** | **155.7 ms** wall · **52.7 ms** p99 | 205.8 ms wall · 205.6 ms p99 | **1.32× faster wall · 3.90× lower p99** |
| **Fair Matched `IW = 10` (`12,000 B`) — 3% Burst-Loss 100 ms WAN** | **596.0 ms** wall · **351.8 ms** p99 | 2,876.0 ms wall · 2,875.8 ms p99 | **4.83× faster wall · 8.18× lower p99** |
| **Live 250-Token AI Stream (Clean 30 ms WAN)** | Binary `AiTokenFrame` | Real `quinn + h3` SSE JSON | **3.94× faster · 90.5% fewer wire bytes** |
| **Live 250-Token AI Stream (3% Burst-Loss 100 ms WAN)** | Binary `AiTokenFrame` + FEC | Real `quinn + h3` SSE JSON | **4.04× faster · 85.4% fewer wire bytes** |
| **8-Flow Competing Bottleneck Fairness (100 Mbps, 30 ms)** | **`GDVC`: JFI = `0.9996`** (`96.6%` util) | BBR `0.4838` · CUBIC `0.9093` | **Near-ideal multi-flow fairness** |

### Core Protocol, AI-IDE, Chaos & Formal Verification Highlights

| Subsystem | Verified Capability | Reproduce Command |
|---|---|---|
| **Zero-Drop Mesh & KMS (`WIT2`)** | `50/50` hard UDP cut (`0` drops, `0.2 ms` failover), Pod A crash → Pod B resume (`1.3 ms`), live `kid 1→2→3` rotation (`6/6` post-revocation attacks blocked), `7/7` network torture pathologies | `cargo test --release --test google_scale_chaos_proof --test kms_chaos_and_stress_proof -- --nocapture` |
| **Universal HTTP Bridge** | `8/8` HTTP/REST/HTML/Binary/SSE/gRPC/WebSocket/Range/CORS lossless (`91.20%` wire savings vs HTTP/1.1, `5/5` smuggling/CRLF attacks rejected) | `cargo test --release --test google_scale_chaos_proof -- --nocapture` |
| **Unified Multi-Agent AI (`UnifiedAgentMux`)** | 16–32 concurrent agents on 1 PQ connection (`0` HoL stalls, `JFI = 1.0000`, `97.63%` wire savings), **`306.82M` tok/s** coalesced batch encode (`3.3 ns/tok`), **`0.373 ms`** 0-RTT resume | `cargo test --release --test ai_unified_agents_proof -- --nocapture` |
| **AI-IDE Context & FIM** | `ContextMerkleDeltaCodec` (`98.00%` 20-turn savings), 12B `CancelEpoch` (`92.95%` stale-token waste cut), `ZipfBpeRansCodec` (`0.84 B/token`, `98.69%` smaller than SSE) | `cargo test --release --test ide_frontier_proof -- --nocapture` |
| **Compression, Privacy & RTT** | `LzRansSuperCodec` beats DEFLATE on 4/4 regimes (`+28.29%` logprobs, `+25.60%` deltas, `+3.42%` JSON, `0 B` random expansion); `PrivacyShaper` (`-84.56%` MI); `KalmanPade` (`64.63×` better on Wi-Fi spikes) | `cargo test --release --test hyper_frontier_proof -- --nocapture` |
| **Formal Model Checker** | **`200,000`** BFS states, **`2,080,700`** transitions, **`0`** counterexamples, **`6/6`** negative security mutants caught + ProVerif & Tamarin specs in [`docs/formal/`](docs/formal/) | `cargo test --release --test formal_model_checker -- --nocapture` |

---

## Universal 14-Language SDKs (C-ABI v1.3 · `32` Exports · `0x00010003`)

All 14 languages expose live `WSP-TP` UDP, `LzRansSuperCodec`, `PrivacyShaper`, `AiTokenFrame`, and `PqDoubleRatchet` via one shared library (`libwsp.so` / `libwsp.dylib` / `wsp.dll`). See [`sdk/README.md`](sdk/README.md).

| Language | Directory | Binding | Live Measured Speed |
|---|---|---|---|
| **Rust** | [`crates/wsp-transport/`](crates/wsp-transport/) | Native `#![forbid(unsafe_code)]` | **`306.82M`** coalesced tok/s (`3.3 ns/tok`) |
| **Go** | [`sdk/go/`](sdk/go/) | Pure-Go zero-alloc (`0 B/op`) | **`92.0M`** `AiToken` encode/s · **`344.5M`** `PrivacyUnpad`/s |
| **C++20** | [`sdk/cpp/`](sdk/cpp/) | Header-only RAII → `libwsp` | **`11.62M`** `AiToken` roundtrips/s (`/W4 /WX`) |
| **C# / .NET** | [`sdk/csharp/`](sdk/csharp/) | Safe `Span<byte>` + `stackalloc` P/Invoke | **`8.51M`** `AiToken` roundtrips/s · **`45.9 MB/s`** `SuperCodec` |
| **Java 22+ Panama** | [`sdk/java/`](sdk/java/) | Zero-JNI `MemorySegment` FFM | **`7.64M`** `AiToken` roundtrips/s · **`47.1 MB/s`** `SuperCodec` |
| **TypeScript / JS** | [`sdk/ts/`](sdk/ts/) | Zero-dep ESM (`33.47 KiB` gzip) | **`27.60M`** `CancelEpoch`/s · **`1.34M`** `AiToken`/s |
| **Python 3** | [`sdk/python/`](sdk/python/) | Zero-dep `ctypes` → `libwsp` | Verified live ABI v1.3 + live PQ UDP echoes |
| **C99** | [`sdk/c/wsp.h`](sdk/c/wsp.h) | Canonical 32-export header | Exact 32-to-32 parity with [`src/ffi.rs`](src/ffi.rs) |
| **Kotlin · Swift · Dart · Zig · Ruby · PHP** | [`sdk/`](sdk/) | Native FFM / C-Interop / `dart:ffi` / `extern "c"` / Fiddle / `FFI::cdef` | Full **32/32** C-ABI v1.3 parity (SwiftPM verified on macOS CI) |

---

## Security & Formal Verification

- **`#![forbid(unsafe_code)]`** enforced across all 6 core crates (`crates/wsp-*`), with FFI pointer safety isolated inside `catch_unwind`-guarded [`src/ffi.rs`](src/ffi.rs).
- **Zero Warnings & Zero CVEs:** Enforced continuously via [`.github/workflows/security.yml`](.github/workflows/security.yml) (`cargo clippy --workspace --all-targets -- -D warnings` + `cargo audit --file Cargo.lock`).
- **Formal Specifications:** Symbolic models in [`docs/formal/wsp_tp_handshake_and_ratchet.pv`](docs/formal/wsp_tp_handshake_and_ratchet.pv) (ProVerif) and [`docs/formal/wsp_tp_immortal_kms.spthy`](docs/formal/wsp_tp_immortal_kms.spthy) (Tamarin) paired with [`tests/formal_model_checker.rs`](tests/formal_model_checker.rs).
- **Audit Scope Disclosure:** All benchmarks execute on real OS sockets and deterministic local impairment proxies; see [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md) for independent audit commands and pre-Tier-1 field-deployment considerations.

---

## Documentation

- [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md) — Independent Security & Benchmark Auditor's Handbook
- [`docs/WSP_TRANSPORT_PROTOCOL.md`](docs/WSP_TRANSPORT_PROTOCOL.md) — Core `WSP-TP` Wire, FEC, GDVC & PQ Specification
- [`docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md`](docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md) — Zero-Drop `ImmortalSessionMesh`, `UniversalHttpBridge` & Blackout Oracle
- [`docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md`](docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md) — Formal Verification Models, `WIT2` KMS Rolling Rotation & Equations 18–20
- [`docs/WSP_FRONTIER_MATHEMATICS.md`](docs/WSP_FRONTIER_MATHEMATICS.md) & [`docs/WSP_HYPER_FRONTIER_RESEARCH.md`](docs/WSP_HYPER_FRONTIER_RESEARCH.md) — Mathematical Breakthroughs 1–9
- [`docs/MASS_ADOPTION_ARCHITECTURE.md`](docs/MASS_ADOPTION_ARCHITECTURE.md) & [`docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md`](docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md) — Deployment & 14-Language SDK Benchmarks

---

## License

Dual-licensed under **MIT** OR **Apache-2.0** — see [`LICENSE`](LICENSE). Contributions welcome via [`CONTRIBUTING.md`](CONTRIBUTING.md).
