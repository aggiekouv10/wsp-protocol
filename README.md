<div align="center">

# WSP-TP (`wsp-transport`) & WSP/1

**Post-Quantum, Erasure-Coded Transport Protocol, HTTP/AI Edge Tunnel, and 14-Language C-ABI v1.3 Runtime**

[![CI](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/ci.yml)
[![Security Audit](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/security.yml/badge.svg)](https://github.com/aggiekouv10/wsp-protocol/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aggiekouv10/wsp-protocol/badge)](https://scorecard.dev/viewer/?uri=github.com/aggiekouv10/wsp-protocol)
[![Release](https://img.shields.io/github/v/release/aggiekouv10/wsp-protocol?style=flat-square&color=0ea5e9)](https://github.com/aggiekouv10/wsp-protocol/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/aggiekouv10/wsp-protocol/sdk/go.svg)](https://pkg.go.dev/github.com/aggiekouv10/wsp-protocol/sdk/go)
[![Safety](https://img.shields.io/badge/unsafe__code-forbid%20(6%2F6%20crates)-10b981?style=flat-square)](#security--current-limitations)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-f59e0b?style=flat-square)](LICENSE)

[**Docs & Benchmarks Portal**](https://aggiekouv10.github.io/wsp-protocol/) · [**IETF-Style Draft Spec**](docs/draft-wsp-tp-00.md) · [**Install**](#install) · [**14-Language SDKs**](#multi-language-sdks) · [**Auditor's Guide**](AUDIT_GUIDE.md) · [**Formal Specs**](docs/formal/)

</div>

---

## Overview

`wsp-protocol` implements **WSP-TP**, a memory-safe (`#![forbid(unsafe_code)]` across all 6 core crates) Rust transport protocol and **WSP/1** binary wire runtime designed for high-loss wireless WANs, low-latency LLM/agent token streaming, and drop-in HTTP/TCP acceleration:

- **Hybrid Post-Quantum Cryptography:** 1-RTT `X25519 + NIST FIPS 203 ML-KEM-768` key exchange, `NIST FIPS 204 ML-DSA-65` server authentication, `AES-256-GCM` / `ChaCha20-Poly1305` packet AEAD, optional continuous `PqDoubleRatchet` re-keying, and zero-downgrade PQ-encrypted TCP fallback when UDP is blocked.
- **Zero-Extra-RTT Erasure Recovery & RFC 8985 TLP:** Systematic Cauchy GF(256) FEC (with a fused dual-row safe-Rust kernel), sliding-window RLNC (`SW-RLNC`), RFC 8985 Tail-Loss Probing (TLP), and unbiased Kalman erasure estimation recover packet loss inline without waiting 1–2 RTTs for ARQ retransmission.
- **Session Continuity & Failover (`ImmortalSessionMesh` + `WIT2`):** 2-state HMM path-loss detector (`PredictiveMultipathBlackoutOracle`) mirrors traffic onto backup UDP or PQ-TCP paths before hard cuts; stateless 100-byte AEAD `WIT2` tickets with rolling KMS key rings (`ImmortalKeyRing`) resume sessions across backend restarts.
- **AI Streaming & HTTP/1.1–3 Bridge:** Preemptive 4-lane multiplexing (`UnifiedAgentMux`), Gear-CDC incremental context delta coding (`ContextMerkleDeltaCodec`), 12-byte Lane-0 cancellation (`CancelEpoch`), 4-mode MDL compression (`LzRansSuperCodec`), Padmé-Geodesic + ε-DP traffic shaping (`PrivacyShaper`), and strict HTTP framing with `CL.TE`/`TE.CL`/CRLF smuggling rejection (`UniversalHttpBridge`).

---

## Benchmarks

All results below were measured locally on a single machine with real OS sockets (`127.0.0.1`) routed through a deterministic seeded `UdpImpairmentProxy`.

- **Environment:** Intel Core i9-14900K (32 logical threads), Windows 11 x64 (`10.0.26300`), `rustc 1.91.1 (ed61e7d7e)`, `--release`
- **Reproduce all tables below in ~9 seconds:**
  ```bash
  cargo test --release --test production_conformance_and_bench -- --nocapture --test-threads=1
  ```

### 1. Matched-IW10 WAN Matrix: `WSP-TP` vs `quinn` QUIC v1

To remove initial-congestion-window bias, both `WSP-TP` (`WspTpConfig::fair_iw10()`) and `quinn 0.11` QUIC v1 start at the RFC 9002 initial window (`IW = 10`, `12,000 B`) and transfer the exact same **96 KB** burst (`120 × 800 B` messages) over the same seeded impairment proxy.

| Network Profile | `WSP-TP` Wall | `quinn` QUIC Wall | Speedup | `WSP-TP` p50 / p95 / p99 | `quinn` p50 / p95 / p99 | p99 Ratio | Goodput (`WSP` vs `QUIC`) | Wire Bytes (`WSP` vs `QUIC`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **30 ms RTT, 0% loss** (Clean WAN) | **217.4 ms** | 248.6 ms | **1.14×** | 47.1 / 61.5 / **61.5 ms** | 170.0 / 248.4 / 248.4 ms | **4.04×** | **3.53** vs 3.09 Mbps | `100.4 KB` vs `100.4 KB` |
| **50 ms RTT, 1% loss** (Wi-Fi) | **310.5 ms** | 769.4 ms | **2.48×** | 61.9 / 125.4 / **184.7 ms** | 372.0 / 769.2 / 769.2 ms | **4.16×** | **2.47** vs 1.00 Mbps | `153.0 KB` vs `106.2 KB` |
| **100 ms RTT, 3% burst** (Mobile 5G) | **616.8 ms** | 1,230.5 ms | **1.99×** | 123.1 / 246.6 / **493.3 ms** | 461.0 / 1,139.1 / 1,230.4 ms | **2.49×** | **1.25** vs 0.62 Mbps | `172.6 KB` vs `118.1 KB` |
| **100 ms RTT, 5% burst** (Congested) | **496.5 ms** | 1,887.0 ms | **3.80×** | 122.4 / 250.8 / **250.9 ms** | 706.5 / 1,762.1 / 1,886.8 ms | **7.52×** | **1.55** vs 0.41 Mbps | `168.2 KB` vs `111.1 KB` |

> **Bandwidth vs. Latency Trade-off:** On the 0% loss profile, FEC turns off automatically and wire usage matches `quinn` (`100.4 KB` vs `100.4 KB`). On 1%–5% lossy links, `WSP-TP` emits proactive Cauchy GF(256) repair shards (`+44%` to `+51%` wire bytes; reduced by `28.6 KB` on Wi-Fi in v1.2.0 via RFC 8985 TLP and unbiased Kalman loss feedback) in exchange for `1.99×–3.80×` faster burst completion and `2.49×–7.52×` lower p99 latency.

### 2. Single-Core Release Microbenchmarks

Measured single-threaded (`--release --test-threads=1`, `std::hint::black_box`):

| Operation | Measured Throughput / Latency | Notes |
|---|---:|---|
| **AES-256-GCM Packet Seal + Open** (`1,200 B` payload) | **35.82 Gbps** (`268 ns`/roundtrip) | Full `PacketHeader` AAD + encrypt + decrypt |
| **Cauchy GF(256) FEC Encode** (`k=8, r=2, 1,200 B`) | **2,940.8 MiB/s** | Systematic repair-shard generation |
| **Cauchy GF(256) FEC Reconstruct** (`2` lost shards) | **2,035.9 MiB/s** | Full Gaussian inversion + shard recovery |
| **1-RTT Hybrid PQ Handshake** (`X25519 + ML-KEM-768`) | **228.2 µs** / handshake | Combined client `initiate` + server + `finish` |
| **`PqDoubleRatchet` Epoch Step** (`X25519 + ML-KEM-768`) | **307.2 µs** / epoch | Full PQ re-encapsulation encrypt + decrypt |
| **`AiTokenBatch` Coalesced Encode** (`32` tokens/pkt) | **408.95M tokens/sec** | Zero-allocation scratch buffer path |
| **`ContextMerkleDelta` Incremental Turn** (`32 KiB` file) | **254.3 MiB/s** | Gear CDC chunking + encode + decode roundtrip |

### 3. AI Token Streaming, Compression & Multi-Flow Fairness

Reproducible via `cargo test --release --test wsp_transport_vs_quic --test hyper_frontier_proof --test google_scale_chaos_proof -- --nocapture`:

| Workload | `WSP-TP` | Baseline | Measured Delta |
|---|---:|---:|---|
| **Live 250-Token AI Stream (30 ms, 0% loss)** | Binary `AiTokenFrame` | `quinn` + `h3` HTTP/3 SSE | **3.94× faster** · **90.5% fewer wire bytes** |
| **Live 250-Token AI Stream (100 ms, 3% burst)** | Binary `AiTokenFrame` + FEC | `quinn` + `h3` HTTP/3 SSE | **4.04× faster** · **85.4% fewer wire bytes** |
| **Compression (`LzRansSuperCodec` vs DEFLATE)** | 4-mode MDL (Raw / rANS / Delta-rANS / LZ-rANS) | `flate2` DEFLATE (level 6) | **+28.3%** logprobs · **+25.6%** deltas · **+3.4%** JSON · **0 B** random expansion |
| **8-Flow Competing Bottleneck (100 Mbps, 30 ms)** | `GDVC` JFI = **0.9996** (`96.6%` link util) | BBR `0.4838` · CUBIC `0.9093` | Converges without bufferbloat collapse |
| **32 Concurrent Live PQ Clients (1 Server)** | **320 isolated RPCs** | Single `WspTpServer` | **27.5 ms** total wall time, `0` cross-client leaks |

### 4. Conformance, Chaos & Formal Verification

| Suite | What It Verifies | Command |
|---|---|---|
| **Differential & Concurrency** | 102 compression cases (`0 B..32 KiB × 6` regimes, zero expansion `<= raw + 1 B`), 32 live concurrent PQ clients, 4-profile WAN matrix | `cargo test --release --test production_conformance_and_bench -- --nocapture` |
| **Formal Model Checker** | 200,000 BFS states, 2,080,700 transitions, `0` invariant violations, `6/6` negative security mutants caught + ProVerif/Tamarin specs in [`docs/formal/`](docs/formal/) | `cargo test --release --test formal_model_checker -- --nocapture` |
| **Live Network Chaos & HTTP** | Hard UDP cut → PQ-TCP failover (`0` drops), Pod A crash → Pod B `WIT2` resume, 30% dup storm, 500 ms blackout, `8/8` HTTP/gRPC/WS lossless, `5/5` smuggling attacks blocked | `cargo test --release --test google_scale_chaos_proof -- --nocapture` |
| **KMS Rolling Rotation & Swarm** | Live `kid 1→2→3` key rotation under chaos, `6/6` post-revocation replays rejected, 32-agent preemptive mux (`0` HoL stalls) | `cargo test --release --test kms_chaos_and_stress_proof -- --nocapture` |

---

## Install

### One-Line Verified Binary Installer (SHA-256 Checked)

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/aggiekouv10/wsp-protocol/main/packaging/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/aggiekouv10/wsp-protocol/main/packaging/install.ps1 | iex
```

### Docker (GitHub Container Registry)

```bash
docker run --rm ghcr.io/aggiekouv10/wsp-protocol:latest doctor
```

### Homebrew (macOS / Linux)

```bash
brew install --formula https://raw.githubusercontent.com/aggiekouv10/wsp-protocol/main/packaging/homebrew/wsp.rb
```

### Go Module (`pkg.go.dev`)

```bash
go get github.com/aggiekouv10/wsp-protocol/sdk/go@v1.2.0
```

### GitHub Packages (TypeScript/ESM npm & C#/.NET NuGet)

```bash
# TypeScript / JavaScript ESM (@aggiekouv10/wsp-sdk)
npm install @aggiekouv10/wsp-sdk --registry=https://npm.pkg.github.com

# C# / .NET 8 (Wsp.Protocol.Sdk)
dotnet add package Wsp.Protocol.Sdk --source https://nuget.pkg.github.com/aggiekouv10/index.json
```

### Pre-Built Archives & Source Build

Pre-built tarballs/zips with `SHA256SUMS.txt` (CLI, `libwsp` C-ABI shared library + `wsp.h`, Python wheel, Java 22 Panama JAR, and desktop browser bundles) are published on [**GitHub Releases**](https://github.com/aggiekouv10/wsp-protocol/releases/latest).

To build from source (Rust stable):
```bash
git clone https://github.com/aggiekouv10/wsp-protocol.git
cd wsp-protocol
cargo build --release
```

---

## Quickstart

Drop `wsp` in front of an existing HTTP, REST, gRPC, WebSocket, or OpenAI-compatible backend without changing application code:

```bash
# 1. Run built-in PQ crypto, codec, privacy shaper, and Kalman RTT self-checks
wsp doctor

# 2. Tunnel an existing HTTP / gRPC / TCP service over WSP-TP (with automatic PQ-TCP fallback)
# Server edge:
wsp serve --listen 0.0.0.0:4430 --tcp-fallback 0.0.0.0:4431 --upstream 127.0.0.1:8000
# Client edge (point any unmodified client at 127.0.0.1:9000):
wsp tunnel --listen 127.0.0.1:9000 --remote <host>:4430 --tcp-fallback <host>:4431

# 3. Run a drop-in OpenAI `/v1/chat/completions` SSE gateway with Padme + eps-DP privacy shaping
wsp ai-gateway --listen 127.0.0.1:11434 --remote local --privacy-shaper
```

---

## Multi-Language SDKs

All 14 SDKs share the canonical **32-export C-ABI v1.3** (`0x00010003`, [`sdk/c/wsp.h`](sdk/c/wsp.h)) or zero-dependency native wire implementations verified against [`vectors/wire_vectors.json`](vectors/wire_vectors.json). See [`sdk/README.md`](sdk/README.md).

| Language | Path | Binding | Measured Codec / ABI Throughput |
|---|---|---|---|
| **Rust** | [`crates/wsp-transport/`](crates/wsp-transport/) | Native `#![forbid(unsafe_code)]` | `408.95M` coalesced tok/s (`AiTokenBatch`) |
| **Go** | [`sdk/go/`](sdk/go/) | Pure-Go zero-alloc (`0 B/op`) | `92.0M` `AiToken` enc/s · `344.5M` `PrivacyUnpad`/s |
| **C++20** | [`sdk/cpp/`](sdk/cpp/) | Header-only RAII → `libwsp` | `11.62M` `AiToken` roundtrips/s (`/W4 /WX`) |
| **C# / .NET 8** | [`sdk/csharp/`](sdk/csharp/) | `Span<byte>` + `stackalloc` P/Invoke | `8.51M` `AiToken` roundtrips/s · `45.9 MB/s` `SuperCodec` |
| **Java 22 Panama** | [`sdk/java/`](sdk/java/) | Zero-JNI `MemorySegment` FFM | `7.64M` `AiToken` roundtrips/s · `47.1 MB/s` `SuperCodec` |
| **TypeScript / JS** | [`sdk/ts/`](sdk/ts/) | Zero-dep ESM (`33.47 KiB` gzip) | `31.30M` `CancelEpoch`/s · `1.44M` `AiToken`/s |
| **Python 3** | [`sdk/python/`](sdk/python/) | Zero-dep `ctypes` → `libwsp` | Full C-ABI v1.3 + live PQ UDP verified in CI |
| **C99** | [`sdk/c/wsp.h`](sdk/c/wsp.h) | Canonical 32-export C header | 32/32 parity with [`src/ffi.rs`](src/ffi.rs) |
| **Kotlin · Swift · Dart · Zig · Ruby · PHP** | [`sdk/`](sdk/) | Native FFI / C-Interop bindings | 32/32 C-ABI v1.3 parity (SwiftPM verified on macOS CI) |

---

## Architecture

```mermaid
flowchart LR
    subgraph Apps["HTTP Services, AI IDEs & 14-Language SDKs"]
        HTTP["HTTP/1.1 · HTTP/2 · REST · gRPC · WebSocket"] --> Bridge["UniversalHttpBridge\n(64-Header Dict + Smuggling Guard)"]
        AI["OpenAI SDK · AI IDEs · Multi-Agent Swarms"] --> Mux["UnifiedAgentMux\n(4-Lane Preemptive + ContextMerkleDelta + 12B CancelEpoch)"]
    end

    subgraph Core["WSP-TP Safe-Rust Core (#![forbid(unsafe_code)])"]
        Bridge --> Codec["LzRansSuperCodec (4-Mode MDL)\n+ PrivacyShaper (Padme + eps-DP)"]
        Mux --> Codec
        Codec --> Crypto["1-RTT X25519+ML-KEM-768 · ML-DSA-65\n+ PqDoubleRatchet + WIT2 KMS KeyRing"]
        Crypto --> Wire["Cauchy GF(256) FEC · SW-RLNC\n+ KalmanPade RTT · H-GDVC"]
    end

    subgraph Mesh["ImmortalSessionMesh"]
        Wire --> Oracle["PredictiveMultipathBlackoutOracle\n(2-State HMM Make-Before-Break)"]
        Oracle -->|Primary / Backup| UDP["Native WSP-TP UDP"]
        Oracle -->|UDP Blocked| PQTCP["PQ-Encrypted TCP Fallback\n(X25519 + ML-KEM-768 + AES-256-GCM)"]
        UDP --> Exit["Edge Pod A / Stateless Pod B Failover\n(100B WIT2 AEAD Ticket)"]
        PQTCP --> Exit
    end
```

---

## Security & Current Limitations

- **Memory Safety:** `#![forbid(unsafe_code)]` is enforced on all 6 core crates (`wsp-varint`, `wsp-wire`, `wsp-compress`, `wsp-sec`, `wsp-scheduler`, `wsp-transport`). All FFI `unsafe` code is isolated to [`src/ffi.rs`](src/ffi.rs) behind null checks, explicit bounds checks, and `catch_unwind`.
- **CI & Supply-Chain Gates:** Every push runs 23 cross-platform CI jobs (Linux, macOS arm64/x64, Windows), [`security.yml`](.github/workflows/security.yml) (`clippy --workspace --all-targets -- -D warnings`, `cargo audit`, formal BFS model checker, KMS chaos, conformance tests), [`codeql.yml`](.github/workflows/codeql.yml) static analysis (Rust, Go, TS, Python), [`scorecard.yml`](.github/workflows/scorecard.yml) (OpenSSF Scorecard), weekly Dependabot updates, and **SLSA Build Provenance Attestations** on all release artifacts.
- **Current Limitations (Transparent Audit Scope):**
  1. **No External Cryptographic Audit Yet:** Core primitives delegate to `ring`, `aws-lc-rs`, and `fips204`, and symbolic ProVerif/Tamarin models exist in [`docs/formal/`](docs/formal/), but independent third-party cryptographic review and external `proverif`/`tamarin-prover` runs remain open pre-Tier-1 gates.
  2. **Simulated WAN Impairments:** Published WAN numbers run over real OS UDP/TCP sockets through deterministic local impairment proxies, not yet across multi-continent public ISP/5G shadow deployments.
  3. **External KMS Distribution:** `ImmortalKeyRing` and `KmsEpochPolicy` handle multi-key rolling rotation and revocation in-process; production clusters should wire Vault/KMS/SPIFFE distribution into `rotate_cluster_key` / `revoke_cluster_keys_before`.

See [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md) and [`SECURITY.md`](SECURITY.md) for detailed audit instructions and vulnerability reporting.

---

## Documentation

- [**Live Docs & Benchmark Portal**](https://aggiekouv10.github.io/wsp-protocol/) — GitHub Pages overview & specification mirror
- [`docs/draft-wsp-tp-00.md`](docs/draft-wsp-tp-00.md) — IETF Internet-Draft style wire specification
- [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md) — Independent security & benchmark verification handbook
- [`docs/WSP_TRANSPORT_PROTOCOL.md`](docs/WSP_TRANSPORT_PROTOCOL.md) — `WSP-TP` wire format, Cauchy FEC, GDVC & PQ handshake specification
- [`docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md`](docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md) — `ImmortalSessionMesh`, `UniversalHttpBridge` & blackout oracle
- [`docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md`](docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md) — Formal verification models & `WIT2` KMS key ring
- [`docs/MASS_ADOPTION_ARCHITECTURE.md`](docs/MASS_ADOPTION_ARCHITECTURE.md) — Edge tunneling, AI gateway & happy-eyeballs PQ-TCP fallback
- [`docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md`](docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md) — 14-language SDK architecture & unified multi-agent streaming

---

## License

Dual-licensed under **MIT** or **Apache-2.0** ([`LICENSE`](LICENSE)). Contributions welcome via [`CONTRIBUTING.md`](CONTRIBUTING.md).
