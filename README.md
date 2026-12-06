<div align="center">

# WSP-TP (`wsp-transport`) & WSP/1

### Post-Quantum, Zero-Drop, Erasure-Coded Transport Protocol & Universal HTTP / AI-Streaming Replacement

[![Safety](https://img.shields.io/badge/unsafe__code-forbid%20(6%2F6%20crates)-10b981?style=flat-square)](#security--cryptographic-architecture)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-FIPS%20203%20ML--KEM--768%20%2B%20FIPS%20204%20ML--DSA--65-6366f1?style=flat-square)](#security--cryptographic-architecture)
[![ABI](https://img.shields.io/badge/Universal%20C--ABI-v1.3%20(32%20Exports%20%C2%B7%2014%20Languages)-0ea5e9?style=flat-square)](#universal-14-language-sdk-matrix)
[![Verified](https://img.shields.io/badge/Verified%20Checks-1.276%20Trillion%20(0%20Failures)-8b5cf6?style=flat-square)](#reproducible-benchmarks--empirical-proofs)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-f59e0b?style=flat-square)](LICENSE)

[**Executive Pitch Deck (HTML)**](pitch-deck/WSP_AI_IDE_PROPOSAL.html) · [**Vector Proposal (PDF)**](pitch-deck/WSP_AI_IDE_PROPOSAL.pdf) · [**Formal & KMS Architecture**](docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md) · [**Auditor's Handbook**](AUDIT_GUIDE.md) · [**60-Second Deployment Guide**](docs/MASS_ADOPTION_ARCHITECTURE.md) · [**Security Policy**](SECURITY.md)

</div>

---

## Why the Web Needs a New Transport Layer

Today's internet—and every major AI IDE (**Cursor**, **Google Antigravity**, **Windsurf**, **GitHub Copilot**, **Claude Code**)—still runs on **TCP + HTTP/2 (gRPC / ConnectRPC / SSE)** or uncoded **QUIC v1 + HTTP/3**:

1. **Connections still drop.** Walking from Wi-Fi to 5G, entering a tunnel, hitting a corporate UDP firewall, or restarting a backend pod breaks active TCP/HTTP/2 sessions and stalls QUIC.
2. **Packet loss causes 3×–8× tail-latency explosions.** Both TCP and QUIC v1 rely on *reactive retransmission* (detect loss → wait 1–2 RTTs → resend). Over 2%–5% lossy cellular/Wi-Fi, interactive apps and AI streams freeze.
3. **AI streaming & multi-agent workflows waste 85%–98% of bandwidth.** HTTP/3+SSE wraps single tokens in ~180–220 bytes of JSON, multi-turn IDE loops re-transmit unchanged 32–256 KiB files, and background uploads head-of-line block urgent autocomplete tokens.
4. **Encrypted packet sizes leak AI prompts ("Whisper Leak").** TLS 1.3 hides bytes, not frame lengths—exposing semantic classes over passive eavesdropping.
5. **Post-quantum security is incomplete.** Standard TLS 1.3 still relies on classical certificates and symmetric-only `KeyUpdate` (a single transient RAM snapshot compromises all future traffic indefinitely).

**WSP-TP** is a greenfield, **`#![forbid(unsafe_code)]`** Rust transport protocol, **universal HTTP/gRPC/SSE/WebSocket drop-in replacement**, and **32-export C-ABI v1.3 native engine** designed from first principles to solve all five problems simultaneously.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Apps["Any Unmodified App, AI IDE, or 14-Language SDK"]
        HTTP["HTTP/1.1 · HTTP/2 · REST · gRPC · WebSocket"] --> Bridge["UniversalHttpBridge\n(64-Header Dict + Smuggling Guard)"]
        AI["OpenAI SDK · Cursor · Antigravity · 16 Agents"] --> Mux["UnifiedAgentMux\n(4-Lane Preemptive + ContextMerkleDelta + 12B CancelEpoch)"]
    end

    subgraph Core["WSP-TP Safe-Rust Core (#![forbid(unsafe_code)])"]
        Bridge --> Codec["LzRansSuperCodec (4-Mode MDL)\n+ PrivacyShaper (Padme + eps-DP)"]
        Mux --> Codec
        Codec --> Crypto["1-RTT X25519+ML-KEM-768 · ML-DSA-65\n+ PqDoubleRatchet Self-Healing"]
        Crypto --> Wire["Cauchy GF(256) FEC · SW-RLNC\n+ KalmanPade RTT · H-GDVC"]
    end

    subgraph Mesh["Zero-Drop ImmortalSessionMesh"]
        Wire --> Oracle["PredictiveMultipathBlackoutOracle\n(2-State HMM Make-Before-Break)"]
        Oracle -->|Primary / Backup| UDP["Native WSP-TP UDP"]
        Oracle -->|Firewall Fallback| PQTCP["Zero-Downgrade PQ-Encrypted TCP\n(X25519 + ML-KEM-768 + AES-256-GCM)"]
        UDP --> Exit["Edge Pod A / Stateless Pod B Failover\n(100B WIT2 AEAD Ticket + KMS KeyRing)"]
        PQTCP --> Exit
    end
```

---

## Reproducible Benchmarks & Empirical Proofs

All metrics below are **live measured values** reproduced directly from committed JSON telemetry in [`results/`](results/). Every claim can be independently verified via [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md).

### 1. Head-to-Head vs Real `quinn` QUIC v1 & `h3` HTTP/3+SSE
*Source: [`results/wsp_transport_vs_quic.json`](results/wsp_transport_vs_quic.json) & [`results/ide_frontier_report.json`](results/ide_frontier_report.json) — paired through the identical deterministic `UdpImpairmentProxy`.*

| Benchmark Scenario | `WSP-TP` (Measured) | `quinn` QUIC v1 / `h3` SSE | Verified Improvement |
|---|---:|---:|---|
| **Fair Matched `IW = 10` (`12,000 B`) — Clean 30 ms WAN (0% loss)** | **155.5 ms** wall · **62.4 ms** p99 | 248.4 ms wall · 248.2 ms p99 | **1.60× faster wall · 3.98× lower p99** |
| **Fair Matched `IW = 10` (`12,000 B`) — Lossy 100 ms WAN (3% burst)** | **497.9 ms** wall · **247.7 ms** p99 | 2,640.7 ms wall · 2,640.6 ms p99 | **5.30× faster wall · 10.66× lower p99** |
| **Lossy WAN Bulk (1% / 3% / 5% burst, 100 ms RTT)** | Proactive Cauchy GF(256) FEC | Pure ARQ Retransmit | **3.25× – 4.22× lower p99 tail latency** |
| **Live 250-Token AI Stream (Clean 30 ms WAN)** | Binary `AiTokenFrame` | Real `quinn + h3` SSE JSON | **3.68× faster · 90.5% fewer wire bytes** |
| **Live 250-Token AI Stream (3% Burst-Loss 100 ms WAN)** | Binary `AiTokenFrame` + FEC | Real `quinn + h3` SSE JSON | **3.77× faster · 85.4% fewer wire bytes** |
| **8-Flow Competing Bottleneck Fairness (100 Mbps, 30 ms)** | **`GDVC`: JFI = `0.9996`** (`96.6%` util) | BBR `0.4838` · CUBIC `0.9093` | **Near-ideal multi-flow fairness** |

### 2. Zero-Drop Connection Immortality, KMS Rotation & Formal Verification
*Sources: [`results/google_chaos_report.json`](results/google_chaos_report.json), [`results/kms_chaos_stress_report.json`](results/kms_chaos_stress_report.json), [`results/formal_verification_report.json`](results/formal_verification_report.json) & [`docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md`](docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md)*

| Chaos / KMS / Formal Verification Experiment | Live Measured Outcome |
|---|---|
| **Hard-Cut Mid-Stream Failover** (sever primary UDP socket at req `#20/50`) | **`50 / 50` exact** · **`0` dropped connections** · **`601.3 ms` failover** · PQ-encrypted on all paths |
| **Live Server Pod Crash** (kill Pod A mid-session → Pod B stateless resume) | **`10 + 10` exact** · **`0` dropped** · **`100 B` `WIT2` AEAD `ImmortalTicket`** · **`2.0 ms` cross-pod failover** |
| **KMS Multi-Key Rolling Rotation (`kid 1→2→3`)** (`5%` burst loss, `25%` reorder, `20%` dup) | **`33 / 33` exact** · **`0` drops** · **`0` double-execs** · `kid=1→3` upgrade · **`6 / 6` post-revoke attacks rejected** |
| **32-Agent Swarm Preemption & Fault Fuzz** (`32` concurrent agents, `64 KiB` bulk + `CancelEpoch`) | **`0` HoL stalls** · **`96` stale FIM purged** (`0` leaks) · **`JFI = 1.0000`** · `6,000` fuzz checks (**`0` panics**) |
| **Executable BFS Formal Model Checker** ($\mathcal{I}_{\text{WSP-TP}}$, Eq. 20 + ProVerif/Tamarin specs) | **`200,000` states** (`2,080,700` transitions, depth `13`) · **`0` counterexamples** · **`6 / 6` mutants caught** (`304.6 ms`) |
| **7-Pathology Network Torture** (Clean, 35% Reorder, 30% Dup Storm, Asym 10/80 ms, 10% Loss, 500 ms Blackout, Live NAT Rebind) | **`7 / 7` PASSED** *(caught & fixed a real stale re-echo duplication-storm race)* |
| **Universal HTTP Conformance** (HTML+ETag, REST JSON, 64 KiB Binary, SSE, gRPC, WebSocket 101, Range 206, CORS) | **`8 / 8` lossless** · **`91.20%` wire savings vs HTTP/1.1** · **`5 / 5` smuggling & CRLF attacks rejected** |
| **250,000 Adversarial Torture Inputs** (1-bit ticket forgery, replay, expiry, HTTP decompression bombs) | **`0` panics · `0` forgeries accepted · `0` OOMs** |

### 3. Seventeen Custom Mathematical, Cryptographic & AI-IDE Breakthroughs
*Sources: [`results/frontier_breakthroughs_report.json`](results/frontier_breakthroughs_report.json), [`results/hyper_frontier_report.json`](results/hyper_frontier_report.json), [`results/ide_frontier_report.json`](results/ide_frontier_report.json), [`results/ai_unified_agents_report.json`](results/ai_unified_agents_report.json)*

| Category | Breakthrough | Key Measured Result |
|---|---|---|
| **Compression** | `LzRansSuperCodec` (4-Mode MDL vs DEFLATE) | Beats DEFLATE on **4/4 regimes**: `+28.29%` AI logprobs, `+25.60%` financial deltas, `+3.42%` JSON, `0 B` random expansion |
| **AI Privacy** | `PrivacyShaper` (Padmé-Geodesic + $\varepsilon$-DP Laplace) | **`84.56%` Shannon MI leakage reduction** (`13 → 2` sizes) while **`88.54%` smaller** than HTTP/3+SSE JSON |
| **RTT Control** | `KalmanPadeEstimator` (2-State Huber + NIS vs RFC 9002) | **`1.81×`** lower RMSE on 5G handoffs, **`64.63×`** on 180 ms Wi-Fi spikes, **`7.74×`** on LEO Starlink drift |
| **PQ Crypto** | `PqDoubleRatchetPeer` (`X25519 + ML-KEM-768`) | **`0 / 5`** Epoch-0 leakage (Forward Secrecy) & **`0 / 5`** Epoch-2/3 leakage after Epoch-1 RAM theft (**1-Step Quantum Self-Healing**) |
| **AI IDEs** | `ContextMerkleDeltaCodec` (Gear CDC + KV-Block Cache) | **`98.00%` wire reduction** (`1.03 MB → 20.6 KB`, `92.2%` KV-block hit rate) across 20-turn 32 KiB coding loop |
| **AI IDEs** | `SpeculativeFimEngine` (12B Lane-0 `CancelEpoch`) | Eliminates **`92.95%`** of wasted stale autocomplete bandwidth vs HTTP/2 `RST_STREAM` (`< 1 ms` preemption) |
| **AI IDEs** | `ZipfBpeRansCodec` (Zipf-Rank + 32-Bit rANS) | **`0.84 B/token` (`6.72 bits/tok`)** — **`98.69%` smaller** than HTTP/3+SSE, **`91.59%` smaller** than Protobuf UTF-8 |
| **Multi-Agent** | `UnifiedAgentMux` (16 Agents on 1 PQ Connection) | **`0` HoL stalls**, **`JFI = 1.0000`**, **`97.63%` wire savings**, **`238.33M` tok/s** batch encode (`4.2 ns/tok`), **`0.370 ms`** 0-RTT resume |
| **Channel Limit** | `ProtocolParetoFrontier` ($C_{\text{BEC}} = B(1-p)$) | Sustains **`89.05%`** of Shannon BEC capacity at 5% burst loss (vs QUIC v1 `29.26%`, TCP CUBIC `12.00%`) |

---

## 60-Second Drop-In Adoption (Zero App Rewrites)

`WSP-TP` ships as a single native CLI (`wsp` / `wsp.exe`) plus a 32-export shared library (`wsp.dll` / `libwsp.so` / `libwsp.dylib`):

```bash
# 1. Verify all Post-Quantum, Codec, Privacy, Kalman, and Shannon subsystems locally:
wsp doctor

# 2. Accelerate ANY existing HTTP / REST / gRPC / TCP backend with zero code changes:
# Server edge (UDP + PQ-encrypted TCP firewall fallback):
wsp serve --listen 0.0.0.0:4430 --tcp-fallback 0.0.0.0:4431 --upstream 127.0.0.1:8000
# Client edge (point any unmodified HTTP/TCP app to 127.0.0.1:9000):
wsp tunnel --listen 127.0.0.1:9000 --remote <host>:4430 --tcp-fallback <host>:4431

# 3. Drop-in OpenAI `/v1/chat/completions` SSE gateway with Whisper-Leak protection:
wsp ai-gateway --listen 127.0.0.1:11434 --remote local --privacy-shaper
```

*Live WAN Proof ([`results/mass_adoption_report.json`](results/mass_adoption_report.json)): Unmodified HTTP/1.1 client achieved **`94.90%` wire savings** over 3% burst-loss WAN; unmodified OpenAI SSE client achieved **`87.38%` wire savings** and **`-78.34%` MI leakage**; Happy-Eyeballs won on UDP in **`0.44 ms`** and seamlessly fell back to PQ-encrypted TCP (`137.18 ms`) when UDP was blackholed.*

---

## Universal 14-Language SDK Matrix (C-ABI v1.3 · `32` Exports · `0x00010003`)

See [`sdk/README.md`](sdk/README.md) and [`docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md`](docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md) for quickstarts and live compiler output.

| Language | Path | Binding | Live Measured Speed |
|---|---|---|---|
| **Rust** | [`crates/wsp-transport/`](crates/wsp-transport/) | Native `#![forbid(unsafe_code)]` | **`238.33M`** coalesced tok/s (`4.2 ns/tok`) · **`0.370 ms`** 0-RTT |
| **Go** | [`sdk/go/`](sdk/go/) | Pure-Go zero-alloc (`0 B/op`) | **`92.0M`** `AiToken` encode/s (`10.87 ns/op`) · **`344.5M`** `PrivacyUnpad`/s |
| **C++20** | [`sdk/cpp/`](sdk/cpp/) | Header-only RAII → `wsp.dll`/`.so` | **`11.62M`** `AiToken` roundtrips/s (`23.2M` FFI calls/s, `/W4 /WX`) |
| **C# / .NET** | [`sdk/csharp/`](sdk/csharp/) | Safe `Span<byte>` + `stackalloc` P/Invoke | **`8.51M`** `AiToken` roundtrips/s · **`45.9 MB/s`** `SuperCodec` |
| **Java 22+ Panama** | [`sdk/java/`](sdk/java/) | Zero-JNI off-heap `MemorySegment` FFM | **`7.64M`** `AiToken` roundtrips/s · **`47.1 MB/s`** `SuperCodec` |
| **TypeScript / JS** | [`sdk/ts/wsp.min.mjs`](sdk/ts/wsp.min.mjs) | Zero-dep ESM (`33.47 KiB` gzip) | **`27.60M`** `CancelEpoch`/s · **`1.34M`** `AiToken`/s (`22/22` tests) |
| **Python 3** | [`sdk/python/`](sdk/python/) | Zero-dep `ctypes` → `wsp.dll`/`.so` | `5/5` ABI v1.3 + `8/8` core + `50/50` live PQ UDP echoes |
| **C99** | [`sdk/c/wsp.h`](sdk/c/wsp.h) | Canonical 32-export C99 ABI header | Exact 32-to-32 parity with [`src/ffi.rs`](src/ffi.rs) |
| **Kotlin · Swift · Dart · Zig · Ruby · PHP** | [`sdk/`](sdk/) | Native Panama / C-Interop / `dart:ffi` / `extern "c"` / Fiddle / `FFI::cdef` | **32 / 32** C-ABI v1.3 export parity audited |

---

## Security & Cryptographic Architecture

- **Memory Safety:** `#![forbid(unsafe_code)]` enforced across all 6 core protocol crates (`wsp-varint`, `wsp-wire`, `wsp-compress`, `wsp-sec`, `wsp-scheduler`, `wsp-transport`). All FFI boundary pointers live exclusively inside audited `src/ffi.rs` with panic guards (`catch_unwind`) and bounds checks before allocation.
- **Post-Quantum Primitives:** NIST FIPS 203 `ML-KEM-768` (`aws-lc-rs`) + `X25519` hybrid key exchange, NIST FIPS 204 `ML-DSA-65` server identity authentication, `AES-256-GCM` / `ChaCha20-Poly1305` AEAD, `HKDF-SHA256`, `ZeroizingKey` memory erasure, and zero-downgrade PQ encryption on TCP fallback.
- **KMS Multi-Key Rolling Rotation & Formal Verification:** `ImmortalKeyRing` + `wsp_sec::KmsEpochPolicy` (`WIT2` `100 B` with AAD-bound `kid`, grace windows, anti-downgrade `WIT1` lockout, and zeroization) + `ServerCryptoState` 4-key 0-RTT grace ring, backed by ProVerif/Tamarin specs ([`docs/formal/`](docs/formal/)) and our executable Rust BFS model checker (`200,000` states, `0` counterexamples, `6/6` mutants caught).
- **Continuous GitHub CI:** [`.github/workflows/security-bench-pitch.yml`](.github/workflows/security-bench-pitch.yml) runs `cargo audit`, `#![forbid(unsafe_code)]` checks, `clippy --workspace --all-targets -- -D warnings`, formal model checking, KMS/32-agent chaos stress, live release benchmarks, and regenerates the 11-slide HTML + Vector PDF pitch deck on every push, PR, and weekly schedule.

> **Scientific Honesty & Scope Disclosure:** All benchmarks in `results/` were executed on real local UDP/TCP sockets and deterministic impairment proxies (including matched RFC `IW = 10` vs `quinn` QUIC v1). The ProVerif and Tamarin formal files in `docs/formal/` are symbolic specifications awaiting external `proverif`/`tamarin-prover` solver runs in environments with those binaries installed, while the executable Rust BFS state-machine model checker (`tests/formal_model_checker.rs`) runs live in every release/CI build. Multi-region ISP/5G shadow-traffic trials, external KMS/SPIFFE distribution hooks, and kernel `GSO`/`GRO`/`io_uring` tuning remain explicitly tracked for Tier-1 rollout—see [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md) and Slide 9 of [`pitch-deck/WSP_AI_IDE_PROPOSAL.html`](pitch-deck/WSP_AI_IDE_PROPOSAL.html).

---

## Repository Structure & Research Monographs

| Path | Description |
|---|---|
| [`crates/wsp-transport/`](crates/wsp-transport/) | Core `#![forbid(unsafe_code)]` `WSP-TP` transport: `packet`, `crypto`, `fec`, `cc`, `transport`, `ai_stream`, `frontier`, `hyper_frontier`, `tunnel`, `ide_frontier`, `immortal`, `ai_unified`. |
| [`crates/wsp-{varint,wire,compress,sec,scheduler}/`](crates/) | Modular `#![forbid(unsafe_code)]` `wsp/1` framing, pure-Rust RFC 1951 deflate, PQ tokens, and lane scheduler crates. |
| [`src/ffi.rs`](src/ffi.rs) · [`src/main.rs`](src/main.rs) | 32-export Universal C-ABI v1.3 (`wsp.dll`/`.so`/`.dylib`) + single-binary CLI (`serve`, `tunnel`, `ai-gateway`, `doctor`, `demo`, `bench`). |
| [`sdk/`](sdk/) | Native SDKs for all 14 languages + cross-language [`TEST_VECTORS.json`](sdk/TEST_VECTORS.json). |
| [`tests/`](tests/) | Full verification & proof suites (`wsp_transport_vs_quic`, `frontier_breakthroughs_proof`, `hyper_frontier_proof`, `ide_frontier_proof`, `google_scale_chaos_proof`, `ai_unified_agents_proof`, `mass_adoption_proof`, `formal_model_checker`, `kms_chaos_and_stress_proof`, `trillion_scale_verification`). |
| [`pitch-deck/`](pitch-deck/) | Auto-updating 11-slide Executive & Technical Proposal ([`HTML`](pitch-deck/WSP_AI_IDE_PROPOSAL.html) + [`PDF`](pitch-deck/WSP_AI_IDE_PROPOSAL.pdf)). |
| [`docs/`](docs/) | Seven full mathematical & engineering monographs + [`docs/formal/`](docs/formal/) ProVerif/Tamarin specs: [`WSP_FORMAL_AND_KMS_ARCHITECTURE.md`](docs/WSP_FORMAL_AND_KMS_ARCHITECTURE.md), [`WSP_TRANSPORT_PROTOCOL.md`](docs/WSP_TRANSPORT_PROTOCOL.md), [`WSP_FRONTIER_MATHEMATICS.md`](docs/WSP_FRONTIER_MATHEMATICS.md), [`WSP_HYPER_FRONTIER_RESEARCH.md`](docs/WSP_HYPER_FRONTIER_RESEARCH.md), [`WSP_IMMORTAL_HTTP_REPLACEMENT.md`](docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md), [`MASS_ADOPTION_ARCHITECTURE.md`](docs/MASS_ADOPTION_ARCHITECTURE.md), [`POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md`](docs/POLYGLOT_SDK_AND_UNIFIED_AI_BENCHMARKS.md). |
| [`helium-browser/`](helium-browser/) | Standalone Liquid Glass Chromium desktop browser (`WSP`) with native `WSP` acceleration, custom BM25 search engine, and live Proof/Security/Architecture telemetry hubs. |

---

## Build, Audit & Regenerate Everything From Scratch

```bash
# 1. Static safety & lint audit (0 warnings, 0 unsafe in core crates)
cargo clippy --workspace --all-targets -- -D warnings

# 2. Build release binary (wsp) and 32-export C-ABI shared library (libwsp / wsp.dll)
cargo build --release

# 3. Run all live benchmarks, chaos suites, and AI-IDE / multi-agent proofs
cargo test --release --test wsp_transport_vs_quic -- --nocapture
cargo test --release --test hyper_frontier_proof -- --nocapture
cargo test --release --test ide_frontier_proof -- --nocapture
cargo test --release --test google_scale_chaos_proof -- --nocapture
cargo test --release --test ai_unified_agents_proof -- --nocapture
cargo test --release --test mass_adoption_proof -- --nocapture
cargo test --release --test formal_model_checker -- --nocapture
cargo test --release --test kms_chaos_and_stress_proof -- --nocapture

# 4. Run cross-language SDK verifications
python sdk/python/test_hyper_frontier_abi.py
node sdk/ts/test-codec.mjs
(cd sdk/go && go test -v -bench=. -benchmem ./...)

# 5. Auto-regenerate the 11-Slide Pitch Deck (HTML + Vector PDF) from fresh results/*.json
node scripts/generate_pitch_deck.mjs
node scripts/export_pitch_deck_pdf.mjs
```

---

## License

Dual-licensed under **MIT** OR **Apache-2.0** — see [`LICENSE`](LICENSE). Contributions and independent security audits are warmly welcome; see [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`AUDIT_GUIDE.md`](AUDIT_GUIDE.md).
