# WSP — Phase 0 Decision Report

**Version:** 1.0 · **Date:** December 4, 2026  
**Controlling Directive:** [WSP_PHASE_0.md](../WSP_PHASE_0.md) & [WSP_RESEARCH_AND_ROADMAP.md](../WSP_RESEARCH_AND_ROADMAP.md)  
**Recommendation:** **Extension / Shared Runtime Candidate** (do not proceed to a new native wire protocol on current evidence; human project owner makes the continuation decision)

---

## 1. Executive Decision

| Gate Criterion (Frozen Before Measurement) | Observed Result | Status |
| --- | --- | --- |
| Research Gate (4 briefs <= 500 words + sources) | All 4 briefs completed (`459`, `478`, `459`, `490` words); unresolved wire hypothesis warranted lab measurement. | **PASS** |
| Correctness & Fault Suite (all required Section 6 gates) | **8 / 8** Rust end-to-end fault tests pass (`0.41 s`) + **12 / 12** independent JS/TS wire-codec differential tests pass against `vectors/wire_vectors.json`. | **PASS** |
| Independent Fresh-Context Review (`elephant-goldfish-model`) | Worker 2 identified 5 critical bugs (UDP shaper reordering, TCP pipelining/handshake RTT, action commit/revocation lock window + restart overwrite, WS bounds-before-allocation + outbound channel revocation, H3 concurrent stream fairness); **all 5 fixed and re-verified** prior to the 30-run benchmark. | **PASS** |
| Fixed 30-Run Benchmark Matrix (3 bindings × 2 profiles × 5 reps, 120 s) | **30 / 30** runs passed convergence (15 s deadline), continuity checks, and 1 GiB combined RSS cap (max observed: `47.9 MiB`). | **PASS** |
| Pre-selected Primary Metric (`wire_bytes` >= 20% reduction vs. better baseline, <= 10% recovery regression, >= 4/5 reps in BOTH profiles) | `p1_30ms_0pct`: **0 / 5** qualifying (`-0.41%` to `-0.76%` vs `wss-json`; `+1.04%` vs `h3-sse`). `p2_100ms_1pct`: `quic-wsp` saves `+1.02%` vs verified `h3-sse`; `wss-json` marked **Inconclusive** (Windows lacks kernel TCP 1% packet drop). | **DID NOT MEET NATIVE WIRE GATE** |

**Bottom Line:** The unified semantic contract (permission-aware snapshot-to-patch sync + send-admission revocation + transactional durable actions + resumable scoped AI fixture) works cleanly across all three bindings and eliminates per-application networking/recovery glue. However, when sharing identical JSON payloads, batching (`20 ms`), and persistent connections, native QUIC framing (`wsp-lab/0`) delivers only **~1.0% wire-byte savings over verified HTTP/3+SSE** and does **not** justify a new unregistered wire protocol or custom ALPN against the high CDN, UDP-blocking, and browser-adoption costs documented in [Brief 04](research/04-deployment.md).

---

## 2. Measured 30-Run Benchmark Results (Frozen 120 s Trace)

**Trace:** 20 clients (10 `tenant-a`, 10 `tenant-b`), 100 shared quotes, 10 private positions/client, 20 shared changes/s, 1 private change/client/s, 120 s duration, 3 s midpoint outage at `t = 60 s` for 10 clients, `20 ms` batching, compression disabled, SQLite WAL `synchronous = NORMAL`, randomized binding order per repetition, each repetition executed in an isolated release process (`target/release/wsp.exe`).

**Raw Artifacts:** [results/benchmark_report.json](../results/benchmark_report.json) · [results/benchmark_runs.csv](../results/benchmark_runs.csv)

### 2.1 Profile Verification Probes

| Profile | Transport | Target RTT | Observed Median RTT | Target Loss / Dir | Observed Roundtrip Loss | Verified? |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `p1_30ms_0pct` | UDP (`quic-wsp`, `h3-sse`) | 30 ms | 33.7–34.6 ms | 0.0% | 0.00% | **Yes** |
| `p1_30ms_0pct` | TCP (`wss-json`) | 30 ms | 33.6–41.4 ms | 0.0% | 0.00% | **Yes*** |
| `p2_100ms_1pct` | UDP (`quic-wsp`, `h3-sse`) | 100 ms | 114.7–115.6 ms | 1.0% | 1.67% (expected ~1.99%) | **Yes** |
| `p2_100ms_1pct` | TCP (`wss-json`) | 100 ms | 115.8–116.5 ms | 1.0% | 0.00% (uninjectable in userspace) | **No (Inconclusive)** |

*\*Instrumentation Disclosure:* Docker Desktop daemon and Linux `tc netem` were unavailable on this Windows host. UDP runs count raw IPv4 (20 B) + UDP (8 B) + QUIC datagrams once through a FIFO bottleneck shaper (injecting real 1% packet drops on `p2`). TCP runs count exact encrypted TLS/TCP stream bytes plus estimated 40 B IPv4/TCP headers per 1,460 B MSS and delayed ACKs, with 1-RTT SYN/SYN-ACK handshake delay. Because kernel TCP 1% packet loss cannot be injected in userspace without corrupting TLS streams, `wss-json` on `p2_100ms_1pct` is explicitly marked **Inconclusive**.

### 2.2 Aggregate 5-Repetition Summary (30 / 30 Passed)

| Profile | Binding | Verified ALPN | Imp. Verified | Mean Init (B) | Mean Steady (B) | Mean Recovery (B) | Mean Total Wire (B) | Mean Median Recovery | Mean p95 Recovery | Mean Drops | Max Peak RSS |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `p1_30ms_0pct` | `quic-wsp` | `wsp-lab/0` | Yes | 769,129 | 22,745,660 | 677,085 | **24,191,873** | 302.2 ms | 332.1 ms | 0.0 | 37.7 MiB |
| `p1_30ms_0pct` | `wss-json` | `http/1.1` | Yes* | 497,606 | 23,003,459 | 545,205 | **24,046,270** | 284.5 ms | 340.3 ms | 0.0 | 42.4 MiB |
| `p1_30ms_0pct` | `h3-sse` | `h3` | Yes | 778,839 | 22,982,696 | 684,794 | **24,446,328** | 298.9 ms | 314.8 ms | 0.0 | 39.5 MiB |
| `p2_100ms_1pct` | `quic-wsp` | `wsp-lab/0` | Yes | 782,504 | 22,880,435 | 782,308 | **24,445,247** | 558.5 ms | 852.8 ms | 999.8 | 46.0 MiB |
| `p2_100ms_1pct` | `h3-sse` | `h3` | Yes | 784,805 | 23,044,472 | 867,650 | **24,696,927** | 559.0 ms | 1,213.8 ms | 955.4 | 46.8 MiB |
| `p2_100ms_1pct` | `wss-json` | `http/1.1` | **No** | 497,228 | 22,974,236 | 610,452 | **24,081,916** | 690.6 ms | 745.7 ms | 0.0 | 47.9 MiB |

### 2.3 Paired Repetition Comparisons (`(best_baseline - WSP) / best_baseline`)

| Profile | Rep | `quic-wsp` (B) | `wss-json` (B) | `h3-sse` (B) | Byte Impr. vs Best | Byte Impr. vs `h3-sse` | Rec. Ratio vs Best | Qualifies? |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `p1_30ms_0pct` | 1 | 24,202,931 | 24,020,145 | 24,425,057 | -0.76% | +0.91% | 1.09x | No |
| `p1_30ms_0pct` | 2 | 24,151,638 | 24,052,070 | 24,473,690 | -0.41% | +1.32% | 1.14x | No |
| `p1_30ms_0pct` | 3 | 24,208,775 | 24,051,310 | 24,450,083 | -0.65% | +0.99% | 1.00x | No |
| `p1_30ms_0pct` | 4 | 24,187,314 | 24,052,196 | 24,497,802 | -0.56% | +1.27% | 0.99x | No |
| `p1_30ms_0pct` | 5 | 24,208,708 | 24,055,630 | 24,385,008 | -0.64% | +0.72% | 1.12x | No |
| `p2_100ms_1pct` | 1 | 24,439,500 | 24,079,819* | 24,712,713 | -1.49%* | +1.11% | 0.98x | No (Unver. WSS) |
| `p2_100ms_1pct` | 2 | 24,452,525 | 24,079,173* | 24,690,526 | -1.55%* | +0.96% | 1.01x | No (Unver. WSS) |
| `p2_100ms_1pct` | 3 | 24,442,441 | 24,078,236* | 24,707,271 | -1.51%* | +1.07% | 1.03x | No (Unver. WSS) |
| `p2_100ms_1pct` | 4 | 24,451,945 | 24,085,434* | 24,689,550 | -1.52%* | +0.96% | 0.98x | No (Unver. WSS) |
| `p2_100ms_1pct` | 5 | 24,439,826 | 24,086,916* | 24,684,574 | -1.47%* | +0.99% | 0.98x | No (Unver. WSS) |

### 2.4 Key Analytical Findings

1. **JSON payload dominance:** Identical JSON records account for ~94% of wire bytes across all three bindings. Replacing HTTP/3 SSE text framing (`event: patch\ndata: ...\n\n`) with a 19-byte binary envelope (`wsp-lab/0`) reduces wire bytes by only **~1.03%** (`~250 KB` out of `24.4 MB`).
2. **Steady-state vs. handshake:** `quic-wsp` is slightly more compact than both `h3-sse` (-1.03%) and `wss-json` (-1.12%) during `steady_bytes`, but QUIC's initial handshake padding (`init_bytes`: ~770 KB across 20 clients vs. ~498 KB for TLS-over-TCP) erases that ~1% edge in 120 s totals.
3. **Transport reuse vs. wire novelty:** On `p2_100ms_1pct`, BOTH QUIC transports (`quic-wsp` 558.5 ms, `h3-sse` 559.0 ms) beat even 0%-loss `wss-json` (690.6 ms) on median recovery by ~19% because QUIC combines transport + TLS handshake in 1 RTT. That gain is inherited from **QUIC/HTTP/3**, not unique to `wsp-lab/0`. (`quic-wsp` did show a lower p95 recovery tail under 1% loss: `852.8 ms` vs `h3-sse`'s `1,213.8 ms`, though median was identical.)
4. **TLS / Cryptography:** All bindings negotiated TLS 1.3 via `rustls 0.23.48` + `ring 0.17.14` with 0-RTT/early data disabled and strict Lab Root CA verification (`hybrid_pq_observed = false`, because `cmake`/`nasm` were absent for `aws-lc-sys`). No post-quantum coverage is claimed.

---

## 3. Separate Code-Size & Engineering Tooling Accounting

Per `WSP_PHASE_0.md` Section 5 and `WSP_RESEARCH_AND_ROADMAP.md` Section 4 (generated via `scripts/loc-report.ps1`):

| Component | Files | Non-Empty Lines | Total Lines |
| --- | ---: | ---: | ---: |
| Shared Semantic Core & Engine (`contract`, `tls`, `auth`, `storage`, `engine`, `lib`) | 6 | 2,783 | 2,987 |
| Binding Adapter: Native QUIC WSP (`wsp-lab/0`) | 1 | 687 | 721 |
| Binding Adapter: Secure WebSocket (`wss-json`) | 1 | 778 | 816 |
| Binding Adapter: Verified HTTP/3 + SSE (`h3-sse`) | 1 | 901 | 950 |
| Shared Binding Helper | 1 | 34 | 37 |
| App / Local Dev Dashboard Bridge & CLI | 2 | 599 | 623 |
| Benchmark Shaper & Harness | 3 | 1,743 | 1,876 |
| Fault & Correctness Tests | 1 | 954 | 1,025 |
| Independent JS/TS Wire Codec & SDK (`sdk/ts/`) * | 3 | 1,711 | 1,853 |
| Stock-Chromium MV3 Developer Prototype (`chromium-prototype/`) | 7 | 640 | 695 |

*\*Same-team second codec note:* Per `WSP_RESEARCH_AND_ROADMAP.md` Section 7, `sdk/ts/wsp-codec.mjs` verifies cross-language encoding/decoding parity (12/12 tests passing against Rust `vectors/wire_vectors.json`), but a same-team second codec is internal verification, not equivalent to an independent external implementer.

**Engineering Workflow Telemetry:**
- **Workers used:** 1 coordinator + 2 separate-context workers (Worker 1: Chromium MV3 Prototype & TS Codec; Worker 2: Read-Only Independent Fresh-Context Reviewer).
- **Graphify Knowledge Graph (`Graphify-Labs/graphify`):** Indexed `765` AST nodes, `1,744` edges, `34` communities; `graphify benchmark` measured **8.5x fewer tokens per query** (`50,266` naive tokens -> `5,927` avg query cost; up to `75.0x` on architecture queries).
- **20-Repository Toolchain Evaluation:** Recorded in [engineering/tool-selection.md](../engineering/tool-selection.md) and [engineering/tooling-lock.json](../engineering/tooling-lock.json).

---

## 4. Explicit Limitations, Blocked/Deferred Items & Human-Owned Gates

1. **Blocked / Partial Instrumentation:** Linux `tc netem` / kernel IP-layer capture was unavailable on this Windows host (Docker daemon stopped); `wss-json` on `p2_100ms_1pct` is therefore **Inconclusive** rather than guessed. Re-running on a Linux host with `ip netns` + `tc netem` + `ip -s link` would close that gap, though `p1` (0/5 qualifying) and `p2` UDP (`quic-wsp` vs `h3-sse` at +1.02%) already show why identical JSON payloads cannot clear a 20% wire-byte gate.
2. **Chromium Prototype Scope:** `chromium-prototype/` is a loadable stock-Chromium Manifest V3 Developer Prototype & DevTools Inspector backed by the local dev bridge + JS/TS wire codec—**not** a compiled Chromium C++ fork. Native Chromium integration requires a separate Phase 1+ scope decision and pinned Chromium checkout (mapped in [chromium-prototype/native-track/CHROMIUM_INTEGRATION_PLAN.md](../chromium-prototype/native-track/CHROMIUM_INTEGRATION_PLAN.md)).
3. **Human-Owned Later Gates:** Continuation scope/budget, external security audit, truly independent external implementer, IANA ALPN / standards participation, and browser vendor adoption remain strictly human-owned decisions. **Phase 0 stops here per directive.**

---

## 5. Recommended Next Step for Human Owner

**Adopt the Extension / Shared Runtime track:**
- Package the proven Phase 0 semantic contract (atomic snapshot-to-patch handoff, live send-admission revocation, transactional durable actions with truthful `UNKNOWN`, and resumable tenant-scoped AI context/streams) as a **shared runtime + TypeScript/Rust SDK over existing HTTP/3+SSE, WebTransport, and Secure WebSocket transports**.
- Only revisit a native wire protocol (`wsp-lab/0`) if a separately scoped experiment tests **binary schema encoding + streaming compression** or **bulk-vs-interactive multi-stream isolation** where existing HTTP/3/WebTransport framing is shown to be the actual bottleneck.
