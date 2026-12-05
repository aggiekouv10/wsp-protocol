# WSP — Phase 0 Prototype, Chromium Dev Prototype & Decision Package

**Version:** 0.1 · **Date:** December 4, 2026  
**Controlling Directive:** [WSP_PHASE_0.md](WSP_PHASE_0.md) & [WSP_RESEARCH_AND_ROADMAP.md](WSP_RESEARCH_AND_ROADMAP.md)

WSP tests whether one interoperable application contract for permission-aware state synchronization, recoverable durable actions, and reusable AI context/streams offers enough empirical benefit over equivalent existing-web implementations to justify a new wire protocol.

---

## Repository Layout

| Path | Description |
| --- | --- |
| `docs/research/01..04-*.md` & `GATE_DECISION.md` | Four Phase 0 prior-art research briefs (<= 500 words each + sources) and research gate decision. |
| `docs/contract.md` | Frozen semantic & wire contract (`wsp-lab/0` envelope, limits table, revocation boundary, durable actions, AI fixture). |
| `docs/benchmark-spec.md` | Frozen 120 s deterministic workload trace, pre-selected primary metric (`wire_bytes`), profiles, and thresholds. |
| `docs/PHASE_0_DECISION_REPORT.md` | Final Phase 0 decision report with raw 30-run measurements, code-size breakdown, and recommendation. |
| `src/` | Single Rust crate (`wsp`) implementing the shared engine (`contract`, `tls`, `auth`, `storage`, `engine`), three comparable bindings (`bindings/{quic,ws,h3}.rs`), local dev dashboard bridge (`dashboard.rs`), and FIFO bottleneck benchmark harness (`bench/`). |
| `tests/fault_tests.rs` | 8 end-to-end fault & correctness tests across all 3 bindings + Rust wire-vector exporter (`vectors/wire_vectors.json`). |
| `sdk/ts/` | Independent JS/TS ESM `wsp-lab/0` wire codec, browser SDK, and 12-test differential verification suite (`node sdk/ts/test-codec.mjs`). |
| `chromium-prototype/` | Loadable stock-Chromium MV3 Developer Prototype & DevTools Inspector + `native-track/CHROMIUM_INTEGRATION_PLAN.md`. |
| `engineering/` | Evaluation of the 20-repository Gemini 4 Neon catalog + `Graphify-Labs/graphify` (`tool-selection.md`, `tooling-lock.json`). |
| `results/` | Raw benchmark JSON/CSV runs (`benchmark_report.json`, `benchmark_runs.csv`, per-repetition raw outputs). |

---

## Quick Reproducible Commands

### 1. Build (Offline MSVC on Windows, or standard `cargo build --release`)
```powershell
powershell -ExecutionPolicy Bypass -File scripts\cargo-msvc.ps1 build --release --offline
```

### 2. Run Phase 0 Fault & Correctness Suite (8 Rust tests + 12 TS differential wire tests)
```powershell
powershell -ExecutionPolicy Bypass -File scripts\cargo-msvc.ps1 test --release --offline
node sdk\ts\test-codec.mjs
```

### 3. Run the Live Prototype & Local Dev Dashboard Bridge
```powershell
.\target\release\wsp.exe demo --dashboard-addr 127.0.0.1:8080
```
Open `http://127.0.0.1:8080` in Chrome/Chromium (explicitly labeled local development bridge — excluded from benchmarks and not native browser WSP).

### 4. Load the Chromium MV3 Developer Prototype
1. Start the demo server (`.\target\release\wsp.exe demo`).
2. Open `chrome://extensions` -> enable **Developer mode** -> **Load unpacked** -> select `chromium-prototype/`.
3. Open Chrome DevTools -> **WSP Inspector** panel (or click the toolbar popup) to inspect live state, test durable actions/revocation/AI replay, and run in-browser `wsp-lab/0` binary wire conformance checks.

### 5. Run the Frozen 30-Run Benchmark Matrix & Analyze Results
```powershell
# Single-process full 30-run matrix (or run --only-rep 1..5 in isolated processes and merge):
.\target\release\wsp.exe bench --out-dir results
.\target\release\wsp.exe analyze --report results\benchmark_report.json
```

### 6. Refresh Graphify Codebase Knowledge Graph (Token Reduction)
```powershell
graphify update .
graphify god-nodes --top 10
graphify benchmark
```
