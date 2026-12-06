# WSP Phase 0 — Frozen Benchmark Specification

**Version:** 1.0 (Frozen prior to execution) · **Date:** December 4, 2026

## 1. Pre-Selected Primary Metric and Decision Thresholds

Frozen before running any benchmark:

- **Selected candidate improvement metric:** **Wire Bytes** (total bidirectional bytes counted once at the controlled bottleneck across initialization, steady-state, and outage/recovery intervals).
- **Guardrail primary metric:** **Median Recovery Time** (client-monotonic interval from restored connectivity to validated application of the authoritative target cursor selected at restoration).
- **Continuation thresholds (unchanged after measurement):**
  - **Native-protocol continuation candidate:** In BOTH profiles, at least **4 of 5** paired repetitions must jointly achieve:
    - `(best_baseline_bytes - wsp_bytes) / best_baseline_bytes >= 0.20` (>= 20% wire-byte reduction vs. the better baseline), AND
    - `wsp_median_recovery_ms <= 1.10 * best_baseline_median_recovery_ms` (<= 10% regression vs. the better baseline).
    - All correctness tests, 15 s convergence deadlines, and 1 GiB combined RSS cap must pass.
  - **Extension/runtime candidate:** Correctness passes, useful contract unification demonstrated, but native QUIC does not clear the threshold above.
  - **Stop/redesign:** Unresolved correctness failure or no defensible benefit.
  - **Inconclusive:** Network impairment verification, HTTP/3 negotiation verification, or capture instrumentation cannot be verified honestly.

## 2. Frozen Deterministic Workload Trace

| Parameter | Frozen Value |
| --- | --- |
| Master RNG seed | `0x5753505048302026` (`6292464602330636326`) |
| Clients | `20` (`client-00`..`client-09` in `tenant-a`, `client-10`..`client-19` in `tenant-b`) |
| Shared quote records | `100` (`SYM000`..`SYM099`, fixed JSON record ~184 bytes) |
| Private position records per client | `10` (`POS00`..`POS09`, fixed JSON record ~204 bytes) |
| Shared change rate | `20 changes/sec` (every 50 ms, 2,400 total shared mutations) |
| Private change rate | `1 change/client/sec` (20 private mutations/sec aggregate, 2,400 total private mutations) |
| Trace duration | `120 seconds` |
| Midpoint outage | `t = 60.0 s` to `t = 63.0 s` (3.0 seconds), affecting `10` clients (`client-00`..`client-04`, `client-10`..`client-14`) |
| Batching deadline | `20 ms` (identical across all three bindings) |
| Application compression | Disabled across all three bindings |
| Replay retention | `2,000` events / `4 MiB` / `30,000 ms` per resource |
| Convergence deadline | `15 seconds` after outage restoration AND `15 seconds` after trace completion |
| Combined RSS cap | `1 GiB` (`1,073,741,824` bytes), sampled every `100 ms` (server + benchmark clients) |
| SQLite durability | Identical SQLite WAL + `synchronous = NORMAL` schema and durability settings across all bindings |

## 3. Lab Network Profiles and Matrix

| Profile ID | Target RTT | One-Way Delay | Per-Direction Loss | Shared Bandwidth Cap (per direction) |
| --- | --- | --- | --- | --- |
| `p1_30ms_0pct` | `30 ms` | `15 ms` | `0.0%` | `10 Mbit/s` |
| `p2_100ms_1pct` | `100 ms` | `50 ms` | `1.0%` | `10 Mbit/s` |

- **Repetitions:** `5` per profile × `3` bindings (`quic-wsp`, `wss-json`, `h3-sse`) = **30 runs**.
- **Order randomization:** Binding order within each repetition `(profile, rep)` is deterministically shuffled from `SEED ^ (profile_id << 8) ^ rep`.
- **Verification before measurement:** Every profile must log observed RTT, observed loss rate, and observed negotiated ALPN (`wsp-lab/0`, `http/1.1`, `h3`) + TLS cipher/group. Any unverified impairment or protocol negotiation marks that comparison **Inconclusive**.


---

# WSP v1 (`wsp/1`) — Paired R1 & Bulk-vs-Interactive Contention Specification

**Version:** 2.0 (Extends frozen Phase 0 specification above; Phase 0 `bench --suite phase0` behavior remains intact)  
**CLI:** `wsp bench --suite <phase0|r1|contention>` (`--suite phase0` is the default)

## 4. Paired R1 Optimization Matrix (`--suite r1`)

Runs the exact Phase 0 deterministic workload trace (`MASTER_SEED = 0x5753505048302026`, 20 clients, 100 shared quotes at 20/s, 10 private positions/client at 1/client/s, 3 s midpoint outage affecting 10 clients, `20 ms` batching, SQLite WAL `synchronous = NORMAL`) across **9 paired configurations** in deterministically shuffled order per `(profile, repetition)`:

| Config Label | Binding | Wire Version | Opt A (`compact_binary_delta`) | Opt B (`compression_mode`) | Opt C (`stream_isolation`) | Frame MAC + Fast Resume |
| --- | --- | --- | --- | --- | --- | --- |
| `quic-wsp-v0` | `quic-wsp` | `0x01` (`wsp-lab/0`) | `false` | `none` | `false` | `false` |
| `wss-json` | `wss-json` | `0x01` (`http/1.1`) | `false` | `none` | `false` | `false` |
| `h3-sse` | `h3-sse` | HTTP/3+SSE (`h3`) | `false` | `none` | `false` | `false` |
| `quic-wsp-binary` | `quic-wsp` | `0x02` (`wsp/1`) | `true` | `none` | `false` | `true` |
| `quic-wsp-compress` | `quic-wsp` | `0x02` (`wsp/1`) | `false` | `deflate-stream` | `false` | `true` |
| `quic-wsp-isolate` | `quic-wsp` | `0x02` (`wsp/1`) | `false` | `none` | `true` | `true` |
| `quic-wsp-v1-all` | `quic-wsp` | `0x02` (`wsp/1`) | `true` | `deflate-stream` | `true` | `true` |
| `wss-bin-v1-all` | `wss-bin` | `0x02` (`wsp.v1.bin`) | `true` | `deflate-stream` | `true` | `auth_mac=true` |
| `webtransport-v1-all` | `webtransport` | `0x02` (`h3` WT) | `true` | `deflate-stream` | `true` | `true` |

- **Additional R1 Latency Metrics:** In addition to `init_bytes`, `steady_bytes`, `recovery_bytes`, `total_bytes`, `median_recovery_ms`, `p95_recovery_ms`, and `max_recovery_ms`, every run records steady-state quote patch end-to-end delivery latency (`steady_median_latency_ms`, `steady_p95_latency_ms`, `steady_p99_latency_ms`, `interactive_probe_count`) while excluding the outage/recovery interval.
- **Invariants & Bounds:** Every run must pass the `15 s` initial/recovery/final convergence deadlines, strict `base_revision` patch continuity, `<= 1 GiB` combined RSS, and explicit TLS/ALPN + Windows TCP shaper verification disclosures.

## 5. Bulk-vs-Interactive Contention Tail-Latency Benchmark (`--suite contention`)

Measures Opt C (`stream_isolation = false` vs `true`) under simultaneous bulk saturation on `p1_30ms_0pct` (`10 Mbit/s`, `30 ms` RTT, `batch_deadline_ms = 0` so transport/queue preemption is measured directly without 20 ms coalescing masking):

- **Bulk Load Generator:** Continuous `60,000`-byte `AiContextOp::Upload` bursts + full 100-record `Quotes` snapshot re-subscriptions every `100 ms`.
- **Interactive Probes:** Continuous `Invoke` RPC round-trips every `35 ms` + `Quotes` `Patch` updates every `30 ms`.
- **Paired Configurations (6):** `quic-wsp-no-iso`, `quic-wsp-iso`, `wss-bin-no-iso`, `wss-bin-iso`, `webtransport-no-iso`, `webtransport-iso` (all using Opt A + Opt B + `auth_mac`).
- **Primary Contention Metric:** `interactive_p95_latency_ms` (`steady_median_latency_ms`, `steady_p95_latency_ms`, `steady_p99_latency_ms` over all interactive probes).
