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
