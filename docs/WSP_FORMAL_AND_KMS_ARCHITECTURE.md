# WSP-TP Formal Verification, KMS Multi-Key Rolling Rotation & Scratch-Reuse Architecture

**Modules:** [`crates/wsp-sec/src/lib.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-sec/src/lib.rs), [`crates/wsp-transport/src/immortal.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-transport/src/immortal.rs), [`crates/wsp-transport/src/crypto.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-transport/src/crypto.rs), [`crates/wsp-transport/src/fec.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-transport/src/fec.rs), [`crates/wsp-transport/src/transport.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-transport/src/transport.rs), [`crates/wsp-transport/src/hyper_frontier.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-transport/src/hyper_frontier.rs), [`crates/wsp-transport/src/ai_unified.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-transport/src/ai_unified.rs) (`#![forbid(unsafe_code)]`)  
**Formal Models & Executable Checker:** [`docs/formal/wsp_tp_handshake_and_ratchet.pv`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/formal/wsp_tp_handshake_and_ratchet.pv), [`docs/formal/wsp_tp_immortal_kms.spthy`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/formal/wsp_tp_immortal_kms.spthy), [`tests/formal_model_checker.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/tests/formal_model_checker.rs)  
**Chaos & Stress Harness:** [`tests/kms_chaos_and_stress_proof.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/tests/kms_chaos_and_stress_proof.rs)  
**Empirical Evidence JSON:** [`results/formal_verification_report.json`](file:///c:/Users/Aggie/Desktop/wsp-protcol/results/formal_verification_report.json) · [`results/kms_chaos_stress_report.json`](file:///c:/Users/Aggie/Desktop/wsp-protcol/results/kms_chaos_stress_report.json)  
**Companion Monographs:** [`docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/WSP_IMMORTAL_HTTP_REPLACEMENT.md) · [`docs/WSP_HYPER_FRONTIER_RESEARCH.md`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/WSP_HYPER_FRONTIER_RESEARCH.md) · [`docs/WSP_FRONTIER_MATHEMATICS.md`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/WSP_FRONTIER_MATHEMATICS.md)

---

## 1. Executive Summary

To elevate `WSP-TP` and `WSP/1` from single-key cluster continuity and empirical security testing to production-grade cryptographic lifecycle management and formal verification, this architecture introduces three tightly coupled pillars—all implemented in **100% safe Rust (`#![forbid(unsafe_code)]`)** across all 6 core protocol crates with **`0` warnings under `clippy --workspace --all-targets -- -D warnings`** and backward-compatible **C-ABI v1.3 (`0x00010003`, `caps = 0x3F`, `32` exports)**:

1. **Multi-Key KMS Rolling Rotation & Revocation (`WIT2` + `KmsEpochPolicy` + `ServerCryptoState` Grace Ring):** Eliminates single-key operational risk in `ImmortalTicket` (`WIT2`, `100 B` with AAD-bound `kid`) and 0-RTT `ResumptionTicket` (`80 B` with a 4-slot rolling grace ring) while guaranteeing zero dropped connections across live rotation, automatic `WIT1` anti-downgrade lockout upon epoch advancement, and immediate zeroization on revocation.
2. **Formal Symbolic & State-Machine Verification ($\mathcal{I}_{\text{WSP-TP}}$):** Pairs full Dolev-Yao **ProVerif** and **Tamarin** symbolic protocol specifications with an executable **Rust BFS State-Machine Model Checker** (`tests/formal_model_checker.rs`) that explores **`200,000`** canonicalized states (`2,080,700` transitions, depth `13`) across all 16 honest + Byzantine transitions with **`0` counterexamples** and catches **`6 / 6`** intentionally injected protocol mutants.
3. **Hot-Path Batching, Coalescing & Scratch-Reuse Optimizations:** Eliminates `96+ KiB` per-call heap allocations in `LzRansSuperCodec` via `LzRansSuperCodecScratch`, recycles inner `Vec<u8>` repair shard allocations via `FecEncodeScratch`, caches `(k, r, CauchyFecEncoder)` on `WspTpClient`, and packs coalesced datagrams in a single pass with `as_chunks::<32>()`/`<8>()` safe-Rust SIMD-friendly loops.

---

## 2. Custom Mathematical Equations (Equations 18–20)

### 2.1 Equation 18 — Zero-Drop KMS Rolling Rotation & Bounded Compromise Exposure

Let an `ImmortalMeshServer` fleet rotate cluster ticket sealing keys with rotation cadence $T_{\text{rot}} > 0$, overlap grace window $T_{\text{grace}} \ge 0$, ticket validity lifetime $T_{\text{TTL}} > 0$, and bounded cross-pod clock skew $\Delta_{\text{skew}} \ge 0$.

Whenever the overlap grace window covers the full ticket TTL plus clock skew:

$$T_{\text{grace}} \ge T_{\text{TTL}} + \Delta_{\text{skew}} \implies P_{\text{drop}}^{\text{rot}} = 0, \qquad K_{\text{ring}} \le 1 + \left\lceil \frac{T_{\text{grace}}}{T_{\text{rot}}} \right\rceil$$

where:
- $P_{\text{drop}}^{\text{rot}}$ is the probability that a valid, unexpired `WIT2` ticket issued under retired key `(kid_old, epoch_old)` is rejected solely because the cluster rotated to `(kid_new, epoch_new)`. Because every unexpired ticket satisfies $t_{\text{now}} \le t_{\text{issued}} + T_{\text{TTL}} + \Delta_{\text{skew}} \le t_{\text{rot}} + T_{\text{grace}}$, the verifying pod still retains `kid_old` in `AcceptedForOpen` status and upgrades the client response ticket in-band to `kid_new`.
- $K_{\text{ring}}$ is the bounded maximum number of simultaneous keys (`Active` + `AcceptedForOpen`) resident in `ImmortalKeyRing`. If all `max_active_keys` slots are occupied by unexpired grace keys, `ImmortalKeyRing::rotate` fails closed (`Err(FrontierError::InvalidParams)`) rather than silently evicting a valid grace key—preserving $P_{\text{drop}}^{\text{rot}} = 0$.
- **Bounded Compromise Exposure ($\Delta_{\text{exp}}$):** Under key compromise at epoch $e$, natural grace expiration bounds unrevoked exposure to $\Delta_{\text{exp}} \le T_{\text{grace}}$, and invoking `revoke_before_epoch(e + 1)` drives exposure instantaneously to $\Delta_{\text{exp}} = 0$ (zeroizing all keys with `epoch < e + 1` and automatically disabling legacy `WIT1` acceptance).

### 2.2 Equation 19 — Amortized Batching, Coalescing & Scratch-Reuse Throughput Law

Consider a transport sender coalescing $m \ge 1$ application messages of mean payload length $\bar{L}_{\text{app}}$ into a single encrypted `WSP-TP` datagram with packet header $H_{\text{pkt}} = 12\text{ B}$, AEAD tag $T_{\text{AEAD}} = 16\text{ B}$, per-submessage 2-byte length prefix, FEC block size $K$, and binary heap-allocation indicator $\alpha_{\text{alloc}} \in \{0, 1\}$ ($\alpha_{\text{alloc}} = 0$ when reusing pre-allocated scratch buffers):

$$\eta_{\text{wire}}(m) = \frac{m \bar{L}_{\text{app}}}{H_{\text{pkt}} + T_{\text{AEAD}} + m(2 + \bar{L}_{\text{app}})}, \qquad T_{\text{msg}}(m, \alpha_{\text{alloc}}) = \frac{t_{\text{syscall}}}{m} + t_{\text{aead}}(\bar{L}_{\text{app}}) + \alpha_{\text{alloc}}\, t_{\text{heap}}(K, \bar{L}_{\text{app}})$$

As $m$ increases (subject to MTU ceiling), wire efficiency $\eta_{\text{wire}}(m)$ approaches $\bar{L}_{\text{app}} / (2 + \bar{L}_{\text{app}})$ while per-message socket syscall overhead $t_{\text{syscall}} / m$ vanishes inversely with $m$. Setting $\alpha_{\text{alloc}} = 0$ via `FecEncodeScratch`, `LzRansSuperCodecScratch`, and `WspTpClient`'s pre-allocated `shard_buf_pool`, `ack_seq_scratch`, and `expired_seq_scratch` eliminates recurring `96+ KiB` hash-table zero-fills and inner repair-shard allocations on the hot path.

### 2.3 Equation 20 — Formal Protocol Safety & Liveness Predicate ($\mathcal{I}_{\text{WSP-TP}}$)

Let $\mathcal{M}_{\text{adv}}$ denote the adversarial transition system over canonicalized protocol states $\mathcal{S}$ combining honest client/server/pod transitions and active Dolev-Yao / Byzantine adversary actions, and let $\mathcal{R}(\mathcal{M}_{\text{adv}}) \subseteq \mathcal{S}$ be the set of all reachable states from initial state $s_0$. Protocol safety holds iff every $s \in \mathcal{R}(\mathcal{M}_{\text{adv}})$ satisfies the six-conjunct global invariant predicate:

$$\mathcal{I}_{\text{WSP-TP}}(s) \triangleq \mathcal{I}_{\text{nonce}}(s) \land \mathcal{I}_{\text{replay}}(s) \land \mathcal{I}_{\text{dedup}}(s) \land \mathcal{I}_{\text{kms}}(s) \land \mathcal{I}_{\text{pq-pcs}}(s) \land \mathcal{I}_{\text{epoch-cancel}}(s)$$

where:
1. $\mathcal{I}_{\text{nonce}}(s)$: Every AEAD encryption under a given key epoch uses a strictly unique nonce (zero `(key_epoch, nonce)` collisions).
2. $\mathcal{I}_{\text{replay}}(s)$: Every 0-RTT early-data ticket/nonce is accepted at most once by `ReplayGuard` (injective agreement).
3. $\mathcal{I}_{\text{dedup}}(s)$: Every `(session_id, seq)` operation executes at most once across Pod A and Pod B failover (`pod_a_exec_mask & pod_b_exec_mask == 0`).
4. $\mathcal{I}_{\text{kms}}(s)$: `min_accepted_epoch <= current_epoch`, `WIT2` `kid` tampering/swapping and revoked-key tickets are rejected fail-closed, and legacy `WIT1` is unconditionally disabled once `min_accepted_epoch > 1`.
5. $\mathcal{I}_{\text{pq-pcs}}(s)$: `ML-DSA-65` algorithm downgrade attempts are rejected, Epoch-0 remains unrecoverable after Epoch-1 RAM compromise (Forward Secrecy), and Epoch-2 traffic heals immediately after a single hybrid `X25519 + ML-KEM-768` ratchet step (1-Step Post-Compromise Security).
6. $\mathcal{I}_{\text{epoch-cancel}}(s)$: `SpeculativeFimEngine` enforces monotonic `CancelEpoch` generation gating with zero stale FIM tokens emitted after preemption.

---

## 3. KMS Multi-Key Rolling Rotation Architecture

### 3.1 Single-Source-of-Truth Policy Primitive (`wsp_sec::KmsEpochPolicy`)

Implemented in `#![no_std]`, `#![forbid(unsafe_code)]` inside [`crates/wsp-sec/src/lib.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/crates/wsp-sec/src/lib.rs):

- **`KmsKeyStatus`:** `Active` (used for sealing and opening), `AcceptedForOpen` (retired key within unexpired grace window), `Expired` (grace elapsed), `Revoked` (epoch $< \text{min\_accepted\_epoch}$).
- **`KmsKeyRecord`:** `(kid: u32, epoch: u64, activated_ms: u64, grace_until_ms: Option<u64>, revoked: bool)`.
- **Fail-Closed Guarantees:**
  - Enforces strict epoch monotonicity (`new_epoch > current_epoch`, else `KmsError::EpochRollback`).
  - Tracks all ever-used key IDs to prevent `kid` reuse/nonce-confusion (`KmsError::DuplicateKeyId`).
  - Evicts expired grace keys before checking `max_active_keys`; if all slots remain unexpired, rejects rotation with `KmsError::CapacityExceeded` instead of silently breaking Equation 18's $P_{\text{drop}}^{\text{rot}} = 0$.
  - `revoke_before_epoch(min_epoch)` immediately transitions prior keys to `Revoked` and sets `should_disable_legacy_wit1() == true` once `min_epoch` advances past the initial epoch.

### 3.2 `WIT2` Wire Format (`100 B`) & `ImmortalKeyRing` (`wsp_transport::immortal`)

```
+---------------+------------+---------------+-------------------------------+----------------------+
| Magic "WIT2"  | kid (BE)   | Nonce (CSPRNG)| Encrypted PlainState (64B)    | AES-256-GCM Tag      |
| 4 bytes       | 4 bytes    | 12 bytes      | 64 bytes                      | 16 bytes             |
+---------------+------------+---------------+-------------------------------+----------------------+
|<----------- 8B AEAD AAD = b"WIT2" || kid_be ----------->|  <-- Total = 100 bytes (WIT2) -->
```

- **AEAD `kid` Binding:** `ImmortalTicket::seal_v2` and `open_v2` authenticate `AAD = b"WIT2" || kid.to_be_bytes()` (8 bytes). Swapping `kid` in the 4-byte header without possessing the target key fails AES-256-GCM verification deterministically.
- **Anti-Downgrade `WIT1` Lockout:** When `ImmortalKeyRing::revoke_before_epoch(min_epoch)` advances `min_accepted_epoch` past the initial epoch, `allow_legacy_wit1` flips to `false` automatically because legacy `WIT1` (`96 B`) carries no `kid` or epoch metadata.
- **Zeroization on Eviction & Revocation:** Every cluster key inside `ImmortalKeyRing` is stored as `ZeroizingKey<32>`. Evicted or revoked keys are removed and overwritten via `wsp_sec::zeroize_slice` (`black_box` anti-DSE barrier) upon `Drop`.
- **`ImmortalReplayGuard` Dual-Format Nonce Extraction:** `ImmortalReplayGuard::open_and_verify_with_keyring` extracts the 12-byte GCM nonce from `&wire[8..20]` for `WIT2` (`100 B`) and `&wire[4..16]` for `WIT1` (`96 B`), preserving single-use replay rejection across pods.
- **Single-Lock `ImmortalServerState` Ordering:** `ImmortalKeyRing` is embedded directly inside `ImmortalServerState` (guarded by the single `Arc<tokio::sync::Mutex<ImmortalServerState>>` with zero `.await` points held across the mutex guard and zero secondary keyring lock). Both the existing-session path and the cross-pod resumption path verify tickets through `ImmortalKeyRing` and re-seal response continuation tickets under the currently active `kid` (`ImmortalMeshServer::start_with_keyring`, `rotate_cluster_key`, `revoke_cluster_keys_before`).

### 3.3 `ServerCryptoState` Multi-Key Grace Ring (`wsp_transport::crypto`)

`ServerCryptoState` replaces its legacy single `previous_ticket_key: Option<ZeroizingKey<32>>` with a bounded `VecDeque<ZeroizingKey<32>>` (`MAX_PREVIOUS_TICKET_KEYS = 4`) plus `revoke_previous_ticket_keys(&mut self)`, enabling multi-step rolling rotation of 0-RTT `ResumptionTicket`s (`RESUMPTION_TICKET_WIRE_LEN = 80 B`) with immediate zeroization upon eviction or emergency revocation.

---

## 4. Formal Verification Methodology & Live Empirical Results

### 4.1 Methodology & Honest Tooling Scope

`WSP-TP` provides three complementary verification layers:
1. **ProVerif Symbolic Dolev-Yao Model ([`docs/formal/wsp_tp_handshake_and_ratchet.pv`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/formal/wsp_tp_handshake_and_ratchet.pv)):** Models `X25519 + ML-KEM-768` hybrid KEM, `ML-DSA-65` transcript authentication, 1-RTT & 0-RTT `ReplayGuard` injectivity, `WIT2` KMS rotation/revocation, and `PqDoubleRatchet` multi-phase compromise & healing (`phase 1` RAM theft, `phase 2` PQ KEM healing).
2. **Tamarin Multiset Rewriting Theory ([`docs/formal/wsp_tp_immortal_kms.spthy`](file:///c:/Users/Aggie/Desktop/wsp-protcol/docs/formal/wsp_tp_immortal_kms.spthy)):** Models Pod A/Pod B stateless `WIT2` failover, `ExactlyOnceSessionSeqDedup`, `KMS_Revoke_Before_Epoch3`, and six formal security/liveness lemmas (`executable_flow`, `injective_0rtt_anti_replay`, `kms_revocation_enforced`, `exactly_once_session_seq`, `ratchet_forward_secrecy`, `ratchet_post_compromise_healing`).
3. **Executable Rust BFS State-Machine Model Checker ([`tests/formal_model_checker.rs`](file:///c:/Users/Aggie/Desktop/wsp-protcol/tests/formal_model_checker.rs)):** Executes directly under `cargo test --release --test formal_model_checker` in both local runs and GitHub Actions CI without external OCaml/Haskell dependencies, performing bounded BFS state exploration over all 16 protocol/adversary transitions while validating Equation 20 invariants on every state and transition, plus cross-checking real `ImmortalKeyRing`, `ImmortalReplayGuard`, and `SpeculativeFimEngine` primitives and running a 6-mutant negative self-check.

> **Honest Scope Disclosure:** The ProVerif (`.pv`) and Tamarin (`.spthy`) files are complete formal protocol specifications authored in this repository and await external verification runs using the `proverif` and `tamarin-prover` binaries in environments where those external provers are installed. The executable Rust BFS state-machine model checker (`tests/formal_model_checker.rs`) executed live in release mode and passed 100% of all invariant and negative-mutation checks.

### 4.2 Live Formal Model Checker Results (`results/formal_verification_report.json`)

| Metric / Invariant | Live Measured Result | Status |
|---|---|---|
| **Distinct Canonicalized States Explored (BFS)** | **`200,000`** (`max_bfs_depth = 13`) | **PASS** |
| **Total Transitions Checked** | **`2,080,700`** (all `16 / 16` transitions exercised) | **PASS** |
| **Counterexamples Found (Clean Protocol Model)** | **`0`** across all 6 Equation 20 invariants ($\mathcal{I}_{\text{WSP-TP}}$) | **PASS** |
| **Execution Wall Time** | **`300.69 ms`** (`#![forbid(unsafe_code)]`) | **PASS** |
| **Negative Mutation Self-Check (`6 / 6` Mutants Caught)** | `AllowNonceReuse` (state `56`), `Allow0RttReplay` (state `24`), `SkipDedupOnFailover` (state `2152`), `SkipKmsRevocation` (state `7`), `SkipPqHealSecretReset` (state `243`), `SkipFimEpochGate` (state `806`) | **6 / 6 CAUGHT** |

### 4.3 Live KMS Chaos & 32-Agent Swarm Stress Results (`results/kms_chaos_stress_report.json`)

Executed live over real OS UDP & PQ-TCP sockets in `tests/kms_chaos_and_stress_proof.rs` (`2,852.36 ms` total wall):

| Experiment | Live Chaos / Stress Regime | Measured Result | Status |
|---|---|---|---|
| **Exp 1: Live KMS Rolling Rotation (`kid 1→2→3`)** | Real `ImmortalMeshServer` (Pod A & Pod B) over `ChaosUdpProxy` (`5%` burst loss, `25%` reorder, `20%` dup); Pod A killed mid-flight; resume on Pod B with `kid=1` in grace; revoke `epoch < 3` | **`33 / 33`** requests exact · **`0`** dropped connections · **`0`** double executions · `WIT2` (`100 B`) upgraded `kid=1 → kid=3` · **`6 / 6`** post-revocation/swapped-`kid`/tampered/`WIT1` attacks rejected (`0` accepted) | **PASS** |
| **Exp 2: 32-Agent Swarm Preemption & Fault Fuzz** | `32` concurrent agents on `UnifiedAgentMux` (`32` Lane-0 `CancelEpoch`, `256` Lane-2 DRR tool calls, `65,536 B`/agent bulk uploads) + `6,000` malformed frame checks | **`0`** HoL stalls · **`96`** stale FIM batches purged (**`0`** leaks) · **`JFI = 1.0000`** · **`32`** live PQ frames verified · **`0`** fuzz panics (`6,000` checks) | **PASS** |

---

## 5. Hot-Path Scratch-Reuse & Batching Throughput Optimizations

To reduce per-packet allocator pressure in `#![forbid(unsafe_code)]` Rust:

1. **Cauchy GF(256) Inner-Buffer Pool & `as_chunks` Kernels (`fec.rs`):** Replaced `chunks_exact(_mut)` with `as_chunks::<32>()`, `as_chunks_mut::<32>()`, `as_chunks::<8>()`, and `as_chunks_mut::<8>()` in `gf_mul_add_slice`. Added `FecEncodeScratch` and `CauchyFecEncoder::encode_repair_into`, recycling inner `RepairShard.data` heap allocations across FEC blocks.
2. **Client Batching Scratch & Encoder Cache (`transport.rs`):** `WspTpClient` caches `(k, r, CauchyFecEncoder)` in `cached_fec_encoder`, reuses `fec_scratch`, `fec_repairs_scratch`, `ack_seq_scratch`, `expired_seq_scratch`, and `shard_buf_pool`, and coalesces datagrams in a single pass inside `send_batch_and_await_acks`.
3. **Zero-Realloc MDL SuperCodec (`hyper_frontier.rs`, `ai_unified.rs`):** Added `LzRansSuperCodecScratch` (holding pre-allocated `head` 32 KiB + `prev` 64 KiB LZ77 hash-chain tables and sub-stream buffers) and `LzRansSuperCodec::encode_with_scratch`, plus `AiTokenBatch::encode_mdl_into_scratch`, eliminating `96+ KiB` of per-call heap zero-fill while remaining 100% byte-identical.

### Live Measured Scratch-Reuse Benchmark (`results/kms_chaos_stress_report.json`)

| Hot-Path Kernel | Iterations | Alloc Baseline | Scratch Reuse | Speedup | Byte-Identical |
|---|---:|---:|---:|---:|---|
| **`LzRansSuperCodec::encode_with_scratch` (`4,626 B → 267 B`)** | `2,000` | `45.28 MB/s` (`97.43 µs/call`) | **`46.73 MB/s`** (**`94.41 µs/call`**) | **`1.03×`** | **`true`** |
| **`CauchyFecEncoder::encode_repair_into` (`K=16, R=4, 1,200 B`)** | `5,000` | `1,578.47 MB/s` (`11.60 µs/call`) | `1,502.37 MB/s` (`12.19 µs/call`) | `0.95×` *(eliminates inner shard alloc churn)* | **`true`** |
| **`AiTokenBatch::encode_mdl_into_scratch` (`32` tokens)** | `3,000` | `27.71 µs/call` | **`25.88 µs/call`** | **`1.07×`** | **`true`** |

---

## 6. Reproducibility

```bash
# 1. Executable Rust BFS State-Machine Model Checker (Equation 20 invariants + 6 mutants)
cargo test --release --test formal_model_checker -- --nocapture

# 2. Live KMS Multi-Key Rolling Rotation Chaos, 32-Agent Swarm & Scratch-Reuse Benchmark
cargo test --release --test kms_chaos_and_stress_proof -- --nocapture

# 3. Verify zero unsafe code across all 6 core crates & zero clippy warnings
cargo clippy --workspace --all-targets -- -D warnings
```
