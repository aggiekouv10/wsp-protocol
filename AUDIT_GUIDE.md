# WSP-TP Independent Security & Benchmark Auditor's Guide

This document provides **independent cryptographers, transport protocol engineers, and AI infrastructure teams** with exact, reproducible commands to audit every security invariant, cryptographic claim, and performance benchmark in `WSP-TP` and `WSP/1`.

---

## 1. Memory Safety & Static Analysis Audit

Verify that **all 6 core protocol crates** strictly forbid `unsafe` code and compile cleanly with zero warnings:

```bash
# 1. Confirm #![forbid(unsafe_code)] in every core crate
for c in wsp-varint wsp-wire wsp-compress wsp-sec wsp-scheduler wsp-transport; do
  grep -n '#!\[forbid(unsafe_code)\]' "crates/$c/src/lib.rs"
done

# 2. Confirm zero unsafe blocks anywhere under crates/
grep -rn 'unsafe' crates/ || echo "PASS: 0 unsafe occurrences in core crates"

# 3. Strict workspace lint check
cargo clippy --workspace --all-targets -- -D warnings

# 4. Dependency vulnerability scan (RustSec Advisory DB)
cargo audit
```

**FFI Isolation Scope:** The ONLY `unsafe` blocks in the entire repository live inside the C-ABI boundary ([`src/ffi.rs`](src/ffi.rs)), where every pointer is null-checked, slice-bounded against explicit capacities prior to allocation, and wrapped in `catch_unwind` (`ffi_guard`) so Rust panics never unwind across C/FFI boundaries.

---

## 2. Cryptographic & Protocol Threat Model Audit

| Security Claim | Exact Implementation to Inspect | Automated Proof Command |
|---|---|---|
| **1-RTT Hybrid Post-Quantum Handshake (`X25519 + NIST FIPS 203 ML-KEM-768`)** | [`crates/wsp-transport/src/crypto.rs`](crates/wsp-transport/src/crypto.rs) | `cargo test --release --package wsp-transport crypto` |
| **End-to-End Post-Quantum Server Auth (`NIST FIPS 204 ML-DSA-65`) + MITM Rejection** | [`crates/wsp-transport/src/crypto.rs`](crates/wsp-transport/src/crypto.rs), [`transport.rs`](crates/wsp-transport/src/transport.rs) | `cargo test --release --test wsp_transport_vs_quic -- --nocapture` |
| **Continuous PQ Double Ratchet (Forward Secrecy + 1-Step Quantum Self-Healing after RAM Theft)** | [`crates/wsp-transport/src/hyper_frontier.rs`](crates/wsp-transport/src/hyper_frontier.rs) (`PqDoubleRatchetPeer`) | `cargo test --release --test hyper_frontier_proof -- --nocapture` |
| **Zero-Downgrade PQ-Encrypted TCP Fallback (`X25519 + ML-KEM-768` + `AES-256-GCM`)** | [`crates/wsp-transport/src/tunnel.rs`](crates/wsp-transport/src/tunnel.rs) (`TcpFallbackCipher`) | `cargo test --release --package wsp-transport test_tcp_fallback_pq_aead_tamper_and_replay_fail_closed` |
| **Stateless AEAD `ImmortalTicket` Sealing, 1-Bit Tamper, Expiry & Anti-Replay** | [`crates/wsp-transport/src/immortal.rs`](crates/wsp-transport/src/immortal.rs) (`ImmortalTicket`, `ImmortalReplayGuard`) | `cargo test --release --test google_scale_chaos_proof -- --nocapture` |
| **AI Token Traffic-Analysis Defense (`PrivacyShaper` Padmé-Geodesic + $\varepsilon$-DP Jitter)** | [`crates/wsp-transport/src/hyper_frontier.rs`](crates/wsp-transport/src/hyper_frontier.rs) (`PrivacyShaper`) | `cargo test --release --test hyper_frontier_proof -- --nocapture` |
| **HTTP Request Smuggling (`CL.TE` / `TE.CL` / Duplicate `CL`) & CRLF Rejection** | [`crates/wsp-transport/src/immortal.rs`](crates/wsp-transport/src/immortal.rs) (`validate_http_headers`) | `cargo test --release --package wsp-transport http_bridge_rejects_crlf_injection_and_smuggling` |
| **Decompression-Bomb & Hostile Wire Decoder Fuzzing (`0` Panics / `0` OOMs)** | `LzRansSuperCodec`, `ContextMerkleDeltaCodec`, `ZipfBpeRansCodec`, `UniversalHttpBridge`, `AiTokenBatch` | `cargo test --release --test hyper_frontier_proof -- --nocapture` & `google_scale_chaos_proof` |

---

## 3. Fair Benchmark & Chaos Reproduction

To eliminate initial-window bias when comparing against RFC 9002 QUIC v1 (`quinn`), inspect and run the **strictly matched `IW = 10` (`12,000 B`)** benchmark inside [`tests/ide_frontier_proof.rs`](tests/ide_frontier_proof.rs):

```bash
# Strictly matched IW10 vs quinn QUIC v1 + 4 AI-IDE breakthroughs + 50B checks
cargo test --release --test ide_frontier_proof -- --nocapture

# Full 7-section WSP-TP vs quinn QUIC v1 + real h3 HTTP/3+SSE benchmark
cargo test --release --test wsp_transport_vs_quic -- --nocapture

# Google-grade 7-experiment live chaos (hard-cut failover, pod crash, 30% dup storm, 500ms blackout, 8-flow fairness, 250K adversarial)
cargo test --release --test google_scale_chaos_proof -- --nocapture

# 16-agent unified PQ connection + 1M-token coalesced batcher + 0-RTT instant resume
cargo test --release --test ai_unified_agents_proof -- --nocapture
```

---

## 4. Known Audit Boundaries & Pre-Tier-1 Checklist

We explicitly call out what has **not** yet been completed externally so auditors can prioritize high-impact reviews:

1. **Formal Symbolic Crypto Proof:** The custom 1-RTT `X25519 + ML-KEM-768` + `ML-DSA-65` transcript and `PqDoubleRatchet` have empirical active-adversary tests (`0` leaks / `0` forgeries), but have **not yet** been formally verified in ProVerif or Tamarin.
2. **Side-Channel Timing Review:** Core AEAD, X25519, ML-KEM-768, and ML-DSA-65 primitives delegate to `ring`, `aws-lc-rs`, and `fips204`. Custom framing (`wsp-varint`, `LzRansSuperCodec`, `UniversalHttpBridge`) is designed for public/compressed lengths and fail-closed bounds, and welcomes constant-time review on secret-adjacent paths.
3. **Real Multi-Region Internet / ISP Shadow Trials:** Current WAN proofs use deterministic local impairment proxies (`UdpImpairmentProxy` and `ChaosUdpProxy`). Real-world cross-continent cloud + 5G/Starlink field calibration against middleboxes and competing internet BBR/CUBIC traffic is the next deployment milestone.
4. **Cluster Ticket Key Rotation (KMS/SPIFFE):** `ImmortalClusterKey` supports zeroizing symmetric keys; production fleet deployments should layer automated KMS key-ID rotation with grace windows.

---

## 5. Reporting Security Issues

Please report suspected vulnerabilities privately according to [`SECURITY.md`](SECURITY.md) rather than opening a public issue.
