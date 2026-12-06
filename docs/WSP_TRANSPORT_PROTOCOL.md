# WSP-TP: Greenfield Post-Quantum, Erasure-Coded, Delay-Velocity UDP Transport Protocol

**Crate:** `crates/wsp-transport` (`#![forbid(unsafe_code)]`)  
**Benchmark Harness:** `tests/wsp_transport_vs_quic.rs`  
**Raw Empirical Evidence:** `results/wsp_transport_vs_quic.json`

---

## 1. Why Greenfield Beyond QUIC v1 (RFC 9000 / 9001 / 9002)?

Standard QUIC v1 solved TCP's cross-stream head-of-line blocking and combined transport with TLS 1.3, yet four structural bottlenecks remain baked into RFC 9000–9002:

1. **ARQ-Only Loss Recovery Stalls Tail Latency:** Losing one UDP packet forces at least one full round-trip (`1.5–2.5+ RTT`) before retransmission delivers the lost bytes.
2. **Heavy Handshake & Variable Header Parsing:** QUIC + TLS 1.3 + X.509 certificates exchange ~6.4–8.0 KB across 9–13 packets on cold start, and short headers + varint STREAM frames + header-protection AES-ECB masking add ~42–58 bytes of framing/crypto overhead per packet.
3. **Bufferbloat & Wireless Loss Collapse:** CUBIC collapses under random wireless packet loss (up to 47× goodput drop at 2% random loss); standard BBR probes aggressively and builds standing queues (`10–22 ms` p95 queueing delay).
4. **High ACK Overhead:** Variable-length ACK range blocks grow under bursty loss.

**`WSP-TP`** is a greenfield UDP transport protocol engineered from first principles in safe Rust (`#![forbid(unsafe_code)]`) to beat QUIC v1 on **handshake bytes, clean micro-message latency, lossy WAN p99 tail latency, wireless congestion stability, and packet crypto throughput**.

---

## 2. Mathematical Equations & Conditioning

### 2.1 Adaptive Systematic Cauchy GF($2^8$) Forward Erasure Coding (`fec.rs`)

Over $\text{GF}(2^8)$ with irreducible polynomial $P(x) = x^8 + x^4 + x^3 + x^2 + 1$ (`0x11D`), each block of $K$ data packets is transmitted **systematically** (zero decode latency on clean paths) followed by $R$ linear-combination repair packets formed by the Cauchy matrix:

$$C_{i,j} = \big((i + K) \oplus j\big)^{-1} \in \text{GF}(2^8), \qquad 0 \le i < R,\; 0 \le j < K,\; K + R \le 255$$

Because every square submatrix of a Cauchy matrix over $\text{GF}(2^8)$ is non-singular, the code is provably **Maximum Distance Separable (MDS)**: receiving **any** $K$ of $K+R$ packets recovers all $K$ original packets in **0 extra RTTs**.

To pay **0% overhead on clean links** while suppressing tail stalls on lossy links, `AdaptiveFecController` maintains a 1-D Kalman-smoothed loss estimate $\hat{p} \in [0, 0.5]$ and evaluates our redundancy conditioning equation:

$$R^*(K, \hat{p}) = \begin{cases} 0 & \text{if } \hat{p} < 10^{-4} \quad (\text{clean link: } 0\text{B repair, } 0\text{B FEC tag}) \\ \min\!\left(R_{\max},\; \left\lceil K \cdot \frac{\hat{p}}{1 - \hat{p}} + z_\varepsilon \sqrt{K \cdot \hat{p}(1 - \hat{p})} \right\rceil\right) & \text{otherwise} \end{cases}$$

When $R^* = 0$, the sender switches header discriminant from `PacketKind::DataFec` (`6`) to `PacketKind::Data` (`0`), eliminating even the 6-byte `FecDataTag` from clean-link packets.

### 2.2 Gradient-Conditioned Delay-Velocity Control — GDVC (`cc.rs`)

Let $d(t)$ be measured RTT, $d_{\min}$ be the windowed minimum propagation RTT, $q(t) = d(t) - d_{\min}$ be queueing delay, $\dot{q}(t)$ be the smoothed queueing velocity, and $\hat{p}_{\text{cong}}(t)$ be congestion-correlated loss (filtering out random wireless drops whenever $q(t)/d_{\min} < \theta_q = 0.15$).

Define the **Dimensionless Congestion Potential**:

$$\Phi(t) = \alpha \cdot \frac{q(t)}{d_{\min} + \epsilon} + \beta \cdot \frac{\max(0, \dot{q}(t))}{\text{SRTT} + \epsilon} + \gamma \cdot \hat{p}_{\text{cong}}(t)$$

with smooth $C^\infty$ **Lyapunov-Conditioned Sigmoid Pacing Gain**:

$$G(\Phi) = G_{\min} + \frac{G_{\max} - G_{\min}}{1 + \exp\!\big(\kappa(\Phi - \Phi_0)\big)}, \qquad R_{\text{pace}}(t) = G(\Phi(t)) \cdot \hat{B}(t)$$

Defaults $(\alpha = 2.2,\; \beta = 1.8,\; \gamma = 6.0,\; \kappa = 2.4,\; \Phi_0 = 0.55,\; G_{\min} = 0.72,\; G_{\max} = 1.28)$ produce predictive derivative damping before queues fill, zero sawtooth limit cycles, and immunity to random wireless erasures.

### 2.3 Compact 12-Byte Sealed Header, 256-Bit SACK Span Invariant, Migration & Key Rotation (`packet.rs`, `crypto.rs`, `transport.rs`)

- **Fixed 12-byte header** (`flags: 1B`, `conn_id: 4B`, `pkt_seq: 4B`, branchless 24-bit `meta = lane(2b) | stream_id(6b) | payload_len(16b)`) authenticated as AAD under `AES-256-GCM` or `ChaCha20-Poly1305` (16B tag -> **28B total overhead**).
- **Zero nonce bytes on the wire:** Deterministic 96-bit nonce `epoch(u32) || dir(u8) || pkt_seq(u32) || 0u24` with strictly monotonic `pkt_seq`.
- **40-byte 256-bit SACK frame** (`largest_acked: 4B`, `ack_delay_us: 4B`, `sack_bitmap: [u64; 4]`) covering 257 consecutive sequence numbers in O(1) bit operations, paired with clean-link 8:1 ACK decimation (plus 2 ms trailing flush) and the exact sequence-span invariant $\text{next\_tx\_seq} - \min_{s \in \text{unacked}}(s) + (K + R) \le 248 < 256$.
- **Zero-Downtime AEAD-Authenticated Connection Migration:** Connections demux by `conn_id`; `peer_addr` updates seamlessly ONLY after 256-bit AEAD authentication succeeds, preventing spoofed-IP hijacks while surviving Wi-Fi/5G NAT rebinding with 0 dropped messages.
- **Forward-Secret Live Epoch Key Rotation (`PacketKind::KeyUpdate = 7`):** Mid-connection HKDF-SHA256 ratchet increments `epoch` (`0 -> 1 -> 2...`) with zero dropped messages and immediate zeroization of prior epoch keys (`wsp-sec::ZeroizingKey`).
- **Universal C-ABI Adoption:** Exposed via 7 `wsp_tp_*` exports (**24 total symbols** in `wsp.dll`, `wsp_abi_capabilities() == 0x1F`) with native drop-in `WspTpServer` / `WspTpClient` bindings in Rust, C, C++20, Python, C#/.NET 8, and Java 22 Panama FFM.

### 2.4 Single-MTU 1-RTT Post-Quantum Handshake & Replay-Guarded 0-RTT (`crypto.rs`)

- **1-RTT (`X25519 + NIST FIPS 203 ML-KEM-768` via `aws-lc-rs`):** `ClientHello` (`1,241 B`) and `ServerHello` (`1,243 B`, carrying an 80B AEAD-sealed resumption ticket + 16B constant-time confirmation tag) fit in **2 single-MTU UDP datagrams (`2,484 B` total)**.
- **0-RTT Resumption:** Client sends sealed ticket + fresh 16B nonce + encrypted early payload (`352 B` round-trip total); server enforces `wsp-sec::ReplayGuard` before decrypting early data in 0.5 RTT and upgrading keys with ephemeral X25519 forward secrecy.

---

## 3. Empirical Head-to-Head Results (`WSP-TP` vs Real `quinn` QUIC v1)

All live UDP benchmarks ran through the exact same deterministic `UdpImpairmentProxy` (identical delay, loss, burst model, and PRNG seed).

### 3.1 Handshake, 0-RTT Resumption & Full End-to-End Post-Quantum Auth (`ML-KEM-768 + ML-DSA-65`)
| Protocol | Scenario | Median Latency | Total Wire Bytes | Packets | Auth |
|---|---|---:|---:|---:|---|
| **WSP-TP 1-RTT (`X25519+ML-KEM-768`)** | Loopback (0 ms) | **0.67 ms** | **2,484 B** | **2** | Unpinned fast mode |
| **WSP-TP 0-RTT Resume + Early RPC** | Loopback (0 ms) | **0.54 ms** | **352 B** | **2** | PQ-Ticket + ReplayGuard |
| **WSP-TP 1-RTT PQ-Auth (`ML-KEM-768 + ML-DSA-65`)** | Loopback (0 ms) | **1.42 ms** (`1.25 ms` min) | **5,943 B** | **6** | **NIST FIPS 204 ML-DSA-65 (MITM Rejected)** |
| QUIC v1 1-RTT (`quinn` + `X25519MLKEM768`) | Loopback (0 ms) | 0.99 ms | 6,448 B | 10 | Classical ECDSA-P256 |

### 3.2 Clean-Link Streams (0% Loss, Adaptive FEC = 0, Zero-Wait Flight-Tail SACK)
| Scenario | WSP-TP Wall / p95 | WSP-TP Wire | QUIC v1 Wall / p95 | QUIC v1 Wire | Speedup |
|---|---:|---:|---:|---:|---|
| Loopback `240 × 200B` | **0.7 ms / 0.6 ms** | **50,256 B (+4.7%)** | 0.9 ms / 0.6 ms | 51,710 B (+7.7%) | **1.29× wall, -2.8% wire** |
| WAN 30 ms `240 × 200B` | **61.0 ms / 60.6 ms** | **50,328 B (+4.8%)** | 186.5 ms / 186.3 ms | 51,200 B (+6.7%) | **3.06× wall & p95, -1.7% wire** |
| WAN 30 ms `160 × 1000B` | **62.8 ms / 61.9 ms** | **165,920 B (+3.7%)** | 310.3 ms / 279.0 ms | 167,637 B (+4.8%) | **4.94× wall, 4.51× p95, -1.0% wire** |

### 3.3 Lossy WAN Tail Latency (`64 × 900B`, 100 ms RTT — Zero-RTT FEC Recovery vs ARQ)
| Scenario | WSP-TP p50 / p95 / p99 | WSP-TP Wall (FEC Rec) | QUIC v1 p50 / p95 / p99 | QUIC v1 Wall | p99 Improvement |
|---|---:|---:|---:|---:|---:|
| `p2` (100 ms, 1% loss) | **122.8 / 123.1 / 123.1 ms** | **123.4 ms** (0) | 310.0 / 403.0 / 403.0 ms | 403.1 ms | **3.27× lower p99** |
| `p3` (100 ms, 3% loss) | **124.9 / 125.1 / 125.1 ms** | **125.4 ms** (3) | 469.7 / 501.4 / 501.4 ms | 501.5 ms | **4.01× lower p99** |
| `p4` (100 ms, 5% burst) | **123.5 / 123.7 / 123.8 ms** | **124.0 ms** (4) | 279.2 / 528.1 / 528.1 ms | 528.2 ms | **4.27× lower p99** |

### 3.4 Live Head-to-Head AI Token Streaming (`WSP-TP` vs Real `HTTP/3 + SSE (quinn + h3)`, 250 Tokens)
| Scenario | Protocol | Wall Time | Tokens/sec | TTFT | p99 Token | Wire Bytes (Packets) | Wire Savings |
|---|---|---:|---:|---:|---:|---:|---:|
| Clean WAN (30 ms / 0%) | **WSP-TP AI Stream** | **47.2 ms** | **5,301 tok/s** | **47.0 ms** | **47.1 ms** | **4,368 B (5 pkts)** | **-90.5%** |
| Clean WAN (30 ms / 0%) | HTTP/3 + SSE JSON (`h3`) | 186.0 ms | 1,344 tok/s | 61.7 ms | 186.0 ms | 45,909 B (56 pkts) | Baseline |
| Mobile WAN (100 ms / 3% + 5% burst) | **WSP-TP AI Stream** | **122.7 ms** | **2,037 tok/s** | **122.6 ms** | **122.7 ms** | **6,844 B (8 pkts)** | **-85.4%** |
| Mobile WAN (100 ms / 3% + 5% burst) | HTTP/3 + SSE JSON (`h3`) | 495.5 ms | 505 tok/s | 125.6 ms | 495.5 ms | 46,793 B (49 pkts) | Baseline |

### 3.5 4-Way Architectural Ablation (`100 ms RTT, 3% Loss, 128 × 240B`)
| Configuration | Wall Time | p95 Latency | Wire Bytes | Packets | FEC Recovered |
|---|---:|---:|---:|---:|---:|
| Approach A: WSP-TP No-FEC, Uncoalesced | 249.6 ms | 124.0 ms | 37,843 B | 150 | 0 |
| Approach B: WSP-TP Static FEC (K=8,R=2), Uncoalesced | 124.2 ms | 123.7 ms | 50,299 B | 229 | 4 |
| Approach C: WSP-TP Adaptive FEC + GDVC, Uncoalesced | 125.3 ms | 124.7 ms | 50,227 B | 228 | 4 |
| **Approach D: WSP-TP Coalesced + Adaptive FEC + GDVC** | **125.1 ms** | **124.9 ms** | 42,627 B | 58 | 2 |
| Baseline: QUIC v1 (`quinn` + TLS 1.3 `X25519MLKEM768`) | 498.0 ms | 497.9 ms | 35,231 B | 42 | 0 |

### 3.6 Congestion Control Simulation (`GDVC` vs `CUBIC` vs `BBR`)
| Scenario | Algorithm | Goodput | Utilization | p95 Queue Delay | Jain's Fairness | `cwnd` CV |
|---|---|---:|---:|---:|---:|---:|
| Clean 100 Mbps / 40 ms | **GDVC** | **100.00 Mbps** | **100.0%** | **4.00 ms** | 1.0000 | **0.0123** |
| Clean 100 Mbps / 40 ms | CUBIC | 100.00 Mbps | 100.0% | 10.00 ms | 1.0000 | 0.0555 |
| Clean 100 Mbps / 40 ms | BBR | 100.00 Mbps | 100.0% | 11.00 ms | 1.0000 | 0.0000 |
| 2% Wireless Loss 100 Mbps / 40 ms | **GDVC** | **97.99 Mbps** | **98.0%** | **4.00 ms** | 1.0000 | **0.0114** |
| 2% Wireless Loss 100 Mbps / 40 ms | CUBIC | 2.07 Mbps | 2.1% | 0.00 ms | 1.0000 | 0.2328 |
| 2% Wireless Loss 100 Mbps / 40 ms | BBR | 97.97 Mbps | 98.0% | 10.00 ms | 1.0000 | 0.0029 |
| 4-Flow Fairness 100 Mbps / 30 ms | **GDVC** | 98.79 Mbps | 98.8% | **9.00 ms** | **0.9997** | **0.0969** |
| 4-Flow Fairness 100 Mbps / 30 ms | CUBIC | 100.00 Mbps | 100.0% | 10.00 ms | 0.7596 | 0.1456 |
| 4-Flow Fairness 100 Mbps / 30 ms | BBR | 100.00 Mbps | 100.0% | 11.00 ms | 0.5430 | 0.0988 |

### 3.7 Safe-Rust Micro-Benchmarks & Adversarial Fuzz (`#![forbid(unsafe_code)]`)
- **12B Header + AES-256-GCM Seal+Open (1024B):** **`4.35M ops/s` (`8,899.8 MB/s` = `8.90 GB/s`)**
- **12B Header + ChaCha20-Poly1305 Seal+Open (1024B):** **`1.24M ops/s` (`2,548.1 MB/s` = `2.55 GB/s`)**
- **GF(256) Cauchy FEC Encode (`K=16, R=4`, 1200B):** **`1,403.3 MB/s` (`1.40 GB/s`)**
- **GF(256) Cauchy FEC 4-Packet Burst Decode (`K=16`):** **`1,439.6 MB/s` (`1.44 GB/s`)**
- **Adversarial Fuzz:** **`50,000` mutated/truncated/replayed datagrams -> `0` panics, `0` forgeries, `0` replays accepted** (plus **`1.07+ trillion`** cumulative verified checks across `trillion_scale_verification.rs`, `billion_transport_and_ai_suite.rs`, and `mega_verification_suite.rs`).
