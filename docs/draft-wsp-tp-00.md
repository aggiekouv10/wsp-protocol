# WSP-TP: A Post-Quantum, Erasure-Coded Transport Protocol (`draft-wsp-tp-00`)

```
Network Working Group                                  WSP Contributors
Internet-Draft                                            December 2026
Intended status: Experimental
Expires: June 2027
```

## Abstract

This document specifies **WSP-TP** (Wire-Speed Post-Quantum Transport Protocol), a UDP-based, multiplexed, encrypted transport protocol with mandatory hybrid post-quantum key exchange (`X25519 + NIST FIPS 203 ML-KEM-768`), post-quantum server authentication (`NIST FIPS 204 ML-DSA-65`), inline systematic Cauchy $\mathrm{GF}(2^8)$ forward erasure coding (FEC), Gradient-Conditioned Delay-Velocity Control (GDVC), RFC 8985-style Tail-Loss Probing (TLP), stateless AEAD session continuity tickets (`WIT2`), and zero-downgrade post-quantum encrypted TCP fallback.

WSP-TP is designed for lossy wireless/cellular WANs and low-latency structured streaming (such as LLM token generation and multi-agent RPC) where 1–2 RTT ARQ stalls and classical-only key exchange are unacceptable.

---

## 1. Conventions and Terminology

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174].

- **Endpoint:** A client or server speaking WSP-TP over UDP or PQ-encrypted TCP fallback.
- **Connection ID (`conn_id`):** An unsigned 32-bit identifier decoupling transport state from 4-tuple IP/port addresses across NAT rebinding and interface handovers.
- **Epoch:** A monotonically increasing 64-bit AEAD key generation incremented on every rekey or `PqDoubleRatchet` transition.
- **FEC Block:** A systematic group of $K \in [1, 64]$ data packets paired with $R \in [0, 32]$ Cauchy $\mathrm{GF}(2^8)$ repair shards ($K + R \le 255$).

---

## 2. Packet Header Wire Format

Every encrypted WSP-TP datagram carries a fixed **18-byte** authenticated header (`HEADER_LEN = 18`) followed by AEAD-encrypted payload bytes and a **16-byte** authentication tag (`AEAD_TAG_LEN = 16`, total overhead `34` bytes). All multi-byte integers are network byte order (big-endian).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (4)  |   Kind (4)    |           Flags (8)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Connection ID (32)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Packet Sequence (32)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       FEC Block ID (32)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Stream ID   |  Reserved(8)  |       Payload Length (16)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Encrypted Payload (0..N) ...                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   AEAD Authentication Tag (128 bits)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.1 Packet Kinds (`Kind`)

| Value | Name | Purpose |
|---:|---|---|
| `0x1` | `Handshake` | 1-RTT hybrid PQ handshake, `ML-DSA-65` transcript auth, and migration/rekey probes |
| `0x2` | `Data` | Encrypted application payload (zero FEC tag overhead when $R = 0$) |
| `0x3` | `DataFec` | Encrypted application payload prefixed with 6-byte `FecDataTag` |
| `0x4` | `FecRepair` | Systematic Cauchy $\mathrm{GF}(2^8)$ parity shard with `FecRepairHeader` |
| `0x5` | `Ack` | Standalone 256-bit SACK frame (`SACK_FRAME_LEN = 36`) + 4-byte FEC recovery counter |
| `0x6` | `EarlyData0Rtt` | 0-RTT encrypted payload authenticated with a server-issued `ResumptionTicket` |
| `0x7` | `Close` | Authenticated connection termination |

### 2.2 Header Flags (`Flags`)

- `0x01` (`FLAG_PRIORITY_HIGH`): Requests immediate SACK emission upon receipt (eliminates delayed-ACK stalls on flight tails and TLP probes).
- `0x02` (`FLAG_COALESCED`): Payload contains concatenated `[u16 BE len || msg]` application messages.
- `0x04` (`FLAG_PIGGYBACK_ACK`): Payload begins with a 36-byte `SackFrame`.

---

## 3. Cryptographic Handshake & AEAD Protection

### 3.1 1-RTT Hybrid Post-Quantum Key Exchange

WSP-TP mandates hybrid classical + post-quantum key agreement combining **X25519** [RFC7748] and **NIST FIPS 203 ML-KEM-768**:

1. **ClientHello (`1-RTT`):** Client generates ephemeral `(x25519_sk, x25519_pk)` and `(mlkem768_dk, mlkem768_ek)`, selects a cipher suite (`AES-256-GCM` or `ChaCha20-Poly1305`), and sends `(x25519_pk || mlkem768_ek || client_nonce || suite)`.
2. **ServerHello (`1-RTT`):** Server generates ephemeral X25519 keypair, runs `ML-KEM-768.Encaps(mlkem768_ek) -> (ct, ss_pq)`, computes `ss_cl = X25519(srv_sk, cli_pk)`, binds the full handshake transcript hash $H_{\text{tr}} = \text{SHA-256}(\text{ClientHello} \| \text{ServerHello}_{\text{core}})$, and derives directional traffic keys via HKDF-SHA256:
   $$\text{PRK} = \text{HKDF-Extract}(\text{salt} = H_{\text{tr}},\; \text{IKM} = \text{ss}_{\text{cl}} \| \text{ss}_{\text{pq}})$$
3. **Server Identity Authentication (`ML-DSA-65`):** When pinned server authentication is enabled, the server signs $H_{\text{tr}}$ with its long-term **NIST FIPS 204 ML-DSA-65** key and transmits the 3,309-byte signature inside encrypted MTU-safe chunks (`PQ_AUTH_RSP_MAGIC`). Clients MUST abort the connection immediately if verification fails.

### 3.2 AEAD Nonce Construction

The 96-bit AEAD nonce is constructed deterministically without wire overhead:

$$\text{nonce} = \bigl[\text{dir\_byte} \;(\text{1 B}) \;\|\; (\text{epoch} \bmod 2^{56})\;(\text{7 B BE}) \;\|\; \text{pkt\_seq}\;(\text{4 B BE})\bigr]$$

Implementations **MUST NOT** reuse a `(key, epoch, dir, pkt_seq)` tuple. Retransmissions and Tail-Loss Probes **MUST** allocate a strictly fresh `pkt_seq` while retaining the original `FecDataTag` for exact-once application delivery.

### 3.3 Zero-Downgrade PQ-Encrypted TCP Fallback

When UDP port filtering prevents native WSP-TP delivery, endpoints MAY fall back to TCP (`TcpFallbackCipher`). Fallback connections **MUST** execute the exact same `X25519 + ML-KEM-768` handshake and `AES-256-GCM` frame sealing; cleartext or classical-only downgrade is **FORBIDDEN**.

---

## 4. Systematic Cauchy GF(256) Forward Erasure Coding

WSP-TP operates over $\mathrm{GF}(2^8)$ modulo the primitive irreducible polynomial $P(x) = x^8 + x^4 + x^3 + x^2 + 1$ (`0x11D`).

- **Cauchy Encoding Matrix:** $C \in \mathrm{GF}(2^8)^{R \times K}$ with $C_{i,j} = \bigl((i + K) \oplus j\bigr)^{-1}$. Because $\{K,\dots,K+R-1\} \cap \{0,\dots,K-1\} = \emptyset$, every square submatrix is invertible (MDS property: any $K$ of $K + R$ shards reconstruct the block).
- **Exact Variable-Length Framing:** Each data shard is virtually prefixed with its 2-byte little-endian length and zero-padded to `max_shard_len`, allowing heterogeneous datagrams to be reconstructed to exact byte boundaries.
- **Adaptive Redundancy Conditioning Equation:**
  $$R^*(K, \hat{p}) = \begin{cases} 0 & \text{if } \hat{p} < 10^{-4} \\ \min\!\left(R_{\max},\; \left\lceil K \frac{\hat{p}}{1-\hat{p}} + z_\varepsilon \sqrt{K \hat{p}(1-\hat{p})} \right\rceil\right) & \text{otherwise} \end{cases}$$
- **Unbiased Loss Feedback & TLP (v1.2):** Before triggering a full-flight RTO, senders emit a single **Tail-Loss Probe (TLP)** (`FLAG_PRIORITY_HIGH` on the highest unacked sequence) at $\text{PTO} \approx 1.35 \cdot \text{SRTT} + 12\text{ ms}$. Confirmed SACK gaps feed the Kalman loss estimator directly, while correlated RTO timeouts contribute at most one loss event to prevent feedback-loop over-coding when a reverse SACK is dropped.

---

## 5. Congestion Control (GDVC)

Gradient-Conditioned Delay-Velocity Control computes a dimensionless congestion potential from windowed propagation delay $d_{\min}$, smoothed queueing delay $q_t$, queueing velocity $\dot{q}_t$, and congestion-correlated loss $L_{\text{cong}}$:

$$\Phi(t) = \alpha \frac{q_t}{d_{\min}} + \beta \dot{q}_t + \gamma L_{\text{cong}}(t), \qquad G(\Phi) = G_{\min} + \frac{G_{\max} - G_{\min}}{1 + \exp\!\bigl(\kappa(\Phi - \phi_0)\bigr)}$$

When $q_t / d_{\min} < \theta_{\text{wireless}}$ (`0.15`), isolated packet losses are classified as random wireless erasures and recovered via FEC without collapsing `cwnd`.

---

## 6. Stateless Session Continuity (`WIT2`) & KMS Rotation

To survive edge pod restarts and interface blackouts without re-running full handshakes, servers issue 100-byte AEAD-sealed `WIT2` tickets bound to a 32-bit `kid` (key ID) in Additional Authenticated Data (AAD):

- Servers maintain a rolling `ImmortalKeyRing` with bounded grace windows (`KmsEpochPolicy`), anti-downgrade lockout of legacy `WIT1` tickets, and immediate zeroization upon `revoke_before_epoch`.
- Ticket consumption is guarded by a bounded replay cache (`ImmortalReplayGuard`) keyed by `(ticket_nonce, epoch)`.

---

## 7. Security & Privacy Considerations

- **Memory Safety:** Core wire parsers, FEC matrices, and state machines enforce `#![forbid(unsafe_code)]` with pre-allocation length validation (`maxFrameBytes`, `maxDecodedBytes`, JSON depth ceiling `16`).
- **Traffic Analysis Mitigation:** For LLM token streaming, `PrivacyShaper` applies Padmé-Geodesic length quantization plus $\varepsilon$-differential-privacy Laplace timing jitter to bound mutual information leakage across packet sizes and inter-arrival times.
- **HTTP Request Smuggling Prevention:** `UniversalHttpBridge` rejects dual `Content-Length` + `Transfer-Encoding` (`CL.TE`/`TE.CL`), duplicate differing `Content-Length` headers, and CR/LF header injection fail-closed.
- **Formal Verification:** Symbolic specifications are published in `docs/formal/wsp_tp_handshake_and_ratchet.pv` (ProVerif) and `docs/formal/wsp_tp_immortal_kms.spthy` (Tamarin), accompanied by an executable BFS state-machine model checker (`tests/formal_model_checker.rs`).

---

## 8. IANA Considerations

This experimental specification registers no permanent IANA codepoints yet. Prototype ALPN identifiers are `wsp/1` (production wire framing) and `wsp-lab/0` (legacy evaluation framing).

---

## 9. Deterministic Test Vectors

Bit-exact positive and negative wire test vectors covering `WSP/1` framing, varints, compression, MAC derivation, and fail-closed rejection are published in [`vectors/wire_vectors.json`](../vectors/wire_vectors.json) and verified continuously across Rust, Go, TypeScript, C, C++, C#, Java, Python, and Swift in CI.
