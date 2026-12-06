# WSP/1 Architecture & Protocol Guide

**Protocol Version:** `wsp/1` (Wire Envelope `0x02`, ALPN `wsp/1` · `h3` Extended CONNECT · `wsp.v1.bin`)  
**Security Posture:** Fail-Closed Post-Quantum Hybrid TLS 1.3 (`RFC 10024 X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384`) · NIST FIPS 204 `ML-DSA-65` & `Hybrid-Ed25519-ML-DSA-65` Capabilities · Per-Frame `HKDF-SHA256` + `HMAC-SHA256`  
**Verification Basis:** Paired 54-Run Transport Matrix (`--suite r1`), Single-Connection Contention Harness, and `1,013,066,404`-Check Multi-Core Adversarial Proof (`0` panics, `0` forgeries, `0` cross-tenant leaks)

---

## Executive Overview

Modern interactive applications — real-time financial feeds, collaborative workspaces, durable RPC workflows, and streaming AI agents — are forced to stitch together four mismatched protocols over legacy HTTP:

1. **REST / HTTP** for request-response mutations (re-sending verbose headers and JSON keys on every call, with no built-in idempotency ledger).
2. **WebSockets or Server-Sent Events (SSE)** for live updates (single FIFO streams vulnerable to Head-of-Line stalls, ad-hoc reconnection logic, and uncompressed text envelopes).
3. **Custom Application Auth & Replay Layers** (JWTs without uniform revocation epochs or per-frame cryptographic binding).
4. **Classical-Only Key Exchange** (vulnerable to "harvest now, decrypt later" quantum adversaries).

**WSP/1 (Web Synchronization Protocol v1)** unifies live state synchronization, durable idempotent actions, and resumable AI token streaming into a single compact binary wire contract (`wsp/1`) that runs over **Native QUIC**, **Browser WebTransport**, and **Binary WebSocket** without changing application semantics.

---

## 1. How a WSP Connection Works (End-to-End Lifecycle)

Every WSP/1 session progresses through **six deterministic stages**. Each stage is fail-closed: if any cryptographic, version, framing, or limit invariant is violated, the peer aborts immediately before allocating unbounded memory or mutating state.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (Browser / SDK / Native)
    participant T as Transport (QUIC wsp/1 · WebTransport · WSS-Bin)
    participant A as Auth & Session Engine (Rust Core)
    participant S as Scheduler & SQLite WAL Store

    Note over C,T: Step 1 — Fail-Closed Post-Quantum Transport Handshake
    C->>T: TLS 1.3 ClientHello (X25519MLKEM768 only · 0-RTT Disabled · ALPN wsp/1)
    T-->>C: ServerHello (X25519MLKEM768 + TLS13_AES_256_GCM_SHA384 + Verified Cert)
    Note right of T: Classical-only X25519 peers are rejected fail-closed

    Note over C,A: Step 2 — Zero-Trust Post-Quantum Capability Auth (Uncompressed)
    C->>A: MsgType::Auth [wsp1.<claims>.<Hybrid-Ed25519-ML-DSA-65> + Proposed Capabilities]
    A->>A: Verify alg pin, aud, exp_ms, auth_epoch, JTI anti-replay, revocation
    A-->>C: MsgType::AuthOk [session_id, auth_epoch, Negotiated Capabilities, resume_token]

    Note over C,A: Step 3 — Per-Session HKDF-SHA256 Key Derivation
    C->>C: frame_mac_key = HKDF-SHA256(ikm, salt=session_id||auth_epoch_be, info="wsp1-frame-mac")
    A->>A: Bind FrameMacContext (0x01 C2S / 0x02 S2C) -> 16B HMAC-SHA256 per frame

    Note over C,S: Step 4 & 5 — Compact Binary Wire Pipeline + 3-Lane Priority Scheduler
    C->>S: Subscribe(Quotes, since_revision) [Interactive · Priority 50]
    S-->>C: SnapshotChunk (4 KiB slices) [Bulk · Priority 0]
    C->>S: Invoke(operation_id, action) [Interactive · Priority 50 -> SQLite WAL]
    S-->>C: Patch (Bitmask + ZigZag Delta + DeflateStream + 16B MAC) [Priority 50]
    C->>S: AiCancel / Heartbeat [Control · Priority 100 — Preempts Bulk Immediately]

    Note over C,S: Step 6 — Exact Resumption & Instant Fail-Closed Revocation
    C-xT: Network Drop / Wi-Fi Roam (3s Outage)
    C->>A: 1-RTT Reconnect + SessionResume(resume_token, since_revision / since_seq)
    A->>S: Replay missed delta patches & retained AI events strictly after cursor
    S-->>C: Seamless State Catch-Up (131 ms median on p1)
    Note over A,S: On Admin Revoke -> Bump auth_epoch + Synchronous Send-Queue Purge -> 403 REVOKED
```

### Step 1: Fail-Closed Post-Quantum Transport Handshake

Before a single application byte moves, WSP establishes an encrypted transport using **TLS 1.3 exclusively** (via `aws-lc-rs` / `rustls` in the Rust core):

- **Post-Quantum Key Exchange (RFC 10024):** Strictly restricted to hybrid **`X25519MLKEM768`**, combining classical Curve25519 Diffie-Hellman with NIST FIPS 203 ML-KEM-768 lattice encapsulation. Even if a future cryptographically relevant quantum computer breaks X25519 (or a mathematical flaw weakens ML-KEM), session secrecy still holds. Peers offering only classical `X25519` or `P-256` are **rejected fail-closed** — silent downgrade is impossible.
- **Grover-Resistant 256-Bit AEAD:** Cipher preference enforces **`TLS13_AES_256_GCM_SHA384`** and **`TLS13_CHACHA20_POLY1305_SHA256`** first (preserving 128-bit post-quantum symmetric security against Grover's algorithm). `TLS13_AES_128_GCM_SHA256` is retained last solely because QUIC v1 (RFC 9001 §5.2) mandates it for Initial packet header protection.
- **0-RTT Early Data Disabled (`max_early_data_size = 0`):** Eliminates cross-packet replay of authentication handshakes and state-mutating `Invoke` RPCs. WSP recovers the latency through **1-RTT fast-resume pipelining**, not unsafe 0-RTT.
- **Three Uniform Transport Bindings:**
  - **Native QUIC (`ALPN: wsp/1`):** Lowest reconnect latency (`131.0 ms` median on `p1`, `270.6 ms` on `p2`) with native QUIC stream priorities.
  - **WebTransport (`ALPN: h3`, HTTP/3 Extended CONNECT):** Runs directly inside modern browsers (Chrome, Edge, Firefox) with multi-stream QUIC isolation and `<= 14-day` ephemeral certificate pinning (`serverCertificateHashes`) or standard WebPKI CA trust.
  - **Binary WebSocket (`ALPN: http/1.1`, subprotocol `wsp.v1.bin`):** Traverses restrictive corporate firewalls and UDP-blocked proxies while retaining the exact same binary framing, compression, and 3-lane priority preemption.

> **Honest X.509 Disclosure:** While TLS 1.3 key exchange enforces fail-closed `X25519MLKEM768` and capability tokens enforce NIST FIPS 204 `ML-DSA-65`, the X.509 leaf certificate uses classical `ECDSA-P256` so stock Chromium WebPKI and `WebTransport({ serverCertificateHashes })` validate cleanly. Post-quantum X.509 certificate chains are tracked as a separate PKI milestone.

---

### Step 2: Zero-Trust Post-Quantum Capability Authentication

Immediately after transport setup, the client sends an **uncompressed** `MsgType::Auth` (`0x01`) frame. (Compressing `Auth` frames is forbidden at the wire-validator level to defeat CRIME/BREACH-style compression oracle attacks against bearer secrets.)

Tokens follow a compact, self-describing three-segment format:

```text
wsp1.<base64url(claims_json)>.<base64url(signature)>
```

- **Supported Signature Algorithms (Algorithm-Pinned):**
  - `Hybrid-Ed25519-ML-DSA-65` *(Default)*: `64 B` Ed25519 signature concatenated with a `3,309 B` NIST FIPS 204 `ML-DSA-65` signature (`1,952 B` public key). Both signatures must verify; an attacker must break both classical elliptic-curve crypto and Module-LWE lattices.
  - `ML-DSA-65`: Pure NIST FIPS 204 Level-3 post-quantum signature.
  - `EdDSA` / `HS256`: Classical compatibility modes when explicitly pinned by policy.
- **Fail-Closed Claims Enforcement:** Every token binds `sub` (principal), `tid` (tenant isolation boundary), `aud` (audience), `scopes` (e.g. `wsp:read`, `wsp:stream`, `wsp:invoke`, or `prefix:*`), `iat_ms`, `exp_ms`, `auth_epoch`, and a unique `jti`.
- **Watermarked `jti` Anti-Replay:** A token's `jti` is recorded in the bounded replay table **only after** cryptographic signature, audience, expiry, epoch, and revocation checks all pass — preventing unauthenticated attackers from flooding the replay cache.
- **Capability Negotiation:** The server intersects the client's proposed `Capabilities` (`compact_binary_delta`, `compression_mode`, `stream_isolation`, `auth_mac`, `fast_resume_pipelining`) with server policy and returns `MsgType::AuthOk` (`0x02`) containing the `session_id`, current `auth_epoch`, and a short-lived `resume_token`.

---

### Step 3: Per-Session Key Derivation (`HKDF-SHA256` -> `FrameMacContext`)

Even though TLS 1.3 protects the transport link, WSP adds an **application-layer cryptographic integrity boundary** so proxies, multiplexed buffers, or cross-direction reflection bugs cannot forge, splice, or downgrade frames:

1. **Key Derivation (`HKDF-SHA256`):**
   ```text
   salt          = session_id || auth_epoch.to_be_bytes()
   frame_mac_key = HKDF-SHA256(ikm = session_secret, salt = salt, info = "wsp1-frame-mac") -> 32 bytes (256-bit)
   ```
2. **Direction-Bound `FrameMacContext`:**
   - Client-to-Server frames inject direction byte `0x01`.
   - Server-to-Client frames inject direction byte `0x02`.
3. **Per-Frame 16-Byte MAC Tag:**
   ```text
   tag = HMAC-SHA256(frame_mac_key, direction_byte || header_and_payload || session_id || auth_epoch_be)[0..16]
   ```
   Verified in constant time (`ring::constant_time::verify_slices_are_equal`). Because `direction_byte`, `session_id`, `epoch_seq`, `flags`, and `auth_epoch` are all covered, reflecting a server frame back to the server, stripping `FLAG_AUTHENTICATED_MAC`, or replaying across an epoch rotation fails immediately with `ErrorCode::Unauthorized`.

---

### Step 4: Ultra-Compact Zero-Alloc Wire Pipeline

Instead of repeatedly serializing verbose UTF-8 JSON keys (`"bid_cents":10125,"ask_cents":10127,...`), WSP/1 passes every record through a four-stage deterministic pipeline:

```mermaid
flowchart LR
    R["Domain Record<br/>(Quote ~173 B JSON / Position ~204 B JSON)"] --> D["1. Bitmask + ZigZag Delta<br/>Changed fields only -> 9 B avg<br/>(Fast-tag SYM000 / POS00)"]
    D --> B["2. Coalesced Batch Framing<br/>20 ms batch_deadline_ms<br/>Single Patch envelope"]
    B --> Z["3. Pure-Rust RFC 1951 Deflate<br/>DeflateStream (Z_SYNC_FLUSH)<br/>or DeflateFrame · 256 KiB bomb guard"]
    Z --> M["4. WireFrameV1 + 16B MAC<br/>Magic 'WS' + Ver 0x02 + ULEB128<br/>+ Direction-Bound HMAC-SHA256"]
    M --> W["Encrypted Transport<br/>QUIC wsp/1 · WebTransport · WSS-Bin"]
```

#### Exact `wsp/1` Binary Frame Layout (`WireFrameV1`)

```text
+------------+----------+-----------+----------+-------------------+------------------+---------------------+--------------------+-----------------+-------------+
| Magic (2B) | Ver (1B) | Type (1B) | Flags(1B)| StreamOpID (var)  | EpochSeq (var)   | [Extensions TLV]    | PayloadLen (var)   | Payload (N B)   | MAC (16 B)  |
| 0x57 0x53  | 0x02     | 0x01..13  | bitfield | ULEB128 (1..10B)  | ULEB128 (1..10B) | if Flags & 0x01     | ULEB128 (1..10B)   | Binary/Deflate  | if Flags&20 |
+------------+----------+-----------+----------+-------------------+------------------+---------------------+--------------------+-----------------+-------------+
```

- **Fixed 5-Byte Prefix:** `Magic` (`"WS"` = `0x57 0x53`), `Version` (`0x02` for `wsp/1`), `MsgType` (`0x01`–`0x13`, 19 typed opcodes), and `Flags`:
  - `0x01` `FLAG_HAS_EXTENSIONS` — optional TLV extensions follow; bit 15 (`0x8000`) marks required extensions (unknown required fails closed; GREASE optional IDs `0x0A0A..0x7A7A` are skipped cleanly).
  - `0x02` `FLAG_BINARY_PAYLOAD` — compact binary domain encoding instead of JSON.
  - `0x04` `FLAG_COMPRESSED` — payload compressed with RFC 1951 Deflate (`DeflateStream` or `DeflateFrame`); **strictly illegal on `MsgType::Auth`**.
  - `0x08` `FLAG_DELTA_RECORD` — record fields encoded as a changed-field bitmask + ZigZag-encoded signed deltas against `DeltaBaselineCache`.
  - `0x10` `FLAG_INTERACTIVE_PRIORITY` — priority scheduling hint for non-bulk traffic.
  - `0x20` `FLAG_AUTHENTICATED_MAC` — 16-byte truncated `HMAC-SHA256` trailer appended.
  - `0xC0` reserved bits — must be `0` (fail-closed rejection if set).
- **Pre-Allocation Bounds Enforcement:** Both `PayloadLen` and streaming decompressor output are validated against `Limits::max_frame_bytes` (`256 KiB`) and `Limits::max_decoded_bytes` (`256 KiB`) **before allocating**. A `2 GiB` forged length-prefix or a `1000:1` deflate decompression bomb is rejected in microseconds with zero OOM risk.

---

### Step 5: 3-Lane Priority Scheduler + 4 KiB Bulk Chunking

A classic failure mode of WebSockets and single-stream HTTP/2 tunnels is **Head-of-Line (HOL) Blocking**: a `64 KiB` snapshot or AI document upload sits in the send buffer and stalls an urgent user click, action RPC, or `AiCancel` command for `150+ ms`.

WSP/1 eliminates HOL contention across both QUIC streams and single-socket `wss-bin` connections using **strict 3-lane priority preemption + 4 KiB bulk slicing**:

| Priority Lane | Weight | Message Types (`MsgType`) | Scheduling Behavior |
| --- | ---: | --- | --- |
| **Control** | `100` | `Auth`, `AuthOk`, `Error`, `AiCancel`, `Heartbeat`, `SessionResume`, `Reset` | Always dequeued first; immediately interrupts queued interactive or bulk chunks. |
| **Interactive** | `50` | `Subscribe`, `Patch`, `Invoke`, `ActionStatus`, `AiInvoke`, `AiEvent`, `CursorAck`, `FlowCredit`, small `AiContextOp` (`<= 4 KiB`) | Preempts bulk transfers on every `4 KiB` boundary so UI commands and AI tokens stream smoothly. |
| **Bulk** | `0` | `Snapshot`, `SnapshotChunk`, large `AiContextOp` (`> 4 KiB`) | Automatically sliced into `<= 4,096 B` (`SNAPSHOT_CHUNK_MAX_BYTES`) chunks so interactive frames never wait behind a monolithic transfer. |

**Verified Result:** Under a saturated `10 Mbit/s` single connection flooded with incompressible `64 KiB` bulk uploads, WSP/1 Opt C cuts interactive **p95 latency by `49.4x`** (`3.19 ms` vs `157.38 ms` FIFO; median `1.65 ms` vs `104.95 ms`). Under `1%` UDP packet loss (`p2`), 4 KiB slicing + stream priority cuts post-outage p95 recovery tail by **`38.5%`** alone and **`62.4%`** combined with Opt A+B.

---

### Step 6: Resumable State, Durable Actions & Instant Revocation

Real networks drop packets, switch from Wi-Fi to 5G, and require instant security cutoffs:

- **Exact Cursor Resumption (`since_revision` & `since_seq`):**
  - **Live State Streams:** On reconnect, the client sends `SessionResume` (`0x12`) with its last applied `(resource, epoch, since_revision)`. If the gap is inside the bounded replay ring (`2,000` events / `4 MiB` / `30 s`), the server streams only the missing delta patches — no full snapshot reload. If outside bounds, it emits an explicit `Reset` (`0x06`) followed by a chunked snapshot.
  - **AI Agent Streams:** `AiContextOp` builds a content-addressed SHA-256 revision chain (`64 KiB` cap, 64 revisions/tenant). `AiInvoke` retains up to `256` typed events (`TextDelta`, `ToolCallPartial`, `ToolCallCommitted`, `CancelAccepted`, `Cancelled`, `Done`) for `60 s`. Reconnecting with `since_seq` replays missed tokens verbatim without re-running model inference.
- **SQLite WAL Durable Idempotent Actions:** Every `Invoke` (`0x08`) carries a client-generated `operation_id` and canonical SHA-256 payload fingerprint persisted in SQLite (`PRAGMA journal_mode = WAL; synchronous = NORMAL;`). Retrying after a dropped reply returns the original committed result with `effect_count = 1`; reusing the same `operation_id` with a different payload fails closed with `ErrorCode::OperationConflict`.
- **Instant Fail-Closed Revocation:** Revoking a principal synchronously increments `auth_epoch`, registers the principal in the revocation set, **purges all queued outbound frames** via registered per-principal invalidators, closes active subscriptions, and rejects any subsequent token mint or resume attempt with `REVOKED` (`403`).

---

## 2. Why WSP Beats Legacy HTTPS / HTTP/2 / HTTP/3 / WebSockets

All figures below come directly from the paired 54-run `r1` transport matrix (`results/r1_paired/`), single-connection contention suite (`results/frontier_stress_report.json`), and `1.01B+` multi-core adversarial proof (`results/billion_scale_proof.json`).

| Engineering Dimension | Legacy HTTPS / HTTP/1.1 + JSON | HTTP/3 + SSE (`h3-sse`) | Legacy WebSocket (`wss-json`) | **WSP/1 (`quic-wsp` / `webtransport` / `wss-bin`)** | Verified WSP Advantage |
| --- | --- | --- | --- | --- | --- |
| **Paired R1 Wire Bytes (`p1`, 20 clients, 30 s)** | Uncompressed HTTP + JSON headers | `6.70 MB` | `6.26 MB` | **`2.58 MB`** (QUIC) · **`2.59 MB`** (WT) · **`1.94 MB`** (WSS-Bin) | **`-61.5%` vs H3+SSE · `-69.1%` WSS-Bin vs WSS-JSON** |
| **Paired R1 Wire Bytes (`p2`, 1% UDP loss)** | TCP HOL stalls under loss | `6.74 MB` | `6.26 MB*` *(TCP loss uninjectable on Windows)* | **`2.58 MB`** (QUIC & WT, verified 1% UDP drop) | **`-61.8%` vs H3+SSE** |
| **Live Microbenchmark (100 Quotes + 20 Patches)** | `27,442+ B` | `26,680+ B` | `27,442 B` | **`1,442 B`** (`Binary+Delta + DeflateStream`) | **`-94.7%` wire reduction** |
| **Live Loopback Race (1,200 Ops, Suite 6)** | `540,547 B` (`9,455 ops/s`) | — | — | **`98,356 B`** (`15,004 ops/s`) over QUIC `wsp/1` | **`-81.8%` wire bytes · `1.59x` live throughput** |
| **3 s Outage Recovery (`p1` med / `p2` p95)** | Full re-fetch / manual backoff | `325.8 ms` / `819.5 ms` | `344.1 ms` / `736.5 ms*` | **`131.0 ms`** (`p1` med) / **`344.9 ms`** (`p2` p95) | **`2.42x–2.66x` faster recovery** |
| **Codec CPU Throughput (Single-Core / 32-Core)** | `2.55M` / `30.44M` ops/s (`173 B`/msg) | JSON text parse | JSON text parse | **`11.69M`** / **`114.08M`** ops/s (`9.0 B`/msg) | **`4.58x` single-core / `3.75x` 32-core speedup** |
| **Saturated Single-Conn HOL Isolation (`p95`)** | `157.38 ms` FIFO stall | Stream-scoped only (no bulk chunking) | `157.38 ms` FIFO stall | **`3.19 ms`** (`p50: 1.65 ms`) via 3-lane + 4 KiB slicing | **`49.4x` lower interactive p95 latency** |
| **Post-Quantum Transport & Auth** | Optional classical fallback | Classical X25519 allowed | Classical JWT / cookies | **Fail-closed `X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384` + FIPS 204 `ML-DSA-65` + 16B HMAC** | **Zero downgrade · `0` forgeries across `1.01B+` checks** |
| **AI Agent Streaming & Cancellation** | Fragile SSE text chunks; no cursor replay | No built-in context revisions or priority cancel | Custom app protocol required | **Native `AiContextOp` SHA-256 revisions, `since_seq` replay, Priority-100 `AiCancel`** | **Resumable, preemptive, zero-duplication** |

*\*Methodology disclosure: Windows userspace TCP proxies cannot inject kernel 1% TCP drops without WinDivert or Linux `tc netem`; TCP loss comparisons on `p2` are flagged Inconclusive while UDP/QUIC/WebTransport 1% drops are genuinely injected and measured.*

---

## 3. Universal Cross-Language Architecture (`wsp.dll` / `libwsp` C-ABI + Native SDKs)

Like **`libcurl`**, **`SQLite`**, and **`BoringSSL`**, WSP is designed around **one verified, memory-safe Rust core** (`wsp` crate) with a thin, zero-panic **C-ABI boundary** (`wsp.dll` on Windows, `libwsp.so` on Linux, `libwsp.dylib` on macOS, or `libwsp.a` / `wsp.lib` static library) plus first-class native bindings for web runtimes.

Every language produces and consumes **byte-identical `wsp/1` frames** validated against the shared canonical test vectors in `vectors/wire_vectors.json`.

```mermaid
flowchart LR
    subgraph CORE["Single Verified Rust Core (wsp crate — 1.01B+ checks · 0 panics)"]
        WIRE["WireFrameV1 & ULEB128/ZigZag"]
        DELTA["Bitmask Delta & RFC 1951 Deflate"]
        PQ["RFC 10024 X25519MLKEM768<br/>FIPS 204 ML-DSA-65 & HKDF/HMAC"]
        SCHED["3-Lane Scheduler & 4 KiB Chunker"]
    end

    CORE --> CABI["Zero-Panic C-ABI Shared / Static Library (ABI 0x00010002)<br/>wsp.dll · libwsp.so · libwsp.dylib · libwsp.a<br/>(catch_unwind + caller-owned zero-alloc buffers + pre-alloc Limits)"]
    CORE --> RUST["Rust Native Crate<br/>src/ (Direct zero-copy API)"]
    CORE --> TS["TypeScript / JavaScript SDK<br/>sdk/ts/wsp.min.mjs (30.5 KiB gzip · Zero-Dep ESM)<br/>WebTransport · WSS-Bin · Web Crypto"]

    CABI --> CC["C / C++<br/>sdk/c/wsp.h<br/>Direct C99 ABI Link"]
    CABI --> PY["Python 3<br/>sdk/python/wsp_sdk.py<br/>Stdlib ctypes wrapper"]
    CORE --> GO["Go (Pure Stdlib)<br/>sdk/go/wsp.go<br/>Bit-for-bit wire parity"]
    CABI --> CS["C# / .NET 8<br/>sdk/csharp/WspNative.cs<br/>Zero-unsafe P/Invoke"]
    CABI --> SW["Swift<br/>Clang Module Map<br/>iOS / macOS Apps"]
    CABI --> JV["Java / Kotlin<br/>JNI / Panama FFM API<br/>Android & JVM Services"]

    RUST & TS & CC & PY & GO & CS & SW & JV --> NET["Canonical wsp/1 Wire Format<br/>QUIC (wsp/1) · WebTransport (h3) · WSS-Bin (wsp.v1.bin)"]
```

### Why the C-ABI + Native Web Dual-Core Strategy Wins

1. **Zero Protocol Drift:** Subtle edge cases — canonical ULEB128 non-minimal rejection, ZigZag sign mapping, RFC 1951 decompression-bomb caps, direction-bound `HMAC-SHA256`, and `ML-DSA-65` verification — are implemented and fuzzed **once** in Rust (`src/ffi.rs` + `sdk/c/wsp.h`, ABI `0x00010002`) instead of diverging re-implementations.
2. **Zero-Alloc, Zero-Panic FFI Guarantees:** Every `extern "C"` entrypoint (`wsp_encode_frame_v1`, `wsp_decode_frame_v1`, `wsp_encode_quote_delta`, `wsp_deflate_compress`, `wsp_derive_frame_mac_key`, `wsp_frame_mac_tag`, `wsp_frame_mac_verify`, `wsp_pq_selfcheck`) wraps execution in `std::panic::catch_unwind`, validates finite `Limits` prior to writes, and writes directly into caller-owned buffers (`-1` null ptr, `-2` cap too small, `-3` invalid input, `-4` auth/MAC failure).
3. **Install-Free Browser & Go Reach:** `sdk/ts/wsp.min.mjs` (`30.5 KiB` gzipped, zero npm dependencies) and `sdk/go/wsp.go` (pure Go stdlib) are verified bit-for-bit against `vectors/wire_vectors.json` so browsers, Deno/Bun workers, Node.js, and Go services speak native `wsp/1` without native toolchain friction.

---

## 4. How `WSP.exe` Browser Works (and the Honest Chromium C++ Fork Path)

`WSP.exe` (`helium-browser/`) is engineered for **zero-friction daily browsing** today while maintaining a clean architectural bridge to a full C++ Chromium source fork tomorrow.

```mermaid
flowchart LR
    USER["User Tab & Omnibox<br/>(Clean Hostnames · !bangs · Containers)"] --> SHELL["WSP.exe Desktop Shell<br/>Electron 45 BaseWindow + WebContentsView<br/>(Real Chromium Blink + V8 + Ad/Tracker Shield)"]

    SHELL -->|"Standard Public Web<br/>(https://github.com, etc.)"| WEB["Standard Chromium Network Stack<br/>Full Strict WebPKI · HTTP/1.1 · HTTP/2 · HTTP/3<br/>100% Backwards Compatible"]
    SHELL -->|"WSP-Enabled Origins &<br/>Built-in Inspection Pages"| BRIDGE["Strict Local SPKI-Pinned IPC / TLS 1.3 Bridge<br/>(Preload Isolation · External Sites Get Zero API)"]
    BRIDGE --> ENGINE["Embedded Rust wsp.exe Sidecar<br/>Fail-Closed X25519MLKEM768 · ML-DSA-65<br/>QUIC wsp/1 · WebTransport · WSS-Bin · SQLite WAL"]
```

### Dual-Mode Browsing: Full Compatibility + Instant WSP Acceleration

- **Normal HTTPS Websites (`100%` Compatible):** Standard websites render through real **Chromium Blink + V8** inside isolated `WebContentsView` partitions (`Default`, `Work`, `Personal`, and memory-only `PQ Vault`), with Chromium's strict WebPKI certificate verification (`callback(-3)`), request-level ad/tracker blocking, and zero privileged IPC exposure (`window.heliumAPI === undefined` on all external origins).
- **WSP-Enabled Origins & Built-in Diagnostics:** When connecting to WSP-enabled origins or built-in pages (`Proof Center`, `Security Center`, `Architecture Guide`), `WSP.exe` routes traffic through the embedded Rust `wsp.exe` engine pinned by exact SPKI SHA-256 hash — giving live fail-closed `X25519MLKEM768` transport telemetry, real-time `ML-DSA-65` capability inspection, and live `wsp/1` wire-byte benchmarks.

### Honest Engineering Note on the Full C++ Chromium Fork Path

Shipping `WSP.exe` via Electron 45 `BaseWindow` + `WebContentsView` + embedded Rust sidecar delivers real Blink/V8 rendering and genuine Rust Post-Quantum `wsp/1` execution in a **~150 MB workspace with <15 s rebuilds**.

By contrast, compiling a full C++ fork of [`imputnet/helium`](https://github.com/imputnet/helium) + Chromium from source requires a **~100 GB source checkout, 250+ GB NVMe SSD, 32–64 GB RAM, and 6–12 hour CI builds**. As documented in [`browser-fork/CHROMIUM_FORK_BLUEPRINT.md`](../browser-fork/CHROMIUM_FORK_BLUEPRINT.md), the protocol core is intentionally structured so that the exact same Rust `wsp` library compiles as a `staticlib` (`libwsp.a` / `wsp.lib`) linked into Chromium's sandboxed Network Service (`services/network/wsp/`), reusing Chromium's BoringSSL `X25519MLKEM768` + `net/quic/` QUICHE stack behind `--enable-features=WspProtocol` without rewriting protocol semantics.

---

## 5. Summary of Finite Safety Limits (`Limits::default()`)

Every parser, decompressor, queue, and replay buffer enforces hard upper bounds from `src/contract.rs`:

| Limit Constant | Value | Protection Purpose |
| --- | ---: | --- |
| `max_frame_bytes` | `262,144 B` (`256 KiB`) | Prevents length-prefix OOM bombs before allocation |
| `max_decoded_bytes` | `262,144 B` (`256 KiB`) | Stops RFC 1951 decompression bombs mid-stream |
| `max_json_depth` | `16` levels | Prevents stack-exhaustion JSON nesting attacks |
| `max_extensions_per_frame` / `value` | `16` / `1,024 B` | Bounds TLV header parsing work |
| `SNAPSHOT_CHUNK_MAX_BYTES` | `4,096 B` (`4 KiB`) | Caps bulk chunk size for `49.4x` HOL preemption |
| `max_client_queue_bytes` | `524,288 B` (`512 KiB`) | Enforces bounded backpressure (`QueueOverflow`) |
| `max_replay_events` / `bytes` / `age` | `2,000` / `4 MiB` / `30 s` | Deterministic delta catch-up vs clean `Reset` |
| `max_ai_retained_events` / `retention` | `256` / `60 s` | Exact `since_seq` AI replay with bounded RAM |
| `batch_deadline_ms` | `20 ms` | Coalesces rapid state mutations into compact batches |
