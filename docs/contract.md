# WSP Phase 0 — Semantic and Wire Contract

**Version:** 0.1 (Frozen before implementation) · **Date:** December 4, 2026  
**Scope:** Controlled Phase 0 laboratory experiment (`wsp-lab/0` vs. Secure WebSocket vs. HTTP/3+SSE+POST)

## 1. Transport Negotiation and Security Equivalence

| Binding | Transport | TLS Version | ALPN Wire Bytes | Early Data (0-RTT) |
| --- | --- | --- | --- | --- |
| `quic-wsp` | QUIC v1 (RFC 9000) via `quinn` | TLS 1.3 only | `0x09 "wsp-lab/0"` (provisional, unregistered) | Disabled |
| `wss-json` | TCP + TLS 1.3 + WebSocket (RFC 6455) | TLS 1.3 only | `0x08 "http/1.1"` | Disabled |
| `h3-sse` | QUIC v1 + HTTP/3 (RFC 9114) via `h3-quinn` | TLS 1.3 only | `0x02 "h3"` | Disabled |

- `wsp-lab/0` is a provisional laboratory ALPN identifier for controlled endpoints only (RFC 7301 does not grant a private namespace; recheck the IANA ALPN registry before any external use).
- All three bindings share one `rustls` crypto provider (`ring` verified during Phase 0 spike), identical TLS 1.3-only configuration, and an explicit lab root CA generated via `rcgen`. Certificate verification is never disabled.
- Diagnostics emit exact observed `tls_version`, `cipher_suite`, `key_exchange_group`, `alpn`, and `evidence_source`. Hybrid PQ key exchange is reported only if actually negotiated and observed.
- UDP-blocked paths on `quic-wsp` return an explicit `TRANSPORT_UDP_BLOCKED_UNSUPPORTED` error; no silent downgrade to WebSocket occurs.

## 2. WSP Native QUIC Envelope (`wsp-lab/0`)

Every message on a QUIC stream uses a length-delimited binary envelope around the common UTF-8 JSON payload:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Magic 0x57  |   Magic 0x53  | Version (0x01)|   MsgType     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Flags     |                  StreamOpId (hi 24 bits) ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| ... StreamOpId (64-bit BE total) ...                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      ExtCount (u16 BE)        |  [ExtCount × Extension TLV]   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    PayloadLen (u32 BE)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Common JSON Payload (UTF-8) ...               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Message Types:** `0x01` Auth, `0x02` AuthOk, `0x03` Subscribe, `0x04` Snapshot, `0x05` Patch, `0x06` Reset, `0x07` Unsubscribe, `0x08` Invoke, `0x09` ActionStatus, `0x0A` AiContextOp, `0x0B` AiInvoke, `0x0C` AiEvent, `0x0D` AiCancel, `0x0E` CursorAck, `0x0F` Error.
- **Extension TLV:** `ext_id: u16` (BE) + `ext_len: u16` (BE) + `ext_val: [u8; ext_len]`.
  - Bit 15 (`0x8000`) = `REQUIRED`.
  - Unknown optional extensions (`ext_id & 0x8000 == 0`) MUST be skipped within bounds.
  - Unknown required extensions (`ext_id & 0x8000 != 0`) MUST be rejected with `UNSUPPORTED_REQUIRED_FEATURE`.
  - Reserved optional extension IDs exercised and rotated in tolerance tests (inspired by RFC 8701 GREASE, distinct from TLS GREASE codepoints): `0x0A0A`, `0x1A1A`, `0x2A2A`, `0x3A3A`, `0x4A4A`, `0x5A5A`, `0x6A6A`, `0x7A7A`.
- **Bounds check before allocation:** `PayloadLen` and `ExtCount`/`ext_len` MUST be checked against the frozen limits table before allocating buffers.

### Equivalent Baseline Framing

- **Secure WebSocket (`wss-json`):** Ordinary WebSocket text frames carrying `{ "v": 1, "type": "...", "op_id": u64, "extensions": [...], "payload": <common JSON> }`, enforcing identical limit and extension rules.
- **HTTP/3 + SSE + POST (`h3-sse`):** Verified HTTP/3 (`h3`) over QUIC. Subscriptions use `GET /v1/stream` returning `text/event-stream` (`Cache-Control: no-cache`, `x-accel-buffering: no`) carrying identical JSON payloads in `data:`. Mutations, action status, and AI context/invocations use `POST`/`GET` on `/v1/actions` and `/v1/ai/*` with `Authorization: Bearer <token>` and optional `X-Wsp-Extensions` header.

## 3. Frozen Finite Limits Table

| Limit | Frozen Default | Over-Limit Behavior |
| --- | --- | --- |
| `max_frame_bytes` | `262_144` (256 KiB) | Reject before allocation (`FRAME_TOO_LARGE`) |
| `max_decoded_bytes` | `262_144` (256 KiB) | Reject (`PAYLOAD_TOO_LARGE`) |
| `max_json_depth` | `16` | Reject (`JSON_DEPTH_EXCEEDED`) |
| `max_extensions_per_frame` | `16` | Reject (`EXTENSION_LIMIT_EXCEEDED`) |
| `max_extension_value_bytes` | `1_024` | Reject (`EXTENSION_LIMIT_EXCEEDED`) |
| `max_concurrent_streams` | `32` per client | Reject (`STREAM_LIMIT_EXCEEDED`) |
| `max_client_queue_bytes` | `524_288` (512 KiB) | Disconnect/evict slow consumer (`QUEUE_OVERFLOW`) |
| `max_replay_events` | `2_000` per resource | Emit explicit `RESET` (`REPLAY_EXPIRED`) |
| `max_replay_bytes` | `4_194_304` (4 MiB) per resource | Evict oldest replay entries; emit `RESET` on gap |
| `max_replay_age_ms` | `30_000` ms | Emit explicit `RESET` on expired cursor |
| `max_context_bytes` | `65_536` (64 KiB) per revision | Reject (`CONTEXT_LIMIT_EXCEEDED`) |
| `max_context_revisions_per_tenant` | `64` | Reject (`CONTEXT_LIMIT_EXCEEDED`) |
| `max_operation_records` | `10_000` (configurable for tests) | Reject new actions (`LEDGER_FULL`); never evict accepted dedup records |
| `max_ai_retained_events` | `256` per invocation | Emit explicit `RETENTION_EXPIRED` on expired replay |

## 4. State Synchronization, Authorization, and Revocation

1. **Resources:**
   - `quotes` (shared, replaceable versioned quote records, 100 keys `SYM000..SYM099`).
   - `positions` (tenant- and principal-private projection, 10 keys `POS00..POS09` per authenticated principal).
2. **Atomic Snapshot-to-Patch Handoff:**
   - Subscribing acquires the per-resource state lock, reads `(replay_epoch, snapshot_rev, snapshot_records)`, and registers the live delta subscriber at `snapshot_rev`. Every update with `rev <= snapshot_rev` is in the snapshot; every update with `rev > snapshot_rev` is delivered strictly in order.
   - Resuming with `(epoch, since_rev)` re-checks current authorization. If `epoch` differs, `since_rev > current_rev`, or `since_rev` precedes the retained window, the server emits an explicit `RESET` followed by a fresh snapshot.
3. **Revocation Boundary:**
   - Every subscription, action, and AI context reference binds to `(principal_id, tenant_id)`. Resource/operation/context IDs confer no authority.
   - Authorization checks at subscribe, resume, send admission, and action commit are serialized against revocation commit (`auth_epoch`).
   - Once revocation commits, queued private frames not yet admitted to the transport are immediately invalidated and purged; zero newly unauthorized frames are admitted thereafter. Bytes already handed to the transport before revocation commit cannot be recalled.

## 5. Durable Simulated Actions

- `InvokeRequest`: `{ operation_id, action, payload }`.
- Canonical payload fingerprint: `sha256` of sorted-key canonical JSON bytes of `(action, payload)`.
- Single SQLite transaction (`BEGIN IMMEDIATE`) verifies current authorization (serialized against revocation), checks deduplication ledger for `(tenant_id, principal_id, operation_id)`:
  - Existing record with identical fingerprint -> returns stored status/result without repeating business effect.
  - Existing record with different fingerprint -> returns `OPERATION_CONFLICT`.
  - Ledger count `>= max_operation_records` -> returns `LEDGER_FULL`.
  - Otherwise persists `executing` -> applies simulated position/balance update -> marks `committed` (or `unknown` under injected ambiguous-outcome fault) atomically.
- Status queries (`ActionStatus`) reauthorize `(tenant_id, principal_id)` before returning any record. Revoked callers fail with `REVOKED`; cross-tenant lookups fail with `NOT_FOUND` (anti-oracle: never leaking existence of another tenant's operation IDs).

## 6. Deterministic Native AI Fixture (Simulated)

- All AI outputs carry `"simulated": true` and `"provider": "deterministic-phase0-fixture"`.
- **Context Objects:** Authenticated `(tenant_id, principal_id)`-scoped immutable revisions (`context_id`, `revision_id`, `parent_revision_id`, `sha256_digest`, `bytes`). Content digest verifies integrity only; it never authorizes access. Append creates a new immutable revision.
- **Invocations:** Bind to an exact `(context_id, revision_id)` and `output_mode`.
  - `output_mode = "utf8_text"` is supported.
  - `output_mode = "token_ids"` requires exact tokenizer identifier match (`"phase0-unsupported-tokenizer-negotiation"` -> Phase 0 rejects mismatched or unsupported tokenizer IDs with `TOKENIZER_MISMATCH`).
- **Ordered Replay & Partial Tool Output:** Seeded generator emits sequence-numbered events (`seq: 1..N`) under one `invocation_id`: multi-byte UTF-8 text fragments, partial JSON tool call chunks (`committed: false`) followed by a final validated tool-call event (`committed: true`), explicit cancellation (`cancel_accepted` -> `cancelled` confirmed stop), and `done`.
- Reconnecting with `(invocation_id, since_seq)` replays retained events strictly after `since_seq` without starting a new invocation. Expired retention returns explicit `RETENTION_EXPIRED`.


---

# WSP v1 (`wsp/1`) — Unified Next-Generation Wire, Compression, Isolation & Security Extension

**Version:** 1.0 (Extends frozen Phase 0 `wsp-lab/0` v0.1 above without breaking backward compatibility)  
**Scope:** Full-stack workspace unification across native QUIC (`wsp/1` + `wsp-lab/0`), HTTP/3 WebTransport (`h3` Extended CONNECT), Secure WebSocket (`wss-bin` / `wsp.v1.bin` + `wss-json` / `wsp.v0.json`), HTTP/3+SSE, zero-dependency JS/TS SDK (`sdk/ts/wsp-codec.mjs`), local dev bridge (`src/dashboard.rs`), and Chromium MV3 DevTools prototype (`chromium-prototype/`).

## 7. Dual-Version Negotiation & Transport Bindings (`wsp/1` + `wsp-lab/0`)

| Binding | Transport | TLS Version | ALPN / Subprotocol | Early Data (0-RTT) |
| --- | --- | --- | --- | --- |
| `quic-wsp` (`v1` & `v0`) | QUIC v1 (RFC 9000) via `quinn` | TLS 1.3 only | Dual ALPN `[0x05 "wsp/1", 0x09 "wsp-lab/0"]` | Disabled (`max_early_data_size = 0`) |
| `webtransport` | QUIC v1 + HTTP/3 Extended CONNECT (`:protocol=webtransport`) | TLS 1.3 only | `0x02 "h3"` + `serverCertificateHashes` (ECDSA P-256 `<= 14d` leaf) | Disabled |
| `wss-bin` / `wss-json` | TCP + TLS 1.3 + WebSocket (RFC 6455) | TLS 1.3 only | `0x08 "http/1.1"`, subprotocols `wsp.v1.bin` / `wsp.v0.json` | Disabled |
| `h3-sse` | QUIC v1 + HTTP/3 (RFC 9114) | TLS 1.3 only | `0x02 "h3"` | Disabled |

- **Capability Negotiation (`AuthReqV1` / `AuthOkRespV1`):** Clients propose `OptimizationFlags` (`compact_binary_delta`, `compression_mode`: `"none" | "deflate-stream" | "deflate-frame"`, `stream_isolation`) plus `auth_mac` and `fast_resume_pipelining`. The server intersects with local policy and returns `negotiated`, `session_id` (128-bit), `resume_token`, and TLS-protected `frame_mac_key_b64` (for browser/WSS clients).
- **No Silent Downgrade:** UDP-blocked `quic-wsp` and `WebTransport` paths fail explicitly with `TRANSPORT_UDP_BLOCKED_UNSUPPORTED` unless the caller explicitly enables transport fallback.

## 8. `wsp/1` (`WIRE_VERSION_V1 = 0x02`) Compact Wire Envelope & Message Types

```text
+--------+--------+---------+---------+----------+------------+------------+
| Magic  | Magic  | Version | MsgType | Flags    | StreamOpId | EpochSeq   |
| 0x57   | 0x53   | 0x02    | u8      | u8       | uleb128    | uleb128    |
+--------+--------+---------+---------+----------+------------+------------+
| [If FLAG_HAS_EXTENSIONS (0x01): ExtCount (uleb128) + ExtCount × TLV]     |
|   TLV: ext_id (u16 BE) | ext_len (uleb128) | ext_val ([u8; ext_len])     |
+--------------------------------------------------------------------------+
| PayloadLen (uleb128) | Payload ([u8; PayloadLen])                        |
+--------------------------------------------------------------------------+
| [If FLAG_AUTHENTICATED_MAC (0x20): Tag (16B truncated HMAC-SHA256)]      |
+--------------------------------------------------------------------------+
```

- **Minimum Header Overhead:** **8 bytes** (vs. 19 bytes in `wsp-lab/0`).
- **Additional `wsp/1` Message Types (`0x10..0x13`):** `0x10` `Heartbeat`, `0x11` `FlowCredit`, `0x12` `SessionResume`, `0x13` `SnapshotChunk` (`<= 4 KiB` bulk snapshot slice with atomic client reassembly before delta/revision advancement).
- **Flags Bitmask (`u8`):**
  - `0x01` `FLAG_HAS_EXTENSIONS`
  - `0x02` `FLAG_BINARY_PAYLOAD` (Opt A compact binary record/message schemas)
  - `0x04` `FLAG_COMPRESSED` (Opt B RFC 1951 `deflate-raw`; MUST NEVER be set on `MsgType::Auth`)
  - `0x08` `FLAG_DELTA_RECORD` (Opt A field-presence bitmask + ZigZag field deltas)
  - `0x10` `FLAG_INTERACTIVE_PRIORITY` (Opt C Control/Interactive traffic class marker)
  - `0x20` `FLAG_AUTHENTICATED_MAC` (16-byte direction-bound HMAC-SHA256 tag)
  - `0x40`, `0x80` reserved — MUST be `0` (nonzero rejects with `INVALID_FRAME`).
- **Pre-Allocation & Canonical Varint Rules:** Canonical LEB128 rejects overlong encodings, `> 10` bytes, and `u64` overflow with `INVALID_FRAME`. `ext_count`, `ext_len`, `payload_len`, and total frame bytes are bounded against Section 3 limits prior to buffer allocation.

## 9. R1 Optimization Modules (Independently Toggleable & Combined)

1. **Opt A — Compact Binary & Field-Level Delta (`compact_binary_delta`):**
   - Canonical `uleb128` + ZigZag `i64` primitives, fast-tagged `SYM000..SYM999` / `POS00..POS99` keys, fixed quote note fast-tag, and session-scoped `account_id`/`tenant_id` omission on deltas.
   - Atomic baseline seeding on `Snapshot`/`SnapshotChunk`; any `PatchOp` lacking a cached baseline emits a full binary record.
2. **Opt B — Streaming RFC 1951 Compression (`compression_mode`):**
   - `deflate-stream`: 32 KiB per-stream LZ77 hash-chain + Fixed Huffman + `Z_SYNC_FLUSH` (`00 00 FF FF`), with window-safe rollback when `MsgType::Auth` or compressed size `>= raw.len()`.
   - `deflate-frame`: Stateless per-frame RFC 1951 (`deflate-raw`) compatible with browser `CompressionStream('deflate-raw')`.
   - Decoder supports Stored (`00`), Fixed (`01`), and Dynamic (`10`) Huffman blocks with continuous `max_decoded_bytes` (`262_144`) decompression-bomb abort (`PAYLOAD_TOO_LARGE`).
3. **Opt C — Multi-Stream Bulk-vs-Interactive Isolation (`stream_isolation`):**
   - Traffic classes: `Control` (`prio = 100`, 0 ms batching), `Interactive` (`prio = 50`), `Bulk` (`prio = 0`, `<= 4 KiB` `SnapshotChunk` slicing, large `AiContextOp > 4 KiB`).
   - Enforced via `quinn::SendStream::set_priority` + separate QUIC/WebTransport streams and a 3-tier `WsPriorityQueue` on `wss-bin` with synchronous revocation purge across all lanes.

## 10. Modern Reliability & Zero-Trust Security Architecture

- **1-RTT Fast Resume Pipelining (`fast_resume_pipelining`):** Without enabling TLS 0-RTT (`max_early_data_size = 0`), `wsp/1` QUIC/WebTransport clients open stream 0 (`Auth`) and pipeline `Subscribe`/`SessionResume` streams in the same 1-RTT flight; server holds stream admission on an `auth_ready` barrier bounded by `max_preauth_streams = 8` and `preauth_timeout_ms = 2_000`, strictly rejecting pre-auth `Invoke`.
- **Cryptographic Capability Tokens (`wsp1.<b64url_claims>.<b64url_sig>`):** Signed with `HS256` (`ring::hmac::HMAC_SHA256`) or `EdDSA` (`ring::signature::Ed25519KeyPair`). Enforces strict algorithm pinning before signature check, `aud`/`exp_ms`/`iat_ms`/`auth_epoch`/revocation validation, and watermark-safe `jti` anti-replay insertion only after all checks pass.
- **Channel-Bound Frame Authentication (`FLAG_AUTHENTICATED_MAC`):** HKDF-SHA256 (`info = "wsp1-frame-mac"`, `salt = session_id || auth_epoch_be`) over TLS `export_keying_material` (or TLS-protected `auth_master_secret` for browser clients), with direction-byte (`0x01` C2S / `0x02` S2C) anti-reflection HMAC-SHA256 tags.
