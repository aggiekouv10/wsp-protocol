# Research Brief 01 — Permission-Aware State Synchronization

**Date:** December 4, 2026 · **Scope:** WSP Phase 0 Research Gate

## Requirement Statement

A client must subscribe to shared and tenant-private resources with an atomic snapshot-to-delta handoff, explicit revision ordering, bounded cursor replay, explicit reset on expired history, and live revocation that halts unauthorized queued delivery without leaking cross-tenant state.

## Prior-Art Comparison

| Requirement | Braid-HTTP (`-05`) | MoQ Transport (`-23`) | RSocket (v1.0) | Replicache | Electric HTTP/SSE |
| --- | --- | --- | --- | --- | --- |
| Explicit version & patch sync | **Specified** (versions, patches, parents) | **Application-owned** (opaque object payloads) | **Application-owned** (frame payloads) | **Implemented** (pull/push cookie + patch) | **Implemented** (shape log + offset) |
| Atomic snapshot-to-live handoff | **Specified** (subscription + versioned updates) | **Application-owned** (track/group subscribe) | **Application-owned** | **Implemented** (transactional pull) | **Implemented** (`offset=-1` + handle + `live_sse`) |
| Bounded replay & explicit reset | **Application-owned** (server policy) | **Specified** (fetch/subscribe ranges; reset app-owned) | **Specified** (resume frame/position) | **Implemented** (reset on invalid cookie) | **Implemented** (`409` must-refetch on rotation) |
| Live per-subscription revocation & queue invalidation | **Application-owned** (HTTP auth / proxy) | **Unevaluated** (relay auth draft separate) | **Application-owned** (metadata / lease) | **Application-owned** (backend pull auth) | **Application-owned** (proxy auth enforces `where` on connect; live mid-stream invalidation app-owned) |
| Stream multiplexing without head-of-line blocking | **Application-owned** (inherits HTTP/2 or HTTP/3) | **Specified** (native QUIC streams/datagrams) | **Specified** (logical streams; HoL if over TCP/WS) | **Application-owned** (HTTP POST/GET) | **Application-owned** (HTTP/SSE stream per shape) |

## Gap Analysis

Existing systems cover individual synchronization pieces: Electric delivers snapshot-to-live SSE log sync and resets over HTTP; Braid-HTTP drafts versioned patches and subscriptions; Replicache implements transactional push/pull reconciliation; MoQ provides QUIC pub/sub delivery; RSocket unifies resumable interaction models.

Two questions remain unresolved:

1. **Integration boundary:** None of the reviewed systems combines atomic snapshot-to-patch sync with an in-contract live revocation boundary invalidating queued private updates at send admission. Today teams stitch proxy auth, SSE buffering disables, and custom resume invalidation per app.
2. **Wire hypothesis:** It is unmeasured whether one unified QUIC contract (`wsp-lab/0`) beats equivalent Secure WebSocket + JSON patches or HTTP/3 + SSE + POST on wire bytes or recovery time when sharing identical authorization, JSON payloads, and replay semantics.

## Decision

**Proceed to bounded native-protocol Phase 0 experiment** atop a shared engine. Only measured wire-byte or recovery-time gains justify a new wire protocol over a shared runtime/extension.

## Stop Condition

If native QUIC WSP misses the frozen Phase 0 threshold (20% improvement in the selected metric, <= 10% regression in the other, in >= 4/5 repetitions per profile) or fails any snapshot/revocation test, stop wire-protocol work and recommend an extension/runtime.

## Sources

- Braid-HTTP: *Braid-HTTP: State Synchronization for HTTP*, `draft-toomim-httpbis-braid-http-05` (Nov 2, 2026), https://datatracker.ietf.org/doc/draft-toomim-httpbis-braid-http/
- Media over QUIC Transport: `draft-ietf-moq-transport-23` (Nov 2, 2026), https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport
- RSocket Protocol Specification v1.0, https://rsocket.io/about/protocol/
- Replicache Architecture ("How It Works"), https://doc.replicache.dev/concepts/how-it-works
- Electric HTTP Shape API & Auth Guide, https://electric.ax/docs/sync/api/http and https://electric.ax/docs/sync/guides/auth
- QUIC (RFC 9000) and HTTP/3 (RFC 9114), https://www.rfc-editor.org/rfc/rfc9000.html and https://www.rfc-editor.org/rfc/rfc9114.html
