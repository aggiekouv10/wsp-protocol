# Research Brief 02 — Recoverable Actions and Authority

**Date:** December 4, 2026 · **Scope:** WSP Phase 0 Research Gate

## Requirement Statement

An application action must carry a stable caller-bound operation identity and payload fingerprint, execute authorization immediately before durable commit, reconcile lost replies without repeating effects, preserve truthful unknown outcomes, reauthorize status reads, and reject new work safely when deduplication retention is full.

## Prior-Art Comparison

| Requirement | HTTP + Idempotency Keys | DPoP (RFC 9449) | Biscuit | UCAN |
| --- | --- | --- | --- | --- |
| Sender-constrained proof of possession | **Application-owned** | **Specified** (HTTP-bound JWT proof `htm`/`htu`) | **Specified** (asymmetric signatures + checks) | **Specified** (DID key-bound delegation chain) |
| Offline attenuation / capability delegation | **Application-owned** | **Application-owned** (token binding only) | **Specified / Implemented** (Datalog blocks) | **Specified / Implemented** (chained caveats) |
| Online revocation & commit-time check | **Application-owned** | **Application-owned** (AS/RS revocation list) | **Application-owned** (revocation IDs checked online) | **Application-owned** (revocation registries) |
| Stable action identity & payload binding | **Specified** (draft `Idempotency-Key`; fingerprint app-owned) | **Application-owned** | **Application-owned** | **Application-owned** |
| Durable commit coupling & truthful `UNKNOWN` state | **Application-owned** | **Application-owned** | **Application-owned** | **Application-owned** |

## Wire vs. Runtime Separation

Analysis shows that most of this domain is **runtime-owned**, not wire-protocol-owned:

- **Runtime responsibilities:** Atomic SQLite/database transaction coupling deduplication ledger + business effect, canonical payload fingerprinting, serialization of commit-time authorization against revocation, ledger-full rejection, and truthful `UNKNOWN` persistence after downstream ambiguity.
- **Wire responsibilities:** Standardized fields for `operation_id`, payload hash/binding, explicit lifecycle state enumeration (`pending`, `executing`, `committed`, `failed`, `cancelled`, `unknown`, `rejected`), conflict/ledger-full error codes, and idempotent status-query frames.
- **Authority reuse:** DPoP (RFC 9449) is explicitly tied to HTTP methods and URIs (`htm`/`htu`) and cannot be transplanted verbatim onto a native QUIC binding. Biscuit and UCAN express delegated capabilities well, yet neither eliminates the need for an online server-side revocation check serialized with action commit and send admission.

## Gap Analysis

No new wire cryptography or capability format is needed in Phase 0. Existing web transports (HTTP/3 POST, WebSocket messages) can carry identical JSON action envelopes, operation IDs, and status queries. The genuine value here is a **standardized application contract and reference runtime** that couples revocation, deduplication, and truthful `UNKNOWN` states—and binds action outcomes into the same observable state/recovery model as subscriptions.

## Decision

**Implement as a shared engine contract across all three Phase 0 bindings** rather than claiming wire-level novelty for durable actions. Reuse standard authenticated principal/tenant fixtures in Phase 0; evaluate Biscuit/UCAN delegation only in a later scope if Phase 0 passes.

## Stop Condition

If the shared durable-action runtime cannot enforce zero duplicate effects under lost replies, restart reconciliation, payload conflict, ledger-full exhaustion, and commit-time revocation across all three bindings, stop and classify Phase 0 as a correctness failure.

## Sources

- OAuth 2.0 Demonstrating Proof of Possession (DPoP), RFC 9449, https://www.rfc-editor.org/rfc/rfc9449.html
- Biscuit Authorization Specification & Documentation, https://doc.biscuitsec.org/
- UCAN Specification (User Controlled Authorization Networks), https://github.com/ucan-wg/spec
- IETF `Idempotency-Key` HTTP Header Field (background reference), https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/
