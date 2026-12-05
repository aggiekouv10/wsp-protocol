# WSP Phase 0 — Research Gate Decision

**Date:** December 4, 2026  
**Status:** Gate Evaluated — Proceeding to Bounded Phase 0 Prototype & Measurement

## Summary of Findings Across the Four Briefs

1. **Synchronization (`01-synchronization.md`):** Existing tools (Electric, Braid-HTTP `-05`, Replicache, MoQ `-23`, RSocket) each cover subsets of versioned sync, snapshot-to-live handoff, or QUIC pub/sub. However, none combines atomic snapshot-to-patch sync with live send-admission revocation over a unified QUIC contract, and the **empirical wire-byte and recovery-time difference** between native QUIC WSP, Secure WebSocket+JSON, and HTTP/3+SSE+POST under identical semantics is unmeasured.
2. **Actions and Authority (`02-actions-and-authority.md`):** Durable deduplication, commit-time revocation checks, payload fingerprinting, and truthful `UNKNOWN` outcomes are predominantly **runtime responsibilities**, not wire-protocol inventions. DPoP is HTTP-bound; Biscuit/UCAN still need online revocation checks. This supports a shared semantic engine across all bindings.
3. **AI Context & Streams (`03-ai.md`):** Resumable invocation streams bound to tenant-scoped immutable context revisions fill a real usability/correctness gap vs. stateless MCP (`2026-07-28`) and task-level A2A (`v1.0.0`). However, transfer savings are independent of provider KV-cache inference savings and are achievable on all three bindings.
4. **Deployment (`04-deployment.md`):** Hybrid TLS key agreement (RFC 10024) and Multipath QUIC (RFC 10069) are already standardized for HTTP/3 too. A custom QUIC ALPN (`wsp-lab/0`) carries significant CDN, L7 proxy, UDP-blocking, and browser-adoption costs.

## Gate Recommendation

**Proceed to the bounded Phase 0 prototype and benchmark experiment**, with high skepticism toward claiming wire-protocol novelty without hard data:

- **What justifies building the Phase 0 prototype:**
  1. Validating the unified semantic contract (permission-aware sync + live revocation + durable actions + resumable scoped AI fixture) in one shared SQLite-backed Rust engine.
  2. Empirically measuring whether native QUIC framing (`wsp-lab/0`) achieves at least **20% improvement** in the pre-selected primary metric over the better of Secure WebSocket+JSON and verified HTTP/3+SSE+POST without exceeding **10% regression** in the other metric.
- **Pre-declared framing:** If the semantic contract proves valuable in fault tests but native QUIC fails to clear the 20% performance bar over HTTP/3+SSE or Secure WebSocket, the honest outcome is **Extension/Runtime Candidate**, not a new wire protocol.
