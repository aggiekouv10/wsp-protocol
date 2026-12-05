# WSP — Phase 0 execution directive

**Version:** 1.0 · **Date:** December 4, 2026  
**Status:** Proposed experiment; implementation and measurements have not been performed.

## 1. Thesis and assignment

**WSP tests whether one interoperable application contract for permission-aware state synchronization, recoverable operations, and reusable AI context/streams offers enough benefit over equivalent existing-web implementations to justify a new protocol.**

Reuse QUIC, TLS, and existing serialization. Investigate the application contract as the proposed contribution. Read [the research appendix](WSP_RESEARCH_AND_ROADMAP.md) for comparison questions and measurement definitions. The master prompt is a future reference; this directive alone defines current execution scope.

## 2. Ownership and limits

The human project owner makes the continuation decision. One coordinator and at most two workers implement and review in separate contexts. Use a dedicated `wsp` repository; verify its actual root before editing. Keep KYLE and `D:\Project Universe` outside this assignment.

**Planning cap:** 40 aggregate logged work-hours: research 6, implementation 22, measurement 8, report 4. This is a research limit, not a completion estimate. Use existing authorized tools; authorize no new external spending. Record elapsed work, agent/model usage where available, and blockers. Stop at the cap with an honest result. Phase 1 requires a separate scope decision.

## 3. Research gate

Write four briefs, each at most 500 words plus sources:

1. **Synchronization:** Braid-HTTP, MoQ, RSocket, Replicache, and Electric. Identify a specific missing contract or integration burden.
2. **Actions and authority:** stable action identity, reconciliation, current authorization, DPoP, Biscuit/UCAN. Separate runtime responsibilities from wire requirements.
3. **AI:** scoped context reuse, text/token streaming, provider caching, and MCP/A2A boundaries. Separate transfer savings from inference savings.
4. **Deployment:** state ownership, revocation, CDN/load-balancer limits, transport bindings, and adoption costs.

For each requirement, record **specified, implemented, application-owned, or unevaluated**. Recommend a native protocol experiment, an extension/shared runtime, or stopping. Proceed to implementation only when a concrete unresolved benefit warrants measurement. Do not invent a gap to preserve the project name.

## 4. Build one prototype

Use one Rust crate, maintained QUIC/TLS libraries, SQLite, one shared application engine, and the same JSON payloads across three bindings:

| Binding | Purpose |
| --- | --- |
| WSP over native QUIC | Candidate application protocol |
| Secure WebSocket + JSON patches | Persistent bidirectional baseline |
| SSE over verified HTTP/3 + HTTP/3 POST | Streaming HTTP baseline with writes |

Pin dependencies after a compatibility spike. Use provisional, unregistered ALPN `wsp-lab/0` only between controlled endpoints. Record actual TLS/key-establishment properties; use equivalent security settings and disable early data. A hybrid-key-exchange claim requires observed negotiation. Do not implement cryptographic primitives.

Implement one shared quote resource, one private position resource, and one simulated durable action:

- Consistent snapshot-to-patch handoff, explicit revisions, bounded replay, and explicit reset.
- Current authorization on subscribe/resume; revocation checked at send admission; queued private output invalidated after revocation.
- Stable operation identity and payload binding; authorize the effect at commit and reauthorize result access. Retain accepted identities durably; reject new actions when the ledger is full. Reconcile lost replies without repeating effects; preserve truthful unknown outcomes.
- Finite frame, queue, history, context, and operation-retention limits with defined failure behavior.
- Unknown optional extensions skipped within bounds; unknown required features rejected; reserved optional values exercised in tests.

Keep AI native to the contract through a deterministic fixture: upload scoped context, reference it, append an immutable revision, stream numbered UTF-8 text events, disconnect, and replay existing output without starting another invocation. Reject incompatible tokenizer identifiers. Label output simulated; raw token-ID exchange and provider integration remain later work.

Provide a small live browser dashboard showing real state and measured results through an explicitly labeled local development bridge. Benchmark matched native clients directly against each binding. The dashboard bridge is excluded from those measurements and is not native browser WSP support. UDP blocking produces an explicit unsupported result; production fallback is a later binding, not the baseline in disguise.

## 5. Freeze one benchmark

Use one published deterministic trace: **20 clients, 100 shared quote records, 10 private records per client, 20 shared changes/second, one private change/client/second, 120 seconds**. Disconnect ten clients for three seconds at the midpoint. Specify record sizes and seeds before running.

Run two verified lab profiles: **30 ms RTT / 0% loss** and **100 ms RTT / 1% loss**, with the listed loss per direction and a shared 10 Mbit/s limit per direction across all clients. These are chosen settings. Three bindings × two profiles × five repetitions = **30 runs**. Randomize binding order within each repetition.

Use identical changes, authorization, batching, replay retention, JSON payloads, context-reference semantics, and SQLite durability. Disable application compression in this first experiment. Verify actual HTTP/3 negotiation and applied network impairment; unavailable instrumentation makes that comparison inconclusive.

Primary measurements:

1. **Wire bytes:** both directions, including setup, acknowledgments, retransmissions, and recovery; provide initialization, steady-state, and recovery breakdowns.
2. **Recovery time:** client-monotonic interval from restored connectivity to validated application of the authoritative cursor selected at restoration.

Set a 15-second convergence deadline after restoration and after trace completion; timeout fails the run. Cap combined server/client sampled RSS at 1 GiB. Record memory regressions, queue violations, and application/adapter code separately. AI/action fixtures test correctness; this trace establishes no AI-specific speedup or universal cost/productivity savings.

## 6. Correctness and decision gates

Before performance claims, pass snapshot races, lost replies, conflicting operation payloads, restart reconciliation, replay expiry, revoked subscriptions, tenant isolation, bounded queues, optional-extension tolerance, and AI replay/context-isolation tests. Zero observed failures is evidence for those tests, not proof of universal safety.

Select the candidate improvement metric and freeze these provisional thresholds before measurement:

- **Native-protocol continuation candidate:** in both profiles, at least four of five paired repetitions must jointly show 20% improvement against the better baseline in one primary metric and at most 10% regression in the other. Use the same improved metric across profiles. Correctness and resource bounds must pass. Explain why an extension/runtime cannot reasonably capture the benefit.
- **Extension/runtime candidate:** useful contract or integration benefits, without evidence justifying a new wire protocol.
- **Stop/redesign:** an unresolved correctness failure or no defensible benefit. **Inconclusive:** instrumentation, uncertainty, or the time cap prevents a valid conclusion.

Preserve failures and raw runs. Do not move thresholds or expand the benchmark after seeing results. A successful measurement is a candidate for the human decision, not automatic authorization for the larger roadmap.

## 7. Completion package

Deliver the runnable prototype and actual demo command, four briefs, short semantic/wire contract, meaningful fault tests, fixed benchmark harness, raw results, and a concise decision report. Mark partial or blocked work explicitly. Include exact revisions and reproducible commands. External security review, independent implementers, standards participation, and browser adoption are human-owned later gates.

**Finish Phase 0 with a decision package. Do not continue through the master roadmap automatically.**
