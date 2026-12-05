# WSP — Phase 0 research notes and conditional roadmap

**Version:** 1.0 · **Date:** December 4, 2026  
**Companion to:** [WSP_PHASE_0.md](WSP_PHASE_0.md)  
**Status:** Design guidance and source orientation, not completed novelty research or measured results.

The Phase 0 directive controls current work. This appendix resolves experiment definitions and preserves later choices. It does not authorize implementing every item mentioned here. The [master prompt](WSP_MASTER_BUILD_PROMPT.md) retains the broader architecture as a conditional reference.

## 1. What the experiment is trying to establish

The candidate contribution is a common interoperable contract joining three responsibilities:

1. **Permission-aware synchronization:** resource identity, versions, snapshots, changes, bounded resume, and current authorization.
2. **Recoverable operations:** stable identity, parameter binding, durable status, cancellation boundaries, and truthful uncertainty after failures.
3. **AI context and streams:** scoped reusable inputs, immutable revisions, ordered output, and recovery without silently launching another inference.

Reuse of transport and cryptography is compatible with designing a new application protocol. [HTTP/3 itself maps HTTP semantics over QUIC](https://www.rfc-editor.org/rfc/rfc9114.html). The difficult question is whether WSP needs another wire contract or whether an existing protocol plus an implementation can deliver the intended benefits.

Phase 0 does not establish replacement of HTTP navigation, smaller browsers, universal speedups, lower total infrastructure cost, or safe autonomous agents. A shared implementation can reduce application glue while adding runtime state and operational obligations. Measure those separately.

## 2. Prior-art register and required questions

These primary sources are starting points verified on December 4, 2026. Record the exact revision selected during execution. “Unevaluated” is preferable to assuming a missing feature from a short overview.

| Prior art | Existing contribution relevant to WSP | Phase 0 question |
| --- | --- | --- |
| [QUIC](https://www.rfc-editor.org/rfc/rfc9000.html), [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) | Existing transport and HTTP mapping. | Which measured benefit is application semantics rather than transport reuse? |
| [Braid-HTTP](https://datatracker.ietf.org/doc/draft-toomim-httpbis-braid-http/) | Active individual Internet-Draft extending HTTP with versions, updates, and subscriptions; it is not an adopted standard. | Could a Braid extension or implementation provide the desired resource contract? |
| [Media over QUIC Transport](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport) | Active working-group draft for publish/subscribe over QUIC/WebTransport, including relays; media agnostic despite its name. | What does WSP need beyond its object, subscription, delivery, and relay model? |
| [RSocket](https://rsocket.io/about/protocol/) | Multiple interaction models, application demand, leasing, and resume mechanisms. | Is unifying requests and streams already adequately addressed? |
| [Replicache](https://doc.replicache.dev/concepts/how-it-works) | Client state, optimistic mutations, push/pull synchronization, and reconciliation. | Which correctness or integration requirement needs another protocol? |
| [Electric HTTP API](https://electric.ax/docs/sync/api/http) and [authorization guide](https://electric.ax/docs/sync/guides/auth) | Snapshot/log synchronization, live HTTP delivery including SSE, and documented authorization integration. | Compare versions, reset, projection, live revocation, and actual intermediary constraints. |
| [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and [A2A](https://a2a-protocol.org/v1.0.0/specification/) | Existing agent/tool and agent/task interoperability contracts. | Which responsibilities should remain in versioned adapters? What genuinely belongs in the WSP core? |
| [DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) | OAuth proof-of-possession mechanism tied to HTTP requests. | How will sender constraint, application authorization, and revocation remain distinct? Do not transplant an HTTP proof unchanged into a native binding. |
| [Biscuit](https://doc.biscuitsec.org/) and [UCAN](https://github.com/ucan-wg/spec) | Existing authorization/delegation designs; Biscuit explicitly supports offline attenuation. | Can existing capability machinery express WSP's authority model, and where must an online revocation check occur? |
| [Signed HTTP Exchanges](https://wicg.github.io/webpackage/draft-yasskin-http-origin-signed-responses.html) | Prior work on origin-authenticated content carried separately from its origin connection. | What deployment, certificate, freshness, cache, and browser constraints would WSP inherit? Do not claim adoption failure without evidence. |
| [Hybrid TLS key agreement, RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html); [Chrome security updates](https://www.chromium.org/Home/chromium-security/quarterly-updates/) | Standardized hybrid groups; Chrome reports ML-KEM enabled by default since Chrome 131 on the listed platforms. | Which actual endpoints negotiate the intended group? Keep key establishment distinct from certificate authentication. |
| [Multipath QUIC, RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html) | Standards Track RFC published November 2026. | Evaluate it as existing standardized work when a later workload needs it. Calling it only a draft is now outdated. |

The four research briefs must each contain: one requirement statement, a source-backed comparison, an unresolved gap or an explicit finding that existing work adequately covers the requirement, a proposed experiment or reuse decision, and a stop condition. They are not requests to build competing implementations of every system above.

## 3. Prototype contract boundaries

### State and authority

Use one controlled origin and one application process backed by SQLite. Define revision and replay-epoch rules before implementation. An observation starts at an atomic snapshot/log boundary. A missing or expired cursor yields an explicit reset, not silent loss of changes.

Use a deterministic two-tenant authorization fixture with an in-process revocation control. Bind every subscription, operation, and context reference to the authenticated principal and tenant. Handles locate data; they confer no authority. Check current permission at subscribe, resume, and send admission, with authorization and admission serialized against revocation.

Define the revocation boundary precisely: after the server commits a revocation, it admits no newly unauthorized output, and it removes queued output not yet admitted. Data already handed to the transport may arrive later and cannot be recalled. Expiry follows the same admission rule. Resume does not restore old permission. Client-side deletion is useful behavior, not erasure of information already received.

### Durable simulated actions

Store action identity, caller/tenant, payload fingerprint, status, and simulated business effect in a single SQLite transaction where possible. Authorize the operation immediately before its simulated effect commits, serialized against revocation. Reauthorize status/result access; possession of an operation identifier grants no permission. Reusing an identity with different parameters fails. Dropping a committed reply must lead to status reconciliation with one stored effect.

Retain accepted operation identities durably for the experiment, including across restarts. At the configured ledger limit, reject new actions rather than evicting deduplication records. Ledger eviction and epoch rollover are deferred. The client must not generate a fresh identity merely because a reply was lost.

The simulation proves a local transactional pattern, not exactly-once effects in an unrelated external service. If the server cannot establish an outcome, return an explicit unknown state. Future provider and external-system adapters need their own reconciliation contracts.

### Finite resources and evolution

Before coding, record actual limits for frame bytes, decoded size/depth, concurrent streams, per-client queue bytes, retained replay age/bytes, context bytes, and operation records. Size them for the declared workload and test one over-limit case for each applicable boundary. Disconnect, reject, or reset deliberately rather than buffering indefinitely.

The native QUIC binding uses a length-delimited envelope around the common JSON payloads. WebSocket and SSE retain their ordinary message/event framing while carrying equivalent semantic metadata and JSON payloads. Specify message type, version, identifiers, lengths, and the required/optional extension rule. Reserve application extension values for tolerance tests and rotate them in fixtures. [GREASE, RFC 8701](https://www.rfc-editor.org/rfc/rfc8701.html), supplies the design precedent; TLS GREASE codepoints are not WSP identifiers.

`wsp-lab/0` is a provisional laboratory ALPN string, not a registered or protected allocation. Explain its byte representation and endpoint configuration in the contract. Recheck the [IANA ALPN registry](https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids) before any external use. [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301.html) defines ALPN; it does not grant a private namespace to this project.

### Native AI fixture

Use an authenticated, tenant-scoped context object with immutable revision identifiers and explicit size/retention limits. Append creates a new revision; inference binds to an exact revision. A content digest verifies bytes but never authorizes access. An unknown, expired, or unauthorized reference fails explicitly.

The seeded text generator emits sequence-numbered events under one invocation identifier. Resume replays retained events for that invocation; it never creates another invocation implicitly. Exercise UTF-8 fragments, partial structured/tool output, cancellation, and retention expiry. Treat incomplete tool JSON as uncommitted data. Specify when cancellation takes effect and distinguish request acceptance from a confirmed stop.

For Phase 0, negotiate only UTF-8 text output. A proposed token-ID mode with a mismatched tokenizer identifier must be rejected, rather than decoded using another vocabulary. Actual token-ID encoding needs tokenizer version/digest and model/template compatibility checks in a later profile. API credentials and model token IDs are different concepts; provider secrets stay in a later server-side adapter.

Give the WebSocket and SSE baselines equivalent context-reference and append behavior. Transfer reuse alone establishes neither reduced model computation nor discounted provider billing. No real inference provider or paid API call is needed for this fixture. AI and action fixtures are correctness demonstrations outside the fixed dashboard performance trace; no AI-specific performance claim follows from that trace.

## 4. Measurement definitions and decision arithmetic

### Comparable implementations

Share application behavior, SQLite configuration, authority checks, snapshot/patch contents, replay retention, batching deadlines, and JSON serializer settings. Maintain equivalent persistent connections. Disable application compression consistently; retain each transport's normal protocol framing and header handling. Record the negotiated TLS version, cipher, and key-exchange group for every binding or mark the property unobserved.

Freeze record schema/sizes, workload seed, reconnect policy, queue limits, and batch deadline before results. Run all bindings with the same release optimization and host allocation. Ensure the aggregate declared load fits the shaped bandwidth. Record failures, backpressure, and resets instead of silently dropping work to improve results.

Use five repetitions for each profile and randomize binding order within each repetition. The bandwidth cap is shared across all 20 clients in each direction, and the declared loss applies separately in each direction. For symmetric delay injection, split the target RTT across the directions and verify the resulting path rather than assuming the configured delay equals observed RTT.

Separate the process warmup from the measured connection setup. Capture the measured interval from connection establishment through final verified convergence, including the specified outage. A client must validate its catch-up cursor within 15 seconds after restoration and its final cursor within 15 seconds after traffic generation ends. Otherwise stop and mark the run failed; incomplete byte totals are not performance wins. This deadline bounds slow or hung runs.

### Bytes

Choose one capture boundary, preferably IP-layer bytes on the controlled bottleneck, and count both directions once. Include transport and encryption overhead, acknowledgments, retransmissions, setup, and reconnection. Do not add the client and server capture totals together or compare one binding's application counters with another's packet capture. Define capture/offload settings and the treatment of dropped packets.

Separate initialization, normal operation, and outage/recovery intervals with explicit markers. Include the same workload and completion state in every total. Export raw counters and capture summaries, without storing credentials or private payloads in logs.

### Recovery

At connectivity restoration, capture an authoritative target cursor for each disconnected client. Measure on that client's monotonic clock until its allowed projection has applied and validated that cursor. Later changes can continue; they do not move the finish line. Validate the final state again at the end of the trace. Report per-client observations and run summaries; use the run's median recovery time for the continuation threshold and retain tail observations as guardrails.

Choose the candidate improvement metric before measurement and report both primary metrics. For each profile and repetition, the comparison value for a metric is the lower result of the two equivalent baselines. Calculate improvement as `(baseline - WSP) / baseline`. A qualifying repetition must jointly show at least 20% improvement in the selected metric and a result at most `1.10 ×` the better baseline for the other metric. Use the same improved metric across both profiles, with at least four of five qualifying repetitions in each. Preserve the fifth result. Noise or incomplete instrumentation makes the affected comparison inconclusive; a validly observed correctness mismatch is a failure. Fix failures within the remaining cap or report them as unresolved.

Five repetitions are a screening experiment, not a universal confidence claim. Sample the sum of server and benchmark-client RSS every 100 ms, excluding the dashboard and capture tooling; its maximum must remain at or below the declared 1 GiB lab cap. Report memory regressions even below that cap. A memory/queue-bound violation or an unmeasured security difference blocks a continuation recommendation even if bytes improve. Explain anomalous results; any additional experiment needs a separately bounded scope.

### Limits of this comparison

The shared engine controls semantic differences and exposes binding costs. It does not independently measure engineering productivity, savings against a mature production deployment, or internet-wide performance. Count shared runtime code, per-binding adapters, app glue, dependencies, and configuration separately. No single lines-of-code percentage represents all of them.

## 5. Deployment model and adoption boundary

Phase 0 has a single known state owner and direct controlled connections. Static dashboard assets can use ordinary HTTP delivery. Stateful WSP subscriptions do not automatically become cacheable or compatible with an arbitrary CDN. Electric's [HTTP API guidance](https://electric.ax/docs/sync/api/http) explicitly calls out streaming-response buffering; intermediary behavior belongs in the testable deployment contract.

Before a later multi-node pilot, choose and test a specific topology: connection routing, owner discovery, shared or partitioned replay state, durable operation storage, revocation propagation, reconnect routing, and failure recovery. A QUIC connection identifier can assist routing but does not replicate application state or migrate a live connection into another server process by itself.

Reconnect-plus-application-resume and live transport migration are separate behaviors. Sticky routing alone does not provide recovery when its owner dies. Revocation consistency must be specified across owners rather than described as instantaneous without a mechanism.

The WebSocket baseline is not an implemented WSP fallback. A production WSP-over-WebSocket binding would need explicit negotiation, ordering, queue, error, and security-equivalence rules plus conformance tests. UDP-blocked paths are unsupported in the native Phase 0 experiment and remain an adoption limitation.

The dashboard's local bridge is a demonstration tool. Ordinary browser use of a new application protocol requires an available API/binding, such as [WebTransport](https://www.w3.org/TR/webtransport/), or browser implementation work. A new ALPN string and a new URL label do not install that support.

## 6. Later work, selected only after the gate

| Conditional track | Concrete later objective | Decision dependency |
| --- | --- | --- |
| Extension/shared runtime route | Deliver the useful semantic contract on existing transports and document what it removes from applications. | Research and Phase 0 favor reuse. |
| Native application protocol | Freeze interoperable wire rules and develop a separately implemented peer. | Native continuation case and a human scope decision. |
| Native AI profile | Implement real authorized model adapters, scoped context stores, compatible token IDs, usage receipts, budgets, cancellation, and provider-aware reconciliation. | Stable invocation semantics and explicit provider access/budget. |
| Browser deployment | Implement WebTransport and a separately specified fallback, then consider a Chromium experiment. | Demonstrated value and browser/security feasibility. |
| Operational pilot | Test multiple owners, revocation propagation, backup/restore, load balancing, reconnect storms, quotas, and observability. | An agreed topology and operational budget. |
| Other profiles | Signed content, media, CRDTs, multipath, resumable large transfers, additional SDKs. | One named workload and a bounded case for each. |

The user's 20-repository catalog stays in the master reference. For Phase 0, use the current coding host and a small reviewed skills subset. Add tools only to remove a demonstrated blocker. Selecting a repository does not require deploying its whole framework, and an agent orchestration framework is not a WSP runtime dependency.

## 7. Human-owned decisions and external evidence

| Responsibility | Agents can prepare | Human/external requirement |
| --- | --- | --- |
| Scope and funding | Evidence, alternatives, resource accounting, proposed next experiment. | Project owner selects continuation and budget. |
| External security assessment | Threat model, tests, fuzzing results, reproducible review package. | A separately engaged reviewer performs the assessment. |
| Independent implementation | Precise spec, vectors, harness, integration support. | Another independent team chooses to implement it; a second same-team codec is not equivalent evidence. |
| Standards and identifiers | Drafts, registry checks, rationale, interoperability evidence. | Authorized people participate; the standards process determines acceptance. |
| Browser adoption | Experimental patch, measured benefits, compatibility analysis. | Browser maintainers decide what ships. |
| Public/production release | Release candidate, documented limits, rollback and operations plan. | Project owner authorizes the concrete deployment. |

Agent review is valuable internal verification. Label it accurately. Phase 0 ends with evidence and a decision recommendation, not an assertion of external review, standards acceptance, or production readiness.
