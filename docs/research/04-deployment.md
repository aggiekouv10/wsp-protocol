# Research Brief 04 — Deployment, Intermediaries, and Adoption

**Date:** December 4, 2026 · **Scope:** WSP Phase 0 Research Gate

## Requirement Statement

A deployable protocol requires explicit rules for state ownership, revocation propagation, CDN/load-balancer limits, UDP-blocked fallback, verifiable TLS properties, and realistic browser adoption without misrepresenting bridges as native support.

## Prior-Art Comparison

| Requirement | HTTP/3 + SSE (RFC 9114) | Secure WebSocket (RFC 6455) | Native QUIC / Custom ALPN (RFC 9000 / 7301) | WebTransport (W3C) | Signed HTTP Exchanges (SXG) |
| --- | --- | --- | --- | --- | --- |
| Stock browser availability | **Implemented** (universal via `fetch`/EventSource) | **Implemented** (universal) | **Unevaluated** (raw QUIC/custom ALPN unavailable in browser JS) | **Implemented** (modern Chromium/Firefox; proxy limits) | **Implemented** (strict cert/freshness/cache rules) |
| CDN / L7 reverse-proxy compatibility | **Implemented** (requires disabling SSE buffering) | **Implemented** (broad upgrade support) | **Unevaluated** (L7 HTTP proxies reject unknown ALPN; UDP blocking breaks paths) | **Unevaluated** (requires H3/WT proxy support) | **Implemented** (origin-signed static responses only) |
| Transport security & hybrid PQ | **Specified / Implemented** (TLS 1.3; RFC 10024 X25519MLKEM768 in Chrome 131+) | **Specified / Implemented** (TLS 1.3; RFC 10024 capable) | **Specified / Implemented** (QUIC TLS 1.3; RFC 7301 ALPN registration required) | **Specified** (HTTPS origin; omitted cookies by default) | **Specified** (certificate-bound expiry) |
| Multi-node state ownership & failover | **Application-owned** | **Application-owned** | **Application-owned** (QUIC CID aids routing, not state migration) | **Application-owned** | **Application-owned** (static artifacts only) |
| Multipath mobility | **Specified** (Multipath QUIC, RFC 10069, Nov 2026) | **Application-owned** (single TCP flow) | **Specified** (RFC 10069 available to QUIC stack) | **Unevaluated** | **Application-owned** |

## Operational and Adoption Realities

1. **State ownership and revocation:** QUIC does not remove server state. Subscription indexes, replay logs, action ledgers, and revocation propagation remain server-owned. A QUIC CID aids routing, but owner failure requires application reconnect-plus-resume, not live connection migration.
2. **Intermediaries and UDP blocking:** Electric documents reverse-proxy SSE buffering hazards (`x-accel-buffering: no`). Custom QUIC ALPN (`wsp-lab/0`) avoids L7 buffering but forfeits HTTP CDN caching, L7 WAFs, and UDP-blocked paths. UDP blocking must return an explicit unsupported error in Phase 0; production fallback needs a separate binding spec.
3. **Adoption and crypto parity:** A new ALPN does not install browser support; stock browsers need WebTransport or WebSocket. Hybrid PQ key exchange (RFC 10024) and Multipath QUIC (RFC 10069) already work with HTTP/3, so transport crypto is not a unique WSP differentiator.

## Decision

**Scope Phase 0 to a single-owner controlled lab deployment** with verified TLS diagnostics, explicit UDP-blocked errors, and an explicitly labeled local dashboard bridge (excluded from benchmarks). Weigh any wire gains against CDN, fallback, and browser-adoption costs.

## Stop Condition

If instrumentation cannot verify actual HTTP/3 negotiation, TLS parameters, or applied network impairment, mark the comparison **Inconclusive** rather than extrapolating deployment claims.

## Sources

- QUIC (RFC 9000), https://www.rfc-editor.org/rfc/rfc9000.html; Multipath QUIC (RFC 10069, Nov 2026), https://www.rfc-editor.org/rfc/rfc10069.html
- TLS ALPN Extension (RFC 7301), https://www.rfc-editor.org/rfc/rfc7301.html; IANA ALPN Registry, https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids
- Hybrid TLS 1.3 Key Agreement (RFC 10024, Aug 2026), https://www.rfc-editor.org/rfc/rfc10024.html; Chrome Security Updates, https://www.chromium.org/Home/chromium-security/quarterly-updates/
- W3C WebTransport Specification, https://www.w3.org/TR/webtransport/
- Signed HTTP Exchanges, https://wicg.github.io/webpackage/draft-yasskin-http-origin-signed-responses.html
- Electric HTTP API (SSE buffering guidance), https://electric.ax/docs/sync/api/http
