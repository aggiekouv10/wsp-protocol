//! # WSP-TP: Next-Generation Post-Quantum, Erasure-Coded, GDVC UDP Transport
//!
//! `wsp-transport` implements the greenfield **WSP-TP** protocol over async UDP:
//! - [`packet`]: Compact 12-byte wire header with zero on-wire AEAD nonce bytes,
//!   hardware-accelerated AES-256-GCM / ChaCha20-Poly1305 AEAD, 64-bit SACK
//!   acknowledgments, multi-frame coalescing, and compact FEC framing.
//! - [`crypto`]: 1-RTT hybrid Post-Quantum key exchange (`X25519 + ML-KEM-768`
//!   via NIST FIPS 203 `aws-lc-rs`) fitting in 2 UDP datagrams, plus true 0-RTT
//!   encrypted session resumption with bounded anti-replay protection.
//! - [`fec`]: Systematic Cauchy GF(256) erasure coding and adaptive loss-driven
//!   redundancy control.
//! - [`cc`]: Gradient-Delay-Velocity Congestion Control (GDVC) with pacing and
//!   RTT/RTO estimation.
//! - [`transport`]: Live async UDP client/server engine and deterministic
//!   paired [`transport::UdpImpairmentProxy`] network emulator.
//! - [`ai_stream`]: Ultra-compact binary framing for LLM token streams,
//!   idempotent agent tool-call RPCs, and universal multiplexed sockets.
//! - [`frontier`]: Frontier mathematical breakthroughs — Gilbert-Elliott HMM
//!   burst-interleaved FEC (`HM-BFEC`), continuous sliding-window systematic
//!   RLNC (`SW-RLNC`), critically-damped 2nd-order Hamiltonian GDVC (`H-GDVC`)
//!   with KKT multi-path water-filling, and adaptive 32-bit rANS entropy coding.
//! - [`tunnel`]: Mass-adoption transport layer — zero-code-change TCP/HTTP edge
//!   accelerator (`WspEdgeTunnel` / `WspEdgeExit`), drop-in OpenAI
//!   `/v1/chat/completions` SSE AI gateway with Whisper-Leak immunity
//!   (`WspAiGateway` / `WspAiBackend`), and Happy-Eyeballs enterprise firewall
//!   auto-fallback (`WspAutoDialer` / `WspTcpFallbackServer`).
//! - [`immortal`]: Breakthroughs 14, 15, and 16 — stateless cross-pod
//!   cryptographic connection immortality (`ImmortalTicket`, `ImmortalMeshServer`,
//!   `ImmortalMeshClient`), universal semantic HTTP/1.1+2+3+SSE+gRPC+WS binary
//!   bridge (`UniversalHttpBridge`), and 2-state HMM + Kalman RTT velocity
//!   blackout anticipation (`PredictiveMultipathBlackoutOracle`).
//! - [`ai_unified`]: Breakthrough 17 — zero-copy coalesced token batching
//!   (`AiTokenBatch`), compact binary MCP tool-call framing
//!   (`BinaryAgentToolCall`, `BinaryToolResult`), and strict 4-lane preemptive
//!   multi-agent single-connection multiplexing (`UnifiedAgentMux`).

#![forbid(unsafe_code)]

pub mod ai_stream;
pub mod ai_unified;
pub mod cc;
pub mod crypto;
pub mod fec;
pub mod frontier;
pub mod hyper_frontier;
pub mod ide_frontier;
pub mod immortal;
pub mod packet;
pub mod transport;
pub mod tunnel;
