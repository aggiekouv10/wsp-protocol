## Summary

Describe the protocol, codec, SDK, or benchmark improvement.

## Verification Checklist
- [ ] All 6 core crates (`crates/wsp-*`) retain `#![forbid(unsafe_code)]`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] Relevant live tests pass (`wsp_transport_vs_quic`, `hyper_frontier_proof`, `ide_frontier_proof`, `google_scale_chaos_proof`, `ai_unified_agents_proof`)
- [ ] C-ABI / SDK parity checked if `src/ffi.rs` or `sdk/` changed
- [ ] Pitch deck refreshed (`node scripts/generate_pitch_deck.mjs`) if benchmark telemetry changed
