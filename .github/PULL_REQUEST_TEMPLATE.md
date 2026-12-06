## Summary

Describe the protocol, codec, SDK, or security improvement.

## Verification Checklist
- [ ] All 6 core crates (`crates/wsp-*`) retain `#![forbid(unsafe_code)]`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] Relevant live tests pass (`formal_model_checker`, `kms_chaos_and_stress_proof`, `google_scale_chaos_proof`, `ai_unified_agents_proof`)
- [ ] C-ABI / SDK parity checked if `src/ffi.rs` or `sdk/` changed
