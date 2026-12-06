# Contributing to WSP-TP & WSP/1

We welcome protocol researchers, cryptographers, Rust systems engineers, kernel networking specialists, and polyglot SDK maintainers.

## Core Engineering Standards

1. **Zero `unsafe` in Core Crates:** All 6 workspace crates (`crates/wsp-*`) enforce `#![forbid(unsafe_code)]`. Pull requests that weaken or remove `#![forbid(unsafe_code)]` will be rejected.
2. **Zero Compiler & Clippy Warnings:** Every PR must pass:
   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   ```
3. **Empirical Honesty:** Every performance claim must come from a reproducible test in `tests/` without committing raw local benchmark dumps (`results/` is gitignored).
4. **Fail-Closed Wire Decoders:** Every wire decoder must validate declared lengths and counts against explicit caller bounds **before** heap allocation, reject reserved flag bits / trailing garbage, and include adversarial fuzz coverage with zero panics.
5. **Cross-Language ABI Parity:** Any change to [`src/ffi.rs`](src/ffi.rs) must update [`sdk/c/wsp.h`](sdk/c/wsp.h), keep `WSP_ABI_VERSION` and capability flags consistent, and pass `sdk/python/test_hyper_frontier_abi.py` and `sdk/ts/test-codec.mjs`.

## License

By contributing, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0** ([`LICENSE`](LICENSE)).
