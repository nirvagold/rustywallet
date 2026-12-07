## Summary

<!-- Describe what this PR changes and why. -->

Fixes #

## Affected Crate(s)

<!-- List the crate(s) or areas touched (e.g. `rustywallet-tx`, `rustywallet-cli`, `docs`). -->

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Cryptography / Bitcoin protocol compliance or test vectors
- [ ] Performance optimization or benchmark
- [ ] Security hardening
- [ ] Documentation / DX / CI
- [ ] Breaking change (explain migration impact below)

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] Unit, integration, and doc tests pass (`cargo test --workspace` / `cargo test --doc`)
- [ ] Any new secret/key/seed/nonce types implement `Zeroize` / `ZeroizeOnDrop` and redact `Debug` output
- [ ] No `.unwrap()` / `.expect()` introduced on untrusted input in library code
- [ ] Relevant documentation, examples, or crate CHANGELOGs updated
