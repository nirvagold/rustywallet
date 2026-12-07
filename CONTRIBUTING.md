# Contributing to `rustywallet`

Thanks for your interest in contributing to `rustywallet`! Whether you are
fixing a bug, adding BIP test vectors, optimizing hot paths, extending the CLI,
or improving documentation, pull requests are welcome.

## Development Setup

### Prerequisites

- Rust toolchain via [rustup](https://rustup.rs/) (stable, with `rustfmt` and `clippy`)
- Git

```bash
git clone https://github.com/nirvagold/rustywallet.git
cd rustywallet
```

### Verification Commands

Run these before opening a pull request:

```bash
# 1. Check formatting
cargo fmt --all -- --check

# 2. Lint all workspace crates and examples (warnings are errors)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run tests for the crate(s) you modified (fast feedback loop)
cargo test -p rustywallet-tx

# 4. Run full workspace unit, integration, and doc tests
cargo test --workspace
cargo test --workspace --doc

# 5. Verify rustdoc builds cleanly with no broken intra-doc links
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

> **Tip:** Debug builds of property tests in `rustywallet-vanity` can be slower
> than unit tests in other crates. Use `cargo test -p <crate>` while iterating,
> and run `cargo test --workspace` (or `--release`) before submitting.

## Workspace Architecture (26 Crates)

`rustywallet` is organized into focused, modular crates so downstream users only
compile what they need:

| Layer | Crates |
| --- | --- |
| **Core** | `rustywallet-keys`, `rustywallet-address`, `rustywallet-mnemonic`, `rustywallet-hd`, `rustywallet-signer`, `rustywallet-descriptor` |
| **Transactions & PSBT** | `rustywallet-tx`, `rustywallet-psbt`, `rustywallet-multisig`, `rustywallet-coinjoin` |
| **Advanced Cryptography** | `rustywallet-taproot`, `rustywallet-musig`, `rustywallet-frost`, `rustywallet-silent` |
| **Network & Recovery** | `rustywallet-electrum`, `rustywallet-mempool`, `rustywallet-checker`, `rustywallet-recovery` |
| **Performance & Utilities** | `rustywallet-batch`, `rustywallet-vanity`, `rustywallet-bloom`, `rustywallet-import`, `rustywallet-export`, `rustywallet-lightning` |
| **SDK & CLI** | `rustywallet` (umbrella crate), `rustywallet-cli` (`rustywallet` binary) |

### Layering Guidelines

- **Keep low-level crates minimal and synchronous.** Avoid pulling `tokio` or
  HTTP clients into offline core/cryptographic crates.
- **Avoid circular crate dependencies.** Higher-level crates (`tx`, `psbt`,
  `recovery`, `rustywallet`, `rustywallet-cli`) compose lower-level crates
  (`keys`, `address`, `taproot`, `hd`).
- **Use workspace dependencies** defined in root `Cargo.toml` (`secp256k1`,
  `sha2`, `bs58`, `rand`, `zeroize`, `thiserror`, `proptest`) instead of
  introducing duplicate versions.

## Coding Standards

1. **No panics on untrusted input:** Library code must return typed errors
   (`thiserror` v2) instead of `.unwrap()`, `.expect()`, or unchecked slice
   indexing on external bytes, addresses, PSBTs, descriptors, or network replies.
2. **Protect secret material:** Any type holding private keys, seeds, mnemonics,
   nonces, or secret shares must implement `Zeroize` / `ZeroizeOnDrop` and redact
   its `Debug` representation (`[REDACTED]`). Never log raw secrets.
3. **Test against specifications:** Protocol changes (BIP32/39/85/141/143/174/
   327/340/341/342/352/370/380-386, BOLT11/12) should include official test
   vectors and, where practical, cross-validation against the reference `bitcoin`
   crate or `proptest` invariants.
4. **Compiling documentation:** Public items should have doc comments and
   compiling doctests. Prefer `no_run` over `ignore` for network examples so the
   compiler still type-checks every snippet.
5. **Line endings & formatting:** Use LF line endings and standard `rustfmt`.

## Pull Request Workflow

1. Fork the repository and create a topic branch:
   `feat/<crate>-short-name`, `fix/<crate>-short-name`, `perf/...`, `docs/...`,
   or `security/...`.
2. Write clear [Conventional Commit](https://www.conventionalcommits.org/)
   messages matching repository history (e.g. `feat(psbt): support BIP370 v2
   combiner`, `fix(cli): return non-zero exit code on invalid signature`).
3. Keep PRs focused on one logical change so reviews stay fast.
4. Fill out the PR template checklist and confirm CI is green.

## Reporting Security Issues

Do **not** open a public issue or PR for security vulnerabilities. Follow the
private reporting process in [SECURITY.md](./SECURITY.md).
