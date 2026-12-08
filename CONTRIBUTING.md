# Contributing to `rustywallet`

Thanks for your interest in contributing to `rustywallet`! Whether you are
fixing a bug, adding BIP test vectors, optimizing hot paths, extending the CLI,
or improving documentation, pull requests are welcome.

## Development Setup

### Prerequisites

- **Rust 1.85 or later** (MSRV pinned workspace-wide via `rust-version = "1.85"`) via [rustup](https://rustup.rs/) with `rustfmt` and `clippy`
- Git
- *(Optional)* Python 3 (for `scripts/publish-crates.py --dry-run`) and Bitcoin Core `bitcoind` (for live `-regtest` consensus tests)

```bash
git clone https://github.com/nirvagold/rustywallet.git
cd rustywallet
```

### Verification Commands

Run these before opening a pull request:

```bash
# 1. Check formatting
cargo fmt --all -- --check

# 2. Lint all workspace crates, examples, and features (warnings are errors)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p rustywallet --all-targets --no-default-features -- -D warnings
cargo clippy -p rustywallet-cli --all-targets --no-default-features -- -D warnings

# 3. Fast feedback loop on a single crate
cargo test -p rustywallet-tx --all-features

# 4. Run full workspace unit, integration, BIP-vector, adversarial parser, and doc tests
cargo test --workspace --all-features
cargo test --workspace --doc --all-features

# 5. Verify rustdoc builds cleanly with no broken intra-doc links
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --lib --all-features

# 6. Verify MSRV (Rust 1.85)
cargo +1.85 check --workspace --all-features
```

### Live `bitcoind -regtest` Consensus Tests & Benchmarks

```bash
# Run adversarial parser stress suite (runs offline in <1s, zero panics/OOMs)
cargo test -p rustywallet-regtest-suite --test parser_adversarial_stress

# Run all 10 live Bitcoin Core regtest consensus spend tests (requires `bitcoind` in PATH or BITCOIND_RPC_URL)
REQUIRE_BITCOIND=1 cargo test -p rustywallet-regtest-suite -- --nocapture --test-threads=1

# Run reproducible release benchmarks (keys, batch, vanity, bloom)
cargo bench -p rustywallet-keys -p rustywallet-batch -p rustywallet-vanity -p rustywallet-bloom
```

## Workspace Architecture (28 Crates)

`rustywallet` is organized into focused, modular crates so downstream users only
compile what they need:

| Layer | Crates |
| --- | --- |
| **Core** | `rustywallet-keys`, `rustywallet-address`, `rustywallet-mnemonic`, `rustywallet-hd`, `rustywallet-signer`, `rustywallet-descriptor` |
| **Transactions & PSBT** | `rustywallet-tx`, `rustywallet-psbt`, `rustywallet-multisig`, `rustywallet-coinjoin` |
| **Advanced Cryptography** | `rustywallet-taproot`, `rustywallet-musig`, `rustywallet-frost`, `rustywallet-silent` |
| **Air-Gapped Custody & AI MCP** | `rustywallet-airgap` (BBQr QR, BIP-329, encrypted vault, Taproot policies), `rustywallet-mcp` (non-custodial Bitcoin MCP stdio server) |
| **Network & Recovery** | `rustywallet-electrum`, `rustywallet-mempool`, `rustywallet-checker`, `rustywallet-recovery` |
| **Performance & Utilities** | `rustywallet-batch`, `rustywallet-vanity`, `rustywallet-bloom`, `rustywallet-import`, `rustywallet-export`, `rustywallet-lightning` |
| **SDK, CLI & WASM** | `rustywallet` (umbrella crate, 26 library crates), `rustywallet-cli` (22-command `rustywallet` binary + 5-tab TUI), `rustywallet-wasm` (browser WebAssembly bindings) |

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

## Release & Auto-Publish Workflow (Maintainers)

1. Bump crate version(s) in `crates/*/Cargo.toml` (and matching inter-crate `version = "X.Y"` requirements), update `README.md` / `CHANGELOG.md`, and preview the publish plan:
   ```bash
   python3 scripts/publish-crates.py --dry-run
   ```
2. Push to `main`: once `CI` (`fmt + clippy + test + docs` and `MSRV 1.85`) passes, the `publish` job automatically publishes **only newly bumped crates** to `crates.io` in strict topological dependency order (waiting for sparse-index propagation).
3. Tag a GitHub release to build cross-platform `rustywallet-cli` binaries (`linux-x86_64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64`) + `SHA256SUMS.txt` via `.github/workflows/release.yml`:
   ```bash
   git tag -a v0.3.0 -m "rustywallet v0.3.0"
   git push origin v0.3.0
   ```

## Reporting Security Issues

Do **not** open a public issue or PR for security vulnerabilities. Follow the
private reporting process in [SECURITY.md](./SECURITY.md).
