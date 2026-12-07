# Changelog

All notable changes to the `rustywallet` umbrella crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [Unreleased]

### Added
- Re-exported all 24 library sub-crates under granular Cargo feature flags (`keys`, `address`, `mnemonic`, `hd`, `signer`, `tx`, `psbt`, `taproot`, `descriptor`, `musig`, `frost`, `multisig`, `silent`, `lightning`, `coinjoin`, `import`, `export`, `batch`, `vanity`, `bloom`, `electrum`, `mempool`, `checker`, `recovery`).
- Added ergonomic meta-bundles: `core` (default, offline), `tx-suite`, `advanced`, `io`, `perf`, `network`, `full` (all 20 offline crates), and `full-network` (all 24 crates).
- Added unified `WalletNetwork` type with zero-cost `From`/`Into` conversions across every enabled sub-crate's `Network` enum.
- Added high-level `Wallet` facade (`Wallet::generate`, `from_mnemonic`, `from_xprv`, `from_xpub`, `address`, `change_address`, `derive_range`, `descriptor`, `change_descriptor`, `sign_message`, `sign_schnorr`, `verify_schnorr`) with redacted `Debug` and zeroized secret backing.

### Fixed
- Fixed `--no-default-features` compilation by properly feature-gating unit tests and doc-tests.
- Replaced broken `rust,ignore` doc-tests (`mnemonic.phrase()` -> `mnemonic.to_phrase()`) with live compiling doc-tests.
- Updated `README.md` with accurate badges, links, feature tables, and compiling examples.

## [0.1.3] - 2026-12-07

### Changed
- Dependency refresh across member crates; umbrella re-exports unchanged (see member crate changelogs).

## [0.1.0] - 2024-01-15

### Added
- Initial release of the `rustywallet` umbrella crate with `keys`, `address`, `mnemonic`, `hd`, and `signer` features and unified `prelude`.

[Unreleased]: https://github.com/nirvagold/rustywallet/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/nirvagold/rustywallet/releases/tag/v0.1.3
[0.1.0]: https://github.com/nirvagold/rustywallet/releases/tag/v0.1.0
