# Changelog

All notable changes to `rustywallet-cli` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [Unreleased]

### Added
- Global `--json` and `--no-color` flags across all commands.
- Safe secret input via stdin (`-`) and environment variables (`RUSTYWALLET_KEY`, `RUSTYWALLET_MNEMONIC`, `RUSTYWALLET_PASSPHRASE`, `RUSTYWALLET_PASSWORD`).
- New Swiss-Army Bitcoin developer subcommands:
  - `address derive` (with `--type all`) and `address inspect` (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, Silent Payment, Ethereum, scriptPubKey & Electrum scripthash)
  - `descriptor inspect | derive | checksum` (BIP380-386)
  - `tx inspect | fee` (zero-panic raw legacy/SegWit transaction decoder & weight/fee/dust calculator)
  - `psbt inspect | combine | finalize | extract` (BIP174/370)
  - `vanity` (multi-threaded search + `--estimate-only`)
  - `lightning invoice | offer | preimage` (BOLT11, BOLT12, payment preimages)
  - `import` & `export` (auto-detect WIF/hex/mini-key/BIP38/mnemonic/descriptor/wallet JSON; export WIF/hex/JSON/paper/descriptor/BIP21/BIP38)
  - `electrum balance | utxo | history | tx | broadcast | fees | height` and `mempool fees | address | utxo | tx | broadcast | height` (behind default-on `network` feature; clean offline build via `--no-default-features`)
  - `completions <bash|zsh|fish|powershell>`
- Added `keygen` visible alias for `generate` plus `--format all` and `--count`.
- Upgraded `hd` with `--xprv`, watch-only `--xpub`, `--account`, `--change`, `--index`, `--count`, `--show-xpub`, and `--bip85` child mnemonic derivation.
- Upgraded `sign` & `verify` with true raw ECDSA (`--format raw`), BIP340 Schnorr (`--format schnorr`), `--hash`, and P2WPKH (`bc1q`/`tb1q`) / raw pubkey BIP-137 verification.
- Added end-to-end CLI integration test suite (`tests/cli_tests.rs`).

### Fixed
- Fixed private key parsing bug where 64-character hex keys starting with `5`, `9`, or `c` (~18.75% of keys) were misclassified as WIF and rejected.
- Fixed `sign --format raw` (previously called Bitcoin BIP-137 signing instead of raw ECDSA).
- Fixed `verify` returning exit code `0` on invalid signatures (now exits `1`).
- Fixed `hd` default path mismatch (now automatically matches BIP44/84/86 to `--address-type` when `--path` is omitted).
- Fixed `Cargo.toml` repository URL (`repository.workspace = true`), `[[bin]] doc = false` rustdoc collision, and normalized LF line endings.

## [0.1.0] - 2024-01-15

### Added
- Initial release of `rustywallet-cli` with `generate`, `mnemonic`, `address`, `hd`, `sign`, and `verify`.

[Unreleased]: https://github.com/nirvagold/rustywallet/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nirvagold/rustywallet/releases/tag/v0.1.0
