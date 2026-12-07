# Changelog

All notable changes to the `rustywallet` workspace are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and individual crates follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Per-crate release notes also live in each crate's `crates/<crate>/CHANGELOG.md`.

## [Unreleased]

## [0.2.0] - 2026-12-07

Coordinated ecosystem release across all 26 crates (`rustywallet` / `cli` / `keys` / `taproot` / `musig` / `frost` / `silent` `0.2.0`; `bloom` / `checker` / `coinjoin` / `descriptor` / `export` / `import` / `lightning` / `mempool` / `mnemonic` / `psbt` / `recovery` / `signer` `0.3.0`; `address` / `batch` / `electrum` / `hd` / `multisig` / `vanity` `0.4.0`; `tx` `0.5.0`).

### Added

- **Unified SDK (`rustywallet`):** Exposed all 24 library sub-crates under granular feature flags and ergonomic meta-bundles (`core` default offline, `tx-suite`, `advanced`, `io`, `perf`, `network`, `full`, `full-network`); added unified `WalletNetwork` and high-level `Wallet` facade (`Wallet::generate`, `from_mnemonic`, `from_xprv`, `from_xpub` watch-only, `address`, `derive_range`, `descriptor`, `sign_message`, `sign_schnorr`, `verify_schnorr`).
- **Swiss-Army Developer CLI (`rustywallet-cli`):** Expanded from 6 to 17 subcommands (`generate`/`keygen`, `mnemonic`, `address derive|inspect`, `hd` with BIP85 & watch-only `xpub`, `sign`/`verify` with BIP340 Schnorr & raw ECDSA, `descriptor`, `tx inspect|fee`, `psbt inspect|combine|finalize|extract`, `vanity`, `lightning`, `import`, `export`, `electrum`, `mempool`, `completions`) with global `--json`, `--no-color`, stdin (`-`) / env-var secret input, air-gapped `--no-default-features` build, and e2e integration tests.
- **Multisig Coordinator Protocol (`rustywallet-multisig`):** Transport-agnostic, JSON-serializable `CoordinatorSession` and `CoordinatorMessage` supporting ECDSA (P2SH/P2WSH/P2SH-P2WSH), MuSig2 (BIP327), and FROST (T-of-N) with immediate partial-signature verification, `MaliciousSigner` blame attribution, replay rejection, and expiration/abort handling.
- **High-Throughput Crypto & Bloom Engines:** Genuine secp256k1 EC `P += G` + Montgomery batch Z-inversion (`EcBatchStepper`, `BatchKeypairGenerator`) in `rustywallet-batch` and `rustywallet-vanity`; 64-byte cache-line `BlockedBloomFilter`, serialization (`to_bytes`/`from_bytes`), and `merge`/`intersect` in `rustywallet-bloom`; Mempool.space Testnet4 support (`TESTNET4_URL` / `MempoolClient::testnet4()`) in `rustywallet-mempool`.
- **Official BIP/BOLT Vectors & `bitcoin 0.32` Cross-Validation:** Added comprehensive test vector and cross-validation suites covering BIP32, BIP38, BIP39, BIP84, BIP85, BIP86, BIP143, BIP173, BIP174, BIP327, BIP340, BIP341, BIP350, BIP352, BIP370, BIP371, BIP380, BIP386, BIP78, BOLT11, and BOLT12.
- **Reproducible Benchmarks (`benches/`):** Added zero-dependency `cargo bench` harnesses across `rustywallet-keys`, `rustywallet-batch`, `rustywallet-vanity`, and `rustywallet-bloom`.
- **OSS Trust, CI & Release Infrastructure:** Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `examples/README.md`, `.github/social-preview.svg`, issue/PR templates, Dependabot config, RustSec `cargo audit` workflow (`security.yml`), cross-platform CLI release workflow (`release.yml`), and expanded `ci.yml` (`--all-features`, doc-tests, rustdoc `-D warnings`, feature matrix, MSRV `1.85`).

### Fixed & Hardened

- **Consensus & Protocol Fixes:**
  - `rustywallet-address`: Applied BIP341 `TapTweak` in `P2TRAddress::from_public_key` (matching BIP86), added `from_output_key`, fixed uppercase Bech32/Bech32m HRP parsing, and fixed BIP352 Silent Payment Bech32m encoding/decoding.
  - `rustywallet-taproot`: Removed `unsafe` UB in `XOnlyPublicKey::as_bytes`, fixed BIP341 `TapLeafHash` CompactSize prefix, fixed `TapTreeBuilder` depth/leaf-version handling, enforced depth <= 128 in `ControlBlock`, and implemented full `OutPoint`-backed BIP341 key-path & script-path sighash.
  - `rustywallet-musig`: Full BIP327 compliance (`aggnonce` nonce coeff, chained `gacc`/`tacc` tweaks, duplicate keys, non-`Clone` zeroizing `SecretNonce`, `verify_partial_signature`, fixed adaptor parity & verification).
  - `rustywallet-frost`: Fixed critical bit-order bug in `scalar_inverse`, switched Lagrange interpolation to exact `Z_n` scalar math, added Round 1 Schnorr PoK, fixed odd-Y parity in `verify_signature_share`, enforced share verification with blame in `aggregate()`, and added `tweak_taproot`.
  - `rustywallet-silent`: Fixed BIP352 Bech32m double-conversion, `BIP0352/Inputs` LE outpoint sorting, `B_scan` grouping, scan-key-bound labels, scanner `k`-loop, and label-0 change.
  - `rustywallet-descriptor`: Implemented exact BIP380 `INPUT_CHARSET` checksums, fixed Bech32/Bech32m double-conversion, applied BIP341 `TapTweak` to `Descriptor::Tr`, and unified `tr(KEY,{TREE})` parsing.
  - `rustywallet-tx` & `rustywallet-psbt`: Checksum-verified `address_to_script`, complete legacy/BIP143/BIP341 sighash flags, fixed BIP143 `hashOutputs` varint bug in PSBT signer, added PSBT v2 (BIP370) signing/extraction and BIP371 Taproot script-path finalization, and hardened parsers against OOM/panics.
  - `rustywallet-hd` & `rustywallet-multisig`: Fixed BIP85 paths & 16–64B BIP32 seeds, hardened SLIP39, replaced Shamir LCG/`static mut` UB with `OsRng` CSPRNG, and implemented real Bitcoin legacy P2SH sighash.
  - `rustywallet-lightning` & `rustywallet-coinjoin`: Implemented real BOLT11 Bech32 decoding/pubkey recovery & BOLT12 BIP340 offer signatures; fixed CoinJoin input/output shuffle correlation with independent `OsRng` seeds and added real BIP78 anti-theft proposal verification.
- **Security & Performance Fixes:**
  - `rustywallet-keys` & `rustywallet-mnemonic`: Stored secrets in `Zeroizing<[u8; 32]>`, redacted `PrivateKey::Debug` as `PrivateKey(****)`, added constant-time `PartialEq`, eliminated per-call `Secp256k1::new()`, and sped up random keygen via CT rejection sampling.
  - `rustywallet-electrum`, `rustywallet-mempool`, `rustywallet-checker`: Fixed TLS 1.2/1.3 handshake signature verification & WebPKI fallback in `PinningVerifier`, added 16 MiB bounded reads & timeouts, fixed `ConnectionPool` return-on-drop, fixed `rustywallet-checker --features electrum` compilation (`E0277`), and added strict path/address validation.
  - `rustywallet-vanity` & `rustywallet-cli`: Reduced `rustywallet-vanity` debug test time from >120s to <1s (>320x faster); fixed CLI 18.75% hex-key WIF misdetection, raw signing, non-zero verify exit codes, and UTF-8 slicing panics.
  - `rustywallet-import`: Fixed BIP38 uncompressed address-hash verification and UTF-8-safe descriptor parsing.
- **Workspace Hygiene:** Pinned MSRV `1.85`, fixed broken `repository` metadata across crates, normalized CRLF line endings to LF, resolved rustdoc warnings & bin/lib doc collision, and updated `README.md`, `ROADMAP.md`, and `docs/` to match actual compiling APIs.

## Earlier Milestones

- **v0.4 (`rustywallet-tx`):** Added CPFP fee-bumping (`CpfpBuilder`), transaction batching (`BatchBuilder`, `consolidate`), Branch-and-Bound coin selection (`select_coins_bnb`), live mainnet testbed (`rustywallet-live-demo`), and real Bitcoin Testnet4 end-to-end sweep proof (`rustywallet-testnet-demo`).
- **v0.3 / v0.2 Ecosystem Releases:** Added Taproot, MuSig2, FROST, Silent Payments, PSBT, Output Descriptors, BOLT12, SLIP39, BIP85, parallel recovery, Electrum TLS migration (`rustls` + `webpki-roots` excluding eMudhra CAs), and workspace `thiserror 2` + `zeroize 1.9` harmonization.
- **v0.1 Foundation:** Initial release of core crates (`keys`, `address`, `mnemonic`, `hd`, `signer`, `checker`, `bloom`, `cli`, `rustywallet`).
