# Changelog

All notable changes to the `rustywallet` workspace are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and individual crates follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Per-crate release notes also live in each crate's `crates/<crate>/CHANGELOG.md`.

## [Unreleased]

## [0.4.1] - 2026-12-08 — Wave 4: Red-Team Audit Remediation & Hardening

Comprehensive hardening and real-implementation remediation pass across **20 bumped crates** (`rustywallet` `0.4.0`, `rustywallet-hd` `0.5.0`, `rustywallet-electrum` `0.5.0`, `rustywallet-mempool` `0.4.0`, `rustywallet-coinjoin` `0.4.0`, `rustywallet-address` `0.4.2`, `rustywallet-tx` `0.5.1`, `rustywallet-psbt` `0.3.1`, `rustywallet-taproot` `0.2.1`, `rustywallet-multisig` `0.4.1`, `rustywallet-lightning` `0.3.1`, `rustywallet-recovery` `0.3.1`, `rustywallet-batch` `0.4.1`, `rustywallet-vanity` `0.4.1`, `rustywallet-mcp` `0.1.2`, `rustywallet-cli` `0.4.1`, `rustywallet-checker` `0.3.1`, `rustywallet-descriptor` `0.3.1`, `rustywallet-import` `0.3.1`, `rustywallet-wasm` `0.1.1`) so every advertised feature is backed by a verified implementation, nothing silently returns empty/wrong results, and library code avoids reachable panics.

### Added

- **Spec-Compliant SatoshiLabs SLIP-0039 (`rustywallet-hd` `0.5.0`, breaking):**
  - Replaced the pre-0.5.0 homemade GF(256) Shamir scheme with full SLIP-0039 (official 1024-word English wordlist, RS1024 `"shamir"`/`"shamir_extendable"` checksums, extendable-backup flag, 15-bit identifier, 4-bit iteration exponent, two-level GF(256) Shamir with secret at index 255 and HMAC-SHA256 digest share at index 254, and 4-round PBKDF2-HMAC-SHA256 Feistel passphrase encryption).
  - Verified against all **45/45 official Trezor SLIP-0039 test vectors** (15 valid with BIP32 `xprv` cross-validation against `bitcoin 0.32` + 30 invalid cases), with `Zeroizing` secrets, redacted `Debug`, constant-time GF(256) and digest comparisons, and OS CSPRNG via `getrandom`.
  - Retained the pre-0.5.0 non-SLIP-0039 format under `#[deprecated] rustywallet_hd::shamir_legacy` for legacy recovery.
- **Real Async Mempool.space WebSocket Client (`rustywallet-mempool` `0.4.0`, breaking):**
  - Replaced the disconnected `MempoolWsClient` stub with a real async `ws://`/`wss://` transport (`tokio-tungstenite` 0.30 + `rustls` 0.23 `ring` + `webpki-roots` 1.0.12, `#![forbid(unsafe_code)]`, MSRV 1.85, no OpenSSL) speaking the live Mempool.space protocol (`want`, `init`, `ping`, `track-address`/`track-addresses`, `track-tx`/`track-txs`) across Mainnet, Testnet, Testnet4, Signet, and custom URLs.
  - Added full live frame parsing (`block`/`blocks`, fractional `fees`, BTC-to-satoshi `mempoolInfo`, `mempool-blocks`, `address-transactions`, `block-transactions`, `multi-address-transactions`, `txConfirmed`, `txReplaced`/`rbfTransaction`, `tracked-txs`), `WsConfig`, keepalive pings + pong timeouts, bounded exponential-backoff reconnection with automatic subscription re-send, 4 MiB default frame/message caps, offline mock-server tests, an `#[ignore]` live `wss://mempool.space` test, and a rewritten `rustywallet-mempool-demo` that connects live and exits non-zero if unreachable.
- **Real Electrum Demultiplexed Push Notifications & Spec-Correct BIP352 Scanner (`rustywallet-electrum` `0.5.0`, breaking):**
  - Added a connection-level JSON-RPC demultiplexer to `Transport` (16 MiB line cap, 1024 in-flight cap, safe response/notification interleaving, immediate disconnect failure) and wired `SubscriptionManager`/`SubscriptionClient`/`AddressWatcher` end-to-end for real-time `blockchain.scripthash.subscribe` and `blockchain.headers.subscribe` pushes with `Disconnected` events and optional `ReconnectConfig` auto-resubscription.
  - Rewrote `SilentPaymentScanner` to enforce exact BIP352 v0 input rules by batch-fetching prevout transactions via `blockchain.transaction.get` (P2TR output key with BIP341 annex stripping and NUMS `H` exclusion, P2WPKH, P2SH-P2WPKH, malleated P2PKH `scriptSig` scanning, SegWit v2+ tx skipping, real tx `vout` indices, `K_max = 2323`, reversed `dSHA256(header)` block hashes), verified offline against all **31/31 official BIP352 receiving vectors**.
  - Replaced the empty `get_block_txids` stub with a pluggable `BlockTxSource` trait (`StaticBlockTxSource` and optional `esplora`-featured `EsploraBlockTxSource`), returning `Err(ElectrumError::Unsupported(_))` when `scan_block`/`scan_blocks` is called without a source.
- **Persistent Cross-Process MCP Spend Ledger (`rustywallet-mcp` `0.1.2` & `rustywallet-cli` `0.4.1`):**
  - Added a persistent, restart-proof rolling 24-hour spend ledger (`--state-file` / `RUSTYWALLET_MCP_STATE`, defaulting to `$XDG_STATE_HOME/rustywallet/mcp-ledger.json` or `~/.local/state/...` / `%LOCALAPPDATA%`) with atomic `0600` writes, cross-process lockfile coordination, and fail-closed startup on corrupt or unreadable state (`--reset-ledger` to explicitly reset; `--ephemeral-ledger` loudly flagged opt-out).
  - Hardened `PolicyEngine` budget accounting against clock skew (future-dated entries still count toward the 24h cap), conservatively reserved budget for `RequiresHumanApproval` PSBTs, surfaced ledger metadata across `initialize`/resources/tools, and wired full CLI flag parity (`--state-file`, `--ephemeral-ledger`, `--reset-ledger`) into `rustywallet mcp`.
- **Real BIP49 `P2SH-P2WPKH` Support & BOLT12 Blinded Paths (`rustywallet-address` `0.4.2`, `rustywallet-recovery` `0.3.1`, `rustywallet-lightning` `0.3.1`):**
  - Added `P2SHAddress` (`P2SH` / BIP49 `P2SH-P2WPKH`) to `rustywallet-address` and fixed `rustywallet-recovery` (`RecoveryScanner` and `ParallelRecoveryScanner`) so BIP49 paths derive proper `3...`/`2...` P2SH-P2WPKH addresses verified against official BIP49 vectors.
  - Implemented BOLT12 TLV 12 (`offer_features`) and TLV 16 (`offer_paths` / BOLT4 blinded paths with `BlindedHop`) parsing and encoding in `rustywallet-lightning`, rejecting malformed or truncated blinded paths instead of silently skipping them.

### Fixed & Hardened

- **Transactions, Taproot, PSBT, Multisig & CoinJoin (`rustywallet-tx` `0.5.1`, `rustywallet-taproot` `0.2.1`, `rustywallet-psbt` `0.3.1`, `rustywallet-multisig` `0.4.1`, `rustywallet-coinjoin` `0.4.0`, `rustywallet-regtest-suite`):**
  - `rustywallet-tx` `0.5.1`: Made `estimate_vsize`/`calculate_fee`/`estimate_fee` overflow-safe with `checked_*` variants, added exact `InputType`/`OutputType` weight/fee estimation pinned against `bitcoin 0.32` across `TxBuilder`/`BatchBuilder`/`CpfpBuilder`/`coin_selection`, and switched `select_coins_random` from time-seeded xorshift to `OsRng`.
  - `rustywallet-taproot` `0.2.1` & `rustywallet-psbt` `0.3.1`: Deprecated zero-outpoint `taproot_*_sighash` wrappers and removed `.expect()`/`.unwrap()` panic paths; upgraded `finalize_p2tr` to satisfy `OP_CHECKSIGADD` k-of-n leaves (pushing empty items for absent/surplus signers in reverse stack order), `CHECKSIG`/`CHECKSIGVERIFY` chains, Miniscript `or_d`/`or_b`/`and_b`, timelocks, and BIP174 `PSBT_IN_SHA256`/`HASH256`/`RIPEMD160`/`HASH160` hashlocks with automatic smallest-witness leaf selection; added an 11th regtest consensus test (2-of-3 `OP_CHECKSIGADD` Social Recovery with absent signer).
  - `rustywallet-multisig` `0.4.1`: Replaced panicking `number_to_opcode` with non-panicking `Option<u8>` + `try_build_multisig_script` + validated `MultisigCount` and removed all remaining non-test `.unwrap()`/`.expect()`/unchecked-indexing paths.
  - `rustywallet-coinjoin` `0.4.0` (breaking): Enforced real BIP143 P2WPKH ECDSA and BIP341 P2TR key-path Schnorr witness verification & attachment in `CoinJoinSession::submit_signature` before reaching `SessionState::Complete`, added 32-byte `OsRng`-salted `ParticipantCommitment` with constant-time `subtle::ConstantTimeEq` verification, removed all non-test `.unwrap()`s, and documented explicitly that no network transport is included.
- **Batch File Safety & Vanity Zeroization (`rustywallet-batch` `0.4.1`, `rustywallet-vanity` `0.4.1`):**
  - Hardened `rustywallet-batch` (`MmapWriter`, `Checkpoint::save`, `ResumableBatchGenerator`) to enforce `0o600` permissions on Unix and reject symlinks, zeroize `Checkpoint` key fields on drop, and eliminated reachable `.unwrap()`/`.expect()` panics.
  - Updated `rustywallet-vanity` `WorkResult` with `Drop` + `ZeroizeOnDrop` for `private_key_wif` while preserving serde and redacted `Debug`, and clarified that `distributed` provides transport-agnostic work units and local multi-threaded coordination only (no network transport).
- **Wrapper Crate Dependency Syncs:** Bumped `rustywallet` (`0.4.0`), `rustywallet-cli` (`0.4.1`), `rustywallet-checker` (`0.3.1`), `rustywallet-descriptor` (`0.3.1`), `rustywallet-import` (`0.3.1`), and `rustywallet-wasm` (`0.1.1`) for updated workspace crate requirements.

### Removed & Documentation

- Removed 5 off-brand puzzle-solver/Termux example binaries (`rustywallet-puzzle-demo`, `rustywallet-bsgs-demo`, `rustywallet-kangaroo-demo`, `rustywallet-bech32-demo`, `rustywallet-checker-demo`) from the workspace and replaced personal handle patterns in `rustywallet-vanity-demo` with neutral prefixes.
- Synced `README.md`, `ROADMAP.md`, `examples/README.md`, `docs/`, `crates/rustywallet/README.md`, and `crates/rustywallet-cli/README.md` to exact Wave 4 crate versions, accurate counts (29 crates, 22 CLI commands + 5-tab TUI, 9 runnable demos, 11 regtest tests), real SLIP-0039/Electrum/Mempool/MCP usage, and an explicit Known Limitations section.

## [0.4.0] - 2026-12-08

Wave 3 expansion to **29 crates** and a **22-command CLI + Interactive TUI** (`rustywallet-wasm` `0.1.0`, `rustywallet-cli` `0.4.0`, `rustywallet-mcp` `0.1.1`, client-side WebAssembly Bitcoin Playground on GitHub Pages, and `.github/workflows/pages.yml`).

### Added

- **WebAssembly Bindings & Client-Side Bitcoin Playground (`rustywallet-wasm` `0.1.0`, `playground/`, `.github/workflows/pages.yml`):**
  - New `#![forbid(unsafe_code)]`, zero-panic `rustywallet-wasm` crate exporting 9 browser-safe `#[wasm_bindgen]` functions (`generate_wallet`, `derive_xpub`, `inspect_address`, `inspect_descriptor`, `compile_vault_policy`, `inspect_psbt`, `inspect_tx`, `encode_bbqr_qr`, `decode_lightning`) with WASM-safe browser clock (`js_sys::Date::now()`), `getrandom 0.2/js`, and 16 integration/adversarial/doc tests.
  - Zero-CDN, zero-backend 5-tab static Web Playground (`playground/`) deployed via `.github/workflows/pages.yml` to `https://nirvagold.github.io/rustywallet/`: Ephemeral HD Wallet, Universal Inspector, Interactive Taproot MAST Vault Visualizer (dynamic SVG tree), Animated Coldcard BBQr QR Studio, and MCP Policy Config Generator.
- **Interactive 5-Tab Terminal Workbench (`rustywallet-cli` `0.4.0` — `rustywallet tui`):**
  - Added cross-platform (Linux, macOS, Windows) `rustywallet tui [--tab <wallet|inspect|vault|qr|network>] [--network <mainnet|testnet>]` powered by `ratatui 0.23` + `crossterm 0.27` (MSRV 1.85 safe, zero `lru` / zero `cargo audit` advisories) behind optional default-on `tui` feature so `--no-default-features` stays 100% air-gapped with zero `tokio` or TUI dependencies.
  - 5 tabs: `[1] Wallet & HD` (masked `Zeroizing` secrets), `[2] Universal Inspector`, `[3] Taproot Vaults` (live CSV timelock editing + `g` QR handoff), `[4] Air-Gap BBQr QR` (live animated Unicode half-block QR player with play/pause/step/FPS/invert), and `[5] Network & Fees` (opt-in non-blocking Mempool.space fee chart); RAII terminal + panic restoration, 4-shell completions updated, and headless `TestBackend` tests.
- **Official MCP Registry Readiness (`rustywallet-mcp` `0.1.1`):**
  - Updated `crates/rustywallet-mcp/server.json` to schema `2025-12-11` (`"$schema"` + camelCase `"registryType": "cargo"`) and added visible `mcp-name: io.github.nirvagold/rustywallet-mcp` ownership verification token to `crates/rustywallet-mcp/README.md` for native crates.io verification.

### Fixed

- **`rustywallet-multisig`:** Eliminated a ~2% random byte collision flake in `tests/coordinator_and_vectors.rs` (`ShamirShare` redacted `Debug` assertion now checks an 8-byte hex prefix rather than a single byte).

## [0.3.0] - 2026-12-08

Wave 2 ecosystem expansion to **28 crates** and a **21-command CLI** (`rustywallet` `0.3.0`, `rustywallet-cli` `0.3.0`, `rustywallet-address` `0.4.1`, new `rustywallet-mcp` `0.1.0`, new `rustywallet-airgap` `0.1.0`, and new `examples/rustywallet-regtest-suite` + `.github/workflows/regtest.yml`).

### Added

- **Non-Custodial Bitcoin AI Agent MCP Server (`rustywallet-mcp` `0.1.0`):**
  - Hardened stdio JSON-RPC 2.0 MCP server (`#![forbid(unsafe_code)]`, newline & `Content-Length` dual framing, 4 MiB bounded frame cap, zero panics on malformed UTF-8/JSON).
  - Non-custodial `SpendingPolicy` & `PolicyEngine` with `allow_mainnet = false` default, per-tx caps, rolling 24h spend ledger, destination allowlist checking all outputs (including change), human-approval thresholds, checked overflow-safe fee ceilings, and fail-closed PSBT evaluation.
  - 18 MCP tools (15 offline core + 3 optional `network` tools for Electrum/Mempool), 2 resources (`rustywallet://policy`, `rustywallet://capabilities`), 3 prompts (`audit_psbt`, `plan_fee_bump`, `verify_receive_descriptor`), standalone `rustywallet-mcp` binary, and offline `--no-default-features` support.
- **Air-Gapped Custody, BBQr QR, BIP-329 & Taproot Vaults (`rustywallet-airgap` `0.1.0`):**
  - Official Coinkite/Coldcard **BBQr** animated QR protocol (`B$<enc><type><total><index>`, RFC 4648 unpadded Base32 & uppercase Hex, `split_bbqr`, `split_psbt`, out-of-order `BbqrJoiner`).
  - Pure-Rust, zero-external-dep **ISO/IEC 18004 QR Code encoder** (Versions `1..=15`, Alphanumeric & Byte modes, ECC L/M, GF(256) Reed-Solomon, 8-mask N1–N4 scoring) with crisp Unicode half-block terminal art and vector SVG output.
  - Official **BIP-329 Wallet Labels** JSONL parser, strict validator, deduplicating `LabelStore`, and exporter across all 6 record types.
  - **Authenticated Encrypted Local Vault** (`scrypt` with 256 MiB combined DoS memory cap + HKDF-SHA256 + RFC 8439 ChaCha20 + Encrypt-then-MAC `HMAC-SHA256` verified via `subtle::ConstantTimeEq`, `ZeroizeOnDrop`, redacted `Debug`, atomic `0600` persistence).
  - **Taproot Vault Policy Compiler** (`Inheritance`, `SocialRecovery` with BIP-342 `OP_CHECKSIGADD`, and 2-leaf `Htlc` with BIP-341 NUMS key) generating real MAST `TapTree`s, `ControlBlock`s, and P2TR Bech32m addresses cross-validated byte-for-byte against `bitcoin 0.32`.
- **Bitcoin Core `-regtest` Consensus CI & Adversarial Parser Fuzzing (`examples/rustywallet-regtest-suite` & `.github/workflows/regtest.yml`):**
  - 10 real `bitcoind -regtest` consensus integration tests exercising P2PKH, BIP84 P2WPKH, 2-of-3 P2SH Multisig (`CoordinatorSession`), BIP86 P2TR key-path, 2-leaf MAST Taproot script-path, 2-of-2 BIP327 MuSig2, 2-of-3 FROST Pedersen DKG, PSBT v0/v2 roundtrips, BIP125 RBF replacement, and CPFP package mining (`bitcoin 28.0` SHA256-pinned in CI).
  - Adversarial parser stress suite (`tests/parser_adversarial_stress.rs`) running >15,000 curated & `proptest` malformed inputs across 8 parser crates in <0.3s with zero panics or OOMs.
- **Umbrella SDK (`rustywallet` `0.3.0`) & 21-Command CLI (`rustywallet-cli` `0.3.0`):**
  - Wired `airgap` (in `full` & `full-network`, zero `tokio`) and `mcp` (in `full-network`) into `rustywallet` with collision-free `prelude` re-exports and `WalletNetwork` <-> `BitcoinNetworkKind` conversions.
  - Expanded `rustywallet-cli` from 16 to **21 commands** adding `qr encode|decode`, `labels validate|import|export`, `vault init|unlock|show|add-label`, `policy inheritance|social-recovery|htlc`, and feature-gated `mcp` (preserving strictly offline zero-`tokio` `--no-default-features` builds), updated 4-shell completions, and added full e2e CLI integration tests.
- **Documentation:** Added [`docs/guides/mcp-server.md`](./docs/guides/mcp-server.md) and [`docs/guides/airgap-vaults.md`](./docs/guides/airgap-vaults.md); upgraded `README.md`, `docs/`, `ROADMAP.md`, and `examples/README.md`.

### Fixed

- **`rustywallet-address` (`0.4.1`):** Fixed UTF-8 multi-byte slicing panic in `HexEncoder::decode` uncovered by the new adversarial parser fuzzer (`crates/rustywallet-address/src/encoding/hex.rs`), replacing `&str[..]` slicing with ASCII-checked byte-pair nibble decoding and adding deterministic regression tests.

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
