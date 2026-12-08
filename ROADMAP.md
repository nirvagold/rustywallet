# `rustywallet` Roadmap

`rustywallet` is a modular Rust ecosystem of **29 crates**, a **22-command** developer CLI + **5-tab interactive TUI**, and a **100% client-side WebAssembly Playground** covering Bitcoin wallet primitives, modern threshold/Taproot cryptography, PSBT v2, Silent Payments, Coldcard BBQr air-gapped custody, non-custodial AI agent MCP tooling, Lightning utilities, Bitcoin Core `-regtest` consensus verification, and high-throughput scanning.

---

## Shipped Milestones

### Phase 1: Core Wallet Crates — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet` | `0.4.0` | Umbrella crate exposing all 26 library sub-crates via feature bundles + unified `Wallet` facade |
| `rustywallet-keys` | `0.2.0` | `Zeroizing<[u8; 32]>` `PrivateKey`, constant-time `PartialEq`, redacted `Debug`, `SECP256K1` global context |
| `rustywallet-address` | `0.4.2` | P2PKH, P2SH (BIP49 `P2SH-P2WPKH`), P2WPKH, BIP341-tweaked P2TR (BIP86), BIP352 Silent Payment, Ethereum EIP-55 |
| `rustywallet-mnemonic` | `0.3.0` | BIP39 mnemonics in 5 languages with auto-detect and zeroized seed derivation |
| `rustywallet-hd` | `0.5.0` | BIP32 (16–64B seeds), BIP44/49/84/86, BIP85 deterministic entropy, spec-compliant SLIP-0039 (45/45 official Trezor vectors) |
| `rustywallet-signer` | `0.3.0` | ECDSA (BIP-137, EIP-191, raw) and BIP340 Schnorr signing & verification |
| `rustywallet-cli` | `0.4.1` | 22-command developer CLI + 5-tab interactive `tui` (`--json`, stdin/env secret input, persistent `mcp` ledger flags, shell completions, offline mode) |
| `rustywallet-checker` | `0.3.1` | Multi-provider Bitcoin & Ethereum balance checker (API + Electrum) |
| `rustywallet-bloom` | `0.3.0` | 128-bit hash + Lemire fast-range `BloomFilter`, 64B `BlockedBloomFilter`, collision-safe `CountingBloomFilter` |

### Phase 2: Transactions, Network & High-Throughput — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet-tx` | `0.5.1` | TxBuilder, `OsRng` / Branch-and-Bound / greedy coin selection, typed/checked weight & fee estimation, RBF, CPFP, batching, BIP143 & BIP341 key/script-path signing, MuSig2/FROST/Silent Payment outputs |
| `rustywallet-multisig` | `0.4.1` | M-of-N P2SH/P2WSH/P2SH-P2WSH (zero-panic scripts), real legacy P2SH sighash, CSPRNG Shamir, transport-agnostic `CoordinatorSession` (ECDSA, MuSig2, FROST) |
| `rustywallet-electrum` | `0.5.0` | Async TLS (`rustls` + `webpki-roots`), TLS 1.2/1.3 cert pinning, connection pooling, JSON-RPC batching, demultiplexed push subscriptions w/ reconnect, DNS discovery, BIP352 Silent Payment scanner (31/31 vectors, pluggable `BlockTxSource`) |
| `rustywallet-mempool` | `0.4.0` | Async Mempool.space REST & real `rustls` WebSocket client (`tokio-tungstenite` + `webpki-roots 1.0`, Mainnet/Testnet/Testnet4/Signet), fee estimates, Lightning & mining stats |
| `rustywallet-batch` | `0.4.1` | CSPRNG batch keygen (15.39M keys/s) + EC `P += G` Montgomery batch-inversion keypair/address engine (2.97M pubkeys/s), `0o600` & symlink-safe mmap/checkpointing |
| `rustywallet-vanity` | `0.4.1` | Multi-threaded `P += G` vanity search for P2PKH/P2WPKH/P2TR/Ethereum, regex, `ZeroizeOnDrop` results, local work-unit coordinator helpers (no network transport), difficulty estimator |
| `rustywallet-import` | `0.3.1` | Auto-detect WIF, hex, mini-key, BIP38 (vector-verified), mnemonic, descriptors, Electrum/Sparrow/Bitcoin Core wallets |
| `rustywallet-export` | `0.3.0` | WIF, hex, JSON, CSV, BIP38, paper wallet, BIP21 URI, output descriptors, PSBT bundles |

### Phase 3: Taproot, PSBT, Descriptors & Recovery — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet-taproot` | `0.2.1` | BIP340 Schnorr, BIP341 `TapLeafHash` + key/script-path sighash (explicit outpoints; zero-outpoint wrappers deprecated), MAST `TapTreeBuilder` (depth <= 128), `ControlBlock` |
| `rustywallet-psbt` | `0.3.1` | BIP174 PSBT v0, BIP370 PSBT v2 signing & extraction, BIP371 Taproot key/script-path finalization incl. `OP_CHECKSIGADD` k-of-n absent signers & BIP174 hashlocks, MuSig2/FROST partial sigs, panic/OOM-safe parser |
| `rustywallet-descriptor` | `0.3.1` | BIP380–386 parser & address derivation with exact Bitcoin Core checksums, `tr(KEY,{TREE})`, ranged wildcards |
| `rustywallet-recovery` | `0.3.1` | Parallel multi-path (BIP44, real BIP49 `P2SH-P2WPKH`, BIP84, BIP86) & descriptor blockchain recovery scanner with configurable gap limits |

### Phase 4: Threshold Crypto, Privacy & Lightning — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet-musig` | `0.2.0` | Spec-compliant BIP327 MuSig2 (duplicate keys, chained plain/Taproot tweaks, single-use non-`Clone` nonces, partial-sig verify, adaptor sigs) |
| `rustywallet-frost` | `0.2.0` | T-of-N FROST threshold Schnorr, Pedersen DKG w/ Schnorr PoK, exact `Z_n` Lagrange interpolation, malicious-signer blame, Taproot tweaking |
| `rustywallet-silent` | `0.2.0` | Spec-compliant BIP352 Silent Payments (`sp1qq...`, `BIP0352/Inputs`, `B_scan` grouping, scan-key-bound labels, label-0 change) |
| `rustywallet-lightning` | `0.3.1` | Real BOLT11 Bech32 decoder + pubkey recovery & signing, BOLT12 checksumless offers (incl. TLV 12 `offer_features` & TLV 16 `offer_paths` blinded paths) + BIP340 Schnorr signatures, node & preimage tools |
| `rustywallet-coinjoin` | `0.4.0` | Local CoinJoin sessions w/ BIP143 P2WPKH + BIP341 P2TR witness verification, 32B `OsRng`-salted CT commitments, independent `OsRng` shuffling, and BIP78 PayJoin PSBT logic w/ conservation checks (no network transport) |

### Phase 5: Protocol Verification, Benchmarks & Hardening — Complete

- [x] Official BIP/BOLT/SLIP test vectors across core protocol crates (`BIP32`, `BIP38`, `BIP39`, `BIP49`, `BIP84`, `BIP85`, `BIP86`, `BIP143`, `BIP173`, `BIP174`, `BIP327`, `BIP340`, `BIP341`, `BIP350`, `BIP352` [31/31], `BIP370`, `BIP371`, `BIP380`, `BIP386`, `BIP78`, `SLIP-0039` [45/45], `BOLT11`, `BOLT12`)
- [x] Byte-identical cross-validation against the reference `bitcoin 0.32` crate
- [x] Multi-party Multisig Coordinator protocol (`rustywallet-multisig::coordinator`)
- [x] Reproducible `cargo bench` suites (`keys`, `batch`, `vanity`, `bloom`)
- [x] Real Bitcoin Testnet4 end-to-end sweep proof & live mainnet testbed
- [x] MSRV `1.85` pinned and verified in CI, RustSec `cargo audit`, Dependabot, and cross-platform CLI release automation

### Phase 6: AI Agent MCP, Air-Gapped Custody & Bitcoin Core Regtest Consensus — Complete

| Crate / Suite | Version | Highlights |
| --- | --- | --- |
| `rustywallet-mcp` | `0.1.2` | Non-custodial, policy-guarded Bitcoin MCP stdio server (18 tools, persistent cross-process rolling 24h `PolicyEngine` ledger w/ atomic `0600` writes & fail-closed corruption handling, `allow_mainnet = false` default, watch-only key rejection, 4 MiB hardened framing, `#![forbid(unsafe_code)]`) |
| `rustywallet-airgap` | `0.1.0` | Coldcard BBQr animated QR protocol, pure-Rust ISO/IEC 18004 QR encoder (Unicode/SVG), BIP-329 wallet labels JSONL, `scrypt`+ChaCha20+HMAC-SHA256 encrypted local vault, and BIP-341/342 Taproot vault policy compiler (`Inheritance`, `SocialRecovery`, `Htlc`) |
| `rustywallet` | `0.4.0` | Re-exports `airgap` (in `full` + `full-network`) and `mcp` (in `full-network`) with collision-free prelude and `WalletNetwork` conversions |
| `rustywallet-regtest-suite` | `0.1.0` | 11 real `bitcoind -regtest` consensus spend tests (incl. 2-of-3 `OP_CHECKSIGADD` Social Recovery w/ absent signer) + `.github/workflows/regtest.yml` CI + >15,000 adversarial parser stress tests across 8 crates |

### Phase 7: WebAssembly Playground, Interactive TUI & Red-Team Audit Hardening — Complete

| Crate / Deliverable | Version | Highlights |
| --- | --- | --- |
| `rustywallet-wasm` | `0.1.1` | `#![forbid(unsafe_code)]` WebAssembly bindings (9 browser-safe `#[wasm_bindgen]` functions) for keys, descriptors, Taproot vault policies, PSBT, TX inspection, BBQr QR, and Lightning decoding |
| `playground/` | — | Zero-backend, zero-CDN 5-tab static Bitcoin Playground deployed to GitHub Pages (`pages.yml`) |
| `rustywallet-cli` | `0.4.1` | Expanded to 22 commands adding `rustywallet tui` (5-tab interactive terminal workbench with animated BBQr QR player) and full `mcp` persistent-ledger flag parity (`--state-file`, `--ephemeral-ledger`, `--reset-ledger`) while keeping `--no-default-features` strictly offline |

---

## Known Limitations

- **No formal third-party security audit yet:** Core cryptography is validated against official BIP/BOLT/SLIP vectors, `bitcoin 0.32`, and `bitcoind -regtest`, but has not undergone an independent external audit (see [`SECURITY.md`](./SECURITY.md)).
- **Stateless toolkit, not a persistent wallet database:** `rustywallet` does not ship an embedded UTXO/chain SQLite state machine (use `bdk_wallet` if you need persistent synced wallet storage).
- **Local-only privacy & coordination protocols (no built-in P2P/HTTP transport):** `rustywallet-coinjoin` provides local CoinJoin session/PSBT builders (P2WPKH & P2TR key-path verification; use `PsbtCoinJoinBuilder` + `rustywallet-psbt` for broader script types) and BIP78 PayJoin PSBT logic, and `rustywallet-multisig::coordinator` provides transport-agnostic JSON envelopes — callers supply their own network transport (HTTP, Tor, Nostr, QR, etc.).
- **Local-only vanity work-unit distribution:** `rustywallet-vanity::distributed` provides serializable `WorkUnit` / `WorkResult` types and local multi-threaded execution (prefix patterns only); networked cluster transport is left to the caller.
- **Standard Electrum 1.4 block-txid limit for Silent Payment scanning:** Standard Electrum has no RPC to enumerate all txids in a block, so `SilentPaymentScanner::scan_block`/`scan_blocks` require configuring a `BlockTxSource` (`StaticBlockTxSource` or `--features esplora` `EsploraBlockTxSource`) and return `Err(ElectrumError::Unsupported(_))` otherwise. Public Electrum servers also enforce connection/bandwidth limits on full-block prevout fetching.
- **Public Mempool.space WebSocket limits:** Public `mempool.space` servers enforce rate limits and per-connection tracking caps (typically 50 addresses), fractional WS fee rates are rounded up (`ceil`) to integer `u64` sat/vB, and `txConfirmed` frames populate block height/hash only when `blocks` is subscribed.
- **SLIP-0039 strict spec bounds:** `rustywallet-hd` strictly enforces SLIP-0039 rules (exact group/member threshold counts, no `1-of-N` groups for `N > 1`, even secret byte lengths in `16..=1248`, printable-ASCII passphrases, no auto-error-correction). Pre-0.5.0 shares are incompatible and must be recovered via `#[deprecated] rustywallet_hd::shamir_legacy`.
- **Tapscript PSBT finalizer & address enum scope:** `rustywallet-psbt::finalize_p2tr` handles `OP_CHECKSIGADD` k-of-n, `CHECKSIG`/`CHECKSIGVERIFY` chains, Miniscript `or_d`/`or_b`/`and_b`, timelocks, and BIP174 hashlocks, and returns `PsbtError::CannotSign` for arbitrary unsupported `OP_IF`/`OP_ELSE` trees rather than guessing. `rustywallet-address` 0.4.2 exposes `P2SHAddress` as a standalone type (`BitcoinAddressType`/`Address::parse` P2SH variant deferred to 0.5.0 to avoid a breaking enum change).
- **MCP persistent ledger caveats:** Under `#![forbid(unsafe_code)]`, immediate dead-PID stale-lock reclamation uses `/proc/<pid>` on Linux and falls back to a 30-second stale-lock timeout on macOS/Windows/proc-less containers; conservative budget reservations for rejected `RequiresHumanApproval` PSBTs expire after 24 hours or via `--reset-ledger`.
- **No USB/HID hardware wallet bridges yet:** Air-gapped hardware signer interop currently uses Coldcard/Sparrow BBQr animated QRs and PSBT files (`rustywallet-airgap`); direct USB/HID HWI bridges remain planned.

---

## Upcoming & `v1.0` Vision

### Near-Term (`v0.x` Polish & Interop)

- [x] **Air-Gapped Animated QR & Custody Suite:** Coldcard/Sparrow BBQr split/join, pure-Rust terminal/SVG QR renderer, BIP-329 wallet labels, and encrypted local vaults (`rustywallet-airgap`). *(USB/HID HWI device bridges remain planned.)*
- [x] **Deterministic Regtest Consensus CI Harness:** Automated `bitcoind -regtest` CI workflow (`.github/workflows/regtest.yml`) exercising P2PKH, P2WPKH, P2SH Multisig, Taproot key-path & MAST script-path, 2-of-3 `OP_CHECKSIGADD` Social Recovery, MuSig2, FROST, PSBT v0/v2, RBF, and CPFP end-to-end.
- [x] **Taproot Vault Policy Templates:** Audited Inheritance, Social Recovery (`OP_CHECKSIGADD`), and 2-leaf HTLC policy compiler (`rustywallet-airgap::policy`). *(General Miniscript `wsh()`/`tr()` policy compiler remains planned.)*
- [x] **WebAssembly (`wasm32-unknown-unknown`) Targets:** Shipped `rustywallet-wasm` (`v0.1.1`) + zero-backend [Bitcoin Playground](https://nirvagold.github.io/rustywallet/) deployed via `.github/workflows/pages.yml`.
- [ ] **USB Hardware Wallet Transport Bridges (HWI):** Direct USB/HID PSBT bridges for Coldcard, Jade, BitBox02, and Ledger alongside existing BBQr QR support.
- [ ] **PayJoin v2 (BIP77):** Serverless asynchronous PayJoin over OHTTP relays in `rustywallet-coinjoin`.
- [ ] **General Miniscript Policy Compiler:** Compile arbitrary Miniscript spending policies into `wsh()` and Tapscript `tr()` descriptors in `rustywallet-descriptor`.

### `v1.0` & Platform Expansion

- [ ] **`no_std` + `alloc` Support:** Enable embedded / hardware-signer / firmware builds for core offline crates (`keys`, `address`, `taproot`, `musig`, `frost`, `psbt`).
- [ ] **Independent Cryptographic Security Audit:** Formal third-party review of `keys`, `taproot`, `musig`, `frost`, `silent`, `psbt`, and `multisig` prior to `1.0.0`.
- [ ] **Optional GPU Acceleration (`rustywallet-gpu`):** Revisit wgpu/OpenCL vanity & batch acceleration as an opt-in crate.
