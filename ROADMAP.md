# `rustywallet` Roadmap

`rustywallet` is a modular Rust ecosystem of **28 crates** and a **21-command** developer CLI
covering Bitcoin wallet primitives, modern threshold/Taproot cryptography,
PSBT v2, Silent Payments, Coldcard BBQr air-gapped custody, non-custodial AI agent MCP tooling,
Lightning utilities, Bitcoin Core `-regtest` consensus verification, and high-throughput scanning.

---

## Shipped Milestones

### Phase 1: Core Wallet Crates — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet` | `0.1.3` | Umbrella crate exposing all 24 library sub-crates via feature bundles + unified `Wallet` facade |
| `rustywallet-keys` | `0.1.3` | `Zeroizing<[u8; 32]>` `PrivateKey`, constant-time `PartialEq`, redacted `Debug`, `SECP256K1` global context |
| `rustywallet-address` | `0.3.0` | P2PKH, P2WPKH, BIP341-tweaked P2TR (BIP86), BIP352 Silent Payment, Ethereum EIP-55 |
| `rustywallet-mnemonic` | `0.2.0` | BIP39 mnemonics in 5 languages with auto-detect and zeroized seed derivation |
| `rustywallet-hd` | `0.3.0` | BIP32 (16–64B seeds), BIP44/49/84/86, BIP85 deterministic entropy, hardened SLIP39 |
| `rustywallet-signer` | `0.2.0` | ECDSA (BIP-137, EIP-191, raw) and BIP340 Schnorr signing & verification |
| `rustywallet-cli` | `0.1.2` | 17-command developer CLI (`--json`, stdin/env secret input, shell completions, offline mode) |
| `rustywallet-checker` | `0.2.0` | Multi-provider Bitcoin & Ethereum balance checker (API + Electrum) |
| `rustywallet-bloom` | `0.2.1` | 128-bit hash + Lemire fast-range `BloomFilter`, 64B `BlockedBloomFilter`, collision-safe `CountingBloomFilter` |

### Phase 2: Transactions, Network & High-Throughput — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet-tx` | `0.4.0` | TxBuilder, Branch-and-Bound / greedy / random coin selection, RBF, CPFP, batching, BIP143 & BIP341 key/script-path signing, MuSig2/FROST/Silent Payment outputs |
| `rustywallet-multisig` | `0.3.0` | M-of-N P2SH/P2WSH/P2SH-P2WSH, real legacy P2SH sighash, CSPRNG Shamir, transport-agnostic `CoordinatorSession` (ECDSA, MuSig2, FROST) |
| `rustywallet-electrum` | `0.3.0` | Async TLS (`rustls` + `webpki-roots`), TLS 1.2/1.3 cert pinning, connection pooling, JSON-RPC batching, DNS discovery, Silent Payment scanning |
| `rustywallet-mempool` | `0.2.1` | Mempool.space REST & WebSocket client (Mainnet, Testnet, Testnet4, Signet), fee estimates, Lightning & mining stats |
| `rustywallet-batch` | `0.3.0` | CSPRNG batch keygen (15.39M keys/s) + EC `P += G` Montgomery batch-inversion keypair/address engine (2.97M pubkeys/s), mmap & checkpointing |
| `rustywallet-vanity` | `0.3.0` | Multi-threaded `P += G` vanity search for P2PKH/P2WPKH/P2TR/Ethereum, regex, distributed search, difficulty estimator |
| `rustywallet-import` | `0.2.0` | Auto-detect WIF, hex, mini-key, BIP38 (vector-verified), mnemonic, descriptors, Electrum/Sparrow/Bitcoin Core wallets |
| `rustywallet-export` | `0.2.0` | WIF, hex, JSON, CSV, BIP38, paper wallet, BIP21 URI, output descriptors, PSBT bundles |

### Phase 3: Taproot, PSBT, Descriptors & Recovery — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet-taproot` | `0.1.0` | BIP340 Schnorr, BIP341 `TapLeafHash` + key/script-path sighash, MAST `TapTreeBuilder` (depth <= 128), `ControlBlock` |
| `rustywallet-psbt` | `0.2.0` | BIP174 PSBT v0, BIP370 PSBT v2 signing & extraction, BIP371 Taproot key/script-path finalization, MuSig2/FROST partial sigs, panic/OOM-safe parser |
| `rustywallet-descriptor` | `0.2.0` | BIP380–386 parser & address derivation with exact Bitcoin Core checksums, `tr(KEY,{TREE})`, ranged wildcards |
| `rustywallet-recovery` | `0.2.0` | Parallel multi-path & descriptor blockchain recovery scanner with configurable gap limits |

### Phase 4: Threshold Crypto, Privacy & Lightning — Complete

| Crate | Version | Highlights |
| --- | --- | --- |
| `rustywallet-musig` | `0.1.1` | Spec-compliant BIP327 MuSig2 (duplicate keys, chained plain/Taproot tweaks, single-use non-`Clone` nonces, partial-sig verify, adaptor sigs) |
| `rustywallet-frost` | `0.1.0` | T-of-N FROST threshold Schnorr, Pedersen DKG w/ Schnorr PoK, exact `Z_n` Lagrange interpolation, malicious-signer blame, Taproot tweaking |
| `rustywallet-silent` | `0.1.0` | Spec-compliant BIP352 Silent Payments (`sp1qq...`, `BIP0352/Inputs`, `B_scan` grouping, scan-key-bound labels, label-0 change) |
| `rustywallet-lightning` | `0.2.1` | Real BOLT11 Bech32 decoder + pubkey recovery & signing, BOLT12 checksumless offers + BIP340 Schnorr signatures, node & preimage tools |
| `rustywallet-coinjoin` | `0.2.1` | CoinJoin builders/sessions with independent `OsRng` input/output shuffling, PSBT CoinJoin, BIP78 PayJoin w/ conservation verification |

### Phase 5: Protocol Verification, Benchmarks & Hardening — Complete

- [x] Official BIP/BOLT test vectors across core protocol crates (`BIP32`, `BIP38`, `BIP39`, `BIP84`, `BIP85`, `BIP86`, `BIP143`, `BIP173`, `BIP174`, `BIP327`, `BIP340`, `BIP341`, `BIP350`, `BIP352`, `BIP370`, `BIP371`, `BIP380`, `BIP386`, `BIP78`, `BOLT11`, `BOLT12`)
- [x] Byte-identical cross-validation against the reference `bitcoin 0.32` crate
- [x] Multi-party Multisig Coordinator protocol (`rustywallet-multisig::coordinator`)
- [x] Reproducible `cargo bench` suites (`keys`, `batch`, `vanity`, `bloom`)
- [x] Real Bitcoin Testnet4 end-to-end sweep proof & live mainnet testbed
- [x] MSRV `1.85` pinned and verified in CI, RustSec `cargo audit`, Dependabot, and cross-platform CLI release automation

### Phase 6: AI Agent MCP, Air-Gapped Custody & Bitcoin Core Regtest Consensus — Complete

| Crate / Suite | Version | Highlights |
| --- | --- | --- |
| `rustywallet-mcp` | `0.1.0` | Non-custodial, policy-guarded Bitcoin MCP stdio server (18 tools, rolling 24h `PolicyEngine`, `allow_mainnet = false` default, watch-only key rejection, 4 MiB hardened framing, `#![forbid(unsafe_code)]`) |
| `rustywallet-airgap` | `0.1.0` | Coldcard BBQr animated QR protocol, pure-Rust ISO/IEC 18004 QR encoder (Unicode/SVG), BIP-329 wallet labels JSONL, `scrypt`+ChaCha20+HMAC-SHA256 encrypted local vault, and BIP-341/342 Taproot vault policy compiler (`Inheritance`, `SocialRecovery`, `Htlc`) |
| `rustywallet` | `0.3.0` | Re-exports `airgap` (in `full` + `full-network`) and `mcp` (in `full-network`) with collision-free prelude and `WalletNetwork` conversions |
| `rustywallet-cli` | `0.3.0` | Expanded to 21 commands adding `qr`, `labels`, `vault`, `policy`, and `mcp` (preserving strictly offline zero-`tokio` `--no-default-features` builds) |
| `rustywallet-regtest-suite` | `0.1.0` | 10 real `bitcoind -regtest` consensus spend tests + `.github/workflows/regtest.yml` CI + >15,000 adversarial parser stress tests across 8 crates |

---

## Upcoming & `v1.0` Vision

### Near-Term (`v0.x` Polish & Interop)

- [x] **Air-Gapped Animated QR & Custody Suite:** Coldcard/Sparrow BBQr split/join, pure-Rust terminal/SVG QR renderer, BIP-329 wallet labels, and encrypted local vaults (`rustywallet-airgap`). *(USB/HID HWI device bridges remain planned.)*
- [x] **Deterministic Regtest Consensus CI Harness:** Automated `bitcoind -regtest` CI workflow (`.github/workflows/regtest.yml`) exercising P2PKH, P2WPKH, P2SH Multisig, Taproot key-path & MAST script-path, MuSig2, FROST, PSBT v0/v2, RBF, and CPFP end-to-end.
- [x] **Taproot Vault Policy Templates:** Audited Inheritance, Social Recovery (`OP_CHECKSIGADD`), and 2-leaf HTLC policy compiler (`rustywallet-airgap::policy`). *(General Miniscript `wsh()`/`tr()` policy compiler remains planned.)*
- [ ] **USB Hardware Wallet Transport Bridges (HWI):** Direct USB/HID PSBT bridges for Coldcard, Jade, BitBox02, and Ledger alongside existing BBQr QR support.
- [ ] **PayJoin v2 (BIP77):** Serverless asynchronous PayJoin over OHTTP relays in `rustywallet-coinjoin`.
- [ ] **General Miniscript Policy Compiler:** Compile arbitrary Miniscript spending policies into `wsh()` and Tapscript `tr()` descriptors in `rustywallet-descriptor`.

### `v1.0` & Platform Expansion

- [ ] **`no_std` + `alloc` Support:** Enable embedded / hardware-signer / firmware builds for core offline crates (`keys`, `address`, `taproot`, `musig`, `frost`, `psbt`).
- [ ] **WebAssembly (`wasm32-unknown-unknown`) Targets:** First-class browser/Node/Deno bindings for offline key, descriptor, PSBT, and Silent Payment operations.
- [ ] **Independent Cryptographic Security Audit:** Formal third-party review of `keys`, `taproot`, `musig`, `frost`, `silent`, `psbt`, and `multisig` prior to `1.0.0`.
- [ ] **Optional GPU Acceleration (`rustywallet-gpu`):** Revisit wgpu/OpenCL vanity & batch acceleration as an opt-in crate.
