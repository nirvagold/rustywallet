# rustywallet

[![Crates.io](https://img.shields.io/crates/v/rustywallet.svg)](https://crates.io/crates/rustywallet)
[![Docs.rs](https://docs.rs/rustywallet/badge.svg)](https://docs.rs/rustywallet)
[![CI](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml/badge.svg)](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Modular Bitcoin & cryptocurrency wallet SDK for Rust. This umbrella crate unifies all **26 library crates** of the `rustywallet` ecosystem behind clean Cargo feature flags, a unified `WalletNetwork` type, and an ergonomic high-level `Wallet` facade.

## Quick Start

Add `rustywallet` to your `Cargo.toml` (default `core` features are fast, offline, and require no async runtime):

```toml
[dependencies]
rustywallet = "0.4"
```

### High-Level `Wallet` Facade

```rust
use rustywallet::prelude::*;

// Generate a fresh 12-word Bitcoin mainnet wallet
let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet).unwrap();

// Derive BIP84 Native SegWit and BIP86 Taproot addresses
let segwit = wallet.address(AddressKind::SegWit, 0).unwrap();
let taproot = wallet.address(AddressKind::Taproot, 0).unwrap();
println!("SegWit (m/84'/0'/0'/0/0):  {}", segwit.address);
println!("Taproot (m/86'/0'/0'/0/0): {}", taproot.address);

// Export watch-only xpub & descriptor
let xpub = wallet.account_xpub(AddressKind::SegWit).unwrap();
let watch_only = Wallet::from_xpub(&xpub).unwrap();
assert!(watch_only.is_watch_only());
assert_eq!(
    watch_only.address(AddressKind::SegWit, 0).unwrap().address,
    segwit.address
);

// Sign a BIP-137 message or BIP340 Schnorr digest
let sig = wallet.sign_message(AddressKind::Legacy, 0, "Hello Bitcoin!").unwrap();
let digest = [0x42u8; 32];
let schnorr = wallet.sign_schnorr(0, &digest).unwrap();
assert!(watch_only.verify_schnorr(0, &digest, &schnorr).is_ok());
```

## Modular Feature Flags

Pick a meta-bundle or cherry-pick individual crates with `default-features = false`:

```toml
# Offline full Bitcoin stack (21 crates incl. airgap BBQr/vaults/policies, zero tokio)
rustywallet = { version = "0.4", features = ["full"] }

# Everything including async Electrum, Mempool, Checker, Recovery & AI Agent MCP (26 crates)
rustywallet = { version = "0.4", features = ["full-network"] }

# Minimal: keys + addresses only
rustywallet = { version = "0.4", default-features = false, features = ["keys", "address"] }
```

### Meta-Bundles

| Feature | Included Crates | Async (`tokio`) |
|---------|-----------------|-----------------|
| `core` *(default)* | `keys`, `address`, `mnemonic`, `hd`, `signer` | No |
| `tx-suite` | `tx`, `psbt`, `descriptor`, `taproot` | No |
| `advanced` | `musig`, `frost`, `multisig`, `silent`, `lightning`, `coinjoin` | No |
| `io` | `import`, `export` | No |
| `perf` | `batch`, `vanity`, `bloom` | No |
| `airgap` | `rustywallet-airgap` (BBQr QR, pure-Rust QR, BIP-329, encrypted vaults, Taproot policies) | No |
| `network` | `electrum`, `mempool`, `checker`, `recovery` | Yes |
| `mcp` | `rustywallet-mcp` (non-custodial AI agent MCP server + spending policy engine) | Yes |
| `full` | `core` + `tx-suite` + `advanced` + `io` + `perf` + `airgap` (21 crates) | No |
| `full-network` | `full` + `network` + `mcp` (all 26 library crates) | Yes |

### Individual Crate Features (All 26 Library Crates)

| Feature | Module | Underlying Crate | Description |
|---------|--------|------------------|-------------|
| `keys` | `rustywallet::keys` | `rustywallet-keys` | secp256k1 private/public key management |
| `address` | `rustywallet::address` | `rustywallet-address` | Bitcoin (P2PKH/P2SH/P2WPKH/P2TR/SP) & Ethereum addresses |
| `mnemonic` | `rustywallet::mnemonic` | `rustywallet-mnemonic` | BIP39 mnemonic phrases & seeds |
| `hd` | `rustywallet::hd` | `rustywallet-hd` | BIP32/44/49/84/86/85 HD derivation & spec-compliant SLIP-0039 |
| `signer` | `rustywallet::signer` | `rustywallet-signer` | ECDSA, BIP-137, EIP-191 & BIP340 Schnorr signing |
| `tx` | `rustywallet::tx` | `rustywallet-tx` | Transaction builder, coin selection, RBF/CPFP & signing |
| `psbt` | `rustywallet::psbt` | `rustywallet-psbt` | BIP174 / BIP370 PSBT creation, signing, combining & extraction |
| `taproot` | `rustywallet::taproot` | `rustywallet-taproot` | BIP340/341/342 Schnorr, TapTree & control blocks |
| `descriptor` | `rustywallet::descriptor` | `rustywallet-descriptor` | BIP380-386 output descriptors with checksums |
| `musig` | `rustywallet::musig` | `rustywallet-musig` | BIP327 MuSig2 n-of-n Schnorr multisig & adaptors |
| `frost` | `rustywallet::frost` | `rustywallet-frost` | FROST t-of-n threshold Schnorr signatures & DKG |
| `multisig` | `rustywallet::multisig` | `rustywallet-multisig` | M-of-N P2SH/P2WSH/Taproot multisig & Shamir secret sharing |
| `silent` | `rustywallet::silent` | `rustywallet-silent` | BIP352 Silent Payments address, sender & scanner |
| `lightning` | `rustywallet::lightning` | `rustywallet-lightning` | BOLT11 invoices, BOLT12 offers & node identity |
| `coinjoin` | `rustywallet::coinjoin` | `rustywallet-coinjoin` | Local verified CoinJoin sessions & BIP78 PayJoin PSBT logic (no network transport) |
| `import` | `rustywallet::import` | `rustywallet-import` | Auto-detect WIF, hex, mini-key, BIP38, descriptors & wallet files |
| `export` | `rustywallet::export` | `rustywallet-export` | Export WIF, hex, JSON, CSV, paper wallets, BIP21, descriptors & PSBTs |
| `batch` | `rustywallet::batch` | `rustywallet-batch` | High-throughput parallel key & address batch generation |
| `vanity` | `rustywallet::vanity` | `rustywallet-vanity` | Multi-threaded vanity address search & difficulty estimator |
| `bloom` | `rustywallet::bloom` | `rustywallet-bloom` | Fast Bloom & Counting Bloom filters |
| `airgap` | `rustywallet::airgap` | `rustywallet-airgap` | Coldcard BBQr animated QRs, pure-Rust QR encoder, BIP-329 labels, encrypted vaults & Taproot policies |
| `electrum` | `rustywallet::electrum` | `rustywallet-electrum` | Async Electrum client with TLS pinning, pooling, demultiplexed push subscriptions & BIP352 scanner |
| `mempool` | `rustywallet::mempool` | `rustywallet-mempool` | Async Mempool.space REST & `rustls` WebSocket client |
| `checker` | `rustywallet::checker` | `rustywallet-checker` | Async BTC & ETH balance checker |
| `recovery` | `rustywallet::recovery` | `rustywallet-recovery` | Async HD (BIP44/49/84/86) & descriptor wallet recovery scanner |
| `mcp` | `rustywallet::mcp` | `rustywallet-mcp` | Non-custodial, policy-guarded Bitcoin MCP server with persistent 24h spend ledger |

## License

Licensed under the MIT License. See [LICENSE](../../LICENSE) for details.
