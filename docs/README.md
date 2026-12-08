# `rustywallet` Documentation

Welcome to the `rustywallet` documentation — a modular ecosystem of **29 Rust crates**, a **22-command developer CLI & interactive TUI**, a **100% client-side [WebAssembly Bitcoin Playground](https://nirvagold.github.io/rustywallet/)**, and a **non-custodial AI agent MCP server**.

## Table of Contents

### Getting Started
- [Installation](./getting-started/installation.md) — Umbrella feature bundles, individual crate versions, and MSRV (`1.85+`)
- [Quick Start](./getting-started/quick-start.md) — Unified `Wallet` facade, addresses, Electrum, transactions, and import/export
- [Choosing the Right Crate](./getting-started/choosing-crates.md) — Use-case matrix and Mermaid dependency graph across the workspace crates

### Guides
- [Key Management](./guides/key-management.md) — `PrivateKey`, `PublicKey`, WIF, zeroization, constant-time ops
- [Address Generation](./guides/address-generation.md) — P2PKH, P2SH (BIP49 `P2SH-P2WPKH`), P2WPKH, BIP341-tweaked P2TR, Silent Payments, Ethereum
- [HD Wallets](./guides/hd-wallets.md) — BIP32, BIP44/49/84/86, BIP85, spec-compliant SLIP-0039, watch-only `xpub`
- [Transaction Building](./guides/transactions.md) — `TxBuilder`, Branch-and-Bound, RBF, CPFP, batching, BIP143 & BIP341 signing
- [Taproot, MuSig2 & FROST](./guides/taproot-musig-frost.md) — BIP340/341/342, BIP327 MuSig2, T-of-N FROST DKG & signing, Coordinator Protocol
- [Multi-Signature Wallets](./guides/multisig.md) — M-of-N P2SH/P2WSH, `CoordinatorSession`, and CSPRNG Shamir Secret Sharing
- [Balance Checking](./guides/balance-checking.md) — Electrum TLS + certificate pinning, Mempool.space (incl. Testnet4), multi-provider checker
- [Import & Export](./guides/import-export.md) — WIF, hex, mini-key, BIP38, descriptors, Sparrow/Electrum/Core wallets, PSBT, BIP21
- [Privacy](./guides/privacy.md) — BIP352 Silent Payments, local CoinJoin & BIP78 PayJoin PSBT logic, and Bloom filters
- [AI Agent MCP Server](./guides/mcp-server.md) — Non-custodial, policy-guarded Bitcoin MCP server (18 tools, persistent 24h ledger, Claude Code / Cursor / Antigravity configs)
- [Air-Gapped Custody & Taproot Vaults](./guides/airgap-vaults.md) — Coldcard BBQr animated QRs, pure-Rust QR encoder, BIP-329 labels, encrypted vaults, Taproot policy compiler
- [CLI Guide](./guides/cli.md) — Complete reference for the `rustywallet` 22-command Swiss-Army CLI &amp; 5-tab `rustywallet tui`

### Advanced Topics
- [High-Performance Batch Generation](./advanced/batch-generation.md) — CSPRNG `FastKeyGenerator`, EC `P += G` + Montgomery batch-inversion `BatchKeypairGenerator`, `BatchAddressGenerator`, mmap
- [Vanity Addresses](./advanced/vanity-addresses.md) — Multi-threaded `P += G` P2PKH/P2WPKH/P2TR/ETH search, regex, difficulty estimation
- [Output Descriptors](./advanced/descriptors.md) — BIP380–386 parsing, exact checksums, ranged wildcards, Taproot script trees
- [Shamir Secret Sharing](./advanced/shamir.md) — GF(256) secret splitting (`rustywallet-multisig`) and spec-compliant SLIP-0039 (`rustywallet-hd`)
- [Security Best Practices](./advanced/security.md) — Memory zeroization, TLS pinning, fee/change verification, and threat model

### Developing, Testing & Releasing
- [Contributing & Developer Guide](../CONTRIBUTING.md) — Local setup, MSRV `1.85` checks, 29-crate architecture, coding standards, live `bitcoind -regtest` testing, benchmarks, and automated `crates.io` / GitHub release workflow
- [Security Policy](../SECURITY.md) — Vulnerability reporting, threat model, and 29-crate security scope

### External & Reference Links
- [Live Web Playground (Client-Side WASM)](https://nirvagold.github.io/rustywallet/)
- [API Reference (docs.rs)](https://docs.rs/rustywallet)
- [Runnable Examples & Live Proofs](../examples/README.md)
- [Roadmap](../ROADMAP.md) · [Changelog](../CHANGELOG.md)

---

## Quick Example (`Wallet` Facade)

```rust
use rustywallet::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate a 12-word mainnet wallet (zeroized on drop)
    let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet)?;

    // Derive BIP84 Native SegWit and BIP86 Taproot addresses
    let segwit = wallet.address(AddressKind::SegWit, 0)?;
    let taproot = wallet.address(AddressKind::Taproot, 0)?;
    println!("SegWit : {} ({})", segwit.address, segwit.path);
    println!("Taproot: {} ({})", taproot.address, taproot.path);

    // Watch-only derivation from exported account xpub
    let xpub = wallet.account_xpub(AddressKind::SegWit)?;
    let watch = Wallet::from_xpub(&xpub)?;
    assert_eq!(watch.address(AddressKind::SegWit, 0)?.address, segwit.address);

    Ok(())
}
```
