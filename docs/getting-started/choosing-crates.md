# Choosing the Right Crate

`rustywallet` is split into **29 modular crates** so you only compile the layers your project needs. You can depend on individual crates directly or enable matching feature flags on the [`rustywallet`](../../crates/rustywallet) umbrella crate.

## Use-Case Matrix

| I want to... | Individual Crate(s) | Umbrella Feature |
| --- | --- | --- |
| Build a complete HD wallet with minimal code | `rustywallet` (`Wallet` facade) | `core` *(default)* |
| Manage private/public keys & WIF | `rustywallet-keys` | `keys` |
| Generate/validate BTC (P2PKH/P2SH/P2WPKH/P2TR/SP) & ETH addresses | `rustywallet-address` | `address` |
| Generate/parse BIP39 mnemonics (5 languages) | `rustywallet-mnemonic` | `mnemonic` |
| Derive BIP32/44/49/84/86, BIP85, or spec-compliant SLIP-0039 | `rustywallet-hd` | `hd` |
| Sign/verify messages (BIP-137, EIP-191, BIP340 Schnorr) | `rustywallet-signer` | `signer` |
| Parse/derive BIP380–386 output descriptors | `rustywallet-descriptor` | `descriptor` |
| Build/sign transactions (BnB, RBF, CPFP, batching) | `rustywallet-tx` | `tx` |
| Work with PSBT v0 (BIP174), v2 (BIP370), Taproot (BIP371) | `rustywallet-psbt` | `psbt` |
| Build Taproot MAST trees, control blocks, BIP341 sighashes | `rustywallet-taproot` | `taproot` |
| Run N-of-N BIP327 MuSig2 or adaptor signatures | `rustywallet-musig` | `musig` |
| Run T-of-N FROST DKG & threshold Schnorr signing | `rustywallet-frost` | `frost` |
| Build M-of-N multisig, Shamir splits, or run `CoordinatorSession` | `rustywallet-multisig` | `multisig` |
| Send/receive/scan BIP352 Silent Payments | `rustywallet-silent` (+ `rustywallet-electrum`) | `silent` |
| Build local CoinJoin or BIP78 PayJoin PSBTs (no network transport) | `rustywallet-coinjoin` | `coinjoin` |
| Parse/sign BOLT11 invoices & BOLT12 offers | `rustywallet-lightning` | `lightning` |
| Query Electrum servers with TLS pinning & connection pooling | `rustywallet-electrum` | `electrum` |
| Query Mempool.space REST/WS API (incl. Testnet4) | `rustywallet-mempool` | `mempool` |
| Check BTC/ETH balances across multiple providers | `rustywallet-checker` | `checker` |
| Recover HD/descriptor wallets in parallel | `rustywallet-recovery` | `recovery` |
| Import WIF, hex, BIP38, descriptors, Sparrow/Electrum/Core JSON | `rustywallet-import` | `import` |
| Export WIF, JSON, CSV, BIP38, paper wallet, BIP21, descriptors, PSBT | `rustywallet-export` | `export` |
| Generate millions of CSPRNG keys or EC keypairs/addresses | `rustywallet-batch` | `batch` |
| Search multi-threaded vanity addresses (P2PKH/P2WPKH/P2TR/ETH) | `rustywallet-vanity` | `vanity` |
| Fast set membership (64B cache-line Blocked or Counting Bloom) | `rustywallet-bloom` | `bloom` |
| Split/join Coldcard BBQr QRs, render Unicode/SVG QRs, manage BIP-329 labels, encrypted local vaults, or compile Taproot vault policies | `rustywallet-airgap` | `airgap` |
| Expose watch-only Bitcoin tools & policy-guarded unsigned PSBT construction to AI agents (Claude Code, Cursor, Antigravity) | `rustywallet-mcp` | `mcp` |
| Run everything from the terminal (22 commands + 5-tab `tui`, `--json`, stdin, completions) | `rustywallet-cli` | *(binary)* |
| Run client-side offline Bitcoin tools in the browser (`wasm32`) | `rustywallet-wasm` | *(wasm32)* |

## Crate Layering Graph

```mermaid
flowchart TD
    CLI[rustywallet-cli] --> UMB[rustywallet umbrella]
    UMB --> CORE[keys · address · mnemonic · hd · signer · descriptor]
    UMB --> TX[tx · psbt · multisig · coinjoin]
    UMB --> ADV[taproot · musig · frost · silent · lightning]
    UMB --> AIR[airgap: BBQr · QR · BIP-329 · Vault · Taproot Policies]
    UMB --> NET[electrum · mempool · checker · recovery · mcp]
    UMB --> UTIL[batch · vanity · bloom · import · export]

    AIR --> ADV & TX & CORE
    TX --> ADV & CORE
    ADV --> CORE
    NET --> CORE
    UTIL --> CORE
```

## Recommended Minimal Setups

### Offline HD Wallet + Descriptors

```toml
[dependencies]
rustywallet = { version = "0.4", features = ["descriptor"] }
```

### Transaction & PSBT Signer (with Taproot)

```toml
[dependencies]
rustywallet-keys = "0.2"
rustywallet-tx = "0.5"
rustywallet-psbt = "0.3"
rustywallet-taproot = "0.2"
```

### Air-Gapped Coldcard BBQr QR, BIP-329, Encrypted Vault & Taproot Vault Policies

```toml
[dependencies]
rustywallet-airgap = "0.1"
```

### Multi-Party Threshold Custody (MuSig2 / FROST / Coordinator)

```toml
[dependencies]
rustywallet-multisig = "0.4"
rustywallet-musig = "0.2"
rustywallet-frost = "0.2"
```

### Non-Custodial AI Agent MCP Server

```toml
[dependencies]
rustywallet-mcp = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

### Async Balance, UTXO & Broadcast Client

```toml
[dependencies]
rustywallet-electrum = "0.5"
rustywallet-mempool = "0.4"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```
