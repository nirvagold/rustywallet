# Installation

## Requirements

- **Rust 1.85 or later** (MSRV pinned workspace-wide via `rust-version = "1.85"`)
- Cargo (included with [rustup](https://rustup.rs/))

## Option 1: Umbrella Crate (`rustywallet`)

The umbrella crate re-exports all 26 library sub-crates behind modular feature flags plus the unified [`Wallet`](../getting-started/quick-start.md) facade. The default `core` bundle is 100% offline with zero async runtime overhead:

```toml
[dependencies]
# Default `core` bundle: keys, address, mnemonic, hd, signer + Wallet facade
rustywallet = "0.4"
```

### Selecting Feature Bundles

```toml
[dependencies]
# Offline wallet + transactions + PSBT + Descriptors + Taproot
rustywallet = { version = "0.4", features = ["tx-suite"] }

# Add Coldcard BBQr QR, BIP-329 labels, encrypted vaults & Taproot vault policies (sync / offline)
rustywallet = { version = "0.4", features = ["tx-suite", "airgap"] }

# Add MuSig2, FROST, Multisig, Silent Payments, Lightning, CoinJoin
rustywallet = { version = "0.4", features = ["tx-suite", "advanced"] }

# All 21 offline/sync library crates (zero tokio)
rustywallet = { version = "0.4", features = ["full"] }

# All 26 library crates including async Electrum, Mempool, Checker, Recovery & AI Agent MCP
rustywallet = { version = "0.4", features = ["full-network"] }

# Minimal single-crate selection via umbrella
rustywallet = { version = "0.4", default-features = false, features = ["keys", "address"] }
```

| Meta-Bundle | Included Sub-Crates | Pulls `tokio`? |
| --- | --- | --- |
| `core` *(default)* | `keys`, `address`, `mnemonic`, `hd`, `signer` | No |
| `tx-suite` | `tx`, `psbt`, `descriptor`, `taproot` | No |
| `advanced` | `musig`, `frost`, `multisig`, `silent`, `lightning`, `coinjoin` | No |
| `io` | `import`, `export` | No |
| `perf` | `batch`, `vanity`, `bloom` | No |
| `airgap` | `rustywallet-airgap` (BBQr QR, pure-Rust QR, BIP-329, vaults, Taproot policies) | No |
| `network` | `electrum`, `mempool`, `checker`, `recovery` | Yes |
| `mcp` | `rustywallet-mcp` (non-custodial AI agent MCP server + spending policy engine) | Yes |
| `full` | `core` + `tx-suite` + `advanced` + `io` + `perf` + `airgap` (21 crates) | No |
| `full-network` | `full` + `network` + `mcp` (26 crates) | Yes |

## Option 2: Individual Crates

For minimal dependency trees, depend directly on the exact crate(s) you need:

```toml
[dependencies]
# Core
rustywallet-keys = "0.2"
rustywallet-address = "0.4"
rustywallet-mnemonic = "0.3"
rustywallet-hd = "0.5"
rustywallet-signer = "0.3"
rustywallet-descriptor = "0.3"

# Transactions, PSBT & Multisig
rustywallet-tx = "0.5"
rustywallet-psbt = "0.3"
rustywallet-multisig = "0.4"
rustywallet-coinjoin = "0.4"

# Advanced Cryptography & Lightning
rustywallet-taproot = "0.2"
rustywallet-musig = "0.2"
rustywallet-frost = "0.2"
rustywallet-silent = "0.2"
rustywallet-lightning = "0.3"

# Air-Gapped Custody, BBQr QR, BIP-329 & Taproot Vault Policies (sync / offline)
rustywallet-airgap = "0.1"

# Network, Recovery & AI Agent MCP Server (async — pair with tokio)
rustywallet-electrum = "0.5"
rustywallet-mempool = "0.4"
rustywallet-checker = "0.3"
rustywallet-recovery = "0.3"
rustywallet-mcp = "0.1"

# Performance & IO
rustywallet-batch = "0.4"
rustywallet-vanity = "0.4"
rustywallet-bloom = "0.3"
rustywallet-import = "0.3"
rustywallet-export = "0.3"
```

### Async Runtime for Network & MCP Crates

Network and MCP crates (`electrum`, `mempool`, `checker`, `recovery`, `mcp`) require `tokio`:

```toml
[dependencies]
rustywallet-electrum = "0.5"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

## Option 3: Developer CLI (`rustywallet-cli`) & Standalone MCP Server (`rustywallet-mcp`)

```bash
# Full 22-command CLI + 5-tab interactive TUI (offline tools + BBQr/vaults/policies + Electrum, Mempool & `rustywallet mcp`)
cargo install rustywallet-cli

# Air-gapped / offline-only build (18 offline commands, zero tokio/networking dependencies)
cargo install rustywallet-cli --no-default-features

# Standalone non-custodial Bitcoin MCP server binary
cargo install rustywallet-mcp
```

## Verify Your Setup

```rust
use rustywallet::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet)?;
    let addr = wallet.address(AddressKind::Taproot, 0)?;
    println!("Taproot address: {}", addr.address);
    Ok(())
}
```

## Next Steps

- [Quick Start Guide](./quick-start.md)
- [Choosing the Right Crate](./choosing-crates.md)
- [CLI Guide](../guides/cli.md)
