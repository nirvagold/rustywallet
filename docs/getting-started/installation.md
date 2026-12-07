# Installation

## Requirements

- **Rust 1.85 or later** (MSRV pinned workspace-wide via `rust-version = "1.85"`)
- Cargo (included with [rustup](https://rustup.rs/))

## Option 1: Umbrella Crate (`rustywallet`)

The umbrella crate re-exports all 24 library sub-crates behind modular feature flags plus the unified [`Wallet`](../getting-started/quick-start.md) facade. The default `core` bundle is 100% offline with zero async runtime overhead:

```toml
[dependencies]
# Default `core` bundle: keys, address, mnemonic, hd, signer + Wallet facade
rustywallet = "0.1"
```

### Selecting Feature Bundles

```toml
[dependencies]
# Offline wallet + transactions + PSBT + Descriptors + Taproot
rustywallet = { version = "0.1", features = ["tx-suite"] }

# Add MuSig2, FROST, Multisig, Silent Payments, Lightning, CoinJoin
rustywallet = { version = "0.1", features = ["tx-suite", "advanced"] }

# All 20 offline/sync library crates (zero tokio)
rustywallet = { version = "0.1", features = ["full"] }

# All 24 library crates including async Electrum, Mempool, Checker & Recovery
rustywallet = { version = "0.1", features = ["full-network"] }

# Minimal single-crate selection via umbrella
rustywallet = { version = "0.1", default-features = false, features = ["keys", "address"] }
```

| Meta-Bundle | Included Sub-Crates | Pulls `tokio`? |
| --- | --- | --- |
| `core` *(default)* | `keys`, `address`, `mnemonic`, `hd`, `signer` | No |
| `tx-suite` | `tx`, `psbt`, `descriptor`, `taproot` | No |
| `advanced` | `musig`, `frost`, `multisig`, `silent`, `lightning`, `coinjoin` | No |
| `io` | `import`, `export` | No |
| `perf` | `batch`, `vanity`, `bloom` | No |
| `network` | `electrum`, `mempool`, `checker`, `recovery` | Yes |
| `full` | `core` + `tx-suite` + `advanced` + `io` + `perf` | No |
| `full-network` | `full` + `network` | Yes |

## Option 2: Individual Crates

For minimal dependency trees, depend directly on the exact crate(s) you need:

```toml
[dependencies]
# Core
rustywallet-keys = "0.1"
rustywallet-address = "0.3"
rustywallet-mnemonic = "0.2"
rustywallet-hd = "0.3"
rustywallet-signer = "0.2"
rustywallet-descriptor = "0.2"

# Transactions, PSBT & Multisig
rustywallet-tx = "0.4"
rustywallet-psbt = "0.2"
rustywallet-multisig = "0.3"
rustywallet-coinjoin = "0.2"

# Advanced Cryptography & Lightning
rustywallet-taproot = "0.1"
rustywallet-musig = "0.1"
rustywallet-frost = "0.1"
rustywallet-silent = "0.1"
rustywallet-lightning = "0.2"

# Network & Recovery (async — pair with tokio)
rustywallet-electrum = "0.3"
rustywallet-mempool = "0.2"
rustywallet-checker = "0.2"
rustywallet-recovery = "0.2"

# Performance & IO
rustywallet-batch = "0.3"
rustywallet-vanity = "0.3"
rustywallet-bloom = "0.2"
rustywallet-import = "0.2"
rustywallet-export = "0.2"
```

### Async Runtime for Network Crates

Network crates (`electrum`, `mempool`, `checker`, `recovery`) require `tokio`:

```toml
[dependencies]
rustywallet-electrum = "0.3"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

## Option 3: Developer CLI (`rustywallet-cli`)

```bash
# Full CLI (offline tools + live Electrum & Mempool.space queries)
cargo install rustywallet-cli

# Air-gapped / offline-only build (zero tokio/networking dependencies)
cargo install rustywallet-cli --no-default-features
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
