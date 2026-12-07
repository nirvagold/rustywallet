# rustywallet-address

[![Crates.io](https://img.shields.io/crates/v/rustywallet-address.svg)](https://crates.io/crates/rustywallet-address)
[![Documentation](https://docs.rs/rustywallet-address/badge.svg)](https://docs.rs/rustywallet-address)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml/badge.svg)](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml)

Type-safe cryptocurrency address generation and validation for Bitcoin and Ethereum.

## Features

- **Bitcoin Legacy (`P2PKH`)** — Base58Check addresses (`1...` mainnet, `m`/`n` testnet)
- **Bitcoin Native SegWit (`P2WPKH`)** — Bech32 addresses (`bc1q...` mainnet, `tb1q...` testnet), including uppercase BIP173 parsing
- **Bitcoin Taproot (`P2TR`)** — Bech32m addresses (`bc1p...` mainnet, `tb1p...` testnet) with spec-compliant **BIP341 / BIP86 `TapTweak`** (`P2TRAddress::from_public_key`) and `P2TRAddress::from_output_key` for pre-tweaked keys
- **Silent Payments (`BIP352`)** — Bech32m addresses (`sp1qq...` mainnet, `tsp1qq...` testnet) compatible with `rustywallet-silent`
- **Ethereum** — Keccak-256 `0x...` addresses with EIP-55 checksum encoding and validation
- **Unified `Address` enum** — Auto-detecting parser and validator across Bitcoin and Ethereum

> Looking for output descriptor (`wpkh(...)`, `tr(...)`, `sh(...)`) derivation? Use [`rustywallet-descriptor`](../rustywallet-descriptor) (`Descriptor::parse` + `derive_address` / `derive_addresses`).

## Installation

```toml
[dependencies]
rustywallet-address = "0.3"
rustywallet-keys = "0.1"
```

## Quick Start

```rust
use rustywallet_address::prelude::*;
use rustywallet_keys::prelude::PrivateKey;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let private_key = PrivateKey::random();
    let public_key = private_key.public_key();

    // Bitcoin Legacy (P2PKH)
    let p2pkh = P2PKHAddress::from_public_key(&public_key, Network::BitcoinMainnet)?;
    println!("P2PKH : {}", p2pkh); // 1...

    // Bitcoin Native SegWit (P2WPKH)
    let p2wpkh = P2WPKHAddress::from_public_key(&public_key, Network::BitcoinMainnet)?;
    println!("P2WPKH: {}", p2wpkh); // bc1q...

    // Bitcoin Taproot (P2TR — applies BIP341 key-path TapTweak)
    let p2tr = P2TRAddress::from_public_key(&public_key, Network::BitcoinMainnet)?;
    println!("P2TR  : {}", p2tr); // bc1p...

    // Ethereum (EIP-55 checksum)
    let eth = EthereumAddress::from_public_key(&public_key)?;
    println!("ETH   : {}", eth.to_checksum_string()); // 0x...

    Ok(())
}
```

## Pre-Tweaked Taproot Output Keys

If you already computed a BIP341 tweaked output key (for example from a script tree or MuSig2/FROST context), use `P2TRAddress::from_output_key`:

```rust
use rustywallet_address::{Network, P2TRAddress};

let output_key_xonly = [0x01u8; 32];
let addr = P2TRAddress::from_output_key(&output_key_xonly, Network::BitcoinMainnet)?;
assert!(addr.to_string().starts_with("bc1p"));
```

## Silent Payment Addresses (BIP352)

```rust
use rustywallet_address::{Network, SilentPaymentAddress};
use rustywallet_keys::prelude::PrivateKey;

let scan_key = PrivateKey::random();
let spend_key = PrivateKey::random();

let sp = SilentPaymentAddress::new(
    &scan_key.public_key(),
    &spend_key.public_key(),
    Network::BitcoinMainnet,
)?;
assert!(sp.to_string().starts_with("sp1qq"));

// Single-key mode (scan = spend)
let single = SilentPaymentAddress::from_single_key(
    &spend_key.public_key(),
    Network::BitcoinMainnet,
)?;
let parsed = SilentPaymentAddress::parse(&single.to_string())?;
assert_eq!(parsed, single);
```

## Parsing & Validation

```rust
use rustywallet_address::prelude::*;

// Generic auto-detecting validation
Address::validate("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?;
Address::validate("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")?;
Address::validate("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")?;

// Parse into unified Address enum
let addr = Address::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?;
assert!(addr.is_bitcoin());
assert_eq!(addr.network(), Network::BitcoinMainnet);

// Specific format validation
P2PKHAddress::validate("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")?;
P2WPKHAddress::validate("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?;
P2TRAddress::validate("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")?;
EthereumAddress::validate_checksum("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")?;
```

## Supported Networks

| `Network` Variant | P2PKH | P2WPKH | P2TR | Silent Payment | Ethereum |
| --- | --- | --- | --- | --- | --- |
| `Network::BitcoinMainnet` | `1...` | `bc1q...` | `bc1p...` | `sp1qq...` | — |
| `Network::BitcoinTestnet` | `m`/`n...` | `tb1q...` | `tb1p...` | `tsp1qq...` | — |
| `Network::Ethereum` | — | — | — | — | `0x...` (EIP-55) |

## License

Licensed under the MIT License. See [LICENSE](../../LICENSE) for details.
