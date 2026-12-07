# Address Generation Guide

This guide covers generating and validating Bitcoin and Ethereum addresses with `rustywallet-address` (and via the `rustywallet::Wallet` facade).

## Supported Address Formats

| Type | Mainnet Prefix | Testnet Prefix | Encoding | Standard |
| --- | --- | --- | --- | --- |
| `P2PKHAddress` | `1...` | `m...` / `n...` | Base58Check | Legacy |
| `P2WPKHAddress` | `bc1q...` | `tb1q...` | Bech32 | BIP141 / BIP173 |
| `P2TRAddress` | `bc1p...` | `tb1p...` | Bech32m | BIP341 / BIP350 / BIP86 |
| `SilentPaymentAddress` | `sp1qq...` | `tsp1qq...` | Bech32m | BIP352 |
| `EthereumAddress` | `0x...` | `0x...` | Keccak-256 / EIP-55 | EIP-55 |

> For script-hash multisig addresses (`P2SH` `3...` / `P2WSH` `bc1q...` 62-char), see [`rustywallet-multisig`](./multisig.md) or [`rustywallet-descriptor`](../advanced/descriptors.md).

## Generating Addresses from a Public Key

```rust
use rustywallet_address::prelude::*;
use rustywallet_keys::prelude::PrivateKey;

let private_key = PrivateKey::random();
let public_key = private_key.public_key();

// Legacy P2PKH (1...)
let p2pkh = P2PKHAddress::from_public_key(&public_key, Network::BitcoinMainnet)?;

// Native SegWit P2WPKH (bc1q...)
let p2wpkh = P2WPKHAddress::from_public_key(&public_key, Network::BitcoinMainnet)?;

// Taproot P2TR (bc1p...) — applies BIP341 key-path TapTweak (BIP86 compliant)
let p2tr = P2TRAddress::from_public_key(&public_key, Network::BitcoinMainnet)?;

// Ethereum with EIP-55 checksum (0x...)
let eth = EthereumAddress::from_public_key(&public_key)?;

println!("P2PKH : {}", p2pkh);
println!("P2WPKH: {}", p2wpkh);
println!("P2TR  : {}", p2tr);
println!("ETH   : {}", eth.to_checksum_string());
```

## Pre-Tweaked Taproot Output Keys

When you already computed a tweaked 32-byte x-only output key (e.g., from a MAST script tree in `rustywallet-taproot` or a tweaked MuSig2/FROST aggregate key), encode it directly without double-tweaking:

```rust
use rustywallet_address::{Network, P2TRAddress};

let output_key_xonly = [0x01u8; 32];
let addr = P2TRAddress::from_output_key(&output_key_xonly, Network::BitcoinMainnet)?;
```

## Parsing & Validation

```rust
use rustywallet_address::prelude::*;

// Auto-detect & validate Bitcoin (P2PKH, P2WPKH, P2TR) or Ethereum
Address::validate("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?;
Address::validate("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")?;
Address::validate("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")?;

let parsed = Address::parse("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4")?; // Uppercase BIP173 supported
assert!(parsed.is_bitcoin());
assert_eq!(parsed.network(), Network::BitcoinMainnet);

// Format-specific validation
P2PKHAddress::validate("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")?;
P2WPKHAddress::validate("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?;
P2TRAddress::validate("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")?;
EthereumAddress::validate_checksum("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")?;
```

## Standard HD Paths by Address Type

| Address Type | Path | Standard | Input Size (approx) |
| --- | --- | --- | --- |
| P2PKH | `m/44'/0'/0'/0/0` | BIP44 | ~148 vB |
| P2SH-P2WPKH | `m/49'/0'/0'/0/0` | BIP49 | ~91 vB |
| P2WPKH | `m/84'/0'/0'/0/0` | BIP84 | ~68 vB |
| P2TR | `m/86'/0'/0'/0/0` | BIP86 | ~57.5 vB |

Using the `rustywallet::Wallet` facade selects the canonical BIP path automatically:

```rust
use rustywallet::prelude::*;

let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet)?;
let segwit = wallet.address(AddressKind::SegWit, 0)?;   // m/84'/0'/0'/0/0 -> bc1q...
let taproot = wallet.address(AddressKind::Taproot, 0)?; // m/86'/0'/0'/0/0 -> bc1p...
```

## Next Steps

- [HD Wallets Guide](./hd-wallets.md)
- [Output Descriptors](../advanced/descriptors.md)
- [Privacy Guide (Silent Payments)](./privacy.md)
