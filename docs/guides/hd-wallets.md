# HD Wallets Guide

`rustywallet-mnemonic` and `rustywallet-hd` implement **BIP39** (5 languages), **BIP32** (16–64 byte seeds), **BIP44/49/84/86**, **BIP85** deterministic child entropy, and spec-compliant **SLIP-0039** Shamir secret sharing (verified against all 45 official Trezor test vectors).

## Quick Start (`Wallet` Facade)

```rust
use rustywallet::prelude::*;

let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet)?;
println!("Backup phrase: {}", wallet.mnemonic_phrase().unwrap());

// Receive & change addresses
let receive0 = wallet.address(AddressKind::Taproot, 0)?;
let change0 = wallet.change_address(AddressKind::Taproot, 0)?;
let batch = wallet.derive_range(AddressKind::SegWit, 0, 20)?;

// Watch-only wallet from account xpub
let xpub = wallet.account_xpub(AddressKind::Taproot)?;
let watch = Wallet::from_xpub(&xpub)?;
assert!(watch.is_watch_only());
assert_eq!(watch.address(AddressKind::Taproot, 0)?.address, receive0.address);
```

## BIP39 Mnemonics (`rustywallet-mnemonic`)

```rust
use rustywallet_mnemonic::{Language, Mnemonic, WordCount};

// Generate (infallible, uses OS CSPRNG)
let m12 = Mnemonic::generate(WordCount::Words12);
let m24 = Mnemonic::generate(WordCount::Words24);

// Multi-language support: English, Japanese, Spanish, ChineseSimplified, Korean
let jp = Mnemonic::generate_with_language(WordCount::Words12, Language::Japanese);
let phrase = jp.to_phrase();

// Auto-detect language when parsing
let parsed = Mnemonic::parse_auto_detect(&phrase)?;
assert_eq!(parsed.language(), Language::Japanese);

// Derive 64-byte zeroizing BIP39 seed (with optional passphrase)
let seed = m12.to_seed("optional-passphrase");
```

## BIP32 Extended Keys & Paths (`rustywallet-hd`)

```rust
use rustywallet_address::{Network as AddrNetwork, P2TRAddress, P2WPKHAddress};
use rustywallet_hd::{
    DerivationPath, DerivationPathBuilder, ExtendedPrivateKey, ExtendedPublicKey, Network,
};
use rustywallet_mnemonic::Mnemonic;

let mnemonic = Mnemonic::from_phrase(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
)?;
let seed = mnemonic.to_seed("");

// Master xprv (supports any 16..=64 byte BIP32 seed)
let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), Network::Mainnet)?;

// Parse path string or use fluent DerivationPathBuilder
let bip84_path = DerivationPath::parse("m/84'/0'/0'/0/0")?;
let bip86_path = DerivationPathBuilder::new()
    .hardened(86)
    .hardened(0)
    .hardened(0)
    .normal(0)
    .normal(0)
    .build()?;

let child84 = master.derive_path(&bip84_path)?;
let child86 = master.derive_path(&bip86_path)?;

let segwit = P2WPKHAddress::from_public_key(&child84.public_key(), AddrNetwork::BitcoinMainnet)?;
let taproot = P2TRAddress::from_public_key(&child86.public_key(), AddrNetwork::BitcoinMainnet)?;

// Serialize / deserialize xprv & xpub
let xprv_str = master.to_xprv();
let restored_xprv = ExtendedPrivateKey::from_xprv(&xprv_str)?;

let acct_xpub_str = master
    .derive_path(&DerivationPath::parse("m/84'/0'/0'")?)?
    .extended_public_key()
    .to_xpub();
let xpub = ExtendedPublicKey::from_xpub(&acct_xpub_str)?;
let watch_child = xpub.derive_child(0)?.derive_child(0)?; // Non-hardened only
assert_eq!(watch_child.public_key(), child84.public_key());
```

## BIP85 Deterministic Entropy

Derive independent child mnemonics, WIF keys, or hex entropy from a single master `xprv`:

```rust
use rustywallet_hd::{Bip85, ExtendedPrivateKey, Network};
use rustywallet_mnemonic::Mnemonic;

let seed = Mnemonic::from_phrase(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
)?.to_seed("");
let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), Network::Mainnet)?;

// Derive 128-bit BIP85 entropy for a 12-word child mnemonic and a child master xprv at index 0
let bip85 = Bip85::new(master);
let child_entropy = bip85.derive_child_mnemonic(12, 0)?;
assert_eq!(child_entropy.len(), 16);
let child_master = bip85.derive_child_master(0, Network::Mainnet)?;
println!("Child master xprv: {}", child_master.to_xprv());
```

## SLIP-0039 Shamir Secret Sharing

```rust
use rustywallet_hd::Slip39;

let secret = [0x42u8; 16];
let slip39 = Slip39::new(3, 5)?; // 3-of-5 threshold (Trezor-compatible SLIP-0039)
let mnemonics = slip39.split_to_mnemonics(&secret, "optional-passphrase")?;
let recovered = Slip39::combine_mnemonics(&mnemonics[0..3], "optional-passphrase")?;
assert_eq!(recovered.as_slice(), &secret);
```

See [Shamir Secret Sharing](../advanced/shamir.md) for multi-group SLIP-0039 policies and raw `Slip39Share` usage.

## Wallet Recovery with Gap Limit

Use `rustywallet-recovery` (`ParallelRecoveryScanner`) to scan BIP44 (`P2PKH`), BIP49 (`P2SH-P2WPKH`), BIP84 (`P2WPKH`), BIP86 (`P2TR`), and output descriptors in parallel against an Electrum backend with configurable gap limits.

## Next Steps

- [Output Descriptors](../advanced/descriptors.md)
- [Transaction Building](./transactions.md)
- [Import & Export](./import-export.md)
