# rustywallet-hd

[![Crates.io](https://img.shields.io/crates/v/rustywallet-hd.svg)](https://crates.io/crates/rustywallet-hd)
[![Documentation](https://docs.rs/rustywallet-hd/badge.svg)](https://docs.rs/rustywallet-hd)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

BIP32/BIP44/BIP85/SLIP-0039 Hierarchical Deterministic wallet implementation for cryptocurrency key derivation in Rust.

## Features

- **BIP32 Compliance**: Full implementation of BIP32 hierarchical deterministic key derivation
- **BIP44/49/84/86 Support**: Standard derivation paths for multiple cryptocurrencies
- **BIP85 Entropy**: Deterministic entropy derivation for child wallets
- **SLIP-0039 Shamir Secret Sharing**: Spec-compliant SLIP-0039 implementation interoperable with Trezor and standard SLIP-0039 wallets:
  - Official 1024-word English wordlist (`satoshilabs/slips`)
  - RS1024 Reed-Solomon checksum with `"shamir"` and `"shamir_extendable"` customization strings
  - Extendable backup flag (`ext`), 15-bit random identifier (`id`), and 4-bit iteration exponent (`e`)
  - Two-level GF(256) Shamir Secret Sharing (secret at index 255, HMAC-SHA256 digest share at index 254)
  - 4-round Luby-Rackoff Feistel cipher with PBKDF2-HMAC-SHA256 and printable-ASCII passphrase support
  - Verified against all 45 official SLIP-0039 test vectors (15 valid + 30 invalid)
- **Fluent Path Builder**: Build custom derivation paths with method chaining
- **Extended Keys**: Export/import extended keys (`xprv`/`xpub`, `tprv`/`tpub`)
- **Security**: Secrets stored in `Zeroizing`, redacted `Debug` output, OS CSPRNG via `getrandom`, constant-time digest checks

## Installation

```toml
[dependencies]
rustywallet-hd = "0.5"
```

## Quick Start

```rust
use rustywallet_hd::prelude::*;

// Create master key from seed
let seed = [0u8; 64];
let master = ExtendedPrivateKey::from_seed(&seed, Network::Mainnet)?;

// Derive BIP44 Bitcoin path: m/44'/0'/0'/0/0
let path = DerivationPath::bip44_bitcoin(0, 0, 0);
let child = master.derive_path(&path)?;

// Get keys
let private_key = child.private_key()?;
let public_key = child.public_key();
```

## Derivation Path Builder

Build custom derivation paths fluently:

```rust
use rustywallet_hd::path::DerivationPathBuilder;

// Build custom paths
let path = DerivationPathBuilder::new()
    .hardened(44)
    .hardened(0)
    .hardened(0)
    .normal(0)
    .normal(0)
    .build()
    .unwrap();

assert_eq!(path.to_string(), "m/44'/0'/0'/0/0");

// Use BIP presets
let bip84 = DerivationPathBuilder::bip84(0, 0)  // m/84'/0'/0'
    .normal(0)  // change
    .normal(0)  // index
    .build()
    .unwrap();

let bip86 = DerivationPathBuilder::bip86(0, 0)  // m/86'/0'/0' (Taproot)
    .normal(0)
    .normal(0)
    .build()
    .unwrap();
```

### BIP Presets

| Method | Purpose | Path Prefix |
|--------|---------|-------------|
| `bip44(coin, account)` | Legacy P2PKH | `m/44'/coin'/account'` |
| `bip49(coin, account)` | Nested SegWit P2SH-P2WPKH | `m/49'/coin'/account'` |
| `bip84(coin, account)` | Native SegWit P2WPKH | `m/84'/coin'/account'` |
| `bip86(coin, account)` | Taproot P2TR | `m/86'/coin'/account'` |

## BIP85 - Deterministic Entropy

Derive child wallet entropy from a master key:

```rust
use rustywallet_hd::{ExtendedPrivateKey, Network, Bip85, derive_bip85_mnemonic};

let seed = [0u8; 64];
let master = ExtendedPrivateKey::from_seed(&seed, Network::Mainnet)?;

// Derive child mnemonic entropy (12 words, index 0)
let entropy = derive_bip85_mnemonic(&master, 12, 0)?;
assert_eq!(entropy.len(), 16); // 128 bits for 12 words

// Or use Bip85 struct for more options
let bip85 = Bip85::new(master.clone());
let child_master = bip85.derive_child_master(0, Network::Mainnet)?;
```

## SLIP-0039 - Shamir's Secret-Sharing for Mnemonic Codes

Split master secrets (16+ bytes, even length, e.g. 128-bit or 256-bit) into Trezor-compatible SLIP-0039 mnemonic shares:

```rust
use rustywallet_hd::slip39::Slip39;

// Create a 2-of-3 SLIP-0039 sharing scheme (defaults: extendable=true, iteration_exponent=1)
let slip39 = Slip39::new(2, 3)?;

// Split a 32-byte (256-bit) master secret with an optional printable-ASCII passphrase
let secret = [0x42u8; 32];
let mnemonics = slip39.split_to_mnemonics(&secret, "TREZOR")?;

// Recover using any 2 share mnemonics and the passphrase
let recovered = Slip39::combine_mnemonics(&mnemonics[0..2], "TREZOR")?;
assert_eq!(recovered.as_slice(), &secret);
```

### Multi-Group SLIP-0039

For two-level backup policies across multiple groups:

```rust
use rustywallet_hd::slip39::{GroupConfig, Slip39MultiGroup};

// Create a 2-of-3 group scheme:
// - Group 0: 1-of-1 share (e.g., personal vault)
// - Group 1: 2-of-3 shares (e.g., family members)
// - Group 2: 3-of-5 shares (e.g., safety deposit boxes)
// Need shares from any 2 groups to recover
let groups = vec![
    GroupConfig::new(1, 1)?,
    GroupConfig::new(2, 3)?,
    GroupConfig::new(3, 5)?,
];
let multi = Slip39MultiGroup::new(2, groups)?;

let secret = [0x42u8; 32];
let all_mnemonics = multi.split_to_mnemonics(&secret, "")?;

// Recover using group 0 (1 share) + group 1 (2 shares)
let selected = vec![
    all_mnemonics[0][0].as_str(),
    all_mnemonics[1][0].as_str(),
    all_mnemonics[1][2].as_str(),
];
let recovered = Slip39MultiGroup::combine_mnemonics(&selected, "")?;
assert_eq!(recovered.as_slice(), &secret);
```

### Upgrading from `0.4.x`

In `0.5.0`, `rustywallet_hd::slip39` was replaced with a full specification-compliant SLIP-0039 implementation. The pre-`0.5.0` homemade GF(256) format (which was **not** SLIP-0039 compatible) has been moved to `rustywallet_hd::shamir_legacy` (marked `#[deprecated]`) strictly for recovering legacy shares created with earlier versions.

## Extended Keys

### Export/Import xprv/xpub

```rust
use rustywallet_hd::prelude::*;

let master = ExtendedPrivateKey::from_seed(&seed, Network::Mainnet)?;

// Export
let xprv = master.to_xprv();
let xpub = master.extended_public_key().to_xpub();

// Import
let imported = ExtendedPrivateKey::from_xprv(&xprv)?;
let imported_pub = ExtendedPublicKey::from_xpub(&xpub)?;
```

## API Reference

### DerivationPathBuilder

```rust
impl DerivationPathBuilder {
    pub fn new() -> Self;
    pub fn hardened(self, index: u32) -> Self;
    pub fn normal(self, index: u32) -> Self;
    pub fn build(self) -> Result<DerivationPath, HdError>;

    // BIP presets
    pub fn bip44(coin_type: u32, account: u32) -> Self;
    pub fn bip49(coin_type: u32, account: u32) -> Self;
    pub fn bip84(coin_type: u32, account: u32) -> Self;
    pub fn bip86(coin_type: u32, account: u32) -> Self;
}
```

### Slip39

```rust
impl Slip39 {
    pub fn new(threshold: u8, share_count: u8) -> Result<Self, HdError>;
    pub fn with_iteration_exponent(self, iteration_exponent: u8) -> Result<Self, HdError>;
    pub fn with_extendable(self, extendable: bool) -> Self;
    pub fn split(&self, master_secret: &[u8]) -> Result<Vec<Slip39Share>, HdError>;
    pub fn split_with_passphrase(&self, master_secret: &[u8], passphrase: &str) -> Result<Vec<Slip39Share>, HdError>;
    pub fn split_to_mnemonics(&self, master_secret: &[u8], passphrase: &str) -> Result<Vec<Zeroizing<String>>, HdError>;
    pub fn combine(shares: &[Slip39Share]) -> Result<Zeroizing<Vec<u8>>, HdError>;
    pub fn combine_with_passphrase(shares: &[Slip39Share], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, HdError>;
    pub fn combine_mnemonics<S: AsRef<str>>(mnemonics: &[S], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, HdError>;
}
```

### Slip39MultiGroup

```rust
impl Slip39MultiGroup {
    pub fn new(group_threshold: u8, groups: Vec<GroupConfig>) -> Result<Self, HdError>;
    pub fn with_iteration_exponent(self, iteration_exponent: u8) -> Result<Self, HdError>;
    pub fn with_extendable(self, extendable: bool) -> Self;
    pub fn split(&self, master_secret: &[u8]) -> Result<Vec<Vec<Slip39Share>>, HdError>;
    pub fn split_with_passphrase(&self, master_secret: &[u8], passphrase: &str) -> Result<Vec<Vec<Slip39Share>>, HdError>;
    pub fn split_to_mnemonics(&self, master_secret: &[u8], passphrase: &str) -> Result<Vec<Vec<Zeroizing<String>>>, HdError>;
    pub fn combine(shares: &[Slip39Share]) -> Result<Zeroizing<Vec<u8>>, HdError>;
    pub fn combine_with_passphrase(shares: &[Slip39Share], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, HdError>;
    pub fn combine_mnemonics<S: AsRef<str>>(mnemonics: &[S], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, HdError>;
}
```

## Security Considerations

- Private keys, chain codes, SLIP-0039 share values, encrypted master secrets, and recovered secrets are automatically zeroized on drop via `Zeroizing`
- `Debug` implementations redact sensitive fields (`[REDACTED]`)
- All random values (identifiers, Shamir shares, digest salt) use the OS CSPRNG (`getrandom`)
- Use hardened derivation for account-level keys
- Store SLIP-0039 mnemonic shares separately in secure locations

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for details.
