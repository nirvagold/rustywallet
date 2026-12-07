# Import & Export Guide

`rustywallet-import` and `rustywallet-export` convert keys, descriptors, PSBTs, and wallet files across industry-standard Bitcoin formats.

## Importing (`rustywallet-import`)

### Auto-Detection

```rust
use rustywallet_import::{detect_format, import_any, ImportFormat};

let input = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";

if let Some(format) = detect_format(input) {
    match format {
        ImportFormat::Wif => println!("Compressed WIF"),
        ImportFormat::WifUncompressed => println!("Uncompressed WIF"),
        ImportFormat::Hex => println!("64-char hex"),
        ImportFormat::MiniKey => println!("Casascius mini key"),
        ImportFormat::Mnemonic => println!("BIP39 mnemonic"),
        ImportFormat::Bip38 => println!("BIP38 encrypted key"),
        _ => println!("Other format: {:?}", format),
    }
}

// Returns ImportResult containing private_key, format, network, compressed, metadata
let result = import_any(input)?;
println!("Format: {:?}", result.format);
```

### Specific Key Formats

```rust
use rustywallet_import::{
    import_bip38, import_hex, import_mini_key, import_mnemonic, import_wif, MnemonicImport,
};

// WIF -> returns (PrivateKey, Network, compressed)
let (key, _net, _compressed) = import_wif("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")?;

// Hex (with or without 0x prefix) -> PrivateKey
let key = import_hex("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d")?;

// Mini private key -> PrivateKey
let key = import_mini_key("S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy")?;

// BIP38 password-encrypted key -> PrivateKey (compressed & uncompressed vectors verified)
let key = import_bip38(
    "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg",
    "TestingOneTwoThree",
)?;

// Mnemonic with derivation path -> ImportResult
let mnemonic_cfg = MnemonicImport::new(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
)
.with_passphrase("")
.with_path("m/84'/0'/0'/0/0");
let imported = import_mnemonic(mnemonic_cfg)?;
let _ = (key, imported);
```

### Descriptors & Wallet JSON Files

```rust
use rustywallet_import::{
    import_bitcoin_core_wallet, import_descriptor, import_electrum_wallet,
    import_sparrow_wallet, import_wallet_auto,
};

let desc = import_descriptor(
    "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
)?;
println!("Type: {}, ranged: {}", desc.descriptor_type, desc.is_ranged);

// Auto-detect Sparrow, Electrum, or Bitcoin Core wallet JSON exports
let wallet_import = import_wallet_auto(wallet_json_str)?;
```

---

## Exporting (`rustywallet-export`)

### WIF, Hex, JSON, CSV & BIP38

```rust
use rustywallet_export::prelude::*;
use rustywallet_keys::prelude::PrivateKey;

let key = PrivateKey::random();

// WIF (compressed = true / false) -> String
let wif_compressed = export_wif(&key, Network::Mainnet, true);
let wif_legacy = export_wif(&key, Network::Mainnet, false);

// Hex -> String
let hex_plain = export_hex(&key, HexOptions::new());
let hex_prefixed = export_hex(&key, HexOptions::new().with_prefix(true).with_uppercase(true));

// JSON -> Result<String>
let json = export_json(&key, Network::Mainnet)?;

// CSV -> Result<String>
let csv = export_csv(
    &[key.clone()],
    CsvOptions::new()
        .with_columns(vec![CsvColumn::Wif, CsvColumn::P2wpkh, CsvColumn::PublicKeyCompressed])
        .with_network(Network::Mainnet),
)?;

// BIP38 encrypted -> Result<String> (compressed = true)
let bip38 = export_bip38(&key, "correct-horse-battery-staple", true)?;
```

### Paper Wallet, BIP21 URI, Descriptors & PSBT Bundles

```rust
use rustywallet_export::descriptor::{export_descriptor, DescriptorOptions, DescriptorType};
use rustywallet_export::prelude::*;
use rustywallet_keys::prelude::PrivateKey;

let key = PrivateKey::random();

// Paper wallet (address + WIF)
let paper = to_paper_wallet(&key, Network::Mainnet, AddressType::P2TR)?;
println!("Address: {} | WIF: {}", paper.address, paper.wif);

// BIP21 payment URI
let uri = to_bip21_uri(
    &paper.address,
    Bip21Options::new()
        .with_amount(0.001)
        .with_label("Coffee")
        .with_message("Thanks"),
);

// Output descriptor with BIP380 checksum
let desc = export_descriptor(&key, DescriptorType::Tr, DescriptorOptions::new())?;
```

## Security Guidelines

1. Prefer `export_bip38` with a high-entropy passphrase whenever persisting private keys to disk.
2. Never print or log plaintext WIF/hex keys in production services.
3. Verify exported descriptors and addresses before funding.
