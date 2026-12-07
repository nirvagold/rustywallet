# Output Descriptors Guide (BIP380–386)

`rustywallet-descriptor` parses, validates, checksums, and derives Bitcoin addresses and `scriptPubKey`s from BIP380–386 output descriptors — including full Taproot (`tr(KEY)` and `tr(KEY,{TREE})`) support and exact Bitcoin Core `INPUT_CHARSET` checksums cross-validated against `bitcoin 0.32`.

## Supported Descriptor Expressions

| Expression | Meaning | Example |
| --- | --- | --- |
| `pk(KEY)` | Pay to pubkey | `pk(02c604...)` |
| `pkh(KEY)` | Pay to pubkey hash (`P2PKH`) | `pkh(xpub.../0/*)` |
| `wpkh(KEY)` | Pay to witness pubkey hash (`P2WPKH`) | `wpkh(xpub.../0/*)` |
| `sh(SCRIPT)` | Pay to script hash (`P2SH` / nested SegWit) | `sh(wpkh(KEY))` |
| `wsh(SCRIPT)` | Pay to witness script hash (`P2WSH`) | `wsh(sortedmulti(2,K1,K2,K3))` |
| `tr(KEY)` / `tr(KEY,{TREE})` | Pay to Taproot (`P2TR`, BIP386) | `tr(xpub.../0/*)` |
| `multi(k,K1,...)` / `sortedmulti(k,K1,...)` | M-of-N multisig | `sortedmulti(2,K1,K2,K3)` |

## 1. Parse & Derive Addresses

```rust
use rustywallet_address::Network;
use rustywallet_descriptor::{derive_address, derive_addresses, Descriptor};

// Single-key descriptor
let desc = Descriptor::parse(
    "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
)?;
let addr = derive_address(&desc, Network::BitcoinMainnet, 0)?;
assert!(addr.starts_with("bc1q"));

// Ranged wildcard descriptor (xpub with /0/*)
let ranged = Descriptor::parse(
    "wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)",
)?;
assert!(ranged.has_wildcard());

let addrs = derive_addresses(&ranged, Network::BitcoinMainnet, 0, 10)?;
for (i, a) in addrs.iter().enumerate() {
    println!("Index {}: {}", i, a);
}
```

## 2. Taproot Descriptors (BIP386)

Both `Descriptor::parse("tr(...)")` and `TaprootDescriptor::parse("tr(...)")` apply proper BIP341 `TapTweak` and support 33-byte compressed pubkeys, 32-byte x-only hex pubkeys, `xpub`s, and nested script trees:

```rust
use rustywallet_address::Network;
use rustywallet_descriptor::taproot::{TapDescriptorTree, TapScript, TaprootDescriptor};
use rustywallet_descriptor::key::parse_key;

// Key-path only
let key_only = TaprootDescriptor::parse(
    "tr(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
)?;
let p2tr = key_only.derive_address(0, Network::BitcoinMainnet)?;
assert!(p2tr.starts_with("bc1p"));

// Script-path with MAST tree
let with_tree = TaprootDescriptor::parse(
    "tr(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5,{pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)})",
)?;
if let Some(tree) = with_tree.script_tree() {
    println!("Taproot script leaves: {}", tree.leaves().len());
}

// Programmatic Taproot tree construction
let internal = parse_key("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")?;
let leaf_key = parse_key("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")?;
let built = TaprootDescriptor::script_path(internal, TapDescriptorTree::leaf(TapScript::Pk(leaf_key)));
println!("Built Taproot address: {}", built.derive_address(0, Network::BitcoinMainnet)?);
```

## 3. Exact BIP380 Checksums

```rust
use rustywallet_descriptor::{add_checksum, verify_checksum, Descriptor};

let raw = "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";
let with_checksum = add_checksum(raw);
verify_checksum(&with_checksum)?;

// Descriptor::parse validates any attached #checksum automatically
let _parsed = Descriptor::parse(&with_checksum)?;
```

## 4. Import, Export & Wallet File Interop

```rust
use rustywallet_export::descriptor::{export_descriptor, DescriptorOptions, DescriptorType};
use rustywallet_import::{
    import_bitcoin_core_wallet, import_descriptor, import_electrum_wallet,
    import_sparrow_wallet, import_wallet_auto,
};
use rustywallet_keys::prelude::PrivateKey;

let key = PrivateKey::random();
let exported = export_descriptor(&key, DescriptorType::Wpkh, DescriptorOptions::new())?;
let imported = import_descriptor(&exported)?;
println!("Imported descriptor type: {}", imported.descriptor_type);

// Wallet JSON imports (pass JSON contents as &str)
let _ = (import_sparrow_wallet, import_electrum_wallet, import_bitcoin_core_wallet, import_wallet_auto);
```

## 5. CLI Usage

```bash
rustywallet descriptor inspect "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)" --json
rustywallet descriptor checksum "tr(xpub.../0/*)"
rustywallet descriptor derive "wpkh(xpub.../0/*)" --start 0 --count 10 --json
```
