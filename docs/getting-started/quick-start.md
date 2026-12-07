# Quick Start Guide

This guide walks through the core `rustywallet` workflows using verified, compiling APIs.

## 1. Create & Restore an HD Wallet (`Wallet` Facade)

The fastest way to work with Bitcoin and Ethereum HD wallets is the `Wallet` facade in the `rustywallet` umbrella crate (default `core` feature):

```rust
use rustywallet::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate a new 12-word mainnet wallet
    let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet)?;
    println!("Mnemonic: {}", wallet.mnemonic_phrase().unwrap());

    // Derive standard addresses (BIP44 / BIP84 / BIP86 / Ethereum)
    let legacy = wallet.address(AddressKind::Legacy, 0)?;
    let segwit = wallet.address(AddressKind::SegWit, 0)?;
    let taproot = wallet.address(AddressKind::Taproot, 0)?;
    let eth = wallet.address(AddressKind::Ethereum, 0)?;

    println!("Legacy  (BIP44): {}", legacy.address);
    println!("SegWit  (BIP84): {}", segwit.address);
    println!("Taproot (BIP86): {}", taproot.address);
    println!("Ethereum       : {}", eth.address);

    // Export watch-only account xpub and recreate a watch-only wallet
    let xpub = wallet.account_xpub(AddressKind::Taproot)?;
    let watch = Wallet::from_xpub(&xpub)?;
    assert!(watch.is_watch_only());
    assert_eq!(watch.address(AddressKind::Taproot, 0)?.address, taproot.address);

    // Restore from an existing mnemonic + optional passphrase
    let restored = Wallet::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
        WalletNetwork::Mainnet,
    )?;
    assert_eq!(
        restored.address(AddressKind::Taproot, 0)?.address,
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );

    Ok(())
}
```

## 2. Low-Level Keys, Mnemonics & Addresses

If you prefer calling individual crates directly:

```rust
use rustywallet_address::prelude::*;
use rustywallet_hd::{DerivationPath, ExtendedPrivateKey, Network as HdNetwork};
use rustywallet_keys::prelude::{Network as KeyNetwork, PrivateKey};
use rustywallet_mnemonic::{Mnemonic, WordCount};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate a BIP39 mnemonic (infallible)
    let mnemonic = Mnemonic::generate(WordCount::Words12);
    let seed = mnemonic.to_seed("optional-passphrase");

    // Derive BIP84 child key
    let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), HdNetwork::Mainnet)?;
    let path = DerivationPath::parse("m/84'/0'/0'/0/0")?;
    let child = master.derive_path(&path)?;
    let key: PrivateKey = child.private_key()?;
    let pubkey = key.public_key();

    // Generate Bitcoin & Ethereum addresses
    let p2pkh = P2PKHAddress::from_public_key(&pubkey, Network::BitcoinMainnet)?;
    let p2wpkh = P2WPKHAddress::from_public_key(&pubkey, Network::BitcoinMainnet)?;
    let p2tr = P2TRAddress::from_public_key(&pubkey, Network::BitcoinMainnet)?;
    let eth = EthereumAddress::from_public_key(&pubkey)?;

    println!("WIF   : {}", key.to_wif(KeyNetwork::Mainnet));
    println!("P2PKH : {}", p2pkh);
    println!("P2WPKH: {}", p2wpkh);
    println!("P2TR  : {}", p2tr);
    println!("ETH   : {}", eth.to_checksum_string());
    Ok(())
}
```

## 3. Import & Export Keys

```rust
use rustywallet_export::prelude::*;
use rustywallet_import::{import_any, import_wif};
use rustywallet_keys::prelude::PrivateKey;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Import WIF directly -> returns (PrivateKey, Network, compressed)
    let (key, _network, _compressed) =
        import_wif("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ")?;

    // Auto-detect WIF, hex, mini-key, or mnemonic -> returns ImportResult
    let imported = import_any("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ")?;
    assert_eq!(imported.private_key, key);

    // Export WIF (compressed = true), JSON, and BIP38 encrypted
    let wif = export_wif(&key, Network::Mainnet, true);
    let json = export_json(&key, Network::Mainnet)?;
    let bip38 = export_bip38(&key, "strong-passphrase", true)?;

    println!("WIF  : {}", wif);
    println!("BIP38: {}", bip38);
    println!("JSON : {}", json);
    Ok(())
}
```

## 4. Query Live Balances & Fees (Electrum & Mempool.space)

```rust
use rustywallet_electrum::ElectrumClient;
use rustywallet_mempool::MempoolClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Electrum over TLS (port 50002, rustls + webpki-roots, no API rate limits)
    let electrum = ElectrumClient::new("electrum.blockstream.info").await?;
    let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let balance = electrum.get_balance(addr).await?;
    let utxos = electrum.list_unspent(addr).await?;
    println!("Confirmed: {} sats ({} UTXOs)", balance.confirmed, utxos.len());

    // Mempool.space fee estimates (also supports MempoolClient::testnet4())
    let mempool = MempoolClient::new();
    let fees = mempool.get_fees().await?;
    println!(
        "Fees (sat/vB): fastest={}, 30m={}, 1h={}",
        fees.fastest_fee, fees.half_hour_fee, fees.hour_fee
    );
    Ok(())
}
```

## 5. Build & Sign a P2WPKH Transaction

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_tx::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = PrivateKey::random();
    let pubkey_hash = hash160(&key.public_key().to_compressed());
    let script_pubkey = build_p2wpkh_script(&pubkey_hash);

    let utxo = Utxo {
        txid: [0x11; 32],
        vout: 0,
        value: 100_000,
        script_pubkey: script_pubkey.clone(),
        address: "bc1q...".to_string(),
    };

    let unsigned = TxBuilder::new()
        .add_input(utxo.clone())
        .add_output(50_000, script_pubkey)
        .set_fee_rate(10)
        .build()?;

    let mut tx = unsigned.tx;
    sign_p2wpkh(&mut tx, 0, utxo.value, &key)?;
    println!("Signed TX ({} bytes): {}", tx.serialize().len(), tx.to_hex());
    Ok(())
}
```

## Next Steps

- [Key Management Guide](../guides/key-management.md)
- [Taproot, MuSig2 & FROST Guide](../guides/taproot-musig-frost.md)
- [Transaction Building Guide](../guides/transactions.md)
- [CLI Guide](../guides/cli.md)
