//! # rustywallet
//!
//! A modular, batteries-included Rust SDK for Bitcoin and cryptocurrency wallets.
//!
//! `rustywallet` unifies all 26 library crates in the rustywallet ecosystem behind
//! clean Cargo feature flags, a unified [`WalletNetwork`] type, and an ergonomic
//! high-level [`Wallet`] facade (BIP39/32/44/84/86, watch-only `xpub`, descriptors,
//! and BIP-137 / BIP340 Schnorr signing).
//!
//! ## Feature Bundles
//!
//! | Bundle | Included Features | Async (`tokio`)? |
//! |--------|-------------------|------------------|
//! | `core` *(default)* | `keys`, `address`, `mnemonic`, `hd`, `signer` | No |
//! | `tx-suite` | `tx`, `psbt`, `descriptor`, `taproot` | No |
//! | `advanced` | `musig`, `frost`, `multisig`, `silent`, `lightning`, `coinjoin` | No |
//! | `io` | `import`, `export` | No |
//! | `perf` | `batch`, `vanity`, `bloom` | No |
//! | `airgap` | `rustywallet-airgap` (BBQr, QR, BIP-329, encrypted vaults, Taproot policies) | No |
//! | `network` | `electrum`, `mempool`, `checker`, `recovery` | Yes |
//! | `mcp` | `rustywallet-mcp` (non-custodial AI agent MCP server + spending policy engine) | Yes |
//! | `full` | `core` + `tx-suite` + `advanced` + `io` + `perf` + `airgap` (all 21 offline crates) | No |
//! | `full-network` | `full` + `network` + `mcp` (all 26 library crates) | Yes |
//!
//! You can also enable any single crate individually with `default-features = false`:
//!
//! ```toml
//! [dependencies]
//! rustywallet = { version = "0.3", default-features = false, features = ["keys", "address"] }
//! ```
//!
//! ## Quick Start — High-Level `Wallet` Facade
//!
//! ```rust
//! use rustywallet::prelude::*;
//! # #[cfg(all(feature = "keys", feature = "address", feature = "mnemonic", feature = "hd"))]
//! # {
//! // Generate a new 12-word mainnet wallet
//! let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet).unwrap();
//!
//! // Derive Native SegWit (BIP84) and Taproot (BIP86) receive addresses
//! let segwit = wallet.address(AddressKind::SegWit, 0).unwrap();
//! let taproot = wallet.address(AddressKind::Taproot, 0).unwrap();
//! assert!(segwit.address.starts_with("bc1q"));
//! assert!(taproot.address.starts_with("bc1p"));
//!
//! // Export a watch-only output descriptor
//! let desc = wallet.descriptor(AddressKind::SegWit).unwrap();
//! assert!(desc.starts_with("wpkh(["));
//! # }
//! ```
//!
//! ## Low-Level Primitive Workflow
//!
//! ```rust
//! use rustywallet::prelude::*;
//! # #[cfg(all(feature = "keys", feature = "mnemonic", feature = "hd"))]
//! # {
//! let mnemonic = Mnemonic::generate(WordCount::Words12);
//! let phrase = mnemonic.to_phrase();
//! assert_eq!(phrase.split_whitespace().count(), 12);
//!
//! let seed = mnemonic.to_seed("");
//! let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), HdNetwork::Mainnet).unwrap();
//! let path = DerivationPath::parse("m/84'/0'/0'/0/0").unwrap();
//! let child = master.derive_path(&path).unwrap();
//! let privkey = child.private_key().unwrap();
//! assert_eq!(privkey.public_key().to_compressed().len(), 33);
//! # }
//! ```

pub mod network;
pub mod prelude;

#[cfg(all(
    feature = "keys",
    feature = "address",
    feature = "mnemonic",
    feature = "hd"
))]
pub mod wallet;

pub use network::{ParseNetworkError, WalletNetwork};

#[cfg(all(
    feature = "keys",
    feature = "address",
    feature = "mnemonic",
    feature = "hd"
))]
pub use wallet::{AddressKind, DerivedAddress, Wallet, WalletError};

// ---- Core re-exports ----

#[cfg(feature = "keys")]
pub use rustywallet_keys as keys;

#[cfg(feature = "address")]
pub use rustywallet_address as address;

#[cfg(feature = "mnemonic")]
pub use rustywallet_mnemonic as mnemonic;

#[cfg(feature = "hd")]
pub use rustywallet_hd as hd;

#[cfg(feature = "signer")]
pub use rustywallet_signer as signer;

// ---- Transaction, PSBT, Descriptor & Taproot re-exports ----

#[cfg(feature = "tx")]
pub use rustywallet_tx as tx;

#[cfg(feature = "psbt")]
pub use rustywallet_psbt as psbt;

#[cfg(feature = "taproot")]
pub use rustywallet_taproot as taproot;

#[cfg(feature = "descriptor")]
pub use rustywallet_descriptor as descriptor;

// ---- Advanced cryptographic & privacy protocol re-exports ----

#[cfg(feature = "musig")]
pub use rustywallet_musig as musig;

#[cfg(feature = "frost")]
pub use rustywallet_frost as frost;

#[cfg(feature = "multisig")]
pub use rustywallet_multisig as multisig;

#[cfg(feature = "silent")]
pub use rustywallet_silent as silent;

#[cfg(feature = "lightning")]
pub use rustywallet_lightning as lightning;

#[cfg(feature = "coinjoin")]
pub use rustywallet_coinjoin as coinjoin;

// ---- Import / Export re-exports ----

#[cfg(feature = "import")]
pub use rustywallet_import as import;

#[cfg(feature = "export")]
pub use rustywallet_export as export;

// ---- High-throughput utility re-exports ----

#[cfg(feature = "batch")]
pub use rustywallet_batch as batch;

#[cfg(feature = "vanity")]
pub use rustywallet_vanity as vanity;

#[cfg(feature = "bloom")]
pub use rustywallet_bloom as bloom;

// ---- Air-gapped custody, BBQr QR, BIP-329 & Taproot vault policies ----

#[cfg(feature = "airgap")]
pub use rustywallet_airgap as airgap;

// ---- Async network, blockchain backend & AI agent MCP server re-exports ----

#[cfg(feature = "electrum")]
pub use rustywallet_electrum as electrum;

#[cfg(feature = "mempool")]
pub use rustywallet_mempool as mempool;

#[cfg(feature = "checker")]
pub use rustywallet_checker as checker;

#[cfg(feature = "recovery")]
pub use rustywallet_recovery as recovery;

#[cfg(feature = "mcp")]
pub use rustywallet_mcp as mcp;

#[cfg(test)]
mod tests {
    use super::prelude::*;

    #[test]
    fn test_wallet_network_parse_and_display() {
        assert_eq!(
            "mainnet".parse::<WalletNetwork>().unwrap(),
            WalletNetwork::Mainnet
        );
        assert_eq!(
            "testnet4".parse::<WalletNetwork>().unwrap(),
            WalletNetwork::Testnet
        );
        assert_eq!(WalletNetwork::Mainnet.coin_type(), 0);
        assert_eq!(WalletNetwork::Testnet.coin_type(), 1);
        assert_eq!(WalletNetwork::Mainnet.to_string(), "mainnet");
        assert!("unknown".parse::<WalletNetwork>().is_err());
    }

    #[test]
    #[cfg(feature = "keys")]
    fn test_key_generation() {
        let key = PrivateKey::random();
        let pubkey = key.public_key();
        assert_eq!(pubkey.to_compressed().len(), 33);

        let kn: Network = WalletNetwork::Testnet.into();
        assert_eq!(kn, Network::Testnet);
        assert_eq!(WalletNetwork::from(kn), WalletNetwork::Testnet);
    }

    #[test]
    #[cfg(feature = "mnemonic")]
    fn test_mnemonic_generation() {
        let mnemonic = Mnemonic::generate(WordCount::Words12);
        assert_eq!(mnemonic.word_count(), WordCount::Words12);
    }

    #[test]
    #[cfg(all(feature = "mnemonic", feature = "hd"))]
    fn test_full_workflow() {
        let mnemonic = Mnemonic::generate(WordCount::Words12);
        let seed = mnemonic.to_seed("");

        let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), HdNetwork::Mainnet).unwrap();
        let path = DerivationPath::parse("m/84'/0'/0'/0/0").unwrap();
        let child = master.derive_path(&path).unwrap();

        let privkey = child.private_key().unwrap();
        assert_eq!(privkey.to_bytes().len(), 32);
    }

    #[test]
    #[cfg(feature = "bloom")]
    fn test_bloom_feature() {
        let mut filter = BloomFilter::new(100, 0.01);
        filter.insert("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert!(filter.contains("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"));
    }

    #[test]
    #[cfg(feature = "psbt")]
    fn test_psbt_feature() {
        let psbt = Psbt::new_v2(1, 1);
        assert!(psbt.is_v2());
    }

    #[test]
    #[cfg(all(feature = "address", feature = "silent"))]
    fn test_silent_payment_address_cross_crate_interop() {
        let scan = PrivateKey::random();
        let spend = PrivateKey::random();
        let addr_crate = crate::address::SilentPaymentAddress::new(
            &scan.public_key(),
            &spend.public_key(),
            crate::address::Network::BitcoinMainnet,
        )
        .unwrap();
        let silent_crate = crate::silent::SilentPaymentAddress::new(
            &scan.public_key(),
            &spend.public_key(),
            crate::silent::Network::Mainnet,
        )
        .unwrap();
        let encoded_a = addr_crate.to_string();
        let encoded_s = silent_crate.encode().unwrap();
        assert_eq!(encoded_a, encoded_s);
        assert_eq!(
            crate::address::SilentPaymentAddress::parse(&encoded_s).unwrap(),
            addr_crate
        );
        assert_eq!(
            crate::silent::SilentPaymentAddress::decode(&encoded_a).unwrap(),
            silent_crate
        );
    }

    #[test]
    #[cfg(feature = "airgap")]
    fn test_airgap_feature_reexports() {
        let frames = split_bbqr(
            b"rustywallet-airgap",
            BbqrFileType::UnicodeText,
            BbqrEncoding::Base32,
            SplitOptions::default(),
        )
        .unwrap();
        let qr = QrCode::encode_str(&frames[0], EcLevel::Low).unwrap();
        assert!(!qr.render_unicode().is_empty());
        let decoded = try_join(&frames).unwrap();
        assert_eq!(decoded.data, b"rustywallet-airgap");
    }

    #[test]
    #[cfg(feature = "mcp")]
    fn test_mcp_feature_reexports() {
        let policy = SpendingPolicy::default();
        assert!(!policy.allow_mainnet);
        let server = McpServer::new(policy);
        assert!(!server.is_initialized());
        let net: BitcoinNetworkKind = WalletNetwork::Testnet.into();
        assert_eq!(net, BitcoinNetworkKind::Testnet);
        assert_eq!(WalletNetwork::from(net), WalletNetwork::Testnet);
    }
}
