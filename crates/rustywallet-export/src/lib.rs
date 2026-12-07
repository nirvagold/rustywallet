//! # rustywallet-export
//!
//! Export private keys to various formats.
//!
//! ## Supported Formats
//!
//! - **WIF** - Wallet Import Format (compressed/uncompressed)
//! - **Hex** - Raw hex string (with optional 0x prefix)
//! - **JSON** - Structured JSON with address, WIF, hex, public key
//! - **CSV** - Comma-separated values for batch export
//! - **Paper Wallet** - Address + WIF pair for cold storage
//! - **BIP38** - Password-encrypted private key
//! - **BIP21** - Bitcoin URI format for QR codes
//! - **Descriptor** - Output descriptors (BIP380-386) with checksum
//! - **PSBT** - Partially Signed Bitcoin Transactions with descriptor context
//!
//! ## Quick Start
//!
//! ```rust
//! use rustywallet_export::prelude::*;
//! use rustywallet_keys::prelude::PrivateKey;
//!
//! let key = PrivateKey::random();
//!
//! // Export to WIF
//! let wif = export_wif(&key, Network::Mainnet, true);
//! println!("WIF: {}", wif);
//!
//! // Export to hex
//! let hex = export_hex(&key, HexOptions::new());
//! println!("Hex: {}", hex);
//!
//! // Export to JSON
//! let json = export_json(&key, Network::Mainnet).unwrap();
//! println!("{}", json);
//!
//! // Generate paper wallet
//! let paper = to_paper_wallet(&key, Network::Mainnet, AddressType::P2PKH).unwrap();
//! println!("Address: {}", paper.address);
//! println!("WIF: {}", paper.wif);
//! ```
//!
//! ## Descriptor Export
//!
//! ```rust
//! use rustywallet_export::descriptor::{export_descriptor, DescriptorType, DescriptorOptions};
//! use rustywallet_keys::prelude::PrivateKey;
//!
//! let key = PrivateKey::random();
//!
//! // Export as wpkh descriptor
//! let desc = export_descriptor(&key, DescriptorType::Wpkh, DescriptorOptions::new()).unwrap();
//! println!("Descriptor: {}", desc);
//!
//! // Export as Taproot descriptor
//! let desc = export_descriptor(&key, DescriptorType::Tr, DescriptorOptions::new()).unwrap();
//! println!("Taproot: {}", desc);
//! ```
//!
//! ## PSBT Export
//!
//! ```rust,no_run
//! use rustywallet_export::psbt_export::{export_psbt, export_descriptor_with_psbts, PsbtExportOptions};
//! use rustywallet_keys::prelude::PrivateKey;
//!
//! let key = PrivateKey::random();
//! let psbt_bytes = vec![0x70, 0x73, 0x62, 0x74, 0xff]; // PSBT magic + data
//!
//! // Export PSBT with descriptor
//! let result = export_psbt(&psbt_bytes, Some(&key), PsbtExportOptions::new());
//! ```

pub mod descriptor;
pub mod error;
pub mod psbt_export;
pub mod types;

mod bip21;
mod bip38;
mod csv;
mod hex_export;
mod json;
mod paper_wallet;
mod wif;

pub use error::{ExportError, Result};
pub use types::{
    AddressType, Bip21Options, CsvColumn, CsvOptions, HexOptions, KeyExport, Network, PaperWallet,
};

pub use bip21::to_bip21_uri;
pub use bip38::export_bip38;
pub use csv::export_csv;
pub use descriptor::{
    add_checksum, compute_checksum, export_descriptor, export_descriptor_with_metadata,
    export_multisig_descriptor, export_pubkey_descriptor, export_wrapped_multisig_descriptor,
    DescriptorExport, DescriptorOptions, DescriptorType,
};
pub use hex_export::export_hex;
pub use json::{export_json, export_json_batch};
pub use paper_wallet::to_paper_wallet;
pub use psbt_export::{
    export_descriptor_with_psbts, export_psbt, export_psbt_for_file, export_psbt_json,
    DescriptorPsbtBundle, PsbtExport, PsbtExportOptions, PsbtFileExport, PsbtMetadata,
};
pub use wif::export_wif;

/// Prelude module for convenient imports.
pub mod prelude {
    pub use crate::{
        export_bip38,
        export_csv,
        // Descriptor exports
        export_descriptor,
        export_descriptor_with_metadata,
        export_descriptor_with_psbts,
        export_hex,
        export_json,
        export_json_batch,
        export_multisig_descriptor,
        // PSBT exports
        export_psbt,
        export_psbt_for_file,
        export_psbt_json,
        export_pubkey_descriptor,
        export_wif,
        export_wrapped_multisig_descriptor,
        to_bip21_uri,
        to_paper_wallet,
        AddressType,
        Bip21Options,
        CsvColumn,
        CsvOptions,
        DescriptorExport,
        DescriptorOptions,
        DescriptorPsbtBundle,
        DescriptorType,
        ExportError,
        HexOptions,
        KeyExport,
        Network,
        PaperWallet,
        PsbtExport,
        PsbtExportOptions,
        PsbtFileExport,
        PsbtMetadata,
    };
}
