//! # rustywallet-airgap
//!
//! Hardware-wallet-grade air-gapped Bitcoin custody workflows for the `rustywallet` ecosystem.
//!
//! ## Modules
//!
//! - [`bbqr`] — Official Coinkite/Coldcard BBQr animated QR framing (`B$<enc><type><total><index>`),
//!   RFC 4648 unpadded Base32 & uppercase Hex codecs, PSBT splitting, and out-of-order [`BbqrJoiner`].
//! - [`qr`] — Pure-Rust, zero-external-dep ISO/IEC 18004 QR Code encoder (Versions 1..=15,
//!   Alphanumeric & Byte modes, ECC L/M, GF(256) Reed-Solomon, 8-mask penalty selection) with
//!   Unicode half-block terminal and vector SVG renderers.
//! - [`bip329`] — Official BIP-329 Wallet Labels JSONL parser, validator, deduplicating
//!   [`LabelStore`], and exporter.
//! - [`vault`] — Authenticated encrypted local vault (`scrypt` + HKDF-SHA256 + RFC 8439 ChaCha20 +
//!   Encrypt-then-MAC `HMAC-SHA256` with constant-time verification, `ZeroizeOnDrop`, redacted
//!   `Debug`, and atomic file persistence).
//! - [`policy`] — High-level Taproot vault policy compiler (`Inheritance`, `SocialRecovery`,
//!   `Htlc`) generating real BIP341/BIP342 MAST [`TapTree`]s, [`ControlBlock`]s, and P2TR
//!   Bech32m addresses.
//!
//! ## Quick Example
//!
//! ```rust
//! use rustywallet_airgap::bbqr::{split_bbqr, try_join, Encoding, FileType, SplitOptions};
//! use rustywallet_airgap::qr::{EcLevel, QrCode};
//!
//! let frames = split_bbqr(
//!     b"air-gapped bitcoin custody",
//!     FileType::UnicodeText,
//!     Encoding::Base32,
//!     SplitOptions::default(),
//! )
//! .unwrap();
//!
//! let qr = QrCode::encode_str(&frames[0], EcLevel::Low).unwrap();
//! let _terminal = qr.render_unicode();
//! let recovered = try_join(&frames).unwrap();
//! assert_eq!(recovered.data, b"air-gapped bitcoin custody");
//! ```

pub mod bbqr;
pub mod bip329;
pub mod error;
pub mod policy;
pub mod qr;
pub mod vault;

// Top-level re-exports
pub use bbqr::{
    parse_header, split_bbqr, split_psbt, try_join, BbqrHeader, BbqrJoiner, BbqrPayload, Encoding,
    FileType, JoinStatus, SplitOptions,
};
pub use bip329::{export_jsonl, parse_jsonl, LabelRecord, LabelStore, RecordType};
pub use error::{AirgapError, Result};
pub use policy::{
    encode_script_num, nums_internal_key, push_script_num, validate_bip68_blocks,
    validate_bip68_sequence, xonly_from_public_key, CompiledLeaf, TaprootSpendInfo, VaultPolicy,
};
pub use qr::{EcLevel, QrCode, QrMode};
pub use vault::{EncryptedVault, KdfParams, VaultPayload};

// Re-export key Taproot types used by `policy` so downstream callers stay ergonomic.
pub use rustywallet_taproot::{
    ControlBlock, Network as TaprootNetwork, Parity, TapLeaf, TapLeafHash, TapNodeHash, TapTree,
    TaprootOutput, XOnlyPublicKey,
};

/// Convenient prelude re-exporting core `rustywallet-airgap` types without colliding with
/// `rustywallet::prelude`.
pub mod prelude {
    pub use crate::bbqr::{
        split_bbqr, split_psbt, try_join, BbqrHeader, BbqrJoiner, BbqrPayload, Encoding, FileType,
        JoinStatus, SplitOptions,
    };
    pub use crate::bip329::{export_jsonl, parse_jsonl, LabelRecord, LabelStore, RecordType};
    pub use crate::error::{AirgapError, Result};
    pub use crate::policy::{
        encode_script_num, nums_internal_key, validate_bip68_blocks, xonly_from_public_key,
        CompiledLeaf, TaprootSpendInfo, VaultPolicy,
    };
    pub use crate::qr::{EcLevel, QrCode, QrMode};
    pub use crate::vault::{EncryptedVault, KdfParams, VaultPayload};
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct _ReadmeDoctests;
