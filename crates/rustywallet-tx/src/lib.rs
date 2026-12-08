//! # rustywallet-tx
//!
//! Bitcoin transaction building, signing, and serialization.
//!
//! ## Features
//!
//! - Build transactions with multiple inputs and outputs
//! - Automatic coin selection
//! - Fee calculation (vsize-based)
//! - Sign P2PKH, P2WPKH, and P2TR inputs
//! - MuSig2 n-of-n multisignature support
//! - FROST t-of-n threshold signature support
//! - Silent Payment output creation
//! - Serialize transactions for broadcasting
//!
//! ## Quick Start
//!
//! ```rust
//! use rustywallet_tx::prelude::*;
//! use rustywallet_keys::prelude::PrivateKey;
//!
//! // Create a UTXO
//! let utxo = Utxo {
//!     txid: [0u8; 32],
//!     vout: 0,
//!     value: 100_000,
//!     script_pubkey: vec![0x00, 0x14, /* ... 20 bytes ... */],
//!     address: "bc1q...".to_string(),
//! };
//!
//! // Build transaction
//! let unsigned = TxBuilder::new()
//!     .add_input(utxo)
//!     .add_output(50_000, vec![/* scriptPubKey */])
//!     .set_fee_rate(10) // 10 sat/vB
//!     .build()
//!     .unwrap();
//!
//! println!("Fee: {} sats", unsigned.fee());
//! ```
//!
//! ## Signing
//!
//! ```rust,ignore
//! use rustywallet_tx::{sign_p2wpkh, Transaction};
//! use rustywallet_keys::prelude::PrivateKey;
//!
//! let private_key = PrivateKey::random();
//! let mut tx = unsigned.tx;
//!
//! // Sign P2WPKH input
//! sign_p2wpkh(&mut tx, 0, 100_000, &private_key).unwrap();
//!
//! // Serialize for broadcast
//! let hex = tx.to_hex();
//! ```
//!
//! ## MuSig2 Signing
//!
//! ```rust,ignore
//! use rustywallet_tx::{create_musig2_session, sign_musig2, finalize_musig2};
//! use rustywallet_musig::{KeyAggContext, SecretNonce};
//!
//! // Create session with aggregated key
//! let session = create_musig2_session(&tx, 0, &prevouts, key_agg)?;
//!
//! // Each signer creates partial signature
//! let partial = sign_musig2(&tx, 0, &prevouts, &session, &mut nonce, &secret_key, idx)?;
//!
//! // Aggregate and finalize
//! finalize_musig2(&mut tx, 0, &partials, &agg_nonce, &key_agg, sighash_type)?;
//! ```
//!
//! ## FROST Threshold Signing
//!
//! ```rust,ignore
//! use rustywallet_tx::{sign_frost, finalize_frost};
//! use rustywallet_frost::prelude::*;
//!
//! // Each signer creates partial signature
//! let share = sign_frost(&tx, 0, &prevouts, &key_package, &mut nonces, &commitments)?;
//!
//! // Aggregate threshold signatures
//! finalize_frost(&mut tx, 0, &prevouts, &commitments, &shares, &public_key_package, sighash_type)?;
//! ```
//!
//! ## Silent Payments
//!
//! ```rust,ignore
//! use rustywallet_tx::create_silent_payment_outputs;
//! use rustywallet_silent::SilentPaymentAddress;
//!
//! // Create outputs for Silent Payment recipients
//! let outputs = create_silent_payment_outputs(
//!     &sender_keys,
//!     &outpoints,
//!     &recipients,
//!     &amounts,
//! )?;
//! ```

pub mod batch;
pub mod builder;
pub mod coin_selection;
pub mod cpfp;
pub mod error;
pub mod fee;
pub mod frost;
pub mod musig2;
pub mod rbf;
pub mod script;
pub mod sighash;
pub mod signing;
pub mod silent_payment;
pub mod taproot;
pub mod types;

pub use batch::{consolidate, BatchBuilder};
pub use builder::{InputInfo, TxBuilder, UnsignedTx};
pub use coin_selection::select_coins;
pub use coin_selection::{select_coins_bnb, select_coins_random};
pub use cpfp::{effective_fee_rate, required_child_fee, CpfpBuilder};
pub use error::{Result, TxError};
pub use fee::{
    calculate_fee, checked_calculate_fee, checked_estimate_fee, checked_estimate_vsize,
    checked_estimate_weight_counts, estimate_fee, estimate_fee_typed, estimate_vsize,
    estimate_vsize_counts, estimate_vsize_typed, estimate_weight, estimate_weight_counts, is_dust,
    weight_to_vsize, InputType, OutputType,
};
pub use frost::{finalize_frost, get_frost_sighash, sign_frost};
pub use musig2::{create_musig2_session, finalize_musig2, sign_musig2};
pub use rbf::{
    bump_fee, create_replacement, create_replacement_with_fee, disable_rbf, enable_rbf,
    is_rbf_enabled, sequence as rbf_sequence, RbfBuilder,
};
pub use script::{
    build_p2pkh_script, build_p2tr_script, build_p2wpkh_script, hash160, is_p2pkh, is_p2tr,
    is_p2wpkh,
};
pub use sighash::{sighash_legacy, sighash_segwit, sighash_type};
pub use signing::{sign_all, sign_p2pkh, sign_p2wpkh};
pub use silent_payment::create_silent_payment_outputs;
pub use taproot::{
    compute_script_path_sighash, extract_p2tr_pubkey, is_p2tr_script, sign_all_p2tr,
    sign_p2tr_key_path, sign_p2tr_key_path_with_sighash, sign_p2tr_script_path,
    sign_p2tr_script_path_with_sighash,
};
pub use types::{Transaction, TxInput, TxOutput, Utxo};

/// Prelude module for convenient imports.
pub mod prelude {
    pub use crate::{
        bump_fee, calculate_fee, consolidate, create_musig2_session, create_silent_payment_outputs,
        disable_rbf, enable_rbf, estimate_fee, finalize_frost, finalize_musig2, get_frost_sighash,
        is_dust, is_rbf_enabled, select_coins, sign_all, sign_all_p2tr, sign_frost, sign_musig2,
        sign_p2pkh, sign_p2tr_key_path, sign_p2wpkh, BatchBuilder, CpfpBuilder, RbfBuilder, Result,
        Transaction, TxBuilder, TxError, TxInput, TxOutput, UnsignedTx, Utxo,
    };
}
