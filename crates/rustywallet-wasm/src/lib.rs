//! # rustywallet-wasm
//!
//! WebAssembly bindings (`wasm-bindgen`) for the `rustywallet` Bitcoin developer toolkit,
//! compiling cleanly both natively on host targets (for `cargo test --workspace`) and to
//! `wasm32-unknown-unknown` for 100% client-side browser execution.
//!
//! ## Exported WASM API
//!
//! Every exported `#[wasm_bindgen]` function returns a JSON string (`Result<String, String>`)
//! backed by a pure-Rust inner function that can be tested directly without a browser runtime:
//!
//! - [`generate_wallet`] — Ephemeral BIP39 (12/24-word) wallet with BIP84 SegWit, BIP86 Taproot,
//!   BIP44 Legacy addresses, account xpubs, and BIP380 descriptors.
//! - [`derive_xpub`] — Watch-only receive address derivation from an `xpub`/`tpub`.
//! - [`inspect_address`] — Validate and decode Bitcoin (P2PKH, P2SH, P2WPKH, P2WSH, P2TR,
//!   BIP352 Silent Payment) and Ethereum addresses (`scriptPubKey`, Electrum scripthash).
//! - [`inspect_descriptor`] — BIP380-386 descriptor checksum verification and ranged derivation.
//! - [`compile_vault_policy`] — Taproot vault compiler (Inheritance, Social Recovery via
//!   `OP_CHECKSIGADD`, HTLC) producing BIP341 P2TR addresses, MAST merkle roots, Tapscript ASM,
//!   and verified `ControlBlock`s.
//! - [`inspect_psbt`] — BIP174/BIP370 PSBT decoder (inputs, outputs, fee, signers, witness state).
//! - [`inspect_tx`] — Raw consensus transaction decoder (TXID, WTXID, vsize, weight, RBF).
//! - [`encode_bbqr_qr`] — Coldcard BBQr animated QR framing with pure-Rust vector SVG QR frames.
//! - [`decode_lightning`] — BOLT11 invoice and BOLT12 offer decoder with WASM-safe expiry clock.
//!
//! ## Safety & Security
//!
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Strict bounds checks on untrusted binary/hex/JSON inputs (zero panics).
//! - Zero network access; all cryptography executes locally in WebAssembly memory.
//!
//! ## Example
//!
//! ```rust
//! let json = rustywallet_wasm::inspect_address(
//!     "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
//! )
//! .unwrap();
//! assert!(json.contains("\"address_type\":\"P2TR\""));
//! assert!(json.contains("\"valid\":true"));
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bbqr;
pub mod codec;
pub mod descriptor;
pub mod lightning;
pub mod vault;
pub mod wallet;

use serde::Serialize;
use wasm_bindgen::prelude::*;

fn to_json<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| format!("JSON serialization error: {e}"))
}

/// Generate an ephemeral BIP39 wallet (12/15/18/21/24 words) for `"mainnet"` or `"testnet"`.
///
/// Returns JSON containing the mnemonic, master fingerprint, BIP84 SegWit, BIP86 Taproot,
/// and BIP44 Legacy receive addresses, xpubs, descriptors, and an explicit browser-only
/// educational warning notice.
#[wasm_bindgen]
pub fn generate_wallet(words: u8, network: &str) -> Result<String, String> {
    let out = wallet::generate_wallet_inner(words, network)?;
    to_json(&out)
}

/// Derive a range of watch-only receive addresses (`0/0..count`) from an `xpub` or `tpub`.
///
/// `address_type` accepts `"segwit"` (BIP84), `"taproot"` (BIP86), or `"legacy"` (BIP44).
#[wasm_bindgen]
pub fn derive_xpub(xpub: &str, address_type: &str, count: u32) -> Result<String, String> {
    let out = wallet::derive_xpub_inner(xpub, address_type, count)?;
    to_json(&out)
}

/// Inspect any Bitcoin (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352) or Ethereum address.
///
/// Always returns JSON (`valid: true/false`) with type, network, `scriptPubKey` hex,
/// payload hex, and Electrum scripthash when valid, or an error explanation when invalid.
#[wasm_bindgen]
pub fn inspect_address(address: &str) -> Result<String, String> {
    let out = codec::inspect_address_inner(address);
    to_json(&out)
}

/// Inspect a BIP380-386 output descriptor, verify its checksum, and derive `count` addresses.
#[wasm_bindgen]
pub fn inspect_descriptor(desc: &str, count: u32, network: &str) -> Result<String, String> {
    let out = descriptor::inspect_descriptor_inner(desc, count, network)?;
    to_json(&out)
}

/// Compile a Taproot vault policy JSON (`inheritance`, `social_recovery`, or `htlc`) into a
/// BIP341 P2TR address, `scriptPubKey`, MAST merkle root, leaf scripts, verified `ControlBlock`s,
/// and a standalone SVG address QR code.
#[wasm_bindgen]
pub fn compile_vault_policy(policy_json: &str) -> Result<String, String> {
    let out = vault::compile_vault_policy_inner(policy_json)?;
    to_json(&out)
}

/// Decode a BIP174 (v0) or BIP370 (v2) PSBT from Base64 or hex.
#[wasm_bindgen]
pub fn inspect_psbt(input: &str) -> Result<String, String> {
    let out = codec::inspect_psbt_inner(input)?;
    to_json(&out)
}

/// Decode a raw consensus-serialized Bitcoin transaction (legacy or SegWit) from hex.
#[wasm_bindgen]
pub fn inspect_tx(raw_hex: &str) -> Result<String, String> {
    let out = codec::inspect_tx_inner(raw_hex)?;
    to_json(&out)
}

/// Encode a payload (PSBT, raw TX, JSON, or UTF-8 text) into Coldcard BBQr animated frames
/// with pure-Rust ISO/IEC 18004 SVG QR markup per frame.
#[wasm_bindgen]
pub fn encode_bbqr_qr(
    data: &str,
    file_type: &str,
    encoding: &str,
    max_version: u8,
) -> Result<String, String> {
    let out = bbqr::encode_bbqr_qr_inner(data, file_type, encoding, max_version)?;
    to_json(&out)
}

/// Auto-detect and decode a BOLT11 Lightning invoice or BOLT12 Lightning offer.
#[wasm_bindgen]
pub fn decode_lightning(input: &str) -> Result<String, String> {
    let out = lightning::decode_lightning_inner(input)?;
    to_json(&out)
}
