//! Silent Payment (BIP352) scanning via Electrum backend.
//!
//! This module implements BIP352 Silent Payment scanning using Electrum servers
//! for transaction and prevout retrieval, with a pluggable [`BlockTxSource`]
//! for block-level transaction enumeration.
//!
//! ## Protocol Note on Block Scanning
//!
//! The standard Electrum 1.4 protocol does **not** define an RPC method to list
//! all transaction IDs in a block. Therefore:
//! - Scanning known transactions ([`SilentPaymentScanner::scan_transaction`],
//!   [`SilentPaymentScanner::scan_transactions`],
//!   [`SilentPaymentScanner::scan_address_history`]) works out of the box with
//!   any standard Electrum server (prevout scripts are fetched via
//!   `blockchain.transaction.get`).
//! - Scanning whole blocks ([`SilentPaymentScanner::scan_block`],
//!   [`SilentPaymentScanner::scan_blocks`]) requires attaching a
//!   [`BlockTxSource`] via [`SilentPaymentScanner::with_block_tx_source`]
//!   (such as [`StaticBlockTxSource`] for user-supplied txids, or
//!   `EsploraBlockTxSource` with the `esplora` Cargo feature). Calling
//!   `scan_block` / `scan_blocks` without a configured source returns
//!   [`ElectrumError::Unsupported`].
//!
//! ## Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use rustywallet_electrum::{
//!     ElectrumClient, SilentPaymentScanKey, SilentPaymentScanner, StaticBlockTxSource,
//! };
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = ElectrumClient::new("electrum.blockstream.info").await?;
//!
//!     let scan_key = SilentPaymentScanKey::new(
//!         [1u8; 32], // replace with real 32-byte scan private key
//!         [2u8; 32], // replace with real 32-byte spend private key
//!     )?;
//!
//!     // Option 1: Scan known txids directly over standard Electrum
//!     let scanner = SilentPaymentScanner::new(client, scan_key);
//!     let payments = scanner.scan_transactions(&["<txid>"], 850_000).await?;
//!     for payment in payments {
//!         println!("Found payment: {} sats at {}", payment.amount, payment.outpoint());
//!     }
//!
//!     // Option 2: Attach a BlockTxSource (or EsploraBlockTxSource with feature `esplora`)
//!     // to enable scan_block() / scan_blocks()
//!     let source = Arc::new(
//!         StaticBlockTxSource::new().with_block_height(850_000, vec!["<txid>".to_string()]),
//!     );
//!     let scanner = scanner.with_block_tx_source(source);
//!     let _block_payments = scanner.scan_blocks(850_000, 850_000).await?;
//!
//!     Ok(())
//! }
//! ```

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bitcoin::hashes::{hash160, sha256d, Hash};
use rustywallet_silent::SilentPaymentScanner as CoreScanner;
use serde_json::json;
use zeroize::Zeroize;

use crate::batch::MAX_BATCH_SIZE;
use crate::client::ElectrumClient;
use crate::error::{ElectrumError, Result};

/// BIP341 / BIP352 provably unspendable NUMS point `H` (x-only, 32 bytes).
///
/// Taproot script-path spends whose control block internal key equals
/// `BIP352_NUMS_H` MUST be excluded from BIP352 shared secret derivation.
pub const BIP352_NUMS_H: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// BIP352 per-group recipient scan limit (`K_max = 2323`).
pub const BIP352_K_MAX: usize = 2323;

const TAPROOT_CONTROL_BASE_SIZE: usize = 33;
const TAPROOT_CONTROL_NODE_SIZE: usize = 32;
const TAPROOT_CONTROL_MAX_NODE_COUNT: usize = 128;
const TAPROOT_CONTROL_MAX_SIZE: usize =
    TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT;

/// Boxed future returned by [`BlockTxSource::block_txids`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable source of transaction IDs contained in a Bitcoin block.
///
/// Standard Electrum servers cannot enumerate all txids in a block. Implement
/// this trait (or use [`StaticBlockTxSource`] or the feature-gated
/// `EsploraBlockTxSource`) and attach it via
/// [`SilentPaymentScanner::with_block_tx_source`].
pub trait BlockTxSource: Send + Sync {
    /// Return the list of transaction IDs (lowercase display-order hex) in the
    /// block at `height` with display-order block hash `block_hash`.
    fn block_txids<'a>(
        &'a self,
        height: u32,
        block_hash: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>>>;
}

/// In-memory [`BlockTxSource`] backed by user-supplied transaction ID lists.
///
/// Lookups check `by_hash` (case-insensitive lowercase hex) first, then fall
/// back to `by_height`. Missing blocks return [`ElectrumError::InvalidResponse`]
/// rather than silently returning an empty list.
#[derive(Debug, Default, Clone)]
pub struct StaticBlockTxSource {
    by_height: HashMap<u32, Vec<String>>,
    by_hash: HashMap<String, Vec<String>>,
}

impl StaticBlockTxSource {
    /// Create an empty static block transaction source.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register txids for a specific block height.
    pub fn with_block_height(mut self, height: u32, txids: Vec<String>) -> Self {
        self.by_height.insert(height, txids);
        self
    }

    /// Register txids for a specific display-order block hash (64 hex chars).
    pub fn with_block_hash(mut self, block_hash: impl Into<String>, txids: Vec<String>) -> Self {
        self.by_hash
            .insert(block_hash.into().to_ascii_lowercase(), txids);
        self
    }

    /// Insert txids for a block height.
    pub fn insert_height(&mut self, height: u32, txids: Vec<String>) {
        self.by_height.insert(height, txids);
    }

    /// Insert txids for a block hash.
    pub fn insert_hash(&mut self, block_hash: impl Into<String>, txids: Vec<String>) {
        self.by_hash
            .insert(block_hash.into().to_ascii_lowercase(), txids);
    }
}

impl BlockTxSource for StaticBlockTxSource {
    fn block_txids<'a>(
        &'a self,
        height: u32,
        block_hash: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>>> {
        let key = block_hash.to_ascii_lowercase();
        let res = self
            .by_hash
            .get(&key)
            .or_else(|| self.by_height.get(&height))
            .cloned()
            .ok_or_else(|| {
                ElectrumError::InvalidResponse(format!(
                    "No txids registered in StaticBlockTxSource for height {} (hash {})",
                    height, block_hash
                ))
            });
        Box::pin(async move { res })
    }
}

/// Esplora / Mempool.space REST API [`BlockTxSource`] calling
/// `GET {base_url}/block/{block_hash}/txids`.
///
/// Available when the `esplora` Cargo feature is enabled.
#[cfg(feature = "esplora")]
#[derive(Debug, Clone)]
pub struct EsploraBlockTxSource {
    base_url: String,
    client: reqwest::Client,
    max_response_bytes: usize,
}

#[cfg(feature = "esplora")]
impl EsploraBlockTxSource {
    /// Create a new Esplora/Mempool block txid source targeting `base_url`
    /// (for example `"https://mempool.space/api"` or `"https://blockstream.info/api"`).
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| ElectrumError::ConnectionFailed(format!("HTTP client error: {}", e)))?;
        Self::with_client(base_url, client)
    }

    /// Create a new Esplora/Mempool block txid source with a custom [`reqwest::Client`].
    pub fn with_client(base_url: impl Into<String>, client: reqwest::Client) -> Result<Self> {
        let raw = base_url.into();
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err(ElectrumError::InvalidResponse(format!(
                "Invalid Esplora base URL (must start with http:// or https://): {}",
                trimmed
            )));
        }
        Ok(Self {
            base_url: trimmed,
            client,
            max_response_bytes: crate::transport::MAX_RESPONSE_BYTES,
        })
    }

    /// Create a source pointing at `https://mempool.space/api` (Bitcoin mainnet).
    pub fn mempool_mainnet() -> Result<Self> {
        Self::new("https://mempool.space/api")
    }

    /// Create a source pointing at `https://blockstream.info/api` (Bitcoin mainnet).
    pub fn blockstream_mainnet() -> Result<Self> {
        Self::new("https://blockstream.info/api")
    }

    /// Create a source pointing at `https://mempool.space/testnet/api`.
    pub fn mempool_testnet() -> Result<Self> {
        Self::new("https://mempool.space/testnet/api")
    }

    /// Create a source pointing at `https://mempool.space/signet/api`.
    pub fn mempool_signet() -> Result<Self> {
        Self::new("https://mempool.space/signet/api")
    }

    /// Override the maximum allowed HTTP response body size in bytes.
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Get the configured base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

#[cfg(feature = "esplora")]
impl BlockTxSource for EsploraBlockTxSource {
    fn block_txids<'a>(
        &'a self,
        _height: u32,
        block_hash: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>>> {
        let block_hash_owned = block_hash.to_string();
        Box::pin(async move {
            if !is_valid_hex64(&block_hash_owned) {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Invalid block hash: {}",
                    block_hash_owned
                )));
            }

            let url = format!("{}/block/{}/txids", self.base_url, block_hash_owned);
            let mut resp = self.client.get(&url).send().await.map_err(|e| {
                ElectrumError::ConnectionFailed(format!("Esplora GET {}: {}", url, e))
            })?;

            if !resp.status().is_success() {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Esplora GET {} failed with HTTP {}",
                    url,
                    resp.status()
                )));
            }

            if let Some(len) = resp.content_length() {
                if len as usize > self.max_response_bytes {
                    return Err(ElectrumError::InvalidResponse(format!(
                        "Esplora response exceeds maximum size of {} bytes",
                        self.max_response_bytes
                    )));
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                ElectrumError::ConnectionFailed(format!("Esplora read error: {}", e))
            })? {
                if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                    return Err(ElectrumError::InvalidResponse(format!(
                        "Esplora response exceeds maximum size of {} bytes",
                        self.max_response_bytes
                    )));
                }
                body.extend_from_slice(&chunk);
            }

            let txids: Vec<String> = serde_json::from_slice(&body).map_err(|e| {
                ElectrumError::InvalidResponse(format!("Invalid Esplora txids JSON: {}", e))
            })?;

            for txid in &txids {
                if !is_valid_hex64(txid) {
                    return Err(ElectrumError::InvalidResponse(format!(
                        "Invalid txid returned by Esplora: {}",
                        txid
                    )));
                }
            }

            Ok(txids)
        })
    }
}

#[cfg(feature = "esplora")]
fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Compute the display-order Bitcoin block hash (`dSHA256(header)` reversed)
/// from an 80-byte raw block header encoded as 160 hex characters.
pub fn block_hash_from_header_hex(header_hex: &str) -> Result<String> {
    let header_bytes = hex::decode(header_hex.trim())
        .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid block header hex: {}", e)))?;

    if header_bytes.len() != 80 {
        return Err(ElectrumError::InvalidResponse(format!(
            "Invalid block header length: expected 80 bytes, got {}",
            header_bytes.len()
        )));
    }

    let hash = sha256d::Hash::hash(&header_bytes);
    let mut reversed = *hash.as_byte_array();
    reversed.reverse();
    Ok(hex::encode(reversed))
}

/// Check if a scriptPubKey is a SegWit program with witness version > 1 (`OP_2`..=`OP_16`).
///
/// Per BIP352 v0, any transaction spending at least one SegWit v2+ input MUST
/// be skipped entirely to preserve clean future upgrade semantics.
pub fn is_segwit_v2_or_higher(script: &bitcoin::Script) -> bool {
    let spk = script.as_bytes();
    if spk.len() < 4 || spk.len() > 42 {
        return false;
    }
    let version_op = spk[0];
    let prog_len = spk[1] as usize;
    (0x52..=0x60).contains(&version_op) && prog_len == spk.len() - 2
}

fn is_p2tr_bytes(spk: &[u8]) -> bool {
    spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20
}

fn is_p2wpkh_bytes(spk: &[u8]) -> bool {
    spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14
}

fn is_p2sh_bytes(spk: &[u8]) -> bool {
    spk.len() == 23 && spk[0] == 0xA9 && spk[1] == 0x14 && spk[22] == 0x87
}

fn is_p2pkh_bytes(spk: &[u8]) -> bool {
    spk.len() == 25
        && spk[0] == 0x76
        && spk[1] == 0xA9
        && spk[2] == 0x14
        && spk[23] == 0x88
        && spk[24] == 0xAC
}

fn parse_compressed_pubkey(bytes: &[u8]) -> Option<[u8; 33]> {
    if bytes.len() != 33 || (bytes[0] != 0x02 && bytes[0] != 0x03) {
        return None;
    }
    if secp256k1::PublicKey::from_slice(bytes).is_ok() {
        let mut pk = [0u8; 33];
        pk.copy_from_slice(bytes);
        Some(pk)
    } else {
        None
    }
}

/// Extract an eligible BIP352 input public key (33-byte compressed SEC1) from a
/// transaction input and its corresponding prevout `scriptPubKey`.
///
/// Implements the exact BIP352 input eligibility and key-extraction rules:
/// - **P2TR**: extracts the 32-byte x-only output key from `prevout_spk` (lifted
///   to even Y). Strips an optional BIP341 annex (`0x50`) before checking
///   whether the spend is a script-path spend; skips the input if it is a
///   script-path spend whose control block internal key equals [`BIP352_NUMS_H`]
///   or has an invalid control block size.
/// - **P2WPKH**: extracts the 33-byte compressed public key from the last
///   witness item (must match `HASH160` in `prevout_spk`, uncompressed keys
///   skipped).
/// - **P2SH-P2WPKH**: verifies `scriptSig` pushes a 22-byte P2WPKH redeem
///   script matching `prevout_spk`'s script hash, then extracts the 33-byte
///   compressed public key from the last witness item.
/// - **P2PKH**: searches `scriptSig` backwards with a 33-byte window for a valid
///   compressed public key whose `HASH160` matches the 20-byte hash in
///   `prevout_spk` (handles standard and third-party malleated `scriptSig`s;
///   uncompressed keys are skipped).
/// - All other script types return `None`.
pub fn extract_bip352_input_pubkey(
    input: &bitcoin::TxIn,
    prevout_spk: &bitcoin::Script,
) -> Option<[u8; 33]> {
    let spk = prevout_spk.as_bytes();

    if is_p2tr_bytes(spk) {
        let mut stack: Vec<&[u8]> = input.witness.iter().collect();
        if stack.is_empty() {
            return None;
        }
        // Strip BIP341 annex if present (last stack item starts with 0x50 and stack has >= 2 items)
        if stack.len() > 1 && stack.last().is_some_and(|item| item.first() == Some(&0x50)) {
            stack.pop();
        }
        // If > 1 item remains after annex removal, this is a script-path spend
        if stack.len() > 1 {
            let control_block = *stack.last()?;
            if control_block.len() < TAPROOT_CONTROL_BASE_SIZE
                || control_block.len() > TAPROOT_CONTROL_MAX_SIZE
                || (control_block.len() - TAPROOT_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE
                    != 0
            {
                return None;
            }
            if control_block[1..33] == BIP352_NUMS_H {
                return None;
            }
        }
        // Taproot output key comes from prevout scriptPubKey[2..34], lifted to even-Y
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed[1..].copy_from_slice(&spk[2..34]);
        return parse_compressed_pubkey(&compressed);
    }

    if is_p2wpkh_bytes(spk) {
        if input.witness.len() != 2 {
            return None;
        }
        let pk_bytes = input.witness.last()?;
        let pk = parse_compressed_pubkey(pk_bytes)?;
        let computed = hash160::Hash::hash(&pk);
        if computed.as_byte_array() == &spk[2..22] {
            return Some(pk);
        }
        return None;
    }

    if is_p2sh_bytes(spk) {
        let ss = input.script_sig.as_bytes();
        // P2SH-P2WPKH scriptSig must be a single push of the 22-byte P2WPKH redeemScript:
        // 0x16 0x00 0x14 <20-byte-key-hash>
        if ss.len() != 23 || ss[0] != 0x16 {
            return None;
        }
        let redeem_script = &ss[1..];
        if !is_p2wpkh_bytes(redeem_script) {
            return None;
        }
        let redeem_hash = hash160::Hash::hash(redeem_script);
        if redeem_hash.as_byte_array() != &spk[2..22] {
            return None;
        }
        if input.witness.len() != 2 {
            return None;
        }
        let pk_bytes = input.witness.last()?;
        let pk = parse_compressed_pubkey(pk_bytes)?;
        let pk_hash = hash160::Hash::hash(&pk);
        if pk_hash.as_byte_array() == &redeem_script[2..22] {
            return Some(pk);
        }
        return None;
    }

    if is_p2pkh_bytes(spk) {
        let spk_hash = &spk[3..23];
        let ss = input.script_sig.as_bytes();
        if ss.len() >= 33 {
            // Scan backwards with a 33-byte window per BIP352 so both standard
            // and malleated P2PKH scriptSigs are handled without executing script.
            for end in (33..=ss.len()).rev() {
                let candidate = &ss[end - 33..end];
                if candidate[0] != 0x02 && candidate[0] != 0x03 {
                    continue;
                }
                let h = hash160::Hash::hash(candidate);
                if h.as_byte_array() == spk_hash {
                    if let Some(pk) = parse_compressed_pubkey(candidate) {
                        return Some(pk);
                    }
                }
            }
        }
        return None;
    }

    None
}

/// Scan a decoded Bitcoin transaction offline given the `scriptPubKey` for each
/// input's spent prevout (in the exact order of `tx.input`).
///
/// Enforces all BIP352 v0 transaction eligibility rules:
/// - Skips coinbase transactions and transactions without P2TR outputs
/// - Skips transactions spending any SegWit version > 1 prevout
/// - Extracts eligible input public keys via [`extract_bip352_input_pubkey`]
/// - Uses all transaction outpoints (wire-order txid + vout) for `input_hash`
/// - Caps matched outputs at [`BIP352_K_MAX`] (2323)
/// - Maps each match back to its actual transaction `vout` index and satoshi amount
pub fn scan_transaction_with_prevouts(
    scan_key: &SilentPaymentScanKey,
    labels: &[SilentPaymentLabel],
    tx: &bitcoin::Transaction,
    prevout_scripts: &[bitcoin::ScriptBuf],
    block_height: u64,
) -> Result<Vec<DetectedPayment>> {
    if tx.is_coinbase() || tx.input.is_empty() {
        return Ok(Vec::new());
    }

    if prevout_scripts.len() != tx.input.len() {
        return Err(ElectrumError::InvalidResponse(format!(
            "Prevout script count mismatch: expected {}, got {}",
            tx.input.len(),
            prevout_scripts.len()
        )));
    }

    // Collect (actual tx vout index, 32-byte x-only pubkey, satoshis) for P2TR outputs
    let mut p2tr_outputs: Vec<(u32, [u8; 32], u64)> = Vec::new();
    for (idx, output) in tx.output.iter().enumerate() {
        let spk = output.script_pubkey.as_bytes();
        if is_p2tr_bytes(spk) {
            let vout = u32::try_from(idx).map_err(|_| {
                ElectrumError::InvalidResponse("Transaction output index exceeds u32".into())
            })?;
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&spk[2..34]);
            p2tr_outputs.push((vout, pubkey, output.value.to_sat()));
        }
    }

    if p2tr_outputs.is_empty() {
        return Ok(Vec::new());
    }

    // BIP352 v0: skip entire tx if any input spends SegWit version > 1
    for prevout_spk in prevout_scripts {
        if is_segwit_v2_or_higher(prevout_spk.as_script()) {
            return Ok(Vec::new());
        }
    }

    // Extract eligible input public keys
    let mut input_pubkeys: Vec<[u8; 33]> = Vec::new();
    for (input, prevout_spk) in tx.input.iter().zip(prevout_scripts.iter()) {
        if let Some(pk) = extract_bip352_input_pubkey(input, prevout_spk.as_script()) {
            input_pubkeys.push(pk);
        }
    }

    if input_pubkeys.is_empty() {
        return Ok(Vec::new());
    }

    // BIP352: outpoints for input_hash include ALL inputs of the transaction in wire byte order
    let outpoints: Vec<([u8; 32], u32)> = tx
        .input
        .iter()
        .map(|input| {
            let txid_le = *input.previous_output.txid.as_byte_array();
            (txid_le, input.previous_output.vout)
        })
        .collect();

    let mut core_scanner = CoreScanner::new(scan_key.scan_privkey(), scan_key.spend_privkey())
        .map_err(|e| ElectrumError::InvalidResponse(format!("Scanner error: {}", e)))?;

    for label in labels {
        core_scanner.add_label(label.index());
    }

    let output_pubkeys: Vec<[u8; 32]> = p2tr_outputs.iter().map(|(_, pk, _)| *pk).collect();

    let mut detected = core_scanner
        .scan(&output_pubkeys, &input_pubkeys, &outpoints)
        .map_err(|e| ElectrumError::InvalidResponse(format!("Scan error: {}", e)))?;

    // Enforce BIP352 per-group recipient scan limit K_max = 2323
    if detected.len() > BIP352_K_MAX {
        detected.truncate(BIP352_K_MAX);
    }

    let txid = tx.compute_txid().to_string();
    let mut payments = Vec::with_capacity(detected.len());
    for d in detected {
        let Some(&(vout, _, amount)) = p2tr_outputs.get(d.output_index) else {
            return Err(ElectrumError::InvalidResponse(format!(
                "Detected output index {} out of range",
                d.output_index
            )));
        };

        payments.push(DetectedPayment {
            txid: txid.clone(),
            output_index: vout,
            amount,
            spending_key: d.spending_key,
            label: d.label,
            block_height,
        });
    }

    Ok(payments)
}

/// A detected Silent Payment with all necessary data for spending.
#[derive(Clone)]
pub struct DetectedPayment {
    /// Transaction ID where the payment was found
    pub txid: String,
    /// Output index (`vout`) in the transaction
    pub output_index: u32,
    /// Amount in satoshis
    pub amount: u64,
    /// Spending private key for this output (32 bytes)
    pub spending_key: [u8; 32],
    /// Label index if this was a labeled payment
    pub label: Option<u32>,
    /// Block height where the payment was confirmed
    pub block_height: u64,
}

impl std::fmt::Debug for DetectedPayment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetectedPayment")
            .field("txid", &self.txid)
            .field("output_index", &self.output_index)
            .field("amount", &self.amount)
            .field("spending_key", &"[REDACTED]")
            .field("label", &self.label)
            .field("block_height", &self.block_height)
            .finish()
    }
}

impl Drop for DetectedPayment {
    fn drop(&mut self) {
        self.spending_key.zeroize();
    }
}

impl DetectedPayment {
    /// Get the outpoint string (txid:vout format).
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.output_index)
    }

    /// Check if this payment was to a labeled address.
    pub fn is_labeled(&self) -> bool {
        self.label.is_some()
    }

    /// Check if this payment is confirmed (block_height > 0).
    pub fn is_confirmed(&self) -> bool {
        self.block_height > 0
    }

    /// Get the spending key as a hex string.
    pub fn spending_key_hex(&self) -> String {
        hex::encode(self.spending_key)
    }
}

/// Scan key for Silent Payment detection.
///
/// Contains the scan and spend private keys needed to detect
/// and spend Silent Payments.
#[derive(Clone)]
pub struct SilentPaymentScanKey {
    /// Scan private key (32 bytes)
    scan_privkey: [u8; 32],
    /// Spend private key (32 bytes)
    spend_privkey: [u8; 32],
}

impl SilentPaymentScanKey {
    /// Create a new scan key from private keys.
    ///
    /// # Arguments
    /// * `scan_privkey` - 32-byte scan private key
    /// * `spend_privkey` - 32-byte spend private key
    pub fn new(scan_privkey: [u8; 32], spend_privkey: [u8; 32]) -> Result<Self> {
        // Validate keys by attempting to create a scanner
        CoreScanner::new(&scan_privkey, &spend_privkey)
            .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid keys: {}", e)))?;

        Ok(Self {
            scan_privkey,
            spend_privkey,
        })
    }

    /// Get the scan private key.
    pub fn scan_privkey(&self) -> &[u8; 32] {
        &self.scan_privkey
    }

    /// Get the spend private key.
    pub fn spend_privkey(&self) -> &[u8; 32] {
        &self.spend_privkey
    }
}

impl std::fmt::Debug for SilentPaymentScanKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SilentPaymentScanKey")
            .field("scan_privkey", &"[REDACTED]")
            .field("spend_privkey", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SilentPaymentScanKey {
    fn drop(&mut self) {
        self.scan_privkey.zeroize();
        self.spend_privkey.zeroize();
    }
}

/// Silent Payment label for scanning multiple addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilentPaymentLabel {
    /// Label index
    index: u32,
}

impl SilentPaymentLabel {
    /// Create a new label with the given index.
    pub fn new(index: u32) -> Self {
        Self { index }
    }

    /// Get the label index.
    pub fn index(&self) -> u32 {
        self.index
    }
}

impl From<u32> for SilentPaymentLabel {
    fn from(index: u32) -> Self {
        Self::new(index)
    }
}

/// Silent Payment scanner using Electrum backend.
///
/// Scans transactions and (with a configured [`BlockTxSource`]) blocks for
/// BIP352 Silent Payments addressed to the configured scan key, optionally
/// with labels for multiple addresses.
pub struct SilentPaymentScanner {
    /// Electrum client for blockchain queries
    client: ElectrumClient,
    /// Scan key for payment detection
    scan_key: SilentPaymentScanKey,
    /// Labels to scan for
    labels: Vec<SilentPaymentLabel>,
    /// Optional pluggable source for enumerating txids in a block
    block_tx_source: Option<Arc<dyn BlockTxSource>>,
    /// Request ID counter
    request_id: AtomicU64,
}

impl SilentPaymentScanner {
    /// Create a new Silent Payment scanner.
    ///
    /// Transaction-level scanning (`scan_transaction`, `scan_transactions`,
    /// `scan_address_history`) works immediately. To use `scan_block` or
    /// `scan_blocks`, also attach a [`BlockTxSource`] via
    /// [`Self::with_block_tx_source`].
    pub fn new(client: ElectrumClient, scan_key: SilentPaymentScanKey) -> Self {
        Self {
            client,
            scan_key,
            labels: Vec::new(),
            block_tx_source: None,
            request_id: AtomicU64::new(1),
        }
    }

    /// Attach a pluggable [`BlockTxSource`] to enable `scan_block` / `scan_blocks`.
    pub fn with_block_tx_source(mut self, source: Arc<dyn BlockTxSource>) -> Self {
        self.block_tx_source = Some(source);
        self
    }

    /// Set or replace the [`BlockTxSource`] used for block scanning.
    pub fn set_block_tx_source(&mut self, source: Arc<dyn BlockTxSource>) {
        self.block_tx_source = Some(source);
    }

    /// Add a label for scanning.
    ///
    /// Labels allow detecting payments to multiple addresses derived
    /// from the same Silent Payment address.
    pub fn add_label(&mut self, label: SilentPaymentLabel) {
        self.labels.push(label);
    }

    /// Add multiple labels by index range.
    ///
    /// Adds labels from 0 to count-1.
    pub fn add_labels(&mut self, count: u32) {
        for i in 0..count {
            self.labels.push(SilentPaymentLabel::new(i));
        }
    }

    /// Get the configured labels.
    pub fn labels(&self) -> &[SilentPaymentLabel] {
        &self.labels
    }

    /// Check if a specific label is configured.
    pub fn has_label(&self, index: u32) -> bool {
        self.labels.iter().any(|l| l.index() == index)
    }

    /// Remove a label by index.
    pub fn remove_label(&mut self, index: u32) -> bool {
        if let Some(pos) = self.labels.iter().position(|l| l.index() == index) {
            self.labels.remove(pos);
            true
        } else {
            false
        }
    }

    /// Clear all labels.
    pub fn clear_labels(&mut self) {
        self.labels.clear();
    }

    /// Get the number of configured labels.
    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// Get the next request ID.
    fn next_id(&self) -> u64 {
        self.request_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Fetch the display-order block hash (`dSHA256(header)` reversed) for `height`
    /// via Electrum's `blockchain.block.header` RPC.
    pub async fn get_block_hash(&self, height: u32) -> Result<String> {
        let id = self.next_id();
        let result = self
            .client
            .transport_request(id, "blockchain.block.header", vec![json!(height)])
            .await?;

        let header_hex = result
            .as_str()
            .ok_or_else(|| ElectrumError::InvalidResponse("Expected block header hex".into()))?;

        block_hash_from_header_hex(header_hex)
    }

    /// Scan a range of blocks for Silent Payments.
    ///
    /// Requires a [`BlockTxSource`] configured via [`Self::with_block_tx_source`];
    /// returns [`ElectrumError::Unsupported`] otherwise.
    pub async fn scan_blocks(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<DetectedPayment>> {
        if self.block_tx_source.is_none() {
            return Err(Self::unsupported_block_scan_error());
        }

        let mut all_payments = Vec::new();
        for height in start_height..=end_height {
            let payments = self.scan_block(height).await?;
            all_payments.extend(payments);
        }

        Ok(all_payments)
    }

    /// Scan a single block for Silent Payments.
    ///
    /// Requires a [`BlockTxSource`] configured via [`Self::with_block_tx_source`];
    /// returns [`ElectrumError::Unsupported`] otherwise.
    pub async fn scan_block(&self, height: u32) -> Result<Vec<DetectedPayment>> {
        let source = self
            .block_tx_source
            .as_ref()
            .ok_or_else(Self::unsupported_block_scan_error)?;

        let block_hash = self.get_block_hash(height).await?;
        let txids = source.block_txids(height, &block_hash).await?;

        let mut payments = Vec::new();
        for txid in &txids {
            let tx_payments = self.scan_transaction(txid, u64::from(height)).await?;
            payments.extend(tx_payments);
        }

        Ok(payments)
    }

    /// Scan multiple transactions for Silent Payments.
    pub async fn scan_transactions(
        &self,
        txids: &[&str],
        block_height: u64,
    ) -> Result<Vec<DetectedPayment>> {
        let mut all_payments = Vec::new();

        for txid in txids {
            let payments = self.scan_transaction(txid, block_height).await?;
            all_payments.extend(payments);
        }

        Ok(all_payments)
    }

    /// Scan transactions from address history.
    ///
    /// Fetches transaction history for an address and scans every transaction
    /// in that history for Silent Payments.
    pub async fn scan_address_history(&self, p2tr_address: &str) -> Result<Vec<DetectedPayment>> {
        let history = self.client.get_history(p2tr_address).await?;

        let mut all_payments = Vec::new();
        for tx in history {
            let height = if tx.height > 0 { tx.height as u64 } else { 0 };
            let payments = self.scan_transaction(&tx.txid, height).await?;
            all_payments.extend(payments);
        }

        Ok(all_payments)
    }

    /// Scan a single transaction for Silent Payments.
    ///
    /// Fetches the raw transaction and (when it has P2TR outputs and is not a
    /// coinbase transaction) fetches all unique prevout transactions via
    /// `blockchain.transaction.get` to determine each input's `scriptPubKey`
    /// and apply exact BIP352 input eligibility rules.
    pub async fn scan_transaction(
        &self,
        txid: &str,
        block_height: u64,
    ) -> Result<Vec<DetectedPayment>> {
        let raw_tx = self.client.get_transaction(txid).await?;
        let tx_bytes = hex::decode(raw_tx.trim())
            .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid tx hex: {}", e)))?;
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&tx_bytes)
            .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid tx: {}", e)))?;

        // Fast-path skip before fetching prevouts: coinbase or no P2TR outputs
        if tx.is_coinbase() || tx.input.is_empty() {
            return Ok(Vec::new());
        }
        let has_p2tr_output = tx
            .output
            .iter()
            .any(|o| is_p2tr_bytes(o.script_pubkey.as_bytes()));
        if !has_p2tr_output {
            return Ok(Vec::new());
        }

        // Deduplicate prevout txids to minimize Electrum RPC round-trips
        let mut unique_prev_txids: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for input in &tx.input {
            let prev_txid = input.previous_output.txid.to_string();
            if seen.insert(prev_txid.clone()) {
                unique_prev_txids.push(prev_txid);
            }
        }

        // Fetch prevout transactions in chunks (single request when 1 txid, batch otherwise)
        let mut prev_txs: HashMap<String, bitcoin::Transaction> =
            HashMap::with_capacity(unique_prev_txids.len());
        if unique_prev_txids.len() == 1 {
            let prev_id = &unique_prev_txids[0];
            let raw_prev = self.client.get_transaction(prev_id).await?;
            let prev_tx = decode_raw_tx(&raw_prev)?;
            prev_txs.insert(prev_id.clone(), prev_tx);
        } else {
            for chunk in unique_prev_txids.chunks(MAX_BATCH_SIZE) {
                let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
                let raw_prevs = self.client.get_transactions(&refs).await?;
                for (prev_id, raw_prev) in chunk.iter().zip(raw_prevs) {
                    let prev_tx = decode_raw_tx(&raw_prev)?;
                    prev_txs.insert(prev_id.clone(), prev_tx);
                }
            }
        }

        // Resolve prevout scriptPubKey for each input
        let mut prevout_scripts: Vec<bitcoin::ScriptBuf> = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            let prev_id = input.previous_output.txid.to_string();
            let prev_tx = prev_txs.get(&prev_id).ok_or_else(|| {
                ElectrumError::InvalidResponse(format!("Missing prevout transaction {}", prev_id))
            })?;
            let vout_idx = input.previous_output.vout as usize;
            let prev_output = prev_tx.output.get(vout_idx).ok_or_else(|| {
                ElectrumError::InvalidResponse(format!(
                    "Prevout {}:{} out of bounds (prevout tx has {} outputs)",
                    prev_id,
                    vout_idx,
                    prev_tx.output.len()
                ))
            })?;
            prevout_scripts.push(prev_output.script_pubkey.clone());
        }

        let mut payments = scan_transaction_with_prevouts(
            &self.scan_key,
            &self.labels,
            &tx,
            &prevout_scripts,
            block_height,
        )?;

        // Preserve caller-provided txid string (already canonical lowercase hex for real txs)
        for payment in &mut payments {
            payment.txid = txid.to_string();
        }

        Ok(payments)
    }

    fn unsupported_block_scan_error() -> ElectrumError {
        ElectrumError::Unsupported(
            "Standard Electrum protocol cannot list transaction IDs in a block. \
             Configure a BlockTxSource via SilentPaymentScanner::with_block_tx_source(...) \
             (e.g. StaticBlockTxSource or EsploraBlockTxSource with the `esplora` feature), \
             or scan known txids with scan_transaction()/scan_transactions()."
                .into(),
        )
    }
}

fn decode_raw_tx(raw_hex: &str) -> Result<bitcoin::Transaction> {
    let bytes = hex::decode(raw_hex.trim())
        .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid prevout tx hex: {}", e)))?;
    bitcoin::consensus::deserialize(&bytes)
        .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid prevout tx: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn test_scan_key_creation() {
        let scan_privkey = [1u8; 32];
        let spend_privkey = [2u8; 32];

        let result = SilentPaymentScanKey::new(scan_privkey, spend_privkey);
        assert!(result.is_ok());

        let key = result.unwrap();
        assert_eq!(key.scan_privkey(), &scan_privkey);
        assert_eq!(key.spend_privkey(), &spend_privkey);
    }

    #[test]
    fn test_scan_key_debug_redacts() {
        let key = SilentPaymentScanKey::new([1u8; 32], [2u8; 32]).unwrap();
        let debug = format!("{:?}", key);
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("01010101"));
    }

    #[test]
    fn test_label_creation() {
        let label = SilentPaymentLabel::new(5);
        assert_eq!(label.index(), 5);
    }

    #[test]
    fn test_detected_payment_fields() {
        let payment = DetectedPayment {
            txid: "abc123".to_string(),
            output_index: 0,
            amount: 100000,
            spending_key: [0u8; 32],
            label: Some(1),
            block_height: 800000,
        };

        assert_eq!(payment.txid, "abc123");
        assert_eq!(payment.output_index, 0);
        assert_eq!(payment.amount, 100000);
        assert_eq!(payment.label, Some(1));
        assert_eq!(payment.block_height, 800000);
    }

    #[test]
    fn test_detected_payment_debug_redacts_spending_key() {
        let payment = DetectedPayment {
            txid: "abc123".to_string(),
            output_index: 2,
            amount: 50_000,
            spending_key: [0xABu8; 32],
            label: None,
            block_height: 850_000,
        };
        let debug = format!("{:?}", payment);
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("171")); // 0xAB = 171
        assert!(!debug.contains("abab"));
    }

    #[test]
    fn test_block_hash_from_header_hex_bitcoin_genesis() {
        // Real Bitcoin mainnet genesis block header (80 bytes)
        let genesis_header = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let hash = block_hash_from_header_hex(genesis_header).unwrap();
        assert_eq!(
            hash,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[test]
    fn test_block_hash_from_header_hex_rejects_wrong_length() {
        assert!(matches!(
            block_hash_from_header_hex("010203"),
            Err(ElectrumError::InvalidResponse(_))
        ));
    }

    #[test]
    fn test_segwit_v2_detection() {
        // OP_2 <32 bytes> -> SegWit v2
        let mut v2 = vec![0x52, 0x20];
        v2.extend_from_slice(&[0x11; 32]);
        assert!(is_segwit_v2_or_higher(bitcoin::Script::from_bytes(&v2)));

        // OP_16 <2 bytes> -> SegWit v16
        let v16 = vec![0x60, 0x02, 0xaa, 0xbb];
        assert!(is_segwit_v2_or_higher(bitcoin::Script::from_bytes(&v16)));

        // OP_1 <32 bytes> (P2TR, v1) -> false
        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend_from_slice(&[0x11; 32]);
        assert!(!is_segwit_v2_or_higher(bitcoin::Script::from_bytes(&p2tr)));

        // OP_0 <20 bytes> (P2WPKH, v0) -> false
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x22; 20]);
        assert!(!is_segwit_v2_or_higher(bitcoin::Script::from_bytes(
            &p2wpkh
        )));
    }

    #[tokio::test]
    async fn test_scan_blocks_without_source_returns_unsupported() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });

        let config = crate::types::ClientConfig::tcp("127.0.0.1").with_port(port);
        let client = ElectrumClient::with_config(config).await.unwrap();
        let scan_key = SilentPaymentScanKey::new([1u8; 32], [2u8; 32]).unwrap();
        let scanner = SilentPaymentScanner::new(client, scan_key);

        assert!(matches!(
            scanner.scan_block(800_000).await,
            Err(ElectrumError::Unsupported(_))
        ));
        assert!(matches!(
            scanner.scan_blocks(800_000, 800_005).await,
            Err(ElectrumError::Unsupported(_))
        ));
    }

    #[cfg(feature = "esplora")]
    #[tokio::test]
    async fn test_esplora_block_tx_source_fetches_txids_from_local_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_hash = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
        let txid1 = "11".repeat(32);
        let txid2 = "22".repeat(32);
        let body = format!("[\"{}\",\"{}\"]", txid1, txid2);

        let server_hash = expected_hash.to_string();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req_line = String::new();
            br.read_line(&mut req_line).await.unwrap();
            assert!(
                req_line.starts_with(&format!("GET /api/block/{}/txids ", server_hash)),
                "unexpected request line: {}",
                req_line
            );
            // Drain headers
            loop {
                let mut hdr = String::new();
                br.read_line(&mut hdr).await.unwrap();
                if hdr == "\r\n" || hdr.is_empty() {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            w.write_all(resp.as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        });

        let source = EsploraBlockTxSource::new(format!("http://127.0.0.1:{}/api", port)).unwrap();
        let txids = source.block_txids(0, expected_hash).await.unwrap();
        assert_eq!(txids, vec![txid1, txid2]);
    }

    #[cfg(feature = "esplora")]
    #[tokio::test]
    async fn test_esplora_block_tx_source_rejects_bad_url_and_bad_hash() {
        assert!(matches!(
            EsploraBlockTxSource::new("ftp://example.com/api"),
            Err(ElectrumError::InvalidResponse(_))
        ));

        let source = EsploraBlockTxSource::new("http://127.0.0.1:9/api").unwrap();
        assert!(matches!(
            source.block_txids(0, "../../etc/passwd").await,
            Err(ElectrumError::InvalidResponse(_))
        ));
    }

    #[tokio::test]
    async fn test_scan_transaction_skips_coinbase_without_prevout_rpc() {
        let coinbase_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: bitcoin::ScriptBuf::from_bytes(vec![0x03, 0x01, 0x02, 0x03]),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(312_500_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes({
                    let mut v = vec![0x51, 0x20];
                    v.extend_from_slice(&[0x11; 32]);
                    v
                }),
            }],
        };
        let txid = coinbase_tx.compute_txid().to_string();
        let raw_hex = bitcoin::consensus::encode::serialize_hex(&coinbase_tx);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_txid = txid.clone();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["method"], "blockchain.transaction.get");
            assert_eq!(req["params"][0], server_txid);
            let resp = json!({"jsonrpc": "2.0", "id": req["id"], "result": raw_hex});
            w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
            w.flush().await.unwrap();
            // Do NOT handle any further RPCs: scanner must not try to fetch null prevout
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let config = crate::types::ClientConfig::tcp("127.0.0.1").with_port(port);
        let client = ElectrumClient::with_config(config).await.unwrap();
        let scan_key = SilentPaymentScanKey::new([1u8; 32], [2u8; 32]).unwrap();
        let scanner = SilentPaymentScanner::new(client, scan_key);

        let payments = scanner.scan_transaction(&txid, 850_000).await.unwrap();
        assert!(payments.is_empty());
    }
}
