//! Lightning Network BOLT11 invoice and BOLT12 offer decoding (WASM-safe clock).

use rustywallet_lightning::{Bolt11Invoice, Bolt12Offer};
use serde::{Deserialize, Serialize};

/// Return current Unix epoch seconds safely on both `wasm32` (via `js_sys::Date::now`)
/// and native targets (via `std::time::SystemTime`), never panicking on `wasm32-unknown-unknown`.
fn current_unix_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms > 0.0 {
            (ms / 1000.0) as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Decoded BOLT11 invoice or BOLT12 offer returned by [`decode_lightning_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LightningDecodeOutput {
    /// Decoded BOLT11 Lightning payment request (`lnbc...`, `lntb...`, `lnbcrt...`, `lntbs...`).
    Bolt11 {
        /// Lightning network (`"Mainnet"`, `"Testnet"`, `"Signet"`, `"Regtest"`).
        network: String,
        /// Amount in millisatoshis, if specified.
        #[serde(skip_serializing_if = "Option::is_none")]
        amount_msat: Option<u64>,
        /// Amount in satoshis, if specified.
        #[serde(skip_serializing_if = "Option::is_none")]
        amount_sats: Option<f64>,
        /// 32-byte payment hash hex.
        #[serde(skip_serializing_if = "Option::is_none")]
        payment_hash: Option<String>,
        /// 32-byte payment secret (`s` tag) hex, if present.
        #[serde(skip_serializing_if = "Option::is_none")]
        payment_secret: Option<String>,
        /// Human-readable description (`d` tag), if present.
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// 32-byte description hash (`h` tag) hex, if present.
        #[serde(skip_serializing_if = "Option::is_none")]
        description_hash: Option<String>,
        /// Compressed 33-byte payee node public key hex.
        #[serde(skip_serializing_if = "Option::is_none")]
        payee_pubkey: Option<String>,
        /// Invoice creation Unix timestamp (seconds).
        timestamp: u64,
        /// Invoice expiry duration in seconds.
        expiry_secs: u64,
        /// Computed expiry Unix timestamp (`timestamp + expiry_secs`).
        expires_at: u64,
        /// Whether the invoice is expired relative to the current clock.
        is_expired: bool,
        /// Minimum final CLTV expiry delta (`c` tag).
        min_final_cltv_expiry: u32,
        /// Number of route hints (`r` tags).
        route_hint_count: usize,
        /// Whether the ECDSA invoice signature verifies against `payee_pubkey`.
        signature_valid: bool,
    },
    /// Decoded BOLT12 Lightning offer (`lno1...`).
    Bolt12 {
        /// Deterministic BOLT12 offer ID (32 bytes hex).
        offer_id: String,
        /// Human-readable offer description.
        description: String,
        /// Fixed amount in millisatoshis, if specified.
        #[serde(skip_serializing_if = "Option::is_none")]
        amount_msat: Option<u64>,
        /// Fixed amount in satoshis, if specified.
        #[serde(skip_serializing_if = "Option::is_none")]
        amount_sats: Option<f64>,
        /// Offer issuer metadata, if present.
        #[serde(skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// Compressed 33-byte signing node public key hex, if present.
        #[serde(skip_serializing_if = "Option::is_none")]
        node_id: Option<String>,
        /// Optional absolute Unix expiry timestamp.
        #[serde(skip_serializing_if = "Option::is_none")]
        expiry: Option<u64>,
        /// Whether the offer is expired relative to the current clock.
        is_expired: bool,
        /// Whether the offer supports Bitcoin mainnet.
        supports_mainnet: bool,
        /// Number of blinded route paths embedded in the offer.
        blinded_paths: usize,
        /// Whether the optional BIP340 Schnorr offer signature verifies.
        signature_valid: bool,
    },
}

/// Strip an optional case-insensitive `lightning:` URI prefix and surrounding whitespace.
fn normalize_lightning_input(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("lightning:"))
    {
        trimmed[10..].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

/// Auto-detect and decode either a BOLT11 Lightning invoice or a BOLT12 offer.
pub fn decode_lightning_inner(input: &str) -> Result<LightningDecodeOutput, String> {
    let normalized = normalize_lightning_input(input);
    if normalized.is_empty() {
        return Err("Lightning invoice or offer cannot be empty".to_string());
    }
    if normalized.len() > 16_384 {
        return Err("Lightning input exceeds maximum supported length".to_string());
    }

    let lower = normalized.to_ascii_lowercase();
    let now = current_unix_secs();

    if lower.starts_with("lno1") {
        let offer =
            Bolt12Offer::parse(&normalized).map_err(|e| format!("Invalid BOLT12 offer: {e}"))?;
        let amount_msat = offer.amount().and_then(|a| a.as_msats());
        let expiry = offer.expiry();
        let is_expired = expiry.is_some_and(|exp| now > exp);

        return Ok(LightningDecodeOutput::Bolt12 {
            offer_id: offer.offer_id_hex(),
            description: offer.description().to_string(),
            amount_msat,
            amount_sats: amount_msat.map(|m| m as f64 / 1000.0),
            issuer: offer.issuer().map(ToString::to_string),
            node_id: offer.node_id().map(|pk| hex::encode(pk.serialize())),
            expiry,
            is_expired,
            supports_mainnet: offer.supports_bitcoin_mainnet(),
            blinded_paths: offer.paths().len(),
            signature_valid: offer.validate_signature(),
        });
    }

    let inv =
        Bolt11Invoice::parse(&normalized).map_err(|e| format!("Invalid BOLT11 invoice: {e}"))?;
    let amount_msat = inv.amount_msat();
    let timestamp = inv.timestamp();
    let expiry_secs = inv.expiry();
    let expires_at = timestamp.saturating_add(expiry_secs);
    let is_expired = now > expires_at;

    Ok(LightningDecodeOutput::Bolt11 {
        network: format!("{:?}", inv.network()),
        amount_msat,
        amount_sats: amount_msat.map(|m| m as f64 / 1000.0),
        payment_hash: inv.payment_hash().map(|h| h.to_hex()),
        payment_secret: inv.payment_secret().map(hex::encode),
        description: inv.description().map(ToString::to_string),
        description_hash: inv.description_hash().map(hex::encode),
        payee_pubkey: inv.payee_pubkey().map(hex::encode),
        timestamp,
        expiry_secs,
        expires_at,
        is_expired,
        min_final_cltv_expiry: inv.min_final_cltv_expiry(),
        route_hint_count: inv.route_hints().len(),
        signature_valid: inv.verify_signature(),
    })
}
