//! BOLT12 Offers support.
//!
//! This module implements BOLT12 offers, which provide a more flexible
//! and privacy-preserving way to request payments compared to BOLT11 invoices.
//!
//! ## Features
//!
//! - Parse and encode BOLT12 offer strings
//! - Support for amount, description, expiry, and other fields
//! - Signature validation
//! - Blinded paths for receiver privacy
//!
//! ## Example
//!
//! ```rust,ignore
//! use rustywallet_lightning::bolt12::{Bolt12Offer, OfferBuilder};
//!
//! // Parse an offer
//! let offer = Bolt12Offer::parse("lno1...")?;
//! println!("Amount: {:?}", offer.amount());
//! println!("Description: {}", offer.description());
//!
//! // Create an offer
//! let offer = OfferBuilder::new()
//!     .description("Coffee")
//!     .amount_msats(10_000)
//!     .build()?;
//! println!("Offer: {}", offer.encode());
//! ```

use crate::error::LightningError;
use secp256k1::{Keypair, PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};

/// Bitcoin mainnet genesis block hash in Bitcoin/BOLT12 wire (internal) byte order.
pub const BITCOIN_MAINNET_CHAIN_HASH: [u8; 32] = [
    0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72, 0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7, 0x4f,
    0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c, 0x68, 0xd6, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Amount in an offer (can be fixed or variable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferAmount {
    /// Fixed amount in millisatoshis
    Fixed(u64),
    /// Variable amount (payer chooses)
    Variable,
    /// Currency amount (e.g., USD)
    Currency {
        /// ISO 4217 currency code
        currency: String,
        /// Amount in smallest currency unit
        amount: u64,
    },
}

impl OfferAmount {
    /// Create a fixed amount in millisatoshis.
    pub fn msats(amount: u64) -> Self {
        OfferAmount::Fixed(amount)
    }

    /// Create a variable amount.
    pub fn variable() -> Self {
        OfferAmount::Variable
    }

    /// Create a currency amount.
    pub fn currency(currency: impl Into<String>, amount: u64) -> Self {
        OfferAmount::Currency {
            currency: currency.into(),
            amount,
        }
    }

    /// Check if this is a fixed amount.
    pub fn is_fixed(&self) -> bool {
        matches!(self, OfferAmount::Fixed(_))
    }

    /// Get the fixed amount in millisatoshis, if any.
    pub fn as_msats(&self) -> Option<u64> {
        match self {
            OfferAmount::Fixed(amount) => Some(*amount),
            _ => None,
        }
    }
}

/// A single hop within a BOLT4/BOLT12 [`BlindedPath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedHop {
    /// Blinded node public key (33-byte compressed secp256k1 pubkey)
    pub blinded_node_id: PublicKey,
    /// Encrypted recipient data payload for this hop
    pub encrypted_recipient_data: Vec<u8>,
}

impl BlindedHop {
    /// Create a new blinded hop.
    pub fn new(blinded_node_id: PublicKey, encrypted_recipient_data: Vec<u8>) -> Self {
        Self {
            blinded_node_id,
            encrypted_recipient_data,
        }
    }
}

/// A blinded path for receiver privacy (BOLT4 / BOLT12 TLV 16 `offer_paths`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedPath {
    /// Introduction node public key (`first_node_id`, 33-byte compressed pubkey)
    pub introduction_node: PublicKey,
    /// Blinding point (`first_path_key`, 33-byte compressed pubkey)
    pub blinding_point: PublicKey,
    /// BOLT4 encoded hop list (`num_hops: u8` followed by `num_hops` hops of
    /// `33-byte blinded_node_id || u16 len || encrypted_recipient_data`), or an
    /// opaque payload when constructed directly via [`BlindedPath::new`].
    pub encrypted_data: Vec<u8>,
}

impl BlindedPath {
    /// Create a new blinded path from an introduction node, blinding point, and
    /// encoded hop list (or opaque encrypted hop payload).
    pub fn new(
        introduction_node: PublicKey,
        blinding_point: PublicKey,
        encrypted_data: Vec<u8>,
    ) -> Self {
        Self {
            introduction_node,
            blinding_point,
            encrypted_data,
        }
    }

    /// Create a spec-compliant BOLT4/BOLT12 blinded path from structured [`BlindedHop`] entries.
    pub fn from_hops(
        introduction_node: PublicKey,
        blinding_point: PublicKey,
        hops: &[BlindedHop],
    ) -> Result<Self, LightningError> {
        if hops.is_empty() {
            return Err(LightningError::InvalidFormat(
                "Blinded path must contain at least one hop".into(),
            ));
        }
        let num_hops = u8::try_from(hops.len()).map_err(|_| {
            LightningError::InvalidFormat("Blinded path exceeds maximum of 255 hops".into())
        })?;

        let mut encoded_hops = Vec::new();
        encoded_hops.push(num_hops);
        for hop in hops {
            let data_len = u16::try_from(hop.encrypted_recipient_data.len()).map_err(|_| {
                LightningError::InvalidFormat(
                    "Blinded hop encrypted_recipient_data exceeds 65535 bytes".into(),
                )
            })?;
            encoded_hops.extend_from_slice(&hop.blinded_node_id.serialize());
            encoded_hops.extend_from_slice(&data_len.to_be_bytes());
            encoded_hops.extend_from_slice(&hop.encrypted_recipient_data);
        }

        Ok(Self {
            introduction_node,
            blinding_point,
            encrypted_data: encoded_hops,
        })
    }

    /// Parse the BOLT4/BOLT12 hop list stored in `encrypted_data`.
    pub fn hops(&self) -> Result<Vec<BlindedHop>, LightningError> {
        let (hops, consumed) = parse_blinded_hops(&self.encrypted_data)?;
        if consumed != self.encrypted_data.len() {
            return Err(LightningError::InvalidFormat(
                "Trailing bytes in blinded path hop data".into(),
            ));
        }
        Ok(hops)
    }

    /// Encode this blinded path into BOLT4/BOLT12 TLV 16 wire format.
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), LightningError> {
        out.extend_from_slice(&self.introduction_node.serialize());
        out.extend_from_slice(&self.blinding_point.serialize());

        if self.hops().is_ok() {
            out.extend_from_slice(&self.encrypted_data);
        } else {
            let data_len = u16::try_from(self.encrypted_data.len()).map_err(|_| {
                LightningError::InvalidFormat(
                    "Blinded path encrypted_data exceeds 65535 bytes".into(),
                )
            })?;
            out.push(1); // 1 hop
            out.extend_from_slice(&self.introduction_node.serialize());
            out.extend_from_slice(&data_len.to_be_bytes());
            out.extend_from_slice(&self.encrypted_data);
        }

        Ok(())
    }
}

/// BOLT12 Offer.
///
/// An offer is a static payment request that can be used multiple times.
/// Unlike BOLT11 invoices, offers don't expire and can be reused.
#[derive(Debug, Clone)]
pub struct Bolt12Offer {
    /// Offer ID (hash of the offer)
    offer_id: [u8; 32],
    /// Amount (optional for variable amount offers)
    amount: Option<OfferAmount>,
    /// Human-readable description
    description: String,
    /// BOLT9 feature bitfield (TLV 12 `offer_features`)
    features: Vec<u8>,
    /// Absolute expiry time (Unix timestamp)
    expiry: Option<u64>,
    /// Issuer name/identifier
    issuer: Option<String>,
    /// Node ID of the recipient
    node_id: Option<PublicKey>,
    /// Blinded paths for privacy
    paths: Vec<BlindedPath>,
    /// Supported chains (empty = Bitcoin mainnet only)
    chains: Vec<[u8; 32]>,
    /// Minimum amount in millisatoshis
    min_amount: Option<u64>,
    /// Maximum amount in millisatoshis
    max_amount: Option<u64>,
    /// Quantity supported
    quantity_max: Option<u64>,
    /// Signature over the offer
    signature: Option<[u8; 64]>,
    /// Raw TLV data for encoding
    raw_tlv: Vec<u8>,
}

impl Bolt12Offer {
    /// Parse a BOLT12 offer from a string.
    ///
    /// Per BOLT12, offers use checksumless bech32 (`lno1...`) and may contain
    /// `+` followed by optional ASCII whitespace as line-continuation markers.
    /// Mixed-case strings are rejected.
    pub fn parse(s: &str) -> Result<Self, LightningError> {
        let trimmed = s.trim();

        // Strip BOLT12 '+' continuation markers (and any immediately following whitespace)
        let mut cleaned = String::with_capacity(trimmed.len());
        let mut chars = trimmed.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '+' {
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_whitespace() {
                        chars.next();
                    } else {
                        break;
                    }
                }
            } else {
                cleaned.push(c);
            }
        }

        // Reject mixed case per BOLT12 / Bech32 rules
        let has_lower = cleaned.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = cleaned.bytes().any(|b| b.is_ascii_uppercase());
        if has_lower && has_upper {
            return Err(LightningError::InvalidFormat(
                "Mixed-case BOLT12 offer string".into(),
            ));
        }

        let lower = cleaned.to_ascii_lowercase();
        if !lower.starts_with("lno1") {
            return Err(LightningError::InvalidFormat(
                "BOLT12 offer must start with 'lno1'".into(),
            ));
        }

        // Decode checksumless Bech32 per BOLT12
        let parsed =
            bech32::primitives::decode::CheckedHrpstring::new::<bech32::NoChecksum>(&lower)
                .map_err(|e| {
                    LightningError::InvalidFormat(format!("Bech32 decode error: {}", e))
                })?;

        if parsed.hrp().as_str() != "lno" {
            return Err(LightningError::InvalidFormat(format!(
                "Invalid HRP: expected 'lno', got '{}'",
                parsed.hrp().as_str()
            )));
        }

        let data: Vec<u8> = parsed.byte_iter().collect();

        // Parse TLV stream
        Self::parse_tlv(&data)
    }

    /// Parse TLV data into an offer.
    fn parse_tlv(data: &[u8]) -> Result<Self, LightningError> {
        let mut offer = Bolt12Offer {
            offer_id: [0u8; 32],
            amount: None,
            description: String::new(),
            features: Vec::new(),
            expiry: None,
            issuer: None,
            node_id: None,
            paths: Vec::new(),
            chains: Vec::new(),
            min_amount: None,
            max_amount: None,
            quantity_max: None,
            signature: None,
            raw_tlv: data.to_vec(),
        };

        let mut pos = 0;
        while pos < data.len() {
            // Read type (BigSize)
            let (tlv_type, bytes_read) = read_bigsize(&data[pos..])?;
            pos += bytes_read;

            if pos >= data.len() {
                return Err(LightningError::InvalidFormat(
                    "Truncated TLV record (missing length)".into(),
                ));
            }

            // Read length (BigSize)
            let (tlv_len, bytes_read) = read_bigsize(&data[pos..])?;
            pos += bytes_read;

            let tlv_len_usize = usize::try_from(tlv_len)
                .map_err(|_| LightningError::InvalidFormat("TLV length overflows usize".into()))?;
            let end = pos.checked_add(tlv_len_usize).ok_or_else(|| {
                LightningError::InvalidFormat("TLV length offset overflow".into())
            })?;
            if end > data.len() {
                return Err(LightningError::InvalidFormat(
                    "TLV length exceeds data".into(),
                ));
            }

            let value = &data[pos..end];
            pos = end;

            // Parse known TLV types
            match tlv_type {
                2 => {
                    // chains
                    if value.len() % 32 == 0 {
                        for chunk in value.chunks(32) {
                            let mut chain = [0u8; 32];
                            chain.copy_from_slice(chunk);
                            offer.chains.push(chain);
                        }
                    }
                }
                6 => {
                    // amount (currency)
                    if value.len() >= 3 {
                        let currency = String::from_utf8_lossy(&value[..3]).to_string();
                        if value.len() > 3 {
                            let amount = read_tu64(&value[3..])?;
                            offer.amount = Some(OfferAmount::Currency { currency, amount });
                        }
                    }
                }
                8 => {
                    // amount (msats)
                    let amount = read_tu64(value)?;
                    offer.amount = Some(OfferAmount::Fixed(amount));
                }
                10 => {
                    // description
                    offer.description = String::from_utf8_lossy(value).to_string();
                }
                12 => {
                    // offer_features (BOLT9 big-endian feature bitfield)
                    offer.features = value.to_vec();
                }
                14 => {
                    // absolute_expiry
                    offer.expiry = Some(read_tu64(value)?);
                }
                16 => {
                    // offer_paths (BOLT4/BOLT12 blinded paths)
                    offer.paths = parse_blinded_paths(value)?;
                }
                18 => {
                    // issuer
                    offer.issuer = Some(String::from_utf8_lossy(value).to_string());
                }
                20 => {
                    // quantity_max
                    offer.quantity_max = Some(read_tu64(value)?);
                }
                22 => {
                    // node_id
                    if value.len() == 33 {
                        offer.node_id = PublicKey::from_slice(value).ok();
                    }
                }
                240 => {
                    // signature (BIP340 Schnorr)
                    if value.len() == 64 {
                        let mut sig = [0u8; 64];
                        sig.copy_from_slice(value);
                        offer.signature = Some(sig);
                    }
                }
                _ => {
                    // Unknown TLV - skip
                }
            }
        }

        // Compute offer ID excluding signature TLV range (240..1000)
        offer.offer_id = compute_offer_id(&strip_signature_tlvs(&offer.raw_tlv)?);

        Ok(offer)
    }

    /// Encode the offer to a BOLT12 checksumless bech32 string (`lno1...`).
    pub fn encode(&self) -> String {
        const LNO_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("lno");
        bech32::encode::<bech32::NoChecksum>(LNO_HRP, &self.raw_tlv)
            .unwrap_or_else(|_| String::from("lno1invalid"))
    }

    /// Get the offer ID.
    pub fn offer_id(&self) -> &[u8; 32] {
        &self.offer_id
    }

    /// Get the offer ID as hex string.
    pub fn offer_id_hex(&self) -> String {
        hex::encode(self.offer_id)
    }

    /// Get the amount.
    pub fn amount(&self) -> Option<&OfferAmount> {
        self.amount.as_ref()
    }

    /// Get the description.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Get the raw BOLT9 feature bitfield bytes (TLV 12 `offer_features`).
    pub fn features(&self) -> &[u8] {
        &self.features
    }

    /// Check whether a specific BOLT9 feature bit is set in `offer_features`.
    ///
    /// Bit `0` is the least-significant bit of the rightmost byte (big-endian bit numbering).
    pub fn has_feature(&self, bit: usize) -> bool {
        let byte_from_right = bit / 8;
        let bit_in_byte = bit % 8;
        if byte_from_right >= self.features.len() {
            return false;
        }
        let idx = self.features.len() - 1 - byte_from_right;
        (self.features[idx] & (1u8 << bit_in_byte)) != 0
    }

    /// Get the expiry timestamp.
    pub fn expiry(&self) -> Option<u64> {
        self.expiry
    }

    /// Check if the offer has expired.
    pub fn is_expired(&self) -> bool {
        if let Some(expiry) = self.expiry {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            now > expiry
        } else {
            false
        }
    }

    /// Get the issuer.
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Get the node ID.
    pub fn node_id(&self) -> Option<&PublicKey> {
        self.node_id.as_ref()
    }

    /// Get the blinded paths.
    pub fn paths(&self) -> &[BlindedPath] {
        &self.paths
    }

    /// Get the supported chains.
    pub fn chains(&self) -> &[[u8; 32]] {
        &self.chains
    }

    /// Check if this offer supports Bitcoin mainnet.
    pub fn supports_bitcoin_mainnet(&self) -> bool {
        if self.chains.is_empty() {
            return true; // Empty means Bitcoin mainnet only
        }
        self.chains.contains(&BITCOIN_MAINNET_CHAIN_HASH)
    }

    /// Get the minimum amount.
    pub fn min_amount(&self) -> Option<u64> {
        self.min_amount
    }

    /// Get the maximum amount.
    pub fn max_amount(&self) -> Option<u64> {
        self.max_amount
    }

    /// Get the maximum quantity.
    pub fn quantity_max(&self) -> Option<u64> {
        self.quantity_max
    }

    /// Get the signature.
    pub fn signature(&self) -> Option<&[u8; 64]> {
        self.signature.as_ref()
    }

    /// Validate the BIP340 Schnorr signature over the offer's non-signature TLVs.
    pub fn validate_signature(&self) -> bool {
        let Some(sig_bytes) = &self.signature else {
            return false;
        };
        let Some(node_id) = &self.node_id else {
            return false;
        };

        let Ok(unsigned_tlv) = strip_signature_tlvs(&self.raw_tlv) else {
            return false;
        };
        let digest = compute_signature_digest(&unsigned_tlv);
        let msg = secp256k1::Message::from_digest(digest);
        let (xonly, _) = node_id.x_only_public_key();

        if let Ok(sig) = secp256k1::schnorr::Signature::from_slice(sig_bytes) {
            SECP256K1.verify_schnorr(&sig, &msg, &xonly).is_ok()
        } else {
            false
        }
    }
}

impl std::fmt::Display for Bolt12Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.encode())
    }
}

impl std::str::FromStr for Bolt12Offer {
    type Err = LightningError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Builder for creating BOLT12 offers.
#[derive(Debug, Default)]
pub struct OfferBuilder {
    amount: Option<OfferAmount>,
    description: String,
    features: Vec<u8>,
    expiry: Option<u64>,
    issuer: Option<String>,
    node_id: Option<PublicKey>,
    paths: Vec<BlindedPath>,
    chains: Vec<[u8; 32]>,
    min_amount: Option<u64>,
    max_amount: Option<u64>,
    quantity_max: Option<u64>,
}

impl OfferBuilder {
    /// Create a new offer builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Set the BOLT9 feature bitfield (TLV 12 `offer_features`).
    pub fn features(mut self, features: impl Into<Vec<u8>>) -> Self {
        self.features = features.into();
        self
    }

    /// Set a fixed amount in millisatoshis.
    pub fn amount_msats(mut self, amount: u64) -> Self {
        self.amount = Some(OfferAmount::Fixed(amount));
        self
    }

    /// Set a variable amount (payer chooses).
    pub fn amount_variable(mut self) -> Self {
        self.amount = Some(OfferAmount::Variable);
        self
    }

    /// Set a currency amount.
    pub fn amount_currency(mut self, currency: impl Into<String>, amount: u64) -> Self {
        self.amount = Some(OfferAmount::Currency {
            currency: currency.into(),
            amount,
        });
        self
    }

    /// Set the expiry timestamp.
    pub fn expiry(mut self, timestamp: u64) -> Self {
        self.expiry = Some(timestamp);
        self
    }

    /// Set the expiry relative to now.
    pub fn expires_in(mut self, seconds: u64) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.expiry = Some(now + seconds);
        self
    }

    /// Set the issuer.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Set the node ID.
    pub fn node_id(mut self, node_id: PublicKey) -> Self {
        self.node_id = Some(node_id);
        self
    }

    /// Add a blinded path.
    pub fn add_path(mut self, path: BlindedPath) -> Self {
        self.paths.push(path);
        self
    }

    /// Add a supported chain.
    pub fn add_chain(mut self, chain_hash: [u8; 32]) -> Self {
        self.chains.push(chain_hash);
        self
    }

    /// Set the minimum amount.
    pub fn min_amount(mut self, amount: u64) -> Self {
        self.min_amount = Some(amount);
        self
    }

    /// Set the maximum amount.
    pub fn max_amount(mut self, amount: u64) -> Self {
        self.max_amount = Some(amount);
        self
    }

    /// Set the maximum quantity.
    pub fn quantity_max(mut self, quantity: u64) -> Self {
        self.quantity_max = Some(quantity);
        self
    }

    /// Build the offer.
    pub fn build(self) -> Result<Bolt12Offer, LightningError> {
        if self.description.is_empty() {
            return Err(LightningError::InvalidFormat(
                "Offer must have a description".into(),
            ));
        }

        // Build TLV stream
        let mut tlv = Vec::new();

        // chains (type 2)
        if !self.chains.is_empty() {
            let mut chain_data = Vec::new();
            for chain in &self.chains {
                chain_data.extend_from_slice(chain);
            }
            write_tlv(&mut tlv, 2, &chain_data);
        }

        // amount (type 8)
        if let Some(OfferAmount::Fixed(amount)) = &self.amount {
            write_tlv(&mut tlv, 8, &encode_tu64(*amount));
        }

        // description (type 10)
        write_tlv(&mut tlv, 10, self.description.as_bytes());

        // features (type 12)
        if !self.features.is_empty() {
            write_tlv(&mut tlv, 12, &self.features);
        }

        // absolute_expiry (type 14)
        if let Some(expiry) = self.expiry {
            write_tlv(&mut tlv, 14, &encode_tu64(expiry));
        }

        // paths (type 16)
        if !self.paths.is_empty() {
            let mut path_data = Vec::new();
            for path in &self.paths {
                path.encode_into(&mut path_data)?;
            }
            write_tlv(&mut tlv, 16, &path_data);
        }

        // issuer (type 18)
        if let Some(issuer) = &self.issuer {
            write_tlv(&mut tlv, 18, issuer.as_bytes());
        }

        // quantity_max (type 20)
        if let Some(qty) = self.quantity_max {
            write_tlv(&mut tlv, 20, &encode_tu64(qty));
        }

        // node_id (type 22)
        if let Some(node_id) = &self.node_id {
            write_tlv(&mut tlv, 22, &node_id.serialize());
        }

        let offer_id = compute_offer_id(&tlv);

        Ok(Bolt12Offer {
            offer_id,
            amount: self.amount,
            description: self.description,
            features: self.features,
            expiry: self.expiry,
            issuer: self.issuer,
            node_id: self.node_id,
            paths: self.paths,
            chains: self.chains,
            min_amount: self.min_amount,
            max_amount: self.max_amount,
            quantity_max: self.quantity_max,
            signature: None,
            raw_tlv: tlv,
        })
    }

    /// Build and sign the offer with BIP340 Schnorr (BOLT12).
    ///
    /// Automatically embeds the signer's `node_id` (TLV 22) into the TLV stream
    /// before computing the signing digest so the resulting offer verifies even
    /// after `encode()` / `Bolt12Offer::parse()` round-tripping.
    pub fn build_signed(mut self, secret_key: &SecretKey) -> Result<Bolt12Offer, LightningError> {
        let pubkey = PublicKey::from_secret_key(SECP256K1, secret_key);
        self.node_id = Some(pubkey);
        let mut offer = self.build()?;

        // Sign the BOLT12 digest over non-signature TLVs using BIP340 Schnorr
        let digest = compute_signature_digest(&offer.raw_tlv);
        let msg = secp256k1::Message::from_digest(digest);
        let mut keypair = Keypair::from_secret_key(SECP256K1, secret_key);
        let sig = SECP256K1.sign_schnorr_no_aux_rand(&msg, &keypair);
        keypair.non_secure_erase();

        // Append signature TLV (type 240)
        let sig_bytes = sig.serialize();
        write_tlv(&mut offer.raw_tlv, 240, &sig_bytes);
        offer.signature = Some(sig_bytes);

        Ok(offer)
    }
}

// Helper functions

/// Parse a BOLT4/BOLT12 hop list starting at `data[0]` (`num_hops: u8` followed by `num_hops`
/// `onionmsg_hop` entries). Returns `(hops, bytes_consumed)`.
fn parse_blinded_hops(data: &[u8]) -> Result<(Vec<BlindedHop>, usize), LightningError> {
    if data.is_empty() {
        return Err(LightningError::InvalidFormat(
            "Truncated blinded path (missing hop count)".into(),
        ));
    }

    let num_hops = data[0] as usize;
    if num_hops == 0 {
        return Err(LightningError::InvalidFormat(
            "Blinded path must contain at least one hop".into(),
        ));
    }

    let mut pos = 1usize;
    let mut hops = Vec::with_capacity(num_hops);
    for _ in 0..num_hops {
        if data.len().saturating_sub(pos) < 35 {
            return Err(LightningError::InvalidFormat(
                "Truncated blinded hop header".into(),
            ));
        }
        let blinded_node_id = PublicKey::from_slice(&data[pos..pos + 33]).map_err(|e| {
            LightningError::InvalidFormat(format!("Invalid blinded_node_id pubkey: {}", e))
        })?;
        let enc_len = u16::from_be_bytes([data[pos + 33], data[pos + 34]]) as usize;
        pos += 35;

        let hop_end = pos
            .checked_add(enc_len)
            .ok_or_else(|| LightningError::InvalidFormat("Blinded hop length overflow".into()))?;
        if hop_end > data.len() {
            return Err(LightningError::InvalidFormat(
                "Truncated blinded hop encrypted_recipient_data".into(),
            ));
        }

        hops.push(BlindedHop {
            blinded_node_id,
            encrypted_recipient_data: data[pos..hop_end].to_vec(),
        });
        pos = hop_end;
    }

    Ok((hops, pos))
}

/// Parse one or more concatenated BOLT4/BOLT12 `blinded_path` records from TLV 16 (`offer_paths`).
fn parse_blinded_paths(data: &[u8]) -> Result<Vec<BlindedPath>, LightningError> {
    if data.is_empty() {
        return Err(LightningError::InvalidFormat(
            "Empty offer_paths TLV".into(),
        ));
    }

    let mut paths = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if data.len().saturating_sub(pos) < 67 {
            return Err(LightningError::InvalidFormat(
                "Truncated blinded path header".into(),
            ));
        }
        let introduction_node = PublicKey::from_slice(&data[pos..pos + 33]).map_err(|e| {
            LightningError::InvalidFormat(format!("Invalid introduction_node pubkey: {}", e))
        })?;
        let blinding_point = PublicKey::from_slice(&data[pos + 33..pos + 66]).map_err(|e| {
            LightningError::InvalidFormat(format!("Invalid blinding_point pubkey: {}", e))
        })?;

        let hops_start = pos + 66;
        let (_hops, hops_len) = parse_blinded_hops(&data[hops_start..])?;
        let path_end = hops_start + hops_len;

        paths.push(BlindedPath {
            introduction_node,
            blinding_point,
            encrypted_data: data[hops_start..path_end].to_vec(),
        });
        pos = path_end;
    }

    Ok(paths)
}

/// Read a BigSize value from bytes.
fn read_bigsize(data: &[u8]) -> Result<(u64, usize), LightningError> {
    if data.is_empty() {
        return Err(LightningError::InvalidFormat("Empty BigSize".into()));
    }

    match data[0] {
        0..=0xfc => Ok((data[0] as u64, 1)),
        0xfd => {
            if data.len() < 3 {
                return Err(LightningError::InvalidFormat("Truncated BigSize".into()));
            }
            let val = u16::from_be_bytes([data[1], data[2]]) as u64;
            Ok((val, 3))
        }
        0xfe => {
            if data.len() < 5 {
                return Err(LightningError::InvalidFormat("Truncated BigSize".into()));
            }
            let val = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as u64;
            Ok((val, 5))
        }
        0xff => {
            if data.len() < 9 {
                return Err(LightningError::InvalidFormat("Truncated BigSize".into()));
            }
            let val = u64::from_be_bytes([
                data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
            ]);
            Ok((val, 9))
        }
    }
}

/// Read a truncated u64 (tu64) from bytes.
fn read_tu64(data: &[u8]) -> Result<u64, LightningError> {
    if data.is_empty() {
        return Ok(0);
    }
    if data.len() > 8 {
        return Err(LightningError::InvalidFormat("tu64 too long".into()));
    }

    let mut bytes = [0u8; 8];
    bytes[8 - data.len()..].copy_from_slice(data);
    Ok(u64::from_be_bytes(bytes))
}

/// Encode a u64 as truncated bytes.
fn encode_tu64(val: u64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    bytes[start..].to_vec()
}

/// Write a BigSize value.
fn write_bigsize(out: &mut Vec<u8>, val: u64) {
    if val <= 0xfc {
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xffffffff {
        out.push(0xfe);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Write a TLV record.
fn write_tlv(out: &mut Vec<u8>, tlv_type: u64, value: &[u8]) {
    write_bigsize(out, tlv_type);
    write_bigsize(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// Strip signature TLVs (BOLT12 signature range `240..1000`) from a raw TLV stream.
fn strip_signature_tlvs(tlv: &[u8]) -> Result<Vec<u8>, LightningError> {
    let mut out = Vec::with_capacity(tlv.len());
    let mut pos = 0;
    while pos < tlv.len() {
        let record_start = pos;
        let (tlv_type, n1) = read_bigsize(&tlv[pos..])?;
        pos += n1;
        if pos >= tlv.len() {
            return Err(LightningError::InvalidFormat("Truncated TLV record".into()));
        }
        let (tlv_len, n2) = read_bigsize(&tlv[pos..])?;
        pos += n2;
        let len_usize = usize::try_from(tlv_len)
            .map_err(|_| LightningError::InvalidFormat("TLV length overflows usize".into()))?;
        let end = pos
            .checked_add(len_usize)
            .ok_or_else(|| LightningError::InvalidFormat("TLV offset overflow".into()))?;
        if end > tlv.len() {
            return Err(LightningError::InvalidFormat(
                "TLV length exceeds data".into(),
            ));
        }
        pos = end;

        if !(240..1000).contains(&tlv_type) {
            out.extend_from_slice(&tlv[record_start..end]);
        }
    }
    Ok(out)
}

/// Compute BIP340-style tagged hash `SHA256(SHA256(tag) || SHA256(tag) || data)`.
fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute the offer ID (tagged SHA256 hash of non-signature TLV data).
fn compute_offer_id(unsigned_tlv: &[u8]) -> [u8; 32] {
    tagged_hash(b"lightningoffer_id", unsigned_tlv)
}

/// Compute the BIP340 Schnorr signing digest for a BOLT12 offer's non-signature TLVs.
fn compute_signature_digest(unsigned_tlv: &[u8]) -> [u8; 32] {
    tagged_hash(b"lightningoffersignature", unsigned_tlv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_offer_builder() {
        let offer = OfferBuilder::new()
            .description("Test offer")
            .amount_msats(10_000)
            .build()
            .unwrap();

        assert_eq!(offer.description(), "Test offer");
        assert_eq!(offer.amount().unwrap().as_msats(), Some(10_000));
    }

    #[test]
    fn test_offer_builder_with_expiry() {
        let offer = OfferBuilder::new()
            .description("Expiring offer")
            .expires_in(3600)
            .build()
            .unwrap();

        assert!(offer.expiry().is_some());
        assert!(!offer.is_expired());
    }

    #[test]
    fn test_offer_builder_with_issuer() {
        let offer = OfferBuilder::new()
            .description("Coffee")
            .issuer("Bob's Coffee Shop")
            .build()
            .unwrap();

        assert_eq!(offer.issuer(), Some("Bob's Coffee Shop"));
    }

    #[test]
    fn test_offer_encode_decode() {
        let offer = OfferBuilder::new()
            .description("Test roundtrip")
            .amount_msats(50_000)
            .build()
            .unwrap();

        let encoded = offer.encode();
        assert!(encoded.starts_with("lno1"));

        let decoded = Bolt12Offer::parse(&encoded).unwrap();
        assert_eq!(decoded.description(), "Test roundtrip");
        assert_eq!(decoded.amount().unwrap().as_msats(), Some(50_000));
    }

    #[test]
    fn test_offer_variable_amount() {
        let offer = OfferBuilder::new()
            .description("Donation")
            .amount_variable()
            .build()
            .unwrap();

        assert!(matches!(offer.amount(), Some(OfferAmount::Variable)));
    }

    #[test]
    fn test_offer_id_computation() {
        let offer1 = OfferBuilder::new().description("Offer 1").build().unwrap();

        let offer2 = OfferBuilder::new().description("Offer 2").build().unwrap();

        // Different offers should have different IDs
        assert_ne!(offer1.offer_id(), offer2.offer_id());
    }

    #[test]
    fn test_offer_amount_types() {
        let fixed = OfferAmount::msats(1000);
        assert!(fixed.is_fixed());
        assert_eq!(fixed.as_msats(), Some(1000));

        let variable = OfferAmount::variable();
        assert!(!variable.is_fixed());
        assert_eq!(variable.as_msats(), None);

        let currency = OfferAmount::currency("USD", 100);
        assert!(!currency.is_fixed());
    }

    #[test]
    fn test_empty_description_fails() {
        let result = OfferBuilder::new().build();
        assert!(result.is_err());
    }

    #[test]
    fn test_bitcoin_mainnet_support() {
        let offer = OfferBuilder::new()
            .description("Bitcoin offer")
            .build()
            .unwrap();

        // Empty chains means Bitcoin mainnet only
        assert!(offer.supports_bitcoin_mainnet());
    }

    fn test_pubkey(byte: u8) -> PublicKey {
        let sk = SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::from_secret_key(SECP256K1, &sk)
    }

    #[test]
    fn test_bolt12_features_tlv12_roundtrip() {
        // Set feature bits 0 (LSB of rightmost byte) and 9 (bit 1 of second byte from right)
        let features = vec![0b0000_0010, 0b0000_0001];
        let offer = OfferBuilder::new()
            .description("Feature offer")
            .features(features.clone())
            .build()
            .unwrap();

        assert_eq!(offer.features(), features.as_slice());
        assert!(offer.has_feature(0));
        assert!(!offer.has_feature(1));
        assert!(offer.has_feature(9));
        assert!(!offer.has_feature(8));
        assert!(!offer.has_feature(64));

        let encoded = offer.encode();
        let decoded = Bolt12Offer::parse(&encoded).unwrap();
        assert_eq!(decoded.features(), features.as_slice());
        assert!(decoded.has_feature(0));
        assert!(decoded.has_feature(9));
        assert!(!decoded.has_feature(1));
        assert_eq!(decoded.offer_id(), offer.offer_id());
    }

    #[test]
    fn test_bolt12_blinded_paths_tlv16_roundtrip_and_signed() {
        let intro1 = test_pubkey(0x11);
        let blind1 = test_pubkey(0x22);
        let hop1a = BlindedHop::new(test_pubkey(0x33), vec![0xaa, 0xbb, 0xcc]);
        let hop1b = BlindedHop::new(test_pubkey(0x44), vec![0xde, 0xad, 0xbe, 0xef]);
        let path1 =
            BlindedPath::from_hops(intro1, blind1, &[hop1a.clone(), hop1b.clone()]).unwrap();

        let intro2 = test_pubkey(0x55);
        let blind2 = test_pubkey(0x66);
        let hop2 = BlindedHop::new(test_pubkey(0x77), vec![0x01, 0x02]);
        let path2 = BlindedPath::from_hops(intro2, blind2, std::slice::from_ref(&hop2)).unwrap();

        let sk = SecretKey::from_slice(&[0x88; 32]).unwrap();
        let offer = OfferBuilder::new()
            .description("Blinded offer")
            .amount_msats(42_000)
            .features(vec![0x01, 0x04])
            .add_path(path1.clone())
            .add_path(path2.clone())
            .build_signed(&sk)
            .unwrap();

        assert!(offer.validate_signature());

        let encoded = offer.encode();
        let decoded = Bolt12Offer::parse(&encoded).unwrap();

        assert!(decoded.validate_signature());
        assert_eq!(decoded.offer_id(), offer.offer_id());
        assert_eq!(decoded.features(), &[0x01, 0x04]);
        assert_eq!(decoded.paths().len(), 2);

        assert_eq!(decoded.paths()[0], path1);
        assert_eq!(decoded.paths()[0].hops().unwrap(), vec![hop1a, hop1b]);
        assert_eq!(decoded.paths()[1], path2);
        assert_eq!(decoded.paths()[1].hops().unwrap(), vec![hop2]);
    }

    #[test]
    fn test_bolt12_blinded_path_legacy_new_roundtrip() {
        let intro = test_pubkey(0x12);
        let blind = test_pubkey(0x34);
        let path = BlindedPath::new(intro, blind, vec![0x99, 0x88, 0x77]);

        let offer = OfferBuilder::new()
            .description("Legacy path")
            .add_path(path)
            .build()
            .unwrap();

        let decoded = Bolt12Offer::parse(&offer.encode()).unwrap();
        assert_eq!(decoded.paths().len(), 1);
        assert_eq!(decoded.paths()[0].introduction_node, intro);
        assert_eq!(decoded.paths()[0].blinding_point, blind);
        let hops = decoded.paths()[0].hops().unwrap();
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].encrypted_recipient_data, vec![0x99, 0x88, 0x77]);
    }

    #[test]
    fn test_bolt12_malformed_paths_tlv16_rejected() {
        let make_offer_with_tlv16 = |tlv16_val: &[u8]| -> Result<Bolt12Offer, LightningError> {
            let mut tlv = Vec::new();
            write_tlv(&mut tlv, 10, b"Bad paths");
            write_tlv(&mut tlv, 16, tlv16_val);
            Bolt12Offer::parse_tlv(&tlv)
        };

        // Empty TLV 16
        assert!(make_offer_with_tlv16(&[]).is_err());

        // Truncated header (< 67 bytes)
        assert!(make_offer_with_tlv16(&[0u8; 40]).is_err());

        // Invalid introduction pubkey
        let mut bad_intro = vec![0u8; 67];
        bad_intro[66] = 1;
        assert!(make_offer_with_tlv16(&bad_intro).is_err());

        // Valid pubkeys but num_hops == 0
        let mut zero_hops = Vec::new();
        zero_hops.extend_from_slice(&test_pubkey(0x01).serialize());
        zero_hops.extend_from_slice(&test_pubkey(0x02).serialize());
        zero_hops.push(0);
        assert!(make_offer_with_tlv16(&zero_hops).is_err());

        // Valid header, num_hops == 1, truncated encrypted data
        let mut trunc_hop = Vec::new();
        trunc_hop.extend_from_slice(&test_pubkey(0x01).serialize());
        trunc_hop.extend_from_slice(&test_pubkey(0x02).serialize());
        trunc_hop.push(1);
        trunc_hop.extend_from_slice(&test_pubkey(0x03).serialize());
        trunc_hop.extend_from_slice(&10u16.to_be_bytes()); // claims 10 bytes
        trunc_hop.extend_from_slice(&[0xaa, 0xbb]); // only 2 bytes present
        assert!(make_offer_with_tlv16(&trunc_hop).is_err());
    }
}
