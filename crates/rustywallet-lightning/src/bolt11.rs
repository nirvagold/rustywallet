//! BOLT11 invoice parsing, creation, signing, and verification.
//!
//! Implements full BOLT11 Bech32 decoding with checksum verification, 35-bit
//! timestamp extraction, tagged field decoding (`p`, `s`, `d`, `h`, `x`, `c`,
//! `n`, `r`), 65-byte recoverable ECDSA signature verification / payee public key
//! recovery, and signed invoice encoding via [`InvoiceBuilder::build_signed`].

use crate::channel::ShortChannelId;
use crate::error::LightningError;
use crate::node::NodeId;
use crate::payment::PaymentHash;
use crate::route::{RouteHint, RouteHintHop};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Fe32, Fe32IterExt, Hrp};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

// BOLT11 tagged-field 5-bit tag codes (indices into the Bech32 charset)
const TAG_PAYMENT_HASH: u8 = 1; // 'p'
const TAG_ROUTE_HINT: u8 = 3; // 'r'
const TAG_EXPIRY: u8 = 6; // 'x'
const TAG_DESCRIPTION: u8 = 13; // 'd'
const TAG_PAYMENT_SECRET: u8 = 16; // 's'
const TAG_PAYEE_PUBKEY: u8 = 19; // 'n'
const TAG_DESCRIPTION_HASH: u8 = 23; // 'h'
const TAG_MIN_FINAL_CLTV: u8 = 24; // 'c'

const SIGNATURE_FE32_LEN: usize = 104; // 65 bytes * 8 / 5 = 104 five-bit groups
const TIMESTAMP_FE32_LEN: usize = 7; // 35 bits = 7 five-bit groups

/// A parsed and signature-verified BOLT11 invoice.
#[derive(Debug, Clone)]
pub struct Bolt11Invoice {
    /// Human-readable part (lowercase)
    hrp: String,
    /// Decoded invoice fields
    data: InvoiceData,
    /// Raw 65-byte recoverable signature (`r[32] || s[32] || recovery_id[1]`)
    signature: [u8; 65],
    /// Raw invoice string (normalized lowercase)
    raw: String,
}

impl Bolt11Invoice {
    /// Parse and cryptographically verify a BOLT11 invoice string.
    ///
    /// Performs strict BOLT11 validation:
    /// - Rejects mixed-case strings and invalid Bech32 checksums
    /// - Parses network prefix (`lnbcrt`, `lnbc`, `lntbs`, `lntb`) and amount+multiplier
    ///   (rejecting invalid `'p'` pico-BTC amounts that are not multiples of 10)
    /// - Decodes 35-bit timestamp and tagged fields (`p`, `s`, `d`, `h`, `x`, `c`, `n`, `r`)
    /// - Verifies the 65-byte recoverable ECDSA signature and recovers/checks `payee_pubkey`
    pub fn parse(invoice: &str) -> Result<Self, LightningError> {
        let trimmed = invoice.trim();
        if trimmed.is_empty() {
            return Err(LightningError::InvalidInvoice("Empty invoice".into()));
        }

        // CheckedHrpstring verifies Bech32 checksum and rejects mixed case
        let checked = CheckedHrpstring::new::<Bech32>(trimmed)
            .map_err(|e| LightningError::Bech32Error(e.to_string()))?;

        let hrp = checked.hrp().as_str().to_ascii_lowercase();
        if !hrp.starts_with("ln") {
            return Err(LightningError::InvalidInvoice(
                "Invoice must start with 'ln'".into(),
            ));
        }

        // IMPORTANT: check "lnbcrt" before "lnbc" and "lntbs" before "lntb"!
        let (network, amount_str) = if let Some(rest) = hrp.strip_prefix("lnbcrt") {
            (Network::Regtest, rest)
        } else if let Some(rest) = hrp.strip_prefix("lnbc") {
            (Network::Mainnet, rest)
        } else if let Some(rest) = hrp.strip_prefix("lntbs") {
            (Network::Testnet, rest)
        } else if let Some(rest) = hrp.strip_prefix("lntb") {
            (Network::Testnet, rest)
        } else {
            return Err(LightningError::InvalidInvoice(format!(
                "Unknown network prefix: {}",
                hrp
            )));
        };

        let amount_msat = Self::parse_amount_str(amount_str)?;

        let data_fe32: Vec<u8> = checked
            .fe32_iter::<std::iter::Empty<u8>>()
            .map(|fe| fe.to_u8())
            .collect();
        if data_fe32.len() < TIMESTAMP_FE32_LEN + SIGNATURE_FE32_LEN {
            return Err(LightningError::InvalidInvoice(format!(
                "Invoice data too short: {} 5-bit groups (minimum {})",
                data_fe32.len(),
                TIMESTAMP_FE32_LEN + SIGNATURE_FE32_LEN
            )));
        }

        let payload_end = data_fe32.len() - SIGNATURE_FE32_LEN;
        let payload_fe32 = &data_fe32[..payload_end];
        let sig_fe32 = &data_fe32[payload_end..];

        // 1. Decode 35-bit big-endian timestamp
        let timestamp = decode_be_base32_u64(&payload_fe32[..TIMESTAMP_FE32_LEN])?;

        // 2. Decode tagged fields
        let mut payment_hash: Option<PaymentHash> = None;
        let mut payment_secret: Option<[u8; 32]> = None;
        let mut description: Option<String> = None;
        let mut description_hash: Option<[u8; 32]> = None;
        let mut explicit_payee: Option<[u8; 33]> = None;
        let mut expiry: u64 = 3600;
        let mut min_final_cltv_expiry: u32 = 18;
        let mut route_hints: Vec<RouteHint> = Vec::new();

        let mut pos = TIMESTAMP_FE32_LEN;
        while pos < payload_fe32.len() {
            if pos + 3 > payload_fe32.len() {
                return Err(LightningError::InvalidInvoice(
                    "Truncated tagged field header".into(),
                ));
            }
            let tag = payload_fe32[pos];
            let field_len =
                ((payload_fe32[pos + 1] as usize) << 5) | (payload_fe32[pos + 2] as usize);
            pos += 3;

            let end = pos.checked_add(field_len).ok_or_else(|| {
                LightningError::InvalidInvoice("Tagged field length overflow".into())
            })?;
            if end > payload_fe32.len() {
                return Err(LightningError::InvalidInvoice(
                    "Tagged field extends past payload".into(),
                ));
            }
            let field_data = &payload_fe32[pos..end];
            pos = end;

            match tag {
                TAG_PAYMENT_HASH => {
                    if field_len == 52 {
                        let bytes = fe32_to_bytes_truncate(field_data);
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            payment_hash = Some(PaymentHash::from_bytes(arr));
                        }
                    }
                }
                TAG_PAYMENT_SECRET => {
                    if field_len == 52 {
                        let bytes = fe32_to_bytes_truncate(field_data);
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            payment_secret = Some(arr);
                        }
                    }
                }
                TAG_DESCRIPTION => {
                    let bytes = fe32_to_bytes_truncate(field_data);
                    let text = String::from_utf8(bytes).map_err(|_| {
                        LightningError::InvalidInvoice("Invalid UTF-8 in description".into())
                    })?;
                    description = Some(text);
                }
                TAG_DESCRIPTION_HASH => {
                    if field_len == 52 {
                        let bytes = fe32_to_bytes_truncate(field_data);
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            description_hash = Some(arr);
                        }
                    }
                }
                TAG_EXPIRY => {
                    expiry = decode_be_base32_u64(field_data)?;
                }
                TAG_MIN_FINAL_CLTV => {
                    let cltv = decode_be_base32_u64(field_data)?;
                    min_final_cltv_expiry = u32::try_from(cltv).map_err(|_| {
                        LightningError::InvalidInvoice("min_final_cltv_expiry overflows u32".into())
                    })?;
                }
                TAG_PAYEE_PUBKEY => {
                    if field_len == 53 {
                        let bytes = fe32_to_bytes_truncate(field_data);
                        if bytes.len() == 33 {
                            PublicKey::from_slice(&bytes).map_err(|e| {
                                LightningError::InvalidInvoice(format!(
                                    "Invalid payee pubkey: {}",
                                    e
                                ))
                            })?;
                            let mut arr = [0u8; 33];
                            arr.copy_from_slice(&bytes);
                            explicit_payee = Some(arr);
                        }
                    }
                }
                TAG_ROUTE_HINT => {
                    let bytes = fe32_to_bytes_truncate(field_data);
                    if !bytes.is_empty() && bytes.len() % 51 == 0 {
                        let mut hops = Vec::with_capacity(bytes.len() / 51);
                        for chunk in bytes.chunks_exact(51) {
                            let mut pk = [0u8; 33];
                            pk.copy_from_slice(&chunk[0..33]);
                            let scid_raw = u64::from_be_bytes(chunk[33..41].try_into().unwrap());
                            let fee_base_msat =
                                u32::from_be_bytes(chunk[41..45].try_into().unwrap());
                            let fee_proportional_millionths =
                                u32::from_be_bytes(chunk[45..49].try_into().unwrap());
                            let cltv_expiry_delta =
                                u16::from_be_bytes(chunk[49..51].try_into().unwrap());
                            hops.push(RouteHintHop::new(
                                NodeId::from_bytes(pk),
                                ShortChannelId::from_u64(scid_raw),
                                fee_base_msat,
                                fee_proportional_millionths,
                                cltv_expiry_delta,
                            ));
                        }
                        route_hints.push(RouteHint::with_hops(hops));
                    }
                }
                _ => {
                    // Forward-compatible: skip unknown BOLT11 tags
                }
            }
        }

        // 3. Decode 65-byte recoverable signature (104 * 5 = 520 bits = 65 bytes exact)
        let sig_vec = fe32_to_bytes_truncate(sig_fe32);
        if sig_vec.len() != 65 {
            return Err(LightningError::SignatureError(format!(
                "Expected 65-byte signature, got {}",
                sig_vec.len()
            )));
        }
        let mut signature = [0u8; 65];
        signature.copy_from_slice(&sig_vec);

        // 4. Compute BOLT11 signature hash and verify / recover payee pubkey
        let sighash = compute_bolt11_sighash(&hrp, payload_fe32);
        let recovered_pk = recover_pubkey(&sighash, &signature)?;

        if let Some(expected_pk) = explicit_payee {
            if recovered_pk != expected_pk {
                return Err(LightningError::SignatureError(
                    "Signature does not match explicit payee public key ('n' tag)".into(),
                ));
            }
        }

        let data = InvoiceData {
            network,
            amount_msat,
            timestamp,
            expiry,
            payment_hash,
            payment_secret,
            description,
            description_hash,
            payee_pubkey: Some(recovered_pk),
            route_hints,
            min_final_cltv_expiry,
        };

        Ok(Self {
            hrp,
            data,
            signature,
            raw: trimmed.to_ascii_lowercase(),
        })
    }

    /// Parse amount from a full HRP (e.g., `"lnbc1m"`, `"lntb2500u"`, `"lnbc10p"`).
    pub fn parse_amount(hrp: &str) -> Result<Option<u64>, LightningError> {
        let amount_str = if let Some(stripped) = hrp.strip_prefix("lnbcrt") {
            stripped
        } else if let Some(stripped) = hrp.strip_prefix("lnbc") {
            stripped
        } else if let Some(stripped) = hrp.strip_prefix("lntbs") {
            stripped
        } else if let Some(stripped) = hrp.strip_prefix("lntb") {
            stripped
        } else {
            return Err(LightningError::InvalidInvoice(format!(
                "Unknown network prefix: {}",
                hrp
            )));
        };
        Self::parse_amount_str(amount_str)
    }

    /// Parse the numeric + optional multiplier portion of a BOLT11 HRP into millisatoshis.
    fn parse_amount_str(amount_str: &str) -> Result<Option<u64>, LightningError> {
        if amount_str.is_empty() {
            return Ok(None);
        }

        let last = amount_str.as_bytes()[amount_str.len() - 1] as char;
        let (num_str, multiplier_kind) = match last {
            'm' => (&amount_str[..amount_str.len() - 1], AmountUnit::MilliBtc),
            'u' => (&amount_str[..amount_str.len() - 1], AmountUnit::MicroBtc),
            'n' => (&amount_str[..amount_str.len() - 1], AmountUnit::NanoBtc),
            'p' => (&amount_str[..amount_str.len() - 1], AmountUnit::PicoBtc),
            '0'..='9' => (amount_str, AmountUnit::Btc),
            _ => {
                return Err(LightningError::InvalidInvoice(format!(
                    "Invalid amount multiplier in '{}'",
                    amount_str
                )))
            }
        };

        if num_str.is_empty()
            || num_str.starts_with('0')
            || !num_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(LightningError::InvalidInvoice(format!(
                "Invalid amount: {}",
                amount_str
            )));
        }

        let amount: u64 = num_str.parse().map_err(|_| {
            LightningError::InvalidInvoice(format!("Invalid amount: {}", amount_str))
        })?;

        let msat = match multiplier_kind {
            AmountUnit::Btc => amount.checked_mul(100_000_000_000),
            AmountUnit::MilliBtc => amount.checked_mul(100_000_000),
            AmountUnit::MicroBtc => amount.checked_mul(100_000),
            AmountUnit::NanoBtc => amount.checked_mul(100),
            AmountUnit::PicoBtc => {
                // BOLT11: 1 pBTC = 0.1 msat; last digit MUST be 0 (multiple of 10)
                if amount % 10 != 0 {
                    return Err(LightningError::InvalidInvoice(format!(
                        "Sub-millisatoshi pico-BTC amount not allowed by BOLT11: {}",
                        amount_str
                    )));
                }
                Some(amount / 10)
            }
        }
        .ok_or_else(|| {
            LightningError::InvalidInvoice(format!("Amount overflow: {}", amount_str))
        })?;

        Ok(Some(msat))
    }

    /// Verify this invoice's ECDSA signature against its `payee_pubkey`.
    pub fn verify_signature(&self) -> bool {
        let Ok(checked) = CheckedHrpstring::new::<Bech32>(&self.raw) else {
            return false;
        };
        let data_fe32: Vec<u8> = checked
            .fe32_iter::<std::iter::Empty<u8>>()
            .map(|fe| fe.to_u8())
            .collect();
        if data_fe32.len() < TIMESTAMP_FE32_LEN + SIGNATURE_FE32_LEN {
            return false;
        }
        let payload_fe32 = &data_fe32[..data_fe32.len() - SIGNATURE_FE32_LEN];
        let sighash = compute_bolt11_sighash(&self.hrp, payload_fe32);
        match (
            recover_pubkey(&sighash, &self.signature),
            self.data.payee_pubkey,
        ) {
            (Ok(recovered), Some(expected)) => recovered == expected,
            _ => false,
        }
    }

    /// Get the human-readable part (HRP).
    pub fn hrp(&self) -> &str {
        &self.hrp
    }

    /// Get the network.
    pub fn network(&self) -> Network {
        self.data.network
    }

    /// Get the amount in millisatoshis.
    pub fn amount_msat(&self) -> Option<u64> {
        self.data.amount_msat
    }

    /// Get the payment hash.
    pub fn payment_hash(&self) -> Option<&PaymentHash> {
        self.data.payment_hash.as_ref()
    }

    /// Get the payment secret (`s` tag, 32 bytes).
    pub fn payment_secret(&self) -> Option<&[u8; 32]> {
        self.data.payment_secret.as_ref()
    }

    /// Get the description (`d` tag).
    pub fn description(&self) -> Option<&str> {
        self.data.description.as_deref()
    }

    /// Get the description hash (`h` tag).
    pub fn description_hash(&self) -> Option<&[u8; 32]> {
        self.data.description_hash.as_ref()
    }

    /// Get the payee compressed public key (from explicit `n` tag or recovered from signature).
    pub fn payee_pubkey(&self) -> Option<&[u8; 33]> {
        self.data.payee_pubkey.as_ref()
    }

    /// Get the route hints (`r` tags).
    pub fn route_hints(&self) -> &[RouteHint] {
        &self.data.route_hints
    }

    /// Get the minimum final CLTV expiry (`c` tag, default 18).
    pub fn min_final_cltv_expiry(&self) -> u32 {
        self.data.min_final_cltv_expiry
    }

    /// Get the expiry time in seconds (`x` tag, default 3600).
    pub fn expiry(&self) -> u64 {
        self.data.expiry
    }

    /// Get the creation timestamp (Unix seconds).
    pub fn timestamp(&self) -> u64 {
        self.data.timestamp
    }

    /// Get the raw 65-byte recoverable signature (`r || s || rec_id`).
    pub fn signature(&self) -> &[u8; 65] {
        &self.signature
    }

    /// Check if the invoice has expired.
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        now > self.data.timestamp.saturating_add(self.data.expiry)
    }

    /// Get the raw invoice string.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Get the invoice data.
    pub fn data(&self) -> &InvoiceData {
        &self.data
    }
}

#[derive(Clone, Copy)]
enum AmountUnit {
    Btc,
    MilliBtc,
    MicroBtc,
    NanoBtc,
    PicoBtc,
}

/// Invoice data extracted from a BOLT11 invoice.
#[derive(Debug, Clone)]
pub struct InvoiceData {
    /// Network (mainnet, testnet, regtest)
    pub network: Network,
    /// Amount in millisatoshis
    pub amount_msat: Option<u64>,
    /// Creation timestamp (Unix seconds)
    pub timestamp: u64,
    /// Expiry time in seconds
    pub expiry: u64,
    /// Payment hash
    pub payment_hash: Option<PaymentHash>,
    /// Payment secret (32 bytes, `s` tag)
    pub payment_secret: Option<[u8; 32]>,
    /// Description string
    pub description: Option<String>,
    /// Description hash (for long descriptions)
    pub description_hash: Option<[u8; 32]>,
    /// Payee public key
    pub payee_pubkey: Option<[u8; 33]>,
    /// Route hints
    pub route_hints: Vec<RouteHint>,
    /// Minimum final CLTV expiry
    pub min_final_cltv_expiry: u32,
}

/// Lightning Network type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Bitcoin mainnet
    Mainnet,
    /// Bitcoin testnet
    Testnet,
    /// Bitcoin regtest
    Regtest,
}

impl Network {
    /// Get the HRP prefix for this network.
    pub fn hrp_prefix(&self) -> &'static str {
        match self {
            Network::Mainnet => "lnbc",
            Network::Testnet => "lntb",
            Network::Regtest => "lnbcrt",
        }
    }
}

/// Builder for creating BOLT11 invoices.
pub struct InvoiceBuilder {
    network: Network,
    amount_msat: Option<u64>,
    description: Option<String>,
    description_hash: Option<[u8; 32]>,
    payment_hash: Option<PaymentHash>,
    payment_secret: Option<[u8; 32]>,
    timestamp: Option<u64>,
    expiry: u64,
    route_hints: Vec<RouteHint>,
    min_final_cltv_expiry: u32,
}

impl InvoiceBuilder {
    /// Create a new invoice builder.
    pub fn new(network: Network) -> Self {
        Self {
            network,
            amount_msat: None,
            description: None,
            description_hash: None,
            payment_hash: None,
            payment_secret: None,
            timestamp: None,
            expiry: 3600, // 1 hour default
            route_hints: Vec::new(),
            min_final_cltv_expiry: 18,
        }
    }

    /// Set the amount in millisatoshis.
    pub fn amount_msat(mut self, amount: u64) -> Self {
        self.amount_msat = Some(amount);
        self
    }

    /// Set the amount in satoshis.
    pub fn amount_sats(mut self, sats: u64) -> Self {
        self.amount_msat = Some(sats * 1000);
        self
    }

    /// Set the description (`d` tag).
    pub fn description(mut self, desc: &str) -> Self {
        self.description = Some(desc.to_string());
        self
    }

    /// Set the description hash (`h` tag).
    pub fn description_hash(mut self, hash: [u8; 32]) -> Self {
        self.description_hash = Some(hash);
        self
    }

    /// Set the payment hash (`p` tag).
    pub fn payment_hash(mut self, hash: PaymentHash) -> Self {
        self.payment_hash = Some(hash);
        self
    }

    /// Set the payment secret (`s` tag).
    pub fn payment_secret(mut self, secret: [u8; 32]) -> Self {
        self.payment_secret = Some(secret);
        self
    }

    /// Set an explicit Unix timestamp (defaults to current wall-clock time).
    pub fn timestamp(mut self, ts: u64) -> Self {
        self.timestamp = Some(ts);
        self
    }

    /// Set the expiry time in seconds.
    pub fn expiry(mut self, seconds: u64) -> Self {
        self.expiry = seconds;
        self
    }

    /// Add a route hint.
    pub fn route_hint(mut self, hint: RouteHint) -> Self {
        self.route_hints.push(hint);
        self
    }

    /// Set the minimum final CLTV expiry.
    pub fn min_final_cltv_expiry(mut self, blocks: u32) -> Self {
        self.min_final_cltv_expiry = blocks;
        self
    }

    /// Build the unsigned [`InvoiceData`] structure.
    pub fn build(self) -> Result<InvoiceData, LightningError> {
        let payment_hash = self
            .payment_hash
            .ok_or_else(|| LightningError::InvalidInvoice("Payment hash is required".into()))?;

        let timestamp = self.timestamp.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });

        Ok(InvoiceData {
            network: self.network,
            amount_msat: self.amount_msat,
            timestamp,
            expiry: self.expiry,
            payment_hash: Some(payment_hash),
            payment_secret: self.payment_secret,
            description: self.description,
            description_hash: self.description_hash,
            payee_pubkey: None,
            route_hints: self.route_hints,
            min_final_cltv_expiry: self.min_final_cltv_expiry,
        })
    }

    /// Build, sign, and Bech32-encode a complete spec-compliant [`Bolt11Invoice`].
    pub fn build_signed(self, secret_key: &SecretKey) -> Result<Bolt11Invoice, LightningError> {
        let mut data = self.build()?;
        let pubkey = PublicKey::from_secret_key(SECP256K1, secret_key).serialize();
        data.payee_pubkey = Some(pubkey);

        let hrp_str = format_hrp(data.network, data.amount_msat)?;

        // Encode 35-bit timestamp + tagged fields into 5-bit groups
        let mut payload_fe32 = Vec::with_capacity(200);
        encode_be_base32_fixed(&mut payload_fe32, data.timestamp, TIMESTAMP_FE32_LEN)?;

        if let Some(ref ph) = data.payment_hash {
            push_tagged_bytes(&mut payload_fe32, TAG_PAYMENT_HASH, ph.as_bytes())?;
        }
        if let Some(ref ps) = data.payment_secret {
            push_tagged_bytes(&mut payload_fe32, TAG_PAYMENT_SECRET, ps)?;
        }
        if let Some(ref desc) = data.description {
            push_tagged_bytes(&mut payload_fe32, TAG_DESCRIPTION, desc.as_bytes())?;
        } else if let Some(ref dh) = data.description_hash {
            push_tagged_bytes(&mut payload_fe32, TAG_DESCRIPTION_HASH, dh)?;
        } else {
            push_tagged_bytes(&mut payload_fe32, TAG_DESCRIPTION, b"")?;
        }
        if data.expiry != 3600 {
            let exp_fe32 = encode_be_base32_minimal(data.expiry);
            push_tagged_fe32(&mut payload_fe32, TAG_EXPIRY, &exp_fe32)?;
        }
        if data.min_final_cltv_expiry != 18 {
            let cltv_fe32 = encode_be_base32_minimal(data.min_final_cltv_expiry as u64);
            push_tagged_fe32(&mut payload_fe32, TAG_MIN_FINAL_CLTV, &cltv_fe32)?;
        }
        for hint in &data.route_hints {
            let mut raw = Vec::with_capacity(hint.len() * 51);
            for hop in hint.hops() {
                raw.extend_from_slice(hop.src_node_id.as_bytes());
                raw.extend_from_slice(&hop.short_channel_id.as_u64().to_be_bytes());
                raw.extend_from_slice(&hop.fee_base_msat.to_be_bytes());
                raw.extend_from_slice(&hop.fee_proportional_millionths.to_be_bytes());
                raw.extend_from_slice(&hop.cltv_expiry_delta.to_be_bytes());
            }
            push_tagged_bytes(&mut payload_fe32, TAG_ROUTE_HINT, &raw)?;
        }

        // Sign SHA256(hrp || right-padded payload bytes)
        let sighash = compute_bolt11_sighash(&hrp_str, &payload_fe32);
        let msg = Message::from_digest(sighash);
        let rec_sig = SECP256K1.sign_ecdsa_recoverable(&msg, secret_key);
        let (rec_id, compact) = rec_sig.serialize_compact();

        let mut signature = [0u8; 65];
        signature[..64].copy_from_slice(&compact);
        signature[64] = rec_id.to_i32() as u8;

        // Append 104 5-bit signature groups
        let sig_fe32 = bytes_to_fe32_pad_right(&signature);
        debug_assert_eq!(sig_fe32.len(), SIGNATURE_FE32_LEN);

        let mut all_fe32: Vec<Fe32> = Vec::with_capacity(payload_fe32.len() + sig_fe32.len());
        for &v in payload_fe32.iter().chain(sig_fe32.iter()) {
            all_fe32.push(
                Fe32::try_from(v)
                    .map_err(|_| LightningError::Bech32Error("Invalid 5-bit value".into()))?,
            );
        }

        let hrp = Hrp::parse(&hrp_str).map_err(|e| LightningError::Bech32Error(e.to_string()))?;
        let encoded: String = all_fe32
            .into_iter()
            .with_checksum::<Bech32>(&hrp)
            .chars()
            .collect();

        Ok(Bolt11Invoice {
            hrp: hrp_str,
            data,
            signature,
            raw: encoded,
        })
    }
}

/// Format HRP (`prefix` + canonical minimal amount string per BOLT11).
fn format_hrp(network: Network, amount_msat: Option<u64>) -> Result<String, LightningError> {
    let prefix = network.hrp_prefix();
    let Some(msat) = amount_msat else {
        return Ok(prefix.to_string());
    };
    if msat == 0 {
        return Err(LightningError::InvalidInvoice(
            "BOLT11 amount must be > 0 if specified".into(),
        ));
    }
    let amount_part = if msat % 100_000_000_000 == 0 {
        format!("{}", msat / 100_000_000_000)
    } else if msat % 100_000_000 == 0 {
        format!("{}m", msat / 100_000_000)
    } else if msat % 100_000 == 0 {
        format!("{}u", msat / 100_000)
    } else if msat % 100 == 0 {
        format!("{}n", msat / 100)
    } else {
        // 1 msat = 10 pBTC
        let pbtc = msat
            .checked_mul(10)
            .ok_or_else(|| LightningError::InvalidInvoice("Amount overflow".into()))?;
        format!("{}p", pbtc)
    };
    Ok(format!("{}{}", prefix, amount_part))
}

/// Compute BOLT11 signature hash: `SHA256(hrp_bytes || payload_5bit_packed_right_padded)`.
fn compute_bolt11_sighash(hrp: &str, payload_fe32: &[u8]) -> [u8; 32] {
    let packed = fe32_to_bytes_pad_right(payload_fe32);
    let mut hasher = Sha256::new();
    hasher.update(hrp.as_bytes());
    hasher.update(&packed);
    hasher.finalize().into()
}

/// Recover the 33-byte compressed payee public key from a 65-byte BOLT11 signature.
fn recover_pubkey(sighash: &[u8; 32], sig: &[u8; 65]) -> Result<[u8; 33], LightningError> {
    let rec_id = RecoveryId::from_i32(sig[64] as i32)
        .map_err(|e| LightningError::SignatureError(format!("Invalid recovery id: {}", e)))?;
    let rsig = RecoverableSignature::from_compact(&sig[..64], rec_id)
        .map_err(|e| LightningError::SignatureError(format!("Invalid compact signature: {}", e)))?;
    let msg = Message::from_digest(*sighash);
    let pk = SECP256K1
        .recover_ecdsa(&msg, &rsig)
        .map_err(|e| LightningError::SignatureError(format!("Pubkey recovery failed: {}", e)))?;
    Ok(pk.serialize())
}

/// Pack 5-bit groups MSB-first into bytes, dropping any incomplete trailing `< 8` bits.
fn fe32_to_bytes_truncate(groups: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((groups.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &g in groups {
        acc = (acc << 5) | (g as u32 & 0x1f);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

/// Pack 5-bit groups MSB-first into bytes, zero-padding any incomplete trailing byte on the right.
fn fe32_to_bytes_pad_right(groups: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((groups.len() * 5).div_ceil(8));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &g in groups {
        acc = (acc << 5) | (g as u32 & 0x1f);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (8 - bits)) & 0xff) as u8);
    }
    out
}

/// Convert raw bytes into 5-bit groups MSB-first, zero-padding the final group on the right.
fn bytes_to_fe32_pad_right(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 0x1f) as u8);
    }
    out
}

/// Decode a big-endian base-32 integer from 5-bit groups into `u64`.
fn decode_be_base32_u64(groups: &[u8]) -> Result<u64, LightningError> {
    let mut val: u64 = 0;
    for &g in groups {
        val = val
            .checked_mul(32)
            .and_then(|v| v.checked_add((g & 0x1f) as u64))
            .ok_or_else(|| LightningError::InvalidInvoice("Base-32 integer overflow".into()))?;
    }
    Ok(val)
}

/// Encode a `u64` into an exact fixed number of big-endian 5-bit groups.
fn encode_be_base32_fixed(
    out: &mut Vec<u8>,
    mut val: u64,
    len: usize,
) -> Result<(), LightningError> {
    let mut buf = vec![0u8; len];
    for slot in buf.iter_mut().rev() {
        *slot = (val & 0x1f) as u8;
        val >>= 5;
    }
    if val != 0 {
        return Err(LightningError::InvalidInvoice(
            "Timestamp exceeds 35-bit BOLT11 maximum".into(),
        ));
    }
    out.extend_from_slice(&buf);
    Ok(())
}

/// Encode a `u64` into the minimal non-empty big-endian 5-bit representation.
fn encode_be_base32_minimal(mut val: u64) -> Vec<u8> {
    if val == 0 {
        return vec![0];
    }
    let mut out = Vec::new();
    while val > 0 {
        out.push((val & 0x1f) as u8);
        val >>= 5;
    }
    out.reverse();
    out
}

fn push_tagged_fe32(out: &mut Vec<u8>, tag: u8, fe32: &[u8]) -> Result<(), LightningError> {
    if fe32.len() > 1023 {
        return Err(LightningError::InvalidInvoice(
            "Tagged field exceeds 10-bit BOLT11 length limit".into(),
        ));
    }
    out.push(tag & 0x1f);
    out.push(((fe32.len() >> 5) & 0x1f) as u8);
    out.push((fe32.len() & 0x1f) as u8);
    out.extend_from_slice(fe32);
    Ok(())
}

fn push_tagged_bytes(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) -> Result<(), LightningError> {
    let fe32 = bytes_to_fe32_pad_right(bytes);
    push_tagged_fe32(out, tag, &fe32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payment::PaymentPreimage;

    // Official BOLT11 Test Vector #1 (from lightning/bolts/11-payment-encoding.md):
    // Mainnet, no amount, timestamp 1496314658, description "Please consider supporting this project",
    // payment_hash 0001020304050607080900010203040506070809000102030405060708090102,
    // signing pubkey 03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad.
    const OFFICIAL_BOLT11_VECTOR_1: &str = "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq8rkx3yf5tcsyz3d73gafnh3cax9rn449d9p5uxz9ezhhypd0elx87sjle52x86fux2ypatgddc6k63n7erqz25le42c4u4ecky03ylcqca784w";

    #[test]
    fn test_parse_official_bolt11_spec_vector() {
        let parsed = Bolt11Invoice::parse(OFFICIAL_BOLT11_VECTOR_1).unwrap();
        assert_eq!(parsed.network(), Network::Mainnet);
        assert_eq!(parsed.amount_msat(), None);
        assert_eq!(parsed.timestamp(), 1496314658);
        assert_eq!(
            parsed.description(),
            Some("Please consider supporting this project")
        );
        assert_eq!(
            parsed.payment_hash().unwrap().to_hex(),
            "0001020304050607080900010203040506070809000102030405060708090102"
        );
        assert_eq!(
            hex::encode(parsed.payee_pubkey().unwrap()),
            "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad"
        );
        assert!(parsed.verify_signature());
    }

    #[test]
    fn test_sign_and_parse_testnet_and_regtest_invoices() {
        let sk = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
        let expected_pk = PublicKey::from_secret_key(SECP256K1, &sk).serialize();
        let ph = PaymentPreimage::from_bytes([0x11; 32]).payment_hash();
        let secret = [0x22u8; 32];

        // Testnet with amount, description, payment secret, custom expiry/cltv, route hint
        let hint = RouteHint::with_hops(vec![RouteHintHop::new(
            NodeId::from_bytes(expected_pk),
            ShortChannelId::new(750_000, 12, 1),
            1000,
            250,
            40,
        )]);
        let testnet_inv = InvoiceBuilder::new(Network::Testnet)
            .amount_msat(100_000) // 1u
            .description("Coffee on testnet")
            .payment_hash(ph)
            .payment_secret(secret)
            .timestamp(1_700_000_000)
            .expiry(7200)
            .min_final_cltv_expiry(40)
            .route_hint(hint.clone())
            .build_signed(&sk)
            .unwrap();

        assert!(testnet_inv.raw().starts_with("lntb1u1"));
        let reparsed = Bolt11Invoice::parse(testnet_inv.raw()).unwrap();
        assert_eq!(reparsed.network(), Network::Testnet);
        assert_eq!(reparsed.amount_msat(), Some(100_000));
        assert_eq!(reparsed.timestamp(), 1_700_000_000);
        assert_eq!(reparsed.expiry(), 7200);
        assert_eq!(reparsed.min_final_cltv_expiry(), 40);
        assert_eq!(reparsed.description(), Some("Coffee on testnet"));
        assert_eq!(reparsed.payment_hash(), Some(&ph));
        assert_eq!(reparsed.payment_secret(), Some(&secret));
        assert_eq!(reparsed.payee_pubkey(), Some(&expected_pk));
        assert_eq!(reparsed.route_hints(), &[hint]);
        assert!(reparsed.verify_signature());

        // Uppercase BOLT11 must parse identically
        let upper = Bolt11Invoice::parse(&testnet_inv.raw().to_uppercase()).unwrap();
        assert_eq!(upper.payee_pubkey(), Some(&expected_pk));

        // Regtest prefix ("lnbcrt" must NOT be misclassified as Mainnet!)
        let regtest_inv = InvoiceBuilder::new(Network::Regtest)
            .amount_msat(55) // 550p
            .description("Regtest micro-payment")
            .payment_hash(ph)
            .timestamp(1_700_000_123)
            .build_signed(&sk)
            .unwrap();
        assert!(regtest_inv.raw().starts_with("lnbcrt550p1"));
        let reparsed_rt = Bolt11Invoice::parse(regtest_inv.raw()).unwrap();
        assert_eq!(reparsed_rt.network(), Network::Regtest);
        assert_eq!(reparsed_rt.amount_msat(), Some(55));
        assert_eq!(reparsed_rt.payee_pubkey(), Some(&expected_pk));
    }

    #[test]
    fn test_reject_invalid_checksum_and_fake_invoices() {
        // Fake / invalid checksum strings MUST fail
        assert!(Bolt11Invoice::parse("lntb1u1p0xxxx").is_err());

        // Single character flip in official vector breaks Bech32 checksum
        let mut tampered = OFFICIAL_BOLT11_VECTOR_1.to_string();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'q' { 'p' } else { 'q' });
        assert!(Bolt11Invoice::parse(&tampered).is_err());

        // Mixed case must be rejected
        let mixed = format!(
            "{}{}",
            OFFICIAL_BOLT11_VECTOR_1[..10].to_uppercase(),
            &OFFICIAL_BOLT11_VECTOR_1[10..]
        );
        assert!(Bolt11Invoice::parse(&mixed).is_err());
    }

    #[test]
    fn test_parse_amount() {
        assert_eq!(
            Bolt11Invoice::parse_amount("lnbc1m").unwrap(),
            Some(100_000_000)
        );
        assert_eq!(
            Bolt11Invoice::parse_amount("lnbc1u").unwrap(),
            Some(100_000)
        );
        assert_eq!(Bolt11Invoice::parse_amount("lnbc1n").unwrap(), Some(100));
        // 10 pBTC = 1 msat
        assert_eq!(Bolt11Invoice::parse_amount("lnbc10p").unwrap(), Some(1));
        assert_eq!(Bolt11Invoice::parse_amount("lnbc250p").unwrap(), Some(25));
        // Non-multiple of 10 pBTC (sub-msat) MUST be rejected per BOLT11
        assert!(Bolt11Invoice::parse_amount("lnbc1p").is_err());
        assert!(Bolt11Invoice::parse_amount("lnbc15p").is_err());
        // Leading zero and overflow MUST be rejected
        assert!(Bolt11Invoice::parse_amount("lnbc01m").is_err());
        assert!(Bolt11Invoice::parse_amount("lnbc9999999999999999999m").is_err());
        // Regtest amount
        assert_eq!(
            Bolt11Invoice::parse_amount("lnbcrt20u").unwrap(),
            Some(2_000_000)
        );
    }

    #[test]
    fn test_invoice_builder() {
        let preimage = PaymentPreimage::random();
        let payment_hash = preimage.payment_hash();

        let data = InvoiceBuilder::new(Network::Mainnet)
            .amount_sats(10000)
            .description("Test payment")
            .payment_hash(payment_hash)
            .expiry(3600)
            .build()
            .unwrap();

        assert_eq!(data.network, Network::Mainnet);
        assert_eq!(data.amount_msat, Some(10_000_000));
        assert_eq!(data.description, Some("Test payment".to_string()));
    }

    #[test]
    fn test_network_hrp() {
        assert_eq!(Network::Mainnet.hrp_prefix(), "lnbc");
        assert_eq!(Network::Testnet.hrp_prefix(), "lntb");
        assert_eq!(Network::Regtest.hrp_prefix(), "lnbcrt");
    }
}
