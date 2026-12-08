//! Transport-agnostic multi-party signing coordinator protocol.
//!
//! Orchestrates collaborative signing sessions across three Bitcoin multisig schemes:
//!
//! - **ECDSA Multisig** (`P2SH`, `P2WSH`, `P2SH-P2WSH`) — 1-round M-of-N signing
//! - **MuSig2 (BIP327)** — 2-round N-of-N Schnorr signing (including Taproot tweaked keys)
//! - **FROST** — 2-round T-of-N threshold Schnorr signing (including Taproot tweaked keys)
//!
//! Every partial signature is cryptographically verified on arrival before being
//! accepted into the session, enabling immediate blame attribution
//! ([`MultisigError::MaliciousSigner`]) without waiting for final aggregation.
//! All wire envelopes ([`CoordinatorMessage`]) derive `Serialize`/`Deserialize` so
//! applications can transport them over HTTP, WebSockets, Nostr, Tor, or QR codes.

use crate::address::MultisigWallet;
use crate::combiner::combine_signatures;
use crate::error::{MultisigError, Result};
use crate::signer::{sighash_type, verify_der_ecdsa, PartialSignature};
use rand::rngs::OsRng;
use rand::RngCore;
use rustywallet_frost::aggregation::{aggregate as frost_aggregate, verify_signature_share};
use rustywallet_frost::prelude::{
    CommitmentShare, Identifier, PublicKeyPackage, SignatureShare, SigningCommitments,
};
use rustywallet_frost::verification::verify as frost_verify;
use rustywallet_musig::signing::{
    aggregate_partial_signatures_with_msg, verify_partial_signature as musig_verify_partial,
    verify_signature_slice as musig_verify_sig, PartialSignature as MusigPartialSignature,
};
use rustywallet_musig::{AggregatedNonce, KeyAggContext, PublicNonce};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// Unique 32-byte identifier for a coordinator signing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId([u8; 32]);

impl SessionId {
    /// Generate a cryptographically random session ID using `OsRng`.
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Construct from raw 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as lowercase 64-character hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse from a 64-character hex string.
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| {
            MultisigError::CoordinatorError(format!("Invalid session ID hex: {}", e))
        })?;
        if bytes.len() != 32 {
            return Err(MultisigError::CoordinatorError(format!(
                "Invalid session ID length: expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for SessionId {
    type Err = MultisigError;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_hex(s)
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Output script type for ECDSA multisig sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EcdsaScriptType {
    /// Legacy P2SH (`scriptSig` only)
    P2sh,
    /// Native SegWit P2WSH (`witness` only)
    P2wsh,
    /// Nested SegWit P2SH-P2WSH (`scriptSig` + `witness`)
    P2shP2wsh,
}

/// Signing scheme identifier included in wire messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchemeKind {
    /// Traditional M-of-N ECDSA multisig
    EcdsaMultisig { script_type: EcdsaScriptType },
    /// BIP327 N-of-N MuSig2 Schnorr multisig
    MuSig2,
    /// T-of-N FROST threshold Schnorr multisig
    Frost,
}

/// Lifecycle state of a [`CoordinatorSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    /// Session created and awaiting Round 1 nonce commitments (MuSig2 / FROST)
    CollectingNonces,
    /// Nonces locked (or 1-round ECDSA); awaiting partial signatures
    CollectingSignatures,
    /// Quorum of verified partial signatures collected; ready to finalize
    ReadyToFinalize,
    /// Final signature / spending script produced
    Finalized,
    /// Session explicitly aborted
    Aborted { reason: String },
    /// Session exceeded its expiration timestamp
    Expired,
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionState::CollectingNonces => write!(f, "CollectingNonces"),
            SessionState::CollectingSignatures => write!(f, "CollectingSignatures"),
            SessionState::ReadyToFinalize => write!(f, "ReadyToFinalize"),
            SessionState::Finalized => write!(f, "Finalized"),
            SessionState::Aborted { reason } => write!(f, "Aborted({})", reason),
            SessionState::Expired => write!(f, "Expired"),
        }
    }
}

/// Transport-agnostic wire message exchanged between coordinator and signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoordinatorMessage {
    /// Broadcast by coordinator to announce a new signing session.
    SessionProposal {
        session_id: SessionId,
        scheme: SchemeKind,
        message_hex: String,
        threshold: usize,
        total_participants: usize,
        created_at: u64,
        expires_at: Option<u64>,
    },
    /// Round 1 nonce commitment sent by a signer (66 bytes hex for MuSig2 or FROST).
    NonceCommitment {
        session_id: SessionId,
        signer_id: u32,
        commitment_hex: String,
    },
    /// Round 2 (or 1-round ECDSA) partial signature sent by a signer.
    PartialSignature {
        session_id: SessionId,
        signer_id: u32,
        signature_hex: String,
    },
    /// Broadcast by coordinator once the final signature or witness/scriptSig is produced.
    SessionFinalized {
        session_id: SessionId,
        scheme: SchemeKind,
        /// Final 64-byte Schnorr signature hex (MuSig2/FROST) or P2SH scriptSig hex (ECDSA)
        primary_hex: String,
        /// Final witness stack items in hex (for P2WSH / P2SH-P2WSH ECDSA)
        witness_hex: Option<Vec<String>>,
    },
    /// Broadcast by coordinator when a session is aborted (optionally naming a misbehaving signer).
    SessionAborted {
        session_id: SessionId,
        reason: String,
        blamed_signer: Option<u32>,
    },
}

impl CoordinatorMessage {
    /// Serialize this message to a JSON string.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| MultisigError::CoordinatorError(format!("JSON serialize failed: {}", e)))
    }

    /// Deserialize a message from a JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json)
            .map_err(|e| MultisigError::CoordinatorError(format!("JSON deserialize failed: {}", e)))
    }

    /// Return the session ID carried by this message.
    pub fn session_id(&self) -> SessionId {
        match self {
            CoordinatorMessage::SessionProposal { session_id, .. }
            | CoordinatorMessage::NonceCommitment { session_id, .. }
            | CoordinatorMessage::PartialSignature { session_id, .. }
            | CoordinatorMessage::SessionFinalized { session_id, .. }
            | CoordinatorMessage::SessionAborted { session_id, .. } => *session_id,
        }
    }
}

/// Cryptographic artifact produced when a coordinator session finalizes.
#[derive(Debug, Clone)]
pub enum FinalizedResult {
    /// Finalized ECDSA multisig spend material.
    Ecdsa {
        script_type: EcdsaScriptType,
        /// Non-`None` for `P2sh` and `P2shP2wsh`.
        script_sig: Option<Vec<u8>>,
        /// Non-`None` for `P2wsh` and `P2shP2wsh`.
        witness: Option<Vec<Vec<u8>>>,
        /// Accepted partial signatures sorted by key index.
        signatures: Vec<PartialSignature>,
    },
    /// Finalized 64-byte BIP340 Schnorr signature (MuSig2 or FROST).
    Schnorr { signature: [u8; 64] },
}

enum SchemeState {
    Ecdsa {
        wallet: MultisigWallet,
        script_type: EcdsaScriptType,
        sighash: [u8; 32],
        partial_sigs: BTreeMap<usize, PartialSignature>,
    },
    MuSig2 {
        key_agg: KeyAggContext,
        public_nonces: BTreeMap<usize, PublicNonce>,
        agg_nonce: Option<Box<AggregatedNonce>>,
        partial_sigs: BTreeMap<usize, MusigPartialSignature>,
    },
    Frost {
        public_key_package: PublicKeyPackage,
        /// Number of signers to collect nonces from before auto-locking Round 1
        nonce_quorum: usize,
        commitments: BTreeMap<u32, SigningCommitments>,
        locked_commitments: Vec<CommitmentShare>,
        partial_sigs: BTreeMap<u32, SignatureShare>,
    },
}

/// Stateful multi-party signing coordinator for ECDSA, MuSig2, and FROST.
pub struct CoordinatorSession {
    id: SessionId,
    state: SessionState,
    message: Vec<u8>,
    created_at: u64,
    expires_at: Option<u64>,
    blamed_signers: Vec<u32>,
    scheme: SchemeState,
}

impl CoordinatorSession {
    /// Start a 1-round ECDSA multisig coordinator session.
    ///
    /// Signer IDs are the sorted key indices `0..wallet.config.total()`.
    pub fn new_ecdsa(
        wallet: MultisigWallet,
        script_type: EcdsaScriptType,
        sighash: [u8; 32],
        now_unix: u64,
        timeout_secs: Option<u64>,
    ) -> Self {
        Self {
            id: SessionId::random(),
            state: SessionState::CollectingSignatures,
            message: sighash.to_vec(),
            created_at: now_unix,
            expires_at: timeout_secs.map(|t| now_unix.saturating_add(t)),
            blamed_signers: Vec::new(),
            scheme: SchemeState::Ecdsa {
                wallet,
                script_type,
                sighash,
                partial_sigs: BTreeMap::new(),
            },
        }
    }

    /// Start a 2-round BIP327 MuSig2 coordinator session.
    ///
    /// Signer IDs are the signer indices `0..key_agg.num_signers()`.
    pub fn new_musig2(
        key_agg: KeyAggContext,
        message: Vec<u8>,
        now_unix: u64,
        timeout_secs: Option<u64>,
    ) -> Result<Self> {
        if key_agg.num_signers() == 0 {
            return Err(MultisigError::CoordinatorError(
                "MuSig2 KeyAggContext has no signers".to_string(),
            ));
        }
        Ok(Self {
            id: SessionId::random(),
            state: SessionState::CollectingNonces,
            message,
            created_at: now_unix,
            expires_at: timeout_secs.map(|t| now_unix.saturating_add(t)),
            blamed_signers: Vec::new(),
            scheme: SchemeState::MuSig2 {
                key_agg,
                public_nonces: BTreeMap::new(),
                agg_nonce: None,
                partial_sigs: BTreeMap::new(),
            },
        })
    }

    /// Start a 2-round FROST threshold coordinator session.
    ///
    /// Signer IDs are the participant [`Identifier`] values (`>= 1`).
    /// By default, Round 1 automatically locks once `threshold` commitments arrive;
    /// call [`Self::with_frost_quorum`] to collect commitments from more than `threshold` signers.
    pub fn new_frost(
        public_key_package: PublicKeyPackage,
        message: Vec<u8>,
        now_unix: u64,
        timeout_secs: Option<u64>,
    ) -> Self {
        let threshold = public_key_package.threshold();
        Self {
            id: SessionId::random(),
            state: SessionState::CollectingNonces,
            message,
            created_at: now_unix,
            expires_at: timeout_secs.map(|t| now_unix.saturating_add(t)),
            blamed_signers: Vec::new(),
            scheme: SchemeState::Frost {
                public_key_package,
                nonce_quorum: threshold,
                commitments: BTreeMap::new(),
                locked_commitments: Vec::new(),
                partial_sigs: BTreeMap::new(),
            },
        }
    }

    /// Configure how many FROST signers must submit commitments before Round 1 locks automatically.
    pub fn with_frost_quorum(mut self, quorum: usize) -> Result<Self> {
        match &mut self.scheme {
            SchemeState::Frost {
                public_key_package,
                nonce_quorum,
                ..
            } => {
                let threshold = public_key_package.threshold();
                let total = public_key_package.verification_shares().len();
                if quorum < threshold || quorum > total {
                    return Err(MultisigError::CoordinatorError(format!(
                        "FROST nonce quorum {} must be in {}..={}",
                        quorum, threshold, total
                    )));
                }
                *nonce_quorum = quorum;
                Ok(self)
            }
            _ => Err(MultisigError::CoordinatorError(
                "with_frost_quorum is only valid for FROST sessions".to_string(),
            )),
        }
    }

    /// Return the unique session identifier.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Return the current session state.
    pub fn state(&self) -> &SessionState {
        &self.state
    }

    /// Return the scheme kind.
    pub fn scheme(&self) -> SchemeKind {
        match &self.scheme {
            SchemeState::Ecdsa { script_type, .. } => SchemeKind::EcdsaMultisig {
                script_type: *script_type,
            },
            SchemeState::MuSig2 { .. } => SchemeKind::MuSig2,
            SchemeState::Frost { .. } => SchemeKind::Frost,
        }
    }

    /// Return the message/sighash being signed.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Return the signing threshold (`m` for ECDSA, `n` for MuSig2, `t` for FROST).
    pub fn threshold(&self) -> usize {
        match &self.scheme {
            SchemeState::Ecdsa { wallet, .. } => wallet.config.threshold() as usize,
            SchemeState::MuSig2 { key_agg, .. } => key_agg.num_signers(),
            SchemeState::Frost {
                public_key_package, ..
            } => public_key_package.threshold(),
        }
    }

    /// Return total number of participants configured in this session.
    pub fn total_participants(&self) -> usize {
        match &self.scheme {
            SchemeState::Ecdsa { wallet, .. } => wallet.config.total() as usize,
            SchemeState::MuSig2 { key_agg, .. } => key_agg.num_signers(),
            SchemeState::Frost {
                public_key_package, ..
            } => public_key_package.verification_shares().len(),
        }
    }

    /// Return optional expiration timestamp (Unix seconds).
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Return `(collected, target)` Round 1 nonce commitment progress.
    pub fn nonce_progress(&self) -> (usize, usize) {
        match &self.scheme {
            SchemeState::Ecdsa { .. } => (0, 0),
            SchemeState::MuSig2 {
                key_agg,
                public_nonces,
                ..
            } => (public_nonces.len(), key_agg.num_signers()),
            SchemeState::Frost {
                nonce_quorum,
                commitments,
                ..
            } => (commitments.len(), *nonce_quorum),
        }
    }

    /// Return `(collected, target)` partial signature progress.
    pub fn signature_progress(&self) -> (usize, usize) {
        match &self.scheme {
            SchemeState::Ecdsa {
                wallet,
                partial_sigs,
                ..
            } => (partial_sigs.len(), wallet.config.threshold() as usize),
            SchemeState::MuSig2 {
                key_agg,
                partial_sigs,
                ..
            } => (partial_sigs.len(), key_agg.num_signers()),
            SchemeState::Frost {
                locked_commitments,
                nonce_quorum,
                partial_sigs,
                ..
            } => {
                let target = if locked_commitments.is_empty() {
                    *nonce_quorum
                } else {
                    locked_commitments.len()
                };
                (partial_sigs.len(), target)
            }
        }
    }

    /// Return signer IDs blamed for invalid commitments or forged partial signatures.
    pub fn blamed_signers(&self) -> &[u32] {
        &self.blamed_signers
    }

    /// Return the BIP327 [`AggregatedNonce`] once MuSig2 Round 1 has completed.
    pub fn musig2_aggregated_nonce(&self) -> Option<&AggregatedNonce> {
        match &self.scheme {
            SchemeState::MuSig2 { agg_nonce, .. } => agg_nonce.as_deref(),
            _ => None,
        }
    }

    /// Return the locked FROST commitment list once FROST Round 1 has completed.
    pub fn frost_commitments(&self) -> Option<&[CommitmentShare]> {
        match &self.scheme {
            SchemeState::Frost {
                locked_commitments, ..
            } if !locked_commitments.is_empty() => Some(locked_commitments.as_slice()),
            _ => None,
        }
    }

    /// Build a [`CoordinatorMessage::SessionProposal`] describing this session.
    pub fn proposal_message(&self) -> CoordinatorMessage {
        CoordinatorMessage::SessionProposal {
            session_id: self.id,
            scheme: self.scheme(),
            message_hex: hex::encode(&self.message),
            threshold: self.threshold(),
            total_participants: self.total_participants(),
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }

    /// Check whether this session has expired at `now_unix`, transitioning to
    /// [`SessionState::Expired`] if so.
    pub fn check_expiration(&mut self, now_unix: u64) -> Result<()> {
        if matches!(self.state, SessionState::Expired) {
            return Err(MultisigError::SessionExpired);
        }
        if matches!(
            self.state,
            SessionState::Finalized | SessionState::Aborted { .. }
        ) {
            return Ok(());
        }
        if let Some(deadline) = self.expires_at {
            if now_unix >= deadline {
                self.state = SessionState::Expired;
                return Err(MultisigError::SessionExpired);
            }
        }
        Ok(())
    }

    /// Abort the session with a human-readable reason and optional blamed signer ID.
    pub fn abort(
        &mut self,
        reason: impl Into<String>,
        blamed_signer: Option<u32>,
    ) -> CoordinatorMessage {
        let reason = reason.into();
        if let Some(id) = blamed_signer {
            self.record_blame(id);
        }
        self.state = SessionState::Aborted {
            reason: reason.clone(),
        };
        CoordinatorMessage::SessionAborted {
            session_id: self.id,
            reason,
            blamed_signer,
        }
    }

    /// Submit a Round 1 nonce commitment (66 bytes) for MuSig2 or FROST.
    pub fn submit_nonce(
        &mut self,
        signer_id: u32,
        commitment_bytes: &[u8],
        now_unix: u64,
    ) -> Result<()> {
        self.check_expiration(now_unix)?;
        self.ensure_state(&SessionState::CollectingNonces)?;

        match &mut self.scheme {
            SchemeState::Ecdsa { .. } => Err(MultisigError::CoordinatorError(
                "ECDSA sessions do not use a nonce commitment round".to_string(),
            )),
            SchemeState::MuSig2 {
                key_agg,
                public_nonces,
                agg_nonce,
                ..
            } => {
                let idx = usize::try_from(signer_id).map_err(|_| {
                    MultisigError::CoordinatorError(format!(
                        "MuSig2 signer index {} overflows usize",
                        signer_id
                    ))
                })?;
                if idx >= key_agg.num_signers() {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Unknown MuSig2 signer index {}",
                        signer_id
                    )));
                }
                if public_nonces.contains_key(&idx) {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Duplicate nonce commitment from signer {}",
                        signer_id
                    )));
                }
                let pub_nonce = match PublicNonce::from_bytes(commitment_bytes) {
                    Ok(n) => n,
                    Err(e) => {
                        self.record_blame(signer_id);
                        return Err(MultisigError::MaliciousSigner {
                            signer_id,
                            reason: format!("Invalid MuSig2 public nonce: {}", e),
                        });
                    }
                };
                public_nonces.insert(idx, pub_nonce);

                if public_nonces.len() == key_agg.num_signers() {
                    let ordered: Vec<PublicNonce> = public_nonces.values().cloned().collect();
                    let raw = AggregatedNonce::aggregate_raw(&ordered)
                        .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
                    let computed =
                        AggregatedNonce::from_aggnonce(&raw, key_agg.xonly_pubkey(), &self.message)
                            .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
                    *agg_nonce = Some(Box::new(computed));
                    self.state = SessionState::CollectingSignatures;
                }
                Ok(())
            }
            SchemeState::Frost {
                public_key_package,
                nonce_quorum,
                commitments,
                locked_commitments,
                ..
            } => {
                let id = Identifier::new(signer_id).map_err(|e| {
                    MultisigError::CoordinatorError(format!("Invalid FROST identifier: {}", e))
                })?;
                if public_key_package.verification_share(id).is_none() {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Unknown FROST participant {}",
                        signer_id
                    )));
                }
                if commitments.contains_key(&signer_id) {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Duplicate FROST commitment from signer {}",
                        signer_id
                    )));
                }
                let parsed = match SigningCommitments::from_bytes(commitment_bytes) {
                    Ok(c) => c,
                    Err(e) => {
                        self.record_blame(signer_id);
                        return Err(MultisigError::MaliciousSigner {
                            signer_id,
                            reason: format!("Invalid FROST signing commitments: {}", e),
                        });
                    }
                };
                commitments.insert(signer_id, parsed);

                if commitments.len() >= *nonce_quorum {
                    *locked_commitments = commitments
                        .iter()
                        .map(|(&sid, comm)| {
                            let id = Identifier::new(sid).map_err(|e| {
                                MultisigError::CoordinatorError(format!(
                                    "Invalid FROST identifier {}: {}",
                                    sid, e
                                ))
                            })?;
                            Ok(CommitmentShare::new(id, comm.clone()))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    self.state = SessionState::CollectingSignatures;
                }
                Ok(())
            }
        }
    }

    /// Manually close FROST Round 1 once at least `threshold` commitments have arrived
    /// (useful when `with_frost_quorum` was set higher than `threshold`).
    pub fn lock_nonce_round(&mut self, now_unix: u64) -> Result<()> {
        self.check_expiration(now_unix)?;
        self.ensure_state(&SessionState::CollectingNonces)?;

        match &mut self.scheme {
            SchemeState::Frost {
                public_key_package,
                commitments,
                locked_commitments,
                ..
            } => {
                let threshold = public_key_package.threshold();
                if commitments.len() < threshold {
                    return Err(MultisigError::NotEnoughSignatures {
                        need: threshold,
                        got: commitments.len(),
                    });
                }
                *locked_commitments = commitments
                    .iter()
                    .map(|(&sid, comm)| {
                        let id = Identifier::new(sid).map_err(|e| {
                            MultisigError::CoordinatorError(format!(
                                "Invalid FROST identifier {}: {}",
                                sid, e
                            ))
                        })?;
                        Ok(CommitmentShare::new(id, comm.clone()))
                    })
                    .collect::<Result<Vec<_>>>()?;
                self.state = SessionState::CollectingSignatures;
                Ok(())
            }
            _ => Err(MultisigError::CoordinatorError(
                "lock_nonce_round is only supported for FROST sessions".to_string(),
            )),
        }
    }

    /// Submit and cryptographically verify a signer's partial signature.
    ///
    /// - **ECDSA**: `sig_bytes` is a DER signature with or without trailing `0x01` (`SIGHASH_ALL`).
    /// - **MuSig2**: `sig_bytes` is the 32-byte partial signature scalar `s_i`.
    /// - **FROST**: `sig_bytes` is either the 32-byte share scalar `z_i` or the 36-byte
    ///   [`SignatureShare::to_bytes`] encoding (`id_be4 || z_i`).
    ///
    /// Invalid or forged signatures are rejected immediately with
    /// [`MultisigError::MaliciousSigner`] and the signer ID is added to [`Self::blamed_signers`].
    pub fn submit_partial_signature(
        &mut self,
        signer_id: u32,
        sig_bytes: &[u8],
        now_unix: u64,
    ) -> Result<()> {
        self.check_expiration(now_unix)?;
        self.ensure_state(&SessionState::CollectingSignatures)?;

        match &mut self.scheme {
            SchemeState::Ecdsa {
                wallet,
                sighash,
                partial_sigs,
                ..
            } => {
                let idx = usize::try_from(signer_id).map_err(|_| {
                    MultisigError::CoordinatorError(format!(
                        "ECDSA signer index {} overflows usize",
                        signer_id
                    ))
                })?;
                let pubkey = *wallet.config.public_keys().get(idx).ok_or_else(|| {
                    MultisigError::CoordinatorError(format!("Unknown ECDSA signer index {}", idx))
                })?;
                if partial_sigs.contains_key(&idx) {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Duplicate ECDSA signature from signer {}",
                        signer_id
                    )));
                }

                // Accept either DER + trailing sighash byte OR raw DER (append SIGHASH_ALL)
                let verified_with_flag = sig_bytes.split_last().and_then(|(_, der)| {
                    if !der.is_empty() && verify_der_ecdsa(sighash, &pubkey, der) {
                        Some((der, sig_bytes.to_vec()))
                    } else {
                        None
                    }
                });
                let (der_slice, full_sig) = if let Some(pair) = verified_with_flag {
                    pair
                } else if verify_der_ecdsa(sighash, &pubkey, sig_bytes) {
                    let mut with_flag = sig_bytes.to_vec();
                    with_flag.push(sighash_type::ALL as u8);
                    (sig_bytes, with_flag)
                } else {
                    self.record_blame(signer_id);
                    return Err(MultisigError::MaliciousSigner {
                        signer_id,
                        reason: "ECDSA partial signature failed verification".to_string(),
                    });
                };

                // Double-check verified slice is non-empty
                if der_slice.is_empty() {
                    self.record_blame(signer_id);
                    return Err(MultisigError::MaliciousSigner {
                        signer_id,
                        reason: "Empty ECDSA signature".to_string(),
                    });
                }

                partial_sigs.insert(
                    idx,
                    PartialSignature {
                        pubkey,
                        signature: full_sig,
                        key_index: idx,
                    },
                );

                if partial_sigs.len() >= wallet.config.threshold() as usize {
                    self.state = SessionState::ReadyToFinalize;
                }
                Ok(())
            }
            SchemeState::MuSig2 {
                key_agg,
                public_nonces,
                agg_nonce,
                partial_sigs,
            } => {
                let idx = usize::try_from(signer_id).map_err(|_| {
                    MultisigError::CoordinatorError(format!(
                        "MuSig2 signer index {} overflows usize",
                        signer_id
                    ))
                })?;
                if idx >= key_agg.num_signers() {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Unknown MuSig2 signer index {}",
                        signer_id
                    )));
                }
                if partial_sigs.contains_key(&idx) {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Duplicate MuSig2 partial signature from signer {}",
                        signer_id
                    )));
                }
                let pub_nonce = public_nonces.get(&idx).ok_or_else(|| {
                    MultisigError::CoordinatorError(format!(
                        "No Round 1 nonce recorded for signer {}",
                        signer_id
                    ))
                })?;
                let agg = agg_nonce.as_deref().ok_or_else(|| {
                    MultisigError::CoordinatorError("Aggregated nonce missing".to_string())
                })?;

                let partial = match MusigPartialSignature::from_bytes(sig_bytes, idx) {
                    Ok(p) => p,
                    Err(e) => {
                        self.record_blame(signer_id);
                        return Err(MultisigError::MaliciousSigner {
                            signer_id,
                            reason: format!("Malformed MuSig2 partial signature: {}", e),
                        });
                    }
                };

                let verified =
                    match musig_verify_partial(&partial, pub_nonce, key_agg, agg, &self.message) {
                        Ok(v) => v,
                        Err(e) => {
                            self.record_blame(signer_id);
                            return Err(MultisigError::MaliciousSigner {
                                signer_id,
                                reason: format!("MuSig2 verification error: {}", e),
                            });
                        }
                    };
                if !verified {
                    self.record_blame(signer_id);
                    return Err(MultisigError::MaliciousSigner {
                        signer_id,
                        reason: "MuSig2 partial signature failed BIP327 verification".to_string(),
                    });
                }

                partial_sigs.insert(idx, partial);
                if partial_sigs.len() == key_agg.num_signers() {
                    self.state = SessionState::ReadyToFinalize;
                }
                Ok(())
            }
            SchemeState::Frost {
                public_key_package,
                locked_commitments,
                partial_sigs,
                ..
            } => {
                if !locked_commitments
                    .iter()
                    .any(|c| c.identifier.value() == signer_id)
                {
                    return Err(MultisigError::CoordinatorError(format!(
                        "FROST signer {} did not participate in Round 1 commitments",
                        signer_id
                    )));
                }
                if partial_sigs.contains_key(&signer_id) {
                    return Err(MultisigError::CoordinatorError(format!(
                        "Duplicate FROST signature share from signer {}",
                        signer_id
                    )));
                }

                let share = if sig_bytes.len() == 36 {
                    let parsed = match SignatureShare::from_bytes(sig_bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            self.record_blame(signer_id);
                            return Err(MultisigError::MaliciousSigner {
                                signer_id,
                                reason: format!("Malformed FROST signature share: {}", e),
                            });
                        }
                    };
                    if parsed.identifier.value() != signer_id {
                        self.record_blame(signer_id);
                        return Err(MultisigError::MaliciousSigner {
                            signer_id,
                            reason: format!(
                                "FROST share identifier {} does not match sender {}",
                                parsed.identifier.value(),
                                signer_id
                            ),
                        });
                    }
                    parsed
                } else if sig_bytes.len() == 32 {
                    let mut raw = [0u8; 36];
                    raw[..4].copy_from_slice(&signer_id.to_be_bytes());
                    raw[4..36].copy_from_slice(sig_bytes);
                    match SignatureShare::from_bytes(&raw) {
                        Ok(s) => s,
                        Err(e) => {
                            self.record_blame(signer_id);
                            return Err(MultisigError::MaliciousSigner {
                                signer_id,
                                reason: format!("Invalid FROST share scalar: {}", e),
                            });
                        }
                    }
                } else {
                    self.record_blame(signer_id);
                    return Err(MultisigError::MaliciousSigner {
                        signer_id,
                        reason: format!(
                            "Expected 32 or 36 byte FROST share, got {} bytes",
                            sig_bytes.len()
                        ),
                    });
                };

                let verified = match verify_signature_share(
                    &share,
                    locked_commitments,
                    public_key_package,
                    &self.message,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        self.record_blame(signer_id);
                        return Err(MultisigError::MaliciousSigner {
                            signer_id,
                            reason: format!("FROST share verification error: {}", e),
                        });
                    }
                };
                if !verified {
                    self.record_blame(signer_id);
                    return Err(MultisigError::MaliciousSigner {
                        signer_id,
                        reason: "FROST signature share failed verification".to_string(),
                    });
                }

                partial_sigs.insert(signer_id, share);
                if partial_sigs.len() == locked_commitments.len() {
                    self.state = SessionState::ReadyToFinalize;
                }
                Ok(())
            }
        }
    }

    /// Process an incoming serialized [`CoordinatorMessage`] envelope.
    ///
    /// Rejects messages whose `session_id` does not match this session to prevent
    /// cross-session replay attacks.
    pub fn handle_message(&mut self, msg: &CoordinatorMessage, now_unix: u64) -> Result<()> {
        if msg.session_id() != self.id {
            return Err(MultisigError::CoordinatorError(format!(
                "Session ID mismatch: expected {}, got {}",
                self.id,
                msg.session_id()
            )));
        }

        match msg {
            CoordinatorMessage::NonceCommitment {
                signer_id,
                commitment_hex,
                ..
            } => {
                let bytes = hex::decode(commitment_hex).map_err(|e| {
                    MultisigError::CoordinatorError(format!("Invalid commitment hex: {}", e))
                })?;
                self.submit_nonce(*signer_id, &bytes, now_unix)
            }
            CoordinatorMessage::PartialSignature {
                signer_id,
                signature_hex,
                ..
            } => {
                let bytes = hex::decode(signature_hex).map_err(|e| {
                    MultisigError::CoordinatorError(format!("Invalid signature hex: {}", e))
                })?;
                self.submit_partial_signature(*signer_id, &bytes, now_unix)
            }
            CoordinatorMessage::SessionAborted {
                reason,
                blamed_signer,
                ..
            } => {
                let _ = self.abort(reason.clone(), *blamed_signer);
                Ok(())
            }
            CoordinatorMessage::SessionProposal { .. }
            | CoordinatorMessage::SessionFinalized { .. } => Err(MultisigError::CoordinatorError(
                "Unexpected coordinator-outbound message type".to_string(),
            )),
        }
    }

    /// Finalize the session once quorum has been reached, returning the cryptographic
    /// result and a [`CoordinatorMessage::SessionFinalized`] broadcast envelope.
    pub fn finalize(&mut self, now_unix: u64) -> Result<(FinalizedResult, CoordinatorMessage)> {
        self.check_expiration(now_unix)?;
        self.ensure_state(&SessionState::ReadyToFinalize)?;

        let scheme_kind = self.scheme();

        let (result, primary_hex, witness_hex) = match &self.scheme {
            SchemeState::Ecdsa {
                wallet,
                script_type,
                partial_sigs,
                ..
            } => {
                let sigs: Vec<PartialSignature> = partial_sigs.values().cloned().collect();
                let combined = combine_signatures(&sigs, wallet)?;
                let (script_sig, witness) = match script_type {
                    EcdsaScriptType::P2sh => (Some(combined.build_script_sig()), None),
                    EcdsaScriptType::P2wsh => (None, Some(combined.build_witness())),
                    EcdsaScriptType::P2shP2wsh => {
                        let (ss, wit) = combined.build_nested(&wallet.nested_redeem_script());
                        (Some(ss), Some(wit))
                    }
                };
                let p_hex = script_sig.as_deref().map(hex::encode).unwrap_or_default();
                let w_hex = witness
                    .as_ref()
                    .map(|items| items.iter().map(hex::encode).collect());
                (
                    FinalizedResult::Ecdsa {
                        script_type: *script_type,
                        script_sig,
                        witness,
                        signatures: sigs,
                    },
                    p_hex,
                    w_hex,
                )
            }
            SchemeState::MuSig2 {
                key_agg,
                agg_nonce,
                partial_sigs,
                ..
            } => {
                let agg = agg_nonce.as_deref().ok_or_else(|| {
                    MultisigError::CoordinatorError("Aggregated nonce missing".to_string())
                })?;
                let partials: Vec<MusigPartialSignature> = partial_sigs.values().cloned().collect();
                let schnorr =
                    aggregate_partial_signatures_with_msg(&partials, agg, key_agg, &self.message)
                        .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
                let valid = musig_verify_sig(&schnorr, key_agg.xonly_pubkey(), &self.message)
                    .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
                if !valid {
                    return Err(MultisigError::SigningFailed(
                        "Aggregated MuSig2 Schnorr signature failed verification".to_string(),
                    ));
                }
                let sig_bytes = schnorr.to_bytes();
                (
                    FinalizedResult::Schnorr {
                        signature: sig_bytes,
                    },
                    hex::encode(sig_bytes),
                    None,
                )
            }
            SchemeState::Frost {
                public_key_package,
                locked_commitments,
                partial_sigs,
                ..
            } => {
                let shares: Vec<SignatureShare> = partial_sigs.values().cloned().collect();
                let schnorr = frost_aggregate(
                    locked_commitments,
                    &shares,
                    public_key_package,
                    &self.message,
                )
                .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
                let valid = frost_verify(
                    &schnorr,
                    public_key_package.group_public_key(),
                    &self.message,
                )
                .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
                if !valid {
                    return Err(MultisigError::SigningFailed(
                        "Aggregated FROST Schnorr signature failed verification".to_string(),
                    ));
                }
                let sig_bytes = schnorr.to_bytes();
                (
                    FinalizedResult::Schnorr {
                        signature: sig_bytes,
                    },
                    hex::encode(sig_bytes),
                    None,
                )
            }
        };

        self.state = SessionState::Finalized;
        let msg = CoordinatorMessage::SessionFinalized {
            session_id: self.id,
            scheme: scheme_kind,
            primary_hex,
            witness_hex,
        };
        Ok((result, msg))
    }

    fn ensure_state(&self, expected: &SessionState) -> Result<()> {
        match &self.state {
            SessionState::Expired => Err(MultisigError::SessionExpired),
            SessionState::Aborted { reason } => Err(MultisigError::SessionAborted(reason.clone())),
            actual if actual == expected => Ok(()),
            actual => Err(MultisigError::InvalidSessionState {
                expected: expected.to_string(),
                actual: actual.to_string(),
            }),
        }
    }

    fn record_blame(&mut self, signer_id: u32) {
        if !self.blamed_signers.contains(&signer_id) {
            self.blamed_signers.push(signer_id);
        }
    }
}
