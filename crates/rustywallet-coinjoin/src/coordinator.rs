//! Coordinator-less CoinJoin session state machine.
//!
//! Implements a local, in-memory state machine for multi-party CoinJoin
//! construction, cryptographic witness verification (BIP143 P2WPKH ECDSA and
//! BIP341 P2TR key-path Schnorr), and salted participant commitments.
//!
//! **Note:** No network transport, P2P discovery, Tor routing, or message-passing
//! layer is included. Applications must exchange session announcements,
//! commitments, inputs, and witnesses over their own transport.

use crate::builder::{is_p2tr_script, is_p2wpkh_script, CoinJoinBuilder, CoinJoinTransaction};
use crate::error::{CoinJoinError, Result};
use crate::types::Participant;
use bitcoin::consensus::encode::{deserialize as btc_deserialize, serialize as btc_serialize};
use bitcoin::Witness;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use subtle::ConstantTimeEq;

/// CoinJoin session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Waiting for participants
    Gathering,
    /// All participants joined, ready to build
    Ready,
    /// Transaction built, waiting for verified input witnesses
    Signing,
    /// Every input has a cryptographically verified, attached witness
    Complete,
    /// Session failed or cancelled
    Failed,
}

/// CoinJoin session for coordinator-less protocol.
pub struct CoinJoinSession {
    /// Session ID
    id: [u8; 32],
    /// Current state
    state: SessionState,
    /// Participants
    participants: Vec<Participant>,
    /// Required output amount
    output_amount: u64,
    /// Minimum participants
    min_participants: usize,
    /// Maximum participants
    max_participants: usize,
    /// Built transaction (when ready)
    transaction: Option<CoinJoinTransaction>,
    /// Collected verified witnesses (participant_id -> BIP141 serialized witness)
    signatures: Vec<(String, Vec<u8>)>,
}

impl CoinJoinSession {
    /// Create a new CoinJoin session.
    pub fn new(output_amount: u64) -> Self {
        let id = Self::generate_session_id();
        Self {
            id,
            state: SessionState::Gathering,
            participants: Vec::new(),
            output_amount,
            min_participants: 2,
            max_participants: 10,
            transaction: None,
            signatures: Vec::new(),
        }
    }

    /// Generate cryptographically random session ID using `OsRng`.
    fn generate_session_id() -> [u8; 32] {
        let mut id = [0u8; 32];
        OsRng.fill_bytes(&mut id);
        id
    }

    /// Get session ID.
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Get current state.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Get output amount.
    pub fn output_amount(&self) -> u64 {
        self.output_amount
    }

    /// Get participant count.
    pub fn participant_count(&self) -> usize {
        self.participants.len()
    }

    /// Set minimum participants.
    pub fn set_min_participants(&mut self, min: usize) {
        self.min_participants = min;
    }

    /// Set maximum participants.
    pub fn set_max_participants(&mut self, max: usize) {
        self.max_participants = max;
    }

    /// Join the session as a participant.
    pub fn join(&mut self, participant: Participant) -> Result<JoinResponse> {
        if self.state != SessionState::Gathering {
            return Err(CoinJoinError::PayJoinError(
                "Session not accepting participants".into(),
            ));
        }

        if self.participants.len() >= self.max_participants {
            return Err(CoinJoinError::PayJoinError("Session is full".into()));
        }

        if participant.inputs.is_empty() {
            return Err(CoinJoinError::InvalidParticipant(
                "Participant must provide at least one input".into(),
            ));
        }

        // Check for duplicate participant ID
        if self.participants.iter().any(|p| p.id == participant.id) {
            return Err(CoinJoinError::InvalidParticipant("Already joined".into()));
        }

        // Check for duplicate outpoints within participant or across existing participants
        let mut seen_outpoints: HashSet<([u8; 32], u32)> = self
            .participants
            .iter()
            .flat_map(|p| p.inputs.iter().map(|i| (i.txid, i.vout)))
            .collect();
        let mut total_input: u64 = 0;
        for input in &participant.inputs {
            if !seen_outpoints.insert((input.txid, input.vout)) {
                return Err(CoinJoinError::InvalidParticipant(
                    "Duplicate input outpoint".into(),
                ));
            }
            total_input = total_input.checked_add(input.amount).ok_or_else(|| {
                CoinJoinError::InvalidAmount("Participant input sum overflow".into())
            })?;
        }

        // Verify participant has enough funds
        if total_input < self.output_amount {
            return Err(CoinJoinError::InsufficientFunds {
                needed: self.output_amount,
                available: total_input,
            });
        }

        self.participants.push(participant.clone());

        // Check if ready
        if self.participants.len() >= self.min_participants {
            self.state = SessionState::Ready;
        }

        Ok(JoinResponse {
            session_id: self.id,
            participant_id: participant.id,
            position: self.participants.len().saturating_sub(1),
            current_count: self.participants.len(),
            ready: self.state == SessionState::Ready,
        })
    }

    /// Build the CoinJoin transaction.
    pub fn build_transaction(&mut self) -> Result<&CoinJoinTransaction> {
        if self.state != SessionState::Ready {
            return Err(CoinJoinError::PayJoinError(
                "Session not ready to build".into(),
            ));
        }

        let mut builder = CoinJoinBuilder::new();
        builder.set_output_amount(self.output_amount);
        builder.set_min_participants(self.min_participants);

        for participant in &self.participants {
            builder.add_participant(participant.clone());
        }

        let tx = builder.build()?;
        self.state = SessionState::Signing;
        Ok(self.transaction.insert(tx))
    }

    /// Return the shuffled input indices in the built transaction owned by `participant_id`.
    pub fn participant_input_indices(&self, participant_id: &str) -> Result<Vec<usize>> {
        let participant = self
            .participants
            .iter()
            .find(|p| p.id == participant_id)
            .ok_or_else(|| CoinJoinError::InvalidParticipant("Unknown participant".into()))?;

        let tx = self.transaction.as_ref().ok_or_else(|| {
            CoinJoinError::PayJoinError("Transaction has not been built yet".into())
        })?;

        let owned: HashSet<([u8; 32], u32)> = participant
            .inputs
            .iter()
            .map(|i| (i.txid, i.vout))
            .collect();

        let indices = tx
            .inputs
            .iter()
            .enumerate()
            .filter(|(_, inp)| owned.contains(&(inp.txid, inp.vout)))
            .map(|(idx, _)| idx)
            .collect();

        Ok(indices)
    }

    /// Verify and attach a witness stack for a specific transaction input owned by `participant_id`.
    ///
    /// Supports P2WPKH (`[der_sig_with_sighash, compressed_pubkey_33]`) verified against BIP143
    /// sighash + `HASH160(pubkey)`, and P2TR key-path (`[schnorr_sig_64_or_65]`) verified against
    /// BIP341 key-path sighash over all prevouts.
    ///
    /// The session transitions to [`SessionState::Complete`] only when every input in the
    /// transaction has a cryptographically verified, attached witness.
    pub fn submit_input_witness(
        &mut self,
        participant_id: &str,
        input_index: usize,
        witness: Vec<Vec<u8>>,
    ) -> Result<()> {
        if self.state != SessionState::Signing {
            return Err(CoinJoinError::PayJoinError(
                "Session not accepting signatures".into(),
            ));
        }

        let participant = self
            .participants
            .iter()
            .find(|p| p.id == participant_id)
            .ok_or_else(|| CoinJoinError::InvalidParticipant("Unknown participant".into()))?;

        let tx = self.transaction.as_mut().ok_or_else(|| {
            CoinJoinError::PayJoinError("Transaction has not been built yet".into())
        })?;

        let input = tx.inputs.get(input_index).ok_or_else(|| {
            CoinJoinError::InvalidTransaction(format!("Input index {} out of bounds", input_index))
        })?;

        let owns_input = participant
            .inputs
            .iter()
            .any(|p_in| p_in.txid == input.txid && p_in.vout == input.vout);
        if !owns_input {
            return Err(CoinJoinError::InvalidParticipant(format!(
                "Input {} does not belong to participant '{}'",
                input_index, participant_id
            )));
        }

        if tx
            .witnesses
            .get(input_index)
            .is_some_and(|existing| !existing.is_empty())
        {
            return Err(CoinJoinError::PayJoinError(format!(
                "Witness already submitted for input {}",
                input_index
            )));
        }

        // Cryptographically verify and attach to the transaction
        tx.attach_verified_witness(input_index, witness.clone())?;

        self.signatures
            .push((participant_id.to_string(), encode_witness_stack(&witness)));

        // Complete ONLY when every input has a verified, attached witness
        if tx.is_fully_signed() {
            self.state = SessionState::Complete;
        }

        Ok(())
    }

    /// Verify and attach a P2WPKH witness (`[der_sig_with_sighash, compressed_pubkey]`) for
    /// `input_index` owned by `participant_id`.
    pub fn submit_p2wpkh_signature(
        &mut self,
        participant_id: &str,
        input_index: usize,
        signature: Vec<u8>,
        pubkey: [u8; 33],
    ) -> Result<()> {
        self.submit_input_witness(
            participant_id,
            input_index,
            vec![signature, pubkey.to_vec()],
        )
    }

    /// Verify and attach a P2TR key-path Schnorr signature (64 or 65 bytes) for `input_index`
    /// owned by `participant_id`.
    pub fn submit_p2tr_signature(
        &mut self,
        participant_id: &str,
        input_index: usize,
        signature: Vec<u8>,
    ) -> Result<()> {
        self.submit_input_witness(participant_id, input_index, vec![signature])
    }

    /// Submit a verified signature/witness for a single-input participant.
    ///
    /// - For a **P2TR** input (`OP_1 <32>`): accepts either a raw 64/65-byte BIP340 Schnorr
    ///   signature or a BIP141 serialized 1-item witness stack.
    /// - For a **P2WPKH** input (`OP_0 <20>`): accepts a BIP141 serialized 2-item witness stack
    ///   `[der_sig_with_sighash, compressed_pubkey_33]` (see [`encode_witness_stack`] or use
    ///   [`Self::submit_p2wpkh_signature`]).
    /// - Participants with multiple inputs must submit one witness per input using
    ///   [`Self::submit_input_witness`], [`Self::submit_p2wpkh_signature`], or
    ///   [`Self::submit_p2tr_signature`].
    ///
    /// Unverifiable, malformed, or unsupported signatures are rejected and never attached.
    pub fn submit_signature(&mut self, participant_id: &str, signature: Vec<u8>) -> Result<()> {
        if self.state != SessionState::Signing {
            return Err(CoinJoinError::PayJoinError(
                "Session not accepting signatures".into(),
            ));
        }

        let indices = self.participant_input_indices(participant_id)?;
        let input_index = match indices.as_slice() {
            [idx] => *idx,
            [] => {
                return Err(CoinJoinError::InvalidParticipant(
                    "Participant has no inputs in transaction".into(),
                ));
            }
            _ => {
                return Err(CoinJoinError::InvalidParticipant(
                    "Participant has multiple inputs; use submit_input_witness, submit_p2wpkh_signature, or submit_p2tr_signature per input".into(),
                ));
            }
        };

        let spk = self
            .transaction
            .as_ref()
            .and_then(|tx| tx.inputs.get(input_index))
            .map(|inp| inp.script_pubkey.clone())
            .ok_or_else(|| CoinJoinError::InvalidTransaction("Transaction input missing".into()))?;

        let witness = if is_p2tr_script(&spk) {
            if signature.len() == 64 || signature.len() == 65 {
                vec![signature]
            } else {
                decode_witness_stack(&signature)?
            }
        } else if is_p2wpkh_script(&spk) {
            decode_witness_stack(&signature)?
        } else {
            return Err(CoinJoinError::VerificationFailed(format!(
                "Input {} has unsupported or empty script_pubkey (len {}); expected 22-byte P2WPKH or 34-byte P2TR",
                input_index,
                spk.len()
            )));
        };

        self.submit_input_witness(participant_id, input_index, witness)
    }

    /// Get the built transaction (with any verified witnesses attached so far).
    pub fn transaction(&self) -> Option<&CoinJoinTransaction> {
        self.transaction.as_ref()
    }

    /// Extract the consensus-serialized BIP141 signed transaction once all inputs are verified.
    pub fn extract_signed_tx(&self) -> Result<Vec<u8>> {
        if self.state != SessionState::Complete {
            return Err(CoinJoinError::VerificationFailed(
                "Session is not complete; not all inputs have verified witnesses".into(),
            ));
        }
        let tx = self.transaction.as_ref().ok_or_else(|| {
            CoinJoinError::InvalidTransaction("Transaction missing from completed session".into())
        })?;
        tx.extract_signed_tx()
    }

    /// Get collected verified witness records `(participant_id, serialized_witness)`.
    pub fn signatures(&self) -> &[(String, Vec<u8>)] {
        &self.signatures
    }

    /// Check if session is complete (every input has a verified, attached witness).
    pub fn is_complete(&self) -> bool {
        self.state == SessionState::Complete
    }

    /// Cancel the session.
    pub fn cancel(&mut self) {
        self.state = SessionState::Failed;
    }
}

/// Encode a witness stack into standard BIP141 serialized witness bytes.
pub fn encode_witness_stack(witness: &[Vec<u8>]) -> Vec<u8> {
    btc_serialize(&Witness::from_slice(witness))
}

/// Decode standard BIP141 serialized witness bytes into a witness stack.
pub fn decode_witness_stack(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.is_empty() {
        return Err(CoinJoinError::VerificationFailed(
            "Empty witness bytes".into(),
        ));
    }
    let witness: Witness = btc_deserialize(bytes).map_err(|e| {
        CoinJoinError::VerificationFailed(format!("Invalid BIP141 witness encoding: {e}"))
    })?;
    Ok(witness.iter().map(|item| item.to_vec()).collect())
}

/// Response when joining a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResponse {
    /// Session ID
    pub session_id: [u8; 32],
    /// Participant ID
    pub participant_id: String,
    /// Position in participant list
    pub position: usize,
    /// Current participant count
    pub current_count: usize,
    /// Whether session is ready to build
    pub ready: bool,
}

/// Session announcement for discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAnnouncement {
    /// Session ID
    pub session_id: [u8; 32],
    /// Required output amount
    pub output_amount: u64,
    /// Current participant count
    pub current_count: usize,
    /// Minimum participants needed
    pub min_participants: usize,
    /// Maximum participants allowed
    pub max_participants: usize,
    /// Session state
    pub state: String,
}

impl From<&CoinJoinSession> for SessionAnnouncement {
    fn from(session: &CoinJoinSession) -> Self {
        Self {
            session_id: session.id,
            output_amount: session.output_amount,
            current_count: session.participants.len(),
            min_participants: session.min_participants,
            max_participants: session.max_participants,
            state: format!("{:?}", session.state),
        }
    }
}

/// A salted cryptographic commitment to a participant's CoinJoin inputs and outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantCommitment {
    /// SHA-256 commitment digest
    pub commitment: [u8; 32],
    /// Random 32-byte blinding salt generated from `OsRng`
    pub salt: [u8; 32],
}

impl ParticipantCommitment {
    /// Verify this commitment against `participant` in constant time.
    pub fn verify(&self, participant: &Participant) -> bool {
        verify_commitment(participant, &self.commitment, &self.salt)
    }
}

/// Verify a participant's salted commitment in constant time.
pub fn verify_commitment(
    participant: &Participant,
    commitment: &[u8; 32],
    salt: &[u8; 32],
) -> bool {
    let computed = compute_commitment_with_salt(participant, salt);
    bool::from(computed.ct_eq(commitment))
}

/// Compute a salted commitment for a participant using a fresh 32-byte random salt from `OsRng`.
pub fn compute_commitment(participant: &Participant) -> ParticipantCommitment {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let commitment = compute_commitment_with_salt(participant, &salt);
    ParticipantCommitment { commitment, salt }
}

/// Compute a participant commitment using an explicit 32-byte blinding salt.
pub fn compute_commitment_with_salt(participant: &Participant, salt: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"rustywallet-coinjoin-commitment-v1");
    hasher.update(salt);
    hasher.update((participant.id.len() as u64).to_le_bytes());
    hasher.update(participant.id.as_bytes());
    hasher.update((participant.inputs.len() as u64).to_le_bytes());
    for input in &participant.inputs {
        hasher.update(input.txid);
        hasher.update(input.vout.to_le_bytes());
        hasher.update(input.amount.to_le_bytes());
        hasher.update((input.script_pubkey.len() as u64).to_le_bytes());
        hasher.update(&input.script_pubkey);
    }
    hasher.update((participant.output_script.len() as u64).to_le_bytes());
    hasher.update(&participant.output_script);
    if let Some(change) = &participant.change_script {
        hasher.update([1u8]);
        hasher.update((change.len() as u64).to_le_bytes());
        hasher.update(change);
    } else {
        hasher.update([0u8]);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::InputRef;
    use bitcoin::hashes::{hash160, Hash};
    use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

    fn make_p2wpkh_key(seed_byte: u8) -> (SecretKey, [u8; 33], Vec<u8>) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed_byte; 32]).unwrap();
        let pk = sk.public_key(&secp).serialize();
        let h = hash160::Hash::hash(&pk);
        let mut spk = vec![0x00, 0x14];
        spk.extend_from_slice(h.as_byte_array());
        (sk, pk, spk)
    }

    fn make_p2tr_key(seed_byte: u8) -> (Keypair, Vec<u8>) {
        let secp = Secp256k1::new();
        let kp = Keypair::from_seckey_slice(&secp, &[seed_byte; 32]).unwrap();
        let (xonly, _) = kp.x_only_public_key();
        let mut spk = vec![0x51, 0x20];
        spk.extend_from_slice(&xonly.serialize());
        (kp, spk)
    }

    fn sign_p2wpkh_input(
        tx: &CoinJoinTransaction,
        input_index: usize,
        sk: &SecretKey,
        sighash_type: u8,
    ) -> Vec<u8> {
        let secp = Secp256k1::new();
        let digest = tx.p2wpkh_sighash(input_index, sighash_type).unwrap();
        let sig = secp.sign_ecdsa(&Message::from_digest(digest), sk);
        let mut der = sig.serialize_der().to_vec();
        der.push(sighash_type);
        der
    }

    fn sign_p2tr_input(
        tx: &CoinJoinTransaction,
        input_index: usize,
        kp: &Keypair,
        sighash_type: u8,
    ) -> Vec<u8> {
        let secp = Secp256k1::new();
        let digest = tx.p2tr_key_path_sighash(input_index, sighash_type).unwrap();
        let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), kp);
        let mut bytes = sig.as_ref().to_vec();
        if sighash_type != 0x00 {
            bytes.push(sighash_type);
        }
        bytes
    }

    fn create_test_participant(id: &str, txid_byte: u8, amount: u64) -> Participant {
        let (_, _, spk) = make_p2wpkh_key(txid_byte);
        Participant::new(
            id,
            vec![InputRef::new([txid_byte; 32], 0, amount, spk.clone())],
            spk,
        )
    }

    #[test]
    fn test_session_creation() {
        let session = CoinJoinSession::new(50_000);
        assert_eq!(session.state(), SessionState::Gathering);
        assert_eq!(session.output_amount(), 50_000);
    }

    #[test]
    fn test_join_session() {
        let mut session = CoinJoinSession::new(50_000);

        let alice = create_test_participant("alice", 1, 100_000);
        let response = session.join(alice).unwrap();

        assert_eq!(response.position, 0);
        assert!(!response.ready);
        assert_eq!(session.participant_count(), 1);
    }

    #[test]
    fn test_join_rejects_duplicate_outpoint() {
        let mut session = CoinJoinSession::new(50_000);

        let alice = create_test_participant("alice", 1, 100_000);
        let bob = create_test_participant("bob", 1, 100_000);

        session.join(alice).unwrap();
        let err = session.join(bob).unwrap_err();
        assert!(matches!(err, CoinJoinError::InvalidParticipant(_)));
    }

    #[test]
    fn test_session_ready() {
        let mut session = CoinJoinSession::new(50_000);

        session
            .join(create_test_participant("alice", 1, 100_000))
            .unwrap();
        let response = session
            .join(create_test_participant("bob", 2, 100_000))
            .unwrap();

        assert!(response.ready);
        assert_eq!(session.state(), SessionState::Ready);
    }

    #[test]
    fn test_build_transaction() {
        let mut session = CoinJoinSession::new(50_000);

        session
            .join(create_test_participant("alice", 1, 100_000))
            .unwrap();
        session
            .join(create_test_participant("bob", 2, 100_000))
            .unwrap();

        let tx = session.build_transaction().unwrap();
        assert_eq!(tx.participant_count, 2);
        assert_eq!(tx.witnesses.len(), 2);
        assert!(!tx.is_fully_signed());
        assert_eq!(session.state(), SessionState::Signing);
    }

    #[test]
    fn test_submit_p2wpkh_signatures_verified_and_attached() {
        let mut session = CoinJoinSession::new(50_000);

        let (alice_sk, alice_pk, alice_spk) = make_p2wpkh_key(0x11);
        let (bob_sk, bob_pk, bob_spk) = make_p2wpkh_key(0x22);

        session
            .join(Participant::new(
                "alice",
                vec![InputRef::new([0x11; 32], 0, 100_000, alice_spk.clone())],
                alice_spk,
            ))
            .unwrap();
        session
            .join(Participant::new(
                "bob",
                vec![InputRef::new([0x22; 32], 1, 100_000, bob_spk.clone())],
                bob_spk,
            ))
            .unwrap();
        session.build_transaction().unwrap();

        // Garbage bytes MUST be rejected and never advance session state
        assert!(session.submit_signature("alice", vec![1, 2, 3]).is_err());
        assert_eq!(session.state(), SessionState::Signing);
        assert!(!session.is_complete());
        assert!(session.extract_signed_tx().is_err());

        // Alice signs via BIP141 witness encoding passed to submit_signature
        let alice_idx = session.participant_input_indices("alice").unwrap()[0];
        let alice_sig =
            sign_p2wpkh_input(session.transaction().unwrap(), alice_idx, &alice_sk, 0x01);
        let alice_witness_bytes = encode_witness_stack(&[alice_sig.clone(), alice_pk.to_vec()]);
        session
            .submit_signature("alice", alice_witness_bytes)
            .unwrap();

        assert!(!session.is_complete());
        assert_eq!(session.state(), SessionState::Signing);
        assert_eq!(
            session.transaction().unwrap().witness(alice_idx),
            Some([alice_sig, alice_pk.to_vec()].as_slice())
        );

        // Bob cannot sign Alice's input
        let bob_idx = session.participant_input_indices("bob").unwrap()[0];
        let bob_sig = sign_p2wpkh_input(session.transaction().unwrap(), bob_idx, &bob_sk, 0x01);
        assert!(session
            .submit_p2wpkh_signature("bob", alice_idx, bob_sig.clone(), bob_pk)
            .is_err());

        // Wrong pubkey or wrong sig MUST be rejected
        assert!(session
            .submit_p2wpkh_signature("bob", bob_idx, bob_sig.clone(), alice_pk)
            .is_err());
        let mut bad_sig = bob_sig.clone();
        bad_sig[10] ^= 0xff;
        assert!(session
            .submit_p2wpkh_signature("bob", bob_idx, bad_sig, bob_pk)
            .is_err());

        // Bob signs via submit_p2wpkh_signature
        session
            .submit_p2wpkh_signature("bob", bob_idx, bob_sig.clone(), bob_pk)
            .unwrap();
        assert!(session.is_complete());
        assert_eq!(session.state(), SessionState::Complete);

        // Extract consensus-valid signed BIP141 transaction and verify with bitcoin 0.32
        let raw_tx = session.extract_signed_tx().unwrap();
        let parsed: bitcoin::Transaction = btc_deserialize(&raw_tx).unwrap();
        assert_eq!(parsed.input.len(), 2);
        assert_eq!(parsed.input[alice_idx].witness.len(), 2);
        assert_eq!(parsed.input[bob_idx].witness.len(), 2);
        assert_eq!(&parsed.input[bob_idx].witness[0], bob_sig.as_slice());
        assert_eq!(&parsed.input[bob_idx].witness[1], bob_pk.as_slice());
    }

    #[test]
    fn test_submit_p2tr_signatures_verified_and_attached() {
        let mut session = CoinJoinSession::new(50_000);

        let (alice_kp, alice_spk) = make_p2tr_key(0x31);
        let (bob_kp, bob_spk) = make_p2tr_key(0x32);

        session
            .join(Participant::new(
                "alice",
                vec![InputRef::new([0x31; 32], 0, 100_000, alice_spk.clone())],
                alice_spk,
            ))
            .unwrap();
        session
            .join(Participant::new(
                "bob",
                vec![InputRef::new([0x32; 32], 0, 100_000, bob_spk.clone())],
                bob_spk,
            ))
            .unwrap();
        session.build_transaction().unwrap();

        // Garbage rejected for P2TR
        assert!(session.submit_signature("alice", vec![0xaa; 64]).is_err());
        assert!(session.submit_signature("alice", vec![1, 2, 3]).is_err());

        // Alice submits raw 64-byte SIGHASH_DEFAULT Schnorr signature directly via submit_signature
        let alice_idx = session.participant_input_indices("alice").unwrap()[0];
        let alice_sig = sign_p2tr_input(session.transaction().unwrap(), alice_idx, &alice_kp, 0x00);
        assert_eq!(alice_sig.len(), 64);
        session
            .submit_signature("alice", alice_sig.clone())
            .unwrap();
        assert!(!session.is_complete());

        // Bob submits 65-byte SIGHASH_ALL Schnorr signature via submit_p2tr_signature
        let bob_idx = session.participant_input_indices("bob").unwrap()[0];
        let bob_sig = sign_p2tr_input(session.transaction().unwrap(), bob_idx, &bob_kp, 0x01);
        assert_eq!(bob_sig.len(), 65);
        session
            .submit_p2tr_signature("bob", bob_idx, bob_sig.clone())
            .unwrap();
        assert!(session.is_complete());

        let raw_tx = session.extract_signed_tx().unwrap();
        let parsed: bitcoin::Transaction = btc_deserialize(&raw_tx).unwrap();
        assert_eq!(parsed.input[alice_idx].witness.len(), 1);
        assert_eq!(&parsed.input[alice_idx].witness[0], alice_sig.as_slice());
        assert_eq!(parsed.input[bob_idx].witness.len(), 1);
        assert_eq!(&parsed.input[bob_idx].witness[0], bob_sig.as_slice());
    }

    #[test]
    fn test_mixed_multi_input_requires_all_witnesses_for_complete() {
        let mut session = CoinJoinSession::new(50_000);

        let (alice_sk1, alice_pk1, alice_spk1) = make_p2wpkh_key(0x41);
        let (alice_kp2, alice_spk2) = make_p2tr_key(0x42);
        let (bob_kp, bob_spk) = make_p2tr_key(0x43);

        session
            .join(Participant::new(
                "alice",
                vec![
                    InputRef::new([0x41; 32], 0, 60_000, alice_spk1.clone()),
                    InputRef::new([0x42; 32], 0, 60_000, alice_spk2.clone()),
                ],
                alice_spk1.clone(),
            ))
            .unwrap();
        session
            .join(Participant::new(
                "bob",
                vec![InputRef::new([0x43; 32], 0, 100_000, bob_spk.clone())],
                bob_spk.clone(),
            ))
            .unwrap();
        session.build_transaction().unwrap();

        // Single-sig convenience method rejects multi-input participant
        assert!(session.submit_signature("alice", vec![0; 64]).is_err());

        // Bob signs his 1 input
        let bob_idx = session.participant_input_indices("bob").unwrap()[0];
        let bob_sig = sign_p2tr_input(session.transaction().unwrap(), bob_idx, &bob_kp, 0x00);
        session
            .submit_p2tr_signature("bob", bob_idx, bob_sig)
            .unwrap();
        assert!(!session.is_complete());

        // Alice signs only 1 of her 2 inputs -> still NOT Complete!
        let alice_indices = session.participant_input_indices("alice").unwrap();
        assert_eq!(alice_indices.len(), 2);

        for (i, &idx) in alice_indices.iter().enumerate() {
            let tx = session.transaction().unwrap();
            if tx.inputs[idx].txid == [0x41; 32] {
                let sig = sign_p2wpkh_input(tx, idx, &alice_sk1, 0x01);
                session
                    .submit_p2wpkh_signature("alice", idx, sig, alice_pk1)
                    .unwrap();
            } else {
                let sig = sign_p2tr_input(tx, idx, &alice_kp2, 0x00);
                session.submit_p2tr_signature("alice", idx, sig).unwrap();
            }

            if i == 0 {
                assert!(!session.is_complete());
                assert_eq!(session.state(), SessionState::Signing);
            }
        }

        assert!(session.is_complete());
        assert!(session.extract_signed_tx().is_ok());
    }

    #[test]
    fn test_rejects_empty_script_pubkey_on_signing() {
        let mut session = CoinJoinSession::new(50_000);
        session
            .join(Participant::new(
                "alice",
                vec![InputRef::from_outpoint([0x51; 32], 0, 100_000)],
                vec![0x00, 0x14],
            ))
            .unwrap();
        session
            .join(Participant::new(
                "bob",
                vec![InputRef::from_outpoint([0x52; 32], 0, 100_000)],
                vec![0x00, 0x14],
            ))
            .unwrap();
        session.build_transaction().unwrap();

        let err = session
            .submit_signature("alice", vec![1, 2, 3])
            .unwrap_err();
        assert!(matches!(err, CoinJoinError::VerificationFailed(_)));
        assert!(!session.is_complete());
    }

    #[test]
    fn test_insufficient_funds() {
        let mut session = CoinJoinSession::new(50_000);

        let poor = create_test_participant("poor", 1, 10_000);
        let result = session.join(poor);

        assert!(matches!(
            result,
            Err(CoinJoinError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn test_salted_commitment() {
        let participant = create_test_participant("alice", 1, 100_000);
        let c1 = compute_commitment(&participant);
        let c2 = compute_commitment(&participant);

        // Fresh random OsRng salt every time -> distinct salts and commitments
        assert_ne!(c1.salt, c2.salt);
        assert_ne!(c1.commitment, c2.commitment);

        assert!(verify_commitment(&participant, &c1.commitment, &c1.salt));
        assert!(c1.verify(&participant));
        assert!(c2.verify(&participant));

        // Wrong salt must fail
        assert!(!verify_commitment(&participant, &c1.commitment, &c2.salt));

        // Tampered commitment bit must fail
        let mut bad_commitment = c1.commitment;
        bad_commitment[0] ^= 0x01;
        assert!(!verify_commitment(&participant, &bad_commitment, &c1.salt));

        // Different participant must fail
        let other = create_test_participant("bob", 2, 100_000);
        assert!(!verify_commitment(&other, &c1.commitment, &c1.salt));
    }
}
