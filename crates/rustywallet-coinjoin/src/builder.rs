//! CoinJoin transaction builder.

use crate::error::{CoinJoinError, Result};
use crate::types::{FeeStrategy, InputRef, OutputDef, Participant};
use bitcoin::consensus::encode::serialize as btc_serialize;
use bitcoin::hashes::{hash160, Hash};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    absolute::LockTime, transaction::Version, Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut,
    Txid, Witness,
};
use secp256k1::{Message, PublicKey, Secp256k1, XOnlyPublicKey};
use sha2::{Digest, Sha256};

/// CoinJoin transaction builder.
///
/// Builds CoinJoin transactions with equal output amounts
/// and shuffled inputs/outputs for privacy.
pub struct CoinJoinBuilder {
    /// Participants
    participants: Vec<Participant>,
    /// Output amount (equal for all)
    output_amount: Option<u64>,
    /// Fee rate (sat/vB)
    fee_rate: f64,
    /// Fee distribution strategy
    fee_strategy: FeeStrategy,
    /// Minimum number of participants
    min_participants: usize,
}

impl CoinJoinBuilder {
    /// Create a new CoinJoin builder.
    pub fn new() -> Self {
        Self {
            participants: Vec::new(),
            output_amount: None,
            fee_rate: 1.0,
            fee_strategy: FeeStrategy::Equal,
            min_participants: 2,
        }
    }

    /// Add a participant.
    pub fn add_participant(&mut self, participant: Participant) -> &mut Self {
        self.participants.push(participant);
        self
    }

    /// Add participant with inputs and output.
    pub fn add_participant_simple(
        &mut self,
        id: impl Into<String>,
        inputs: Vec<InputRef>,
        output_script: Vec<u8>,
    ) -> &mut Self {
        self.participants
            .push(Participant::new(id, inputs, output_script));
        self
    }

    /// Set the equal output amount.
    pub fn set_output_amount(&mut self, amount: u64) -> &mut Self {
        self.output_amount = Some(amount);
        self
    }

    /// Set fee rate in sat/vB.
    pub fn set_fee_rate(&mut self, rate: f64) -> &mut Self {
        self.fee_rate = rate;
        self
    }

    /// Set fee distribution strategy.
    pub fn set_fee_strategy(&mut self, strategy: FeeStrategy) -> &mut Self {
        self.fee_strategy = strategy;
        self
    }

    /// Set minimum number of participants.
    pub fn set_min_participants(&mut self, min: usize) -> &mut Self {
        self.min_participants = min;
        self
    }

    /// Build the CoinJoin transaction.
    pub fn build(&self) -> Result<CoinJoinTransaction> {
        // Validate
        if self.participants.len() < self.min_participants {
            return Err(CoinJoinError::NoParticipants);
        }

        let output_amount = self
            .output_amount
            .ok_or_else(|| CoinJoinError::InvalidAmount("Output amount not set".into()))?;

        if !self.fee_rate.is_finite() || self.fee_rate < 0.0 {
            return Err(CoinJoinError::FeeError(
                "Fee rate must be finite and non-negative".into(),
            ));
        }

        // Calculate fees
        let estimated_size = self.estimate_tx_size();
        let raw_fee = estimated_size as f64 * self.fee_rate;
        if !raw_fee.is_finite() || raw_fee > u64::MAX as f64 {
            return Err(CoinJoinError::FeeError(
                "Calculated fee overflows u64".into(),
            ));
        }
        let total_fee = raw_fee as u64;

        // Calculate per-participant fee
        let fees = self.calculate_fees(total_fee)?;

        // Verify each participant has enough funds
        for (i, participant) in self.participants.iter().enumerate() {
            let needed = output_amount
                .checked_add(fees[i])
                .ok_or_else(|| CoinJoinError::InvalidAmount("Output + fee overflow".into()))?;
            let available = participant.total_input();
            if available < needed {
                return Err(CoinJoinError::InsufficientFunds { needed, available });
            }
        }

        // Collect all inputs
        let mut inputs: Vec<(InputRef, usize)> = Vec::new();
        for (idx, participant) in self.participants.iter().enumerate() {
            for input in &participant.inputs {
                inputs.push((input.clone(), idx));
            }
        }

        // Create equal outputs
        let mut outputs: Vec<(OutputDef, usize)> = Vec::new();
        for (idx, participant) in self.participants.iter().enumerate() {
            outputs.push((
                OutputDef::new(output_amount, participant.output_script.clone()),
                idx,
            ));
        }

        // Create change outputs
        let mut change_outputs: Vec<(OutputDef, usize)> = Vec::new();
        for (idx, participant) in self.participants.iter().enumerate() {
            let change = participant
                .total_input()
                .saturating_sub(output_amount)
                .saturating_sub(fees[idx]);
            if change > 546 {
                // Dust threshold
                if let Some(change_script) = &participant.change_script {
                    change_outputs.push((OutputDef::new(change, change_script.clone()), idx));
                }
            }
        }

        // Shuffle inputs, equal outputs, and change outputs with independent CSPRNG seeds
        // so input position never correlates with output position!
        let input_seed = Self::generate_shuffle_seed(b"coinjoin-inputs");
        let output_seed = Self::generate_shuffle_seed(b"coinjoin-outputs");
        let change_seed = Self::generate_shuffle_seed(b"coinjoin-change");
        let shuffled_inputs = shuffle_with_seed(&inputs, &input_seed);
        let shuffled_outputs = shuffle_with_seed(&outputs, &output_seed);
        let shuffled_change = shuffle_with_seed(&change_outputs, &change_seed);
        let input_count = shuffled_inputs.len();

        Ok(CoinJoinTransaction {
            inputs: shuffled_inputs.into_iter().map(|(i, _)| i).collect(),
            outputs: shuffled_outputs.into_iter().map(|(o, _)| o).collect(),
            change_outputs: shuffled_change.into_iter().map(|(o, _)| o).collect(),
            witnesses: vec![Vec::new(); input_count],
            participant_count: self.participants.len(),
            output_amount,
            total_fee,
        })
    }

    /// Calculate fees per participant.
    fn calculate_fees(&self, total_fee: u64) -> Result<Vec<u64>> {
        let n = self.participants.len();
        if n == 0 {
            return Err(CoinJoinError::NoParticipants);
        }

        match self.fee_strategy {
            FeeStrategy::Equal => {
                let per_participant = total_fee / n as u64;
                let remainder = total_fee % n as u64;
                let mut fees: Vec<u64> = vec![per_participant; n];
                // First participant pays remainder
                fees[0] = fees[0].saturating_add(remainder);
                Ok(fees)
            }
            FeeStrategy::Proportional => {
                let total_input: u64 = self
                    .participants
                    .iter()
                    .fold(0u64, |acc, p| acc.saturating_add(p.total_input()));
                if total_input == 0 {
                    return Err(CoinJoinError::FeeError("No inputs".into()));
                }
                let fees: Vec<u64> = self
                    .participants
                    .iter()
                    .map(|p| {
                        (p.total_input() as f64 / total_input as f64 * total_fee as f64) as u64
                    })
                    .collect();
                Ok(fees)
            }
            FeeStrategy::SinglePayer(idx) => {
                if idx >= n {
                    return Err(CoinJoinError::FeeError("Invalid payer index".into()));
                }
                let mut fees = vec![0u64; n];
                fees[idx] = total_fee;
                Ok(fees)
            }
        }
    }

    /// Estimate transaction size in vBytes.
    fn estimate_tx_size(&self) -> usize {
        let input_count: usize = self
            .participants
            .iter()
            .fold(0usize, |acc, p| acc.saturating_add(p.inputs.len()));
        let output_count = self.participants.len().saturating_mul(2); // output + change

        // Rough estimate: 10 + 68*inputs + 34*outputs (for P2WPKH)
        10usize
            .saturating_add(68usize.saturating_mul(input_count))
            .saturating_add(34usize.saturating_mul(output_count))
    }

    /// Generate an independent domain-separated CSPRNG shuffle seed.
    fn generate_shuffle_seed(domain: &[u8]) -> [u8; 32] {
        use rand::rngs::OsRng;
        use rand::RngCore;
        let mut entropy = [0u8; 32];
        OsRng.fill_bytes(&mut entropy);
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(entropy);
        hasher.finalize().into()
    }
}

impl Default for CoinJoinBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Built CoinJoin transaction.
#[derive(Debug, Clone)]
pub struct CoinJoinTransaction {
    /// Shuffled inputs
    pub inputs: Vec<InputRef>,
    /// Equal amount outputs (shuffled)
    pub outputs: Vec<OutputDef>,
    /// Change outputs
    pub change_outputs: Vec<OutputDef>,
    /// Verified witness stacks aligned with `inputs` (empty until signed)
    pub witnesses: Vec<Vec<Vec<u8>>>,
    /// Number of participants
    pub participant_count: usize,
    /// Equal output amount
    pub output_amount: u64,
    /// Total fee
    pub total_fee: u64,
}

impl CoinJoinTransaction {
    /// Total input amount (saturating on overflow).
    pub fn total_input(&self) -> u64 {
        self.inputs
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.amount))
    }

    /// Total output amount (excluding change, saturating on overflow).
    pub fn total_output(&self) -> u64 {
        self.outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.amount))
    }

    /// Total change amount (saturating on overflow).
    pub fn total_change(&self) -> u64 {
        self.change_outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.amount))
    }

    /// Verify all main outputs are equal.
    pub fn verify_equal_outputs(&self) -> bool {
        self.outputs.iter().all(|o| o.amount == self.output_amount)
    }

    /// Get all outputs (main + change).
    pub fn all_outputs(&self) -> Vec<&OutputDef> {
        self.outputs
            .iter()
            .chain(self.change_outputs.iter())
            .collect()
    }

    /// Get the attached witness stack for `input_index`, if present.
    pub fn witness(&self, input_index: usize) -> Option<&[Vec<u8>]> {
        self.witnesses.get(input_index).map(Vec::as_slice)
    }

    /// Get all witness stacks aligned with `self.inputs`.
    pub fn witnesses(&self) -> &[Vec<Vec<u8>>] {
        &self.witnesses
    }

    /// Returns `true` if every input has an attached witness stack.
    pub fn is_fully_signed(&self) -> bool {
        !self.inputs.is_empty()
            && self.witnesses.len() == self.inputs.len()
            && self.witnesses.iter().all(|w| !w.is_empty())
    }

    /// Build the canonical `bitcoin::Transaction` representation (v2, RBF sequence `0xfffffffd`,
    /// locktime `0`), optionally attaching `self.witnesses`.
    pub(crate) fn to_bitcoin_transaction(
        &self,
        include_witnesses: bool,
    ) -> Result<bitcoin::Transaction> {
        if include_witnesses && self.witnesses.len() != self.inputs.len() {
            return Err(CoinJoinError::InvalidTransaction(
                "Witness count does not match input count".into(),
            ));
        }

        let tx_inputs: Vec<TxIn> = self
            .inputs
            .iter()
            .enumerate()
            .map(|(idx, inp)| {
                let witness = if include_witnesses {
                    Witness::from_slice(&self.witnesses[idx])
                } else {
                    Witness::new()
                };
                TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array(inp.txid), inp.vout),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness,
                }
            })
            .collect();

        let tx_outputs: Vec<TxOut> = self
            .outputs
            .iter()
            .chain(self.change_outputs.iter())
            .map(|out| TxOut {
                value: Amount::from_sat(out.amount),
                script_pubkey: ScriptBuf::from_bytes(out.script_pubkey.clone()),
            })
            .collect();

        Ok(bitcoin::Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: tx_inputs,
            output: tx_outputs,
        })
    }

    /// Serialize the unsigned CoinJoin transaction in standard consensus format.
    pub fn unsigned_tx_bytes(&self) -> Result<Vec<u8>> {
        let tx = self.to_bitcoin_transaction(false)?;
        Ok(btc_serialize(&tx))
    }

    /// Compute the BIP143 segwit v0 sighash for a P2WPKH input at `input_index`.
    pub fn p2wpkh_sighash(&self, input_index: usize, sighash_type: u8) -> Result<[u8; 32]> {
        let input = self.inputs.get(input_index).ok_or_else(|| {
            CoinJoinError::InvalidTransaction(format!("Input index {} out of bounds", input_index))
        })?;
        if !is_p2wpkh_script(&input.script_pubkey) {
            return Err(CoinJoinError::VerificationFailed(format!(
                "Input {} script_pubkey is not 22-byte P2WPKH",
                input_index
            )));
        }
        let sighash_ty =
            EcdsaSighashType::from_standard(u32::from(sighash_type)).map_err(|_| {
                CoinJoinError::VerificationFailed(format!(
                    "Invalid ECDSA sighash type 0x{:02x}",
                    sighash_type
                ))
            })?;

        let tx = self.to_bitcoin_transaction(false)?;
        let spk = ScriptBuf::from_bytes(input.script_pubkey.clone());
        let mut cache = SighashCache::new(&tx);
        let digest = cache
            .p2wpkh_signature_hash(
                input_index,
                &spk,
                Amount::from_sat(input.amount),
                sighash_ty,
            )
            .map_err(|e| {
                CoinJoinError::VerificationFailed(format!("BIP143 sighash computation failed: {e}"))
            })?;
        Ok(*digest.as_byte_array())
    }

    /// Compute the BIP341 Taproot key-path sighash for a P2TR input at `input_index`.
    ///
    /// Commits to every input's prevout amount and `script_pubkey` (`Prevouts::All`).
    pub fn p2tr_key_path_sighash(&self, input_index: usize, sighash_type: u8) -> Result<[u8; 32]> {
        let input = self.inputs.get(input_index).ok_or_else(|| {
            CoinJoinError::InvalidTransaction(format!("Input index {} out of bounds", input_index))
        })?;
        if !is_p2tr_script(&input.script_pubkey) {
            return Err(CoinJoinError::VerificationFailed(format!(
                "Input {} script_pubkey is not 34-byte P2TR",
                input_index
            )));
        }
        let sighash_ty = TapSighashType::from_consensus_u8(sighash_type).map_err(|_| {
            CoinJoinError::VerificationFailed(format!(
                "Invalid Taproot sighash type 0x{:02x}",
                sighash_type
            ))
        })?;

        let tx = self.to_bitcoin_transaction(false)?;
        let prevouts: Vec<TxOut> = self
            .inputs
            .iter()
            .map(|inp| TxOut {
                value: Amount::from_sat(inp.amount),
                script_pubkey: ScriptBuf::from_bytes(inp.script_pubkey.clone()),
            })
            .collect();

        let mut cache = SighashCache::new(&tx);
        let digest = cache
            .taproot_key_spend_signature_hash(input_index, &Prevouts::All(&prevouts), sighash_ty)
            .map_err(|e| {
                CoinJoinError::VerificationFailed(format!("BIP341 sighash computation failed: {e}"))
            })?;
        Ok(*digest.as_byte_array())
    }

    /// Cryptographically verify a witness stack for `input_index`.
    ///
    /// Supports:
    /// - **P2WPKH** (`OP_0 <20-byte-hash160>`): 2-item witness `[der_sig_with_sighash, compressed_pubkey_33]`,
    ///   verifying `HASH160(pubkey) == script_pubkey[2..22]` and BIP143 ECDSA signature (strict DER, low-S).
    /// - **P2TR key-path** (`OP_1 <32-byte-xonly-key>`): 1-item witness `[schnorr_sig_64_or_65]`,
    ///   verifying BIP340 Schnorr signature against the BIP341 key-path sighash over all prevouts.
    pub fn verify_input_witness(&self, input_index: usize, witness: &[Vec<u8>]) -> Result<()> {
        let input = self.inputs.get(input_index).ok_or_else(|| {
            CoinJoinError::InvalidTransaction(format!("Input index {} out of bounds", input_index))
        })?;

        let spk = &input.script_pubkey;
        let secp = Secp256k1::verification_only();

        if is_p2wpkh_script(spk) {
            if witness.len() != 2 {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "P2WPKH input {} requires 2-item witness [signature, compressed_pubkey], got {}",
                    input_index,
                    witness.len()
                )));
            }

            let sig_bytes = &witness[0];
            let pubkey_bytes = &witness[1];

            if pubkey_bytes.len() != 33 || (pubkey_bytes[0] != 0x02 && pubkey_bytes[0] != 0x03) {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "P2WPKH input {} requires a 33-byte compressed public key",
                    input_index
                )));
            }

            let pubkey = PublicKey::from_slice(pubkey_bytes).map_err(|e| {
                CoinJoinError::VerificationFailed(format!(
                    "P2WPKH input {} invalid public key: {e}",
                    input_index
                ))
            })?;

            let pk_hash = hash160::Hash::hash(pubkey_bytes);
            if pk_hash.as_byte_array() != &spk[2..22] {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "P2WPKH input {} public key hash does not match script_pubkey",
                    input_index
                )));
            }

            let ecdsa_sig = bitcoin::ecdsa::Signature::from_slice(sig_bytes).map_err(|e| {
                CoinJoinError::VerificationFailed(format!(
                    "P2WPKH input {} invalid DER signature or sighash byte: {e}",
                    input_index
                ))
            })?;

            let sighash =
                self.p2wpkh_sighash(input_index, ecdsa_sig.sighash_type.to_u32() as u8)?;
            let msg = Message::from_digest(sighash);
            secp.verify_ecdsa(&msg, &ecdsa_sig.signature, &pubkey)
                .map_err(|e| {
                    CoinJoinError::VerificationFailed(format!(
                        "P2WPKH input {} ECDSA signature verification failed: {e}",
                        input_index
                    ))
                })?;

            Ok(())
        } else if is_p2tr_script(spk) {
            if witness.len() != 1 {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "P2TR key-path input {} requires 1-item witness [schnorr_signature], got {}",
                    input_index,
                    witness.len()
                )));
            }

            let sig_bytes = &witness[0];
            let tap_sig = bitcoin::taproot::Signature::from_slice(sig_bytes).map_err(|e| {
                CoinJoinError::VerificationFailed(format!(
                    "P2TR input {} invalid Schnorr signature or sighash byte: {e}",
                    input_index
                ))
            })?;

            let xonly = XOnlyPublicKey::from_slice(&spk[2..34]).map_err(|e| {
                CoinJoinError::VerificationFailed(format!(
                    "P2TR input {} invalid x-only output pubkey in script_pubkey: {e}",
                    input_index
                ))
            })?;

            let sighash = self.p2tr_key_path_sighash(input_index, tap_sig.sighash_type as u8)?;
            let msg = Message::from_digest(sighash);
            secp.verify_schnorr(&tap_sig.signature, &msg, &xonly)
                .map_err(|e| {
                    CoinJoinError::VerificationFailed(format!(
                        "P2TR input {} Schnorr signature verification failed: {e}",
                        input_index
                    ))
                })?;

            Ok(())
        } else {
            Err(CoinJoinError::VerificationFailed(format!(
                "Input {} has unsupported or empty script_pubkey (len {}); expected 22-byte P2WPKH or 34-byte P2TR",
                input_index,
                spk.len()
            )))
        }
    }

    /// Verify and attach a witness stack for `input_index`.
    pub fn attach_verified_witness(
        &mut self,
        input_index: usize,
        witness: Vec<Vec<u8>>,
    ) -> Result<()> {
        if self.witnesses.len() != self.inputs.len() {
            return Err(CoinJoinError::InvalidTransaction(
                "Witness vector length does not match input count".into(),
            ));
        }
        self.verify_input_witness(input_index, &witness)?;
        self.witnesses[input_index] = witness;
        Ok(())
    }

    /// Re-verify every input's attached witness and return the consensus-serialized
    /// BIP141 signed transaction bytes.
    pub fn extract_signed_tx(&self) -> Result<Vec<u8>> {
        if !self.is_fully_signed() {
            return Err(CoinJoinError::VerificationFailed(
                "CoinJoin transaction is missing one or more input witnesses".into(),
            ));
        }
        for i in 0..self.inputs.len() {
            self.verify_input_witness(i, &self.witnesses[i])?;
        }
        let tx = self.to_bitcoin_transaction(true)?;
        Ok(btc_serialize(&tx))
    }
}

/// Returns `true` if `script_pubkey` is a standard 22-byte P2WPKH script (`OP_0 <20>`).
pub(crate) fn is_p2wpkh_script(script_pubkey: &[u8]) -> bool {
    script_pubkey.len() == 22 && script_pubkey[0] == 0x00 && script_pubkey[1] == 0x14
}

/// Returns `true` if `script_pubkey` is a standard 34-byte P2TR script (`OP_1 <32>`).
pub(crate) fn is_p2tr_script(script_pubkey: &[u8]) -> bool {
    script_pubkey.len() == 34 && script_pubkey[0] == 0x51 && script_pubkey[1] == 0x20
}

/// Shuffle a vector deterministically using a seed.
fn shuffle_with_seed<T: Clone>(items: &[T], seed: &[u8; 32]) -> Vec<T> {
    if items.is_empty() {
        return Vec::new();
    }

    let mut result: Vec<(T, u64)> = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let mut hasher = Sha256::new();
            hasher.update(seed);
            hasher.update(i.to_le_bytes());
            let hash = hasher.finalize();
            let sort_key = u64::from_le_bytes([
                hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
            ]);
            (item.clone(), sort_key)
        })
        .collect();

    result.sort_by_key(|(_, key)| *key);
    result.into_iter().map(|(item, _)| item).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builder_creation() {
        let builder = CoinJoinBuilder::new();
        assert_eq!(builder.participants.len(), 0);
        assert_eq!(builder.min_participants, 2);
    }

    #[test]
    fn test_add_participant() {
        let mut builder = CoinJoinBuilder::new();
        builder.add_participant_simple(
            "alice",
            vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)],
            vec![0x00, 0x14],
        );
        assert_eq!(builder.participants.len(), 1);
    }

    #[test]
    fn test_build_coinjoin() {
        let mut builder = CoinJoinBuilder::new();

        builder.add_participant_simple(
            "alice",
            vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)],
            vec![0x00, 0x14, 0x01],
        );
        builder.add_participant_simple(
            "bob",
            vec![InputRef::from_outpoint([2u8; 32], 0, 100_000)],
            vec![0x00, 0x14, 0x02],
        );
        builder.set_output_amount(50_000);
        builder.set_fee_rate(1.0);

        let tx = builder.build().unwrap();

        assert_eq!(tx.participant_count, 2);
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.outputs.len(), 2);
        assert!(tx.verify_equal_outputs());
    }

    #[test]
    fn test_insufficient_funds() {
        let mut builder = CoinJoinBuilder::new();

        builder.add_participant_simple(
            "alice",
            vec![InputRef::from_outpoint([1u8; 32], 0, 10_000)],
            vec![0x00, 0x14],
        );
        builder.add_participant_simple(
            "bob",
            vec![InputRef::from_outpoint([2u8; 32], 0, 10_000)],
            vec![0x00, 0x14],
        );
        builder.set_output_amount(50_000);

        let result = builder.build();
        assert!(matches!(
            result,
            Err(CoinJoinError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn test_fee_strategies() {
        let mut builder = CoinJoinBuilder::new();
        builder.add_participant_simple(
            "alice",
            vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)],
            vec![0x00, 0x14],
        );
        builder.add_participant_simple(
            "bob",
            vec![InputRef::from_outpoint([2u8; 32], 0, 200_000)],
            vec![0x00, 0x14],
        );

        // Equal
        let fees = builder.calculate_fees(1000).unwrap();
        assert_eq!(fees[0], 500);
        assert_eq!(fees[1], 500);

        // Proportional
        builder.set_fee_strategy(FeeStrategy::Proportional);
        let fees = builder.calculate_fees(1000).unwrap();
        assert!(fees[1] > fees[0]); // Bob has more input

        // Single payer
        builder.set_fee_strategy(FeeStrategy::SinglePayer(1));
        let fees = builder.calculate_fees(1000).unwrap();
        assert_eq!(fees[0], 0);
        assert_eq!(fees[1], 1000);
    }

    #[test]
    fn test_shuffle_deterministic() {
        let items = vec![1, 2, 3, 4, 5];
        let seed = [0u8; 32];

        let shuffled1 = shuffle_with_seed(&items, &seed);
        let shuffled2 = shuffle_with_seed(&items, &seed);

        assert_eq!(shuffled1, shuffled2);
    }
}
