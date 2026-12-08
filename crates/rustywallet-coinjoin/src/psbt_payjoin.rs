//! PSBT-based PayJoin (BIP78) implementation.
//!
//! Provides local PayJoin PSBT construction, BIP78 anti-theft verification,
//! and finalization for hardware wallet compatibility.
//!
//! **Note:** No network transport (BIP78 HTTP client/server or Tor) is included.
//! Applications must exchange the base64-encoded PSBTs over their own transport.

use crate::error::{CoinJoinError, Result};
use crate::types::InputRef;
use rustywallet_psbt::Psbt;

/// PSBT-based PayJoin for BIP78 workflow.
///
/// Enables PayJoin transactions using PSBTs, allowing hardware wallet
/// signing and multi-party workflows.
///
/// # Example
///
/// ```rust,no_run
/// use rustywallet_coinjoin::psbt_payjoin::PsbtPayJoin;
/// use rustywallet_coinjoin::types::InputRef;
///
/// // Receiver creates PayJoin from original PSBT
/// let original_psbt_base64 = "cHNidP8...";
/// let mut payjoin = PsbtPayJoin::from_original_psbt(original_psbt_base64).unwrap();
///
/// // Receiver adds their input
/// let receiver_input = InputRef::from_outpoint([1u8; 32], 0, 50_000);
/// payjoin.add_receiver_input(receiver_input);
///
/// // Create proposal PSBT
/// let proposal = payjoin.create_proposal().unwrap();
/// ```
#[derive(Debug, Clone)]
pub struct PsbtPayJoin {
    /// Original PSBT from sender
    original_psbt: Psbt,
    /// Original PSBT base64 for reference
    original_base64: String,
    /// Receiver's additional inputs
    receiver_inputs: Vec<InputRef>,
    /// Receiver's output script (for increased payment)
    receiver_output_script: Option<Vec<u8>>,
    /// Additional fee contribution from receiver
    fee_contribution: u64,
    /// Minimum fee rate (sat/vB)
    min_fee_rate: Option<f64>,
}

impl PsbtPayJoin {
    /// Create a new PayJoin from the original PSBT.
    ///
    /// The original PSBT is the sender's initial transaction that
    /// the receiver will modify by adding their own inputs.
    pub fn from_original_psbt(psbt_base64: &str) -> Result<Self> {
        let psbt = Psbt::from_base64(psbt_base64)
            .map_err(|e| CoinJoinError::InvalidPsbt(e.to_string()))?;

        Ok(Self {
            original_psbt: psbt,
            original_base64: psbt_base64.to_string(),
            receiver_inputs: Vec::new(),
            receiver_output_script: None,
            fee_contribution: 0,
            min_fee_rate: None,
        })
    }

    /// Create from an existing PSBT object.
    pub fn from_psbt(psbt: Psbt) -> Self {
        let base64 = psbt.to_base64();
        Self {
            original_psbt: psbt,
            original_base64: base64,
            receiver_inputs: Vec::new(),
            receiver_output_script: None,
            fee_contribution: 0,
            min_fee_rate: None,
        }
    }

    /// Add a receiver input to the PayJoin.
    ///
    /// The receiver contributes their own UTXOs to break the
    /// common-input-ownership heuristic.
    pub fn add_receiver_input(&mut self, input: InputRef) -> &mut Self {
        self.receiver_inputs.push(input);
        self
    }

    /// Add multiple receiver inputs.
    pub fn add_receiver_inputs(&mut self, inputs: impl IntoIterator<Item = InputRef>) -> &mut Self {
        self.receiver_inputs.extend(inputs);
        self
    }

    /// Set the receiver's output script.
    ///
    /// This is used to modify the receiver's output amount
    /// to include the contributed input value.
    pub fn set_receiver_output_script(&mut self, script: Vec<u8>) -> &mut Self {
        self.receiver_output_script = Some(script);
        self
    }

    /// Set fee contribution from receiver.
    pub fn set_fee_contribution(&mut self, amount: u64) -> &mut Self {
        self.fee_contribution = amount;
        self
    }

    /// Set minimum fee rate.
    pub fn set_min_fee_rate(&mut self, rate: f64) -> &mut Self {
        self.min_fee_rate = Some(rate);
        self
    }

    /// Get the original PSBT.
    pub fn original_psbt(&self) -> &Psbt {
        &self.original_psbt
    }

    /// Get the original PSBT as base64.
    pub fn original_base64(&self) -> &str {
        &self.original_base64
    }

    /// Get receiver inputs.
    pub fn receiver_inputs(&self) -> &[InputRef] {
        &self.receiver_inputs
    }

    /// Get total receiver input amount (saturating on overflow).
    pub fn receiver_input_total(&self) -> u64 {
        self.receiver_inputs
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.amount))
    }

    /// Create the PayJoin proposal PSBT.
    ///
    /// This creates a new PSBT with the receiver's inputs added.
    /// The sender will verify and sign this proposal.
    pub fn create_proposal(&self) -> Result<Psbt> {
        if self.receiver_inputs.is_empty() {
            return Err(CoinJoinError::PayJoinError(
                "Receiver must contribute at least one input".into(),
            ));
        }

        // Get original transaction data
        let original_tx = self
            .original_psbt
            .unsigned_tx()
            .ok_or_else(|| CoinJoinError::InvalidPsbt("No unsigned transaction".into()))?;

        // Build new transaction with receiver inputs
        let new_tx = self.build_proposal_tx(original_tx)?;

        // Create new PSBT
        let mut psbt = Psbt::from_unsigned_tx(new_tx)
            .map_err(|e| CoinJoinError::InvalidPsbt(e.to_string()))?;

        // Copy UTXO info from original PSBT for original inputs
        let original_input_count = self.original_psbt.input_count();
        for (i, orig_input) in self
            .original_psbt
            .inputs
            .iter()
            .take(original_input_count)
            .enumerate()
        {
            if let Some(ref utxo) = orig_input.witness_utxo {
                psbt.update_input_with_utxo(i, utxo.clone())
                    .map_err(|e| CoinJoinError::InvalidPsbt(e.to_string()))?;
            }

            if let Some(ref tx) = orig_input.non_witness_utxo {
                psbt.update_input_with_non_witness_utxo(i, tx.clone())
                    .map_err(|e| CoinJoinError::InvalidPsbt(e.to_string()))?;
            }
        }

        // Add UTXO info for receiver inputs
        for (i, input) in self.receiver_inputs.iter().enumerate() {
            let input_index = original_input_count + i;
            let utxo = rustywallet_psbt::TxOut {
                value: input.amount,
                script_pubkey: input.script_pubkey.clone(),
            };
            psbt.update_input_with_utxo(input_index, utxo)
                .map_err(|e| CoinJoinError::InvalidPsbt(e.to_string()))?;
        }

        Ok(psbt)
    }

    /// Build the proposal transaction with receiver inputs.
    fn build_proposal_tx(&self, original_tx: &[u8]) -> Result<Vec<u8>> {
        // Parse original transaction
        let (version, inputs, outputs, locktime) = parse_transaction(original_tx)?;

        let mut tx = Vec::new();

        // Version
        tx.extend_from_slice(&version.to_le_bytes());

        // Input count (original + receiver)
        let total_inputs = inputs
            .len()
            .checked_add(self.receiver_inputs.len())
            .ok_or_else(|| CoinJoinError::InvalidTransaction("Input count overflow".into()))?;
        write_compact_size(&mut tx, total_inputs);

        // Original inputs
        for input in &inputs {
            tx.extend_from_slice(&input.txid);
            tx.extend_from_slice(&input.vout.to_le_bytes());
            write_compact_size(&mut tx, input.script_sig.len());
            tx.extend_from_slice(&input.script_sig);
            tx.extend_from_slice(&input.sequence.to_le_bytes());
        }

        // Receiver inputs
        for input in &self.receiver_inputs {
            tx.extend_from_slice(&input.txid);
            tx.extend_from_slice(&input.vout.to_le_bytes());
            tx.push(0x00); // Empty scriptSig
            tx.extend_from_slice(&0xfffffffd_u32.to_le_bytes()); // Sequence
        }

        // Output count
        write_compact_size(&mut tx, outputs.len());

        // Outputs (potentially modified)
        let receiver_total = self.receiver_input_total();
        for output in outputs.iter() {
            // If this is the receiver's output and we have a receiver script, increase amount
            let amount = if self.receiver_output_script.is_some()
                && Some(&output.script_pubkey) == self.receiver_output_script.as_ref()
            {
                output
                    .amount
                    .checked_add(receiver_total)
                    .and_then(|v| v.checked_sub(self.fee_contribution))
                    .ok_or_else(|| {
                        CoinJoinError::FeeError(
                            "Output amount arithmetic overflow/underflow in PayJoin proposal"
                                .into(),
                        )
                    })?
            } else {
                output.amount
            };

            tx.extend_from_slice(&amount.to_le_bytes());
            write_compact_size(&mut tx, output.script_pubkey.len());
            tx.extend_from_slice(&output.script_pubkey);
        }

        // Locktime
        tx.extend_from_slice(&locktime.to_le_bytes());

        Ok(tx)
    }

    /// Verify a PayJoin proposal from the sender's perspective (BIP78 checks).
    ///
    /// Uses a default maximum additional fee allowance of `self.fee_contribution.max(10_000)`
    /// satoshis and `self.receiver_output_script` (if set). For explicit limits, use
    /// [`Self::verify_proposal_with_max_fee`].
    pub fn verify_proposal(&self, proposal: &Psbt) -> Result<()> {
        let max_extra_fee = self.fee_contribution.max(10_000);
        self.verify_proposal_with_max_fee(
            proposal,
            max_extra_fee,
            self.receiver_output_script.as_deref(),
        )
    }

    /// Verify a PayJoin proposal with explicit BIP78 anti-theft rules.
    ///
    /// Checks:
    /// 1. Both original and proposal unsigned transactions parse cleanly and preserve
    ///    `version` and `locktime`.
    /// 2. Proposal contains strictly more inputs than the original transaction and has
    ///    no duplicate outpoints `(txid, vout)`.
    /// 3. Every original sender input `(txid, vout, sequence)` is preserved in the
    ///    proposal, and receiver-added inputs provide UTXO information.
    /// 4. No original output script is deleted or replaced.
    /// 5. Total value reduction on sender/non-payment outputs never exceeds
    ///    `max_additional_fee` satoshis.
    pub fn verify_proposal_with_max_fee(
        &self,
        proposal: &Psbt,
        max_additional_fee: u64,
        payment_output_script: Option<&[u8]>,
    ) -> Result<()> {
        let orig_tx_bytes = self.original_psbt.unsigned_tx().ok_or_else(|| {
            CoinJoinError::InvalidPsbt("Original PSBT missing unsigned tx".into())
        })?;
        let prop_tx_bytes = proposal.unsigned_tx().ok_or_else(|| {
            CoinJoinError::InvalidPsbt("Proposal PSBT missing unsigned tx".into())
        })?;

        let (orig_ver, orig_inputs, orig_outputs, orig_locktime) =
            parse_transaction(orig_tx_bytes)?;
        let (prop_ver, prop_inputs, prop_outputs, prop_locktime) =
            parse_transaction(prop_tx_bytes)?;

        if prop_ver != orig_ver {
            return Err(CoinJoinError::VerificationFailed(format!(
                "Proposal changed transaction version: expected {}, got {}",
                orig_ver, prop_ver
            )));
        }
        if prop_locktime != orig_locktime {
            return Err(CoinJoinError::VerificationFailed(format!(
                "Proposal changed transaction locktime: expected {}, got {}",
                orig_locktime, prop_locktime
            )));
        }

        // Proposal must include at least one additional receiver input
        if prop_inputs.len() <= orig_inputs.len() || proposal.input_count() != prop_inputs.len() {
            return Err(CoinJoinError::VerificationFailed(
                "Proposal must have additional inputs matching PSBT input count".into(),
            ));
        }

        // Reject duplicate outpoints in proposal
        let mut seen_outpoints = std::collections::HashSet::with_capacity(prop_inputs.len());
        for inp in &prop_inputs {
            if !seen_outpoints.insert((inp.txid, inp.vout)) {
                return Err(CoinJoinError::VerificationFailed(
                    "Duplicate input outpoint in PayJoin proposal".into(),
                ));
            }
        }

        // Verify every original sender input (txid, vout, sequence) is preserved
        let mut sender_prop_indices = std::collections::HashSet::with_capacity(orig_inputs.len());
        for orig_inp in &orig_inputs {
            let found = prop_inputs
                .iter()
                .enumerate()
                .find(|(_, p)| p.txid == orig_inp.txid && p.vout == orig_inp.vout);
            let Some((prop_idx, prop_inp)) = found else {
                return Err(CoinJoinError::VerificationFailed(
                    "Original sender input missing from PayJoin proposal".into(),
                ));
            };
            if prop_inp.sequence != orig_inp.sequence {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "Sender input sequence modified: expected {}, got {}",
                    orig_inp.sequence, prop_inp.sequence
                )));
            }
            sender_prop_indices.insert(prop_idx);
        }

        // Receiver-added inputs must supply UTXO info (witness_utxo or non_witness_utxo)
        for (idx, psbt_in) in proposal.inputs.iter().enumerate() {
            if !sender_prop_indices.contains(&idx)
                && psbt_in.witness_utxo.is_none()
                && psbt_in.non_witness_utxo.is_none()
            {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "Receiver input {} is missing UTXO information",
                    idx
                )));
            }
        }

        // Output preservation & anti-theft checks (BIP78)
        if prop_outputs.len() < orig_outputs.len() {
            return Err(CoinJoinError::VerificationFailed(
                "Proposal removed one or more original outputs".into(),
            ));
        }

        let mut matched_prop_outputs = vec![false; prop_outputs.len()];
        let mut total_non_payment_reduction: u64 = 0;

        for orig_out in &orig_outputs {
            // Find matching scriptPubKey in proposal (unused slot)
            let Some((prop_idx, prop_out)) = prop_outputs.iter().enumerate().find(|(idx, po)| {
                !matched_prop_outputs[*idx] && po.script_pubkey == orig_out.script_pubkey
            }) else {
                return Err(CoinJoinError::VerificationFailed(
                    "Original output script missing or redirected in PayJoin proposal".into(),
                ));
            };
            matched_prop_outputs[prop_idx] = true;

            let is_payment_output = payment_output_script
                .map(|s| s == orig_out.script_pubkey.as_slice())
                .unwrap_or(false);

            if !is_payment_output && prop_out.amount < orig_out.amount {
                let reduction = orig_out.amount - prop_out.amount;
                total_non_payment_reduction = total_non_payment_reduction
                    .checked_add(reduction)
                    .ok_or_else(|| {
                        CoinJoinError::VerificationFailed("Output reduction overflow".into())
                    })?;
            }
        }

        if total_non_payment_reduction > max_additional_fee {
            return Err(CoinJoinError::VerificationFailed(format!(
                "Proposal reduces non-payment outputs by {} sats (exceeds max_additional_fee {} sats)",
                total_non_payment_reduction, max_additional_fee
            )));
        }

        Ok(())
    }

    /// Finalize the PayJoin after both parties have signed.
    pub fn finalize(psbt: &mut Psbt) -> Result<Vec<u8>> {
        // Validate all inputs have signatures
        for (i, input) in psbt.inputs.iter().enumerate() {
            if !input.is_finalized() && input.partial_sigs.is_empty() && input.tap_key_sig.is_none()
            {
                return Err(CoinJoinError::VerificationFailed(format!(
                    "Input {} is not signed",
                    i
                )));
            }
        }

        // Finalize
        psbt.finalize()
            .map_err(|e| CoinJoinError::InvalidPsbt(format!("Finalization failed: {}", e)))?;

        // Extract transaction
        psbt.extract_tx()
            .map_err(|e| CoinJoinError::InvalidPsbt(format!("Extraction failed: {}", e)))
    }
}

/// Parsed transaction input.
#[derive(Debug, Clone)]
struct ParsedInput {
    txid: [u8; 32],
    vout: u32,
    script_sig: Vec<u8>,
    sequence: u32,
}

/// Parsed transaction output.
#[derive(Debug, Clone)]
struct ParsedOutput {
    amount: u64,
    script_pubkey: Vec<u8>,
}

/// Bounds-checked slice reader for raw Bitcoin transaction parsing.
fn read_bytes<'a>(tx: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| CoinJoinError::InvalidTransaction("Transaction offset overflow".into()))?;
    let slice = tx
        .get(*offset..end)
        .ok_or_else(|| CoinJoinError::InvalidTransaction("Transaction truncated".into()))?;
    *offset = end;
    Ok(slice)
}

/// Parse a transaction into its components with strict bounds checking (zero panics).
fn parse_transaction(tx: &[u8]) -> Result<(u32, Vec<ParsedInput>, Vec<ParsedOutput>, u32)> {
    if tx.len() < 10 {
        return Err(CoinJoinError::InvalidTransaction(
            "Transaction too short".into(),
        ));
    }

    let mut offset = 0usize;

    // Version
    let ver_bytes = read_bytes(tx, &mut offset, 4)?;
    let version = u32::from_le_bytes([ver_bytes[0], ver_bytes[1], ver_bytes[2], ver_bytes[3]]);

    // Check for witness marker + flag
    let has_witness = tx.get(offset) == Some(&0x00) && tx.get(offset + 1) == Some(&0x01);
    if has_witness {
        offset += 2;
    }

    // Input count
    let input_count = read_compact_size_at(tx, &mut offset)?;
    let mut inputs = Vec::with_capacity(input_count.min(1024));
    for _ in 0..input_count {
        let txid_slice = read_bytes(tx, &mut offset, 32)?;
        let mut txid = [0u8; 32];
        txid.copy_from_slice(txid_slice);

        let vout_slice = read_bytes(tx, &mut offset, 4)?;
        let vout = u32::from_le_bytes([vout_slice[0], vout_slice[1], vout_slice[2], vout_slice[3]]);

        let script_len = read_compact_size_at(tx, &mut offset)?;
        let script_sig = read_bytes(tx, &mut offset, script_len)?.to_vec();

        let seq_slice = read_bytes(tx, &mut offset, 4)?;
        let sequence = u32::from_le_bytes([seq_slice[0], seq_slice[1], seq_slice[2], seq_slice[3]]);

        inputs.push(ParsedInput {
            txid,
            vout,
            script_sig,
            sequence,
        });
    }

    // Output count
    let output_count = read_compact_size_at(tx, &mut offset)?;
    let mut outputs = Vec::with_capacity(output_count.min(1024));
    for _ in 0..output_count {
        let amt_slice = read_bytes(tx, &mut offset, 8)?;
        let amount = u64::from_le_bytes([
            amt_slice[0],
            amt_slice[1],
            amt_slice[2],
            amt_slice[3],
            amt_slice[4],
            amt_slice[5],
            amt_slice[6],
            amt_slice[7],
        ]);

        let script_len = read_compact_size_at(tx, &mut offset)?;
        let script_pubkey = read_bytes(tx, &mut offset, script_len)?.to_vec();

        outputs.push(ParsedOutput {
            amount,
            script_pubkey,
        });
    }

    // Skip witness data if present (bounds-checked!)
    if has_witness {
        for _ in 0..input_count {
            let witness_count = read_compact_size_at(tx, &mut offset)?;
            for _ in 0..witness_count {
                let item_len = read_compact_size_at(tx, &mut offset)?;
                let _ = read_bytes(tx, &mut offset, item_len)?;
            }
        }
    }

    // Locktime
    let lt_slice = read_bytes(tx, &mut offset, 4)?;
    let locktime = u32::from_le_bytes([lt_slice[0], lt_slice[1], lt_slice[2], lt_slice[3]]);

    if offset != tx.len() {
        return Err(CoinJoinError::InvalidTransaction(
            "Trailing bytes after transaction".into(),
        ));
    }

    Ok((version, inputs, outputs, locktime))
}

/// Read compact size encoding from `tx` at `*offset`, advancing `*offset`.
fn read_compact_size_at(tx: &[u8], offset: &mut usize) -> Result<usize> {
    let first = read_bytes(tx, offset, 1)?[0];
    let val: u64 = match first {
        0..=0xfc => first as u64,
        0xfd => {
            let b = read_bytes(tx, offset, 2)?;
            u16::from_le_bytes([b[0], b[1]]) as u64
        }
        0xfe => {
            let b = read_bytes(tx, offset, 4)?;
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64
        }
        0xff => {
            let b = read_bytes(tx, offset, 8)?;
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    };
    usize::try_from(val)
        .map_err(|_| CoinJoinError::InvalidTransaction("Compact size overflows usize".into()))
}

/// Write compact size encoding.
fn write_compact_size(buf: &mut Vec<u8>, size: usize) {
    if size < 0xfd {
        buf.push(size as u8);
    } else if size <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(size as u16).to_le_bytes());
    } else if size <= 0xffffffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(size as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&(size as u64).to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_psbt() -> Psbt {
        // Create a minimal unsigned transaction
        let tx = vec![
            0x02, 0x00, 0x00, 0x00, // version
            0x01, // 1 input
            // input
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, // txid
            0x00, 0x00, 0x00, 0x00, // vout
            0x00, // empty script
            0xff, 0xff, 0xff, 0xff, // sequence
            0x01, // 1 output
            // output
            0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, // value (1 BTC)
            0x16, // script length
            0x00, 0x14, // P2WPKH
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // pubkey hash
            0x00, 0x00, 0x00, 0x00, // locktime
        ];

        Psbt::from_unsigned_tx(tx).unwrap()
    }

    #[test]
    fn test_psbt_payjoin_creation() {
        let psbt = create_test_psbt();
        let payjoin = PsbtPayJoin::from_psbt(psbt);

        assert!(payjoin.receiver_inputs().is_empty());
        assert_eq!(payjoin.receiver_input_total(), 0);
    }

    #[test]
    fn test_add_receiver_input() {
        let psbt = create_test_psbt();
        let mut payjoin = PsbtPayJoin::from_psbt(psbt);

        payjoin.add_receiver_input(InputRef::from_outpoint([1u8; 32], 0, 50_000));

        assert_eq!(payjoin.receiver_inputs().len(), 1);
        assert_eq!(payjoin.receiver_input_total(), 50_000);
    }

    #[test]
    fn test_create_proposal_requires_input() {
        let psbt = create_test_psbt();
        let payjoin = PsbtPayJoin::from_psbt(psbt);

        let result = payjoin.create_proposal();
        assert!(matches!(result, Err(CoinJoinError::PayJoinError(_))));
    }

    #[test]
    fn test_create_proposal() {
        let psbt = create_test_psbt();
        let mut payjoin = PsbtPayJoin::from_psbt(psbt);

        payjoin.add_receiver_input(InputRef::from_outpoint([1u8; 32], 0, 50_000));

        let proposal = payjoin.create_proposal().unwrap();

        // Should have original input + receiver input
        assert_eq!(proposal.input_count(), 2);
    }

    #[test]
    fn test_parse_transaction() {
        let tx = vec![
            0x02, 0x00, 0x00, 0x00, // version
            0x01, // 1 input
            // input
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20, // txid
            0x00, 0x00, 0x00, 0x00, // vout
            0x00, // empty script
            0xff, 0xff, 0xff, 0xff, // sequence
            0x01, // 1 output
            // output
            0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, // value
            0x02, // script length
            0x00, 0x14, // script
            0x00, 0x00, 0x00, 0x00, // locktime
        ];

        let (version, inputs, outputs, locktime) = parse_transaction(&tx).unwrap();

        assert_eq!(version, 2);
        assert_eq!(inputs.len(), 1);
        assert_eq!(outputs.len(), 1);
        assert_eq!(locktime, 0);
        assert_eq!(outputs[0].amount, 100_000_000); // 1 BTC
    }

    fn build_raw_tx(inputs: &[([u8; 32], u32, u32)], outputs: &[(u64, &[u8])]) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&2u32.to_le_bytes());
        write_compact_size(&mut tx, inputs.len());
        for (txid, vout, seq) in inputs {
            tx.extend_from_slice(txid);
            tx.extend_from_slice(&vout.to_le_bytes());
            tx.push(0x00);
            tx.extend_from_slice(&seq.to_le_bytes());
        }
        write_compact_size(&mut tx, outputs.len());
        for (val, spk) in outputs {
            tx.extend_from_slice(&val.to_le_bytes());
            write_compact_size(&mut tx, spk.len());
            tx.extend_from_slice(spk);
        }
        tx.extend_from_slice(&0u32.to_le_bytes());
        tx
    }

    #[test]
    fn test_bip78_verify_proposal_accepts_valid_and_rejects_malicious() {
        let sender_in = ([0x11u8; 32], 0u32, 0xffff_fffdu32);
        let receiver_in = ([0x22u8; 32], 1u32, 0xffff_fffdu32);
        let payment_spk = vec![0x00, 0x14, 0xAA, 0xBB];
        let change_spk = vec![0x00, 0x14, 0xCC, 0xDD];
        let attacker_spk = vec![0x00, 0x14, 0xEE, 0xFF];

        let orig_tx = build_raw_tx(
            &[sender_in],
            &[(100_000, &payment_spk), (50_000, &change_spk)],
        );
        let orig_psbt = Psbt::from_unsigned_tx(orig_tx).unwrap();

        let mut pj = PsbtPayJoin::from_psbt(orig_psbt);
        pj.add_receiver_input(InputRef::from_outpoint(
            receiver_in.0,
            receiver_in.1,
            80_000,
        ));
        pj.set_receiver_output_script(payment_spk.clone());
        pj.set_fee_contribution(500);

        // 1. Valid proposal passes BIP78 verification
        let valid_prop = pj.create_proposal().unwrap();
        pj.verify_proposal(&valid_prop).unwrap();

        // 2. Malicious proposal drops sender's input -> rejected!
        let dropped_in_tx = build_raw_tx(
            &[receiver_in, ([0x33u8; 32], 0, 0xffff_fffd)],
            &[(179_500, &payment_spk), (50_000, &change_spk)],
        );
        let mut dropped_psbt = Psbt::from_unsigned_tx(dropped_in_tx).unwrap();
        dropped_psbt
            .update_input_with_utxo(0, rustywallet_psbt::TxOut::new(80_000, payment_spk.clone()))
            .unwrap();
        dropped_psbt
            .update_input_with_utxo(1, rustywallet_psbt::TxOut::new(80_000, payment_spk.clone()))
            .unwrap();
        assert!(pj.verify_proposal(&dropped_psbt).is_err());

        // 3. Malicious proposal steals sender's change output (redirects scriptPubKey) -> rejected!
        let stolen_change_tx = build_raw_tx(
            &[sender_in, receiver_in],
            &[(179_500, &payment_spk), (50_000, &attacker_spk)],
        );
        let mut stolen_psbt = Psbt::from_unsigned_tx(stolen_change_tx).unwrap();
        stolen_psbt
            .update_input_with_utxo(1, rustywallet_psbt::TxOut::new(80_000, payment_spk.clone()))
            .unwrap();
        assert!(pj.verify_proposal(&stolen_psbt).is_err());

        // 4. Malicious proposal slashes sender change beyond max_additional_fee -> rejected!
        let fee_theft_tx = build_raw_tx(
            &[sender_in, receiver_in],
            &[(179_500, &payment_spk), (10_000, &change_spk)],
        );
        let mut fee_theft_psbt = Psbt::from_unsigned_tx(fee_theft_tx).unwrap();
        fee_theft_psbt
            .update_input_with_utxo(1, rustywallet_psbt::TxOut::new(80_000, payment_spk.clone()))
            .unwrap();
        assert!(pj
            .verify_proposal_with_max_fee(&fee_theft_psbt, 2_000, Some(&payment_spk))
            .is_err());

        // 5. Malicious proposal modifies sender input sequence -> rejected!
        let bad_seq_tx = build_raw_tx(
            &[([0x11u8; 32], 0, 0xffff_ffff), receiver_in],
            &[(179_500, &payment_spk), (50_000, &change_spk)],
        );
        let mut bad_seq_psbt = Psbt::from_unsigned_tx(bad_seq_tx).unwrap();
        bad_seq_psbt
            .update_input_with_utxo(1, rustywallet_psbt::TxOut::new(80_000, payment_spk.clone()))
            .unwrap();
        assert!(pj.verify_proposal(&bad_seq_psbt).is_err());

        // 6. Malicious proposal duplicates sender outpoint -> rejected!
        let dup_in_tx = build_raw_tx(
            &[sender_in, sender_in],
            &[(100_000, &payment_spk), (50_000, &change_spk)],
        );
        let dup_psbt = Psbt::from_unsigned_tx(dup_in_tx).unwrap();
        assert!(pj.verify_proposal(&dup_psbt).is_err());
    }

    #[test]
    fn test_parse_transaction_malformed_zero_panics() {
        // Crafted script_len = 0xffff_ffff on short buffer must return Err, NEVER panic!
        let mut bad_script_len = vec![0x02, 0x00, 0x00, 0x00, 0x01];
        bad_script_len.extend_from_slice(&[0u8; 36]); // txid + vout
        bad_script_len.extend_from_slice(&[0xfe, 0xff, 0xff, 0xff, 0xff]); // huge script_len
        assert!(parse_transaction(&bad_script_len).is_err());

        // Crafted input_count = u64::MAX must return Err, NEVER OOM or panic!
        let huge_inputs = vec![
            0x02, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        ];
        assert!(parse_transaction(&huge_inputs).is_err());

        // Truncated witness item must return Err, NEVER panic!
        let trunc_witness = vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, // segwit, 1 input
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, // 0 outputs
            0x01, 0x50, // witness claims 1 item of 80 bytes, then EOF
        ];
        assert!(parse_transaction(&trunc_witness).is_err());
    }
}
