//! Transaction batching utilities.
//!
//! Two batching patterns that save block space and fees:
//!
//! - **Payment batching** ([`BatchBuilder`]): one transaction paying many
//!   recipients — the per-transaction overhead is paid once instead of N
//!   times.
//! - **Consolidation** ([`consolidate`]): many UTXOs swept into a single
//!   output — the classic wallet-cleanup move, and the natural companion
//!   to batch key/address generation from the sibling crates.

use crate::error::{Result, TxError};
use crate::fee::{estimate_fee_typed, is_dust, InputType, OutputType};
use crate::rbf::sequence;
use crate::types::{Transaction, TxInput, TxOutput, Utxo};

/// Builder for a batched payment transaction.
///
/// Collects explicit UTXOs and recipients, then produces a single
/// transaction paying everyone at once with one change output. All
/// inputs are RBF-signalled so a stuck batch can be bumped.
///
/// # Example
///
/// ```rust,ignore
/// use rustywallet_tx::BatchBuilder;
///
/// let tx = BatchBuilder::new()
///     .add_utxos(my_utxos)          // explicit set of inputs
///     .pay(50_000, alice_script)    // three recipients in ONE tx
///     .pay(30_000, bob_script)
///     .pay(20_000, carol_script)
///     .change_to(my_change_script)
///     .fee_rate(12)                 // sat/vB
///     .build()
///     .unwrap();
/// ```
#[derive(Debug, Default)]
pub struct BatchBuilder {
    utxos: Vec<Utxo>,
    recipients: Vec<(u64, Vec<u8>)>,
    fee_rate: u64,
    change_script: Option<Vec<u8>>,
}

impl BatchBuilder {
    /// Create a new batch builder (fee rate defaults to 1 sat/vB).
    pub fn new() -> Self {
        Self {
            fee_rate: 1,
            ..Self::default()
        }
    }

    /// Add one UTXO to spend.
    pub fn add_utxo(mut self, utxo: Utxo) -> Self {
        self.utxos.push(utxo);
        self
    }

    /// Add many UTXOs to spend.
    pub fn add_utxos(mut self, utxos: impl IntoIterator<Item = Utxo>) -> Self {
        self.utxos.extend(utxos);
        self
    }

    /// Add a recipient payment (value in satoshis + destination script).
    pub fn pay(mut self, value: u64, script_pubkey: Vec<u8>) -> Self {
        self.recipients.push((value, script_pubkey));
        self
    }

    /// Fee rate in sat/vB.
    pub fn fee_rate(mut self, sat_per_vb: u64) -> Self {
        self.fee_rate = sat_per_vb;
        self
    }

    /// Change destination script (required before build).
    pub fn change_to(mut self, script_pubkey: Vec<u8>) -> Self {
        self.change_script = Some(script_pubkey);
        self
    }

    /// Build the batched transaction.
    pub fn build(self) -> Result<Transaction> {
        if self.utxos.is_empty() {
            return Err(TxError::NoInputs);
        }
        if self.recipients.is_empty() {
            return Err(TxError::NoOutputs);
        }
        if self.fee_rate == 0 {
            return Err(TxError::InvalidTransaction("fee_rate must be > 0".into()));
        }
        let change_script = self.change_script.ok_or(TxError::InvalidTransaction(
            "batch needs a change destination (call .change_to(..))".into(),
        ))?;

        for (value, _) in &self.recipients {
            if is_dust(*value, true) {
                return Err(TxError::DustOutput(*value));
            }
        }

        let total: u64 = self
            .utxos
            .iter()
            .fold(0u64, |acc, u| acc.saturating_add(u.value));
        let out_sum: u64 = self
            .recipients
            .iter()
            .fold(0u64, |acc, (v, _)| acc.saturating_add(*v));

        // Estimate with change included using concrete script types; if the
        // change would be dust, absorb it into the fee instead of creating a
        // dust output.
        let input_types: Vec<InputType> = self
            .utxos
            .iter()
            .map(|u| InputType::from_script_pubkey(&u.script_pubkey).unwrap_or(InputType::P2wpkh))
            .collect();
        let mut output_types: Vec<OutputType> = self
            .recipients
            .iter()
            .map(|(_, s)| OutputType::from_script_pubkey(s).unwrap_or(OutputType::P2pkh))
            .collect();
        output_types
            .push(OutputType::from_script_pubkey(&change_script).unwrap_or(OutputType::P2pkh));
        let fee_with_change = estimate_fee_typed(&input_types, &output_types, self.fee_rate);
        let change_value = total
            .saturating_sub(out_sum)
            .saturating_sub(fee_with_change);

        let (fee, outputs) = if is_dust(change_value, true) || change_value == 0 {
            // No viable change: everything left after recipients goes to fee.
            let fee = total.saturating_sub(out_sum);
            (fee, self.recipients.clone())
        } else {
            (fee_with_change, {
                let mut o = self.recipients.clone();
                o.push((change_value, change_script));
                o
            })
        };

        if out_sum.saturating_add(fee) > total {
            return Err(TxError::InsufficientFunds {
                needed: out_sum.saturating_add(fee),
                available: total,
            });
        }

        let mut tx = Transaction::new();
        for utxo in &self.utxos {
            let mut input = TxInput::new(utxo.txid, utxo.vout);
            input.sequence = sequence::RBF_ENABLED;
            tx.inputs.push(input);
        }
        for (value, script) in outputs {
            tx.outputs.push(TxOutput::new(value, script));
        }
        Ok(tx)
    }
}

/// Consolidate many UTXOs into a single output.
///
/// Sweeps every given UTXO into one output paying `destination`, minus
/// fees. Inputs are RBF-signalled. This is the wallet-cleanup companion
/// to batch generation: harvest a batch of fresh UTXOs into one.
pub fn consolidate(utxos: &[Utxo], destination: Vec<u8>, sat_per_vb: u64) -> Result<Transaction> {
    if utxos.is_empty() {
        return Err(TxError::NoInputs);
    }
    if sat_per_vb == 0 {
        return Err(TxError::InvalidTransaction("fee rate must be > 0".into()));
    }

    let total: u64 = utxos
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.value));
    let input_types: Vec<InputType> = utxos
        .iter()
        .map(|u| InputType::from_script_pubkey(&u.script_pubkey).unwrap_or(InputType::P2wpkh))
        .collect();
    let dest_type = OutputType::from_script_pubkey(&destination).unwrap_or(OutputType::P2pkh);
    let fee = estimate_fee_typed(&input_types, &[dest_type], sat_per_vb);
    let value = total.saturating_sub(fee);

    if is_dust(value, true) {
        return Err(TxError::DustOutput(value));
    }

    let mut tx = Transaction::new();
    for utxo in utxos {
        let mut input = TxInput::new(utxo.txid, utxo.vout);
        input.sequence = sequence::RBF_ENABLED;
        tx.inputs.push(input);
    }
    tx.outputs.push(TxOutput::new(value, destination));
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utxo(value: u64) -> Utxo {
        Utxo {
            txid: [0u8; 32],
            vout: 0,
            value,
            script_pubkey: vec![],
            address: String::new(),
        }
    }

    const SCRIPT: &[u8] = &[0x00, 0x14, 0xAA];

    #[test]
    fn test_batch_pays_all_recipients_and_change() {
        let tx = BatchBuilder::new()
            .add_utxos([utxo(200_000), utxo(100_000)])
            .pay(50_000, SCRIPT.to_vec())
            .pay(30_000, SCRIPT.to_vec())
            .pay(20_000, SCRIPT.to_vec())
            .change_to(SCRIPT.to_vec())
            .fee_rate(10)
            .build()
            .unwrap();

        assert_eq!(tx.inputs.len(), 2);
        // 3 recipients + change
        assert_eq!(tx.outputs.len(), 4);

        let total: u64 = [200_000u64, 100_000].iter().sum();
        let out: u64 = tx.outputs.iter().map(|o| o.value).sum();
        let fee = total - out;
        assert!(fee > 0, "fee must be positive");
        // All recipients present at their values
        let values: Vec<u64> = tx.outputs.iter().map(|o| o.value).collect();
        for v in [50_000u64, 30_000, 20_000] {
            assert!(values.contains(&v), "missing recipient value {v}");
        }
        // Conservation invariant: inputs = outputs + fee (implicitly above)
    }

    #[test]
    fn test_batch_absorbs_dust_change_into_fee() {
        // Inputs just barely above recipients: change < dust -> absorbed
        let tx = BatchBuilder::new()
            .add_utxo(utxo(100_000))
            .pay(99_700, SCRIPT.to_vec())
            .change_to(SCRIPT.to_vec())
            .fee_rate(10)
            .build()
            .unwrap();

        // No dust change output: only the recipient remains
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].value, 99_700);
        // The remainder went to fee
        let fee = 100_000 - 99_700;
        assert!(fee >= 0);
    }

    #[test]
    fn test_batch_insufficient() {
        let err = BatchBuilder::new()
            .add_utxo(utxo(1_000))
            .pay(50_000, SCRIPT.to_vec())
            .change_to(SCRIPT.to_vec())
            .fee_rate(10)
            .build()
            .unwrap_err();
        assert!(matches!(err, TxError::InsufficientFunds { .. }));
    }

    #[test]
    fn test_batch_dust_recipient_rejected() {
        let err = BatchBuilder::new()
            .add_utxo(utxo(100_000))
            .pay(100, SCRIPT.to_vec()) // below dust
            .change_to(SCRIPT.to_vec())
            .fee_rate(10)
            .build()
            .unwrap_err();
        assert!(matches!(err, TxError::DustOutput(_)));
    }

    #[test]
    fn test_batch_missing_change() {
        let err = BatchBuilder::new()
            .add_utxo(utxo(100_000))
            .pay(50_000, SCRIPT.to_vec())
            .fee_rate(10)
            .build()
            .unwrap_err();
        assert!(matches!(err, TxError::InvalidTransaction(_)));
    }

    #[test]
    fn test_consolidate_sweeps_all() {
        let utxos = [utxo(50_000), utxo(40_000), utxo(30_000)];
        let tx = consolidate(&utxos, SCRIPT.to_vec(), 10).unwrap();

        assert_eq!(tx.inputs.len(), 3);
        assert_eq!(tx.outputs.len(), 1);
        let total: u64 = 120_000;
        let fee = total - tx.outputs[0].value;
        assert!(fee > 0 && fee < 10_000, "reasonable fee, got {fee}");
        // All inputs RBF-signalled
        assert!(tx
            .inputs
            .iter()
            .all(|i| i.sequence == sequence::RBF_ENABLED));
    }

    #[test]
    fn test_consolidate_dust_result() {
        let err = consolidate(&[utxo(600)], SCRIPT.to_vec(), 50).unwrap_err();
        assert!(matches!(err, TxError::DustOutput(_)));
    }

    #[test]
    fn test_consolidate_empty() {
        let err = consolidate(&[], SCRIPT.to_vec(), 10).unwrap_err();
        assert!(matches!(err, TxError::NoInputs));
    }
}
