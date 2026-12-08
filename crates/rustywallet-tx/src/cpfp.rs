//! Child-Pays-For-Parent (CPFP) fee-bumping.
//!
//! When a parent transaction is stuck (its fee rate is below what miners
//! will mine), CPFP spends one of the parent's outputs in a high-fee
//! CHILD transaction. Miners consider the package as a whole, so the
//! child's fee pulls the parent through. This complements
//! [`crate::rbf`], which replaces the parent instead — use CPFP when the
//! parent is not RBF-signalled or already signed/broadcast.

use crate::error::{Result, TxError};
use crate::fee::{estimate_vsize_typed, is_dust, InputType, OutputType};
use crate::rbf::sequence;
use crate::types::{Transaction, TxInput, TxOutput};

/// Effective fee rate of a parent+child package, in sat/vB (ceil).
///
/// Miners evaluate the combined package: total fee over total virtual
/// size. A parent stuck below the mempool minimum can be rescued by a
/// child whose fee lifts this combined rate above it.
///
/// # Arguments
/// * `parent_vsize` - Parent virtual size
/// * `parent_fee` - Fee already paid by the parent
/// * `child_vsize` - Child virtual size
/// * `child_fee` - Fee paid by the child
pub fn effective_fee_rate(
    parent_vsize: usize,
    parent_fee: u64,
    child_vsize: usize,
    child_fee: u64,
) -> u64 {
    let total_vsize = (parent_vsize as u64).saturating_add(child_vsize as u64);
    if total_vsize == 0 {
        return 0;
    }
    let total_fee = parent_fee.saturating_add(child_fee);
    total_fee.div_ceil(total_vsize)
}

/// Minimum child fee that lifts the parent+child package to `target_rate`.
///
/// This is the CPFP bump target: `child_fee` must be at least this for the
/// package's effective rate to clear `target_rate` (sat/vB).
pub fn required_child_fee(
    parent_vsize: usize,
    parent_fee: u64,
    child_vsize: usize,
    target_rate: u64,
) -> u64 {
    let total_vsize = (parent_vsize as u64).saturating_add(child_vsize as u64);
    let package_needed = target_rate.saturating_mul(total_vsize);
    package_needed.saturating_sub(parent_fee).max(1)
}

/// Builder for a CPFP child transaction.
///
/// Builds a child that spends one output of an unconfirmed parent to a
/// single destination, with the fee sized so the parent+child package
/// reaches the target rate. The child output is the parent output minus
/// the fee (sweep), keeping the child minimal. The parent output's
/// script_pubkey is not stored on the transaction; it is passed to the
/// signer alongside the value (see [`crate::sign_p2wpkh`]).
#[derive(Debug)]
pub struct CpfpBuilder {
    parent_txid: Option<[u8; 32]>,
    parent_vout: u32,
    parent_value: u64,
    parent_fee: u64,
    parent_vsize: usize,
    input_type: InputType,
    destination: Option<Vec<u8>>,
    target_rate: u64,
}

impl Default for CpfpBuilder {
    fn default() -> Self {
        Self {
            parent_txid: None,
            parent_vout: 0,
            parent_value: 0,
            parent_fee: 0,
            parent_vsize: 0,
            input_type: InputType::P2wpkh,
            destination: None,
            target_rate: 0,
        }
    }
}

impl CpfpBuilder {
    /// Create a new CPFP builder (rate defaults to 1 sat/vB, input type defaults to P2WPKH).
    pub fn new() -> Self {
        Self {
            target_rate: 1,
            ..Self::default()
        }
    }

    /// Override the expected input type for the spent parent output (defaults to P2WPKH).
    pub fn input_type(mut self, input_type: InputType) -> Self {
        self.input_type = input_type;
        self
    }

    /// The parent output this child spends (must be one we control).
    pub fn parent(mut self, txid: [u8; 32], vout: u32, value: u64) -> Self {
        self.parent_txid = Some(txid);
        self.parent_vout = vout;
        self.parent_value = value;
        self
    }

    /// Total fee already paid by the (stuck) parent.
    pub fn parent_fee(mut self, fee: u64) -> Self {
        self.parent_fee = fee;
        self
    }

    /// Parent virtual size.
    pub fn parent_vsize(mut self, vsize: usize) -> Self {
        self.parent_vsize = vsize;
        self
    }

    /// Destination script for the child output.
    pub fn destination(mut self, script_pubkey: Vec<u8>) -> Self {
        self.destination = Some(script_pubkey);
        self
    }

    /// Desired package fee rate in sat/vB.
    pub fn target_rate(mut self, sat_per_vb: u64) -> Self {
        self.target_rate = sat_per_vb;
        self
    }

    /// Build the child transaction.
    pub fn build(self) -> Result<Transaction> {
        let parent_txid = self.parent_txid.ok_or(TxError::InvalidTransaction(
            "CPFP child needs a parent output (call .parent(..))".into(),
        ))?;
        let destination = self.destination.ok_or(TxError::InvalidTransaction(
            "CPFP child needs a destination (call .destination(..))".into(),
        ))?;

        if self.target_rate == 0 {
            return Err(TxError::InvalidTransaction(
                "target_rate must be > 0".into(),
            ));
        }

        // Child: 1 input (default P2WPKH) + 1 output classified from destination script
        let output_type = OutputType::from_script_pubkey(&destination).unwrap_or(OutputType::P2pkh);
        let child_vsize = estimate_vsize_typed(&[self.input_type], &[output_type]);
        let child_fee = required_child_fee(
            self.parent_vsize,
            self.parent_fee,
            child_vsize,
            self.target_rate,
        );

        if child_fee > self.parent_value {
            return Err(TxError::InsufficientFunds {
                needed: child_fee,
                available: self.parent_value,
            });
        }
        let child_value = self.parent_value - child_fee;
        if is_dust(child_value, true) {
            return Err(TxError::DustOutput(child_value));
        }

        // Keep the child itself replaceable (best practice for fee management).
        let mut input = TxInput::new(parent_txid, self.parent_vout);
        input.sequence = sequence::RBF_ENABLED;

        let mut tx = Transaction::new();
        tx.inputs.push(input);
        tx.outputs.push(TxOutput::new(child_value, destination));
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEST: &[u8] = &[
        0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn test_effective_fee_rate_math() {
        // 2000 sats over 300 vB = 6.67 -> ceil 7
        assert_eq!(effective_fee_rate(200, 1000, 100, 1000), 7);
        // Exact division: 3000 sats over 300 vB = 10
        assert_eq!(effective_fee_rate(200, 2000, 100, 1000), 10);
        // Zero size package
        assert_eq!(effective_fee_rate(0, 0, 0, 0), 0);
    }

    #[test]
    fn test_required_child_fee_math() {
        // Package of 300 vB at 10 sat/vB needs 3000; parent paid 1000 -> child 2000
        assert_eq!(required_child_fee(200, 1000, 100, 10), 2000);
        // Parent already at/above target: still pay something (min 1 sat)
        assert_eq!(required_child_fee(200, 5000, 100, 10), 1);
    }

    #[test]
    fn test_cpfp_builder_round_trip() {
        let child = CpfpBuilder::new()
            .parent([1u8; 32], 0, 90_000)
            .parent_fee(1_000)
            .parent_vsize(141)
            .destination(DEST.to_vec())
            .target_rate(20)
            .build()
            .unwrap();

        assert_eq!(child.inputs.len(), 1);
        assert_eq!(child.outputs.len(), 1);
        assert_eq!(child.inputs[0].txid, [1u8; 32]);
        assert_eq!(child.inputs[0].vout, 0);

        // Package-rate property: effective rate must reach the target
        let child_fee = 90_000 - child.outputs[0].value;
        let child_vsize = estimate_vsize_typed(&[InputType::P2wpkh], &[OutputType::P2wpkh]);
        let rate = effective_fee_rate(141, 1_000, child_vsize, child_fee);
        assert!(rate >= 20, "package rate {rate} below target 20");
    }

    #[test]
    fn test_cpfp_insufficient_parent_value() {
        let err = CpfpBuilder::new()
            .parent([2u8; 32], 1, 100)
            .parent_fee(0)
            .parent_vsize(200)
            .destination(DEST.to_vec())
            .target_rate(100) // needs ~30k sat fee, parent output is 100 sat
            .build()
            .unwrap_err();
        assert!(matches!(err, TxError::InsufficientFunds { .. }));
    }

    #[test]
    fn test_cpfp_missing_fields() {
        // No parent set
        let err = CpfpBuilder::new()
            .destination(DEST.to_vec())
            .build()
            .unwrap_err();
        assert!(matches!(err, TxError::InvalidTransaction(_)));
        // No destination
        let err = CpfpBuilder::new()
            .parent([3u8; 32], 0, 50_000)
            .build()
            .unwrap_err();
        assert!(matches!(err, TxError::InvalidTransaction(_)));
    }
}
