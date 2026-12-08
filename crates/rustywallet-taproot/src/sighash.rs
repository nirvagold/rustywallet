//! BIP341 Taproot signature hash
//!
//! Implements the BIP341/BIP342 signature hash algorithm for Taproot key-path
//! and script-path spending.

use crate::error::TaprootError;
use crate::tagged_hash::{tagged_hash, write_compact_size, TapLeafHash, TAG_TAP_SIGHASH};
use sha2::{Digest, Sha256};

/// Taproot sighash types
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum TaprootSighashType {
    /// Default sighash (0x00) - equivalent to ALL for Taproot
    #[default]
    Default,
    /// SIGHASH_ALL (0x01)
    All,
    /// SIGHASH_NONE (0x02)
    None,
    /// SIGHASH_SINGLE (0x03)
    Single,
    /// SIGHASH_ALL | SIGHASH_ANYONECANPAY (0x81)
    AllAnyoneCanPay,
    /// SIGHASH_NONE | SIGHASH_ANYONECANPAY (0x82)
    NoneAnyoneCanPay,
    /// SIGHASH_SINGLE | SIGHASH_ANYONECANPAY (0x83)
    SingleAnyoneCanPay,
}

impl TaprootSighashType {
    /// Convert to byte value
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Default => 0x00,
            Self::All => 0x01,
            Self::None => 0x02,
            Self::Single => 0x03,
            Self::AllAnyoneCanPay => 0x81,
            Self::NoneAnyoneCanPay => 0x82,
            Self::SingleAnyoneCanPay => 0x83,
        }
    }

    /// Parse from byte value
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Default),
            0x01 => Some(Self::All),
            0x02 => Some(Self::None),
            0x03 => Some(Self::Single),
            0x81 => Some(Self::AllAnyoneCanPay),
            0x82 => Some(Self::NoneAnyoneCanPay),
            0x83 => Some(Self::SingleAnyoneCanPay),
            _ => None,
        }
    }

    /// Check if ANYONECANPAY flag is set
    pub fn is_anyone_can_pay(self) -> bool {
        matches!(
            self,
            Self::AllAnyoneCanPay | Self::NoneAnyoneCanPay | Self::SingleAnyoneCanPay
        )
    }

    /// Check if this is SIGHASH_NONE
    pub fn is_none(self) -> bool {
        matches!(self, Self::None | Self::NoneAnyoneCanPay)
    }

    /// Check if this is SIGHASH_SINGLE
    pub fn is_single(self) -> bool {
        matches!(self, Self::Single | Self::SingleAnyoneCanPay)
    }
}

/// Transaction input outpoint (txid in internal byte order + vout).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutPoint {
    /// Previous transaction ID (32 bytes, internal byte order)
    pub txid: [u8; 32],
    /// Output index in previous transaction
    pub vout: u32,
}

impl OutPoint {
    /// Create a new outpoint.
    pub const fn new(txid: [u8; 32], vout: u32) -> Self {
        Self { txid, vout }
    }
}

/// Transaction output for sighash computation
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Value in satoshis
    pub value: u64,
    /// Script pubkey
    pub script_pubkey: Vec<u8>,
}

/// Compute full BIP341 signature hash for key-path spending with real transaction outpoints.
#[allow(clippy::too_many_arguments)]
pub fn compute_taproot_key_path_sighash(
    tx_version: i32,
    tx_locktime: u32,
    outpoints: &[OutPoint],
    prevouts: &[TxOut],
    input_index: usize,
    sequences: &[u32],
    outputs: &[TxOut],
    sighash_type: TaprootSighashType,
    annex: Option<&[u8]>,
) -> Result<[u8; 32], TaprootError> {
    compute_sighash(
        tx_version,
        tx_locktime,
        outpoints,
        prevouts,
        input_index,
        sequences,
        outputs,
        sighash_type,
        annex,
        None,
        0,
        0,
    )
}

/// Compute full BIP341/BIP342 signature hash for script-path spending with real transaction outpoints.
#[allow(clippy::too_many_arguments)]
pub fn compute_taproot_script_path_sighash(
    tx_version: i32,
    tx_locktime: u32,
    outpoints: &[OutPoint],
    prevouts: &[TxOut],
    input_index: usize,
    sequences: &[u32],
    outputs: &[TxOut],
    sighash_type: TaprootSighashType,
    annex: Option<&[u8]>,
    leaf_hash: &TapLeafHash,
    key_version: u8,
    codesep_pos: u32,
) -> Result<[u8; 32], TaprootError> {
    compute_sighash(
        tx_version,
        tx_locktime,
        outpoints,
        prevouts,
        input_index,
        sequences,
        outputs,
        sighash_type,
        annex,
        Some(leaf_hash),
        key_version,
        codesep_pos,
    )
}

/// Compute BIP341 signature hash for key path spending.
///
/// # Deprecated
///
/// This function silently substitutes all-zero outpoints (`[0u8; 32]:0`),
/// producing a consensus-invalid signature hash for any real Bitcoin
/// transaction, and cannot report input validation errors (returning
/// `[0u8; 32]` on invalid inputs instead of panicking).
///
/// Use [`compute_taproot_key_path_sighash`] instead.
#[deprecated(
    since = "0.2.1",
    note = "uses zeroed outpoints (consensus-invalid) and hides validation errors; use compute_taproot_key_path_sighash instead"
)]
#[allow(clippy::too_many_arguments)]
pub fn taproot_key_path_sighash(
    tx_version: i32,
    tx_locktime: u32,
    prevouts: &[TxOut],
    input_index: usize,
    sequences: &[u32],
    outputs: &[TxOut],
    sighash_type: TaprootSighashType,
    annex: Option<&[u8]>,
) -> [u8; 32] {
    let zero_outpoints = vec![OutPoint::new([0u8; 32], 0); prevouts.len()];
    compute_sighash(
        tx_version,
        tx_locktime,
        &zero_outpoints,
        prevouts,
        input_index,
        sequences,
        outputs,
        sighash_type,
        annex,
        None,
        0,
        0,
    )
    .unwrap_or([0u8; 32])
}

/// Compute BIP341 signature hash for script path spending.
///
/// # Deprecated
///
/// This function silently substitutes all-zero outpoints (`[0u8; 32]:0`),
/// producing a consensus-invalid signature hash for any real Bitcoin
/// transaction, and cannot report input validation errors (returning
/// `[0u8; 32]` on invalid inputs instead of panicking).
///
/// Use [`compute_taproot_script_path_sighash`] instead.
#[deprecated(
    since = "0.2.1",
    note = "uses zeroed outpoints (consensus-invalid) and hides validation errors; use compute_taproot_script_path_sighash instead"
)]
#[allow(clippy::too_many_arguments)]
pub fn taproot_script_path_sighash(
    tx_version: i32,
    tx_locktime: u32,
    prevouts: &[TxOut],
    input_index: usize,
    sequences: &[u32],
    outputs: &[TxOut],
    sighash_type: TaprootSighashType,
    annex: Option<&[u8]>,
    leaf_hash: &TapLeafHash,
    key_version: u8,
    codesep_pos: u32,
) -> [u8; 32] {
    let zero_outpoints = vec![OutPoint::new([0u8; 32], 0); prevouts.len()];
    compute_sighash(
        tx_version,
        tx_locktime,
        &zero_outpoints,
        prevouts,
        input_index,
        sequences,
        outputs,
        sighash_type,
        annex,
        Some(leaf_hash),
        key_version,
        codesep_pos,
    )
    .unwrap_or([0u8; 32])
}

#[allow(clippy::too_many_arguments)]
fn compute_sighash(
    tx_version: i32,
    tx_locktime: u32,
    outpoints: &[OutPoint],
    prevouts: &[TxOut],
    input_index: usize,
    sequences: &[u32],
    outputs: &[TxOut],
    sighash_type: TaprootSighashType,
    annex: Option<&[u8]>,
    leaf_hash: Option<&TapLeafHash>,
    key_version: u8,
    codesep_pos: u32,
) -> Result<[u8; 32], TaprootError> {
    if outpoints.len() != prevouts.len() || sequences.len() != prevouts.len() {
        return Err(TaprootError::InvalidScript(format!(
            "Mismatched input slices: outpoints={}, prevouts={}, sequences={}",
            outpoints.len(),
            prevouts.len(),
            sequences.len()
        )));
    }
    if input_index >= prevouts.len() {
        return Err(TaprootError::InvalidScript(format!(
            "Input index {} out of bounds for {} inputs",
            input_index,
            prevouts.len()
        )));
    }
    if sighash_type.is_single() && input_index >= outputs.len() {
        return Err(TaprootError::InvalidScript(format!(
            "SIGHASH_SINGLE input index {} >= output count {}",
            input_index,
            outputs.len()
        )));
    }
    if let Some(annex_data) = annex {
        if annex_data.first() != Some(&0x50) {
            return Err(TaprootError::InvalidScript(
                "Taproot annex must start with 0x50".into(),
            ));
        }
    }

    let mut data = Vec::with_capacity(256);

    // Epoch (0x00)
    data.push(0x00);

    // Sighash type
    data.push(sighash_type.to_u8());

    // Transaction version
    data.extend_from_slice(&tx_version.to_le_bytes());

    // Transaction locktime
    data.extend_from_slice(&tx_locktime.to_le_bytes());

    // If not ANYONECANPAY, hash prevouts, amounts, scriptpubkeys, sequences
    if !sighash_type.is_anyone_can_pay() {
        data.extend_from_slice(&hash_prevouts(outpoints));
        data.extend_from_slice(&hash_amounts(prevouts));
        data.extend_from_slice(&hash_scriptpubkeys(prevouts));
        data.extend_from_slice(&hash_sequences(sequences));
    }

    // If not NONE or SINGLE, hash outputs
    if !sighash_type.is_none() && !sighash_type.is_single() {
        data.extend_from_slice(&hash_outputs(outputs));
    }

    // Spend type: (ext_flag * 2) + annex_present
    let mut spend_type = 0u8;
    if annex.is_some() {
        spend_type |= 1;
    }
    if leaf_hash.is_some() {
        spend_type |= 2;
    }
    data.push(spend_type);

    // If ANYONECANPAY, include this input's data
    if sighash_type.is_anyone_can_pay() {
        data.extend_from_slice(&outpoints[input_index].txid);
        data.extend_from_slice(&outpoints[input_index].vout.to_le_bytes());
        data.extend_from_slice(&prevouts[input_index].value.to_le_bytes());
        let spk = &prevouts[input_index].script_pubkey;
        write_compact_size(&mut data, spk.len());
        data.extend_from_slice(spk);
        data.extend_from_slice(&sequences[input_index].to_le_bytes());
    } else {
        let input_index_u32 = u32::try_from(input_index).map_err(|_| {
            TaprootError::InvalidScript(format!("Input index {} exceeds u32::MAX", input_index))
        })?;
        data.extend_from_slice(&input_index_u32.to_le_bytes());
    }

    // Annex hash if present: SHA256(compact_size(len(annex)) || annex)
    if let Some(annex_data) = annex {
        let mut annex_buf = Vec::with_capacity(annex_data.len().saturating_add(9));
        write_compact_size(&mut annex_buf, annex_data.len());
        annex_buf.extend_from_slice(annex_data);
        data.extend_from_slice(&sha256(&annex_buf));
    }

    // If SINGLE, include this output
    if sighash_type.is_single() {
        data.extend_from_slice(&hash_single_output(&outputs[input_index]));
    }

    // Script path extension (BIP342)
    if let Some(leaf) = leaf_hash {
        data.extend_from_slice(leaf.as_bytes());
        data.push(key_version);
        data.extend_from_slice(&codesep_pos.to_le_bytes());
    }

    Ok(tagged_hash(TAG_TAP_SIGHASH, &data))
}

fn hash_prevouts(outpoints: &[OutPoint]) -> [u8; 32] {
    let mut data = Vec::with_capacity(outpoints.len().saturating_mul(36));
    for op in outpoints {
        data.extend_from_slice(&op.txid);
        data.extend_from_slice(&op.vout.to_le_bytes());
    }
    sha256(&data)
}

fn hash_amounts(prevouts: &[TxOut]) -> [u8; 32] {
    let mut data = Vec::with_capacity(prevouts.len().saturating_mul(8));
    for prevout in prevouts {
        data.extend_from_slice(&prevout.value.to_le_bytes());
    }
    sha256(&data)
}

fn hash_scriptpubkeys(prevouts: &[TxOut]) -> [u8; 32] {
    let mut data = Vec::new();
    for prevout in prevouts {
        write_compact_size(&mut data, prevout.script_pubkey.len());
        data.extend_from_slice(&prevout.script_pubkey);
    }
    sha256(&data)
}

fn hash_sequences(sequences: &[u32]) -> [u8; 32] {
    let mut data = Vec::with_capacity(sequences.len().saturating_mul(4));
    for seq in sequences {
        data.extend_from_slice(&seq.to_le_bytes());
    }
    sha256(&data)
}

fn hash_outputs(outputs: &[TxOut]) -> [u8; 32] {
    let mut data = Vec::new();
    for output in outputs {
        data.extend_from_slice(&output.value.to_le_bytes());
        write_compact_size(&mut data, output.script_pubkey.len());
        data.extend_from_slice(&output.script_pubkey);
    }
    sha256(&data)
}

fn hash_single_output(output: &TxOut) -> [u8; 32] {
    let mut data = Vec::new();
    data.extend_from_slice(&output.value.to_le_bytes());
    write_compact_size(&mut data, output.script_pubkey.len());
    data.extend_from_slice(&output.script_pubkey);
    sha256(&data)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let hash = Sha256::digest(data);
    let mut result = [0u8; 32];
    result.copy_from_slice(&hash);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sighash_type_roundtrip() {
        let types = [
            TaprootSighashType::Default,
            TaprootSighashType::All,
            TaprootSighashType::None,
            TaprootSighashType::Single,
            TaprootSighashType::AllAnyoneCanPay,
            TaprootSighashType::NoneAnyoneCanPay,
            TaprootSighashType::SingleAnyoneCanPay,
        ];

        for sighash in types {
            let byte = sighash.to_u8();
            let parsed = TaprootSighashType::from_u8(byte).unwrap();
            assert_eq!(sighash, parsed);
        }
    }

    #[test]
    fn test_sighash_flags() {
        assert!(!TaprootSighashType::Default.is_anyone_can_pay());
        assert!(TaprootSighashType::AllAnyoneCanPay.is_anyone_can_pay());

        assert!(!TaprootSighashType::All.is_none());
        assert!(TaprootSighashType::None.is_none());

        assert!(!TaprootSighashType::All.is_single());
        assert!(TaprootSighashType::Single.is_single());
    }

    #[test]
    fn test_key_path_sighash_depends_on_outpoints() {
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&[0x00; 32]);
        let prevouts = vec![TxOut {
            value: 100_000,
            script_pubkey: script.clone(),
        }];
        let sequences = vec![0xffffffff];
        let outputs = vec![TxOut {
            value: 90_000,
            script_pubkey: script,
        }];

        let op1 = vec![OutPoint::new([0x11; 32], 0)];
        let op2 = vec![OutPoint::new([0x22; 32], 1)];

        let h1 = compute_taproot_key_path_sighash(
            2,
            0,
            &op1,
            &prevouts,
            0,
            &sequences,
            &outputs,
            TaprootSighashType::Default,
            None,
        )
        .unwrap();
        let h2 = compute_taproot_key_path_sighash(
            2,
            0,
            &op2,
            &prevouts,
            0,
            &sequences,
            &outputs,
            TaprootSighashType::Default,
            None,
        )
        .unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_sighash_single_oob_errors() {
        let prevouts = vec![
            TxOut {
                value: 100_000,
                script_pubkey: vec![0x51, 0x20],
            },
            TxOut {
                value: 50_000,
                script_pubkey: vec![0x51, 0x20],
            },
        ];
        let outpoints = vec![OutPoint::new([1; 32], 0), OutPoint::new([2; 32], 1)];
        let sequences = vec![0xffffffff, 0xffffffff];
        let outputs = vec![TxOut {
            value: 90_000,
            script_pubkey: vec![0x51, 0x20],
        }];

        let res = compute_taproot_key_path_sighash(
            2,
            0,
            &outpoints,
            &prevouts,
            1, // out of bounds for 1 output!
            &sequences,
            &outputs,
            TaprootSighashType::Single,
            None,
        );
        assert!(res.is_err());
    }

    #[test]
    #[allow(deprecated)]
    fn test_deprecated_sighash_wrappers_do_not_panic_on_invalid_input() {
        let leaf = TapLeafHash::from_script(0xc0, &[0x51]);
        // Out-of-bounds input index with empty slices
        let h_kp =
            taproot_key_path_sighash(2, 0, &[], 0, &[], &[], TaprootSighashType::Default, None);
        assert_eq!(h_kp, [0u8; 32]);

        let h_sp = taproot_script_path_sighash(
            2,
            0,
            &[],
            0,
            &[],
            &[],
            TaprootSighashType::Single,
            Some(&[0x51]), // invalid annex prefix
            &leaf,
            0,
            0xffff_ffff,
        );
        assert_eq!(h_sp, [0u8; 32]);
    }
}
