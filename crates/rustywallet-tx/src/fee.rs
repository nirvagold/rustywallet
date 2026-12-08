//! Fee calculation utilities.
//!
//! Two layers are provided:
//!
//! * The legacy count-based helpers ([`estimate_vsize`], [`estimate_fee`],
//!   [`calculate_fee`]) kept for API compatibility. They are overflow-safe
//!   (saturating) and use the same weight model as the typed estimator below.
//!   Checked counterparts ([`checked_estimate_vsize`], [`checked_calculate_fee`],
//!   [`checked_estimate_fee`]) return `None` on overflow.
//! * A type-aware estimator ([`estimate_weight`], [`estimate_vsize_typed`],
//!   [`estimate_fee_typed`]) that computes the transaction weight in weight
//!   units (BIP141) from the concrete input and output script types, and
//!   rounds up to virtual bytes exactly like Bitcoin Core
//!   (`vsize = ceil(weight / 4)`).
//!
//! # Signature-size assumptions
//!
//! ECDSA signatures are assumed to be 72 bytes including the sighash byte
//! (71-byte low-S DER worst case + 1). This is the same dummy size Bitcoin
//! Core's wallet uses. Schnorr (P2TR key-path) signatures are 64 bytes
//! (`SIGHASH_DEFAULT`). Public keys are compressed (33 bytes).

/// Dust threshold in satoshis (546 for P2PKH, 294 for P2WPKH).
pub const DUST_THRESHOLD_P2PKH: u64 = 546;
/// Dust threshold in satoshis for P2WPKH outputs.
pub const DUST_THRESHOLD_P2WPKH: u64 = 294;

/// Estimated input sizes in virtual bytes (rounded up).
pub mod input_vsize {
    /// P2PKH input: 148 vbytes (592 WU with 72-byte ECDSA sig)
    pub const P2PKH: usize = 148;
    /// P2SH-P2WPKH input: 91 vbytes (364 WU with 72-byte ECDSA sig)
    pub const P2SH_P2WPKH: usize = 91;
    /// P2WPKH input: 68 vbytes (272 WU with 72-byte ECDSA sig)
    pub const P2WPKH: usize = 68;
    /// P2TR key-path input: 58 vbytes (230 WU = 57.5 vbytes rounded up)
    pub const P2TR: usize = 58;
}

/// Output sizes in bytes (outputs carry no witness, so bytes == vbytes).
pub mod output_size {
    /// P2PKH output: 34 bytes
    pub const P2PKH: usize = 34;
    /// P2SH output: 32 bytes
    pub const P2SH: usize = 32;
    /// P2WPKH output: 31 bytes
    pub const P2WPKH: usize = 31;
    /// P2WSH output: 43 bytes
    pub const P2WSH: usize = 43;
    /// P2TR output: 43 bytes
    pub const P2TR: usize = 43;
}

/// Transaction overhead in bytes (version 4 + locktime 4 + 1-byte input
/// count + 1-byte output count).
pub const TX_OVERHEAD: usize = 10;
/// SegWit marker and flag overhead, in **weight units** (2 WU = 0.5 vB).
pub const SEGWIT_OVERHEAD: usize = 2;

/// Witness scale factor (BIP141).
pub const WITNESS_SCALE_FACTOR: u64 = 4;

/// Assumed ECDSA signature size including the sighash byte.
const ECDSA_SIG_LEN: u64 = 72;
/// Schnorr signature size with `SIGHASH_DEFAULT`.
const SCHNORR_SIG_LEN: u64 = 64;
/// Compressed public key length.
const PUBKEY_LEN: u64 = 33;
/// Outpoint (36) + sequence (4).
const TXIN_BASE: u64 = 40;

/// Spending input type, used by the typed estimator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputType {
    /// Legacy pay-to-pubkey-hash (compressed key).
    P2pkh,
    /// P2WPKH nested in P2SH (BIP49 style).
    P2shP2wpkh,
    /// Native SegWit v0 pay-to-witness-pubkey-hash.
    P2wpkh,
    /// Taproot key-path spend with `SIGHASH_DEFAULT` (64-byte signature).
    P2trKeyPath,
}

impl InputType {
    /// Size of the non-witness part of the input, in bytes.
    pub const fn base_size(self) -> u64 {
        match self {
            // scriptSig = <push 72 sig> <push 33 pubkey> = 107 bytes, len varint 1
            InputType::P2pkh => TXIN_BASE + 1 + (1 + ECDSA_SIG_LEN) + (1 + PUBKEY_LEN),
            // scriptSig = <push 22-byte redeemScript 0014{20}> = 23 bytes
            InputType::P2shP2wpkh => TXIN_BASE + 1 + 23,
            InputType::P2wpkh | InputType::P2trKeyPath => TXIN_BASE + 1,
        }
    }

    /// Size of the serialized witness for this input (including the
    /// item-count varint), in bytes == weight units. Zero for legacy inputs
    /// (the 1-byte empty witness a legacy input needs inside a SegWit
    /// transaction is accounted for by the estimator).
    pub const fn witness_size(self) -> u64 {
        match self {
            InputType::P2pkh => 0,
            InputType::P2shP2wpkh | InputType::P2wpkh => 1 + (1 + ECDSA_SIG_LEN) + (1 + PUBKEY_LEN),
            InputType::P2trKeyPath => 1 + (1 + SCHNORR_SIG_LEN),
        }
    }

    /// Whether this input carries witness data.
    pub const fn is_segwit(self) -> bool {
        !matches!(self, InputType::P2pkh)
    }

    /// Weight of this input in weight units (excluding the per-tx SegWit
    /// marker/flag).
    pub const fn weight(self) -> u64 {
        self.base_size() * WITNESS_SCALE_FACTOR + self.witness_size()
    }

    /// Classify the input type needed to spend a `script_pubkey`.
    ///
    /// Returns `None` for scripts whose spend size cannot be known from the
    /// script alone (bare multisig, P2WSH, unknown). P2SH is assumed to be
    /// P2SH-P2WPKH, the only single-sig P2SH wallet layout.
    pub fn from_script_pubkey(spk: &[u8]) -> Option<Self> {
        match spk {
            [0x76, 0xa9, 0x14, .., 0x88, 0xac] if spk.len() == 25 => Some(InputType::P2pkh),
            [0xa9, 0x14, .., 0x87] if spk.len() == 23 => Some(InputType::P2shP2wpkh),
            [0x00, 0x14, ..] if spk.len() == 22 => Some(InputType::P2wpkh),
            [0x51, 0x20, ..] if spk.len() == 34 => Some(InputType::P2trKeyPath),
            _ => None,
        }
    }
}

/// Output script type, used by the typed estimator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputType {
    /// Pay-to-pubkey-hash (25-byte script).
    P2pkh,
    /// Pay-to-script-hash (23-byte script).
    P2sh,
    /// Pay-to-witness-pubkey-hash (22-byte script).
    P2wpkh,
    /// Pay-to-witness-script-hash (34-byte script).
    P2wsh,
    /// Pay-to-taproot (34-byte script).
    P2tr,
}

impl OutputType {
    /// Length of the scriptPubKey.
    pub const fn script_len(self) -> u64 {
        match self {
            OutputType::P2pkh => 25,
            OutputType::P2sh => 23,
            OutputType::P2wpkh => 22,
            OutputType::P2wsh | OutputType::P2tr => 34,
        }
    }

    /// Serialized output size in bytes (value 8 + len varint 1 + script).
    pub const fn size(self) -> u64 {
        8 + 1 + self.script_len()
    }

    /// Classify a scriptPubKey. Returns `None` for non-standard scripts.
    pub fn from_script_pubkey(spk: &[u8]) -> Option<Self> {
        match spk {
            [0x76, 0xa9, 0x14, .., 0x88, 0xac] if spk.len() == 25 => Some(OutputType::P2pkh),
            [0xa9, 0x14, .., 0x87] if spk.len() == 23 => Some(OutputType::P2sh),
            [0x00, 0x14, ..] if spk.len() == 22 => Some(OutputType::P2wpkh),
            [0x00, 0x20, ..] if spk.len() == 34 => Some(OutputType::P2wsh),
            [0x51, 0x20, ..] if spk.len() == 34 => Some(OutputType::P2tr),
            _ => None,
        }
    }
}

/// Size of a Bitcoin CompactSize (varint) encoding of `n`.
const fn varint_len(n: u64) -> u64 {
    if n < 0xFD {
        1
    } else if n <= 0xFFFF {
        3
    } else if n <= 0xFFFF_FFFF {
        5
    } else {
        9
    }
}

/// Checked transaction weight estimation (WU) from `(type, count)` pairs.
///
/// Returns `None` if any intermediate sum or multiplication overflows `u64`.
pub fn checked_estimate_weight_counts(
    inputs: &[(InputType, usize)],
    outputs: &[(OutputType, usize)],
) -> Option<u64> {
    let mut n_in = 0u64;
    for (_, c) in inputs {
        let c_u64 = u64::try_from(*c).ok()?;
        n_in = n_in.checked_add(c_u64)?;
    }
    let mut n_out = 0u64;
    for (_, c) in outputs {
        let c_u64 = u64::try_from(*c).ok()?;
        n_out = n_out.checked_add(c_u64)?;
    }
    let has_witness = inputs.iter().any(|(t, c)| *c > 0 && t.is_segwit());

    // version (4) + locktime (4) + counts (non-witness)
    let base = 8u64
        .checked_add(varint_len(n_in))?
        .checked_add(varint_len(n_out))?;
    let mut weight = base.checked_mul(WITNESS_SCALE_FACTOR)?;
    if has_witness {
        weight = weight.checked_add(SEGWIT_OVERHEAD as u64)?;
    }
    for (t, c) in inputs {
        let c_u64 = u64::try_from(*c).ok()?;
        let mut w = t.weight();
        if has_witness && !t.is_segwit() {
            // Legacy inputs in a SegWit tx serialize an empty witness (0x00).
            w = w.checked_add(1)?;
        }
        weight = weight.checked_add(w.checked_mul(c_u64)?)?;
    }
    for (t, c) in outputs {
        let c_u64 = u64::try_from(*c).ok()?;
        let out_w = t.size().checked_mul(WITNESS_SCALE_FACTOR)?;
        weight = weight.checked_add(out_w.checked_mul(c_u64)?)?;
    }
    Some(weight)
}

/// Estimate transaction weight (WU) from `(type, count)` pairs.
///
/// Saturates at `u64::MAX` instead of overflowing.
pub fn estimate_weight_counts(
    inputs: &[(InputType, usize)],
    outputs: &[(OutputType, usize)],
) -> u64 {
    checked_estimate_weight_counts(inputs, outputs).unwrap_or(u64::MAX)
}

/// Estimate transaction weight (WU) for the given input and output types.
pub fn estimate_weight(inputs: &[InputType], outputs: &[OutputType]) -> u64 {
    let ins: Vec<(InputType, usize)> = inputs.iter().map(|t| (*t, 1)).collect();
    let outs: Vec<(OutputType, usize)> = outputs.iter().map(|t| (*t, 1)).collect();
    estimate_weight_counts(&ins, &outs)
}

/// Convert weight units to virtual bytes (rounded up, saturating).
pub fn weight_to_vsize(weight: u64) -> usize {
    let vb = weight.div_ceil(WITNESS_SCALE_FACTOR);
    usize::try_from(vb).unwrap_or(usize::MAX)
}

/// Estimate transaction virtual size for the given input and output types.
pub fn estimate_vsize_typed(inputs: &[InputType], outputs: &[OutputType]) -> usize {
    weight_to_vsize(estimate_weight(inputs, outputs))
}

/// Estimate transaction virtual size from `(type, count)` pairs.
pub fn estimate_vsize_counts(
    inputs: &[(InputType, usize)],
    outputs: &[(OutputType, usize)],
) -> usize {
    weight_to_vsize(estimate_weight_counts(inputs, outputs))
}

/// Estimate the fee for the given input and output types (saturating).
pub fn estimate_fee_typed(inputs: &[InputType], outputs: &[OutputType], sat_per_vb: u64) -> u64 {
    calculate_fee(estimate_vsize_typed(inputs, outputs), sat_per_vb)
}

/// Estimate transaction virtual size.
///
/// Assumes P2PKH outputs (the largest common single-sig output, so the
/// estimate is conservative). Overflow-safe: saturates instead of panicking
/// or wrapping. For accurate estimates use [`estimate_vsize_typed`], or
/// [`checked_estimate_vsize`] to detect overflow.
///
/// # Arguments
/// * `num_p2pkh_inputs` - Number of P2PKH inputs
/// * `num_p2wpkh_inputs` - Number of P2WPKH inputs
/// * `num_outputs` - Number of outputs
pub fn estimate_vsize(
    num_p2pkh_inputs: usize,
    num_p2wpkh_inputs: usize,
    num_outputs: usize,
) -> usize {
    estimate_vsize_counts(
        &[
            (InputType::P2pkh, num_p2pkh_inputs),
            (InputType::P2wpkh, num_p2wpkh_inputs),
        ],
        &[(OutputType::P2pkh, num_outputs)],
    )
}

/// Like [`estimate_vsize`] but returns `None` on arithmetic overflow.
pub fn checked_estimate_vsize(
    num_p2pkh_inputs: usize,
    num_p2wpkh_inputs: usize,
    num_outputs: usize,
) -> Option<usize> {
    let weight = checked_estimate_weight_counts(
        &[
            (InputType::P2pkh, num_p2pkh_inputs),
            (InputType::P2wpkh, num_p2wpkh_inputs),
        ],
        &[(OutputType::P2pkh, num_outputs)],
    )?;
    usize::try_from(weight.div_ceil(WITNESS_SCALE_FACTOR)).ok()
}

/// Calculate fee for a given virtual size and fee rate.
///
/// Saturates at `u64::MAX` instead of overflowing; use
/// [`checked_calculate_fee`] to detect overflow.
///
/// # Arguments
/// * `vsize` - Virtual size in vbytes
/// * `sat_per_vb` - Fee rate in satoshis per virtual byte
pub fn calculate_fee(vsize: usize, sat_per_vb: u64) -> u64 {
    (vsize as u64).saturating_mul(sat_per_vb)
}

/// Calculate fee, returning `None` on overflow.
pub fn checked_calculate_fee(vsize: usize, sat_per_vb: u64) -> Option<u64> {
    u64::try_from(vsize).ok()?.checked_mul(sat_per_vb)
}

/// Estimate fee for a transaction.
///
/// Assumes P2WPKH inputs and P2PKH outputs. Saturating; see
/// [`checked_estimate_fee`] and [`estimate_fee_typed`].
///
/// # Arguments
/// * `num_inputs` - Number of inputs (assumes P2WPKH)
/// * `num_outputs` - Number of outputs
/// * `sat_per_vb` - Fee rate in satoshis per virtual byte
pub fn estimate_fee(num_inputs: usize, num_outputs: usize, sat_per_vb: u64) -> u64 {
    let vsize = estimate_vsize(0, num_inputs, num_outputs);
    calculate_fee(vsize, sat_per_vb)
}

/// Like [`estimate_fee`] but returns `None` if the vsize or fee overflows.
pub fn checked_estimate_fee(num_inputs: usize, num_outputs: usize, sat_per_vb: u64) -> Option<u64> {
    let vsize = checked_estimate_vsize(0, num_inputs, num_outputs)?;
    checked_calculate_fee(vsize, sat_per_vb)
}

/// Check if an output value is dust.
pub fn is_dust(value: u64, is_segwit: bool) -> bool {
    let threshold = if is_segwit {
        DUST_THRESHOLD_P2WPKH
    } else {
        DUST_THRESHOLD_P2PKH
    };
    value < threshold
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction as BtcTx, TxIn, TxOut, Witness,
    };

    fn dummy_btc_input(kind: InputType) -> TxIn {
        let sig_72 = vec![0x30u8; 72];
        let pk_33 = vec![0x02u8; 33];
        let sig_64 = vec![0xaa; 64];
        match kind {
            InputType::P2pkh => {
                // <push 72><sig> <push 33><pk>
                let mut script = Vec::with_capacity(107);
                script.push(72);
                script.extend_from_slice(&sig_72);
                script.push(33);
                script.extend_from_slice(&pk_33);
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::from_bytes(script),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                }
            }
            InputType::P2shP2wpkh => {
                // scriptSig = <push 22><00 14 <20 bytes>>
                let mut redeem = Vec::with_capacity(22);
                redeem.push(0x00);
                redeem.push(0x14);
                redeem.extend_from_slice(&[0x11u8; 20]);
                let mut script_sig = Vec::with_capacity(23);
                script_sig.push(22);
                script_sig.extend_from_slice(&redeem);
                let mut w = Witness::new();
                w.push(&sig_72);
                w.push(&pk_33);
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::from_bytes(script_sig),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: w,
                }
            }
            InputType::P2wpkh => {
                let mut w = Witness::new();
                w.push(&sig_72);
                w.push(&pk_33);
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: w,
                }
            }
            InputType::P2trKeyPath => {
                let mut w = Witness::new();
                w.push(&sig_64);
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: w,
                }
            }
        }
    }

    fn dummy_btc_output(kind: OutputType) -> TxOut {
        let spk = match kind {
            OutputType::P2pkh => {
                let mut v = vec![0x76, 0xa9, 0x14];
                v.extend_from_slice(&[0u8; 20]);
                v.extend_from_slice(&[0x88, 0xac]);
                v
            }
            OutputType::P2sh => {
                let mut v = vec![0xa9, 0x14];
                v.extend_from_slice(&[0u8; 20]);
                v.push(0x87);
                v
            }
            OutputType::P2wpkh => {
                let mut v = vec![0x00, 0x14];
                v.extend_from_slice(&[0u8; 20]);
                v
            }
            OutputType::P2wsh => {
                let mut v = vec![0x00, 0x20];
                v.extend_from_slice(&[0u8; 32]);
                v
            }
            OutputType::P2tr => {
                let mut v = vec![0x51, 0x20];
                v.extend_from_slice(&[0u8; 32]);
                v
            }
        };
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::from_bytes(spk),
        }
    }

    fn build_btc_tx(inputs: &[InputType], outputs: &[OutputType]) -> BtcTx {
        BtcTx {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs.iter().copied().map(dummy_btc_input).collect(),
            output: outputs.iter().copied().map(dummy_btc_output).collect(),
        }
    }

    #[test]
    fn test_weights_match_bitcoin_032_exact() {
        let cases: &[(&[InputType], &[OutputType])] = &[
            // Pure legacy P2PKH
            (&[InputType::P2pkh], &[OutputType::P2pkh]),
            (
                &[InputType::P2pkh, InputType::P2pkh],
                &[OutputType::P2pkh, OutputType::P2sh],
            ),
            // P2SH-P2WPKH (BIP49)
            (
                &[InputType::P2shP2wpkh],
                &[OutputType::P2sh, OutputType::P2wpkh],
            ),
            // Native SegWit P2WPKH
            (
                &[InputType::P2wpkh],
                &[OutputType::P2wpkh, OutputType::P2wpkh],
            ),
            (
                &[InputType::P2wpkh],
                &[OutputType::P2pkh, OutputType::P2pkh],
            ),
            // Taproot key-path
            (&[InputType::P2trKeyPath], &[OutputType::P2tr]),
            (
                &[InputType::P2trKeyPath, InputType::P2trKeyPath],
                &[OutputType::P2tr, OutputType::P2wsh],
            ),
            // Mixed legacy + SegWit + Taproot with all 5 output types
            (
                &[
                    InputType::P2pkh,
                    InputType::P2shP2wpkh,
                    InputType::P2wpkh,
                    InputType::P2trKeyPath,
                ],
                &[
                    OutputType::P2pkh,
                    OutputType::P2sh,
                    OutputType::P2wpkh,
                    OutputType::P2wsh,
                    OutputType::P2tr,
                ],
            ),
        ];

        for (ins, outs) in cases {
            let btc_tx = build_btc_tx(ins, outs);
            let est_wu = estimate_weight(ins, outs);
            let est_vb = estimate_vsize_typed(ins, outs);
            assert_eq!(
                est_wu,
                btc_tx.weight().to_wu(),
                "weight mismatch for inputs={ins:?}, outputs={outs:?}"
            );
            assert_eq!(
                est_vb,
                btc_tx.vsize(),
                "vsize mismatch for inputs={ins:?}, outputs={outs:?}"
            );
        }
    }

    #[test]
    fn test_varint_threshold_matches_bitcoin_032() {
        // 253 inputs triggers 3-byte CompactSize varint instead of 1-byte.
        let ins = vec![InputType::P2wpkh; 253];
        let outs = vec![OutputType::P2wpkh; 2];
        let btc_tx = build_btc_tx(&ins, &outs);
        assert_eq!(estimate_weight(&ins, &outs), btc_tx.weight().to_wu());
        assert_eq!(estimate_vsize_typed(&ins, &outs), btc_tx.vsize());
    }

    #[test]
    fn test_estimate_vsize() {
        // 1 P2WPKH input, 2 P2PKH outputs:
        // weight = (10*4) + 2 + 272 + 2*34*4 = 586 -> 147 vB
        assert_eq!(estimate_vsize(0, 1, 2), 147);
        // 1 P2PKH input, 1 P2PKH output (legacy, no witness) = 10+148+34
        assert_eq!(estimate_vsize(1, 0, 1), 192);
    }

    #[test]
    fn test_known_input_weights() {
        assert_eq!(InputType::P2pkh.weight(), 148 * 4);
        assert_eq!(InputType::P2wpkh.weight(), 272); // 68 vB
        assert_eq!(InputType::P2shP2wpkh.weight(), 364); // 91 vB
        assert_eq!(InputType::P2trKeyPath.weight(), 230); // 57.5 vB
    }

    #[test]
    fn test_known_output_sizes() {
        assert_eq!(OutputType::P2pkh.size() as usize, output_size::P2PKH);
        assert_eq!(OutputType::P2sh.size() as usize, output_size::P2SH);
        assert_eq!(OutputType::P2wpkh.size() as usize, output_size::P2WPKH);
        assert_eq!(OutputType::P2wsh.size() as usize, output_size::P2WSH);
        assert_eq!(OutputType::P2tr.size() as usize, output_size::P2TR);
    }

    #[test]
    fn test_typical_p2wpkh_tx() {
        // The classic 1-in 2-out P2WPKH tx is 141 vB (140.5 rounded up).
        let v = estimate_vsize_typed(
            &[InputType::P2wpkh],
            &[OutputType::P2wpkh, OutputType::P2wpkh],
        );
        assert_eq!(v, 141);
        // 1-in 1-out P2TR key-path: 111 vB (110.5 rounded up).
        let v = estimate_vsize_typed(&[InputType::P2trKeyPath], &[OutputType::P2tr]);
        assert_eq!(v, 111);
    }

    #[test]
    fn test_calculate_fee() {
        let fee = calculate_fee(100, 10);
        assert_eq!(fee, 1000);
    }

    #[test]
    fn test_no_overflow() {
        assert_eq!(calculate_fee(usize::MAX, u64::MAX), u64::MAX);
        assert_eq!(checked_calculate_fee(usize::MAX, u64::MAX), None);
        assert_eq!(checked_calculate_fee(10, 3), Some(30));
        let _ = estimate_vsize(usize::MAX, usize::MAX, usize::MAX);
        assert_eq!(checked_estimate_vsize(usize::MAX, 0, 0), None);
        assert_eq!(checked_estimate_vsize(0, usize::MAX, 0), None);
        assert_eq!(checked_estimate_vsize(0, 0, usize::MAX), None);
        assert_eq!(checked_estimate_vsize(0, 1, 2), Some(147));
        assert_eq!(estimate_fee(usize::MAX, usize::MAX, u64::MAX), u64::MAX);
        assert_eq!(checked_estimate_fee(usize::MAX, 1, 1), None);
        assert_eq!(checked_estimate_fee(1, 1, u64::MAX), None);
        assert_eq!(checked_estimate_fee(1, 2, 1), Some(estimate_fee(1, 2, 1)));
    }

    #[test]
    fn test_classify_scripts() {
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend([0u8; 20]);
        p2pkh.extend([0x88, 0xac]);
        assert_eq!(
            InputType::from_script_pubkey(&p2pkh),
            Some(InputType::P2pkh)
        );
        assert_eq!(
            OutputType::from_script_pubkey(&p2pkh),
            Some(OutputType::P2pkh)
        );

        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend([0u8; 20]);
        p2sh.push(0x87);
        assert_eq!(
            InputType::from_script_pubkey(&p2sh),
            Some(InputType::P2shP2wpkh)
        );
        assert_eq!(
            OutputType::from_script_pubkey(&p2sh),
            Some(OutputType::P2sh)
        );

        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend([0u8; 20]);
        assert_eq!(
            InputType::from_script_pubkey(&p2wpkh),
            Some(InputType::P2wpkh)
        );
        assert_eq!(
            OutputType::from_script_pubkey(&p2wpkh),
            Some(OutputType::P2wpkh)
        );

        let mut p2wsh = vec![0x00, 0x20];
        p2wsh.extend([0u8; 32]);
        assert_eq!(InputType::from_script_pubkey(&p2wsh), None);
        assert_eq!(
            OutputType::from_script_pubkey(&p2wsh),
            Some(OutputType::P2wsh)
        );

        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend([0u8; 32]);
        assert_eq!(
            InputType::from_script_pubkey(&p2tr),
            Some(InputType::P2trKeyPath)
        );
        assert_eq!(
            OutputType::from_script_pubkey(&p2tr),
            Some(OutputType::P2tr)
        );

        assert_eq!(InputType::from_script_pubkey(&[]), None);
    }

    #[test]
    fn test_is_dust() {
        assert!(is_dust(100, false));
        assert!(!is_dust(1000, false));
        assert!(is_dust(100, true));
        assert!(!is_dust(500, true));
    }
}
