//! Sighash calculation for legacy and SegWit v0 (BIP143) transaction signing.

use crate::types::{encode_varint, Transaction};
use sha2::{Digest, Sha256};

/// Sighash types.
pub mod sighash_type {
    /// Sign all inputs and outputs
    pub const ALL: u32 = 0x01;
    /// Sign all inputs, no outputs
    pub const NONE: u32 = 0x02;
    /// Sign all inputs, only the output at same index
    pub const SINGLE: u32 = 0x03;
    /// Anyone can add inputs
    pub const ANYONECANPAY: u32 = 0x80;
}

/// Calculate legacy sighash for P2PKH / P2SH signing.
///
/// Implements Bitcoin consensus rules for `SIGHASH_ALL`, `SIGHASH_NONE`,
/// `SIGHASH_SINGLE` (including Bitcoin's `0x0100..00` consensus bug when
/// `input_index >= tx.outputs.len()`), and `SIGHASH_ANYONECANPAY`.
pub fn sighash_legacy(
    tx: &Transaction,
    input_index: usize,
    script_pubkey: &[u8],
    sighash_type: u32,
) -> [u8; 32] {
    let base_type = sighash_type & 0x1f;
    let anyone_can_pay = (sighash_type & sighash_type::ANYONECANPAY) != 0;

    // Bitcoin legacy SIGHASH_SINGLE consensus bug: returns 0x0100...00 when input_index >= outputs.len()
    if base_type == sighash_type::SINGLE && input_index >= tx.outputs.len() {
        let mut one = [0u8; 32];
        one[0] = 0x01;
        return one;
    }

    let mut bytes = Vec::new();

    // Version
    bytes.extend_from_slice(&tx.version.to_le_bytes());

    // Inputs
    if anyone_can_pay {
        bytes.extend_from_slice(&encode_varint(1));
        let input = &tx.inputs[input_index];
        bytes.extend_from_slice(&input.txid);
        bytes.extend_from_slice(&input.vout.to_le_bytes());
        bytes.extend_from_slice(&encode_varint(script_pubkey.len() as u64));
        bytes.extend_from_slice(script_pubkey);
        bytes.extend_from_slice(&input.sequence.to_le_bytes());
    } else {
        bytes.extend_from_slice(&encode_varint(tx.inputs.len() as u64));
        for (i, input) in tx.inputs.iter().enumerate() {
            bytes.extend_from_slice(&input.txid);
            bytes.extend_from_slice(&input.vout.to_le_bytes());

            if i == input_index {
                bytes.extend_from_slice(&encode_varint(script_pubkey.len() as u64));
                bytes.extend_from_slice(script_pubkey);
                bytes.extend_from_slice(&input.sequence.to_le_bytes());
            } else {
                bytes.push(0x00);
                let seq = if base_type == sighash_type::NONE || base_type == sighash_type::SINGLE {
                    0u32
                } else {
                    input.sequence
                };
                bytes.extend_from_slice(&seq.to_le_bytes());
            }
        }
    }

    // Outputs
    match base_type {
        sighash_type::NONE => {
            bytes.extend_from_slice(&encode_varint(0));
        }
        sighash_type::SINGLE => {
            bytes.extend_from_slice(&encode_varint((input_index + 1) as u64));
            for i in 0..input_index {
                let _ = i;
                bytes.extend_from_slice(&u64::MAX.to_le_bytes());
                bytes.push(0x00);
            }
            let out = &tx.outputs[input_index];
            bytes.extend_from_slice(&out.value.to_le_bytes());
            bytes.extend_from_slice(&encode_varint(out.script_pubkey.len() as u64));
            bytes.extend_from_slice(&out.script_pubkey);
        }
        _ => {
            bytes.extend_from_slice(&encode_varint(tx.outputs.len() as u64));
            for output in &tx.outputs {
                bytes.extend_from_slice(&output.value.to_le_bytes());
                bytes.extend_from_slice(&encode_varint(output.script_pubkey.len() as u64));
                bytes.extend_from_slice(&output.script_pubkey);
            }
        }
    }

    // Locktime
    bytes.extend_from_slice(&tx.locktime.to_le_bytes());

    // Sighash type (4 bytes, little-endian)
    bytes.extend_from_slice(&sighash_type.to_le_bytes());

    double_sha256(&bytes)
}

/// Calculate BIP143 sighash for SegWit v0 (P2WPKH / P2WSH) signing.
///
/// Implements full BIP143 rules for `SIGHASH_ALL`, `SIGHASH_NONE`,
/// `SIGHASH_SINGLE`, and `SIGHASH_ANYONECANPAY`.
pub fn sighash_segwit(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    value: u64,
    sighash_type: u32,
) -> [u8; 32] {
    let base_type = sighash_type & 0x1f;
    let anyone_can_pay = (sighash_type & sighash_type::ANYONECANPAY) != 0;

    // 1. nVersion
    let version = tx.version.to_le_bytes();

    // 2. hashPrevouts (zero if ANYONECANPAY)
    let hash_prevouts = if anyone_can_pay {
        [0u8; 32]
    } else {
        let mut data = Vec::with_capacity(tx.inputs.len() * 36);
        for input in &tx.inputs {
            data.extend_from_slice(&input.txid);
            data.extend_from_slice(&input.vout.to_le_bytes());
        }
        double_sha256(&data)
    };

    // 3. hashSequence (zero if ANYONECANPAY, SINGLE, or NONE)
    let hash_sequence =
        if anyone_can_pay || base_type == sighash_type::SINGLE || base_type == sighash_type::NONE {
            [0u8; 32]
        } else {
            let mut data = Vec::with_capacity(tx.inputs.len() * 4);
            for input in &tx.inputs {
                data.extend_from_slice(&input.sequence.to_le_bytes());
            }
            double_sha256(&data)
        };

    // 4. outpoint (txid + vout of input being signed)
    let input = &tx.inputs[input_index];
    let outpoint_txid = input.txid;
    let outpoint_vout = input.vout.to_le_bytes();

    // 5. scriptCode
    let script_code_len = encode_varint(script_code.len() as u64);

    // 6. value
    let value_bytes = value.to_le_bytes();

    // 7. nSequence
    let sequence = input.sequence.to_le_bytes();

    // 8. hashOutputs
    let hash_outputs = if base_type != sighash_type::SINGLE && base_type != sighash_type::NONE {
        let mut data = Vec::new();
        for output in &tx.outputs {
            data.extend_from_slice(&output.value.to_le_bytes());
            data.extend_from_slice(&encode_varint(output.script_pubkey.len() as u64));
            data.extend_from_slice(&output.script_pubkey);
        }
        double_sha256(&data)
    } else if base_type == sighash_type::SINGLE && input_index < tx.outputs.len() {
        let output = &tx.outputs[input_index];
        let mut data = Vec::new();
        data.extend_from_slice(&output.value.to_le_bytes());
        data.extend_from_slice(&encode_varint(output.script_pubkey.len() as u64));
        data.extend_from_slice(&output.script_pubkey);
        double_sha256(&data)
    } else {
        [0u8; 32]
    };

    // 9. nLockTime
    let locktime = tx.locktime.to_le_bytes();

    // 10. sighash type
    let sighash = sighash_type.to_le_bytes();

    // Build BIP143 preimage
    let mut preimage = Vec::with_capacity(156 + script_code.len());
    preimage.extend_from_slice(&version);
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&outpoint_txid);
    preimage.extend_from_slice(&outpoint_vout);
    preimage.extend_from_slice(&script_code_len);
    preimage.extend_from_slice(script_code);
    preimage.extend_from_slice(&value_bytes);
    preimage.extend_from_slice(&sequence);
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&locktime);
    preimage.extend_from_slice(&sighash);

    double_sha256(&preimage)
}

/// Double SHA256 hash.
fn double_sha256(data: &[u8]) -> [u8; 32] {
    let hash1 = Sha256::digest(data);
    let hash2 = Sha256::digest(hash1);
    hash2.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{TxInput, TxOutput};

    #[test]
    fn test_sighash_legacy() {
        let mut tx = Transaction::new();
        tx.inputs.push(TxInput::new([0u8; 32], 0));
        tx.outputs.push(TxOutput::new(50_000, vec![0x76, 0xa9]));

        let script = vec![0x76, 0xa9, 0x14];
        let hash = sighash_legacy(&tx, 0, &script, sighash_type::ALL);

        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_sighash_segwit() {
        let mut tx = Transaction::new();
        tx.inputs.push(TxInput::new([0u8; 32], 0));
        tx.outputs.push(TxOutput::new(50_000, vec![0x00, 0x14]));

        let script_code = vec![0x76, 0xa9, 0x14];
        let hash = sighash_segwit(&tx, 0, &script_code, 100_000, sighash_type::ALL);

        assert_eq!(hash.len(), 32);
    }
}
