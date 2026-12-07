//! Taproot (P2TR) transaction signing support (BIP341/BIP342).
//!
//! Provides key-path and script-path signing for Taproot inputs.

use crate::error::{Result, TxError};
use crate::types::Transaction;
use rustywallet_taproot::{
    compute_taproot_key_path_sighash, compute_taproot_script_path_sighash,
    sighash::{OutPoint as TaprootOutPoint, TxOut as TaprootTxOut},
    tweak_private_key, LeafVersion, SchnorrSignature, TapLeafHash, TaprootSighashType,
    XOnlyPublicKey,
};
use secp256k1::{SecretKey, SECP256K1};

/// Sign a P2TR key-path input with `SIGHASH_DEFAULT`.
pub fn sign_p2tr_key_path(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
    private_key: &[u8; 32],
) -> Result<()> {
    sign_p2tr_key_path_with_sighash(
        tx,
        input_index,
        prevouts,
        private_key,
        TaprootSighashType::Default,
    )
}

/// Sign a P2TR key-path input with an explicit [`TaprootSighashType`].
pub fn sign_p2tr_key_path_with_sighash(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
    private_key: &[u8; 32],
    sighash_type: TaprootSighashType,
) -> Result<()> {
    if input_index >= tx.inputs.len() {
        return Err(TxError::InputIndexOutOfBounds {
            index: input_index,
            count: tx.inputs.len(),
        });
    }

    let sighash = compute_key_path_sighash(tx, input_index, prevouts, sighash_type)?;

    let mut sk =
        SecretKey::from_slice(private_key).map_err(|e| TxError::SigningFailed(e.to_string()))?;
    let pk = sk.public_key(SECP256K1);
    sk.non_secure_erase();
    let (xonly, _) = pk.x_only_public_key();
    let internal_key = XOnlyPublicKey::from_inner(xonly);

    let mut tweaked_key = tweak_private_key(private_key, &internal_key, None)
        .map_err(|e| TxError::TaprootError(e.to_string()))?;

    let sig = SchnorrSignature::sign(&sighash, &tweaked_key)
        .map_err(|e| TxError::TaprootError(e.to_string()))?;
    tweaked_key.fill(0);

    let mut sig_bytes = sig.serialize().to_vec();
    if sighash_type != TaprootSighashType::Default {
        sig_bytes.push(sighash_type.to_u8());
    }
    tx.inputs[input_index].witness = vec![sig_bytes];

    Ok(())
}

/// Sign a P2TR script-path input (BIP342 Tapscript) with `SIGHASH_DEFAULT`.
///
/// Sets the witness stack to `[signature, script, control_block]` for a single-key
/// Tapscript leaf (e.g., `<xonly_pk> OP_CHECKSIG`).
pub fn sign_p2tr_script_path(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
    private_key: &[u8; 32],
    script: &[u8],
    control_block: &[u8],
) -> Result<()> {
    sign_p2tr_script_path_with_sighash(
        tx,
        input_index,
        prevouts,
        private_key,
        script,
        control_block,
        TaprootSighashType::Default,
    )
}

/// Sign a P2TR script-path input (BIP342 Tapscript) with an explicit [`TaprootSighashType`].
pub fn sign_p2tr_script_path_with_sighash(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
    private_key: &[u8; 32],
    script: &[u8],
    control_block: &[u8],
    sighash_type: TaprootSighashType,
) -> Result<()> {
    if input_index >= tx.inputs.len() {
        return Err(TxError::InputIndexOutOfBounds {
            index: input_index,
            count: tx.inputs.len(),
        });
    }
    if control_block.is_empty() {
        return Err(TxError::TaprootError("Empty Taproot control block".into()));
    }

    let leaf_version_byte = control_block[0] & 0xfe;
    let leaf_version =
        LeafVersion::new(leaf_version_byte).map_err(|e| TxError::TaprootError(e.to_string()))?;
    let leaf_hash = TapLeafHash::from_script(leaf_version.to_u8(), script);

    let sighash = compute_script_path_sighash(
        tx,
        input_index,
        prevouts,
        &leaf_hash,
        0,
        0xffff_ffff,
        sighash_type,
    )?;

    // Script-path leaf keys are NOT Taproot-tweaked
    let sig = SchnorrSignature::sign(&sighash, private_key)
        .map_err(|e| TxError::TaprootError(e.to_string()))?;

    let mut sig_bytes = sig.serialize().to_vec();
    if sighash_type != TaprootSighashType::Default {
        sig_bytes.push(sighash_type.to_u8());
    }

    tx.inputs[input_index].witness = vec![sig_bytes, script.to_vec(), control_block.to_vec()];

    Ok(())
}

/// Compute BIP341 key-path sighash for a Taproot input using real transaction outpoints.
pub(crate) fn compute_key_path_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
    sighash_type: TaprootSighashType,
) -> Result<[u8; 32]> {
    let outpoints: Vec<TaprootOutPoint> = tx
        .inputs
        .iter()
        .map(|i| TaprootOutPoint {
            txid: i.txid,
            vout: i.vout,
        })
        .collect();

    let taproot_prevouts: Vec<TaprootTxOut> = prevouts
        .iter()
        .map(|(value, script)| TaprootTxOut {
            value: *value,
            script_pubkey: script.clone(),
        })
        .collect();

    let taproot_outputs: Vec<TaprootTxOut> = tx
        .outputs
        .iter()
        .map(|o| TaprootTxOut {
            value: o.value,
            script_pubkey: o.script_pubkey.clone(),
        })
        .collect();

    let sequences: Vec<u32> = tx.inputs.iter().map(|i| i.sequence).collect();

    compute_taproot_key_path_sighash(
        tx.version,
        tx.locktime,
        &outpoints,
        &taproot_prevouts,
        input_index,
        &sequences,
        &taproot_outputs,
        sighash_type,
        None,
    )
    .map_err(|e| TxError::TaprootError(e.to_string()))
}

/// Compute BIP342 script-path sighash for a Taproot input using real transaction outpoints.
#[allow(clippy::too_many_arguments)]
pub fn compute_script_path_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
    leaf_hash: &TapLeafHash,
    key_version: u8,
    codesep_pos: u32,
    sighash_type: TaprootSighashType,
) -> Result<[u8; 32]> {
    let outpoints: Vec<TaprootOutPoint> = tx
        .inputs
        .iter()
        .map(|i| TaprootOutPoint {
            txid: i.txid,
            vout: i.vout,
        })
        .collect();

    let taproot_prevouts: Vec<TaprootTxOut> = prevouts
        .iter()
        .map(|(value, script)| TaprootTxOut {
            value: *value,
            script_pubkey: script.clone(),
        })
        .collect();

    let taproot_outputs: Vec<TaprootTxOut> = tx
        .outputs
        .iter()
        .map(|o| TaprootTxOut {
            value: o.value,
            script_pubkey: o.script_pubkey.clone(),
        })
        .collect();

    let sequences: Vec<u32> = tx.inputs.iter().map(|i| i.sequence).collect();

    compute_taproot_script_path_sighash(
        tx.version,
        tx.locktime,
        &outpoints,
        &taproot_prevouts,
        input_index,
        &sequences,
        &taproot_outputs,
        sighash_type,
        None,
        leaf_hash,
        key_version,
        codesep_pos,
    )
    .map_err(|e| TxError::TaprootError(e.to_string()))
}

/// Sign all P2TR inputs in a transaction
pub fn sign_all_p2tr(
    tx: &mut Transaction,
    prevouts: &[(u64, Vec<u8>)],
    private_keys: &[(usize, [u8; 32])],
) -> Result<()> {
    for (input_index, private_key) in private_keys {
        sign_p2tr_key_path(tx, *input_index, prevouts, private_key)?;
    }
    Ok(())
}

/// Check if a scriptPubKey is P2TR
pub fn is_p2tr_script(script: &[u8]) -> bool {
    script.len() == 34 && script[0] == 0x51 && script[1] == 0x20
}

/// Extract x-only public key from P2TR scriptPubKey
pub fn extract_p2tr_pubkey(script: &[u8]) -> Option<[u8; 32]> {
    if !is_p2tr_script(script) {
        return None;
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&script[2..34]);
    Some(pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{TxInput, TxOutput};

    fn create_test_tx() -> Transaction {
        let mut tx = Transaction::new();
        tx.version = 2;
        tx.inputs.push(TxInput::new([0u8; 32], 0));
        tx.outputs.push(TxOutput::new(
            50000,
            vec![
                0x51, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
        ));
        tx
    }

    #[test]
    fn test_is_p2tr_script() {
        let p2tr = vec![
            0x51, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(is_p2tr_script(&p2tr));

        let p2wpkh = vec![
            0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(!is_p2tr_script(&p2wpkh));
    }

    #[test]
    fn test_extract_p2tr_pubkey() {
        let pubkey = [0x42u8; 32];
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&pubkey);

        let extracted = extract_p2tr_pubkey(&script).unwrap();
        assert_eq!(extracted, pubkey);
    }

    #[test]
    fn test_sign_p2tr_input_index_bounds() {
        let mut tx = create_test_tx();
        let prevouts = vec![(100000u64, vec![0x51, 0x20])];
        let key = [1u8; 32];

        let result = sign_p2tr_key_path(&mut tx, 5, &prevouts, &key);
        assert!(matches!(result, Err(TxError::InputIndexOutOfBounds { .. })));
    }
}
