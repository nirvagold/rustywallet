//! PSBT serialization, deserialization, and bounds-checked raw transaction parsing.

use crate::error::PsbtError;
use crate::global::GlobalMap;
use crate::input::{read_compact_size, write_compact_size, InputMap, TxOut, Witness};
use crate::output::OutputMap;
use crate::psbt::Psbt;
use crate::types::*;
use std::collections::HashSet;

/// Cap pre-allocation counts from untrusted input to prevent OOM aborts.
const MAX_PREALLOC: usize = 1024;

/// Parsed raw Bitcoin transaction input.
#[derive(Debug, Clone)]
pub(crate) struct ParsedTxInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub sequence: u32,
}

/// Parsed raw Bitcoin transaction.
#[derive(Debug, Clone)]
pub(crate) struct ParsedTx {
    pub inputs: Vec<ParsedTxInput>,
    pub outputs: Vec<TxOut>,
    pub locktime: u32,
}

/// Bounds-checked raw Bitcoin transaction parser.
///
/// When `require_bip174_unsigned` is `true`, enforces BIP174 rules for
/// `PSBT_GLOBAL_UNSIGNED_TX`: no witness serialization (`0x00 0x01`),
/// every input `scriptSig` MUST be empty, and no trailing bytes.
pub(crate) fn parse_raw_tx(
    tx: &[u8],
    require_bip174_unsigned: bool,
) -> Result<ParsedTx, PsbtError> {
    if tx.len() < 10 {
        return Err(PsbtError::InvalidFormat("Transaction too short".into()));
    }

    let _version = i32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]);
    let mut offset = 4usize;

    // Check for SegWit marker + flag
    let has_witness = tx.get(offset) == Some(&0x00) && tx.get(offset + 1) == Some(&0x01);
    if has_witness {
        if require_bip174_unsigned {
            return Err(PsbtError::InvalidFormat(
                "PSBT_GLOBAL_UNSIGNED_TX must not contain witness serialization (BIP174)".into(),
            ));
        }
        offset += 2;
    }

    // Inputs
    let (input_count, size) =
        read_compact_size(tx.get(offset..).ok_or_else(|| {
            PsbtError::InvalidFormat("Transaction truncated at input count".into())
        })?)?;
    offset = offset
        .checked_add(size)
        .ok_or_else(|| PsbtError::InvalidFormat("Transaction offset overflow".into()))?;

    let mut inputs = Vec::with_capacity(input_count.min(MAX_PREALLOC));
    for _ in 0..input_count {
        let txid_end = offset
            .checked_add(32)
            .ok_or_else(|| PsbtError::InvalidFormat("Input txid overflow".into()))?;
        let txid_slice = tx
            .get(offset..txid_end)
            .ok_or_else(|| PsbtError::InvalidFormat("Input txid truncated".into()))?;
        let mut txid = [0u8; 32];
        txid.copy_from_slice(txid_slice);
        offset = txid_end;

        let vout_end = offset
            .checked_add(4)
            .ok_or_else(|| PsbtError::InvalidFormat("Input vout overflow".into()))?;
        let vout_slice = tx
            .get(offset..vout_end)
            .ok_or_else(|| PsbtError::InvalidFormat("Input vout truncated".into()))?;
        let vout = u32::from_le_bytes([vout_slice[0], vout_slice[1], vout_slice[2], vout_slice[3]]);
        offset = vout_end;

        let (script_len, size) = read_compact_size(
            tx.get(offset..)
                .ok_or_else(|| PsbtError::InvalidFormat("Input script len truncated".into()))?,
        )?;
        offset = offset
            .checked_add(size)
            .ok_or_else(|| PsbtError::InvalidFormat("Input script offset overflow".into()))?;

        if require_bip174_unsigned && script_len != 0 {
            return Err(PsbtError::InvalidFormat(
                "PSBT_GLOBAL_UNSIGNED_TX inputs must have empty scriptSig (BIP174)".into(),
            ));
        }

        let script_end = offset
            .checked_add(script_len)
            .ok_or_else(|| PsbtError::InvalidFormat("Input script length overflow".into()))?;
        if tx.get(offset..script_end).is_none() {
            return Err(PsbtError::InvalidFormat("Input script truncated".into()));
        }
        offset = script_end;

        let seq_end = offset
            .checked_add(4)
            .ok_or_else(|| PsbtError::InvalidFormat("Input sequence overflow".into()))?;
        let seq_slice = tx
            .get(offset..seq_end)
            .ok_or_else(|| PsbtError::InvalidFormat("Input sequence truncated".into()))?;
        let sequence = u32::from_le_bytes([seq_slice[0], seq_slice[1], seq_slice[2], seq_slice[3]]);
        offset = seq_end;

        inputs.push(ParsedTxInput {
            txid,
            vout,
            sequence,
        });
    }

    // Outputs
    let (output_count, size) = read_compact_size(tx.get(offset..).ok_or_else(|| {
        PsbtError::InvalidFormat("Transaction truncated at output count".into())
    })?)?;
    offset = offset
        .checked_add(size)
        .ok_or_else(|| PsbtError::InvalidFormat("Output count offset overflow".into()))?;

    let mut outputs = Vec::with_capacity(output_count.min(MAX_PREALLOC));
    for _ in 0..output_count {
        let val_end = offset
            .checked_add(8)
            .ok_or_else(|| PsbtError::InvalidFormat("Output value overflow".into()))?;
        let val_slice = tx
            .get(offset..val_end)
            .ok_or_else(|| PsbtError::InvalidFormat("Output value truncated".into()))?;
        let value = u64::from_le_bytes([
            val_slice[0],
            val_slice[1],
            val_slice[2],
            val_slice[3],
            val_slice[4],
            val_slice[5],
            val_slice[6],
            val_slice[7],
        ]);
        offset = val_end;

        let (script_len, size) = read_compact_size(
            tx.get(offset..)
                .ok_or_else(|| PsbtError::InvalidFormat("Output script len truncated".into()))?,
        )?;
        offset = offset
            .checked_add(size)
            .ok_or_else(|| PsbtError::InvalidFormat("Output script offset overflow".into()))?;

        let script_end = offset
            .checked_add(script_len)
            .ok_or_else(|| PsbtError::InvalidFormat("Output script length overflow".into()))?;
        let script_pubkey = tx
            .get(offset..script_end)
            .ok_or_else(|| PsbtError::InvalidFormat("Output script truncated".into()))?
            .to_vec();
        offset = script_end;

        outputs.push(TxOut::new(value, script_pubkey));
    }

    // Skip witness stacks if present (non-unsigned transactions only)
    if has_witness {
        for _ in 0..inputs.len() {
            let (item_count, size) = read_compact_size(
                tx.get(offset..)
                    .ok_or_else(|| PsbtError::InvalidFormat("Witness count truncated".into()))?,
            )?;
            offset = offset
                .checked_add(size)
                .ok_or_else(|| PsbtError::InvalidFormat("Witness count overflow".into()))?;
            for _ in 0..item_count {
                let (item_len, size) =
                    read_compact_size(tx.get(offset..).ok_or_else(|| {
                        PsbtError::InvalidFormat("Witness item truncated".into())
                    })?)?;
                offset = offset
                    .checked_add(size)
                    .and_then(|o| o.checked_add(item_len))
                    .ok_or_else(|| PsbtError::InvalidFormat("Witness item overflow".into()))?;
                if offset > tx.len() {
                    return Err(PsbtError::InvalidFormat(
                        "Witness item out of bounds".into(),
                    ));
                }
            }
        }
    }

    // Locktime (4 bytes)
    let lock_end = offset
        .checked_add(4)
        .ok_or_else(|| PsbtError::InvalidFormat("Locktime overflow".into()))?;
    let lock_slice = tx
        .get(offset..lock_end)
        .ok_or_else(|| PsbtError::InvalidFormat("Transaction locktime truncated".into()))?;
    let locktime = u32::from_le_bytes([lock_slice[0], lock_slice[1], lock_slice[2], lock_slice[3]]);
    offset = lock_end;

    if offset != tx.len() {
        return Err(PsbtError::InvalidFormat(
            "Trailing bytes in serialized transaction".into(),
        ));
    }

    Ok(ParsedTx {
        inputs,
        outputs,
        locktime,
    })
}

/// Serialize PSBT to bytes
pub fn serialize(psbt: &Psbt) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&PSBT_MAGIC);
    serialize_global(&mut bytes, &psbt.global);
    for input in &psbt.inputs {
        serialize_input(&mut bytes, input);
    }
    for output in &psbt.outputs {
        serialize_output(&mut bytes, output);
    }
    bytes
}

fn serialize_global(bytes: &mut Vec<u8>, global: &GlobalMap) {
    if let Some(ref tx) = global.unsigned_tx {
        write_key_value(bytes, PSBT_GLOBAL_UNSIGNED_TX, &[], tx);
    }
    for xpub_entry in &global.xpubs {
        write_key_value(
            bytes,
            PSBT_GLOBAL_XPUB,
            &xpub_entry.xpub,
            &xpub_entry.key_source.to_bytes(),
        );
    }
    if let Some(tx_version) = global.tx_version {
        write_key_value(
            bytes,
            PSBT_GLOBAL_TX_VERSION,
            &[],
            &tx_version.to_le_bytes(),
        );
    }
    if let Some(locktime) = global.fallback_locktime {
        write_key_value(
            bytes,
            PSBT_GLOBAL_FALLBACK_LOCKTIME,
            &[],
            &locktime.to_le_bytes(),
        );
    }
    if let Some(count) = global.input_count {
        let mut buf = Vec::new();
        write_compact_size(&mut buf, count as usize);
        write_key_value(bytes, PSBT_GLOBAL_INPUT_COUNT, &[], &buf);
    }
    if let Some(count) = global.output_count {
        let mut buf = Vec::new();
        write_compact_size(&mut buf, count as usize);
        write_key_value(bytes, PSBT_GLOBAL_OUTPUT_COUNT, &[], &buf);
    }
    if let Some(modifiable) = global.tx_modifiable {
        write_key_value(bytes, PSBT_GLOBAL_TX_MODIFIABLE, &[], &[modifiable]);
    }
    if let Some(version) = global.version {
        write_key_value(bytes, PSBT_GLOBAL_VERSION, &[], &version.to_le_bytes());
    }
    for (key, value) in &global.proprietary {
        let key_bytes = key.to_bytes();
        write_key_value(bytes, PSBT_GLOBAL_PROPRIETARY, &key_bytes, value);
    }
    for (key, value) in &global.unknown {
        write_key_value(bytes, key.key_type, &key.key_data, value);
    }
    bytes.push(PSBT_SEPARATOR);
}

fn serialize_input(bytes: &mut Vec<u8>, input: &InputMap) {
    if let Some(ref utxo) = input.non_witness_utxo {
        write_key_value(bytes, PSBT_IN_NON_WITNESS_UTXO, &[], utxo);
    }
    if let Some(ref utxo) = input.witness_utxo {
        write_key_value(bytes, PSBT_IN_WITNESS_UTXO, &[], &utxo.to_bytes());
    }
    for (pubkey, sig) in &input.partial_sigs {
        write_key_value(bytes, PSBT_IN_PARTIAL_SIG, pubkey, sig);
    }
    if let Some(sighash) = input.sighash_type {
        write_key_value(
            bytes,
            PSBT_IN_SIGHASH_TYPE,
            &[],
            &sighash.to_u32().to_le_bytes(),
        );
    }
    if let Some(ref script) = input.redeem_script {
        write_key_value(bytes, PSBT_IN_REDEEM_SCRIPT, &[], script);
    }
    if let Some(ref script) = input.witness_script {
        write_key_value(bytes, PSBT_IN_WITNESS_SCRIPT, &[], script);
    }
    for (pubkey, source) in &input.bip32_derivation {
        write_key_value(bytes, PSBT_IN_BIP32_DERIVATION, pubkey, &source.to_bytes());
    }
    if let Some(ref script) = input.final_script_sig {
        write_key_value(bytes, PSBT_IN_FINAL_SCRIPTSIG, &[], script);
    }
    if let Some(ref witness) = input.final_script_witness {
        write_key_value(bytes, PSBT_IN_FINAL_SCRIPTWITNESS, &[], &witness.to_bytes());
    }
    if let Some(ref sig) = input.tap_key_sig {
        write_key_value(bytes, PSBT_IN_TAP_KEY_SIG, &[], sig);
    }
    for (key, sig) in &input.tap_script_sigs {
        write_key_value(bytes, PSBT_IN_TAP_SCRIPT_SIG, key, sig);
    }
    for (control_block, script) in &input.tap_leaf_scripts {
        write_key_value(bytes, PSBT_IN_TAP_LEAF_SCRIPT, control_block, script);
    }
    for (pubkey, derivation) in &input.tap_bip32_derivation {
        write_key_value(bytes, PSBT_IN_TAP_BIP32_DERIVATION, pubkey, derivation);
    }
    if let Some(ref key) = input.tap_internal_key {
        write_key_value(bytes, PSBT_IN_TAP_INTERNAL_KEY, &[], key);
    }
    if let Some(ref root) = input.tap_merkle_root {
        write_key_value(bytes, PSBT_IN_TAP_MERKLE_ROOT, &[], root);
    }
    if let Some(txid) = input.previous_txid {
        write_key_value(bytes, PSBT_IN_PREVIOUS_TXID, &[], &txid);
    }
    if let Some(index) = input.output_index {
        write_key_value(bytes, PSBT_IN_OUTPUT_INDEX, &[], &index.to_le_bytes());
    }
    if let Some(seq) = input.sequence {
        write_key_value(bytes, PSBT_IN_SEQUENCE, &[], &seq.to_le_bytes());
    }
    if let Some(locktime) = input.required_time_locktime {
        write_key_value(
            bytes,
            PSBT_IN_REQUIRED_TIME_LOCKTIME,
            &[],
            &locktime.to_le_bytes(),
        );
    }
    if let Some(locktime) = input.required_height_locktime {
        write_key_value(
            bytes,
            PSBT_IN_REQUIRED_HEIGHT_LOCKTIME,
            &[],
            &locktime.to_le_bytes(),
        );
    }
    for (key, value) in &input.proprietary {
        let key_bytes = key.to_bytes();
        write_key_value(bytes, PSBT_IN_PROPRIETARY, &key_bytes, value);
    }
    for (key, value) in &input.unknown {
        write_key_value(bytes, key.key_type, &key.key_data, value);
    }
    bytes.push(PSBT_SEPARATOR);
}

fn serialize_output(bytes: &mut Vec<u8>, output: &OutputMap) {
    if let Some(ref script) = output.redeem_script {
        write_key_value(bytes, PSBT_OUT_REDEEM_SCRIPT, &[], script);
    }
    if let Some(ref script) = output.witness_script {
        write_key_value(bytes, PSBT_OUT_WITNESS_SCRIPT, &[], script);
    }
    for (pubkey, source) in &output.bip32_derivation {
        write_key_value(bytes, PSBT_OUT_BIP32_DERIVATION, pubkey, &source.to_bytes());
    }
    if let Some(amount) = output.amount {
        write_key_value(bytes, PSBT_OUT_AMOUNT, &[], &amount.to_le_bytes());
    }
    if let Some(ref script) = output.script {
        write_key_value(bytes, PSBT_OUT_SCRIPT, &[], script);
    }
    if let Some(ref key) = output.tap_internal_key {
        write_key_value(bytes, PSBT_OUT_TAP_INTERNAL_KEY, &[], key);
    }
    if let Some(ref tree) = output.tap_tree {
        write_key_value(bytes, PSBT_OUT_TAP_TREE, &[], tree);
    }
    for (pubkey, derivation) in &output.tap_bip32_derivation {
        write_key_value(bytes, PSBT_OUT_TAP_BIP32_DERIVATION, pubkey, derivation);
    }
    for (key, value) in &output.proprietary {
        let key_bytes = key.to_bytes();
        write_key_value(bytes, PSBT_OUT_PROPRIETARY, &key_bytes, value);
    }
    for (key, value) in &output.unknown {
        write_key_value(bytes, key.key_type, &key.key_data, value);
    }
    bytes.push(PSBT_SEPARATOR);
}

fn write_key_value(bytes: &mut Vec<u8>, key_type: u8, key_data: &[u8], value: &[u8]) {
    let key_len = 1 + key_data.len();
    write_compact_size(bytes, key_len);
    bytes.push(key_type);
    bytes.extend_from_slice(key_data);
    write_compact_size(bytes, value.len());
    bytes.extend_from_slice(value);
}

type KvEntry = (u8, Vec<u8>, Vec<u8>);

/// Read a single PSBT map key-value entry with checked bounds, or return `None` at map separator `0x00`.
fn read_kv_entry(
    bytes: &[u8],
    offset: &mut usize,
    seen_keys: &mut HashSet<(u8, Vec<u8>)>,
    map_name: &str,
) -> Result<Option<KvEntry>, PsbtError> {
    if *offset >= bytes.len() {
        return Err(PsbtError::InvalidFormat(format!(
            "Unexpected end of {map_name} map"
        )));
    }

    if bytes[*offset] == PSBT_SEPARATOR {
        *offset += 1;
        return Ok(None);
    }

    let (key_len, size) = read_compact_size(&bytes[*offset..])?;
    *offset = offset
        .checked_add(size)
        .ok_or_else(|| PsbtError::InvalidFormat("Key offset overflow".into()))?;

    if key_len == 0 {
        return Err(PsbtError::InvalidFormat("Empty key".into()));
    }

    let key_end = offset
        .checked_add(key_len)
        .ok_or_else(|| PsbtError::InvalidFormat("Key length overflow".into()))?;
    let key_slice = bytes
        .get(*offset..key_end)
        .ok_or_else(|| PsbtError::InvalidFormat("Key truncated".into()))?;
    let key_type = key_slice[0];
    let key_data = key_slice[1..].to_vec();
    *offset = key_end;

    // BIP174: duplicate keys in the same map are forbidden
    if !seen_keys.insert((key_type, key_data.clone())) {
        return Err(PsbtError::DuplicateKey);
    }

    let (value_len, size) = read_compact_size(
        bytes
            .get(*offset..)
            .ok_or_else(|| PsbtError::InvalidFormat("Value length truncated".into()))?,
    )?;
    *offset = offset
        .checked_add(size)
        .ok_or_else(|| PsbtError::InvalidFormat("Value offset overflow".into()))?;

    let val_end = offset
        .checked_add(value_len)
        .ok_or_else(|| PsbtError::InvalidFormat("Value length overflow".into()))?;
    let value = bytes
        .get(*offset..val_end)
        .ok_or_else(|| PsbtError::InvalidFormat("Value truncated".into()))?
        .to_vec();
    *offset = val_end;

    Ok(Some((key_type, key_data, value)))
}

/// Deserialize PSBT from bytes (BIP174 / BIP370) with strict bounds and OOM protection.
pub fn deserialize(bytes: &[u8]) -> Result<Psbt, PsbtError> {
    if bytes.len() < 5 {
        return Err(PsbtError::InvalidFormat("PSBT too short".into()));
    }

    if bytes[0..5] != PSBT_MAGIC {
        return Err(PsbtError::InvalidMagic);
    }

    let mut offset = 5usize;

    let (global, new_offset) = parse_global(&bytes[offset..])?;
    offset = offset
        .checked_add(new_offset)
        .ok_or_else(|| PsbtError::InvalidFormat("Global map offset overflow".into()))?;

    let (input_count, output_count) = if global.is_v2() {
        if global.unsigned_tx.is_some() {
            return Err(PsbtError::InvalidFormat(
                "PSBT v2 must not contain PSBT_GLOBAL_UNSIGNED_TX (BIP370)".into(),
            ));
        }
        let inputs = global
            .input_count
            .ok_or_else(|| PsbtError::MissingField("input_count required for PSBT v2".into()))?;
        let outputs = global
            .output_count
            .ok_or_else(|| PsbtError::MissingField("output_count required for PSBT v2".into()))?;
        let inputs = usize::try_from(inputs)
            .map_err(|_| PsbtError::InvalidFormat("input_count out of range".into()))?;
        let outputs = usize::try_from(outputs)
            .map_err(|_| PsbtError::InvalidFormat("output_count out of range".into()))?;
        (inputs, outputs)
    } else {
        let tx = global.unsigned_tx.as_ref().ok_or(PsbtError::NoUnsignedTx)?;
        let parsed = parse_raw_tx(tx, true)?;
        (parsed.inputs.len(), parsed.outputs.len())
    };

    // Cap pre-allocation to prevent OOM DoS on crafted PSBT v2 counts
    let mut inputs = Vec::with_capacity(input_count.min(MAX_PREALLOC));
    for _ in 0..input_count {
        let slice = bytes
            .get(offset..)
            .ok_or_else(|| PsbtError::InvalidFormat("PSBT truncated before input map".into()))?;
        let (input, new_offset) = parse_input(slice)?;
        offset = offset
            .checked_add(new_offset)
            .ok_or_else(|| PsbtError::InvalidFormat("Input map offset overflow".into()))?;
        inputs.push(input);
    }

    let mut outputs = Vec::with_capacity(output_count.min(MAX_PREALLOC));
    for _ in 0..output_count {
        let slice = bytes
            .get(offset..)
            .ok_or_else(|| PsbtError::InvalidFormat("PSBT truncated before output map".into()))?;
        let (output, new_offset) = parse_output(slice)?;
        offset = offset
            .checked_add(new_offset)
            .ok_or_else(|| PsbtError::InvalidFormat("Output map offset overflow".into()))?;
        outputs.push(output);
    }

    Ok(Psbt {
        global,
        inputs,
        outputs,
    })
}

fn parse_global(bytes: &[u8]) -> Result<(GlobalMap, usize), PsbtError> {
    let mut global = GlobalMap::new();
    let mut offset = 0usize;
    let mut seen_keys = HashSet::new();

    while let Some((key_type, key_data, value)) =
        read_kv_entry(bytes, &mut offset, &mut seen_keys, "global")?
    {
        match key_type {
            PSBT_GLOBAL_UNSIGNED_TX => {
                if !key_data.is_empty() {
                    return Err(PsbtError::InvalidFormat(
                        "PSBT_GLOBAL_UNSIGNED_TX key must be empty".into(),
                    ));
                }
                global.unsigned_tx = Some(value);
            }
            PSBT_GLOBAL_XPUB => {
                if let Some(source) = KeySource::from_bytes(&value) {
                    global.xpubs.push(crate::global::XpubEntry {
                        xpub: key_data,
                        key_source: source,
                    });
                }
            }
            PSBT_GLOBAL_TX_VERSION => {
                if value.len() != 4 {
                    return Err(PsbtError::InvalidFormat("Invalid tx_version length".into()));
                }
                global.tx_version =
                    Some(i32::from_le_bytes([value[0], value[1], value[2], value[3]]));
            }
            PSBT_GLOBAL_FALLBACK_LOCKTIME => {
                if value.len() != 4 {
                    return Err(PsbtError::InvalidFormat(
                        "Invalid fallback_locktime length".into(),
                    ));
                }
                global.fallback_locktime =
                    Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
            }
            PSBT_GLOBAL_INPUT_COUNT => {
                let (count, _) = read_compact_size(&value)?;
                global.input_count = Some(count as u64);
            }
            PSBT_GLOBAL_OUTPUT_COUNT => {
                let (count, _) = read_compact_size(&value)?;
                global.output_count = Some(count as u64);
            }
            PSBT_GLOBAL_TX_MODIFIABLE => {
                if value.len() != 1 {
                    return Err(PsbtError::InvalidFormat(
                        "Invalid tx_modifiable length".into(),
                    ));
                }
                global.tx_modifiable = Some(value[0]);
            }
            PSBT_GLOBAL_VERSION => {
                if value.len() != 4 {
                    return Err(PsbtError::InvalidFormat("Invalid version length".into()));
                }
                global.version = Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
            }
            PSBT_GLOBAL_PROPRIETARY => {
                if let Some(prop_key) = ProprietaryKey::from_bytes(&key_data) {
                    global.proprietary.insert(prop_key, value);
                }
            }
            _ => {
                global
                    .unknown
                    .insert(RawKey::new(key_type, key_data), value);
            }
        }
    }

    Ok((global, offset))
}

fn parse_input(bytes: &[u8]) -> Result<(InputMap, usize), PsbtError> {
    let mut input = InputMap::new();
    let mut offset = 0usize;
    let mut seen_keys = HashSet::new();

    while let Some((key_type, key_data, value)) =
        read_kv_entry(bytes, &mut offset, &mut seen_keys, "input")?
    {
        match key_type {
            PSBT_IN_NON_WITNESS_UTXO => {
                input.non_witness_utxo = Some(value);
            }
            PSBT_IN_WITNESS_UTXO => {
                let (txout, _) = TxOut::from_bytes(&value)?;
                input.witness_utxo = Some(txout);
            }
            PSBT_IN_PARTIAL_SIG => {
                input.partial_sigs.insert(key_data, value);
            }
            PSBT_IN_SIGHASH_TYPE => {
                if value.len() == 4 {
                    let sighash_value =
                        u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    input.sighash_type = PsbtSighashType::from_u32(sighash_value);
                }
            }
            PSBT_IN_REDEEM_SCRIPT => {
                input.redeem_script = Some(value);
            }
            PSBT_IN_WITNESS_SCRIPT => {
                input.witness_script = Some(value);
            }
            PSBT_IN_BIP32_DERIVATION => {
                if let Some(source) = KeySource::from_bytes(&value) {
                    input.bip32_derivation.insert(key_data, source);
                }
            }
            PSBT_IN_FINAL_SCRIPTSIG => {
                input.final_script_sig = Some(value);
            }
            PSBT_IN_FINAL_SCRIPTWITNESS => {
                input.final_script_witness = Some(Witness::from_bytes(&value)?);
            }
            PSBT_IN_TAP_KEY_SIG => {
                input.tap_key_sig = Some(value);
            }
            PSBT_IN_TAP_SCRIPT_SIG => {
                input.tap_script_sigs.insert(key_data, value);
            }
            PSBT_IN_TAP_LEAF_SCRIPT => {
                input.tap_leaf_scripts.insert(key_data, value);
            }
            PSBT_IN_TAP_BIP32_DERIVATION => {
                input.tap_bip32_derivation.insert(key_data, value);
            }
            PSBT_IN_TAP_INTERNAL_KEY => {
                input.tap_internal_key = Some(value);
            }
            PSBT_IN_TAP_MERKLE_ROOT => {
                input.tap_merkle_root = Some(value);
            }
            PSBT_IN_PREVIOUS_TXID => {
                if value.len() == 32 {
                    let mut txid = [0u8; 32];
                    txid.copy_from_slice(&value);
                    input.previous_txid = Some(txid);
                }
            }
            PSBT_IN_OUTPUT_INDEX => {
                if value.len() == 4 {
                    input.output_index =
                        Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
                }
            }
            PSBT_IN_SEQUENCE => {
                if value.len() == 4 {
                    input.sequence =
                        Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
                }
            }
            PSBT_IN_REQUIRED_TIME_LOCKTIME => {
                if value.len() == 4 {
                    input.required_time_locktime =
                        Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
                }
            }
            PSBT_IN_REQUIRED_HEIGHT_LOCKTIME => {
                if value.len() == 4 {
                    input.required_height_locktime =
                        Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
                }
            }
            PSBT_IN_PROPRIETARY => {
                if let Some(prop_key) = ProprietaryKey::from_bytes(&key_data) {
                    input.proprietary.insert(prop_key, value);
                }
            }
            _ => {
                input.unknown.insert(RawKey::new(key_type, key_data), value);
            }
        }
    }

    Ok((input, offset))
}

fn parse_output(bytes: &[u8]) -> Result<(OutputMap, usize), PsbtError> {
    let mut output = OutputMap::new();
    let mut offset = 0usize;
    let mut seen_keys = HashSet::new();

    while let Some((key_type, key_data, value)) =
        read_kv_entry(bytes, &mut offset, &mut seen_keys, "output")?
    {
        match key_type {
            PSBT_OUT_REDEEM_SCRIPT => {
                output.redeem_script = Some(value);
            }
            PSBT_OUT_WITNESS_SCRIPT => {
                output.witness_script = Some(value);
            }
            PSBT_OUT_BIP32_DERIVATION => {
                if let Some(source) = KeySource::from_bytes(&value) {
                    output.bip32_derivation.insert(key_data, source);
                }
            }
            PSBT_OUT_AMOUNT => {
                if value.len() == 8 {
                    output.amount = Some(u64::from_le_bytes([
                        value[0], value[1], value[2], value[3], value[4], value[5], value[6],
                        value[7],
                    ]));
                }
            }
            PSBT_OUT_SCRIPT => {
                output.script = Some(value);
            }
            PSBT_OUT_TAP_INTERNAL_KEY => {
                output.tap_internal_key = Some(value);
            }
            PSBT_OUT_TAP_TREE => {
                output.tap_tree = Some(value);
            }
            PSBT_OUT_TAP_BIP32_DERIVATION => {
                output.tap_bip32_derivation.insert(key_data, value);
            }
            PSBT_OUT_PROPRIETARY => {
                if let Some(prop_key) = ProprietaryKey::from_bytes(&key_data) {
                    output.proprietary.insert(prop_key, value);
                }
            }
            _ => {
                output
                    .unknown
                    .insert(RawKey::new(key_type, key_data), value);
            }
        }
    }

    Ok((output, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_empty_psbt() {
        let psbt = Psbt {
            global: GlobalMap::with_unsigned_tx(vec![
                0x02, 0x00, 0x00, 0x00, // version
                0x00, // no inputs
                0x00, // no outputs
                0x00, 0x00, 0x00, 0x00, // locktime
            ]),
            inputs: vec![],
            outputs: vec![],
        };

        let bytes = serialize(&psbt);
        assert!(bytes.starts_with(&PSBT_MAGIC));

        let parsed = deserialize(&bytes).unwrap();
        assert_eq!(parsed.inputs.len(), 0);
        assert_eq!(parsed.outputs.len(), 0);
    }
}
