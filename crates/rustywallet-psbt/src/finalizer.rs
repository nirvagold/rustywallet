//! PSBT finalization and transaction extraction (BIP174, BIP370 PSBT v2, BIP371 Taproot).

use crate::error::PsbtError;
use crate::input::{write_compact_size, InputMap, Witness};
use crate::psbt::Psbt;
use rustywallet_taproot::{LeafVersion, TapLeafHash};
use std::collections::BTreeMap;

// Bitcoin Script / Tapscript opcodes used by the Taproot script-path finalizer.
const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_NOP: u8 = 0x61;
const OP_NOTIF: u8 = 0x64;
const OP_ENDIF: u8 = 0x68;
const OP_VERIFY: u8 = 0x69;
const OP_IFDUP: u8 = 0x73;
const OP_DROP: u8 = 0x75;
const OP_SWAP: u8 = 0x7c;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_BOOLAND: u8 = 0x9a;
const OP_BOOLOR: u8 = 0x9b;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_NUMEQUALVERIFY: u8 = 0x9d;
const OP_GREATERTHANOREQUAL: u8 = 0xa2;
const OP_RIPEMD160: u8 = 0xa6;
const OP_SHA256: u8 = 0xa8;
const OP_HASH160: u8 = 0xa9;
const OP_HASH256: u8 = 0xaa;
const OP_CODESEPARATOR: u8 = 0xab;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
const OP_CHECKSIGADD: u8 = 0xba;

impl Psbt {
    /// Finalize all inputs.
    pub fn finalize(&mut self) -> Result<(), PsbtError> {
        for i in 0..self.inputs.len() {
            self.finalize_input(i)?;
        }
        Ok(())
    }

    /// Finalize a specific input.
    pub fn finalize_input(&mut self, index: usize) -> Result<(), PsbtError> {
        if index >= self.inputs.len() {
            return Err(PsbtError::InputIndexOutOfBounds(index));
        }

        let input = &self.inputs[index];
        if input.is_finalized() {
            return Ok(());
        }

        let (final_script_sig, final_witness) = if input.witness_script.is_some() {
            self.finalize_p2wsh(index)?
        } else if let Some(ref redeem) = input.redeem_script {
            if is_p2wpkh_script(redeem) {
                self.finalize_p2sh_p2wpkh(index)?
            } else {
                self.finalize_p2sh(index)?
            }
        } else {
            let prevout = self.get_prevout(index)?;
            if is_p2wpkh_script(&prevout.script_pubkey) {
                self.finalize_p2wpkh(index)?
            } else if is_p2tr_script(&prevout.script_pubkey) {
                self.finalize_p2tr(index)?
            } else if is_p2pkh_script(&prevout.script_pubkey) {
                self.finalize_p2pkh(index)?
            } else {
                return Err(PsbtError::CannotSign("Unknown script type".into()));
            }
        };

        self.inputs[index].final_script_sig = final_script_sig;
        self.inputs[index].final_script_witness = final_witness;
        self.inputs[index].clear_for_finalization();

        Ok(())
    }

    fn finalize_p2pkh(
        &self,
        index: usize,
    ) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2PKH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let Some((pubkey, sig)) = input.partial_sigs.iter().next() else {
            return Err(PsbtError::CannotSign("P2PKH requires 1 signature".into()));
        };
        let mut script_sig = Vec::new();
        push_data(&mut script_sig, sig);
        push_data(&mut script_sig, pubkey);

        Ok((Some(script_sig), None))
    }

    fn finalize_p2wpkh(
        &self,
        index: usize,
    ) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2WPKH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let Some((pubkey, sig)) = input.partial_sigs.iter().next() else {
            return Err(PsbtError::CannotSign("P2WPKH requires 1 signature".into()));
        };
        let witness = Witness::from_items(vec![sig.clone(), pubkey.clone()]);

        Ok((None, Some(witness)))
    }

    fn finalize_p2sh_p2wpkh(
        &self,
        index: usize,
    ) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2SH-P2WPKH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let Some((pubkey, sig)) = input.partial_sigs.iter().next() else {
            return Err(PsbtError::CannotSign(
                "P2SH-P2WPKH requires 1 signature".into(),
            ));
        };
        let redeem_script = input
            .redeem_script
            .as_ref()
            .ok_or_else(|| PsbtError::MissingField("redeem_script".into()))?;

        let mut script_sig = Vec::new();
        push_data(&mut script_sig, redeem_script);

        let witness = Witness::from_items(vec![sig.clone(), pubkey.clone()]);

        Ok((Some(script_sig), Some(witness)))
    }

    fn finalize_p2sh(&self, index: usize) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];
        let redeem_script = input
            .redeem_script
            .as_ref()
            .ok_or_else(|| PsbtError::MissingField("redeem_script".into()))?;

        if is_multisig_script(redeem_script) {
            return self.finalize_p2sh_multisig(index);
        }

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2SH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let Some((_, sig)) = input.partial_sigs.iter().next() else {
            return Err(PsbtError::CannotSign("P2SH requires 1 signature".into()));
        };
        let mut script_sig = Vec::new();
        push_data(&mut script_sig, sig);
        push_data(&mut script_sig, redeem_script);

        Ok((Some(script_sig), None))
    }

    fn finalize_p2sh_multisig(
        &self,
        index: usize,
    ) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];
        let redeem_script = input
            .redeem_script
            .as_ref()
            .ok_or_else(|| PsbtError::MissingField("redeem_script".into()))?;

        let required = get_multisig_threshold(redeem_script)
            .ok_or_else(|| PsbtError::InvalidScript("Invalid multisig script".into()))?;

        if input.partial_sigs.len() < required {
            return Err(PsbtError::CannotSign(format!(
                "Multisig requires {} signatures, got {}",
                required,
                input.partial_sigs.len()
            )));
        }

        let mut script_sig = Vec::new();
        script_sig.push(0x00); // OP_0 for CHECKMULTISIG dummy

        let pubkeys = extract_multisig_pubkeys(redeem_script);
        let mut sig_count = 0;
        for pubkey in pubkeys {
            if sig_count >= required {
                break;
            }
            if let Some(sig) = input.partial_sigs.get(&pubkey) {
                push_data(&mut script_sig, sig);
                sig_count += 1;
            }
        }
        if sig_count < required {
            return Err(PsbtError::CannotSign(format!(
                "Found only {} matching multisig signatures, need {}",
                sig_count, required
            )));
        }

        push_data(&mut script_sig, redeem_script);
        Ok((Some(script_sig), None))
    }

    fn finalize_p2wsh(
        &self,
        index: usize,
    ) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];
        let witness_script = input
            .witness_script
            .as_ref()
            .ok_or_else(|| PsbtError::MissingField("witness_script".into()))?;

        if is_multisig_script(witness_script) {
            return self.finalize_p2wsh_multisig(index);
        }

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2WSH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let Some((_, sig)) = input.partial_sigs.iter().next() else {
            return Err(PsbtError::CannotSign("P2WSH requires 1 signature".into()));
        };
        let witness = Witness::from_items(vec![sig.clone(), witness_script.clone()]);

        let script_sig = if let Some(redeem) = &input.redeem_script {
            let mut ss = Vec::new();
            push_data(&mut ss, redeem);
            Some(ss)
        } else {
            None
        };

        Ok((script_sig, Some(witness)))
    }

    fn finalize_p2wsh_multisig(
        &self,
        index: usize,
    ) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];
        let witness_script = input
            .witness_script
            .as_ref()
            .ok_or_else(|| PsbtError::MissingField("witness_script".into()))?;

        let required = get_multisig_threshold(witness_script)
            .ok_or_else(|| PsbtError::InvalidScript("Invalid multisig script".into()))?;

        if input.partial_sigs.len() < required {
            return Err(PsbtError::CannotSign(format!(
                "Multisig requires {} signatures, got {}",
                required,
                input.partial_sigs.len()
            )));
        }

        let mut items = Vec::new();
        items.push(Vec::new()); // Empty item for CHECKMULTISIG dummy

        let pubkeys = extract_multisig_pubkeys(witness_script);
        let mut sig_count = 0;
        for pubkey in pubkeys {
            if sig_count >= required {
                break;
            }
            if let Some(sig) = input.partial_sigs.get(&pubkey) {
                items.push(sig.clone());
                sig_count += 1;
            }
        }
        if sig_count < required {
            return Err(PsbtError::CannotSign(format!(
                "Found only {} matching multisig signatures, need {}",
                sig_count, required
            )));
        }

        items.push(witness_script.clone());
        let witness = Witness::from_items(items);

        let script_sig = if let Some(redeem) = &input.redeem_script {
            let mut ss = Vec::new();
            push_data(&mut ss, redeem);
            Some(ss)
        } else {
            None
        };

        Ok((script_sig, Some(witness)))
    }

    /// Finalize a P2TR input (supports both key-path and BIP371 script-path spends).
    ///
    /// For script-path spends, evaluates every candidate leaf in `tap_leaf_scripts`
    /// against the available `tap_script_sigs` and hashlock preimages
    /// (`PSBT_IN_SHA256`, `PSBT_IN_HASH256`, `PSBT_IN_RIPEMD160`, `PSBT_IN_HASH160`),
    /// supports single-key, `OP_CHECKSIG`/`OP_CHECKSIGVERIFY` chains, BIP342
    /// `OP_CHECKSIGADD` k-of-n threshold leaves (pushing an empty stack item for
    /// each absent signer in exact stack order), Miniscript `or_d`/`or_b`/`and_b`
    /// pairs, timelocks, and hashlocks, and selects the satisfiable leaf with the
    /// smallest serialized witness.
    fn finalize_p2tr(&self, index: usize) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];

        // Key-path spend takes priority when present
        if let Some(ref sig) = input.tap_key_sig {
            let witness = Witness::from_items(vec![sig.clone()]);
            return Ok((None, Some(witness)));
        }

        // Script-path spend (BIP371): find the smallest satisfiable leaf witness
        if !input.tap_leaf_scripts.is_empty() {
            let mut best_witness: Option<(usize, Witness)> = None;

            for (control_block, script_and_ver) in &input.tap_leaf_scripts {
                if control_block.is_empty() {
                    continue;
                }
                let Some((&leaf_version_byte, script)) = script_and_ver.split_last() else {
                    continue;
                };
                let Ok(leaf_ver) = LeafVersion::new(leaf_version_byte) else {
                    continue;
                };
                let leaf_hash = TapLeafHash::from_script(leaf_ver.to_u8(), script);

                // Collect signatures matching this leaf hash: xonly_pubkey -> sig
                let mut leaf_sigs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
                for (key, sig) in &input.tap_script_sigs {
                    if key.len() == 64 && &key[32..64] == leaf_hash.as_bytes() {
                        let mut xonly = [0u8; 32];
                        xonly.copy_from_slice(&key[0..32]);
                        leaf_sigs.insert(xonly, sig.clone());
                    }
                }

                let Some(mut items) = satisfy_tapscript(script, &leaf_sigs, input) else {
                    continue;
                };

                items.push(script.to_vec());
                items.push(control_block.clone());
                let witness = Witness::from_items(items);
                let serialized_len = witness.to_bytes().len();

                let is_better = match &best_witness {
                    None => true,
                    Some((best_len, _)) => serialized_len < *best_len,
                };
                if is_better {
                    best_witness = Some((serialized_len, witness));
                }
            }

            if let Some((_, witness)) = best_witness {
                return Ok((None, Some(witness)));
            }

            return Err(PsbtError::CannotSign(
                "No Taproot leaf script is satisfiable with the available signatures/preimages"
                    .into(),
            ));
        }

        Err(PsbtError::CannotSign("No Taproot signature found".into()))
    }

    /// Check if all inputs are finalized.
    pub fn is_finalized(&self) -> bool {
        self.inputs.iter().all(|input| input.is_finalized())
    }

    /// Extract the final consensus-encoded signed transaction (supports BOTH PSBT v0 and PSBT v2!).
    pub fn extract_tx(&self) -> Result<Vec<u8>, PsbtError> {
        if !self.is_finalized() {
            return Err(PsbtError::NotFinalized);
        }

        let version = self.get_tx_version()?;
        let outputs = self.get_tx_outputs()?;
        let locktime = self.get_locktime()?;

        let mut tx = Vec::new();

        // Version
        tx.extend_from_slice(&version.to_le_bytes());

        // Check if any input has witness data
        let has_witness = self.inputs.iter().any(|i| {
            i.final_script_witness
                .as_ref()
                .is_some_and(|w| !w.is_empty())
        });

        if has_witness {
            tx.push(0x00); // SegWit marker
            tx.push(0x01); // SegWit flag
        }

        // Inputs
        write_compact_size(&mut tx, self.inputs.len());
        for (i, input) in self.inputs.iter().enumerate() {
            let outpoint = self.get_outpoint(i)?;
            tx.extend_from_slice(&outpoint);

            if let Some(ref script_sig) = input.final_script_sig {
                write_compact_size(&mut tx, script_sig.len());
                tx.extend_from_slice(script_sig);
            } else {
                tx.push(0x00);
            }

            let sequence = self.get_sequence(i)?;
            tx.extend_from_slice(&sequence.to_le_bytes());
        }

        // Outputs
        write_compact_size(&mut tx, outputs.len());
        for out in &outputs {
            tx.extend_from_slice(&out.to_bytes());
        }

        // Witness stacks
        if has_witness {
            for input in &self.inputs {
                if let Some(ref witness) = input.final_script_witness {
                    tx.extend_from_slice(&witness.to_bytes());
                } else {
                    tx.push(0x00);
                }
            }
        }

        // Locktime
        tx.extend_from_slice(&locktime.to_le_bytes());

        Ok(tx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptOp<'a> {
    Push(&'a [u8]),
    Op(u8),
}

/// Tokenize a Bitcoin Script / Tapscript into opcodes and pushed byte slices.
fn parse_script_ops(script: &[u8]) -> Option<Vec<ScriptOp<'_>>> {
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let b = script[i];
        i += 1;
        match b {
            OP_0 => ops.push(ScriptOp::Push(&[])),
            0x01..=0x4b => {
                let len = b as usize;
                let end = i.checked_add(len)?;
                if end > script.len() {
                    return None;
                }
                ops.push(ScriptOp::Push(&script[i..end]));
                i = end;
            }
            OP_PUSHDATA1 => {
                let len = *script.get(i)? as usize;
                i += 1;
                let end = i.checked_add(len)?;
                if end > script.len() {
                    return None;
                }
                ops.push(ScriptOp::Push(&script[i..end]));
                i = end;
            }
            OP_PUSHDATA2 => {
                let b0 = *script.get(i)?;
                let b1 = *script.get(i + 1)?;
                i += 2;
                let len = u16::from_le_bytes([b0, b1]) as usize;
                let end = i.checked_add(len)?;
                if end > script.len() {
                    return None;
                }
                ops.push(ScriptOp::Push(&script[i..end]));
                i = end;
            }
            OP_PUSHDATA4 => {
                let b0 = *script.get(i)?;
                let b1 = *script.get(i + 1)?;
                let b2 = *script.get(i + 2)?;
                let b3 = *script.get(i + 3)?;
                i += 4;
                let len = u32::from_le_bytes([b0, b1, b2, b3]) as usize;
                let end = i.checked_add(len)?;
                if end > script.len() {
                    return None;
                }
                ops.push(ScriptOp::Push(&script[i..end]));
                i = end;
            }
            other => ops.push(ScriptOp::Op(other)),
        }
    }
    Some(ops)
}

/// Decode a Bitcoin `CScriptNum` or small-integer push opcode (`OP_0`, `OP_1NEGATE`, `OP_1..=OP_16`).
fn decode_script_num(op: &ScriptOp<'_>) -> Option<i64> {
    match *op {
        ScriptOp::Op(OP_1NEGATE) => Some(-1),
        ScriptOp::Op(b) if (OP_1..=OP_16).contains(&b) => Some((b - 0x50) as i64),
        ScriptOp::Push(&[]) => Some(0),
        ScriptOp::Push(bytes) if bytes.len() <= 4 => {
            let last = *bytes.last()?;
            let negative = (last & 0x80) != 0;
            let mut val: i64 = 0;
            for (idx, &byte) in bytes.iter().enumerate() {
                let masked = if idx == bytes.len() - 1 {
                    byte & 0x7f
                } else {
                    byte
                };
                val |= (masked as i64) << (8 * idx);
            }
            Some(if negative { -val } else { val })
        }
        _ => None,
    }
}

fn push_as_xonly(op: Option<&ScriptOp<'_>>) -> Option<[u8; 32]> {
    match op {
        Some(ScriptOp::Push(bytes)) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(bytes);
            Some(arr)
        }
        _ => None,
    }
}

fn lookup_hashlock_preimage<'a>(
    input: &'a InputMap,
    hash_op: u8,
    digest: &[u8],
) -> Option<&'a [u8]> {
    match hash_op {
        OP_SHA256 if digest.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(digest);
            input.sha256_preimage(&arr)
        }
        OP_HASH256 if digest.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(digest);
            input.hash256_preimage(&arr)
        }
        OP_RIPEMD160 if digest.len() == 20 => {
            let mut arr = [0u8; 20];
            arr.copy_from_slice(digest);
            input.ripemd160_preimage(&arr)
        }
        OP_HASH160 if digest.len() == 20 => {
            let mut arr = [0u8; 20];
            arr.copy_from_slice(digest);
            input.hash160_preimage(&arr)
        }
        _ => None,
    }
}

/// Attempt to build the witness stack arguments (bottom-to-top, excluding script
/// and control block) that satisfy `script` given `leaf_sigs` and hashlock
/// preimages stored in `input`.
///
/// Returns `None` if the script is malformed, uses unsupported opcodes, or lacks
/// required signatures/preimages.
fn satisfy_tapscript(
    script: &[u8],
    leaf_sigs: &BTreeMap<[u8; 32], Vec<u8>>,
    input: &InputMap,
) -> Option<Vec<Vec<u8>>> {
    let ops = parse_script_ops(script)?;
    if ops.is_empty() {
        return None;
    }

    // Witness items collected in script execution order (top-of-stack first).
    // Reversing at the end yields bottom-to-top witness stack order.
    let mut consumed: Vec<Vec<u8>> = Vec::new();
    let mut idx = 0usize;

    while idx < ops.len() {
        // 1. No-op opcodes
        if matches!(ops[idx], ScriptOp::Op(OP_NOP | OP_CODESEPARATOR)) {
            idx += 1;
            continue;
        }

        // 2. Trailing OP_1 (OP_TRUE)
        if idx + 1 == ops.len() && ops[idx] == ScriptOp::Op(OP_1) {
            idx += 1;
            continue;
        }

        // 3. Timelocks: <num> (OP_CLTV | OP_CSV) [OP_DROP]
        if let Some(lock_val) = decode_script_num(&ops[idx]) {
            if matches!(
                ops.get(idx + 1),
                Some(ScriptOp::Op(
                    OP_CHECKLOCKTIMEVERIFY | OP_CHECKSEQUENCEVERIFY
                ))
            ) {
                if matches!(ops.get(idx + 2), Some(ScriptOp::Op(OP_DROP))) {
                    idx += 3;
                    continue;
                } else if idx + 2 == ops.len() && lock_val > 0 {
                    // Leaves a non-zero truthy value on top of the stack at script end
                    idx += 2;
                    continue;
                }
                return None;
            }
        }

        // 4. Hashlock: [OP_SIZE <len> OP_EQUALVERIFY] <HASH_OP> <digest> (OP_EQUALVERIFY | OP_EQUAL [OP_VERIFY])
        let (required_len, hash_pos) = if ops[idx] == ScriptOp::Op(OP_SIZE)
            && matches!(ops.get(idx + 2), Some(ScriptOp::Op(OP_EQUALVERIFY)))
        {
            if let Some(n) = ops.get(idx + 1).and_then(decode_script_num) {
                if n >= 0 {
                    (Some(n as usize), idx + 3)
                } else {
                    return None;
                }
            } else {
                (None, idx)
            }
        } else {
            (None, idx)
        };

        if let Some(&ScriptOp::Op(hash_op @ (OP_SHA256 | OP_HASH256 | OP_RIPEMD160 | OP_HASH160))) =
            ops.get(hash_pos)
        {
            let Some(&ScriptOp::Push(digest)) = ops.get(hash_pos + 1) else {
                return None;
            };
            let next_idx = match ops.get(hash_pos + 2) {
                Some(&ScriptOp::Op(OP_EQUALVERIFY)) => hash_pos + 3,
                Some(&ScriptOp::Op(OP_EQUAL)) => {
                    if matches!(ops.get(hash_pos + 3), Some(ScriptOp::Op(OP_VERIFY))) {
                        hash_pos + 4
                    } else {
                        hash_pos + 3
                    }
                }
                _ => return None,
            };
            let preimage = lookup_hashlock_preimage(input, hash_op, digest)?;
            if let Some(expected_len) = required_len {
                if preimage.len() != expected_len {
                    return None;
                }
            }
            consumed.push(preimage.to_vec());
            idx = next_idx;
            continue;
        }
        // If OP_SIZE matched above without being followed by a hashlock, fail cleanly
        if required_len.is_some() {
            return None;
        }

        // 5. Public-key signature checks
        if let Some(pk0) = push_as_xonly(ops.get(idx)) {
            match ops.get(idx + 1) {
                // 5a. Mandatory <pk> OP_CHECKSIGVERIFY
                Some(&ScriptOp::Op(OP_CHECKSIGVERIFY)) => {
                    let sig = leaf_sigs.get(&pk0)?;
                    consumed.push(sig.clone());
                    idx += 2;
                    continue;
                }
                // 5b. <pk0> OP_CHECKSIG ...
                Some(&ScriptOp::Op(OP_CHECKSIG)) => {
                    // Check for OP_CHECKSIGADD chain:
                    // <pk0> OP_CHECKSIG (<pk_i> OP_CHECKSIGADD)+ [<k> OP_NUMEQUAL|OP_EQUAL|OP_NUMEQUALVERIFY|OP_EQUALVERIFY|OP_GREATERTHANOREQUAL]
                    let mut pubkeys = vec![pk0];
                    let mut j = idx + 2;
                    while let (Some(pk_i), Some(&ScriptOp::Op(OP_CHECKSIGADD))) =
                        (push_as_xonly(ops.get(j)), ops.get(j + 1))
                    {
                        pubkeys.push(pk_i);
                        j += 2;
                    }

                    if pubkeys.len() >= 2 {
                        let threshold: usize;
                        if let (Some(k), Some(&ScriptOp::Op(cmp_op))) =
                            (ops.get(j).and_then(decode_script_num), ops.get(j + 1))
                        {
                            if !matches!(
                                cmp_op,
                                OP_NUMEQUAL
                                    | OP_EQUAL
                                    | OP_NUMEQUALVERIFY
                                    | OP_EQUALVERIFY
                                    | OP_GREATERTHANOREQUAL
                            ) {
                                return None;
                            }
                            if k < 0 || (k as usize) > pubkeys.len() {
                                return None;
                            }
                            threshold = k as usize;
                            j += 2;
                            if matches!(cmp_op, OP_NUMEQUAL | OP_EQUAL | OP_GREATERTHANOREQUAL)
                                && matches!(ops.get(j), Some(ScriptOp::Op(OP_VERIFY)))
                            {
                                j += 1;
                            }
                        } else if j == ops.len()
                            || matches!(ops.get(j), Some(ScriptOp::Op(OP_VERIFY)))
                        {
                            // Bare OP_CHECKSIGADD chain without comparison -> non-zero truthy (1-of-n)
                            threshold = 1;
                            if matches!(ops.get(j), Some(ScriptOp::Op(OP_VERIFY))) {
                                j += 1;
                            }
                        } else {
                            return None;
                        }

                        // Count available signatures for keys in this OP_CHECKSIGADD group
                        let available = pubkeys
                            .iter()
                            .filter(|pk| leaf_sigs.contains_key(*pk))
                            .count();
                        if available < threshold {
                            return None;
                        }

                        // Push up to `threshold` signatures and empty elements for absent
                        // (or surplus) signers so exact comparisons (OP_NUMEQUAL / OP_EQUAL)
                        // as well as OP_GREATERTHANOREQUAL succeed with minimal witness size.
                        let mut used = 0usize;
                        for pk in &pubkeys {
                            if used < threshold {
                                if let Some(sig) = leaf_sigs.get(pk) {
                                    consumed.push(sig.clone());
                                    used += 1;
                                    continue;
                                }
                            }
                            consumed.push(Vec::new());
                        }

                        idx = j;
                        continue;
                    }

                    // Check for Miniscript `or_d`:
                    // <pk0> OP_CHECKSIG OP_IFDUP OP_NOTIF <pk1> OP_CHECKSIG OP_ENDIF
                    if matches!(ops.get(idx + 2), Some(ScriptOp::Op(OP_IFDUP)))
                        && matches!(ops.get(idx + 3), Some(ScriptOp::Op(OP_NOTIF)))
                        && matches!(ops.get(idx + 5), Some(ScriptOp::Op(OP_CHECKSIG)))
                        && matches!(ops.get(idx + 6), Some(ScriptOp::Op(OP_ENDIF)))
                    {
                        if let Some(pk1) = push_as_xonly(ops.get(idx + 4)) {
                            if let Some(sig0) = leaf_sigs.get(&pk0) {
                                consumed.push(sig0.clone());
                            } else {
                                let sig1 = leaf_sigs.get(&pk1)?;
                                consumed.push(Vec::new());
                                consumed.push(sig1.clone());
                            }
                            idx += 7;
                            continue;
                        }
                    }

                    // Check for Miniscript `or_b` / `and_b`:
                    // <pk0> OP_CHECKSIG OP_SWAP <pk1> OP_CHECKSIG (OP_BOOLOR | OP_BOOLAND)
                    if matches!(ops.get(idx + 2), Some(ScriptOp::Op(OP_SWAP)))
                        && matches!(ops.get(idx + 4), Some(ScriptOp::Op(OP_CHECKSIG)))
                    {
                        if let (
                            Some(pk1),
                            Some(&ScriptOp::Op(bool_op @ (OP_BOOLOR | OP_BOOLAND))),
                        ) = (push_as_xonly(ops.get(idx + 3)), ops.get(idx + 5))
                        {
                            if bool_op == OP_BOOLOR {
                                if let Some(sig0) = leaf_sigs.get(&pk0) {
                                    consumed.push(sig0.clone());
                                    consumed.push(Vec::new());
                                } else {
                                    let sig1 = leaf_sigs.get(&pk1)?;
                                    consumed.push(Vec::new());
                                    consumed.push(sig1.clone());
                                }
                            } else {
                                let sig0 = leaf_sigs.get(&pk0)?;
                                let sig1 = leaf_sigs.get(&pk1)?;
                                consumed.push(sig0.clone());
                                consumed.push(sig1.clone());
                            }
                            idx += 6;
                            continue;
                        }
                    }

                    // Standalone <pk0> OP_CHECKSIG [OP_VERIFY]
                    let sig = leaf_sigs.get(&pk0)?;
                    consumed.push(sig.clone());
                    idx += 2;
                    if matches!(ops.get(idx), Some(ScriptOp::Op(OP_VERIFY))) {
                        idx += 1;
                    }
                    continue;
                }
                _ => return None,
            }
        }

        // Unrecognized opcode / script construct: refuse to guess an invalid witness
        return None;
    }

    consumed.reverse();
    Some(consumed)
}

fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 0x4c {
        script.push(len as u8);
    } else if len <= 0xff {
        script.push(0x4c);
        script.push(len as u8);
    } else if len <= 0xffff {
        script.push(0x4d);
        script.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        script.push(0x4e);
        script.extend_from_slice(&(len as u32).to_le_bytes());
    }
    script.extend_from_slice(data);
}

fn is_p2pkh_script(script: &[u8]) -> bool {
    script.len() == 25
        && script[0] == 0x76
        && script[1] == 0xa9
        && script[2] == 0x14
        && script[23] == 0x88
        && script[24] == 0xac
}

fn is_p2wpkh_script(script: &[u8]) -> bool {
    script.len() == 22 && script[0] == 0x00 && script[1] == 0x14
}

fn is_p2tr_script(script: &[u8]) -> bool {
    script.len() == 34 && script[0] == 0x51 && script[1] == 0x20
}

fn is_multisig_script(script: &[u8]) -> bool {
    script.len() >= 3 && script[script.len() - 1] == 0xae
}

fn get_multisig_threshold(script: &[u8]) -> Option<usize> {
    if script.is_empty() {
        return None;
    }
    let first = script[0];
    if (0x51..=0x60).contains(&first) {
        Some((first - 0x50) as usize)
    } else {
        None
    }
}

fn extract_multisig_pubkeys(script: &[u8]) -> Vec<Vec<u8>> {
    let mut pubkeys = Vec::new();
    if script.len() < 3 {
        return pubkeys;
    }
    let mut i = 1;
    while i < script.len() - 2 {
        let len = script[i] as usize;
        if len == 33 || len == 65 {
            if i + 1 + len <= script.len() {
                pubkeys.push(script[i + 1..i + 1 + len].to_vec());
                i += 1 + len;
            } else {
                break;
            }
        } else if (0x51..=0x60).contains(&script[i]) {
            break;
        } else {
            i += 1;
        }
    }
    pubkeys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::TxOut;
    use rustywallet_keys::prelude::PrivateKey;
    use rustywallet_taproot::{
        ControlBlock, TapLeaf, TapTreeBuilder, TaprootOutput, XOnlyPublicKey,
    };

    fn xonly_from_priv(key: &PrivateKey) -> [u8; 32] {
        let comp = key.public_key().to_compressed();
        let mut out = [0u8; 32];
        out.copy_from_slice(&comp[1..33]);
        out
    }

    fn build_checksigadd_script(csv_blocks: u32, keys: &[[u8; 32]], threshold: u8) -> Vec<u8> {
        let mut script = Vec::new();
        if csv_blocks > 0 {
            if csv_blocks <= 16 {
                script.push(0x50 + csv_blocks as u8);
            } else {
                // Minimal CScriptNum
                let mut n = csv_blocks as u64;
                let mut num_bytes = Vec::new();
                while n > 0 {
                    num_bytes.push((n & 0xff) as u8);
                    n >>= 8;
                }
                if num_bytes.last().is_some_and(|b| b & 0x80 != 0) {
                    num_bytes.push(0x00);
                }
                script.push(num_bytes.len() as u8);
                script.extend_from_slice(&num_bytes);
            }
            script.push(OP_CHECKSEQUENCEVERIFY);
            script.push(OP_DROP);
        }
        for (i, pk) in keys.iter().enumerate() {
            script.push(0x20);
            script.extend_from_slice(pk);
            script.push(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
        }
        assert!((1..=16).contains(&threshold));
        script.push(0x50 + threshold);
        script.push(OP_NUMEQUAL);
        script
    }

    fn build_single_p2tr_psbt(
        output_spk: Vec<u8>,
        leaves: &[(Vec<u8>, Vec<u8>)], // (control_block, script)
    ) -> Psbt {
        let mut psbt = Psbt::new_v2(1, 1);
        psbt.inputs[0].previous_txid = Some([0x11u8; 32]);
        psbt.inputs[0].output_index = Some(0);
        psbt.inputs[0].sequence = Some(144);
        psbt.inputs[0].witness_utxo = Some(TxOut::new(100_000, output_spk.clone()));
        for (cb, script) in leaves {
            let mut script_and_ver = script.clone();
            script_and_ver.push(0xc0);
            psbt.inputs[0]
                .tap_leaf_scripts
                .insert(cb.clone(), script_and_ver);
        }
        psbt.outputs[0].amount = Some(99_000);
        psbt.outputs[0].script = Some(output_spk);
        psbt
    }

    #[test]
    fn test_is_p2pkh_script() {
        let script = vec![
            0x76, 0xa9, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0xac,
        ];
        assert!(is_p2pkh_script(&script));
    }

    #[test]
    fn test_is_p2wpkh_script() {
        let script = vec![
            0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(is_p2wpkh_script(&script));
    }

    #[test]
    fn test_is_p2tr_script() {
        let script = vec![
            0x51, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(is_p2tr_script(&script));
    }

    #[test]
    fn test_get_multisig_threshold() {
        assert_eq!(get_multisig_threshold(&[0x52]), Some(2));
        assert_eq!(get_multisig_threshold(&[0x53]), Some(3));
    }

    #[test]
    fn test_p2tr_checksigadd_2_of_3_absent_signer_positions() {
        let owner = PrivateKey::from_bytes([0x01u8; 32]).unwrap();
        let g0 = PrivateKey::from_bytes([0x11u8; 32]).unwrap();
        let g1 = PrivateKey::from_bytes([0x22u8; 32]).unwrap();
        let g2 = PrivateKey::from_bytes([0x33u8; 32]).unwrap();

        let owner_x = XOnlyPublicKey::from_bytes(xonly_from_priv(&owner)).unwrap();
        let g0_x = xonly_from_priv(&g0);
        let g1_x = xonly_from_priv(&g1);
        let g2_x = xonly_from_priv(&g2);

        let script = build_checksigadd_script(144, &[g0_x, g1_x, g2_x], 2);
        let tree = TapTreeBuilder::new()
            .add_leaf(0, script.clone())
            .build()
            .unwrap();
        let output = TaprootOutput::with_script_tree(owner_x, &tree).unwrap();
        let cb =
            ControlBlock::for_leaf(&tree, &TapLeaf::new(script.clone()), owner_x, output.parity)
                .unwrap()
                .serialize();

        // Case A: g1 absent (g0 + g2 sign) -> witness = [sig2, [], sig0, script, cb]
        let mut psbt_a =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        assert_eq!(psbt_a.sign(&g0).unwrap(), 1);
        assert_eq!(psbt_a.sign(&g2).unwrap(), 1);
        psbt_a.finalize().unwrap();
        let w_a = psbt_a.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w_a.items.len(), 5);
        assert_eq!(w_a.items[0].len(), 64, "bottom item must be g2 sig");
        assert!(
            w_a.items[1].is_empty(),
            "middle item must be empty for absent g1"
        );
        assert_eq!(w_a.items[2].len(), 64, "top arg must be g0 sig");
        assert_eq!(w_a.items[3], script);
        assert_eq!(w_a.items[4], cb);

        // Case B: g0 absent (g1 + g2 sign) -> witness = [sig2, sig1, [], script, cb]
        let mut psbt_b =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        assert_eq!(psbt_b.sign(&g1).unwrap(), 1);
        assert_eq!(psbt_b.sign(&g2).unwrap(), 1);
        psbt_b.finalize().unwrap();
        let w_b = psbt_b.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w_b.items.len(), 5);
        assert_eq!(w_b.items[0].len(), 64, "bottom item must be g2 sig");
        assert_eq!(w_b.items[1].len(), 64, "middle item must be g1 sig");
        assert!(
            w_b.items[2].is_empty(),
            "top arg must be empty for absent g0"
        );

        // Case C: g2 absent (g0 + g1 sign) -> witness = [[], sig1, sig0, script, cb]
        let mut psbt_c =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        assert_eq!(psbt_c.sign(&g0).unwrap(), 1);
        assert_eq!(psbt_c.sign(&g1).unwrap(), 1);
        psbt_c.finalize().unwrap();
        let w_c = psbt_c.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w_c.items.len(), 5);
        assert!(
            w_c.items[0].is_empty(),
            "bottom item must be empty for absent g2"
        );
        assert_eq!(w_c.items[1].len(), 64, "middle item must be g1 sig");
        assert_eq!(w_c.items[2].len(), 64, "top arg must be g0 sig");

        // Case D: all 3 sign -> capped at threshold 2 so OP_NUMEQUAL succeeds!
        let mut psbt_d =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        psbt_d.sign(&g0).unwrap();
        psbt_d.sign(&g1).unwrap();
        psbt_d.sign(&g2).unwrap();
        psbt_d.finalize().unwrap();
        let w_d = psbt_d.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w_d.items.len(), 5);
        let non_empty_sigs = w_d.items[..3].iter().filter(|s| !s.is_empty()).count();
        assert_eq!(
            non_empty_sigs, 2,
            "must cap signatures at exact threshold 2"
        );

        // Case E: only 1 signer -> unsatisfiable, must return Err!
        let mut psbt_e = build_single_p2tr_psbt(output.script_pubkey(), &[(cb, script)]);
        psbt_e.sign(&g0).unwrap();
        assert!(psbt_e.finalize().is_err());
    }

    #[test]
    fn test_p2tr_checksigverify_chain_requires_all_signers() {
        let owner = PrivateKey::from_bytes([0x01u8; 32]).unwrap();
        let k1 = PrivateKey::from_bytes([0x12u8; 32]).unwrap();
        let k2 = PrivateKey::from_bytes([0x23u8; 32]).unwrap();

        let owner_x = XOnlyPublicKey::from_bytes(xonly_from_priv(&owner)).unwrap();
        let k1_x = xonly_from_priv(&k1);
        let k2_x = xonly_from_priv(&k2);

        // <k1> OP_CHECKSIGVERIFY <k2> OP_CHECKSIG
        let mut script = Vec::new();
        script.push(0x20);
        script.extend_from_slice(&k1_x);
        script.push(OP_CHECKSIGVERIFY);
        script.push(0x20);
        script.extend_from_slice(&k2_x);
        script.push(OP_CHECKSIG);

        let tree = TapTreeBuilder::new()
            .add_leaf(0, script.clone())
            .build()
            .unwrap();
        let output = TaprootOutput::with_script_tree(owner_x, &tree).unwrap();
        let cb =
            ControlBlock::for_leaf(&tree, &TapLeaf::new(script.clone()), owner_x, output.parity)
                .unwrap()
                .serialize();

        // Only 1 signer -> must fail (NOT silently emit incomplete witness!)
        let mut psbt =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        psbt.sign(&k1).unwrap();
        assert!(psbt.finalize().is_err());

        // Add 2nd signer -> succeeds with [sig2, sig1, script, cb]
        psbt.sign(&k2).unwrap();
        psbt.finalize().unwrap();
        let w = psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w.items.len(), 4);
        assert_eq!(w.items[0].len(), 64);
        assert_eq!(w.items[1].len(), 64);
        assert_eq!(w.items[2], script);
        assert_eq!(w.items[3], cb);
    }

    #[test]
    fn test_p2tr_picks_satisfiable_leaf_and_supports_sha256_hashlock() {
        let owner = PrivateKey::from_bytes([0x01u8; 32]).unwrap();
        let receiver = PrivateKey::from_bytes([0x41u8; 32]).unwrap();
        let sender = PrivateKey::from_bytes([0x42u8; 32]).unwrap();

        let owner_x = XOnlyPublicKey::from_bytes(xonly_from_priv(&owner)).unwrap();
        let recv_x = xonly_from_priv(&receiver);
        let send_x = xonly_from_priv(&sender);

        let preimage = b"top-secret-htlc-preimage-32bytes".to_vec();
        assert_eq!(preimage.len(), 32);
        let payment_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&preimage).into()
        };

        // Leaf 1 (HTLC claim): OP_SHA256 <payment_hash> OP_EQUALVERIFY <receiver> OP_CHECKSIG
        let mut claim_script = vec![OP_SHA256, 0x20];
        claim_script.extend_from_slice(&payment_hash);
        claim_script.push(OP_EQUALVERIFY);
        claim_script.push(0x20);
        claim_script.extend_from_slice(&recv_x);
        claim_script.push(OP_CHECKSIG);

        // Leaf 2 (timeout refund): <144> OP_CSV OP_DROP <sender> OP_CHECKSIG
        let mut refund_script = vec![0x02, 0x90, 0x00, OP_CHECKSEQUENCEVERIFY, OP_DROP, 0x20];
        refund_script.extend_from_slice(&send_x);
        refund_script.push(OP_CHECKSIG);

        let tree = TapTreeBuilder::new()
            .add_leaf(1, claim_script.clone())
            .add_leaf(1, refund_script.clone())
            .build()
            .unwrap();
        let output = TaprootOutput::with_script_tree(owner_x, &tree).unwrap();
        let cb_claim = ControlBlock::for_leaf(
            &tree,
            &TapLeaf::new(claim_script.clone()),
            owner_x,
            output.parity,
        )
        .unwrap()
        .serialize();
        let cb_refund = ControlBlock::for_leaf(
            &tree,
            &TapLeaf::new(refund_script.clone()),
            owner_x,
            output.parity,
        )
        .unwrap()
        .serialize();

        // 1. Receiver signed claim, NO preimage -> cannot satisfy claim, fails!
        let mut psbt = build_single_p2tr_psbt(
            output.script_pubkey(),
            &[
                (cb_claim.clone(), claim_script.clone()),
                (cb_refund.clone(), refund_script.clone()),
            ],
        );
        psbt.sign(&receiver).unwrap();
        assert!(psbt.finalize().is_err());

        // 2. Sender ALSO signs refund (while receiver's sig is still present without preimage)
        //    -> finalizer skips unsatisfiable claim leaf and picks refund leaf!
        let mut psbt_refund = psbt.clone();
        psbt_refund.sign(&sender).unwrap();
        psbt_refund.finalize().unwrap();
        let w_refund = psbt_refund.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w_refund.items.len(), 3);
        assert_eq!(w_refund.items[1], refund_script);
        assert_eq!(w_refund.items[2], cb_refund);

        // 3. Add PSBT_IN_SHA256 preimage to original PSBT (only receiver signed) -> claim leaf succeeds!
        //    Witness order: [sig_receiver, preimage, claim_script, cb_claim]
        let added_hash = psbt.inputs[0].add_sha256_preimage(preimage.clone());
        assert_eq!(added_hash, payment_hash);
        // Round-trip through PSBT serialization to verify PSBT_IN_SHA256 persistence
        let serialized = psbt.to_bytes();
        let mut psbt_rt = Psbt::from_bytes(&serialized).unwrap();
        psbt_rt.finalize().unwrap();
        let w_claim = psbt_rt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w_claim.items.len(), 4);
        assert_eq!(w_claim.items[0].len(), 64, "bottom item = receiver sig");
        assert_eq!(w_claim.items[1], preimage, "top arg = SHA256 preimage");
        assert_eq!(w_claim.items[2], claim_script);
        assert_eq!(w_claim.items[3], cb_claim);
        // Preimage cleared from non-final fields per BIP174
        assert!(psbt_rt.inputs[0].sha256_preimage(&payment_hash).is_none());
    }

    #[test]
    fn test_p2tr_hashlock_only_and_or_patterns() {
        let owner = PrivateKey::from_bytes([0x05u8; 32]).unwrap();
        let owner_x = XOnlyPublicKey::from_bytes(xonly_from_priv(&owner)).unwrap();

        let preimage = b"pure-hashlock-secret-32-bytes!!!".to_vec();
        let hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&preimage).into()
        };

        // OP_SIZE <32> OP_EQUALVERIFY OP_SHA256 <hash> OP_EQUAL
        let mut script = vec![OP_SIZE, 0x01, 32, OP_EQUALVERIFY, OP_SHA256, 0x20];
        script.extend_from_slice(&hash);
        script.push(OP_EQUAL);

        let tree = TapTreeBuilder::new()
            .add_leaf(0, script.clone())
            .build()
            .unwrap();
        let output = TaprootOutput::with_script_tree(owner_x, &tree).unwrap();
        let cb =
            ControlBlock::for_leaf(&tree, &TapLeaf::new(script.clone()), owner_x, output.parity)
                .unwrap()
                .serialize();

        let mut psbt =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        // Without preimage -> Err
        assert!(psbt.finalize().is_err());
        // With preimage (and NO tap_script_sigs!) -> Ok
        psbt.inputs[0].add_sha256_preimage(preimage.clone());
        psbt.finalize().unwrap();
        let w = psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w.items, vec![preimage, script, cb]);
    }

    #[test]
    fn test_p2tr_or_d_and_or_b_absent_signer() {
        let owner = PrivateKey::from_bytes([0x06u8; 32]).unwrap();
        let k1 = PrivateKey::from_bytes([0x16u8; 32]).unwrap();
        let k2 = PrivateKey::from_bytes([0x26u8; 32]).unwrap();
        let owner_x = XOnlyPublicKey::from_bytes(xonly_from_priv(&owner)).unwrap();
        let k1_x = xonly_from_priv(&k1);
        let k2_x = xonly_from_priv(&k2);

        // or_b: <k1> OP_CHECKSIG OP_SWAP <k2> OP_CHECKSIG OP_BOOLOR
        let mut script = vec![0x20];
        script.extend_from_slice(&k1_x);
        script.extend_from_slice(&[OP_CHECKSIG, OP_SWAP, 0x20]);
        script.extend_from_slice(&k2_x);
        script.extend_from_slice(&[OP_CHECKSIG, OP_BOOLOR]);

        let tree = TapTreeBuilder::new()
            .add_leaf(0, script.clone())
            .build()
            .unwrap();
        let output = TaprootOutput::with_script_tree(owner_x, &tree).unwrap();
        let cb =
            ControlBlock::for_leaf(&tree, &TapLeaf::new(script.clone()), owner_x, output.parity)
                .unwrap()
                .serialize();

        // Only k2 signs -> [sig2, [], script, cb]
        let mut psbt =
            build_single_p2tr_psbt(output.script_pubkey(), &[(cb.clone(), script.clone())]);
        psbt.sign(&k2).unwrap();
        psbt.finalize().unwrap();
        let w = psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w.items.len(), 4);
        assert_eq!(w.items[0].len(), 64);
        assert!(w.items[1].is_empty());

        // Only k1 signs -> [[], sig1, script, cb]
        let mut psbt2 = build_single_p2tr_psbt(output.script_pubkey(), &[(cb, script)]);
        psbt2.sign(&k1).unwrap();
        psbt2.finalize().unwrap();
        let w2 = psbt2.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(w2.items.len(), 4);
        assert!(w2.items[0].is_empty());
        assert_eq!(w2.items[1].len(), 64);
    }

    #[test]
    fn test_finalizer_no_panics_on_malformed_inputs() {
        let mut psbt = Psbt::new_v2(1, 1);
        psbt.inputs[0].previous_txid = Some([0x99u8; 32]);
        psbt.inputs[0].output_index = Some(0);
        // P2TR with empty script_and_ver must return Err, not panic
        let mut spk = vec![0x51, 0x20];
        spk.extend_from_slice(&[0x01u8; 32]);
        psbt.inputs[0].witness_utxo = Some(TxOut::new(10_000, spk.clone()));
        psbt.inputs[0]
            .tap_leaf_scripts
            .insert(vec![0xc0; 33], vec![]);
        psbt.outputs[0].amount = Some(9_000);
        psbt.outputs[0].script = Some(spk);
        assert!(psbt.finalize().is_err());

        // Calling internal helpers on missing fields returns Err, never panics
        let empty_psbt = Psbt::new_v2(1, 0);
        assert!(empty_psbt.finalize_p2pkh(0).is_err());
        assert!(empty_psbt.finalize_p2wpkh(0).is_err());
        assert!(empty_psbt.finalize_p2sh_p2wpkh(0).is_err());
        assert!(empty_psbt.finalize_p2sh(0).is_err());
        assert!(empty_psbt.finalize_p2sh_multisig(0).is_err());
        assert!(empty_psbt.finalize_p2wsh(0).is_err());
        assert!(empty_psbt.finalize_p2wsh_multisig(0).is_err());
        assert!(empty_psbt.finalize_p2tr(0).is_err());
    }
}
