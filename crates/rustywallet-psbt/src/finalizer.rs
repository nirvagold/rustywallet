//! PSBT finalization and transaction extraction (BIP174, BIP370 PSBT v2, BIP371 Taproot).

use crate::error::PsbtError;
use crate::input::{write_compact_size, Witness};
use crate::psbt::Psbt;
use rustywallet_taproot::{LeafVersion, TapLeafHash};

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

        let (pubkey, sig) = input.partial_sigs.iter().next().unwrap();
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

        let (pubkey, sig) = input.partial_sigs.iter().next().unwrap();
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

        let (pubkey, sig) = input.partial_sigs.iter().next().unwrap();
        let redeem_script = input.redeem_script.as_ref().unwrap();

        let mut script_sig = Vec::new();
        push_data(&mut script_sig, redeem_script);

        let witness = Witness::from_items(vec![sig.clone(), pubkey.clone()]);

        Ok((Some(script_sig), Some(witness)))
    }

    fn finalize_p2sh(&self, index: usize) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];
        let redeem_script = input.redeem_script.as_ref().unwrap();

        if is_multisig_script(redeem_script) {
            return self.finalize_p2sh_multisig(index);
        }

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2SH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let (_, sig) = input.partial_sigs.iter().next().unwrap();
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
        let redeem_script = input.redeem_script.as_ref().unwrap();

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
        let witness_script = input.witness_script.as_ref().unwrap();

        if is_multisig_script(witness_script) {
            return self.finalize_p2wsh_multisig(index);
        }

        if input.partial_sigs.len() != 1 {
            return Err(PsbtError::CannotSign(format!(
                "P2WSH requires 1 signature, got {}",
                input.partial_sigs.len()
            )));
        }

        let (_, sig) = input.partial_sigs.iter().next().unwrap();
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
        let witness_script = input.witness_script.as_ref().unwrap();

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
    fn finalize_p2tr(&self, index: usize) -> Result<(Option<Vec<u8>>, Option<Witness>), PsbtError> {
        let input = &self.inputs[index];

        // Key-path spend takes priority when present
        if let Some(ref sig) = input.tap_key_sig {
            let witness = Witness::from_items(vec![sig.clone()]);
            return Ok((None, Some(witness)));
        }

        // Script-path spend (BIP371): match tap_script_sigs against tap_leaf_scripts
        if !input.tap_script_sigs.is_empty() {
            for (control_block, script_and_ver) in &input.tap_leaf_scripts {
                if script_and_ver.is_empty() {
                    continue;
                }
                let leaf_version_byte = *script_and_ver.last().unwrap();
                let script = &script_and_ver[..script_and_ver.len() - 1];
                let Ok(leaf_ver) = LeafVersion::new(leaf_version_byte) else {
                    continue;
                };
                let leaf_hash = TapLeafHash::from_script(leaf_ver.to_u8(), script);

                // Collect signatures matching this leaf hash
                let mut leaf_sigs: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                for (key, sig) in &input.tap_script_sigs {
                    if key.len() == 64 && &key[32..64] == leaf_hash.as_bytes() {
                        let mut xonly = [0u8; 32];
                        xonly.copy_from_slice(&key[0..32]);
                        leaf_sigs.push((xonly, sig.clone()));
                    }
                }

                if leaf_sigs.is_empty() {
                    continue;
                }

                // Order signatures in reverse order of pubkey appearance in script (Bitcoin stack LIFO)
                let mut ordered_sigs: Vec<(usize, Vec<u8>)> = Vec::new();
                for (xonly, sig) in leaf_sigs {
                    if let Some(pos) = script.windows(32).position(|w| w == xonly) {
                        ordered_sigs.push((pos, sig));
                    }
                }
                ordered_sigs.sort_by_key(|a| std::cmp::Reverse(a.0));

                if ordered_sigs.is_empty() {
                    continue;
                }

                let mut items: Vec<Vec<u8>> = ordered_sigs.into_iter().map(|(_, s)| s).collect();
                items.push(script.to_vec());
                items.push(control_block.clone());
                return Ok((None, Some(Witness::from_items(items))));
            }

            return Err(PsbtError::CannotSign(
                "Taproot script signatures do not match any tap_leaf_scripts entry".into(),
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
}
