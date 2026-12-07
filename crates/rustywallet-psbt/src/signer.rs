//! PSBT signing functionality (BIP174, BIP370 PSBT v2, and BIP371 Taproot).

use crate::error::PsbtError;
use crate::input::{write_compact_size, TxOut};
use crate::psbt::Psbt;
use crate::serialize::parse_raw_tx;
use crate::types::PsbtSighashType;
use rustywallet_keys::private_key::PrivateKey;
use rustywallet_taproot::{
    compute_taproot_key_path_sighash, compute_taproot_script_path_sighash,
    sighash::{OutPoint as TaprootOutPoint, TxOut as TaprootTxOut},
    tweak_private_key, tweak_public_key, LeafVersion, SchnorrSignature, TapLeafHash, TapNodeHash,
    TaprootSighashType, XOnlyPublicKey,
};
use secp256k1::{Message, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};

impl Psbt {
    /// Sign all inputs that can be signed with the given private key
    ///
    /// Returns the number of inputs signed.
    pub fn sign(&mut self, private_key: &PrivateKey) -> Result<usize, PsbtError> {
        self.sign_with_sighash(private_key, PsbtSighashType::All)
    }

    /// Sign all inputs with a specific sighash type.
    pub fn sign_with_sighash(
        &mut self,
        private_key: &PrivateKey,
        sighash: PsbtSighashType,
    ) -> Result<usize, PsbtError> {
        let mut signed_count = 0;

        for i in 0..self.inputs.len() {
            if self.sign_input(i, private_key, sighash)? {
                signed_count += 1;
            }
        }

        Ok(signed_count)
    }

    /// Sign a specific input (P2PKH, P2SH, P2SH-P2WPKH, P2WPKH, P2WSH, P2TR key-path, P2TR script-path)
    /// for both PSBT v0 (BIP174) and PSBT v2 (BIP370).
    ///
    /// Returns `true` if the input was signed, `false` if the key is not relevant to this input.
    pub fn sign_input(
        &mut self,
        index: usize,
        private_key: &PrivateKey,
        sighash: PsbtSighashType,
    ) -> Result<bool, PsbtError> {
        if index >= self.inputs.len() {
            return Err(PsbtError::InputIndexOutOfBounds(index));
        }

        if self.inputs[index].is_finalized() {
            return Err(PsbtError::AlreadyFinalized);
        }

        // Handle Taproot (P2TR) inputs first
        if self.is_taproot_input(index) {
            return self.sign_taproot_input(index, private_key, sighash);
        }

        let public_key = private_key.public_key();
        let pubkey_bytes = public_key.to_compressed();

        if !self.is_key_relevant(index, &pubkey_bytes) {
            return Ok(false);
        }

        let script = self.get_signing_script(index)?;
        let effective_sighash = self.inputs[index].sighash_type.unwrap_or(sighash);
        let sighash_bytes = self.compute_sighash(index, &script, effective_sighash)?;

        let mut secret_key = SecretKey::from_slice(&private_key.to_bytes())
            .map_err(|e| PsbtError::CannotSign(e.to_string()))?;
        let message = Message::from_digest(sighash_bytes);
        let signature = SECP256K1.sign_ecdsa(&message, &secret_key);
        secret_key.non_secure_erase();

        let mut sig_bytes = signature.serialize_der().to_vec();
        sig_bytes.push(effective_sighash.to_u32() as u8);

        self.inputs[index]
            .partial_sigs
            .insert(pubkey_bytes.to_vec(), sig_bytes);

        if self.inputs[index].sighash_type.is_none() {
            self.inputs[index].sighash_type = Some(effective_sighash);
        }

        Ok(true)
    }

    /// Check whether input `index` spends a P2TR output.
    fn is_taproot_input(&self, index: usize) -> bool {
        self.inputs[index]
            .witness_utxo
            .as_ref()
            .is_some_and(|u| is_p2tr_script(&u.script_pubkey))
    }

    /// Sign a P2TR input (key-path and/or matching Tapscript leaves) per BIP341/BIP342/BIP371.
    fn sign_taproot_input(
        &mut self,
        index: usize,
        private_key: &PrivateKey,
        sighash: PsbtSighashType,
    ) -> Result<bool, PsbtError> {
        let priv_bytes = private_key.to_bytes();
        let pubkey_comp = private_key.public_key().to_compressed();
        let mut xonly_bytes = [0u8; 32];
        xonly_bytes.copy_from_slice(&pubkey_comp[1..33]);
        let internal_xonly = XOnlyPublicKey::from_bytes(xonly_bytes)
            .map_err(|e| PsbtError::CannotSign(e.to_string()))?;

        let tap_sighash = psbt_to_taproot_sighash(self.inputs[index].sighash_type, sighash);
        let input = &self.inputs[index];
        let utxo_spk = &input
            .witness_utxo
            .as_ref()
            .ok_or(PsbtError::MissingUtxo(index))?
            .script_pubkey;
        let output_key_bytes = &utxo_spk[2..34];

        let merkle_root = match input.tap_merkle_root.as_deref() {
            Some(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(bytes);
                Some(TapNodeHash::from_bytes(arr))
            }
            Some(_) => {
                return Err(PsbtError::InvalidFormat(
                    "Invalid tap_merkle_root length (expected 32)".into(),
                ))
            }
            None => None,
        };

        let mut signed_any = false;

        // 1. Key-path signing: check if internal_key matches tap_internal_key or tweaks to output_key
        let (tweaked_pk, _) = tweak_public_key(&internal_xonly, merkle_root.as_ref())
            .map_err(|e| PsbtError::CannotSign(e.to_string()))?;
        let matches_internal = input
            .tap_internal_key
            .as_deref()
            .is_some_and(|k| k == xonly_bytes);
        let matches_output = tweaked_pk.serialize().as_slice() == output_key_bytes;

        if matches_internal || matches_output {
            let (version, locktime, outpoints, prevouts, sequences, outputs) =
                self.collect_taproot_sighash_inputs()?;

            let sighash_digest = compute_taproot_key_path_sighash(
                version,
                locktime,
                &outpoints,
                &prevouts,
                index,
                &sequences,
                &outputs,
                tap_sighash,
                None,
            )
            .map_err(|e| PsbtError::CannotSign(e.to_string()))?;

            let mut tweaked_sk =
                tweak_private_key(&priv_bytes, &internal_xonly, merkle_root.as_ref())
                    .map_err(|e| PsbtError::CannotSign(e.to_string()))?;
            let sig = SchnorrSignature::sign(&sighash_digest, &tweaked_sk)
                .map_err(|e| PsbtError::CannotSign(e.to_string()))?;
            tweaked_sk.fill(0);

            let mut sig_bytes = sig.serialize().to_vec();
            if tap_sighash != TaprootSighashType::Default {
                sig_bytes.push(tap_sighash.to_u8());
            }
            self.inputs[index].tap_key_sig = Some(sig_bytes);
            signed_any = true;
        }

        // 2. Script-path signing: check each tap_leaf_script for our x-only public key
        let leaf_entries: Vec<(Vec<u8>, Vec<u8>)> = self.inputs[index]
            .tap_leaf_scripts
            .iter()
            .map(|(cb, script_ver)| (cb.clone(), script_ver.clone()))
            .collect();

        if !leaf_entries.is_empty() {
            let (version, locktime, outpoints, prevouts, sequences, outputs) =
                self.collect_taproot_sighash_inputs()?;

            for (_control_block, script_and_ver) in leaf_entries {
                if script_and_ver.is_empty() {
                    continue;
                }
                let leaf_version_byte = *script_and_ver.last().unwrap();
                let script = &script_and_ver[..script_and_ver.len() - 1];

                // Check if this script references our x-only pubkey
                if !script.windows(32).any(|w| w == xonly_bytes) {
                    continue;
                }

                let leaf_ver = LeafVersion::new(leaf_version_byte)
                    .map_err(|e| PsbtError::CannotSign(e.to_string()))?;
                let leaf_hash = TapLeafHash::from_script(leaf_ver.to_u8(), script);

                let sighash_digest = compute_taproot_script_path_sighash(
                    version,
                    locktime,
                    &outpoints,
                    &prevouts,
                    index,
                    &sequences,
                    &outputs,
                    tap_sighash,
                    None,
                    &leaf_hash,
                    0,
                    0xffff_ffff,
                )
                .map_err(|e| PsbtError::CannotSign(e.to_string()))?;

                // Script-path leaf keys are untweaked
                let sig = SchnorrSignature::sign(&sighash_digest, &priv_bytes)
                    .map_err(|e| PsbtError::CannotSign(e.to_string()))?;

                let mut sig_bytes = sig.serialize().to_vec();
                if tap_sighash != TaprootSighashType::Default {
                    sig_bytes.push(tap_sighash.to_u8());
                }

                // BIP371 PSBT_IN_TAP_SCRIPT_SIG key: <xonly_pubkey (32)> || <leaf_hash (32)>
                let mut map_key = Vec::with_capacity(64);
                map_key.extend_from_slice(&xonly_bytes);
                map_key.extend_from_slice(leaf_hash.as_bytes());

                self.inputs[index]
                    .tap_script_sigs
                    .insert(map_key, sig_bytes);
                signed_any = true;
            }
        }

        Ok(signed_any)
    }

    #[allow(clippy::type_complexity)]
    fn collect_taproot_sighash_inputs(
        &self,
    ) -> Result<
        (
            i32,
            u32,
            Vec<TaprootOutPoint>,
            Vec<TaprootTxOut>,
            Vec<u32>,
            Vec<TaprootTxOut>,
        ),
        PsbtError,
    > {
        let version = self.get_tx_version()?;
        let locktime = self.get_locktime()?;

        let mut outpoints = Vec::with_capacity(self.inputs.len());
        let mut prevouts = Vec::with_capacity(self.inputs.len());
        let mut sequences = Vec::with_capacity(self.inputs.len());

        for i in 0..self.inputs.len() {
            let op = self.get_outpoint(i)?;
            let mut txid = [0u8; 32];
            txid.copy_from_slice(&op[0..32]);
            let vout = u32::from_le_bytes([op[32], op[33], op[34], op[35]]);
            outpoints.push(TaprootOutPoint { txid, vout });

            let utxo = self.get_prevout(i)?;
            prevouts.push(TaprootTxOut {
                value: utxo.value,
                script_pubkey: utxo.script_pubkey,
            });

            sequences.push(self.get_sequence(i)?);
        }

        let tx_outputs = self.get_tx_outputs()?;
        let outputs: Vec<TaprootTxOut> = tx_outputs
            .into_iter()
            .map(|o| TaprootTxOut {
                value: o.value,
                script_pubkey: o.script_pubkey,
            })
            .collect();

        Ok((version, locktime, outpoints, prevouts, sequences, outputs))
    }

    /// Resolve the previous `TxOut` for input `index` from `witness_utxo` or `non_witness_utxo`.
    pub(crate) fn get_prevout(&self, index: usize) -> Result<TxOut, PsbtError> {
        let input = &self.inputs[index];
        if let Some(ref utxo) = input.witness_utxo {
            return Ok(utxo.clone());
        }
        if let Some(ref prev_tx_bytes) = input.non_witness_utxo {
            let op = self.get_outpoint(index)?;
            let vout = u32::from_le_bytes([op[32], op[33], op[34], op[35]]) as usize;
            let prev_tx = parse_raw_tx(prev_tx_bytes, false)?;
            return prev_tx
                .outputs
                .get(vout)
                .cloned()
                .ok_or(PsbtError::OutputIndexOutOfBounds(vout));
        }
        Err(PsbtError::MissingUtxo(index))
    }

    /// Check if a public key is relevant to an input.
    fn is_key_relevant(&self, index: usize, pubkey: &[u8]) -> bool {
        let input = &self.inputs[index];

        if input.bip32_derivation.contains_key(pubkey) {
            return true;
        }

        if let Ok(prevout) = self.get_prevout(index) {
            if is_p2pkh(&prevout.script_pubkey, pubkey) || is_p2wpkh(&prevout.script_pubkey, pubkey)
            {
                return true;
            }
        }

        if let Some(ref redeem) = input.redeem_script {
            if script_contains_pubkey(redeem, pubkey) {
                return true;
            }
        }

        if let Some(ref witness) = input.witness_script {
            if script_contains_pubkey(witness, pubkey) {
                return true;
            }
        }

        false
    }

    /// Get the scriptCode / scriptPubKey to sign for an input.
    fn get_signing_script(&self, index: usize) -> Result<Vec<u8>, PsbtError> {
        let input = &self.inputs[index];

        if let Some(ref witness_script) = input.witness_script {
            return Ok(witness_script.clone());
        }

        if let Some(ref redeem_script) = input.redeem_script {
            if is_p2wpkh_script(redeem_script) {
                let pubkey_hash = &redeem_script[2..22];
                return Ok(create_p2pkh_script(pubkey_hash));
            }
            return Ok(redeem_script.clone());
        }

        let prevout = self.get_prevout(index)?;
        if is_p2wpkh_script(&prevout.script_pubkey) {
            let pubkey_hash = &prevout.script_pubkey[2..22];
            return Ok(create_p2pkh_script(pubkey_hash));
        }
        Ok(prevout.script_pubkey)
    }

    /// Compute sighash for a non-Taproot input.
    fn compute_sighash(
        &self,
        index: usize,
        script: &[u8],
        sighash: PsbtSighashType,
    ) -> Result<[u8; 32], PsbtError> {
        let input = &self.inputs[index];

        let is_segwit = input.witness_script.is_some()
            || input.redeem_script.as_deref().is_some_and(is_p2wpkh_script)
            || input.witness_utxo.as_ref().is_some_and(|u| {
                is_p2wpkh_script(&u.script_pubkey) || is_p2wsh_script(&u.script_pubkey)
            });

        if is_segwit {
            self.compute_segwit_sighash(index, script, sighash)
        } else {
            self.compute_legacy_sighash(index, script, sighash)
        }
    }

    /// Compute BIP143 SegWit v0 sighash (supports both PSBT v0 and PSBT v2).
    fn compute_segwit_sighash(
        &self,
        index: usize,
        script: &[u8],
        sighash: PsbtSighashType,
    ) -> Result<[u8; 32], PsbtError> {
        let version = self.get_tx_version()?;
        let value = self.get_prevout(index)?.value;

        let mut preimage = Vec::new();

        // 1. nVersion
        preimage.extend_from_slice(&version.to_le_bytes());

        // 2. hashPrevouts
        let hash_prevouts = if sighash.to_u32() & 0x80 == 0 {
            self.hash_prevouts()?
        } else {
            [0u8; 32]
        };
        preimage.extend_from_slice(&hash_prevouts);

        // 3. hashSequence
        let base_type = sighash.to_u32() & 0x1f;
        let hash_sequence =
            if sighash.to_u32() & 0x80 == 0 && base_type != 0x02 && base_type != 0x03 {
                self.hash_sequence()?
            } else {
                [0u8; 32]
            };
        preimage.extend_from_slice(&hash_sequence);

        // 4. outpoint (txid + vout)
        let outpoint = self.get_outpoint(index)?;
        preimage.extend_from_slice(&outpoint);

        // 5. scriptCode
        let script_code = create_script_code(script);
        preimage.extend_from_slice(&script_code);

        // 6. value
        preimage.extend_from_slice(&value.to_le_bytes());

        // 7. nSequence
        let sequence = self.get_sequence(index)?;
        preimage.extend_from_slice(&sequence.to_le_bytes());

        // 8. hashOutputs (WITHOUT output_count varint prefix per BIP143!)
        let hash_outputs = match sighash {
            PsbtSighashType::Single | PsbtSighashType::SingleAnyoneCanPay => {
                if index < self.outputs.len() {
                    self.hash_single_output(index)?
                } else {
                    [0u8; 32]
                }
            }
            PsbtSighashType::None | PsbtSighashType::NoneAnyoneCanPay => [0u8; 32],
            _ => self.hash_outputs()?,
        };
        preimage.extend_from_slice(&hash_outputs);

        // 9. nLockTime
        let locktime = self.get_locktime()?;
        preimage.extend_from_slice(&locktime.to_le_bytes());

        // 10. sighash type
        preimage.extend_from_slice(&sighash.to_u32().to_le_bytes());

        Ok(double_sha256(&preimage))
    }

    /// Compute full Bitcoin legacy sighash (supports ALL/NONE/SINGLE/ANYONECANPAY and PSBT v0/v2).
    fn compute_legacy_sighash(
        &self,
        index: usize,
        script: &[u8],
        sighash: PsbtSighashType,
    ) -> Result<[u8; 32], PsbtError> {
        let sighash_u32 = sighash.to_u32();
        let base_type = sighash_u32 & 0x1f;
        let anyone_can_pay = (sighash_u32 & 0x80) != 0;

        let outputs = self.get_tx_outputs()?;

        // Bitcoin legacy SIGHASH_SINGLE consensus bug
        if base_type == 0x03 && index >= outputs.len() {
            let mut one = [0u8; 32];
            one[0] = 0x01;
            return Ok(one);
        }

        let version = self.get_tx_version()?;
        let locktime = self.get_locktime()?;

        let mut buf = Vec::new();
        buf.extend_from_slice(&version.to_le_bytes());

        // Inputs
        if anyone_can_pay {
            write_compact_size(&mut buf, 1);
            buf.extend_from_slice(&self.get_outpoint(index)?);
            write_compact_size(&mut buf, script.len());
            buf.extend_from_slice(script);
            buf.extend_from_slice(&self.get_sequence(index)?.to_le_bytes());
        } else {
            write_compact_size(&mut buf, self.inputs.len());
            for i in 0..self.inputs.len() {
                buf.extend_from_slice(&self.get_outpoint(i)?);
                let seq = self.get_sequence(i)?;
                if i == index {
                    write_compact_size(&mut buf, script.len());
                    buf.extend_from_slice(script);
                    buf.extend_from_slice(&seq.to_le_bytes());
                } else {
                    buf.push(0x00);
                    let eff_seq = if base_type == 0x02 || base_type == 0x03 {
                        0u32
                    } else {
                        seq
                    };
                    buf.extend_from_slice(&eff_seq.to_le_bytes());
                }
            }
        }

        // Outputs
        match base_type {
            0x02 => {
                // SIGHASH_NONE
                write_compact_size(&mut buf, 0);
            }
            0x03 => {
                // SIGHASH_SINGLE
                write_compact_size(&mut buf, index + 1);
                for _ in 0..index {
                    buf.extend_from_slice(&u64::MAX.to_le_bytes());
                    buf.push(0x00);
                }
                buf.extend_from_slice(&outputs[index].to_bytes());
            }
            _ => {
                // SIGHASH_ALL
                write_compact_size(&mut buf, outputs.len());
                for out in &outputs {
                    buf.extend_from_slice(&out.to_bytes());
                }
            }
        }

        buf.extend_from_slice(&locktime.to_le_bytes());
        buf.extend_from_slice(&sighash_u32.to_le_bytes());

        Ok(double_sha256(&buf))
    }

    /// Hash all prevouts (works for both PSBT v0 and PSBT v2).
    fn hash_prevouts(&self) -> Result<[u8; 32], PsbtError> {
        let mut data = Vec::with_capacity(self.inputs.len() * 36);
        for i in 0..self.inputs.len() {
            let outpoint = self.get_outpoint(i)?;
            data.extend_from_slice(&outpoint);
        }
        Ok(double_sha256(&data))
    }

    /// Hash all sequences (works for both PSBT v0 and PSBT v2).
    fn hash_sequence(&self) -> Result<[u8; 32], PsbtError> {
        let mut data = Vec::with_capacity(self.inputs.len() * 4);
        for i in 0..self.inputs.len() {
            let sequence = self.get_sequence(i)?;
            data.extend_from_slice(&sequence.to_le_bytes());
        }
        Ok(double_sha256(&data))
    }

    /// Hash all outputs WITHOUT output_count varint prefix per BIP143 (works for v0 and v2).
    fn hash_outputs(&self) -> Result<[u8; 32], PsbtError> {
        let outputs = self.get_tx_outputs()?;
        let mut data = Vec::new();
        for out in &outputs {
            data.extend_from_slice(&out.to_bytes());
        }
        Ok(double_sha256(&data))
    }

    /// Hash a single serialized output per BIP143 (works for v0 and v2).
    fn hash_single_output(&self, index: usize) -> Result<[u8; 32], PsbtError> {
        let outputs = self.get_tx_outputs()?;
        let out = outputs
            .get(index)
            .ok_or(PsbtError::OutputIndexOutOfBounds(index))?;
        Ok(double_sha256(&out.to_bytes()))
    }

    /// Get transaction version (PSBT v0 or v2).
    pub(crate) fn get_tx_version(&self) -> Result<i32, PsbtError> {
        if self.is_v2() {
            return Ok(self.global.tx_version.unwrap_or(2));
        }
        let tx = self
            .global
            .unsigned_tx
            .as_ref()
            .ok_or(PsbtError::NoUnsignedTx)?;
        if tx.len() < 4 {
            return Err(PsbtError::InvalidFormat("Transaction too short".into()));
        }
        Ok(i32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]))
    }

    /// Get all transaction outputs (PSBT v0 or v2).
    pub(crate) fn get_tx_outputs(&self) -> Result<Vec<TxOut>, PsbtError> {
        if self.is_v2() {
            let mut outputs = Vec::with_capacity(self.outputs.len());
            for (i, out) in self.outputs.iter().enumerate() {
                let amount = out.amount.ok_or_else(|| {
                    PsbtError::MissingField(format!("PSBT v2 output {i} missing amount"))
                })?;
                let script = out.script.clone().ok_or_else(|| {
                    PsbtError::MissingField(format!("PSBT v2 output {i} missing script"))
                })?;
                outputs.push(TxOut::new(amount, script));
            }
            return Ok(outputs);
        }

        let tx = self
            .global
            .unsigned_tx
            .as_ref()
            .ok_or(PsbtError::NoUnsignedTx)?;
        let parsed = parse_raw_tx(tx, false)?;
        Ok(parsed.outputs)
    }

    /// Get outpoint for input (PSBT v0 or v2).
    pub(crate) fn get_outpoint(&self, index: usize) -> Result<[u8; 36], PsbtError> {
        let input = self
            .inputs
            .get(index)
            .ok_or(PsbtError::InputIndexOutOfBounds(index))?;

        if let (Some(txid), Some(vout)) = (input.previous_txid, input.output_index) {
            let mut outpoint = [0u8; 36];
            outpoint[0..32].copy_from_slice(&txid);
            outpoint[32..36].copy_from_slice(&vout.to_le_bytes());
            return Ok(outpoint);
        }

        if self.is_v2() {
            return Err(PsbtError::MissingField(format!(
                "PSBT v2 input {index} missing previous_txid or output_index"
            )));
        }

        let tx = self
            .global
            .unsigned_tx
            .as_ref()
            .ok_or(PsbtError::NoUnsignedTx)?;
        extract_outpoint(tx, index)
    }

    /// Get sequence for input (PSBT v0 or v2).
    pub(crate) fn get_sequence(&self, index: usize) -> Result<u32, PsbtError> {
        let input = self
            .inputs
            .get(index)
            .ok_or(PsbtError::InputIndexOutOfBounds(index))?;

        if let Some(seq) = input.sequence {
            return Ok(seq);
        }

        if self.is_v2() {
            return Ok(0xffff_ffff);
        }

        let tx = self
            .global
            .unsigned_tx
            .as_ref()
            .ok_or(PsbtError::NoUnsignedTx)?;
        extract_sequence(tx, index)
    }

    /// Get locktime (PSBT v0 or BIP370 v2).
    pub(crate) fn get_locktime(&self) -> Result<u32, PsbtError> {
        if self.is_v2() {
            // BIP370: if any input specifies required height/time locktime, take max matching type
            let mut max_height: Option<u32> = None;
            let mut max_time: Option<u32> = None;
            for input in &self.inputs {
                if let Some(h) = input.required_height_locktime {
                    max_height = Some(max_height.map_or(h, |cur| cur.max(h)));
                }
                if let Some(t) = input.required_time_locktime {
                    max_time = Some(max_time.map_or(t, |cur| cur.max(t)));
                }
            }
            if let Some(h) = max_height {
                return Ok(h);
            }
            if let Some(t) = max_time {
                return Ok(t);
            }
            return Ok(self.global.fallback_locktime.unwrap_or(0));
        }

        if let Some(locktime) = self.global.fallback_locktime {
            return Ok(locktime);
        }

        let tx = self
            .global
            .unsigned_tx
            .as_ref()
            .ok_or(PsbtError::NoUnsignedTx)?;
        let parsed = parse_raw_tx(tx, false)?;
        Ok(parsed.locktime)
    }
}

fn psbt_to_taproot_sighash(
    input_sighash: Option<PsbtSighashType>,
    fallback: PsbtSighashType,
) -> TaprootSighashType {
    match input_sighash {
        None => {
            // BIP371: default for Taproot when PSBT_IN_SIGHASH_TYPE is absent and caller passed All/Default is Default (0x00)
            match fallback {
                PsbtSighashType::Default | PsbtSighashType::All => TaprootSighashType::Default,
                PsbtSighashType::None => TaprootSighashType::None,
                PsbtSighashType::Single => TaprootSighashType::Single,
                PsbtSighashType::AllAnyoneCanPay => TaprootSighashType::AllAnyoneCanPay,
                PsbtSighashType::NoneAnyoneCanPay => TaprootSighashType::NoneAnyoneCanPay,
                PsbtSighashType::SingleAnyoneCanPay => TaprootSighashType::SingleAnyoneCanPay,
            }
        }
        Some(PsbtSighashType::Default) => TaprootSighashType::Default,
        Some(PsbtSighashType::All) => TaprootSighashType::All,
        Some(PsbtSighashType::None) => TaprootSighashType::None,
        Some(PsbtSighashType::Single) => TaprootSighashType::Single,
        Some(PsbtSighashType::AllAnyoneCanPay) => TaprootSighashType::AllAnyoneCanPay,
        Some(PsbtSighashType::NoneAnyoneCanPay) => TaprootSighashType::NoneAnyoneCanPay,
        Some(PsbtSighashType::SingleAnyoneCanPay) => TaprootSighashType::SingleAnyoneCanPay,
    }
}

fn is_p2pkh(script: &[u8], pubkey: &[u8]) -> bool {
    if script.len() != 25 {
        return false;
    }
    if script[0] != 0x76 || script[1] != 0xa9 || script[2] != 0x14 {
        return false;
    }
    if script[23] != 0x88 || script[24] != 0xac {
        return false;
    }
    let pubkey_hash = hash160(pubkey);
    script[3..23] == pubkey_hash
}

fn is_p2wpkh(script: &[u8], pubkey: &[u8]) -> bool {
    if script.len() != 22 {
        return false;
    }
    if script[0] != 0x00 || script[1] != 0x14 {
        return false;
    }
    let pubkey_hash = hash160(pubkey);
    script[2..22] == pubkey_hash
}

fn is_p2wpkh_script(script: &[u8]) -> bool {
    script.len() == 22 && script[0] == 0x00 && script[1] == 0x14
}

fn is_p2wsh_script(script: &[u8]) -> bool {
    script.len() == 34 && script[0] == 0x00 && script[1] == 0x20
}

fn is_p2tr_script(script: &[u8]) -> bool {
    script.len() == 34 && script[0] == 0x51 && script[1] == 0x20
}

fn script_contains_pubkey(script: &[u8], pubkey: &[u8]) -> bool {
    if script.windows(pubkey.len()).any(|w| w == pubkey) {
        return true;
    }
    let pubkey_hash = hash160(pubkey);
    script.windows(20).any(|w| w == pubkey_hash)
}

fn create_p2pkh_script(pubkey_hash: &[u8]) -> Vec<u8> {
    let mut script = Vec::with_capacity(25);
    script.push(0x76);
    script.push(0xa9);
    script.push(0x14);
    script.extend_from_slice(pubkey_hash);
    script.push(0x88);
    script.push(0xac);
    script
}

fn create_script_code(script: &[u8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(script.len() + 5);
    write_compact_size(&mut code, script.len());
    code.extend_from_slice(script);
    code
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    second.into()
}

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    let sha = Sha256::digest(data);
    let ripemd = Ripemd160::digest(sha);
    ripemd.into()
}

/// Extract outpoint from raw transaction bytes (bounds-checked).
pub fn extract_outpoint(tx: &[u8], index: usize) -> Result<[u8; 36], PsbtError> {
    let parsed = parse_raw_tx(tx, false)?;
    let input = parsed
        .inputs
        .get(index)
        .ok_or(PsbtError::InputIndexOutOfBounds(index))?;
    let mut outpoint = [0u8; 36];
    outpoint[0..32].copy_from_slice(&input.txid);
    outpoint[32..36].copy_from_slice(&input.vout.to_le_bytes());
    Ok(outpoint)
}

/// Extract sequence from raw transaction bytes (bounds-checked).
pub fn extract_sequence(tx: &[u8], index: usize) -> Result<u32, PsbtError> {
    let parsed = parse_raw_tx(tx, false)?;
    let input = parsed
        .inputs
        .get(index)
        .ok_or(PsbtError::InputIndexOutOfBounds(index))?;
    Ok(input.sequence)
}
