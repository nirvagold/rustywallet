//! BIP174 / BIP370 (PSBT v0 & v2) and BIP371 (Taproot) compliance tests
//! with full `bitcoin 0.32` cross-validation and malformed-input safety tests.

use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::Hash;
use bitcoin::key::UntweakedPublicKey;
use bitcoin::psbt::Psbt as BtcPsbt;
use bitcoin::secp256k1::{
    ecdsa, schnorr, Message as BtcMessage, PublicKey as BtcPubKey, Secp256k1,
};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, ScriptBuf, Transaction as BtcTx, TxOut as BtcTxOut};
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_psbt::{Psbt, PsbtError, PsbtSighashType, TxOut};
use rustywallet_taproot::{
    ControlBlock, LeafVersion, TapLeaf, TapNode, TapTree, TaprootOutput, XOnlyPublicKey,
};
use sha2::{Digest, Sha256};

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    let sha = Sha256::digest(data);
    Ripemd160::digest(sha).into()
}

fn build_unsigned_tx(txid: [u8; 32], vout: u32, outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes()); // version
    tx.push(1); // 1 input
    tx.extend_from_slice(&txid);
    tx.extend_from_slice(&vout.to_le_bytes());
    tx.push(0); // empty scriptSig
    tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // sequence
    tx.push(outputs.len() as u8);
    for (val, spk) in outputs {
        tx.extend_from_slice(&val.to_le_bytes());
        tx.push(spk.len() as u8);
        tx.extend_from_slice(spk);
    }
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
    tx
}

#[test]
fn psbt_v0_p2wpkh_sign_finalize_extract_verified_by_bitcoin_crate() {
    let secp = Secp256k1::new();
    let privkey = PrivateKey::from_bytes([0x21u8; 32]).unwrap();
    let pk_comp = privkey.public_key().to_compressed();
    let pkh = hash160(&pk_comp);

    let mut p2wpkh_spk = vec![0x00, 0x14];
    p2wpkh_spk.extend_from_slice(&pkh);

    let out_spk = hex::decode("00141111111111111111111111111111111111111111").unwrap();
    let unsigned = build_unsigned_tx([0x44u8; 32], 1, &[(80_000, &out_spk)]);

    let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
    psbt.update_input_with_utxo(0, TxOut::new(100_000, p2wpkh_spk.clone()))
        .unwrap();

    // Base64 round-trip MUST parse cleanly in `bitcoin 0.32::Psbt`!
    let b64 = psbt.to_base64();
    let btc_psbt: BtcPsbt = b64.parse().expect("bitcoin 0.32 MUST parse our PSBT v0");
    assert_eq!(btc_psbt.inputs.len(), 1);
    assert_eq!(btc_psbt.outputs.len(), 1);

    // Sign, finalize, extract
    assert_eq!(psbt.sign(&privkey).unwrap(), 1);
    psbt.finalize().unwrap();
    let signed_raw = psbt.extract_tx().unwrap();

    // Verify extracted transaction and ECDSA signature with `bitcoin 0.32`!
    let btc_tx = BtcTx::consensus_decode(&mut signed_raw.as_slice()).unwrap();
    assert_eq!(btc_tx.input[0].witness.len(), 2);
    let sig_with_flag = &btc_tx.input[0].witness[0];
    assert_eq!(*sig_with_flag.last().unwrap(), 0x01);
    let der_sig = ecdsa::Signature::from_der(&sig_with_flag[..sig_with_flag.len() - 1]).unwrap();

    let mut cache = SighashCache::new(&btc_tx);
    let btc_sighash = cache
        .p2wpkh_signature_hash(
            0,
            &ScriptBuf::from_bytes(p2wpkh_spk),
            Amount::from_sat(100_000),
            EcdsaSighashType::All,
        )
        .unwrap();

    let btc_pk = BtcPubKey::from_slice(&pk_comp).unwrap();
    secp.verify_ecdsa(
        &BtcMessage::from_digest(*btc_sighash.as_byte_array()),
        &der_sig,
        &btc_pk,
    )
    .expect("bitcoin 0.32 MUST verify our PSBT P2WPKH signature (hashOutputs fix)");
}

#[test]
fn psbt_v0_legacy_p2pkh_sign_finalize_extract_verified_by_bitcoin_crate() {
    let secp = Secp256k1::new();
    let privkey = PrivateKey::from_bytes([0x31u8; 32]).unwrap();
    let pk_comp = privkey.public_key().to_compressed();
    let pkh = hash160(&pk_comp);

    let mut p2pkh_spk = vec![0x76, 0xa9, 0x14];
    p2pkh_spk.extend_from_slice(&pkh);
    p2pkh_spk.extend_from_slice(&[0x88, 0xac]);

    // Build previous transaction that created the P2PKH UTXO at vout=0
    let prev_tx = build_unsigned_tx([0x01u8; 32], 0, &[(150_000, &p2pkh_spk)]);
    let unsigned = build_unsigned_tx([0x55u8; 32], 0, &[(140_000, &p2pkh_spk)]);

    let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
    psbt.update_input_with_non_witness_utxo(0, prev_tx).unwrap();

    assert_eq!(psbt.sign(&privkey).unwrap(), 1);
    psbt.finalize().unwrap();
    let signed_raw = psbt.extract_tx().unwrap();

    let btc_tx = BtcTx::consensus_decode(&mut signed_raw.as_slice()).unwrap();
    let script_sig = btc_tx.input[0].script_sig.as_bytes();
    let sig_len = script_sig[0] as usize;
    let sig_with_flag = &script_sig[1..1 + sig_len];
    let der_sig = ecdsa::Signature::from_der(&sig_with_flag[..sig_with_flag.len() - 1]).unwrap();

    let cache = SighashCache::new(&btc_tx);
    let btc_sighash = cache
        .legacy_signature_hash(
            0,
            &ScriptBuf::from_bytes(p2pkh_spk),
            EcdsaSighashType::All.to_u32(),
        )
        .unwrap();

    let btc_pk = BtcPubKey::from_slice(&pk_comp).unwrap();
    secp.verify_ecdsa(
        &BtcMessage::from_digest(*btc_sighash.as_byte_array()),
        &der_sig,
        &btc_pk,
    )
    .expect("bitcoin 0.32 MUST verify our PSBT legacy P2PKH signature");
}

#[test]
fn psbt_v2_taproot_key_path_and_script_path_verified_by_bitcoin_crate() {
    let secp = Secp256k1::new();
    let internal_priv = PrivateKey::from_bytes([0x41u8; 32]).unwrap();
    let leaf_priv = PrivateKey::from_bytes([0x51u8; 32]).unwrap();

    let internal_xonly_bytes: [u8; 32] = internal_priv.public_key().to_compressed()[1..33]
        .try_into()
        .unwrap();
    let leaf_xonly_bytes: [u8; 32] = leaf_priv.public_key().to_compressed()[1..33]
        .try_into()
        .unwrap();

    let internal_rw = XOnlyPublicKey::from_bytes(internal_xonly_bytes).unwrap();
    let key_only_out = TaprootOutput::key_path_only(internal_rw).unwrap();
    let key_only_spk = key_only_out.script_pubkey();

    // Script-path output: <leaf_xonly> OP_CHECKSIG
    let mut leaf_script = vec![0x20];
    leaf_script.extend_from_slice(&leaf_xonly_bytes);
    leaf_script.push(0xac);
    let tap_leaf = TapLeaf::new(leaf_script.clone());
    let tap_tree = TapTree::from_node(TapNode::Leaf(tap_leaf));
    let script_out = TaprootOutput::with_script_tree(internal_rw, &tap_tree).unwrap();
    let control_block = ControlBlock::new(
        LeafVersion::TAPSCRIPT,
        script_out.parity,
        internal_rw,
        vec![],
    )
    .serialize();
    let script_out_spk = script_out.script_pubkey();

    // Build PSBT v2 (BIP370) with 2 Taproot inputs and 1 output (NO unsigned_tx!)
    let mut psbt = Psbt::new_v2(2, 1);
    psbt.global.fallback_locktime = Some(820_000);

    // Input 0: key-path spend
    psbt.inputs[0].previous_txid = Some([0xAAu8; 32]);
    psbt.inputs[0].output_index = Some(0);
    psbt.inputs[0].sequence = Some(0xffff_fffd);
    psbt.inputs[0].witness_utxo = Some(TxOut::new(120_000, key_only_spk.clone()));
    psbt.inputs[0].tap_internal_key = Some(internal_xonly_bytes.to_vec());

    // Input 1: script-path spend
    psbt.inputs[1].previous_txid = Some([0xBBu8; 32]);
    psbt.inputs[1].output_index = Some(2);
    psbt.inputs[1].sequence = Some(0xffff_fffe);
    psbt.inputs[1].witness_utxo = Some(TxOut::new(90_000, script_out_spk.clone()));
    let mut script_and_ver = leaf_script.clone();
    script_and_ver.push(0xc0); // BIP371 tap_leaf_scripts value = script || leaf_version
    psbt.inputs[1]
        .tap_leaf_scripts
        .insert(control_block.clone(), script_and_ver);

    // Output 0
    psbt.outputs[0].amount = Some(200_000);
    psbt.outputs[0].script = Some(key_only_spk.clone());

    // Serialize & deserialize PSBT v2 roundtrip
    let psbt_bytes = psbt.to_bytes();
    let mut psbt = Psbt::from_bytes(&psbt_bytes).unwrap();
    assert!(psbt.is_v2());

    // Sign input 0 (key-path) and input 1 (script-path)
    assert!(psbt
        .sign_input(0, &internal_priv, PsbtSighashType::All)
        .unwrap());
    assert!(psbt
        .sign_input(1, &leaf_priv, PsbtSighashType::All)
        .unwrap());

    psbt.finalize().unwrap();
    let extracted = psbt.extract_tx().unwrap();

    // Cross-validate extracted PSBT v2 transaction & BOTH Schnorr signatures in `bitcoin 0.32`!
    let btc_tx = BtcTx::consensus_decode(&mut extracted.as_slice()).unwrap();
    assert_eq!(btc_tx.lock_time.to_consensus_u32(), 820_000);
    assert_eq!(btc_tx.input.len(), 2);
    assert_eq!(btc_tx.output.len(), 1);

    let btc_prevouts = vec![
        BtcTxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: ScriptBuf::from_bytes(key_only_spk),
        },
        BtcTxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes(script_out_spk),
        },
    ];
    let mut cache = SighashCache::new(&btc_tx);

    // Verify input 0 key-path Schnorr signature
    let sighash0 = cache
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&btc_prevouts), TapSighashType::Default)
        .unwrap();
    let sig0 = schnorr::Signature::from_slice(&btc_tx.input[0].witness[0]).unwrap();
    let btc_internal = UntweakedPublicKey::from_slice(&internal_xonly_bytes).unwrap();
    let (btc_output_key, _) = bitcoin::key::TapTweak::tap_tweak(btc_internal, &secp, None);
    secp.verify_schnorr(
        &sig0,
        &BtcMessage::from_digest(*sighash0.as_byte_array()),
        &btc_output_key.to_x_only_public_key(),
    )
    .expect("bitcoin 0.32 MUST verify PSBT v2 Taproot key-path signature");

    // Verify input 1 script-path Schnorr signature
    let btc_leaf_hash = bitcoin::taproot::TapLeafHash::from_script(
        &ScriptBuf::from_bytes(leaf_script),
        bitcoin::taproot::LeafVersion::TapScript,
    );
    let sighash1 = cache
        .taproot_script_spend_signature_hash(
            1,
            &Prevouts::All(&btc_prevouts),
            btc_leaf_hash,
            TapSighashType::Default,
        )
        .unwrap();
    assert_eq!(btc_tx.input[1].witness.len(), 3);
    let sig1 = schnorr::Signature::from_slice(&btc_tx.input[1].witness[0]).unwrap();
    let btc_leaf_xonly = UntweakedPublicKey::from_slice(&leaf_xonly_bytes).unwrap();
    secp.verify_schnorr(
        &sig1,
        &BtcMessage::from_digest(*sighash1.as_byte_array()),
        &btc_leaf_xonly,
    )
    .expect("bitcoin 0.32 MUST verify PSBT v2 Taproot script-path signature");

    // Ensure consensus re-encoding matches byte-for-byte
    let mut reencoded = Vec::new();
    btc_tx.consensus_encode(&mut reencoded).unwrap();
    assert_eq!(extracted, reencoded);
}

#[test]
fn psbt_rejects_malformed_oom_duplicate_keys_and_bip174_violations() {
    // 1. Crafted PSBT v2 claiming u32::MAX inputs must NOT OOM-abort; must return Err cleanly
    let mut crafted_v2 = vec![0x70, 0x73, 0x62, 0x74, 0xff];
    // PSBT_GLOBAL_VERSION = 2
    crafted_v2.extend_from_slice(&[0x01, 0xfb, 0x04, 0x02, 0x00, 0x00, 0x00]);
    // PSBT_GLOBAL_INPUT_COUNT = 0xfe ffff ffff (u32::MAX!)
    crafted_v2.extend_from_slice(&[0x01, 0x04, 0x05, 0xfe, 0xff, 0xff, 0xff, 0xff]);
    // PSBT_GLOBAL_OUTPUT_COUNT = 0
    crafted_v2.extend_from_slice(&[0x01, 0x05, 0x01, 0x00]);
    // Global separator
    crafted_v2.push(0x00);
    assert!(Psbt::from_bytes(&crafted_v2).is_err());

    // 2. Reject witness serialization inside PSBT_GLOBAL_UNSIGNED_TX per BIP174
    let witness_tx = vec![
        0x02, 0x00, 0x00, 0x00, // version
        0x00, 0x01, // SegWit marker + flag (FORBIDDEN in BIP174 unsigned_tx!)
        0x00, 0x00, // 0 inputs, 0 outputs
        0x00, 0x00, 0x00, 0x00, // locktime
    ];
    assert!(Psbt::from_unsigned_tx(witness_tx).is_err());

    // 3. Reject non-empty scriptSig inside PSBT_GLOBAL_UNSIGNED_TX per BIP174
    let mut non_empty_scriptsig_tx = vec![0x02, 0x00, 0x00, 0x00, 0x01];
    non_empty_scriptsig_tx.extend_from_slice(&[0x11u8; 32]);
    non_empty_scriptsig_tx.extend_from_slice(&0u32.to_le_bytes());
    non_empty_scriptsig_tx.push(0x01); // script_len = 1 (FORBIDDEN!)
    non_empty_scriptsig_tx.push(0x51); // OP_1
    non_empty_scriptsig_tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    non_empty_scriptsig_tx.push(0x00); // 0 outputs
    non_empty_scriptsig_tx.extend_from_slice(&0u32.to_le_bytes());
    assert!(Psbt::from_unsigned_tx(non_empty_scriptsig_tx).is_err());

    // 4. Reject duplicate keys in input map per BIP174
    let unsigned = build_unsigned_tx([0x11u8; 32], 0, &[(1000, &[0x51])]);
    let mut dup_psbt = vec![0x70, 0x73, 0x62, 0x74, 0xff];
    dup_psbt.push(0x01);
    dup_psbt.push(0x00);
    dup_psbt.push(unsigned.len() as u8);
    dup_psbt.extend_from_slice(&unsigned);
    dup_psbt.push(0x00); // end global
                         // Input 0: two PSBT_IN_SIGHASH_TYPE (0x03) entries -> DuplicateKey!
    dup_psbt.extend_from_slice(&[0x01, 0x03, 0x04, 0x01, 0x00, 0x00, 0x00]);
    dup_psbt.extend_from_slice(&[0x01, 0x03, 0x04, 0x01, 0x00, 0x00, 0x00]);
    dup_psbt.push(0x00); // end input
    dup_psbt.push(0x00); // end output
    assert!(matches!(
        Psbt::from_bytes(&dup_psbt),
        Err(PsbtError::DuplicateKey)
    ));

    // 5. Truncated inputs must NEVER panic
    for len in 0..dup_psbt.len().min(40) {
        let _ = Psbt::from_bytes(&dup_psbt[..len]);
    }
}

#[test]
fn psbt_v2_p2tr_social_recovery_2of3_checksigadd_absent_signer_verified_by_bitcoin_crate() {
    let secp = Secp256k1::new();
    let owner = PrivateKey::from_bytes([0x61u8; 32]).unwrap();
    let g0 = PrivateKey::from_bytes([0x62u8; 32]).unwrap();
    let g1 = PrivateKey::from_bytes([0x63u8; 32]).unwrap();
    let g2 = PrivateKey::from_bytes([0x64u8; 32]).unwrap();

    let xonly =
        |k: &PrivateKey| -> [u8; 32] { k.public_key().to_compressed()[1..33].try_into().unwrap() };
    let owner_x = xonly(&owner);
    let g0_x = xonly(&g0);
    let g1_x = xonly(&g1);
    let g2_x = xonly(&g2);

    // Exact SocialRecovery leaf shape:
    // <6> OP_CHECKSEQUENCEVERIFY OP_DROP <g0> OP_CHECKSIG <g1> OP_CHECKSIGADD <g2> OP_CHECKSIGADD <2> OP_NUMEQUAL
    let mut recovery_script = vec![0x56, 0xb2, 0x75];
    recovery_script.push(0x20);
    recovery_script.extend_from_slice(&g0_x);
    recovery_script.push(0xac); // OP_CHECKSIG
    recovery_script.push(0x20);
    recovery_script.extend_from_slice(&g1_x);
    recovery_script.push(0xba); // OP_CHECKSIGADD
    recovery_script.push(0x20);
    recovery_script.extend_from_slice(&g2_x);
    recovery_script.push(0xba); // OP_CHECKSIGADD
    recovery_script.push(0x52); // OP_2
    recovery_script.push(0x9c); // OP_NUMEQUAL

    let owner_rw = XOnlyPublicKey::from_bytes(owner_x).unwrap();
    let tap_leaf = TapLeaf::new(recovery_script.clone());
    let tap_tree = TapTree::from_node(TapNode::Leaf(tap_leaf));
    let tap_out = TaprootOutput::with_script_tree(owner_rw, &tap_tree).unwrap();
    let cb =
        ControlBlock::new(LeafVersion::TAPSCRIPT, tap_out.parity, owner_rw, vec![]).serialize();
    let spk = tap_out.script_pubkey();

    let mut base_psbt = Psbt::new_v2(1, 1);
    base_psbt.inputs[0].previous_txid = Some([0x77u8; 32]);
    base_psbt.inputs[0].output_index = Some(0);
    base_psbt.inputs[0].sequence = Some(6);
    base_psbt.inputs[0].witness_utxo = Some(TxOut::new(100_000, spk.clone()));
    let mut script_and_ver = recovery_script.clone();
    script_and_ver.push(0xc0);
    base_psbt.inputs[0]
        .tap_leaf_scripts
        .insert(cb.clone(), script_and_ver);
    base_psbt.outputs[0].amount = Some(98_500);
    base_psbt.outputs[0].script = Some(spk.clone());

    // Simulate airgapped signing: g0 and g2 sign independently, g1 is ABSENT
    let mut psbt_g0 = base_psbt.clone();
    let mut psbt_g2 = base_psbt;
    assert!(psbt_g0
        .sign_input(0, &g0, PsbtSighashType::Default)
        .unwrap());
    assert!(psbt_g2
        .sign_input(0, &g2, PsbtSighashType::Default)
        .unwrap());

    let mut combined = Psbt::combine(&[psbt_g0, psbt_g2]).unwrap();
    combined.finalize().unwrap();
    let raw_tx = combined.extract_tx().unwrap();

    // Cross-validate witness layout and Schnorr signatures in bitcoin 0.32
    let btc_tx = BtcTx::consensus_decode(&mut raw_tx.as_slice()).unwrap();
    assert_eq!(btc_tx.input[0].sequence.to_consensus_u32(), 6);
    assert_eq!(btc_tx.input[0].witness.len(), 5);
    assert_eq!(btc_tx.input[0].witness[0].len(), 64); // sig for g2
    assert!(btc_tx.input[0].witness[1].is_empty()); // empty slot for absent g1
    assert_eq!(btc_tx.input[0].witness[2].len(), 64); // sig for g0
    assert_eq!(&btc_tx.input[0].witness[3], recovery_script.as_slice());
    assert_eq!(&btc_tx.input[0].witness[4], cb.as_slice());

    let btc_prevouts = vec![BtcTxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    }];
    let btc_leaf_hash = bitcoin::taproot::TapLeafHash::from_script(
        &ScriptBuf::from_bytes(recovery_script),
        bitcoin::taproot::LeafVersion::TapScript,
    );
    let mut cache = SighashCache::new(&btc_tx);
    let sh = cache
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&btc_prevouts),
            btc_leaf_hash,
            TapSighashType::Default,
        )
        .unwrap();
    let msg = BtcMessage::from_digest(*sh.as_byte_array());

    let sig_g2 = schnorr::Signature::from_slice(&btc_tx.input[0].witness[0]).unwrap();
    let sig_g0 = schnorr::Signature::from_slice(&btc_tx.input[0].witness[2]).unwrap();
    secp.verify_schnorr(
        &sig_g2,
        &msg,
        &UntweakedPublicKey::from_slice(&g2_x).unwrap(),
    )
    .expect("bitcoin 0.32 must verify g2 Schnorr signature");
    secp.verify_schnorr(
        &sig_g0,
        &msg,
        &UntweakedPublicKey::from_slice(&g0_x).unwrap(),
    )
    .expect("bitcoin 0.32 must verify g0 Schnorr signature");
}

#[test]
fn psbt_v0_sha256_preimage_roundtrip_compat_with_bitcoin_crate() {
    let preimage = b"atomic-swap-preimage-32bytes!!!!".to_vec();
    let expected_hash: [u8; 32] = Sha256::digest(&preimage).into();
    let out_spk = hex::decode("00141111111111111111111111111111111111111111").unwrap();
    let unsigned = build_unsigned_tx([0x44u8; 32], 0, &[(80_000, &out_spk)]);
    let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
    let hash = psbt.inputs[0].add_sha256_preimage(preimage.clone());
    assert_eq!(hash, expected_hash);

    // bitcoin 0.32 MUST parse PSBT_IN_SHA256 (0x0b) cleanly
    let b64 = psbt.to_base64();
    let btc_psbt: BtcPsbt = b64.parse().expect("bitcoin 0.32 must parse PSBT_IN_SHA256");
    let btc_hash = bitcoin::hashes::sha256::Hash::from_slice(&expected_hash).unwrap();
    assert_eq!(
        btc_psbt.inputs[0].sha256_preimages.get(&btc_hash),
        Some(&preimage)
    );
}
