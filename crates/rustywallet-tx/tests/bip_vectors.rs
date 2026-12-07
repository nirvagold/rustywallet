//! Official BIP143 sighash vectors and `bitcoin 0.32` cross-validation for `rustywallet-tx`.

use bitcoin::consensus::Decodable;
use bitcoin::hashes::Hash;
use bitcoin::key::UntweakedPublicKey;
use bitcoin::secp256k1::{Message as BtcMessage, Secp256k1, SecretKey as BtcSecretKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TaprootBuilder;
use bitcoin::{Amount, ScriptBuf, Transaction as BtcTx, TxOut as BtcTxOut};
use rustywallet_taproot::{
    ControlBlock, LeafVersion, TapLeaf, TapNode, TapTree, TaprootOutput, XOnlyPublicKey,
};
use rustywallet_tx::sighash::{sighash_legacy, sighash_segwit, sighash_type};
use rustywallet_tx::taproot::{sign_p2tr_key_path, sign_p2tr_script_path};
use rustywallet_tx::types::{Transaction, TxInput, TxOutput, Utxo};
use rustywallet_tx::TxBuilder;

/// Official BIP143 Native P2WPKH test vector:
/// https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki#native-p2wpkh
#[test]
fn bip143_official_native_p2wpkh_vector() {
    let mut tx = Transaction::new();
    tx.version = 1;
    tx.locktime = 0x0000_0011;

    // Input 0 (txid already in wire LE byte order from BIP143 spec)
    let txid0: [u8; 32] =
        hex::decode("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f")
            .unwrap()
            .try_into()
            .unwrap();
    let mut in0 = TxInput::new(txid0, 0);
    in0.sequence = 0xffff_ffee;
    tx.inputs.push(in0);

    // Input 1 (signed, txid already in wire LE byte order from BIP143 spec)
    let txid1: [u8; 32] =
        hex::decode("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a")
            .unwrap()
            .try_into()
            .unwrap();
    let mut in1 = TxInput::new(txid1, 1);
    in1.sequence = 0xffff_ffff;
    tx.inputs.push(in1);

    // Outputs (exact BIP143 Native P2WPKH values: 0x06b22c20 and 0x0d519390)
    tx.outputs.push(TxOutput::new(
        0x0000_0000_06b2_2c20, // 112,340,000 sat (1.1234 BTC)
        hex::decode("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac").unwrap(),
    ));
    tx.outputs.push(TxOutput::new(
        0x0000_0000_0d51_9390, // 223,450,000 sat (2.2345 BTC)
        hex::decode("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac").unwrap(),
    ));

    let script_code = hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
    let value: u64 = 0x0000_0000_23c3_4600; // 600,000,000 sat (6 BTC)

    let got = sighash_segwit(&tx, 1, &script_code, value, sighash_type::ALL);
    // BIP143 official vector digest (forward byte order)
    assert_eq!(
        hex::encode(got),
        "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    );
}

#[test]
fn cross_validate_legacy_and_bip143_sighashes_all_flags_against_bitcoin_crate() {
    let mut tx = Transaction::new();
    tx.version = 2;
    tx.locktime = 750_000;

    let mut in0 = TxInput::new([0x11u8; 32], 0);
    in0.sequence = 0xffff_fffd;
    let mut in1 = TxInput::new([0x22u8; 32], 3);
    in1.sequence = 0xffff_fffe;
    let mut in2 = TxInput::new([0x33u8; 32], 7);
    in2.sequence = 0xffff_ffff;
    tx.inputs.extend([in0, in1, in2]);

    tx.outputs.push(TxOutput::new(
        10_000,
        hex::decode("76a914111111111111111111111111111111111111111188ac").unwrap(),
    ));
    tx.outputs.push(TxOutput::new(
        20_000,
        hex::decode("00142222222222222222222222222222222222222222").unwrap(),
    ));

    // Parse exact same unsigned tx into bitcoin::Transaction
    let raw = tx.serialize();
    let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();

    let script_code = hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
    let btc_script = ScriptBuf::from_bytes(script_code.clone());
    let value = 500_000u64;

    let flag_pairs = [
        (sighash_type::ALL, EcdsaSighashType::All),
        (sighash_type::NONE, EcdsaSighashType::None),
        (sighash_type::SINGLE, EcdsaSighashType::Single),
        (
            sighash_type::ALL | sighash_type::ANYONECANPAY,
            EcdsaSighashType::AllPlusAnyoneCanPay,
        ),
        (
            sighash_type::NONE | sighash_type::ANYONECANPAY,
            EcdsaSighashType::NonePlusAnyoneCanPay,
        ),
        (
            sighash_type::SINGLE | sighash_type::ANYONECANPAY,
            EcdsaSighashType::SinglePlusAnyoneCanPay,
        ),
    ];

    // Test all 3 inputs (including input 2 >= outputs.len()=2 for SIGHASH_SINGLE OOB!)
    for input_idx in 0..3 {
        for (rw_flag, btc_flag) in flag_pairs {
            let mut cache = SighashCache::new(&btc_tx);

            let rw_legacy = sighash_legacy(&tx, input_idx, &script_code, rw_flag);
            let btc_legacy = cache
                .legacy_signature_hash(input_idx, &btc_script, btc_flag.to_u32())
                .unwrap();
            assert_eq!(
                rw_legacy,
                *btc_legacy.as_byte_array(),
                "legacy sighash mismatch input={input_idx} flag={rw_flag:#x}"
            );

            let rw_segwit = sighash_segwit(&tx, input_idx, &script_code, value, rw_flag);
            let btc_segwit = cache
                .p2wsh_signature_hash(input_idx, &btc_script, Amount::from_sat(value), btc_flag)
                .unwrap();
            assert_eq!(
                rw_segwit,
                *btc_segwit.as_byte_array(),
                "BIP143 sighash mismatch input={input_idx} flag={rw_flag:#x}"
            );
        }
    }
}

#[test]
fn cross_validate_p2tr_key_path_and_script_path_signing_against_bitcoin_crate() {
    let secp = Secp256k1::new();

    // Key-path & script-path keys
    let internal_sk_bytes = [0x42u8; 32];
    let leaf_sk_bytes = [0x53u8; 32];

    let internal_sk = BtcSecretKey::from_slice(&internal_sk_bytes).unwrap();
    let leaf_sk = BtcSecretKey::from_slice(&leaf_sk_bytes).unwrap();
    let (internal_xonly_btc, _) = internal_sk.x_only_public_key(&secp);
    let (leaf_xonly_btc, _) = leaf_sk.x_only_public_key(&secp);

    // Key-path-only P2TR prevout
    let key_only_output = TaprootOutput::key_path_only(
        XOnlyPublicKey::from_bytes(internal_xonly_btc.serialize()).unwrap(),
    )
    .unwrap();
    let p2tr_key_spk = key_only_output.script_pubkey();

    // Script-path P2TR prevout: <leaf_xonly> OP_CHECKSIG
    let mut leaf_script = Vec::with_capacity(34);
    leaf_script.push(0x20);
    leaf_script.extend_from_slice(&leaf_xonly_btc.serialize());
    leaf_script.push(0xac);

    let tap_leaf = TapLeaf::new(leaf_script.clone());
    let tap_tree = TapTree::from_node(TapNode::Leaf(tap_leaf));
    let internal_rw = XOnlyPublicKey::from_bytes(internal_xonly_btc.serialize()).unwrap();
    let script_path_output = TaprootOutput::with_script_tree(internal_rw, &tap_tree).unwrap();
    let control_block = ControlBlock::new(
        LeafVersion::TAPSCRIPT,
        script_path_output.parity,
        internal_rw,
        vec![],
    )
    .serialize();
    let p2tr_script_spk = script_path_output.script_pubkey();

    // Build 2-input Taproot transaction
    let mut tx = Transaction::new();
    tx.version = 2;
    tx.locktime = 810_000;
    tx.inputs.push(TxInput::new([0xAAu8; 32], 1));
    tx.inputs.push(TxInput::new([0xBBu8; 32], 2));
    tx.outputs
        .push(TxOutput::new(150_000, p2tr_key_spk.clone()));

    let prevouts = vec![
        (100_000u64, p2tr_key_spk.clone()),
        (80_000u64, p2tr_script_spk.clone()),
    ];

    // Sign input 0 (key-path) and input 1 (script-path)
    sign_p2tr_key_path(&mut tx, 0, &prevouts, &internal_sk_bytes).unwrap();
    sign_p2tr_script_path(
        &mut tx,
        1,
        &prevouts,
        &leaf_sk_bytes,
        &leaf_script,
        &control_block,
    )
    .unwrap();

    // Verify BOTH signatures independently using `bitcoin 0.32`!
    let raw = tx.serialize();
    let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
    let btc_prevouts = vec![
        BtcTxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(p2tr_key_spk),
        },
        BtcTxOut {
            value: Amount::from_sat(80_000),
            script_pubkey: ScriptBuf::from_bytes(p2tr_script_spk),
        },
    ];
    let mut cache = SighashCache::new(&btc_tx);

    // Input 0: key-path Schnorr verification against bitcoin 0.32 tweaked output key
    let btc_kp_sighash = cache
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&btc_prevouts), TapSighashType::Default)
        .unwrap();
    let sig0 =
        bitcoin::secp256k1::schnorr::Signature::from_slice(&tx.inputs[0].witness[0]).unwrap();
    let btc_tweaked_key = UntweakedPublicKey::from_slice(&internal_xonly_btc.serialize()).unwrap();
    let (btc_output_key, _) = bitcoin::key::TapTweak::tap_tweak(btc_tweaked_key, &secp, None);
    secp.verify_schnorr(
        &sig0,
        &BtcMessage::from_digest(*btc_kp_sighash.as_byte_array()),
        &btc_output_key.to_x_only_public_key(),
    )
    .expect("bitcoin 0.32 MUST verify rustywallet-tx P2TR key-path signature");

    // Input 1: script-path Schnorr verification against bitcoin 0.32 leaf hash
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, ScriptBuf::from_bytes(leaf_script.clone()))
        .unwrap()
        .finalize(&secp, btc_tweaked_key)
        .unwrap();
    let btc_leaf_hash = bitcoin::taproot::TapLeafHash::from_script(
        &ScriptBuf::from_bytes(leaf_script),
        bitcoin::taproot::LeafVersion::TapScript,
    );
    assert_eq!(
        spend_info.output_key().to_x_only_public_key().serialize(),
        script_path_output.output_key.serialize()
    );
    let btc_sp_sighash = cache
        .taproot_script_spend_signature_hash(
            1,
            &Prevouts::All(&btc_prevouts),
            btc_leaf_hash,
            TapSighashType::Default,
        )
        .unwrap();
    assert_eq!(tx.inputs[1].witness.len(), 3);
    let sig1 =
        bitcoin::secp256k1::schnorr::Signature::from_slice(&tx.inputs[1].witness[0]).unwrap();
    secp.verify_schnorr(
        &sig1,
        &BtcMessage::from_digest(*btc_sp_sighash.as_byte_array()),
        &leaf_xonly_btc,
    )
    .expect("bitcoin 0.32 MUST verify rustywallet-tx P2TR script-path signature");
}

#[test]
fn tx_builder_validates_all_address_types_and_rejects_bad_checksums() {
    let utxo = Utxo {
        txid: [0x11u8; 32],
        vout: 0,
        value: 500_000,
        script_pubkey: vec![
            0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        address: "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs".to_string(),
    };

    // Valid P2PKH, P2SH, P2WPKH, P2TR
    let built = TxBuilder::new()
        .add_input(utxo.clone())
        .add_output_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 10_000)
        .unwrap()
        .add_output_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", 10_000)
        .unwrap()
        .add_output_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 10_000)
        .unwrap()
        .add_output_address(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            10_000,
        )
        .unwrap()
        .set_fee_rate(1)
        .build()
        .unwrap();
    assert_eq!(built.tx.outputs.len(), 4);
    assert_eq!(built.tx.outputs[0].script_pubkey.len(), 25); // P2PKH
    assert_eq!(built.tx.outputs[1].script_pubkey.len(), 23); // P2SH
    assert_eq!(built.tx.outputs[2].script_pubkey.len(), 22); // P2WPKH
    assert_eq!(built.tx.outputs[3].script_pubkey.len(), 34); // P2TR

    // Corrupted checksums MUST be rejected!
    assert!(TxBuilder::new()
        .add_output_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", 10_000)
        .is_err());
    assert!(TxBuilder::new()
        .add_output_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", 10_000)
        .is_err());
    assert!(TxBuilder::new()
        .add_output_address(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1",
            10_000,
        )
        .is_err());
}
