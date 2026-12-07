//! Official BIP340/BIP341 test vectors and `bitcoin 0.32` cross-validation.

use bitcoin::hashes::Hash as BtcHash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType as BtcTapSighashType};
use bitcoin::taproot::{
    LeafVersion as BtcLeafVersion, TapLeafHash as BtcTapLeafHash, TaprootBuilder as BtcTapBuilder,
};
use bitcoin::{
    absolute::LockTime, transaction::Version, Address as BtcAddress, Amount, Network as BtcNetwork,
    OutPoint as BtcOutPoint, ScriptBuf, Sequence, Transaction as BtcTx, TxIn as BtcTxIn,
    TxOut as BtcTxOut, Txid, Witness,
};
use rustywallet_taproot::sighash::{
    compute_taproot_key_path_sighash, compute_taproot_script_path_sighash, OutPoint,
    TaprootSighashType, TxOut,
};
use rustywallet_taproot::{
    ControlBlock, LeafVersion, Network, SchnorrSignature, TapLeaf, TapLeafHash, TapTreeBuilder,
    TaprootOutput, XOnlyPublicKey,
};

// ============================================================================
// Official BIP340 Schnorr Test Vectors
// Reference: https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
// ============================================================================

#[test]
fn bip340_official_signing_and_verification_vectors() {
    struct Vector {
        seckey: &'static str,
        pubkey: &'static str,
        aux_rand: &'static str,
        msg: &'static str,
        sig: &'static str,
    }

    let vectors = [
        // Vector 0
        Vector {
            seckey: "0000000000000000000000000000000000000000000000000000000000000003",
            pubkey: "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            aux_rand: "0000000000000000000000000000000000000000000000000000000000000000",
            msg: "0000000000000000000000000000000000000000000000000000000000000000",
            sig: "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        },
        // Vector 1
        Vector {
            seckey: "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
            pubkey: "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            aux_rand: "0000000000000000000000000000000000000000000000000000000000000001",
            msg: "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            sig: "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        },
        // Vector 2
        Vector {
            seckey: "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
            pubkey: "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
            aux_rand: "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
            msg: "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
            sig: "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
        },
        // Vector 3 (odd-y secret key negation test)
        Vector {
            seckey: "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
            pubkey: "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
            aux_rand: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            msg: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            sig: "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
        },
    ];

    for (idx, v) in vectors.iter().enumerate() {
        let sk: [u8; 32] = hex::decode(v.seckey).unwrap().try_into().unwrap();
        let pk_bytes: [u8; 32] = hex::decode(v.pubkey).unwrap().try_into().unwrap();
        let aux: [u8; 32] = hex::decode(v.aux_rand).unwrap().try_into().unwrap();
        let msg: [u8; 32] = hex::decode(v.msg).unwrap().try_into().unwrap();
        let expected_sig: [u8; 64] = hex::decode(v.sig).unwrap().try_into().unwrap();

        let pk = XOnlyPublicKey::from_bytes(pk_bytes).unwrap();
        // Regression test: as_bytes() must equal serialize() (no libsecp256k1 struct UB!)
        assert_eq!(
            pk.as_bytes(),
            &pk_bytes,
            "as_bytes mismatch on vector {idx}"
        );
        assert_eq!(pk.serialize(), pk_bytes);

        let sig = SchnorrSignature::sign_with_aux(&msg, &sk, &aux).unwrap();
        assert_eq!(
            sig.serialize(),
            expected_sig,
            "BIP340 signature mismatch on vector {idx}"
        );
        assert!(
            sig.verify(&msg, &pk),
            "BIP340 verify failed on vector {idx}"
        );
    }

    // Vector 5: invalid pubkey (not on curve) must fail parsing
    let bad_pk =
        hex::decode("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34").unwrap();
    assert!(XOnlyPublicKey::from_slice(&bad_pk).is_err());

    // Vector 6: valid pubkey + negated R -> must fail verification
    let pk6 = XOnlyPublicKey::from_slice(
        &hex::decode("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659").unwrap(),
    )
    .unwrap();
    let msg6: [u8; 32] =
        hex::decode("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")
            .unwrap()
            .try_into()
            .unwrap();
    let sig6 = SchnorrSignature::from_slice(
        &hex::decode("FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640BBC606BDBECE6A64725D8C00AFDD04A3D3D8D0C0C0C0C0C0C0C0C").unwrap(),
    )
    .unwrap();
    assert!(!sig6.verify(&msg6, &pk6));
}

// ============================================================================
// BIP341 TapLeaf, TapTree, ControlBlock & Address Cross-Validation vs bitcoin 0.32
// ============================================================================

#[test]
fn bip341_cross_validate_tapleaf_taptree_control_block_and_address() {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let internal_bytes: [u8; 32] =
        hex::decode("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")
            .unwrap()
            .try_into()
            .unwrap();
    let rw_internal = XOnlyPublicKey::from_bytes(internal_bytes).unwrap();
    let btc_internal = bitcoin::XOnlyPublicKey::from_slice(&internal_bytes).unwrap();

    // Test scripts including >252 bytes to verify multi-byte CompactSize in TapLeafHash!
    let script_a = vec![0x51]; // OP_1
    let script_b = vec![0x52, 0x53, 0x93]; // OP_2 OP_3 OP_ADD
    let mut script_large = vec![0x61; 260]; // 260 OP_NOPs + OP_1
    script_large.push(0x51);

    for s in [&script_a, &script_b, &script_large] {
        let rw_leaf = TapLeafHash::from_script(0xc0, s);
        let btc_leaf =
            BtcTapLeafHash::from_script(bitcoin::Script::from_bytes(s), BtcLeafVersion::TapScript);
        assert_eq!(rw_leaf.as_bytes(), btc_leaf.as_byte_array());
    }

    // Key-path only cross-validation
    let rw_kp = TaprootOutput::key_path_only(rw_internal).unwrap();
    let btc_kp_addr = BtcAddress::p2tr(&secp, btc_internal, None, BtcNetwork::Bitcoin);
    assert_eq!(
        rw_kp.address(Network::Mainnet).unwrap(),
        btc_kp_addr.to_string()
    );
    assert_eq!(
        rw_kp.script_pubkey(),
        btc_kp_addr.script_pubkey().to_bytes()
    );

    // Unbalanced 3-leaf tree: depths [1, 2, 2]
    let rw_tree = TapTreeBuilder::new()
        .add_leaf(1, script_a.clone())
        .add_leaf(2, script_b.clone())
        .add_leaf(2, script_large.clone())
        .build()
        .unwrap();
    let rw_out = TaprootOutput::with_script_tree(rw_internal, &rw_tree).unwrap();

    let btc_spend = BtcTapBuilder::new()
        .add_leaf(1, ScriptBuf::from_bytes(script_a.clone()))
        .unwrap()
        .add_leaf(2, ScriptBuf::from_bytes(script_b.clone()))
        .unwrap()
        .add_leaf(2, ScriptBuf::from_bytes(script_large.clone()))
        .unwrap()
        .finalize(&secp, btc_internal)
        .unwrap();

    assert_eq!(
        rw_out.merkle_root.unwrap().as_bytes(),
        btc_spend.merkle_root().unwrap().as_byte_array()
    );
    assert_eq!(
        rw_out.output_key.serialize(),
        btc_spend.output_key().serialize()
    );
    let btc_sp_addr = BtcAddress::p2tr_tweaked(btc_spend.output_key(), BtcNetwork::Bitcoin);
    assert_eq!(
        rw_out.address(Network::Mainnet).unwrap(),
        btc_sp_addr.to_string()
    );

    // Control block byte-for-byte comparison for every leaf!
    for s in [&script_a, &script_b, &script_large] {
        let rw_cb = ControlBlock::for_leaf(
            &rw_tree,
            &TapLeaf::new(s.clone()),
            rw_internal,
            rw_out.parity,
        )
        .unwrap();
        let btc_cb = btc_spend
            .control_block(&(ScriptBuf::from_bytes(s.clone()), BtcLeafVersion::TapScript))
            .unwrap();
        assert_eq!(rw_cb.serialize(), btc_cb.serialize());
        assert!(rw_cb.verify(&rw_out.output_key, s).unwrap());
    }

    // Invalid unbalanced depth multiset [2, 1] must return Err (no infinite loop!)
    let bad = TapTreeBuilder::new()
        .add_leaf(2, vec![0x51])
        .add_leaf(1, vec![0x52])
        .build();
    assert!(bad.is_err());

    // Custom leaf version preserved on single-leaf tree
    let custom_v = LeafVersion::new(0xc2).unwrap();
    let single = TapTreeBuilder::new()
        .add_leaf_with_version(0, custom_v, vec![0x51])
        .build()
        .unwrap();
    assert_eq!(single.leaves()[0].version, custom_v);

    // Control block exceeding max depth 128 must fail parsing
    let mut too_deep = vec![0xc0];
    too_deep.extend_from_slice(&internal_bytes);
    too_deep.extend_from_slice(&vec![0x11u8; 129 * 32]);
    assert!(ControlBlock::from_slice(&too_deep).is_err());
}

// ============================================================================
// BIP341/342 Sighash Cross-Validation vs bitcoin 0.32 SighashCache (all 7 types + annex + script path)
// ============================================================================

#[test]
fn bip341_sighash_cross_validate_against_bitcoin_crate() {
    let txid0 = [0x11u8; 32];
    let txid1 = [0x22u8; 32];

    let spk0 = {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[0xaa; 32]);
        s
    };
    let spk1 = {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[0xbb; 32]);
        s
    };
    let out_spk0 = {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[0xcc; 32]);
        s
    };
    let out_spk1 = {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[0xdd; 20]);
        s
    };

    let btc_tx = BtcTx {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(800_000),
        input: vec![
            BtcTxIn {
                previous_output: BtcOutPoint::new(Txid::from_byte_array(txid0), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xfffffffd),
                witness: Witness::new(),
            },
            BtcTxIn {
                previous_output: BtcOutPoint::new(Txid::from_byte_array(txid1), 3),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xfffffffe),
                witness: Witness::new(),
            },
        ],
        output: vec![
            BtcTxOut {
                value: Amount::from_sat(120_000),
                script_pubkey: ScriptBuf::from_bytes(out_spk0.clone()),
            },
            BtcTxOut {
                value: Amount::from_sat(75_000),
                script_pubkey: ScriptBuf::from_bytes(out_spk1.clone()),
            },
        ],
    };

    let btc_prevouts = [
        BtcTxOut {
            value: Amount::from_sat(150_000),
            script_pubkey: ScriptBuf::from_bytes(spk0.clone()),
        },
        BtcTxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes(spk1.clone()),
        },
    ];

    let rw_outpoints = [OutPoint::new(txid0, 0), OutPoint::new(txid1, 3)];
    let rw_prevouts = [
        TxOut {
            value: 150_000,
            script_pubkey: spk0,
        },
        TxOut {
            value: 50_000,
            script_pubkey: spk1,
        },
    ];
    let rw_sequences = [0xfffffffd, 0xfffffffe];
    let rw_outputs = [
        TxOut {
            value: 120_000,
            script_pubkey: out_spk0,
        },
        TxOut {
            value: 75_000,
            script_pubkey: out_spk1,
        },
    ];

    let types = [
        (TaprootSighashType::Default, BtcTapSighashType::Default),
        (TaprootSighashType::All, BtcTapSighashType::All),
        (TaprootSighashType::None, BtcTapSighashType::None),
        (TaprootSighashType::Single, BtcTapSighashType::Single),
        (
            TaprootSighashType::AllAnyoneCanPay,
            BtcTapSighashType::AllPlusAnyoneCanPay,
        ),
        (
            TaprootSighashType::NoneAnyoneCanPay,
            BtcTapSighashType::NonePlusAnyoneCanPay,
        ),
        (
            TaprootSighashType::SingleAnyoneCanPay,
            BtcTapSighashType::SinglePlusAnyoneCanPay,
        ),
    ];

    let leaf_script = vec![0x51, 0xac];
    let rw_leaf_hash = TapLeafHash::from_script(0xc0, &leaf_script);
    let btc_leaf_hash = BtcTapLeafHash::from_script(
        bitcoin::Script::from_bytes(&leaf_script),
        BtcLeafVersion::TapScript,
    );
    let annex_bytes = [0x50u8, 0x01, 0x02, 0x03];

    let mut cache = SighashCache::new(&btc_tx);
    for input_idx in 0..2 {
        for &(rw_ty, btc_ty) in &types {
            // Key-path without annex
            let rw_kp = compute_taproot_key_path_sighash(
                2,
                800_000,
                &rw_outpoints,
                &rw_prevouts,
                input_idx,
                &rw_sequences,
                &rw_outputs,
                rw_ty,
                None,
            )
            .unwrap();
            let btc_kp = cache
                .taproot_key_spend_signature_hash(input_idx, &Prevouts::All(&btc_prevouts), btc_ty)
                .unwrap();
            assert_eq!(
                rw_kp,
                *btc_kp.as_byte_array(),
                "key-path sighash mismatch idx={input_idx} type={rw_ty:?}"
            );

            // Script-path without annex
            let rw_sp = compute_taproot_script_path_sighash(
                2,
                800_000,
                &rw_outpoints,
                &rw_prevouts,
                input_idx,
                &rw_sequences,
                &rw_outputs,
                rw_ty,
                None,
                &rw_leaf_hash,
                0,
                0xffffffff,
            )
            .unwrap();
            let btc_sp = cache
                .taproot_script_spend_signature_hash(
                    input_idx,
                    &Prevouts::All(&btc_prevouts),
                    btc_leaf_hash,
                    btc_ty,
                )
                .unwrap();
            assert_eq!(
                rw_sp,
                *btc_sp.as_byte_array(),
                "script-path sighash mismatch idx={input_idx} type={rw_ty:?}"
            );

            // Script-path WITH annex and custom codesep_pos
            let rw_sp_annex = compute_taproot_script_path_sighash(
                2,
                800_000,
                &rw_outpoints,
                &rw_prevouts,
                input_idx,
                &rw_sequences,
                &rw_outputs,
                rw_ty,
                Some(&annex_bytes),
                &rw_leaf_hash,
                0,
                7,
            )
            .unwrap();
            let btc_sp_annex = cache
                .taproot_signature_hash(
                    input_idx,
                    &Prevouts::All(&btc_prevouts),
                    Some(bitcoin::sighash::Annex::new(&annex_bytes).unwrap()),
                    Some((btc_leaf_hash, 7)),
                    btc_ty,
                )
                .unwrap();
            assert_eq!(
                rw_sp_annex,
                *btc_sp_annex.as_byte_array(),
                "script-path+annex sighash mismatch idx={input_idx} type={rw_ty:?}"
            );
        }
    }
}
