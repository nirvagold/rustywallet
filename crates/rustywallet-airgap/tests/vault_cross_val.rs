//! Cross-validation of `rustywallet-airgap` Taproot vault policies against `bitcoin 0.32`.
//!
//! Proves byte-for-byte consensus equivalence on:
//! - Minimal `CScriptNum` integer push encoding (`OP_0`, `OP_1NEGATE`, `OP_1..=OP_16`, minimal LE)
//! - Compiled Tapscript bytes for Inheritance, Social Recovery (BIP342 `OP_CHECKSIGADD`), and HTLC
//! - BIP341 `TapLeafHash`
//! - BIP341 `TapNodeHash` MAST merkle root
//! - Tweaked `TaprootSpendInfo` output key and parity
//! - Serialized BIP341 `ControlBlock` for every leaf
//! - BIP341 P2TR `scriptPubKey` and Bech32m addresses (Mainnet, Testnet, Signet, Regtest)

use bitcoin::hashes::Hash as BtcHash;
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_CHECKSIGADD, OP_CSV, OP_DROP, OP_EQUALVERIFY, OP_NUMEQUAL, OP_SHA256,
};
use bitcoin::script::Builder as BtcScriptBuilder;
use bitcoin::secp256k1::{Secp256k1 as BtcSecp, SecretKey as BtcSecretKey};
use bitcoin::taproot::{
    LeafVersion as BtcLeafVersion, TapLeafHash as BtcTapLeafHash, TaprootBuilder as BtcTapBuilder,
};
use bitcoin::{Address as BtcAddress, Network as BtcNetwork, XOnlyPublicKey as BtcXOnly};
use rustywallet_airgap::policy::{nums_internal_key, push_script_num, VaultPolicy};
use rustywallet_taproot::{Network as RwNetwork, XOnlyPublicKey as RwXOnly};

fn keypair_pair(seed: u8) -> (RwXOnly, BtcXOnly) {
    let secp = BtcSecp::new();
    let mut raw = [0u8; 32];
    raw[0] = seed.wrapping_mul(17).wrapping_add(1);
    raw[31] = seed;
    let sk = BtcSecretKey::from_slice(&raw).expect("valid secret key");
    let (btc_xonly, _) = sk.public_key(&secp).x_only_public_key();
    let rw_xonly = RwXOnly::from_bytes(btc_xonly.serialize()).expect("valid rw xonly");
    (rw_xonly, btc_xonly)
}

fn assert_all_networks_match(
    rw_info: &rustywallet_airgap::TaprootSpendInfo,
    btc_output_key: bitcoin::key::TweakedPublicKey,
) {
    let networks = [
        (RwNetwork::Mainnet, BtcNetwork::Bitcoin),
        (RwNetwork::Testnet, BtcNetwork::Testnet),
        (RwNetwork::Signet, BtcNetwork::Signet),
        (RwNetwork::Regtest, BtcNetwork::Regtest),
    ];
    for (rw_net, btc_net) in networks {
        let rw_addr = rw_info.address(rw_net).expect("rw p2tr address");
        let btc_addr = BtcAddress::p2tr_tweaked(btc_output_key, btc_net);
        assert_eq!(
            rw_addr,
            btc_addr.to_string(),
            "P2TR Bech32m address mismatch on {rw_net:?}"
        );
        assert_eq!(
            rw_info.script_pubkey(),
            btc_addr.script_pubkey().to_bytes(),
            "P2TR scriptPubKey mismatch on {rw_net:?}"
        );
    }
}

#[test]
fn cross_validate_minimal_cscriptnum_push_against_bitcoin_032() {
    let test_values: &[i64] = &[
        -65536, -65535, -32768, -128, -127, -17, -16, -2, -1, 0, 1, 2, 15, 16, 17, 127, 128, 144,
        255, 256, 1000, 4320, 32767, 32768, 52560, 65535, 65536, 1_000_000,
    ];
    for &val in test_values {
        let mut rw_script = Vec::new();
        push_script_num(&mut rw_script, val);
        let btc_script = BtcScriptBuilder::new().push_int(val).into_script();
        assert_eq!(
            rw_script,
            btc_script.as_bytes(),
            "CScriptNum push mismatch for value {val}"
        );
    }
}

#[test]
fn cross_validate_inheritance_policy_against_bitcoin_032() {
    let secp = BtcSecp::new();
    let (rw_owner, btc_owner) = keypair_pair(1);
    let (rw_heir, btc_heir) = keypair_pair(2);

    // Test across representative BIP68 block delays (OP_1, 1-byte, 2-byte positive sign, 3-byte)
    for csv_blocks in [1u32, 16, 17, 144, 4_320, 32_768, 52_560, 65_535] {
        let rw_info = VaultPolicy::inheritance(rw_owner, rw_heir, csv_blocks)
            .expect("valid inheritance policy")
            .compile()
            .expect("compile inheritance policy");

        let btc_script = BtcScriptBuilder::new()
            .push_int(i64::from(csv_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&btc_heir)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let btc_spend = BtcTapBuilder::new()
            .add_leaf(0, btc_script.clone())
            .expect("add inheritance leaf")
            .finalize(&secp, btc_owner)
            .expect("finalize inheritance taproot");

        let rw_leaf = rw_info.leaf("inheritance").expect("inheritance leaf");
        assert_eq!(rw_leaf.leaf.script, btc_script.as_bytes());

        let btc_leaf_hash =
            BtcTapLeafHash::from_script(btc_script.as_script(), BtcLeafVersion::TapScript);
        assert_eq!(rw_leaf.leaf_hash.as_bytes(), btc_leaf_hash.as_byte_array());

        assert_eq!(
            rw_info.merkle_root().as_bytes(),
            btc_spend.merkle_root().unwrap().as_byte_array()
        );
        assert_eq!(
            rw_info.output_key().serialize(),
            btc_spend.output_key().serialize()
        );

        let btc_cb = btc_spend
            .control_block(&(btc_script, BtcLeafVersion::TapScript))
            .expect("btc control block");
        assert_eq!(rw_leaf.control_block.serialize(), btc_cb.serialize());
        assert!(rw_info.verify_all_control_blocks().unwrap());

        assert_all_networks_match(&rw_info, btc_spend.output_key());
    }
}

#[test]
fn cross_validate_social_recovery_checksigadd_against_bitcoin_032() {
    let secp = BtcSecp::new();
    let (rw_owner, btc_owner) = keypair_pair(10);

    // Cross-validate 1-of-1, 2-of-3, 3-of-5, and 17-of-20 (tests threshold > 16 CScriptNum push!)
    let configs = [
        (1usize, 1usize, 144u32),
        (2, 3, 4_320),
        (3, 5, 12_960),
        (17, 20, 52_560),
    ];
    for (threshold, count, csv_blocks) in configs {
        let pairs: Vec<(RwXOnly, BtcXOnly)> =
            (0..count).map(|i| keypair_pair(20 + i as u8)).collect();
        let rw_guardians: Vec<RwXOnly> = pairs.iter().map(|p| p.0).collect();

        let rw_info = VaultPolicy::social_recovery(rw_owner, rw_guardians, threshold, csv_blocks)
            .expect("valid social recovery policy")
            .compile()
            .expect("compile social recovery");

        let mut builder = BtcScriptBuilder::new()
            .push_int(i64::from(csv_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP);
        for (idx, (_, btc_g)) in pairs.iter().enumerate() {
            builder = builder.push_x_only_key(btc_g);
            if idx == 0 {
                builder = builder.push_opcode(OP_CHECKSIG);
            } else {
                builder = builder.push_opcode(OP_CHECKSIGADD);
            }
        }
        let btc_script = builder
            .push_int(threshold as i64)
            .push_opcode(OP_NUMEQUAL)
            .into_script();

        let btc_spend = BtcTapBuilder::new()
            .add_leaf(0, btc_script.clone())
            .expect("add recovery leaf")
            .finalize(&secp, btc_owner)
            .expect("finalize recovery taproot");

        let rw_leaf = rw_info.leaf("social_recovery").expect("recovery leaf");
        assert_eq!(
            rw_leaf.leaf.script,
            btc_script.as_bytes(),
            "Tapscript mismatch for {threshold}-of-{count}"
        );

        let btc_leaf_hash =
            BtcTapLeafHash::from_script(btc_script.as_script(), BtcLeafVersion::TapScript);
        assert_eq!(rw_leaf.leaf_hash.as_bytes(), btc_leaf_hash.as_byte_array());
        assert_eq!(
            rw_info.merkle_root().as_bytes(),
            btc_spend.merkle_root().unwrap().as_byte_array()
        );
        assert_eq!(
            rw_info.output_key().serialize(),
            btc_spend.output_key().serialize()
        );

        let btc_cb = btc_spend
            .control_block(&(btc_script, BtcLeafVersion::TapScript))
            .expect("btc control block");
        assert_eq!(rw_leaf.control_block.serialize(), btc_cb.serialize());
        assert!(rw_info.verify_all_control_blocks().unwrap());

        assert_all_networks_match(&rw_info, btc_spend.output_key());
    }
}

#[test]
fn cross_validate_htlc_two_leaf_mast_against_bitcoin_032() {
    let secp = BtcSecp::new();
    let (rw_coop, btc_coop) = keypair_pair(50);
    let (rw_receiver, btc_receiver) = keypair_pair(51);
    let (rw_refund, btc_refund) = keypair_pair(52);
    let rw_nums = nums_internal_key();
    let btc_nums = BtcXOnly::from_slice(&rw_nums.serialize()).expect("valid NUMS xonly");

    let payment_hash: [u8; 32] = [
        0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30,
        0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x0f, 0x1e, 0x2d,
        0x3c, 0x4b,
    ];

    // Cross-validate both cooperative internal key AND unspendable NUMS internal key
    for (rw_internal, btc_internal, csv_blocks) in
        [(rw_coop, btc_coop, 144u32), (rw_nums, btc_nums, 2016u32)]
    {
        let rw_info = VaultPolicy::htlc(
            rw_internal,
            rw_receiver,
            payment_hash,
            rw_refund,
            csv_blocks,
        )
        .expect("valid htlc")
        .compile()
        .expect("compile htlc");

        let btc_claim = BtcScriptBuilder::new()
            .push_opcode(OP_SHA256)
            .push_slice(payment_hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_x_only_key(&btc_receiver)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let btc_refund_script = BtcScriptBuilder::new()
            .push_int(i64::from(csv_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&btc_refund)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let btc_spend = BtcTapBuilder::new()
            .add_leaf(1, btc_claim.clone())
            .expect("add claim leaf")
            .add_leaf(1, btc_refund_script.clone())
            .expect("add refund leaf")
            .finalize(&secp, btc_internal)
            .expect("finalize htlc taproot");

        // Compare TapNodeHash merkle root and tweaked output key
        assert_eq!(
            rw_info.merkle_root().as_bytes(),
            btc_spend.merkle_root().unwrap().as_byte_array()
        );
        assert_eq!(
            rw_info.output_key().serialize(),
            btc_spend.output_key().serialize()
        );

        // Compare BOTH leaves (script bytes, TapLeafHash, 65-byte depth-1 ControlBlock)
        for (name, btc_script) in [
            ("htlc_claim", btc_claim),
            ("htlc_refund", btc_refund_script),
        ] {
            let rw_leaf = rw_info.leaf(name).expect("leaf exists");
            assert_eq!(rw_leaf.leaf.script, btc_script.as_bytes());

            let btc_leaf_hash =
                BtcTapLeafHash::from_script(btc_script.as_script(), BtcLeafVersion::TapScript);
            assert_eq!(rw_leaf.leaf_hash.as_bytes(), btc_leaf_hash.as_byte_array());

            let btc_cb = btc_spend
                .control_block(&(btc_script, BtcLeafVersion::TapScript))
                .expect("btc control block");
            assert_eq!(rw_leaf.control_block.size(), 65);
            assert_eq!(rw_leaf.control_block.serialize(), btc_cb.serialize());
        }

        assert!(rw_info.verify_all_control_blocks().unwrap());
        assert_all_networks_match(&rw_info, btc_spend.output_key());
    }
}
