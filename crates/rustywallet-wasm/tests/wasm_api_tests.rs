use rustywallet_airgap::bbqr::try_join;
use rustywallet_lightning::OfferBuilder;
use rustywallet_psbt::{Psbt, TxOut};
use rustywallet_wasm::{
    compile_vault_policy, decode_lightning, derive_xpub, encode_bbqr_qr, generate_wallet,
    inspect_address, inspect_descriptor, inspect_psbt, inspect_tx,
};
use serde_json::Value;

// Standard secp256k1 generator point G (compressed & x-only) and valid test keys.
const OWNER_XONLY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const HEIR_XONLY: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const GUARDIAN_3_COMPRESSED: &str =
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

// Official BIP32 test vector 1 mainnet xpub.
const TEST_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

// Official BOLT11 spec vector 1 ("Please consider supporting this project").
const OFFICIAL_BOLT11: &str = "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq8rkx3yf5tcsyz3d73gafnh3cax9rn449d9p5uxz9ezhhypd0elx87sjle52x86fux2ypatgddc6k63n7erqz25le42c4u4ecky03ylcqca784w";

fn sample_unsigned_tx_bytes() -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes()); // version 2
    tx.push(1); // 1 input
    tx.extend_from_slice(&[0x11u8; 32]); // prev txid
    tx.extend_from_slice(&0u32.to_le_bytes()); // vout 0
    tx.push(0); // empty scriptSig
    tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // RBF sequence
    tx.push(2); // 2 outputs
                // Output 0: 50_000 sats to P2WPKH
    tx.extend_from_slice(&50_000u64.to_le_bytes());
    tx.push(22);
    tx.extend_from_slice(&[0x00, 0x14]);
    tx.extend_from_slice(&[
        0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3,
        0x23, 0xf1, 0x43, 0x3b, 0xd6,
    ]);
    // Output 1: OP_RETURN "rustywallet"
    tx.extend_from_slice(&0u64.to_le_bytes());
    let msg = b"rustywallet";
    tx.push((2 + msg.len()) as u8);
    tx.push(0x6a);
    tx.push(msg.len() as u8);
    tx.extend_from_slice(msg);
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
    tx
}

fn sample_psbt_base64() -> String {
    let unsigned = sample_unsigned_tx_bytes();
    let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
    let mut spk = vec![0x00, 0x14];
    spk.extend_from_slice(&[0x22u8; 20]);
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: 51_500,
        script_pubkey: spk,
    });
    psbt.to_base64()
}

#[test]
fn test_generate_wallet_12_and_24_words_mainnet_and_testnet() {
    let main12: Value = serde_json::from_str(&generate_wallet(12, "mainnet").unwrap()).unwrap();
    assert_eq!(main12["ephemeral"], true);
    assert_eq!(main12["words"], 12);
    assert_eq!(main12["network"], "mainnet");
    assert!(main12["warning"].as_str().unwrap().contains("browser"));
    assert_eq!(
        main12["mnemonic"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        12
    );
    assert!(main12["segwit_address"]
        .as_str()
        .unwrap()
        .starts_with("bc1q"));
    assert!(main12["taproot_address"]
        .as_str()
        .unwrap()
        .starts_with("bc1p"));
    assert!(main12["legacy_address"].as_str().unwrap().starts_with('1'));
    assert!(main12["xpub"].as_str().unwrap().starts_with("xpub"));
    assert!(main12["descriptor"].as_str().unwrap().contains('#'));
    assert_eq!(main12["segwit"]["addresses"].as_array().unwrap().len(), 5);
    assert_eq!(main12["taproot"]["addresses"].as_array().unwrap().len(), 5);
    assert_eq!(main12["legacy"]["addresses"].as_array().unwrap().len(), 5);

    let test24: Value = serde_json::from_str(&generate_wallet(24, "testnet").unwrap()).unwrap();
    assert_eq!(test24["words"], 24);
    assert_eq!(test24["network"], "testnet");
    assert_eq!(
        test24["mnemonic"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        24
    );
    assert!(test24["segwit_address"]
        .as_str()
        .unwrap()
        .starts_with("tb1q"));
    assert!(test24["taproot_address"]
        .as_str()
        .unwrap()
        .starts_with("tb1p"));
    assert!(test24["xpub"].as_str().unwrap().starts_with("tpub"));

    // Verify watch-only xpub derivation matches generated wallet addresses
    let derived: Value =
        serde_json::from_str(&derive_xpub(main12["xpub"].as_str().unwrap(), "segwit", 5).unwrap())
            .unwrap();
    assert_eq!(derived["addresses"][0]["address"], main12["segwit_address"]);
    assert_eq!(
        derived["addresses"][4]["address"],
        main12["segwit"]["addresses"][4]["address"]
    );
}

#[test]
fn test_inspect_address_all_standard_types() {
    let cases = [
        (
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "Bitcoin",
            "mainnet",
            "P2PKH",
        ),
        (
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "Bitcoin",
            "mainnet",
            "P2SH",
        ),
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "Bitcoin",
            "mainnet",
            "P2WPKH",
        ),
        (
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            "Bitcoin",
            "mainnet",
            "P2TR",
        ),
        (
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "Bitcoin",
            "testnet",
            "P2WPKH",
        ),
        (
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "Ethereum",
            "ethereum",
            "EOA / Contract (20-byte)",
        ),
    ];

    for (addr, chain, net, kind) in cases {
        let out: Value = serde_json::from_str(&inspect_address(addr).unwrap()).unwrap();
        assert_eq!(out["valid"], true, "failed for {addr}");
        assert_eq!(out["chain"], chain);
        assert_eq!(out["network"], net);
        assert_eq!(out["address_type"], kind);
        if chain == "Bitcoin" {
            assert!(out["script_pubkey_hex"].as_str().unwrap().len() >= 44);
            assert_eq!(out["electrum_scripthash"].as_str().unwrap().len(), 64);
        } else {
            assert_eq!(out["checksum_valid"], true);
        }
    }

    // Invalid checksum returns valid=false cleanly
    let bad: Value = serde_json::from_str(
        &inspect_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").unwrap(),
    )
    .unwrap();
    assert_eq!(bad["valid"], false);
    assert!(bad["error"].as_str().is_some());
}

#[test]
fn test_inspect_descriptor_checksum_and_range() {
    let desc = format!("wpkh({TEST_XPUB}/0/*)");
    let out: Value =
        serde_json::from_str(&inspect_descriptor(&desc, 5, "mainnet").unwrap()).unwrap();
    assert_eq!(out["descriptor_type"], "wpkh");
    assert_eq!(out["is_segwit"], true);
    assert_eq!(out["has_wildcard"], true);
    assert_eq!(out["has_checksum"], false);
    assert_eq!(out["checksum"].as_str().unwrap().len(), 8);
    assert_eq!(out["addresses"].as_array().unwrap().len(), 5);
    assert!(out["addresses"][0]["address"]
        .as_str()
        .unwrap()
        .starts_with("bc1q"));

    // Re-inspect with canonical checksum attached
    let canonical = out["canonical"].as_str().unwrap();
    let verified: Value =
        serde_json::from_str(&inspect_descriptor(canonical, 3, "mainnet").unwrap()).unwrap();
    assert_eq!(verified["has_checksum"], true);
    assert_eq!(verified["checksum_valid"], true);
    assert_eq!(verified["addresses"].as_array().unwrap().len(), 3);

    // Taproot BIP386 descriptor
    let tr_desc = format!("tr({TEST_XPUB}/0/*)");
    let tr_out: Value =
        serde_json::from_str(&inspect_descriptor(&tr_desc, 2, "testnet").unwrap()).unwrap();
    assert_eq!(tr_out["is_taproot"], true);
    assert!(tr_out["addresses"][0]["address"]
        .as_str()
        .unwrap()
        .starts_with("tb1p"));
}

#[test]
fn test_compile_vault_policy_all_three_templates() {
    // 1. Inheritance
    let inh_req = serde_json::json!({
        "type": "inheritance",
        "network": "mainnet",
        "owner_key": OWNER_XONLY,
        "heir_key": HEIR_XONLY,
        "csv_blocks": 52560
    })
    .to_string();
    let inh: Value = serde_json::from_str(&compile_vault_policy(&inh_req).unwrap()).unwrap();
    assert_eq!(inh["policy_type"], "inheritance");
    assert!(inh["address"].as_str().unwrap().starts_with("bc1p"));
    assert_eq!(inh["control_blocks_verified"], true);
    assert_eq!(inh["internal_key_is_nums"], false);
    assert_eq!(inh["leaves"].as_array().unwrap().len(), 1);
    assert!(inh["leaves"][0]["script_asm"]
        .as_str()
        .unwrap()
        .contains("OP_CHECKSEQUENCEVERIFY"));
    assert!(inh["address_qr_svg"].as_str().unwrap().contains("<svg"));

    // 2. Social Recovery (2-of-3 OP_CHECKSIGADD)
    let sr_req = serde_json::json!({
        "type": "social_recovery",
        "network": "testnet",
        "owner_key": OWNER_XONLY,
        "guardians": [OWNER_XONLY, HEIR_XONLY, GUARDIAN_3_COMPRESSED],
        "threshold": 2,
        "csv_blocks": 4320
    })
    .to_string();
    let sr: Value = serde_json::from_str(&compile_vault_policy(&sr_req).unwrap()).unwrap();
    assert_eq!(sr["policy_type"], "social_recovery");
    assert!(sr["address"].as_str().unwrap().starts_with("tb1p"));
    assert_eq!(sr["control_blocks_verified"], true);
    assert!(sr["leaves"][0]["script_asm"]
        .as_str()
        .unwrap()
        .contains("OP_CHECKSIGADD"));

    // 3. HTLC (2-leaf MAST with NUMS internal key)
    let htlc_req = serde_json::json!({
        "type": "htlc",
        "network": "signet",
        "receiver_key": OWNER_XONLY,
        "refund_key": HEIR_XONLY,
        "payment_hash": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        "csv_blocks": 144
    })
    .to_string();
    let htlc: Value = serde_json::from_str(&compile_vault_policy(&htlc_req).unwrap()).unwrap();
    assert_eq!(htlc["policy_type"], "htlc");
    assert!(htlc["address"].as_str().unwrap().starts_with("tb1p"));
    assert_eq!(htlc["internal_key_is_nums"], true);
    assert_eq!(htlc["control_blocks_verified"], true);
    assert_eq!(htlc["leaves"].as_array().unwrap().len(), 2);
    assert_eq!(htlc["leaves"][0]["depth"], 1);
    assert_eq!(
        htlc["leaves"][0]["merkle_path_hashes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn test_inspect_psbt_and_tx() {
    let raw_tx_hex = hex::encode(sample_unsigned_tx_bytes());
    let tx_out: Value = serde_json::from_str(&inspect_tx(&raw_tx_hex).unwrap()).unwrap();
    assert_eq!(tx_out["version"], 2);
    assert_eq!(tx_out["rbf_enabled"], true);
    assert_eq!(tx_out["total_output_sats"], 50_000);
    assert_eq!(tx_out["outputs"][0]["script_type"], "P2WPKH");
    assert_eq!(
        tx_out["outputs"][0]["address_mainnet"],
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
    assert_eq!(tx_out["outputs"][1]["script_type"], "OP_RETURN");
    assert_eq!(tx_out["outputs"][1]["op_return_utf8"], "rustywallet");

    let psbt_b64 = sample_psbt_base64();
    let psbt_out: Value = serde_json::from_str(&inspect_psbt(&psbt_b64).unwrap()).unwrap();
    assert_eq!(psbt_out["version"], 0);
    assert_eq!(psbt_out["is_v2"], false);
    assert_eq!(psbt_out["input_count"], 1);
    assert_eq!(psbt_out["output_count"], 2);
    assert_eq!(psbt_out["total_input_sats"], 51_500);
    assert_eq!(psbt_out["total_output_sats"], 50_000);
    assert_eq!(psbt_out["fee_sats"], 1_500);
    assert_eq!(psbt_out["inputs"][0]["witness_status"], "utxo_attached");
    assert_eq!(psbt_out["unsigned_txid"], tx_out["txid"]);

    // Hex PSBT auto-detection
    let psbt_hex = hex::encode(Psbt::from_base64(&psbt_b64).unwrap().to_bytes());
    let psbt_hex_out: Value = serde_json::from_str(&inspect_psbt(&psbt_hex).unwrap()).unwrap();
    assert_eq!(psbt_hex_out["fee_sats"], 1_500);
}

#[test]
fn test_encode_bbqr_qr_roundtrip_and_svg() {
    let psbt_b64 = sample_psbt_base64();
    let out: Value =
        serde_json::from_str(&encode_bbqr_qr(&psbt_b64, "P", "2", 5).unwrap()).unwrap();
    assert_eq!(out["file_type"], "P");
    assert_eq!(out["encoding"], "2");
    assert!(out["frame_count"].as_u64().unwrap() >= 2);

    let frames: Vec<String> = out["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let svg = f["svg"].as_str().unwrap();
            assert!(svg.contains("<svg") && svg.contains("<path"));
            f["text"].as_str().unwrap().to_string()
        })
        .collect();

    let joined = try_join(&frames).unwrap();
    assert_eq!(
        joined.data,
        Psbt::from_base64(&psbt_b64).unwrap().to_bytes()
    );

    // Unicode text BBQr
    let txt: Value =
        serde_json::from_str(&encode_bbqr_qr("air-gapped custody", "U", "H", 8).unwrap()).unwrap();
    assert_eq!(txt["file_type"], "U");
    assert_eq!(txt["encoding"], "H");
    assert_eq!(txt["frame_count"], 1);
}

#[test]
fn test_decode_lightning_bolt11_and_bolt12() {
    // BOLT11 with lightning: URI prefix
    let b11: Value =
        serde_json::from_str(&decode_lightning(&format!("LIGHTNING:{OFFICIAL_BOLT11}")).unwrap())
            .unwrap();
    assert_eq!(b11["kind"], "bolt11");
    assert_eq!(b11["network"], "Mainnet");
    assert_eq!(
        b11["description"],
        "Please consider supporting this project"
    );
    assert_eq!(b11["signature_valid"], true);
    assert_eq!(b11["payment_hash"].as_str().unwrap().len(), 64);

    // BOLT12 offer built and decoded round-trip
    let offer = OfferBuilder::new()
        .description("rustywallet wasm test offer")
        .amount_msats(25_000_000)
        .issuer("rustywallet.org")
        .build()
        .unwrap();
    let offer_str = offer.encode();
    let b12: Value = serde_json::from_str(&decode_lightning(&offer_str).unwrap()).unwrap();
    assert_eq!(b12["kind"], "bolt12");
    assert_eq!(b12["description"], "rustywallet wasm test offer");
    assert_eq!(b12["amount_msat"], 25_000_000);
    assert_eq!(b12["amount_sats"], 25_000.0);
    assert_eq!(b12["issuer"], "rustywallet.org");
    assert_eq!(b12["supports_mainnet"], true);
}

#[test]
fn test_adversarial_and_malformed_inputs_never_panic() {
    let nasty_inputs = [
        "",
        "   ",
        "🦀🔥💀",
        "0x🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀",
        "bc1q",
        "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "70736274ff",
        "70736274ffff",
        "02000000ffffffffffffffff",
        "cHNidP8=",
        "lnbc1invalid",
        "lno1invalid",
        "{}",
        "{\"type\":\"inheritance\"}",
        "{\"type\":\"inheritance\",\"owner_key\":\"zzzz\",\"heir_key\":\"00\",\"csv_blocks\":0}",
    ];

    for bad in nasty_inputs {
        // inspect_address always returns Ok(JSON with valid=false), never panics
        let a: Value = serde_json::from_str(&inspect_address(bad).unwrap()).unwrap();
        assert_eq!(a["valid"], false, "unexpectedly valid: {bad}");

        // Other parsers return Err cleanly without panicking
        let _ = inspect_descriptor(bad, 5, "mainnet");
        let _ = compile_vault_policy(bad);
        let _ = inspect_psbt(bad);
        let _ = inspect_tx(bad);
        let _ = decode_lightning(bad);
        let _ = derive_xpub(bad, "segwit", 5);
    }

    // Invalid parameter edge cases
    assert!(generate_wallet(13, "mainnet").is_err());
    assert!(generate_wallet(12, "dogecoin").is_err());
    assert!(inspect_descriptor("wpkh(xpub)", 0, "mainnet").is_err());
    assert!(inspect_descriptor("wpkh(xpub)", 101, "mainnet").is_err());
    assert!(derive_xpub(TEST_XPUB, "segwit", 0).is_err());
    assert!(derive_xpub(TEST_XPUB, "segwit", 101).is_err());
    assert!(encode_bbqr_qr("", "U", "2", 10).is_err());
    assert!(encode_bbqr_qr("hello", "U", "2", 0).is_err());
    assert!(encode_bbqr_qr("hello", "U", "2", 16).is_err());
    assert!(encode_bbqr_qr("not-a-psbt", "P", "2", 10).is_err());
    assert!(encode_bbqr_qr("not-json", "J", "2", 10).is_err());
    assert!(encode_bbqr_qr("zzzz", "T", "2", 10).is_err());
    assert!(encode_bbqr_qr("hello", "U", "Z", 10).is_err());
}

#[test]
fn test_inspect_segwit_tx_has_distinct_txid_and_wtxid() {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes()); // version 2
    tx.extend_from_slice(&[0x00, 0x01]); // SegWit marker & flag
    tx.push(1); // 1 input
    tx.extend_from_slice(&[0x33u8; 32]); // prev txid
    tx.extend_from_slice(&1u32.to_le_bytes()); // vout 1
    tx.push(0); // empty scriptSig
    tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // RBF
    tx.push(1); // 1 output: 100_000 sats to P2TR
    tx.extend_from_slice(&100_000u64.to_le_bytes());
    tx.push(34);
    tx.extend_from_slice(&[0x51, 0x20]);
    tx.extend_from_slice(&hex::decode(OWNER_XONLY).unwrap());
    // Witness stack: 1 Schnorr sig (64 bytes)
    tx.push(1);
    tx.push(64);
    tx.extend_from_slice(&[0xabu8; 64]);
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime

    let out: Value = serde_json::from_str(&inspect_tx(&hex::encode(&tx)).unwrap()).unwrap();
    assert_eq!(out["segwit"], true);
    assert_ne!(out["txid"], out["wtxid"]);
    assert_eq!(out["inputs"][0]["witness_items"], 1);
    assert_eq!(out["outputs"][0]["script_type"], "P2TR");
    assert!(out["outputs"][0]["address_mainnet"]
        .as_str()
        .unwrap()
        .starts_with("bc1p"));
    assert!(out["vsize"].as_u64().unwrap() < out["size_bytes"].as_u64().unwrap());
}

#[test]
fn test_inspect_psbt_v2_and_missing_utxo() {
    let mut psbt = Psbt::new_v2(1, 1);
    psbt.global.tx_version = Some(2);
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&hex::decode(OWNER_XONLY).unwrap());
    psbt.outputs[0].amount = Some(42_000);
    psbt.outputs[0].script = Some(spk.clone());
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: 45_000,
        script_pubkey: spk,
    });

    let out: Value = serde_json::from_str(&inspect_psbt(&psbt.to_base64()).unwrap()).unwrap();
    assert_eq!(out["version"], 2);
    assert_eq!(out["is_v2"], true);
    assert_eq!(out["input_count"], 1);
    assert_eq!(out["output_count"], 1);
    assert_eq!(out["total_input_sats"], 45_000);
    assert_eq!(out["total_output_sats"], 42_000);
    assert_eq!(out["fee_sats"], 3_000);
    assert_eq!(out["outputs"][0]["script_type"], "P2TR");
}

#[test]
fn test_vault_policy_validation_rejects_bad_parameters() {
    // CSV = 0 rejected
    let zero_csv = serde_json::json!({
        "type": "inheritance",
        "owner_key": OWNER_XONLY,
        "heir_key": HEIR_XONLY,
        "csv_blocks": 0
    })
    .to_string();
    assert!(compile_vault_policy(&zero_csv).is_err());

    // CSV > 65535 rejected
    let huge_csv = serde_json::json!({
        "type": "inheritance",
        "owner_key": OWNER_XONLY,
        "heir_key": HEIR_XONLY,
        "csv_blocks": 65536
    })
    .to_string();
    assert!(compile_vault_policy(&huge_csv).is_err());

    // Duplicate guardians rejected
    let dup_guardians = serde_json::json!({
        "type": "social_recovery",
        "owner_key": OWNER_XONLY,
        "guardians": [HEIR_XONLY, HEIR_XONLY],
        "threshold": 2,
        "csv_blocks": 144
    })
    .to_string();
    assert!(compile_vault_policy(&dup_guardians).is_err());

    // Threshold > guardians.len() rejected
    let bad_threshold = serde_json::json!({
        "type": "social_recovery",
        "owner_key": OWNER_XONLY,
        "guardians": [HEIR_XONLY],
        "threshold": 2,
        "csv_blocks": 144
    })
    .to_string();
    assert!(compile_vault_policy(&bad_threshold).is_err());

    // Invalid HTLC payment hash length rejected
    let bad_hash = serde_json::json!({
        "type": "htlc",
        "receiver_key": OWNER_XONLY,
        "refund_key": HEIR_XONLY,
        "payment_hash": "deadbeef",
        "csv_blocks": 144
    })
    .to_string();
    assert!(compile_vault_policy(&bad_hash).is_err());
}

#[test]
fn test_inspect_address_silent_payment_and_regtest() {
    // Regtest P2WPKH
    let reg: Value = serde_json::from_str(
        &inspect_address("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").unwrap(),
    )
    .unwrap();
    assert_eq!(reg["valid"], true);
    assert_eq!(reg["network"], "regtest");
    assert_eq!(reg["address_type"], "P2WPKH");

    // Silent Payment (BIP352) generated from valid keys
    let scan_sk = rustywallet_keys::private_key::PrivateKey::from_bytes([1u8; 32]).unwrap();
    let spend_sk = rustywallet_keys::private_key::PrivateKey::from_bytes([2u8; 32]).unwrap();
    let sp = rustywallet_silent::SilentPaymentAddress::new(
        &scan_sk.public_key(),
        &spend_sk.public_key(),
        rustywallet_silent::Network::Mainnet,
    )
    .unwrap();
    let sp_out: Value = serde_json::from_str(&inspect_address(&sp.to_string()).unwrap()).unwrap();
    assert_eq!(sp_out["valid"], true);
    assert_eq!(sp_out["network"], "mainnet");
    assert_eq!(sp_out["address_type"], "Silent Payment (BIP352)");
    assert_eq!(sp_out["payload_hex"].as_str().unwrap().len(), 132);
}

#[test]
fn test_all_bip39_word_counts_and_descriptor_bad_checksum() {
    for words in [12u8, 15, 18, 21, 24] {
        let w: Value = serde_json::from_str(&generate_wallet(words, "testnet").unwrap()).unwrap();
        assert_eq!(
            w["mnemonic"].as_str().unwrap().split_whitespace().count(),
            words as usize
        );
    }

    // Corrupted BIP380 checksum must be rejected cleanly
    let bad_desc = format!("wpkh({TEST_XPUB}/0/*)#aaaaaaaa");
    assert!(inspect_descriptor(&bad_desc, 2, "mainnet").is_err());
}

#[test]
fn test_bbqr_json_and_tx_modes() {
    let raw_tx_hex = hex::encode(sample_unsigned_tx_bytes());
    let tx_bbqr: Value =
        serde_json::from_str(&encode_bbqr_qr(&raw_tx_hex, "T", "2", 6).unwrap()).unwrap();
    assert_eq!(tx_bbqr["file_type"], "T");
    assert_eq!(tx_bbqr["encoding"], "2");
    assert!(tx_bbqr["frame_count"].as_u64().unwrap() >= 1);

    let json_payload = r#"{"type":"addr","ref":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","label":"Cold storage"}"#;
    let json_bbqr: Value =
        serde_json::from_str(&encode_bbqr_qr(json_payload, "J", "2", 8).unwrap()).unwrap();
    assert_eq!(json_bbqr["file_type"], "J");
    assert_eq!(json_bbqr["frame_count"], 1);
}

#[test]
fn test_playground_preset_samples_all_verify() {
    // Exact constants embedded in playground/app.js SAMPLES
    const PLAYGROUND_PSBT: &str = "cHNidP8BAGgCAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD9////AlDDAAAAAAAAFgAUdR526BmRltRUlBxF0bOjI/FDO9YAAAAAAAAAAA1qC3J1c3R5d2FsbGV0AAAAAAABAR8syQAAAAAAABYAFCIiIiIiIiIiIiIiIiIiIiIiIiIiAAAA";
    const PLAYGROUND_TX: &str = "0200000000010133333333333333333333333333333333333333333333333333333333333333330100000000fdffffff02a08601000000000022512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179800000000000000000d6a0b727573747977616c6c65740140abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab00000000";
    const PLAYGROUND_BIP86_DESC: &str = "tr(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)";

    let psbt: Value = serde_json::from_str(&inspect_psbt(PLAYGROUND_PSBT).unwrap()).unwrap();
    assert_eq!(psbt["fee_sats"], 1_500);
    assert_eq!(psbt["total_input_sats"], 51_500);

    let bbqr: Value =
        serde_json::from_str(&encode_bbqr_qr(PLAYGROUND_PSBT, "P", "2", 5).unwrap()).unwrap();
    assert!(bbqr["frame_count"].as_u64().unwrap() >= 2);

    let tx: Value = serde_json::from_str(&inspect_tx(PLAYGROUND_TX).unwrap()).unwrap();
    assert_eq!(tx["segwit"], true);
    assert_eq!(tx["outputs"][0]["script_type"], "P2TR");
    assert_eq!(tx["outputs"][1]["op_return_utf8"], "rustywallet");

    let desc: Value =
        serde_json::from_str(&inspect_descriptor(PLAYGROUND_BIP86_DESC, 10, "mainnet").unwrap())
            .unwrap();
    assert_eq!(desc["is_taproot"], true);
    assert_eq!(desc["addresses"].as_array().unwrap().len(), 10);

    // Social recovery 3rd guardian key from playground/app.js
    let sr_req = serde_json::json!({
        "type": "social_recovery",
        "network": "mainnet",
        "owner_key": OWNER_XONLY,
        "guardians": [
            HEIR_XONLY,
            GUARDIAN_3_COMPRESSED,
            "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
        ],
        "threshold": 2,
        "csv_blocks": 4320
    })
    .to_string();
    let sr: Value = serde_json::from_str(&compile_vault_policy(&sr_req).unwrap()).unwrap();
    assert_eq!(sr["control_blocks_verified"], true);
    assert!(sr["address"].as_str().unwrap().starts_with("bc1p"));
}
