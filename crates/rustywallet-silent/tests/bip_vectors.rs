//! BIP352 Silent Payments compliance & protocol vector tests.

use rustywallet_silent::prelude::*;
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(data);
    h.finalize().into()
}

/// Official BIP352 Silent Payment address test vector (send_and_receive_test_vectors.json #1).
#[test]
fn bip352_address_bech32m_encoding_and_strict_validation() {
    // Official BIP352 vector 1 address and scan private key:
    const OFFICIAL_ADDR: &str = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";
    let b_scan: [u8; 32] =
        hex::decode("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c")
            .unwrap()
            .try_into()
            .unwrap();
    let expected_scan_pk =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&b_scan).unwrap()).serialize();

    // Decode official BIP352 Bech32m address and verify scan pubkey matches b_scan * G
    let decoded = SilentPaymentAddress::decode(OFFICIAL_ADDR).unwrap();
    assert_eq!(decoded.network(), Network::Mainnet);
    assert_eq!(decoded.scan_pubkey(), &expected_scan_pk);

    // Re-encoding MUST reproduce the exact official 116-char BIP352 address bit-for-bit
    let reencoded = decoded.encode().unwrap();
    assert_eq!(reencoded, OFFICIAL_ADDR);
    assert_eq!(reencoded.len(), 116);

    // Reject corrupted checksum
    let mut bad = reencoded.clone().into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'q' { b'p' } else { b'q' };
    assert!(SilentPaymentAddress::decode(std::str::from_utf8(&bad).unwrap()).is_err());

    // Reject wrong version (version 1 'p' instead of version 0 'q')
    let bad_ver = reencoded.replacen("sp1q", "sp1p", 1);
    assert!(SilentPaymentAddress::decode(&bad_ver).is_err());
}

/// Official BIP352 vector 1 send & receive verification against independent spec math.
#[test]
fn bip352_send_and_receive_official_vector_math() {
    let b_scan: [u8; 32] =
        hex::decode("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c")
            .unwrap()
            .try_into()
            .unwrap();

    let official_addr = SilentPaymentAddress::decode(
        "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv",
    )
    .unwrap();

    let a_priv: [u8; 32] =
        hex::decode("eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1")
            .unwrap()
            .try_into()
            .unwrap();
    let a_pub =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&a_priv).unwrap()).serialize();

    // Outpoint in wire byte order (internal LE txid + vout=0)
    let mut txid: [u8; 32] =
        hex::decode("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16")
            .unwrap()
            .try_into()
            .unwrap();
    txid.reverse();
    let outpoints = vec![(txid, 0u32)];

    let outputs =
        create_outputs(&[a_priv], &outpoints, std::slice::from_ref(&official_addr)).unwrap();
    assert_eq!(outputs.len(), 1);

    // Independently verify BIP352 spec derivation
    let mut in_buf = [0u8; 69];
    in_buf[..32].copy_from_slice(&txid);
    in_buf[32..36].copy_from_slice(&0u32.to_le_bytes());
    in_buf[36..69].copy_from_slice(&a_pub);
    let input_hash = tagged_hash(b"BIP0352/Inputs", &in_buf);

    let mut sk = SecretKey::from_slice(&a_priv).unwrap();
    sk = sk
        .mul_tweak(&SecretKey::from_slice(&input_hash).unwrap().into())
        .unwrap();
    let ecdh = PublicKey::from_slice(official_addr.scan_pubkey())
        .unwrap()
        .mul_tweak(SECP256K1, &sk.into())
        .unwrap();
    let mut ss_buf = [0u8; 37];
    ss_buf[..33].copy_from_slice(&ecdh.serialize());
    ss_buf[33..37].copy_from_slice(&0u32.to_be_bytes());
    let t_0 = tagged_hash(b"BIP0352/SharedSecret", &ss_buf);
    let expected_pk = PublicKey::from_slice(official_addr.spend_pubkey())
        .unwrap()
        .combine(&PublicKey::from_secret_key(
            SECP256K1,
            &SecretKey::from_slice(&t_0).unwrap(),
        ))
        .unwrap();
    assert_eq!(
        outputs[0].output_pubkey,
        expected_pk.x_only_public_key().0.serialize()
    );

    // LightScanner with official b_scan + B_spend detects the payment
    let light = LightScanner::new(&b_scan, official_addr.spend_pubkey()).unwrap();
    assert!(light
        .check_output(&outputs[0].output_pubkey, &[a_pub], &outpoints)
        .unwrap());

    // Full SilentPaymentScanner with known (b_scan, b_spend) recovers exact spending key
    let b_spend = [0x93u8; 32];
    let spend_pk = PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&b_spend).unwrap())
        .serialize();
    let full_addr =
        SilentPaymentAddress::from_bytes(*official_addr.scan_pubkey(), spend_pk, Network::Mainnet)
            .unwrap();
    let full_outs = create_outputs(&[a_priv], &outpoints, &[full_addr]).unwrap();
    let scanner = SilentPaymentScanner::new(&b_scan, &b_spend).unwrap();
    let detected = scanner
        .scan(&[full_outs[0].output_pubkey], &[a_pub], &outpoints)
        .unwrap();
    assert_eq!(detected.len(), 1);
    let recovered_pk = PublicKey::from_secret_key(
        SECP256K1,
        &SecretKey::from_slice(&detected[0].spending_key).unwrap(),
    );
    assert_eq!(
        recovered_pk.x_only_public_key().0.serialize(),
        full_outs[0].output_pubkey
    );
}

#[test]
fn bip352_outpoint_sorting_uses_le_vout_and_groups_by_b_scan() {
    let b_scan = [0x11u8; 32];
    let b_spend = [0x22u8; 32];
    let a_priv = [0x33u8; 32];

    let scan_pk =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&b_scan).unwrap()).serialize();
    let spend_pk = PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&b_spend).unwrap())
        .serialize();
    let a_pub =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&a_priv).unwrap()).serialize();

    let base_addr = SilentPaymentAddress::from_bytes(scan_pk, spend_pk, Network::Mainnet).unwrap();
    let labeled_addr = base_addr.create_labeled(&b_scan, 1).unwrap();

    // vout=256 has LE bytes [0x00, 0x01, 0x00, 0x00] which sorts BEFORE vout=1 [0x01, 0x00, 0x00, 0x00]!
    let same_txid = [0xAAu8; 32];
    let outpoints_both = vec![(same_txid, 1u32), (same_txid, 256u32)];
    let outpoints_smallest_only = vec![(same_txid, 256u32)];

    let outs_both = create_outputs(
        &[a_priv],
        &outpoints_both,
        &[base_addr.clone(), labeled_addr.clone()],
    )
    .unwrap();
    let outs_smallest = create_outputs(
        &[a_priv],
        &outpoints_smallest_only,
        &[base_addr, labeled_addr],
    )
    .unwrap();

    // Must match smallest LE outpoint (vout=256), NOT integer-smallest (vout=1)
    assert_eq!(outs_both[0].output_pubkey, outs_smallest[0].output_pubkey);
    assert_eq!(outs_both[1].output_pubkey, outs_smallest[1].output_pubkey);
    // Same B_scan MUST increment k: 0 for first, 1 for second
    assert_eq!(outs_both[0].output_index, 0);
    assert_eq!(outs_both[1].output_index, 1);

    // Scanner with label 1 detects BOTH unlabeled (k=0) and labeled (k=1) in reverse order
    let mut scanner = SilentPaymentScanner::new(&b_scan, &b_spend).unwrap();
    scanner.add_label(1);
    let detected = scanner
        .scan(
            &[outs_both[1].output_pubkey, outs_both[0].output_pubkey],
            &[a_pub],
            &outpoints_both,
        )
        .unwrap();
    assert_eq!(detected.len(), 2);
    assert!(detected.iter().any(|d| d.label.is_none()));
    assert!(detected.iter().any(|d| d.label == Some(1)));
}

#[test]
fn bip352_taproot_odd_y_input_key_normalization() {
    // Find a secret key whose public key has odd Y
    let mut odd_sk = [0x01u8; 32];
    loop {
        let sk = SecretKey::from_slice(&odd_sk).unwrap();
        let pk = PublicKey::from_secret_key(SECP256K1, &sk);
        if pk.x_only_public_key().1 == secp256k1::Parity::Odd {
            break;
        }
        odd_sk[31] = odd_sk[31].wrapping_add(1);
    }

    let b_scan = [0x44u8; 32];
    let b_spend = [0x55u8; 32];
    let scan_pk =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&b_scan).unwrap()).serialize();
    let spend_pk = PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&b_spend).unwrap())
        .serialize();
    let addr = SilentPaymentAddress::from_bytes(scan_pk, spend_pk, Network::Mainnet).unwrap();
    let outpoints = vec![([0xBBu8; 32], 0u32)];

    let outs =
        create_outputs_with_inputs(&[InputKey::taproot(odd_sk)], &outpoints, &[addr]).unwrap();

    // Receiver lifts Taproot output key as even-Y compressed pubkey (0x02 || xonly)
    let raw_pk = PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&odd_sk).unwrap());
    let mut even_pk = [0u8; 33];
    even_pk[0] = 0x02;
    even_pk[1..].copy_from_slice(&raw_pk.x_only_public_key().0.serialize());

    let scanner = SilentPaymentScanner::new(&b_scan, &b_spend).unwrap();
    let detected = scanner
        .scan(&[outs[0].output_pubkey], &[even_pk], &outpoints)
        .unwrap();
    assert_eq!(detected.len(), 1);
}
