//! BIP327 (MuSig2) protocol compliance & vector tests.
//!
//! Validates BIP327 key aggregation (including duplicate keys, second-unique-key
//! optimization, and chained plain/x-only tweaks), nonce generation/aggregation
//! (including point-at-infinity cancellation), partial signature verification,
//! and BIP340 Schnorr compatibility.

use rustywallet_musig::adaptor::{
    aggregate_adaptor_signatures_with_msg, create_adaptor_partial_signature, AdaptorSignature,
};
use rustywallet_musig::key_agg::KeyAggContext;
use rustywallet_musig::nonce::{
    compute_nonce_coeff_from_aggnonce, AggregatedNonce, PublicNonce, SecretNonce,
};
use rustywallet_musig::session::{SessionState, SigningSession};
use rustywallet_musig::signing::{
    aggregate_partial_signatures, aggregate_partial_signatures_with_msg,
    create_partial_signature_with_aggnonce, verify_partial_signature, verify_signature,
    verify_signature_slice, PartialSignature,
};
use secp256k1::{PublicKey, SecretKey, SECP256K1};

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn hex33(s: &str) -> [u8; 33] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// Official BIP327 KeyAgg test vectors (`bip-0327/vectors/key_agg_vectors.json`).
#[test]
fn bip327_key_agg_official_vectors() {
    let x1 = hex33("02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9");
    let x2 = hex33("03DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659");
    let x3 = hex33("023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66");

    // Official BIP327 Vector 0: KeyAgg([X1, X2, X3])
    let ctx0 = KeyAggContext::new_unsorted(&[x1, x2, x3]).unwrap();
    assert_eq!(
        hex::encode(ctx0.xonly_pubkey()).to_uppercase(),
        "90539EEDE565F5D054F32CC0C220126889ED1E5D193BAF15AEF344FE59D4610C"
    );

    // Order sensitivity for KeyAgg (unsorted): [X3, X2, X1] != [X1, X2, X3]
    let ctx1 = KeyAggContext::new_unsorted(&[x3, x2, x1]).unwrap();
    assert_ne!(ctx0.xonly_pubkey(), ctx1.xonly_pubkey());
    // Second unique key optimization: in [X3, X2, X1], X2 (index 1) has coeff == 1
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(ctx1.coefficient(1).unwrap(), &one);
    assert_ne!(ctx1.coefficient(0).unwrap(), &one);
    assert_ne!(ctx1.coefficient(2).unwrap(), &one);

    // All duplicates [X1, X1, X1]: no second unique key, so ALL coefficients are equal & != 1
    let ctx2 = KeyAggContext::new_unsorted(&[x1, x1, x1]).unwrap();
    assert_eq!(ctx2.coefficient(0), ctx2.coefficient(1));
    assert_eq!(ctx2.coefficient(1), ctx2.coefficient(2));
    assert_ne!(ctx2.coefficient(0).unwrap(), &one);

    // Duplicates with second unique key [X1, X1, X2, X2]: both X2 occurrences get coeff == 1
    let ctx3 = KeyAggContext::new_unsorted(&[x1, x1, x2, x2]).unwrap();
    assert_eq!(ctx3.coefficient(0), ctx3.coefficient(1));
    assert_ne!(ctx3.coefficient(0).unwrap(), &one);
    assert_eq!(ctx3.coefficient(2).unwrap(), &one);
    assert_eq!(ctx3.coefficient(3).unwrap(), &one);

    // KeySort via KeyAggContext::new matches KeyAgg on lexicographically sorted keys
    let mut sorted = [x1, x2, x3];
    sorted.sort();
    let ctx_sorted = KeyAggContext::new(&[x1, x2, x3]).unwrap();
    let ctx_unsorted_sorted = KeyAggContext::new_unsorted(&sorted).unwrap();
    assert_eq!(
        ctx_sorted.aggregated_pubkey(),
        ctx_unsorted_sorted.aggregated_pubkey()
    );
}

#[test]
fn bip327_nonce_agg_cancels_to_infinity_as_zeros() {
    let sk = SecretKey::from_slice(&[0x11u8; 32]).unwrap();
    let r = PublicKey::from_secret_key(SECP256K1, &sk);
    let neg_r = r.negate(SECP256K1);

    let sk2 = SecretKey::from_slice(&[0x22u8; 32]).unwrap();
    let r2 = PublicKey::from_secret_key(SECP256K1, &sk2);

    let n1 = PublicNonce {
        r1: r.serialize(),
        r2: r2.serialize(),
    };
    let n2 = PublicNonce {
        r1: neg_r.serialize(),
        r2: r2.serialize(),
    };

    // R1_1 + R1_2 == O -> first 33 bytes of aggnonce MUST be all zeros per BIP327
    let aggnonce = AggregatedNonce::aggregate_raw(&[n1.clone(), n2.clone()]).unwrap();
    assert_eq!(&aggnonce[..33], &[0u8; 33]);
    assert_ne!(&aggnonce[33..], &[0u8; 33]);

    // AggregatedNonce::aggregate still succeeds and computes b over the 66-byte aggnonce
    let agg_pk = [0x33u8; 32];
    let msg = [0x44u8; 32];
    let agg = AggregatedNonce::aggregate(&[n1, n2], &agg_pk, &msg).unwrap();
    assert_eq!(agg.to_aggnonce_bytes(), aggnonce);
    assert_eq!(
        agg.nonce_coeff(),
        &compute_nonce_coeff_from_aggnonce(&aggnonce, &agg_pk, &msg)
    );

    // If BOTH R1 and R2 cancel to infinity, BIP327 sets effective R = G
    let n3 = PublicNonce {
        r1: r.serialize(),
        r2: r2.serialize(),
    };
    let n4 = PublicNonce {
        r1: neg_r.serialize(),
        r2: r2.negate(SECP256K1).serialize(),
    };
    let agg_inf = AggregatedNonce::aggregate(&[n3, n4], &agg_pk, &msg).unwrap();
    assert_eq!(agg_inf.to_aggnonce_bytes(), [0u8; 66]);
    assert_eq!(agg_inf.agg_r_xonly, secp256k1::constants::GENERATOR_X);
    assert!(!agg_inf.parity);
}

#[test]
fn bip327_nonce_gen_deterministic_and_arbitrary_msg() {
    let sk = hex32("0000000000000000000000000000000000000000000000000000000000000003");
    let pk =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&sk).unwrap()).serialize();
    let agg_pk = [0xAAu8; 32];
    let aux = [0xBBu8; 32];

    let n1 = SecretNonce::generate_bip327(
        Some(&sk),
        &pk,
        Some(&agg_pk),
        Some(b"arbitrary length BIP327 message"),
        Some(b"extra"),
        &aux,
    )
    .unwrap();
    let n2 = SecretNonce::generate_bip327(
        Some(&sk),
        &pk,
        Some(&agg_pk),
        Some(b"arbitrary length BIP327 message"),
        Some(b"extra"),
        &aux,
    )
    .unwrap();
    assert_eq!(n1.public_nonce().unwrap(), n2.public_nonce().unwrap());

    // Different extra_in changes public nonce
    let n3 = SecretNonce::generate_bip327(
        Some(&sk),
        &pk,
        Some(&agg_pk),
        Some(b"arbitrary length BIP327 message"),
        Some(b"other"),
        &aux,
    )
    .unwrap();
    assert_ne!(n1.public_nonce().unwrap(), n3.public_nonce().unwrap());
}

#[test]
fn bip327_duplicate_keys_full_signing_and_verify() {
    let sk1 = SecretKey::from_slice(&[0x15u8; 32]).unwrap();
    let sk2 = SecretKey::from_slice(&[0x26u8; 32]).unwrap();
    let pk1 = PublicKey::from_secret_key(SECP256K1, &sk1).serialize();
    let pk2 = PublicKey::from_secret_key(SECP256K1, &sk2).serialize();

    // 3-signer weighted setup: [pk1, pk1, pk2]
    let key_agg = KeyAggContext::new_unsorted(&[pk1, pk1, pk2]).unwrap();
    let msg = b"BIP327 duplicate key signing test!";

    let mut n0 = SecretNonce::generate_bip327(
        Some(&sk1.secret_bytes()),
        &pk1,
        Some(key_agg.xonly_pubkey()),
        Some(msg),
        Some(b"0"),
        &[1u8; 32],
    )
    .unwrap();
    let mut n1 = SecretNonce::generate_bip327(
        Some(&sk1.secret_bytes()),
        &pk1,
        Some(key_agg.xonly_pubkey()),
        Some(msg),
        Some(b"1"),
        &[2u8; 32],
    )
    .unwrap();
    let mut n2 = SecretNonce::generate_bip327(
        Some(&sk2.secret_bytes()),
        &pk2,
        Some(key_agg.xonly_pubkey()),
        Some(msg),
        Some(b"2"),
        &[3u8; 32],
    )
    .unwrap();

    let pn0 = n0.public_nonce().unwrap();
    let pn1 = n1.public_nonce().unwrap();
    let pn2 = n2.public_nonce().unwrap();
    let aggnonce =
        AggregatedNonce::aggregate_raw(&[pn0.clone(), pn1.clone(), pn2.clone()]).unwrap();
    let agg = AggregatedNonce::from_aggnonce(&aggnonce, key_agg.xonly_pubkey(), msg).unwrap();

    let p0 = create_partial_signature_with_aggnonce(
        &mut n0,
        &sk1.secret_bytes(),
        &key_agg,
        &agg,
        msg,
        0,
    )
    .unwrap();
    let p1 = create_partial_signature_with_aggnonce(
        &mut n1,
        &sk1.secret_bytes(),
        &key_agg,
        &agg,
        msg,
        1,
    )
    .unwrap();
    let p2 = create_partial_signature_with_aggnonce(
        &mut n2,
        &sk2.secret_bytes(),
        &key_agg,
        &agg,
        msg,
        2,
    )
    .unwrap();

    assert!(verify_partial_signature(&p0, &pn0, &key_agg, &agg, msg).unwrap());
    assert!(verify_partial_signature(&p1, &pn1, &key_agg, &agg, msg).unwrap());
    assert!(verify_partial_signature(&p2, &pn2, &key_agg, &agg, msg).unwrap());

    let sig = aggregate_partial_signatures_with_msg(&[p0, p1, p2], &agg, &key_agg, msg).unwrap();
    assert!(verify_signature_slice(&sig, key_agg.xonly_pubkey(), msg).unwrap());
}

#[test]
fn bip327_session_rejects_forged_partial_signature_and_duplicates() {
    let sk1 = SecretKey::from_slice(&[0x31u8; 32]).unwrap();
    let sk2 = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
    let pk1 = PublicKey::from_secret_key(SECP256K1, &sk1).serialize();
    let pk2 = PublicKey::from_secret_key(SECP256K1, &sk2).serialize();

    let mut key_agg = KeyAggContext::new(&[pk1, pk2]).unwrap();
    key_agg.apply_taproot_tweak(Some(&[0x99u8; 32])).unwrap();
    let msg = [0x55u8; 32];

    let mut session = SigningSession::new(key_agg.clone(), msg);
    let idx1 = key_agg.index_of(&pk1).unwrap();
    let idx2 = key_agg.index_of(&pk2).unwrap();

    let mut n1 = SecretNonce::generate(
        &sk1.secret_bytes(),
        &pk1,
        key_agg.xonly_pubkey(),
        Some(&msg),
        None,
    )
    .unwrap();
    let mut n2 = SecretNonce::generate(
        &sk2.secret_bytes(),
        &pk2,
        key_agg.xonly_pubkey(),
        Some(&msg),
        None,
    )
    .unwrap();

    session.add_nonce(idx1, n1.public_nonce().unwrap()).unwrap();
    session.add_nonce(idx2, n2.public_nonce().unwrap()).unwrap();
    assert_eq!(session.state(), SessionState::ReadyToSign);

    let p1 = session.sign(&mut n1, &sk1.secret_bytes(), idx1).unwrap();
    let p2 = session.sign(&mut n2, &sk2.secret_bytes(), idx2).unwrap();

    // Tampered partial signature MUST be rejected immediately
    let mut forged = p2.clone();
    forged.s[31] ^= 0x01;
    assert!(session.add_partial_signature(forged).is_err());

    // Valid partial signatures accepted
    session.add_partial_signature(p1.clone()).unwrap();
    // Duplicate submission rejected
    assert!(session.add_partial_signature(p1).is_err());

    session.add_partial_signature(p2).unwrap();
    let final_sig = session.aggregate().unwrap();
    assert!(session.verify().unwrap());
    assert!(verify_signature(&final_sig, key_agg.xonly_pubkey(), &msg).unwrap());

    // Reject duplicate signer indices in direct aggregation
    let dummy_dup = [
        PartialSignature {
            s: [1u8; 32],
            signer_index: 0,
        },
        PartialSignature {
            s: [2u8; 32],
            signer_index: 0,
        },
    ];
    assert!(aggregate_partial_signatures(
        &dummy_dup,
        session.aggregated_nonce().unwrap(),
        &key_agg
    )
    .is_err());
}

#[test]
fn bip327_chained_tweaks_and_adaptor_roundtrip() {
    let sk1 = SecretKey::from_slice(&[0x51u8; 32]).unwrap();
    let sk2 = SecretKey::from_slice(&[0x62u8; 32]).unwrap();
    let pk1 = PublicKey::from_secret_key(SECP256K1, &sk1).serialize();
    let pk2 = PublicKey::from_secret_key(SECP256K1, &sk2).serialize();

    let mut key_agg = KeyAggContext::new(&[pk1, pk2]).unwrap();
    // Chain plain, x-only, plain, and Taproot tweaks
    key_agg.apply_tweak(&[0x01u8; 32], false).unwrap();
    key_agg.apply_tweak(&[0x02u8; 32], true).unwrap();
    key_agg.apply_tweak(&[0x03u8; 32], false).unwrap();
    key_agg.apply_taproot_tweak(None).unwrap();

    let adaptor_sk = SecretKey::from_slice(&[0x77u8; 32]).unwrap();
    let adaptor_pt = PublicKey::from_secret_key(SECP256K1, &adaptor_sk).serialize();
    let msg = [0x88u8; 32];

    let mut n1 = SecretNonce::generate(
        &sk1.secret_bytes(),
        &pk1,
        key_agg.xonly_pubkey(),
        Some(&msg),
        None,
    )
    .unwrap();
    let mut n2 = SecretNonce::generate(
        &sk2.secret_bytes(),
        &pk2,
        key_agg.xonly_pubkey(),
        Some(&msg),
        None,
    )
    .unwrap();
    let pns = vec![n1.public_nonce().unwrap(), n2.public_nonce().unwrap()];
    let agg_nonce = AggregatedNonce::aggregate(&pns, key_agg.xonly_pubkey(), &msg).unwrap();

    let idx1 = key_agg.index_of(&pk1).unwrap();
    let idx2 = key_agg.index_of(&pk2).unwrap();

    let p1 = create_adaptor_partial_signature(
        &mut n1,
        &sk1.secret_bytes(),
        &key_agg,
        &agg_nonce,
        &pns,
        &adaptor_pt,
        &msg,
        idx1,
    )
    .unwrap();
    let p2 = create_adaptor_partial_signature(
        &mut n2,
        &sk2.secret_bytes(),
        &key_agg,
        &agg_nonce,
        &pns,
        &adaptor_pt,
        &msg,
        idx2,
    )
    .unwrap();

    let adaptor =
        aggregate_adaptor_signatures_with_msg(&[p1, p2], &agg_nonce, &adaptor_pt, &key_agg, &msg)
            .unwrap();
    assert!(adaptor.verify(key_agg.xonly_pubkey(), &msg).unwrap());

    let encoded = adaptor.to_bytes_with_parity();
    let decoded = AdaptorSignature::from_bytes_with_parity(&encoded).unwrap();
    let final_sig = decoded.complete(&adaptor_sk.secret_bytes()).unwrap();
    assert!(verify_signature(&final_sig, key_agg.xonly_pubkey(), &msg).unwrap());
    assert_eq!(
        decoded.extract_secret(&final_sig).unwrap(),
        adaptor_sk.secret_bytes()
    );

    // Wrong adaptor secret MUST fail completion
    let wrong_sk = [0x78u8; 32];
    assert!(decoded.complete(&wrong_sk).is_err());
}
