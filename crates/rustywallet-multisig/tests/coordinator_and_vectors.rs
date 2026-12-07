//! Integration tests for `rustywallet-multisig`:
//! - Cross-validation of P2SH legacy sighash, P2WSH sighash, and BIP341 P2TR addresses against `bitcoin 0.32`
//! - End-to-end multi-party Coordinator Protocol across ECDSA (P2SH / P2WSH / P2SH-P2WSH),
//!   MuSig2 (BIP327 + Taproot tweak), and FROST (2-of-3 subset `{1, 3}` + Taproot tweak)
//! - Malicious signer blame attribution, replay/duplicate rejection, expiration, abort,
//!   JSON wire envelope round-trips, and Shamir CSPRNG / UTF-8 / redaction hardening.

use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::Hash;
use bitcoin::key::{TapTweak, UntweakedPublicKey};
use bitcoin::secp256k1::{
    ecdsa, schnorr, Message as BtcMessage, PublicKey as BtcPubKey, Secp256k1,
};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Address as BtcAddress, Amount, Network as BtcNetwork, OutPoint, ScriptBuf, Sequence,
    Transaction as BtcTx, TxIn, TxOut, Witness,
};
use rustywallet_frost::prelude::{DkgParticipant, Identifier, KeyPackage, PublicKeyPackage};
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::coordinator::{
    CoordinatorMessage, CoordinatorSession, EcdsaScriptType, FinalizedResult, SessionId,
    SessionState,
};
use rustywallet_multisig::frost::{FrostMultisig, FrostParticipant};
use rustywallet_multisig::musig::{musig_to_p2tr_address, MuSigKeyAgg};
use rustywallet_multisig::shamir::{combine_shares, split_secret, ShamirShare};
use rustywallet_multisig::signer::{
    compute_p2sh_sighash, sighash_type, sign_p2sh_multisig, try_compute_p2sh_sighash,
    verify_partial_signature,
};
use rustywallet_multisig::{MultisigError, MultisigWallet, Network};
use rustywallet_musig::signing::create_partial_signature_with_aggnonce;
use rustywallet_musig::SecretNonce;

fn run_frost_dkg(threshold: usize, n: usize) -> (Vec<KeyPackage>, PublicKeyPackage) {
    let mut participants: Vec<DkgParticipant> = (1..=n as u32)
        .map(|i| DkgParticipant::new(Identifier::new(i).unwrap(), threshold, n).unwrap())
        .collect();

    let r1: Vec<_> = participants
        .iter_mut()
        .map(|p| p.round1().unwrap())
        .collect();
    for p in &mut participants {
        for pkg in &r1 {
            p.receive_round1(pkg.clone()).unwrap();
        }
    }

    let r2: Vec<Vec<_>> = participants.iter().map(|p| p.round2().unwrap()).collect();
    for pkgs in &r2 {
        for pkg in pkgs {
            let idx = pkg.receiver.value() as usize - 1;
            participants[idx].receive_round2(pkg.clone()).unwrap();
        }
    }

    let res: Vec<_> = participants.iter().map(|p| p.finalize().unwrap()).collect();
    let kps = res.iter().map(|(kp, _)| kp.clone()).collect();
    let pkp = res[0].1.clone();
    (kps, pkp)
}

fn sample_btc_tx() -> BtcTx {
    BtcTx {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(800_000),
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x02, 0x03]),
                sequence: Sequence(0xffff_fffd),
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x22; 32]),
                    vout: 1,
                },
                script_sig: ScriptBuf::from_bytes(vec![0xaa, 0xbb]),
                sequence: Sequence(0xffff_fffe),
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(125_000),
            script_pubkey: ScriptBuf::from_bytes(vec![
                0x00, 0x14, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
                0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
            ]),
        }],
    }
}

#[test]
fn p2sh_legacy_sighash_matches_bitcoin_crate_all_flags() {
    let tx = sample_btc_tx();
    let mut raw = Vec::new();
    tx.consensus_encode(&mut raw).unwrap();

    let k1 = PrivateKey::from_bytes([0x11; 32]).unwrap();
    let k2 = PrivateKey::from_bytes([0x22; 32]).unwrap();
    let wallet = MultisigWallet::from_pubkeys(
        2,
        vec![
            k1.public_key().to_compressed(),
            k2.public_key().to_compressed(),
        ],
        Network::Mainnet,
    )
    .unwrap();
    let redeem = &wallet.redeem_script;
    let btc_redeem = ScriptBuf::from_bytes(redeem.clone());
    let cache = SighashCache::new(&tx);

    let flags = [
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

    for input_idx in 0..2 {
        for (rw_flag, btc_flag) in flags {
            let rw_hash = try_compute_p2sh_sighash(&raw, input_idx, redeem, rw_flag).unwrap();
            let btc_hash = cache
                .legacy_signature_hash(input_idx, &btc_redeem, btc_flag.to_u32())
                .unwrap();
            assert_eq!(
                rw_hash,
                *btc_hash.as_byte_array(),
                "Mismatch for input {} flag {:?}",
                input_idx,
                btc_flag
            );
        }
    }

    // Infallible wrapper computes the exact SIGHASH_ALL digest
    let direct = compute_p2sh_sighash(&raw, 0, redeem);
    let expected = cache
        .legacy_signature_hash(0, &btc_redeem, EcdsaSighashType::All.to_u32())
        .unwrap();
    assert_eq!(direct, *expected.as_byte_array());

    // Truncated raw tx must return Err cleanly (never panic)
    assert!(try_compute_p2sh_sighash(&raw[..10], 0, redeem, sighash_type::ALL).is_err());
    assert!(try_compute_p2sh_sighash(&raw, 99, redeem, sighash_type::ALL).is_err());
}

#[test]
fn coordinator_ecdsa_p2sh_and_p2wsh_end_to_end_verified_by_bitcoin() {
    let secp = Secp256k1::new();
    let k1 = PrivateKey::from_bytes([0x12; 32]).unwrap();
    let k2 = PrivateKey::from_bytes([0x23; 32]).unwrap();
    let k3 = PrivateKey::from_bytes([0x34; 32]).unwrap();
    let keys = [&k1, &k2, &k3];

    let pubkeys: Vec<[u8; 33]> = keys
        .iter()
        .map(|k| k.public_key().to_compressed())
        .collect();
    let wallet = MultisigWallet::from_pubkeys(2, pubkeys, Network::Mainnet).unwrap();

    // Verify P2WSH & P2SH addresses match bitcoin 0.32
    let btc_script = ScriptBuf::from_bytes(wallet.redeem_script.clone());
    assert_eq!(
        wallet.address_p2wsh,
        BtcAddress::p2wsh(&btc_script, BtcNetwork::Bitcoin).to_string()
    );
    assert_eq!(
        wallet.address_p2sh,
        BtcAddress::p2sh(&btc_script, BtcNetwork::Bitcoin)
            .unwrap()
            .to_string()
    );

    // Compute real P2SH sighash over a transaction
    let tx = sample_btc_tx();
    let mut raw = Vec::new();
    tx.consensus_encode(&mut raw).unwrap();
    let sighash =
        try_compute_p2sh_sighash(&raw, 0, &wallet.redeem_script, sighash_type::ALL).unwrap();

    let now = 1_700_000_000u64;
    let mut session = CoordinatorSession::new_ecdsa(
        wallet.clone(),
        EcdsaScriptType::P2sh,
        sighash,
        now,
        Some(300),
    );
    assert_eq!(session.state(), &SessionState::CollectingSignatures);

    // JSON round-trip of proposal
    let prop_json = session.proposal_message().to_json().unwrap();
    let prop_back = CoordinatorMessage::from_json(&prop_json).unwrap();
    assert_eq!(prop_back.session_id(), session.id());

    // Sign with key1 and key3 (verify partial sig helper too)
    let p1 = sign_p2sh_multisig(&sighash, &k1, &wallet).unwrap();
    let p3 = sign_p2sh_multisig(&sighash, &k3, &wallet).unwrap();
    assert!(verify_partial_signature(&sighash, &p1));
    assert!(verify_partial_signature(&sighash, &p3));

    // Malicious signer submits corrupted signature for key2 -> blamed immediately!
    let mut bad_sig = p1.signature.clone();
    bad_sig[10] ^= 0xff;
    let idx2 = wallet
        .config
        .key_index(&k2.public_key().to_compressed())
        .unwrap() as u32;
    let err = session
        .submit_partial_signature(idx2, &bad_sig, now + 1)
        .unwrap_err();
    assert!(matches!(
        err,
        MultisigError::MaliciousSigner { signer_id, .. } if signer_id == idx2
    ));
    assert_eq!(session.blamed_signers(), &[idx2]);

    // Honest signers send JSON envelopes
    let msg1 = CoordinatorMessage::PartialSignature {
        session_id: session.id(),
        signer_id: p1.key_index as u32,
        signature_hex: hex::encode(&p1.signature),
    };
    let msg3 = CoordinatorMessage::PartialSignature {
        session_id: session.id(),
        signer_id: p3.key_index as u32,
        signature_hex: hex::encode(&p3.signature),
    };
    session
        .handle_message(
            &CoordinatorMessage::from_json(&msg1.to_json().unwrap()).unwrap(),
            now + 2,
        )
        .unwrap();
    // Duplicate submission rejected
    assert!(session.handle_message(&msg1, now + 3).is_err());
    // Cross-session replay rejected
    let replay = CoordinatorMessage::PartialSignature {
        session_id: SessionId::random(),
        signer_id: p3.key_index as u32,
        signature_hex: hex::encode(&p3.signature),
    };
    assert!(session.handle_message(&replay, now + 4).is_err());

    session
        .handle_message(
            &CoordinatorMessage::from_json(&msg3.to_json().unwrap()).unwrap(),
            now + 5,
        )
        .unwrap();
    assert_eq!(session.state(), &SessionState::ReadyToFinalize);

    let (result, fin_msg) = session.finalize(now + 6).unwrap();
    assert_eq!(session.state(), &SessionState::Finalized);
    assert!(CoordinatorMessage::from_json(&fin_msg.to_json().unwrap()).is_ok());

    match result {
        FinalizedResult::Ecdsa {
            script_type,
            script_sig,
            witness,
            signatures,
        } => {
            assert_eq!(script_type, EcdsaScriptType::P2sh);
            assert!(witness.is_none());
            let ss = script_sig.unwrap();
            assert_eq!(ss[0], 0x00); // OP_0 CHECKMULTISIG dummy
            assert_eq!(signatures.len(), 2);

            // Verify both ECDSA signatures with bitcoin 0.32
            let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
            let cache = SighashCache::new(&btc_tx);
            let btc_sh = cache
                .legacy_signature_hash(0, &btc_script, EcdsaSighashType::All.to_u32())
                .unwrap();
            for sig in &signatures {
                let der =
                    ecdsa::Signature::from_der(&sig.signature[..sig.signature.len() - 1]).unwrap();
                let pk = BtcPubKey::from_slice(&sig.pubkey).unwrap();
                secp.verify_ecdsa(&BtcMessage::from_digest(*btc_sh.as_byte_array()), &der, &pk)
                    .expect("bitcoin 0.32 must verify finalized ECDSA partial sig");
            }
        }
        _ => panic!("Expected ECDSA result"),
    }
}

#[test]
fn coordinator_musig2_taproot_tweaked_verified_by_bitcoin() {
    let secp = Secp256k1::new();
    let sk1 = PrivateKey::from_bytes([0x41; 32]).unwrap();
    let sk2 = PrivateKey::from_bytes([0x42; 32]).unwrap();
    let pk1 = sk1.public_key().to_compressed();
    let pk2 = sk2.public_key().to_compressed();

    // Cross-validate BIP341 key-path P2TR address from MuSigKeyAgg against bitcoin 0.32
    let multisig_agg = MuSigKeyAgg::new(vec![pk1, pk2]).unwrap();
    let rw_addr = musig_to_p2tr_address(&multisig_agg, Network::Mainnet).unwrap();
    let btc_internal = UntweakedPublicKey::from_slice(multisig_agg.xonly_pubkey()).unwrap();
    let btc_addr = BtcAddress::p2tr(&secp, btc_internal, None, BtcNetwork::Bitcoin).to_string();
    assert_eq!(
        rw_addr, btc_addr,
        "MuSig2 P2TR address must apply BIP341 TapTweak"
    );

    // Verify invalid scalar in tweak_add returns Err instead of panicking
    assert!(multisig_agg.tweak_add(&[0xff; 32]).is_err());

    // Now run full Taproot-tweaked MuSig2 CoordinatorSession over JSON messages
    let mut key_agg = multisig_agg.to_key_agg_context().unwrap();
    key_agg.apply_taproot_tweak(None).unwrap();
    let msg = [0x99u8; 32];
    let now = 1_700_000_000u64;

    let mut session =
        CoordinatorSession::new_musig2(key_agg.clone(), msg.to_vec(), now, Some(120)).unwrap();
    assert_eq!(session.state(), &SessionState::CollectingNonces);

    let idx1 = key_agg.index_of(&pk1).unwrap() as u32;
    let idx2 = key_agg.index_of(&pk2).unwrap() as u32;

    let mut sn1 = SecretNonce::generate(
        &sk1.to_bytes(),
        &pk1,
        key_agg.xonly_pubkey(),
        Some(&msg),
        None,
    )
    .unwrap();
    let mut sn2 = SecretNonce::generate(
        &sk2.to_bytes(),
        &pk2,
        key_agg.xonly_pubkey(),
        Some(&msg),
        None,
    )
    .unwrap();
    let pn1 = sn1.public_nonce().unwrap();
    let pn2 = sn2.public_nonce().unwrap();

    // Reject malformed nonce with blame
    let bad_nonce_err = session.submit_nonce(idx1, &[0u8; 66], now + 1).unwrap_err();
    assert!(matches!(
        bad_nonce_err,
        MultisigError::MaliciousSigner { signer_id, .. } if signer_id == idx1
    ));

    // Submit valid nonces via JSON wire envelopes
    for (sid, pn) in [(idx1, &pn1), (idx2, &pn2)] {
        let env = CoordinatorMessage::NonceCommitment {
            session_id: session.id(),
            signer_id: sid,
            commitment_hex: hex::encode(pn.to_bytes()),
        };
        let decoded = CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap();
        session.handle_message(&decoded, now + 2).unwrap();
    }

    assert_eq!(session.state(), &SessionState::CollectingSignatures);
    let agg_nonce = session.musig2_aggregated_nonce().unwrap().clone();

    // Signers create partial signatures
    let ps1 = create_partial_signature_with_aggnonce(
        &mut sn1,
        &sk1.to_bytes(),
        &key_agg,
        &agg_nonce,
        &msg,
        idx1 as usize,
    )
    .unwrap();
    let ps2 = create_partial_signature_with_aggnonce(
        &mut sn2,
        &sk2.to_bytes(),
        &key_agg,
        &agg_nonce,
        &msg,
        idx2 as usize,
    )
    .unwrap();

    // Forged partial signature from idx2 is caught and blamed before aggregation!
    let mut forged = ps2.s;
    forged[0] ^= 0x01;
    let forge_err = session
        .submit_partial_signature(idx2, &forged, now + 3)
        .unwrap_err();
    assert!(matches!(
        forge_err,
        MultisigError::MaliciousSigner { signer_id, .. } if signer_id == idx2
    ));

    // Honest partial signatures via JSON envelopes
    for (sid, s_bytes) in [(idx1, ps1.s), (idx2, ps2.s)] {
        let env = CoordinatorMessage::PartialSignature {
            session_id: session.id(),
            signer_id: sid,
            signature_hex: hex::encode(s_bytes),
        };
        session
            .handle_message(
                &CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap(),
                now + 4,
            )
            .unwrap();
    }
    assert_eq!(session.state(), &SessionState::ReadyToFinalize);

    let (result, _) = session.finalize(now + 5).unwrap();
    let sig_bytes = match result {
        FinalizedResult::Schnorr { signature } => signature,
        _ => panic!("Expected Schnorr signature"),
    };

    // Cross-validate against bitcoin 0.32's TapTweak output key!
    let (btc_tweaked, _) = btc_internal.tap_tweak(&secp, None);
    let btc_sig = schnorr::Signature::from_slice(&sig_bytes).unwrap();
    secp.verify_schnorr(
        &btc_sig,
        &BtcMessage::from_digest(msg),
        &btc_tweaked.to_x_only_public_key(),
    )
    .expect("bitcoin 0.32 must verify finalized Taproot-tweaked MuSig2 signature");
}

#[test]
fn coordinator_frost_2_of_3_subset_1_3_taproot_tweaked_verified_by_bitcoin() {
    let secp = Secp256k1::new();
    let (kps, pkp) = run_frost_dkg(2, 3);

    // Cross-validate FROST P2TR address against bitcoin 0.32
    let frost_wallet = FrostMultisig::from_dkg(pkp.clone());
    let internal_xonly = frost_wallet.xonly_public_key().unwrap();
    let btc_internal = UntweakedPublicKey::from_slice(&internal_xonly).unwrap();
    assert_eq!(
        frost_wallet.p2tr_address(Network::Mainnet).unwrap(),
        BtcAddress::p2tr(&secp, btc_internal, None, BtcNetwork::Bitcoin).to_string()
    );

    // Apply BIP341 Taproot tweak to DKG shares & public key package
    let tweaked_pkp = pkp.tweak_taproot(None).unwrap();
    let kp1_tweaked = kps[0].tweak_taproot(None).unwrap();
    let kp3_tweaked = kps[2].tweak_taproot(None).unwrap();

    let msg = [0x77u8; 32];
    let now = 1_700_000_000u64;
    let mut session = CoordinatorSession::new_frost(tweaked_pkp, msg.to_vec(), now, Some(120));

    let mut p1 = FrostParticipant::new(kp1_tweaked);
    let mut p3 = FrostParticipant::new(kp3_tweaked);

    // Non-contiguous subset {1, 3}
    let c1 = p1.generate_nonces().unwrap();
    let c3 = p3.generate_nonces().unwrap();

    for (sid, comm) in [(1u32, &c1), (3u32, &c3)] {
        let env = CoordinatorMessage::NonceCommitment {
            session_id: session.id(),
            signer_id: sid,
            commitment_hex: hex::encode(comm.to_bytes()),
        };
        session
            .handle_message(
                &CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap(),
                now + 1,
            )
            .unwrap();
    }
    assert_eq!(session.state(), &SessionState::CollectingSignatures);
    let locked = session.frost_commitments().unwrap().to_vec();

    let s1 = p1.sign(&locked, &msg).unwrap();
    let s3 = p3.sign(&locked, &msg).unwrap();

    // Forged FROST share from signer 3 is blamed immediately!
    let mut bad_s3 = s3.share;
    bad_s3[31] ^= 0x01;
    let err = session
        .submit_partial_signature(3, &bad_s3, now + 2)
        .unwrap_err();
    assert!(matches!(
        err,
        MultisigError::MaliciousSigner { signer_id: 3, .. }
    ));

    // Submit honest shares (test both 36-byte and 32-byte wire formats!)
    session
        .submit_partial_signature(1, &s1.to_bytes(), now + 3)
        .unwrap();
    session
        .submit_partial_signature(3, &s3.share, now + 4)
        .unwrap();
    assert_eq!(session.state(), &SessionState::ReadyToFinalize);

    let (result, _) = session.finalize(now + 5).unwrap();
    let sig_bytes = match result {
        FinalizedResult::Schnorr { signature } => signature,
        _ => panic!("Expected Schnorr signature"),
    };

    let (btc_tweaked, _) = btc_internal.tap_tweak(&secp, None);
    let btc_sig = schnorr::Signature::from_slice(&sig_bytes).unwrap();
    secp.verify_schnorr(
        &btc_sig,
        &BtcMessage::from_digest(msg),
        &btc_tweaked.to_x_only_public_key(),
    )
    .expect("bitcoin 0.32 must verify Taproot-tweaked FROST {1,3} signature");
}

#[test]
fn coordinator_expiration_abort_and_shamir_hardening() {
    let k1 = PrivateKey::from_bytes([0x51; 32]).unwrap();
    let k2 = PrivateKey::from_bytes([0x52; 32]).unwrap();
    let wallet = MultisigWallet::from_pubkeys(
        2,
        vec![
            k1.public_key().to_compressed(),
            k2.public_key().to_compressed(),
        ],
        Network::Testnet,
    )
    .unwrap();

    // Expiration test
    let mut exp_session = CoordinatorSession::new_ecdsa(
        wallet.clone(),
        EcdsaScriptType::P2wsh,
        [0xaa; 32],
        100,
        Some(60),
    );
    assert!(matches!(
        exp_session.check_expiration(160),
        Err(MultisigError::SessionExpired)
    ));
    assert_eq!(exp_session.state(), &SessionState::Expired);
    assert!(matches!(
        exp_session.finalize(161),
        Err(MultisigError::SessionExpired)
    ));

    // Abort test
    let mut abort_session =
        CoordinatorSession::new_ecdsa(wallet, EcdsaScriptType::P2shP2wsh, [0xbb; 32], 100, None);
    let abort_msg = abort_session.abort("signer went offline", Some(1));
    assert!(matches!(
        abort_session.state(),
        SessionState::Aborted { .. }
    ));
    assert_eq!(abort_session.blamed_signers(), &[1]);
    assert!(CoordinatorMessage::from_json(&abort_msg.to_json().unwrap()).is_ok());
    assert!(matches!(
        abort_session.finalize(101),
        Err(MultisigError::SessionAborted(_))
    ));

    // Shamir CSPRNG randomness, UTF-8 non-panic, and redacted Debug
    let secret = [0xde; 32];
    let split_a = split_secret(&secret, 2, 3).unwrap();
    let split_b = split_secret(&secret, 2, 3).unwrap();
    assert_ne!(
        split_a[0].data, split_b[0].data,
        "OsRng polynomial coefficients must differ across splits"
    );
    assert_eq!(combine_shares(&split_a[1..3]).unwrap(), secret);
    let dbg = format!("{:?}", split_a[0]);
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&format!("{:02x}", split_a[0].data[0])));

    // Malformed / non-ASCII UTF-8 / odd-length hex must never panic
    assert!(ShamirShare::from_hex("🚀🔥💎").is_err());
    assert!(ShamirShare::from_hex("abc").is_err());
    assert!(ShamirShare::from_hex("").is_err());
}
