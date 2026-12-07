//! Comprehensive FROST protocol, threshold, parity, blame, and Taproot tests.

use rustywallet_frost::prelude::*;
use rustywallet_frost::signing::{
    compute_lagrange_coefficient, scalar_add, scalar_inverse, scalar_mul,
};
use secp256k1::{PublicKey, SecretKey, SECP256K1};

fn run_dkg(threshold: usize, num_participants: usize) -> (Vec<KeyPackage>, PublicKeyPackage) {
    let mut participants: Vec<DkgParticipant> = (1..=num_participants as u32)
        .map(|i| {
            DkgParticipant::new(Identifier::new(i).unwrap(), threshold, num_participants).unwrap()
        })
        .collect();

    let r1_packages: Vec<Round1Package> = participants
        .iter_mut()
        .map(|p| p.round1().unwrap())
        .collect();

    for p in &mut participants {
        for pkg in &r1_packages {
            p.receive_round1(pkg.clone()).unwrap();
        }
    }

    let r2_all: Vec<Round2Package> = participants
        .iter()
        .flat_map(|p| p.round2().unwrap())
        .collect();

    for pkg in r2_all {
        let idx = (pkg.receiver.value() - 1) as usize;
        participants[idx].receive_round2(pkg).unwrap();
    }

    let mut key_packages = Vec::with_capacity(num_participants);
    let mut pub_pkg = None;
    for p in &participants {
        let (kp, pkp) = p.finalize().unwrap();
        key_packages.push(kp);
        pub_pkg = Some(pkp);
    }

    (key_packages, pub_pkg.unwrap())
}

fn sign_with_subset(
    key_packages: &[KeyPackage],
    pkp: &PublicKeyPackage,
    subset_indices: &[usize],
    msg: &[u8],
) -> Signature {
    let mut nonces: Vec<SigningNonces> = subset_indices
        .iter()
        .map(|&i| SigningNonces::generate(key_packages[i].signing_share()).unwrap())
        .collect();

    let commitments: Vec<CommitmentShare> = subset_indices
        .iter()
        .zip(nonces.iter())
        .map(|(&i, n)| CommitmentShare::new(key_packages[i].identifier(), n.commitments().unwrap()))
        .collect();

    let shares: Vec<SignatureShare> = subset_indices
        .iter()
        .zip(nonces.iter_mut())
        .map(|(&i, n)| sign(&key_packages[i], n, &commitments, msg).unwrap())
        .collect();

    // Every honest share MUST pass verify_signature_share regardless of R and P parities!
    for share in &shares {
        assert!(
            verify_signature_share(share, &commitments, pkp, msg).unwrap(),
            "honest share from {} failed verify_signature_share",
            share.identifier
        );
    }

    aggregate(&commitments, &shares, pkp, msg).unwrap()
}

#[test]
fn frost_2_of_3_all_subsets_including_non_adjacent_1_and_3() {
    let (kps, pkp) = run_dkg(2, 3);
    let msg = [0x42u8; 32];

    // All three 2-of-3 subsets (subset [0, 2] exercises denominator = 2 -> scalar_inverse(2)!)
    for subset in [[0usize, 1], [0, 2], [1, 2]] {
        let sig = sign_with_subset(&kps, &pkp, &subset, &msg);
        assert!(verify(&sig, pkp.group_public_key(), &msg).unwrap());
        assert!(verify_raw(&sig, &pkp.group_public_key().to_xonly().unwrap(), &msg).unwrap());
    }
}

#[test]
fn frost_3_of_5_multiple_subsets_and_all_parity_combinations() {
    // Run 12 independent DKGs + signings to cover all 4 (R parity, P parity) combinations
    let mut saw_p_even = false;
    let mut saw_p_odd = false;

    for round in 0..12u8 {
        let (kps, pkp) = run_dkg(3, 5);
        let p_pk = PublicKey::from_slice(&pkp.group_public_key().to_bytes()).unwrap();
        match p_pk.x_only_public_key().1 {
            secp256k1::Parity::Even => saw_p_even = true,
            secp256k1::Parity::Odd => saw_p_odd = true,
        }

        let msg = [round.wrapping_add(1); 32];
        // Non-contiguous subset {1, 3, 5}
        let sig = sign_with_subset(&kps, &pkp, &[0, 2, 4], &msg);
        assert!(verify(&sig, pkp.group_public_key(), &msg).unwrap());

        // Also test arbitrary-length message signing & verification
        let long_msg = format!("FROST arbitrary-length message round {round}");
        let sig_long = sign_with_subset(&kps, &pkp, &[1, 2, 4], long_msg.as_bytes());
        assert!(verify(&sig_long, pkp.group_public_key(), long_msg.as_bytes()).unwrap());
        assert!(!verify(&sig_long, pkp.group_public_key(), b"wrong message").unwrap());
    }

    assert!(
        saw_p_even && saw_p_odd,
        "Expected both even and odd group pubkey parities"
    );
}

#[test]
fn frost_malicious_share_blame_and_duplicate_rejection() {
    let (kps, pkp) = run_dkg(2, 3);
    let msg = [0x99u8; 32];

    let mut n1 = SigningNonces::generate(kps[0].signing_share()).unwrap();
    let mut n3 = SigningNonces::generate(kps[2].signing_share()).unwrap();
    let commitments = vec![
        CommitmentShare::new(kps[0].identifier(), n1.commitments().unwrap()),
        CommitmentShare::new(kps[2].identifier(), n3.commitments().unwrap()),
    ];

    let s1 = sign(&kps[0], &mut n1, &commitments, &msg).unwrap();
    let mut bad_s3 = sign(&kps[2], &mut n3, &commitments, &msg).unwrap();
    bad_s3.share[31] ^= 0x01;

    assert!(!verify_signature_share(&bad_s3, &commitments, &pkp, &msg).unwrap());

    // Aggregate MUST reject forged share with MaliciousParticipant naming signer 3
    let err = aggregate(&commitments, &[s1.clone(), bad_s3], &pkp, &msg).unwrap_err();
    assert!(
        matches!(err, FrostError::MaliciousParticipant(ref m) if m.contains('3')),
        "expected blame on participant 3, got {err:?}"
    );

    // Duplicate participant share MUST be rejected
    let dup_err = aggregate(&commitments, &[s1.clone(), s1], &pkp, &msg).unwrap_err();
    assert!(matches!(dup_err, FrostError::DuplicateParticipant(1)));
}

#[test]
fn frost_taproot_tweaked_threshold_signing() {
    let merkle_root = [0xABu8; 32];

    for with_root in [None, Some(&merkle_root)] {
        let (kps, pkp) = run_dkg(2, 3);
        let tweaked_kps: Vec<KeyPackage> = kps
            .iter()
            .map(|kp| kp.tweak_taproot(with_root).unwrap())
            .collect();
        let tweaked_pkp = pkp.tweak_taproot(with_root).unwrap();

        assert_eq!(
            tweaked_kps[0].group_public_key(),
            &tweaked_pkp.group_public_key().to_bytes()
        );

        let sighash = [0x77u8; 32];
        let sig = sign_with_subset(&tweaked_kps, &tweaked_pkp, &[0, 2], &sighash);
        assert!(verify(&sig, tweaked_pkp.group_public_key(), &sighash).unwrap());
        assert!(verify_raw(
            &sig,
            &tweaked_pkp.group_public_key().to_xonly().unwrap(),
            &sighash
        )
        .unwrap());
    }
}

#[test]
fn frost_large_identifier_lagrange_and_secret_reconstruction() {
    // Trusted-dealer polynomial over large u32 IDs (> 100_000, would overflow i64!)
    let secret = SecretKey::new(&mut rand::rngs::OsRng);
    let poly = Polynomial::random(4, &secret.secret_bytes()).unwrap();
    let ids = [
        Identifier::new(100_003).unwrap(),
        Identifier::new(250_007).unwrap(),
        Identifier::new(1_000_009).unwrap(),
        Identifier::new(3_000_017).unwrap(),
    ];

    let mut reconstructed = [0u8; 32];
    for id in &ids {
        let share = poly.evaluate(id).unwrap();
        let lambda = compute_lagrange_coefficient(id, &ids).unwrap();
        let term = scalar_mul(&lambda, &share).unwrap();
        reconstructed = scalar_add(&reconstructed, &term).unwrap();
    }
    assert_eq!(reconstructed, secret.secret_bytes());

    // Sanity check scalar_inverse on random non-zero scalar
    let inv = scalar_inverse(&secret.secret_bytes()).unwrap();
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(scalar_mul(&secret.secret_bytes(), &inv).unwrap(), one);
}

#[test]
fn frost_dkg_rejects_rogue_key_forged_pok() {
    let mut p1 = DkgParticipant::new(Identifier::new(1).unwrap(), 2, 3).unwrap();
    let mut p2 = DkgParticipant::new(Identifier::new(2).unwrap(), 2, 3).unwrap();

    let mut r1 = p1.round1().unwrap();
    // Attacker replaces C_0 with a rogue public key without knowing its discrete log
    let rogue_sk = SecretKey::new(&mut rand::rngs::OsRng);
    r1.commitments[0] = PublicKey::from_secret_key(SECP256K1, &rogue_sk).serialize();

    assert!(!r1.verify_proof_of_knowledge().unwrap());
    assert!(matches!(
        p2.receive_round1(r1),
        Err(FrostError::MaliciousParticipant(_))
    ));
}
