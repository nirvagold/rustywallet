//! Official SLIP-0039 test vectors from `trezor/python-shamir-mnemonic` (`vectors.json`)
//! plus end-to-end validation, encoding/decoding, and error-case tests.

use bitcoin::bip32::Xpriv as BtcXpriv;
use rustywallet_hd::slip39::{
    combine_mnemonics, generate_mnemonics, recover_ems, split_ems, EncryptedMasterSecret,
    GroupConfig, Slip39, Slip39MultiGroup, Slip39Share,
};
use rustywallet_hd::{ExtendedPrivateKey, HdError, Network};
use sha2::{Digest, Sha256};

const OFFICIAL_VECTORS_JSON: &str = include_str!("data/vectors.json");
const OFFICIAL_VECTORS_SHA256: &str =
    "13ebecebdd869dd2bc2cdf69e7ce3a158cf106cac76c39d17682b1c6cdabbdc4";

#[test]
fn official_vectors_file_sha256_matches_upstream() {
    let digest = Sha256::digest(OFFICIAL_VECTORS_JSON.as_bytes());
    assert_eq!(hex::encode(digest), OFFICIAL_VECTORS_SHA256);
}

#[test]
fn official_slip39_all_test_vectors() {
    let vectors: Vec<(String, Vec<String>, String, String)> =
        serde_json::from_str(OFFICIAL_VECTORS_JSON).expect("valid vectors.json");

    assert_eq!(vectors.len(), 45, "expected 45 official SLIP-0039 vectors");

    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for (description, mnemonics, expected_secret_hex, expected_xprv) in &vectors {
        if !expected_secret_hex.is_empty() {
            valid_count += 1;

            // Every valid share mnemonic must decode and re-encode identically.
            for mnemonic in mnemonics {
                let share = Slip39Share::from_mnemonic(mnemonic)
                    .unwrap_or_else(|e| panic!("failed to decode share in '{description}': {e}"));
                assert_eq!(
                    share.to_mnemonic().as_str(),
                    mnemonic.as_str(),
                    "mnemonic round-trip mismatch in '{description}'"
                );
            }

            // Combine with the official test-vector passphrase "TREZOR".
            let recovered = combine_mnemonics(mnemonics, "TREZOR")
                .unwrap_or_else(|e| panic!("valid vector failed '{description}': {e}"));
            assert_eq!(
                hex::encode(recovered.as_slice()),
                *expected_secret_hex,
                "master secret mismatch in '{description}'"
            );

            // Verify BIP32 master extended private key derivation.
            let master = ExtendedPrivateKey::from_seed(&recovered, Network::Mainnet)
                .unwrap_or_else(|e| panic!("BIP32 from_seed failed in '{description}': {e}"));
            assert_eq!(
                master.to_xprv(),
                *expected_xprv,
                "xprv mismatch in '{description}'"
            );

            // Cross-validate against bitcoin 0.32.
            let btc_master = BtcXpriv::new_master(bitcoin::Network::Bitcoin, &recovered)
                .unwrap_or_else(|e| panic!("bitcoin 0.32 xprv failed in '{description}': {e}"));
            assert_eq!(
                btc_master.to_string(),
                *expected_xprv,
                "bitcoin 0.32 xprv mismatch in '{description}'"
            );

            // Plausible deniability: a different passphrase decrypts to a different master secret.
            let wrong_pass = combine_mnemonics(mnemonics, "WRONG")
                .unwrap_or_else(|e| panic!("different passphrase failed in '{description}': {e}"));
            assert_ne!(
                wrong_pass.as_slice(),
                recovered.as_slice(),
                "different passphrase should yield different secret in '{description}'"
            );
        } else {
            invalid_count += 1;

            let err = combine_mnemonics(mnemonics, "TREZOR").expect_err(&format!(
                "invalid vector unexpectedly succeeded: '{description}'"
            ));

            // Verify exact error category for each official invalid vector description.
            if description.contains("invalid checksum") {
                assert!(
                    matches!(err, HdError::InvalidSlip39Checksum),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("invalid padding") {
                assert!(
                    matches!(err, HdError::InvalidSlip39Padding),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("different identifiers") {
                assert!(
                    matches!(err, HdError::Slip39IdentifierMismatch),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("different iteration exponents")
                || description.contains("mismatching group thresholds")
                || description.contains("mismatching group counts")
                || description.contains("mismatching member thresholds")
            {
                assert!(
                    matches!(err, HdError::Slip39ParameterMismatch(_)),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("greater group threshold than group counts") {
                assert!(
                    matches!(err, HdError::InvalidSlip39GroupThreshold { .. }),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("duplicate member indices") {
                assert!(
                    matches!(err, HdError::DuplicateSlip39ShareIndex(_)),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("invalid digest") {
                assert!(
                    matches!(err, HdError::InvalidSlip39Digest),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("Insufficient")
                || description.contains("insufficient number of members")
                || description.contains("Basic sharing 2-of-3")
            {
                assert!(
                    matches!(err, HdError::InsufficientSlip39Shares { .. }),
                    "'{description}': got {err:?}"
                );
            } else if description.contains("insufficient length")
                || description.contains("invalid master secret length")
            {
                assert!(
                    matches!(err, HdError::InvalidSlip39MnemonicLength(_)),
                    "'{description}': got {err:?}"
                );
            }
        }
    }

    assert_eq!(valid_count, 15, "expected 15 valid official vectors");
    assert_eq!(invalid_count, 30, "expected 30 invalid official vectors");
}

#[test]
fn slip39_single_group_roundtrip_128_256_512_bits() {
    for &secret_len in &[16usize, 32, 64] {
        let secret: Vec<u8> = (0..secret_len)
            .map(|i| (i.wrapping_mul(13) ^ 0x5A) as u8)
            .collect();

        for &extendable in &[true, false] {
            let slip39 = Slip39::new(3, 5)
                .unwrap()
                .with_iteration_exponent(0)
                .unwrap()
                .with_extendable(extendable);
            let mnemonics = slip39
                .split_to_mnemonics(&secret, "my passphrase!")
                .unwrap();
            assert_eq!(mnemonics.len(), 5);

            let expected_words = match secret_len {
                16 => 20,
                32 => 33,
                64 => 59,
                _ => unreachable!(),
            };
            for m in &mnemonics {
                assert_eq!(m.split_whitespace().count(), expected_words);
            }

            // Recover with subset {0, 2, 4} and mixed case / extra whitespace
            let messy: Vec<String> = [0, 2, 4]
                .into_iter()
                .map(|i| format!("  {}  ", mnemonics[i].to_uppercase().replace(' ', "   ")))
                .collect();
            let recovered = Slip39::combine_mnemonics(&messy, "my passphrase!").unwrap();
            assert_eq!(recovered.as_slice(), secret.as_slice());

            // Passing too many shares (4 instead of threshold 3) must fail per SLIP-0039 spec.
            assert!(matches!(
                Slip39::combine_mnemonics(&mnemonics[0..4], "my passphrase!"),
                Err(HdError::WrongSlip39MemberCount {
                    group_index: 0,
                    expected: 3,
                    have: 4
                })
            ));
        }
    }
}

#[test]
fn slip39_multi_group_all_combinations_and_extra_group_rejection() {
    let groups = vec![
        GroupConfig::new(1, 1).unwrap(),
        GroupConfig::new(2, 3).unwrap(),
        GroupConfig::new(3, 5).unwrap(),
    ];
    let secret = [0x99u8; 32];
    let all_mnemonics = generate_mnemonics(2, &groups, &secret, "group-secret", true, 0).unwrap();
    assert_eq!(all_mnemonics.len(), 3);
    assert_eq!(all_mnemonics[0].len(), 1);
    assert_eq!(all_mnemonics[1].len(), 3);
    assert_eq!(all_mnemonics[2].len(), 5);

    // Group 0 (1-of-1) + Group 1 (2-of-3)
    let combo_01 = vec![
        all_mnemonics[0][0].as_str(),
        all_mnemonics[1][0].as_str(),
        all_mnemonics[1][2].as_str(),
    ];
    assert_eq!(
        combine_mnemonics(&combo_01, "group-secret")
            .unwrap()
            .as_slice(),
        &secret
    );

    // Group 0 (1-of-1) + Group 2 (3-of-5)
    let combo_02 = vec![
        all_mnemonics[0][0].as_str(),
        all_mnemonics[2][1].as_str(),
        all_mnemonics[2][3].as_str(),
        all_mnemonics[2][4].as_str(),
    ];
    assert_eq!(
        combine_mnemonics(&combo_02, "group-secret")
            .unwrap()
            .as_slice(),
        &secret
    );

    // Group 1 (2-of-3) + Group 2 (3-of-5)
    let combo_12 = vec![
        all_mnemonics[1][1].as_str(),
        all_mnemonics[1][2].as_str(),
        all_mnemonics[2][0].as_str(),
        all_mnemonics[2][2].as_str(),
        all_mnemonics[2][4].as_str(),
    ];
    assert_eq!(
        combine_mnemonics(&combo_12, "group-secret")
            .unwrap()
            .as_slice(),
        &secret
    );

    // Providing all 3 groups when GT = 2 must be rejected per SLIP-0039 spec.
    let combo_012 = vec![
        all_mnemonics[0][0].as_str(),
        all_mnemonics[1][0].as_str(),
        all_mnemonics[1][1].as_str(),
        all_mnemonics[2][0].as_str(),
        all_mnemonics[2][1].as_str(),
        all_mnemonics[2][2].as_str(),
    ];
    assert!(matches!(
        combine_mnemonics(&combo_012, "group-secret"),
        Err(HdError::WrongSlip39GroupCount {
            expected: 2,
            have: 3
        })
    ));
}

#[test]
fn slip39_1_of_n_groups_allowed_while_1_of_n_members_rejected() {
    // 1-of-3 groups where each group is valid (1-of-1, 2-of-3, 2-of-2) IS valid in SLIP-0039.
    let groups = vec![
        GroupConfig::new(1, 1).unwrap(),
        GroupConfig::new(2, 3).unwrap(),
        GroupConfig::new(2, 2).unwrap(),
    ];
    let multi = Slip39MultiGroup::new(1, groups)
        .unwrap()
        .with_iteration_exponent(0)
        .unwrap();
    let secret = [0x33u8; 16];
    let all = multi.split(&secret).unwrap();

    assert_eq!(
        Slip39MultiGroup::combine(&all[0]).unwrap().as_slice(),
        &secret
    );
    assert_eq!(
        Slip39MultiGroup::combine(&all[1][1..3]).unwrap().as_slice(),
        &secret
    );
    assert_eq!(
        Slip39MultiGroup::combine(&all[2]).unwrap().as_slice(),
        &secret
    );
}

#[test]
fn slip39_forged_share_with_valid_checksum_caught_by_digest() {
    let slip39 = Slip39::new(2, 3)
        .unwrap()
        .with_iteration_exponent(0)
        .unwrap();
    let secret = [0x11u8; 16];
    let shares = slip39.split(&secret).unwrap();

    // Tamper with share 1's value while re-computing a valid RS1024 checksum via Slip39Share::new.
    let mut forged_value = shares[1].share_value().to_vec();
    forged_value[0] ^= 0x01;
    let forged = Slip39Share::new(
        shares[1].identifier(),
        shares[1].extendable(),
        shares[1].iteration_exponent(),
        shares[1].group_index(),
        shares[1].group_threshold(),
        shares[1].group_count(),
        shares[1].member_index(),
        shares[1].member_threshold(),
        forged_value,
    )
    .unwrap();

    // Mnemonic checksum is valid, but member digest MUST fail.
    let forged_mnemonic = forged.to_mnemonic();
    let valid_mnemonic = shares[0].to_mnemonic();
    assert!(Slip39Share::from_mnemonic(&forged_mnemonic).is_ok());
    assert!(matches!(
        combine_mnemonics(&[valid_mnemonic.as_str(), forged_mnemonic.as_str()], ""),
        Err(HdError::InvalidSlip39Digest)
    ));
}

#[test]
fn slip39_group_level_forged_digest_caught() {
    // 2-of-2 groups, each 1-of-1, so member level has no digest (T=1),
    // but group level has GT=2 and MUST detect tampering via group digest.
    let groups = vec![
        GroupConfig::new(1, 1).unwrap(),
        GroupConfig::new(1, 1).unwrap(),
    ];
    let ems = EncryptedMasterSecret::from_master_secret(&[0xABu8; 16], "", 42, true, 0).unwrap();
    let shares = split_ems(2, &groups, &ems).unwrap();

    let mut forged_val = shares[1][0].share_value().to_vec();
    forged_val[5] ^= 0x80;
    let forged = Slip39Share::new(
        shares[1][0].identifier(),
        shares[1][0].extendable(),
        shares[1][0].iteration_exponent(),
        shares[1][0].group_index(),
        shares[1][0].group_threshold(),
        shares[1][0].group_count(),
        shares[1][0].member_index(),
        shares[1][0].member_threshold(),
        forged_val,
    )
    .unwrap();

    assert!(matches!(
        recover_ems(&[shares[0][0].clone(), forged]),
        Err(HdError::InvalidSlip39Digest)
    ));
}

#[test]
fn slip39_rs1024_detects_single_word_substitution_at_every_position() {
    let slip39 = Slip39::new(1, 1)
        .unwrap()
        .with_iteration_exponent(0)
        .unwrap();
    let shares = slip39.split(&[0x55u8; 16]).unwrap();
    let orig_words = shares[0].to_words();
    assert_eq!(orig_words.len(), 20);

    for pos in 0..orig_words.len() {
        let mut modified: Vec<&str> = orig_words.clone();
        modified[pos] = if modified[pos] == "academic" {
            "acid"
        } else {
            "academic"
        };
        let candidate = modified.join(" ");
        assert!(
            Slip39Share::from_mnemonic(&candidate).is_err(),
            "single-word mutation at position {pos} should fail RS1024 verification"
        );
    }
}

#[test]
fn slip39_16_of_16_max_threshold() {
    let slip39 = Slip39::new(16, 16)
        .unwrap()
        .with_iteration_exponent(0)
        .unwrap();
    let secret = [0xCDu8; 32];
    let mnemonics = slip39.split_to_mnemonics(&secret, "max-shares").unwrap();
    assert_eq!(mnemonics.len(), 16);

    let recovered = Slip39::combine_mnemonics(&mnemonics, "max-shares").unwrap();
    assert_eq!(recovered.as_slice(), &secret);

    assert!(matches!(
        Slip39::combine_mnemonics(&mnemonics[0..15], "max-shares"),
        Err(HdError::InsufficientSlip39Shares {
            needed: 16,
            have: 15
        })
    ));
}

#[test]
#[allow(deprecated)]
fn legacy_shamir_module_roundtrip_preserved() {
    use rustywallet_hd::shamir_legacy::{LegacyGroupConfig, LegacyShamir, LegacyShamirMultiGroup};

    let scheme = LegacyShamir::new(2, 3).unwrap();
    let secret = [0x42u8; 32];
    let shares = scheme.split(&secret).unwrap();
    let recovered = LegacyShamir::combine(&shares[0..2]).unwrap();
    assert_eq!(recovered.as_slice(), &secret);

    let groups = vec![
        LegacyGroupConfig::new(2, 3).unwrap(),
        LegacyGroupConfig::new(2, 3).unwrap(),
    ];
    let multi = LegacyShamirMultiGroup::new(2, groups).unwrap();
    let all = multi.split(&secret).unwrap();
    let mut selected = Vec::new();
    selected.extend_from_slice(&all[0][0..2]);
    selected.extend_from_slice(&all[1][0..2]);
    let recovered_multi = LegacyShamirMultiGroup::combine(&selected).unwrap();
    assert_eq!(recovered_multi.as_slice(), &secret);
}
