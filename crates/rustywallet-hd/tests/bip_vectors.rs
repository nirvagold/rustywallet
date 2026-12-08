//! Official BIP32 & BIP85 test vectors and `bitcoin 0.32` cross-validation.

use bitcoin::bip32::{DerivationPath as BtcPath, Xpriv as BtcXpriv};
use bitcoin::secp256k1::Secp256k1;
use rustywallet_hd::bip85::{language, Bip85};
use rustywallet_hd::slip39::{GroupConfig, Slip39, Slip39MultiGroup, Slip39Share};
use rustywallet_hd::{DerivationPath, ExtendedPrivateKey, HdError, Network};
use std::str::FromStr;

// ============================================================================
// Official BIP32 Test Vectors 1-4
// ============================================================================

#[test]
fn bip32_test_vector_1() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let master = ExtendedPrivateKey::from_seed(&seed, Network::Mainnet).unwrap();

    let cases = [
        (
            "m",
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        ),
        (
            "m/0'",
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
        ),
        (
            "m/0'/1",
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        ),
        (
            "m/0'/1/2'",
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
        ),
        (
            "m/0'/1/2'/2",
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
        ),
        (
            "m/0'/1/2'/2/1000000000",
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
        ),
    ];

    for (path_str, expected_xpub, expected_xprv) in cases {
        let path = DerivationPath::parse(path_str).unwrap();
        let derived = master.derive_path(&path).unwrap();
        assert_eq!(
            derived.to_xprv(),
            expected_xprv,
            "xprv mismatch at {path_str}"
        );
        assert_eq!(
            derived.extended_public_key().to_xpub(),
            expected_xpub,
            "xpub mismatch at {path_str}"
        );
    }
}

#[test]
fn bip32_test_vector_2() {
    let seed = hex::decode(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    )
    .unwrap();
    let master = ExtendedPrivateKey::from_seed(&seed, Network::Mainnet).unwrap();

    let btc_master = BtcXpriv::new_master(bitcoin::Network::Bitcoin, &seed).unwrap();
    let secp = Secp256k1::new();

    let cases = [
        (
            "m/0",
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
        ),
        (
            "m/0/2147483647'",
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
        ),
        (
            "m/0/2147483647'/1/2147483646'/2",
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
        ),
    ];

    for (path_str, expected_xpub, expected_xprv) in cases {
        let path = DerivationPath::parse(path_str).unwrap();
        let derived = master.derive_path(&path).unwrap();
        let btc_path = BtcPath::from_str(path_str).unwrap();
        let btc_derived = btc_master.derive_priv(&secp, &btc_path).unwrap();
        assert_eq!(derived.to_xprv(), btc_derived.to_string());
        assert_eq!(derived.to_xprv(), expected_xprv);
        assert_eq!(derived.extended_public_key().to_xpub(), expected_xpub);
    }
}

#[test]
fn bip32_test_vector_3_and_4() {
    // Vector 3: retention of leading zeros
    let seed3 = hex::decode(
        "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
    )
    .unwrap();
    let master3 = ExtendedPrivateKey::from_seed(&seed3, Network::Mainnet).unwrap();
    let child3 = master3
        .derive_path(&DerivationPath::parse("m/0'").unwrap())
        .unwrap();
    assert_eq!(
        child3.to_xprv(),
        "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"
    );
    assert_eq!(
        child3.extended_public_key().to_xpub(),
        "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"
    );

    // Vector 4: 32-byte seed, retention of leading zeros (cross-validated against bitcoin 0.32)
    let seed4 =
        hex::decode("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678").unwrap();
    let master4 = ExtendedPrivateKey::from_seed(&seed4, Network::Mainnet).unwrap();
    assert_eq!(
        master4.to_xprv(),
        "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv"
    );

    // Cross-validate Vector 4 & BIP44/49/84/86 paths against bitcoin 0.32
    let secp = Secp256k1::new();
    let btc_master = BtcXpriv::new_master(bitcoin::Network::Bitcoin, &seed4).unwrap();
    for path_str in [
        "m",
        "m/0'",
        "m/0'/1'",
        "m/44'/0'/0'/0/0",
        "m/49'/0'/0'/0/1",
        "m/84'/0'/0'/0/2",
        "m/86'/0'/0'/0/3",
    ] {
        let rw_child = master4
            .derive_path(&DerivationPath::parse(path_str).unwrap())
            .unwrap();
        let btc_child = btc_master
            .derive_priv(&secp, &BtcPath::from_str(path_str).unwrap())
            .unwrap();
        assert_eq!(rw_child.to_xprv(), btc_child.to_string(), "at {path_str}");
        assert_eq!(
            rw_child.extended_public_key().to_xpub(),
            bitcoin::bip32::Xpub::from_priv(&secp, &btc_child).to_string(),
            "xpub at {path_str}"
        );
    }
}

#[test]
fn bip32_rejects_out_of_range_seed_lengths() {
    assert!(matches!(
        ExtendedPrivateKey::from_seed(&[0u8; 15], Network::Mainnet),
        Err(HdError::InvalidSeedLength(15))
    ));
    assert!(matches!(
        ExtendedPrivateKey::from_seed(&[0u8; 65], Network::Mainnet),
        Err(HdError::InvalidSeedLength(65))
    ));
    assert!(ExtendedPrivateKey::from_seed(&[0x11u8; 16], Network::Mainnet).is_ok());
    assert!(ExtendedPrivateKey::from_seed(&[0x11u8; 32], Network::Mainnet).is_ok());
    assert!(ExtendedPrivateKey::from_seed(&[0x11u8; 64], Network::Mainnet).is_ok());
}

// ============================================================================
// Official BIP85 Test Vectors
// Reference: https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki
// ============================================================================

#[test]
fn bip85_official_test_vectors() {
    let master = ExtendedPrivateKey::from_xprv(
        "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb",
    )
    .unwrap();
    let bip85 = Bip85::new(master);

    // Vector: m/83696968'/0'/0'
    let raw = bip85
        .derive_entropy(&DerivationPath::parse("m/83696968'/0'/0'").unwrap())
        .unwrap();
    assert_eq!(
        hex::encode(*raw),
        "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7"
    );

    // Vector: BIP39 English 12 words, index 0 (m/83696968'/39'/0'/12'/0')
    let ent12 = bip85
        .derive_mnemonic_entropy(language::ENGLISH, 12, 0)
        .unwrap();
    assert_eq!(hex::encode(&*ent12), "6250b68daf746d12a24d58b4787a714b");

    // Vector: BIP39 English 18 words, index 0 (m/83696968'/39'/0'/18'/0')
    let ent18 = bip85
        .derive_mnemonic_entropy(language::ENGLISH, 18, 0)
        .unwrap();
    assert_eq!(
        hex::encode(&*ent18),
        "938033ed8b12698449d4bbca3c853c66b293ea1b1ce9d9dc"
    );

    // Vector: BIP39 English 24 words, index 0 (m/83696968'/39'/0'/24'/0')
    let ent24 = bip85
        .derive_mnemonic_entropy(language::ENGLISH, 24, 0)
        .unwrap();
    assert_eq!(
        hex::encode(&*ent24),
        "ae131e2312cdc61331542efe0d1077bac5ea803adf24b313a4f0e48e9c51f37f"
    );

    // Vector: HD-Seed WIF, index 0 (m/83696968'/2'/0')
    let wif_ent = bip85.derive_wif_entropy(0).unwrap();
    assert_eq!(
        hex::encode(*wif_ent),
        "7040bb53104f27367f317558e78a994ada7296c6fde36a364e5baf206e502bb1"
    );

    // Vector: XPRV, index 0 (m/83696968'/32'/0')
    // Per BIP85 spec: chain_code = entropy[0..32], private_key = entropy[32..64]
    let xprv_ent = bip85.derive_xprv_entropy(0).unwrap();
    let child_xprv = bip85.derive_child_master(0, Network::Mainnet).unwrap();
    assert_eq!(child_xprv.depth(), 0);
    assert_eq!(child_xprv.chain_code(), &xprv_ent[..32]);
    assert_eq!(
        child_xprv.private_key().unwrap().to_bytes(),
        xprv_ent[32..64]
    );
    let btc_parsed = BtcXpriv::from_str(&child_xprv.to_xprv()).unwrap();
    assert_eq!(btc_parsed.chain_code.as_bytes(), &xprv_ent[..32]);
    assert_eq!(btc_parsed.private_key.secret_bytes(), xprv_ent[32..64]);
    assert_eq!(
        child_xprv.to_xprv(),
        "xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX"
    );

    // Vector: HEX 64 bytes, index 0 (m/83696968'/128169'/64'/0')
    let hex64 = bip85.derive_hex_entropy(64, 0).unwrap();
    assert_eq!(
        hex::encode(&*hex64),
        "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c"
    );
}

// ============================================================================
// SLIP39 Duplicate Index & Length Mismatch Hardening Tests
// ============================================================================

#[test]
fn slip39_rejects_duplicate_and_mismatched_shares() {
    let slip39 = Slip39::new(2, 3)
        .unwrap()
        .with_iteration_exponent(0)
        .unwrap();
    let secret = [0x5au8; 32];
    let shares = slip39.split(&secret).unwrap();

    // Duplicate share must be rejected
    let dup = vec![shares[0].clone(), shares[0].clone()];
    assert!(matches!(
        Slip39::combine(&dup),
        Err(HdError::DuplicateSlip39ShareIndex(0))
    ));

    // Mismatched length share must be rejected
    let short_share = Slip39Share::new(
        shares[0].identifier(),
        shares[0].extendable(),
        shares[0].iteration_exponent(),
        0,
        1,
        1,
        1,
        2,
        vec![0x11; 16],
    )
    .unwrap();
    assert!(matches!(
        Slip39::combine(&[shares[0].clone(), short_share]),
        Err(HdError::Slip39ShareLengthMismatch)
    ));

    // Multi-group duplicate member rejected
    let groups = vec![GroupConfig::new(2, 3).unwrap()];
    let multi = Slip39MultiGroup::new(1, groups)
        .unwrap()
        .with_iteration_exponent(0)
        .unwrap();
    let all = multi.split(&secret).unwrap();
    assert!(matches!(
        Slip39MultiGroup::combine(&[all[0][0].clone(), all[0][0].clone()]),
        Err(HdError::DuplicateSlip39ShareIndex(0))
    ));
}
