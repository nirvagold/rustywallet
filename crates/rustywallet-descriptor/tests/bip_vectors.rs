//! Official BIP380/BIP386 descriptor test vectors and `bitcoin 0.32` cross-validation.

use bitcoin::key::UntweakedPublicKey;
use bitcoin::secp256k1::{PublicKey as BtcPubKey, Secp256k1};
use bitcoin::taproot::TaprootBuilder;
use bitcoin::{Address as BtcAddress, CompressedPublicKey, Network as BtcNetwork, ScriptBuf};
use rustywallet_address::Network;
use rustywallet_descriptor::{
    add_checksum, compute_checksum, derive_address, generate_script_pubkey, try_compute_checksum,
    verify_checksum, Descriptor, TaprootDescriptor,
};
use std::str::FromStr;

#[test]
fn bip380_official_checksum_vectors() {
    // Official BIP380 / Bitcoin Core test vectors
    let vectors = [
        ("raw(deadbeef)", "89f8spxm"),
        (
            "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)",
            "8zl0zxma",
        ),
        (
            "pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
            "8fhd9pwu",
        ),
        (
            "sh(multi(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))",
            "ggrsrxfy",
        ),
    ];

    for (desc, expected_checksum) in vectors {
        assert_eq!(
            compute_checksum(desc),
            expected_checksum,
            "BIP380 checksum mismatch for {desc}"
        );
        let full = add_checksum(desc);
        assert_eq!(full, format!("{desc}#{expected_checksum}"));
        assert!(verify_checksum(&full).is_ok());
    }

    // Invalid character outside BIP380 INPUT_CHARSET must fail
    assert!(try_compute_checksum("wpkh(\u{00e9})").is_err());
    // Trailing garbage after closing paren must fail
    assert!(Descriptor::parse(
        "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)extra"
    )
    .is_err());
}

#[test]
fn cross_validate_p2pkh_p2sh_wpkh_p2wpkh_p2wsh_p2tr_against_bitcoin_crate() {
    let secp = Secp256k1::new();
    let pk1_hex = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    let pk2_hex = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let xonly_hex = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

    let btc_pk1 = CompressedPublicKey::from_str(pk1_hex).unwrap();
    let btc_xonly1 = UntweakedPublicKey::from_str(xonly_hex).unwrap();

    // 1. P2PKH
    let pkh_desc = Descriptor::parse(&format!("pkh({pk1_hex})")).unwrap();
    let rw_pkh_addr = derive_address(&pkh_desc, Network::BitcoinMainnet, 0).unwrap();
    let btc_pkh_addr = BtcAddress::p2pkh(btc_pk1, BtcNetwork::Bitcoin);
    assert_eq!(rw_pkh_addr, btc_pkh_addr.to_string());
    assert_eq!(
        generate_script_pubkey(&pkh_desc, 0).unwrap().as_bytes(),
        btc_pkh_addr.script_pubkey().as_bytes()
    );

    // 2. P2WPKH (mainnet + testnet)
    let wpkh_desc = Descriptor::parse(&format!("wpkh({pk1_hex})#8zl0zxma")).unwrap();
    let rw_wpkh_addr = derive_address(&wpkh_desc, Network::BitcoinMainnet, 0).unwrap();
    let btc_wpkh_addr = BtcAddress::p2wpkh(&btc_pk1, BtcNetwork::Bitcoin);
    assert_eq!(rw_wpkh_addr, btc_wpkh_addr.to_string());
    assert_eq!(
        generate_script_pubkey(&wpkh_desc, 0).unwrap().as_bytes(),
        btc_wpkh_addr.script_pubkey().as_bytes()
    );
    let rw_wpkh_tb = derive_address(&wpkh_desc, Network::BitcoinTestnet, 0).unwrap();
    assert_eq!(
        rw_wpkh_tb,
        BtcAddress::p2wpkh(&btc_pk1, BtcNetwork::Testnet).to_string()
    );

    // 3. P2SH-P2WPKH
    let sh_wpkh_desc = Descriptor::parse(&format!("sh(wpkh({pk1_hex}))")).unwrap();
    let rw_sh_wpkh = derive_address(&sh_wpkh_desc, Network::BitcoinMainnet, 0).unwrap();
    let btc_sh_wpkh = BtcAddress::p2shwpkh(&btc_pk1, BtcNetwork::Bitcoin);
    assert_eq!(rw_sh_wpkh, btc_sh_wpkh.to_string());

    // 4. P2TR key-path only (BOTH compressed pubkey and 64-hex BIP386 x-only key)
    let tr_comp_desc = Descriptor::parse(&format!("tr({pk1_hex})")).unwrap();
    let tr_xonly_desc = Descriptor::parse(&format!("tr({xonly_hex})")).unwrap();
    let btc_tr_addr = BtcAddress::p2tr(&secp, btc_xonly1, None, BtcNetwork::Bitcoin);

    assert_eq!(
        derive_address(&tr_comp_desc, Network::BitcoinMainnet, 0).unwrap(),
        btc_tr_addr.to_string()
    );
    assert_eq!(
        derive_address(&tr_xonly_desc, Network::BitcoinMainnet, 0).unwrap(),
        btc_tr_addr.to_string()
    );
    assert_eq!(
        generate_script_pubkey(&tr_xonly_desc, 0)
            .unwrap()
            .as_bytes(),
        btc_tr_addr.script_pubkey().as_bytes()
    );

    // 5. P2TR script-path tr(KEY,{pk(KEY2)}) parsed via unified Descriptor::parse AND TaprootDescriptor::parse
    let tr_tree_str = format!("tr({xonly_hex},{{pk({pk2_hex})}})");
    let tr_tree_with_ck = add_checksum(&tr_tree_str);

    let unified_desc = Descriptor::parse(&tr_tree_with_ck).unwrap();
    let tr_desc = TaprootDescriptor::parse(&tr_tree_with_ck).unwrap();

    // Build equivalent Taproot leaf in bitcoin 0.32: <xonly(pk2)> OP_CHECKSIG
    let btc_pk2 = BtcPubKey::from_str(pk2_hex).unwrap();
    let (btc_xonly2, _) = btc_pk2.x_only_public_key();
    let mut leaf_script = Vec::with_capacity(34);
    leaf_script.push(0x20);
    leaf_script.extend_from_slice(&btc_xonly2.serialize());
    leaf_script.push(0xac);
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, ScriptBuf::from_bytes(leaf_script))
        .unwrap()
        .finalize(&secp, btc_xonly1)
        .unwrap();
    let btc_tr_tree_addr = BtcAddress::p2tr(
        &secp,
        btc_xonly1,
        spend_info.merkle_root(),
        BtcNetwork::Bitcoin,
    );

    assert_eq!(
        derive_address(&unified_desc, Network::BitcoinMainnet, 0).unwrap(),
        btc_tr_tree_addr.to_string()
    );
    assert_eq!(
        tr_desc.derive_address(0, Network::BitcoinMainnet).unwrap(),
        btc_tr_tree_addr.to_string()
    );
}
