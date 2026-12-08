//! Official BIP86, BIP173, BIP350, P2PKH, P2WPKH, and P2TR address test vectors.

use rustywallet_address::{
    Address, BitcoinAddress, BitcoinAddressType, EthereumAddress, Network, P2PKHAddress,
    P2SHAddress, P2TRAddress, P2WPKHAddress,
};
use rustywallet_keys::private_key::PrivateKey;

#[test]
fn test_p2pkh_bitcoin_wiki_generator_key_1() {
    // Private key = 1 (secp256k1 generator point G)
    let key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap();
    let pubkey = key.public_key();

    // Compressed P2PKH mainnet: 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
    let p2pkh = P2PKHAddress::from_public_key(&pubkey, Network::BitcoinMainnet).unwrap();
    assert_eq!(p2pkh.to_string(), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    assert_eq!(
        hex::encode(p2pkh.hash()),
        "751e76e8199196d454941c45d1b3a323f1433bd6"
    );

    // Compressed P2WPKH mainnet (BIP173): bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
    let p2wpkh = P2WPKHAddress::from_public_key(&pubkey, Network::BitcoinMainnet).unwrap();
    assert_eq!(
        p2wpkh.to_string(),
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
    assert_eq!(
        hex::encode(p2wpkh.hash()),
        "751e76e8199196d454941c45d1b3a323f1433bd6"
    );

    // Compressed P2WPKH testnet (BIP173): tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx
    let p2wpkh_test = P2WPKHAddress::from_public_key(&pubkey, Network::BitcoinTestnet).unwrap();
    assert_eq!(
        p2wpkh_test.to_string(),
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
    );

    // Compressed P2SH-P2WPKH mainnet (BIP49): 3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN
    let p2sh = P2SHAddress::from_public_key_p2wpkh(&pubkey, Network::BitcoinMainnet).unwrap();
    assert_eq!(p2sh.to_string(), "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN");
    assert_eq!(
        hex::encode(P2SHAddress::p2wpkh_redeem_script(&pubkey)),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );
    let parsed_p2sh = P2SHAddress::parse("3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN").unwrap();
    assert_eq!(parsed_p2sh, p2sh);
    assert_eq!(parsed_p2sh.network(), Network::BitcoinMainnet);
}

#[test]
fn test_bip49_official_test_vectors() {
    // Official BIP49 test vector (testnet m/49'/1'/0'/0/0 from "abandon...about"):
    // Private key hex: 0xc9bdb49cfbaedca21c4b1f3a7803c34636b1d7dc55a717132443fc3f4c5867e8
    // Pubkey: 03a1af804ac108a8a51782198c2d034b28bf90c8803f5a53f76276fa69a4eae77f
    // RedeemScript: 001438971f73930f6c141d977ac4fd4a727c854935b3
    // ScriptHash: 336caa13e08b96080a32b5d818d59b4ab3b36742
    // Address: 2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2
    let k_test =
        PrivateKey::from_hex("c9bdb49cfbaedca21c4b1f3a7803c34636b1d7dc55a717132443fc3f4c5867e8")
            .unwrap();
    let pub_test = k_test.public_key();
    assert_eq!(
        hex::encode(P2SHAddress::p2wpkh_redeem_script(&pub_test)),
        "001438971f73930f6c141d977ac4fd4a727c854935b3"
    );
    let addr_test =
        P2SHAddress::from_public_key_p2wpkh(&pub_test, Network::BitcoinTestnet).unwrap();
    assert_eq!(addr_test.to_string(), "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
    assert_eq!(
        hex::encode(addr_test.script_hash()),
        "336caa13e08b96080a32b5d818d59b4ab3b36742"
    );
    let parsed_test = P2SHAddress::parse("2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2").unwrap();
    assert_eq!(parsed_test.network(), Network::BitcoinTestnet);
    assert_eq!(parsed_test.script_hash(), addr_test.script_hash());
}

#[test]
fn test_bip86_official_test_vectors() {
    // Official BIP86 vectors from "abandon...about" (passphrase "")
    // Vector 1: m/86'/0'/0'/0/0
    let k0 =
        PrivateKey::from_hex("41f41d69260df4cf277826a9b65a3717e4eeddbeedf637f212ca096576479361")
            .unwrap();
    let addr0 = P2TRAddress::from_public_key(&k0.public_key(), Network::BitcoinMainnet).unwrap();
    assert_eq!(
        addr0.to_string(),
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );

    // Vector 2: m/86'/0'/0'/0/1
    let k1 =
        PrivateKey::from_hex("86c68ac0ed7df88cbdd08a847c6d639f87d1234d40503abf3ac178ef7ddc05dd")
            .unwrap();
    let addr1 = P2TRAddress::from_public_key(&k1.public_key(), Network::BitcoinMainnet).unwrap();
    assert_eq!(
        addr1.to_string(),
        "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh"
    );

    // Vector 3 (change): m/86'/0'/0'/1/0
    let k_chg =
        PrivateKey::from_hex("6ccbca4a02ac648702dde463d9c1b0d328a4df1e068ef9dc2bc788b33a4f0412")
            .unwrap();
    let addr_chg =
        P2TRAddress::from_public_key(&k_chg.public_key(), Network::BitcoinMainnet).unwrap();
    assert_eq!(
        addr_chg.to_string(),
        "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"
    );
}

#[test]
fn test_bip173_and_bip350_valid_and_invalid_vectors() {
    // Valid BIP173 (Bech32, v0 P2WPKH)
    let valid_v0 = [
        (
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            Network::BitcoinMainnet,
        ),
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::BitcoinMainnet,
        ),
        (
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            Network::BitcoinTestnet,
        ),
    ];
    for (addr, net) in valid_v0 {
        let parsed = P2WPKHAddress::parse(addr).unwrap_or_else(|e| panic!("failed {addr}: {e}"));
        assert_eq!(parsed.network(), net);
        assert!(Address::validate(addr).is_ok());
    }

    // Valid BIP350 (Bech32m, v1 P2TR)
    let valid_v1 = [
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            Network::BitcoinMainnet,
        ),
        (
            "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0",
            Network::BitcoinMainnet,
        ),
        (
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
            Network::BitcoinTestnet,
        ),
    ];
    for (addr, net) in valid_v1 {
        let parsed = P2TRAddress::parse(addr).unwrap_or_else(|e| panic!("failed {addr}: {e}"));
        assert_eq!(parsed.network(), net);
        let unified: BitcoinAddress = addr.parse().unwrap();
        assert_eq!(unified.address_type(), BitcoinAddressType::P2TR);
    }

    // Invalid BIP173 / BIP350 vectors (wrong checksum, Bech32 used for v1, Bech32m used for v0, mixed case)
    let invalid = [
        // BIP350: v1 encoded with legacy Bech32 instead of Bech32m
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        // BIP350: v0 encoded with Bech32m instead of Bech32
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
        // Mixed case
        "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        // Bad checksum
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        // Bad P2PKH checksum
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
    ];
    for bad in invalid {
        assert!(
            Address::validate(bad).is_err(),
            "expected invalid address to be rejected: {bad}"
        );
    }
}

#[test]
fn test_ethereum_eip55_vectors() {
    let valid = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ];
    for addr in valid {
        assert!(EthereumAddress::validate_checksum(addr).is_ok());
        assert!(Address::parse(addr).unwrap().is_ethereum());
    }
}

#[test]
fn test_bip352_silent_payment_bech32m_spec() {
    use rustywallet_address::SilentPaymentAddress;

    let scan_key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap();
    let spend_key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000002")
            .unwrap();

    // Mainnet BIP352 v0: 116 chars starting with "sp1qq"
    let sp_main = SilentPaymentAddress::new(
        &scan_key.public_key(),
        &spend_key.public_key(),
        Network::BitcoinMainnet,
    )
    .unwrap();
    let encoded = sp_main.to_string();
    assert!(encoded.starts_with("sp1qq"), "got {encoded}");
    assert_eq!(
        encoded.len(),
        116,
        "BIP352 mainnet address must be 116 chars"
    );

    // Roundtrip lowercase and uppercase
    assert_eq!(SilentPaymentAddress::parse(&encoded).unwrap(), sp_main);
    assert_eq!(
        SilentPaymentAddress::parse(&encoded.to_uppercase()).unwrap(),
        sp_main
    );

    // Testnet BIP352 v0: 117 chars starting with "tsp1qq"
    let sp_test = SilentPaymentAddress::new(
        &scan_key.public_key(),
        &spend_key.public_key(),
        Network::BitcoinTestnet,
    )
    .unwrap();
    let encoded_test = sp_test.to_string();
    assert!(encoded_test.starts_with("tsp1qq"), "got {encoded_test}");
    assert_eq!(
        encoded_test.len(),
        117,
        "BIP352 testnet address must be 117 chars"
    );
    assert_eq!(SilentPaymentAddress::parse(&encoded_test).unwrap(), sp_test);

    // Corrupted checksum must fail
    let mut bad = encoded.clone();
    let replacement = if bad.ends_with('q') { 'p' } else { 'q' };
    bad.pop();
    bad.push(replacement);
    assert!(SilentPaymentAddress::parse(&bad).is_err());
}
