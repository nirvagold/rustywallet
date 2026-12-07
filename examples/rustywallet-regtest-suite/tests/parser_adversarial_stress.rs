//! Adversarial parser fuzz & stress suite for `rustywallet`.
//!
//! ALWAYS runs offline (zero `bitcoind` required, completes in < 3 seconds) and
//! bombards every untrusted-input parser across the `rustywallet` ecosystem with
//! thousands of randomized (`proptest`) and curated evil inputs:
//!
//! - Oversized Bitcoin CompactSize/varint OOM traps (`0xff ffff ffff ffff ffff`, `0xfe ffff ffff`)
//! - Truncation at every byte boundary
//! - Duplicate PSBT map keys & BIP174/BIP370 structural violations
//! - Multi-byte UTF-8 / emoji slicing traps & embedded NUL bytes
//! - Deeply nested descriptor parentheses/braces & corrupted checksums
//! - Oversized/malformed BOLT11 invoices, BOLT12 offers, Silent Payment addresses,
//!   WIF/hex/mini-key/BIP38/wallet JSON imports, and BIP78 PayJoin proposals
//!
//! Asserts ZERO panics, ZERO OOMs, and strictly bounded runtime.

use proptest::prelude::*;
use rustywallet_address::{
    Address, EthereumAddress, P2PKHAddress, P2TRAddress, P2WPKHAddress,
    SilentPaymentAddress as AddrSilentPaymentAddress,
};
use rustywallet_coinjoin::PsbtPayJoin;
use rustywallet_descriptor::{parse_key, verify_checksum, Descriptor, TaprootDescriptor};
use rustywallet_import::{
    detect_format, import_any, import_bip38, import_descriptor, import_hex, import_mini_key,
    import_taproot_descriptor, import_wallet_auto, import_wif,
};
use rustywallet_lightning::{Bolt11Invoice, Bolt12Offer, ChannelPoint};
use rustywallet_multisig::signer::{sighash_type, try_compute_p2sh_sighash};
use rustywallet_psbt::{Psbt, TxOut as PsbtTxOut, Witness as PsbtWitness};
use rustywallet_silent::SilentPaymentAddress;
use rustywallet_tx::TxBuilder;
use std::str::FromStr;
use std::time::{Duration, Instant};

/// Generous upper bound per test to catch catastrophic backtracking / OOM hangs
/// while remaining flake-free on busy CI runners.
const MAX_SUITE_DURATION: Duration = Duration::from_secs(10);

fn curated_evil_strings() -> Vec<String> {
    let deep_parens = format!("{}key{}", "sh(".repeat(120), ")".repeat(120));
    let deep_braces = format!("tr(key,{}{})", "{".repeat(120), "}".repeat(120));
    let deep_json = format!("{}{}", "[".repeat(256), "]".repeat(256));
    let long_utf8 = "🚀🔥💎₿⚡".repeat(64);
    let long_hex = "ab".repeat(512);
    let long_bech32 = format!("bc1q{}", "q".repeat(512));

    vec![
        String::new(),
        " ".to_string(),
        "\0\0\0\0".to_string(),
        "\r\n\t".to_string(),
        "🚀".to_string(),
        "🚀🔥💎".to_string(),
        long_utf8,
        // Boundary lengths & prefixes for addresses
        "1".to_string(),
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb".to_string(), // bad checksum
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz".to_string(), // bad checksum
        "bc1".to_string(),
        "bc1q".to_string(),
        "bc1p".to_string(),
        "tb1q".to_string(),
        "bcrt1q".to_string(),
        "BC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(), // mixed case
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5".to_string(), // bad checksum
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1".to_string(),
        long_bech32,
        "0x".to_string(),
        "0x1234".to_string(),
        "0x🚀🔥💎000000000000000000000000000000000000".to_string(),
        // Exact 40-byte (and 0x + 40-byte) UTF-8 regression inputs: '₠' (3 bytes) at odd offset
        // crosses byte index 2, catching non-ASCII byte slicing in HexEncoder::decode.
        "0x1₠000000000000000000000000000000000000".to_string(),
        "1₠000000000000000000000000000000000000".to_string(),
        "0xZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ".to_string(),
        "sp1q".to_string(),
        "tsp1q".to_string(),
        "sp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
            .to_string(),
        // Evil descriptors
        "wpkh()".to_string(),
        "tr()".to_string(),
        "tr(key,)".to_string(),
        "multi(999999999,key)".to_string(),
        "sortedmulti(0,)".to_string(),
        "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)#🚀🔥💎"
            .to_string(),
        "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)#00000000"
            .to_string(),
        "#".to_string(),
        "(((((((((((((".to_string(),
        deep_parens,
        deep_braces,
        // Evil Lightning BOLT11 / BOLT12
        "lnbc1".to_string(),
        "lntb1".to_string(),
        "lnbc999999999999999999999999999m1p0".to_string(),
        "lnbc10u1p🚀🔥💎".to_string(),
        "lno1".to_string(),
        "lno1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_string(),
        "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcgqgn3qzsyvnmle".to_string(),
        // Evil import / WIF / hex / mini-key / BIP38 / wallet JSON
        "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK".to_string(), // bad WIF checksum
        "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy".to_string(),
        "S🚀🔥💎000000000000000000".to_string(),
        "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoJd".to_string(), // wrong pass
        "6P🚀🔥💎".to_string(),
        "0x".to_string() + &long_hex,
        long_hex,
        "{}".to_string(),
        r#"{"descriptor": "wpkh(invalid)"}"#.to_string(),
        r#"{"keystore": {"xpub": "🚀🔥💎"}}"#.to_string(),
        deep_json,
        // Evil PSBT base64
        "cHNidP8=".to_string(),
        "cHNidP8BAQ==".to_string(),
        "======".to_string(),
        "cHNidP8B////".to_string(),
    ]
}

fn curated_evil_bytes() -> Vec<Vec<u8>> {
    let mut corpus = vec![
        vec![],
        vec![0x00],
        vec![0xff; 16],
        vec![0xff; 128],
        // PSBT magic only & truncated header
        b"psbt".to_vec(),
        b"psbt\xff".to_vec(),
        b"psbt\xff\x00".to_vec(),
        // Oversized varint OOM trap in PSBT global key length (u64::MAX)
        vec![
            0x70, 0x73, 0x62, 0x74, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
        // Oversized varint OOM trap in PSBT value length (u32::MAX)
        vec![
            0x70, 0x73, 0x62, 0x74, 0xff, 0x01, 0x00, 0xfe, 0xff, 0xff, 0xff, 0xff,
        ],
        // Crafted PSBT v2 claiming u32::MAX inputs and u32::MAX outputs
        vec![
            0x70, 0x73, 0x62, 0x74, 0xff, // magic
            0x01, 0xfb, 0x04, 0x02, 0x00, 0x00, 0x00, // PSBT_GLOBAL_VERSION = 2
            0x01, 0x04, 0x05, 0xfe, 0xff, 0xff, 0xff, 0xff, // INPUT_COUNT = u32::MAX
            0x01, 0x05, 0x05, 0xfe, 0xff, 0xff, 0xff, 0xff, // OUTPUT_COUNT = u32::MAX
            0x00, // end global
        ],
        // Duplicate PSBT global key (two PSBT_GLOBAL_VERSION keys)
        vec![
            0x70, 0x73, 0x62, 0x74, 0xff, 0x01, 0xfb, 0x04, 0x02, 0x00, 0x00, 0x00, 0x01, 0xfb,
            0x04, 0x02, 0x00, 0x00, 0x00, 0x00,
        ],
        // Raw tx claiming u64::MAX inputs (OOM trap)
        vec![
            0x02, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
        // Raw tx claiming u32::MAX inputs with witness marker/flag
        vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xfe, 0xff, 0xff, 0xff, 0xff,
        ],
        // Raw tx with 1 input whose scriptSig claims u64::MAX bytes
        {
            let mut v = vec![0x02, 0x00, 0x00, 0x00, 0x01];
            v.extend_from_slice(&[0x11; 32]); // txid
            v.extend_from_slice(&0u32.to_le_bytes()); // vout
            v.extend_from_slice(&[0xff; 9]); // script_len = u64::MAX
            v
        },
        // Raw tx with 0 inputs, u64::MAX outputs
        vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
        // Witness claiming u64::MAX stack items
        vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        // Witness with 1 item claiming u32::MAX length
        vec![0x01, 0xfe, 0xff, 0xff, 0xff, 0xff],
        // TxOut claiming u64::MAX script_pubkey length
        vec![
            0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff,
        ],
    ];

    // Add every truncated prefix of a valid minimal PSBT and raw tx to test every boundary!
    let valid_raw_tx = minimal_unsigned_tx();
    for len in 0..valid_raw_tx.len() {
        corpus.push(valid_raw_tx[..len].to_vec());
    }
    let valid_psbt_bytes = Psbt::from_unsigned_tx(valid_raw_tx).unwrap().to_bytes();
    for len in 0..valid_psbt_bytes.len() {
        corpus.push(valid_psbt_bytes[..len].to_vec());
    }

    corpus
}

fn minimal_unsigned_tx() -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes()); // version
    tx.push(1); // 1 input
    tx.extend_from_slice(&[0x11u8; 32]); // txid
    tx.extend_from_slice(&0u32.to_le_bytes()); // vout
    tx.push(0); // empty scriptSig
    tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // sequence
    tx.push(1); // 1 output
    tx.extend_from_slice(&50_000u64.to_le_bytes()); // value
    tx.push(22); // script len
    tx.extend_from_slice(&[0x00, 0x14]);
    tx.extend_from_slice(&[0x22u8; 20]);
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
    tx
}

// ===========================================================================
// CURATED EVIL CORPUS TESTS (ZERO PANICS, ZERO OOMS, BOUNDED RUNTIME)
// ===========================================================================

#[test]
fn stress_curated_evil_corpus_all_parsers() {
    let start = Instant::now();
    let evil_strings = curated_evil_strings();
    let evil_bytes = curated_evil_bytes();

    // Baseline valid PayJoin harness for exercising verify_proposal / parse_transaction
    let base_psbt = Psbt::from_unsigned_tx(minimal_unsigned_tx()).unwrap();
    let payjoin = PsbtPayJoin::from_psbt(base_psbt.clone());

    for bytes in &evil_bytes {
        // 1. rustywallet-psbt binary parsers
        let _ = Psbt::from_bytes(bytes);
        let _ = Psbt::from_unsigned_tx(bytes.clone());
        let _ = PsbtTxOut::from_bytes(bytes);
        let _ = PsbtWitness::from_bytes(bytes);

        // 2. Raw transaction parsers (rustywallet-multisig & rustywallet-coinjoin)
        let _ = try_compute_p2sh_sighash(bytes, 0, &[], sighash_type::ALL);

        let mut crafted_proposal = base_psbt.clone();
        crafted_proposal.global.unsigned_tx = Some(bytes.clone());
        let _ = payjoin.verify_proposal(&crafted_proposal);
        let _ = payjoin.verify_proposal_with_max_fee(&crafted_proposal, 1_000, None);

        // Lossy UTF-8 string view fed to string parsers
        let as_str = String::from_utf8_lossy(bytes);
        let _ = Psbt::from_base64(&as_str);
        let _ = PsbtPayJoin::from_original_psbt(&as_str);
    }

    for s in &evil_strings {
        // 1. rustywallet-psbt
        let _ = Psbt::from_base64(s);
        let _ = Psbt::from_bytes(s.as_bytes());

        // 2. rustywallet-tx (address_to_script via TxBuilder::add_output_address)
        let _ = TxBuilder::new().add_output_address(s, 10_000);

        // 3. rustywallet-descriptor
        let _ = Descriptor::parse(s);
        let _ = TaprootDescriptor::parse(s);
        let _ = verify_checksum(s);
        let _ = parse_key(s);

        // 4. rustywallet-lightning
        let _ = Bolt11Invoice::parse(s);
        let _ = Bolt12Offer::parse(s);
        let _ = ChannelPoint::parse(s);

        // 5. rustywallet-address (all formats)
        let _ = Address::parse(s);
        let _ = Address::validate(s);
        let _ = P2PKHAddress::parse(s);
        let _ = P2WPKHAddress::parse(s);
        let _ = P2TRAddress::parse(s);
        let _ = AddrSilentPaymentAddress::parse(s);
        let _ = EthereumAddress::parse(s);
        let _ = EthereumAddress::validate_checksum(s);

        // 6. rustywallet-silent
        let _ = SilentPaymentAddress::from_str(s);
        let _ = SilentPaymentAddress::decode(s);

        // 7. rustywallet-import (all auto-detect & format parsers)
        let _ = detect_format(s);
        let _ = import_any(s);
        let _ = import_wif(s);
        let _ = import_hex(s);
        let _ = import_mini_key(s);
        let _ = import_bip38(s, "wrong-password");
        let _ = import_descriptor(s);
        let _ = import_taproot_descriptor(s);
        let _ = import_wallet_auto(s);

        // 8. rustywallet-coinjoin
        let _ = PsbtPayJoin::from_original_psbt(s);
    }

    assert!(
        start.elapsed() < MAX_SUITE_DURATION,
        "curated evil corpus took too long: {:?}",
        start.elapsed()
    );
}

// ===========================================================================
// PROPTEST RANDOMIZED ADVERSARIAL STRESS SUITES (4,096+ FUZZ CASES)
// ===========================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn fuzz_psbt_bytes_and_base64_no_panic(
        raw in prop::collection::vec(any::<u8>(), 0..512),
        text in "\\PC{0,256}"
    ) {
        let _ = Psbt::from_bytes(&raw);
        let _ = Psbt::from_unsigned_tx(raw.clone());
        let _ = PsbtTxOut::from_bytes(&raw);
        let _ = PsbtWitness::from_bytes(&raw);

        // Also fuzz with valid PSBT magic prepended so parser always enters map loop!
        let mut with_magic = vec![0x70, 0x73, 0x62, 0x74, 0xff];
        with_magic.extend_from_slice(&raw);
        let _ = Psbt::from_bytes(&with_magic);

        let _ = Psbt::from_base64(&text);
    }

    #[test]
    fn fuzz_tx_address_and_raw_tx_parsers_no_panic(
        raw in prop::collection::vec(any::<u8>(), 0..512),
        addr in "\\PC{0,160}"
    ) {
        let _ = TxBuilder::new().add_output_address(&addr, 10_000);
        let _ = try_compute_p2sh_sighash(&raw, 0, &[], sighash_type::ALL);
        let _ = Psbt::from_unsigned_tx(raw);
    }

    #[test]
    fn fuzz_descriptor_parsers_no_panic(
        input in "\\PC{0,200}",
        prefix in prop::sample::select(vec![
            "pkh(", "wpkh(", "sh(", "wsh(", "tr(", "pk(", "multi(2,", "sortedmulti(2,"
        ])
    ) {
        let _ = Descriptor::parse(&input);
        let _ = TaprootDescriptor::parse(&input);
        let _ = verify_checksum(&input);
        let _ = parse_key(&input);

        // Guided fuzz with valid descriptor prefixes & fake checksums
        let guided = format!("{prefix}{input})#abcdefgh");
        let _ = Descriptor::parse(&guided);
        let _ = TaprootDescriptor::parse(&guided);
        let _ = verify_checksum(&guided);
    }

    #[test]
    fn fuzz_lightning_bolt11_and_bolt12_no_panic(
        body in "\\PC{0,200}",
        prefix in prop::sample::select(vec!["lnbc", "lntb", "lnbcrt", "lno1", ""])
    ) {
        let candidate = format!("{prefix}{body}");
        let _ = Bolt11Invoice::parse(&candidate);
        let _ = Bolt12Offer::parse(&candidate);
        let _ = ChannelPoint::parse(&candidate);
    }

    #[test]
    fn fuzz_address_parsers_all_types_no_panic(
        body in "\\PC{0,160}",
        prefix in prop::sample::select(vec!["1", "3", "m", "n", "2", "bc1q", "bc1p", "tb1q", "bcrt1q", "0x", "sp1q", ""])
    ) {
        let candidate = format!("{prefix}{body}");
        let _ = Address::parse(&candidate);
        let _ = Address::validate(&candidate);
        let _ = P2PKHAddress::parse(&candidate);
        let _ = P2WPKHAddress::parse(&candidate);
        let _ = P2TRAddress::parse(&candidate);
        let _ = AddrSilentPaymentAddress::parse(&candidate);
        let _ = EthereumAddress::parse(&candidate);
        let _ = EthereumAddress::validate_checksum(&candidate);
    }

    #[test]
    fn fuzz_silent_payment_address_no_panic(
        body in "\\PC{0,160}",
        prefix in prop::sample::select(vec!["sp1q", "tsp1q", "sp1p", ""])
    ) {
        let candidate = format!("{prefix}{body}");
        let _ = SilentPaymentAddress::from_str(&candidate);
        let _ = SilentPaymentAddress::decode(&candidate);
    }

    #[test]
    fn fuzz_import_parsers_and_autodetect_no_panic(
        input in "\\PC{0,200}",
        pass in "\\PC{0,32}"
    ) {
        let _ = detect_format(&input);
        let _ = import_any(&input);
        let _ = import_wif(&input);
        let _ = import_hex(&input);
        let _ = import_mini_key(&input);
        let _ = import_bip38(&input, &pass);
        let _ = import_descriptor(&input);
        let _ = import_taproot_descriptor(&input);
        let _ = import_wallet_auto(&input);
    }

    #[test]
    fn fuzz_coinjoin_payjoin_parse_and_verify_no_panic(
        raw_tx in prop::collection::vec(any::<u8>(), 0..512),
        b64 in "\\PC{0,160}"
    ) {
        let _ = PsbtPayJoin::from_original_psbt(&b64);

        let base_psbt = Psbt::from_unsigned_tx(minimal_unsigned_tx()).unwrap();
        let payjoin = PsbtPayJoin::from_psbt(base_psbt.clone());

        let mut proposal = base_psbt;
        proposal.global.unsigned_tx = Some(raw_tx);
        let _ = payjoin.verify_proposal(&proposal);
        let _ = payjoin.verify_proposal_with_max_fee(&proposal, 5_000, None);
    }
}
