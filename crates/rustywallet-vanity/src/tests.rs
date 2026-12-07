//! Property-based tests for rustywallet-vanity.

use crate::prelude::*;
use proptest::prelude::*;
use rustywallet_keys::private_key::PrivateKey;

fn key_from_seed(seed: u64) -> PrivateKey {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&(seed.wrapping_add(1)).to_be_bytes());
    PrivateKey::from_bytes(bytes).expect("non-zero u64 seed is always valid")
}

// **Feature: rustywallet-vanity, Property 1: Pattern Validation**
#[test]
fn property_pattern_validation() {
    assert!(Pattern::prefix("1Love")
        .unwrap()
        .validate_for_type(AddressType::P2PKH, false)
        .is_ok());
    assert!(Pattern::prefix("1BTC")
        .unwrap()
        .validate_for_type(AddressType::P2PKH, false)
        .is_ok());

    assert!(Pattern::prefix("bc1q")
        .unwrap()
        .validate_for_type(AddressType::P2WPKH, false)
        .is_ok());

    assert!(Pattern::prefix("0xdead")
        .unwrap()
        .validate_for_type(AddressType::Ethereum, false)
        .is_ok());
}

// **Feature: rustywallet-vanity, Property 2: Match Correctness**
// For any seed, address type, and case sensitivity, any VanityResult R must match R.matched_pattern.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn property_match_correctness(
        seed in 1u64..1_000_000,
        addr_kind in 0u8..4,
        case_sensitive in any::<bool>()
    ) {
        let (addr_type, prefix) = match addr_kind {
            0 => (AddressType::P2PKH, "1"),
            1 => (AddressType::P2WPKH, "bc1q"),
            2 => (AddressType::P2TR, "bc1p"),
            _ => (AddressType::Ethereum, "0x"),
        };

        let start = key_from_seed(seed);
        let mut gen = VanityGenerator::new()
            .pattern(prefix)
            .address_type(addr_type)
            .batch_size(4)
            .max_attempts(16);
        if !case_sensitive {
            gen = gen.case_insensitive();
        }

        let result = gen.search_from_key(&start).unwrap();
        prop_assert!(
            result.matched_pattern.matches(&result.address, case_sensitive),
            "Address {} should match pattern {}",
            result.address,
            result.matched_pattern
        );
    }
}

// **Feature: rustywallet-vanity, Property 3: Key-Address Consistency**
// For any VanityResult R across all address types, deriving address from R.private_key must match R.address.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn property_key_address_consistency(
        seed in 1u64..1_000_000,
        addr_kind in 0u8..4,
        testnet in any::<bool>()
    ) {
        let (addr_type, prefix) = match (addr_kind, testnet) {
            (0, false) => (AddressType::P2PKH, "1"),
            (0, true) => (AddressType::P2PKH, "m"),
            (1, false) => (AddressType::P2WPKH, "bc1q"),
            (1, true) => (AddressType::P2WPKH, "tb1q"),
            (2, false) => (AddressType::P2TR, "bc1p"),
            (2, true) => (AddressType::P2TR, "tb1p"),
            (_, _) => (AddressType::Ethereum, "0x"),
        };

        let start = key_from_seed(seed);
        let mut gen = VanityGenerator::new()
            .pattern(prefix)
            .address_type(addr_type)
            .batch_size(8)
            .max_attempts(32);
        if testnet && addr_type != AddressType::Ethereum {
            gen = gen.testnet();
        }

        if let Ok(result) = gen.search_from_key(&start) {
            let derived = addr_type
                .derive_address(&result.private_key, testnet && addr_type != AddressType::Ethereum)
                .unwrap();

            prop_assert_eq!(
                result.address,
                derived,
                "Derived address should match result address"
            );
        }
    }
}

// **Feature: rustywallet-vanity, Property 5: Uniqueness**
#[test]
fn property_uniqueness() {
    let mut keys = std::collections::HashSet::new();

    for _ in 0..10 {
        let result = VanityGenerator::new()
            .pattern("1")
            .address_type(AddressType::P2PKH)
            .max_attempts(100)
            .search()
            .unwrap();

        let key_hex = result.private_key.to_hex();
        assert!(
            keys.insert(key_hex),
            "Each search should produce a unique key"
        );
    }
}

// **Feature: rustywallet-vanity, Property 10: Case Sensitivity**
#[test]
fn property_case_sensitivity() {
    let pattern = Pattern::prefix("1A").unwrap();

    assert!(pattern.matches("1Abc", true));
    assert!(!pattern.matches("1abc", true));

    assert!(pattern.matches("1Abc", false));
    assert!(pattern.matches("1abc", false));
    assert!(pattern.matches("1ABC", false));

    let suffix = Pattern::suffix("BTC").unwrap();
    assert!(suffix.matches("1xyzbtc", false));
    assert!(!suffix.matches("1xyzbtc", true));

    let contains = Pattern::contains("LoVe").unwrap();
    assert!(contains.matches("1abcLOVE999", false));
    assert!(!contains.matches("1abcLOVE999", true));
}

// **Feature: rustywallet-vanity, Property 8: Progress Accuracy**
#[test]
fn property_progress_accuracy() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    let callback_count = Arc::new(AtomicU64::new(0));
    let callback_count_clone = callback_count.clone();

    let result = VanityGenerator::new()
        .pattern("1")
        .address_type(AddressType::P2PKH)
        .max_attempts(50_000)
        .batch_size(1000)
        .search_with_progress(move |progress| {
            callback_count_clone.fetch_add(1, Ordering::Relaxed);
            assert!(progress.attempts > 0);
            assert!(progress.rate >= 0.0);
        });

    assert!(result.is_ok());
}

#[test]
fn test_difficulty_estimation() {
    let gen = VanityGenerator::new().pattern("1Love");

    let estimates = gen.estimate_difficulty();
    assert_eq!(estimates.len(), 1);

    let est = &estimates[0];
    assert!(est.expected_attempts > 0);
    assert!(est.probability > 0.0);
    assert!(est.probability < 1.0);
}

#[test]
fn test_multiple_patterns() {
    let result = VanityGenerator::new()
        .patterns(&["1A", "1B", "1C"])
        .address_type(AddressType::P2PKH)
        .max_attempts(1000)
        .search();

    assert!(result.is_ok());
    let result = result.unwrap();

    let matched = result.matched_pattern.as_str();
    assert!(matched == "1A" || matched == "1B" || matched == "1C");
}

#[test]
fn test_address_types() {
    let result = VanityGenerator::new()
        .pattern("1")
        .address_type(AddressType::P2PKH)
        .max_attempts(100)
        .search();
    assert!(result.is_ok());
    assert!(result.unwrap().address.starts_with('1'));

    let result = VanityGenerator::new()
        .pattern("bc1q")
        .address_type(AddressType::P2WPKH)
        .max_attempts(100)
        .search();
    assert!(result.is_ok());
    assert!(result.unwrap().address.starts_with("bc1q"));

    let result = VanityGenerator::new()
        .pattern("0x")
        .address_type(AddressType::Ethereum)
        .max_attempts(100)
        .search();
    assert!(result.is_ok());
    assert!(result.unwrap().address.starts_with("0x"));
}

#[test]
fn test_suffix_pattern() {
    let gen = VanityGenerator::new().suffix("A");
    let estimates = gen.estimate_difficulty();
    assert_eq!(estimates.len(), 1);
}

#[test]
fn test_contains_pattern() {
    let gen = VanityGenerator::new().contains("Love");
    let estimates = gen.estimate_difficulty();
    assert_eq!(estimates.len(), 1);
}

#[test]
fn test_config_validation() {
    let result = VanityGenerator::new().search();
    assert!(result.is_err());

    let result = VanityGenerator::new()
        .pattern("1")
        .max_attempts(10)
        .search();
    assert!(result.is_ok() || matches!(result, Err(VanityError::MaxAttemptsReached(_))));
}

// **Feature: ecosystem-upgrade-v2, Property 16: Taproot Vanity Match Validity**
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_taproot_vanity_match_validity(seed in 1u64..1_000_000) {
        let start = key_from_seed(seed);

        let result = VanityGenerator::new()
            .pattern("bc1p")
            .address_type(AddressType::P2TR)
            .batch_size(4)
            .max_attempts(16)
            .search_from_key(&start)
            .unwrap();

        prop_assert!(
            result.address.starts_with("bc1p"),
            "Taproot address should start with bc1p, got: {}",
            result.address
        );
        prop_assert!(result.matched_pattern.matches(&result.address, true));

        let derived = AddressType::P2TR
            .derive_address(&result.private_key, false)
            .unwrap();
        prop_assert_eq!(result.address, derived);

        let pubkey = result.private_key.public_key();
        prop_assert_eq!(pubkey.to_compressed().len(), 33);
    }
}

#[test]
fn test_taproot_address_generation() {
    let result = VanityGenerator::new()
        .pattern("bc1p")
        .address_type(AddressType::P2TR)
        .max_attempts(100)
        .search()
        .unwrap();

    assert!(result.address.starts_with("bc1p"));
    assert_eq!(result.address.len(), 62);

    let derived = AddressType::P2TR
        .derive_address(&result.private_key, false)
        .unwrap();
    assert_eq!(result.address, derived);
}

#[test]
fn test_taproot_difficulty_estimation() {
    let gen = VanityGenerator::new()
        .pattern("bc1ptest")
        .address_type(AddressType::P2TR);

    let estimates = gen.estimate_difficulty();
    assert_eq!(estimates.len(), 1);

    let est = &estimates[0];
    assert!(est.expected_attempts > 0);
    assert!(est.probability > 0.0);
    assert!(est.probability < 1.0);
}

#[test]
fn test_taproot_testnet() {
    let result = VanityGenerator::new()
        .pattern("tb1p")
        .address_type(AddressType::P2TR)
        .testnet()
        .max_attempts(100)
        .search()
        .unwrap();

    assert!(result.address.starts_with("tb1p"));
}
