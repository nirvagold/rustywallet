//! Property-based tests for rustywallet-bloom.

use proptest::prelude::*;
use rustywallet_bloom::{BlockedBloomFilter, BloomFilter, CountingBloomError, CountingBloomFilter};

/// Generate a random string for testing
fn arb_item() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9]{1,64}".prop_map(|s| s)
}

/// Generate a vector of unique items
fn arb_unique_items(max_count: usize) -> impl Strategy<Value = Vec<String>> {
    proptest::collection::hash_set(arb_item(), 1..=max_count)
        .prop_map(|set| set.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    // **Feature: ecosystem-upgrade-v2, Property 17: Counting Bloom Filter Insert/Remove**
    // **Validates: Requirements 15.2, 15.3**
    //
    // For any item inserted then removed from a counting bloom filter,
    // the filter state SHALL be equivalent to never inserting the item
    // (assuming no hash collisions).
    #[test]
    fn prop_counting_bloom_insert_remove_roundtrip(
        items in arb_unique_items(50),
    ) {
        let mut filter = CountingBloomFilter::new(1000, 0.01);

        // Insert all items
        for item in &items {
            filter.insert(item);
        }

        // Verify all items are present
        for item in &items {
            prop_assert!(
                filter.contains(item),
                "Item {} should be present after insertion",
                item
            );
        }

        // Remove all items
        for item in &items {
            let result = filter.remove(item);
            prop_assert!(
                result.is_ok(),
                "Should be able to remove item {}",
                item
            );
        }

        // Verify all items are gone
        for item in &items {
            prop_assert!(
                !filter.contains(item),
                "Item {} should not be present after removal",
                item
            );
        }

        // Filter should be empty
        prop_assert_eq!(filter.len(), 0, "Filter should be empty after removing all items");
    }

    // Atomic try_insert + remove roundtrip even with heavy intra-item bucket collisions
    #[test]
    fn prop_counting_bloom_small_bucket_try_insert_remove(
        items in arb_unique_items(10),
    ) {
        let mut filter = CountingBloomFilter::with_params(64, 12);
        let empty_snapshot = filter.clone();
        let mut inserted = Vec::new();

        for item in &items {
            if filter.try_insert(item).is_ok() {
                inserted.push(item);
            }
        }

        for item in &inserted {
            prop_assert!(filter.contains(item));
        }

        for item in inserted.iter().rev() {
            prop_assert!(filter.remove(item).is_ok());
        }

        prop_assert_eq!(filter, empty_snapshot);
    }

    // Test that multiple insertions require multiple removals
    #[test]
    fn prop_counting_bloom_multiple_insert_remove(
        item in arb_item(),
        insert_count in 1usize..5,  // Keep small to avoid counter saturation
    ) {
        let mut filter = CountingBloomFilter::new(1000, 0.01);

        // Insert item multiple times
        for _ in 0..insert_count {
            filter.insert(&item);
        }

        prop_assert!(filter.contains(&item), "Item should be present");

        // Remove all but one - should still be present
        for i in 0..(insert_count - 1) {
            let result = filter.remove(&item);
            prop_assert!(result.is_ok(), "Should be able to remove (iteration {})", i);
        }

        // Item should still be present after partial removal
        // (unless counters saturated, which we avoid by keeping insert_count small)
        if insert_count <= 4 {
            prop_assert!(filter.contains(&item), "Item should still be present after partial removal");
        }

        // Final removal - should be gone
        let result = filter.remove(&item);
        prop_assert!(result.is_ok(), "Should be able to remove final time");
        prop_assert!(!filter.contains(&item), "Item should be gone after all removals");
    }

    // Test underflow protection
    #[test]
    fn prop_counting_bloom_underflow_protection(
        item in arb_item(),
    ) {
        let mut filter = CountingBloomFilter::new(1000, 0.01);

        // Try to remove item that was never inserted
        let result = filter.remove(&item);
        prop_assert_eq!(
            result,
            Err(CountingBloomError::CounterUnderflow),
            "Should get underflow error when removing non-existent item"
        );

        // Insert and remove once
        filter.insert(&item);
        filter.remove(&item).unwrap();

        // Try to remove again - should fail
        let result = filter.remove(&item);
        prop_assert_eq!(
            result,
            Err(CountingBloomError::CounterUnderflow),
            "Should get underflow error when removing already-removed item"
        );
    }

    // Test that clear resets the filter
    #[test]
    fn prop_counting_bloom_clear(
        items in arb_unique_items(20),
    ) {
        let mut filter = CountingBloomFilter::new(1000, 0.01);

        // Insert items
        for item in &items {
            filter.insert(item);
        }

        prop_assert!(!filter.is_empty(), "Filter should not be empty");

        // Clear
        filter.clear();

        prop_assert!(filter.is_empty(), "Filter should be empty after clear");
        prop_assert_eq!(filter.len(), 0, "Length should be 0 after clear");

        // All items should be gone
        for item in &items {
            prop_assert!(
                !filter.contains(item),
                "Item {} should not be present after clear",
                item
            );
        }
    }

    // Test count estimate accuracy
    #[test]
    fn prop_counting_bloom_count_estimate(
        item in arb_item(),
        insert_count in 1usize..7,
    ) {
        let mut filter = CountingBloomFilter::new(1000, 0.01);

        // Insert item multiple times (using try_insert so we don't saturate)
        let mut inserted = 0usize;
        for _ in 0..insert_count {
            if filter.try_insert(&item).is_ok() {
                inserted += 1;
            }
        }

        let estimate = filter.count_estimate(&item);

        // Estimate should be at least the insert count (may be higher due to collisions)
        prop_assert!(
            estimate as usize >= inserted,
            "Count estimate {} should be >= insert count {}",
            estimate,
            inserted
        );
    }

    // Test that inserted items are always found (no false negatives)
    #[test]
    fn prop_counting_bloom_no_false_negatives(
        items in arb_unique_items(100),
    ) {
        let mut filter = CountingBloomFilter::new(1000, 0.01);

        // Insert all items
        for item in &items {
            filter.insert(item);
        }

        // All inserted items must be found
        for item in &items {
            prop_assert!(
                filter.contains(item),
                "Inserted item {} must be found (no false negatives allowed)",
                item
            );
        }
    }

    // BloomFilter: no false negatives, serialization roundtrip, merge & intersect
    #[test]
    fn prop_bloom_filter_roundtrip_and_set_ops(
        left in arb_unique_items(30),
        right in arb_unique_items(30),
        shared in arb_unique_items(10),
    ) {
        let mut a = BloomFilter::new(500, 0.01);
        let mut b = BloomFilter::new(500, 0.01);

        for item in left.iter().chain(&shared) {
            a.insert(item);
        }
        for item in right.iter().chain(&shared) {
            b.insert(item);
        }

        // Serialization roundtrip
        let a_bytes = a.to_bytes();
        let a_restored = BloomFilter::from_bytes(&a_bytes).unwrap();
        prop_assert_eq!(&a, &a_restored);

        // Union contains every item from left, right, and shared
        let mut union = a.clone();
        union.merge(&b).unwrap();
        for item in left.iter().chain(&right).chain(&shared) {
            prop_assert!(union.contains(item));
        }

        // Intersection contains every shared item
        let mut inter = a.clone();
        inter.intersect(&b).unwrap();
        for item in &shared {
            prop_assert!(inter.contains(item));
        }
    }

    // BlockedBloomFilter: no false negatives, serialization roundtrip, merge & intersect
    #[test]
    fn prop_blocked_bloom_roundtrip_and_set_ops(
        left in arb_unique_items(30),
        right in arb_unique_items(30),
        shared in arb_unique_items(10),
    ) {
        let mut a = BlockedBloomFilter::new(500, 0.01);
        let mut b = BlockedBloomFilter::new(500, 0.01);

        for item in left.iter().chain(&shared) {
            a.insert(item);
        }
        for item in right.iter().chain(&shared) {
            b.insert(item);
        }

        for item in left.iter().chain(&shared) {
            prop_assert!(a.contains(item));
        }

        // Serialization roundtrip
        let bytes = a.to_bytes();
        let restored = BlockedBloomFilter::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&a, &restored);

        // Union
        let mut union = a.clone();
        union.merge(&b).unwrap();
        for item in left.iter().chain(&right).chain(&shared) {
            prop_assert!(union.contains(item));
        }

        // Intersection
        let mut inter = a.clone();
        inter.intersect(&b).unwrap();
        for item in &shared {
            prop_assert!(inter.contains(item));
        }
    }
}
