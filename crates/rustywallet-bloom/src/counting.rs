//! Counting Bloom Filter implementation with removal support.
//!
//! Unlike standard Bloom filters, counting Bloom filters use counters instead
//! of single bits, allowing items to be removed from the filter.

use crate::bloom::sanitize_fpr;
use crate::error::MAX_BLOOM_BYTES;
use crate::hash::{fast_range, hash128};

const MAX_COUNTING_HASHES: usize = 20;

/// Error type for counting bloom filter operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountingBloomError {
    /// Counter would underflow (item not in filter or already removed)
    CounterUnderflow,
    /// Counter would overflow (too many insertions of same item)
    CounterOverflow,
}

impl std::fmt::Display for CountingBloomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CountingBloomError::CounterUnderflow => {
                write!(
                    f,
                    "Counter underflow: item not in filter or already removed"
                )
            }
            CountingBloomError::CounterOverflow => {
                write!(f, "Counter overflow: too many insertions of same item")
            }
        }
    }
}

impl std::error::Error for CountingBloomError {}

/// A counting Bloom filter that supports removal of items.
///
/// Uses 4-bit counters (0-15) for each position, allowing items to be
/// inserted multiple times and removed. This uses 4x more memory than
/// a standard Bloom filter but enables deletion.
///
/// # Example
///
/// ```rust
/// use rustywallet_bloom::CountingBloomFilter;
///
/// let mut filter = CountingBloomFilter::new(10_000, 0.01);
///
/// filter.insert("address1");
/// filter.insert("address2");
/// assert!(filter.contains("address1"));
///
/// filter.remove("address1").unwrap();
/// assert!(!filter.contains("address1"));
/// assert!(filter.contains("address2"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CountingBloomFilter {
    /// Counters stored as nibbles (4 bits each) in u8 array
    counters: Vec<u8>,
    /// Number of counter positions
    num_counters: usize,
    /// Number of hash functions
    num_hashes: usize,
    /// Number of items currently in filter
    count: usize,
}

impl CountingBloomFilter {
    /// Creates a new counting Bloom filter optimized for the expected number
    /// of items and desired false positive rate.
    ///
    /// # Arguments
    ///
    /// * `expected_items` - Expected number of items to insert
    /// * `false_positive_rate` - Desired false positive rate (e.g., 0.01 for 1%)
    ///
    /// # Example
    ///
    /// ```rust
    /// use rustywallet_bloom::CountingBloomFilter;
    ///
    /// // 100,000 items with 1% false positive rate
    /// let filter = CountingBloomFilter::new(100_000, 0.01);
    /// ```
    pub fn new(expected_items: usize, false_positive_rate: f64) -> Self {
        let fpr = sanitize_fpr(false_positive_rate, 1e-10);
        let n = expected_items.max(1) as f64;

        // Optimal number of counters: m = -n * ln(p) / (ln(2)^2)
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;
        let counters_f64 = ((-n * fpr.ln()) / ln2_sq).ceil();
        let max_counters = MAX_BLOOM_BYTES.saturating_mul(2);
        let num_counters = if !counters_f64.is_finite() || counters_f64 >= max_counters as f64 {
            max_counters
        } else {
            (counters_f64 as usize).max(64)
        };

        // Optimal number of hash functions: k = (m/n) * ln(2)
        let num_hashes = ((num_counters as f64 / n) * std::f64::consts::LN_2).ceil() as usize;
        let num_hashes = num_hashes.clamp(3, MAX_COUNTING_HASHES);

        // Allocate counter array (2 counters per byte using nibbles)
        let num_bytes = num_counters.div_ceil(2);

        Self {
            counters: vec![0u8; num_bytes],
            num_counters,
            num_hashes,
            count: 0,
        }
    }

    /// Creates a counting Bloom filter with explicit parameters.
    ///
    /// # Arguments
    ///
    /// * `num_counters` - Total number of counter positions
    /// * `num_hashes` - Number of hash functions to use
    pub fn with_params(num_counters: usize, num_hashes: usize) -> Self {
        let num_counters = num_counters.max(64);
        let num_hashes = num_hashes.clamp(1, MAX_COUNTING_HASHES);
        let num_bytes = num_counters.div_ceil(2);

        Self {
            counters: vec![0u8; num_bytes],
            num_counters,
            num_hashes,
            count: 0,
        }
    }

    /// Computes deduplicated `(bucket_position, probe_multiplicity)` pairs on
    /// the stack so colliding probes within a single item are tracked accurately.
    #[inline]
    fn compute_probe_counts(&self, data: &[u8]) -> ([(usize, u8); MAX_COUNTING_HASHES], usize) {
        let (h1, h2) = hash128(data);
        let step = h2 | 1;
        let mut h = h1;

        let mut unique = [(0usize, 0u8); MAX_COUNTING_HASHES];
        let mut unique_len = 0usize;

        for _ in 0..self.num_hashes {
            let pos = fast_range(h, self.num_counters);
            h = h.wrapping_add(step);

            if let Some(entry) = unique[..unique_len].iter_mut().find(|(p, _)| *p == pos) {
                entry.1 += 1;
            } else {
                unique[unique_len] = (pos, 1);
                unique_len += 1;
            }
        }

        (unique, unique_len)
    }

    /// Inserts an item into the filter by incrementing relevant counters
    /// (saturating at 15).
    ///
    /// # Example
    ///
    /// ```rust
    /// use rustywallet_bloom::CountingBloomFilter;
    ///
    /// let mut filter = CountingBloomFilter::new(1000, 0.01);
    /// filter.insert("item1");
    /// assert!(filter.contains("item1"));
    /// ```
    #[inline]
    pub fn insert<T: AsRef<[u8]>>(&mut self, item: T) {
        let (h1, h2) = hash128(item.as_ref());
        let step = h2 | 1;
        let mut h = h1;

        for _ in 0..self.num_hashes {
            let pos = fast_range(h, self.num_counters);
            self.increment_counter(pos);
            h = h.wrapping_add(step);
        }

        self.count += 1;
    }

    /// Inserts an item with atomic overflow checking.
    ///
    /// Accounts for multiple hash probes colliding on the same counter bucket:
    /// if a bucket is hit `d` times by this item and `counter + d > 15`,
    /// returns `Err(CountingBloomError::CounterOverflow)` without mutating
    /// any counters.
    pub fn try_insert<T: AsRef<[u8]>>(&mut self, item: T) -> Result<(), CountingBloomError> {
        let (probes, len) = self.compute_probe_counts(item.as_ref());

        // Check all unique buckets with their exact multiplicity first
        for &(pos, delta) in &probes[..len] {
            if self.get_counter(pos).saturating_add(delta) > 15 {
                return Err(CountingBloomError::CounterOverflow);
            }
        }

        // All checks passed, increment counters atomically
        for &(pos, delta) in &probes[..len] {
            let current = self.get_counter(pos);
            self.set_counter(pos, current + delta);
        }

        self.count += 1;
        Ok(())
    }

    /// Removes an item from the filter by decrementing relevant counters.
    ///
    /// Accounts for multiple hash probes colliding on the same counter bucket:
    /// if a bucket is hit `d` times by this item and `counter < d`, returns
    /// `Err(CountingBloomError::CounterUnderflow)` without mutating any counters.
    ///
    /// # Warning
    ///
    /// Removing an item that was never inserted can corrupt the filter,
    /// causing false negatives for other items.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rustywallet_bloom::CountingBloomFilter;
    ///
    /// let mut filter = CountingBloomFilter::new(1000, 0.01);
    /// filter.insert("item1");
    /// assert!(filter.contains("item1"));
    ///
    /// filter.remove("item1").unwrap();
    /// assert!(!filter.contains("item1"));
    /// ```
    pub fn remove<T: AsRef<[u8]>>(&mut self, item: T) -> Result<(), CountingBloomError> {
        let (probes, len) = self.compute_probe_counts(item.as_ref());

        // Check all unique buckets with their exact multiplicity first
        for &(pos, delta) in &probes[..len] {
            if self.get_counter(pos) < delta {
                return Err(CountingBloomError::CounterUnderflow);
            }
        }

        // All checks passed, decrement counters atomically
        for &(pos, delta) in &probes[..len] {
            let current = self.get_counter(pos);
            self.set_counter(pos, current - delta);
        }

        self.count = self.count.saturating_sub(1);
        Ok(())
    }

    /// Checks if an item might be in the filter.
    ///
    /// Returns `false` if the item is definitely not in the set.
    /// Returns `true` if the item is probably in the set (may be false positive).
    #[inline]
    pub fn contains<T: AsRef<[u8]>>(&self, item: T) -> bool {
        let (h1, h2) = hash128(item.as_ref());
        let step = h2 | 1;
        let mut h = h1;

        for _ in 0..self.num_hashes {
            let pos = fast_range(h, self.num_counters);
            if self.get_counter(pos) == 0 {
                return false;
            }
            h = h.wrapping_add(step);
        }

        true
    }

    /// Returns the approximate count for an item.
    ///
    /// Computes the minimum of `counter / multiplicity` across all unique hash
    /// buckets for this item.
    pub fn count_estimate<T: AsRef<[u8]>>(&self, item: T) -> u8 {
        let (probes, len) = self.compute_probe_counts(item.as_ref());

        let mut min_count = u8::MAX;
        for &(pos, delta) in &probes[..len] {
            min_count = min_count.min(self.get_counter(pos) / delta);
        }

        min_count
    }

    /// Returns the number of items inserted (minus removed).
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns true if no items are in the filter.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the memory usage in bytes.
    pub fn memory_usage(&self) -> usize {
        self.counters.len()
    }

    /// Returns the number of counter positions.
    pub fn num_counters(&self) -> usize {
        self.num_counters
    }

    /// Returns the number of hash functions used.
    pub fn num_hashes(&self) -> usize {
        self.num_hashes
    }

    /// Clears all items from the filter.
    pub fn clear(&mut self) {
        self.counters.fill(0);
        self.count = 0;
    }

    /// Gets the counter value at a position (0-15).
    #[inline(always)]
    fn get_counter(&self, pos: usize) -> u8 {
        let byte_idx = pos >> 1;
        let nibble = pos & 1;

        if nibble == 0 {
            self.counters[byte_idx] & 0x0F
        } else {
            (self.counters[byte_idx] >> 4) & 0x0F
        }
    }

    /// Sets the counter value at a position (caller must ensure `val <= 15`).
    #[inline(always)]
    fn set_counter(&mut self, pos: usize, val: u8) {
        let byte_idx = pos >> 1;
        let nibble = pos & 1;
        let clamped = val.min(15);

        if nibble == 0 {
            self.counters[byte_idx] = (self.counters[byte_idx] & 0xF0) | clamped;
        } else {
            self.counters[byte_idx] = (self.counters[byte_idx] & 0x0F) | (clamped << 4);
        }
    }

    /// Increments the counter at a position (saturates at 15).
    #[inline(always)]
    fn increment_counter(&mut self, pos: usize) {
        let current = self.get_counter(pos);
        if current < 15 {
            self.set_counter(pos, current + 1);
        }
    }
}

impl std::fmt::Debug for CountingBloomFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CountingBloomFilter")
            .field("items", &self.count)
            .field("counters", &self.num_counters)
            .field("hashes", &self.num_hashes)
            .field("memory_kb", &(self.memory_usage() / 1024))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_insert_and_contains() {
        let mut filter = CountingBloomFilter::new(100, 0.01);

        filter.insert("test1");
        filter.insert("test2");

        assert!(filter.contains("test1"));
        assert!(filter.contains("test2"));
        assert!(!filter.contains("test3"));
        assert_eq!(filter.len(), 2);
    }

    #[test]
    fn test_remove() {
        let mut filter = CountingBloomFilter::new(100, 0.01);

        filter.insert("test1");
        filter.insert("test2");
        assert!(filter.contains("test1"));

        filter.remove("test1").unwrap();
        assert!(!filter.contains("test1"));
        assert!(filter.contains("test2"));
        assert_eq!(filter.len(), 1);
    }

    #[test]
    fn test_remove_underflow() {
        let mut filter = CountingBloomFilter::new(100, 0.01);

        // Try to remove item that was never inserted
        let result = filter.remove("nonexistent");
        assert_eq!(result, Err(CountingBloomError::CounterUnderflow));
    }

    #[test]
    fn test_duplicate_bucket_collision_overflow_and_underflow() {
        // 64 buckets with 20 hashes guarantees colliding probes within a single item
        let mut filter = CountingBloomFilter::with_params(64, 20);

        // Deterministically find an item with a bucket hit at least twice (delta >= 2)
        let (colliding_key, colliding_pos, colliding_delta) = (0usize..10_000)
            .find_map(|i| {
                let key = format!("collide_key_{}", i);
                let (probes, len) = filter.compute_probe_counts(key.as_bytes());
                probes[..len]
                    .iter()
                    .find(|&&(_, delta)| delta == 2)
                    .map(|&(pos, delta)| (key, pos, delta))
            })
            .expect("must find a key with exactly 2 colliding probes in 64 buckets");

        assert_eq!(colliding_delta, 2);

        // Case 1: counter == 14 with 2 colliding probes -> try_insert MUST fail with CounterOverflow
        // and leave all counters and len() unchanged.
        filter.set_counter(colliding_pos, 14);
        let snapshot = filter.clone();
        assert_eq!(
            filter.try_insert(&colliding_key),
            Err(CountingBloomError::CounterOverflow)
        );
        assert_eq!(filter, snapshot);

        // When counter == 13 with 2 colliding probes -> try_insert succeeds and brings it to 15.
        filter.clear();
        filter.set_counter(colliding_pos, 13);
        filter.try_insert(&colliding_key).unwrap();
        assert_eq!(filter.get_counter(colliding_pos), 15);

        // Case 2: counter == 1 (all other probes == 5) with 2 colliding probes -> remove MUST fail
        // with CounterUnderflow and leave all counters and len() unchanged.
        filter.clear();
        let (probes, len) = filter.compute_probe_counts(colliding_key.as_bytes());
        for &(pos, delta) in &probes[..len] {
            if pos == colliding_pos {
                filter.set_counter(pos, 1);
            } else {
                filter.set_counter(pos, delta + 4);
            }
        }
        filter.count = 1;
        let snapshot_before_remove = filter.clone();
        assert_eq!(
            filter.remove(&colliding_key),
            Err(CountingBloomError::CounterUnderflow)
        );
        assert_eq!(filter, snapshot_before_remove);
    }

    #[test]
    fn test_multiple_insert_remove() {
        let mut filter = CountingBloomFilter::new(100, 0.01);

        // Insert same item multiple times
        filter.insert("test");
        filter.insert("test");
        filter.insert("test");

        assert!(filter.contains("test"));
        assert!(filter.count_estimate("test") >= 3);

        // Remove once - should still be present
        filter.remove("test").unwrap();
        assert!(filter.contains("test"));

        // Remove again
        filter.remove("test").unwrap();
        assert!(filter.contains("test"));

        // Remove third time - should be gone
        filter.remove("test").unwrap();
        assert!(!filter.contains("test"));
    }

    #[test]
    fn test_clear() {
        let mut filter = CountingBloomFilter::new(100, 0.01);

        filter.insert("test1");
        filter.insert("test2");
        assert!(filter.contains("test1"));

        filter.clear();
        assert!(!filter.contains("test1"));
        assert!(!filter.contains("test2"));
        assert_eq!(filter.len(), 0);
    }

    #[test]
    fn test_with_params() {
        let filter = CountingBloomFilter::with_params(10_000, 5);
        assert_eq!(filter.num_counters(), 10_000);
        assert_eq!(filter.num_hashes(), 5);
    }

    #[test]
    fn test_nan_fpr() {
        let nan_f = CountingBloomFilter::new(1000, f64::NAN);
        let def_f = CountingBloomFilter::new(1000, 0.01);
        assert_eq!(nan_f.num_counters(), def_f.num_counters());
        assert_eq!(nan_f.num_hashes(), def_f.num_hashes());
    }

    #[test]
    fn test_memory_usage() {
        let filter = CountingBloomFilter::new(10_000, 0.01);
        // Should use about 4x more memory than standard bloom filter
        // due to 4-bit counters vs 1-bit
        let bytes = filter.memory_usage();
        assert!(bytes > 0);
    }

    #[test]
    fn test_counter_nibbles() {
        let mut filter = CountingBloomFilter::with_params(100, 1);

        // Test that nibble storage works correctly
        for _i in 0..16 {
            filter.increment_counter(0);
        }
        // Counter should saturate at 15
        assert_eq!(filter.get_counter(0), 15);

        // Test second nibble
        for _i in 0..10 {
            filter.increment_counter(1);
        }
        assert_eq!(filter.get_counter(1), 10);
        assert_eq!(filter.get_counter(0), 15); // First nibble unchanged
    }
}
