//! Standard Bloom Filter implementation.

use crate::error::{BloomError, MAX_BLOOM_BYTES};
use crate::hash::{fast_range, hash128};

const BLOOM_MAGIC: &[u8; 4] = b"RWBF";
const BLOOM_VERSION: u8 = 1;
const BLOOM_HEADER_LEN: usize = 32;
const MAX_HASHES: usize = 50;

/// Sanitize a false positive rate for infallible constructors (handling NaN/Inf).
#[inline]
pub(crate) fn sanitize_fpr(false_positive_rate: f64, min_fpr: f64) -> f64 {
    if false_positive_rate.is_nan() {
        0.01
    } else if false_positive_rate.is_infinite() {
        if false_positive_rate.is_sign_positive() {
            0.5
        } else {
            min_fpr
        }
    } else {
        false_positive_rate.clamp(min_fpr, 0.5)
    }
}

/// A space-efficient probabilistic data structure for set membership testing.
///
/// Bloom filters can have false positives but never false negatives.
/// If `contains()` returns `false`, the item is definitely not in the set.
/// If `contains()` returns `true`, the item is probably in the set.
///
/// # Memory Usage
///
/// For a given number of items `n` and false positive rate `p`:
/// - Optimal bits: `m = -n * ln(p) / (ln(2)^2)` ≈ `n * 9.6` for 1% FPR
/// - Optimal hashes: `k = (m/n) * ln(2)` ≈ 7 for 1% FPR
///
/// # Example
///
/// ```rust
/// use rustywallet_bloom::BloomFilter;
///
/// let mut filter = BloomFilter::new(100_000, 0.01);
/// filter.insert("address1");
/// assert!(filter.contains("address1"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct BloomFilter {
    bits: Vec<u64>,
    num_bits: usize,
    num_hashes: usize,
    count: usize,
}

impl BloomFilter {
    /// Creates a new Bloom filter optimized for the expected number of items
    /// and desired false positive rate.
    ///
    /// Non-finite or out-of-range false positive rates (including `NaN`) are
    /// safely clamped (`NaN` defaults to `0.01`). For strict validation and
    /// allocation-cap enforcement, use [`BloomFilter::try_new`].
    ///
    /// # Arguments
    ///
    /// * `expected_items` - Expected number of items to insert
    /// * `false_positive_rate` - Desired false positive rate (e.g., 0.01 for 1%)
    ///
    /// # Example
    ///
    /// ```rust
    /// use rustywallet_bloom::BloomFilter;
    ///
    /// // 1 million items with 1% false positive rate
    /// let filter = BloomFilter::new(1_000_000, 0.01);
    /// ```
    pub fn new(expected_items: usize, false_positive_rate: f64) -> Self {
        let fpr = sanitize_fpr(false_positive_rate, 1e-15);
        let n = expected_items.max(1) as f64;

        // Optimal number of bits: m = -n * ln(p) / (ln(2)^2)
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;
        let bits_f64 = ((-n * fpr.ln()) / ln2_sq).ceil();
        let max_bits = MAX_BLOOM_BYTES.saturating_mul(8);
        let num_bits = if !bits_f64.is_finite() || bits_f64 >= max_bits as f64 {
            max_bits
        } else {
            (bits_f64 as usize).max(64)
        };

        // Optimal number of hash functions: k = (m/n) * ln(2)
        // Allow up to 50 hashes for ultra-low FPR
        let num_hashes = ((num_bits as f64 / n) * std::f64::consts::LN_2).ceil() as usize;
        let num_hashes = num_hashes.clamp(3, MAX_HASHES);

        // Allocate bit array (using u64 chunks)
        let num_words = num_bits.div_ceil(64);

        Self {
            bits: vec![0u64; num_words],
            num_bits,
            num_hashes,
            count: 0,
        }
    }

    /// Creates a new Bloom filter with strict parameter validation and an
    /// allocation sanity cap ([`MAX_BLOOM_BYTES`]).
    ///
    /// Returns an error if `false_positive_rate` is `NaN`, non-finite, `<= 0.0`,
    /// or `>= 1.0`, if `expected_items == 0`, or if the resulting bit array
    /// would exceed [`MAX_BLOOM_BYTES`].
    pub fn try_new(expected_items: usize, false_positive_rate: f64) -> Result<Self, BloomError> {
        Self::try_new_with_max_bytes(expected_items, false_positive_rate, MAX_BLOOM_BYTES)
    }

    /// Creates a new Bloom filter with strict parameter validation and a custom
    /// maximum allocation size in bytes.
    pub fn try_new_with_max_bytes(
        expected_items: usize,
        false_positive_rate: f64,
        max_bytes: usize,
    ) -> Result<Self, BloomError> {
        if !false_positive_rate.is_finite()
            || false_positive_rate <= 0.0
            || false_positive_rate >= 1.0
        {
            return Err(BloomError::InvalidFalsePositiveRate);
        }

        if expected_items == 0 {
            return Err(BloomError::CapacityExceeded {
                requested_bytes: 0,
                max_bytes,
            });
        }

        let fpr = false_positive_rate.clamp(1e-15, 0.5);
        let n = expected_items as f64;
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;
        let bits_f64 = ((-n * fpr.ln()) / ln2_sq).ceil();

        if !bits_f64.is_finite() || bits_f64 > (usize::MAX as f64) {
            return Err(BloomError::CapacityExceeded {
                requested_bytes: usize::MAX,
                max_bytes,
            });
        }

        let num_bits = (bits_f64 as usize).max(64);
        let num_words = num_bits.div_ceil(64);
        let requested_bytes = num_words.saturating_mul(8);
        if requested_bytes > max_bytes {
            return Err(BloomError::CapacityExceeded {
                requested_bytes,
                max_bytes,
            });
        }

        let num_hashes = ((num_bits as f64 / n) * std::f64::consts::LN_2).ceil() as usize;
        let num_hashes = num_hashes.clamp(3, MAX_HASHES);

        Ok(Self {
            bits: vec![0u64; num_words],
            num_bits,
            num_hashes,
            count: 0,
        })
    }

    /// Creates a Bloom filter with explicit parameters.
    ///
    /// Use this if you need precise control over the filter size.
    ///
    /// # Arguments
    ///
    /// * `num_bits` - Total number of bits in the filter
    /// * `num_hashes` - Number of hash functions to use
    pub fn with_params(num_bits: usize, num_hashes: usize) -> Self {
        let num_bits = num_bits.max(64);
        let num_hashes = num_hashes.clamp(1, MAX_HASHES);
        let num_words = num_bits.div_ceil(64);

        Self {
            bits: vec![0u64; num_words],
            num_bits,
            num_hashes,
            count: 0,
        }
    }

    /// Inserts an item into the filter.
    ///
    /// After insertion, `contains()` will always return `true` for this item.
    #[inline]
    pub fn insert<T: AsRef<[u8]>>(&mut self, item: T) {
        let (h1, h2) = hash128(item.as_ref());
        let step = h2 | 1;
        let mut h = h1;

        for _ in 0..self.num_hashes {
            let pos = fast_range(h, self.num_bits);
            self.set_bit(pos);
            h = h.wrapping_add(step);
        }

        self.count += 1;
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
            let pos = fast_range(h, self.num_bits);
            if !self.get_bit(pos) {
                return false;
            }
            h = h.wrapping_add(step);
        }

        true
    }

    /// Merges (unions) another compatible Bloom filter into `self`.
    ///
    /// After merging, `self` contains all items previously in `self` or `other`.
    pub fn merge(&mut self, other: &Self) -> Result<(), BloomError> {
        if self.num_bits != other.num_bits || self.num_hashes != other.num_hashes {
            return Err(BloomError::IncompatibleFilters {
                expected_bits: self.num_bits,
                actual_bits: other.num_bits,
                expected_hashes: self.num_hashes,
                actual_hashes: other.num_hashes,
            });
        }

        for (a, &b) in self.bits.iter_mut().zip(&other.bits) {
            *a |= b;
        }
        self.count = self.count.saturating_add(other.count);
        Ok(())
    }

    /// Intersects another compatible Bloom filter into `self`.
    ///
    /// After intersecting, `self` preserves all items present in both filters
    /// (with no false negatives for true common elements).
    pub fn intersect(&mut self, other: &Self) -> Result<(), BloomError> {
        if self.num_bits != other.num_bits || self.num_hashes != other.num_hashes {
            return Err(BloomError::IncompatibleFilters {
                expected_bits: self.num_bits,
                actual_bits: other.num_bits,
                expected_hashes: self.num_hashes,
                actual_hashes: other.num_hashes,
            });
        }

        let mut changed = false;
        let mut bits_set: usize = 0;
        for (a, &b) in self.bits.iter_mut().zip(&other.bits) {
            let new_val = *a & b;
            if new_val != *a {
                changed = true;
                *a = new_val;
            }
            bits_set += new_val.count_ones() as usize;
        }

        if bits_set == 0 {
            self.count = 0;
        } else if !changed {
            self.count = self.count.min(other.count);
        } else {
            let m = self.num_bits as f64;
            let k = self.num_hashes as f64;
            let fill = (bits_set as f64 / m).min(1.0 - f64::EPSILON);
            let est = (-(m / k) * (1.0 - fill).ln()).round() as usize;
            self.count = est.clamp(1, self.count.min(other.count).max(1));
        }
        Ok(())
    }

    /// Serializes this Bloom filter into a portable little-endian byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BLOOM_HEADER_LEN + self.bits.len() * 8);
        out.extend_from_slice(BLOOM_MAGIC);
        out.push(BLOOM_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&(self.num_bits as u64).to_le_bytes());
        out.extend_from_slice(&(self.num_hashes as u64).to_le_bytes());
        out.extend_from_slice(&(self.count as u64).to_le_bytes());
        for &word in &self.bits {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Deserializes a Bloom filter from bytes created by [`BloomFilter::to_bytes`].
    ///
    /// Validates the header, dimensions, sanity cap ([`MAX_BLOOM_BYTES`]), and
    /// exact payload length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BloomError> {
        if bytes.len() < BLOOM_HEADER_LEN {
            return Err(BloomError::InvalidFormat("Truncated header".into()));
        }
        if &bytes[0..4] != BLOOM_MAGIC {
            return Err(BloomError::InvalidFormat("Invalid magic bytes".into()));
        }
        if bytes[4] != BLOOM_VERSION {
            return Err(BloomError::InvalidFormat(format!(
                "Unsupported version: {}",
                bytes[4]
            )));
        }

        let num_bits_u64 = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let num_hashes_u64 = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let count_u64 = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

        let num_bits = usize::try_from(num_bits_u64)
            .map_err(|_| BloomError::InvalidFormat("num_bits overflow".into()))?;
        let num_hashes = usize::try_from(num_hashes_u64)
            .map_err(|_| BloomError::InvalidFormat("num_hashes overflow".into()))?;
        let count = usize::try_from(count_u64)
            .map_err(|_| BloomError::InvalidFormat("count overflow".into()))?;

        if num_bits < 64 {
            return Err(BloomError::InvalidFormat(format!(
                "num_bits too small: {}",
                num_bits
            )));
        }
        if num_hashes == 0 || num_hashes > MAX_HASHES {
            return Err(BloomError::InvalidFormat(format!(
                "Invalid num_hashes: {}",
                num_hashes
            )));
        }

        let num_words = num_bits.div_ceil(64);
        let payload_bytes = num_words
            .checked_mul(8)
            .ok_or_else(|| BloomError::InvalidFormat("Payload size overflow".into()))?;
        if payload_bytes > MAX_BLOOM_BYTES {
            return Err(BloomError::CapacityExceeded {
                requested_bytes: payload_bytes,
                max_bytes: MAX_BLOOM_BYTES,
            });
        }

        let expected_len = BLOOM_HEADER_LEN
            .checked_add(payload_bytes)
            .ok_or_else(|| BloomError::InvalidFormat("Total size overflow".into()))?;
        if bytes.len() != expected_len {
            return Err(BloomError::InvalidFormat(format!(
                "Length mismatch: expected {} bytes, got {}",
                expected_len,
                bytes.len()
            )));
        }

        let payload = &bytes[BLOOM_HEADER_LEN..];
        let mut bits = Vec::with_capacity(num_words);
        for i in 0..num_words {
            let off = i * 8;
            bits.push(u64::from_le_bytes(
                payload[off..off + 8].try_into().unwrap(),
            ));
        }

        // Ensure any unused trailing bits in the final word are cleared
        let rem_bits = num_bits % 64;
        if rem_bits != 0 {
            if let Some(last) = bits.last_mut() {
                *last &= (1u64 << rem_bits) - 1;
            }
        }

        Ok(Self {
            bits,
            num_bits,
            num_hashes,
            count,
        })
    }

    /// Returns the number of items inserted.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns true if no items have been inserted.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the memory usage in bytes.
    pub fn memory_usage(&self) -> usize {
        self.bits.len() * 8
    }

    /// Returns the number of bits in the filter.
    pub fn num_bits(&self) -> usize {
        self.num_bits
    }

    /// Returns the number of hash functions used.
    pub fn num_hashes(&self) -> usize {
        self.num_hashes
    }

    /// Returns the estimated false positive rate based on current fill.
    pub fn estimated_fpr(&self) -> f64 {
        let bits_set = self
            .bits
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum::<usize>();
        let fill_ratio = bits_set as f64 / self.num_bits as f64;
        fill_ratio.powi(self.num_hashes as i32)
    }

    /// Clears all items from the filter.
    pub fn clear(&mut self) {
        self.bits.fill(0);
        self.count = 0;
    }

    #[inline(always)]
    fn set_bit(&mut self, pos: usize) {
        let word = pos >> 6;
        let bit = pos & 63;
        self.bits[word] |= 1u64 << bit;
    }

    #[inline(always)]
    fn get_bit(&self, pos: usize) -> bool {
        let word = pos >> 6;
        let bit = pos & 63;
        (self.bits[word] & (1u64 << bit)) != 0
    }
}

impl std::fmt::Debug for BloomFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BloomFilter")
            .field("items", &self.count)
            .field("bits", &self.num_bits)
            .field("hashes", &self.num_hashes)
            .field("memory_mb", &(self.memory_usage() / 1_000_000))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_insert_and_contains() {
        let mut bloom = BloomFilter::new(100, 0.01);

        bloom.insert("test1");
        bloom.insert("test2");
        bloom.insert(b"binary_data");

        assert!(bloom.contains("test1"));
        assert!(bloom.contains("test2"));
        assert!(bloom.contains(b"binary_data"));
        assert_eq!(bloom.len(), 3);
    }

    #[test]
    fn test_clear() {
        let mut bloom = BloomFilter::new(100, 0.01);
        bloom.insert("test");
        assert!(bloom.contains("test"));

        bloom.clear();
        assert!(!bloom.contains("test"));
        assert_eq!(bloom.len(), 0);
    }

    #[test]
    fn test_with_params() {
        let bloom = BloomFilter::with_params(1_000_000, 5);
        assert_eq!(bloom.num_bits(), 1_000_000);
        assert_eq!(bloom.num_hashes(), 5);
    }

    #[test]
    fn test_nan_and_non_finite_fpr() {
        let nan_filter = BloomFilter::new(10_000, f64::NAN);
        let default_filter = BloomFilter::new(10_000, 0.01);
        assert_eq!(nan_filter.num_bits(), default_filter.num_bits());
        assert_eq!(nan_filter.num_hashes(), default_filter.num_hashes());

        let inf_filter = BloomFilter::new(10_000, f64::INFINITY);
        assert!(inf_filter.num_bits() >= 64);

        let neg_inf_filter = BloomFilter::new(10_000, f64::NEG_INFINITY);
        assert!(neg_inf_filter.num_bits() >= 64);
    }

    #[test]
    fn test_try_new_validation_and_cap() {
        assert_eq!(
            BloomFilter::try_new(1000, f64::NAN),
            Err(BloomError::InvalidFalsePositiveRate)
        );
        assert_eq!(
            BloomFilter::try_new(1000, 0.0),
            Err(BloomError::InvalidFalsePositiveRate)
        );
        assert_eq!(
            BloomFilter::try_new(1000, 1.0),
            Err(BloomError::InvalidFalsePositiveRate)
        );
        assert_eq!(
            BloomFilter::try_new(1000, -0.05),
            Err(BloomError::InvalidFalsePositiveRate)
        );
        assert!(matches!(
            BloomFilter::try_new(0, 0.01),
            Err(BloomError::CapacityExceeded { .. })
        ));
        assert!(matches!(
            BloomFilter::try_new(usize::MAX, 0.01),
            Err(BloomError::CapacityExceeded { .. })
        ));
        assert!(matches!(
            BloomFilter::try_new_with_max_bytes(10_000, 0.01, 1024),
            Err(BloomError::CapacityExceeded { .. })
        ));

        let ok = BloomFilter::try_new(1000, 0.01).unwrap();
        assert_eq!(ok.num_bits(), BloomFilter::new(1000, 0.01).num_bits());
    }

    #[test]
    fn test_clone_and_partial_eq() {
        let mut a = BloomFilter::new(1000, 0.01);
        a.insert("alpha");
        a.insert("beta");

        let b = a.clone();
        assert_eq!(a, b);

        let mut c = a.clone();
        c.insert("gamma");
        assert_ne!(a, c);
    }

    #[test]
    fn test_to_bytes_from_bytes_roundtrip() {
        let mut bloom = BloomFilter::new(1000, 0.01);
        for i in 0..200 {
            bloom.insert(format!("addr_{}", i));
        }

        let bytes = bloom.to_bytes();
        let restored = BloomFilter::from_bytes(&bytes).unwrap();
        assert_eq!(bloom, restored);
        for i in 0..200 {
            assert!(restored.contains(format!("addr_{}", i)));
        }

        // Corrupt magic
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(matches!(
            BloomFilter::from_bytes(&bad),
            Err(BloomError::InvalidFormat(_))
        ));

        // Truncated payload
        assert!(matches!(
            BloomFilter::from_bytes(&bytes[..bytes.len() - 1]),
            Err(BloomError::InvalidFormat(_))
        ));
    }

    #[test]
    fn test_merge_and_intersect() {
        let mut a = BloomFilter::new(1000, 0.01);
        let mut b = BloomFilter::new(1000, 0.01);

        a.insert("only_a");
        a.insert("shared");
        b.insert("only_b");
        b.insert("shared");

        let mut union = a.clone();
        union.merge(&b).unwrap();
        assert!(union.contains("only_a"));
        assert!(union.contains("only_b"));
        assert!(union.contains("shared"));

        let mut inter = a.clone();
        inter.intersect(&b).unwrap();
        assert!(inter.contains("shared"));
        assert!(!inter.contains("only_a"));
        assert!(!inter.contains("only_b"));

        // Incompatible filters fail cleanly
        let other_size = BloomFilter::new(2000, 0.01);
        assert!(matches!(
            a.merge(&other_size),
            Err(BloomError::IncompatibleFilters { .. })
        ));
        assert!(matches!(
            a.intersect(&other_size),
            Err(BloomError::IncompatibleFilters { .. })
        ));
    }

    #[test]
    fn test_large_dataset() {
        let n = 100_000;
        let mut bloom = BloomFilter::new(n, 0.01);

        for i in 0..n {
            bloom.insert(format!("addr_{}", i));
        }

        // All inserted items should be found
        for i in 0..n {
            assert!(bloom.contains(format!("addr_{}", i)));
        }

        assert_eq!(bloom.len(), n);
    }
}
