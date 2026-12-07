//! Cache-line-aligned Blocked Bloom Filter implementation.
//!
//! Each item hashes into a single 64-byte (512-bit) cache-line-aligned block
//! and sets/tests all `k` bits inside that block. This reduces worst-case cache
//! misses per lookup and insertion from `k` to **1**, providing substantially
//! higher throughput on large filters that exceed L2/L3 cache.

use crate::bloom::sanitize_fpr;
use crate::error::{BloomError, MAX_BLOOM_BYTES};
use crate::hash::{fast_range, hash128, mix64};

const BLOCKED_MAGIC: &[u8; 4] = b"RWBB";
const BLOCKED_VERSION: u8 = 1;
const BLOCKED_HEADER_LEN: usize = 32;
const BLOCK_BITS: usize = 512;
const BLOCK_BYTES: usize = 64;
const MAX_BLOCKED_HASHES: usize = 32;

/// A 64-byte (512-bit) cache-line-aligned block.
#[repr(C, align(64))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Block {
    words: [u64; 8],
}

impl Block {
    const ZERO: Self = Self { words: [0u64; 8] };
}

/// A cache-efficient Blocked Bloom Filter where every item maps to a single
/// 64-byte (512-bit) cache-line-aligned block.
///
/// Compared to [`crate::BloomFilter`], `BlockedBloomFilter` incurs at most
/// **one cache miss** per `insert` or `contains` call regardless of `k`, at
/// the cost of ~12% extra memory to compensate for per-block occupancy variance.
///
/// # Example
///
/// ```rust
/// use rustywallet_bloom::BlockedBloomFilter;
///
/// let mut filter = BlockedBloomFilter::new(100_000, 0.01);
/// filter.insert("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
/// assert!(filter.contains("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct BlockedBloomFilter {
    blocks: Vec<Block>,
    num_hashes: usize,
    count: usize,
}

impl BlockedBloomFilter {
    /// Compute optimal block count and hash count for a target capacity and FPR.
    fn compute_params(expected_items: usize, fpr: f64) -> (usize, usize) {
        let n = expected_items.max(1) as f64;
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;

        // Slight overhead factor to offset Poisson block-load variance
        let overhead = if fpr >= 0.01 {
            1.12
        } else if fpr >= 0.001 {
            1.18
        } else {
            1.25
        };

        let bits_f64 = ((-n * fpr.ln()) / ln2_sq * overhead).ceil();
        let max_blocks = (MAX_BLOOM_BYTES / BLOCK_BYTES).max(1);
        let num_blocks = if !bits_f64.is_finite() {
            max_blocks
        } else {
            let blocks_f64 = (bits_f64 / BLOCK_BITS as f64).ceil();
            if blocks_f64 >= max_blocks as f64 {
                max_blocks
            } else {
                (blocks_f64 as usize).max(1)
            }
        };

        let num_bits = num_blocks.saturating_mul(BLOCK_BITS);
        let num_hashes = ((num_bits as f64 / n) * std::f64::consts::LN_2).round() as usize;
        let num_hashes = num_hashes.clamp(3, MAX_BLOCKED_HASHES);
        (num_blocks, num_hashes)
    }

    /// Creates a new cache-line-aligned Blocked Bloom filter optimized for the
    /// expected number of items and desired false positive rate.
    ///
    /// Non-finite or out-of-range false positive rates (including `NaN`) are
    /// safely clamped (`NaN` defaults to `0.01`). For strict validation and
    /// allocation-cap enforcement, use [`BlockedBloomFilter::try_new`].
    pub fn new(expected_items: usize, false_positive_rate: f64) -> Self {
        let fpr = sanitize_fpr(false_positive_rate, 1e-10);
        let (num_blocks, num_hashes) = Self::compute_params(expected_items, fpr);

        Self {
            blocks: vec![Block::ZERO; num_blocks],
            num_hashes,
            count: 0,
        }
    }

    /// Creates a new Blocked Bloom filter with strict parameter validation and
    /// an allocation sanity cap ([`MAX_BLOOM_BYTES`]).
    pub fn try_new(expected_items: usize, false_positive_rate: f64) -> Result<Self, BloomError> {
        Self::try_new_with_max_bytes(expected_items, false_positive_rate, MAX_BLOOM_BYTES)
    }

    /// Creates a new Blocked Bloom filter with strict parameter validation and
    /// a custom maximum allocation size in bytes.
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

        let fpr = false_positive_rate.clamp(1e-10, 0.5);
        let n = expected_items as f64;
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;
        let overhead = if fpr >= 0.01 {
            1.12
        } else if fpr >= 0.001 {
            1.18
        } else {
            1.25
        };
        let bits_f64 = ((-n * fpr.ln()) / ln2_sq * overhead).ceil();

        if !bits_f64.is_finite() || bits_f64 > (usize::MAX as f64) {
            return Err(BloomError::CapacityExceeded {
                requested_bytes: usize::MAX,
                max_bytes,
            });
        }

        let num_blocks = (bits_f64 as usize).div_ceil(BLOCK_BITS).max(1);
        let requested_bytes = num_blocks.saturating_mul(BLOCK_BYTES);
        if requested_bytes > max_bytes {
            return Err(BloomError::CapacityExceeded {
                requested_bytes,
                max_bytes,
            });
        }

        let num_bits = num_blocks.saturating_mul(BLOCK_BITS);
        let num_hashes = ((num_bits as f64 / n) * std::f64::consts::LN_2).round() as usize;
        let num_hashes = num_hashes.clamp(3, MAX_BLOCKED_HASHES);

        Ok(Self {
            blocks: vec![Block::ZERO; num_blocks],
            num_hashes,
            count: 0,
        })
    }

    /// Creates a Blocked Bloom filter with explicit parameters.
    ///
    /// `num_bits` is rounded up to the next multiple of 512 bits (minimum 512).
    pub fn with_params(num_bits: usize, num_hashes: usize) -> Self {
        let num_blocks = num_bits.div_ceil(BLOCK_BITS).max(1);
        let num_hashes = num_hashes.clamp(1, MAX_BLOCKED_HASHES);

        Self {
            blocks: vec![Block::ZERO; num_blocks],
            num_hashes,
            count: 0,
        }
    }

    /// Inserts an item into the filter, touching only a single 64-byte cache line.
    #[inline]
    pub fn insert<T: AsRef<[u8]>>(&mut self, item: T) {
        let (h1, h2) = hash128(item.as_ref());
        let block_idx = fast_range(h1, self.blocks.len());
        let words = &mut self.blocks[block_idx].words;

        if self.num_hashes <= 7 {
            let mut w = h2;
            for _ in 0..self.num_hashes {
                let bit_pos = (w & 0x1ff) as usize;
                w >>= 9;
                words[bit_pos >> 6] |= 1u64 << (bit_pos & 63);
            }
        } else {
            let mut w = h2;
            let mut remaining = 7usize;
            let mut seed = h1.rotate_left(32) ^ h2;
            for _ in 0..self.num_hashes {
                if remaining == 0 {
                    seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    w = mix64(seed);
                    remaining = 7;
                }
                let bit_pos = (w & 0x1ff) as usize;
                w >>= 9;
                remaining -= 1;
                words[bit_pos >> 6] |= 1u64 << (bit_pos & 63);
            }
        }

        self.count += 1;
    }

    /// Checks whether an item might be in the filter, touching only a single
    /// 64-byte cache line.
    #[inline]
    pub fn contains<T: AsRef<[u8]>>(&self, item: T) -> bool {
        let (h1, h2) = hash128(item.as_ref());
        let block_idx = fast_range(h1, self.blocks.len());
        let words = &self.blocks[block_idx].words;

        if self.num_hashes <= 7 {
            let mut w = h2;
            let mut hit = 1u64;
            for _ in 0..self.num_hashes {
                let bit_pos = (w & 0x1ff) as usize;
                w >>= 9;
                hit &= words[bit_pos >> 6] >> (bit_pos & 63);
            }
            return (hit & 1) != 0;
        }

        let mut w = h2;
        let mut remaining = 7usize;
        let mut seed = h1.rotate_left(32) ^ h2;
        for _ in 0..self.num_hashes {
            if remaining == 0 {
                seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
                w = mix64(seed);
                remaining = 7;
            }
            let bit_pos = (w & 0x1ff) as usize;
            w >>= 9;
            remaining -= 1;
            if (words[bit_pos >> 6] & (1u64 << (bit_pos & 63))) == 0 {
                return false;
            }
        }
        true
    }

    /// Merges (unions) another compatible Blocked Bloom filter into `self`.
    pub fn merge(&mut self, other: &Self) -> Result<(), BloomError> {
        if self.blocks.len() != other.blocks.len() || self.num_hashes != other.num_hashes {
            return Err(BloomError::IncompatibleFilters {
                expected_bits: self.num_bits(),
                actual_bits: other.num_bits(),
                expected_hashes: self.num_hashes,
                actual_hashes: other.num_hashes,
            });
        }

        for (dst, src) in self.blocks.iter_mut().zip(&other.blocks) {
            for i in 0..8 {
                dst.words[i] |= src.words[i];
            }
        }
        self.count = self.count.saturating_add(other.count);
        Ok(())
    }

    /// Intersects another compatible Blocked Bloom filter into `self`.
    pub fn intersect(&mut self, other: &Self) -> Result<(), BloomError> {
        if self.blocks.len() != other.blocks.len() || self.num_hashes != other.num_hashes {
            return Err(BloomError::IncompatibleFilters {
                expected_bits: self.num_bits(),
                actual_bits: other.num_bits(),
                expected_hashes: self.num_hashes,
                actual_hashes: other.num_hashes,
            });
        }

        let mut changed = false;
        let mut bits_set: usize = 0;
        for (dst, src) in self.blocks.iter_mut().zip(&other.blocks) {
            for i in 0..8 {
                let new_val = dst.words[i] & src.words[i];
                if new_val != dst.words[i] {
                    changed = true;
                    dst.words[i] = new_val;
                }
                bits_set += new_val.count_ones() as usize;
            }
        }

        if bits_set == 0 {
            self.count = 0;
        } else if !changed {
            self.count = self.count.min(other.count);
        } else {
            let m = self.num_bits() as f64;
            let k = self.num_hashes as f64;
            let fill = (bits_set as f64 / m).min(1.0 - f64::EPSILON);
            let est = (-(m / k) * (1.0 - fill).ln()).round() as usize;
            self.count = est.clamp(1, self.count.min(other.count).max(1));
        }
        Ok(())
    }

    /// Serializes this Blocked Bloom filter into a portable little-endian byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BLOCKED_HEADER_LEN + self.blocks.len() * BLOCK_BYTES);
        out.extend_from_slice(BLOCKED_MAGIC);
        out.push(BLOCKED_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&(self.blocks.len() as u64).to_le_bytes());
        out.extend_from_slice(&(self.num_hashes as u64).to_le_bytes());
        out.extend_from_slice(&(self.count as u64).to_le_bytes());
        for block in &self.blocks {
            for &word in &block.words {
                out.extend_from_slice(&word.to_le_bytes());
            }
        }
        out
    }

    /// Deserializes a Blocked Bloom filter from bytes created by [`BlockedBloomFilter::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BloomError> {
        if bytes.len() < BLOCKED_HEADER_LEN {
            return Err(BloomError::InvalidFormat("Truncated header".into()));
        }
        if &bytes[0..4] != BLOCKED_MAGIC {
            return Err(BloomError::InvalidFormat("Invalid magic bytes".into()));
        }
        if bytes[4] != BLOCKED_VERSION {
            return Err(BloomError::InvalidFormat(format!(
                "Unsupported version: {}",
                bytes[4]
            )));
        }

        let num_blocks_u64 = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let num_hashes_u64 = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let count_u64 = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

        let num_blocks = usize::try_from(num_blocks_u64)
            .map_err(|_| BloomError::InvalidFormat("num_blocks overflow".into()))?;
        let num_hashes = usize::try_from(num_hashes_u64)
            .map_err(|_| BloomError::InvalidFormat("num_hashes overflow".into()))?;
        let count = usize::try_from(count_u64)
            .map_err(|_| BloomError::InvalidFormat("count overflow".into()))?;

        if num_blocks == 0 {
            return Err(BloomError::InvalidFormat("num_blocks must be >= 1".into()));
        }
        if num_hashes == 0 || num_hashes > MAX_BLOCKED_HASHES {
            return Err(BloomError::InvalidFormat(format!(
                "Invalid num_hashes: {}",
                num_hashes
            )));
        }

        let payload_bytes = num_blocks
            .checked_mul(BLOCK_BYTES)
            .ok_or_else(|| BloomError::InvalidFormat("Payload size overflow".into()))?;
        if payload_bytes > MAX_BLOOM_BYTES {
            return Err(BloomError::CapacityExceeded {
                requested_bytes: payload_bytes,
                max_bytes: MAX_BLOOM_BYTES,
            });
        }

        let expected_len = BLOCKED_HEADER_LEN
            .checked_add(payload_bytes)
            .ok_or_else(|| BloomError::InvalidFormat("Total size overflow".into()))?;
        if bytes.len() != expected_len {
            return Err(BloomError::InvalidFormat(format!(
                "Length mismatch: expected {} bytes, got {}",
                expected_len,
                bytes.len()
            )));
        }

        let payload = &bytes[BLOCKED_HEADER_LEN..];
        let mut blocks = Vec::with_capacity(num_blocks);
        for b in 0..num_blocks {
            let base = b * BLOCK_BYTES;
            let mut words = [0u64; 8];
            for (i, w) in words.iter_mut().enumerate() {
                let off = base + i * 8;
                *w = u64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
            }
            blocks.push(Block { words });
        }

        Ok(Self {
            blocks,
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
        self.blocks.len() * BLOCK_BYTES
    }

    /// Returns the number of 64-byte (512-bit) cache-line blocks.
    pub fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Returns the total number of bits in the filter.
    pub fn num_bits(&self) -> usize {
        self.blocks.len() * BLOCK_BITS
    }

    /// Returns the number of hash probes per item within a block.
    pub fn num_hashes(&self) -> usize {
        self.num_hashes
    }

    /// Returns the estimated false positive rate based on current per-block fill.
    pub fn estimated_fpr(&self) -> f64 {
        let sum_block_fpr: f64 = self
            .blocks
            .iter()
            .map(|b| {
                let ones: u32 = b.words.iter().map(|w| w.count_ones()).sum();
                let fill = ones as f64 / BLOCK_BITS as f64;
                fill.powi(self.num_hashes as i32)
            })
            .sum();
        sum_block_fpr / self.blocks.len() as f64
    }

    /// Clears all items from the filter.
    pub fn clear(&mut self) {
        self.blocks.fill(Block::ZERO);
        self.count = 0;
    }
}

impl std::fmt::Debug for BlockedBloomFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockedBloomFilter")
            .field("items", &self.count)
            .field("blocks", &self.blocks.len())
            .field("bits", &self.num_bits())
            .field("hashes", &self.num_hashes)
            .field("memory_bytes", &self.memory_usage())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_block_cache_line_alignment() {
        assert_eq!(std::mem::size_of::<Block>(), 64);
        assert_eq!(std::mem::align_of::<Block>(), 64);

        let filter = BlockedBloomFilter::new(10_000, 0.01);
        let ptr = filter.blocks.as_ptr() as usize;
        assert_eq!(
            ptr % 64,
            0,
            "BlockedBloomFilter buffer must be 64-byte aligned"
        );
    }

    #[test]
    fn test_basic_insert_contains_and_clear() {
        let mut filter = BlockedBloomFilter::new(1000, 0.01);
        assert!(filter.is_empty());

        filter.insert("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        filter.insert("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");

        assert!(filter.contains("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(filter.contains("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert_eq!(filter.len(), 2);

        filter.clear();
        assert!(filter.is_empty());
        assert!(!filter.contains("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
    }

    #[test]
    fn test_false_positive_rate_1pct_and_01pct() {
        for fpr in [0.01, 0.001] {
            let items = 20_000usize;
            let mut filter = BlockedBloomFilter::new(items, fpr);

            for i in 0..items {
                filter.insert(format!("item_{}", i));
            }
            for i in 0..items {
                assert!(filter.contains(format!("item_{}", i)));
            }

            let probes = 20_000usize;
            let mut fps = 0usize;
            for i in 0..probes {
                if filter.contains(format!("absent_{}", i)) {
                    fps += 1;
                }
            }
            let actual = fps as f64 / probes as f64;
            assert!(
                actual < fpr * 2.5,
                "BlockedBloomFilter FPR too high for target {}: actual {}",
                fpr,
                actual
            );
        }
    }

    #[test]
    fn test_nan_and_try_new() {
        let nan_f = BlockedBloomFilter::new(1000, f64::NAN);
        let def_f = BlockedBloomFilter::new(1000, 0.01);
        assert_eq!(nan_f.num_blocks(), def_f.num_blocks());
        assert_eq!(nan_f.num_hashes(), def_f.num_hashes());

        assert_eq!(
            BlockedBloomFilter::try_new(1000, f64::NAN),
            Err(BloomError::InvalidFalsePositiveRate)
        );
        assert!(matches!(
            BlockedBloomFilter::try_new(0, 0.01),
            Err(BloomError::CapacityExceeded { .. })
        ));
        assert!(matches!(
            BlockedBloomFilter::try_new_with_max_bytes(10_000, 0.01, 512),
            Err(BloomError::CapacityExceeded { .. })
        ));
    }

    #[test]
    fn test_serialization_and_set_ops() {
        let mut a = BlockedBloomFilter::new(1000, 0.01);
        let mut b = BlockedBloomFilter::new(1000, 0.01);
        a.insert("only_a");
        a.insert("shared");
        b.insert("only_b");
        b.insert("shared");

        let bytes = a.to_bytes();
        let restored = BlockedBloomFilter::from_bytes(&bytes).unwrap();
        assert_eq!(a, restored);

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
    }
}
