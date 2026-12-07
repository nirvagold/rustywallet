//! Cache-friendly vectorized batch key utilities and CPU capability detection.
//!
//! Uses OS-seeded ChaCha20 CSPRNG batching, zero-intermediate-allocation LUT hex encoding,
//! and branchless constant-time scalar validation designed for compiler auto-vectorization.

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use rustywallet_keys::private_key::PrivateKey;
use zeroize::Zeroizing;

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

/// Batch processor for cache-friendly key generation and encoding.
///
/// Queries host SIMD width to pick cache-friendly batch sizes and uses per-thread
/// ChaCha20 CSPRNG streams plus zero-intermediate-allocation LUT hex encoding.
pub struct SimdBatchProcessor {
    /// Number of keys to process per batch
    batch_size: usize,
}

impl Default for SimdBatchProcessor {
    fn default() -> Self {
        Self::new()
    }
}

impl SimdBatchProcessor {
    /// Create a new batch processor sized to host CPU vector width.
    pub fn new() -> Self {
        Self {
            batch_size: Self::optimal_batch_size(),
        }
    }

    /// Get a cache-friendly batch size scaled to host CPU SIMD register width.
    pub fn optimal_batch_size() -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("avx512f") {
                16
            } else if is_x86_feature_detected!("avx2") {
                8
            } else {
                4
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            8
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            4
        }
    }

    /// Check if host CPU supports SIMD instruction sets (used by compiler auto-vectorization).
    pub fn is_available() -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            is_x86_feature_detected!("sse2")
        }
        #[cfg(target_arch = "aarch64")]
        {
            true
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    }

    /// Get highest detected CPU SIMD ISA name for the current host.
    pub fn feature_name() -> &'static str {
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("avx512f") {
                "AVX-512"
            } else if is_x86_feature_detected!("avx2") {
                "AVX2"
            } else if is_x86_feature_detected!("sse2") {
                "SSE2"
            } else {
                "None"
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            "NEON"
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            "None"
        }
    }

    /// Set the batch size.
    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.batch_size = size.max(1);
        self
    }

    /// Generate `count` keys in cache-friendly batches using an OS-seeded ChaCha20 CSPRNG
    /// and apply `processor` to each generated key.
    pub fn process_batch<F>(&self, count: usize, mut processor: F) -> Vec<PrivateKey>
    where
        F: FnMut(&PrivateKey),
    {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        let mut rng = ChaCha20Rng::from_seed(*seed);

        let mut keys = Vec::with_capacity(count);
        let batch_len = self.batch_size.max(1);
        let mut batch = Vec::with_capacity(batch_len);

        let mut remaining = count;
        while remaining > 0 {
            let n = remaining.min(batch_len);
            batch.clear();
            for _ in 0..n {
                batch.push(PrivateKey::random_with_rng(&mut rng));
            }
            for key in &batch {
                processor(key);
            }
            keys.append(&mut batch);
            remaining -= n;
        }

        keys
    }

    /// Convert keys to lowercase hex strings with direct pre-allocated LUT encoding.
    pub fn keys_to_hex(&self, keys: &[PrivateKey]) -> Vec<String> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            out.push(simd_hex_encode(key.as_bytes()));
        }
        out
    }

    /// Parallel CSPRNG batch generation across CPU threads.
    pub fn parallel_generate(&self, count: usize) -> Vec<PrivateKey> {
        if count == 0 {
            return Vec::new();
        }
        let chunk_size = (self.batch_size * 512).max(1024);
        let num_chunks = count.div_ceil(chunk_size);

        (0..num_chunks)
            .into_par_iter()
            .flat_map(|chunk_idx| {
                let start = chunk_idx * chunk_size;
                let chunk_count = (count - start).min(chunk_size);

                let mut seed = Zeroizing::new([0u8; 32]);
                rand::rngs::OsRng.fill_bytes(&mut *seed);
                let mut rng = ChaCha20Rng::from_seed(*seed);

                let mut local = Vec::with_capacity(chunk_count);
                for _ in 0..chunk_count {
                    local.push(PrivateKey::random_with_rng(&mut rng));
                }
                local
            })
            .collect()
    }
}

/// Fast LUT hex encoding into a pre-allocated buffer (auto-vectorization friendly).
#[inline]
pub fn simd_hex_encode(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len() * 2];
    encode_hex_into(bytes, &mut out);
    String::from_utf8(out).expect("hex table contains only valid ASCII")
}

/// Write lowercase hex representation of `bytes` directly into `dst` (which must have length `bytes.len() * 2`).
#[inline]
#[allow(clippy::chunks_exact_to_as_chunks)] // Keep MSRV 1.85 compatibility
pub fn encode_hex_into(bytes: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(dst.len(), bytes.len() * 2);
    for (&byte, pair) in bytes.iter().zip(dst.chunks_exact_mut(2)) {
        pair[0] = HEX_CHARS[(byte >> 4) as usize];
        pair[1] = HEX_CHARS[(byte & 0x0f) as usize];
    }
}

/// Lexicographical comparison of 32-byte key buffers (for sorting/deduping; NOT constant-time).
///
/// For constant-time equality of secret keys, use `PrivateKey::eq`.
#[inline]
pub fn simd_compare_keys(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    a.cmp(b)
}

/// Batch key validation using branchless constant-time scalar range checks.
pub fn simd_validate_keys(keys: &[[u8; 32]]) -> Vec<bool> {
    keys.iter().map(PrivateKey::is_valid).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simd_availability() {
        let _available = SimdBatchProcessor::is_available();
        let feature = SimdBatchProcessor::feature_name();
        assert!(!feature.is_empty());
    }

    #[test]
    fn test_optimal_batch_size() {
        let size = SimdBatchProcessor::optimal_batch_size();
        assert!(size >= 4);
    }

    #[test]
    fn test_simd_batch_processor() {
        let processor = SimdBatchProcessor::new();
        let mut count = 0;

        let keys = processor.process_batch(100, |_| {
            count += 1;
        });

        assert_eq!(keys.len(), 100);
        assert_eq!(count, 100);
    }

    #[test]
    fn test_parallel_generate() {
        let processor = SimdBatchProcessor::new();
        let keys = processor.parallel_generate(1000);

        assert_eq!(keys.len(), 1000);

        let hex_keys: std::collections::HashSet<_> = keys.iter().map(|k| k.to_hex()).collect();
        assert_eq!(hex_keys.len(), 1000);
    }

    #[test]
    fn test_simd_hex_encode() {
        let bytes = [0x12, 0x34, 0xab, 0xcd];
        let hex = simd_hex_encode(&bytes);
        assert_eq!(hex, "1234abcd");
    }

    #[test]
    fn test_keys_to_hex() {
        let processor = SimdBatchProcessor::new();
        let keys: Vec<_> = (0..10).map(|_| PrivateKey::random()).collect();

        let hex_strings = processor.keys_to_hex(&keys);

        assert_eq!(hex_strings.len(), 10);
        for (k, h) in keys.iter().zip(hex_strings.iter()) {
            assert_eq!(h.len(), 64);
            assert_eq!(h, &k.to_hex());
        }
    }
}
