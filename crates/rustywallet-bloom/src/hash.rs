//! Fast hash functions and range reduction for Bloom filters.
//!
//! Uses a single-pass 128-bit word-at-a-time mixing hash (wyhash-style 128-bit
//! multiply-fold) paired with Lemire's fast-range reduction to avoid integer
//! division in hot insert/lookup paths.

const K0: u64 = 0xa076_1d64_78bd_642f;
const K1: u64 = 0xe703_7ed1_a0b4_28db;
const K2: u64 = 0x8ebc_6af0_9c88_c6e3;
const K3: u64 = 0x5899_65cc_7537_4cc3;

/// 128-bit multiply-fold mixing step (wymix).
#[inline(always)]
fn wymix(a: u64, b: u64) -> u64 {
    let r = (a as u128) * (b as u128);
    (r as u64) ^ ((r >> 64) as u64)
}

/// Mix a 64-bit value with full avalanche (used to expand extra hash bits).
#[inline(always)]
pub fn mix64(x: u64) -> u64 {
    wymix(x ^ K0, K1)
}

#[inline(always)]
fn read_u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

#[inline(always)]
fn read_u32_le(bytes: &[u8]) -> u64 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64
}

/// Single-pass 128-bit word-at-a-time mixing hash returning `(h1, h2)`.
///
/// Processes 16 bytes (two `u64` words) per iteration in two independent lanes
/// and finishes with a full 128-bit avalanche finalizer so every bit of both
/// `h1` and `h2` is uniformly distributed.
#[inline]
pub fn hash128(data: &[u8]) -> (u64, u64) {
    let len = data.len();
    let len64 = len as u64;
    let mut s0 = K0.wrapping_add(len64.wrapping_mul(K1));
    let mut s1 = K2.wrapping_add(len64.wrapping_mul(K3));

    let mut rem = data;
    while rem.len() >= 16 {
        let w0 = read_u64_le(&rem[0..8]);
        let w1 = read_u64_le(&rem[8..16]);
        s0 = wymix(s0 ^ w0, K1 ^ w1);
        s1 = wymix(s1 ^ w1, K3 ^ w0);
        rem = &rem[16..];
    }

    let (tail0, tail1) = match rem.len() {
        0 => (0u64, 0u64),
        1..=3 => {
            let a = ((rem[0] as u64) << 16)
                | ((rem[rem.len() >> 1] as u64) << 8)
                | (rem[rem.len() - 1] as u64);
            (a, rem.len() as u64)
        }
        4..=7 => {
            let a = read_u32_le(&rem[0..4]);
            let b = read_u32_le(&rem[rem.len() - 4..]);
            (a, b)
        }
        8..=15 => {
            let a = read_u64_le(&rem[0..8]);
            let b = read_u64_le(&rem[rem.len() - 8..]);
            (a, b)
        }
        _ => unreachable!(),
    };

    let m0 = wymix(s0 ^ tail0 ^ K3, s1 ^ tail1 ^ K1);
    let m1 = wymix(s1 ^ tail1 ^ K0, s0 ^ tail0 ^ K2);
    let h1 = wymix(m0 ^ len64 ^ K1, m1 ^ K0);
    let h2 = wymix(m1 ^ len64 ^ K3, m0 ^ K2);
    (h1, h2)
}

/// Lemire's fast-range reduction mapping a 64-bit hash into `[0, size)`.
///
/// Replaces expensive integer modulo (`% size`) with a single 128-bit
/// widening multiply and shift.
#[inline(always)]
pub fn fast_range(hash: u64, size: usize) -> usize {
    ((hash as u128 * size as u128) >> 64) as usize
}

/// Double hashing technique using Lemire fast-range reduction.
///
/// Generates `k` hash positions in `[0, size)` from two base hashes:
/// `pos(i) = fast_range(h1 + i * h2, size)`.
#[allow(dead_code)]
#[inline(always)]
pub fn double_hash(h1: u64, h2: u64, i: usize, size: usize) -> usize {
    let h = h1.wrapping_add((i as u64).wrapping_mul(h2));
    fast_range(h, size)
}

/// FNV-1a 64-bit hash (kept for compatibility).
#[allow(dead_code)]
#[inline]
pub fn fnv1a_64(data: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut hash = FNV_OFFSET;
    for byte in data {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// FNV-1a 64-bit hash with seed (kept for compatibility).
#[allow(dead_code)]
#[inline]
pub fn fnv1a_64_seeded(data: &[u8], seed: u64) -> u64 {
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut hash = seed;
    for byte in data {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash128_consistency_and_lengths() {
        for len in 0..=64 {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
            let first = hash128(&data);
            let second = hash128(&data);
            assert_eq!(first, second);
            assert_ne!(first.0, 0);
            assert_ne!(first.1, 0);
            assert_ne!(first.0, first.1);
        }
    }

    #[test]
    fn test_hash128_distinct_inputs() {
        assert_ne!(hash128(b""), hash128(b"\0"));
        assert_ne!(hash128(b"\0"), hash128(b"\0\0"));
        assert_ne!(hash128(b"a"), hash128(b"b"));
        assert_ne!(hash128(b"hello"), hash128(b"world"));
        assert_ne!(
            hash128(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            hash128(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")
        );
    }

    #[test]
    fn test_fast_range_bounds() {
        for size in [1usize, 7, 64, 512, 1000, 9_585_059] {
            for i in 0..1000u64 {
                let (h1, h2) = hash128(&i.to_le_bytes());
                assert!(fast_range(h1, size) < size);
                assert!(fast_range(h2, size) < size);
            }
            assert!(fast_range(u64::MAX, size) < size);
            assert_eq!(fast_range(0, size), 0);
        }
    }

    #[test]
    fn test_fnv1a_consistency() {
        let data = b"hello world";
        let h1 = fnv1a_64(data);
        let h2 = fnv1a_64(data);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_fnv1a_different_inputs() {
        let h1 = fnv1a_64(b"hello");
        let h2 = fnv1a_64(b"world");
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_double_hash_distribution() {
        let (h1, h2) = hash128(b"test");
        let size = 1000;
        let mut positions = Vec::new();

        for i in 0..7 {
            let pos = double_hash(h1, h2 | 1, i, size);
            assert!(pos < size);
            positions.push(pos);
        }

        // All positions should be different (with high probability)
        positions.sort();
        positions.dedup();
        assert!(positions.len() >= 5, "Too many collisions");
    }
}
