//! Fast key generation and genuine EC batch point-addition engine.
//!
//! This module provides:
//! - [`FastKeyGenerator`]: Per-thread ChaCha20 CSPRNG rejection sampling for independent
//!   cryptographically secure private keys (zero wasted EC scalar multiplications).
//! - [`EcBatchStepper`]: Genuine secp256k1 projective point addition (`P_{i+1} = P_i + step*G`)
//!   combined with Montgomery batch Z-coordinate inversion (`ProjectivePoint::batch_normalize`),
//!   reducing modular inversions from `N` down to `1` per batch.
//! - [`BatchKeypairGenerator`]: Parallel EC keypair generator backed by [`EcBatchStepper`].
//! - [`IncrementalKeyGenerator`]: Sequential key & keypair range generator.

use k256::elliptic_curve::group::{Curve, GroupEncoding};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use rustywallet_keys::private_key::PrivateKey;
use rustywallet_keys::public_key::PublicKey;
use zeroize::Zeroizing;

/// Default Montgomery batch-inversion window (fits comfortably in L1 cache).
pub const DEFAULT_EC_BATCH_SIZE: usize = 256;

/// secp256k1 curve order - 1 (maximum valid scalar).
pub(crate) const MAX_VALID_KEY: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40,
];

/// Run a closure on a custom-sized rayon thread pool when `threads` is `Some(n)`,
/// or on the global rayon thread pool otherwise.
pub(crate) fn run_in_pool<R: Send>(threads: Option<usize>, f: impl FnOnce() -> R + Send) -> R {
    if let Some(n) = threads {
        if let Ok(pool) = rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .build()
        {
            return pool.install(f);
        }
    }
    f()
}

/// Fast cryptographically secure random key generator using per-thread ChaCha20 CSPRNG.
///
/// Seeds each worker chunk with a fresh 256-bit `OsRng` seed (zeroized on drop) and
/// generates independent secp256k1 private keys via direct constant-time rejection
/// sampling — avoiding both per-key OS syscalls and wasted elliptic curve multiplications.
pub struct FastKeyGenerator {
    /// Number of keys to generate
    count: usize,
    /// Whether to use parallel processing
    parallel: bool,
    /// Chunk size for parallel processing
    chunk_size: usize,
    /// Optional explicit thread count
    threads: Option<usize>,
}

impl FastKeyGenerator {
    /// Create a new fast key generator.
    pub fn new(count: usize) -> Self {
        Self {
            count,
            parallel: true,
            chunk_size: 10_000,
            threads: None,
        }
    }

    /// Set whether to use parallel processing.
    pub fn parallel(mut self, enabled: bool) -> Self {
        self.parallel = enabled;
        self
    }

    /// Set the chunk size for parallel processing.
    pub fn chunk_size(mut self, size: usize) -> Self {
        self.chunk_size = size.max(1);
        self
    }

    /// Set the number of worker threads for parallel processing.
    pub fn threads(mut self, count: usize) -> Self {
        self.threads = Some(count.max(1));
        self
    }

    /// Generate cryptographically independent random private keys.
    pub fn generate(self) -> Vec<PrivateKey> {
        if self.count == 0 {
            return Vec::new();
        }
        if self.parallel {
            self.generate_parallel()
        } else {
            self.generate_sequential()
        }
    }

    /// Generate keys sequentially with ChaCha20 CSPRNG seeded from OS entropy.
    fn generate_sequential(self) -> Vec<PrivateKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        let mut rng = ChaCha20Rng::from_seed(*seed);

        let mut keys = Vec::with_capacity(self.count);
        for _ in 0..self.count {
            keys.push(PrivateKey::random_with_rng(&mut rng));
        }
        keys
    }

    /// Generate keys in parallel with per-chunk 256-bit OS-seeded ChaCha20 CSPRNGs.
    fn generate_parallel(self) -> Vec<PrivateKey> {
        let count = self.count;
        let chunk_size = self.chunk_size.max(1);
        let num_chunks = count.div_ceil(chunk_size);

        run_in_pool(self.threads, || {
            (0..num_chunks)
                .into_par_iter()
                .flat_map(|chunk_idx| {
                    let start = chunk_idx * chunk_size;
                    let end = (start + chunk_size).min(count);
                    let chunk_count = end - start;

                    let mut seed = Zeroizing::new([0u8; 32]);
                    rand::rngs::OsRng.fill_bytes(&mut *seed);
                    let mut rng = ChaCha20Rng::from_seed(*seed);

                    let mut chunk = Vec::with_capacity(chunk_count);
                    for _ in 0..chunk_count {
                        chunk.push(PrivateKey::random_with_rng(&mut rng));
                    }
                    chunk
                })
                .collect()
        })
    }
}

/// Convert a valid 32-byte big-endian private key into a `k256::Scalar`.
#[inline]
pub(crate) fn bytes_to_scalar(bytes: &[u8; 32]) -> Scalar {
    Scalar::reduce(U256::from_be_slice(bytes))
}

/// Add a `u64` value to a 32-byte big-endian key, wrapping to `1` if it reaches/exceeds curve order.
/// Returns `true` if a wraparound occurred.
#[inline]
pub(crate) fn add_to_bytes_checked(bytes: &mut [u8; 32], value: u64) -> bool {
    let mut w3 = u64::from_be_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let (new_w3, carry) = w3.overflowing_add(value);
    w3 = new_w3;
    bytes[24..32].copy_from_slice(&w3.to_be_bytes());

    let mut c = carry as u64;
    if c != 0 {
        for limb_idx in (0..3).rev() {
            let off = limb_idx * 8;
            let limb = u64::from_be_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            let (new_limb, next_carry) = limb.overflowing_add(c);
            bytes[off..off + 8].copy_from_slice(&new_limb.to_be_bytes());
            c = next_carry as u64;
            if c == 0 {
                break;
            }
        }
    }

    if c != 0 || !PrivateKey::is_valid(bytes) {
        *bytes = [0u8; 32];
        bytes[31] = 1;
        return true;
    }
    false
}

/// Subtract a `u64` value from a 32-byte big-endian key, wrapping to `n - 1` on underflow.
/// Returns `true` if a wraparound occurred.
#[inline]
pub(crate) fn sub_from_bytes_checked(bytes: &mut [u8; 32], value: u64) -> bool {
    let mut w3 = u64::from_be_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let (new_w3, borrow) = w3.overflowing_sub(value);
    w3 = new_w3;
    bytes[24..32].copy_from_slice(&w3.to_be_bytes());

    let mut b = borrow as u64;
    if b != 0 {
        for limb_idx in (0..3).rev() {
            let off = limb_idx * 8;
            let limb = u64::from_be_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            let (new_limb, next_borrow) = limb.overflowing_sub(b);
            bytes[off..off + 8].copy_from_slice(&new_limb.to_be_bytes());
            b = next_borrow as u64;
            if b == 0 {
                break;
            }
        }
    }

    if b != 0 || !PrivateKey::is_valid(bytes) {
        *bytes = MAX_VALID_KEY;
        return true;
    }
    false
}

/// Add a `u128` offset to a 32-byte big-endian key (used to partition ranges across threads).
pub(crate) fn add_u128_to_bytes(bytes: &mut [u8; 32], offset: u128) {
    let lo = offset as u64;
    let hi = (offset >> 64) as u64;

    let w3 = u64::from_be_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let (n3, c3) = w3.overflowing_add(lo);
    bytes[24..32].copy_from_slice(&n3.to_be_bytes());

    let w2 = u64::from_be_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let (t2, c2a) = w2.overflowing_add(hi);
    let (n2, c2b) = t2.overflowing_add(c3 as u64);
    bytes[16..24].copy_from_slice(&n2.to_be_bytes());

    let mut carry = (c2a | c2b) as u64;
    for limb_idx in (0..2).rev() {
        if carry == 0 {
            break;
        }
        let off = limb_idx * 8;
        let limb = u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        let (nl, nc) = limb.overflowing_add(carry);
        bytes[off..off + 8].copy_from_slice(&nl.to_be_bytes());
        carry = nc as u64;
    }

    if carry != 0 || !PrivateKey::is_valid(bytes) {
        *bytes = [0u8; 32];
        bytes[31] = 1;
    }
}

/// Genuine secp256k1 EC point-addition + Montgomery batch Z-inversion stepper.
///
/// Computes `P_0 = k_0 * G` once, then advances each key with a single mixed
/// projective-affine point addition (`P_{i+1} = P_i ± step*G`) and normalizes
/// an entire batch of points to affine coordinates with **one** modular inversion
/// via `k256::ProjectivePoint::batch_normalize`.
///
/// Reusable scratch buffers make repeated batch calls zero-allocation.
pub struct EcBatchStepper {
    current_key: Zeroizing<[u8; 32]>,
    current_point: ProjectivePoint,
    step: u64,
    step_affine: AffinePoint,
    forward: bool,
    proj_buf: Vec<ProjectivePoint>,
    aff_buf: Vec<AffinePoint>,
}

impl EcBatchStepper {
    /// Create a stepper starting from a cryptographically random 256-bit key (`OsRng`).
    pub fn random() -> Self {
        let start = PrivateKey::random();
        Self::from_key(&start, 1, true)
    }

    /// Create a stepper starting from a specific `PrivateKey` with step size and direction.
    pub fn from_key(start: &PrivateKey, step: u64, forward: bool) -> Self {
        let step = step.max(1);
        let current_key = Zeroizing::new(start.to_bytes());
        let scalar = bytes_to_scalar(&current_key);
        let current_point = ProjectivePoint::GENERATOR * scalar;

        let step_proj = if step == 1 {
            ProjectivePoint::GENERATOR
        } else {
            ProjectivePoint::GENERATOR * Scalar::from(step)
        };
        let step_affine = if forward {
            step_proj.to_affine()
        } else {
            (-step_proj).to_affine()
        };

        Self {
            current_key,
            current_point,
            step,
            step_affine,
            forward,
            proj_buf: Vec::with_capacity(DEFAULT_EC_BATCH_SIZE),
            aff_buf: Vec::with_capacity(DEFAULT_EC_BATCH_SIZE),
        }
    }

    /// Return the current 32-byte key (next key to be yielded).
    #[inline]
    pub fn current_key_bytes(&self) -> &[u8; 32] {
        &self.current_key
    }

    /// Advance the stepper by `count` points, normalizing all `count` affine points
    /// with a single Montgomery batch modular inversion, and pass each
    /// `(key_bytes, &AffinePoint)` to the visitor closure with zero heap allocations.
    ///
    /// Returning `Some(val)` from `visitor` stops iteration early and returns `Some(val)`.
    pub fn next_batch_with<T, F>(&mut self, count: usize, mut visitor: F) -> Option<T>
    where
        F: FnMut(&[u8; 32], &AffinePoint) -> Option<T>,
    {
        if count == 0 {
            return None;
        }

        // Snapshot starting key for this batch so we can reconstruct exact key bytes
        // for each item while advancing `self.current_key` and `self.current_point`.
        let mut batch_start_key = Zeroizing::new(*self.current_key);

        self.proj_buf.clear();
        if self.proj_buf.capacity() < count {
            self.proj_buf.reserve(count - self.proj_buf.len());
        }

        // Track if any wraparound happened so we stay exact even across curve order boundary.
        let mut any_wrap = false;
        for _ in 0..count {
            self.proj_buf.push(self.current_point);
            let wrapped = if self.forward {
                add_to_bytes_checked(&mut self.current_key, self.step)
            } else {
                sub_from_bytes_checked(&mut self.current_key, self.step)
            };
            if wrapped {
                any_wrap = true;
                self.current_point =
                    ProjectivePoint::GENERATOR * bytes_to_scalar(&self.current_key);
            } else {
                self.current_point += self.step_affine;
            }
        }

        // Single Montgomery batch inversion for all `count` points!
        self.aff_buf.resize(count, AffinePoint::IDENTITY);
        ProjectivePoint::batch_normalize(&self.proj_buf[..count], &mut self.aff_buf[..count]);

        let _ = any_wrap;
        for i in 0..count {
            if let Some(found) = visitor(&batch_start_key, &self.aff_buf[i]) {
                return Some(found);
            }
            if self.forward {
                add_to_bytes_checked(&mut batch_start_key, self.step);
            } else {
                sub_from_bytes_checked(&mut batch_start_key, self.step);
            }
        }

        None
    }

    /// Advance the stepper by `count` points and invoke `visitor(key_bytes, compressed_33)`
    /// with zero heap allocations after warmup. Returning `Some(val)` stops early.
    pub fn next_batch_compressed_with<T, F>(&mut self, count: usize, mut visitor: F) -> Option<T>
    where
        F: FnMut(&[u8; 32], &[u8; 33]) -> Option<T>,
    {
        self.next_batch_with(count, |k, aff| {
            let compressed = affine_to_compressed(aff);
            visitor(k, &compressed)
        })
    }

    /// Advance the stepper by `count` points and invoke `visitor(key_bytes, uncompressed_65)`
    /// with zero heap allocations after warmup. Returning `Some(val)` stops early.
    pub fn next_batch_uncompressed_with<T, F>(&mut self, count: usize, mut visitor: F) -> Option<T>
    where
        F: FnMut(&[u8; 32], &[u8; 65]) -> Option<T>,
    {
        self.next_batch_with(count, |k, aff| {
            let uncompressed = affine_to_uncompressed(aff);
            visitor(k, &uncompressed)
        })
    }

    /// Generate the next `count` `(PrivateKey, [u8; 33])` compressed pubkey pairs.
    pub fn next_batch_compressed(&mut self, count: usize) -> Vec<(PrivateKey, [u8; 33])> {
        let mut out = Vec::with_capacity(count);
        self.next_batch_with(count, |key_bytes, aff| {
            let compressed = affine_to_compressed(aff);
            if let Ok(pk) = PrivateKey::from_bytes(*key_bytes) {
                out.push((pk, compressed));
            }
            None::<()>
        });
        out
    }

    /// Generate the next `count` `(PrivateKey, PublicKey)` pairs using fast uncompressed import
    /// (avoiding redundant modular square-root Y decompression).
    pub fn next_batch_keypairs(&mut self, count: usize) -> Vec<(PrivateKey, PublicKey)> {
        let mut out = Vec::with_capacity(count);
        self.next_batch_with(count, |key_bytes, aff| {
            let uncompressed = affine_to_uncompressed(aff);
            if let (Ok(sk), Ok(pk)) = (
                PrivateKey::from_bytes(*key_bytes),
                PublicKey::from_uncompressed(&uncompressed),
            ) {
                out.push((sk, pk));
            }
            None::<()>
        });
        out
    }
}

/// Extract 33-byte SEC1 compressed public key from a `k256::AffinePoint` without heap allocation.
#[inline]
pub fn affine_to_compressed(aff: &AffinePoint) -> [u8; 33] {
    let bytes = aff.to_bytes();
    let mut out = [0u8; 33];
    out.copy_from_slice(bytes.as_slice());
    out
}

/// Extract 65-byte SEC1 uncompressed public key from a `k256::AffinePoint` without heap allocation.
#[inline]
pub fn affine_to_uncompressed(aff: &AffinePoint) -> [u8; 65] {
    let ep = aff.to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(ep.as_bytes());
    out
}

/// Parallel EC keypair generator using projective point addition + Montgomery batch inversion.
///
/// Each worker partition computes a single scalar multiplication `k_start * G`, then derives
/// subsequent public keys using mixed point addition `P += step*G` and normalizes batches
/// of [`DEFAULT_EC_BATCH_SIZE`] points with one modular inversion per batch.
///
/// # Security Note
/// Sequential keys generated by `BatchKeypairGenerator` are algebraically related (`k + i*step`).
/// Use this for range scanning, vanity search, or deterministic sweeps; use [`FastKeyGenerator`]
/// when independent random wallet keys are required.
pub struct BatchKeypairGenerator {
    start: Option<Zeroizing<[u8; 32]>>,
    count: usize,
    step: u64,
    forward: bool,
    parallel: bool,
    batch_size: usize,
    threads: Option<usize>,
}

impl BatchKeypairGenerator {
    /// Create a generator starting from a random 256-bit key per chunk.
    pub fn new(count: usize) -> Self {
        Self {
            start: None,
            count,
            step: 1,
            forward: true,
            parallel: true,
            batch_size: DEFAULT_EC_BATCH_SIZE,
            threads: None,
        }
    }

    /// Create a deterministic range generator starting from `base`.
    pub fn from_key(base: &PrivateKey, count: usize) -> Self {
        Self {
            start: Some(Zeroizing::new(base.to_bytes())),
            count,
            step: 1,
            forward: true,
            parallel: true,
            batch_size: DEFAULT_EC_BATCH_SIZE,
            threads: None,
        }
    }

    /// Set the scalar step size (default: `1`).
    pub fn step(mut self, step: u64) -> Self {
        self.step = step.max(1);
        self
    }

    /// Set scan direction (`true` = forward, `false` = backward).
    pub fn forward(mut self, forward: bool) -> Self {
        self.forward = forward;
        self
    }

    /// Enable or disable parallel execution (default: `true`).
    pub fn parallel(mut self, enabled: bool) -> Self {
        self.parallel = enabled;
        self
    }

    /// Set the Montgomery batch-inversion window size (default: `256`).
    pub fn batch_size(mut self, size: usize) -> Self {
        self.batch_size = size.max(1);
        self
    }

    /// Set explicit worker thread count.
    pub fn threads(mut self, count: usize) -> Self {
        self.threads = Some(count.max(1));
        self
    }

    /// Generate `(PrivateKey, [u8; 33])` compressed public key pairs.
    pub fn generate_compressed(self) -> Vec<(PrivateKey, [u8; 33])> {
        self.generate_filter_map(|key_bytes, aff| {
            let sk = PrivateKey::from_bytes(*key_bytes).ok()?;
            Some((sk, affine_to_compressed(aff)))
        })
    }

    /// Generate `(PrivateKey, PublicKey)` pairs.
    pub fn generate_keypairs(self) -> Vec<(PrivateKey, PublicKey)> {
        self.generate_filter_map(|key_bytes, aff| {
            let sk = PrivateKey::from_bytes(*key_bytes).ok()?;
            let pk = PublicKey::from_uncompressed(&affine_to_uncompressed(aff)).ok()?;
            Some((sk, pk))
        })
    }

    /// Generate only 33-byte compressed public keys (avoids constructing `PrivateKey` wrappers).
    pub fn generate_pubkeys_only(self) -> Vec<[u8; 33]> {
        self.generate_filter_map(|_, aff| Some(affine_to_compressed(aff)))
    }

    fn generate_filter_map<T, F>(self, map_fn: F) -> Vec<T>
    where
        T: Send,
        F: Fn(&[u8; 32], &AffinePoint) -> Option<T> + Send + Sync,
    {
        if self.count == 0 {
            return Vec::new();
        }

        let batch_size = self.batch_size;
        let step = self.step;
        let forward = self.forward;

        if !self.parallel || self.count <= batch_size {
            let base_key = match &self.start {
                Some(b) => match PrivateKey::from_bytes(**b) {
                    Ok(k) => k,
                    Err(_) => return Vec::new(),
                },
                None => PrivateKey::random(),
            };
            let mut stepper = EcBatchStepper::from_key(&base_key, step, forward);
            let mut out = Vec::with_capacity(self.count);
            let mut remaining = self.count;
            while remaining > 0 {
                let n = remaining.min(batch_size);
                stepper.next_batch_with(n, |k, aff| {
                    if let Some(item) = map_fn(k, aff) {
                        out.push(item);
                    }
                    None::<()>
                });
                remaining -= n;
            }
            return out;
        }

        let num_workers = self
            .threads
            .unwrap_or_else(rayon::current_num_threads)
            .max(1);
        let chunk_size = self.count.div_ceil(num_workers).max(batch_size);
        let num_chunks = self.count.div_ceil(chunk_size);
        let total = self.count;
        let start_opt = self.start.as_ref().map(|b| Zeroizing::new(**b));

        run_in_pool(self.threads, || {
            (0..num_chunks)
                .into_par_iter()
                .flat_map(|chunk_idx| {
                    let offset = chunk_idx * chunk_size;
                    let chunk_count = (total - offset).min(chunk_size);

                    let chunk_base = match &start_opt {
                        Some(start_bytes) => {
                            let mut base_bytes = Zeroizing::new(**start_bytes);
                            let delta = (offset as u128) * (step as u128);
                            if forward {
                                add_u128_to_bytes(&mut base_bytes, delta);
                            } else {
                                // Backward step from base_bytes by `offset * step`
                                let mut remaining_sub = delta;
                                while remaining_sub > 0 {
                                    let s = remaining_sub.min(u64::MAX as u128) as u64;
                                    sub_from_bytes_checked(&mut base_bytes, s);
                                    remaining_sub -= s as u128;
                                }
                            }
                            match PrivateKey::from_bytes(*base_bytes) {
                                Ok(k) => k,
                                Err(_) => return Vec::new(),
                            }
                        }
                        None => PrivateKey::random(),
                    };

                    let mut stepper = EcBatchStepper::from_key(&chunk_base, step, forward);
                    let mut local = Vec::with_capacity(chunk_count);
                    let mut remaining = chunk_count;
                    while remaining > 0 {
                        let n = remaining.min(batch_size);
                        stepper.next_batch_with(n, |k, aff| {
                            if let Some(item) = map_fn(k, aff) {
                                local.push(item);
                            }
                            None::<()>
                        });
                        remaining -= n;
                    }
                    local
                })
                .collect()
        })
    }
}

/// Generate sequential keys and EC keypairs incrementally.
///
/// - [`generate`](Self::generate) produces sequential [`PrivateKey`]s using fast 64-bit limb arithmetic.
/// - [`generate_keypairs`](Self::generate_keypairs) and [`generate_compressed`](Self::generate_compressed)
///   use genuine secp256k1 EC point addition (`P += step*G`) + Montgomery batch inversion.
pub struct IncrementalKeyGenerator {
    /// Starting key value (zeroized on drop)
    start: Zeroizing<[u8; 32]>,
    /// Number of keys to generate
    count: usize,
    /// Step size
    step: u64,
}

impl IncrementalKeyGenerator {
    /// Create a new incremental generator starting from a random key.
    pub fn new(count: usize) -> Self {
        let start_key = PrivateKey::random();
        Self {
            start: Zeroizing::new(start_key.to_bytes()),
            count,
            step: 1,
        }
    }

    /// Create from a specific starting key.
    pub fn from_key(key: &PrivateKey, count: usize) -> Self {
        Self {
            start: Zeroizing::new(key.to_bytes()),
            count,
            step: 1,
        }
    }

    /// Set the step size.
    pub fn step(mut self, step: u64) -> Self {
        self.step = step.max(1);
        self
    }

    /// Generate private keys incrementally.
    pub fn generate(self) -> Vec<PrivateKey> {
        let mut current = Zeroizing::new(*self.start);
        let mut keys = Vec::with_capacity(self.count);

        for _ in 0..self.count {
            if let Ok(key) = PrivateKey::from_bytes(*current) {
                keys.push(key);
            }
            add_to_bytes_checked(&mut current, self.step);
        }

        keys
    }

    /// Generate `(PrivateKey, PublicKey)` pairs using genuine EC point addition + Montgomery batch inversion.
    pub fn generate_keypairs(self) -> Vec<(PrivateKey, PublicKey)> {
        let Ok(base) = PrivateKey::from_bytes(*self.start) else {
            return Vec::new();
        };
        BatchKeypairGenerator::from_key(&base, self.count)
            .step(self.step)
            .generate_keypairs()
    }

    /// Generate `(PrivateKey, [u8; 33])` compressed public key pairs using EC point addition + batch inversion.
    pub fn generate_compressed(self) -> Vec<(PrivateKey, [u8; 33])> {
        let Ok(base) = PrivateKey::from_bytes(*self.start) else {
            return Vec::new();
        };
        BatchKeypairGenerator::from_key(&base, self.count)
            .step(self.step)
            .generate_compressed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::Instant;

    #[test]
    fn test_fast_generator_sequential() {
        let keys = FastKeyGenerator::new(1000).parallel(false).generate();

        assert_eq!(keys.len(), 1000);

        let hex_keys: HashSet<_> = keys.iter().map(|k| k.to_hex()).collect();
        assert_eq!(hex_keys.len(), 1000);
    }

    #[test]
    fn test_fast_generator_parallel() {
        let keys = FastKeyGenerator::new(10_000)
            .parallel(true)
            .chunk_size(1000)
            .generate();

        assert_eq!(keys.len(), 10_000);

        let hex_keys: HashSet<_> = keys.iter().map(|k| k.to_hex()).collect();
        assert_eq!(hex_keys.len(), 10_000);
    }

    #[test]
    fn test_fast_generator_custom_threads() {
        let keys = FastKeyGenerator::new(2_000)
            .parallel(true)
            .threads(2)
            .chunk_size(500)
            .generate();

        assert_eq!(keys.len(), 2_000);
    }

    #[test]
    fn test_incremental_generator() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let keys = IncrementalKeyGenerator::from_key(&base, 5).generate();

        assert_eq!(keys.len(), 5);
        assert_eq!(
            keys[0].to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        assert_eq!(
            keys[1].to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000002"
        );
        assert_eq!(
            keys[2].to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000003"
        );
    }

    #[test]
    fn test_ec_batch_stepper_matches_secp256k1() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let pairs = BatchKeypairGenerator::from_key(&base, 300)
            .step(3)
            .parallel(true)
            .batch_size(64)
            .generate_compressed();

        assert_eq!(pairs.len(), 300);
        for (i, (sk, compressed)) in pairs.iter().enumerate() {
            let expected_hex = format!("{:064x}", 1u64 + (i as u64) * 3);
            assert_eq!(sk.to_hex(), expected_hex);
            assert_eq!(
                sk.public_key().to_compressed(),
                *compressed,
                "Montgomery batch EC point must match secp256k1 at index {}",
                i
            );
        }
    }

    #[test]
    fn test_ec_batch_stepper_backward() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000100",
        )
        .unwrap();

        let pairs = BatchKeypairGenerator::from_key(&base, 20)
            .step(2)
            .forward(false)
            .parallel(false)
            .generate_keypairs();

        assert_eq!(pairs.len(), 20);
        for (i, (sk, pk)) in pairs.iter().enumerate() {
            let expected_hex = format!("{:064x}", 0x100u64 - (i as u64) * 2);
            assert_eq!(sk.to_hex(), expected_hex);
            assert_eq!(sk.public_key(), *pk);
        }
    }

    #[test]
    fn test_ec_batch_stepper_wraparound_at_curve_order() {
        // Start 2 below curve order n (n - 2), step by 1 across n -> wraps cleanly to 1
        let mut start_bytes = MAX_VALID_KEY;
        start_bytes[31] -= 1; // n - 2
        let base = PrivateKey::from_bytes(start_bytes).unwrap();

        let mut stepper = EcBatchStepper::from_key(&base, 1, true);
        let pairs = stepper.next_batch_compressed(4);
        assert_eq!(pairs.len(), 4);
        // keys: n-2, n-1, 1, 2
        assert_eq!(
            pairs[2].0.to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        assert_eq!(
            pairs[3].0.to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000002"
        );
        for (sk, compressed) in &pairs {
            assert_eq!(sk.public_key().to_compressed(), *compressed);
        }
    }

    #[test]
    fn test_performance_comparison() {
        let count = 10_000;

        let start = Instant::now();
        let keys = FastKeyGenerator::new(count).parallel(true).generate();
        let fast_elapsed = start.elapsed();

        assert_eq!(keys.len(), count);

        let fast_rate = count as f64 / fast_elapsed.as_secs_f64();
        assert!(
            fast_rate > 500.0,
            "Fast generator should exceed 500 keys/sec in test mode (got {:.0})",
            fast_rate
        );
    }
}
