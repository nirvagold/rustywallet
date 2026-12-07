//! High-performance vanity address generator using per-thread EC point addition
//! (`P += G`) and Montgomery batch Z-coordinate inversion.

use crate::address_type::AddressType;
use crate::config::VanityConfig;
use crate::difficulty::DifficultyEstimate;
use crate::error::VanityError;
use crate::pattern::Pattern;
use crate::result::{SearchProgress, SearchStats, VanityResult};
use rustywallet_address::{EthereumAddress, Network as AddrNetwork, P2TRAddress};
use rustywallet_batch::address::{encode_p2pkh_from_compressed, encode_p2wpkh_from_compressed};
use rustywallet_batch::EcBatchStepper;
use rustywallet_keys::prelude::{PrivateKey, PublicKey};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Upper bound on Montgomery batch-inversion window per step so L1 cache stays hot
/// and cancellation/timeouts stay responsive.
const MAX_EC_STEP_WINDOW: usize = 256;

/// Matched key, address, and pattern tuple returned from a batch scan.
pub(crate) type MatchedVanity = (PrivateKey, String, Pattern);

/// Check up to `count` sequential keys from `stepper` using a single Montgomery batch inversion,
/// returning `(keys_checked, Option<MatchedVanity>)`.
pub(crate) fn check_batch_with_stepper(
    stepper: &mut EcBatchStepper,
    count: usize,
    address_type: AddressType,
    testnet: bool,
    patterns: &[Pattern],
    case_sensitive: bool,
) -> Result<(u64, Option<MatchedVanity>), VanityError> {
    let network = if testnet {
        AddrNetwork::BitcoinTestnet
    } else {
        AddrNetwork::BitcoinMainnet
    };
    let mut checked = 0u64;
    let mut first_err: Option<VanityError> = None;

    let found = match address_type {
        AddressType::P2PKH => stepper.next_batch_compressed_with(count, |key_bytes, compressed| {
            checked += 1;
            let address = encode_p2pkh_from_compressed(compressed, network);
            for pattern in patterns {
                if pattern.matches(&address, case_sensitive) {
                    if let Ok(key) = PrivateKey::from_bytes(*key_bytes) {
                        return Some((key, address, pattern.clone()));
                    }
                }
            }
            None
        }),
        AddressType::P2WPKH => {
            stepper.next_batch_compressed_with(count, |key_bytes, compressed| {
                checked += 1;
                let address = match encode_p2wpkh_from_compressed(compressed, network) {
                    Ok(a) => a,
                    Err(e) => {
                        first_err = Some(VanityError::AddressError(e.to_string()));
                        return None;
                    }
                };
                for pattern in patterns {
                    if pattern.matches(&address, case_sensitive) {
                        if let Ok(key) = PrivateKey::from_bytes(*key_bytes) {
                            return Some((key, address, pattern.clone()));
                        }
                    }
                }
                None
            })
        }
        AddressType::P2TR => {
            stepper.next_batch_uncompressed_with(count, |key_bytes, uncompressed| {
                checked += 1;
                let pubkey = match PublicKey::from_uncompressed(uncompressed) {
                    Ok(pk) => pk,
                    Err(e) => {
                        first_err = Some(VanityError::AddressError(e.to_string()));
                        return None;
                    }
                };
                let address = match P2TRAddress::from_public_key(&pubkey, network) {
                    Ok(a) => a.to_string(),
                    Err(e) => {
                        first_err = Some(VanityError::AddressError(e.to_string()));
                        return None;
                    }
                };
                for pattern in patterns {
                    if pattern.matches(&address, case_sensitive) {
                        if let Ok(key) = PrivateKey::from_bytes(*key_bytes) {
                            return Some((key, address, pattern.clone()));
                        }
                    }
                }
                None
            })
        }
        AddressType::Ethereum => {
            stepper.next_batch_uncompressed_with(count, |key_bytes, uncompressed| {
                checked += 1;
                let pubkey = match PublicKey::from_uncompressed(uncompressed) {
                    Ok(pk) => pk,
                    Err(e) => {
                        first_err = Some(VanityError::AddressError(e.to_string()));
                        return None;
                    }
                };
                let address = match EthereumAddress::from_public_key(&pubkey) {
                    Ok(a) => a.to_checksum_string(),
                    Err(e) => {
                        first_err = Some(VanityError::AddressError(e.to_string()));
                        return None;
                    }
                };
                for pattern in patterns {
                    if pattern.matches(&address, case_sensitive) {
                        if let Ok(key) = PrivateKey::from_bytes(*key_bytes) {
                            return Some((key, address, pattern.clone()));
                        }
                    }
                }
                None
            })
        }
    };

    if let Some(err) = first_err {
        return Err(err);
    }

    Ok((checked, found))
}

/// High-performance vanity address generator.
///
/// Each worker thread starts from an independent 256-bit `OsRng` secret scalar and steps
/// via secp256k1 projective point addition (`P += G`) with Montgomery batch Z-inversion,
/// avoiding redundant scalar multiplications and per-attempt heap allocations.
///
/// # Example
///
/// ```rust,no_run
/// use rustywallet_vanity::prelude::*;
///
/// // Search for an address starting with "1Love"
/// let result = VanityGenerator::new()
///     .pattern("1Love")
///     .search_parallel()
///     .unwrap();
///
/// println!("Found: {}", result.address);
/// println!("Private key: {}", result.private_key.to_wif(rustywallet_keys::prelude::Network::Mainnet));
/// ```
#[derive(Debug, Clone)]
pub struct VanityGenerator {
    config: VanityConfig,
}

impl Default for VanityGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl VanityGenerator {
    /// Create a new vanity generator with default configuration.
    pub fn new() -> Self {
        Self {
            config: VanityConfig::default(),
        }
    }

    /// Create a vanity generator with a specific configuration.
    pub fn with_config(config: VanityConfig) -> Self {
        Self { config }
    }

    /// Add a prefix pattern to search for.
    pub fn pattern(mut self, prefix: &str) -> Self {
        if let Ok(p) = Pattern::prefix(prefix) {
            self.config.patterns.push(p);
        }
        self
    }

    /// Add multiple prefix patterns to search for.
    pub fn patterns(mut self, prefixes: &[&str]) -> Self {
        for prefix in prefixes {
            if let Ok(p) = Pattern::prefix(prefix) {
                self.config.patterns.push(p);
            }
        }
        self
    }

    /// Add a suffix pattern.
    pub fn suffix(mut self, suffix: &str) -> Self {
        if let Ok(p) = Pattern::suffix(suffix) {
            self.config.patterns.push(p);
        }
        self
    }

    /// Add a contains pattern.
    pub fn contains(mut self, substring: &str) -> Self {
        if let Ok(p) = Pattern::contains(substring) {
            self.config.patterns.push(p);
        }
        self
    }

    /// Set the address type.
    pub fn address_type(mut self, addr_type: AddressType) -> Self {
        self.config.address_type = addr_type;
        self
    }

    /// Use testnet addresses.
    pub fn testnet(mut self) -> Self {
        self.config.testnet = true;
        self
    }

    /// Enable case-insensitive matching.
    pub fn case_insensitive(mut self) -> Self {
        self.config.case_sensitive = false;
        self
    }

    /// Set maximum attempts.
    pub fn max_attempts(mut self, max: u64) -> Self {
        self.config.max_attempts = Some(max);
        self
    }

    /// Set timeout.
    pub fn timeout(mut self, duration: Duration) -> Self {
        self.config.timeout = Some(duration);
        self
    }

    /// Set number of threads for parallel search.
    pub fn threads(mut self, count: usize) -> Self {
        self.config.thread_count = Some(count);
        self
    }

    /// Set batch size.
    pub fn batch_size(mut self, size: usize) -> Self {
        self.config.batch_size = size;
        self
    }

    /// Estimate difficulty for the configured patterns.
    pub fn estimate_difficulty(&self) -> Vec<DifficultyEstimate> {
        let rate = 1_000_000.0;

        self.config
            .patterns
            .iter()
            .map(|p| {
                DifficultyEstimate::calculate(
                    p,
                    self.config.address_type,
                    self.config.case_sensitive,
                    rate,
                )
            })
            .collect()
    }

    /// Search for a matching address strictly on the calling thread (zero background threads).
    pub fn search(&self) -> Result<VanityResult, VanityError> {
        self.config.validate()?;
        let start_key = PrivateKey::random();
        self.search_single_threaded(&start_key, None)
    }

    /// Deterministic single-threaded search starting from a specific `PrivateKey`.
    pub fn search_from_key(&self, start_key: &PrivateKey) -> Result<VanityResult, VanityError> {
        self.config.validate()?;
        self.search_single_threaded(start_key, None)
    }

    /// Search for a matching address in parallel across CPU threads.
    pub fn search_parallel(&self) -> Result<VanityResult, VanityError> {
        self.config.validate()?;
        self.search_multi_threaded(None)
    }

    /// Search in parallel with a progress callback.
    pub fn search_with_progress<F>(&self, callback: F) -> Result<VanityResult, VanityError>
    where
        F: Fn(SearchProgress) + Send + Sync + 'static,
    {
        self.config.validate()?;
        self.search_multi_threaded(Some(Arc::new(callback)))
    }

    fn effective_step_window(&self) -> usize {
        let base = self.config.batch_size.clamp(1, MAX_EC_STEP_WINDOW);
        match self.config.max_attempts {
            Some(max) => {
                // Keep small max_attempts crisp (avoids overshooting or wasting points
                // when the pattern is easy and max_attempts is small).
                let capped = (max as usize).min(base).max(1);
                if max <= 128 {
                    capped.min(16)
                } else {
                    capped
                }
            }
            None => base,
        }
    }

    fn expected_attempts(&self) -> Option<u64> {
        self.config
            .patterns
            .iter()
            .map(|p| {
                let d = p.difficulty(self.config.address_type, self.config.case_sensitive);
                if d.is_finite() && d < u64::MAX as f64 {
                    d.max(1.0) as u64
                } else {
                    u64::MAX
                }
            })
            .min()
    }

    fn search_single_threaded(
        &self,
        start_key: &PrivateKey,
        progress_callback: Option<Arc<dyn Fn(SearchProgress) + Send + Sync>>,
    ) -> Result<VanityResult, VanityError> {
        let start = Instant::now();
        let expected_attempts = self.expected_attempts();
        let step_window = self.effective_step_window();
        let mut last_progress = Instant::now();

        let mut stepper = EcBatchStepper::from_key(start_key, 1, true);
        let mut total_attempts = 0u64;

        loop {
            if let Some(timeout) = self.config.timeout {
                if start.elapsed() > timeout {
                    return Err(VanityError::Timeout(timeout));
                }
            }

            let this_batch = match self.config.max_attempts {
                Some(max) => {
                    if total_attempts >= max {
                        return Err(VanityError::MaxAttemptsReached(max));
                    }
                    ((max - total_attempts) as usize).min(step_window)
                }
                None => step_window,
            };

            let (checked, found) = check_batch_with_stepper(
                &mut stepper,
                this_batch,
                self.config.address_type,
                self.config.testnet,
                &self.config.patterns,
                self.config.case_sensitive,
            )?;
            total_attempts += checked;

            if let Some((key, address, pattern)) = found {
                let stats = SearchStats::new(total_attempts, start.elapsed());
                return Ok(VanityResult::new(key, address, pattern, stats));
            }

            if let Some(ref callback) = progress_callback {
                if last_progress.elapsed() >= self.config.progress_interval {
                    let progress =
                        SearchProgress::new(total_attempts, start.elapsed(), expected_attempts);
                    callback(progress);
                    last_progress = Instant::now();
                }
            }
        }
    }

    fn search_multi_threaded(
        &self,
        progress_callback: Option<Arc<dyn Fn(SearchProgress) + Send + Sync>>,
    ) -> Result<VanityResult, VanityError> {
        let num_threads = self
            .config
            .thread_count
            .unwrap_or_else(rayon::current_num_threads)
            .max(1);

        if num_threads == 1 {
            let start_key = PrivateKey::random();
            return self.search_single_threaded(&start_key, progress_callback);
        }

        let start = Instant::now();
        let attempts = Arc::new(AtomicU64::new(0));
        let claimed = Arc::new(AtomicU64::new(0));
        let found_flag = Arc::new(AtomicBool::new(false));
        let winner: Arc<Mutex<Option<(PrivateKey, String, Pattern)>>> = Arc::new(Mutex::new(None));
        let worker_err: Arc<Mutex<Option<VanityError>>> = Arc::new(Mutex::new(None));
        let last_progress = Arc::new(Mutex::new(Instant::now()));

        let expected_attempts = self.expected_attempts();
        let step_window = self.effective_step_window();
        let max_attempts = self.config.max_attempts;
        let timeout = self.config.timeout;
        let progress_interval = self.config.progress_interval;
        let address_type = self.config.address_type;
        let testnet = self.config.testnet;
        let patterns = self.config.patterns.clone();
        let case_sensitive = self.config.case_sensitive;

        let run_workers = || {
            rayon::scope(|s| {
                for _ in 0..num_threads {
                    let attempts = Arc::clone(&attempts);
                    let claimed = Arc::clone(&claimed);
                    let found_flag = Arc::clone(&found_flag);
                    let winner = Arc::clone(&winner);
                    let worker_err = Arc::clone(&worker_err);
                    let last_progress = Arc::clone(&last_progress);
                    let progress_callback = progress_callback.clone();
                    let patterns = patterns.clone();

                    s.spawn(move |_| {
                        let mut stepper = EcBatchStepper::random();
                        let mut local_batches = 0u64;

                        loop {
                            if found_flag.load(Ordering::Acquire) {
                                break;
                            }
                            if let Some(t) = timeout {
                                if start.elapsed() > t {
                                    break;
                                }
                            }

                            let this_batch = match max_attempts {
                                Some(max) => {
                                    // Atomically claim a bounded slice of the remaining budget.
                                    let mut cur = claimed.load(Ordering::Relaxed);
                                    let granted = loop {
                                        if cur >= max {
                                            break 0usize;
                                        }
                                        let want = (max - cur).min(step_window as u64);
                                        match claimed.compare_exchange_weak(
                                            cur,
                                            cur + want,
                                            Ordering::Relaxed,
                                            Ordering::Relaxed,
                                        ) {
                                            Ok(_) => break want as usize,
                                            Err(actual) => cur = actual,
                                        }
                                    };
                                    if granted == 0 {
                                        break;
                                    }
                                    granted
                                }
                                None => step_window,
                            };

                            match check_batch_with_stepper(
                                &mut stepper,
                                this_batch,
                                address_type,
                                testnet,
                                &patterns,
                                case_sensitive,
                            ) {
                                Ok((checked, Some(matched))) => {
                                    attempts.fetch_add(checked, Ordering::Relaxed);
                                    if !found_flag.swap(true, Ordering::AcqRel) {
                                        if let Ok(mut guard) = winner.lock() {
                                            *guard = Some(matched);
                                        }
                                    }
                                    break;
                                }
                                Ok((checked, None)) => {
                                    // Single batched atomic update per EC batch (no cache-line bouncing).
                                    attempts.fetch_add(checked, Ordering::Relaxed);
                                }
                                Err(e) => {
                                    if !found_flag.swap(true, Ordering::AcqRel) {
                                        if let Ok(mut guard) = worker_err.lock() {
                                            *guard = Some(e);
                                        }
                                    }
                                    break;
                                }
                            }

                            local_batches += 1;
                            if let Some(ref cb) = progress_callback {
                                if local_batches & 3 == 0 {
                                    if let Ok(mut last) = last_progress.try_lock() {
                                        if last.elapsed() >= progress_interval {
                                            let progress = SearchProgress::new(
                                                attempts.load(Ordering::Relaxed),
                                                start.elapsed(),
                                                expected_attempts,
                                            );
                                            cb(progress);
                                            *last = Instant::now();
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            });
        };

        if let Some(n) = self.config.thread_count {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(n.max(1))
                .build()
                .map_err(|e| VanityError::GenerationFailed(e.to_string()))?;
            pool.install(run_workers);
        } else {
            run_workers();
        }

        if let Ok(mut guard) = worker_err.lock() {
            if let Some(err) = guard.take() {
                return Err(err);
            }
        }

        if let Ok(mut guard) = winner.lock() {
            if let Some((key, address, pattern)) = guard.take() {
                let stats = SearchStats::new(attempts.load(Ordering::Relaxed), start.elapsed());
                return Ok(VanityResult::new(key, address, pattern, stats));
            }
        }

        if let Some(t) = timeout {
            if start.elapsed() > t {
                return Err(VanityError::Timeout(t));
            }
        }

        if let Some(max) = max_attempts {
            return Err(VanityError::MaxAttemptsReached(max));
        }

        Err(VanityError::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generator_creation() {
        let gen = VanityGenerator::new()
            .pattern("1A")
            .address_type(AddressType::P2PKH);

        assert_eq!(gen.config.patterns.len(), 1);
        assert_eq!(gen.config.address_type, AddressType::P2PKH);
    }

    #[test]
    fn test_difficulty_estimation() {
        let gen = VanityGenerator::new().pattern("1A");

        let estimates = gen.estimate_difficulty();
        assert_eq!(estimates.len(), 1);
    }

    #[test]
    fn test_search_simple_pattern() {
        let result = VanityGenerator::new()
            .pattern("1")
            .address_type(AddressType::P2PKH)
            .max_attempts(1000)
            .search();

        assert!(result.is_ok());
        let result = result.unwrap();
        assert!(result.address.starts_with('1'));
        assert_eq!(result.stats.attempts, 1);
    }

    #[test]
    fn test_search_parallel() {
        let result = VanityGenerator::new()
            .pattern("1")
            .address_type(AddressType::P2PKH)
            .threads(2)
            .max_attempts(1000)
            .search_parallel();

        assert!(result.is_ok());
    }

    #[test]
    fn test_max_attempts_reached() {
        let result = VanityGenerator::new()
            .pattern("1ZZZZZZZZ")
            .max_attempts(100)
            .search();

        assert!(matches!(result, Err(VanityError::MaxAttemptsReached(100))));
    }

    #[test]
    fn test_max_attempts_reached_parallel() {
        let result = VanityGenerator::new()
            .pattern("1ZZZZZZZZ")
            .threads(2)
            .max_attempts(64)
            .search_parallel();

        assert!(matches!(result, Err(VanityError::MaxAttemptsReached(64))));
    }
}
