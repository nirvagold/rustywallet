//! Incremental key and keypair scanning using EC point addition.
//!
//! This module provides [`KeyScanner`] for scanning sequential key ranges:
//! - [`scan_range`](KeyScanner::scan_range) / [`scan_until`](KeyScanner::scan_until): streams private keys.
//! - [`scan_keypairs`](KeyScanner::scan_keypairs) / [`scan_compressed`](KeyScanner::scan_compressed):
//!   uses genuine secp256k1 projective point addition (`P ± step*G`) + Montgomery batch Z-inversion.

use crate::error::BatchError;
use crate::fast_gen::{add_to_bytes_checked, sub_from_bytes_checked, BatchKeypairGenerator};
use crate::stream::KeyStream;
use rustywallet_keys::private_key::PrivateKey;
use rustywallet_keys::public_key::PublicKey;
use zeroize::Zeroizing;

/// Direction for key scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanDirection {
    /// Scan forward (increment keys).
    #[default]
    Forward,
    /// Scan backward (decrement keys).
    Backward,
}

/// Incremental key scanner with genuine EC point-addition keypair support.
///
/// # Example
///
/// ```rust
/// use rustywallet_batch::prelude::*;
/// use rustywallet_keys::prelude::PrivateKey;
///
/// let base = PrivateKey::from_hex(
///     "0000000000000000000000000000000000000000000000000000000000000001"
/// ).unwrap();
///
/// // Scan forward from base key
/// let scanner = KeyScanner::new(base.clone())
///     .direction(ScanDirection::Forward);
///
/// for key in scanner.scan_range(10) {
///     println!("{}", key.unwrap().to_hex());
/// }
///
/// // Scan keypairs using EC point addition + Montgomery batch inversion
/// let pairs = KeyScanner::new(base).scan_keypairs(10);
/// assert_eq!(pairs.len(), 10);
/// ```
#[derive(Debug, Clone)]
pub struct KeyScanner {
    /// The base private key to start scanning from.
    base_key: PrivateKey,

    /// The scanning direction.
    direction: ScanDirection,

    /// Step size for each increment/decrement.
    step: u64,
}

impl KeyScanner {
    /// Create a new key scanner starting from the given base key.
    pub fn new(base_key: PrivateKey) -> Self {
        Self {
            base_key,
            direction: ScanDirection::Forward,
            step: 1,
        }
    }

    /// Set the scanning direction.
    pub fn direction(mut self, direction: ScanDirection) -> Self {
        self.direction = direction;
        self
    }

    /// Set the step size for each increment/decrement.
    pub fn step(mut self, step: u64) -> Self {
        self.step = step.max(1);
        self
    }

    /// Scan a range of private keys starting from the base key.
    pub fn scan_range(self, count: usize) -> KeyStream {
        let iter = ScanIterator::new(self.base_key, self.direction, self.step, count);
        KeyStream::new(iter, Some(count))
    }

    /// Scan keys until a predicate returns true.
    pub fn scan_until<F>(self, predicate: F) -> KeyStream
    where
        F: Fn(&PrivateKey) -> bool + Send + 'static,
    {
        let iter = ScanUntilIterator::new(self.base_key, self.direction, self.step, predicate);
        KeyStream::new(iter, None)
    }

    /// Scan `count` `(PrivateKey, PublicKey)` pairs using genuine EC point addition
    /// (`P ± step*G`) and Montgomery batch Z-coordinate inversion.
    pub fn scan_keypairs(self, count: usize) -> Vec<(PrivateKey, PublicKey)> {
        BatchKeypairGenerator::from_key(&self.base_key, count)
            .step(self.step)
            .forward(self.direction == ScanDirection::Forward)
            .generate_keypairs()
    }

    /// Scan `count` `(PrivateKey, [u8; 33])` compressed public key pairs using genuine EC point
    /// addition (`P ± step*G`) and Montgomery batch Z-coordinate inversion.
    pub fn scan_compressed(self, count: usize) -> Vec<(PrivateKey, [u8; 33])> {
        BatchKeypairGenerator::from_key(&self.base_key, count)
            .step(self.step)
            .forward(self.direction == ScanDirection::Forward)
            .generate_compressed()
    }
}

/// Iterator for scanning a fixed range of keys.
struct ScanIterator {
    current_bytes: Zeroizing<[u8; 32]>,
    direction: ScanDirection,
    step: u64,
    remaining: usize,
}

impl ScanIterator {
    fn new(base_key: PrivateKey, direction: ScanDirection, step: u64, count: usize) -> Self {
        Self {
            current_bytes: Zeroizing::new(base_key.to_bytes()),
            direction,
            step: step.max(1),
            remaining: count,
        }
    }

    #[inline]
    fn advance(&mut self) {
        match self.direction {
            ScanDirection::Forward => {
                add_to_bytes_checked(&mut self.current_bytes, self.step);
            }
            ScanDirection::Backward => {
                sub_from_bytes_checked(&mut self.current_bytes, self.step);
            }
        }
    }
}

impl Iterator for ScanIterator {
    type Item = Result<PrivateKey, BatchError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        self.remaining -= 1;

        let key = match PrivateKey::from_bytes(*self.current_bytes) {
            Ok(k) => k,
            Err(e) => {
                return Some(Err(BatchError::scanner_error(format!(
                    "Invalid key: {}",
                    e
                ))))
            }
        };

        self.advance();

        Some(Ok(key))
    }
}

/// Iterator for scanning until a predicate matches.
struct ScanUntilIterator<F>
where
    F: Fn(&PrivateKey) -> bool,
{
    current_bytes: Zeroizing<[u8; 32]>,
    direction: ScanDirection,
    step: u64,
    predicate: F,
    found: bool,
}

impl<F> ScanUntilIterator<F>
where
    F: Fn(&PrivateKey) -> bool,
{
    fn new(base_key: PrivateKey, direction: ScanDirection, step: u64, predicate: F) -> Self {
        Self {
            current_bytes: Zeroizing::new(base_key.to_bytes()),
            direction,
            step: step.max(1),
            predicate,
            found: false,
        }
    }

    #[inline]
    fn advance(&mut self) {
        match self.direction {
            ScanDirection::Forward => {
                add_to_bytes_checked(&mut self.current_bytes, self.step);
            }
            ScanDirection::Backward => {
                sub_from_bytes_checked(&mut self.current_bytes, self.step);
            }
        }
    }
}

impl<F> Iterator for ScanUntilIterator<F>
where
    F: Fn(&PrivateKey) -> bool,
{
    type Item = Result<PrivateKey, BatchError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.found {
            return None;
        }

        let key = match PrivateKey::from_bytes(*self.current_bytes) {
            Ok(k) => k,
            Err(e) => {
                return Some(Err(BatchError::scanner_error(format!(
                    "Invalid key: {}",
                    e
                ))))
            }
        };

        if (self.predicate)(&key) {
            self.found = true;
        }

        self.advance();

        Some(Ok(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_forward() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let scanner = KeyScanner::new(base);
        let keys: Vec<_> = scanner.scan_range(5).collect();

        assert_eq!(keys.len(), 5);
        let hex_keys: Vec<_> = keys.iter().map(|r| r.as_ref().unwrap().to_hex()).collect();

        assert_eq!(
            hex_keys[0],
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        assert_eq!(
            hex_keys[1],
            "0000000000000000000000000000000000000000000000000000000000000002"
        );
        assert_eq!(
            hex_keys[2],
            "0000000000000000000000000000000000000000000000000000000000000003"
        );
    }

    #[test]
    fn test_scan_backward() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000005",
        )
        .unwrap();

        let scanner = KeyScanner::new(base).direction(ScanDirection::Backward);
        let keys: Vec<_> = scanner.scan_range(5).collect();

        assert_eq!(keys.len(), 5);
        let hex_keys: Vec<_> = keys.iter().map(|r| r.as_ref().unwrap().to_hex()).collect();

        assert_eq!(
            hex_keys[0],
            "0000000000000000000000000000000000000000000000000000000000000005"
        );
        assert_eq!(
            hex_keys[1],
            "0000000000000000000000000000000000000000000000000000000000000004"
        );
        assert_eq!(
            hex_keys[2],
            "0000000000000000000000000000000000000000000000000000000000000003"
        );
    }

    #[test]
    fn test_scan_with_step() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let scanner = KeyScanner::new(base).step(10);
        let keys: Vec<_> = scanner.scan_range(3).collect();
        let hex_keys: Vec<_> = keys.iter().map(|r| r.as_ref().unwrap().to_hex()).collect();

        assert_eq!(
            hex_keys[0],
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        assert_eq!(
            hex_keys[1],
            "000000000000000000000000000000000000000000000000000000000000000b"
        );
        assert_eq!(
            hex_keys[2],
            "0000000000000000000000000000000000000000000000000000000000000015"
        );
    }

    #[test]
    fn test_scan_until() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let scanner = KeyScanner::new(base);
        let keys: Vec<_> = scanner.scan_until(|k| k.to_hex().ends_with("05")).collect();

        assert_eq!(keys.len(), 5);
        let last_key = keys.last().unwrap().as_ref().unwrap();
        assert!(last_key.to_hex().ends_with("05"));
    }

    #[test]
    fn test_scan_keypairs_ec_point_addition() {
        let base = PrivateKey::from_hex(
            "000000000000000000000000000000000000000000000000000000000000000a",
        )
        .unwrap();

        let pairs = KeyScanner::new(base).step(2).scan_keypairs(16);
        assert_eq!(pairs.len(), 16);
        for (i, (sk, pk)) in pairs.iter().enumerate() {
            assert_eq!(sk.to_hex(), format!("{:064x}", 10 + i * 2));
            assert_eq!(sk.public_key(), *pk);
        }
    }

    #[test]
    fn test_bidirectional_consistency() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000064",
        )
        .unwrap();

        let forward_keys: Vec<_> = KeyScanner::new(base.clone())
            .direction(ScanDirection::Forward)
            .scan_range(11)
            .map(|r| r.unwrap())
            .collect();
        let last_forward = forward_keys.last().unwrap().clone();

        let backward_keys: Vec<_> = KeyScanner::new(last_forward)
            .direction(ScanDirection::Backward)
            .scan_range(11)
            .map(|r| r.unwrap())
            .collect();
        let last_backward = backward_keys.last().unwrap();

        assert_eq!(base.to_hex(), last_backward.to_hex());
    }
}
