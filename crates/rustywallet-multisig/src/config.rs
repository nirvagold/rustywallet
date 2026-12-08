//! Multisig configuration.

use crate::error::{MultisigError, Result};
use crate::script::opcodes;

/// Maximum number of keys in standard multisig.
pub const MAX_MULTISIG_KEYS: usize = 15;

/// Validated multisig count in the range `1..=15` (`OP_1..=OP_15`).
///
/// Encoding this invariant in the type guarantees that `MultisigConfig`
/// thresholds and key counts can always be converted to a Bitcoin Script
/// small-integer opcode without panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MultisigCount {
    One = 1,
    Two = 2,
    Three = 3,
    Four = 4,
    Five = 5,
    Six = 6,
    Seven = 7,
    Eight = 8,
    Nine = 9,
    Ten = 10,
    Eleven = 11,
    Twelve = 12,
    Thirteen = 13,
    Fourteen = 14,
    Fifteen = 15,
}

impl MultisigCount {
    pub(crate) const fn from_u8(n: u8) -> Option<Self> {
        match n {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            4 => Some(Self::Four),
            5 => Some(Self::Five),
            6 => Some(Self::Six),
            7 => Some(Self::Seven),
            8 => Some(Self::Eight),
            9 => Some(Self::Nine),
            10 => Some(Self::Ten),
            11 => Some(Self::Eleven),
            12 => Some(Self::Twelve),
            13 => Some(Self::Thirteen),
            14 => Some(Self::Fourteen),
            15 => Some(Self::Fifteen),
            _ => None,
        }
    }

    pub(crate) const fn as_u8(self) -> u8 {
        self as u8
    }

    pub(crate) const fn to_opcode(self) -> u8 {
        match self {
            Self::One => opcodes::OP_1,
            Self::Two => opcodes::OP_1 + 1,
            Self::Three => opcodes::OP_1 + 2,
            Self::Four => opcodes::OP_1 + 3,
            Self::Five => opcodes::OP_1 + 4,
            Self::Six => opcodes::OP_1 + 5,
            Self::Seven => opcodes::OP_1 + 6,
            Self::Eight => opcodes::OP_1 + 7,
            Self::Nine => opcodes::OP_1 + 8,
            Self::Ten => opcodes::OP_1 + 9,
            Self::Eleven => opcodes::OP_1 + 10,
            Self::Twelve => opcodes::OP_1 + 11,
            Self::Thirteen => opcodes::OP_1 + 12,
            Self::Fourteen => opcodes::OP_1 + 13,
            Self::Fifteen => opcodes::OP_1 + 14,
        }
    }
}

/// Configuration for a multisig wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigConfig {
    /// Required signatures (M, guaranteed 1..=15 and <= total)
    threshold: MultisigCount,
    /// Total keys (N, guaranteed 1..=15)
    total: MultisigCount,
    /// Sorted compressed public keys (33 bytes each)
    public_keys: Vec<[u8; 33]>,
}

impl MultisigConfig {
    /// Create a new multisig configuration.
    ///
    /// Public keys will be sorted lexicographically (BIP67).
    ///
    /// # Arguments
    /// * `threshold` - Number of required signatures (M)
    /// * `public_keys` - List of compressed public keys
    ///
    /// # Errors
    /// Returns error if:
    /// - no keys provided
    /// - more than 15 keys provided
    /// - threshold is 0 or greater than number of keys
    /// - duplicate keys found
    pub fn new(threshold: u8, public_keys: Vec<[u8; 33]>) -> Result<Self> {
        let n = public_keys.len();

        // Validate key count first so empty and oversized inputs never truncate or misreport
        if n == 0 {
            return Err(MultisigError::NotEnoughKeys { need: 1, got: 0 });
        }

        if n > MAX_MULTISIG_KEYS {
            return Err(MultisigError::TooManyKeys { count: n });
        }

        let n_u8 = u8::try_from(n).map_err(|_| MultisigError::TooManyKeys { count: n })?;
        let total = MultisigCount::from_u8(n_u8).ok_or(MultisigError::TooManyKeys { count: n })?;

        // Validate threshold
        if threshold == 0 || threshold > n_u8 {
            return Err(MultisigError::InvalidThreshold {
                m: threshold,
                n: n_u8,
            });
        }

        let validated_threshold =
            MultisigCount::from_u8(threshold).ok_or(MultisigError::InvalidThreshold {
                m: threshold,
                n: n_u8,
            })?;

        // Sort keys (BIP67)
        let mut sorted_keys = public_keys;
        sorted_keys.sort();

        // Check for duplicates
        for (idx, pair) in sorted_keys.windows(2).enumerate() {
            if pair[0] == pair[1] {
                return Err(MultisigError::DuplicateKey { index: idx + 1 });
            }
        }

        Ok(Self {
            threshold: validated_threshold,
            total,
            public_keys: sorted_keys,
        })
    }

    /// Get the threshold (M).
    pub fn threshold(&self) -> u8 {
        self.threshold.as_u8()
    }

    /// Get the total number of keys (N).
    pub fn total(&self) -> u8 {
        self.total.as_u8()
    }

    /// Get the validated Bitcoin Script opcode for threshold M (`OP_1..=OP_15`).
    pub(crate) const fn threshold_opcode(&self) -> u8 {
        self.threshold.to_opcode()
    }

    /// Get the validated Bitcoin Script opcode for total key count N (`OP_1..=OP_15`).
    pub(crate) const fn total_opcode(&self) -> u8 {
        self.total.to_opcode()
    }

    /// Get the sorted public keys.
    pub fn public_keys(&self) -> &[[u8; 33]] {
        &self.public_keys
    }

    /// Get the M-of-N description.
    pub fn description(&self) -> String {
        format!("{}-of-{}", self.threshold(), self.total())
    }

    /// Check if a public key is part of this multisig.
    pub fn contains_key(&self, pubkey: &[u8; 33]) -> bool {
        self.public_keys.contains(pubkey)
    }

    /// Get the index of a public key (if present).
    pub fn key_index(&self, pubkey: &[u8; 33]) -> Option<usize> {
        self.public_keys.iter().position(|k| k == pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pubkey(seed: u8) -> [u8; 33] {
        let mut key = [seed; 33];
        key[0] = 0x02; // Compressed prefix
        key
    }

    #[test]
    fn test_valid_2_of_3() {
        let keys = vec![make_pubkey(1), make_pubkey(2), make_pubkey(3)];
        let config = MultisigConfig::new(2, keys).unwrap();
        assert_eq!(config.threshold(), 2);
        assert_eq!(config.total(), 3);
        assert_eq!(config.description(), "2-of-3");
    }

    #[test]
    fn test_keys_sorted() {
        let keys = vec![make_pubkey(3), make_pubkey(1), make_pubkey(2)];
        let config = MultisigConfig::new(2, keys).unwrap();

        // Keys should be sorted
        assert!(config.public_keys()[0] < config.public_keys()[1]);
        assert!(config.public_keys()[1] < config.public_keys()[2]);
    }

    #[test]
    fn test_invalid_threshold_zero() {
        let keys = vec![make_pubkey(1), make_pubkey(2)];
        let result = MultisigConfig::new(0, keys);
        assert!(matches!(
            result,
            Err(MultisigError::InvalidThreshold { .. })
        ));
    }

    #[test]
    fn test_invalid_threshold_too_high() {
        let keys = vec![make_pubkey(1), make_pubkey(2)];
        let result = MultisigConfig::new(3, keys);
        assert!(matches!(
            result,
            Err(MultisigError::InvalidThreshold { .. })
        ));
    }

    #[test]
    fn test_too_many_keys() {
        let keys: Vec<_> = (0..16).map(make_pubkey).collect();
        let result = MultisigConfig::new(2, keys);
        assert!(matches!(result, Err(MultisigError::TooManyKeys { .. })));
    }

    #[test]
    fn test_duplicate_keys() {
        let keys = vec![make_pubkey(1), make_pubkey(1), make_pubkey(2)];
        let result = MultisigConfig::new(2, keys);
        assert!(matches!(result, Err(MultisigError::DuplicateKey { .. })));
    }

    #[test]
    fn test_contains_key() {
        let keys = vec![make_pubkey(1), make_pubkey(2), make_pubkey(3)];
        let config = MultisigConfig::new(2, keys).unwrap();

        assert!(config.contains_key(&make_pubkey(1)));
        assert!(config.contains_key(&make_pubkey(2)));
        assert!(!config.contains_key(&make_pubkey(99)));
    }

    #[test]
    fn test_empty_keys_returns_error() {
        assert!(matches!(
            MultisigConfig::new(0, vec![]),
            Err(MultisigError::NotEnoughKeys { need: 1, got: 0 })
        ));
        assert!(matches!(
            MultisigConfig::new(1, vec![]),
            Err(MultisigError::NotEnoughKeys { need: 1, got: 0 })
        ));
    }

    #[test]
    fn test_oversized_key_counts_no_truncation_or_panic() {
        // n = 17, 20, and 256 (256 as u8 would wrap to 0)
        for count in [16usize, 17, 20, 256] {
            let keys: Vec<[u8; 33]> = (0..count)
                .map(|i| {
                    let mut k = [0u8; 33];
                    k[0] = 0x02;
                    k[1] = ((i >> 8) & 0xff) as u8;
                    k[2] = (i & 0xff) as u8;
                    k
                })
                .collect();
            assert!(matches!(
                MultisigConfig::new(0, keys.clone()),
                Err(MultisigError::TooManyKeys { count: c }) if c == count
            ));
            assert!(matches!(
                MultisigConfig::new(2, keys.clone()),
                Err(MultisigError::TooManyKeys { count: c }) if c == count
            ));
            assert!(matches!(
                MultisigConfig::new(20, keys),
                Err(MultisigError::TooManyKeys { count: c }) if c == count
            ));
        }
    }

    #[test]
    fn test_max_15_of_15_valid() {
        let keys: Vec<_> = (1..=15u8).map(make_pubkey).collect();
        let config = MultisigConfig::new(15, keys).unwrap();
        assert_eq!(config.threshold(), 15);
        assert_eq!(config.total(), 15);
        assert_eq!(config.threshold_opcode(), opcodes::OP_1 + 14);
        assert_eq!(config.total_opcode(), opcodes::OP_1 + 14);
    }
}
