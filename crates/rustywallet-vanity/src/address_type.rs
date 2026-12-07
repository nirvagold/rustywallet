//! Address type definitions and utilities.

use crate::error::PatternError;
use rustywallet_address::{
    EthereumAddress, Network as AddrNetwork, P2PKHAddress, P2TRAddress, P2WPKHAddress,
};
use rustywallet_keys::prelude::*;

/// Supported address types for vanity generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressType {
    /// Legacy P2PKH address (starts with 1 on mainnet).
    #[default]
    P2PKH,
    /// Native SegWit P2WPKH address (starts with bc1q on mainnet).
    P2WPKH,
    /// Taproot P2TR address (starts with bc1p on mainnet).
    P2TR,
    /// Ethereum address (starts with 0x).
    Ethereum,
}

impl AddressType {
    /// Get the valid characters for this address type's variable portion.
    pub fn valid_chars(&self) -> &'static str {
        match self {
            // Base58 alphabet (no 0, O, I, l)
            AddressType::P2PKH => "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
            // Bech32 alphabet (lowercase only, no 1, b, i, o)
            AddressType::P2WPKH | AddressType::P2TR => "023456789acdefghjklmnpqrstuvwxyz",
            // Hex alphabet
            AddressType::Ethereum => "0123456789abcdefABCDEF",
        }
    }

    /// Get the fixed prefix for this address type on mainnet.
    pub fn fixed_prefix(&self, testnet: bool) -> &'static str {
        match (self, testnet) {
            (AddressType::P2PKH, false) => "1",
            (AddressType::P2PKH, true) => "m", // or 'n'
            (AddressType::P2WPKH, false) => "bc1q",
            (AddressType::P2WPKH, true) => "tb1q",
            (AddressType::P2TR, false) => "bc1p",
            (AddressType::P2TR, true) => "tb1p",
            (AddressType::Ethereum, _) => "0x",
        }
    }

    /// Validate that a pattern is compatible with this address type.
    pub fn validate_pattern(&self, pattern: &str, testnet: bool) -> Result<(), PatternError> {
        if pattern.is_empty() {
            return Err(PatternError::EmptyPattern);
        }

        // Reject non-ASCII characters early so all byte slicing is guaranteed UTF-8 safe.
        if let Some(c) = pattern.chars().find(|c| !c.is_ascii()) {
            return Err(PatternError::InvalidCharacter(c));
        }

        let fixed_prefix = self.fixed_prefix(testnet);
        let valid_chars = self.valid_chars();

        let prefix_ok = |prefix_slice: &str, expected: &str| -> bool {
            if matches!(self, AddressType::P2PKH) && testnet {
                prefix_slice.eq_ignore_ascii_case("m") || prefix_slice.eq_ignore_ascii_case("n")
            } else {
                prefix_slice.eq_ignore_ascii_case(expected)
            }
        };

        // Check if pattern conflicts with fixed prefix
        if pattern.len() <= fixed_prefix.len() {
            let prefix_start = &fixed_prefix[..pattern.len()];
            if !prefix_ok(pattern, prefix_start) {
                return Err(PatternError::ConflictsWithPrefix(
                    pattern.to_string(),
                    fixed_prefix.to_string(),
                ));
            }
        } else {
            let pat_prefix = &pattern[..fixed_prefix.len()];
            if !prefix_ok(pat_prefix, fixed_prefix) {
                return Err(PatternError::ConflictsWithPrefix(
                    pattern.to_string(),
                    fixed_prefix.to_string(),
                ));
            }

            let variable_part = &pattern[fixed_prefix.len()..];
            for c in variable_part.chars() {
                let c_lower = c.to_ascii_lowercase();
                let c_upper = c.to_ascii_uppercase();
                if !valid_chars.contains(c_lower) && !valid_chars.contains(c_upper) {
                    return Err(PatternError::InvalidCharacter(c));
                }
            }
        }

        // Warn about very long patterns
        if pattern.len() > fixed_prefix.len() + 8 {
            return Err(PatternError::PatternTooLong(
                pattern.len() - fixed_prefix.len(),
            ));
        }

        Ok(())
    }

    /// Derive an address from a private key.
    pub fn derive_address(&self, key: &PrivateKey, testnet: bool) -> Result<String, String> {
        let pubkey = key.public_key();
        let network = if testnet {
            AddrNetwork::BitcoinTestnet
        } else {
            AddrNetwork::BitcoinMainnet
        };

        match self {
            AddressType::P2PKH => P2PKHAddress::from_public_key(&pubkey, network)
                .map(|a| a.to_string())
                .map_err(|e| e.to_string()),
            AddressType::P2WPKH => P2WPKHAddress::from_public_key(&pubkey, network)
                .map(|a| a.to_string())
                .map_err(|e| e.to_string()),
            AddressType::P2TR => P2TRAddress::from_public_key(&pubkey, network)
                .map(|a| a.to_string())
                .map_err(|e| e.to_string()),
            AddressType::Ethereum => EthereumAddress::from_public_key(&pubkey)
                .map(|a| a.to_checksum_string())
                .map_err(|e| e.to_string()),
        }
    }
}

impl std::fmt::Display for AddressType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AddressType::P2PKH => write!(f, "P2PKH"),
            AddressType::P2WPKH => write!(f, "P2WPKH"),
            AddressType::P2TR => write!(f, "P2TR"),
            AddressType::Ethereum => write!(f, "Ethereum"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixed_prefixes() {
        assert_eq!(AddressType::P2PKH.fixed_prefix(false), "1");
        assert_eq!(AddressType::P2WPKH.fixed_prefix(false), "bc1q");
        assert_eq!(AddressType::P2TR.fixed_prefix(false), "bc1p");
        assert_eq!(AddressType::Ethereum.fixed_prefix(false), "0x");
    }

    #[test]
    fn test_validate_pattern_p2pkh() {
        // Valid patterns
        assert!(AddressType::P2PKH.validate_pattern("1Love", false).is_ok());
        assert!(AddressType::P2PKH.validate_pattern("1BTC", false).is_ok());

        // Invalid character (0 not in Base58)
        assert!(AddressType::P2PKH.validate_pattern("10", false).is_err());

        // Multi-byte UTF-8 must return Err, never panic
        assert!(AddressType::P2PKH.validate_pattern("🚀🔥", false).is_err());
        assert!(AddressType::P2WPKH
            .validate_pattern("bc1q🚀", false)
            .is_err());

        // Conflicting prefix on longer pattern must be rejected
        assert!(AddressType::P2PKH.validate_pattern("2ABC", false).is_err());
        // Testnet P2PKH accepts both 'm' and 'n'
        assert!(AddressType::P2PKH.validate_pattern("mABC", true).is_ok());
        assert!(AddressType::P2PKH.validate_pattern("nABC", true).is_ok());
    }

    #[test]
    fn test_validate_pattern_bech32() {
        // Valid patterns
        assert!(AddressType::P2WPKH
            .validate_pattern("bc1qtest", false)
            .is_ok());

        // Invalid - uppercase not allowed in bech32 variable part
        // Actually bech32 is case-insensitive but typically lowercase
    }

    #[test]
    fn test_derive_address() {
        let key = PrivateKey::random();

        let p2pkh = AddressType::P2PKH.derive_address(&key, false).unwrap();
        assert!(p2pkh.starts_with('1'));

        let p2wpkh = AddressType::P2WPKH.derive_address(&key, false).unwrap();
        assert!(p2wpkh.starts_with("bc1q"));

        let eth = AddressType::Ethereum.derive_address(&key, false).unwrap();
        assert!(eth.starts_with("0x"));
    }
}
