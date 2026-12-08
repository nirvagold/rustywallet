//! Error types for HD wallet operations.

use thiserror::Error;

/// Errors that can occur during HD wallet operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HdError {
    /// Invalid seed length
    #[error("Invalid seed length: expected 16-64 bytes, got {0}")]
    InvalidSeedLength(usize),

    /// Invalid derived key (zero or >= curve order)
    #[error("Invalid derived key (zero or >= curve order)")]
    InvalidDerivedKey,

    /// Invalid derivation path
    #[error("Invalid derivation path: {0}")]
    InvalidPath(String),

    /// Hardened derivation requires private key
    #[error("Hardened derivation requires private key")]
    HardenedFromPublic,

    /// Invalid extended key format
    #[error("Invalid extended key format")]
    InvalidExtendedKey,

    /// Invalid checksum
    #[error("Invalid checksum")]
    InvalidChecksum,

    /// Invalid child number
    #[error("Invalid child number: {0}")]
    InvalidChildNumber(u32),

    /// Key derivation failed
    #[error("Key derivation failed")]
    DerivationFailed,

    /// Invalid version bytes
    #[error("Invalid version bytes")]
    InvalidVersion,

    /// Invalid BIP85 word count
    #[error("Invalid BIP85 word count: {0} (must be 12, 15, 18, 21, or 24)")]
    InvalidBip85WordCount(u32),

    /// Invalid BIP85 byte count
    #[error("Invalid BIP85 byte count: {0} (must be 16-64)")]
    InvalidBip85ByteCount(usize),

    // ========== SLIP39 Errors ==========
    /// Invalid SLIP39 threshold
    #[error("Invalid SLIP39 threshold: {0} (must be 1-16 and <= share_count)")]
    InvalidSlip39Threshold(u8),

    /// Invalid SLIP39 share count
    #[error("Invalid SLIP39 share count: {0} (must be 1-16)")]
    InvalidSlip39ShareCount(u8),

    /// Invalid SLIP39 secret length
    #[error("Invalid SLIP39 secret length: {0} (must be at least 16 bytes, even length, and within RS1024 limits)")]
    InvalidSlip39SecretLength(usize),

    /// Insufficient SLIP39 shares for recovery
    #[error("Insufficient SLIP39 shares: need {needed}, have {have}")]
    InsufficientSlip39Shares { needed: usize, have: usize },

    /// Invalid SLIP39 checksum
    #[error("Invalid SLIP39 share checksum")]
    InvalidSlip39Checksum,

    /// SLIP39 identifier mismatch
    #[error("SLIP39 shares have different identifiers")]
    Slip39IdentifierMismatch,

    /// Random generation failed
    #[error("Random number generation failed")]
    RandomGenerationFailed,

    /// Invalid SLIP39 group configuration
    #[error("Invalid SLIP39 group configuration: {0}")]
    InvalidSlip39GroupConfig(String),

    /// Duplicate SLIP39 share index
    #[error("Duplicate SLIP39 share index: {0}")]
    DuplicateSlip39ShareIndex(u8),

    /// SLIP39 share length mismatch
    #[error("SLIP39 shares have mismatched lengths")]
    Slip39ShareLengthMismatch,

    /// Invalid SLIP39 mnemonic word
    #[error("Invalid SLIP39 mnemonic word: {0}")]
    InvalidSlip39Word(String),

    /// Invalid SLIP39 mnemonic length
    #[error("Invalid SLIP39 mnemonic length: {0} words")]
    InvalidSlip39MnemonicLength(usize),

    /// Invalid SLIP39 share padding bits
    #[error("Invalid SLIP39 padding bits (must all be zero)")]
    InvalidSlip39Padding,

    /// Invalid SLIP39 digest of shared secret
    #[error("Invalid SLIP39 shared secret digest")]
    InvalidSlip39Digest,

    /// Invalid SLIP39 passphrase
    #[error("Invalid SLIP39 passphrase (must contain only printable ASCII characters 32-126)")]
    InvalidSlip39Passphrase,

    /// Invalid SLIP39 iteration exponent
    #[error("Invalid SLIP39 iteration exponent: {0} (must be 0-15)")]
    InvalidSlip39IterationExponent(u8),

    /// Invalid SLIP39 identifier
    #[error("Invalid SLIP39 identifier: {0} (must be 0-32767)")]
    InvalidSlip39Identifier(u16),

    /// SLIP39 share parameter mismatch across shares
    #[error("SLIP39 shares have mismatched parameters: {0}")]
    Slip39ParameterMismatch(String),

    /// Wrong number of SLIP39 groups supplied
    #[error("Wrong number of SLIP39 groups: expected {expected}, got {have}")]
    WrongSlip39GroupCount { expected: usize, have: usize },

    /// Wrong number of SLIP39 member shares supplied in a group
    #[error(
        "Wrong number of SLIP39 shares in group {group_index}: expected {expected}, got {have}"
    )]
    WrongSlip39MemberCount {
        group_index: u8,
        expected: usize,
        have: usize,
    },

    /// Invalid SLIP39 group threshold greater than group count
    #[error("Invalid SLIP39 group threshold {threshold} exceeds group count {count}")]
    InvalidSlip39GroupThreshold { threshold: u8, count: u8 },

    /// Attempted to extend a non-extendable SLIP39 backup
    #[error("Cannot extend a non-extendable SLIP39 backup (extendable flag is false)")]
    Slip39NotExtendable,
}
