//! SLIP-0039 — Shamir's Secret-Sharing for Mnemonic Codes.
//!
//! Full specification-compliant implementation of
//! [SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md):
//!
//! - Official 1024-word English wordlist (`satoshilabs/slips` / `trezor/python-shamir-mnemonic`)
//! - RS1024 Reed-Solomon checksum over GF(1024) with `"shamir"` and `"shamir_extendable"` customization strings
//! - Extendable backup flag (`ext`), 15-bit random identifier (`id`), and 4-bit PBKDF2 iteration exponent (`e`)
//! - Two-level GF(256) Shamir Secret Sharing (group & member levels) with the shared secret at index `255`
//!   and the HMAC-SHA256 digest share at index `254`
//! - 4-round Luby-Rackoff Feistel cipher using PBKDF2-HMAC-SHA256 with printable-ASCII passphrase support
//! - Compatible with Trezor and all standard SLIP-0039 wallets
//!
//! ## Single-Group Example
//!
//! ```
//! use rustywallet_hd::slip39::Slip39;
//!
//! // Create a 2-of-3 sharing scheme (use iteration_exponent(0) for fast doctest)
//! let slip39 = Slip39::new(2, 3).unwrap().with_iteration_exponent(0).unwrap();
//!
//! // Split a 16-byte (128-bit) or 32-byte (256-bit) master secret
//! let secret = [0x42u8; 16];
//! let mnemonics = slip39.split_to_mnemonics(&secret, "TREZOR").unwrap();
//! assert_eq!(mnemonics.len(), 3);
//!
//! // Recover from any 2 share mnemonics with the passphrase
//! let recovered = Slip39::combine_mnemonics(&mnemonics[0..2], "TREZOR").unwrap();
//! assert_eq!(recovered.as_slice(), &secret);
//! ```
//!
//! ## Multi-Group Example
//!
//! ```
//! use rustywallet_hd::slip39::{GroupConfig, Slip39MultiGroup};
//!
//! let groups = vec![
//!     GroupConfig::new(2, 3).unwrap(),
//!     GroupConfig::new(2, 3).unwrap(),
//!     GroupConfig::new(3, 5).unwrap(),
//! ];
//! let multi = Slip39MultiGroup::new(2, groups)
//!     .unwrap()
//!     .with_iteration_exponent(0)
//!     .unwrap();
//!
//! let secret = [0x42u8; 32];
//! let all_shares = multi.split(&secret).unwrap();
//!
//! let mut selected = Vec::new();
//! selected.extend_from_slice(&all_shares[0][0..2]);
//! selected.extend_from_slice(&all_shares[1][0..2]);
//!
//! let recovered = Slip39MultiGroup::combine(&selected).unwrap();
//! assert_eq!(recovered.as_slice(), &secret);
//! ```

pub mod cipher;
mod gf256;
pub mod rs1024;
pub mod share;
pub mod wordlist;

pub use share::{ShareCommonParameters, ShareGroupParameters, Slip39Share};

use crate::error::HdError;
use gf256::RawShare;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Bits encoded per SLIP-0039 wordlist word.
pub const RADIX_BITS: usize = 10;

/// Number of words in the SLIP-0039 wordlist (`2^10`).
pub const RADIX: usize = 1024;

/// Length of the random identifier in bits.
pub const ID_LENGTH_BITS: usize = 15;

/// Maximum 15-bit identifier value (`2^15 - 1 = 32767`).
pub const MAX_IDENTIFIER: u16 = (1 << ID_LENGTH_BITS) - 1;

/// Length of the extendable backup flag in bits.
pub const EXTENDABLE_FLAG_LENGTH_BITS: usize = 1;

/// Length of the iteration exponent in bits.
pub const ITERATION_EXP_LENGTH_BITS: usize = 4;

/// Maximum 4-bit iteration exponent (`2^4 - 1 = 15`).
pub const MAX_ITERATION_EXPONENT: u8 = (1 << ITERATION_EXP_LENGTH_BITS) - 1;

/// Default iteration exponent (`1` => 20,000 total PBKDF2 iterations, matching Trezor).
pub const DEFAULT_ITERATION_EXPONENT: u8 = 1;

/// Length of `(identifier || extendable || iteration_exponent)` in 10-bit words.
pub const ID_EXP_LENGTH_WORDS: usize = 2;

/// Maximum number of shares per group and maximum number of groups.
pub const MAX_SHARES: u8 = 16;

/// Minimum share/group threshold.
pub const MIN_THRESHOLD: u8 = 1;

/// Length of the RS1024 checksum in words.
pub const CHECKSUM_LENGTH_WORDS: usize = 3;

/// Length of the HMAC-SHA256 digest prefix in bytes.
pub const DIGEST_LENGTH_BYTES: usize = 4;

/// RS1024 customization string (and PBKDF2 salt prefix) for non-extendable shares (`ext = 0`).
pub const CUSTOMIZATION_STRING_ORIG: &[u8] = b"shamir";

/// RS1024 customization string for extendable shares (`ext = 1`).
pub const CUSTOMIZATION_STRING_EXTENDABLE: &[u8] = b"shamir_extendable";

/// Length of the common prefix shared by all mnemonics in the same group (in words).
pub const GROUP_PREFIX_LENGTH_WORDS: usize = ID_EXP_LENGTH_WORDS + 1;

/// Length of metadata + checksum words (excluding share value words).
pub const METADATA_LENGTH_WORDS: usize = ID_EXP_LENGTH_WORDS + 2 + CHECKSUM_LENGTH_WORDS;

/// Minimum entropy of the master secret in bits.
pub const MIN_STRENGTH_BITS: usize = 128;

/// Minimum length of the master secret in bytes (`16` bytes = 128 bits).
pub const MIN_SECRET_LENGTH_BYTES: usize = MIN_STRENGTH_BITS / 8;

/// Maximum length of the master secret in bytes so the RS1024 codeword stays within GF(1024) limits (`<= 1023` symbols).
pub const MAX_SECRET_LENGTH_BYTES: usize = 1248;

/// Minimum length of a valid SLIP-0039 mnemonic in words (`7 + ceil(128 / 10) = 20`).
pub const MIN_MNEMONIC_LENGTH_WORDS: usize = METADATA_LENGTH_WORDS + 13;

/// Maximum length of a valid SLIP-0039 mnemonic in words (`1023 - len("shamir_extendable") = 1006`).
pub const MAX_MNEMONIC_LENGTH_WORDS: usize = 1023 - CUSTOMIZATION_STRING_EXTENDABLE.len();

/// Base total PBKDF2 iteration count (`10,000`, split across 4 Feistel rounds).
pub const BASE_ITERATION_COUNT: u32 = 10_000;

/// Number of Feistel rounds.
pub const ROUND_COUNT: u8 = 4;

/// Shamir x-coordinate storing the shared secret.
pub const SECRET_INDEX: u8 = 255;

/// Shamir x-coordinate storing the digest share when `threshold >= 2`.
pub const DIGEST_INDEX: u8 = 254;

/// An encrypted master secret (EMS) along with its encryption metadata.
///
/// Allows separating Shamir splitting/recovery from Feistel encryption/decryption,
/// and extending an extendable backup (`extendable == true`) into a new set of
/// shares with a fresh random identifier without needing the passphrase.
#[derive(Clone)]
pub struct EncryptedMasterSecret {
    identifier: u16,
    extendable: bool,
    iteration_exponent: u8,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl EncryptedMasterSecret {
    /// Encrypt a master secret with the given parameters and passphrase.
    pub fn from_master_secret(
        master_secret: &[u8],
        passphrase: &str,
        identifier: u16,
        extendable: bool,
        iteration_exponent: u8,
    ) -> Result<Self, HdError> {
        let ciphertext = cipher::encrypt(
            master_secret,
            passphrase,
            iteration_exponent,
            identifier,
            extendable,
        )?;
        Ok(Self {
            identifier,
            extendable,
            iteration_exponent,
            ciphertext,
        })
    }

    /// Construct from an already-encrypted ciphertext and validated metadata.
    pub fn from_ciphertext(
        identifier: u16,
        extendable: bool,
        iteration_exponent: u8,
        ciphertext: Vec<u8>,
    ) -> Result<Self, HdError> {
        cipher::validate_identifier(identifier)?;
        cipher::validate_iteration_exponent(iteration_exponent)?;
        cipher::validate_secret_length(ciphertext.len())?;
        Ok(Self {
            identifier,
            extendable,
            iteration_exponent,
            ciphertext: Zeroizing::new(ciphertext),
        })
    }

    /// Decrypt the encrypted master secret using `passphrase`.
    pub fn decrypt(&self, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, HdError> {
        cipher::decrypt(
            &self.ciphertext,
            passphrase,
            self.iteration_exponent,
            self.identifier,
            self.extendable,
        )
    }

    /// Create a copy with a fresh random 15-bit identifier for re-splitting an extendable backup.
    ///
    /// Per SLIP-0039, returns [`HdError::Slip39NotExtendable`] if `extendable` is `false`.
    pub fn with_new_random_identifier(&self) -> Result<Self, HdError> {
        if !self.extendable {
            return Err(HdError::Slip39NotExtendable);
        }
        let identifier = random_identifier()?;
        Ok(Self {
            identifier,
            extendable: self.extendable,
            iteration_exponent: self.iteration_exponent,
            ciphertext: self.ciphertext.clone(),
        })
    }

    /// 15-bit identifier (`0..=32767`).
    pub fn identifier(&self) -> u16 {
        self.identifier
    }

    /// Extendable backup flag (`ext`).
    pub fn extendable(&self) -> bool {
        self.extendable
    }

    /// 4-bit PBKDF2 iteration exponent (`0..=15`).
    pub fn iteration_exponent(&self) -> u8 {
        self.iteration_exponent
    }

    /// Encrypted master secret bytes.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl PartialEq for EncryptedMasterSecret {
    fn eq(&self, other: &Self) -> bool {
        self.identifier == other.identifier
            && self.extendable == other.extendable
            && self.iteration_exponent == other.iteration_exponent
            && bool::from(
                self.ciphertext
                    .as_slice()
                    .ct_eq(other.ciphertext.as_slice()),
            )
    }
}

impl Eq for EncryptedMasterSecret {}

impl std::fmt::Debug for EncryptedMasterSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedMasterSecret")
            .field("identifier", &self.identifier)
            .field("extendable", &self.extendable)
            .field("iteration_exponent", &self.iteration_exponent)
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

/// Generate a cryptographically random 15-bit SLIP-0039 identifier using the OS CSPRNG.
pub fn random_identifier() -> Result<u16, HdError> {
    let mut bytes = [0u8; 2];
    getrandom::getrandom(&mut bytes).map_err(|_| HdError::RandomGenerationFailed)?;
    Ok(u16::from_be_bytes(bytes) & MAX_IDENTIFIER)
}

/// Configuration for a single member group in SLIP-0039.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupConfig {
    /// Minimum number of member shares required to reconstruct this group (`1..=16`).
    pub threshold: u8,
    /// Total number of member shares to generate for this group (`1..=16`).
    pub share_count: u8,
}

impl GroupConfig {
    /// Create and validate a SLIP-0039 group configuration.
    ///
    /// Per SLIP-0039, creating multiple member shares with `threshold == 1` is disallowed
    /// (use `1-of-1` instead).
    pub fn new(threshold: u8, share_count: u8) -> Result<Self, HdError> {
        let cfg = Self {
            threshold,
            share_count,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate this group configuration against SLIP-0039 rules.
    pub fn validate(&self) -> Result<(), HdError> {
        if self.threshold < MIN_THRESHOLD {
            return Err(HdError::InvalidSlip39Threshold(self.threshold));
        }
        if self.share_count == 0 || self.share_count > MAX_SHARES {
            return Err(HdError::InvalidSlip39ShareCount(self.share_count));
        }
        if self.threshold > self.share_count {
            return Err(HdError::InvalidSlip39Threshold(self.threshold));
        }
        if self.threshold == 1 && self.share_count > 1 {
            return Err(HdError::InvalidSlip39GroupConfig(
                "Creating multiple member shares with member threshold 1 is not allowed in SLIP-0039; use 1-of-1 instead"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Split an already-encrypted master secret into structured SLIP-0039 shares.
pub fn split_ems(
    group_threshold: u8,
    groups: &[GroupConfig],
    ems: &EncryptedMasterSecret,
) -> Result<Vec<Vec<Slip39Share>>, HdError> {
    cipher::validate_identifier(ems.identifier)?;
    cipher::validate_iteration_exponent(ems.iteration_exponent)?;
    cipher::validate_secret_length(ems.ciphertext.len())?;

    if groups.is_empty() {
        return Err(HdError::InvalidSlip39GroupConfig(
            "At least one group is required".to_string(),
        ));
    }
    if groups.len() > usize::from(MAX_SHARES) {
        return Err(HdError::InvalidSlip39GroupConfig(format!(
            "Maximum {MAX_SHARES} groups allowed"
        )));
    }
    if group_threshold < MIN_THRESHOLD {
        return Err(HdError::InvalidSlip39Threshold(group_threshold));
    }
    let group_count = groups.len() as u8;
    if group_threshold > group_count {
        return Err(HdError::InvalidSlip39GroupThreshold {
            threshold: group_threshold,
            count: group_count,
        });
    }

    for group in groups {
        group.validate()?;
    }

    let group_shares = gf256::split_secret(group_threshold, group_count, &ems.ciphertext)?;
    let mut all_shares = Vec::with_capacity(groups.len());

    for (group_cfg, group_share) in groups.iter().zip(group_shares.iter()) {
        let member_shares = gf256::split_secret(
            group_cfg.threshold,
            group_cfg.share_count,
            &group_share.data,
        )?;
        let mut group_vec = Vec::with_capacity(member_shares.len());
        for member in member_shares {
            let share = Slip39Share::new(
                ems.identifier,
                ems.extendable,
                ems.iteration_exponent,
                group_share.x,
                group_threshold,
                group_count,
                member.x,
                group_cfg.threshold,
                member.data.to_vec(),
            )?;
            group_vec.push(share);
        }
        all_shares.push(group_vec);
    }

    Ok(all_shares)
}

/// Combine validated SLIP-0039 shares to recover the [`EncryptedMasterSecret`].
///
/// Enforces all SLIP-0039 combining rules:
/// - Uniform `identifier`, `extendable`, `iteration_exponent`, `group_threshold`,
///   `group_count`, and share value length across all shares
/// - `group_threshold <= group_count`
/// - Exact group threshold (`distinct_groups == group_threshold`)
/// - Within each group: uniform `member_threshold`, distinct `member_index`,
///   and exact member count (`members == member_threshold`)
/// - Valid HMAC-SHA256 digest at member and group levels whenever `threshold >= 2`
pub fn recover_ems(shares: &[Slip39Share]) -> Result<EncryptedMasterSecret, HdError> {
    if shares.is_empty() {
        return Err(HdError::InsufficientSlip39Shares { needed: 1, have: 0 });
    }

    let first = &shares[0];
    let common = first.common_parameters();
    let expected_len = first.share_value().len();

    if common.group_threshold > common.group_count {
        return Err(HdError::InvalidSlip39GroupThreshold {
            threshold: common.group_threshold,
            count: common.group_count,
        });
    }

    for share in shares.iter().skip(1) {
        if share.identifier() != common.identifier {
            return Err(HdError::Slip39IdentifierMismatch);
        }
        if share.extendable() != common.extendable {
            return Err(HdError::Slip39ParameterMismatch("extendable".to_string()));
        }
        if share.iteration_exponent() != common.iteration_exponent {
            return Err(HdError::Slip39ParameterMismatch(
                "iteration_exponent".to_string(),
            ));
        }
        if share.group_threshold() != common.group_threshold {
            return Err(HdError::Slip39ParameterMismatch(
                "group_threshold".to_string(),
            ));
        }
        if share.group_count() != common.group_count {
            return Err(HdError::Slip39ParameterMismatch("group_count".to_string()));
        }
        if share.share_value().len() != expected_len {
            return Err(HdError::Slip39ShareLengthMismatch);
        }
    }

    let mut groups: BTreeMap<u8, Vec<&Slip39Share>> = BTreeMap::new();
    for share in shares {
        let entry = groups.entry(share.group_index()).or_default();
        if let Some(first_in_group) = entry.first() {
            if share.member_threshold() != first_in_group.member_threshold() {
                return Err(HdError::Slip39ParameterMismatch(
                    "member_threshold".to_string(),
                ));
            }
            if entry
                .iter()
                .any(|existing| existing.member_index() == share.member_index())
            {
                return Err(HdError::DuplicateSlip39ShareIndex(share.member_index()));
            }
        }
        entry.push(share);
    }

    let required_groups = usize::from(common.group_threshold);
    if groups.len() < required_groups {
        return Err(HdError::InsufficientSlip39Shares {
            needed: required_groups,
            have: groups.len(),
        });
    }
    if groups.len() > required_groups {
        return Err(HdError::WrongSlip39GroupCount {
            expected: required_groups,
            have: groups.len(),
        });
    }

    let mut group_raw_shares = Vec::with_capacity(groups.len());
    for (&group_index, members) in &groups {
        let member_threshold = members[0].member_threshold();
        let required_members = usize::from(member_threshold);
        if members.len() < required_members {
            return Err(HdError::InsufficientSlip39Shares {
                needed: required_members,
                have: members.len(),
            });
        }
        if members.len() > required_members {
            return Err(HdError::WrongSlip39MemberCount {
                group_index,
                expected: required_members,
                have: members.len(),
            });
        }

        let raw_members: Vec<RawShare> = members
            .iter()
            .map(|s| RawShare {
                x: s.member_index(),
                data: Zeroizing::new(s.share_value().to_vec()),
            })
            .collect();

        let group_secret = gf256::recover_secret(member_threshold, &raw_members)?;
        group_raw_shares.push(RawShare {
            x: group_index,
            data: group_secret,
        });
    }

    let ciphertext = gf256::recover_secret(common.group_threshold, &group_raw_shares)?;
    EncryptedMasterSecret::from_ciphertext(
        common.identifier,
        common.extendable,
        common.iteration_exponent,
        ciphertext.to_vec(),
    )
}

/// Combine structured SLIP-0039 shares and decrypt the master secret using `passphrase`.
pub fn combine_shares(
    shares: &[Slip39Share],
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    cipher::validate_passphrase(passphrase)?;
    let ems = recover_ems(shares)?;
    ems.decrypt(passphrase)
}

/// Combine SLIP-0039 mnemonic strings and decrypt the master secret using `passphrase`.
pub fn combine_mnemonics<S: AsRef<str>>(
    mnemonics: &[S],
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    cipher::validate_passphrase(passphrase)?;
    if mnemonics.is_empty() {
        return Err(HdError::InsufficientSlip39Shares { needed: 1, have: 0 });
    }

    let mut shares = Vec::with_capacity(mnemonics.len());
    for mnemonic in mnemonics {
        shares.push(Slip39Share::from_mnemonic(mnemonic.as_ref())?);
    }

    combine_shares(&shares, passphrase)
}

/// Generate SLIP-0039 share mnemonics for a master secret with full parameter control.
pub fn generate_mnemonics(
    group_threshold: u8,
    groups: &[GroupConfig],
    master_secret: &[u8],
    passphrase: &str,
    extendable: bool,
    iteration_exponent: u8,
) -> Result<Vec<Vec<Zeroizing<String>>>, HdError> {
    let identifier = random_identifier()?;
    let ems = EncryptedMasterSecret::from_master_secret(
        master_secret,
        passphrase,
        identifier,
        extendable,
        iteration_exponent,
    )?;
    let grouped_shares = split_ems(group_threshold, groups, &ems)?;
    Ok(grouped_shares
        .into_iter()
        .map(|group| group.into_iter().map(|s| s.to_mnemonic()).collect())
        .collect())
}

/// Single-group SLIP-0039 Shamir Secret Sharing scheme (`group_threshold = 1, group_count = 1`).
///
/// Defaults to `extendable = true` and `iteration_exponent = 1` (20,000 PBKDF2 iterations),
/// matching the SLIP-0039 specification and Trezor's reference implementation.
#[derive(Debug, Clone)]
pub struct Slip39 {
    threshold: u8,
    share_count: u8,
    iteration_exponent: u8,
    extendable: bool,
}

impl Slip39 {
    /// Create a new single-group SLIP-0039 scheme (`threshold`-of-`share_count`).
    ///
    /// Valid configurations satisfy `1 <= threshold <= share_count <= 16`, with the
    /// SLIP-0039 restriction that `threshold == 1` requires `share_count == 1`.
    pub fn new(threshold: u8, share_count: u8) -> Result<Self, HdError> {
        GroupConfig::new(threshold, share_count)?;
        Ok(Self {
            threshold,
            share_count,
            iteration_exponent: DEFAULT_ITERATION_EXPONENT,
            extendable: true,
        })
    }

    /// Set the PBKDF2 iteration exponent (`0..=15`; total iterations = `10000 << e`).
    pub fn with_iteration_exponent(mut self, iteration_exponent: u8) -> Result<Self, HdError> {
        cipher::validate_iteration_exponent(iteration_exponent)?;
        self.iteration_exponent = iteration_exponent;
        Ok(self)
    }

    /// Set the extendable backup flag (`true` by default, as recommended by SLIP-0039).
    pub fn with_extendable(mut self, extendable: bool) -> Self {
        self.extendable = extendable;
        self
    }

    /// Get the member threshold.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Get the total number of shares to generate.
    pub fn share_count(&self) -> u8 {
        self.share_count
    }

    /// Get the configured iteration exponent (`0..=15`).
    pub fn iteration_exponent(&self) -> u8 {
        self.iteration_exponent
    }

    /// Get whether the extendable backup flag is enabled.
    pub fn extendable(&self) -> bool {
        self.extendable
    }

    /// Split a master secret into SLIP-0039 shares using an empty passphrase.
    pub fn split(&self, master_secret: &[u8]) -> Result<Vec<Slip39Share>, HdError> {
        self.split_with_passphrase(master_secret, "")
    }

    /// Split a master secret into SLIP-0039 shares protected by `passphrase`.
    pub fn split_with_passphrase(
        &self,
        master_secret: &[u8],
        passphrase: &str,
    ) -> Result<Vec<Slip39Share>, HdError> {
        let identifier = random_identifier()?;
        let ems = EncryptedMasterSecret::from_master_secret(
            master_secret,
            passphrase,
            identifier,
            self.extendable,
            self.iteration_exponent,
        )?;
        let groups = [GroupConfig {
            threshold: self.threshold,
            share_count: self.share_count,
        }];
        let mut all = split_ems(1, &groups, &ems)?;
        all.pop()
            .ok_or_else(|| HdError::InvalidSlip39GroupConfig("No shares generated".to_string()))
    }

    /// Split a master secret directly into SLIP-0039 mnemonic strings.
    pub fn split_to_mnemonics(
        &self,
        master_secret: &[u8],
        passphrase: &str,
    ) -> Result<Vec<Zeroizing<String>>, HdError> {
        let shares = self.split_with_passphrase(master_secret, passphrase)?;
        Ok(shares.into_iter().map(|s| s.to_mnemonic()).collect())
    }

    /// Combine SLIP-0039 shares using an empty passphrase.
    pub fn combine(shares: &[Slip39Share]) -> Result<Zeroizing<Vec<u8>>, HdError> {
        combine_shares(shares, "")
    }

    /// Combine SLIP-0039 shares using `passphrase`.
    pub fn combine_with_passphrase(
        shares: &[Slip39Share],
        passphrase: &str,
    ) -> Result<Zeroizing<Vec<u8>>, HdError> {
        combine_shares(shares, passphrase)
    }

    /// Combine SLIP-0039 mnemonic strings using `passphrase`.
    pub fn combine_mnemonics<S: AsRef<str>>(
        mnemonics: &[S],
        passphrase: &str,
    ) -> Result<Zeroizing<Vec<u8>>, HdError> {
        combine_mnemonics(mnemonics, passphrase)
    }
}

/// Two-level multi-group SLIP-0039 Shamir Secret Sharing scheme.
#[derive(Debug, Clone)]
pub struct Slip39MultiGroup {
    group_threshold: u8,
    groups: Vec<GroupConfig>,
    iteration_exponent: u8,
    extendable: bool,
}

impl Slip39MultiGroup {
    /// Create a new multi-group SLIP-0039 scheme.
    pub fn new(group_threshold: u8, groups: Vec<GroupConfig>) -> Result<Self, HdError> {
        if groups.is_empty() {
            return Err(HdError::InvalidSlip39GroupConfig(
                "At least one group required".to_string(),
            ));
        }
        if groups.len() > usize::from(MAX_SHARES) {
            return Err(HdError::InvalidSlip39GroupConfig(format!(
                "Maximum {MAX_SHARES} groups allowed"
            )));
        }
        if group_threshold < MIN_THRESHOLD {
            return Err(HdError::InvalidSlip39Threshold(group_threshold));
        }
        if group_threshold > groups.len() as u8 {
            return Err(HdError::InvalidSlip39GroupThreshold {
                threshold: group_threshold,
                count: groups.len() as u8,
            });
        }
        for group in &groups {
            group.validate()?;
        }

        Ok(Self {
            group_threshold,
            groups,
            iteration_exponent: DEFAULT_ITERATION_EXPONENT,
            extendable: true,
        })
    }

    /// Set the PBKDF2 iteration exponent (`0..=15`; total iterations = `10000 << e`).
    pub fn with_iteration_exponent(mut self, iteration_exponent: u8) -> Result<Self, HdError> {
        cipher::validate_iteration_exponent(iteration_exponent)?;
        self.iteration_exponent = iteration_exponent;
        Ok(self)
    }

    /// Set the extendable backup flag (`true` by default).
    pub fn with_extendable(mut self, extendable: bool) -> Self {
        self.extendable = extendable;
        self
    }

    /// Get the group threshold.
    pub fn group_threshold(&self) -> u8 {
        self.group_threshold
    }

    /// Get the number of groups.
    pub fn group_count(&self) -> u8 {
        self.groups.len() as u8
    }

    /// Get the group configurations.
    pub fn groups(&self) -> &[GroupConfig] {
        &self.groups
    }

    /// Get the iteration exponent (`0..=15`).
    pub fn iteration_exponent(&self) -> u8 {
        self.iteration_exponent
    }

    /// Get whether the extendable backup flag is enabled.
    pub fn extendable(&self) -> bool {
        self.extendable
    }

    /// Split a master secret into multi-group SLIP-0039 shares using an empty passphrase.
    pub fn split(&self, master_secret: &[u8]) -> Result<Vec<Vec<Slip39Share>>, HdError> {
        self.split_with_passphrase(master_secret, "")
    }

    /// Split a master secret into multi-group SLIP-0039 shares protected by `passphrase`.
    pub fn split_with_passphrase(
        &self,
        master_secret: &[u8],
        passphrase: &str,
    ) -> Result<Vec<Vec<Slip39Share>>, HdError> {
        let identifier = random_identifier()?;
        let ems = EncryptedMasterSecret::from_master_secret(
            master_secret,
            passphrase,
            identifier,
            self.extendable,
            self.iteration_exponent,
        )?;
        split_ems(self.group_threshold, &self.groups, &ems)
    }

    /// Split a master secret directly into multi-group SLIP-0039 mnemonic strings.
    pub fn split_to_mnemonics(
        &self,
        master_secret: &[u8],
        passphrase: &str,
    ) -> Result<Vec<Vec<Zeroizing<String>>>, HdError> {
        let grouped = self.split_with_passphrase(master_secret, passphrase)?;
        Ok(grouped
            .into_iter()
            .map(|group| group.into_iter().map(|s| s.to_mnemonic()).collect())
            .collect())
    }

    /// Combine multi-group SLIP-0039 shares using an empty passphrase.
    pub fn combine(shares: &[Slip39Share]) -> Result<Zeroizing<Vec<u8>>, HdError> {
        combine_shares(shares, "")
    }

    /// Combine multi-group SLIP-0039 shares using `passphrase`.
    pub fn combine_with_passphrase(
        shares: &[Slip39Share],
        passphrase: &str,
    ) -> Result<Zeroizing<Vec<u8>>, HdError> {
        combine_shares(shares, passphrase)
    }

    /// Combine multi-group SLIP-0039 mnemonic strings using `passphrase`.
    pub fn combine_mnemonics<S: AsRef<str>>(
        mnemonics: &[S],
        passphrase: &str,
    ) -> Result<Zeroizing<Vec<u8>>, HdError> {
        combine_mnemonics(mnemonics, passphrase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn wordlist_integrity_and_sha256() {
        assert_eq!(wordlist::WORDLIST.len(), 1024);
        assert_eq!(wordlist::WORDLIST[0], "academic");
        assert_eq!(wordlist::WORDLIST[1023], "zero");

        // Verify strict alphabetical order, length 4..=8, and unique 4-letter prefixes.
        let mut prefixes = std::collections::HashSet::with_capacity(1024);
        for pair in wordlist::WORDLIST.windows(2) {
            assert!(
                pair[0] < pair[1],
                "wordlist not sorted: {} >= {}",
                pair[0],
                pair[1]
            );
        }
        for (i, &w) in wordlist::WORDLIST.iter().enumerate() {
            assert!((4..=8).contains(&w.len()), "word length out of bounds: {w}");
            assert!(w.bytes().all(|b| b.is_ascii_lowercase()));
            assert!(prefixes.insert(&w[..4]), "duplicate 4-letter prefix: {w}");
            assert_eq!(wordlist::index_from_word(w), Some(i as u16));
            assert_eq!(wordlist::index_from_word(&w.to_uppercase()), Some(i as u16));
            assert_eq!(wordlist::word_from_index(i as u16), Some(w));
        }

        // Verify SHA-256 matches official satoshilabs/slips & trezor/python-shamir-mnemonic wordlist.txt.
        let reconstructed = format!("{}\n", wordlist::WORDLIST.join("\n"));
        let digest = Sha256::digest(reconstructed.as_bytes());
        assert_eq!(
            hex::encode(digest),
            "bcc4555340332d169718aed8bf31dd9d5248cb7da6e5d355140ef4f1e601eec3"
        );
    }

    #[test]
    fn gf256_field_laws() {
        assert_eq!(gf256::gf256_mul(0, 5), 0);
        assert_eq!(gf256::gf256_mul(1, 5), 5);
        assert_eq!(gf256::gf256_mul(2, 2), 4);
        assert_eq!(gf256::gf256_mul(0x53, 0xCA), 0x01);
        assert_eq!(gf256::gf256_inv(0), 0);
        for a in 1..=255u8 {
            let inv = gf256::gf256_inv(a);
            assert_eq!(gf256::gf256_mul(a, inv), 1, "Failed inverse for {a}");
        }
    }

    #[test]
    fn bit_packing_roundtrip_all_even_lengths() {
        for len in (16usize..=64).step_by(2) {
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(37) ^ 0xA5) as u8)
                .collect();
            let words = share::bytes_to_10bit_words(&data);
            let padding = (words.len() * 10) % 16;
            assert!(padding <= 8);
            let unpacked = share::words_10bit_to_bytes(&words, padding).unwrap();
            assert_eq!(unpacked.as_slice(), data.as_slice(), "failed for len={len}");
        }
    }

    #[test]
    fn debug_redacts_secrets() {
        let slip39 = Slip39::new(2, 3)
            .unwrap()
            .with_iteration_exponent(0)
            .unwrap();
        let secret = [0xDEu8; 16];
        let shares = slip39.split(&secret).unwrap();
        let debug_str = format!("{:?}", shares[0]);
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("dede"));

        let ems = EncryptedMasterSecret::from_master_secret(&secret, "pw", 123, true, 0).unwrap();
        let ems_debug = format!("{:?}", ems);
        assert!(ems_debug.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_1_of_n_member_scheme() {
        assert!(Slip39::new(1, 1).is_ok());
        assert!(Slip39::new(1, 2).is_err());
        assert!(GroupConfig::new(1, 3).is_err());
        assert!(Slip39::new(0, 3).is_err());
        assert!(Slip39::new(4, 3).is_err());
        assert!(Slip39::new(2, 17).is_err());
    }

    #[test]
    fn rejects_invalid_passphrase_and_secret_lengths() {
        let slip39 = Slip39::new(2, 3)
            .unwrap()
            .with_iteration_exponent(0)
            .unwrap();
        // Odd length
        assert!(matches!(
            slip39.split(&[0u8; 17]),
            Err(HdError::InvalidSlip39SecretLength(17))
        ));
        // Too short
        assert!(matches!(
            slip39.split(&[0u8; 14]),
            Err(HdError::InvalidSlip39SecretLength(14))
        ));
        // Non-printable ASCII passphrase
        assert!(matches!(
            slip39.split_with_passphrase(&[0u8; 16], "hello\nworld"),
            Err(HdError::InvalidSlip39Passphrase)
        ));
        assert!(matches!(
            slip39.split_with_passphrase(&[0u8; 16], "café"),
            Err(HdError::InvalidSlip39Passphrase)
        ));
        assert!(matches!(
            slip39.split_with_passphrase(&[0u8; 16], "bad\x7f"),
            Err(HdError::InvalidSlip39Passphrase)
        ));
    }

    #[test]
    fn extendable_backup_re_split_preserves_secret_for_all_passphrases() {
        let secret = [0x77u8; 16];
        let single = Slip39::new(1, 1)
            .unwrap()
            .with_iteration_exponent(0)
            .unwrap()
            .with_extendable(true);
        let initial_shares = single.split_with_passphrase(&secret, "my-pass").unwrap();
        assert!(initial_shares[0].extendable());

        // Recover EMS without knowing passphrase, generate a new identifier, and re-split into 2-of-3.
        let ems = recover_ems(&initial_shares).unwrap();
        let extended_ems = ems.with_new_random_identifier().unwrap();
        let upgraded = split_ems(1, &[GroupConfig::new(2, 3).unwrap()], &extended_ems).unwrap();

        let recovered = Slip39::combine_with_passphrase(&upgraded[0][0..2], "my-pass").unwrap();
        assert_eq!(recovered.as_slice(), &secret);

        // Non-extendable backups refuse with_new_random_identifier().
        let non_ext = Slip39::new(1, 1)
            .unwrap()
            .with_iteration_exponent(0)
            .unwrap()
            .with_extendable(false);
        let non_ext_shares = non_ext.split(&secret).unwrap();
        let non_ext_ems = recover_ems(&non_ext_shares).unwrap();
        assert!(matches!(
            non_ext_ems.with_new_random_identifier(),
            Err(HdError::Slip39NotExtendable)
        ));
    }

    #[test]
    fn arbitrary_garbage_mnemonics_never_panic() {
        let garbage_inputs = [
            "",
            "   \t\n  ",
            "academic",
            "🚀🔥💎",
            "notaword",
            &"academic ".repeat(2000),
            &"academic ".repeat(20),
            &"zero ".repeat(33),
        ];
        for input in garbage_inputs {
            let _ = Slip39Share::from_mnemonic(input);
            let _ = combine_mnemonics(&[input], "");
            let _ = combine_mnemonics(&[input], "TREZOR");
            let _ = combine_mnemonics(&[input], "bad\x00pass");
        }
    }
}
