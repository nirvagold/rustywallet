//! Legacy homemade GF(256) Shamir Secret Sharing (**NOT SLIP-0039 compatible**).
//!
//! # Deprecation Notice
//!
//! This module preserves the custom GF(256) Shamir scheme that was previously
//! published under `rustywallet_hd::slip39` in versions 0.3.x and 0.4.x.
//!
//! **It is NOT SLIP-0039 compatible.** Shares produced by this module cannot be
//! recovered by Trezor or any SLIP-0039 wallet (it lacks the official 1024-word
//! wordlist, RS1024 checksum, digest share at index 254, secret at index 255,
//! and 4-round Feistel PBKDF2 passphrase encryption).
//!
//! Use [`crate::slip39`] for standard SLIP-0039 mnemonic secret sharing.
//! This module exists solely to allow migrating or recovering shares created
//! with `rustywallet-hd` < 0.5.0.

#![allow(deprecated)]

use crate::error::HdError;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of shares in a single legacy group.
pub const MAX_SHARES: u8 = 16;

/// Minimum threshold (at least 1 share required).
pub const MIN_THRESHOLD: u8 = 1;

/// Legacy share identifier length in bytes.
pub const LEGACY_ID_LENGTH: usize = 2;

/// Legacy homemade Shamir share (**NOT SLIP-0039 compatible**).
#[deprecated(
    since = "0.5.0",
    note = "Legacy homemade GF(256) Shamir format; NOT SLIP-0039 compatible. Use `crate::slip39::Slip39Share` instead."
)]
#[derive(Clone)]
pub struct LegacyShamirShare {
    /// Share identifier (random, same for all shares in a set)
    pub identifier: [u8; LEGACY_ID_LENGTH],
    /// Unused iteration exponent field from the legacy struct
    pub iteration_exponent: u8,
    /// Group index (0-15)
    pub group_index: u8,
    /// Group threshold (1-16)
    pub group_threshold: u8,
    /// Group count (1-16)
    pub group_count: u8,
    /// Member index within group (0-15)
    pub member_index: u8,
    /// Member threshold (1-16)
    pub member_threshold: u8,
    /// Share value (the raw GF(256) polynomial evaluation)
    pub share_value: Zeroizing<Vec<u8>>,
    /// Truncated HMAC-SHA256 checksum (legacy format; NOT RS1024)
    pub checksum: [u8; 4],
}

impl LegacyShamirShare {
    /// Create a new legacy share with the given parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identifier: [u8; LEGACY_ID_LENGTH],
        iteration_exponent: u8,
        group_index: u8,
        group_threshold: u8,
        group_count: u8,
        member_index: u8,
        member_threshold: u8,
        share_value: Vec<u8>,
    ) -> Self {
        let mut share = Self {
            identifier,
            iteration_exponent,
            group_index,
            group_threshold,
            group_count,
            member_index,
            member_threshold,
            share_value: Zeroizing::new(share_value),
            checksum: [0; 4],
        };
        share.checksum = share.compute_checksum();
        share
    }

    fn compute_checksum(&self) -> [u8; 4] {
        let mut checksum = [0u8; 4];
        if let Ok(mut mac) = HmacSha256::new_from_slice(b"slip39-checksum") {
            mac.update(&self.identifier);
            mac.update(&[self.iteration_exponent]);
            mac.update(&[self.group_index]);
            mac.update(&[self.group_threshold]);
            mac.update(&[self.group_count]);
            mac.update(&[self.member_index]);
            mac.update(&[self.member_threshold]);
            mac.update(&self.share_value);

            let result = mac.finalize().into_bytes();
            checksum.copy_from_slice(&result[..4]);
        }
        checksum
    }

    /// Validate the legacy share checksum in constant time.
    pub fn validate(&self) -> bool {
        let expected = self.compute_checksum();
        bool::from(self.checksum.ct_eq(&expected))
    }
}

impl std::fmt::Debug for LegacyShamirShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyShamirShare")
            .field("identifier", &hex::encode(self.identifier))
            .field("group_index", &self.group_index)
            .field("member_index", &self.member_index)
            .field("member_threshold", &self.member_threshold)
            .field("share_value", &"[REDACTED]")
            .finish()
    }
}

/// Legacy single-group GF(256) Shamir secret sharing (**NOT SLIP-0039 compatible**).
#[deprecated(
    since = "0.5.0",
    note = "Legacy homemade GF(256) Shamir scheme; NOT SLIP-0039 compatible. Use `crate::slip39::Slip39` instead."
)]
#[derive(Debug, Clone)]
pub struct LegacyShamir {
    threshold: u8,
    share_count: u8,
}

impl LegacyShamir {
    /// Create a new legacy Shamir scheme.
    pub fn new(threshold: u8, share_count: u8) -> Result<Self, HdError> {
        if threshold < MIN_THRESHOLD {
            return Err(HdError::InvalidSlip39Threshold(threshold));
        }
        if share_count > MAX_SHARES {
            return Err(HdError::InvalidSlip39ShareCount(share_count));
        }
        if threshold > share_count {
            return Err(HdError::InvalidSlip39Threshold(threshold));
        }

        Ok(Self {
            threshold,
            share_count,
        })
    }

    /// Get the threshold.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Get the share count.
    pub fn share_count(&self) -> u8 {
        self.share_count
    }

    /// Split a secret into legacy shares.
    pub fn split(&self, secret: &[u8]) -> Result<Vec<LegacyShamirShare>, HdError> {
        if secret.len() < 16 {
            return Err(HdError::InvalidSlip39SecretLength(secret.len()));
        }

        let mut identifier = [0u8; LEGACY_ID_LENGTH];
        getrandom::getrandom(&mut identifier).map_err(|_| HdError::RandomGenerationFailed)?;

        self.shamir_split(secret, &identifier)
    }

    /// Combine legacy shares to recover the secret.
    pub fn combine(shares: &[LegacyShamirShare]) -> Result<Zeroizing<Vec<u8>>, HdError> {
        if shares.is_empty() {
            return Err(HdError::InsufficientSlip39Shares { needed: 1, have: 0 });
        }

        for share in shares {
            if !share.validate() {
                return Err(HdError::InvalidSlip39Checksum);
            }
        }

        let identifier = shares[0].identifier;
        let expected_len = shares[0].share_value.len();
        let threshold = shares[0].member_threshold;
        if threshold == 0 {
            return Err(HdError::InvalidSlip39Threshold(0));
        }

        let mut seen_members = std::collections::HashSet::with_capacity(shares.len());
        seen_members.insert(shares[0].member_index);

        for share in shares.iter().skip(1) {
            if share.identifier != identifier {
                return Err(HdError::Slip39IdentifierMismatch);
            }
            if share.share_value.len() != expected_len {
                return Err(HdError::Slip39ShareLengthMismatch);
            }
            if share.member_threshold != threshold {
                return Err(HdError::Slip39ParameterMismatch(
                    "member_threshold".to_string(),
                ));
            }
            if !seen_members.insert(share.member_index) {
                return Err(HdError::DuplicateSlip39ShareIndex(share.member_index));
            }
        }

        if shares.len() < threshold as usize {
            return Err(HdError::InsufficientSlip39Shares {
                needed: threshold as usize,
                have: shares.len(),
            });
        }

        for share in &shares[..threshold as usize] {
            if share.member_index == 255 {
                return Err(HdError::InvalidSlip39ShareCount(share.member_index));
            }
        }

        Self::shamir_combine(&shares[..threshold as usize])
    }

    fn shamir_split(
        &self,
        secret: &[u8],
        identifier: &[u8; LEGACY_ID_LENGTH],
    ) -> Result<Vec<LegacyShamirShare>, HdError> {
        let mut shares = Vec::with_capacity(self.share_count as usize);
        let mut all_coefficients: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(secret.len());

        for &secret_byte in secret {
            let mut coefficients = Zeroizing::new(vec![secret_byte]);

            for _ in 1..self.threshold {
                let mut random_byte = [0u8; 1];
                getrandom::getrandom(&mut random_byte)
                    .map_err(|_| HdError::RandomGenerationFailed)?;
                coefficients.push(random_byte[0]);
                random_byte.zeroize();
            }

            all_coefficients.push(coefficients);
        }

        for member_index in 0..self.share_count {
            let mut share_value = Vec::with_capacity(secret.len());
            let x = member_index.saturating_add(1);
            for coefficients in &all_coefficients {
                share_value.push(Self::evaluate_polynomial(coefficients, x));
            }

            shares.push(LegacyShamirShare::new(
                *identifier,
                0,
                0,
                1,
                1,
                member_index,
                self.threshold,
                share_value,
            ));
        }

        Ok(shares)
    }

    fn shamir_combine(shares: &[LegacyShamirShare]) -> Result<Zeroizing<Vec<u8>>, HdError> {
        let secret_len = shares[0].share_value.len();
        let mut secret = Zeroizing::new(vec![0u8; secret_len]);

        for (byte_index, secret_byte) in secret.iter_mut().enumerate() {
            let points: Vec<(u8, u8)> = shares
                .iter()
                .map(|s| (s.member_index.saturating_add(1), s.share_value[byte_index]))
                .collect();
            *secret_byte = Self::lagrange_interpolate(&points, 0);
        }

        Ok(secret)
    }

    fn evaluate_polynomial(coefficients: &[u8], x: u8) -> u8 {
        let mut result = 0u8;
        for &coef in coefficients.iter().rev() {
            result = gf256_mul(result, x) ^ coef;
        }
        result
    }

    fn lagrange_interpolate(points: &[(u8, u8)], x_target: u8) -> u8 {
        let mut result = 0u8;

        for (i, &(x_i, y_i)) in points.iter().enumerate() {
            let mut term = y_i;

            for (j, &(x_j, _)) in points.iter().enumerate() {
                if i != j {
                    let numerator = x_target ^ x_j;
                    let denominator = x_i ^ x_j;
                    term = gf256_mul(term, gf256_mul(numerator, gf256_inv(denominator)));
                }
            }

            result ^= term;
        }

        result
    }
}

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        let mask = (b & 1).wrapping_neg();
        result ^= a & mask;
        let hi_mask = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & hi_mask);
        b >>= 1;
    }
    result
}

fn gf256_inv(a: u8) -> u8 {
    let mut result = a;
    for _ in 0..6 {
        result = gf256_mul(result, result);
        result = gf256_mul(result, a);
    }
    gf256_mul(result, result)
}

/// Configuration for a single legacy group (**NOT SLIP-0039 compatible**).
#[deprecated(
    since = "0.5.0",
    note = "Legacy homemade GF(256) Shamir scheme; NOT SLIP-0039 compatible. Use `crate::slip39::GroupConfig` instead."
)]
#[derive(Debug, Clone)]
pub struct LegacyGroupConfig {
    /// Threshold number of shares required from this group
    pub threshold: u8,
    /// Total number of shares in this group
    pub share_count: u8,
}

impl LegacyGroupConfig {
    /// Create a new legacy group configuration.
    pub fn new(threshold: u8, share_count: u8) -> Result<Self, HdError> {
        if threshold < MIN_THRESHOLD {
            return Err(HdError::InvalidSlip39Threshold(threshold));
        }
        if share_count > MAX_SHARES {
            return Err(HdError::InvalidSlip39ShareCount(share_count));
        }
        if threshold > share_count {
            return Err(HdError::InvalidSlip39Threshold(threshold));
        }
        Ok(Self {
            threshold,
            share_count,
        })
    }
}

/// Legacy multi-group GF(256) Shamir scheme (**NOT SLIP-0039 compatible**).
#[deprecated(
    since = "0.5.0",
    note = "Legacy homemade GF(256) Shamir scheme; NOT SLIP-0039 compatible. Use `crate::slip39::Slip39MultiGroup` instead."
)]
#[derive(Debug, Clone)]
pub struct LegacyShamirMultiGroup {
    group_threshold: u8,
    groups: Vec<LegacyGroupConfig>,
}

impl LegacyShamirMultiGroup {
    /// Create a new legacy multi-group Shamir scheme.
    pub fn new(group_threshold: u8, groups: Vec<LegacyGroupConfig>) -> Result<Self, HdError> {
        if groups.is_empty() {
            return Err(HdError::InvalidSlip39GroupConfig(
                "At least one group required".to_string(),
            ));
        }
        if groups.len() > MAX_SHARES as usize {
            return Err(HdError::InvalidSlip39GroupConfig(format!(
                "Maximum {} groups allowed",
                MAX_SHARES
            )));
        }
        if group_threshold < MIN_THRESHOLD {
            return Err(HdError::InvalidSlip39Threshold(group_threshold));
        }
        if group_threshold > groups.len() as u8 {
            return Err(HdError::InvalidSlip39GroupConfig(
                "Group threshold exceeds number of groups".to_string(),
            ));
        }

        Ok(Self {
            group_threshold,
            groups,
        })
    }

    /// Split a secret across legacy groups.
    pub fn split(&self, secret: &[u8]) -> Result<Vec<Vec<LegacyShamirShare>>, HdError> {
        if secret.len() < 16 {
            return Err(HdError::InvalidSlip39SecretLength(secret.len()));
        }

        let mut identifier = [0u8; LEGACY_ID_LENGTH];
        getrandom::getrandom(&mut identifier).map_err(|_| HdError::RandomGenerationFailed)?;

        let group_secret_shares =
            Self::shamir_split_internal(secret, self.group_threshold, self.groups.len() as u8)?;

        let mut all_shares = Vec::with_capacity(self.groups.len());

        for (group_index, (group_config, group_share)) in self
            .groups
            .iter()
            .zip(group_secret_shares.iter())
            .enumerate()
        {
            let member_shares = Self::split_group_share(
                group_share,
                &identifier,
                group_index as u8,
                self.group_threshold,
                self.groups.len() as u8,
                group_config.threshold,
                group_config.share_count,
            )?;
            all_shares.push(member_shares);
        }

        Ok(all_shares)
    }

    /// Combine legacy shares from multiple groups.
    pub fn combine(shares: &[LegacyShamirShare]) -> Result<Zeroizing<Vec<u8>>, HdError> {
        if shares.is_empty() {
            return Err(HdError::InsufficientSlip39Shares { needed: 1, have: 0 });
        }

        for share in shares {
            if !share.validate() {
                return Err(HdError::InvalidSlip39Checksum);
            }
        }

        let identifier = shares[0].identifier;
        let group_threshold = shares[0].group_threshold;
        if group_threshold == 0 {
            return Err(HdError::InvalidSlip39Threshold(0));
        }
        let expected_len = shares[0].share_value.len();

        for share in shares.iter().skip(1) {
            if share.identifier != identifier {
                return Err(HdError::Slip39IdentifierMismatch);
            }
            if share.share_value.len() != expected_len {
                return Err(HdError::Slip39ShareLengthMismatch);
            }
            if share.group_threshold != group_threshold {
                return Err(HdError::Slip39ParameterMismatch(
                    "group_threshold".to_string(),
                ));
            }
        }

        let mut groups: std::collections::HashMap<u8, Vec<&LegacyShamirShare>> =
            std::collections::HashMap::new();
        for share in shares {
            if share.group_index == 255 || share.member_index == 255 {
                return Err(HdError::InvalidSlip39ShareCount(share.member_index));
            }
            let group_vec = groups.entry(share.group_index).or_default();
            if group_vec
                .iter()
                .any(|s| s.member_index == share.member_index)
            {
                return Err(HdError::DuplicateSlip39ShareIndex(share.member_index));
            }
            group_vec.push(share);
        }

        if groups.len() < group_threshold as usize {
            return Err(HdError::InsufficientSlip39Shares {
                needed: group_threshold as usize,
                have: groups.len(),
            });
        }

        let mut group_shares: Vec<(u8, Zeroizing<Vec<u8>>)> = Vec::new();

        for (group_index, group_members) in &groups {
            let member_threshold = group_members[0].member_threshold;
            if member_threshold == 0 {
                return Err(HdError::InvalidSlip39Threshold(0));
            }

            if group_members.len() < member_threshold as usize {
                continue;
            }

            let secret_len = group_members[0].share_value.len();
            let mut group_share = Zeroizing::new(vec![0u8; secret_len]);

            for (byte_index, group_byte) in group_share.iter_mut().enumerate() {
                let points: Vec<(u8, u8)> = group_members
                    .iter()
                    .take(member_threshold as usize)
                    .map(|s| (s.member_index.saturating_add(1), s.share_value[byte_index]))
                    .collect();

                *group_byte = LegacyShamir::lagrange_interpolate(&points, 0);
            }

            group_shares.push((*group_index, group_share));
        }

        if group_shares.len() < group_threshold as usize {
            return Err(HdError::InsufficientSlip39Shares {
                needed: group_threshold as usize,
                have: group_shares.len(),
            });
        }

        let secret_len = group_shares[0].1.len();
        let mut secret = Zeroizing::new(vec![0u8; secret_len]);

        for (byte_index, secret_byte) in secret.iter_mut().enumerate() {
            let points: Vec<(u8, u8)> = group_shares
                .iter()
                .take(group_threshold as usize)
                .map(|(idx, share)| (idx.saturating_add(1), share[byte_index]))
                .collect();

            *secret_byte = LegacyShamir::lagrange_interpolate(&points, 0);
        }

        Ok(secret)
    }

    fn shamir_split_internal(
        data: &[u8],
        threshold: u8,
        share_count: u8,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, HdError> {
        let mut shares = Vec::with_capacity(share_count as usize);
        let mut all_coefficients: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(data.len());

        for &data_byte in data {
            let mut coefficients = Zeroizing::new(vec![data_byte]);
            for _ in 1..threshold {
                let mut random_byte = [0u8; 1];
                getrandom::getrandom(&mut random_byte)
                    .map_err(|_| HdError::RandomGenerationFailed)?;
                coefficients.push(random_byte[0]);
                random_byte.zeroize();
            }
            all_coefficients.push(coefficients);
        }

        for share_index in 0..share_count {
            let mut share_value = Zeroizing::new(Vec::with_capacity(data.len()));
            let x = share_index.saturating_add(1);
            for coefficients in &all_coefficients {
                share_value.push(LegacyShamir::evaluate_polynomial(coefficients, x));
            }
            shares.push(share_value);
        }

        Ok(shares)
    }

    fn split_group_share(
        group_share: &[u8],
        identifier: &[u8; LEGACY_ID_LENGTH],
        group_index: u8,
        group_threshold: u8,
        group_count: u8,
        member_threshold: u8,
        member_count: u8,
    ) -> Result<Vec<LegacyShamirShare>, HdError> {
        let member_shares =
            Self::shamir_split_internal(group_share, member_threshold, member_count)?;

        let mut shares = Vec::with_capacity(member_count as usize);
        for (member_index, share_value) in member_shares.into_iter().enumerate() {
            shares.push(LegacyShamirShare::new(
                *identifier,
                0,
                group_index,
                group_threshold,
                group_count,
                member_index as u8,
                member_threshold,
                share_value.to_vec(),
            ));
        }

        Ok(shares)
    }
}
