//! SLIP-0039 share representation and mnemonic encoding/decoding.

use super::cipher::{validate_identifier, validate_iteration_exponent, validate_secret_length};
use super::rs1024;
use super::wordlist;
use super::{
    CHECKSUM_LENGTH_WORDS, GROUP_PREFIX_LENGTH_WORDS, ID_EXP_LENGTH_WORDS,
    MAX_MNEMONIC_LENGTH_WORDS, MAX_SHARES, METADATA_LENGTH_WORDS, MIN_MNEMONIC_LENGTH_WORDS,
    RADIX_BITS,
};
use crate::error::HdError;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Parameters common to all shares belonging to the same SLIP-0039 backup set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareCommonParameters {
    /// 15-bit random identifier (`0..=32767`).
    pub identifier: u16,
    /// Extendable backup flag (`ext`).
    pub extendable: bool,
    /// 4-bit PBKDF2 iteration exponent (`0..=15`).
    pub iteration_exponent: u8,
    /// Number of groups required to recover the master secret (`1..=16`).
    pub group_threshold: u8,
    /// Total number of groups (`1..=16`, `>= group_threshold`).
    pub group_count: u8,
}

/// Parameters common to all shares belonging to the same group in a SLIP-0039 backup set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareGroupParameters {
    /// Common backup parameters.
    pub common: ShareCommonParameters,
    /// Group index (`0..=15`).
    pub group_index: u8,
    /// Number of member shares required to recover this group (`1..=16`).
    pub member_threshold: u8,
}

/// A single SLIP-0039 mnemonic share and its metadata.
///
/// The secret share bytes are stored in [`Zeroizing`] and redacted in [`Debug`].
#[derive(Clone)]
pub struct Slip39Share {
    identifier: u16,
    extendable: bool,
    iteration_exponent: u8,
    group_index: u8,
    group_threshold: u8,
    group_count: u8,
    member_index: u8,
    member_threshold: u8,
    share_value: Zeroizing<Vec<u8>>,
}

impl Slip39Share {
    /// Construct and validate a SLIP-0039 share.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identifier: u16,
        extendable: bool,
        iteration_exponent: u8,
        group_index: u8,
        group_threshold: u8,
        group_count: u8,
        member_index: u8,
        member_threshold: u8,
        share_value: Vec<u8>,
    ) -> Result<Self, HdError> {
        validate_identifier(identifier)?;
        validate_iteration_exponent(iteration_exponent)?;
        if group_index >= MAX_SHARES {
            return Err(HdError::InvalidSlip39GroupConfig(format!(
                "group_index {group_index} must be 0..16"
            )));
        }
        if group_count == 0 || group_count > MAX_SHARES {
            return Err(HdError::InvalidSlip39ShareCount(group_count));
        }
        if group_threshold == 0 {
            return Err(HdError::InvalidSlip39Threshold(group_threshold));
        }
        if group_threshold > group_count {
            return Err(HdError::InvalidSlip39GroupThreshold {
                threshold: group_threshold,
                count: group_count,
            });
        }
        if member_index >= MAX_SHARES {
            return Err(HdError::InvalidSlip39ShareCount(member_index));
        }
        if member_threshold == 0 || member_threshold > MAX_SHARES {
            return Err(HdError::InvalidSlip39Threshold(member_threshold));
        }
        validate_secret_length(share_value.len())?;

        Ok(Self {
            identifier,
            extendable,
            iteration_exponent,
            group_index,
            group_threshold,
            group_count,
            member_index,
            member_threshold,
            share_value: Zeroizing::new(share_value),
        })
    }

    /// 15-bit random identifier (`0..=32767`).
    pub fn identifier(&self) -> u16 {
        self.identifier
    }

    /// Extendable backup flag (`ext`).
    pub fn extendable(&self) -> bool {
        self.extendable
    }

    /// 4-bit iteration exponent (`0..=15`).
    pub fn iteration_exponent(&self) -> u8 {
        self.iteration_exponent
    }

    /// Group index (`0..=15`).
    pub fn group_index(&self) -> u8 {
        self.group_index
    }

    /// Group threshold (`1..=16`).
    pub fn group_threshold(&self) -> u8 {
        self.group_threshold
    }

    /// Group count (`1..=16`).
    pub fn group_count(&self) -> u8 {
        self.group_count
    }

    /// Member index within the group (`0..=15`).
    pub fn member_index(&self) -> u8 {
        self.member_index
    }

    /// Member threshold within the group (`1..=16`).
    pub fn member_threshold(&self) -> u8 {
        self.member_threshold
    }

    /// Raw share value bytes.
    pub fn share_value(&self) -> &[u8] {
        &self.share_value
    }

    /// Parameters common to all shares in this backup set.
    pub fn common_parameters(&self) -> ShareCommonParameters {
        ShareCommonParameters {
            identifier: self.identifier,
            extendable: self.extendable,
            iteration_exponent: self.iteration_exponent,
            group_threshold: self.group_threshold,
            group_count: self.group_count,
        }
    }

    /// Parameters common to all shares in this share's group.
    pub fn group_parameters(&self) -> ShareGroupParameters {
        ShareGroupParameters {
            common: self.common_parameters(),
            group_index: self.group_index,
            member_threshold: self.member_threshold,
        }
    }

    fn encode_id_exp(&self) -> [u16; ID_EXP_LENGTH_WORDS] {
        let id_exp = (u32::from(self.identifier) << 5)
            | (u32::from(self.extendable) << 4)
            | u32::from(self.iteration_exponent);
        [((id_exp >> 10) & 0x3ff) as u16, (id_exp & 0x3ff) as u16]
    }

    fn encode_share_params(&self) -> [u16; 2] {
        let params = (u32::from(self.group_index) << 16)
            | (u32::from(self.group_threshold - 1) << 12)
            | (u32::from(self.group_count - 1) << 8)
            | (u32::from(self.member_index) << 4)
            | u32::from(self.member_threshold - 1);
        [((params >> 10) & 0x3ff) as u16, (params & 0x3ff) as u16]
    }

    fn encode_data_indices(&self) -> Zeroizing<Vec<u16>> {
        let value_words = bytes_to_10bit_words(&self.share_value);
        let mut data = Zeroizing::new(Vec::with_capacity(
            ID_EXP_LENGTH_WORDS + 2 + value_words.len() + CHECKSUM_LENGTH_WORDS,
        ));
        data.extend_from_slice(&self.encode_id_exp());
        data.extend_from_slice(&self.encode_share_params());
        data.extend_from_slice(&value_words);
        data
    }

    /// Compute the 3-word RS1024 checksum for this share.
    pub fn checksum(&self) -> [u16; CHECKSUM_LENGTH_WORDS] {
        let data = self.encode_data_indices();
        rs1024::create_checksum(&data, self.extendable)
    }

    /// Encode this share into its full list of 10-bit word indices (including RS1024 checksum).
    pub fn to_indices(&self) -> Zeroizing<Vec<u16>> {
        let mut indices = self.encode_data_indices();
        let checksum = rs1024::create_checksum(&indices, self.extendable);
        indices.extend_from_slice(&checksum);
        indices
    }

    /// Encode this share into its list of SLIP-0039 English words.
    pub fn to_words(&self) -> Vec<&'static str> {
        let indices = self.to_indices();
        indices
            .iter()
            .filter_map(|&idx| wordlist::word_from_index(idx))
            .collect()
    }

    /// Return the first 3 words common to all shares in the same group.
    pub fn group_prefix(&self) -> Vec<&'static str> {
        let id_exp = self.encode_id_exp();
        let params = self.encode_share_params();
        let prefix_indices = [id_exp[0], id_exp[1], params[0]];
        debug_assert_eq!(prefix_indices.len(), GROUP_PREFIX_LENGTH_WORDS);
        prefix_indices
            .iter()
            .filter_map(|&idx| wordlist::word_from_index(idx))
            .collect()
    }

    /// Encode this share as a space-separated SLIP-0039 mnemonic string.
    pub fn to_mnemonic(&self) -> Zeroizing<String> {
        let words = self.to_words();
        Zeroizing::new(words.join(" "))
    }

    /// Decode and validate a SLIP-0039 mnemonic string.
    ///
    /// Verifies word membership, mnemonic length, RS1024 checksum (using the
    /// appropriate customization string for the extendable flag), group threshold
    /// bounds, and zero-padding bits.
    pub fn from_mnemonic(mnemonic: &str) -> Result<Self, HdError> {
        let indices = wordlist::mnemonic_to_indices(mnemonic)?;
        Self::from_indices(&indices)
    }

    /// Decode and validate a SLIP-0039 share from 10-bit word indices.
    pub fn from_indices(indices: &[u16]) -> Result<Self, HdError> {
        if indices.len() < MIN_MNEMONIC_LENGTH_WORDS || indices.len() > MAX_MNEMONIC_LENGTH_WORDS {
            return Err(HdError::InvalidSlip39MnemonicLength(indices.len()));
        }

        for &idx in indices {
            if usize::from(idx) >= wordlist::RADIX {
                return Err(HdError::InvalidSlip39Word(format!(
                    "index {idx} out of range"
                )));
            }
        }

        let value_word_count = indices.len() - METADATA_LENGTH_WORDS;
        let value_total_bits = value_word_count
            .checked_mul(RADIX_BITS)
            .ok_or(HdError::InvalidSlip39MnemonicLength(indices.len()))?;
        let padding_len = value_total_bits % 16;
        if padding_len > 8 {
            return Err(HdError::InvalidSlip39MnemonicLength(indices.len()));
        }

        let id_exp = (u32::from(indices[0]) << 10) | u32::from(indices[1]);
        let identifier = (id_exp >> 5) as u16;
        let extendable = ((id_exp >> 4) & 1) != 0;
        let iteration_exponent = (id_exp & 0x0f) as u8;

        if !rs1024::verify_checksum(indices, extendable) {
            return Err(HdError::InvalidSlip39Checksum);
        }

        let params = (u32::from(indices[2]) << 10) | u32::from(indices[3]);
        let group_index = ((params >> 16) & 0x0f) as u8;
        let group_threshold = (((params >> 12) & 0x0f) as u8) + 1;
        let group_count = (((params >> 8) & 0x0f) as u8) + 1;
        let member_index = ((params >> 4) & 0x0f) as u8;
        let member_threshold = ((params & 0x0f) as u8) + 1;

        if group_threshold > group_count {
            return Err(HdError::InvalidSlip39GroupThreshold {
                threshold: group_threshold,
                count: group_count,
            });
        }

        let value_start = ID_EXP_LENGTH_WORDS + 2;
        let value_end = indices.len() - CHECKSUM_LENGTH_WORDS;
        let value_words = &indices[value_start..value_end];
        let share_value = words_10bit_to_bytes(value_words, padding_len)?;

        Self::new(
            identifier,
            extendable,
            iteration_exponent,
            group_index,
            group_threshold,
            group_count,
            member_index,
            member_threshold,
            share_value.to_vec(),
        )
    }
}

impl PartialEq for Slip39Share {
    fn eq(&self, other: &Self) -> bool {
        self.identifier == other.identifier
            && self.extendable == other.extendable
            && self.iteration_exponent == other.iteration_exponent
            && self.group_index == other.group_index
            && self.group_threshold == other.group_threshold
            && self.group_count == other.group_count
            && self.member_index == other.member_index
            && self.member_threshold == other.member_threshold
            && bool::from(
                self.share_value
                    .as_slice()
                    .ct_eq(other.share_value.as_slice()),
            )
    }
}

impl Eq for Slip39Share {}

impl std::fmt::Debug for Slip39Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slip39Share")
            .field("identifier", &self.identifier)
            .field("extendable", &self.extendable)
            .field("iteration_exponent", &self.iteration_exponent)
            .field("group_index", &self.group_index)
            .field("group_threshold", &self.group_threshold)
            .field("group_count", &self.group_count)
            .field("member_index", &self.member_index)
            .field("member_threshold", &self.member_threshold)
            .field("share_value", &"[REDACTED]")
            .finish()
    }
}

/// Convert big-endian bytes to left-zero-padded 10-bit word indices.
pub(crate) fn bytes_to_10bit_words(value: &[u8]) -> Zeroizing<Vec<u16>> {
    let value_bits = value.len() * 8;
    let word_count = value_bits.div_ceil(RADIX_BITS);
    let padding_bits = word_count * RADIX_BITS - value_bits;

    let mut words = Zeroizing::new(Vec::with_capacity(word_count));
    let mut acc = 0u32;
    let mut acc_bits = padding_bits;

    for &byte in value {
        acc = (acc << 8) | u32::from(byte);
        acc_bits += 8;
        while acc_bits >= RADIX_BITS {
            acc_bits -= RADIX_BITS;
            words.push(((acc >> acc_bits) & 0x3ff) as u16);
            acc &= (1u32 << acc_bits) - 1;
        }
    }

    acc.zeroize();
    words
}

/// Convert 10-bit word indices back to big-endian bytes, rejecting non-zero padding bits.
pub(crate) fn words_10bit_to_bytes(
    value_words: &[u16],
    padding_bits: usize,
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    if value_words.is_empty() || padding_bits > 8 {
        return Err(HdError::InvalidSlip39Padding);
    }

    let first_data_bits = RADIX_BITS - padding_bits;
    if padding_bits > 0 && (value_words[0] >> first_data_bits) != 0 {
        return Err(HdError::InvalidSlip39Padding);
    }

    let total_data_bits = value_words.len() * RADIX_BITS - padding_bits;
    if total_data_bits % 16 != 0 {
        return Err(HdError::InvalidSlip39MnemonicLength(
            value_words.len() + METADATA_LENGTH_WORDS,
        ));
    }

    let byte_count = total_data_bits / 8;
    let mut out = Zeroizing::new(Vec::with_capacity(byte_count));
    let mut acc = 0u32;
    let mut acc_bits = 0usize;

    for (idx, &w) in value_words.iter().enumerate() {
        let (bits, val) = if idx == 0 {
            (
                first_data_bits,
                u32::from(w) & ((1u32 << first_data_bits) - 1),
            )
        } else {
            (RADIX_BITS, u32::from(w) & 0x3ff)
        };
        acc = (acc << bits) | val;
        acc_bits += bits;
        while acc_bits >= 8 {
            acc_bits -= 8;
            out.push(((acc >> acc_bits) & 0xff) as u8);
            acc &= (1u32 << acc_bits) - 1;
        }
    }

    acc.zeroize();
    Ok(out)
}
