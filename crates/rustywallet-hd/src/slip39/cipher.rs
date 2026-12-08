//! 4-round Luby-Rackoff Feistel cipher with PBKDF2-HMAC-SHA256 for SLIP-0039.
//!
//! Encrypts and decrypts the master secret with a printable-ASCII passphrase
//! and configurable iteration exponent `e` (`10000 << e` total PBKDF2 iterations,
//! `2500 << e` iterations per round across 4 rounds).

use super::{
    BASE_ITERATION_COUNT, CUSTOMIZATION_STRING_ORIG, MAX_IDENTIFIER, MAX_ITERATION_EXPONENT,
    MAX_SECRET_LENGTH_BYTES, MIN_SECRET_LENGTH_BYTES, ROUND_COUNT,
};
use crate::error::HdError;
use hmac::Hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Validate that a SLIP-0039 passphrase contains only printable ASCII (`32..=126`).
pub fn validate_passphrase(passphrase: &str) -> Result<(), HdError> {
    if passphrase.bytes().all(|b| (32..=126).contains(&b)) {
        Ok(())
    } else {
        Err(HdError::InvalidSlip39Passphrase)
    }
}

/// Validate that a master secret length satisfies SLIP-0039 rules:
/// at least 16 bytes (128 bits), even byte length (multiple of 16 bits),
/// and within the RS1024 codeword length bound.
pub fn validate_secret_length(len: usize) -> Result<(), HdError> {
    if len < MIN_SECRET_LENGTH_BYTES || len % 2 != 0 || len > MAX_SECRET_LENGTH_BYTES {
        Err(HdError::InvalidSlip39SecretLength(len))
    } else {
        Ok(())
    }
}

/// Validate that an iteration exponent is within `0..=15`.
pub fn validate_iteration_exponent(iteration_exponent: u8) -> Result<(), HdError> {
    if iteration_exponent > MAX_ITERATION_EXPONENT {
        Err(HdError::InvalidSlip39IterationExponent(iteration_exponent))
    } else {
        Ok(())
    }
}

/// Validate that a share identifier fits in 15 bits (`0..=32767`).
pub fn validate_identifier(identifier: u16) -> Result<(), HdError> {
    if identifier > MAX_IDENTIFIER {
        Err(HdError::InvalidSlip39Identifier(identifier))
    } else {
        Ok(())
    }
}

fn salt_prefix(identifier: u16, extendable: bool) -> Vec<u8> {
    if extendable {
        Vec::new()
    } else {
        let mut prefix = Vec::with_capacity(CUSTOMIZATION_STRING_ORIG.len() + 2);
        prefix.extend_from_slice(CUSTOMIZATION_STRING_ORIG);
        prefix.extend_from_slice(&identifier.to_be_bytes());
        prefix
    }
}

fn round_function(
    round: u8,
    passphrase: &[u8],
    iteration_exponent: u8,
    prefix: &[u8],
    r: &[u8],
    out: &mut [u8],
) -> Result<(), HdError> {
    let mut password = Zeroizing::new(Vec::with_capacity(1 + passphrase.len()));
    password.push(round);
    password.extend_from_slice(passphrase);

    let mut salt = Zeroizing::new(Vec::with_capacity(prefix.len() + r.len()));
    salt.extend_from_slice(prefix);
    salt.extend_from_slice(r);

    let per_round_base = BASE_ITERATION_COUNT / u32::from(ROUND_COUNT);
    let iterations = per_round_base
        .checked_shl(u32::from(iteration_exponent))
        .ok_or(HdError::InvalidSlip39IterationExponent(iteration_exponent))?;

    pbkdf2::pbkdf2::<HmacSha256>(&password, &salt, iterations, out)
        .map_err(|_| HdError::DerivationFailed)
}

fn feistel_crypt(
    input: &[u8],
    passphrase: &str,
    iteration_exponent: u8,
    identifier: u16,
    extendable: bool,
    rounds: [u8; 4],
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    validate_iteration_exponent(iteration_exponent)?;
    validate_identifier(identifier)?;
    validate_secret_length(input.len())?;
    validate_passphrase(passphrase)?;

    let half = input.len() / 2;
    let mut l = Zeroizing::new(input[..half].to_vec());
    let mut r = Zeroizing::new(input[half..].to_vec());
    let mut f = Zeroizing::new(vec![0u8; half]);
    let prefix = salt_prefix(identifier, extendable);

    for round in rounds {
        round_function(
            round,
            passphrase.as_bytes(),
            iteration_exponent,
            &prefix,
            &r,
            &mut f,
        )?;
        for (l_byte, &f_byte) in l.iter_mut().zip(f.iter()) {
            *l_byte ^= f_byte;
        }
        std::mem::swap(&mut l, &mut r);
    }

    let mut output = Zeroizing::new(Vec::with_capacity(input.len()));
    output.extend_from_slice(&r);
    output.extend_from_slice(&l);
    Ok(output)
}

/// Encrypt a master secret using the SLIP-0039 4-round Feistel cipher.
pub fn encrypt(
    master_secret: &[u8],
    passphrase: &str,
    iteration_exponent: u8,
    identifier: u16,
    extendable: bool,
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    feistel_crypt(
        master_secret,
        passphrase,
        iteration_exponent,
        identifier,
        extendable,
        [0, 1, 2, 3],
    )
}

/// Decrypt an encrypted master secret using the SLIP-0039 4-round Feistel cipher.
pub fn decrypt(
    encrypted_master_secret: &[u8],
    passphrase: &str,
    iteration_exponent: u8,
    identifier: u16,
    extendable: bool,
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    feistel_crypt(
        encrypted_master_secret,
        passphrase,
        iteration_exponent,
        identifier,
        extendable,
        [3, 2, 1, 0],
    )
}
