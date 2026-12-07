//! FROST signing operations and scalar field arithmetic.

use crate::error::{FrostError, Result};
use crate::identifier::Identifier;
use crate::keys::KeyPackage;
use crate::nonce::{
    compute_binding_factor, compute_group_commitment, CommitmentShare, SigningNonces,
};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::Zeroize;

/// secp256k1 group order `n`.
pub(crate) const SECP256K1_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// A partial signature from one signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureShare {
    /// Participant identifier
    pub identifier: Identifier,
    /// Signature share value
    pub share: [u8; 32],
}

impl SignatureShare {
    /// Create a new signature share.
    pub fn new(identifier: Identifier, share: [u8; 32]) -> Self {
        Self { identifier, share }
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut bytes = [0u8; 36];
        bytes[0..4].copy_from_slice(&self.identifier.value().to_be_bytes());
        bytes[4..36].copy_from_slice(&self.share);
        bytes
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 36 {
            return Err(FrostError::InvalidSignature(format!(
                "Expected 36 bytes, got {}",
                bytes.len()
            )));
        }

        let id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let identifier = Identifier::new(id)?;

        let mut share = [0u8; 32];
        share.copy_from_slice(&bytes[4..36]);

        if share >= SECP256K1_ORDER {
            return Err(FrostError::InvalidSignature(
                "Signature share scalar >= curve order".into(),
            ));
        }

        Ok(Self { identifier, share })
    }

    /// Serialize to hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Deserialize from hex.
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str).map_err(|e| FrostError::HexError(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
}

/// Create a partial signature.
pub fn sign(
    key_package: &KeyPackage,
    nonces: &mut SigningNonces,
    commitment_list: &[CommitmentShare],
    msg: &[u8],
) -> Result<SignatureShare> {
    let identifier = key_package.identifier();

    if commitment_list.len() < key_package.threshold() {
        return Err(FrostError::InsufficientSigners {
            needed: key_package.threshold(),
            got: commitment_list.len(),
        });
    }

    // Reject duplicate commitments
    let mut seen = HashSet::with_capacity(commitment_list.len());
    for cs in commitment_list {
        if !seen.insert(cs.identifier.value()) {
            return Err(FrostError::DuplicateParticipant(cs.identifier.value()));
        }
    }

    // Compute binding factors for all participants
    let binding_factors: Vec<(Identifier, [u8; 32])> = commitment_list
        .iter()
        .map(|cs| {
            let bf = compute_binding_factor(&cs.identifier, commitment_list, msg)?;
            Ok((cs.identifier, bf))
        })
        .collect::<Result<Vec<_>>>()?;

    // Compute group commitment R
    let group_commitment = compute_group_commitment(commitment_list, &binding_factors)?;
    let r_pk = PublicKey::from_slice(&group_commitment)
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let (r_xonly, r_parity) = r_pk.x_only_public_key();

    // Get group public key parity
    let p_pk = PublicKey::from_slice(key_package.group_public_key())
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let (p_xonly, p_parity) = p_pk.x_only_public_key();

    // Get binding factor for this participant
    let rho = binding_factors
        .iter()
        .find(|(id, _)| *id == identifier)
        .map(|(_, b)| b)
        .ok_or_else(|| FrostError::MissingData("No binding factor for self".into()))?;

    // Compute BIP340 challenge using x-only keys
    let challenge = compute_challenge(&r_xonly.serialize(), &p_xonly.serialize(), msg);

    // Compute Lagrange coefficient over Z_n
    let participants: Vec<Identifier> = commitment_list.iter().map(|cs| cs.identifier).collect();
    let lambda = compute_lagrange_coefficient(&identifier, &participants)?;

    // Get nonce values and immediately mark nonces used + zeroized
    let mut d = *nonces.d()?;
    let mut e = *nonces.e()?;
    nonces.mark_used();

    // Compute k = d + e * rho
    let mut e_rho = scalar_mul(&e, rho)?;
    let mut k = scalar_add(&d, &e_rho)?;
    d.zeroize();
    e.zeroize();
    e_rho.zeroize();

    // Negate k if R has odd Y
    if r_parity == secp256k1::Parity::Odd {
        let neg = scalar_negate(&k)?;
        k.zeroize();
        k = neg;
    }

    // Get signing share, negate if P has odd Y
    let mut s = *key_package.signing_share();
    if p_parity == secp256k1::Parity::Odd {
        let neg = scalar_negate(&s)?;
        s.zeroize();
        s = neg;
    }

    // Compute signature share: z_i = k_i + lambda_i * s_i * c
    let mut lambda_s = scalar_mul(&lambda, &s)?;
    let mut lambda_s_c = scalar_mul(&lambda_s, &challenge)?;
    let share = scalar_add(&k, &lambda_s_c)?;

    s.zeroize();
    k.zeroize();
    lambda_s.zeroize();
    lambda_s_c.zeroize();

    Ok(SignatureShare::new(identifier, share))
}

/// Compute BIP340 challenge hash `tagged_hash("BIP0340/challenge", R_x || P_x || msg) mod n`.
pub(crate) fn compute_challenge(r_xonly: &[u8; 32], p_xonly: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let tag = Sha256::digest(b"BIP0340/challenge");
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(tag);
    hasher.update(r_xonly);
    hasher.update(p_xonly);
    hasher.update(msg);

    let digest: [u8; 32] = hasher.finalize().into();
    reduce_mod_n(&digest)
}

/// Compute Lagrange coefficient for `identifier` among `participants` using exact
/// secp256k1 scalar field (`Z_n`) arithmetic (supports arbitrary `u32` IDs and group sizes).
pub fn compute_lagrange_coefficient(
    identifier: &Identifier,
    participants: &[Identifier],
) -> Result<[u8; 32]> {
    if !participants.contains(identifier) {
        return Err(FrostError::InvalidParticipant(format!(
            "Participant {} not in signing set",
            identifier
        )));
    }

    let x_i = identifier.to_scalar_bytes();
    let neg_x_i = scalar_negate(&x_i)?;

    let mut num = [0u8; 32];
    num[31] = 1;
    let mut den = [0u8; 32];
    den[31] = 1;

    let mut seen = HashSet::with_capacity(participants.len());
    for p in participants {
        if !seen.insert(p.value()) {
            return Err(FrostError::DuplicateParticipant(p.value()));
        }
        if p == identifier {
            continue;
        }
        let x_j = p.to_scalar_bytes();
        // diff = x_j - x_i mod n
        let diff = scalar_add(&x_j, &neg_x_i)?;
        if diff.iter().all(|&b| b == 0) {
            return Err(FrostError::DuplicateParticipant(p.value()));
        }
        num = scalar_mul(&num, &x_j)?;
        den = scalar_mul(&den, &diff)?;
    }

    let den_inv = scalar_inverse(&den)?;
    scalar_mul(&num, &den_inv)
}

/// Reduce a 32-byte big-endian unsigned integer modulo secp256k1 order `n`.
pub(crate) fn reduce_mod_n(bytes: &[u8; 32]) -> [u8; 32] {
    if bytes < &SECP256K1_ORDER {
        return *bytes;
    }
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let a = bytes[i] as u16;
        let b = SECP256K1_ORDER[i] as u16 + borrow;
        if a < b {
            out[i] = (a + 256 - b) as u8;
            borrow = 1;
        } else {
            out[i] = (a - b) as u8;
            borrow = 0;
        }
    }
    out
}

/// Add two optional points where `None` represents the point at infinity.
pub(crate) fn point_add_opt(a: Option<PublicKey>, b: Option<PublicKey>) -> Option<PublicKey> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(pa), Some(pb)) => {
            if pa == pb.negate(SECP256K1) {
                None
            } else {
                pa.combine(&pb).ok()
            }
        }
    }
}

/// Scalar addition modulo curve order `n` (handles 0 and `a + (-a) == 0`).
pub fn scalar_add(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) {
        return Ok(*b);
    }
    if b.iter().all(|&x| x == 0) {
        return Ok(*a);
    }

    let mut sk_a = SecretKey::from_slice(a).map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let mut sk_b = SecretKey::from_slice(b).map_err(|e| FrostError::CryptoError(e.to_string()))?;

    let mut neg_b = sk_b.negate();
    if sk_a == neg_b {
        sk_a.non_secure_erase();
        sk_b.non_secure_erase();
        neg_b.non_secure_erase();
        return Ok([0u8; 32]);
    }
    neg_b.non_secure_erase();

    let mut result = sk_a
        .add_tweak(&sk_b.into())
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    sk_a.non_secure_erase();
    sk_b.non_secure_erase();

    let out = result.secret_bytes();
    result.non_secure_erase();
    Ok(out)
}

/// Scalar multiplication modulo curve order `n`.
pub fn scalar_mul(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0) {
        return Ok([0u8; 32]);
    }

    let mut sk_a = SecretKey::from_slice(a).map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let mut sk_b = SecretKey::from_slice(b).map_err(|e| FrostError::CryptoError(e.to_string()))?;

    let mut result = sk_a
        .mul_tweak(&sk_b.into())
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    sk_a.non_secure_erase();
    sk_b.non_secure_erase();

    let out = result.secret_bytes();
    result.non_secure_erase();
    Ok(out)
}

/// Scalar negation modulo curve order `n`.
pub fn scalar_negate(a: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) {
        return Ok(*a);
    }

    let mut sk = SecretKey::from_slice(a).map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let mut neg = sk.negate();
    sk.non_secure_erase();

    let out = neg.secret_bytes();
    neg.non_secure_erase();
    Ok(out)
}

/// Compute modular inverse `a^(n - 2) mod n` using Fermat's little theorem
/// (MSB-to-LSB binary exponentiation).
pub fn scalar_inverse(a: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) {
        return Err(FrostError::CryptoError("Cannot invert zero".into()));
    }

    // secp256k1 order n - 2
    const N_MINUS_2: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x3F,
    ];

    let mut result = [0u8; 32];
    result[31] = 1;

    for byte in N_MINUS_2 {
        for bit_pos in (0..8).rev() {
            result = scalar_mul(&result, &result)?;
            if (byte >> bit_pos) & 1 == 1 {
                result = scalar_mul(&result, a)?;
            }
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_share_serialization() {
        let id = Identifier::new(1).unwrap();
        let share = [42u8; 32];
        let sig_share = SignatureShare::new(id, share);

        let bytes = sig_share.to_bytes();
        let recovered = SignatureShare::from_bytes(&bytes).unwrap();
        assert_eq!(sig_share, recovered);

        let hex_str = sig_share.to_hex();
        let from_hex = SignatureShare::from_hex(&hex_str).unwrap();
        assert_eq!(sig_share, from_hex);
    }

    #[test]
    fn test_scalar_inverse_correctness() {
        let mut one = [0u8; 32];
        one[31] = 1;

        for v in [1u32, 2, 3, 5, 7, 42, 100_000, u32::MAX] {
            let mut x = [0u8; 32];
            x[28..32].copy_from_slice(&v.to_be_bytes());
            let inv = scalar_inverse(&x).unwrap();
            let prod = scalar_mul(&x, &inv).unwrap();
            assert_eq!(prod, one, "x * x^-1 != 1 for v={v}");
        }
    }

    #[test]
    fn test_lagrange_large_ids_sum_to_one() {
        let ids = [
            Identifier::new(100_001).unwrap(),
            Identifier::new(500_003).unwrap(),
            Identifier::new(999_999).unwrap(),
            Identifier::new(2_000_007).unwrap(),
            Identifier::new(u32::MAX).unwrap(),
        ];

        let mut sum = [0u8; 32];
        for id in &ids {
            let l = compute_lagrange_coefficient(id, &ids).unwrap();
            sum = scalar_add(&sum, &l).unwrap();
        }
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(sum, one);
    }
}
