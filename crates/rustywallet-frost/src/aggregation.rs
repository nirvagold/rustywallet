//! Signature aggregation and share verification for FROST.

use crate::error::{FrostError, Result};
use crate::identifier::Identifier;
use crate::keys::PublicKeyPackage;
use crate::nonce::{compute_binding_factor, compute_group_commitment, CommitmentShare};
use crate::signing::{
    compute_challenge, compute_lagrange_coefficient, point_add_opt, scalar_add, scalar_mul,
    SignatureShare, SECP256K1_ORDER,
};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use std::collections::HashSet;

/// A complete Schnorr signature (BIP340).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// R.x (32 bytes)
    pub r: [u8; 32],
    /// s (32 bytes)
    pub s: [u8; 32],
}

impl Signature {
    /// Create from bytes (64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(FrostError::InvalidSignature(format!(
                "Expected 64 bytes, got {}",
                bytes.len()
            )));
        }

        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);

        Ok(Self { r, s })
    }

    /// Serialize to bytes (64 bytes).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&self.r);
        bytes[32..].copy_from_slice(&self.s);
        bytes
    }

    /// Serialize to hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Parse from hex.
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str).map_err(|e| FrostError::HexError(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
}

/// Aggregate signature shares into a complete BIP340 Schnorr signature.
///
/// Verifies every submitted signature share against the participant's verification
/// share and commitment before summing, identifying any malicious signer.
pub fn aggregate(
    commitment_list: &[CommitmentShare],
    signature_shares: &[SignatureShare],
    public_key_package: &PublicKeyPackage,
    msg: &[u8],
) -> Result<Signature> {
    if signature_shares.len() < public_key_package.threshold() {
        return Err(FrostError::InsufficientSigners {
            needed: public_key_package.threshold(),
            got: signature_shares.len(),
        });
    }

    if signature_shares.len() != commitment_list.len() {
        return Err(FrostError::InvalidSignature(format!(
            "Signature share count ({}) does not match commitment count ({})",
            signature_shares.len(),
            commitment_list.len()
        )));
    }

    // Reject duplicate identifiers in commitments and shares
    let mut seen_commitments = HashSet::with_capacity(commitment_list.len());
    for cs in commitment_list {
        if !seen_commitments.insert(cs.identifier.value()) {
            return Err(FrostError::DuplicateParticipant(cs.identifier.value()));
        }
    }
    let mut seen_shares = HashSet::with_capacity(signature_shares.len());
    for share in signature_shares {
        if !seen_shares.insert(share.identifier.value()) {
            return Err(FrostError::DuplicateParticipant(share.identifier.value()));
        }
        if !seen_commitments.contains(&share.identifier.value()) {
            return Err(FrostError::InvalidParticipant(format!(
                "Signature share from {} has no matching commitment",
                share.identifier
            )));
        }
    }

    // Compute binding factors once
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
    let r = r_xonly.serialize();

    // Verify every signature share before summing (identifies malicious participants)
    for share in signature_shares {
        let valid = verify_signature_share_with_context(
            share,
            commitment_list,
            &binding_factors,
            &r_xonly.serialize(),
            r_parity,
            public_key_package,
            msg,
        )?;
        if !valid {
            return Err(FrostError::MaliciousParticipant(format!(
                "Invalid signature share from {}",
                share.identifier
            )));
        }
    }

    // Sum all verified signature shares
    let mut s = [0u8; 32];
    for share in signature_shares {
        s = scalar_add(&s, &share.share)?;
    }

    Ok(Signature { r, s })
}

/// Verify an individual signature share against the participant's verification share
/// and nonce commitment, properly accounting for both `R` and `P` BIP340 Y-parities.
pub fn verify_signature_share(
    share: &SignatureShare,
    commitment_list: &[CommitmentShare],
    public_key_package: &PublicKeyPackage,
    msg: &[u8],
) -> Result<bool> {
    let binding_factors: Vec<(Identifier, [u8; 32])> = commitment_list
        .iter()
        .map(|cs| {
            let bf = compute_binding_factor(&cs.identifier, commitment_list, msg)?;
            Ok((cs.identifier, bf))
        })
        .collect::<Result<Vec<_>>>()?;

    let group_commitment = compute_group_commitment(commitment_list, &binding_factors)?;
    let r_pk = PublicKey::from_slice(&group_commitment)
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let (r_xonly, r_parity) = r_pk.x_only_public_key();

    verify_signature_share_with_context(
        share,
        commitment_list,
        &binding_factors,
        &r_xonly.serialize(),
        r_parity,
        public_key_package,
        msg,
    )
}

fn verify_signature_share_with_context(
    share: &SignatureShare,
    commitment_list: &[CommitmentShare],
    binding_factors: &[(Identifier, [u8; 32])],
    r_xonly: &[u8; 32],
    r_parity: secp256k1::Parity,
    public_key_package: &PublicKeyPackage,
    msg: &[u8],
) -> Result<bool> {
    if share.share >= SECP256K1_ORDER {
        return Ok(false);
    }

    let vs = public_key_package
        .verification_share(share.identifier)
        .ok_or_else(|| {
            FrostError::InvalidParticipant(format!(
                "No verification share for {}",
                share.identifier
            ))
        })?;

    let rho = binding_factors
        .iter()
        .find(|(id, _)| *id == share.identifier)
        .map(|(_, b)| b)
        .ok_or_else(|| FrostError::MissingData("No binding factor".into()))?;

    let p_pk = PublicKey::from_slice(&public_key_package.group_public_key().to_bytes())
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let (p_xonly, p_parity) = p_pk.x_only_public_key();

    let challenge = compute_challenge(r_xonly, &p_xonly.serialize(), msg);

    let participants: Vec<Identifier> = commitment_list.iter().map(|cs| cs.identifier).collect();
    let lambda = compute_lagrange_coefficient(&share.identifier, &participants)?;

    let cs = commitment_list
        .iter()
        .find(|cs| cs.identifier == share.identifier)
        .ok_or_else(|| FrostError::MissingData("No commitment".into()))?;

    // R_i = D_i + rho_i * E_i
    let d = PublicKey::from_slice(&cs.commitments.hiding)
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let e = PublicKey::from_slice(&cs.commitments.binding)
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;

    let e_scaled = if rho.iter().all(|&b| b == 0) {
        None
    } else {
        let mut rho_sk =
            SecretKey::from_slice(rho).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let pt = e
            .mul_tweak(SECP256K1, &rho_sk.into())
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        rho_sk.non_secure_erase();
        Some(pt)
    };

    let mut r_i = point_add_opt(Some(d), e_scaled);
    // Match sign(): negate R_i when group commitment R has odd Y
    if r_parity == secp256k1::Parity::Odd {
        r_i = r_i.map(|p| p.negate(SECP256K1));
    }

    // Match sign(): negate Y_i when group public key P has odd Y
    let mut y_i = PublicKey::from_slice(&vs.public_key)
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;
    if p_parity == secp256k1::Parity::Odd {
        y_i = y_i.negate(SECP256K1);
    }

    // (c * lambda_i) * Y_i
    let c_lambda = scalar_mul(&challenge, &lambda)?;
    let y_scaled = if c_lambda.iter().all(|&b| b == 0) {
        None
    } else {
        let mut c_lambda_sk =
            SecretKey::from_slice(&c_lambda).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let pt = y_i
            .mul_tweak(SECP256K1, &c_lambda_sk.into())
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        c_lambda_sk.non_secure_erase();
        Some(pt)
    };

    let expected = point_add_opt(r_i, y_scaled);

    let actual = if share.share.iter().all(|&b| b == 0) {
        None
    } else {
        let mut z_sk = SecretKey::from_slice(&share.share)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let pt = PublicKey::from_secret_key(SECP256K1, &z_sk);
        z_sk.non_secure_erase();
        Some(pt)
    };

    Ok(actual == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_serialization() {
        let sig = Signature {
            r: [1u8; 32],
            s: [2u8; 32],
        };

        let bytes = sig.to_bytes();
        let recovered = Signature::from_bytes(&bytes).unwrap();
        assert_eq!(sig, recovered);

        let hex_str = sig.to_hex();
        let from_hex = Signature::from_hex(&hex_str).unwrap();
        assert_eq!(sig, from_hex);
    }
}
