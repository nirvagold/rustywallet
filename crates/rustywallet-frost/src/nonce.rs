//! Nonce generation for FROST signing.

use crate::error::{FrostError, Result};
use crate::identifier::Identifier;
use crate::signing::{point_add_opt, reduce_mod_n};
use rand::RngCore;
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret nonce pair for signing.
#[derive(ZeroizeOnDrop)]
pub struct SigningNonces {
    /// First nonce
    d: [u8; 32],
    /// Second nonce
    e: [u8; 32],
    /// Whether nonces have been used
    #[zeroize(skip)]
    used: bool,
}

impl SigningNonces {
    /// Generate random nonces using `OsRng` mixed with the signing share.
    pub fn generate(signing_share: &[u8; 32]) -> Result<Self> {
        let mut r1 = [0u8; 32];
        let mut r2 = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut r1);
        rand::rngs::OsRng.fill_bytes(&mut r2);

        let mut hasher = Sha256::new();
        hasher.update(b"FROST-nonce-d");
        hasher.update(signing_share);
        hasher.update(r1);
        let d_seed = reduce_mod_n(&hasher.finalize().into());
        r1.zeroize();

        let mut hasher = Sha256::new();
        hasher.update(b"FROST-nonce-e");
        hasher.update(signing_share);
        hasher.update(r2);
        let e_seed = reduce_mod_n(&hasher.finalize().into());
        r2.zeroize();

        // Ensure valid non-zero scalars
        let mut d_sk =
            SecretKey::from_slice(&d_seed).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let mut e_sk =
            SecretKey::from_slice(&e_seed).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let d = d_sk.secret_bytes();
        let e = e_sk.secret_bytes();
        d_sk.non_secure_erase();
        e_sk.non_secure_erase();

        Ok(Self { d, e, used: false })
    }

    /// Get the public nonce commitments.
    pub fn commitments(&self) -> Result<SigningCommitments> {
        if self.used {
            return Err(FrostError::SigningError("Nonces already used".into()));
        }

        let mut d_sk =
            SecretKey::from_slice(&self.d).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let mut e_sk =
            SecretKey::from_slice(&self.e).map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let hiding = PublicKey::from_secret_key(SECP256K1, &d_sk).serialize();
        let binding = PublicKey::from_secret_key(SECP256K1, &e_sk).serialize();
        d_sk.non_secure_erase();
        e_sk.non_secure_erase();

        Ok(SigningCommitments { hiding, binding })
    }

    /// Get d value (for signing).
    pub(crate) fn d(&self) -> Result<&[u8; 32]> {
        if self.used {
            return Err(FrostError::SigningError("Nonces already used".into()));
        }
        Ok(&self.d)
    }

    /// Get e value (for signing).
    pub(crate) fn e(&self) -> Result<&[u8; 32]> {
        if self.used {
            return Err(FrostError::SigningError("Nonces already used".into()));
        }
        Ok(&self.e)
    }

    /// Mark nonces as used and zeroize secret scalars.
    pub(crate) fn mark_used(&mut self) {
        self.used = true;
        self.d.zeroize();
        self.e.zeroize();
    }
}

/// Public nonce commitments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningCommitments {
    /// Hiding commitment D = g^d
    pub hiding: [u8; 33],
    /// Binding commitment E = g^e
    pub binding: [u8; 33],
}

impl SigningCommitments {
    /// Serialize to bytes.
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut bytes = [0u8; 66];
        bytes[0..33].copy_from_slice(&self.hiding);
        bytes[33..66].copy_from_slice(&self.binding);
        bytes
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 66 {
            return Err(FrostError::InvalidCommitment(format!(
                "Expected 66 bytes, got {}",
                bytes.len()
            )));
        }

        let mut hiding = [0u8; 33];
        let mut binding = [0u8; 33];
        hiding.copy_from_slice(&bytes[0..33]);
        binding.copy_from_slice(&bytes[33..66]);

        // Validate public keys
        PublicKey::from_slice(&hiding).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        PublicKey::from_slice(&binding).map_err(|e| FrostError::CryptoError(e.to_string()))?;

        Ok(Self { hiding, binding })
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

/// Commitment with participant identifier.
#[derive(Debug, Clone)]
pub struct CommitmentShare {
    /// Participant identifier
    pub identifier: Identifier,
    /// Signing commitments
    pub commitments: SigningCommitments,
}

impl CommitmentShare {
    /// Create a new commitment share.
    pub fn new(identifier: Identifier, commitments: SigningCommitments) -> Self {
        Self {
            identifier,
            commitments,
        }
    }
}

/// Compute binding factor for a participant.
pub fn compute_binding_factor(
    identifier: &Identifier,
    commitment_list: &[CommitmentShare],
    msg: &[u8],
) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();

    // Hash all commitments
    for cs in commitment_list {
        hasher.update(cs.identifier.value().to_be_bytes());
        hasher.update(cs.commitments.hiding);
        hasher.update(cs.commitments.binding);
    }

    // Hash message
    hasher.update(msg);

    // Hash participant identifier
    hasher.update(identifier.value().to_be_bytes());

    let hash = reduce_mod_n(&hasher.finalize().into());

    // Ensure valid non-zero scalar
    let mut sk =
        SecretKey::from_slice(&hash).map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let out = sk.secret_bytes();
    sk.non_secure_erase();

    Ok(out)
}

/// Compute group commitment R.
pub fn compute_group_commitment(
    commitment_list: &[CommitmentShare],
    binding_factors: &[(Identifier, [u8; 32])],
) -> Result<[u8; 33]> {
    let mut result: Option<PublicKey> = None;

    for cs in commitment_list {
        let binding = binding_factors
            .iter()
            .find(|(id, _)| *id == cs.identifier)
            .map(|(_, b)| b)
            .ok_or_else(|| {
                FrostError::MissingData(format!("No binding factor for {}", cs.identifier))
            })?;

        let d = PublicKey::from_slice(&cs.commitments.hiding)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let e = PublicKey::from_slice(&cs.commitments.binding)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;

        // R_i = D_i + E_i * rho_i
        let mut binding_sk =
            SecretKey::from_slice(binding).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let e_scaled = e
            .mul_tweak(SECP256K1, &binding_sk.into())
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        binding_sk.non_secure_erase();
        let r_i = point_add_opt(Some(d), Some(e_scaled));

        result = point_add_opt(result, r_i);
    }

    let result = result.ok_or_else(|| FrostError::MissingData("No commitments".into()))?;
    Ok(result.serialize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nonce_generation() {
        let signing_share = [42u8; 32];
        let nonces = SigningNonces::generate(&signing_share).unwrap();

        let commitments = nonces.commitments().unwrap();
        assert_eq!(commitments.hiding.len(), 33);
        assert_eq!(commitments.binding.len(), 33);
    }

    #[test]
    fn test_commitments_serialization() {
        let signing_share = [42u8; 32];
        let nonces = SigningNonces::generate(&signing_share).unwrap();
        let commitments = nonces.commitments().unwrap();

        let bytes = commitments.to_bytes();
        let recovered = SigningCommitments::from_bytes(&bytes).unwrap();

        assert_eq!(commitments, recovered);
    }

    #[test]
    fn test_nonce_reuse_prevention() {
        let signing_share = [42u8; 32];
        let mut nonces = SigningNonces::generate(&signing_share).unwrap();

        // First access should work
        let _ = nonces.d().unwrap();
        let _ = nonces.e().unwrap();

        // Mark as used
        nonces.mark_used();

        // Second access should fail
        assert!(nonces.d().is_err());
        assert!(nonces.e().is_err());
        assert!(nonces.commitments().is_err());
    }
}
