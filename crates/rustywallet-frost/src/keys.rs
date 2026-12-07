//! Key types for FROST, including BIP341 Taproot key tweaking.

use crate::error::{FrostError, Result};
use crate::identifier::Identifier;
use crate::share::{SecretShare, VerificationShare};
use crate::signing::{scalar_add, scalar_negate};
use secp256k1::{PublicKey, Scalar, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Compute BIP341 `TapTweak` scalar: `tagged_hash("TapTweak", internal_xonly || merkle_root)`.
pub fn compute_taproot_tweak(
    internal_xonly: &[u8; 32],
    merkle_root: Option<&[u8; 32]>,
) -> [u8; 32] {
    let tag = Sha256::digest(b"TapTweak");
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(tag);
    hasher.update(internal_xonly);
    if let Some(root) = merkle_root {
        hasher.update(root);
    }
    hasher.finalize().into()
}

/// A key package containing a participant's signing key and group information.
#[derive(Clone, ZeroizeOnDrop)]
pub struct KeyPackage {
    /// Participant identifier
    #[zeroize(skip)]
    identifier: Identifier,
    /// Secret signing share
    signing_share: [u8; 32],
    /// Verification share (public)
    #[zeroize(skip)]
    verification_share: [u8; 33],
    /// Group public key
    #[zeroize(skip)]
    group_public_key: [u8; 33],
    /// Threshold
    #[zeroize(skip)]
    threshold: usize,
    /// Total participants
    #[zeroize(skip)]
    num_participants: usize,
}

impl fmt::Debug for KeyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPackage")
            .field("identifier", &self.identifier)
            .field("signing_share", &"[REDACTED]")
            .field("verification_share", &hex::encode(self.verification_share))
            .field("group_public_key", &hex::encode(self.group_public_key))
            .field("threshold", &self.threshold)
            .field("num_participants", &self.num_participants)
            .finish()
    }
}

impl KeyPackage {
    /// Create a new key package.
    pub fn new(
        identifier: Identifier,
        signing_share: [u8; 32],
        verification_share: [u8; 33],
        group_public_key: [u8; 33],
        threshold: usize,
        num_participants: usize,
    ) -> Self {
        Self {
            identifier,
            signing_share,
            verification_share,
            group_public_key,
            threshold,
            num_participants,
        }
    }

    /// Create from a secret share and group info.
    pub fn from_share(
        share: &SecretShare,
        group_public_key: [u8; 33],
        threshold: usize,
        num_participants: usize,
    ) -> Result<Self> {
        let vs = share.verification_share()?;

        Ok(Self {
            identifier: share.identifier(),
            signing_share: *share.value(),
            verification_share: vs.public_key,
            group_public_key,
            threshold,
            num_participants,
        })
    }

    /// Return a new `KeyPackage` tweaked for BIP341 Taproot key-path spending.
    ///
    /// Transforms the Shamir polynomial `f(x)` into `f'(x) = g * f(x) + t` where
    /// `g = -1` if the internal group key has odd Y (else `+1`) and
    /// `t = tagged_hash("TapTweak", P_x || merkle_root)`.
    /// Because Lagrange coefficients sum to 1, any `t`-of-`n` subset signing with
    /// tweaked packages produces a valid BIP340 signature for the tweaked output key.
    pub fn tweak_taproot(&self, merkle_root: Option<&[u8; 32]>) -> Result<Self> {
        let gpk = PublicKey::from_slice(&self.group_public_key)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let (xonly, parity) = gpk.x_only_public_key();
        let tweak_bytes = compute_taproot_tweak(&xonly.serialize(), merkle_root);
        let tweak_scalar = Scalar::from_be_bytes(tweak_bytes)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let negate = parity == secp256k1::Parity::Odd;
        let gpk_even = if negate { gpk.negate(SECP256K1) } else { gpk };
        let tweaked_gpk = gpk_even
            .add_exp_tweak(SECP256K1, &tweak_scalar)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let mut base_share = if negate {
            scalar_negate(&self.signing_share)?
        } else {
            self.signing_share
        };
        let tweaked_share = scalar_add(&base_share, &tweak_bytes)?;
        base_share.zeroize();

        let mut sk = SecretKey::from_slice(&tweaked_share)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let tweaked_vs = PublicKey::from_secret_key(SECP256K1, &sk).serialize();
        sk.non_secure_erase();

        Ok(Self {
            identifier: self.identifier,
            signing_share: tweaked_share,
            verification_share: tweaked_vs,
            group_public_key: tweaked_gpk.serialize(),
            threshold: self.threshold,
            num_participants: self.num_participants,
        })
    }

    /// Get the participant identifier.
    pub fn identifier(&self) -> Identifier {
        self.identifier
    }

    /// Get the signing share.
    pub fn signing_share(&self) -> &[u8; 32] {
        &self.signing_share
    }

    /// Get the verification share.
    pub fn verification_share(&self) -> &[u8; 33] {
        &self.verification_share
    }

    /// Get the group public key.
    pub fn group_public_key(&self) -> &[u8; 33] {
        &self.group_public_key
    }

    /// Get the threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Get the number of participants.
    pub fn num_participants(&self) -> usize {
        self.num_participants
    }
}

/// The group's public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPublicKey {
    /// Compressed public key (33 bytes)
    key: [u8; 33],
}

impl GroupPublicKey {
    /// Create from compressed bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 33 {
            return Err(FrostError::CryptoError(format!(
                "Expected 33 bytes, got {}",
                bytes.len()
            )));
        }

        PublicKey::from_slice(bytes).map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let mut key = [0u8; 33];
        key.copy_from_slice(bytes);

        Ok(Self { key })
    }

    /// Create from a secret key (for testing).
    pub fn from_secret(secret: &[u8; 32]) -> Result<Self> {
        let mut sk =
            SecretKey::from_slice(secret).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let pk = PublicKey::from_secret_key(SECP256K1, &sk);
        sk.non_secure_erase();

        Ok(Self {
            key: pk.serialize(),
        })
    }

    /// Compute the BIP341 Taproot tweaked output public key.
    pub fn tweak_taproot(&self, merkle_root: Option<&[u8; 32]>) -> Result<Self> {
        let gpk =
            PublicKey::from_slice(&self.key).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let (xonly, parity) = gpk.x_only_public_key();
        let tweak_bytes = compute_taproot_tweak(&xonly.serialize(), merkle_root);
        let tweak_scalar = Scalar::from_be_bytes(tweak_bytes)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let gpk_even = if parity == secp256k1::Parity::Odd {
            gpk.negate(SECP256K1)
        } else {
            gpk
        };
        let tweaked = gpk_even
            .add_exp_tweak(SECP256K1, &tweak_scalar)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        Ok(Self {
            key: tweaked.serialize(),
        })
    }

    /// Get the compressed bytes.
    pub fn to_bytes(&self) -> [u8; 33] {
        self.key
    }

    /// Get the x-only public key (32 bytes).
    pub fn to_xonly(&self) -> Result<[u8; 32]> {
        let pk =
            PublicKey::from_slice(&self.key).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let (xonly, _parity) = pk.x_only_public_key();
        Ok(xonly.serialize())
    }

    /// Serialize to hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.key)
    }

    /// Parse from hex.
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str).map_err(|e| FrostError::HexError(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
}

/// Public key package containing all verification shares.
#[derive(Debug, Clone)]
pub struct PublicKeyPackage {
    /// Verification shares for all participants
    verification_shares: Vec<VerificationShare>,
    /// Group public key
    group_public_key: GroupPublicKey,
    /// Threshold
    threshold: usize,
}

impl PublicKeyPackage {
    /// Create a new public key package.
    pub fn new(
        verification_shares: Vec<VerificationShare>,
        group_public_key: GroupPublicKey,
        threshold: usize,
    ) -> Self {
        Self {
            verification_shares,
            group_public_key,
            threshold,
        }
    }

    /// Return a new `PublicKeyPackage` tweaked for BIP341 Taproot key-path spending,
    /// matching [`KeyPackage::tweak_taproot`].
    pub fn tweak_taproot(&self, merkle_root: Option<&[u8; 32]>) -> Result<Self> {
        let gpk = PublicKey::from_slice(&self.group_public_key.to_bytes())
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let (xonly, parity) = gpk.x_only_public_key();
        let tweak_bytes = compute_taproot_tweak(&xonly.serialize(), merkle_root);
        let tweak_scalar = Scalar::from_be_bytes(tweak_bytes)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let negate = parity == secp256k1::Parity::Odd;
        let tweaked_gpk = self.group_public_key.tweak_taproot(merkle_root)?;

        let mut tweaked_shares = Vec::with_capacity(self.verification_shares.len());
        for vs in &self.verification_shares {
            let mut pk = PublicKey::from_slice(&vs.public_key)
                .map_err(|e| FrostError::CryptoError(e.to_string()))?;
            if negate {
                pk = pk.negate(SECP256K1);
            }
            let tweaked_pk = pk
                .add_exp_tweak(SECP256K1, &tweak_scalar)
                .map_err(|e| FrostError::CryptoError(e.to_string()))?;
            tweaked_shares.push(VerificationShare::new(
                vs.identifier,
                tweaked_pk.serialize(),
            ));
        }

        Ok(Self {
            verification_shares: tweaked_shares,
            group_public_key: tweaked_gpk,
            threshold: self.threshold,
        })
    }

    /// Get verification shares.
    pub fn verification_shares(&self) -> &[VerificationShare] {
        &self.verification_shares
    }

    /// Get the group public key.
    pub fn group_public_key(&self) -> &GroupPublicKey {
        &self.group_public_key
    }

    /// Get the threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Get verification share for a participant.
    pub fn verification_share(&self, id: Identifier) -> Option<&VerificationShare> {
        self.verification_shares
            .iter()
            .find(|vs| vs.identifier == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_group_public_key() {
        let sk = SecretKey::new(&mut rand::rngs::OsRng);
        let gpk = GroupPublicKey::from_secret(&sk.secret_bytes()).unwrap();

        let bytes = gpk.to_bytes();
        let recovered = GroupPublicKey::from_bytes(&bytes).unwrap();

        assert_eq!(gpk, recovered);
    }

    #[test]
    fn test_group_public_key_xonly() {
        let sk = SecretKey::new(&mut rand::rngs::OsRng);
        let gpk = GroupPublicKey::from_secret(&sk.secret_bytes()).unwrap();

        let xonly = gpk.to_xonly().unwrap();
        assert_eq!(xonly.len(), 32);
    }

    #[test]
    fn test_key_package() {
        let id = Identifier::new(1).unwrap();
        let sk = SecretKey::new(&mut rand::rngs::OsRng);
        let pk = PublicKey::from_secret_key(SECP256K1, &sk);

        let kp = KeyPackage::new(id, sk.secret_bytes(), pk.serialize(), pk.serialize(), 2, 3);

        assert_eq!(kp.identifier(), id);
        assert_eq!(kp.threshold(), 2);
        assert_eq!(kp.num_participants(), 3);
    }
}
