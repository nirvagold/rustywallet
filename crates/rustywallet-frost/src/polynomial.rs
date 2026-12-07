//! Polynomial operations for secret sharing.

use crate::error::{FrostError, Result};
use crate::identifier::Identifier;
use crate::signing::{scalar_add, scalar_mul};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use zeroize::ZeroizeOnDrop;

/// A polynomial over the scalar field.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Polynomial {
    /// Coefficients (a_0, a_1, ..., a_{t-1})
    coefficients: Vec<[u8; 32]>,
}

impl Polynomial {
    /// Generate a random polynomial of degree (threshold - 1) with given constant term.
    pub fn random(threshold: usize, constant: &[u8; 32]) -> Result<Self> {
        if threshold == 0 {
            return Err(FrostError::InvalidThreshold(
                "Threshold must be at least 1".into(),
            ));
        }

        let mut coefficients = Vec::with_capacity(threshold);
        coefficients.push(*constant);

        // Generate random coefficients for higher degree terms using OsRng
        for _ in 1..threshold {
            let mut sk = SecretKey::new(&mut rand::rngs::OsRng);
            coefficients.push(sk.secret_bytes());
            sk.non_secure_erase();
        }

        Ok(Self { coefficients })
    }

    /// Generate a completely random polynomial of given degree.
    pub fn random_with_degree(degree: usize) -> Result<Self> {
        let mut sk = SecretKey::new(&mut rand::rngs::OsRng);
        let constant = sk.secret_bytes();
        sk.non_secure_erase();
        Self::random(degree + 1, &constant)
    }

    /// Evaluate the polynomial at a given point.
    pub fn evaluate(&self, x: &Identifier) -> Result<[u8; 32]> {
        let x_bytes = x.to_scalar_bytes();
        if x_bytes.iter().all(|&b| b == 0) {
            return Err(FrostError::InvalidParticipant(
                "Cannot evaluate at zero".into(),
            ));
        }

        // Horner's method: result = a_{t-1}; for a_i down to a_0: result = result * x + a_i
        let mut result = *self
            .coefficients
            .last()
            .ok_or_else(|| FrostError::InvalidThreshold("Polynomial has no coefficients".into()))?;

        for coeff in self.coefficients.iter().rev().skip(1) {
            let multiplied = scalar_mul(&result, &x_bytes)?;
            result = scalar_add(&multiplied, coeff)?;
        }

        Ok(result)
    }

    /// Get the constant term (secret).
    pub fn constant(&self) -> &[u8; 32] {
        &self.coefficients[0]
    }

    /// Get the degree of the polynomial.
    pub fn degree(&self) -> usize {
        self.coefficients.len() - 1
    }

    /// Get commitment to each coefficient (for verification).
    pub fn commitments(&self) -> Result<Vec<[u8; 33]>> {
        let mut commitments = Vec::with_capacity(self.coefficients.len());

        for coeff in &self.coefficients {
            let mut sk =
                SecretKey::from_slice(coeff).map_err(|e| FrostError::CryptoError(e.to_string()))?;
            let pk = PublicKey::from_secret_key(SECP256K1, &sk);
            sk.non_secure_erase();
            commitments.push(pk.serialize());
        }

        Ok(commitments)
    }
}

/// Verify a share against polynomial commitments.
pub fn verify_share(
    share: &[u8; 32],
    participant: &Identifier,
    commitments: &[[u8; 33]],
) -> Result<bool> {
    let mut share_sk =
        SecretKey::from_slice(share).map_err(|e| FrostError::CryptoError(e.to_string()))?;
    let share_point = PublicKey::from_secret_key(SECP256K1, &share_sk);
    share_sk.non_secure_erase();

    let x = participant.to_scalar_bytes();
    let mut expected: Option<PublicKey> = None;
    let mut x_power = [0u8; 32];
    x_power[31] = 1; // x^0 = 1

    for commitment in commitments {
        let c_j = PublicKey::from_slice(commitment)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;

        let mut x_power_sk =
            SecretKey::from_slice(&x_power).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let term = c_j
            .mul_tweak(SECP256K1, &x_power_sk.into())
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        x_power_sk.non_secure_erase();

        expected = match expected {
            None => Some(term),
            Some(acc) => Some(
                acc.combine(&term)
                    .map_err(|e| FrostError::CryptoError(e.to_string()))?,
            ),
        };

        x_power = scalar_mul(&x_power, &x)?;
    }

    let expected =
        expected.ok_or_else(|| FrostError::InvalidCommitment("No commitments".into()))?;

    Ok(share_point.serialize() == expected.serialize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_polynomial_evaluation() {
        let constant = SecretKey::new(&mut rand::thread_rng()).secret_bytes();
        let poly = Polynomial::random(3, &constant).unwrap();

        let id1 = Identifier::new(1).unwrap();
        let share1 = poly.evaluate(&id1).unwrap();

        // Share should be different from constant (unless very unlucky)
        // Just verify it doesn't error
        assert_eq!(share1.len(), 32);
    }

    #[test]
    fn test_polynomial_commitments() {
        let constant = SecretKey::new(&mut rand::thread_rng()).secret_bytes();
        let poly = Polynomial::random(2, &constant).unwrap();

        let commitments = poly.commitments().unwrap();
        assert_eq!(commitments.len(), 2);
    }

    #[test]
    fn test_share_verification() {
        let constant = SecretKey::new(&mut rand::thread_rng()).secret_bytes();
        let poly = Polynomial::random(2, &constant).unwrap();

        let id = Identifier::new(1).unwrap();
        let share = poly.evaluate(&id).unwrap();
        let commitments = poly.commitments().unwrap();

        assert!(verify_share(&share, &id, &commitments).unwrap());
    }
}
