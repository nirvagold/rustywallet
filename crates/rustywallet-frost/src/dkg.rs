//! Distributed Key Generation (DKG) for FROST.
//!
//! Implements Pedersen's DKG with verifiable secret sharing and Round 1
//! Schnorr Proof-of-Knowledge (PoK) preventing rogue-key attacks (RFC 9591).

use crate::error::{FrostError, Result};
use crate::identifier::Identifier;
use crate::keys::{GroupPublicKey, KeyPackage, PublicKeyPackage};
use crate::polynomial::{verify_share, Polynomial};
use crate::share::VerificationShare;
use crate::signing::{reduce_mod_n, scalar_add, scalar_mul};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separation tag for DKG Round 1 Proof-of-Knowledge.
const DKG_POK_TAG: &[u8] = b"FROST-secp256k1-SHA256-v1-DKG-PoK";

/// Round 1 output from a participant, including a Schnorr proof of knowledge
/// of the constant polynomial term `a_{i,0}`.
#[derive(Debug, Clone)]
pub struct Round1Package {
    /// Participant identifier
    pub identifier: Identifier,
    /// Commitments to polynomial coefficients (`C_0, ..., C_{t-1}`)
    pub commitments: Vec<[u8; 33]>,
    /// Schnorr PoK commitment point `R = k * G` (33 bytes compressed)
    pub pok_r: [u8; 33],
    /// Schnorr PoK response scalar `mu = k + a_{i,0} * c mod n` (32 bytes)
    pub pok_mu: [u8; 32],
}

impl Round1Package {
    /// Get the commitment to the constant term (verification share).
    pub fn verification_share_commitment(&self) -> Option<&[u8; 33]> {
        self.commitments.first()
    }

    /// Verify this package's Round 1 Schnorr Proof-of-Knowledge.
    pub fn verify_proof_of_knowledge(&self) -> Result<bool> {
        let Some(c0_bytes) = self.commitments.first() else {
            return Ok(false);
        };
        verify_dkg_pok(&self.identifier, c0_bytes, &self.pok_r, &self.pok_mu)
    }
}

/// Round 2 output from a participant (secret share for another participant).
#[derive(Clone, ZeroizeOnDrop)]
pub struct Round2Package {
    /// Sender identifier
    #[zeroize(skip)]
    pub sender: Identifier,
    /// Receiver identifier
    #[zeroize(skip)]
    pub receiver: Identifier,
    /// Secret share for the receiver
    pub share: [u8; 32],
}

impl fmt::Debug for Round2Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Round2Package")
            .field("sender", &self.sender)
            .field("receiver", &self.receiver)
            .field("share", &"[REDACTED]")
            .finish()
    }
}

/// DKG participant state.
pub struct DkgParticipant {
    /// Participant identifier
    identifier: Identifier,
    /// Threshold
    threshold: usize,
    /// Total participants
    num_participants: usize,
    /// Secret polynomial
    polynomial: Option<Polynomial>,
    /// Round 1 packages from all participants
    round1_packages: HashMap<u32, Round1Package>,
    /// Received shares from other participants
    received_shares: HashMap<u32, [u8; 32]>,
}

impl Drop for DkgParticipant {
    fn drop(&mut self) {
        for share in self.received_shares.values_mut() {
            share.zeroize();
        }
        self.received_shares.clear();
    }
}

impl DkgParticipant {
    /// Create a new DKG participant.
    pub fn new(identifier: Identifier, threshold: usize, num_participants: usize) -> Result<Self> {
        if threshold == 0 {
            return Err(FrostError::InvalidThreshold(
                "Threshold must be at least 1".into(),
            ));
        }
        if threshold > num_participants {
            return Err(FrostError::InvalidThreshold(format!(
                "Threshold {} exceeds participants {}",
                threshold, num_participants
            )));
        }

        Ok(Self {
            identifier,
            threshold,
            num_participants,
            polynomial: None,
            round1_packages: HashMap::new(),
            received_shares: HashMap::new(),
        })
    }

    /// Execute Round 1: Generate polynomial, commitments, and Proof-of-Knowledge.
    pub fn round1(&mut self) -> Result<Round1Package> {
        let poly = Polynomial::random_with_degree(self.threshold - 1)?;
        let commitments = poly.commitments()?;
        let (pok_r, pok_mu) = create_dkg_pok(&self.identifier, poly.constant(), &commitments[0])?;

        self.polynomial = Some(poly);

        Ok(Round1Package {
            identifier: self.identifier,
            commitments,
            pok_r,
            pok_mu,
        })
    }

    /// Receive Round 1 package from a participant and verify its Proof-of-Knowledge.
    pub fn receive_round1(&mut self, package: Round1Package) -> Result<()> {
        if package.commitments.len() != self.threshold {
            return Err(FrostError::InvalidCommitment(format!(
                "Expected {} commitments, got {}",
                self.threshold,
                package.commitments.len()
            )));
        }

        // Validate every commitment is a valid compressed secp256k1 point
        for c in &package.commitments {
            PublicKey::from_slice(c).map_err(|e| FrostError::InvalidCommitment(e.to_string()))?;
        }

        // Verify Round 1 Schnorr Proof-of-Knowledge (blocks rogue-key attacks)
        if !package.verify_proof_of_knowledge()? {
            return Err(FrostError::MaliciousParticipant(format!(
                "Invalid Round 1 proof of knowledge from {}",
                package.identifier
            )));
        }

        let id = package.identifier.value();
        if self.round1_packages.contains_key(&id) {
            return Err(FrostError::DuplicateParticipant(id));
        }

        self.round1_packages.insert(id, package);
        Ok(())
    }

    /// Execute Round 2: Generate shares for all participants.
    pub fn round2(&self) -> Result<Vec<Round2Package>> {
        let poly = self
            .polynomial
            .as_ref()
            .ok_or_else(|| FrostError::DkgError("Round 1 not completed".into()))?;

        let mut packages = Vec::with_capacity(self.num_participants);

        for i in 1..=self.num_participants as u32 {
            let receiver = Identifier::new(i)?;
            let share = poly.evaluate(&receiver)?;

            packages.push(Round2Package {
                sender: self.identifier,
                receiver,
                share,
            });
        }

        Ok(packages)
    }

    /// Receive Round 2 package (share) from a participant.
    ///
    /// Verifies that the package is addressed to `self.identifier`, has not already
    /// been received from `package.sender`, and matches the sender's Round 1 commitments.
    pub fn receive_round2(&mut self, package: Round2Package) -> Result<()> {
        if package.receiver != self.identifier {
            return Err(FrostError::InvalidParticipant(format!(
                "Round 2 package addressed to {}, but this participant is {}",
                package.receiver, self.identifier
            )));
        }

        let sender_id = package.sender.value();
        if self.received_shares.contains_key(&sender_id) {
            return Err(FrostError::DuplicateParticipant(sender_id));
        }

        let sender_package = self.round1_packages.get(&sender_id).ok_or_else(|| {
            FrostError::MissingData(format!("No Round 1 package from {}", package.sender))
        })?;

        let valid = verify_share(
            &package.share,
            &package.receiver,
            &sender_package.commitments,
        )?;
        if !valid {
            return Err(FrostError::MaliciousParticipant(format!(
                "Invalid share from {}",
                package.sender
            )));
        }

        self.received_shares.insert(sender_id, package.share);
        Ok(())
    }

    /// Finalize DKG and compute key package and public key package.
    pub fn finalize(&self) -> Result<(KeyPackage, PublicKeyPackage)> {
        if self.round1_packages.len() != self.num_participants {
            return Err(FrostError::MissingData(format!(
                "Expected {} Round 1 packages, got {}",
                self.num_participants,
                self.round1_packages.len()
            )));
        }
        if self.received_shares.len() != self.num_participants {
            return Err(FrostError::MissingData(format!(
                "Expected {} shares, got {}",
                self.num_participants,
                self.received_shares.len()
            )));
        }

        // Sum all received shares to get signing share
        let mut signing_share = [0u8; 32];
        for share in self.received_shares.values() {
            signing_share = scalar_add(&signing_share, share)?;
        }

        // Compute verification share
        let mut sk = SecretKey::from_slice(&signing_share)
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let verification_share = PublicKey::from_secret_key(SECP256K1, &sk).serialize();
        sk.non_secure_erase();

        // Compute group public key (sum of all constant term commitments)
        let mut group_pk: Option<PublicKey> = None;
        for package in self.round1_packages.values() {
            let commitment = package
                .verification_share_commitment()
                .ok_or_else(|| FrostError::InvalidCommitment("Empty commitments".into()))?;
            let pk = PublicKey::from_slice(commitment)
                .map_err(|e| FrostError::CryptoError(e.to_string()))?;

            group_pk = match group_pk {
                None => Some(pk),
                Some(acc) => Some(
                    acc.combine(&pk)
                        .map_err(|e| FrostError::CryptoError(e.to_string()))?,
                ),
            };
        }

        let group_pk = group_pk.ok_or_else(|| FrostError::MissingData("No commitments".into()))?;
        let group_public_key = GroupPublicKey::from_bytes(&group_pk.serialize())?;

        // Compute all verification shares
        let mut verification_shares = Vec::with_capacity(self.num_participants);
        for i in 1..=self.num_participants as u32 {
            let id = Identifier::new(i)?;
            let vs = compute_verification_share(&id, &self.round1_packages)?;
            verification_shares.push(VerificationShare::new(id, vs));
        }

        let key_package = KeyPackage::new(
            self.identifier,
            signing_share,
            verification_share,
            group_pk.serialize(),
            self.threshold,
            self.num_participants,
        );
        signing_share.zeroize();

        let public_key_package =
            PublicKeyPackage::new(verification_shares, group_public_key, self.threshold);

        Ok((key_package, public_key_package))
    }
}

/// Compute DKG Round 1 PoK challenge `c = H(tag || id || C_0 || R) mod n`.
fn compute_pok_challenge(id: &Identifier, c0: &[u8; 33], r: &[u8; 33]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DKG_POK_TAG);
    hasher.update(id.value().to_be_bytes());
    hasher.update(c0);
    hasher.update(r);
    let digest: [u8; 32] = hasher.finalize().into();
    reduce_mod_n(&digest)
}

/// Create Schnorr Proof-of-Knowledge `(R, mu)` for constant term `a0` where `C_0 = a0 * G`.
fn create_dkg_pok(id: &Identifier, a0: &[u8; 32], c0: &[u8; 33]) -> Result<([u8; 33], [u8; 32])> {
    let mut k_sk = SecretKey::new(&mut rand::rngs::OsRng);
    let r_pt = PublicKey::from_secret_key(SECP256K1, &k_sk);
    let r_bytes = r_pt.serialize();
    let mut k_bytes = k_sk.secret_bytes();
    k_sk.non_secure_erase();

    let c = compute_pok_challenge(id, c0, &r_bytes);
    let mut a0_c = scalar_mul(a0, &c)?;
    let mu = scalar_add(&k_bytes, &a0_c)?;
    k_bytes.zeroize();
    a0_c.zeroize();

    Ok((r_bytes, mu))
}

/// Verify Schnorr Proof-of-Knowledge: `mu * G == R + c * C_0`.
fn verify_dkg_pok(id: &Identifier, c0: &[u8; 33], r: &[u8; 33], mu: &[u8; 32]) -> Result<bool> {
    let c0_pt = match PublicKey::from_slice(c0) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let r_pt = match PublicKey::from_slice(r) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let mut mu_sk = match SecretKey::from_slice(mu) {
        Ok(sk) => sk,
        Err(_) => return Ok(false),
    };
    let lhs = PublicKey::from_secret_key(SECP256K1, &mu_sk);
    mu_sk.non_secure_erase();

    let c = compute_pok_challenge(id, c0, r);
    let rhs = if c.iter().all(|&b| b == 0) {
        r_pt
    } else {
        let mut c_sk =
            SecretKey::from_slice(&c).map_err(|e| FrostError::CryptoError(e.to_string()))?;
        let scaled = c0_pt
            .mul_tweak(SECP256K1, &c_sk.into())
            .map_err(|e| FrostError::CryptoError(e.to_string()))?;
        c_sk.non_secure_erase();
        match r_pt.combine(&scaled) {
            Ok(p) => p,
            Err(_) => return Ok(false),
        }
    };

    Ok(lhs == rhs)
}

/// Compute verification share for a participant from all commitments.
fn compute_verification_share(
    id: &Identifier,
    packages: &HashMap<u32, Round1Package>,
) -> Result<[u8; 33]> {
    let x = id.to_scalar_bytes();
    let mut result: Option<PublicKey> = None;

    for package in packages.values() {
        let mut x_power = [0u8; 32];
        x_power[31] = 1; // x^0 = 1
        let mut term: Option<PublicKey> = None;

        for commitment in &package.commitments {
            let c_j = PublicKey::from_slice(commitment)
                .map_err(|e| FrostError::CryptoError(e.to_string()))?;

            let mut x_power_sk = SecretKey::from_slice(&x_power)
                .map_err(|e| FrostError::CryptoError(e.to_string()))?;
            let scaled = c_j
                .mul_tweak(SECP256K1, &x_power_sk.into())
                .map_err(|e| FrostError::CryptoError(e.to_string()))?;
            x_power_sk.non_secure_erase();

            term = match term {
                None => Some(scaled),
                Some(acc) => Some(
                    acc.combine(&scaled)
                        .map_err(|e| FrostError::CryptoError(e.to_string()))?,
                ),
            };

            x_power = scalar_mul(&x_power, &x)?;
        }

        let term = term.ok_or_else(|| FrostError::InvalidCommitment("Empty commitments".into()))?;

        result = match result {
            None => Some(term),
            Some(acc) => Some(
                acc.combine(&term)
                    .map_err(|e| FrostError::CryptoError(e.to_string()))?,
            ),
        };
    }

    let result = result.ok_or_else(|| FrostError::MissingData("No packages".into()))?;
    Ok(result.serialize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dkg_2_of_3() {
        let threshold = 2;
        let num_participants = 3;

        let mut p1 =
            DkgParticipant::new(Identifier::new(1).unwrap(), threshold, num_participants).unwrap();
        let mut p2 =
            DkgParticipant::new(Identifier::new(2).unwrap(), threshold, num_participants).unwrap();
        let mut p3 =
            DkgParticipant::new(Identifier::new(3).unwrap(), threshold, num_participants).unwrap();

        let r1_p1 = p1.round1().unwrap();
        let r1_p2 = p2.round1().unwrap();
        let r1_p3 = p3.round1().unwrap();

        for p in [&mut p1, &mut p2, &mut p3] {
            p.receive_round1(r1_p1.clone()).unwrap();
            p.receive_round1(r1_p2.clone()).unwrap();
            p.receive_round1(r1_p3.clone()).unwrap();
        }

        let r2_p1 = p1.round2().unwrap();
        let r2_p2 = p2.round2().unwrap();
        let r2_p3 = p3.round2().unwrap();

        for pkg in r2_p1.iter().chain(r2_p2.iter()).chain(r2_p3.iter()) {
            match pkg.receiver.value() {
                1 => p1.receive_round2(pkg.clone()).unwrap(),
                2 => p2.receive_round2(pkg.clone()).unwrap(),
                3 => p3.receive_round2(pkg.clone()).unwrap(),
                _ => unreachable!(),
            }
        }

        let (kp1, pkp1) = p1.finalize().unwrap();
        let (kp2, pkp2) = p2.finalize().unwrap();
        let (kp3, pkp3) = p3.finalize().unwrap();

        assert_eq!(kp1.group_public_key(), kp2.group_public_key());
        assert_eq!(kp2.group_public_key(), kp3.group_public_key());
        assert_eq!(
            pkp1.group_public_key().to_bytes(),
            pkp2.group_public_key().to_bytes()
        );
        assert_eq!(
            pkp2.group_public_key().to_bytes(),
            pkp3.group_public_key().to_bytes()
        );
    }

    #[test]
    fn test_dkg_rejects_forged_pok_and_wrong_receiver() {
        let mut p1 = DkgParticipant::new(Identifier::new(1).unwrap(), 2, 3).unwrap();
        let mut p2 = DkgParticipant::new(Identifier::new(2).unwrap(), 2, 3).unwrap();

        let mut forged = p1.round1().unwrap();
        forged.pok_mu[31] ^= 0x01;
        assert!(matches!(
            p2.receive_round1(forged),
            Err(FrostError::MaliciousParticipant(_))
        ));

        let valid_r1 = p1.round1().unwrap();
        p2.receive_round1(valid_r1).unwrap();
        let r2_from_p1 = p1.round2().unwrap();
        // Send package addressed to participant 1 to participant 2 -> must reject
        let pkg_for_p1 = r2_from_p1
            .into_iter()
            .find(|p| p.receiver.value() == 1)
            .unwrap();
        assert!(matches!(
            p2.receive_round2(pkg_for_p1),
            Err(FrostError::InvalidParticipant(_))
        ));
    }
}
