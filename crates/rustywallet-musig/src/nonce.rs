//! MuSig2 nonce generation and aggregation (BIP327).
//!
//! Implements secure nonce generation and aggregation as specified in BIP327.
//! CRITICAL: Nonces must NEVER be reused!

use crate::error::{MusigError, Result};
use crate::signing::{point_add_opt, reduce_mod_n};
use crate::tagged_hash::{
    challenge_hash_slice, tagged_hash, MUSIG_AUX_TAG, MUSIG_NONCECOEF_TAG, MUSIG_NONCE_TAG,
};
use rand::RngCore;
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret nonce pair (k1, k2) - MUST be kept secret and used only once.
///
/// Intentionally does NOT implement `Clone` to prevent accidental nonce reuse.
#[derive(ZeroizeOnDrop)]
pub struct SecretNonce {
    /// First secret nonce
    k1: [u8; 32],
    /// Second secret nonce
    k2: [u8; 32],
    /// Flag to track if nonce has been used
    #[zeroize(skip)]
    used: bool,
}

impl SecretNonce {
    /// Generate a new random secret nonce.
    ///
    /// Uses `OsRng` with optional message and extra input per BIP327 `NonceGen`.
    pub fn generate(
        secret_key: &[u8; 32],
        pubkey: &[u8; 33],
        agg_pk: &[u8; 32],
        msg: Option<&[u8; 32]>,
        extra_input: Option<&[u8]>,
    ) -> Result<Self> {
        let mut rand_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut rand_bytes);

        let res =
            Self::generate_with_aux(secret_key, pubkey, agg_pk, msg, extra_input, &rand_bytes);
        rand_bytes.zeroize();
        res
    }

    /// Generate nonce with explicit auxiliary randomness per BIP327 `NonceGen`.
    pub fn generate_with_aux(
        secret_key: &[u8; 32],
        pubkey: &[u8; 33],
        agg_pk: &[u8; 32],
        msg: Option<&[u8; 32]>,
        extra_input: Option<&[u8]>,
        aux_rand: &[u8; 32],
    ) -> Result<Self> {
        Self::generate_bip327(
            Some(secret_key),
            pubkey,
            Some(agg_pk),
            msg.map(|m| m.as_slice()),
            extra_input,
            aux_rand,
        )
    }

    /// Full BIP327 `NonceGenInternal` supporting optional `sk`, optional `aggpk`,
    /// and arbitrary-length optional `msg`.
    pub fn generate_bip327(
        secret_key: Option<&[u8; 32]>,
        pubkey: &[u8; 33],
        agg_pk: Option<&[u8; 32]>,
        msg: Option<&[u8]>,
        extra_input: Option<&[u8]>,
        rand_bytes: &[u8; 32],
    ) -> Result<Self> {
        // Validate pubkey
        PublicKey::from_slice(pubkey).map_err(|e| MusigError::InvalidPublicKey(e.to_string()))?;

        // rand' = sk XOR tagged_hash("MuSig/aux", rand) if sk provided, else rand
        let mut rand_prime = *rand_bytes;
        if let Some(sk) = secret_key {
            let aux_hash = tagged_hash(MUSIG_AUX_TAG, rand_bytes);
            for i in 0..32 {
                rand_prime[i] = sk[i] ^ aux_hash[i];
            }
        }

        let k1 = generate_nonce_k(&rand_prime, pubkey, agg_pk, msg, extra_input, 0);
        let k2 = generate_nonce_k(&rand_prime, pubkey, agg_pk, msg, extra_input, 1);

        rand_prime.zeroize();

        Ok(Self {
            k1: k1?,
            k2: k2?,
            used: false,
        })
    }

    /// Get the public nonce corresponding to this secret nonce.
    pub fn public_nonce(&self) -> Result<PublicNonce> {
        let mut sk1 =
            SecretKey::from_slice(&self.k1).map_err(|e| MusigError::InvalidNonce(e.to_string()))?;
        let mut sk2 =
            SecretKey::from_slice(&self.k2).map_err(|e| MusigError::InvalidNonce(e.to_string()))?;

        let r1 = PublicKey::from_secret_key(SECP256K1, &sk1);
        let r2 = PublicKey::from_secret_key(SECP256K1, &sk2);
        sk1.non_secure_erase();
        sk2.non_secure_erase();

        Ok(PublicNonce {
            r1: r1.serialize(),
            r2: r2.serialize(),
        })
    }

    /// Mark this nonce as used and zeroize secret scalars to prevent reuse.
    pub fn mark_used(&mut self) {
        self.used = true;
        self.k1.zeroize();
        self.k2.zeroize();
    }

    /// Check if this nonce has been used.
    pub fn is_used(&self) -> bool {
        self.used
    }

    /// Get k1 (for signing) - only if not used.
    pub(crate) fn k1(&self) -> Result<&[u8; 32]> {
        if self.used {
            return Err(MusigError::NonceReuse);
        }
        Ok(&self.k1)
    }

    /// Get k2 (for signing) - only if not used.
    pub(crate) fn k2(&self) -> Result<&[u8; 32]> {
        if self.used {
            return Err(MusigError::NonceReuse);
        }
        Ok(&self.k2)
    }
}

impl fmt::Debug for SecretNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretNonce")
            .field("k1", &"[REDACTED]")
            .field("k2", &"[REDACTED]")
            .field("used", &self.used)
            .finish()
    }
}

/// Public nonce pair (R1, R2) - can be shared publicly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicNonce {
    /// First public nonce point (33 bytes compressed)
    pub r1: [u8; 33],
    /// Second public nonce point (33 bytes compressed)
    pub r2: [u8; 33],
}

impl PublicNonce {
    /// Create from raw bytes (66 bytes total).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 66 {
            return Err(MusigError::InvalidNonce(format!(
                "Expected 66 bytes, got {}",
                bytes.len()
            )));
        }

        let mut r1 = [0u8; 33];
        let mut r2 = [0u8; 33];
        r1.copy_from_slice(&bytes[..33]);
        r2.copy_from_slice(&bytes[33..]);

        // Validate points
        PublicKey::from_slice(&r1).map_err(|e| MusigError::InvalidNonce(e.to_string()))?;
        PublicKey::from_slice(&r2).map_err(|e| MusigError::InvalidNonce(e.to_string()))?;

        Ok(Self { r1, r2 })
    }

    /// Serialize to bytes (66 bytes).
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut bytes = [0u8; 66];
        bytes[..33].copy_from_slice(&self.r1);
        bytes[33..].copy_from_slice(&self.r2);
        bytes
    }

    /// Serialize to hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Parse from hex string.
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str).map_err(|e| MusigError::HexError(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
}

/// Aggregated nonce from all signers (BIP327).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedNonce {
    /// Effective aggregated R point (33 bytes compressed)
    pub agg_r: [u8; 33],
    /// X-only R (32 bytes)
    pub agg_r_xonly: [u8; 32],
    /// Whether R has odd Y coordinate (and thus nonces need negation)
    pub parity: bool,
    /// BIP327 66-byte aggnonce: `ser(sum R1_i) || ser(sum R2_i)` (zeros for infinity)
    pub(crate) aggnonce: [u8; 66],
    /// BIP327 nonce coefficient b = tagged_hash("MuSig/noncecoef", aggnonce || Q_x || msg) mod n
    pub(crate) b: [u8; 32],
    /// BIP340 challenge e = tagged_hash("BIP0340/challenge", R_x || Q_x || msg) mod n
    pub(crate) challenge: [u8; 32],
}

impl AggregatedNonce {
    /// Compute the raw BIP327 66-byte `aggnonce = sum(R1_i) || sum(R2_i)`.
    ///
    /// Per BIP327 `NonceAgg`, if either sum cancels to the point at infinity,
    /// that 33-byte half is encoded as all zeros.
    pub fn aggregate_raw(public_nonces: &[PublicNonce]) -> Result<[u8; 66]> {
        if public_nonces.is_empty() {
            return Err(MusigError::InvalidNonce("No nonces to aggregate".into()));
        }

        let mut sum_r1: Option<PublicKey> = None;
        let mut sum_r2: Option<PublicKey> = None;

        for nonce in public_nonces {
            let r1 = PublicKey::from_slice(&nonce.r1)
                .map_err(|e| MusigError::InvalidNonce(e.to_string()))?;
            let r2 = PublicKey::from_slice(&nonce.r2)
                .map_err(|e| MusigError::InvalidNonce(e.to_string()))?;

            sum_r1 = point_add_opt(sum_r1, Some(r1));
            sum_r2 = point_add_opt(sum_r2, Some(r2));
        }

        let mut aggnonce = [0u8; 66];
        if let Some(p1) = sum_r1 {
            aggnonce[..33].copy_from_slice(&p1.serialize());
        }
        if let Some(p2) = sum_r2 {
            aggnonce[33..].copy_from_slice(&p2.serialize());
        }
        Ok(aggnonce)
    }

    /// Aggregate public nonces from all signers for a 32-byte message.
    pub fn aggregate(
        public_nonces: &[PublicNonce],
        agg_pk: &[u8; 32],
        msg: &[u8; 32],
    ) -> Result<Self> {
        let aggnonce = Self::aggregate_raw(public_nonces)?;
        Self::from_aggnonce(&aggnonce, agg_pk, msg)
    }

    /// Build an `AggregatedNonce` from a raw BIP327 66-byte `aggnonce` and
    /// arbitrary-length message.
    pub fn from_aggnonce(aggnonce: &[u8; 66], agg_pk: &[u8; 32], msg: &[u8]) -> Result<Self> {
        let sum_r1 = parse_point_or_infinity(&aggnonce[..33])?;
        let sum_r2 = parse_point_or_infinity(&aggnonce[33..])?;

        // BIP327: b = int(tagged_hash("MuSig/noncecoef", aggnonce || xbytes(Q) || msg)) mod n
        let b = compute_nonce_coeff_from_aggnonce(aggnonce, agg_pk, msg);

        // b * R2 (infinity if R2 is infinity or b == 0)
        let b_times_r2 = match sum_r2 {
            None => None,
            Some(_p2) if b.iter().all(|&x| x == 0) => None,
            Some(p2) => {
                let mut b_sk = SecretKey::from_slice(&b)
                    .map_err(|e| MusigError::InvalidNonce(format!("Invalid b scalar: {}", e)))?;
                let scaled = p2
                    .mul_tweak(SECP256K1, &b_sk.into())
                    .map_err(|e| MusigError::InvalidNonce(e.to_string()))?;
                b_sk.non_secure_erase();
                Some(scaled)
            }
        };

        // R' = R1 + b * R2; per BIP327, if R' is point at infinity, R = G
        let agg_r = match point_add_opt(sum_r1, b_times_r2) {
            Some(p) => p,
            None => generator_point(),
        };

        let (xonly, parity) = agg_r.x_only_public_key();
        let mut agg_r_xonly = [0u8; 32];
        agg_r_xonly.copy_from_slice(&xonly.serialize());

        let challenge = reduce_mod_n(&challenge_hash_slice(&agg_r_xonly, agg_pk, msg));

        Ok(Self {
            agg_r: agg_r.serialize(),
            agg_r_xonly,
            parity: parity == secp256k1::Parity::Odd,
            aggnonce: *aggnonce,
            b,
            challenge,
        })
    }

    /// Get the raw BIP327 66-byte `aggnonce`.
    pub fn to_aggnonce_bytes(&self) -> [u8; 66] {
        self.aggnonce
    }

    /// Get the BIP327 nonce coefficient `b`.
    pub fn nonce_coeff(&self) -> &[u8; 32] {
        &self.b
    }

    /// Get the BIP340 challenge `e`.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }
}

/// Parse a 33-byte point where all zeros represent the point at infinity per BIP327.
fn parse_point_or_infinity(bytes: &[u8]) -> Result<Option<PublicKey>> {
    if bytes.len() != 33 {
        return Err(MusigError::InvalidNonce(format!(
            "Expected 33 bytes, got {}",
            bytes.len()
        )));
    }
    if bytes.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    PublicKey::from_slice(bytes)
        .map(Some)
        .map_err(|e| MusigError::InvalidNonce(e.to_string()))
}

/// Return the secp256k1 generator point G.
fn generator_point() -> PublicKey {
    let mut one = [0u8; 32];
    one[31] = 1;
    let sk = SecretKey::from_slice(&one).expect("1 is a valid secp256k1 scalar");
    PublicKey::from_secret_key(SECP256K1, &sk)
}

/// Generate a single nonce scalar k per BIP327 `NonceHash`.
fn generate_nonce_k(
    rand_prime: &[u8; 32],
    pubkey: &[u8; 33],
    agg_pk: Option<&[u8; 32]>,
    msg: Option<&[u8]>,
    extra_input: Option<&[u8]>,
    index: u8,
) -> Result<[u8; 32]> {
    let mut data = Vec::with_capacity(
        32 + 1
            + 33
            + 1
            + agg_pk.map_or(0, |_| 32)
            + 9
            + msg.map_or(0, |m| m.len())
            + 4
            + extra_input.map_or(0, |e| e.len())
            + 1,
    );
    data.extend_from_slice(rand_prime);
    data.push(pubkey.len() as u8);
    data.extend_from_slice(pubkey);

    if let Some(apk) = agg_pk {
        data.push(apk.len() as u8);
        data.extend_from_slice(apk);
    } else {
        data.push(0);
    }

    if let Some(m) = msg {
        data.push(1);
        data.extend_from_slice(&(m.len() as u64).to_be_bytes());
        data.extend_from_slice(m);
    } else {
        data.push(0);
    }

    if let Some(extra) = extra_input {
        data.extend_from_slice(&(extra.len() as u32).to_be_bytes());
        data.extend_from_slice(extra);
    } else {
        data.extend_from_slice(&0u32.to_be_bytes());
    }

    data.push(index);

    let hash = reduce_mod_n(&tagged_hash(MUSIG_NONCE_TAG, &data));
    data.zeroize();

    if hash == [0u8; 32] {
        return Err(MusigError::InvalidNonce("Generated zero nonce".into()));
    }

    Ok(hash)
}

/// Compute BIP327 nonce coefficient `b` directly from the 66-byte `aggnonce`.
pub fn compute_nonce_coeff_from_aggnonce(
    aggnonce: &[u8; 66],
    agg_pk: &[u8; 32],
    msg: &[u8],
) -> [u8; 32] {
    let mut data = Vec::with_capacity(66 + 32 + msg.len());
    data.extend_from_slice(aggnonce);
    data.extend_from_slice(agg_pk);
    data.extend_from_slice(msg);
    reduce_mod_n(&tagged_hash(MUSIG_NONCECOEF_TAG, &data))
}

/// Compute BIP327 nonce coefficient `b` from individual public nonces.
///
/// Aggregates the public nonces into the 66-byte `aggnonce` first, then computes
/// `tagged_hash("MuSig/noncecoef", aggnonce || agg_pk || msg) mod n`.
pub fn compute_nonce_coeff(
    public_nonces: &[PublicNonce],
    agg_pk: &[u8; 32],
    msg: &[u8; 32],
) -> Result<[u8; 32]> {
    let aggnonce = AggregatedNonce::aggregate_raw(public_nonces)?;
    Ok(compute_nonce_coeff_from_aggnonce(&aggnonce, agg_pk, msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::prelude::PrivateKey;

    #[test]
    fn test_secret_nonce_generation() {
        let sk = PrivateKey::random();
        let pk = sk.public_key().to_compressed();
        let agg_pk = [0u8; 32];

        let nonce = SecretNonce::generate(&sk.to_bytes(), &pk, &agg_pk, None, None).unwrap();

        assert!(!nonce.is_used());
    }

    #[test]
    fn test_public_nonce_from_secret() {
        let sk = PrivateKey::random();
        let pk = sk.public_key().to_compressed();
        let agg_pk = [0u8; 32];

        let secret_nonce = SecretNonce::generate(&sk.to_bytes(), &pk, &agg_pk, None, None).unwrap();
        let public_nonce = secret_nonce.public_nonce().unwrap();

        assert_eq!(public_nonce.r1.len(), 33);
        assert_eq!(public_nonce.r2.len(), 33);
    }

    #[test]
    fn test_public_nonce_serialization() {
        let sk = PrivateKey::random();
        let pk = sk.public_key().to_compressed();
        let agg_pk = [0u8; 32];

        let secret_nonce = SecretNonce::generate(&sk.to_bytes(), &pk, &agg_pk, None, None).unwrap();
        let public_nonce = secret_nonce.public_nonce().unwrap();

        let bytes = public_nonce.to_bytes();
        let recovered = PublicNonce::from_bytes(&bytes).unwrap();
        assert_eq!(public_nonce, recovered);

        let hex_str = public_nonce.to_hex();
        let from_hex = PublicNonce::from_hex(&hex_str).unwrap();
        assert_eq!(public_nonce, from_hex);
    }

    #[test]
    fn test_nonce_aggregation() {
        let sk1 = PrivateKey::random();
        let sk2 = PrivateKey::random();
        let pk1 = sk1.public_key().to_compressed();
        let pk2 = sk2.public_key().to_compressed();
        let agg_pk = [1u8; 32];
        let msg = [2u8; 32];

        let nonce1 = SecretNonce::generate(&sk1.to_bytes(), &pk1, &agg_pk, Some(&msg), None)
            .unwrap()
            .public_nonce()
            .unwrap();
        let nonce2 = SecretNonce::generate(&sk2.to_bytes(), &pk2, &agg_pk, Some(&msg), None)
            .unwrap()
            .public_nonce()
            .unwrap();

        let agg_nonce = AggregatedNonce::aggregate(&[nonce1, nonce2], &agg_pk, &msg).unwrap();
        assert_eq!(agg_nonce.agg_r_xonly.len(), 32);
    }

    #[test]
    fn test_nonce_reuse_mark_used_zeroizes() {
        let sk = PrivateKey::random();
        let pk = sk.public_key().to_compressed();
        let agg_pk = [0u8; 32];

        let mut nonce = SecretNonce::generate(&sk.to_bytes(), &pk, &agg_pk, None, None).unwrap();
        assert!(!nonce.is_used());
        nonce.mark_used();
        assert!(nonce.is_used());
        assert!(nonce.k1().is_err());
        assert!(nonce.k2().is_err());
    }
}
