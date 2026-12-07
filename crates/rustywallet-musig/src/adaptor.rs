//! Adaptor signatures for MuSig2 (BIP327-compatible).
//!
//! Adaptor signatures allow creating signatures that are "encrypted"
//! to a point `T = t * G`, and can only be completed by someone who knows
//! the discrete log `t`.

use crate::error::{MusigError, Result};
use crate::key_agg::KeyAggContext;
use crate::nonce::{compute_nonce_coeff_from_aggnonce, AggregatedNonce, PublicNonce, SecretNonce};
use crate::signing::{
    compute_effective_nonce, compute_partial_sig, point_add_opt, reduce_mod_n, scalar_add,
    scalar_mul, scalar_negate, PartialSignature, SchnorrSignature,
};
use crate::tagged_hash::challenge_hash;
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use std::collections::HashSet;
use zeroize::Zeroize;

/// An adaptor signature that can be completed with a secret `t` (where `T = t * G`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptorSignature {
    /// R'.x = (R + T).x (32 bytes)
    pub r_prime: [u8; 32],
    /// s' (adapted signature scalar)
    pub s_prime: [u8; 32],
    /// The adaptor point T (33 bytes compressed)
    pub adaptor_point: [u8; 33],
    /// Whether `R' = R + T` had odd Y coordinate (determines `s = s' - t` vs `s = s' + t`)
    r_prime_odd: bool,
}

impl AdaptorSignature {
    /// Construct an `AdaptorSignature` explicitly.
    pub fn new(
        r_prime: [u8; 32],
        s_prime: [u8; 32],
        adaptor_point: [u8; 33],
        r_prime_odd: bool,
    ) -> Self {
        Self {
            r_prime,
            s_prime,
            adaptor_point,
            r_prime_odd,
        }
    }

    /// Whether `R' = R + T` had odd Y coordinate.
    pub fn r_prime_is_odd(&self) -> bool {
        self.r_prime_odd
    }

    /// Serialize to compact bytes (97 bytes; does not include `r_prime_odd` bit).
    ///
    /// Prefer [`Self::to_bytes_with_parity`] (98 bytes) when round-tripping across
    /// the wire before calling [`Self::complete`].
    pub fn to_bytes(&self) -> [u8; 97] {
        let mut bytes = [0u8; 97];
        bytes[..32].copy_from_slice(&self.r_prime);
        bytes[32..64].copy_from_slice(&self.s_prime);
        bytes[64..].copy_from_slice(&self.adaptor_point);
        bytes
    }

    /// Serialize to bytes including the `R'` parity byte (98 bytes).
    pub fn to_bytes_with_parity(&self) -> [u8; 98] {
        let mut bytes = [0u8; 98];
        bytes[0] = if self.r_prime_odd { 0x03 } else { 0x02 };
        bytes[1..33].copy_from_slice(&self.r_prime);
        bytes[33..65].copy_from_slice(&self.s_prime);
        bytes[65..].copy_from_slice(&self.adaptor_point);
        bytes
    }

    /// Parse from 97-byte legacy format (assumes even `R'`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 97 {
            return Err(MusigError::InvalidAdaptorSig(format!(
                "Expected 97 bytes, got {}",
                bytes.len()
            )));
        }

        let mut r_prime = [0u8; 32];
        let mut s_prime = [0u8; 32];
        let mut adaptor_point = [0u8; 33];

        r_prime.copy_from_slice(&bytes[..32]);
        s_prime.copy_from_slice(&bytes[32..64]);
        adaptor_point.copy_from_slice(&bytes[64..]);

        Ok(Self {
            r_prime,
            s_prime,
            adaptor_point,
            r_prime_odd: false,
        })
    }

    /// Parse from 98-byte format including `R'` parity prefix (`0x02` even / `0x03` odd).
    pub fn from_bytes_with_parity(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 98 {
            return Err(MusigError::InvalidAdaptorSig(format!(
                "Expected 98 bytes, got {}",
                bytes.len()
            )));
        }

        let r_prime_odd = match bytes[0] {
            0x02 => false,
            0x03 => true,
            other => {
                return Err(MusigError::InvalidAdaptorSig(format!(
                    "Invalid R' parity prefix: 0x{:02x}",
                    other
                )))
            }
        };

        let mut r_prime = [0u8; 32];
        let mut s_prime = [0u8; 32];
        let mut adaptor_point = [0u8; 33];

        r_prime.copy_from_slice(&bytes[1..33]);
        s_prime.copy_from_slice(&bytes[33..65]);
        adaptor_point.copy_from_slice(&bytes[65..]);

        PublicKey::from_slice(&adaptor_point)
            .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

        Ok(Self {
            r_prime,
            s_prime,
            adaptor_point,
            r_prime_odd,
        })
    }

    /// Serialize to hex (97-byte format).
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Parse from hex (supports both 97-byte and 98-byte formats).
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str).map_err(|e| MusigError::HexError(e.to_string()))?;
        if bytes.len() == 98 {
            Self::from_bytes_with_parity(&bytes)
        } else {
            Self::from_bytes(&bytes)
        }
    }

    /// Verify that this adaptor signature is valid for `agg_pubkey_xonly` and `msg`.
    ///
    /// Checks `s' * G + g_r * T == R'_even + e * Q_even` where `g_r = -1` if `r_prime_odd` else `+1`.
    pub fn verify(&self, agg_pubkey_xonly: &[u8; 32], msg: &[u8; 32]) -> Result<bool> {
        verify_adaptor_signature(self, agg_pubkey_xonly, msg)
    }

    /// Complete the adaptor signature with the adaptor secret `t` (where `T = t * G`).
    ///
    /// Computes `s = s' + t` if `R'` has even Y, or `s = s' - t` if `R'` has odd Y,
    /// guaranteeing the resulting signature passes BIP340 Schnorr verification.
    pub fn complete(&self, adaptor_secret: &[u8; 32]) -> Result<SchnorrSignature> {
        let mut sk_t = SecretKey::from_slice(adaptor_secret)
            .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

        // Verify adaptor_secret * G == adaptor_point
        let expected_t = PublicKey::from_secret_key(SECP256K1, &sk_t);
        let expected_bytes = expected_t.serialize();
        if expected_bytes != self.adaptor_point {
            sk_t.non_secure_erase();
            return Err(MusigError::InvalidAdaptorSig(
                "Adaptor secret does not match adaptor point".into(),
            ));
        }

        let mut t_term = if self.r_prime_odd {
            let mut neg = sk_t.negate();
            let b = neg.secret_bytes();
            neg.non_secure_erase();
            b
        } else {
            *adaptor_secret
        };
        sk_t.non_secure_erase();

        let s = scalar_add(&self.s_prime, &t_term)?;
        t_term.zeroize();

        Ok(SchnorrSignature { r: self.r_prime, s })
    }

    /// Extract the adaptor secret `t` from a completed BIP340 signature.
    ///
    /// Checks both `s - s'` and `s' - s` against `self.adaptor_point` so extraction
    /// succeeds regardless of `R'` parity and validates `t * G == T`.
    pub fn extract_secret(&self, final_sig: &SchnorrSignature) -> Result<[u8; 32]> {
        if final_sig.r != self.r_prime {
            return Err(MusigError::InvalidAdaptorSig(
                "Completed signature R does not match adaptor R'".into(),
            ));
        }

        let neg_s_prime = scalar_negate(&self.s_prime)?;
        let candidate = scalar_add(&final_sig.s, &neg_s_prime)?;

        let mut sk_cand = SecretKey::from_slice(&candidate)
            .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;
        let pk_cand = PublicKey::from_secret_key(SECP256K1, &sk_cand);
        if pk_cand.serialize() == self.adaptor_point {
            sk_cand.non_secure_erase();
            return Ok(candidate);
        }

        let mut sk_neg = sk_cand.negate();
        sk_cand.non_secure_erase();
        let pk_neg = PublicKey::from_secret_key(SECP256K1, &sk_neg);
        if pk_neg.serialize() == self.adaptor_point {
            let out = sk_neg.secret_bytes();
            sk_neg.non_secure_erase();
            return Ok(out);
        }
        sk_neg.non_secure_erase();

        Err(MusigError::InvalidAdaptorSig(
            "Extracted scalar does not match adaptor point".into(),
        ))
    }
}

/// Verify an adaptor signature against an x-only aggregate public key and 32-byte message.
pub fn verify_adaptor_signature(
    adaptor_sig: &AdaptorSignature,
    agg_pubkey_xonly: &[u8; 32],
    msg: &[u8; 32],
) -> Result<bool> {
    let t_point = PublicKey::from_slice(&adaptor_sig.adaptor_point)
        .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

    let mut q_comp = [0u8; 33];
    q_comp[0] = 0x02;
    q_comp[1..].copy_from_slice(agg_pubkey_xonly);
    let q_even = match PublicKey::from_slice(&q_comp) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };

    let mut r_prime_comp = [0u8; 33];
    r_prime_comp[0] = 0x02;
    r_prime_comp[1..].copy_from_slice(&adaptor_sig.r_prime);
    let r_prime_even = match PublicKey::from_slice(&r_prime_comp) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };

    let e = reduce_mod_n(&challenge_hash(&adaptor_sig.r_prime, agg_pubkey_xonly, msg));

    // LHS = s' * G + g_r * T
    let s_prime_pt = if adaptor_sig.s_prime.iter().all(|&b| b == 0) {
        None
    } else {
        let mut sk = match SecretKey::from_slice(&adaptor_sig.s_prime) {
            Ok(k) => k,
            Err(_) => return Ok(false),
        };
        let pt = PublicKey::from_secret_key(SECP256K1, &sk);
        sk.non_secure_erase();
        Some(pt)
    };
    let g_r_t = if adaptor_sig.r_prime_odd {
        t_point.negate(SECP256K1)
    } else {
        t_point
    };
    let lhs = point_add_opt(s_prime_pt, Some(g_r_t));

    // RHS = R'_even + e * Q_even
    let e_q = if e.iter().all(|&b| b == 0) {
        None
    } else {
        let mut e_sk = SecretKey::from_slice(&e)
            .map_err(|err| MusigError::InvalidAdaptorSig(err.to_string()))?;
        let pt = q_even
            .mul_tweak(SECP256K1, &e_sk.into())
            .map_err(|err| MusigError::InvalidAdaptorSig(err.to_string()))?;
        e_sk.non_secure_erase();
        Some(pt)
    };
    let rhs = point_add_opt(Some(r_prime_even), e_q);

    Ok(lhs == rhs)
}

/// Create an adaptor partial signature encrypted to `adaptor_point` `T`.
#[allow(clippy::too_many_arguments)]
pub fn create_adaptor_partial_signature(
    secret_nonce: &mut SecretNonce,
    secret_key: &[u8; 32],
    key_agg: &KeyAggContext,
    agg_nonce: &AggregatedNonce,
    public_nonces: &[PublicNonce],
    adaptor_point: &[u8; 33],
    msg: &[u8; 32],
    signer_index: usize,
) -> Result<PartialSignature> {
    let t_point = PublicKey::from_slice(adaptor_point)
        .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

    let r_point = PublicKey::from_slice(&agg_nonce.agg_r)
        .map_err(|e| MusigError::InvalidNonce(e.to_string()))?;

    let r_prime = r_point
        .combine(&t_point)
        .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

    let (r_prime_xonly, r_prime_parity) = r_prime.x_only_public_key();
    let mut r_prime_bytes = [0u8; 32];
    r_prime_bytes.copy_from_slice(&r_prime_xonly.serialize());

    let mut k1 = *secret_nonce.k1()?;
    let mut k2 = *secret_nonce.k2()?;
    secret_nonce.mark_used();

    let aggnonce = if public_nonces.is_empty() {
        agg_nonce.to_aggnonce_bytes()
    } else {
        AggregatedNonce::aggregate_raw(public_nonces)?
    };
    let b = compute_nonce_coeff_from_aggnonce(&aggnonce, key_agg.xonly_pubkey(), msg);

    let negate_nonce = r_prime_parity == secp256k1::Parity::Odd;
    let mut k = match compute_effective_nonce(&k1, &k2, &b, negate_nonce) {
        Ok(val) => val,
        Err(err) => {
            k1.zeroize();
            k2.zeroize();
            return Err(err);
        }
    };
    k1.zeroize();
    k2.zeroize();

    let e = reduce_mod_n(&challenge_hash(&r_prime_bytes, key_agg.xonly_pubkey(), msg));

    let coeff = match key_agg.coefficient(signer_index) {
        Some(c) => *c,
        None => {
            k.zeroize();
            return Err(MusigError::InvalidSessionState(format!(
                "No coefficient for signer {}",
                signer_index
            )));
        }
    };

    let negate_key = key_agg.parity() ^ key_agg.gacc();
    let s = compute_partial_sig(&k, &e, &coeff, secret_key, negate_key);
    k.zeroize();

    Ok(PartialSignature {
        s: s?,
        signer_index,
    })
}

/// Aggregate adaptor partial signatures (untweaked keys).
///
/// For tweaked `KeyAggContext` (e.g. Taproot), use [`aggregate_adaptor_signatures_with_msg`].
pub fn aggregate_adaptor_signatures(
    partial_sigs: &[PartialSignature],
    agg_nonce: &AggregatedNonce,
    adaptor_point: &[u8; 33],
    key_agg: &KeyAggContext,
) -> Result<AdaptorSignature> {
    if let Some(tacc) = key_agg.tweak_acc() {
        if !tacc.iter().all(|&b| b == 0) {
            return Err(MusigError::InvalidAdaptorSig(
                "Tweaked KeyAggContext requires aggregate_adaptor_signatures_with_msg".into(),
            ));
        }
    }
    aggregate_adaptor_signatures_internal(partial_sigs, agg_nonce, adaptor_point, key_agg, None)
}

/// Aggregate adaptor partial signatures supporting both untweaked and tweaked keys.
pub fn aggregate_adaptor_signatures_with_msg(
    partial_sigs: &[PartialSignature],
    agg_nonce: &AggregatedNonce,
    adaptor_point: &[u8; 33],
    key_agg: &KeyAggContext,
    msg: &[u8; 32],
) -> Result<AdaptorSignature> {
    aggregate_adaptor_signatures_internal(
        partial_sigs,
        agg_nonce,
        adaptor_point,
        key_agg,
        Some(msg),
    )
}

fn aggregate_adaptor_signatures_internal(
    partial_sigs: &[PartialSignature],
    agg_nonce: &AggregatedNonce,
    adaptor_point: &[u8; 33],
    key_agg: &KeyAggContext,
    msg: Option<&[u8; 32]>,
) -> Result<AdaptorSignature> {
    if partial_sigs.len() != key_agg.num_signers() {
        return Err(MusigError::InvalidSignature(format!(
            "Expected {} partial signatures, got {}",
            key_agg.num_signers(),
            partial_sigs.len()
        )));
    }

    let r_point = PublicKey::from_slice(&agg_nonce.agg_r)
        .map_err(|e| MusigError::InvalidNonce(e.to_string()))?;
    let t_point = PublicKey::from_slice(adaptor_point)
        .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

    let r_prime = r_point
        .combine(&t_point)
        .map_err(|e| MusigError::InvalidAdaptorSig(e.to_string()))?;

    let (r_prime_xonly, r_prime_parity) = r_prime.x_only_public_key();
    let mut r_prime_bytes = [0u8; 32];
    r_prime_bytes.copy_from_slice(&r_prime_xonly.serialize());

    let mut seen = HashSet::with_capacity(partial_sigs.len());
    let mut s_sum = [0u8; 32];
    for partial in partial_sigs {
        if partial.signer_index >= key_agg.num_signers() {
            return Err(MusigError::InvalidSignature(format!(
                "Signer index {} out of range",
                partial.signer_index
            )));
        }
        if !seen.insert(partial.signer_index) {
            return Err(MusigError::InvalidSignature(format!(
                "Duplicate partial signature from signer {}",
                partial.signer_index
            )));
        }
        s_sum = scalar_add(&s_sum, &partial.s)?;
    }

    if let (Some(tacc), Some(m)) = (key_agg.tweak_acc(), msg) {
        let e = reduce_mod_n(&challenge_hash(&r_prime_bytes, key_agg.xonly_pubkey(), m));
        let mut g_tacc = if key_agg.parity() {
            scalar_negate(tacc)?
        } else {
            *tacc
        };
        let mut tweak_term = scalar_mul(&e, &g_tacc)?;
        s_sum = scalar_add(&s_sum, &tweak_term)?;
        g_tacc.zeroize();
        tweak_term.zeroize();
    }

    Ok(AdaptorSignature {
        r_prime: r_prime_bytes,
        s_prime: s_sum,
        adaptor_point: *adaptor_point,
        r_prime_odd: r_prime_parity == secp256k1::Parity::Odd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::verify_signature;
    use rustywallet_keys::prelude::PrivateKey;

    #[test]
    fn test_adaptor_signature_serialization() {
        let sk = PrivateKey::random();
        let adaptor_point = sk.public_key().to_compressed();
        let adaptor = AdaptorSignature::new([1u8; 32], [2u8; 32], adaptor_point, false);

        let bytes = adaptor.to_bytes();
        let recovered = AdaptorSignature::from_bytes(&bytes).unwrap();
        assert_eq!(adaptor, recovered);

        let adaptor_odd = AdaptorSignature::new([1u8; 32], [2u8; 32], adaptor_point, true);
        let bytes_p = adaptor_odd.to_bytes_with_parity();
        let recovered_p = AdaptorSignature::from_bytes_with_parity(&bytes_p).unwrap();
        assert_eq!(adaptor_odd, recovered_p);
    }

    #[test]
    fn test_adaptor_end_to_end_both_parities() {
        let mut saw_even = false;
        let mut saw_odd = false;

        for round in 0..32u8 {
            let sk1 = PrivateKey::random();
            let sk2 = PrivateKey::random();
            let pk1 = sk1.public_key().to_compressed();
            let pk2 = sk2.public_key().to_compressed();

            let adaptor_sk = PrivateKey::random();
            let adaptor_point = adaptor_sk.public_key().to_compressed();

            let mut key_agg = KeyAggContext::new(&[pk1, pk2]).unwrap();
            if round % 2 == 1 {
                key_agg.apply_taproot_tweak(None).unwrap();
            }
            let msg = [round.wrapping_add(7); 32];

            let mut nonce1 = SecretNonce::generate(
                &sk1.to_bytes(),
                &pk1,
                key_agg.xonly_pubkey(),
                Some(&msg),
                None,
            )
            .unwrap();
            let mut nonce2 = SecretNonce::generate(
                &sk2.to_bytes(),
                &pk2,
                key_agg.xonly_pubkey(),
                Some(&msg),
                None,
            )
            .unwrap();

            let pub_nonces = vec![
                nonce1.public_nonce().unwrap(),
                nonce2.public_nonce().unwrap(),
            ];
            let agg_nonce =
                AggregatedNonce::aggregate(&pub_nonces, key_agg.xonly_pubkey(), &msg).unwrap();

            let idx1 = key_agg.index_of(&pk1).unwrap();
            let idx2 = key_agg.index_of(&pk2).unwrap();

            let p1 = create_adaptor_partial_signature(
                &mut nonce1,
                &sk1.to_bytes(),
                &key_agg,
                &agg_nonce,
                &pub_nonces,
                &adaptor_point,
                &msg,
                idx1,
            )
            .unwrap();
            let p2 = create_adaptor_partial_signature(
                &mut nonce2,
                &sk2.to_bytes(),
                &key_agg,
                &agg_nonce,
                &pub_nonces,
                &adaptor_point,
                &msg,
                idx2,
            )
            .unwrap();

            let adaptor_sig = aggregate_adaptor_signatures_with_msg(
                &[p1, p2],
                &agg_nonce,
                &adaptor_point,
                &key_agg,
                &msg,
            )
            .unwrap();

            if adaptor_sig.r_prime_is_odd() {
                saw_odd = true;
            } else {
                saw_even = true;
            }

            // Verify adaptor signature before completion
            assert!(adaptor_sig.verify(key_agg.xonly_pubkey(), &msg).unwrap());

            // Round-trip 98-byte serialization
            let restored =
                AdaptorSignature::from_bytes_with_parity(&adaptor_sig.to_bytes_with_parity())
                    .unwrap();

            // Complete and verify full BIP340 Schnorr signature
            let final_sig = restored.complete(&adaptor_sk.to_bytes()).unwrap();
            assert!(verify_signature(&final_sig, key_agg.xonly_pubkey(), &msg).unwrap());

            // Extract secret and verify exact match
            let extracted = restored.extract_secret(&final_sig).unwrap();
            assert_eq!(extracted, adaptor_sk.to_bytes());
        }

        assert!(
            saw_even && saw_odd,
            "Expected both R' parities across 32 rounds"
        );
    }
}
