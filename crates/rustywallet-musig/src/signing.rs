//! MuSig2 signing operations (BIP327).
//!
//! Implements partial signature creation, verification, and aggregation.

use crate::error::{MusigError, Result};
use crate::key_agg::KeyAggContext;
use crate::nonce::{compute_nonce_coeff_from_aggnonce, AggregatedNonce, PublicNonce, SecretNonce};
use crate::tagged_hash::challenge_hash_slice;
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use std::collections::HashSet;
use zeroize::Zeroize;

/// secp256k1 group order n.
const SECP256K1_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// A partial signature from one signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSignature {
    /// The partial signature scalar (32 bytes, < n)
    pub s: [u8; 32],
    /// Index of the signer in `KeyAggContext`
    pub signer_index: usize,
}

impl PartialSignature {
    /// Create from bytes (32 bytes, validating `< n`).
    pub fn from_bytes(bytes: &[u8], signer_index: usize) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(MusigError::InvalidSignature(format!(
                "Expected 32 bytes, got {}",
                bytes.len()
            )));
        }

        let mut s = [0u8; 32];
        s.copy_from_slice(bytes);

        if s >= SECP256K1_ORDER {
            return Err(MusigError::InvalidSignature(
                "Partial signature scalar >= curve order".into(),
            ));
        }

        Ok(Self { s, signer_index })
    }

    /// Serialize to hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.s)
    }

    /// Parse from hex.
    pub fn from_hex(hex_str: &str, signer_index: usize) -> Result<Self> {
        let bytes = hex::decode(hex_str).map_err(|e| MusigError::HexError(e.to_string()))?;
        Self::from_bytes(&bytes, signer_index)
    }
}

/// A complete Schnorr signature (64 bytes, BIP340).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchnorrSignature {
    /// R.x (32 bytes)
    pub r: [u8; 32],
    /// s (32 bytes)
    pub s: [u8; 32],
}

impl SchnorrSignature {
    /// Create from bytes (64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(MusigError::InvalidSignature(format!(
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
        let bytes = hex::decode(hex_str).map_err(|e| MusigError::HexError(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
}

/// Create a partial signature for a 32-byte message (BIP327 `Sign`).
///
/// # Arguments
/// * `secret_nonce` - The signer's secret nonce (marked used and zeroized)
/// * `secret_key` - The signer's secret key
/// * `key_agg` - Key aggregation context (may be tweaked)
/// * `agg_nonce` - Aggregated nonce from all signers
/// * `public_nonces` - All public nonces (validated against `agg_nonce` if non-empty)
/// * `msg` - Message to sign (32 bytes)
/// * `signer_index` - Index of this signer in `key_agg`
pub fn create_partial_signature(
    secret_nonce: &mut SecretNonce,
    secret_key: &[u8; 32],
    key_agg: &KeyAggContext,
    agg_nonce: &AggregatedNonce,
    public_nonces: &[PublicNonce],
    msg: &[u8; 32],
    signer_index: usize,
) -> Result<PartialSignature> {
    let aggnonce = if public_nonces.is_empty() {
        agg_nonce.to_aggnonce_bytes()
    } else {
        AggregatedNonce::aggregate_raw(public_nonces)?
    };
    let b = compute_nonce_coeff_from_aggnonce(&aggnonce, key_agg.xonly_pubkey(), msg);
    create_partial_signature_internal(
        secret_nonce,
        secret_key,
        key_agg,
        agg_nonce,
        &b,
        msg,
        signer_index,
    )
}

/// Create a partial signature for an arbitrary-length message directly from `AggregatedNonce`
/// (BIP327 `Sign`).
pub fn create_partial_signature_with_aggnonce(
    secret_nonce: &mut SecretNonce,
    secret_key: &[u8; 32],
    key_agg: &KeyAggContext,
    agg_nonce: &AggregatedNonce,
    msg: &[u8],
    signer_index: usize,
) -> Result<PartialSignature> {
    let b = compute_nonce_coeff_from_aggnonce(&agg_nonce.aggnonce, key_agg.xonly_pubkey(), msg);
    create_partial_signature_internal(
        secret_nonce,
        secret_key,
        key_agg,
        agg_nonce,
        &b,
        msg,
        signer_index,
    )
}

fn create_partial_signature_internal(
    secret_nonce: &mut SecretNonce,
    secret_key: &[u8; 32],
    key_agg: &KeyAggContext,
    agg_nonce: &AggregatedNonce,
    b: &[u8; 32],
    msg: &[u8],
    signer_index: usize,
) -> Result<PartialSignature> {
    // Get nonce values (fails if already used)
    let mut k1 = *secret_nonce.k1()?;
    let mut k2 = *secret_nonce.k2()?;

    // Mark nonce as used immediately to prevent reuse even if downstream fails
    secret_nonce.mark_used();

    let coeff = match key_agg.coefficient(signer_index) {
        Some(c) => *c,
        None => {
            k1.zeroize();
            k2.zeroize();
            return Err(MusigError::InvalidSessionState(format!(
                "No coefficient for signer {}",
                signer_index
            )));
        }
    };

    // Effective nonce: k = (k1 + b * k2) * (1 if even_y(R) else -1)
    let mut k = match compute_effective_nonce(&k1, &k2, b, agg_nonce.parity) {
        Ok(val) => val,
        Err(err) => {
            k1.zeroize();
            k2.zeroize();
            return Err(err);
        }
    };
    k1.zeroize();
    k2.zeroize();

    // Challenge e = tagged_hash("BIP0340/challenge", R_x || Q_x || msg) mod n
    let e = reduce_mod_n(&challenge_hash_slice(
        &agg_nonce.agg_r_xonly,
        key_agg.xonly_pubkey(),
        msg,
    ));

    // BIP327: g = -1 if odd_y(Q) else +1; effective key sign is g * gacc
    let negate_key = key_agg.parity() ^ key_agg.gacc();

    // s = (k + e * a * (g * gacc * d)) mod n
    let res = compute_partial_sig(&k, &e, &coeff, secret_key, negate_key);
    k.zeroize();

    Ok(PartialSignature {
        s: res?,
        signer_index,
    })
}

/// Verify a single signer's partial signature (BIP327 `PartialSigVerify`).
///
/// Checks `s_i * G == R_{s,i}' + e * (g * gacc) * a_i * P_i` where
/// `R_{s,i}' = ±(R_{i,1} + b * R_{i,2})` depending on `agg_nonce.parity`.
pub fn verify_partial_signature(
    partial_sig: &PartialSignature,
    public_nonce: &PublicNonce,
    key_agg: &KeyAggContext,
    agg_nonce: &AggregatedNonce,
    msg: &[u8],
) -> Result<bool> {
    if partial_sig.s >= SECP256K1_ORDER {
        return Ok(false);
    }

    let pubkeys = key_agg.pubkeys();
    let pk_bytes = match pubkeys.get(partial_sig.signer_index) {
        Some(pk) => pk,
        None => return Ok(false),
    };
    let coeff = match key_agg.coefficient(partial_sig.signer_index) {
        Some(c) => c,
        None => return Ok(false),
    };

    let b = compute_nonce_coeff_from_aggnonce(&agg_nonce.aggnonce, key_agg.xonly_pubkey(), msg);
    let e = reduce_mod_n(&challenge_hash_slice(
        &agg_nonce.agg_r_xonly,
        key_agg.xonly_pubkey(),
        msg,
    ));

    // R_{s,i} = R_{i,1} + b * R_{i,2}
    let r1 = PublicKey::from_slice(&public_nonce.r1)
        .map_err(|err| MusigError::InvalidNonce(err.to_string()))?;
    let r2 = PublicKey::from_slice(&public_nonce.r2)
        .map_err(|err| MusigError::InvalidNonce(err.to_string()))?;

    let b_r2 = if b.iter().all(|&x| x == 0) {
        None
    } else {
        let mut b_sk =
            SecretKey::from_slice(&b).map_err(|err| MusigError::InvalidNonce(err.to_string()))?;
        let scaled = r2
            .mul_tweak(SECP256K1, &b_sk.into())
            .map_err(|err| MusigError::InvalidNonce(err.to_string()))?;
        b_sk.non_secure_erase();
        Some(scaled)
    };

    let mut r_s = point_add_opt(Some(r1), b_r2);
    if agg_nonce.parity {
        r_s = r_s.map(|p| p.negate(SECP256K1));
    }

    // e_eff = e * a_i * (g * gacc) mod n
    let mut e_eff = scalar_mul(&e, coeff)?;
    if key_agg.parity() ^ key_agg.gacc() {
        e_eff = scalar_negate(&e_eff)?;
    }

    let p_i = PublicKey::from_slice(pk_bytes)
        .map_err(|err| MusigError::InvalidPublicKey(err.to_string()))?;

    let e_p = if e_eff.iter().all(|&x| x == 0) {
        None
    } else {
        let mut e_sk = SecretKey::from_slice(&e_eff)
            .map_err(|err| MusigError::InvalidSignature(err.to_string()))?;
        let scaled = p_i
            .mul_tweak(SECP256K1, &e_sk.into())
            .map_err(|err| MusigError::InvalidSignature(err.to_string()))?;
        e_sk.non_secure_erase();
        Some(scaled)
    };

    let rhs = point_add_opt(r_s, e_p);

    let lhs = if partial_sig.s.iter().all(|&x| x == 0) {
        None
    } else {
        let mut s_sk = SecretKey::from_slice(&partial_sig.s)
            .map_err(|err| MusigError::InvalidSignature(err.to_string()))?;
        let pt = PublicKey::from_secret_key(SECP256K1, &s_sk);
        s_sk.non_secure_erase();
        Some(pt)
    };

    Ok(lhs == rhs)
}

/// Aggregate partial signatures into a complete BIP340 Schnorr signature (BIP327 `PartialSigAgg`).
///
/// Properly incorporates `e * g * tacc` when `key_agg` has been tweaked (e.g., for Taproot).
pub fn aggregate_partial_signatures(
    partial_sigs: &[PartialSignature],
    agg_nonce: &AggregatedNonce,
    key_agg: &KeyAggContext,
) -> Result<SchnorrSignature> {
    aggregate_partial_signatures_internal(partial_sigs, agg_nonce, key_agg, &agg_nonce.challenge)
}

/// Aggregate partial signatures using an explicit message slice (for arbitrary-length messages).
pub fn aggregate_partial_signatures_with_msg(
    partial_sigs: &[PartialSignature],
    agg_nonce: &AggregatedNonce,
    key_agg: &KeyAggContext,
    msg: &[u8],
) -> Result<SchnorrSignature> {
    let e = reduce_mod_n(&challenge_hash_slice(
        &agg_nonce.agg_r_xonly,
        key_agg.xonly_pubkey(),
        msg,
    ));
    aggregate_partial_signatures_internal(partial_sigs, agg_nonce, key_agg, &e)
}

fn aggregate_partial_signatures_internal(
    partial_sigs: &[PartialSignature],
    agg_nonce: &AggregatedNonce,
    key_agg: &KeyAggContext,
    e: &[u8; 32],
) -> Result<SchnorrSignature> {
    if partial_sigs.len() != key_agg.num_signers() {
        return Err(MusigError::InvalidSignature(format!(
            "Expected {} partial signatures, got {}",
            key_agg.num_signers(),
            partial_sigs.len()
        )));
    }

    // Reject out-of-bounds or duplicate signer indices and invalid scalars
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
        if partial.s >= SECP256K1_ORDER {
            return Err(MusigError::InvalidSignature(
                "Partial signature scalar >= curve order".into(),
            ));
        }
        s_sum = scalar_add(&s_sum, &partial.s)?;
    }

    // BIP327: s = (sum(s_i) + e * g * tacc) mod n, where g = -1 if odd_y(Q) else +1
    if let Some(tacc) = key_agg.tweak_acc() {
        let mut g_tacc = if key_agg.parity() {
            scalar_negate(tacc)?
        } else {
            *tacc
        };
        let mut tweak_term = scalar_mul(e, &g_tacc)?;
        s_sum = scalar_add(&s_sum, &tweak_term)?;
        g_tacc.zeroize();
        tweak_term.zeroize();
    }

    Ok(SchnorrSignature {
        r: agg_nonce.agg_r_xonly,
        s: s_sum,
    })
}

/// Verify a complete BIP340 Schnorr signature for a 32-byte message.
pub fn verify_signature(
    signature: &SchnorrSignature,
    pubkey: &[u8; 32],
    msg: &[u8; 32],
) -> Result<bool> {
    use secp256k1::{schnorr::Signature, Message, XOnlyPublicKey};

    let xonly_pk = XOnlyPublicKey::from_slice(pubkey)
        .map_err(|e| MusigError::InvalidPublicKey(e.to_string()))?;

    let sig = Signature::from_slice(&signature.to_bytes())
        .map_err(|e| MusigError::InvalidSignature(e.to_string()))?;

    let message = Message::from_digest(*msg);

    Ok(SECP256K1.verify_schnorr(&sig, &message, &xonly_pk).is_ok())
}

/// Verify a BIP340 Schnorr signature over an arbitrary-length message.
pub fn verify_signature_slice(
    signature: &SchnorrSignature,
    pubkey: &[u8; 32],
    msg: &[u8],
) -> Result<bool> {
    if msg.len() == 32 {
        let mut m = [0u8; 32];
        m.copy_from_slice(msg);
        return verify_signature(signature, pubkey, &m);
    }

    if signature.s >= SECP256K1_ORDER {
        return Ok(false);
    }

    // Parse P as even-Y point
    let mut p_comp = [0u8; 33];
    p_comp[0] = 0x02;
    p_comp[1..].copy_from_slice(pubkey);
    let p = match PublicKey::from_slice(&p_comp) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };

    // Parse R as even-Y point
    let mut r_comp = [0u8; 33];
    r_comp[0] = 0x02;
    r_comp[1..].copy_from_slice(&signature.r);
    let r = match PublicKey::from_slice(&r_comp) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };

    let e = reduce_mod_n(&challenge_hash_slice(&signature.r, pubkey, msg));

    let lhs = if signature.s.iter().all(|&b| b == 0) {
        None
    } else {
        let mut s_sk = match SecretKey::from_slice(&signature.s) {
            Ok(sk) => sk,
            Err(_) => return Ok(false),
        };
        let pt = PublicKey::from_secret_key(SECP256K1, &s_sk);
        s_sk.non_secure_erase();
        Some(pt)
    };

    let e_p = if e.iter().all(|&b| b == 0) {
        None
    } else {
        let mut e_sk = SecretKey::from_slice(&e)
            .map_err(|err| MusigError::InvalidSignature(err.to_string()))?;
        let pt = p
            .mul_tweak(SECP256K1, &e_sk.into())
            .map_err(|err| MusigError::InvalidSignature(err.to_string()))?;
        e_sk.non_secure_erase();
        Some(pt)
    };

    let rhs = point_add_opt(Some(r), e_p);
    Ok(lhs == rhs)
}

/// Compute effective nonce k = (k1 + b * k2) * (1 if !negate else -1).
pub(crate) fn compute_effective_nonce(
    k1: &[u8; 32],
    k2: &[u8; 32],
    b: &[u8; 32],
    negate: bool,
) -> Result<[u8; 32]> {
    let mut b_k2 = scalar_mul(b, k2)?;
    let mut k = scalar_add(k1, &b_k2)?;
    b_k2.zeroize();

    if negate {
        let neg = scalar_negate(&k)?;
        k.zeroize();
        k = neg;
    }

    Ok(k)
}

/// Compute partial signature s = k + e * a * (d or -d).
pub(crate) fn compute_partial_sig(
    k: &[u8; 32],
    e: &[u8; 32],
    coeff: &[u8; 32],
    secret_key: &[u8; 32],
    negate_key: bool,
) -> Result<[u8; 32]> {
    let mut d = if negate_key {
        scalar_negate(secret_key)?
    } else {
        *secret_key
    };

    let mut e_a = scalar_mul(e, coeff)?;
    let mut e_a_d = scalar_mul(&e_a, &d)?;
    let res = scalar_add(k, &e_a_d);

    d.zeroize();
    e_a.zeroize();
    e_a_d.zeroize();

    res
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

/// Add two optional secp256k1 points where `None` represents the point at infinity.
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
pub(crate) fn scalar_add(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) {
        return Ok(*b);
    }
    if b.iter().all(|&x| x == 0) {
        return Ok(*a);
    }

    let mut sk_a =
        SecretKey::from_slice(a).map_err(|e| MusigError::InvalidSignature(e.to_string()))?;
    let mut sk_b =
        SecretKey::from_slice(b).map_err(|e| MusigError::InvalidSignature(e.to_string()))?;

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
        .map_err(|e| MusigError::InvalidSignature(e.to_string()))?;
    sk_a.non_secure_erase();
    sk_b.non_secure_erase();

    let out = result.secret_bytes();
    result.non_secure_erase();
    Ok(out)
}

/// Scalar multiplication modulo curve order `n`.
pub(crate) fn scalar_mul(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0) {
        return Ok([0u8; 32]);
    }

    let mut sk_a =
        SecretKey::from_slice(a).map_err(|e| MusigError::InvalidSignature(e.to_string()))?;
    let mut sk_b =
        SecretKey::from_slice(b).map_err(|e| MusigError::InvalidSignature(e.to_string()))?;

    let mut result = sk_a
        .mul_tweak(&sk_b.into())
        .map_err(|e| MusigError::InvalidSignature(e.to_string()))?;
    sk_a.non_secure_erase();
    sk_b.non_secure_erase();

    let out = result.secret_bytes();
    result.non_secure_erase();
    Ok(out)
}

/// Scalar negation modulo curve order `n` (maps 0 to 0).
pub(crate) fn scalar_negate(a: &[u8; 32]) -> Result<[u8; 32]> {
    if a.iter().all(|&x| x == 0) {
        return Ok([0u8; 32]);
    }

    let mut sk =
        SecretKey::from_slice(a).map_err(|e| MusigError::InvalidSignature(e.to_string()))?;
    let mut neg = sk.negate();
    sk.non_secure_erase();

    let out = neg.secret_bytes();
    neg.non_secure_erase();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonce::SecretNonce;
    use rustywallet_keys::prelude::PrivateKey;

    #[test]
    fn test_partial_signature_serialization() {
        let s = [42u8; 32];
        let partial = PartialSignature { s, signer_index: 0 };

        let hex = partial.to_hex();
        let recovered = PartialSignature::from_hex(&hex, 0).unwrap();

        assert_eq!(partial, recovered);
    }

    #[test]
    fn test_schnorr_signature_serialization() {
        let sig = SchnorrSignature {
            r: [1u8; 32],
            s: [2u8; 32],
        };

        let bytes = sig.to_bytes();
        let recovered = SchnorrSignature::from_bytes(&bytes).unwrap();

        assert_eq!(sig, recovered);
    }

    #[test]
    fn test_full_musig2_signing() {
        let sk1 = PrivateKey::random();
        let sk2 = PrivateKey::random();
        let pk1 = sk1.public_key().to_compressed();
        let pk2 = sk2.public_key().to_compressed();

        let key_agg = KeyAggContext::new(&[pk1, pk2]).unwrap();
        let agg_pk = key_agg.xonly_pubkey();
        let msg = [0u8; 32];

        let mut nonce1 =
            SecretNonce::generate(&sk1.to_bytes(), &pk1, agg_pk, Some(&msg), None).unwrap();
        let mut nonce2 =
            SecretNonce::generate(&sk2.to_bytes(), &pk2, agg_pk, Some(&msg), None).unwrap();

        let pub_nonce1 = nonce1.public_nonce().unwrap();
        let pub_nonce2 = nonce2.public_nonce().unwrap();
        let public_nonces = vec![pub_nonce1.clone(), pub_nonce2.clone()];

        let agg_nonce = AggregatedNonce::aggregate(&public_nonces, agg_pk, &msg).unwrap();

        let idx1 = key_agg.index_of(&pk1).unwrap();
        let idx2 = key_agg.index_of(&pk2).unwrap();

        let partial1 = create_partial_signature(
            &mut nonce1,
            &sk1.to_bytes(),
            &key_agg,
            &agg_nonce,
            &public_nonces,
            &msg,
            idx1,
        )
        .unwrap();

        let partial2 = create_partial_signature(
            &mut nonce2,
            &sk2.to_bytes(),
            &key_agg,
            &agg_nonce,
            &public_nonces,
            &msg,
            idx2,
        )
        .unwrap();

        assert!(
            verify_partial_signature(&partial1, &pub_nonce1, &key_agg, &agg_nonce, &msg).unwrap()
        );
        assert!(
            verify_partial_signature(&partial2, &pub_nonce2, &key_agg, &agg_nonce, &msg).unwrap()
        );

        let signature =
            aggregate_partial_signatures(&[partial1, partial2], &agg_nonce, &key_agg).unwrap();

        assert!(verify_signature(&signature, agg_pk, &msg).unwrap());
    }

    #[test]
    fn test_tweaked_taproot_musig2_signing() {
        for i in 0..8u8 {
            let sk1 = PrivateKey::random();
            let sk2 = PrivateKey::random();
            let pk1 = sk1.public_key().to_compressed();
            let pk2 = sk2.public_key().to_compressed();

            let mut key_agg = KeyAggContext::new(&[pk1, pk2]).unwrap();
            // Chain both plain and x-only Taproot tweaks
            key_agg
                .apply_tweak(&[i.wrapping_add(1); 32], false)
                .unwrap();
            key_agg.apply_taproot_tweak(None).unwrap();

            let agg_pk = *key_agg.xonly_pubkey();
            let msg = [i.wrapping_add(0x42); 32];

            let mut nonce1 =
                SecretNonce::generate(&sk1.to_bytes(), &pk1, &agg_pk, Some(&msg), None).unwrap();
            let mut nonce2 =
                SecretNonce::generate(&sk2.to_bytes(), &pk2, &agg_pk, Some(&msg), None).unwrap();

            let pub_nonce1 = nonce1.public_nonce().unwrap();
            let pub_nonce2 = nonce2.public_nonce().unwrap();
            let public_nonces = vec![pub_nonce1.clone(), pub_nonce2.clone()];
            let agg_nonce = AggregatedNonce::aggregate(&public_nonces, &agg_pk, &msg).unwrap();

            let idx1 = key_agg.index_of(&pk1).unwrap();
            let idx2 = key_agg.index_of(&pk2).unwrap();

            let partial1 = create_partial_signature(
                &mut nonce1,
                &sk1.to_bytes(),
                &key_agg,
                &agg_nonce,
                &public_nonces,
                &msg,
                idx1,
            )
            .unwrap();
            let partial2 = create_partial_signature(
                &mut nonce2,
                &sk2.to_bytes(),
                &key_agg,
                &agg_nonce,
                &public_nonces,
                &msg,
                idx2,
            )
            .unwrap();

            assert!(
                verify_partial_signature(&partial1, &pub_nonce1, &key_agg, &agg_nonce, &msg)
                    .unwrap()
            );
            assert!(
                verify_partial_signature(&partial2, &pub_nonce2, &key_agg, &agg_nonce, &msg)
                    .unwrap()
            );

            let sig =
                aggregate_partial_signatures(&[partial1, partial2], &agg_nonce, &key_agg).unwrap();
            assert!(verify_signature(&sig, &agg_pk, &msg).unwrap());
        }
    }

    #[test]
    fn test_nonce_reuse_prevented() {
        let sk = PrivateKey::random();
        let pk = sk.public_key().to_compressed();
        let agg_pk = [0u8; 32];
        let msg = [0u8; 32];

        let mut nonce =
            SecretNonce::generate(&sk.to_bytes(), &pk, &agg_pk, Some(&msg), None).unwrap();
        let pub_nonce = nonce.public_nonce().unwrap();

        let key_agg =
            KeyAggContext::new(&[pk, PrivateKey::random().public_key().to_compressed()]).unwrap();
        let agg_nonce =
            AggregatedNonce::aggregate(&[pub_nonce.clone(), pub_nonce.clone()], &agg_pk, &msg)
                .unwrap();

        let _ = create_partial_signature(
            &mut nonce,
            &sk.to_bytes(),
            &key_agg,
            &agg_nonce,
            &[pub_nonce.clone(), pub_nonce.clone()],
            &msg,
            0,
        );

        let result = create_partial_signature(
            &mut nonce,
            &sk.to_bytes(),
            &key_agg,
            &agg_nonce,
            &[pub_nonce.clone(), pub_nonce],
            &msg,
            0,
        );

        assert!(result.is_err());
    }
}
