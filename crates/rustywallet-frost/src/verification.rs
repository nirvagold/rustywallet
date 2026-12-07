//! Signature verification for FROST.

use crate::aggregation::Signature;
use crate::error::{FrostError, Result};
use crate::keys::GroupPublicKey;
use crate::signing::{compute_challenge, point_add_opt, SECP256K1_ORDER};
use secp256k1::{schnorr, Message, PublicKey, SecretKey, XOnlyPublicKey, SECP256K1};

/// Verify a FROST signature over a 32-byte or arbitrary-length message.
///
/// For 32-byte messages, delegates directly to `secp256k1` BIP340 `verify_schnorr`.
/// For arbitrary-length messages, verifies the exact BIP340 Schnorr equation
/// `s * G == R_even + e * P_even` with `e = tagged_hash("BIP0340/challenge", R_x || P_x || msg)`,
/// matching [`crate::signing::sign`].
pub fn verify(
    signature: &Signature,
    group_public_key: &GroupPublicKey,
    msg: &[u8],
) -> Result<bool> {
    let xonly = group_public_key.to_xonly()?;
    if msg.len() == 32 {
        let mut msg_bytes = [0u8; 32];
        msg_bytes.copy_from_slice(msg);
        return verify_raw(signature, &xonly, &msg_bytes);
    }

    verify_arbitrary_msg(signature, &xonly, msg)
}

/// Verify a signature against raw x-only public key bytes and a 32-byte message (BIP340).
pub fn verify_raw(signature: &Signature, xonly_pubkey: &[u8; 32], msg: &[u8; 32]) -> Result<bool> {
    let xonly_pk = XOnlyPublicKey::from_slice(xonly_pubkey)
        .map_err(|e| FrostError::CryptoError(e.to_string()))?;

    let sig = schnorr::Signature::from_slice(&signature.to_bytes())
        .map_err(|e| FrostError::InvalidSignature(e.to_string()))?;

    let message = Message::from_digest(*msg);

    Ok(SECP256K1.verify_schnorr(&sig, &message, &xonly_pk).is_ok())
}

fn verify_arbitrary_msg(
    signature: &Signature,
    xonly_pubkey: &[u8; 32],
    msg: &[u8],
) -> Result<bool> {
    if signature.s >= SECP256K1_ORDER {
        return Ok(false);
    }

    let mut p_comp = [0u8; 33];
    p_comp[0] = 0x02;
    p_comp[1..].copy_from_slice(xonly_pubkey);
    let p_even = match PublicKey::from_slice(&p_comp) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };

    let mut r_comp = [0u8; 33];
    r_comp[0] = 0x02;
    r_comp[1..].copy_from_slice(&signature.r);
    let r_even = match PublicKey::from_slice(&r_comp) {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };

    let e = compute_challenge(&signature.r, xonly_pubkey, msg);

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
        let mut e_sk =
            SecretKey::from_slice(&e).map_err(|err| FrostError::CryptoError(err.to_string()))?;
        let pt = p_even
            .mul_tweak(SECP256K1, &e_sk.into())
            .map_err(|err| FrostError::CryptoError(err.to_string()))?;
        e_sk.non_secure_erase();
        Some(pt)
    };

    let rhs = point_add_opt(Some(r_even), e_p);
    Ok(lhs == rhs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    #[test]
    fn test_verify_valid_signature() {
        let sk = SecretKey::new(&mut rand::rngs::OsRng);
        let keypair = secp256k1::Keypair::from_secret_key(SECP256K1, &sk);

        let msg = [0u8; 32];
        let message = Message::from_digest(msg);
        let sig = SECP256K1.sign_schnorr(&message, &keypair);

        let signature = Signature::from_bytes(&sig.serialize()).unwrap();
        let gpk = GroupPublicKey::from_secret(&sk.secret_bytes()).unwrap();

        let valid = verify(&signature, &gpk, &msg).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_verify_invalid_signature() {
        let sk = SecretKey::new(&mut rand::rngs::OsRng);
        let gpk = GroupPublicKey::from_secret(&sk.secret_bytes()).unwrap();

        let signature = Signature {
            r: [0u8; 32],
            s: [0u8; 32],
        };

        let msg = [0u8; 32];
        let valid = verify(&signature, &gpk, &msg).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_verify_raw() {
        let sk = SecretKey::new(&mut rand::rngs::OsRng);
        let keypair = secp256k1::Keypair::from_secret_key(SECP256K1, &sk);
        let (xonly, _parity) = keypair.x_only_public_key();

        let msg = [42u8; 32];
        let message = Message::from_digest(msg);
        let sig = SECP256K1.sign_schnorr(&message, &keypair);

        let signature = Signature::from_bytes(&sig.serialize()).unwrap();

        let valid = verify_raw(&signature, &xonly.serialize(), &msg).unwrap();
        assert!(valid);
    }
}
