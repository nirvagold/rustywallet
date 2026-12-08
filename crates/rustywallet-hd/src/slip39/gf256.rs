//! GF(256) arithmetic and SLIP-0039 Shamir Secret Sharing primitives.
//!
//! Uses the Rijndael irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11b`),
//! stores the secret at `x = 255` (`SECRET_INDEX`) and the HMAC-SHA256 digest
//! share at `x = 254` (`DIGEST_INDEX`) whenever `threshold >= 2`.

use super::{
    DIGEST_INDEX, DIGEST_LENGTH_BYTES, MAX_SECRET_LENGTH_BYTES, MAX_SHARES,
    MIN_SECRET_LENGTH_BYTES, SECRET_INDEX,
};
use crate::error::HdError;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Raw Shamir share `(x, y)` in GF(256).
#[derive(Clone)]
pub(crate) struct RawShare {
    pub(crate) x: u8,
    pub(crate) data: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RawShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawShare")
            .field("x", &self.x)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Constant-time multiplication in GF(256) modulo `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
#[inline]
pub(crate) fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        let mask = (b & 1).wrapping_neg();
        result ^= a & mask;
        let hi_mask = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & hi_mask);
        b >>= 1;
    }
    result
}

/// Constant-time multiplicative inverse in GF(256) via Fermat's little theorem (`a^254`).
/// Returns `0` for `a == 0`.
#[inline]
pub(crate) fn gf256_inv(a: u8) -> u8 {
    let mut result = a;
    for _ in 0..6 {
        result = gf256_mul(result, result);
        result = gf256_mul(result, a);
    }
    gf256_mul(result, result)
}

/// Lagrange interpolation in GF(256) evaluated at `x`.
pub(crate) fn interpolate(x: u8, shares: &[RawShare]) -> Result<Zeroizing<Vec<u8>>, HdError> {
    if shares.is_empty() {
        return Err(HdError::InsufficientSlip39Shares { needed: 1, have: 0 });
    }

    let expected_len = shares[0].data.len();
    let mut seen_x = [false; 256];
    for share in shares {
        if share.data.len() != expected_len {
            return Err(HdError::Slip39ShareLengthMismatch);
        }
        if seen_x[usize::from(share.x)] {
            return Err(HdError::DuplicateSlip39ShareIndex(share.x));
        }
        seen_x[usize::from(share.x)] = true;
    }

    // If `x` is already one of the supplied coordinates, return its value directly.
    if let Some(existing) = shares.iter().find(|s| s.x == x) {
        return Ok(Zeroizing::new(existing.data.to_vec()));
    }

    let mut result = Zeroizing::new(vec![0u8; expected_len]);

    for (i, share_i) in shares.iter().enumerate() {
        // Compute Lagrange basis polynomial L_i(x) = prod_{j != i} (x ^ x_j) / (x_i ^ x_j)
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, share_j) in shares.iter().enumerate() {
            if i != j {
                num = gf256_mul(num, x ^ share_j.x);
                den = gf256_mul(den, share_i.x ^ share_j.x);
            }
        }
        let basis = gf256_mul(num, gf256_inv(den));

        for (out_byte, &share_byte) in result.iter_mut().zip(share_i.data.iter()) {
            *out_byte ^= gf256_mul(share_byte, basis);
        }
    }

    Ok(result)
}

/// Compute the 4-byte SLIP-0039 digest: `HMAC-SHA256(key = random_data, msg = shared_secret)[..4]`.
pub(crate) fn create_digest(
    random_data: &[u8],
    shared_secret: &[u8],
) -> Result<[u8; DIGEST_LENGTH_BYTES], HdError> {
    let mut mac = HmacSha256::new_from_slice(random_data).map_err(|_| HdError::DerivationFailed)?;
    mac.update(shared_secret);
    let tag = mac.finalize().into_bytes();
    let mut digest = [0u8; DIGEST_LENGTH_BYTES];
    digest.copy_from_slice(&tag[..DIGEST_LENGTH_BYTES]);
    Ok(digest)
}

/// Split `shared_secret` into `share_count` SLIP-0039 shares with `threshold`.
pub(crate) fn split_secret(
    threshold: u8,
    share_count: u8,
    shared_secret: &[u8],
) -> Result<Vec<RawShare>, HdError> {
    if threshold == 0 {
        return Err(HdError::InvalidSlip39Threshold(threshold));
    }
    if share_count == 0 || share_count > MAX_SHARES {
        return Err(HdError::InvalidSlip39ShareCount(share_count));
    }
    if threshold > share_count {
        return Err(HdError::InvalidSlip39Threshold(threshold));
    }
    if shared_secret.len() < MIN_SECRET_LENGTH_BYTES
        || shared_secret.len() % 2 != 0
        || shared_secret.len() > MAX_SECRET_LENGTH_BYTES
    {
        return Err(HdError::InvalidSlip39SecretLength(shared_secret.len()));
    }

    // Threshold 1: no digest share; every share directly holds the secret.
    if threshold == 1 {
        return Ok((0..share_count)
            .map(|i| RawShare {
                x: i,
                data: Zeroizing::new(shared_secret.to_vec()),
            })
            .collect());
    }

    let secret_len = shared_secret.len();
    let random_share_count = usize::from(threshold - 2);
    let mut shares = Vec::with_capacity(usize::from(share_count));

    for i in 0..random_share_count {
        let mut buf = Zeroizing::new(vec![0u8; secret_len]);
        getrandom::getrandom(&mut buf).map_err(|_| HdError::RandomGenerationFailed)?;
        shares.push(RawShare {
            x: i as u8,
            data: buf,
        });
    }

    let mut random_part = Zeroizing::new(vec![0u8; secret_len - DIGEST_LENGTH_BYTES]);
    getrandom::getrandom(&mut random_part).map_err(|_| HdError::RandomGenerationFailed)?;
    let digest = create_digest(&random_part, shared_secret)?;

    let mut digest_share_bytes = Zeroizing::new(Vec::with_capacity(secret_len));
    digest_share_bytes.extend_from_slice(&digest);
    digest_share_bytes.extend_from_slice(&random_part);

    let mut base_shares = Vec::with_capacity(random_share_count + 2);
    base_shares.extend(shares.iter().cloned());
    base_shares.push(RawShare {
        x: DIGEST_INDEX,
        data: digest_share_bytes,
    });
    base_shares.push(RawShare {
        x: SECRET_INDEX,
        data: Zeroizing::new(shared_secret.to_vec()),
    });

    for i in (random_share_count as u8)..share_count {
        let value = interpolate(i, &base_shares)?;
        shares.push(RawShare { x: i, data: value });
    }

    Ok(shares)
}

/// Recover the shared secret from `threshold` shares and verify the digest when `threshold >= 2`.
pub(crate) fn recover_secret(
    threshold: u8,
    shares: &[RawShare],
) -> Result<Zeroizing<Vec<u8>>, HdError> {
    if threshold == 0 {
        return Err(HdError::InvalidSlip39Threshold(threshold));
    }
    if shares.len() != usize::from(threshold) {
        return Err(HdError::InsufficientSlip39Shares {
            needed: usize::from(threshold),
            have: shares.len(),
        });
    }
    let secret_len = shares[0].data.len();
    if secret_len < MIN_SECRET_LENGTH_BYTES
        || secret_len % 2 != 0
        || secret_len > MAX_SECRET_LENGTH_BYTES
    {
        return Err(HdError::InvalidSlip39SecretLength(secret_len));
    }

    if threshold == 1 {
        return Ok(Zeroizing::new(shares[0].data.to_vec()));
    }

    let shared_secret = interpolate(SECRET_INDEX, shares)?;
    let digest_share = interpolate(DIGEST_INDEX, shares)?;

    let digest = &digest_share[..DIGEST_LENGTH_BYTES];
    let random_part = &digest_share[DIGEST_LENGTH_BYTES..];
    let expected = create_digest(random_part, &shared_secret)?;

    if !bool::from(digest.ct_eq(&expected)) {
        return Err(HdError::InvalidSlip39Digest);
    }

    Ok(shared_secret)
}
