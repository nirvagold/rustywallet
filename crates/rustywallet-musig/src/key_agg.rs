//! MuSig2 key aggregation (BIP327).
//!
//! Implements the BIP327 KeyAgg and ApplyTweak algorithms for aggregating
//! multiple public keys into a single aggregate public key.

use crate::error::{MusigError, Result};
use crate::signing::{point_add_opt, reduce_mod_n, scalar_add, scalar_negate};
use crate::tagged_hash::{tagged_hash, KEYAGG_COEFF_TAG, KEYAGG_LIST_TAG, TAPTWEAK_TAG};
use secp256k1::{PublicKey, Scalar, SecretKey, SECP256K1};

/// Maximum number of signers supported.
pub const MAX_SIGNERS: usize = 100;

/// MuSig2 key aggregation context (BIP327).
#[derive(Debug, Clone)]
pub struct KeyAggContext {
    /// Individual public keys (sorted when created via `new`, caller order via `new_unsorted`)
    pubkeys: Vec<PublicKey>,
    /// Current aggregated public key Q
    agg_pk: PublicKey,
    /// X-only aggregated public key (32 bytes)
    agg_pk_xonly: [u8; 32],
    /// Key aggregation coefficients a_i
    coefficients: Vec<[u8; 32]>,
    /// Whether the current aggregated key Q has odd Y coordinate
    parity: bool,
    /// BIP327 parity accumulator: `false` means gacc = +1, `true` means gacc = -1 mod n
    gacc: bool,
    /// BIP327 accumulated tweak scalar tacc (0 if untweaked)
    tacc: [u8; 32],
    /// Whether any tweak has been applied
    has_tweak: bool,
}

impl KeyAggContext {
    /// Create a new key aggregation context from public keys.
    ///
    /// Keys are sorted lexicographically per BIP327 `KeySort`. Duplicate keys
    /// are permitted per BIP327.
    pub fn new(pubkeys: &[[u8; 33]]) -> Result<Self> {
        if pubkeys.len() < 2 {
            return Err(MusigError::NotEnoughKeys {
                need: 2,
                got: pubkeys.len(),
            });
        }
        Self::build(pubkeys, true)
    }

    /// Create a new key aggregation context preserving the caller's exact key order.
    ///
    /// Supports 1 or more keys (including duplicates) per BIP327 `KeyAgg`.
    pub fn new_unsorted(pubkeys: &[[u8; 33]]) -> Result<Self> {
        if pubkeys.is_empty() {
            return Err(MusigError::NotEnoughKeys { need: 1, got: 0 });
        }
        Self::build(pubkeys, false)
    }

    fn build(pubkeys: &[[u8; 33]], sort: bool) -> Result<Self> {
        if pubkeys.len() > MAX_SIGNERS {
            return Err(MusigError::TooManyKeys {
                count: pubkeys.len(),
            });
        }

        let mut parsed_keys: Vec<PublicKey> = pubkeys
            .iter()
            .map(|pk| {
                PublicKey::from_slice(pk).map_err(|e| MusigError::InvalidPublicKey(e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;

        if sort {
            parsed_keys.sort_by_key(|a| a.serialize());
        }

        // Compute L = tagged_hash("KeyAgg list", pk1 || pk2 || ... || pkn)
        let l_hash = compute_l_hash(&parsed_keys);

        // Compute coefficients a_i per BIP327
        let coefficients: Vec<[u8; 32]> = parsed_keys
            .iter()
            .map(|pk| compute_key_agg_coeff(&l_hash, pk, &parsed_keys))
            .collect();

        // Aggregate keys: Q = sum(a_i * P_i)
        let agg_pk = aggregate_keys(&parsed_keys, &coefficients)?;

        // Get x-only representation
        let (xonly, parity) = agg_pk.x_only_public_key();
        let mut agg_pk_xonly = [0u8; 32];
        agg_pk_xonly.copy_from_slice(&xonly.serialize());

        Ok(Self {
            pubkeys: parsed_keys,
            agg_pk,
            agg_pk_xonly,
            coefficients,
            parity: parity == secp256k1::Parity::Odd,
            gacc: false,
            tacc: [0u8; 32],
            has_tweak: false,
        })
    }

    /// Get the aggregated public key (33 bytes compressed).
    pub fn aggregated_pubkey(&self) -> [u8; 33] {
        self.agg_pk.serialize()
    }

    /// Get the x-only aggregated public key (32 bytes).
    pub fn xonly_pubkey(&self) -> &[u8; 32] {
        &self.agg_pk_xonly
    }

    /// Get whether the current aggregated key has odd Y coordinate.
    pub fn parity(&self) -> bool {
        self.parity
    }

    /// Get the BIP327 parity accumulator (`false` = +1, `true` = -1 mod n).
    pub fn gacc(&self) -> bool {
        self.gacc
    }

    /// Get the number of participants.
    pub fn num_signers(&self) -> usize {
        self.pubkeys.len()
    }

    /// Get the coefficient for a specific public key index.
    pub fn coefficient(&self, index: usize) -> Option<&[u8; 32]> {
        self.coefficients.get(index)
    }

    /// Get the public keys in aggregation order.
    pub fn pubkeys(&self) -> Vec<[u8; 33]> {
        self.pubkeys.iter().map(|pk| pk.serialize()).collect()
    }

    /// Find the first index of a public key.
    pub fn index_of(&self, pubkey: &[u8; 33]) -> Option<usize> {
        let pk = PublicKey::from_slice(pubkey).ok()?;
        self.pubkeys.iter().position(|p| p == &pk)
    }

    /// Find all indices of a public key (useful when duplicate keys are present).
    pub fn indices_of(&self, pubkey: &[u8; 33]) -> Vec<usize> {
        match PublicKey::from_slice(pubkey) {
            Ok(pk) => self
                .pubkeys
                .iter()
                .enumerate()
                .filter_map(|(i, p)| if p == &pk { Some(i) } else { None })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Apply a plain or x-only tweak per BIP327 `ApplyTweak`.
    ///
    /// Multiple tweaks can be chained arbitrarily (e.g., BIP32 plain tweak
    /// followed by BIP341 x-only Taproot tweak).
    pub fn apply_tweak(&mut self, tweak: &[u8; 32], is_xonly: bool) -> Result<()> {
        // Validate tweak < curve order n (t == 0 is allowed by BIP327)
        let scalar = Scalar::from_be_bytes(*tweak)
            .map_err(|_| MusigError::InvalidPublicKey("Tweak scalar >= curve order".into()))?;

        // g = -1 if is_xonly && odd_y(Q), else +1
        let negate = is_xonly && self.parity;
        let pk = if negate {
            self.agg_pk.negate(SECP256K1)
        } else {
            self.agg_pk
        };

        // Q' = g * Q + t * G
        let tweaked = if tweak.iter().all(|&b| b == 0) {
            pk
        } else {
            pk.add_exp_tweak(SECP256K1, &scalar)
                .map_err(|e| MusigError::InvalidPublicKey(e.to_string()))?
        };

        // gacc' = g * gacc mod n
        let new_gacc = self.gacc ^ negate;

        // tacc' = (t + g * tacc) mod n
        let g_tacc = if negate {
            scalar_negate(&self.tacc)?
        } else {
            self.tacc
        };
        let new_tacc = scalar_add(tweak, &g_tacc)?;

        // Update state atomically
        self.agg_pk = tweaked;
        let (xonly, parity) = tweaked.x_only_public_key();
        self.agg_pk_xonly.copy_from_slice(&xonly.serialize());
        self.parity = parity == secp256k1::Parity::Odd;
        self.gacc = new_gacc;
        self.tacc = new_tacc;
        self.has_tweak = true;

        Ok(())
    }

    /// Apply a BIP341 Taproot x-only tweak (`tagged_hash("TapTweak", Q_x || merkle_root)`).
    pub fn apply_taproot_tweak(&mut self, merkle_root: Option<&[u8; 32]>) -> Result<()> {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&self.agg_pk_xonly);
        if let Some(root) = merkle_root {
            data.extend_from_slice(root);
        }
        let tweak = tagged_hash(TAPTWEAK_TAG, &data);
        self.apply_tweak(&tweak, true)
    }

    /// Get the accumulated tweak scalar `tacc`, if any tweak was applied.
    pub fn tweak_acc(&self) -> Option<&[u8; 32]> {
        if self.has_tweak {
            Some(&self.tacc)
        } else {
            None
        }
    }
}

/// Compute L = tagged_hash("KeyAgg list", pk1 || pk2 || ... || pkn)
fn compute_l_hash(pubkeys: &[PublicKey]) -> [u8; 32] {
    let mut data = Vec::with_capacity(pubkeys.len() * 33);
    for pk in pubkeys {
        data.extend_from_slice(&pk.serialize());
    }
    tagged_hash(KEYAGG_LIST_TAG, &data)
}

/// Compute key aggregation coefficient for a pubkey per BIP327 `KeyAggCoeffInternal`.
fn compute_key_agg_coeff(
    l_hash: &[u8; 32],
    pubkey: &PublicKey,
    all_pubkeys: &[PublicKey],
) -> [u8; 32] {
    // BIP327 optimization: second unique key gets coefficient 1
    if is_second_unique(pubkey, all_pubkeys) {
        let mut one = [0u8; 32];
        one[31] = 1;
        return one;
    }

    // a_i = int(tagged_hash("KeyAgg coefficient", L || pk_i)) mod n
    let mut data = Vec::with_capacity(32 + 33);
    data.extend_from_slice(l_hash);
    data.extend_from_slice(&pubkey.serialize());
    reduce_mod_n(&tagged_hash(KEYAGG_COEFF_TAG, &data))
}

/// Check if pubkey is the "second" unique pubkey (BIP327 `GetSecondKey`).
fn is_second_unique(pubkey: &PublicKey, all_pubkeys: &[PublicKey]) -> bool {
    let Some(first) = all_pubkeys.first() else {
        return false;
    };
    for pk in all_pubkeys.iter().skip(1) {
        if pk != first {
            return pk == pubkey;
        }
    }
    false
}

/// Aggregate public keys with coefficients: Q = sum(a_i * P_i).
fn aggregate_keys(pubkeys: &[PublicKey], coefficients: &[[u8; 32]]) -> Result<PublicKey> {
    let mut result: Option<PublicKey> = None;

    for (pk, coeff) in pubkeys.iter().zip(coefficients.iter()) {
        if coeff.iter().all(|&b| b == 0) {
            continue;
        }
        let mut sk = SecretKey::from_slice(coeff)
            .map_err(|e| MusigError::InvalidPublicKey(format!("Invalid coefficient: {}", e)))?;
        let tweaked = pk
            .mul_tweak(SECP256K1, &sk.into())
            .map_err(|e| MusigError::InvalidPublicKey(e.to_string()))?;
        sk.non_secure_erase();

        result = point_add_opt(result, Some(tweaked));
    }

    result.ok_or_else(|| {
        MusigError::InvalidPublicKey("Aggregated public key is point at infinity".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::prelude::PrivateKey;

    fn generate_pubkeys(count: usize) -> Vec<[u8; 33]> {
        (0..count)
            .map(|_| PrivateKey::random().public_key().to_compressed())
            .collect()
    }

    #[test]
    fn test_key_agg_2_of_2() {
        let pubkeys = generate_pubkeys(2);
        let ctx = KeyAggContext::new(&pubkeys).unwrap();

        assert_eq!(ctx.num_signers(), 2);
        assert_eq!(ctx.xonly_pubkey().len(), 32);
    }

    #[test]
    fn test_key_agg_deterministic() {
        let pubkeys = generate_pubkeys(3);

        let ctx1 = KeyAggContext::new(&pubkeys).unwrap();
        let ctx2 = KeyAggContext::new(&pubkeys).unwrap();

        assert_eq!(ctx1.aggregated_pubkey(), ctx2.aggregated_pubkey());
    }

    #[test]
    fn test_key_agg_order_independent() {
        let pubkeys = generate_pubkeys(3);
        let mut reversed = pubkeys.clone();
        reversed.reverse();

        let ctx1 = KeyAggContext::new(&pubkeys).unwrap();
        let ctx2 = KeyAggContext::new(&reversed).unwrap();

        assert_eq!(ctx1.aggregated_pubkey(), ctx2.aggregated_pubkey());
    }

    #[test]
    fn test_duplicate_keys_allowed_per_bip327() {
        let pk = PrivateKey::random().public_key().to_compressed();
        let pubkeys = vec![pk, pk];

        let ctx = KeyAggContext::new(&pubkeys).unwrap();
        assert_eq!(ctx.num_signers(), 2);
        assert_eq!(ctx.indices_of(&pk), vec![0, 1]);
    }

    #[test]
    fn test_single_key_rejected_in_new() {
        let pubkeys = generate_pubkeys(1);
        assert!(KeyAggContext::new(&pubkeys).is_err());
        assert!(KeyAggContext::new_unsorted(&pubkeys).is_ok());
    }
}
