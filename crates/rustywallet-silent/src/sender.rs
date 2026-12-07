//! Silent Payment output creation for senders (BIP352).

use crate::address::SilentPaymentAddress;
use crate::error::{Result, SilentPaymentError};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// BIP352 inputs tag.
pub(crate) const INPUTS_TAG: &[u8] = b"BIP0352/Inputs";

/// BIP352 shared secret tag.
pub(crate) const SHARED_SECRET_TAG: &[u8] = b"BIP0352/SharedSecret";

/// Input signing key with Taproot parity handling metadata per BIP352.
#[derive(Clone, ZeroizeOnDrop)]
pub struct InputKey {
    /// 32-byte input private key
    pub secret_key: [u8; 32],
    /// If `true` (P2TR key-path input), negate `secret_key` when its public key has odd Y per BIP352
    #[zeroize(skip)]
    pub is_taproot: bool,
}

impl InputKey {
    /// Standard (P2WPKH / P2PKH / P2SH-P2WPKH) input private key.
    pub fn standard(secret_key: [u8; 32]) -> Self {
        Self {
            secret_key,
            is_taproot: false,
        }
    }

    /// Taproot (P2TR) input private key (even-Y normalized per BIP352).
    pub fn taproot(secret_key: [u8; 32]) -> Self {
        Self {
            secret_key,
            is_taproot: true,
        }
    }
}

/// Output for a Silent Payment recipient.
#[derive(Debug, Clone)]
pub struct SilentPaymentOutput {
    /// Output public key (x-only, 32 bytes)
    pub output_pubkey: [u8; 32],
    /// Recipient address (for reference)
    pub recipient: SilentPaymentAddress,
    /// Output counter `k` within this recipient's `B_scan` group
    pub output_index: u32,
}

/// Compute a BIP340/BIP352 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub(crate) fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}

/// Find the lexicographically smallest serialized 36-byte outpoint (`txid_bytes || vout_le`)
/// per BIP352.
pub(crate) fn smallest_outpoint_bytes(outpoints: &[([u8; 32], u32)]) -> Result<[u8; 36]> {
    if outpoints.is_empty() {
        return Err(SilentPaymentError::NoInputs);
    }

    let mut best: Option<[u8; 36]> = None;
    for &(txid, vout) in outpoints {
        let mut buf = [0u8; 36];
        buf[..32].copy_from_slice(&txid);
        buf[32..36].copy_from_slice(&vout.to_le_bytes());
        best = match best {
            None => Some(buf),
            Some(cur) if buf < cur => Some(buf),
            Some(cur) => Some(cur),
        };
    }

    best.ok_or(SilentPaymentError::NoInputs)
}

/// Compute BIP352 input hash: `tagged_hash("BIP0352/Inputs", smallest_outpoint_36 || A_sum)`.
pub(crate) fn compute_input_hash_from_a_sum(
    outpoints: &[([u8; 32], u32)],
    a_sum: &[u8; 33],
) -> Result<[u8; 32]> {
    let smallest = smallest_outpoint_bytes(outpoints)?;
    let mut data = [0u8; 69];
    data[..36].copy_from_slice(&smallest);
    data[36..69].copy_from_slice(a_sum);
    Ok(tagged_hash(INPUTS_TAG, &data))
}

/// Compute BIP352 output tweak: `tagged_hash("BIP0352/SharedSecret", serP(ecdh_shared_secret) || ser32(k))`.
pub(crate) fn compute_output_tweak(shared_secret: &[u8; 33], k: u32) -> [u8; 32] {
    let mut data = [0u8; 37];
    data[..33].copy_from_slice(shared_secret);
    data[33..37].copy_from_slice(&k.to_be_bytes());
    tagged_hash(SHARED_SECRET_TAG, &data)
}

/// Create Silent Payment outputs for recipients per BIP352.
///
/// Recipients sharing the same `B_scan` are automatically grouped and assigned
/// incrementing output counters `k = 0, 1, 2, ...` per BIP352.
pub fn create_outputs(
    sender_privkeys: &[[u8; 32]],
    outpoints: &[([u8; 32], u32)],
    recipients: &[SilentPaymentAddress],
) -> Result<Vec<SilentPaymentOutput>> {
    let inputs: Vec<InputKey> = sender_privkeys
        .iter()
        .map(|&sk| InputKey::standard(sk))
        .collect();
    create_outputs_with_inputs(&inputs, outpoints, recipients)
}

/// Create Silent Payment outputs with explicit per-input Taproot parity normalization per BIP352.
pub fn create_outputs_with_inputs(
    sender_inputs: &[InputKey],
    outpoints: &[([u8; 32], u32)],
    recipients: &[SilentPaymentAddress],
) -> Result<Vec<SilentPaymentOutput>> {
    if sender_inputs.is_empty() || outpoints.is_empty() {
        return Err(SilentPaymentError::NoInputs);
    }
    if recipients.is_empty() {
        return Err(SilentPaymentError::NoRecipients);
    }

    // Step 1: Sum input private keys (normalizing Taproot keys to even Y) -> a_sum & A_sum
    let (mut a_sum, a_sum_pk) = sum_input_keys(sender_inputs)?;

    // Step 2: input_hash = tagged_hash("BIP0352/Inputs", smallest_outpoint || A_sum)
    let input_hash = compute_input_hash_from_a_sum(outpoints, &a_sum_pk.serialize())?;

    // Step 3: tweaked_scalar = input_hash * a_sum mod n
    let mut a_sum_sk = SecretKey::from_slice(&a_sum)
        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
    a_sum.zeroize();
    let mut input_hash_sk = SecretKey::from_slice(&input_hash)
        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
    let mut tweaked = a_sum_sk
        .mul_tweak(&input_hash_sk.into())
        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
    a_sum_sk.non_secure_erase();
    input_hash_sk.non_secure_erase();

    let mut outputs = Vec::with_capacity(recipients.len());
    // Group recipients by B_scan: track (shared_secret_point, next_k)
    let mut scan_groups: HashMap<[u8; 33], ([u8; 33], u32)> = HashMap::new();

    for recipient in recipients {
        let scan_bytes = *recipient.scan_pubkey();
        let (shared_secret_bytes, k) = if let Some(entry) = scan_groups.get_mut(&scan_bytes) {
            let k = entry.1;
            entry.1 += 1;
            (entry.0, k)
        } else {
            let b_scan = PublicKey::from_slice(&scan_bytes)
                .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;
            let shared_secret_point = b_scan
                .mul_tweak(SECP256K1, &tweaked.into())
                .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
            let ss_bytes = shared_secret_point.serialize();
            scan_groups.insert(scan_bytes, (ss_bytes, 1));
            (ss_bytes, 0)
        };

        let t_k = compute_output_tweak(&shared_secret_bytes, k);

        let b_spend = PublicKey::from_slice(recipient.spend_pubkey())
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;
        let mut t_k_sk = SecretKey::from_slice(&t_k)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let t_k_point = PublicKey::from_secret_key(SECP256K1, &t_k_sk);
        t_k_sk.non_secure_erase();

        let output_pk = b_spend
            .combine(&t_k_point)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let (xonly, _parity) = output_pk.x_only_public_key();

        outputs.push(SilentPaymentOutput {
            output_pubkey: xonly.serialize(),
            recipient: recipient.clone(),
            output_index: k,
        });
    }

    tweaked.non_secure_erase();
    Ok(outputs)
}

/// Create multiple outputs (`k = 0..count`) for a single recipient per BIP352.
pub fn create_multiple_outputs(
    sender_privkeys: &[[u8; 32]],
    outpoints: &[([u8; 32], u32)],
    recipient: &SilentPaymentAddress,
    count: u32,
) -> Result<Vec<SilentPaymentOutput>> {
    if count == 0 {
        return Err(SilentPaymentError::NoRecipients);
    }
    let recipients = vec![recipient.clone(); count as usize];
    create_outputs(sender_privkeys, outpoints, &recipients)
}

/// Sum input private keys per BIP352 (negating Taproot keys whose public key has odd Y).
/// Returns `(a_sum_bytes, A_sum_pubkey)`.
fn sum_input_keys(inputs: &[InputKey]) -> Result<([u8; 32], PublicKey)> {
    if inputs.is_empty() {
        return Err(SilentPaymentError::NoInputs);
    }

    let mut acc: Option<SecretKey> = None;

    for input in inputs {
        let mut sk = SecretKey::from_slice(&input.secret_key)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;

        if input.is_taproot {
            let pk = PublicKey::from_secret_key(SECP256K1, &sk);
            if pk.x_only_public_key().1 == secp256k1::Parity::Odd {
                sk = sk.negate();
            }
        }

        acc = match acc {
            None => Some(sk),
            Some(mut sum) => {
                if sum == sk.negate() {
                    sum.non_secure_erase();
                    sk.non_secure_erase();
                    None
                } else {
                    let next = sum
                        .add_tweak(&sk.into())
                        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
                    sum.non_secure_erase();
                    sk.non_secure_erase();
                    Some(next)
                }
            }
        };
    }

    let mut sum_sk = acc.ok_or_else(|| {
        SilentPaymentError::CryptoError("Sum of input private keys equals zero".into())
    })?;
    let a_sum_pk = PublicKey::from_secret_key(SECP256K1, &sum_sk);
    let a_sum_bytes = sum_sk.secret_bytes();
    sum_sk.non_secure_erase();

    Ok((a_sum_bytes, a_sum_pk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_create_outputs() {
        let sender = PrivateKey::random();
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let recipient = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            crate::network::Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([0u8; 32], 0u32)];

        let outputs = create_outputs(
            &[sender.to_bytes()],
            &outpoints,
            std::slice::from_ref(&recipient),
        )
        .unwrap();

        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].output_pubkey.len(), 32);
        assert_eq!(outputs[0].output_index, 0);
    }

    #[test]
    fn test_create_multiple_outputs() {
        let sender = PrivateKey::random();
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let recipient = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            crate::network::Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([0u8; 32], 0u32)];

        let outputs =
            create_multiple_outputs(&[sender.to_bytes()], &outpoints, &recipient, 3).unwrap();

        assert_eq!(outputs.len(), 3);
        assert_eq!(outputs[0].output_index, 0);
        assert_eq!(outputs[1].output_index, 1);
        assert_eq!(outputs[2].output_index, 2);

        assert_ne!(outputs[0].output_pubkey, outputs[1].output_pubkey);
        assert_ne!(outputs[1].output_pubkey, outputs[2].output_pubkey);
    }

    #[test]
    fn test_no_inputs_error() {
        let scan_key = PrivateKey::random();
        let recipient = SilentPaymentAddress::from_single_key(
            &scan_key.public_key(),
            crate::network::Network::Mainnet,
        )
        .unwrap();

        assert!(create_outputs(&[], &[], std::slice::from_ref(&recipient)).is_err());
        // Also ensure empty outpoints with non-empty privkeys does not panic
        let sender = PrivateKey::random();
        assert!(create_outputs(&[sender.to_bytes()], &[], &[recipient]).is_err());
    }

    #[test]
    fn test_no_recipients_error() {
        let sender = PrivateKey::random();
        let outpoints = vec![([0u8; 32], 0u32)];

        let result = create_outputs(&[sender.to_bytes()], &outpoints, &[]);
        assert!(result.is_err());
    }
}
