//! Silent Payment scanning for receivers (BIP352).

use crate::error::{Result, SilentPaymentError};
use crate::label::{Label, LabelManager};
use crate::sender::{compute_input_hash_from_a_sum, compute_output_tweak};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use std::fmt;
use zeroize::ZeroizeOnDrop;

/// A detected Silent Payment.
#[derive(Clone, ZeroizeOnDrop)]
pub struct DetectedPayment {
    /// Output public key (x-only, 32 bytes)
    #[zeroize(skip)]
    pub output_pubkey: [u8; 32],
    /// Spending private key for this output
    pub spending_key: [u8; 32],
    /// Output index in the transaction
    #[zeroize(skip)]
    pub output_index: usize,
    /// Label index if matched (`None` for unlabeled)
    #[zeroize(skip)]
    pub label: Option<u32>,
}

impl fmt::Debug for DetectedPayment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetectedPayment")
            .field("output_pubkey", &self.output_pubkey)
            .field("spending_key", &"[REDACTED]")
            .field("output_index", &self.output_index)
            .field("label", &self.label)
            .finish()
    }
}

/// Scanner for detecting Silent Payments (BIP352).
#[derive(ZeroizeOnDrop)]
pub struct SilentPaymentScanner {
    /// Scan private key
    scan_privkey: [u8; 32],
    /// Spend private key
    spend_privkey: [u8; 32],
    /// Spend public key
    #[zeroize(skip)]
    spend_pubkey: [u8; 33],
    /// BIP352 scan-key-bound label manager
    #[zeroize(skip)]
    labels: LabelManager,
}

impl SilentPaymentScanner {
    /// Create a new BIP352 scanner.
    pub fn new(scan_privkey: &[u8; 32], spend_privkey: &[u8; 32]) -> Result<Self> {
        SecretKey::from_slice(scan_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;

        let mut spend_sk = SecretKey::from_slice(spend_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        let spend_pk = PublicKey::from_secret_key(SECP256K1, &spend_sk);
        spend_sk.non_secure_erase();

        Ok(Self {
            scan_privkey: *scan_privkey,
            spend_privkey: *spend_privkey,
            spend_pubkey: spend_pk.serialize(),
            labels: LabelManager::with_scan_key(*scan_privkey),
        })
    }

    /// Add a BIP352 scan-key-bound label `m` to scan for.
    pub fn add_label(&mut self, index: u32) {
        self.labels.add(index);
    }

    /// Add multiple BIP352 labels `0..count`.
    pub fn add_labels(&mut self, count: u32) {
        self.labels.generate_range(count);
    }

    /// Add a pre-computed [`Label`] explicitly.
    pub fn add_custom_label(&mut self, label: Label) {
        self.labels.add_label(label);
    }

    /// Scan transaction outputs for payments per BIP352.
    ///
    /// Implements the BIP352 `k = 0, 1, 2, ...` transaction-level loop with O(1)
    /// label point lookup, detecting multiple outputs (`k >= 2`) in arbitrary
    /// output positions as well as labeled outputs.
    pub fn scan(
        &self,
        output_pubkeys: &[[u8; 32]],
        input_pubkeys: &[[u8; 33]],
        outpoints: &[([u8; 32], u32)],
    ) -> Result<Vec<DetectedPayment>> {
        if output_pubkeys.is_empty() || input_pubkeys.is_empty() || outpoints.is_empty() {
            return Ok(Vec::new());
        }

        let Some(a_sum) = sum_public_keys(input_pubkeys)? else {
            return Ok(Vec::new());
        };
        let shared_secret = compute_ecdh_shared_secret(&self.scan_privkey, &a_sum, outpoints)?;
        let b_spend = PublicKey::from_slice(&self.spend_pubkey)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;

        // Track remaining unmatched outputs as (tx_output_index, xonly_bytes)
        let mut remaining: Vec<(usize, [u8; 32])> =
            output_pubkeys.iter().copied().enumerate().collect();
        let mut detected = Vec::new();
        let mut k: u32 = 0;

        while !remaining.is_empty() {
            let t_k = compute_output_tweak(&shared_secret, k);
            let mut t_k_sk = SecretKey::from_slice(&t_k)
                .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
            let t_k_point = PublicKey::from_secret_key(SECP256K1, &t_k_sk);
            let p_k = b_spend
                .combine(&t_k_point)
                .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
            let (p_k_xonly, _) = p_k.x_only_public_key();
            let p_k_x = p_k_xonly.serialize();

            let mut matched_pos: Option<(usize, Option<&Label>)> = None;

            for (pos, &(_tx_idx, out_x)) in remaining.iter().enumerate() {
                if out_x == p_k_x {
                    matched_pos = Some((pos, None));
                    break;
                }

                // BIP352 label check: lift output x-only to even-Y point Q, test Q - P_k and (-Q) - P_k
                if !self.labels.labels().is_empty() {
                    if let Some(label) = self.match_label_for_output(&out_x, &p_k) {
                        matched_pos = Some((pos, Some(label)));
                        break;
                    }
                }
            }

            if let Some((pos, maybe_label)) = matched_pos {
                let (tx_idx, out_x) = remaining.remove(pos);
                let spending_key = if let Some(label) = maybe_label {
                    let b_m_sk = label.apply_to_privkey(&self.spend_privkey)?;
                    let mut b_m_secret = SecretKey::from_slice(&b_m_sk)
                        .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
                    let mut sk = b_m_secret
                        .add_tweak(&t_k_sk.into())
                        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
                    b_m_secret.non_secure_erase();
                    let bytes = sk.secret_bytes();
                    sk.non_secure_erase();
                    bytes
                } else {
                    let mut b_spend_sk = SecretKey::from_slice(&self.spend_privkey)
                        .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
                    let mut sk = b_spend_sk
                        .add_tweak(&t_k_sk.into())
                        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
                    b_spend_sk.non_secure_erase();
                    let bytes = sk.secret_bytes();
                    sk.non_secure_erase();
                    bytes
                };
                t_k_sk.non_secure_erase();

                detected.push(DetectedPayment {
                    output_pubkey: out_x,
                    spending_key,
                    output_index: tx_idx,
                    label: maybe_label.map(|l| l.index()),
                });

                k = k
                    .checked_add(1)
                    .ok_or_else(|| SilentPaymentError::ScanningError("k overflow".into()))?;
            } else {
                t_k_sk.non_secure_erase();
                break;
            }
        }

        Ok(detected)
    }

    /// Check in O(1) whether `output_x` matches `P_k + label * G` for any registered label.
    fn match_label_for_output(&self, output_x: &[u8; 32], p_k: &PublicKey) -> Option<&Label> {
        let mut comp = [0u8; 33];
        comp[0] = 0x02;
        comp[1..].copy_from_slice(output_x);
        let q_even = PublicKey::from_slice(&comp).ok()?;
        let neg_p_k = p_k.negate(SECP256K1);

        if let Ok(diff) = q_even.combine(&neg_p_k) {
            if let Some(label) = self.labels.get_by_tweak_pubkey(&diff.serialize()) {
                return Some(label);
            }
        }
        let q_odd = q_even.negate(SECP256K1);
        if let Ok(diff_odd) = q_odd.combine(&neg_p_k) {
            if let Some(label) = self.labels.get_by_tweak_pubkey(&diff_odd.serialize()) {
                return Some(label);
            }
        }
        None
    }
}

/// Light scanner using only the scan private key (cannot compute spending keys).
#[derive(ZeroizeOnDrop)]
pub struct LightScanner {
    /// Scan private key
    scan_privkey: [u8; 32],
    /// Spend public key
    #[zeroize(skip)]
    spend_pubkey: [u8; 33],
    /// Label manager for label-aware light scanning
    #[zeroize(skip)]
    labels: LabelManager,
}

impl LightScanner {
    /// Create a new light scanner.
    pub fn new(scan_privkey: &[u8; 32], spend_pubkey: &[u8; 33]) -> Result<Self> {
        SecretKey::from_slice(scan_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        PublicKey::from_slice(spend_pubkey)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;

        Ok(Self {
            scan_privkey: *scan_privkey,
            spend_pubkey: *spend_pubkey,
            labels: LabelManager::with_scan_key(*scan_privkey),
        })
    }

    /// Add a BIP352 label index to scan for.
    pub fn add_label(&mut self, index: u32) {
        self.labels.add(index);
    }

    /// Check if a single output belongs to this address (at `k = 0`).
    pub fn check_output(
        &self,
        output_pk: &[u8; 32],
        input_pubkeys: &[[u8; 33]],
        outpoints: &[([u8; 32], u32)],
    ) -> Result<bool> {
        let matches = self.scan_outputs(&[*output_pk], input_pubkeys, outpoints)?;
        Ok(!matches.is_empty())
    }

    /// Scan multiple transaction outputs and return `(output_index, optional_label)` matches.
    pub fn scan_outputs(
        &self,
        output_pubkeys: &[[u8; 32]],
        input_pubkeys: &[[u8; 33]],
        outpoints: &[([u8; 32], u32)],
    ) -> Result<Vec<(usize, Option<u32>)>> {
        if output_pubkeys.is_empty() || input_pubkeys.is_empty() || outpoints.is_empty() {
            return Ok(Vec::new());
        }

        let Some(a_sum) = sum_public_keys(input_pubkeys)? else {
            return Ok(Vec::new());
        };
        let shared_secret = compute_ecdh_shared_secret(&self.scan_privkey, &a_sum, outpoints)?;
        let b_spend = PublicKey::from_slice(&self.spend_pubkey)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;

        let mut remaining: Vec<(usize, [u8; 32])> =
            output_pubkeys.iter().copied().enumerate().collect();
        let mut matches = Vec::new();
        let mut k: u32 = 0;

        while !remaining.is_empty() {
            let t_k = compute_output_tweak(&shared_secret, k);
            let mut t_k_sk = SecretKey::from_slice(&t_k)
                .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
            let t_k_point = PublicKey::from_secret_key(SECP256K1, &t_k_sk);
            t_k_sk.non_secure_erase();

            let p_k = b_spend
                .combine(&t_k_point)
                .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
            let p_k_x = p_k.x_only_public_key().0.serialize();

            let mut matched: Option<(usize, Option<u32>)> = None;
            for (pos, &(_tx_idx, out_x)) in remaining.iter().enumerate() {
                if out_x == p_k_x {
                    matched = Some((pos, None));
                    break;
                }
                if !self.labels.labels().is_empty() {
                    let mut comp = [0u8; 33];
                    comp[0] = 0x02;
                    comp[1..].copy_from_slice(&out_x);
                    if let Ok(q_even) = PublicKey::from_slice(&comp) {
                        let neg_p_k = p_k.negate(SECP256K1);
                        if let Ok(d) = q_even.combine(&neg_p_k) {
                            if let Some(l) = self.labels.get_by_tweak_pubkey(&d.serialize()) {
                                matched = Some((pos, Some(l.index())));
                                break;
                            }
                        }
                        if let Ok(d2) = q_even.negate(SECP256K1).combine(&neg_p_k) {
                            if let Some(l) = self.labels.get_by_tweak_pubkey(&d2.serialize()) {
                                matched = Some((pos, Some(l.index())));
                                break;
                            }
                        }
                    }
                }
            }

            if let Some((pos, label)) = matched {
                let (tx_idx, _) = remaining.remove(pos);
                matches.push((tx_idx, label));
                k = k
                    .checked_add(1)
                    .ok_or_else(|| SilentPaymentError::ScanningError("k overflow".into()))?;
            } else {
                break;
            }
        }

        Ok(matches)
    }
}

/// Compute `ECDH(b_scan, input_hash * A_sum)` as compressed 33-byte point.
fn compute_ecdh_shared_secret(
    scan_privkey: &[u8; 32],
    a_sum: &[u8; 33],
    outpoints: &[([u8; 32], u32)],
) -> Result<[u8; 33]> {
    let input_hash = compute_input_hash_from_a_sum(outpoints, a_sum)?;
    let a_sum_pk = PublicKey::from_slice(a_sum)
        .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;

    let mut input_hash_sk = SecretKey::from_slice(&input_hash)
        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
    let mut b_scan = SecretKey::from_slice(scan_privkey)
        .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
    let mut scalar = b_scan
        .mul_tweak(&input_hash_sk.into())
        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
    input_hash_sk.non_secure_erase();
    b_scan.non_secure_erase();

    let shared_secret_point = a_sum_pk
        .mul_tweak(SECP256K1, &scalar.into())
        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
    scalar.non_secure_erase();

    Ok(shared_secret_point.serialize())
}

/// Sum public keys, returning `Ok(None)` if keys cancel to the point at infinity.
fn sum_public_keys(keys: &[[u8; 33]]) -> Result<Option<[u8; 33]>> {
    if keys.is_empty() {
        return Err(SilentPaymentError::NoInputs);
    }

    let mut acc: Option<PublicKey> = None;
    for key in keys {
        let pk = PublicKey::from_slice(key)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;
        acc = match acc {
            None => Some(pk),
            Some(sum) => {
                if sum == pk.negate(SECP256K1) {
                    None
                } else {
                    Some(
                        sum.combine(&pk)
                            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?,
                    )
                }
            }
        };
    }

    Ok(acc.map(|p| p.serialize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::SilentPaymentAddress;
    use crate::network::Network;
    use crate::sender::{create_multiple_outputs, create_outputs};
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_scanner_creation() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let scanner =
            SilentPaymentScanner::new(&scan_key.to_bytes(), &spend_key.to_bytes()).unwrap();
        assert_eq!(scanner.labels.labels().len(), 0);
    }

    #[test]
    fn test_scan_detects_payment() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();
        let sender_key = PrivateKey::random();

        let recipient = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([1u8; 32], 0u32)];
        let outputs = create_outputs(&[sender_key.to_bytes()], &outpoints, &[recipient]).unwrap();

        let scanner =
            SilentPaymentScanner::new(&scan_key.to_bytes(), &spend_key.to_bytes()).unwrap();

        let sender_pk: [u8; 33] = sender_key.public_key().to_compressed();
        let detected = scanner
            .scan(&[outputs[0].output_pubkey], &[sender_pk], &outpoints)
            .unwrap();

        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].output_pubkey, outputs[0].output_pubkey);
        assert_eq!(detected[0].output_index, 0);
        assert_eq!(detected[0].label, None);

        // Verify spending key derives to output pubkey
        let sk = SecretKey::from_slice(&detected[0].spending_key).unwrap();
        let pk = PublicKey::from_secret_key(SECP256K1, &sk);
        assert_eq!(
            pk.x_only_public_key().0.serialize(),
            outputs[0].output_pubkey
        );
    }

    #[test]
    fn test_scan_multiple_outputs_out_of_order_with_decoys() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();
        let sender_key = PrivateKey::random();

        let recipient = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([7u8; 32], 1u32)];
        let outputs =
            create_multiple_outputs(&[sender_key.to_bytes()], &outpoints, &recipient, 4).unwrap();

        // Shuffle outputs with unrelated decoy Taproot outputs (tests k = 0, 1, 2, 3!)
        let decoy1 = PrivateKey::random().public_key().to_compressed();
        let decoy2 = PrivateKey::random().public_key().to_compressed();
        let tx_outputs = vec![
            decoy1[1..33].try_into().unwrap(),
            outputs[3].output_pubkey,
            outputs[1].output_pubkey,
            decoy2[1..33].try_into().unwrap(),
            outputs[0].output_pubkey,
            outputs[2].output_pubkey,
        ];

        let scanner =
            SilentPaymentScanner::new(&scan_key.to_bytes(), &spend_key.to_bytes()).unwrap();
        let sender_pk = sender_key.public_key().to_compressed();
        let detected = scanner.scan(&tx_outputs, &[sender_pk], &outpoints).unwrap();

        assert_eq!(detected.len(), 4);
        for payment in &detected {
            let sk = SecretKey::from_slice(&payment.spending_key).unwrap();
            let pk = PublicKey::from_secret_key(SECP256K1, &sk);
            assert_eq!(pk.x_only_public_key().0.serialize(), payment.output_pubkey);
        }
    }

    #[test]
    fn test_light_scanner() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();
        let sender_key = PrivateKey::random();

        let recipient = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([2u8; 32], 0u32)];
        let outputs = create_outputs(&[sender_key.to_bytes()], &outpoints, &[recipient]).unwrap();

        let spend_pk = spend_key.public_key().to_compressed();
        let light = LightScanner::new(&scan_key.to_bytes(), &spend_pk).unwrap();

        let sender_pk = sender_key.public_key().to_compressed();
        assert!(light
            .check_output(&outputs[0].output_pubkey, &[sender_pk], &outpoints)
            .unwrap());

        let wrong_output = [0x42u8; 32];
        assert!(!light
            .check_output(&wrong_output, &[sender_pk], &outpoints)
            .unwrap());
    }
}
