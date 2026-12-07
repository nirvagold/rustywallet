//! Silent Payment labels (BIP352).
//!
//! Per BIP352, a label tweak is computed as:
//! `label_m = tagged_hash("BIP0352/Label", ser256(b_scan) || ser32(m))`
//! binding labels to the receiver's scan private key so labeled addresses cannot
//! be linked by third parties.

use crate::error::{Result, SilentPaymentError};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// BIP352 label tag for hashing.
const LABEL_TAG: &[u8] = b"BIP0352/Label";

/// Silent Payment label for deriving multiple addresses from a single Silent Payment address.
#[derive(Debug, Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Label {
    /// Label index (`m` value; `m = 0` is reserved for change per BIP352)
    #[zeroize(skip)]
    index: u32,
    /// Label tweak scalar (32 bytes)
    tweak: [u8; 32],
}

impl Label {
    /// Create a BIP352 spec-compliant label bound to the receiver's scan private key `b_scan`:
    /// `tagged_hash("BIP0352/Label", ser256(b_scan) || ser32(index))`.
    pub fn from_scan_key(scan_privkey: &[u8; 32], index: u32) -> Self {
        let tweak = Self::compute_bip352_tweak(scan_privkey, index);
        Self { index, tweak }
    }

    /// Create a standalone label from index only (legacy helper without scan-key binding).
    ///
    /// For BIP352 spec-compliant wallets and [`crate::SilentPaymentScanner`],
    /// use [`Self::from_scan_key`].
    pub fn new(index: u32) -> Self {
        let tweak = Self::compute_legacy_tweak(index);
        Self { index, tweak }
    }

    /// BIP352: `tagged_hash("BIP0352/Label", ser256(b_scan) || ser32(m))`.
    fn compute_bip352_tweak(scan_privkey: &[u8; 32], m: u32) -> [u8; 32] {
        let tag_hash = Sha256::digest(LABEL_TAG);
        let mut hasher = Sha256::new();
        hasher.update(tag_hash);
        hasher.update(tag_hash);
        hasher.update(scan_privkey);
        hasher.update(m.to_be_bytes());
        hasher.finalize().into()
    }

    fn compute_legacy_tweak(m: u32) -> [u8; 32] {
        let tag_hash = Sha256::digest(LABEL_TAG);
        let mut hasher = Sha256::new();
        hasher.update(tag_hash);
        hasher.update(tag_hash);
        hasher.update(m.to_be_bytes());
        hasher.finalize().into()
    }

    /// Get the label index.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Get the label tweak scalar.
    pub fn tweak(&self) -> &[u8; 32] {
        &self.tweak
    }

    /// Compute the label public key point `label * G` (33 bytes compressed).
    pub fn tweak_pubkey(&self) -> Result<[u8; 33]> {
        let mut label_sk = SecretKey::from_slice(&self.tweak)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let pk = PublicKey::from_secret_key(SECP256K1, &label_sk);
        label_sk.non_secure_erase();
        Ok(pk.serialize())
    }

    /// Apply label to a spend public key: `B_m = B_spend + label * G`.
    pub fn apply_to_pubkey(&self, spend_pubkey: &[u8; 33]) -> Result<[u8; 33]> {
        let b_spend = PublicKey::from_slice(spend_pubkey)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;

        let mut label_sk = SecretKey::from_slice(&self.tweak)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let label_point = PublicKey::from_secret_key(SECP256K1, &label_sk);
        label_sk.non_secure_erase();

        let b_m = b_spend
            .combine(&label_point)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;

        Ok(b_m.serialize())
    }

    /// Apply label to a spend private key: `b_m = b_spend + label mod n`.
    pub fn apply_to_privkey(&self, spend_privkey: &[u8; 32]) -> Result<[u8; 32]> {
        let mut b_spend = SecretKey::from_slice(spend_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        let mut label_sk = SecretKey::from_slice(&self.tweak)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;

        let mut b_m = b_spend
            .add_tweak(&label_sk.into())
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        b_spend.non_secure_erase();
        label_sk.non_secure_erase();

        let out = b_m.secret_bytes();
        b_m.non_secure_erase();
        Ok(out)
    }
}

/// Label manager for tracking multiple labels with O(1) point lookup during scanning.
#[derive(Clone)]
pub struct LabelManager {
    /// Optional scan private key for BIP352-compliant label derivation
    scan_privkey: Option<[u8; 32]>,
    /// Known labels
    labels: Vec<Label>,
    /// Precomputed `label * G` (33 bytes compressed) -> index into `self.labels`
    point_index: HashMap<[u8; 33], usize>,
}

impl Drop for LabelManager {
    fn drop(&mut self) {
        if let Some(ref mut sk) = self.scan_privkey {
            sk.zeroize();
        }
    }
}

impl std::fmt::Debug for LabelManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabelManager")
            .field("has_scan_key", &self.scan_privkey.is_some())
            .field("label_count", &self.labels.len())
            .finish()
    }
}

impl LabelManager {
    /// Create a new standalone label manager (legacy mode without scan key).
    pub fn new() -> Self {
        Self {
            scan_privkey: None,
            labels: Vec::new(),
            point_index: HashMap::new(),
        }
    }

    /// Create a BIP352 spec-compliant label manager bound to `scan_privkey`.
    pub fn with_scan_key(scan_privkey: [u8; 32]) -> Self {
        Self {
            scan_privkey: Some(scan_privkey),
            labels: Vec::new(),
            point_index: HashMap::new(),
        }
    }

    /// Add a label by index.
    pub fn add(&mut self, index: u32) -> &Label {
        if let Some(pos) = self.labels.iter().position(|l| l.index == index) {
            return &self.labels[pos];
        }
        let label = match self.scan_privkey {
            Some(ref sk) => Label::from_scan_key(sk, index),
            None => Label::new(index),
        };
        let pos = self.labels.len();
        if let Ok(pt) = label.tweak_pubkey() {
            self.point_index.insert(pt, pos);
        }
        self.labels.push(label);
        &self.labels[pos]
    }

    /// Add an explicit pre-built [`Label`].
    pub fn add_label(&mut self, label: Label) {
        if self
            .labels
            .iter()
            .any(|l| l.index == label.index && l.tweak == label.tweak)
        {
            return;
        }
        let pos = self.labels.len();
        if let Ok(pt) = label.tweak_pubkey() {
            self.point_index.insert(pt, pos);
        }
        self.labels.push(label);
    }

    /// Lookup a label in O(1) by its compressed point `label * G`.
    pub fn get_by_tweak_pubkey(&self, point: &[u8; 33]) -> Option<&Label> {
        self.point_index
            .get(point)
            .and_then(|&i| self.labels.get(i))
    }

    /// Get a label by index.
    pub fn get(&self, index: u32) -> Option<&Label> {
        self.labels.iter().find(|l| l.index == index)
    }

    /// Get all labels.
    pub fn labels(&self) -> &[Label] {
        &self.labels
    }

    /// Generate labels from `0` to `n - 1`.
    pub fn generate_range(&mut self, n: u32) {
        for i in 0..n {
            self.add(i);
        }
    }

    /// Check if a public key matches any labeled spend key.
    pub fn find_matching_label(
        &self,
        spend_pubkey: &[u8; 33],
        target_pubkey: &[u8; 33],
    ) -> Option<&Label> {
        for label in &self.labels {
            if let Ok(labeled) = label.apply_to_pubkey(spend_pubkey) {
                if &labeled == target_pubkey {
                    return Some(label);
                }
            }
        }
        None
    }
}

impl Default for LabelManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_label_creation() {
        let label0 = Label::new(0);
        let label1 = Label::new(1);

        assert_eq!(label0.index(), 0);
        assert_eq!(label1.index(), 1);
        assert_ne!(label0.tweak(), label1.tweak());
    }

    #[test]
    fn test_bip352_scan_key_bound_labels() {
        let sk1 = [0x11u8; 32];
        let sk2 = [0x22u8; 32];
        let l1 = Label::from_scan_key(&sk1, 1);
        let l2 = Label::from_scan_key(&sk2, 1);
        assert_ne!(l1.tweak(), l2.tweak());
        assert_eq!(l1, Label::from_scan_key(&sk1, 1));
    }

    #[test]
    fn test_label_deterministic() {
        let label1 = Label::new(42);
        let label2 = Label::new(42);

        assert_eq!(label1.tweak(), label2.tweak());
    }

    #[test]
    fn test_label_apply_pubkey() {
        use rustywallet_keys::private_key::PrivateKey;

        let key = PrivateKey::random();
        let pk: [u8; 33] = key.public_key().to_compressed();

        let label = Label::from_scan_key(&[0x33u8; 32], 1);
        let labeled = label.apply_to_pubkey(&pk).unwrap();

        assert_ne!(labeled, pk);
    }

    #[test]
    fn test_label_manager() {
        let mut manager = LabelManager::with_scan_key([0x44u8; 32]);

        manager.add(0);
        manager.add(1);
        manager.add(0); // duplicate

        assert_eq!(manager.labels().len(), 2);
        assert!(manager.get(0).is_some());
        assert!(manager.get(1).is_some());
        assert!(manager.get(2).is_none());

        let pt = manager.get(1).unwrap().tweak_pubkey().unwrap();
        assert_eq!(manager.get_by_tweak_pubkey(&pt).unwrap().index(), 1);
    }

    #[test]
    fn test_label_manager_range() {
        let mut manager = LabelManager::new();
        manager.generate_range(5);

        assert_eq!(manager.labels().len(), 5);
        for i in 0..5 {
            assert!(manager.get(i).is_some());
        }
    }
}
