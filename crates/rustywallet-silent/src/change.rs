//! Change address handling for Silent Payments (BIP352).
//!
//! Per BIP352, label `m = 0` is reserved for Silent Payment change addresses
//! (`B_change = B_spend + tagged_hash("BIP0352/Label", b_scan || ser32(0)) * G`).

use crate::address::SilentPaymentAddress;
use crate::error::{Result, SilentPaymentError};
use crate::label::Label;
use crate::network::Network;
use crate::sender::{
    compute_input_hash_from_a_sum, compute_output_tweak, create_outputs, smallest_outpoint_bytes,
    tagged_hash,
};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use zeroize::ZeroizeOnDrop;

/// Legacy change tag used by `generate_change`.
const CHANGE_TAG: &[u8] = b"BIP0352/Change";

/// Change address generator for Silent Payments.
#[derive(ZeroizeOnDrop)]
pub struct ChangeAddressGenerator {
    /// Scan private key
    scan_privkey: [u8; 32],
    /// Spend private key
    spend_privkey: [u8; 32],
    /// Network
    #[zeroize(skip)]
    network: Network,
}

impl ChangeAddressGenerator {
    /// Create a new change address generator.
    pub fn new(
        scan_privkey: &[u8; 32],
        spend_privkey: &[u8; 32],
        network: Network,
    ) -> Result<Self> {
        SecretKey::from_slice(scan_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        SecretKey::from_slice(spend_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;

        Ok(Self {
            scan_privkey: *scan_privkey,
            spend_privkey: *spend_privkey,
            network,
        })
    }

    /// Get the unlabeled Silent Payment address for this wallet.
    pub fn address(&self) -> Result<SilentPaymentAddress> {
        let mut scan_sk = SecretKey::from_slice(&self.scan_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        let mut spend_sk = SecretKey::from_slice(&self.spend_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;

        let scan_pk = PublicKey::from_secret_key(SECP256K1, &scan_sk);
        let spend_pk = PublicKey::from_secret_key(SECP256K1, &spend_sk);
        scan_sk.non_secure_erase();
        spend_sk.non_secure_erase();

        SilentPaymentAddress::from_bytes(scan_pk.serialize(), spend_pk.serialize(), self.network)
    }

    /// Get the BIP352 spec-compliant change address using reserved label `m = 0`:
    /// `(B_scan, B_spend + tagged_hash("BIP0352/Label", ser256(b_scan) || ser32(0)) * G)`.
    pub fn change_address(&self) -> Result<SilentPaymentAddress> {
        let base = self.address()?;
        base.create_labeled(&self.scan_privkey, 0)
    }

    /// Create a BIP352 spec-compliant change output (using label `m = 0`) and its
    /// corresponding spending key. Any BIP352 scanner with label `0` registered
    /// will automatically detect this output.
    pub fn create_bip352_change_output(
        &self,
        sender_privkeys: &[[u8; 32]],
        outpoints: &[([u8; 32], u32)],
        k: u32,
    ) -> Result<([u8; 32], [u8; 32])> {
        let change_addr = self.change_address()?;
        let outputs = create_outputs(
            sender_privkeys,
            outpoints,
            &vec![change_addr; (k + 1) as usize],
        )?;
        let target_out = &outputs[k as usize];

        // Compute spending key = b_spend + label_0 + t_k
        let mut a_sum_pk: Option<PublicKey> = None;
        for key in sender_privkeys {
            let mut sk = SecretKey::from_slice(key)
                .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
            let pk = PublicKey::from_secret_key(SECP256K1, &sk);
            sk.non_secure_erase();
            a_sum_pk = match a_sum_pk {
                None => Some(pk),
                Some(acc) => Some(
                    acc.combine(&pk)
                        .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?,
                ),
            };
        }
        let a_sum = a_sum_pk.ok_or(SilentPaymentError::NoInputs)?.serialize();
        let input_hash = compute_input_hash_from_a_sum(outpoints, &a_sum)?;

        let mut ih_sk = SecretKey::from_slice(&input_hash)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let mut b_scan = SecretKey::from_slice(&self.scan_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        let mut scalar = b_scan
            .mul_tweak(&ih_sk.into())
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        ih_sk.non_secure_erase();
        b_scan.non_secure_erase();

        let shared_secret = PublicKey::from_slice(&a_sum)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?
            .mul_tweak(SECP256K1, &scalar.into())
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        scalar.non_secure_erase();

        let t_k = compute_output_tweak(&shared_secret.serialize(), k);
        let label0 = Label::from_scan_key(&self.scan_privkey, 0);
        let b_0 = label0.apply_to_privkey(&self.spend_privkey)?;

        let mut b_0_sk = SecretKey::from_slice(&b_0)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let mut t_k_sk = SecretKey::from_slice(&t_k)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let mut spend_sk = b_0_sk
            .add_tweak(&t_k_sk.into())
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        b_0_sk.non_secure_erase();
        t_k_sk.non_secure_erase();

        let spending_key = spend_sk.secret_bytes();
        spend_sk.non_secure_erase();

        Ok((target_out.output_pubkey, spending_key))
    }

    /// Generate a deterministic self-change output key from outpoints and index.
    ///
    /// For full BIP352 change interoperability (detectable via label `m = 0`),
    /// prefer [`Self::create_bip352_change_output`].
    pub fn generate_change(
        &self,
        outpoints: &[([u8; 32], u32)],
        index: u32,
    ) -> Result<([u8; 32], [u8; 32])> {
        if outpoints.is_empty() {
            return Err(SilentPaymentError::NoInputs);
        }

        let tweak = self.compute_change_tweak(outpoints, index)?;

        let mut spend_sk = SecretKey::from_slice(&self.spend_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        let spend_pk = PublicKey::from_secret_key(SECP256K1, &spend_sk);

        let mut tweak_sk = SecretKey::from_slice(&tweak)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let tweak_point = PublicKey::from_secret_key(SECP256K1, &tweak_sk);

        let output_pk = spend_pk
            .combine(&tweak_point)
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        let (xonly, _parity) = output_pk.x_only_public_key();

        let mut spending_key_sk = spend_sk
            .add_tweak(&tweak_sk.into())
            .map_err(|e| SilentPaymentError::CryptoError(e.to_string()))?;
        spend_sk.non_secure_erase();
        tweak_sk.non_secure_erase();

        let spending_key = spending_key_sk.secret_bytes();
        spending_key_sk.non_secure_erase();

        Ok((xonly.serialize(), spending_key))
    }

    fn compute_change_tweak(&self, outpoints: &[([u8; 32], u32)], index: u32) -> Result<[u8; 32]> {
        let smallest = smallest_outpoint_bytes(outpoints)?;

        let mut scan_sk = SecretKey::from_slice(&self.scan_privkey)
            .map_err(|e| SilentPaymentError::InvalidPrivateKey(e.to_string()))?;
        let scan_pk = PublicKey::from_secret_key(SECP256K1, &scan_sk);
        scan_sk.non_secure_erase();

        let mut data = [0u8; 36 + 33 + 4];
        data[..36].copy_from_slice(&smallest);
        data[36..69].copy_from_slice(&scan_pk.serialize());
        data[69..73].copy_from_slice(&index.to_be_bytes());
        Ok(tagged_hash(CHANGE_TAG, &data))
    }

    /// Check if an output is a deterministic change output from `generate_change`.
    pub fn is_change_output(
        &self,
        output_pk: &[u8; 32],
        outpoints: &[([u8; 32], u32)],
        max_index: u32,
    ) -> Result<Option<(u32, [u8; 32])>> {
        for index in 0..max_index {
            let (expected_pk, spending_key) = self.generate_change(outpoints, index)?;
            if &expected_pk == output_pk {
                return Ok(Some((index, spending_key)));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::SilentPaymentScanner;
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_change_generator_creation() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let generator = ChangeAddressGenerator::new(
            &scan_key.to_bytes(),
            &spend_key.to_bytes(),
            Network::Mainnet,
        )
        .unwrap();

        let addr = generator.address().unwrap();
        assert_eq!(addr.network(), Network::Mainnet);
    }

    #[test]
    fn test_bip352_label0_change_detected_by_scanner() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();
        let sender_key = PrivateKey::random();
        let outpoints = vec![([9u8; 32], 0u32)];

        let generator = ChangeAddressGenerator::new(
            &scan_key.to_bytes(),
            &spend_key.to_bytes(),
            Network::Mainnet,
        )
        .unwrap();

        let (change_pk, change_sk) = generator
            .create_bip352_change_output(&[sender_key.to_bytes()], &outpoints, 0)
            .unwrap();

        let mut scanner =
            SilentPaymentScanner::new(&scan_key.to_bytes(), &spend_key.to_bytes()).unwrap();
        scanner.add_label(0); // BIP352 reserved change label

        let detected = scanner
            .scan(
                &[change_pk],
                &[sender_key.public_key().to_compressed()],
                &outpoints,
            )
            .unwrap();
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].label, Some(0));
        assert_eq!(detected[0].spending_key, change_sk);
    }

    #[test]
    fn test_generate_change() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let generator = ChangeAddressGenerator::new(
            &scan_key.to_bytes(),
            &spend_key.to_bytes(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([1u8; 32], 0u32)];
        let (output_pk, spending_key) = generator.generate_change(&outpoints, 0).unwrap();

        let sk = SecretKey::from_slice(&spending_key).unwrap();
        let pk = PublicKey::from_secret_key(SECP256K1, &sk);
        assert_eq!(pk.x_only_public_key().0.serialize(), output_pk);
    }

    #[test]
    fn test_change_deterministic() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let generator = ChangeAddressGenerator::new(
            &scan_key.to_bytes(),
            &spend_key.to_bytes(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([1u8; 32], 0u32)];
        let (pk1, _) = generator.generate_change(&outpoints, 0).unwrap();
        let (pk2, _) = generator.generate_change(&outpoints, 0).unwrap();
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn test_different_indices() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let generator = ChangeAddressGenerator::new(
            &scan_key.to_bytes(),
            &spend_key.to_bytes(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([1u8; 32], 0u32)];
        let (pk0, _) = generator.generate_change(&outpoints, 0).unwrap();
        let (pk1, _) = generator.generate_change(&outpoints, 1).unwrap();
        assert_ne!(pk0, pk1);
    }

    #[test]
    fn test_is_change_output() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let generator = ChangeAddressGenerator::new(
            &scan_key.to_bytes(),
            &spend_key.to_bytes(),
            Network::Mainnet,
        )
        .unwrap();

        let outpoints = vec![([1u8; 32], 0u32)];
        let (pk2, sk2) = generator.generate_change(&outpoints, 2).unwrap();

        let found = generator.is_change_output(&pk2, &outpoints, 5).unwrap();
        assert_eq!(found, Some((2, sk2)));
    }
}
