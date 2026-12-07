//! Silent Payment address encoding and parsing (BIP352).

use crate::error::{Result, SilentPaymentError};
use crate::label::Label;
use crate::network::Network;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, ByteIterExt, Fe32, Fe32IterExt, Hrp};
use rustywallet_keys::public_key::PublicKey;

/// Silent Payment address (BIP352).
///
/// A Silent Payment address consists of two compressed secp256k1 public keys:
/// - Scan key (`B_scan`): Used to detect incoming payments
/// - Spend key (`B_spend` or `B_m`): Used to derive the actual spending key
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilentPaymentAddress {
    /// Scan public key (33 bytes compressed)
    scan_pubkey: [u8; 33],
    /// Spend public key (33 bytes compressed)
    spend_pubkey: [u8; 33],
    /// Network
    network: Network,
}

impl SilentPaymentAddress {
    /// Create a Silent Payment address from scan and spend public keys.
    pub fn new(
        scan_pubkey: &PublicKey,
        spend_pubkey: &PublicKey,
        network: Network,
    ) -> Result<Self> {
        let scan_bytes = scan_pubkey.to_compressed();
        let spend_bytes = spend_pubkey.to_compressed();

        Self::from_bytes(scan_bytes, spend_bytes, network)
    }

    /// Create from raw compressed public key bytes (33 bytes each).
    pub fn from_bytes(
        scan_pubkey: [u8; 33],
        spend_pubkey: [u8; 33],
        network: Network,
    ) -> Result<Self> {
        secp256k1::PublicKey::from_slice(&scan_pubkey)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;
        secp256k1::PublicKey::from_slice(&spend_pubkey)
            .map_err(|e| SilentPaymentError::InvalidPublicKey(e.to_string()))?;

        Ok(Self {
            scan_pubkey,
            spend_pubkey,
            network,
        })
    }

    /// Create from a single key pair (scan = spend).
    pub fn from_single_key(pubkey: &PublicKey, network: Network) -> Result<Self> {
        Self::new(pubkey, pubkey, network)
    }

    /// Derive a BIP352 labeled address `(B_scan, B_spend + label_m * G)` using the
    /// receiver's scan private key `b_scan` and label index `m`.
    pub fn create_labeled(&self, scan_privkey: &[u8; 32], index: u32) -> Result<Self> {
        let label = Label::from_scan_key(scan_privkey, index);
        let labeled_spend = label.apply_to_pubkey(&self.spend_pubkey)?;
        Self::from_bytes(self.scan_pubkey, labeled_spend, self.network)
    }

    /// Get the scan public key.
    pub fn scan_pubkey(&self) -> &[u8; 33] {
        &self.scan_pubkey
    }

    /// Get the spend public key.
    pub fn spend_pubkey(&self) -> &[u8; 33] {
        &self.spend_pubkey
    }

    /// Get the network.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Check if scan and spend keys are the same.
    pub fn is_single_key(&self) -> bool {
        self.scan_pubkey == self.spend_pubkey
    }

    /// Encode to BIP352 Bech32m string (`sp1qq...` on mainnet, `tsp1qq...` on testnet).
    ///
    /// Encodes 5-bit version `0` (`q`) followed by 8-to-5-bit converted 66-byte
    /// `B_scan || B_spend` payload and 6-char Bech32m checksum.
    pub fn encode(&self) -> Result<String> {
        let hrp = Hrp::parse(self.network.hrp())
            .map_err(|e| SilentPaymentError::Bech32Error(e.to_string()))?;

        let mut payload = [0u8; 66];
        payload[..33].copy_from_slice(&self.scan_pubkey);
        payload[33..].copy_from_slice(&self.spend_pubkey);

        let encoded: String = core::iter::once(Fe32::Q)
            .chain(payload.iter().copied().bytes_to_fes())
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect();

        Ok(encoded)
    }

    /// Parse from BIP352 Bech32m string.
    pub fn decode(s: &str) -> Result<Self> {
        let mut parsed = CheckedHrpstring::new::<Bech32m>(s)
            .map_err(|e| SilentPaymentError::Bech32Error(e.to_string()))?;

        let network = Network::from_hrp(parsed.hrp().as_str())?;

        let version = parsed
            .remove_witness_version()
            .ok_or_else(|| SilentPaymentError::InvalidAddress("Empty data".into()))?;
        if version != Fe32::Q {
            return Err(SilentPaymentError::InvalidAddress(format!(
                "Invalid version: expected 0, got {}",
                version.to_u8()
            )));
        }

        parsed
            .validate_segwit_padding()
            .map_err(|e| SilentPaymentError::InvalidAddress(format!("Invalid padding: {e}")))?;

        let bytes: Vec<u8> = parsed.byte_iter().collect();
        if bytes.len() != 66 {
            return Err(SilentPaymentError::InvalidAddress(format!(
                "Invalid data length: expected 66, got {}",
                bytes.len()
            )));
        }

        let mut scan_pubkey = [0u8; 33];
        let mut spend_pubkey = [0u8; 33];
        scan_pubkey.copy_from_slice(&bytes[0..33]);
        spend_pubkey.copy_from_slice(&bytes[33..66]);

        Self::from_bytes(scan_pubkey, spend_pubkey, network)
    }
}

impl std::fmt::Display for SilentPaymentAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.encode() {
            Ok(s) => write!(f, "{}", s),
            Err(_) => write!(f, "<invalid>"),
        }
    }
}

impl std::str::FromStr for SilentPaymentAddress {
    type Err = SilentPaymentError;

    fn from_str(s: &str) -> Result<Self> {
        Self::decode(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_address_creation() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let addr = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            Network::Mainnet,
        )
        .unwrap();

        assert!(!addr.is_single_key());
        assert_eq!(addr.network(), Network::Mainnet);
    }

    #[test]
    fn test_single_key_address() {
        let key = PrivateKey::random();

        let addr =
            SilentPaymentAddress::from_single_key(&key.public_key(), Network::Mainnet).unwrap();

        assert!(addr.is_single_key());
        assert_eq!(addr.scan_pubkey(), addr.spend_pubkey());
    }

    #[test]
    fn test_address_encoding() {
        let key = PrivateKey::random();
        let addr =
            SilentPaymentAddress::from_single_key(&key.public_key(), Network::Mainnet).unwrap();

        let encoded = addr.encode().unwrap();
        // BIP352 v0 mainnet address: "sp1qq..." (116 chars)
        assert!(encoded.starts_with("sp1qq"));
        assert_eq!(encoded.len(), 116);

        let decoded = SilentPaymentAddress::decode(&encoded).unwrap();
        assert_eq!(addr, decoded);
    }

    #[test]
    fn test_testnet_address() {
        let key = PrivateKey::random();
        let addr =
            SilentPaymentAddress::from_single_key(&key.public_key(), Network::Testnet).unwrap();

        let encoded = addr.encode().unwrap();
        assert!(encoded.starts_with("tsp1qq"));
        assert_eq!(encoded.len(), 117);
    }

    #[test]
    fn test_address_roundtrip() {
        let scan_key = PrivateKey::random();
        let spend_key = PrivateKey::random();

        let addr = SilentPaymentAddress::new(
            &scan_key.public_key(),
            &spend_key.public_key(),
            Network::Mainnet,
        )
        .unwrap();

        let encoded = addr.to_string();
        let decoded: SilentPaymentAddress = encoded.parse().unwrap();

        assert_eq!(addr.scan_pubkey(), decoded.scan_pubkey());
        assert_eq!(addr.spend_pubkey(), decoded.spend_pubkey());
        assert_eq!(addr.network(), decoded.network());
    }
}
