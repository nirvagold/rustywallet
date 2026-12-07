//! P2TR (Pay-to-Taproot) Bitcoin Taproot address (BIP341 / BIP350 / BIP86).

use crate::encoding::Bech32Encoder;
use crate::error::AddressError;
use crate::network::Network;
use rustywallet_keys::public_key::PublicKey;
use secp256k1::{Scalar, XOnlyPublicKey, SECP256K1};
use sha2::{Digest, Sha256};

/// HRP for mainnet Taproot addresses.
const MAINNET_HRP: &str = "bc";
/// HRP for testnet Taproot addresses.
const TESTNET_HRP: &str = "tb";

/// P2TR (Taproot) Bitcoin address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2TRAddress {
    x_only_pubkey: [u8; 32],
    network: Network,
    encoded: String,
}

/// Compute BIP341 key-path TapTweak: `Q = P + tagged_hash("TapTweak", P) * G`.
fn taproot_key_path_tweak(internal_key: XOnlyPublicKey) -> Result<[u8; 32], AddressError> {
    let tag_hash = Sha256::digest(b"TapTweak");
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(internal_key.serialize());
    let tweak_bytes: [u8; 32] = hasher.finalize().into();

    let scalar = Scalar::from_be_bytes(tweak_bytes)
        .map_err(|_| AddressError::InvalidPublicKey("Invalid Taproot tweak scalar".to_string()))?;

    let (output_key, _parity) = internal_key
        .add_tweak(SECP256K1, &scalar)
        .map_err(|e| AddressError::InvalidPublicKey(format!("Taproot tweak failed: {}", e)))?;

    Ok(output_key.serialize())
}

impl P2TRAddress {
    /// Generate a BIP341 / BIP86 key-path-only P2TR address from an internal public key.
    ///
    /// Applies the standard BIP341 Taproot key-path tweak (`Q = P + H_TapTweak(P) * G`)
    /// so addresses match BIP86 / Bitcoin Core / Sparrow wallets. For an already-tweaked
    /// Taproot output key `Q`, use [`P2TRAddress::from_output_key`].
    ///
    /// # Example
    /// ```
    /// use rustywallet_keys::prelude::*;
    /// use rustywallet_address::{P2TRAddress, Network};
    ///
    /// let private_key = PrivateKey::random();
    /// let public_key = private_key.public_key();
    /// let address = P2TRAddress::from_public_key(&public_key, Network::BitcoinMainnet).unwrap();
    /// assert!(address.to_string().starts_with("bc1p"));
    /// ```
    pub fn from_public_key(public_key: &PublicKey, network: Network) -> Result<Self, AddressError> {
        if !network.is_bitcoin() {
            return Err(AddressError::NetworkMismatch {
                expected: "Bitcoin".to_string(),
                actual: network.to_string(),
            });
        }

        let secp_pk = secp256k1::PublicKey::from_slice(&public_key.to_compressed())
            .map_err(|e| AddressError::InvalidPublicKey(e.to_string()))?;
        let (internal_key, _parity) = secp_pk.x_only_public_key();
        let output_key = taproot_key_path_tweak(internal_key)?;

        let hrp = Self::hrp(network);
        let encoded = Bech32Encoder::encode_bech32m(hrp, &output_key)?;

        Ok(Self {
            x_only_pubkey: output_key,
            network,
            encoded,
        })
    }

    /// Create a P2TR address directly from an already-tweaked 32-byte x-only Taproot output key `Q`.
    ///
    /// Use this when you already computed the BIP341 Taproot output key (e.g., for script-path
    /// TapTrees or pre-tweaked MuSig2/FROST outputs). Validates that `output_key` is a valid
    /// secp256k1 x-only public key.
    pub fn from_output_key(output_key: &[u8; 32], network: Network) -> Result<Self, AddressError> {
        if !network.is_bitcoin() {
            return Err(AddressError::NetworkMismatch {
                expected: "Bitcoin".to_string(),
                actual: network.to_string(),
            });
        }

        XOnlyPublicKey::from_slice(output_key)
            .map_err(|e| AddressError::InvalidPublicKey(e.to_string()))?;

        let hrp = Self::hrp(network);
        let encoded = Bech32Encoder::encode_bech32m(hrp, output_key)?;

        Ok(Self {
            x_only_pubkey: *output_key,
            network,
            encoded,
        })
    }

    /// Parse P2TR address from string.
    pub fn parse(s: &str) -> Result<Self, AddressError> {
        s.parse()
    }

    /// Validate P2TR address string.
    pub fn validate(s: &str) -> Result<(), AddressError> {
        s.parse::<Self>().map(|_| ())
    }

    /// Get the tweaked x-only Taproot output key (witness program).
    #[inline]
    pub fn x_only_pubkey(&self) -> &[u8; 32] {
        &self.x_only_pubkey
    }

    /// Get the network.
    #[inline]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Get HRP for network.
    fn hrp(network: Network) -> &'static str {
        match network {
            Network::BitcoinMainnet => MAINNET_HRP,
            Network::BitcoinTestnet => TESTNET_HRP,
            _ => MAINNET_HRP,
        }
    }
}

impl std::fmt::Display for P2TRAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.encoded)
    }
}

impl std::str::FromStr for P2TRAddress {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (hrp, version, program) = Bech32Encoder::decode(s)?;

        if version != 1 {
            return Err(AddressError::InvalidFormat(format!(
                "Invalid witness version for P2TR: expected 1, got {}",
                version
            )));
        }

        let network = match hrp.to_ascii_lowercase().as_str() {
            MAINNET_HRP => Network::BitcoinMainnet,
            TESTNET_HRP => Network::BitcoinTestnet,
            _ => return Err(AddressError::InvalidFormat(format!("Unknown HRP: {}", hrp))),
        };

        if program.len() != 32 {
            return Err(AddressError::InvalidFormat(format!(
                "Invalid program length for P2TR: expected 32, got {}",
                program.len()
            )));
        }

        let mut x_only_pubkey = [0u8; 32];
        x_only_pubkey.copy_from_slice(&program);

        Ok(Self {
            x_only_pubkey,
            network,
            encoded: s.to_lowercase(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_p2tr_mainnet() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        let address = P2TRAddress::from_public_key(&public_key, Network::BitcoinMainnet).unwrap();
        assert!(address.to_string().starts_with("bc1p"));
    }

    #[test]
    fn test_p2tr_testnet() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        let address = P2TRAddress::from_public_key(&public_key, Network::BitcoinTestnet).unwrap();
        assert!(address.to_string().starts_with("tb1p"));
    }

    #[test]
    fn test_p2tr_roundtrip() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        let address = P2TRAddress::from_public_key(&public_key, Network::BitcoinMainnet).unwrap();
        let parsed: P2TRAddress = address.to_string().parse().unwrap();
        assert_eq!(address.x_only_pubkey(), parsed.x_only_pubkey());
        assert_eq!(address.network(), parsed.network());
    }

    #[test]
    fn test_p2tr_bip86_official_vector() {
        // Official BIP86 test vector: m/86'/0'/0'/0/0 for "abandon...about"
        // Internal key: 03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115
        // Tweaked output key: a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c
        // Address: bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr
        let privkey = PrivateKey::from_hex(
            "41f41d69260df4cf277826a9b65a3717e4eeddbeedf637f212ca096576479361",
        )
        .unwrap();
        let pubkey = privkey.public_key();
        assert_eq!(
            hex::encode(pubkey.to_compressed()),
            "03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
        );

        let address = P2TRAddress::from_public_key(&pubkey, Network::BitcoinMainnet).unwrap();
        assert_eq!(
            address.to_string(),
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
        assert_eq!(
            hex::encode(address.x_only_pubkey()),
            "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"
        );

        // Pre-tweaked output key constructor produces identical address
        let mut output_key = [0u8; 32];
        output_key.copy_from_slice(
            &hex::decode("a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c")
                .unwrap(),
        );
        let from_q = P2TRAddress::from_output_key(&output_key, Network::BitcoinMainnet).unwrap();
        assert_eq!(from_q.to_string(), address.to_string());
    }
}
