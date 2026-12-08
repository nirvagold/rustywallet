//! P2SH (Pay-to-Script-Hash) and P2SH-P2WPKH (Nested SegWit / BIP49) Bitcoin address.

use crate::encoding::Base58Check;
use crate::error::AddressError;
use crate::network::Network;
use ripemd::Ripemd160;
use rustywallet_keys::public_key::PublicKey;
use sha2::{Digest, Sha256};

/// Version byte for mainnet P2SH addresses (`3...`).
const MAINNET_VERSION: u8 = 0x05;
/// Version byte for testnet P2SH addresses (`2...`).
const TESTNET_VERSION: u8 = 0xc4;

/// P2SH (Pay-to-Script-Hash) Bitcoin address, including BIP49 nested SegWit (`P2SH-P2WPKH`).
///
/// Mainnet addresses start with `3` (version byte `0x05`) and testnet addresses
/// start with `2` (version byte `0xc4`).
///
/// For BIP49 nested SegWit (`P2SH-P2WPKH`), use [`P2SHAddress::from_public_key_p2wpkh`],
/// which builds the witness program redeem script `0x00 0x14 <HASH160(compressed_pubkey)>`,
/// hashes it with `HASH160`, and encodes it with Base58Check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2SHAddress {
    hash: [u8; 20],
    network: Network,
    encoded: String,
}

impl P2SHAddress {
    /// Build the 22-byte BIP49 P2SH-P2WPKH redeem script (`OP_0 <20-byte key hash>`)
    /// for a compressed public key.
    pub fn p2wpkh_redeem_script(public_key: &PublicKey) -> [u8; 22] {
        let key_hash = hash160(&public_key.to_compressed());
        let mut redeem_script = [0u8; 22];
        redeem_script[0] = 0x00; // OP_0 (witness version 0)
        redeem_script[1] = 0x14; // Push 20 bytes
        redeem_script[2..22].copy_from_slice(&key_hash);
        redeem_script
    }

    /// Generate a BIP49 nested SegWit (`P2SH-P2WPKH`) address from a public key.
    ///
    /// Computes `Base58Check(version, HASH160(0x00 || 0x14 || HASH160(compressed_pubkey)))`.
    ///
    /// # Example
    /// ```
    /// use rustywallet_keys::prelude::*;
    /// use rustywallet_address::{P2SHAddress, Network};
    ///
    /// let private_key = PrivateKey::random();
    /// let public_key = private_key.public_key();
    /// let address = P2SHAddress::from_public_key_p2wpkh(&public_key, Network::BitcoinMainnet).unwrap();
    /// assert!(address.to_string().starts_with('3'));
    /// ```
    pub fn from_public_key_p2wpkh(
        public_key: &PublicKey,
        network: Network,
    ) -> Result<Self, AddressError> {
        let redeem_script = Self::p2wpkh_redeem_script(public_key);
        Self::from_redeem_script(&redeem_script, network)
    }

    /// Generate a P2SH address from an arbitrary redeem script.
    pub fn from_redeem_script(
        redeem_script: &[u8],
        network: Network,
    ) -> Result<Self, AddressError> {
        let script_hash = hash160(redeem_script);
        Self::from_script_hash(script_hash, network)
    }

    /// Generate a P2SH address directly from a 20-byte script hash (`HASH160(redeemScript)`).
    pub fn from_script_hash(hash: [u8; 20], network: Network) -> Result<Self, AddressError> {
        if !network.is_bitcoin() {
            return Err(AddressError::NetworkMismatch {
                expected: "Bitcoin".to_string(),
                actual: network.to_string(),
            });
        }

        let version = Self::version_byte(network);
        let encoded = Base58Check::encode(version, &hash);

        Ok(Self {
            hash,
            network,
            encoded,
        })
    }

    /// Parse a P2SH address from string.
    pub fn parse(s: &str) -> Result<Self, AddressError> {
        s.parse()
    }

    /// Validate a P2SH address string.
    pub fn validate(s: &str) -> Result<(), AddressError> {
        s.parse::<Self>().map(|_| ())
    }

    /// Get the 20-byte script hash (`HASH160(redeemScript)`).
    #[inline]
    pub fn hash(&self) -> &[u8; 20] {
        &self.hash
    }

    /// Get the 20-byte script hash (`HASH160(redeemScript)`).
    #[inline]
    pub fn script_hash(&self) -> &[u8; 20] {
        &self.hash
    }

    /// Get the network.
    #[inline]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Get version byte for network.
    fn version_byte(network: Network) -> u8 {
        match network {
            Network::BitcoinMainnet => MAINNET_VERSION,
            Network::BitcoinTestnet => TESTNET_VERSION,
            _ => MAINNET_VERSION,
        }
    }
}

impl std::fmt::Display for P2SHAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.encoded)
    }
}

impl std::str::FromStr for P2SHAddress {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (version, payload) = Base58Check::decode(s)?;

        let network = match version {
            MAINNET_VERSION => Network::BitcoinMainnet,
            TESTNET_VERSION => Network::BitcoinTestnet,
            _ => {
                return Err(AddressError::InvalidFormat(format!(
                    "Unknown P2SH version byte: 0x{:02x}",
                    version
                )))
            }
        };

        if payload.len() != 20 {
            return Err(AddressError::InvalidFormat(format!(
                "Invalid script hash length: expected 20, got {}",
                payload.len()
            )));
        }

        let mut hash = [0u8; 20];
        hash.copy_from_slice(&payload);

        Ok(Self {
            hash,
            network,
            encoded: s.to_string(),
        })
    }
}

/// Calculate HASH160 (SHA256 + RIPEMD160).
fn hash160(data: &[u8]) -> [u8; 20] {
    let sha256_hash = Sha256::digest(data);
    let ripemd_hash = Ripemd160::digest(sha256_hash);
    let mut result = [0u8; 20];
    result.copy_from_slice(&ripemd_hash);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_p2sh_p2wpkh_mainnet() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        let address =
            P2SHAddress::from_public_key_p2wpkh(&public_key, Network::BitcoinMainnet).unwrap();
        assert!(address.to_string().starts_with('3'));
    }

    #[test]
    fn test_p2sh_p2wpkh_testnet() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        let address =
            P2SHAddress::from_public_key_p2wpkh(&public_key, Network::BitcoinTestnet).unwrap();
        assert!(address.to_string().starts_with('2'));
    }

    #[test]
    fn test_p2sh_roundtrip() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        let address =
            P2SHAddress::from_public_key_p2wpkh(&public_key, Network::BitcoinMainnet).unwrap();
        let parsed: P2SHAddress = address.to_string().parse().unwrap();
        assert_eq!(address.hash(), parsed.hash());
        assert_eq!(address.script_hash(), parsed.script_hash());
        assert_eq!(address.network(), parsed.network());
    }

    #[test]
    fn test_p2sh_rejects_p2pkh_and_ethereum() {
        assert!(P2SHAddress::parse("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH").is_err());

        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();
        assert!(P2SHAddress::from_public_key_p2wpkh(&public_key, Network::Ethereum).is_err());
    }
}
