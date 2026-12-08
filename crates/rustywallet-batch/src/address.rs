//! Batch address generation.
//!
//! This module provides [`BatchAddressGenerator`] for generating large batches
//! of addresses efficiently with parallel processing and streaming output:
//! - [`generate_vec`](BatchAddressGenerator::generate_vec) / [`generate_stream`](BatchAddressGenerator::generate_stream):
//!   generates cryptographically independent random key-address pairs using per-chunk
//!   OS-seeded ChaCha20 CSPRNGs and fast direct encoding.
//! - [`generate_incremental_vec`](BatchAddressGenerator::generate_incremental_vec):
//!   derives sequential key-address ranges using genuine secp256k1 projective point addition
//!   (`P += G`) and Montgomery batch Z-coordinate inversion.
//!
//! ## Supported Address Types
//!
//! - **P2PKH** - Legacy Bitcoin addresses (1...)
//! - **P2WPKH** - SegWit Bitcoin addresses (bc1q...)
//! - **P2TR** - Taproot Bitcoin addresses (bc1p...)

use crate::error::BatchError;
use crate::fast_gen::{
    add_u128_to_bytes, affine_to_compressed, affine_to_uncompressed, EcBatchStepper,
    DEFAULT_EC_BATCH_SIZE,
};
use bech32::Hrp;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use ripemd::Ripemd160;
use rustywallet_address::{Network, P2TRAddress};
use rustywallet_keys::private_key::PrivateKey;
use rustywallet_keys::public_key::PublicKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Compute HASH160 = RIPEMD160(SHA256(data)).
#[inline]
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    out
}

/// Encode a P2PKH address directly from a 33-byte compressed public key.
#[inline]
pub fn encode_p2pkh_from_compressed(compressed: &[u8; 33], network: Network) -> String {
    let h160 = hash160(compressed);
    let version: u8 = match network {
        Network::BitcoinTestnet => 0x6f,
        _ => 0x00,
    };
    let mut payload = [0u8; 25];
    payload[0] = version;
    payload[1..21].copy_from_slice(&h160);
    let c1 = Sha256::digest(&payload[..21]);
    let c2 = Sha256::digest(c1);
    payload[21..25].copy_from_slice(&c2[..4]);
    bs58::encode(&payload).into_string()
}

/// Encode a P2WPKH address directly from a 33-byte compressed public key.
#[inline]
pub fn encode_p2wpkh_from_compressed(
    compressed: &[u8; 33],
    network: Network,
) -> Result<String, BatchError> {
    let h160 = hash160(compressed);
    let hrp_str = match network {
        Network::BitcoinTestnet => "tb",
        _ => "bc",
    };
    let hrp = Hrp::parse_unchecked(hrp_str);
    bech32::segwit::encode(hrp, bech32::segwit::VERSION_0, &h160)
        .map_err(|e| BatchError::generation_error(e.to_string()))
}

/// Supported address types for batch generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BatchAddressType {
    /// Pay-to-Public-Key-Hash (Legacy) - addresses starting with `1` (mainnet)
    P2PKH,
    /// Pay-to-Witness-Public-Key-Hash (SegWit) - addresses starting with `bc1q` (mainnet)
    P2WPKH,
    /// Pay-to-Taproot - addresses starting with `bc1p` (mainnet)
    P2TR,
}

impl BatchAddressType {
    /// Returns the address prefix for this type on mainnet.
    pub fn mainnet_prefix(&self) -> &'static str {
        match self {
            BatchAddressType::P2PKH => "1",
            BatchAddressType::P2WPKH => "bc1q",
            BatchAddressType::P2TR => "bc1p",
        }
    }

    /// Returns the address prefix for this type on testnet.
    pub fn testnet_prefix(&self) -> &'static str {
        match self {
            BatchAddressType::P2PKH => "m/n",
            BatchAddressType::P2WPKH => "tb1q",
            BatchAddressType::P2TR => "tb1p",
        }
    }
}

impl std::fmt::Display for BatchAddressType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BatchAddressType::P2PKH => write!(f, "P2PKH"),
            BatchAddressType::P2WPKH => write!(f, "P2WPKH"),
            BatchAddressType::P2TR => write!(f, "P2TR"),
        }
    }
}

/// Batch address generator for efficient address generation.
///
/// # Example
///
/// ```rust
/// use rustywallet_batch::address::{BatchAddressGenerator, BatchAddressType};
/// use rustywallet_address::Network;
///
/// let generator = BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet);
/// let addresses = generator.generate_vec(100).unwrap();
/// assert_eq!(addresses.len(), 100);
/// ```
#[derive(Debug, Clone)]
pub struct BatchAddressGenerator {
    address_type: BatchAddressType,
    network: Network,
    parallel: bool,
    chunk_size: usize,
}

impl BatchAddressGenerator {
    /// Create a new batch address generator.
    pub fn new(address_type: BatchAddressType, network: Network) -> Self {
        Self {
            address_type,
            network,
            parallel: true,
            chunk_size: 1000,
        }
    }

    /// Enable or disable parallel processing.
    pub fn parallel(mut self, enabled: bool) -> Self {
        self.parallel = enabled;
        self
    }

    /// Set the chunk size for streaming operations.
    pub fn chunk_size(mut self, size: usize) -> Self {
        self.chunk_size = size.max(1);
        self
    }

    /// Get the address type.
    #[inline]
    pub fn address_type(&self) -> BatchAddressType {
        self.address_type
    }

    /// Get the network.
    #[inline]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Generate addresses as a streaming iterator.
    pub fn generate_stream(&self, count: usize) -> AddressStream {
        AddressStream::new(
            self.address_type,
            self.network,
            count,
            self.parallel,
            self.chunk_size,
        )
    }

    /// Generate cryptographically independent random key-address pairs into a vector.
    pub fn generate_vec(&self, count: usize) -> Result<Vec<(PrivateKey, String)>, BatchError> {
        if !self.network.is_bitcoin() {
            return Err(BatchError::invalid_config(format!(
                "Network {} is not supported for Bitcoin address generation",
                self.network
            )));
        }

        if count == 0 {
            return Ok(Vec::new());
        }

        if self.parallel {
            self.generate_parallel_vec(count)
        } else {
            self.generate_sequential_vec(count)
        }
    }

    /// Generate a sequential range of `(PrivateKey, address)` pairs starting from `start_key`
    /// using genuine secp256k1 EC point addition (`P += G`) + Montgomery batch Z-inversion.
    ///
    /// Much faster than independent random generation because scalar multiplication is performed
    /// once per worker partition and modular inversion once per 256 points.
    pub fn generate_incremental_vec(
        &self,
        start_key: &PrivateKey,
        count: usize,
    ) -> Result<Vec<(PrivateKey, String)>, BatchError> {
        if !self.network.is_bitcoin() {
            return Err(BatchError::invalid_config(format!(
                "Network {} is not supported for Bitcoin address generation",
                self.network
            )));
        }
        if count == 0 {
            return Ok(Vec::new());
        }

        let address_type = self.address_type;
        let network = self.network;
        let batch_size = DEFAULT_EC_BATCH_SIZE;

        if !self.parallel || count <= batch_size {
            let mut stepper = EcBatchStepper::from_key(start_key, 1, true);
            let mut out = Vec::with_capacity(count);
            let mut remaining = count;
            while remaining > 0 {
                let n = remaining.min(batch_size);
                let mut err: Option<BatchError> = None;
                stepper.next_batch_with(n, |k_bytes, aff| {
                    let sk = match PrivateKey::from_bytes(*k_bytes) {
                        Ok(k) => k,
                        Err(e) => {
                            err = Some(BatchError::generation_error(e.to_string()));
                            return Some(());
                        }
                    };
                    match encode_from_affine(address_type, network, aff) {
                        Ok(addr) => {
                            out.push((sk, addr));
                            None::<()>
                        }
                        Err(e) => {
                            err = Some(e);
                            Some(())
                        }
                    }
                });
                if let Some(e) = err {
                    return Err(e);
                }
                remaining -= n;
            }
            return Ok(out);
        }

        let num_workers = rayon::current_num_threads().max(1);
        let chunk_size = count.div_ceil(num_workers).max(batch_size);
        let num_chunks = count.div_ceil(chunk_size);
        let base_bytes = Zeroizing::new(start_key.to_bytes());

        let chunks: Result<Vec<Vec<(PrivateKey, String)>>, BatchError> = (0..num_chunks)
            .into_par_iter()
            .map(|chunk_idx| {
                let offset = chunk_idx * chunk_size;
                let chunk_count = (count - offset).min(chunk_size);

                let mut start_bytes = Zeroizing::new(*base_bytes);
                add_u128_to_bytes(&mut start_bytes, offset as u128);
                let chunk_start = PrivateKey::from_bytes(*start_bytes)
                    .map_err(|e| BatchError::generation_error(e.to_string()))?;

                let mut stepper = EcBatchStepper::from_key(&chunk_start, 1, true);
                let mut local = Vec::with_capacity(chunk_count);
                let mut remaining = chunk_count;
                while remaining > 0 {
                    let n = remaining.min(batch_size);
                    let mut err: Option<BatchError> = None;
                    stepper.next_batch_with(n, |k_bytes, aff| {
                        let sk = match PrivateKey::from_bytes(*k_bytes) {
                            Ok(k) => k,
                            Err(e) => {
                                err = Some(BatchError::generation_error(e.to_string()));
                                return Some(());
                            }
                        };
                        match encode_from_affine(address_type, network, aff) {
                            Ok(addr) => {
                                local.push((sk, addr));
                                None::<()>
                            }
                            Err(e) => {
                                err = Some(e);
                                Some(())
                            }
                        }
                    });
                    if let Some(e) = err {
                        return Err(e);
                    }
                    remaining -= n;
                }
                Ok(local)
            })
            .collect();

        let chunks = chunks?;
        let mut out = Vec::with_capacity(count);
        for chunk in chunks {
            out.extend(chunk);
        }
        Ok(out)
    }

    fn generate_sequential_vec(
        &self,
        count: usize,
    ) -> Result<Vec<(PrivateKey, String)>, BatchError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        let mut rng = ChaCha20Rng::from_seed(*seed);

        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let key = PrivateKey::random_with_rng(&mut rng);
            let addr = derive_address_from_key(&key, self.address_type, self.network)?;
            out.push((key, addr));
        }
        Ok(out)
    }

    fn generate_parallel_vec(&self, count: usize) -> Result<Vec<(PrivateKey, String)>, BatchError> {
        let address_type = self.address_type;
        let network = self.network;
        let chunk_size = self.chunk_size.max(64);
        let num_chunks = count.div_ceil(chunk_size);

        let chunks: Result<Vec<Vec<(PrivateKey, String)>>, BatchError> = (0..num_chunks)
            .into_par_iter()
            .map(|chunk_idx| {
                let start = chunk_idx * chunk_size;
                let chunk_count = (count - start).min(chunk_size);

                let mut seed = Zeroizing::new([0u8; 32]);
                rand::rngs::OsRng.fill_bytes(&mut *seed);
                let mut rng = ChaCha20Rng::from_seed(*seed);

                let mut local = Vec::with_capacity(chunk_count);
                for _ in 0..chunk_count {
                    let key = PrivateKey::random_with_rng(&mut rng);
                    let addr = derive_address_from_key(&key, address_type, network)?;
                    local.push((key, addr));
                }
                Ok(local)
            })
            .collect();

        let chunks = chunks?;
        let mut out = Vec::with_capacity(count);
        for chunk in chunks {
            out.extend(chunk);
        }
        Ok(out)
    }
}

#[inline]
fn encode_from_affine(
    address_type: BatchAddressType,
    network: Network,
    aff: &k256::AffinePoint,
) -> Result<String, BatchError> {
    match address_type {
        BatchAddressType::P2PKH => {
            let compressed = affine_to_compressed(aff);
            Ok(encode_p2pkh_from_compressed(&compressed, network))
        }
        BatchAddressType::P2WPKH => {
            let compressed = affine_to_compressed(aff);
            encode_p2wpkh_from_compressed(&compressed, network)
        }
        BatchAddressType::P2TR => {
            // Delegate P2TR to `rustywallet-address` (using fast uncompressed import) so BIP341
            // TapTweak behavior always stays 100% consistent with `P2TRAddress::from_public_key`.
            let uncompressed = affine_to_uncompressed(aff);
            let pubkey = PublicKey::from_uncompressed(&uncompressed)
                .map_err(|e| BatchError::generation_error(e.to_string()))?;
            P2TRAddress::from_public_key(&pubkey, network)
                .map(|a| a.to_string())
                .map_err(|e| BatchError::generation_error(e.to_string()))
        }
    }
}

#[inline]
fn derive_address_from_key(
    key: &PrivateKey,
    address_type: BatchAddressType,
    network: Network,
) -> Result<String, BatchError> {
    let pubkey = key.public_key();
    match address_type {
        BatchAddressType::P2PKH => Ok(encode_p2pkh_from_compressed(
            &pubkey.to_compressed(),
            network,
        )),
        BatchAddressType::P2WPKH => encode_p2wpkh_from_compressed(&pubkey.to_compressed(), network),
        BatchAddressType::P2TR => P2TRAddress::from_public_key(&pubkey, network)
            .map(|a| a.to_string())
            .map_err(|e| BatchError::generation_error(e.to_string())),
    }
}

/// Streaming iterator for batch address generation.
pub struct AddressStream {
    address_type: BatchAddressType,
    network: Network,
    remaining: usize,
    parallel: bool,
    chunk_size: usize,
    current_chunk: std::vec::IntoIter<(PrivateKey, String)>,
}

impl AddressStream {
    fn new(
        address_type: BatchAddressType,
        network: Network,
        count: usize,
        parallel: bool,
        chunk_size: usize,
    ) -> Self {
        Self {
            address_type,
            network,
            remaining: count,
            parallel,
            chunk_size: chunk_size.max(1),
            current_chunk: Vec::new().into_iter(),
        }
    }

    fn generate_chunk(&mut self) -> Vec<(PrivateKey, String)> {
        let chunk_count = self.remaining.min(self.chunk_size);
        self.remaining -= chunk_count;

        let gen = BatchAddressGenerator::new(self.address_type, self.network)
            .parallel(self.parallel)
            .chunk_size((chunk_count / rayon::current_num_threads().max(1)).max(64));

        gen.generate_vec(chunk_count).unwrap_or_default()
    }

    /// Get the number of remaining addresses to generate.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.remaining + self.current_chunk.len()
    }
}

impl Iterator for AddressStream {
    type Item = (PrivateKey, String);

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(pair) = self.current_chunk.next() {
            return Some(pair);
        }

        if self.remaining > 0 {
            let chunk = self.generate_chunk();
            self.current_chunk = chunk.into_iter();
            self.current_chunk.next()
        } else {
            None
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.remaining();
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for AddressStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_address::{P2PKHAddress, P2WPKHAddress};

    #[test]
    fn test_batch_address_type_display() {
        assert_eq!(BatchAddressType::P2PKH.to_string(), "P2PKH");
        assert_eq!(BatchAddressType::P2WPKH.to_string(), "P2WPKH");
        assert_eq!(BatchAddressType::P2TR.to_string(), "P2TR");
    }

    #[test]
    fn test_batch_address_type_prefixes() {
        assert_eq!(BatchAddressType::P2PKH.mainnet_prefix(), "1");
        assert_eq!(BatchAddressType::P2WPKH.mainnet_prefix(), "bc1q");
        assert_eq!(BatchAddressType::P2TR.mainnet_prefix(), "bc1p");
    }

    #[test]
    fn test_generate_p2pkh_addresses() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2PKH, Network::BitcoinMainnet);
        let addresses = generator.generate_vec(10).unwrap();

        assert_eq!(addresses.len(), 10);
        for (key, addr) in &addresses {
            assert!(addr.starts_with('1'));
            let expected =
                P2PKHAddress::from_public_key(&key.public_key(), Network::BitcoinMainnet)
                    .unwrap()
                    .to_string();
            assert_eq!(addr, &expected);
        }
    }

    #[test]
    fn test_generate_p2wpkh_addresses() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet);
        let addresses = generator.generate_vec(10).unwrap();

        assert_eq!(addresses.len(), 10);
        for (key, addr) in &addresses {
            assert!(addr.starts_with("bc1q"));
            let expected =
                P2WPKHAddress::from_public_key(&key.public_key(), Network::BitcoinMainnet)
                    .unwrap()
                    .to_string();
            assert_eq!(addr, &expected);
        }
    }

    #[test]
    fn test_generate_p2tr_addresses() {
        let generator = BatchAddressGenerator::new(BatchAddressType::P2TR, Network::BitcoinMainnet);
        let addresses = generator.generate_vec(10).unwrap();

        assert_eq!(addresses.len(), 10);
        for (key, addr) in &addresses {
            assert!(addr.starts_with("bc1p"));
            let expected = P2TRAddress::from_public_key(&key.public_key(), Network::BitcoinMainnet)
                .unwrap()
                .to_string();
            assert_eq!(addr, &expected);
        }
    }

    #[test]
    fn test_generate_incremental_addresses_match_reference() {
        let base = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        for (addr_type, net) in [
            (BatchAddressType::P2PKH, Network::BitcoinMainnet),
            (BatchAddressType::P2WPKH, Network::BitcoinMainnet),
            (BatchAddressType::P2TR, Network::BitcoinMainnet),
            (BatchAddressType::P2WPKH, Network::BitcoinTestnet),
        ] {
            let gen = BatchAddressGenerator::new(addr_type, net);
            let pairs = gen.generate_incremental_vec(&base, 300).unwrap();
            assert_eq!(pairs.len(), 300);

            for (i, (key, addr)) in pairs.iter().enumerate() {
                assert_eq!(key.to_hex(), format!("{:064x}", i + 1));
                let pk = key.public_key();
                let expected = match addr_type {
                    BatchAddressType::P2PKH => {
                        P2PKHAddress::from_public_key(&pk, net).unwrap().to_string()
                    }
                    BatchAddressType::P2WPKH => P2WPKHAddress::from_public_key(&pk, net)
                        .unwrap()
                        .to_string(),
                    BatchAddressType::P2TR => {
                        P2TRAddress::from_public_key(&pk, net).unwrap().to_string()
                    }
                };
                assert_eq!(
                    addr, &expected,
                    "mismatch for {:?} at index {}",
                    addr_type, i
                );
            }
        }
    }

    #[test]
    fn test_generate_testnet_addresses() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinTestnet);
        let addresses = generator.generate_vec(10).unwrap();
        assert_eq!(addresses.len(), 10);
        for (_, addr) in &addresses {
            assert!(addr.starts_with("tb1q"));
        }
    }

    #[test]
    fn test_generate_stream() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet);
        let addresses: Vec<_> = generator.generate_stream(100).collect();
        assert_eq!(addresses.len(), 100);
    }

    #[test]
    fn test_generate_stream_parallel() {
        let generator = BatchAddressGenerator::new(BatchAddressType::P2TR, Network::BitcoinMainnet)
            .parallel(true)
            .chunk_size(50);

        let addresses: Vec<_> = generator.generate_stream(200).collect();
        assert_eq!(addresses.len(), 200);
        for (_, addr) in &addresses {
            assert!(addr.starts_with("bc1p"));
        }
    }

    #[test]
    fn test_generate_sequential() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2PKH, Network::BitcoinMainnet)
                .parallel(false);
        let addresses = generator.generate_vec(50).unwrap();
        assert_eq!(addresses.len(), 50);
    }

    #[test]
    fn test_addresses_are_unique() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet);
        let addresses = generator.generate_vec(100).unwrap();
        let unique_addrs: std::collections::HashSet<_> =
            addresses.iter().map(|(_, a)| a.clone()).collect();
        assert_eq!(unique_addrs.len(), addresses.len());
    }

    #[test]
    fn test_key_derives_to_address() {
        let generator =
            BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet);
        let addresses = generator.generate_vec(10).unwrap();

        for (key, addr) in addresses {
            let pubkey = key.public_key();
            let derived_addr = P2WPKHAddress::from_public_key(&pubkey, Network::BitcoinMainnet)
                .unwrap()
                .to_string();
            assert_eq!(addr, derived_addr);
        }
    }
}
