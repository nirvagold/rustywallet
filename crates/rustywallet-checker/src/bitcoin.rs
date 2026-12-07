//! Bitcoin balance checker using public blockchain APIs.

use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::CheckerError;

const BECH32_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

/// Bitcoin balance result
#[derive(Debug, Clone)]
pub struct BitcoinBalance {
    /// The address checked
    pub address: String,
    /// Confirmed balance in satoshis
    pub balance: u64,
    /// Unconfirmed balance in satoshis
    pub unconfirmed: i64,
    /// Total received in satoshis
    pub total_received: u64,
    /// Total sent in satoshis
    pub total_sent: u64,
    /// Number of transactions
    pub tx_count: u64,
}

#[derive(Debug, Deserialize)]
struct BlockchainInfoResponse {
    #[serde(rename = "final_balance")]
    final_balance: u64,
    #[serde(rename = "total_received")]
    total_received: u64,
    #[serde(rename = "total_sent")]
    total_sent: u64,
    #[serde(rename = "n_tx")]
    n_tx: u64,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct BlockstreamResponse {
    address: String,
    chain_stats: ChainStats,
    mempool_stats: MempoolStats,
}

#[derive(Debug, Deserialize)]
struct ChainStats {
    funded_txo_sum: u64,
    spent_txo_sum: u64,
    tx_count: u64,
}

#[derive(Debug, Deserialize)]
struct MempoolStats {
    funded_txo_sum: u64,
    spent_txo_sum: u64,
}

/// Check Bitcoin address balance using public blockchain APIs
///
/// # Arguments
/// * `address` - Bitcoin address (any format: legacy, segwit, taproot)
///
/// # Returns
/// Balance information including confirmed and unconfirmed amounts
///
/// # Example
/// ```no_run
/// use rustywallet_checker::bitcoin::check_btc_balance;
///
/// #[tokio::main]
/// async fn main() {
///     let balance = check_btc_balance("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await.unwrap();
///     println!("Balance: {} satoshis", balance.balance);
/// }
/// ```
pub async fn check_btc_balance(address: &str) -> Result<BitcoinBalance, CheckerError> {
    // Validate address format strictly (prevents URL path injection)
    if !is_valid_btc_address(address) {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    // Try mempool.space / blockstream.info first (supports all address types)
    match check_via_blockstream(address).await {
        Ok(balance) => Ok(balance),
        Err(e) => {
            // Fallback to blockchain.info for legacy addresses
            if address.starts_with('1') || address.starts_with('3') {
                match check_via_blockchain_info(address).await {
                    Ok(balance) => Ok(balance),
                    Err(_) => Err(e),
                }
            } else {
                Err(e)
            }
        }
    }
}

async fn check_via_blockstream(address: &str) -> Result<BitcoinBalance, CheckerError> {
    // Try mempool.space first, then blockstream
    let urls = [
        format!("https://mempool.space/api/address/{}", address),
        format!("https://blockstream.info/api/address/{}", address),
    ];

    let client = crate::shared_http_client();
    let mut last_error = None;

    for url in urls {
        let response = match client
            .get(&url)
            .timeout(Duration::from_secs(10))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_error = Some(CheckerError::Network(e));
                continue;
            }
        };

        if response.status() == 429 {
            last_error = Some(CheckerError::RateLimited);
            continue;
        }

        // Only 404 indicates an unseen address (0 balance); 400 is an API/input error
        if response.status() == 404 {
            return Ok(BitcoinBalance {
                address: address.to_string(),
                balance: 0,
                unconfirmed: 0,
                total_received: 0,
                total_sent: 0,
                tx_count: 0,
            });
        }

        if !response.status().is_success() {
            last_error = Some(CheckerError::ApiError(format!(
                "API returned status {}",
                response.status()
            )));
            continue;
        }

        let data: BlockstreamResponse = match response.json().await {
            Ok(d) => d,
            Err(e) => {
                last_error = Some(CheckerError::ParseError(e.to_string()));
                continue;
            }
        };

        let confirmed_balance = data
            .chain_stats
            .funded_txo_sum
            .saturating_sub(data.chain_stats.spent_txo_sum);
        let unconfirmed = (i128::from(data.mempool_stats.funded_txo_sum)
            - i128::from(data.mempool_stats.spent_txo_sum))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

        return Ok(BitcoinBalance {
            address: address.to_string(),
            balance: confirmed_balance,
            unconfirmed,
            total_received: data.chain_stats.funded_txo_sum,
            total_sent: data.chain_stats.spent_txo_sum,
            tx_count: data.chain_stats.tx_count,
        });
    }

    Err(last_error.unwrap_or_else(|| CheckerError::ApiError("All providers failed".to_string())))
}

async fn check_via_blockchain_info(address: &str) -> Result<BitcoinBalance, CheckerError> {
    let url = format!("https://blockchain.info/rawaddr/{}?limit=0", address);
    let client = crate::shared_http_client();

    let response = client
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await?;

    if response.status() == 429 {
        return Err(CheckerError::RateLimited);
    }

    if !response.status().is_success() {
        return Err(CheckerError::ApiError(format!(
            "API returned status {}",
            response.status()
        )));
    }

    let data: BlockchainInfoResponse = response
        .json()
        .await
        .map_err(|e| CheckerError::ParseError(e.to_string()))?;

    Ok(BitcoinBalance {
        address: address.to_string(),
        balance: data.final_balance,
        unconfirmed: 0, // blockchain.info doesn't separate unconfirmed in this endpoint
        total_received: data.total_received,
        total_sent: data.total_sent,
        tx_count: data.n_tx,
    })
}

/// Decode and validate a Base58Check Bitcoin address, returning `(version_byte, hash160)`.
pub(crate) fn decode_base58check(address: &str) -> Result<(u8, [u8; 20]), CheckerError> {
    if address.is_empty()
        || !(25..=34).contains(&address.len())
        || !address.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|_| CheckerError::InvalidAddress(address.to_string()))?;

    // Base58Check: 1 byte version + 20 bytes payload + 4 bytes double-SHA256 checksum
    if decoded.len() != 25 {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    let first_hash = Sha256::digest(&decoded[..21]);
    let checksum = Sha256::digest(first_hash);
    if decoded[21..25] != checksum[..4] {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    let mut hash160 = [0u8; 20];
    hash160.copy_from_slice(&decoded[1..21]);
    Ok((decoded[0], hash160))
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (b >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, CheckerError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::new();
    let maxv: u32 = (1 << to) - 1;

    for &value in data {
        let value = value as u32;
        if (value >> from) != 0 {
            return Err(CheckerError::InvalidAddress("Invalid data".to_string()));
        }
        acc = (acc << from) | value;
        bits += from;
        while bits >= to {
            bits -= to;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            ret.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(CheckerError::InvalidAddress("Invalid padding".to_string()));
    }

    Ok(ret)
}

/// Decode and strictly validate a BIP-173 / BIP-350 SegWit Bech32/Bech32m address.
///
/// Validates HRP (`bc` or `tb`), no mixed case, Bech32/Bech32m polymod checksum,
/// witness version (`0..=16`), and witness program length (`2..=40`, and `20 | 32` for v0).
pub(crate) fn decode_segwit_address(address: &str) -> Result<(String, u8, Vec<u8>), CheckerError> {
    if address.is_empty()
        || address.len() > 90
        || !address.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    // BIP-173 forbids mixed case
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    if has_upper && has_lower {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    let lower = address.to_ascii_lowercase();
    let pos = lower
        .rfind('1')
        .ok_or_else(|| CheckerError::InvalidAddress(address.to_string()))?;

    let hrp = &lower[..pos];
    if hrp != "bc" && hrp != "tb" {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    let data_part = &lower[pos + 1..];
    if data_part.len() < 7 {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    let mut data = Vec::with_capacity(data_part.len());
    for c in data_part.chars() {
        let idx = BECH32_CHARSET
            .find(c)
            .ok_or_else(|| CheckerError::InvalidAddress(address.to_string()))?;
        data.push(idx as u8);
    }

    let version = data[0];
    if version > 16 {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    // Verify BIP-173 (Bech32 for v0) or BIP-350 (Bech32m for v1..=16) checksum
    let mut check_input = bech32_hrp_expand(hrp);
    check_input.extend_from_slice(&data);
    let polymod = bech32_polymod(&check_input);
    let expected_const = if version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if polymod != expected_const {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    // Strip 6-char checksum and decode witness program
    let payload_5bit = &data[1..data.len() - 6];
    let program = convert_bits(payload_5bit, 5, 8, false)?;

    // BIP-141 / BIP-350 witness program length rules
    if !(2..=40).contains(&program.len()) {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }
    if version == 0 && program.len() != 20 && program.len() != 32 {
        return Err(CheckerError::InvalidAddress(address.to_string()));
    }

    Ok((hrp.to_string(), version, program))
}

/// Strict Bitcoin address validation (rejects URL injection characters, invalid
/// alphabets, bad checksums, and invalid SegWit versions/lengths).
pub(crate) fn is_valid_btc_address(address: &str) -> bool {
    if address.is_empty() || !address.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }

    // Legacy Base58Check: mainnet P2PKH (1 / 0x00), P2SH (3 / 0x05),
    // testnet P2PKH (m/n / 0x6f), P2SH (2 / 0xc4)
    if let Ok((version, _)) = decode_base58check(address) {
        return matches!(version, 0x00 | 0x05 | 0x6f | 0xc4);
    }

    // SegWit / Taproot Bech32 / Bech32m
    decode_segwit_address(address).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_btc_addresses() {
        // Legacy P2PKH
        assert!(is_valid_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        // Legacy P2SH
        assert!(is_valid_btc_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"));
        // SegWit v0 P2WPKH (Bech32)
        assert!(is_valid_btc_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        ));
        // Taproot v1 P2TR (Bech32m)
        assert!(is_valid_btc_address(
            "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
        ));
    }

    #[test]
    fn test_invalid_btc_addresses() {
        assert!(!is_valid_btc_address("invalid"));
        assert!(!is_valid_btc_address("0x1234"));
        assert!(!is_valid_btc_address(""));
        // URL injection attempts
        assert!(!is_valid_btc_address(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa/../tx"
        ));
        assert!(!is_valid_btc_address(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?x=1"
        ));
        assert!(!is_valid_btc_address(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa#frag"
        ));
        assert!(!is_valid_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa "));
        assert!(!is_valid_btc_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4/utxo"
        ));
        // Bad Base58Check checksum (last char flipped)
        assert!(!is_valid_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));
        // Invalid Base58 characters (0, O, I, l)
        assert!(!is_valid_btc_address("1OIl000000000000000000000000000000"));
        // Bad Bech32 checksum
        assert!(!is_valid_btc_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"
        ));
        // Mixed case Bech32
        assert!(!is_valid_btc_address(
            "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        ));
    }
}
