//! Hex encoding utilities for Ethereum addresses.

use crate::error::AddressError;

/// Hex encoder/decoder.
pub struct HexEncoder;

impl HexEncoder {
    /// Encode bytes to lowercase hex string.
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Decode hex string to bytes.
    pub fn decode(s: &str) -> Result<Vec<u8>, AddressError> {
        let s = s.strip_prefix("0x").unwrap_or(s);

        if !s.is_ascii() {
            return Err(AddressError::InvalidFormat(
                "Invalid hex character".to_string(),
            ));
        }

        if s.len() % 2 != 0 {
            return Err(AddressError::InvalidFormat(
                "Odd hex string length".to_string(),
            ));
        }

        s.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let hi = hex_nibble(pair[0])?;
                let lo = hex_nibble(pair[1])?;
                Ok((hi << 4) | lo)
            })
            .collect()
    }
}

fn hex_nibble(b: u8) -> Result<u8, AddressError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AddressError::InvalidFormat(
            "Invalid hex character".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, EthereumAddress};

    #[test]
    fn test_hex_roundtrip() {
        let data = [0xde, 0xad, 0xbe, 0xef];
        let encoded = HexEncoder::encode(&data);
        assert_eq!(encoded, "deadbeef");

        let decoded = HexEncoder::decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_hex_with_prefix() {
        let decoded = HexEncoder::decode("0xdeadbeef").unwrap();
        assert_eq!(decoded, [0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_hex_non_ascii_utf8_no_panic() {
        let evil = "0x1₠000000000000000000000000000000000000";
        assert!(HexEncoder::decode(evil).is_err());
        assert!(EthereumAddress::parse(evil).is_err());
        assert!(Address::parse(evil).is_err());
        assert!(HexEncoder::decode("0x+1").is_err());
    }
}
