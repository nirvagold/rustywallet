//! Address derivation from descriptors
//!
//! Generates addresses from descriptors for different networks.

use crate::descriptor::Descriptor;
use crate::error::DescriptorError;
use crate::script::{generate_script_pubkey, ScriptType};
use bech32::{segwit, Hrp};
use rustywallet_address::Network;

/// Address string derived from a descriptor
pub type AddressString = String;

/// Derive an address from a descriptor at a specific index
pub fn derive_address(
    descriptor: &Descriptor,
    network: Network,
    index: u32,
) -> Result<AddressString, DescriptorError> {
    let script = generate_script_pubkey(descriptor, index)?;

    match script.script_type() {
        ScriptType::P2pk => Err(DescriptorError::AddressError(
            "P2PK scripts don't have standard addresses".into(),
        )),
        ScriptType::P2pkh => {
            if script.as_bytes().len() != 25 {
                return Err(DescriptorError::ScriptError("Invalid P2PKH script".into()));
            }
            let pubkey_hash = &script.as_bytes()[3..23];

            let version = match network {
                Network::BitcoinMainnet => 0x00,
                Network::BitcoinTestnet => 0x6f,
                _ => {
                    return Err(DescriptorError::AddressError(
                        "Unsupported network for P2PKH".into(),
                    ))
                }
            };

            Ok(base58check_encode(version, pubkey_hash))
        }
        ScriptType::P2sh => {
            if script.as_bytes().len() != 23 {
                return Err(DescriptorError::ScriptError("Invalid P2SH script".into()));
            }
            let script_hash = &script.as_bytes()[2..22];

            let version = match network {
                Network::BitcoinMainnet => 0x05,
                Network::BitcoinTestnet => 0xc4,
                _ => {
                    return Err(DescriptorError::AddressError(
                        "Unsupported network for P2SH".into(),
                    ))
                }
            };

            Ok(base58check_encode(version, script_hash))
        }
        ScriptType::P2wpkh => {
            if script.as_bytes().len() != 22 {
                return Err(DescriptorError::ScriptError("Invalid P2WPKH script".into()));
            }
            let program = &script.as_bytes()[2..22];
            encode_segwit_address(network, segwit::VERSION_0, program)
        }
        ScriptType::P2wsh => {
            if script.as_bytes().len() != 34 {
                return Err(DescriptorError::ScriptError("Invalid P2WSH script".into()));
            }
            let program = &script.as_bytes()[2..34];
            encode_segwit_address(network, segwit::VERSION_0, program)
        }
        ScriptType::P2tr => {
            if script.as_bytes().len() != 34 {
                return Err(DescriptorError::ScriptError("Invalid P2TR script".into()));
            }
            let program = &script.as_bytes()[2..34];
            encode_segwit_address(network, segwit::VERSION_1, program)
        }
    }
}

/// Derive multiple addresses from a ranged descriptor
pub fn derive_addresses(
    descriptor: &Descriptor,
    network: Network,
    start: u32,
    count: u32,
) -> Result<Vec<AddressString>, DescriptorError> {
    let mut addresses = Vec::with_capacity(count as usize);

    for i in start..start + count {
        let addr = derive_address(descriptor, network, i)?;
        addresses.push(addr);
    }

    Ok(addresses)
}

/// Encode a BIP173/BIP350 SegWit (v0 Bech32 or v1 Bech32m) address.
fn encode_segwit_address(
    network: Network,
    version: bech32::Fe32,
    program: &[u8],
) -> Result<String, DescriptorError> {
    let hrp_str = match network {
        Network::BitcoinMainnet => "bc",
        Network::BitcoinTestnet => "tb",
        _ => {
            return Err(DescriptorError::AddressError(
                "Unsupported network for SegWit address".into(),
            ))
        }
    };

    let hrp = Hrp::parse(hrp_str).map_err(|e| DescriptorError::AddressError(e.to_string()))?;
    segwit::encode(hrp, version, program).map_err(|e| DescriptorError::AddressError(e.to_string()))
}

/// Base58check encode
fn base58check_encode(version: u8, data: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let mut payload = Vec::with_capacity(1 + data.len() + 4);
    payload.push(version);
    payload.extend_from_slice(data);

    let hash1 = Sha256::digest(&payload);
    let hash2 = Sha256::digest(hash1);

    payload.extend_from_slice(&hash2[..4]);

    bs58::encode(payload).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::Descriptor;

    #[test]
    fn test_derive_pkh_address() {
        let desc = "pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";
        let descriptor = Descriptor::parse(desc).unwrap();

        let address = derive_address(&descriptor, Network::BitcoinMainnet, 0).unwrap();
        assert!(address.starts_with('1'));
    }

    #[test]
    fn test_derive_wpkh_address() {
        let desc = "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";
        let descriptor = Descriptor::parse(desc).unwrap();

        let address = derive_address(&descriptor, Network::BitcoinMainnet, 0).unwrap();
        assert!(address.starts_with("bc1q"));
        assert_eq!(address.len(), 42);
    }

    #[test]
    fn test_derive_sh_wpkh_address() {
        let desc = "sh(wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5))";
        let descriptor = Descriptor::parse(desc).unwrap();

        let address = derive_address(&descriptor, Network::BitcoinMainnet, 0).unwrap();
        assert!(address.starts_with('3'));
    }

    #[test]
    fn test_derive_tr_address() {
        let desc = "tr(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";
        let descriptor = Descriptor::parse(desc).unwrap();

        let address = derive_address(&descriptor, Network::BitcoinMainnet, 0).unwrap();
        assert!(address.starts_with("bc1p"));
        assert_eq!(address.len(), 62);
    }

    #[test]
    fn test_derive_multiple_addresses() {
        let desc = "wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)";
        let descriptor = Descriptor::parse(desc).unwrap();

        let addresses = derive_addresses(&descriptor, Network::BitcoinMainnet, 0, 5).unwrap();

        assert_eq!(addresses.len(), 5);
        for i in 0..addresses.len() {
            assert!(addresses[i].starts_with("bc1q"));
            assert_eq!(addresses[i].len(), 42);
            for j in i + 1..addresses.len() {
                assert_ne!(addresses[i], addresses[j]);
            }
        }
    }
}
