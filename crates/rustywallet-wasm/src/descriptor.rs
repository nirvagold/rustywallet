//! BIP380-386 output descriptor inspection, checksum verification, and ranged derivation.

use rustywallet_address::Network as AddressNetwork;
use rustywallet_descriptor::{
    add_checksum, compute_checksum, derive_address, generate_script_pubkey, strip_checksum,
    verify_checksum, Descriptor,
};
use serde::{Deserialize, Serialize};

use crate::codec::electrum_scripthash;

/// Maximum addresses derived per descriptor inspection call.
const MAX_DESCRIPTOR_COUNT: u32 = 100;

/// Single derived address & script from an output descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DescriptorAddressEntry {
    /// Derivation index.
    pub index: u32,
    /// Encoded Bitcoin address.
    pub address: String,
    /// Hex-encoded `scriptPubKey`.
    pub script_pubkey_hex: String,
    /// Electrum scripthash (`reversed SHA256(scriptPubKey)`).
    pub electrum_scripthash: String,
}

/// Complete BIP380 descriptor inspection result returned by [`inspect_descriptor_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DescriptorInspection {
    /// Descriptor without checksum.
    pub descriptor: String,
    /// Canonical descriptor with attached `#checksum`.
    pub canonical: String,
    /// Computed 8-character BIP380 checksum.
    pub checksum: String,
    /// Whether the input carried a `#checksum` suffix.
    pub has_checksum: bool,
    /// Verification result if a `#checksum` suffix was present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_valid: Option<bool>,
    /// Descriptor script wrapper (`pkh`, `wpkh`, `sh`, `wsh`, `tr`, `pk`, etc.).
    pub descriptor_type: String,
    /// Whether this descriptor produces SegWit outputs.
    pub is_segwit: bool,
    /// Whether this descriptor produces Taproot (`tr(...)`) outputs.
    pub is_taproot: bool,
    /// Whether the descriptor contains a wildcard (`*` or `*'`).
    pub has_wildcard: bool,
    /// Target Bitcoin network used for address encoding.
    pub network: String,
    /// Derived addresses (`0..count`, or 1 entry if non-ranged).
    pub addresses: Vec<DescriptorAddressEntry>,
}

fn parse_descriptor_network(network: &str) -> Result<(&'static str, AddressNetwork), String> {
    match network.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" | "bitcoin" | "btc" => Ok(("mainnet", AddressNetwork::BitcoinMainnet)),
        "testnet" | "testnet3" | "testnet4" | "signet" | "regtest" | "test" => {
            Ok(("testnet", AddressNetwork::BitcoinTestnet))
        }
        other => Err(format!(
            "Unsupported network '{other}' (expected 'mainnet' or 'testnet')"
        )),
    }
}

/// Inspect a BIP380-386 output descriptor, verify/compute its checksum, and derive `count` addresses.
pub fn inspect_descriptor_inner(
    desc: &str,
    count: u32,
    network: &str,
) -> Result<DescriptorInspection, String> {
    let raw = desc.trim();
    if raw.is_empty() {
        return Err("Descriptor cannot be empty".to_string());
    }
    if raw.len() > 16_384 {
        return Err("Descriptor exceeds maximum supported length".to_string());
    }
    if count == 0 || count > MAX_DESCRIPTOR_COUNT {
        return Err(format!(
            "count must be between 1 and {MAX_DESCRIPTOR_COUNT}"
        ));
    }

    let (net_label, addr_net) = parse_descriptor_network(network)?;

    let has_checksum = raw.contains('#');
    let checksum_valid = if has_checksum {
        Some(verify_checksum(raw).is_ok())
    } else {
        None
    };

    let parsed = Descriptor::parse(raw).map_err(|e| format!("Invalid descriptor: {e}"))?;
    let stripped = strip_checksum(raw);
    let checksum = compute_checksum(stripped);
    let canonical = add_checksum(stripped);

    let effective_count = if parsed.has_wildcard() { count } else { 1 };
    let mut addresses = Vec::with_capacity(effective_count as usize);

    for idx in 0..effective_count {
        let addr = derive_address(&parsed, addr_net, idx)
            .map_err(|e| format!("Failed to derive address at index {idx}: {e}"))?;
        let spk = generate_script_pubkey(&parsed, idx)
            .map_err(|e| format!("Failed to generate scriptPubKey at index {idx}: {e}"))?;
        let spk_bytes = spk.as_bytes();
        addresses.push(DescriptorAddressEntry {
            index: idx,
            address: addr,
            script_pubkey_hex: hex::encode(spk_bytes),
            electrum_scripthash: electrum_scripthash(spk_bytes),
        });
    }

    Ok(DescriptorInspection {
        descriptor: stripped.to_string(),
        canonical,
        checksum,
        has_checksum,
        checksum_valid,
        descriptor_type: parsed.descriptor_type().to_string(),
        is_segwit: parsed.is_segwit(),
        is_taproot: parsed.descriptor_type() == "tr",
        has_wildcard: parsed.has_wildcard(),
        network: net_label.to_string(),
        addresses,
    })
}
