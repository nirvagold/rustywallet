use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::address::{
    EthereumAddress, Network as AddressNetwork, P2PKHAddress, P2TRAddress, P2WPKHAddress,
};
use rustywallet::silent::SilentPaymentAddress;
use serde::Serialize;

use crate::output::{print_json, OutputMode, SilentExit};
use crate::utils::{
    decode_base58check, derive_all_addresses, electrum_scripthash, parse_network,
    parse_private_key, resolve_secret, AllAddresses,
};

#[derive(Serialize)]
struct AddressDeriveOutput {
    network: String,
    #[serde(rename = "type")]
    addr_type: String,
    public_key_compressed: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    addresses: Option<AllAddresses>,
}

pub fn run_derive(
    key_arg: Option<&str>,
    addr_type: &str,
    network: &str,
    mode: OutputMode,
) -> Result<()> {
    let raw_key = resolve_secret(key_arg, "RUSTYWALLET_KEY", "private key (--key)")?;
    let private_key = parse_private_key(&raw_key)?;
    let public_key = private_key.public_key();
    let pubkey_hex = hex::encode(public_key.to_compressed());

    let wallet_net = parse_network(network)?;
    let addr_net: AddressNetwork = wallet_net.into();

    if addr_type == "all" {
        let all = derive_all_addresses(&public_key, wallet_net)?;
        let out = AddressDeriveOutput {
            network: wallet_net.to_string(),
            addr_type: "all".to_string(),
            public_key_compressed: pubkey_hex,
            address: None,
            addresses: Some(all.clone()),
        };
        if mode.is_json() {
            return print_json(&out);
        }
        println!("{}", "Address Derivation".bold());
        println!();
        println!("  {} {}", "Network:".bold(), wallet_net);
        println!("  {} {}", "Public Key:".bold(), out.public_key_compressed);
        println!();
        println!("  {} {}", "Legacy (P2PKH):".bold(), all.legacy.green());
        println!("  {} {}", "SegWit (P2WPKH):".bold(), all.segwit.green());
        println!("  {} {}", "Taproot (P2TR):".bold(), all.taproot.green());
        println!("  {} {}", "Ethereum:".bold(), all.ethereum.green());
        return Ok(());
    }

    let (label, address) = match addr_type {
        "legacy" => (
            "Legacy (P2PKH)",
            P2PKHAddress::from_public_key(&public_key, addr_net)
                .map_err(|e| anyhow!("Failed to derive address: {}", e))?
                .to_string(),
        ),
        "segwit" => (
            "SegWit (P2WPKH)",
            P2WPKHAddress::from_public_key(&public_key, addr_net)
                .map_err(|e| anyhow!("Failed to derive address: {}", e))?
                .to_string(),
        ),
        "taproot" => (
            "Taproot (P2TR)",
            P2TRAddress::from_public_key(&public_key, addr_net)
                .map_err(|e| anyhow!("Failed to derive address: {}", e))?
                .to_string(),
        ),
        "ethereum" => (
            "Ethereum",
            EthereumAddress::from_public_key(&public_key)
                .map_err(|e| anyhow!("Failed to derive address: {}", e))?
                .to_checksum_string(),
        ),
        other => return Err(anyhow!("Invalid address type: {}", other)),
    };

    let out = AddressDeriveOutput {
        network: wallet_net.to_string(),
        addr_type: addr_type.to_string(),
        public_key_compressed: pubkey_hex,
        address: Some(address.clone()),
        addresses: None,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Address Derivation".bold());
    println!();
    println!("  {} {}", "Type:".bold(), label);
    println!("  {} {}", "Network:".bold(), wallet_net);
    println!("  {} {}", "Public Key:".bold(), out.public_key_compressed);
    println!();
    println!("  {} {}", "Address:".bold(), address.green());

    Ok(())
}

#[derive(Serialize)]
struct AddressInspectOutput {
    input: String,
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    script_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    electrum_scripthash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checksum_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    canonical: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn run_inspect(address: &str, mode: OutputMode) -> Result<()> {
    let trimmed = address.trim();
    let inspected = inspect_any_address(trimmed);

    if mode.is_json() {
        print_json(&inspected)?;
        if !inspected.valid {
            return Err(SilentExit { code: 1 }.into());
        }
        return Ok(());
    }

    if !inspected.valid {
        println!("{} {}", "✗".red().bold(), "Invalid address".red());
        if let Some(ref err) = inspected.error {
            println!("  {} {}", "Reason:".bold(), err);
        }
        return Err(SilentExit { code: 1 }.into());
    }

    println!("{}", "Address Inspection".bold());
    println!();
    println!("  {} {}", "Valid:".bold(), "true".green());
    if let Some(ref c) = inspected.chain {
        println!("  {} {}", "Chain:".bold(), c);
    }
    if let Some(ref n) = inspected.network {
        println!("  {} {}", "Network:".bold(), n);
    }
    if let Some(ref t) = inspected.address_type {
        println!("  {} {}", "Type:".bold(), t.cyan());
    }
    if let Some(v) = inspected.witness_version {
        println!("  {} {}", "Witness Version:".bold(), v);
    }
    if let Some(ref p) = inspected.payload_hex {
        println!("  {} {}", "Payload:".bold(), p);
    }
    if let Some(ref spk) = inspected.script_pubkey {
        println!("  {} {}", "scriptPubKey:".bold(), spk.yellow());
    }
    if let Some(ref sh) = inspected.electrum_scripthash {
        println!("  {} {}", "Electrum Scripthash:".bold(), sh);
    }
    if let Some(cs) = inspected.checksum_valid {
        println!("  {} {}", "EIP-55 Checksum:".bold(), cs);
    }
    if let Some(ref canon) = inspected.canonical {
        println!("  {} {}", "Canonical:".bold(), canon.green());
    }

    Ok(())
}

fn inspect_any_address(addr: &str) -> AddressInspectOutput {
    // 1. Ethereum (0x...)
    if addr.starts_with("0x") || addr.starts_with("0X") {
        return match addr.parse::<EthereumAddress>() {
            Ok(eth) => {
                let checksum_ok = EthereumAddress::validate_checksum(addr).is_ok();
                let canonical = eth.to_checksum_string();
                let payload = canonical.trim_start_matches("0x").to_lowercase();
                AddressInspectOutput {
                    input: addr.to_string(),
                    valid: true,
                    chain: Some("Ethereum".to_string()),
                    network: Some("ethereum".to_string()),
                    address_type: Some("EOA / Contract (20-byte)".to_string()),
                    witness_version: None,
                    payload_hex: Some(payload),
                    script_pubkey: None,
                    electrum_scripthash: None,
                    checksum_valid: Some(checksum_ok),
                    canonical: Some(canonical),
                    error: None,
                }
            }
            Err(e) => invalid_output(addr, e.to_string()),
        };
    }

    let lower = addr.to_ascii_lowercase();

    // 2. BIP352 Silent Payments (sp1... / tsp1...)
    if lower.starts_with("sp1") || lower.starts_with("tsp1") {
        return match addr.parse::<SilentPaymentAddress>() {
            Ok(sp) => {
                let net = if lower.starts_with("sp1") {
                    "mainnet"
                } else {
                    "testnet"
                };
                let mut payload = Vec::with_capacity(66);
                payload.extend_from_slice(sp.scan_pubkey());
                payload.extend_from_slice(sp.spend_pubkey());
                AddressInspectOutput {
                    input: addr.to_string(),
                    valid: true,
                    chain: Some("Bitcoin".to_string()),
                    network: Some(net.to_string()),
                    address_type: Some("Silent Payment (BIP352)".to_string()),
                    witness_version: Some(0),
                    payload_hex: Some(hex::encode(payload)),
                    script_pubkey: None,
                    electrum_scripthash: None,
                    checksum_valid: None,
                    canonical: Some(lower),
                    error: None,
                }
            }
            Err(e) => invalid_output(addr, e.to_string()),
        };
    }

    // 3. Bitcoin SegWit / Taproot (Bech32 / Bech32m)
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        return match bech32::segwit::decode(addr) {
            Ok((hrp, version, program)) => {
                let hrp_str = hrp.to_string().to_ascii_lowercase();
                let net = match hrp_str.as_str() {
                    "bc" => "mainnet",
                    "tb" => "testnet",
                    "bcrt" => "regtest",
                    _ => "unknown",
                };
                let v = version.to_u8();
                let (addr_type, spk) = match (v, program.len()) {
                    (0, 20) => {
                        let mut s = vec![0x00, 0x14];
                        s.extend_from_slice(&program);
                        ("P2WPKH (Native SegWit v0)", Some(s))
                    }
                    (0, 32) => {
                        let mut s = vec![0x00, 0x20];
                        s.extend_from_slice(&program);
                        ("P2WSH (Native SegWit v0)", Some(s))
                    }
                    (1, 32) => {
                        let mut s = vec![0x51, 0x20];
                        s.extend_from_slice(&program);
                        ("P2TR (Taproot v1)", Some(s))
                    }
                    (ver, len) => {
                        let mut s = vec![if ver == 0 { 0x00 } else { 0x50 + ver }, len as u8];
                        s.extend_from_slice(&program);
                        ("SegWit (Unknown Program)", Some(s))
                    }
                };
                let spk_hex = spk.as_ref().map(hex::encode);
                let sh = spk.as_deref().map(electrum_scripthash);

                AddressInspectOutput {
                    input: addr.to_string(),
                    valid: true,
                    chain: Some("Bitcoin".to_string()),
                    network: Some(net.to_string()),
                    address_type: Some(addr_type.to_string()),
                    witness_version: Some(v),
                    payload_hex: Some(hex::encode(&program)),
                    script_pubkey: spk_hex,
                    electrum_scripthash: sh,
                    checksum_valid: None,
                    canonical: Some(lower),
                    error: None,
                }
            }
            Err(e) => invalid_output(addr, format!("Invalid Bech32/Bech32m address: {}", e)),
        };
    }

    // 4. Bitcoin Legacy Base58Check (P2PKH / P2SH)
    match decode_base58check(addr) {
        Ok(payload) if payload.len() == 21 => {
            let version = payload[0];
            let hash = &payload[1..21];
            let (net, addr_type, spk) = match version {
                0x00 => {
                    let mut s = vec![0x76, 0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.extend_from_slice(&[0x88, 0xac]);
                    ("mainnet", "P2PKH (Legacy)", s)
                }
                0x6f => {
                    let mut s = vec![0x76, 0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.extend_from_slice(&[0x88, 0xac]);
                    ("testnet", "P2PKH (Legacy)", s)
                }
                0x05 => {
                    let mut s = vec![0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.push(0x87);
                    ("mainnet", "P2SH (Script Hash)", s)
                }
                0xc4 => {
                    let mut s = vec![0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.push(0x87);
                    ("testnet", "P2SH (Script Hash)", s)
                }
                v => {
                    return invalid_output(
                        addr,
                        format!("Unsupported Base58Check version byte: 0x{:02x}", v),
                    )
                }
            };

            let sh = electrum_scripthash(&spk);
            AddressInspectOutput {
                input: addr.to_string(),
                valid: true,
                chain: Some("Bitcoin".to_string()),
                network: Some(net.to_string()),
                address_type: Some(addr_type.to_string()),
                witness_version: None,
                payload_hex: Some(hex::encode(hash)),
                script_pubkey: Some(hex::encode(&spk)),
                electrum_scripthash: Some(sh),
                checksum_valid: None,
                canonical: Some(addr.to_string()),
                error: None,
            }
        }
        Ok(payload) => invalid_output(
            addr,
            format!("Invalid Base58Check payload length: {}", payload.len()),
        ),
        Err(e) => invalid_output(addr, e.to_string()),
    }
}

fn invalid_output(addr: &str, reason: String) -> AddressInspectOutput {
    AddressInspectOutput {
        input: addr.to_string(),
        valid: false,
        chain: None,
        network: None,
        address_type: None,
        witness_version: None,
        payload_hex: None,
        script_pubkey: None,
        electrum_scripthash: None,
        checksum_valid: None,
        canonical: None,
        error: Some(reason),
    }
}
