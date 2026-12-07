use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::address::Network as AddressNetwork;
use rustywallet::descriptor::{
    add_checksum, compute_checksum, derive_address, generate_script_pubkey, strip_checksum,
    verify_checksum, Descriptor,
};
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{parse_network, resolve_input};

#[derive(Serialize)]
struct DescriptorInspectOutput {
    descriptor: String,
    with_checksum: String,
    checksum: String,
    has_checksum: bool,
    checksum_valid: Option<bool>,
    descriptor_type: String,
    is_segwit: bool,
    is_taproot: bool,
    has_wildcard: bool,
    network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_address_0: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_script_pubkey_0: Option<String>,
}

pub fn run_inspect(desc_arg: &str, network: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(desc_arg, "descriptor")?;
    let wallet_net = parse_network(network)?;
    let addr_net: AddressNetwork = wallet_net.into();

    let has_checksum = raw.contains('#');
    let checksum_valid = if has_checksum {
        Some(verify_checksum(&raw).is_ok())
    } else {
        None
    };

    let parsed = Descriptor::parse(&raw).map_err(|e| anyhow!("Invalid descriptor: {}", e))?;
    let stripped = strip_checksum(&raw);
    let checksum = compute_checksum(stripped);
    let with_checksum = add_checksum(stripped);

    let sample_address = derive_address(&parsed, addr_net, 0).ok();
    let sample_spk = generate_script_pubkey(&parsed, 0)
        .ok()
        .map(|s| hex::encode(s.as_bytes()));

    let out = DescriptorInspectOutput {
        descriptor: stripped.to_string(),
        with_checksum,
        checksum,
        has_checksum,
        checksum_valid,
        descriptor_type: parsed.descriptor_type().to_string(),
        is_segwit: parsed.is_segwit(),
        is_taproot: parsed.descriptor_type() == "tr",
        has_wildcard: parsed.has_wildcard(),
        network: wallet_net.to_string(),
        sample_address_0: sample_address,
        sample_script_pubkey_0: sample_spk,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Output Descriptor Inspection".bold());
    println!();
    println!("  {} {}", "Type:".bold(), out.descriptor_type.cyan());
    println!("  {} {}", "SegWit:".bold(), out.is_segwit);
    println!("  {} {}", "Taproot:".bold(), out.is_taproot);
    println!("  {} {}", "Ranged (Wildcard):".bold(), out.has_wildcard);
    println!("  {} {}", "Checksum:".bold(), out.checksum.yellow());
    println!("  {} {}", "Canonical:".bold(), out.with_checksum);
    if let Some(ref addr) = out.sample_address_0 {
        println!("  {} {}", "Address [0]:".bold(), addr.green());
    }
    if let Some(ref spk) = out.sample_script_pubkey_0 {
        println!("  {} {}", "scriptPubKey [0]:".bold(), spk);
    }
    Ok(())
}

#[derive(Serialize)]
struct DescriptorDeriveEntry {
    index: u32,
    address: String,
    script_pubkey: String,
}

#[derive(Serialize)]
struct DescriptorDeriveOutput {
    descriptor: String,
    network: String,
    start: u32,
    count: u32,
    entries: Vec<DescriptorDeriveEntry>,
}

pub fn run_derive(
    desc_arg: &str,
    start: u32,
    count: u32,
    network: &str,
    mode: OutputMode,
) -> Result<()> {
    if count == 0 || count > 10_000 {
        return Err(anyhow!("--count must be between 1 and 10000"));
    }
    let raw = resolve_input(desc_arg, "descriptor")?;
    let wallet_net = parse_network(network)?;
    let addr_net: AddressNetwork = wallet_net.into();

    let parsed = Descriptor::parse(&raw).map_err(|e| anyhow!("Invalid descriptor: {}", e))?;
    let end = start
        .checked_add(count)
        .ok_or_else(|| anyhow!("Index range overflow"))?;

    let mut entries = Vec::with_capacity(count as usize);
    for idx in start..end {
        let addr = derive_address(&parsed, addr_net, idx)
            .map_err(|e| anyhow!("Failed to derive address at index {}: {}", idx, e))?;
        let spk = generate_script_pubkey(&parsed, idx)
            .map_err(|e| anyhow!("Failed to generate scriptPubKey at index {}: {}", idx, e))?;
        entries.push(DescriptorDeriveEntry {
            index: idx,
            address: addr,
            script_pubkey: hex::encode(spk.as_bytes()),
        });
    }

    let out = DescriptorDeriveOutput {
        descriptor: raw,
        network: wallet_net.to_string(),
        start,
        count,
        entries,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Descriptor Address Derivation".bold());
    println!();
    println!("  {} {}", "Network:".bold(), out.network);
    println!();
    for entry in &out.entries {
        println!(
            "  [{:>4}] {}  ({})",
            entry.index,
            entry.address.green(),
            entry.script_pubkey.dimmed()
        );
    }
    Ok(())
}

#[derive(Serialize)]
struct DescriptorChecksumOutput {
    descriptor: String,
    checksum: String,
    with_checksum: String,
}

pub fn run_checksum(desc_arg: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(desc_arg, "descriptor")?;
    let stripped = strip_checksum(&raw);
    let checksum = compute_checksum(stripped);
    let with_checksum = add_checksum(stripped);

    let out = DescriptorChecksumOutput {
        descriptor: stripped.to_string(),
        checksum,
        with_checksum,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", out.with_checksum);
    Ok(())
}
