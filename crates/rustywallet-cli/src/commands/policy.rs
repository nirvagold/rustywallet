use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::airgap::policy::{nums_internal_key, TaprootSpendInfo, VaultPolicy};
use rustywallet::airgap::qr::{EcLevel, QrCode};
use rustywallet::airgap::{Parity, TaprootNetwork, XOnlyPublicKey};
use serde::Serialize;

use crate::output::{print_json, OutputMode};

fn parse_taproot_network(network: &str) -> Result<TaprootNetwork> {
    match network.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" | "bitcoin" | "btc" => Ok(TaprootNetwork::Mainnet),
        "testnet" | "testnet3" | "testnet4" | "test" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(anyhow!(
            "Unsupported Taproot network '{}' (expected mainnet, testnet, signet, or regtest)",
            other
        )),
    }
}

/// Parse a 32-byte x-only public key (64 hex chars) OR 33-byte compressed public key (66 hex chars).
fn parse_xonly_pubkey(raw: &str, label: &str) -> Result<XOnlyPublicKey> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(stripped).map_err(|e| anyhow!("Invalid hex for {}: {}", label, e))?;

    match bytes.len() {
        32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            XOnlyPublicKey::from_bytes(arr)
                .map_err(|e| anyhow!("Invalid 32-byte x-only public key for {}: {}", label, e))
        }
        33 => {
            if bytes[0] != 0x02 && bytes[0] != 0x03 {
                return Err(anyhow!(
                    "Invalid compressed public key prefix 0x{:02x} for {} (expected 0x02 or 0x03)",
                    bytes[0],
                    label
                ));
            }
            let mut arr = [0u8; 33];
            arr.copy_from_slice(&bytes);
            let (xonly, _) = XOnlyPublicKey::from_compressed(&arr).map_err(|e| {
                anyhow!(
                    "Invalid 33-byte compressed public key for {}: {}",
                    label,
                    e
                )
            })?;
            Ok(xonly)
        }
        other => Err(anyhow!(
            "Invalid public key length for {}: expected 32 bytes (x-only) or 33 bytes (compressed), got {} bytes",
            label,
            other
        )),
    }
}

fn parse_hash32(raw: &str, label: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(stripped).map_err(|e| anyhow!("Invalid hex for {}: {}", label, e))?;
    if bytes.len() != 32 {
        return Err(anyhow!(
            "Invalid {} length: expected 32 bytes (64 hex chars), got {} bytes",
            label,
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[derive(Serialize)]
struct LeafOutput {
    name: String,
    leaf_version: String,
    leaf_hash: String,
    script_hex: String,
    control_block_hex: String,
    control_block_bytes: usize,
}

#[derive(Serialize)]
struct PolicyOutput {
    policy_type: String,
    network: String,
    address: String,
    script_pubkey: String,
    internal_key: String,
    internal_key_is_nums: bool,
    output_key: String,
    output_key_parity: String,
    merkle_root: String,
    control_blocks_verified: bool,
    leaves: Vec<LeafOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_qr: Option<String>,
}

fn emit_spend_info(
    policy_type: &str,
    network_label: &str,
    net: TaprootNetwork,
    spend_info: &TaprootSpendInfo,
    show_qr: bool,
    mode: OutputMode,
) -> Result<()> {
    let address = spend_info
        .address(net)
        .map_err(|e| anyhow!("Failed to encode P2TR address: {}", e))?;
    let verified = spend_info
        .verify_all_control_blocks()
        .map_err(|e| anyhow!("Control block verification error: {}", e))?;
    let nums = nums_internal_key();
    let is_nums = spend_info.internal_key() == nums;

    let parity_str = match spend_info.output_key_parity() {
        Parity::Even => "even",
        Parity::Odd => "odd",
    };

    let leaves: Vec<LeafOutput> = spend_info
        .leaves()
        .iter()
        .map(|l| {
            let cb_bytes = l.control_block.serialize();
            LeafOutput {
                name: l.name.clone(),
                leaf_version: format!("0x{:02x}", l.leaf.version.0),
                leaf_hash: hex::encode(l.leaf_hash.as_bytes()),
                script_hex: hex::encode(&l.leaf.script),
                control_block_bytes: cb_bytes.len(),
                control_block_hex: hex::encode(&cb_bytes),
            }
        })
        .collect();

    let address_qr = if show_qr {
        let qr = QrCode::encode_str(&address, EcLevel::Low)
            .map_err(|e| anyhow!("Failed to render address QR: {}", e))?;
        Some(qr.render_unicode())
    } else {
        None
    };

    let out = PolicyOutput {
        policy_type: policy_type.to_string(),
        network: network_label.to_ascii_lowercase(),
        address,
        script_pubkey: hex::encode(spend_info.script_pubkey()),
        internal_key: hex::encode(spend_info.internal_key().serialize()),
        internal_key_is_nums: is_nums,
        output_key: hex::encode(spend_info.output_key().serialize()),
        output_key_parity: parity_str.to_string(),
        merkle_root: hex::encode(spend_info.merkle_root().as_bytes()),
        control_blocks_verified: verified,
        leaves,
        address_qr,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!(
        "{} ({})",
        "Compiled Taproot Vault Policy".bold(),
        out.policy_type.cyan()
    );
    println!();
    println!("  {} {}", "Network:".bold(), out.network);
    println!(
        "  {} {}",
        "P2TR Address:".bold(),
        out.address.green().bold()
    );
    println!("  {} {}", "scriptPubKey:".bold(), out.script_pubkey);
    println!(
        "  {} {}{}",
        "Internal Key:".bold(),
        out.internal_key,
        if out.internal_key_is_nums {
            " (BIP341 NUMS — key-path unspendable)"
        } else {
            ""
        }
    );
    println!(
        "  {} {} ({})",
        "Output Key:".bold(),
        out.output_key,
        out.output_key_parity
    );
    println!("  {} {}", "Merkle Root:".bold(), out.merkle_root);
    println!(
        "  {} {}",
        "Control Blocks:".bold(),
        if out.control_blocks_verified {
            "VERIFIED".green().bold()
        } else {
            "FAILED".red().bold()
        }
    );

    println!();
    println!("  {} ({}):", "MAST Script Leaves".bold(), out.leaves.len());
    for leaf in &out.leaves {
        println!();
        println!(
            "    {} [version={}]",
            leaf.name.cyan().bold(),
            leaf.leaf_version
        );
        println!("      {} {}", "TapLeafHash:".bold(), leaf.leaf_hash);
        println!("      {} {}", "Tapscript:".bold(), leaf.script_hex);
        println!(
            "      {} {} ({} bytes)",
            "ControlBlock:".bold(),
            leaf.control_block_hex,
            leaf.control_block_bytes
        );
    }

    if let Some(ref qr) = out.address_qr {
        println!();
        println!("  {}", "P2TR Address QR:".bold());
        println!("{}", qr);
    }

    Ok(())
}

pub fn run_inheritance(
    owner: &str,
    heir: &str,
    csv_blocks: u32,
    network: &str,
    show_qr: bool,
    mode: OutputMode,
) -> Result<()> {
    let net = parse_taproot_network(network)?;
    let owner_key = parse_xonly_pubkey(owner, "--owner")?;
    let heir_key = parse_xonly_pubkey(heir, "--heir")?;

    let policy = VaultPolicy::inheritance(owner_key, heir_key, csv_blocks)
        .map_err(|e| anyhow!("Invalid inheritance policy: {}", e))?;
    let spend_info = policy
        .compile()
        .map_err(|e| anyhow!("Failed to compile inheritance policy: {}", e))?;

    emit_spend_info("inheritance", network, net, &spend_info, show_qr, mode)
}

pub fn run_social_recovery(
    owner: &str,
    guardians_raw: &[String],
    threshold: usize,
    csv_blocks: u32,
    network: &str,
    show_qr: bool,
    mode: OutputMode,
) -> Result<()> {
    let net = parse_taproot_network(network)?;
    let owner_key = parse_xonly_pubkey(owner, "--owner")?;

    let mut guardians = Vec::new();
    for entry in guardians_raw {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                guardians.push(parse_xonly_pubkey(trimmed, "--guardian")?);
            }
        }
    }

    let policy = VaultPolicy::social_recovery(owner_key, guardians, threshold, csv_blocks)
        .map_err(|e| anyhow!("Invalid social-recovery policy: {}", e))?;
    let spend_info = policy
        .compile()
        .map_err(|e| anyhow!("Failed to compile social-recovery policy: {}", e))?;

    emit_spend_info("social_recovery", network, net, &spend_info, show_qr, mode)
}

pub struct HtlcArgs {
    pub internal_key: Option<String>,
    pub receiver: String,
    pub refund: String,
    pub payment_hash: String,
    pub csv_blocks: u32,
    pub network: String,
    pub show_qr: bool,
}

pub fn run_htlc(args: HtlcArgs, mode: OutputMode) -> Result<()> {
    let net = parse_taproot_network(&args.network)?;
    let internal_key = match args.internal_key.as_deref() {
        Some(k) => parse_xonly_pubkey(k, "--internal-key")?,
        None => nums_internal_key(),
    };
    let receiver_key = parse_xonly_pubkey(&args.receiver, "--receiver")?;
    let refund_key = parse_xonly_pubkey(&args.refund, "--refund")?;
    let hash = parse_hash32(&args.payment_hash, "--payment-hash")?;

    let policy = VaultPolicy::htlc(
        internal_key,
        receiver_key,
        hash,
        refund_key,
        args.csv_blocks,
    )
    .map_err(|e| anyhow!("Invalid HTLC policy: {}", e))?;
    let spend_info = policy
        .compile()
        .map_err(|e| anyhow!("Failed to compile HTLC policy: {}", e))?;

    emit_spend_info("htlc", &args.network, net, &spend_info, args.show_qr, mode)
}
