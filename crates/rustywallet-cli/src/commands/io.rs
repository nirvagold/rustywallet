use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::export::{
    export_bip38, export_descriptor, export_json, export_wif, to_bip21_uri, to_paper_wallet,
    AddressType as ExportAddressType, Bip21Options, DescriptorOptions, DescriptorType,
    Network as ExportNetwork,
};
use rustywallet::import::{
    detect_format, import_any, import_bip38, import_descriptor, import_wallet_auto, ImportFormat,
};
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{
    derive_all_addresses, parse_network, parse_private_key, resolve_input, resolve_optional_secret,
    resolve_secret, AllAddresses,
};

#[derive(Serialize)]
struct ImportKeyOutput {
    detected_format: String,
    network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_compressed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    addresses: Option<AllAddresses>,
    #[serde(skip_serializing_if = "Option::is_none")]
    descriptor_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_ranged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wallet_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    descriptors: Option<Vec<String>>,
}

pub fn run_import(
    input_arg: Option<&str>,
    file_path: Option<&str>,
    password_arg: Option<&str>,
    network: &str,
    mode: OutputMode,
) -> Result<()> {
    let wallet_net = parse_network(network)?;
    let password = resolve_optional_secret(password_arg, "RUSTYWALLET_PASSWORD")?;

    let raw = if let Some(path) = file_path {
        std::fs::read_to_string(path)
            .map_err(|e| anyhow!("Failed to read file '{}': {}", path, e))?
    } else if let Some(val) = input_arg {
        resolve_input(val, "import input")?
    } else {
        return Err(anyhow!(
            "Provide an input string (or '-' for stdin) or --file <PATH>"
        ));
    };

    let trimmed = raw.trim();

    // Try JSON wallet file import (Sparrow, Electrum, Bitcoin Core)
    if trimmed.starts_with('{') {
        let wallet = import_wallet_auto(trimmed)
            .map_err(|e| anyhow!("Failed to parse wallet JSON: {}", e))?;
        let out = ImportKeyOutput {
            detected_format: "wallet_json".to_string(),
            network: wallet_net.to_string(),
            private_key_hex: None,
            public_key_compressed: None,
            addresses: None,
            descriptor_type: None,
            is_ranged: None,
            wallet_format: Some(format!("{:?}", wallet.format)),
            descriptors: Some(
                wallet
                    .descriptors
                    .into_iter()
                    .map(|d| d.descriptor.to_string())
                    .collect(),
            ),
        };
        if mode.is_json() {
            return print_json(&out);
        }
        println!("{}", "Imported Wallet File".bold());
        println!();
        println!(
            "  {} {}",
            "Wallet Format:".bold(),
            out.wallet_format.as_deref().unwrap_or("unknown").cyan()
        );
        if let Some(ref descs) = out.descriptors {
            println!("  {} {}", "Descriptors:".bold(), descs.len());
            for d in descs {
                println!("    - {}", d.green());
            }
        }
        return Ok(());
    }

    let format = detect_format(trimmed).ok_or_else(|| {
        anyhow!("Could not detect format (supported: WIF, hex, mini-key, BIP38, mnemonic, descriptor, wallet JSON)")
    })?;

    match format {
        ImportFormat::Descriptor => {
            let desc = import_descriptor(trimmed)
                .map_err(|e| anyhow!("Failed to import descriptor: {}", e))?;
            let out = ImportKeyOutput {
                detected_format: "descriptor".to_string(),
                network: wallet_net.to_string(),
                private_key_hex: None,
                public_key_compressed: None,
                addresses: None,
                descriptor_type: Some(desc.descriptor_type),
                is_ranged: Some(desc.is_ranged),
                wallet_format: None,
                descriptors: Some(vec![desc.descriptor.to_string()]),
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", "Imported Output Descriptor".bold());
            println!();
            println!(
                "  {} {}",
                "Type:".bold(),
                out.descriptor_type.as_deref().unwrap_or("unknown").cyan()
            );
            println!("  {} {}", "Ranged:".bold(), out.is_ranged.unwrap_or(false));
            Ok(())
        }
        ImportFormat::Bip38 => {
            let pw = password.ok_or_else(|| {
                anyhow!(
                    "BIP38 encrypted key requires --password <PASSWORD> (or RUSTYWALLET_PASSWORD)"
                )
            })?;
            let key = import_bip38(trimmed, &pw)
                .map_err(|e| anyhow!("BIP38 decryption failed: {}", e))?;
            let pubkey = key.public_key();
            let addrs = derive_all_addresses(&pubkey, wallet_net)?;
            let out = ImportKeyOutput {
                detected_format: "bip38".to_string(),
                network: wallet_net.to_string(),
                private_key_hex: Some(key.to_hex()),
                public_key_compressed: Some(hex::encode(pubkey.to_compressed())),
                addresses: Some(addrs),
                descriptor_type: None,
                is_ranged: None,
                wallet_format: None,
                descriptors: None,
            };
            render_imported_key(&out, mode)
        }
        _ => {
            let res = import_any(trimmed).map_err(|e| anyhow!("Import failed: {}", e))?;
            let pubkey = res.private_key.public_key();
            let addrs = derive_all_addresses(&pubkey, wallet_net)?;
            let out = ImportKeyOutput {
                detected_format: format.to_string(),
                network: wallet_net.to_string(),
                private_key_hex: Some(res.private_key.to_hex()),
                public_key_compressed: Some(hex::encode(pubkey.to_compressed())),
                addresses: Some(addrs),
                descriptor_type: None,
                is_ranged: None,
                wallet_format: None,
                descriptors: None,
            };
            render_imported_key(&out, mode)
        }
    }
}

fn render_imported_key(out: &ImportKeyOutput, mode: OutputMode) -> Result<()> {
    if mode.is_json() {
        return print_json(out);
    }
    println!("{}", "Imported Private Key".bold());
    println!();
    println!(
        "  {} {}",
        "Detected Format:".bold(),
        out.detected_format.cyan()
    );
    println!("  {} {}", "Network:".bold(), out.network);
    if let Some(ref hex_k) = out.private_key_hex {
        println!("  {} {}", "Private Key:".bold(), hex_k.yellow());
    }
    if let Some(ref pk) = out.public_key_compressed {
        println!("  {} {}", "Public Key:".bold(), pk);
    }
    if let Some(ref addrs) = out.addresses {
        println!();
        println!("  {} {}", "Legacy (P2PKH):".bold(), addrs.legacy);
        println!("  {} {}", "SegWit (P2WPKH):".bold(), addrs.segwit.green());
        println!("  {} {}", "Taproot (P2TR):".bold(), addrs.taproot.green());
        println!("  {} {}", "Ethereum:".bold(), addrs.ethereum);
    }
    Ok(())
}

pub struct ExportArgs {
    pub key: Option<String>,
    pub format: String,
    pub address_type: String,
    pub network: String,
    pub password: Option<String>,
    pub amount: Option<f64>,
    pub label: Option<String>,
    pub message: Option<String>,
}

#[derive(Serialize)]
struct ExportOutput {
    format: String,
    network: String,
    output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wif: Option<String>,
}

pub fn run_export(args: ExportArgs, mode: OutputMode) -> Result<()> {
    let raw_key = resolve_secret(
        args.key.as_deref(),
        "RUSTYWALLET_KEY",
        "private key (--key)",
    )?;
    let private_key = parse_private_key(&raw_key)?;
    let wallet_net = parse_network(&args.network)?;
    let exp_net: ExportNetwork = wallet_net.into();

    let exp_addr_type = match args.address_type.as_str() {
        "legacy" | "p2pkh" => ExportAddressType::P2PKH,
        "segwit" | "p2wpkh" => ExportAddressType::P2WPKH,
        "taproot" | "p2tr" => ExportAddressType::P2TR,
        other => return Err(anyhow!("Invalid export address type: {}", other)),
    };

    match args.format.as_str() {
        "wif" => {
            let wif = export_wif(&private_key, exp_net, true);
            let out = ExportOutput {
                format: "wif".to_string(),
                network: wallet_net.to_string(),
                output: wif.clone(),
                address: None,
                wif: Some(wif),
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", out.output);
            Ok(())
        }
        "hex" => {
            let h = private_key.to_hex();
            let out = ExportOutput {
                format: "hex".to_string(),
                network: wallet_net.to_string(),
                output: h,
                address: None,
                wif: None,
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", out.output);
            Ok(())
        }
        "json" => {
            let json_str = export_json(&private_key, exp_net)
                .map_err(|e| anyhow!("JSON export failed: {}", e))?;
            println!("{}", json_str);
            Ok(())
        }
        "paper" => {
            let paper = to_paper_wallet(&private_key, exp_net, exp_addr_type)
                .map_err(|e| anyhow!("Paper wallet export failed: {}", e))?;
            let out = ExportOutput {
                format: "paper".to_string(),
                network: wallet_net.to_string(),
                output: format!("Address: {}\nWIF: {}", paper.address, paper.wif),
                address: Some(paper.address.clone()),
                wif: Some(paper.wif.clone()),
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", "Paper Wallet".bold());
            println!();
            println!("  {} {}", "Network:".bold(), wallet_net);
            println!("  {} {}", "Type:".bold(), args.address_type);
            println!("  {} {}", "Address:".bold(), paper.address.green());
            println!("  {} {}", "WIF:".bold(), paper.wif.yellow());
            Ok(())
        }
        "descriptor" => {
            let desc_type = match exp_addr_type {
                ExportAddressType::P2PKH => DescriptorType::Pkh,
                ExportAddressType::P2WPKH => DescriptorType::Wpkh,
                ExportAddressType::P2TR => DescriptorType::Tr,
            };
            let opts = DescriptorOptions::new()
                .with_network(exp_net)
                .with_checksum(true);
            let desc = export_descriptor(&private_key, desc_type, opts)
                .map_err(|e| anyhow!("Descriptor export failed: {}", e))?;
            let out = ExportOutput {
                format: "descriptor".to_string(),
                network: wallet_net.to_string(),
                output: desc,
                address: None,
                wif: None,
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", out.output);
            Ok(())
        }
        "bip21" => {
            let paper = to_paper_wallet(&private_key, exp_net, exp_addr_type)
                .map_err(|e| anyhow!("Address derivation failed: {}", e))?;
            let mut opts = Bip21Options::new();
            if let Some(amt) = args.amount {
                opts = opts.with_amount(amt);
            }
            if let Some(ref lbl) = args.label {
                opts = opts.with_label(lbl);
            }
            if let Some(ref msg) = args.message {
                opts = opts.with_message(msg);
            }
            let uri = to_bip21_uri(&paper.address, opts);
            let out = ExportOutput {
                format: "bip21".to_string(),
                network: wallet_net.to_string(),
                output: uri,
                address: Some(paper.address),
                wif: None,
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", out.output);
            Ok(())
        }
        "bip38" => {
            let pw = resolve_optional_secret(args.password.as_deref(), "RUSTYWALLET_PASSWORD")?
                .ok_or_else(|| {
                    anyhow!("BIP38 export requires --password <PASSWORD> (or RUSTYWALLET_PASSWORD)")
                })?;
            let encrypted = export_bip38(&private_key, &pw, true)
                .map_err(|e| anyhow!("BIP38 encryption failed: {}", e))?;
            let out = ExportOutput {
                format: "bip38".to_string(),
                network: wallet_net.to_string(),
                output: encrypted,
                address: None,
                wif: None,
            };
            if mode.is_json() {
                return print_json(&out);
            }
            println!("{}", out.output);
            Ok(())
        }
        other => Err(anyhow!("Invalid export format: {}", other)),
    }
}
