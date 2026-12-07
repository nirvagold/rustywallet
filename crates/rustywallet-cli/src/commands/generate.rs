use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::keys::network::Network as KeyNetwork;
use rustywallet::keys::private_key::PrivateKey;
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{derive_all_addresses, parse_network, AllAddresses};

#[derive(Serialize)]
struct GeneratedKeyOutput {
    index: usize,
    network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wif: Option<String>,
    public_key_compressed: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    addresses: Option<AllAddresses>,
}

pub fn run(format: &str, network: &str, count: usize, mode: OutputMode) -> Result<()> {
    if count == 0 || count > 10_000 {
        return Err(anyhow!("--count must be between 1 and 10000"));
    }

    let wallet_net = parse_network(network)?;
    let key_net: KeyNetwork = wallet_net.into();

    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let key = PrivateKey::random();
        let pubkey = key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_compressed());

        let (hex_opt, wif_opt, addrs_opt) = match format {
            "hex" => (Some(key.to_hex()), None, None),
            "wif" => (None, Some(key.to_wif(key_net)), None),
            "all" => (
                Some(key.to_hex()),
                Some(key.to_wif(key_net)),
                Some(derive_all_addresses(&pubkey, wallet_net)?),
            ),
            other => return Err(anyhow!("Invalid format: {}", other)),
        };

        entries.push(GeneratedKeyOutput {
            index: i,
            network: wallet_net.to_string(),
            private_key_hex: hex_opt,
            wif: wif_opt,
            public_key_compressed: pubkey_hex,
            addresses: addrs_opt,
        });
    }

    if mode.is_json() {
        if count == 1 {
            return print_json(&entries[0]);
        }
        return print_json(&entries);
    }

    println!(
        "{}",
        if count == 1 {
            "Generated Private Key".bold().to_string()
        } else {
            format!("Generated {} Private Keys", count)
                .bold()
                .to_string()
        }
    );
    println!();

    for entry in &entries {
        if count > 1 {
            println!("  {} #{}", "Key".cyan().bold(), entry.index);
        }
        if let Some(ref h) = entry.private_key_hex {
            println!("  {} {}", "Hex:".bold(), h.yellow());
        }
        if let Some(ref w) = entry.wif {
            println!("  {} {}", "WIF:".bold(), w.yellow());
            println!("  {} {}", "Network:".bold(), entry.network);
        }
        println!(
            "  {} {}",
            "Public Key:".bold(),
            entry.public_key_compressed.green()
        );
        if let Some(ref addrs) = entry.addresses {
            println!("  {} {}", "Legacy (P2PKH):".bold(), addrs.legacy);
            println!("  {} {}", "SegWit (P2WPKH):".bold(), addrs.segwit.green());
            println!("  {} {}", "Taproot (P2TR):".bold(), addrs.taproot.green());
            println!("  {} {}", "Ethereum:".bold(), addrs.ethereum);
        }
        println!();
    }

    println!(
        "{}",
        "Warning: Keep your private key(s) offline and never share them.".yellow()
    );

    Ok(())
}
