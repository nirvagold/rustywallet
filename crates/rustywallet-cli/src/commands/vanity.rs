use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::keys::network::Network as KeyNetwork;
use rustywallet::vanity::{AddressType, VanityGenerator};
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::parse_network;

pub struct VanityArgs {
    pub patterns: Vec<String>,
    pub addr_type: String,
    pub network: String,
    pub case_insensitive: bool,
    pub threads: Option<usize>,
    pub max_attempts: Option<u64>,
    pub estimate_only: bool,
}

#[derive(Serialize)]
struct DifficultyItem {
    pattern: String,
    expected_attempts: u64,
    probability: f64,
    estimated_seconds: f64,
    difficulty_level: String,
    practical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<String>,
}

#[derive(Serialize)]
struct VanityEstimateOutput {
    address_type: String,
    network: String,
    case_insensitive: bool,
    estimates: Vec<DifficultyItem>,
}

#[derive(Serialize)]
struct VanityMatchOutput {
    address: String,
    matched_pattern: String,
    address_type: String,
    network: String,
    private_key_hex: String,
    wif: String,
    public_key_compressed: String,
    attempts: u64,
    elapsed_ms: u128,
    keys_per_sec: f64,
}

pub fn run(args: VanityArgs, mode: OutputMode) -> Result<()> {
    if args.patterns.is_empty() {
        return Err(anyhow!("At least one --pattern is required"));
    }

    let wallet_net = parse_network(&args.network)?;
    let v_type = match args.addr_type.as_str() {
        "legacy" | "p2pkh" => AddressType::P2PKH,
        "segwit" | "p2wpkh" => AddressType::P2WPKH,
        "taproot" | "p2tr" => AddressType::P2TR,
        "ethereum" | "eth" => AddressType::Ethereum,
        other => return Err(anyhow!("Invalid vanity address type: {}", other)),
    };

    let pat_refs: Vec<&str> = args.patterns.iter().map(String::as_str).collect();
    let mut gen = VanityGenerator::new()
        .patterns(&pat_refs)
        .address_type(v_type);

    if wallet_net.is_testnet() {
        gen = gen.testnet();
    }
    if args.case_insensitive {
        gen = gen.case_insensitive();
    }
    if let Some(t) = args.threads {
        if t == 0 {
            return Err(anyhow!("--threads must be >= 1"));
        }
        gen = gen.threads(t);
    }
    if let Some(max) = args.max_attempts {
        if max == 0 {
            return Err(anyhow!("--max-attempts must be >= 1"));
        }
        gen = gen.max_attempts(max);
    }

    if args.estimate_only {
        let estimates: Vec<DifficultyItem> = gen
            .estimate_difficulty()
            .into_iter()
            .map(|e| DifficultyItem {
                pattern: e.pattern.as_str().to_string(),
                expected_attempts: e.expected_attempts,
                probability: e.probability,
                estimated_seconds: e.estimated_time.as_secs_f64(),
                difficulty_level: e.difficulty_level.description().to_string(),
                practical: e.is_practical(),
                warning: e.warning(),
            })
            .collect();

        let out = VanityEstimateOutput {
            address_type: args.addr_type,
            network: wallet_net.to_string(),
            case_insensitive: args.case_insensitive,
            estimates,
        };

        if mode.is_json() {
            return print_json(&out);
        }

        println!("{}", "Vanity Address Difficulty Estimate".bold());
        println!();
        for est in &out.estimates {
            println!("  {} {}", "Pattern:".bold(), est.pattern.cyan());
            println!(
                "  {} {}",
                "Expected Attempts:".bold(),
                est.expected_attempts
            );
            println!(
                "  {} {:.2}s",
                "Estimated Time:".bold(),
                est.estimated_seconds
            );
            println!("  {} {}", "Difficulty:".bold(), est.difficulty_level);
            if let Some(ref w) = est.warning {
                println!("  {} {}", "Warning:".yellow().bold(), w.yellow());
            }
            println!();
        }
        return Ok(());
    }

    let result = gen
        .search_parallel()
        .map_err(|e| anyhow!("Vanity search failed: {}", e))?;

    let key_net: KeyNetwork = wallet_net.into();
    let out = VanityMatchOutput {
        address: result.address.clone(),
        matched_pattern: result.matched_pattern.as_str().to_string(),
        address_type: args.addr_type,
        network: wallet_net.to_string(),
        private_key_hex: result.private_key.to_hex(),
        wif: result.private_key.to_wif(key_net),
        public_key_compressed: hex::encode(result.public_key.to_compressed()),
        attempts: result.stats.attempts,
        elapsed_ms: result.stats.elapsed.as_millis(),
        keys_per_sec: result.stats.rate,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Vanity Address Found!".green().bold());
    println!();
    println!("  {} {}", "Address:".bold(), out.address.green());
    println!("  {} {}", "Matched:".bold(), out.matched_pattern.cyan());
    println!(
        "  {} {}",
        "Private Key (Hex):".bold(),
        out.private_key_hex.yellow()
    );
    println!("  {} {}", "Private Key (WIF):".bold(), out.wif.yellow());
    println!("  {} {}", "Public Key:".bold(), out.public_key_compressed);
    println!();
    println!(
        "  {} {} attempts in {} ms ({:.0} keys/sec)",
        "Stats:".bold(),
        out.attempts,
        out.elapsed_ms,
        out.keys_per_sec
    );

    Ok(())
}
