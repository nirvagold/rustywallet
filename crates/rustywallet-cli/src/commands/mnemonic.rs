use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::hd::{ExtendedPrivateKey, Network as HdNetwork};
use rustywallet::mnemonic::{Mnemonic, WordCount};
use serde::Serialize;

use crate::output::{print_json, OutputMode, SilentExit};
use crate::utils::{parse_network, resolve_input, resolve_optional_secret};

#[derive(Serialize)]
struct MnemonicOutput {
    valid: bool,
    word_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    phrase: Option<String>,
    network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    master_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn run(
    words: &str,
    passphrase_arg: Option<&str>,
    validate_arg: Option<&str>,
    show_seed: bool,
    network: &str,
    mode: OutputMode,
) -> Result<()> {
    let wallet_net = parse_network(network)?;
    let passphrase = resolve_optional_secret(passphrase_arg, "RUSTYWALLET_PASSPHRASE")?;

    if let Some(raw_phrase) = validate_arg {
        let phrase = resolve_input(raw_phrase, "mnemonic phrase")?;
        return validate_mnemonic(&phrase, passphrase.as_deref(), show_seed, wallet_net, mode);
    }

    let word_count = match words {
        "12" => WordCount::Words12,
        "15" => WordCount::Words15,
        "18" => WordCount::Words18,
        "21" => WordCount::Words21,
        "24" => WordCount::Words24,
        _ => return Err(anyhow!("Invalid word count: {}", words)),
    };

    let mnemonic = Mnemonic::generate(word_count);
    let phrase = mnemonic.to_phrase();

    let (seed_hex, fingerprint) = if show_seed {
        let pass = passphrase.as_deref().unwrap_or("");
        let seed = mnemonic.to_seed(pass);
        let hd_net: HdNetwork = wallet_net.into();
        let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), hd_net)
            .map_err(|e| anyhow!("Failed to derive master key: {}", e))?;
        (
            Some(hex::encode(seed.as_bytes())),
            Some(hex::encode(master.fingerprint())),
        )
    } else {
        (None, None)
    };

    let out = MnemonicOutput {
        valid: true,
        word_count: phrase.split_whitespace().count(),
        phrase: Some(phrase.clone()),
        network: wallet_net.to_string(),
        seed_hex: seed_hex.clone(),
        master_fingerprint: fingerprint.clone(),
        error: None,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Generated Mnemonic".bold());
    println!();
    println!("  {} {}", "Phrase:".bold(), phrase.green());
    println!("  {} {}", "Words:".bold(), out.word_count);

    if let Some(ref s) = seed_hex {
        println!();
        println!("  {} {}", "Seed:".bold(), s.yellow());
        if let Some(ref fp) = fingerprint {
            println!("  {} {}", "Fingerprint:".bold(), fp);
        }
        if passphrase.is_some() {
            println!("  {} (passphrase applied)", "Note:".bold());
        }
    }

    println!();
    println!(
        "{}",
        "Warning: Write down your mnemonic and keep it offline!".yellow()
    );

    Ok(())
}

fn validate_mnemonic(
    phrase: &str,
    passphrase: Option<&str>,
    show_seed: bool,
    wallet_net: rustywallet::WalletNetwork,
    mode: OutputMode,
) -> Result<()> {
    let word_count = phrase.split_whitespace().count();

    match Mnemonic::from_phrase(phrase) {
        Ok(mnemonic) => {
            let (seed_hex, fingerprint) = if show_seed {
                let pass = passphrase.unwrap_or("");
                let seed = mnemonic.to_seed(pass);
                let hd_net: HdNetwork = wallet_net.into();
                let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), hd_net)
                    .map_err(|e| anyhow!("Failed to derive master key: {}", e))?;
                (
                    Some(hex::encode(seed.as_bytes())),
                    Some(hex::encode(master.fingerprint())),
                )
            } else {
                (None, None)
            };

            let out = MnemonicOutput {
                valid: true,
                word_count,
                phrase: None,
                network: wallet_net.to_string(),
                seed_hex: seed_hex.clone(),
                master_fingerprint: fingerprint.clone(),
                error: None,
            };

            if mode.is_json() {
                return print_json(&out);
            }

            println!("{} {}", "✓".green().bold(), "Valid mnemonic!".green());
            println!();
            println!("  {} {}", "Words:".bold(), word_count);
            if let Some(ref s) = seed_hex {
                println!("  {} {}", "Seed:".bold(), s.yellow());
                if let Some(ref fp) = fingerprint {
                    println!("  {} {}", "Fingerprint:".bold(), fp);
                }
            }
            Ok(())
        }
        Err(e) => {
            let out = MnemonicOutput {
                valid: false,
                word_count,
                phrase: None,
                network: wallet_net.to_string(),
                seed_hex: None,
                master_fingerprint: None,
                error: Some(e.to_string()),
            };

            if mode.is_json() {
                print_json(&out)?;
                return Err(SilentExit { code: 1 }.into());
            }

            println!("{} {}", "✗".red().bold(), "Invalid mnemonic!".red());
            println!("  {} {}", "Reason:".bold(), e);
            Err(SilentExit { code: 1 }.into())
        }
    }
}
