use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::address::{
    EthereumAddress, Network as AddressNetwork, P2PKHAddress, P2TRAddress, P2WPKHAddress,
};
use rustywallet::hd::{
    derive_bip85_mnemonic, DerivationPath, ExtendedPrivateKey, ExtendedPublicKey,
    Network as HdNetwork,
};
use rustywallet::mnemonic::{Language, Mnemonic};
use rustywallet::wallet::{AddressKind, Wallet};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::output::{print_json, OutputMode};
use crate::utils::{parse_network, resolve_input, resolve_optional_secret, resolve_secret};

pub struct HdArgs {
    pub mnemonic: Option<String>,
    pub xprv: Option<String>,
    pub xpub: Option<String>,
    pub passphrase: Option<String>,
    pub path: Option<String>,
    pub address_type: String,
    pub account: u32,
    pub change: u32,
    pub index: u32,
    pub count: u32,
    pub network: String,
    pub show_xpub: bool,
    pub bip85: Option<u32>,
    pub bip85_words: usize,
}

#[derive(Serialize)]
struct HdDerivedEntry {
    index: u32,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_key_hex: Option<String>,
    public_key_compressed: String,
    address: String,
}

#[derive(Serialize)]
struct HdOutput {
    network: String,
    address_type: String,
    watch_only: bool,
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_xpub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    descriptor: Option<String>,
    entries: Vec<HdDerivedEntry>,
}

#[derive(Serialize)]
struct Bip85Output {
    index: u32,
    words: usize,
    entropy_hex: String,
    child_mnemonic: String,
}

pub fn run(args: HdArgs, mode: OutputMode) -> Result<()> {
    if args.count == 0 || args.count > 10_000 {
        return Err(anyhow!("--count must be between 1 and 10000"));
    }

    let wallet_net = parse_network(&args.network)?;
    let kind: AddressKind = args.address_type.parse().map_err(|e| anyhow!("{}", e))?;
    let passphrase = resolve_optional_secret(args.passphrase.as_deref(), "RUSTYWALLET_PASSPHRASE")?;

    // Handle BIP85 child mnemonic derivation
    if let Some(bip85_idx) = args.bip85 {
        let master = resolve_master_xprv(
            args.mnemonic.as_deref(),
            args.xprv.as_deref(),
            passphrase.as_deref(),
            wallet_net,
        )?;
        let entropy = derive_bip85_mnemonic(&master, args.bip85_words as u32, bip85_idx)
            .map_err(|e| anyhow!("BIP85 derivation failed: {}", e))?;
        let phrase = entropy_to_bip39_phrase(&entropy)?;
        let child_mnemonic = Mnemonic::from_phrase(&phrase)
            .map_err(|e| anyhow!("Failed to convert BIP85 entropy to mnemonic: {}", e))?;
        let out = Bip85Output {
            index: bip85_idx,
            words: args.bip85_words,
            entropy_hex: hex::encode(&entropy),
            child_mnemonic: child_mnemonic.to_phrase(),
        };
        if mode.is_json() {
            return print_json(&out);
        }
        println!("{}", "BIP85 Deterministic Child Mnemonic".bold());
        println!();
        println!("  {} {}", "Index:".bold(), out.index);
        println!("  {} {}", "Words:".bold(), out.words);
        println!("  {} {}", "Entropy:".bold(), out.entropy_hex.yellow());
        println!("  {} {}", "Mnemonic:".bold(), out.child_mnemonic.green());
        return Ok(());
    }

    // Custom explicit path mode (signing or xpub)
    if let Some(ref custom_path) = args.path {
        return run_custom_path(
            &args,
            custom_path,
            passphrase.as_deref(),
            wallet_net,
            kind,
            mode,
        );
    }

    // Standard BIP44 / BIP84 / BIP86 wallet derivation using unified Wallet facade
    let wallet = if let Some(ref xpub_raw) = args.xpub {
        let xpub = resolve_input(xpub_raw, "xpub")?;
        Wallet::from_xpub(&xpub).map_err(|e| anyhow!("{}", e))?
    } else if let Some(ref xprv_raw) = args.xprv {
        let xprv = resolve_input(xprv_raw, "xprv")?;
        Wallet::from_xprv(&xprv).map_err(|e| anyhow!("{}", e))?
    } else {
        let phrase = resolve_secret(
            args.mnemonic.as_deref(),
            "RUSTYWALLET_MNEMONIC",
            "mnemonic (--mnemonic, --xprv, or --xpub)",
        )?;
        Wallet::from_mnemonic(&phrase, passphrase.as_deref().unwrap_or(""), wallet_net)
            .map_err(|e| anyhow!("{}", e))?
    }
    .with_account(args.account);

    let effective_net = wallet.network();
    let end = args
        .index
        .checked_add(args.count)
        .ok_or_else(|| anyhow!("Index range overflow"))?;

    let mut entries = Vec::with_capacity(args.count as usize);
    for idx in args.index..end {
        let derived = wallet
            .derive_address_at(kind, args.change, idx)
            .map_err(|e| anyhow!("{}", e))?;
        let priv_hex = if wallet.is_watch_only() {
            None
        } else {
            Some(
                wallet
                    .private_key_at(kind, args.change, idx)
                    .map_err(|e| anyhow!("{}", e))?
                    .to_hex(),
            )
        };
        entries.push(HdDerivedEntry {
            index: idx,
            path: derived.path,
            private_key_hex: priv_hex,
            public_key_compressed: hex::encode(derived.public_key.to_compressed()),
            address: derived.address,
        });
    }

    let account_xpub = if args.show_xpub {
        Some(wallet.account_xpub(kind).map_err(|e| anyhow!("{}", e))?)
    } else {
        None
    };
    let descriptor = if args.show_xpub && kind != AddressKind::Ethereum {
        let desc = if args.change == 1 {
            wallet.change_descriptor(kind)
        } else {
            wallet.descriptor(kind)
        };
        desc.ok()
    } else {
        None
    };

    let out = HdOutput {
        network: effective_net.to_string(),
        address_type: kind.to_string(),
        watch_only: wallet.is_watch_only(),
        fingerprint: wallet.fingerprint_hex(),
        account_xpub,
        descriptor,
        entries,
    };

    render_hd_output(&out, mode)
}

fn run_custom_path(
    args: &HdArgs,
    custom_path: &str,
    passphrase: Option<&str>,
    wallet_net: rustywallet::WalletNetwork,
    kind: AddressKind,
    mode: OutputMode,
) -> Result<()> {
    let derivation_path: DerivationPath = custom_path
        .parse()
        .map_err(|e| anyhow!("Invalid path '{}': {}", custom_path, e))?;

    if let Some(ref xpub_raw) = args.xpub {
        let xpub_str = resolve_input(xpub_raw, "xpub")?;
        let xpub =
            ExtendedPublicKey::from_xpub(&xpub_str).map_err(|e| anyhow!("Invalid xpub: {}", e))?;
        let net: rustywallet::WalletNetwork = xpub.network().into();
        let derived = xpub.derive_path(&derivation_path).map_err(|e| {
            anyhow!(
                "Failed to derive path from xpub (hardened paths require xprv/mnemonic): {}",
                e
            )
        })?;
        let pubkey = derived.public_key();
        let address = encode_addr(&pubkey, kind, net)?;

        let out = HdOutput {
            network: net.to_string(),
            address_type: kind.to_string(),
            watch_only: true,
            fingerprint: hex::encode(xpub.fingerprint()),
            account_xpub: if args.show_xpub { Some(xpub_str) } else { None },
            descriptor: None,
            entries: vec![HdDerivedEntry {
                index: args.index,
                path: custom_path.to_string(),
                private_key_hex: None,
                public_key_compressed: hex::encode(pubkey.to_compressed()),
                address,
            }],
        };
        return render_hd_output(&out, mode);
    }

    let master = resolve_master_xprv(
        args.mnemonic.as_deref(),
        args.xprv.as_deref(),
        passphrase,
        wallet_net,
    )?;
    let net: rustywallet::WalletNetwork = master.network().into();
    let derived = master
        .derive_path(&derivation_path)
        .map_err(|e| anyhow!("Failed to derive path: {}", e))?;
    let privkey = derived
        .private_key()
        .map_err(|e| anyhow!("Failed to extract private key: {}", e))?;
    let pubkey = privkey.public_key();
    let address = encode_addr(&pubkey, kind, net)?;

    let out = HdOutput {
        network: net.to_string(),
        address_type: kind.to_string(),
        watch_only: false,
        fingerprint: hex::encode(master.fingerprint()),
        account_xpub: if args.show_xpub {
            Some(derived.extended_public_key().to_xpub())
        } else {
            None
        },
        descriptor: None,
        entries: vec![HdDerivedEntry {
            index: args.index,
            path: custom_path.to_string(),
            private_key_hex: Some(privkey.to_hex()),
            public_key_compressed: hex::encode(pubkey.to_compressed()),
            address,
        }],
    };
    render_hd_output(&out, mode)
}

fn resolve_master_xprv(
    mnemonic_arg: Option<&str>,
    xprv_arg: Option<&str>,
    passphrase: Option<&str>,
    wallet_net: rustywallet::WalletNetwork,
) -> Result<ExtendedPrivateKey> {
    if let Some(raw_xprv) = xprv_arg {
        let xprv = resolve_input(raw_xprv, "xprv")?;
        return ExtendedPrivateKey::from_xprv(&xprv).map_err(|e| anyhow!("Invalid xprv: {}", e));
    }
    let phrase = resolve_secret(
        mnemonic_arg,
        "RUSTYWALLET_MNEMONIC",
        "mnemonic (--mnemonic or --xprv)",
    )?;
    let mnemonic =
        Mnemonic::from_phrase(&phrase).map_err(|e| anyhow!("Invalid mnemonic: {}", e))?;
    let seed = mnemonic.to_seed(passphrase.unwrap_or(""));
    let hd_net: HdNetwork = wallet_net.into();
    ExtendedPrivateKey::from_seed(seed.as_bytes(), hd_net)
        .map_err(|e| anyhow!("Failed to derive master key: {}", e))
}

fn encode_addr(
    public_key: &rustywallet::keys::public_key::PublicKey,
    kind: AddressKind,
    network: rustywallet::WalletNetwork,
) -> Result<String> {
    let addr_net: AddressNetwork = network.into();
    match kind {
        AddressKind::Legacy => P2PKHAddress::from_public_key(public_key, addr_net)
            .map(|a| a.to_string())
            .map_err(|e| anyhow!("{}", e)),
        AddressKind::SegWit => P2WPKHAddress::from_public_key(public_key, addr_net)
            .map(|a| a.to_string())
            .map_err(|e| anyhow!("{}", e)),
        AddressKind::Taproot => P2TRAddress::from_public_key(public_key, addr_net)
            .map(|a| a.to_string())
            .map_err(|e| anyhow!("{}", e)),
        AddressKind::Ethereum => EthereumAddress::from_public_key(public_key)
            .map(|a| a.to_checksum_string())
            .map_err(|e| anyhow!("{}", e)),
    }
}

fn entropy_to_bip39_phrase(entropy: &[u8]) -> Result<String> {
    if ![16usize, 20, 24, 28, 32].contains(&entropy.len()) {
        return Err(anyhow!(
            "Invalid BIP39 entropy length: {} bytes",
            entropy.len()
        ));
    }
    let checksum_bits = entropy.len() / 4;
    let hash = Sha256::digest(entropy);

    let mut bits = Vec::with_capacity(entropy.len() * 8 + checksum_bits);
    for &byte in entropy {
        for b in (0..8).rev() {
            bits.push((byte >> b) & 1);
        }
    }
    for b in (8 - checksum_bits..8).rev() {
        bits.push((hash[0] >> b) & 1);
    }

    let mut words = Vec::with_capacity(bits.len() / 11);
    for chunk in bits.chunks(11) {
        let mut idx = 0usize;
        for &bit in chunk {
            idx = (idx << 1) | (bit as usize);
        }
        let word = Language::English
            .get_word(idx)
            .ok_or_else(|| anyhow!("Wordlist index out of range: {}", idx))?;
        words.push(word);
    }
    Ok(words.join(" "))
}

fn render_hd_output(out: &HdOutput, mode: OutputMode) -> Result<()> {
    if mode.is_json() {
        return print_json(out);
    }

    println!(
        "{}",
        if out.watch_only {
            "HD Wallet Derivation (Watch-Only)".bold()
        } else {
            "HD Wallet Derivation".bold()
        }
    );
    println!();
    println!("  {} {}", "Network:".bold(), out.network);
    println!("  {} {}", "Address Type:".bold(), out.address_type);
    println!("  {} {}", "Fingerprint:".bold(), out.fingerprint);
    if let Some(ref xpub) = out.account_xpub {
        println!("  {} {}", "Account xpub:".bold(), xpub.cyan());
    }
    if let Some(ref desc) = out.descriptor {
        println!("  {} {}", "Descriptor:".bold(), desc.cyan());
    }
    println!();

    for entry in &out.entries {
        println!("  {} {}", "Path:".bold(), entry.path);
        if let Some(ref pk) = entry.private_key_hex {
            println!("  {} {}", "Private Key:".bold(), pk.yellow());
        }
        println!("  {} {}", "Public Key:".bold(), entry.public_key_compressed);
        println!("  {} {}", "Address:".bold(), entry.address.green());
        println!();
    }

    if !out.watch_only {
        println!(
            "{}",
            "Warning: Keep your private keys and mnemonic offline!".yellow()
        );
    }
    Ok(())
}
