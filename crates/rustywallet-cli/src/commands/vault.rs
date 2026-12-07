use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::airgap::bip329::{parse_jsonl, LabelRecord, RecordType};
use rustywallet::airgap::vault::{EncryptedVault, KdfParams, VaultPayload};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

use crate::output::{print_json, OutputMode};
use crate::utils::{resolve_input, resolve_secret};

const MAX_LABEL_IMPORT_BYTES: u64 = 32 * 1024 * 1024;

pub struct VaultInitArgs {
    pub path: String,
    pub name: String,
    pub network: String,
    pub descriptors: Vec<String>,
    pub xpubs: Vec<String>,
    pub password: Option<String>,
    pub force: bool,
    pub fast_kdf: bool,
}

pub struct VaultAddLabelArgs {
    pub path: String,
    pub password: Option<String>,
    pub record_type: Option<String>,
    pub ref_id: Option<String>,
    pub label: Option<String>,
    pub origin: Option<String>,
    pub spendable: Option<bool>,
    pub keypath: Option<String>,
    pub from_jsonl: Option<String>,
}

#[derive(Serialize)]
struct KdfSummary {
    log_n: u8,
    r: u32,
    p: u32,
}

#[derive(Serialize)]
struct PayloadSummary {
    name: String,
    network: String,
    descriptors: Vec<String>,
    xpubs: Vec<String>,
    labels_count: usize,
    labels: Vec<LabelRecord>,
    secrets_count: usize,
    secret_keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secrets: Option<BTreeMap<String, String>>,
    metadata: BTreeMap<String, String>,
}

fn summarize_payload(payload: &VaultPayload, include_secrets: bool) -> PayloadSummary {
    PayloadSummary {
        name: payload.name.clone(),
        network: payload.network.clone(),
        descriptors: payload.descriptors.clone(),
        xpubs: payload.xpubs.clone(),
        labels_count: payload.labels.len(),
        labels: payload.labels.clone(),
        secrets_count: payload.secrets.len(),
        secret_keys: payload.secrets.keys().cloned().collect(),
        secrets: if include_secrets {
            Some(payload.secrets.clone())
        } else {
            None
        },
        metadata: payload.metadata.clone(),
    }
}

pub fn run_init(args: VaultInitArgs, mode: OutputMode) -> Result<()> {
    let target = Path::new(&args.path);
    if target.exists() && !args.force {
        return Err(anyhow!(
            "Vault file '{}' already exists (pass --force to overwrite)",
            args.path
        ));
    }

    let password = Zeroizing::new(resolve_secret(
        args.password.as_deref(),
        "RUSTYWALLET_PASSWORD",
        "vault password",
    )?);

    let mut payload = VaultPayload::new(&args.name, &args.network);
    for desc in &args.descriptors {
        payload
            .add_validated_descriptor(desc)
            .map_err(|e| anyhow!("Invalid descriptor '{}': {}", desc, e))?;
    }
    for xpub in &args.xpubs {
        let trimmed = xpub.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("--xpub value cannot be empty"));
        }
        payload.add_xpub(trimmed);
    }

    let kdf = if args.fast_kdf {
        KdfParams::fast_for_testing()
    } else {
        KdfParams::strong()
    };

    let vault = EncryptedVault::seal(&payload, &password, kdf)
        .map_err(|e| anyhow!("Failed to encrypt vault: {}", e))?;
    vault
        .save_to_file(target)
        .map_err(|e| anyhow!("Failed to save encrypted vault '{}': {}", args.path, e))?;

    #[derive(Serialize)]
    struct InitOutput {
        path: String,
        name: String,
        network: String,
        format_version: u32,
        cipher: String,
        kdf: KdfSummary,
        descriptors_count: usize,
        xpubs_count: usize,
        labels_count: usize,
    }

    let kdf_used = vault.kdf_params();
    let out = InitOutput {
        path: args.path,
        name: payload.name.clone(),
        network: payload.network.clone(),
        format_version: vault.format_version,
        cipher: vault.cipher.clone(),
        kdf: KdfSummary {
            log_n: kdf_used.log_n,
            r: kdf_used.r,
            p: kdf_used.p,
        },
        descriptors_count: payload.descriptors.len(),
        xpubs_count: payload.xpubs.len(),
        labels_count: payload.labels.len(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Encrypted Vault Initialized".green().bold());
    println!();
    println!("  {} {}", "Path:".bold(), out.path);
    println!("  {} {}", "Name:".bold(), out.name);
    println!("  {} {}", "Network:".bold(), out.network);
    println!(
        "  {} {} (scrypt log_n={}, r={}, p={})",
        "Cipher:".bold(),
        out.cipher,
        out.kdf.log_n,
        out.kdf.r,
        out.kdf.p
    );
    println!("  {} {}", "Descriptors:".bold(), out.descriptors_count);
    println!("  {} {}", "Xpubs:".bold(), out.xpubs_count);
    Ok(())
}

pub fn run_unlock(
    path: &str,
    password: Option<&str>,
    show_secrets: bool,
    mode: OutputMode,
) -> Result<()> {
    let pw = Zeroizing::new(resolve_secret(
        password,
        "RUSTYWALLET_PASSWORD",
        "vault password",
    )?);

    let vault = EncryptedVault::load_from_file(path)
        .map_err(|e| anyhow!("Failed to load vault '{}': {}", path, e))?;
    let payload = vault
        .open(&pw)
        .map_err(|e| anyhow!("Failed to unlock vault '{}': {}", path, e))?;

    let summary = summarize_payload(&payload, show_secrets);

    if mode.is_json() {
        return print_json(&summary);
    }

    println!("{}", "Vault Unlocked (HMAC-SHA256 Verified)".green().bold());
    println!();
    print_payload_human(&summary, show_secrets);
    Ok(())
}

pub fn run_show(path: &str, password: Option<&str>, decrypt: bool, mode: OutputMode) -> Result<()> {
    let vault = EncryptedVault::load_from_file(path)
        .map_err(|e| anyhow!("Failed to load vault '{}': {}", path, e))?;
    let kdf = vault.kdf_params();

    let unlocked = if password.is_some() || decrypt {
        let pw = Zeroizing::new(resolve_secret(
            password,
            "RUSTYWALLET_PASSWORD",
            "vault password",
        )?);
        let payload = vault
            .open(&pw)
            .map_err(|e| anyhow!("Failed to unlock vault '{}': {}", path, e))?;
        Some(summarize_payload(&payload, false))
    } else {
        None
    };

    #[derive(Serialize)]
    struct ShowOutput {
        path: String,
        format_version: u32,
        cipher: String,
        kdf: KdfSummary,
        ciphertext_b64_len: usize,
        unlocked: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        payload: Option<PayloadSummary>,
    }

    let out = ShowOutput {
        path: path.to_string(),
        format_version: vault.format_version,
        cipher: vault.cipher.clone(),
        kdf: KdfSummary {
            log_n: kdf.log_n,
            r: kdf.r,
            p: kdf.p,
        },
        ciphertext_b64_len: vault.ciphertext.len(),
        unlocked: unlocked.is_some(),
        payload: unlocked,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Encrypted Vault Envelope".bold());
    println!();
    println!("  {} {}", "Path:".bold(), out.path);
    println!("  {} v{}", "Format:".bold(), out.format_version);
    println!("  {} {}", "Cipher:".bold(), out.cipher);
    println!(
        "  {} scrypt (log_n={}, r={}, p={})",
        "KDF:".bold(),
        out.kdf.log_n,
        out.kdf.r,
        out.kdf.p
    );
    println!(
        "  {} {} base64 chars",
        "Ciphertext:".bold(),
        out.ciphertext_b64_len
    );

    if let Some(ref payload) = out.payload {
        println!();
        println!("{}", "Decrypted Summary".green().bold());
        print_payload_human(payload, false);
    } else {
        println!(
            "  {} Locked (pass --password / --decrypt or run `rustywallet vault unlock`)",
            "Status:".bold()
        );
    }

    Ok(())
}

pub fn run_add_label(args: VaultAddLabelArgs, mode: OutputMode) -> Result<()> {
    if args.password.as_deref() == Some("-") && args.from_jsonl.as_deref() == Some("-") {
        return Err(anyhow!(
            "Cannot read both --password and --from-jsonl from stdin ('-'); use RUSTYWALLET_PASSWORD or a file path"
        ));
    }

    let pw = Zeroizing::new(resolve_secret(
        args.password.as_deref(),
        "RUSTYWALLET_PASSWORD",
        "vault password",
    )?);

    let vault = EncryptedVault::load_from_file(&args.path)
        .map_err(|e| anyhow!("Failed to load vault '{}': {}", args.path, e))?;
    let kdf = vault.kdf_params();
    let mut payload = vault
        .open(&pw)
        .map_err(|e| anyhow!("Failed to unlock vault '{}': {}", args.path, e))?;

    let added_count: usize;
    if let Some(ref jsonl_src) = args.from_jsonl {
        let raw = if jsonl_src == "-" {
            resolve_input("-", "BIP-329 JSONL")?
        } else {
            let meta = fs::metadata(jsonl_src)
                .map_err(|e| anyhow!("Failed to stat BIP-329 file '{}': {}", jsonl_src, e))?;
            if meta.len() > MAX_LABEL_IMPORT_BYTES {
                return Err(anyhow!(
                    "BIP-329 file exceeds maximum allowed size ({} bytes)",
                    MAX_LABEL_IMPORT_BYTES
                ));
            }
            fs::read_to_string(jsonl_src)
                .map_err(|e| anyhow!("Failed to read BIP-329 file '{}': {}", jsonl_src, e))?
        };
        let records = parse_jsonl(&raw)
            .map_err(|e| anyhow!("Invalid BIP-329 JSONL '{}': {}", jsonl_src, e))?;
        added_count = records.len();
        let mut store = payload
            .label_store()
            .map_err(|e| anyhow!("Failed to load existing vault labels: {}", e))?;
        store
            .merge_records(records)
            .map_err(|e| anyhow!("Failed to merge BIP-329 labels: {}", e))?;
        payload.set_labels_from_store(&store);
    } else {
        let rt_str = args.record_type.as_deref().ok_or_else(|| {
            anyhow!("Missing --type (tx|addr|pubkey|input|output|xpub) or --from-jsonl <PATH>")
        })?;
        let record_type: RecordType = rt_str
            .parse()
            .map_err(|e| anyhow!("Invalid --type '{}': {}", rt_str, e))?;
        let ref_id = args
            .ref_id
            .as_deref()
            .ok_or_else(|| anyhow!("Missing --ref <REF_ID> for BIP-329 label"))?;

        let mut record = LabelRecord::new(record_type, ref_id);
        if let Some(lbl) = args.label {
            record = record.with_label(lbl);
        }
        if let Some(orig) = args.origin {
            record = record.with_origin(orig);
        }
        if let Some(sp) = args.spendable {
            record = record.with_spendable(sp);
        }
        if let Some(kp) = args.keypath {
            record = record.with_keypath(kp);
        }

        payload
            .add_label(record)
            .map_err(|e| anyhow!("Invalid BIP-329 label: {}", e))?;
        added_count = 1;
    }

    let updated = EncryptedVault::seal(&payload, &pw, kdf)
        .map_err(|e| anyhow!("Failed to re-seal vault: {}", e))?;
    updated
        .save_to_file(&args.path)
        .map_err(|e| anyhow!("Failed to persist updated vault '{}': {}", args.path, e))?;

    #[derive(Serialize)]
    struct AddLabelOutput {
        path: String,
        labels_processed: usize,
        total_labels: usize,
    }

    let out = AddLabelOutput {
        path: args.path,
        labels_processed: added_count,
        total_labels: payload.labels.len(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!(
        "{} {} label(s) into {} (vault now holds {} unique labels)",
        "Saved".green().bold(),
        out.labels_processed,
        out.path.cyan(),
        out.total_labels
    );
    Ok(())
}

fn print_payload_human(summary: &PayloadSummary, show_secrets: bool) {
    println!("  {} {}", "Name:".bold(), summary.name);
    println!("  {} {}", "Network:".bold(), summary.network);
    println!("  {} {}", "Descriptors:".bold(), summary.descriptors.len());
    for d in &summary.descriptors {
        println!("    - {}", d.cyan());
    }
    println!("  {} {}", "Xpubs:".bold(), summary.xpubs.len());
    for x in &summary.xpubs {
        println!("    - {}", x);
    }
    println!("  {} {}", "Labels (BIP-329):".bold(), summary.labels_count);
    for lbl in &summary.labels {
        println!(
            "    - [{}] {} — {}",
            lbl.record_type.as_str().cyan(),
            lbl.ref_id,
            lbl.label.as_deref().unwrap_or("(no label)")
        );
    }
    println!("  {} {}", "Secrets:".bold(), summary.secrets_count);
    if show_secrets {
        if let Some(ref map) = summary.secrets {
            for (k, v) in map {
                println!("    - {}: {}", k.yellow(), v);
            }
        }
    } else if !summary.secret_keys.is_empty() {
        println!(
            "    keys: {} (pass --show-secrets to reveal)",
            summary.secret_keys.join(", ")
        );
    }
}
