use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::airgap::bip329::{export_jsonl, parse_jsonl, LabelRecord, LabelStore, RecordType};
use rustywallet::airgap::vault::EncryptedVault;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use zeroize::Zeroizing;

use crate::output::{print_json, OutputMode, SilentExit};
use crate::utils::{resolve_input, resolve_secret};

const MAX_LABELS_FILE_BYTES: u64 = 32 * 1024 * 1024;

fn read_jsonl_source(source: &str) -> Result<String> {
    if source == "-" {
        return resolve_input("-", "BIP-329 JSONL");
    }
    let meta = fs::metadata(source)
        .map_err(|e| anyhow!("Failed to stat BIP-329 file '{}': {}", source, e))?;
    if meta.len() > MAX_LABELS_FILE_BYTES {
        return Err(anyhow!(
            "BIP-329 file exceeds maximum allowed size ({} bytes)",
            MAX_LABELS_FILE_BYTES
        ));
    }
    fs::read_to_string(source)
        .map_err(|e| anyhow!("Failed to read BIP-329 file '{}': {}", source, e))
}

fn parse_record_type_filter(raw: Option<&str>) -> Result<Option<RecordType>> {
    raw.map(|t| {
        t.parse::<RecordType>()
            .map_err(|e| anyhow!("Invalid --type '{}': {}", t, e))
    })
    .transpose()
}

fn count_by_type(store: &LabelStore) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for rt in [
        RecordType::Tx,
        RecordType::Addr,
        RecordType::Pubkey,
        RecordType::Input,
        RecordType::Output,
        RecordType::Xpub,
    ] {
        let count = store.by_type(rt).len();
        if count > 0 {
            map.insert(rt.as_str().to_string(), count);
        }
    }
    map
}

pub fn run_validate(input: &str, mode: OutputMode) -> Result<()> {
    let raw = read_jsonl_source(input)?;

    match parse_jsonl(&raw) {
        Ok(parsed) => {
            let mut store = LabelStore::new();
            store
                .merge_records(parsed.iter().cloned())
                .map_err(|e| anyhow!("Failed to merge BIP-329 records: {}", e))?;
            let total = parsed.len();
            let unique = store.len();
            let duplicates = total.saturating_sub(unique);
            let by_type = count_by_type(&store);

            #[derive(Serialize)]
            struct ValidateOk {
                valid: bool,
                total_records: usize,
                unique_records: usize,
                duplicates_merged: usize,
                by_type: BTreeMap<String, usize>,
            }

            let out = ValidateOk {
                valid: true,
                total_records: total,
                unique_records: unique,
                duplicates_merged: duplicates,
                by_type,
            };

            if mode.is_json() {
                return print_json(&out);
            }

            println!(
                "{} {} BIP-329 label records ({} unique, {} merged duplicates)",
                "VALID".green().bold(),
                out.total_records,
                out.unique_records,
                out.duplicates_merged
            );
            for (ty, count) in &out.by_type {
                println!("  {:8} {}", format!("{}:", ty).bold(), count);
            }
            Ok(())
        }
        Err(err) => {
            #[derive(Serialize)]
            struct ValidateErr {
                valid: bool,
                error: String,
            }

            if mode.is_json() {
                print_json(&ValidateErr {
                    valid: false,
                    error: err.to_string(),
                })?;
            } else {
                println!("{} {}", "INVALID".red().bold(), err);
            }
            Err(SilentExit { code: 1 }.into())
        }
    }
}

pub fn run_import(
    inputs: &[String],
    record_type_filter: Option<&str>,
    output_path: Option<&str>,
    mode: OutputMode,
) -> Result<()> {
    if inputs.is_empty() {
        return Err(anyhow!(
            "Provide at least one BIP-329 JSONL file path or '-' for stdin"
        ));
    }

    let filter = parse_record_type_filter(record_type_filter)?;
    let mut store = LabelStore::new();
    let mut total_input_records = 0usize;

    for src in inputs {
        let raw = read_jsonl_source(src)?;
        let parsed = parse_jsonl(&raw)
            .map_err(|e| anyhow!("Failed to parse BIP-329 input '{}': {}", src, e))?;
        total_input_records += parsed.len();
        store
            .merge_records(parsed)
            .map_err(|e| anyhow!("Failed to merge BIP-329 input '{}': {}", src, e))?;
    }

    let records: Vec<LabelRecord> = match filter {
        Some(rt) => store.by_type(rt).into_iter().cloned().collect(),
        None => store.records().cloned().collect(),
    };

    if let Some(out_file) = output_path {
        let jsonl = export_jsonl(&records)
            .map_err(|e| anyhow!("Failed to serialize BIP-329 JSONL: {}", e))?;
        let mut content = jsonl;
        if !content.is_empty() {
            content.push('\n');
        }
        fs::write(out_file, content)
            .map_err(|e| anyhow!("Failed to write BIP-329 JSONL to '{}': {}", out_file, e))?;
    }

    #[derive(Serialize)]
    struct ImportOutput {
        total_input_records: usize,
        unique_records: usize,
        duplicates_merged: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_file: Option<String>,
        records: Vec<LabelRecord>,
    }

    let out = ImportOutput {
        total_input_records,
        unique_records: records.len(),
        duplicates_merged: total_input_records.saturating_sub(store.len()),
        output_file: output_path.map(ToString::to_string),
        records,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "BIP-329 Labels Imported".bold());
    println!();
    println!("  {} {}", "Input Records:".bold(), out.total_input_records);
    println!(
        "  {} {}",
        "Unique Records:".bold(),
        out.unique_records.to_string().green()
    );
    println!(
        "  {} {}",
        "Merged Duplicates:".bold(),
        out.duplicates_merged
    );
    if let Some(ref f) = out.output_file {
        println!("  {} {}", "Written To:".bold(), f.cyan());
    }
    println!();
    for rec in &out.records {
        let lbl = rec.label.as_deref().unwrap_or("(no label)");
        println!(
            "  [{}] {} — {}",
            rec.record_type.as_str().cyan(),
            rec.ref_id,
            lbl
        );
    }

    Ok(())
}

pub fn run_export(
    input: Option<&str>,
    vault_path: Option<&str>,
    password: Option<&str>,
    record_type_filter: Option<&str>,
    ref_filter: Option<&str>,
    output_path: Option<&str>,
    mode: OutputMode,
) -> Result<()> {
    let filter_type = parse_record_type_filter(record_type_filter)?;

    let store = match (input, vault_path) {
        (Some(_), Some(_)) => {
            return Err(anyhow!(
                "Specify either a BIP-329 JSONL input or --vault <PATH>, not both"
            ));
        }
        (None, None) => {
            return Err(anyhow!(
                "Provide a BIP-329 JSONL file ('-' for stdin) or --vault <PATH>"
            ));
        }
        (Some(src), None) => {
            let raw = read_jsonl_source(src)?;
            LabelStore::from_jsonl(&raw)
                .map_err(|e| anyhow!("Failed to parse BIP-329 input '{}': {}", src, e))?
        }
        (None, Some(vpath)) => {
            let pw = Zeroizing::new(resolve_secret(
                password,
                "RUSTYWALLET_PASSWORD",
                "vault password",
            )?);
            let vault = EncryptedVault::load_from_file(vpath)
                .map_err(|e| anyhow!("Failed to load vault '{}': {}", vpath, e))?;
            let payload = vault
                .open(&pw)
                .map_err(|e| anyhow!("Failed to unlock vault '{}': {}", vpath, e))?;
            payload
                .label_store()
                .map_err(|e| anyhow!("Failed to load labels from vault: {}", e))?
        }
    };

    let records: Vec<LabelRecord> = store
        .records()
        .filter(|r| filter_type.is_none_or(|t| r.record_type == t))
        .filter(|r| ref_filter.is_none_or(|rf| r.ref_id == rf))
        .cloned()
        .collect();

    let jsonl =
        export_jsonl(&records).map_err(|e| anyhow!("Failed to export BIP-329 JSONL: {}", e))?;

    if let Some(out_file) = output_path {
        let mut content = jsonl.clone();
        if !content.is_empty() {
            content.push('\n');
        }
        fs::write(out_file, content)
            .map_err(|e| anyhow!("Failed to write BIP-329 JSONL to '{}': {}", out_file, e))?;
    }

    #[derive(Serialize)]
    struct ExportOutput {
        count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_file: Option<String>,
        jsonl: String,
        records: Vec<LabelRecord>,
    }

    let out = ExportOutput {
        count: records.len(),
        output_file: output_path.map(ToString::to_string),
        jsonl,
        records,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    if let Some(ref f) = out.output_file {
        println!(
            "{} {} BIP-329 label(s) to {}",
            "Exported".green().bold(),
            out.count,
            f.cyan()
        );
    } else if !out.jsonl.is_empty() {
        println!("{}", out.jsonl);
    }

    Ok(())
}
