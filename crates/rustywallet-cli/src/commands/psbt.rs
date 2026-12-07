use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::psbt::Psbt;
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{decode_raw_transaction, format_btc, resolve_input};

fn parse_psbt_input(raw: &str) -> Result<Psbt> {
    let trimmed = raw.trim();
    // Try hex if starts with PSBT magic `70736274ff` (UTF-8 boundary-safe)
    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("70736274ff"))
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let bytes = hex::decode(trimmed).map_err(|e| anyhow!("Invalid PSBT hex: {}", e))?;
        return Psbt::from_bytes(&bytes).map_err(|e| anyhow!("Invalid PSBT: {}", e));
    }
    Psbt::from_base64(trimmed).map_err(|e| anyhow!("Invalid PSBT base64: {}", e))
}

#[derive(Serialize)]
struct PsbtInputSummary {
    index: usize,
    finalized: bool,
    has_witness_utxo: bool,
    has_non_witness_utxo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    utxo_value_sats: Option<u64>,
    partial_sig_count: usize,
    has_tap_key_sig: bool,
    tap_script_sig_count: usize,
    bip32_derivation_count: usize,
}

#[derive(Serialize)]
struct PsbtOutputSummary {
    index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_sats: Option<u64>,
    has_redeem_script: bool,
    has_witness_script: bool,
    bip32_derivation_count: usize,
}

#[derive(Serialize)]
struct PsbtInspectOutput {
    version: u32,
    is_v2: bool,
    is_finalized: bool,
    input_count: usize,
    output_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsigned_txid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_input_sats: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fee_sats: Option<u64>,
    xpub_count: usize,
    inputs: Vec<PsbtInputSummary>,
    outputs: Vec<PsbtOutputSummary>,
}

pub fn run_inspect(psbt_arg: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(psbt_arg, "PSBT")?;
    let psbt = parse_psbt_input(&raw)?;

    let unsigned_txid = psbt
        .unsigned_tx()
        .and_then(|bytes| decode_raw_transaction(bytes).ok())
        .map(|tx| tx.txid);

    let inputs: Vec<PsbtInputSummary> = psbt
        .inputs
        .iter()
        .enumerate()
        .map(|(i, inp)| PsbtInputSummary {
            index: i,
            finalized: inp.is_finalized(),
            has_witness_utxo: inp.witness_utxo.is_some(),
            has_non_witness_utxo: inp.non_witness_utxo.is_some(),
            utxo_value_sats: inp.utxo_value(),
            partial_sig_count: inp.partial_sigs.len(),
            has_tap_key_sig: inp.tap_key_sig.is_some(),
            tap_script_sig_count: inp.tap_script_sigs.len(),
            bip32_derivation_count: inp.bip32_derivation.len(),
        })
        .collect();

    let outputs: Vec<PsbtOutputSummary> = psbt
        .outputs
        .iter()
        .enumerate()
        .map(|(i, o)| PsbtOutputSummary {
            index: i,
            amount_sats: o.amount,
            has_redeem_script: o.redeem_script.is_some(),
            has_witness_script: o.witness_script.is_some(),
            bip32_derivation_count: o.bip32_derivation.len(),
        })
        .collect();

    let out = PsbtInspectOutput {
        version: psbt.version(),
        is_v2: psbt.is_v2(),
        is_finalized: psbt.is_finalized(),
        input_count: psbt.input_count(),
        output_count: psbt.output_count(),
        unsigned_txid,
        total_input_sats: psbt.total_input_value(),
        fee_sats: psbt.fee(),
        xpub_count: psbt.global.xpubs.len(),
        inputs,
        outputs,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "PSBT Inspection".bold());
    println!();
    println!("  {} v{}", "PSBT Version:".bold(), out.version);
    println!("  {} {}", "Finalized:".bold(), out.is_finalized);
    println!("  {} {}", "Inputs:".bold(), out.input_count);
    println!("  {} {}", "Outputs:".bold(), out.output_count);
    if let Some(ref txid) = out.unsigned_txid {
        println!("  {} {}", "Unsigned TXID:".bold(), txid.cyan());
    }
    if let Some(total) = out.total_input_sats {
        println!(
            "  {} {} sats ({} BTC)",
            "Total Input:".bold(),
            total,
            format_btc(total)
        );
    }
    if let Some(fee) = out.fee_sats {
        println!(
            "  {} {} sats ({} BTC)",
            "Fee:".bold(),
            fee.to_string().yellow(),
            format_btc(fee)
        );
    }
    println!();
    for inp in &out.inputs {
        println!(
            "  Input [{}]: finalized={}, sigs={}, tap_key_sig={}, utxo={} sats",
            inp.index,
            inp.finalized,
            inp.partial_sig_count,
            inp.has_tap_key_sig,
            inp.utxo_value_sats
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        );
    }

    Ok(())
}

#[derive(Serialize)]
struct PsbtEncodedOutput {
    psbt_base64: String,
    psbt_hex: String,
    input_count: usize,
    output_count: usize,
    is_finalized: bool,
}

pub fn run_combine(psbt_args: &[String], mode: OutputMode) -> Result<()> {
    if psbt_args.len() < 2 {
        return Err(anyhow!("Provide at least 2 PSBTs to combine"));
    }
    let mut parsed = Vec::with_capacity(psbt_args.len());
    for arg in psbt_args {
        let raw = resolve_input(arg, "PSBT")?;
        parsed.push(parse_psbt_input(&raw)?);
    }
    let combined = Psbt::combine(&parsed).map_err(|e| anyhow!("Failed to combine PSBTs: {}", e))?;

    let out = PsbtEncodedOutput {
        psbt_base64: combined.to_base64(),
        psbt_hex: hex::encode(combined.to_bytes()),
        input_count: combined.input_count(),
        output_count: combined.output_count(),
        is_finalized: combined.is_finalized(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", out.psbt_base64);
    Ok(())
}

pub fn run_finalize(psbt_arg: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(psbt_arg, "PSBT")?;
    let mut psbt = parse_psbt_input(&raw)?;
    psbt.finalize()
        .map_err(|e| anyhow!("Failed to finalize PSBT: {}", e))?;

    let out = PsbtEncodedOutput {
        psbt_base64: psbt.to_base64(),
        psbt_hex: hex::encode(psbt.to_bytes()),
        input_count: psbt.input_count(),
        output_count: psbt.output_count(),
        is_finalized: psbt.is_finalized(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", out.psbt_base64);
    Ok(())
}

#[derive(Serialize)]
struct PsbtExtractOutput {
    txid: String,
    size_bytes: usize,
    vsize: usize,
    raw_tx_hex: String,
}

pub fn run_extract(psbt_arg: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(psbt_arg, "PSBT")?;
    let psbt = parse_psbt_input(&raw)?;
    let tx_bytes = psbt
        .extract_tx()
        .map_err(|e| anyhow!("Failed to extract transaction from PSBT: {}", e))?;
    let decoded = decode_raw_transaction(&tx_bytes)?;

    let out = PsbtExtractOutput {
        txid: decoded.txid,
        size_bytes: decoded.size,
        vsize: decoded.vsize,
        raw_tx_hex: hex::encode(&tx_bytes),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Extracted Signed Transaction".bold());
    println!();
    println!("  {} {}", "TXID:".bold(), out.txid.green());
    println!(
        "  {} {} bytes ({} vB)",
        "Size:".bold(),
        out.size_bytes,
        out.vsize
    );
    println!("  {} {}", "Raw Hex:".bold(), out.raw_tx_hex);
    Ok(())
}
