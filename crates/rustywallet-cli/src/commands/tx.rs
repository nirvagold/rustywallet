use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::tx::{calculate_fee, is_dust};
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{decode_raw_transaction, format_btc, resolve_input};

pub fn run_inspect(raw_tx_arg: &str, mode: OutputMode) -> Result<()> {
    let raw_hex = resolve_input(raw_tx_arg, "raw transaction hex")?;
    let cleaned = raw_hex
        .strip_prefix("0x")
        .or_else(|| raw_hex.strip_prefix("0X"))
        .unwrap_or(&raw_hex);
    let raw_bytes =
        hex::decode(cleaned).map_err(|e| anyhow!("Invalid raw transaction hex: {}", e))?;
    let decoded = decode_raw_transaction(&raw_bytes)?;

    if mode.is_json() {
        return print_json(&decoded);
    }

    println!("{}", "Bitcoin Transaction Inspection".bold());
    println!();
    println!("  {} {}", "TXID:".bold(), decoded.txid.green());
    if decoded.segwit {
        println!("  {} {}", "WTXID:".bold(), decoded.wtxid);
    }
    println!("  {} {}", "Version:".bold(), decoded.version);
    println!("  {} {}", "SegWit:".bold(), decoded.segwit);
    println!(
        "  {} {} bytes (base: {}, weight: {} WU, vsize: {} vB)",
        "Size:".bold(),
        decoded.size,
        decoded.base_size,
        decoded.weight,
        decoded.vsize
    );
    println!("  {} {}", "Locktime:".bold(), decoded.locktime);
    println!("  {} {}", "RBF Signaling:".bold(), decoded.rbf_enabled);
    println!(
        "  {} {} sats ({} BTC)",
        "Total Output:".bold(),
        decoded.total_output_sats,
        format_btc(decoded.total_output_sats)
    );

    println!();
    println!("  {} ({}):", "Inputs".bold().cyan(), decoded.inputs.len());
    for inp in &decoded.inputs {
        if inp.is_coinbase {
            println!("    [{}] COINBASE (seq=0x{:08x})", inp.index, inp.sequence);
        } else {
            println!(
                "    [{}] {}:{} (seq=0x{:08x}, rbf={}, witness_items={})",
                inp.index, inp.txid, inp.vout, inp.sequence, inp.rbf, inp.witness_items
            );
        }
    }

    println!();
    println!("  {} ({}):", "Outputs".bold().cyan(), decoded.outputs.len());
    for out in &decoded.outputs {
        let dest = out
            .address_mainnet
            .as_deref()
            .or(out.op_return_utf8.as_deref())
            .unwrap_or(&out.script_pubkey);
        println!(
            "    [{}] {} sats ({} BTC) [{}] -> {}",
            out.index,
            out.value_sats,
            out.value_btc,
            out.script_type.yellow(),
            dest.green()
        );
    }

    Ok(())
}

#[derive(Serialize)]
struct TxFeeOutput {
    inputs: usize,
    outputs: usize,
    input_type: String,
    output_type: String,
    fee_rate_sat_vb: u64,
    estimated_vsize: usize,
    estimated_weight: usize,
    estimated_fee_sats: u64,
    estimated_fee_btc: String,
    dust_threshold_sats: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    checked_amount_sats: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_dust: Option<bool>,
}

pub fn run_fee(
    inputs: usize,
    outputs: usize,
    input_type: &str,
    output_type: &str,
    rate: u64,
    check_dust: Option<u64>,
    mode: OutputMode,
) -> Result<()> {
    if inputs == 0 {
        return Err(anyhow!("--inputs must be at least 1"));
    }
    if outputs == 0 {
        return Err(anyhow!("--outputs must be at least 1"));
    }

    // Standard Bitcoin Core weight-unit estimates per input/output type (in WU)
    let (in_wu, segwit) = match input_type {
        "p2pkh" => (592usize, false),      // ~148 vB
        "p2sh-p2wpkh" => (364usize, true), // ~91 vB
        "p2wpkh" => (272usize, true),      // ~68 vB
        "p2tr" => (230usize, true),        // ~57.5 vB
        other => return Err(anyhow!("Invalid input type: {}", other)),
    };

    let (out_wu, out_segwit, dust_threshold) = match output_type {
        "p2pkh" => (136usize, false, 546u64), // 34 vB
        "p2sh" => (128usize, false, 540u64),  // 32 vB
        "p2wpkh" => (124usize, true, 294u64), // 31 vB
        "p2tr" => (172usize, true, 330u64),   // 43 vB
        other => return Err(anyhow!("Invalid output type: {}", other)),
    };

    // Base overhead: version(4) + locktime(4) + varints(2) = 10 bytes = 40 WU; +2 WU segwit marker/flag
    let overhead_wu = if segwit { 42usize } else { 40usize };
    let estimated_weight = overhead_wu
        .checked_add(
            inputs
                .checked_mul(in_wu)
                .ok_or_else(|| anyhow!("Input weight overflow"))?,
        )
        .and_then(|w| w.checked_add(outputs.checked_mul(out_wu)?))
        .ok_or_else(|| anyhow!("Transaction weight overflow"))?;
    let estimated_vsize = estimated_weight.div_ceil(4);
    let estimated_fee_sats = calculate_fee(estimated_vsize, rate);

    let dust_flag = check_dust.map(|amt| is_dust(amt, out_segwit) || amt < dust_threshold);

    let out = TxFeeOutput {
        inputs,
        outputs,
        input_type: input_type.to_string(),
        output_type: output_type.to_string(),
        fee_rate_sat_vb: rate,
        estimated_vsize,
        estimated_weight,
        estimated_fee_sats,
        estimated_fee_btc: format_btc(estimated_fee_sats),
        dust_threshold_sats: dust_threshold,
        checked_amount_sats: check_dust,
        is_dust: dust_flag,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Transaction Fee Estimator".bold());
    println!();
    println!(
        "  {} {} × {}  ->  {} × {}",
        "Shape:".bold(),
        inputs,
        input_type,
        outputs,
        output_type
    );
    println!("  {} {} sat/vB", "Fee Rate:".bold(), rate);
    println!(
        "  {} {} vB ({} WU)",
        "Estimated Size:".bold(),
        estimated_vsize,
        estimated_weight
    );
    println!(
        "  {} {} sats ({} BTC)",
        "Estimated Fee:".bold(),
        estimated_fee_sats.to_string().green(),
        out.estimated_fee_btc
    );
    println!("  {} {} sats", "Dust Threshold:".bold(), dust_threshold);
    if let (Some(amt), Some(dust)) = (check_dust, dust_flag) {
        println!(
            "  {} {} sats -> {}",
            "Dust Check:".bold(),
            amt,
            if dust {
                "DUST (below relay threshold)".red().bold()
            } else {
                "OK (non-dust)".green()
            }
        );
    }

    Ok(())
}
