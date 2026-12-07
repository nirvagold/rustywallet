use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::lightning::{Bolt11Invoice, Bolt12Offer, PaymentPreimage};
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::resolve_input;

#[derive(Serialize)]
struct Bolt11Output {
    network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_msat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_sats: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    timestamp: u64,
    expiry_secs: u64,
    is_expired: bool,
}

pub fn run_invoice(invoice_arg: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(invoice_arg, "BOLT11 invoice")?;
    let inv = Bolt11Invoice::parse(&raw).map_err(|e| anyhow!("Invalid BOLT11 invoice: {}", e))?;

    let amount_msat = inv.amount_msat();
    let out = Bolt11Output {
        network: format!("{:?}", inv.network()),
        amount_msat,
        amount_sats: amount_msat.map(|m| m as f64 / 1000.0),
        payment_hash: inv.payment_hash().map(|h| h.to_hex()),
        description: inv.description().map(ToString::to_string),
        timestamp: inv.timestamp(),
        expiry_secs: inv.expiry(),
        is_expired: inv.is_expired(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "BOLT11 Lightning Invoice".bold());
    println!();
    println!("  {} {}", "Network:".bold(), out.network.cyan());
    if let Some(msat) = out.amount_msat {
        println!(
            "  {} {} msat ({:.3} sats)",
            "Amount:".bold(),
            msat,
            msat as f64 / 1000.0
        );
    } else {
        println!("  {} any (amountless)", "Amount:".bold());
    }
    if let Some(ref ph) = out.payment_hash {
        println!("  {} {}", "Payment Hash:".bold(), ph.yellow());
    }
    if let Some(ref d) = out.description {
        println!("  {} {}", "Description:".bold(), d);
    }
    println!("  {} {}", "Timestamp:".bold(), out.timestamp);
    println!(
        "  {} {}s (expired={})",
        "Expiry:".bold(),
        out.expiry_secs,
        out.is_expired
    );

    Ok(())
}

#[derive(Serialize)]
struct Bolt12Output {
    offer_id: String,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_msat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expiry: Option<u64>,
    is_expired: bool,
    supports_mainnet: bool,
    blinded_paths: usize,
}

pub fn run_offer(offer_arg: &str, mode: OutputMode) -> Result<()> {
    let raw = resolve_input(offer_arg, "BOLT12 offer")?;
    let offer = Bolt12Offer::parse(&raw).map_err(|e| anyhow!("Invalid BOLT12 offer: {}", e))?;

    let out = Bolt12Output {
        offer_id: offer.offer_id_hex(),
        description: offer.description().to_string(),
        amount_msat: offer.amount().and_then(|a| a.as_msats()),
        issuer: offer.issuer().map(ToString::to_string),
        node_id: offer.node_id().map(|pk| hex::encode(pk.serialize())),
        expiry: offer.expiry(),
        is_expired: offer.is_expired(),
        supports_mainnet: offer.supports_bitcoin_mainnet(),
        blinded_paths: offer.paths().len(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "BOLT12 Lightning Offer".bold());
    println!();
    println!("  {} {}", "Offer ID:".bold(), out.offer_id.cyan());
    println!("  {} {}", "Description:".bold(), out.description);
    if let Some(msat) = out.amount_msat {
        println!("  {} {} msat", "Amount:".bold(), msat);
    }
    if let Some(ref issuer) = out.issuer {
        println!("  {} {}", "Issuer:".bold(), issuer);
    }
    if let Some(ref node) = out.node_id {
        println!("  {} {}", "Node ID:".bold(), node);
    }
    println!("  {} {}", "Supports Mainnet:".bold(), out.supports_mainnet);
    println!("  {} {}", "Blinded Paths:".bold(), out.blinded_paths);
    println!("  {} {}", "Expired:".bold(), out.is_expired);

    Ok(())
}

#[derive(Serialize)]
struct PreimageOutput {
    preimage: String,
    payment_hash: String,
}

pub fn run_preimage(preimage_hex: Option<&str>, mode: OutputMode) -> Result<()> {
    let preimage = match preimage_hex {
        Some(raw) => {
            let clean = resolve_input(raw, "payment preimage")?;
            PaymentPreimage::from_hex(clean.strip_prefix("0x").unwrap_or(&clean))
                .map_err(|e| anyhow!("Invalid 32-byte preimage hex: {}", e))?
        }
        None => PaymentPreimage::random(),
    };

    let hash = preimage.payment_hash();
    let out = PreimageOutput {
        preimage: preimage.to_hex(),
        payment_hash: hash.to_hex(),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Lightning Payment Preimage & Hash".bold());
    println!();
    println!("  {} {}", "Preimage:".bold(), out.preimage.yellow());
    println!("  {} {}", "Payment Hash:".bold(), out.payment_hash.green());

    Ok(())
}
