//! rustywallet live-data testbed.
//!
//! Real-world validation with REAL blockchain data (no mocks):
//! 1. Live Electrum connection (rustls + webpki-roots 1.0.x)
//! 2. Real UTXOs of a real funded address -> through the coin
//!    selection algorithms (greedy vs Branch-and-Bound vs random)
//! 3. CPFP bump sizing with the live fee rate
//! 4. Serialization cross-validation: our transaction bytes parsed
//!    back by the reference `bitcoin` crate implementation

use rustywallet_electrum::{ClientConfig, ElectrumClient};
use rustywallet_tx::coin_selection::{select_coins, select_coins_bnb, select_coins_random};
use rustywallet_tx::consolidate;
use rustywallet_tx::fee::estimate_fee;
use rustywallet_tx::types::Utxo as TxUtxo;

const DEFAULT_ADDRESS: &str = "bc1qjc9dwxt47eyu8rz3fhclevxvdhpd30m2tadnjs";
const DEST_PLACEHOLDER: &[u8] = &[0x00, 0x14, 0x01];

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_ADDRESS.to_string());

    println!("=== rustywallet LIVE TESTBED (real data, no mocks) ===\n");
    println!("[1/5] Connecting to electrum.blockstream.info:50002 (TLS)...");
    // Server list with TLS fallback (aranguren uses a self-signed cert:
    // skip_verify per the upstream electrum-demo conventions)
    let servers: &[(&str, u16, bool)] = &[
        ("electrum.blockstream.info", 50002, false),
        ("bitcoin.aranguren.org", 50002, true),
    ];
    let mut client = None;
    let mut last_err = String::new();
    for &(host, port, skip) in servers {
        println!("      trying {host}:{port}...");
        let config = ClientConfig {
            server: host.to_string(),
            port,
            use_tls: true,
            timeout: std::time::Duration::from_secs(30),
            retry_count: 2,
            retry_delay: std::time::Duration::from_secs(1),
            skip_tls_verify: skip,
        };
        match ElectrumClient::with_config(config).await {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(e) => {
                last_err = format!("{host}: {e}");
                println!("      -> gagal: {e}");
            }
        }
    }
    let client =
        client.ok_or_else(|| format!("semua server Electrum tidak terjangkau: {last_err}"))?;
    let height = client.get_block_height().await?;
    println!("      Connected. Block height: {height}");

    println!("\n[2/5] Fetching REAL UTXOs of {addr}...");
    let raw = client.list_unspent(&addr).await?;
    if raw.is_empty() {
        println!("      Address has no UTXOs — run with a funded address: cargo run -p rustywallet-live-demo -- <address>");
        return Ok(());
    }
    let utxos: Vec<TxUtxo> = raw
        .iter()
        .map(|u| {
            let mut b = hex::decode(&u.txid).expect("txid hex");
            b.reverse(); // display order -> internal order
            let mut txid = [0u8; 32];
            txid.copy_from_slice(&b);
            TxUtxo {
                txid,
                vout: u.vout,
                value: u.value,
                script_pubkey: vec![],
                address: addr.clone(),
            }
        })
        .collect();
    let total: u64 = utxos.iter().map(|u| u.value).sum();
    for (i, u) in utxos.iter().enumerate().take(10) {
        let mut d = u.txid.to_vec();
        d.reverse(); // internal -> display order
        println!(
            "      #{} {}:{} = {} sats",
            i,
            hex::encode(d),
            u.vout,
            u.value
        );
    }
    if utxos.len() > 10 {
        println!("      ... and {} more", utxos.len() - 10);
    }
    println!("      TOTAL: {} UTXOs, {} sats", utxos.len(), total);

    println!("\n[3/5] Live fee rate...");
    let fee_raw = client.estimate_fee(6).await?;
    // ElectrumX estimatefee: BTC per kB -> sat/vB
    let live_rate = ((fee_raw * 100_000.0).round() as u64).max(1);
    println!("      estimatefee(6) = {fee_raw} -> ~{live_rate} sat/vB");

    println!("\n[4/5] REAL UTXOs through coin selection (greedy vs B&B vs random)...");
    println!(
        "      {:<14} {:>6} {:>8} | {:>6} {:>12} {:>10}",
        "target", "rate", "algo", "#sel", "total", "waste"
    );
    let rates: Vec<u64> = [live_rate, 20u64, 50].to_vec();
    for frac in [25u64, 50, 75] {
        let target = total * frac / 100;
        for &rate in &rates {
            let rows = [
                ("greedy", select_coins(&utxos, target, rate)),
                ("B&B", select_coins_bnb(&utxos, target, rate)),
                ("random", select_coins_random(&utxos, target, rate)),
            ];
            for (name, res) in rows {
                match res {
                    Ok((sel, tot)) => {
                        let fee = estimate_fee(sel.len(), 2, rate);
                        let waste = tot.saturating_sub(target.min(tot)).saturating_sub(fee);
                        println!(
                            "      {:<14} {:>6} {:>8} | {:>6} {:>12} {:>10}",
                            format!("{}% ({target} sats)", frac),
                            rate,
                            name,
                            sel.len(),
                            tot,
                            waste
                        );
                    }
                    Err(_) => {
                        println!(
                            "      {:<14} {:>6} {:>8} | {:>6} {:>12} {:>10}",
                            format!("{}%", frac),
                            rate,
                            name,
                            "-",
                            "insufficient",
                            "-"
                        );
                    }
                }
            }
        }
    }
    println!("      (waste = selected value - target - fee; lower is better)");

    println!("\n[5/5] CPFP sizing with live fees + serialization cross-check...");
    let parent_vsize = 200usize;
    let stuck_rate = 1u64; // a parent that paid only ~1 sat/vB
    let parent_fee = parent_vsize as u64 * stuck_rate;
    let child_vsize = 114usize; // 1 P2WPKH input + 1 output
    let need = rustywallet_tx::required_child_fee(parent_vsize, parent_fee, child_vsize, live_rate);
    println!(
        "      Parent stuck at {stuck_rate} sat/vB (fee {parent_fee} sats); to reach today's {live_rate} sat/vB, child must pay {need} sats (over {child_vsize} vB -> child fee rate ~{} sat/vB)",
        if child_vsize > 0 { need / child_vsize as u64 } else { 0 }
    );

    // consolidate REAL UTXOs -> unsigned tx -> cross-validate serialization
    let tx = consolidate(&utxos, DEST_PLACEHOLDER.to_vec(), live_rate)?;
    let our_bytes = tx.serialize();
    // types::Transaction::txid() already returns display (big-endian) order.
    let our_txid_hex = hex::encode(tx.txid());
    let btx: bitcoin::Transaction = bitcoin::consensus::deserialize(&our_bytes)
        .map_err(|e| format!("bitcoin crate FAILED to parse our bytes: {e}"))?;
    println!(
        "      consolidate(): {} inputs, {} output, fee {} sats",
        tx.inputs.len(),
        tx.outputs.len(),
        total - tx.outputs[0].value
    );
    let inputs_ok = btx.input.len() == tx.inputs.len();
    let outputs_ok = btx.output.len() == tx.outputs.len();
    let values_ok = btx.output.first().map(|o| o.value.to_sat()) == Some(tx.outputs[0].value);
    let btc_txid = btx.compute_txid().to_string();
    println!(
        "      bitcoin-crate parse: inputs={inputs_ok} outputs={outputs_ok} values={values_ok}"
    );
    println!("      our txid:     {our_txid_hex}");
    println!("      bitcoin txid: {btc_txid}");
    let txid_ok = our_txid_hex == btc_txid;
    println!("      txid equal: {txid_ok}");
    if inputs_ok && outputs_ok && values_ok && txid_ok {
        println!(
            "\n=== SERIALIZATION CROSS-VALIDATED against the reference bitcoin crate: MATCH ==="
        );
    } else {
        println!("\n!!! MISMATCH — investigate");
    }
    println!("(Signing + broadcasting needs our OWN funded UTXO — testnet faucet step.)");
    Ok(())
}
