use anyhow::{anyhow, Result};
use clap::Subcommand;
use colored::Colorize;
use rustywallet::electrum::{ClientConfig, ElectrumClient};
use rustywallet::mempool::MempoolClient;
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{format_btc, resolve_input};

#[derive(Subcommand)]
pub enum ElectrumAction {
    /// Get confirmed and unconfirmed balance for a Bitcoin address
    Balance {
        /// Bitcoin address
        address: String,
    },
    /// List unspent transaction outputs (UTXOs) for a Bitcoin address
    Utxo {
        /// Bitcoin address
        address: String,
    },
    /// List transaction history for a Bitcoin address
    History {
        /// Bitcoin address
        address: String,
    },
    /// Fetch raw transaction hex by TXID
    Tx {
        /// Transaction ID (64 hex chars)
        txid: String,
    },
    /// Broadcast a signed raw transaction hex (or '-' for stdin)
    Broadcast {
        /// Signed raw transaction hex (or '-')
        raw_tx: String,
    },
    /// Estimate fee rate for confirmation within N blocks
    Fees {
        /// Target confirmation blocks
        #[arg(short, long, default_value_t = 6)]
        blocks: u32,
    },
    /// Get current blockchain tip height
    Height,
}

#[derive(Subcommand)]
pub enum MempoolAction {
    /// Get recommended fee rates (fastest / 30m / 1h / economy / minimum)
    Fees,
    /// Get address balance and transaction stats
    Address {
        /// Bitcoin address
        address: String,
    },
    /// List UTXOs for an address
    Utxo {
        /// Bitcoin address
        address: String,
    },
    /// Fetch transaction summary by TXID
    Tx {
        /// Transaction ID
        txid: String,
    },
    /// Broadcast a signed raw transaction hex (or '-' for stdin)
    Broadcast {
        /// Signed raw transaction hex (or '-')
        raw_tx: String,
    },
    /// Get current blockchain tip height
    Height,
}

fn build_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow!("Failed to initialize async runtime: {}", e))
}

pub fn run_electrum(
    server: &str,
    port: Option<u16>,
    no_ssl: bool,
    action: ElectrumAction,
    mode: OutputMode,
) -> Result<()> {
    let rt = build_runtime()?;
    rt.block_on(async move {
        let mut cfg = if no_ssl {
            ClientConfig::tcp(server)
        } else {
            ClientConfig::ssl(server)
        };
        if let Some(p) = port {
            cfg = cfg.with_port(p);
        }

        let client = ElectrumClient::with_config(cfg)
            .await
            .map_err(|e| anyhow!("Failed to connect to Electrum server '{}': {}", server, e))?;

        match action {
            ElectrumAction::Balance { address } => {
                let bal = client
                    .get_balance(&address)
                    .await
                    .map_err(|e| anyhow!("Electrum get_balance failed: {}", e))?;
                #[derive(Serialize)]
                struct BalOut {
                    address: String,
                    confirmed_sats: u64,
                    unconfirmed_sats: i64,
                    total_sats: i64,
                    confirmed_btc: String,
                }
                let out = BalOut {
                    address: address.clone(),
                    confirmed_sats: bal.confirmed,
                    unconfirmed_sats: bal.unconfirmed,
                    total_sats: bal.total(),
                    confirmed_btc: format_btc(bal.confirmed),
                };
                if mode.is_json() {
                    return print_json(&out);
                }
                println!("{}", "Electrum Balance".bold());
                println!();
                println!("  {} {}", "Address:".bold(), address);
                println!(
                    "  {} {} sats ({} BTC)",
                    "Confirmed:".bold(),
                    out.confirmed_sats.to_string().green(),
                    out.confirmed_btc
                );
                println!("  {} {} sats", "Unconfirmed:".bold(), out.unconfirmed_sats);
                println!("  {} {} sats", "Total:".bold(), out.total_sats);
                Ok(())
            }
            ElectrumAction::Utxo { address } => {
                let utxos = client
                    .list_unspent(&address)
                    .await
                    .map_err(|e| anyhow!("Electrum list_unspent failed: {}", e))?;
                #[derive(Serialize)]
                struct UtxoItem {
                    txid: String,
                    vout: u32,
                    value_sats: u64,
                    height: u64,
                }
                let items: Vec<UtxoItem> = utxos
                    .into_iter()
                    .map(|u| UtxoItem {
                        txid: u.txid,
                        vout: u.vout,
                        value_sats: u.value,
                        height: u.height,
                    })
                    .collect();
                if mode.is_json() {
                    return print_json(&items);
                }
                println!("{} ({} UTXOs)", "Electrum UTXOs".bold(), items.len());
                println!();
                for u in &items {
                    println!(
                        "  {}:{}  {} sats  (height={})",
                        u.txid,
                        u.vout,
                        u.value_sats.to_string().green(),
                        u.height
                    );
                }
                Ok(())
            }
            ElectrumAction::History { address } => {
                let history = client
                    .get_history(&address)
                    .await
                    .map_err(|e| anyhow!("Electrum get_history failed: {}", e))?;
                #[derive(Serialize)]
                struct HistItem {
                    txid: String,
                    height: i64,
                    fee: Option<u64>,
                }
                let items: Vec<HistItem> = history
                    .into_iter()
                    .map(|h| HistItem {
                        txid: h.txid,
                        height: h.height,
                        fee: h.fee,
                    })
                    .collect();
                if mode.is_json() {
                    return print_json(&items);
                }
                println!("{} ({} txs)", "Electrum History".bold(), items.len());
                println!();
                for h in &items {
                    println!("  {}  height={}", h.txid.cyan(), h.height);
                }
                Ok(())
            }
            ElectrumAction::Tx { txid } => {
                let raw_hex = client
                    .get_transaction(&txid)
                    .await
                    .map_err(|e| anyhow!("Electrum get_transaction failed: {}", e))?;
                #[derive(Serialize)]
                struct TxOut {
                    txid: String,
                    raw_tx_hex: String,
                }
                if mode.is_json() {
                    return print_json(&TxOut {
                        txid,
                        raw_tx_hex: raw_hex,
                    });
                }
                println!("{}", raw_hex);
                Ok(())
            }
            ElectrumAction::Broadcast { raw_tx } => {
                let hex_tx = resolve_input(&raw_tx, "raw transaction hex")?;
                let txid = client
                    .broadcast(&hex_tx)
                    .await
                    .map_err(|e| anyhow!("Electrum broadcast failed: {}", e))?;
                #[derive(Serialize)]
                struct BcastOut {
                    txid: String,
                }
                if mode.is_json() {
                    return print_json(&BcastOut { txid });
                }
                println!("{} {}", "Broadcast TXID:".bold(), txid.green());
                Ok(())
            }
            ElectrumAction::Fees { blocks } => {
                let btc_per_kb = client
                    .estimate_fee(blocks)
                    .await
                    .map_err(|e| anyhow!("Electrum estimate_fee failed: {}", e))?;
                let sat_per_vb = (btc_per_kb * 100_000.0).max(0.0);
                #[derive(Serialize)]
                struct FeeOut {
                    target_blocks: u32,
                    btc_per_kb: f64,
                    sat_per_vb: f64,
                }
                let out = FeeOut {
                    target_blocks: blocks,
                    btc_per_kb,
                    sat_per_vb,
                };
                if mode.is_json() {
                    return print_json(&out);
                }
                println!(
                    "  {} ~{:.2} sat/vB ({:.8} BTC/kB) for {} blocks",
                    "Estimated Fee:".bold(),
                    sat_per_vb,
                    btc_per_kb,
                    blocks
                );
                Ok(())
            }
            ElectrumAction::Height => {
                let height = client
                    .get_block_height()
                    .await
                    .map_err(|e| anyhow!("Electrum get_block_height failed: {}", e))?;
                #[derive(Serialize)]
                struct HeightOut {
                    height: u64,
                }
                if mode.is_json() {
                    return print_json(&HeightOut { height });
                }
                println!("{}", height);
                Ok(())
            }
        }
    })
}

pub fn run_mempool(
    network: &str,
    url: Option<&str>,
    action: MempoolAction,
    mode: OutputMode,
) -> Result<()> {
    let client = if let Some(custom) = url {
        MempoolClient::with_base_url(custom)
    } else {
        match network.to_ascii_lowercase().as_str() {
            "mainnet" => MempoolClient::new(),
            "testnet" | "testnet3" => MempoolClient::testnet(),
            "testnet4" => MempoolClient::with_base_url("https://mempool.space/testnet4/api"),
            "signet" => MempoolClient::signet(),
            other => {
                return Err(anyhow!(
                "Unsupported mempool network '{}' (expected mainnet, testnet, testnet4, or signet)",
                other
            ))
            }
        }
    };

    let rt = build_runtime()?;
    rt.block_on(async move {
        match action {
            MempoolAction::Fees => {
                let fees = client
                    .get_fees()
                    .await
                    .map_err(|e| anyhow!("Mempool get_fees failed: {}", e))?;
                if mode.is_json() {
                    return print_json(&fees);
                }
                println!("{}", "Mempool.space Recommended Fees".bold());
                println!();
                println!(
                    "  {} {} sat/vB",
                    "Next Block (Fastest):".bold(),
                    fees.fastest_fee.to_string().green()
                );
                println!("  {} {} sat/vB", "30 Minutes:".bold(), fees.half_hour_fee);
                println!("  {} {} sat/vB", "1 Hour:".bold(), fees.hour_fee);
                println!("  {} {} sat/vB", "Economy:".bold(), fees.economy_fee);
                println!("  {} {} sat/vB", "Minimum Relay:".bold(), fees.minimum_fee);
                Ok(())
            }
            MempoolAction::Address { address } => {
                let info = client
                    .get_address(&address)
                    .await
                    .map_err(|e| anyhow!("Mempool get_address failed: {}", e))?;
                if mode.is_json() {
                    return print_json(&info);
                }
                println!("{}", "Mempool.space Address Info".bold());
                println!();
                println!("  {} {}", "Address:".bold(), info.address);
                println!(
                    "  {} {} sats",
                    "Confirmed:".bold(),
                    info.confirmed_balance().to_string().green()
                );
                println!(
                    "  {} {} sats",
                    "Unconfirmed:".bold(),
                    info.unconfirmed_balance()
                );
                println!("  {} {} sats", "Total:".bold(), info.total_balance());
                println!("  {} {}", "Transactions:".bold(), info.tx_count());
                Ok(())
            }
            MempoolAction::Utxo { address } => {
                let utxos = client
                    .get_utxos(&address)
                    .await
                    .map_err(|e| anyhow!("Mempool get_utxos failed: {}", e))?;
                if mode.is_json() {
                    return print_json(&utxos);
                }
                println!("{} ({} UTXOs)", "Mempool.space UTXOs".bold(), utxos.len());
                println!();
                for u in &utxos {
                    println!(
                        "  {}:{}  {} sats  (confirmed={})",
                        u.txid,
                        u.vout,
                        u.value.to_string().green(),
                        u.is_confirmed()
                    );
                }
                Ok(())
            }
            MempoolAction::Tx { txid } => {
                let tx = client
                    .get_tx(&txid)
                    .await
                    .map_err(|e| anyhow!("Mempool get_tx failed: {}", e))?;
                if mode.is_json() {
                    return print_json(&tx);
                }
                println!("{}", "Mempool.space Transaction".bold());
                println!();
                println!("  {} {}", "TXID:".bold(), tx.txid.green());
                println!("  {} {}", "Confirmed:".bold(), tx.is_confirmed());
                println!("  {} {} vB ({} WU)", "Size:".bold(), tx.vsize(), tx.weight);
                println!(
                    "  {} {} sats ({:.2} sat/vB)",
                    "Fee:".bold(),
                    tx.fee,
                    tx.fee_rate()
                );
                Ok(())
            }
            MempoolAction::Broadcast { raw_tx } => {
                let hex_tx = resolve_input(&raw_tx, "raw transaction hex")?;
                let txid = client
                    .broadcast(&hex_tx)
                    .await
                    .map_err(|e| anyhow!("Mempool broadcast failed: {}", e))?;
                #[derive(Serialize)]
                struct BcastOut {
                    txid: String,
                }
                if mode.is_json() {
                    return print_json(&BcastOut { txid });
                }
                println!("{} {}", "Broadcast TXID:".bold(), txid.green());
                Ok(())
            }
            MempoolAction::Height => {
                let height = client
                    .get_block_height()
                    .await
                    .map_err(|e| anyhow!("Mempool get_block_height failed: {}", e))?;
                #[derive(Serialize)]
                struct HeightOut {
                    height: u64,
                }
                if mode.is_json() {
                    return print_json(&HeightOut { height });
                }
                println!("{}", height);
                Ok(())
            }
        }
    })
}
