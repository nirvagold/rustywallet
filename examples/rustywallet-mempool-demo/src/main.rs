//! Live demo for rustywallet-mempool (REST + real Mempool.space WebSocket).
//!
//! Connects to `https://mempool.space/api` and `wss://mempool.space/api/v1/ws`,
//! prints live REST queries and the first real WebSocket block/fee events with
//! a timeout, and exits with a non-zero error if the server is unreachable or
//! no live WebSocket events arrive before the timeout.

use std::time::Duration;

use rustywallet_mempool::{
    websocket::{MempoolWsClient, WsConfig, WsEvent, WsSubscription},
    MempoolClient,
};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

const WS_EVENT_TIMEOUT: Duration = Duration::from_secs(15);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== rustywallet-mempool Live Demo (REST + WebSocket) ===\n");

    let client = MempoolClient::new().with_timeout(Duration::from_secs(15))?;

    // 1. Live WebSocket connection (blocks, fees, mempool info, projected blocks)
    println!("1. Connecting to live Mempool.space WebSocket...");
    let ws_config = WsConfig::new()
        .with_connect_timeout(Duration::from_secs(15))
        .with_auto_reconnect(false);
    let ws = MempoolWsClient::with_config(rustywallet_mempool::MAINNET_WS_URL, ws_config);
    println!("   Endpoint: {}", ws.url());

    let sub = WsSubscription::new()
        .with_blocks()
        .with_fees()
        .with_mempool_info()
        .with_mempool_blocks();
    ws.set_subscription(sub).await;

    let mut rx = ws.subscribe().await;
    ws.connect().await.map_err(|e| {
        format!(
            "Failed to connect to live Mempool.space WebSocket ({}): {}",
            ws.url(),
            e
        )
    })?;
    println!("   Status: {:?}", ws.status().await);

    let mut first_block = None;
    let mut first_fees = None;
    let mut first_mempool_info = None;
    let mut first_projected_count = None;
    let deadline = Instant::now() + WS_EVENT_TIMEOUT;

    while (first_block.is_none()
        || first_fees.is_none()
        || first_mempool_info.is_none()
        || first_projected_count.is_none())
        && Instant::now() < deadline
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(WsEvent::Block(block))) => {
                // Keep the highest block height seen in the initial snapshot
                if first_block
                    .as_ref()
                    .is_none_or(|b: &rustywallet_mempool::BlockEvent| block.height >= b.height)
                {
                    first_block = Some(block);
                }
            }
            Ok(Ok(WsEvent::Fees(fees))) => {
                first_fees = Some(fees);
            }
            Ok(Ok(WsEvent::MempoolInfo(info))) => {
                first_mempool_info = Some(info);
            }
            Ok(Ok(WsEvent::MempoolBlocks(blocks))) => {
                first_projected_count = Some(blocks.len());
            }
            Ok(Ok(WsEvent::ConnectionStatus(status))) => {
                println!("   [WS status] {:?}", status);
            }
            Ok(Ok(_)) => {}
            Ok(Err(RecvError::Lagged(skipped))) => {
                println!(
                    "   [WS warning] receiver lagged, skipped {} events",
                    skipped
                );
            }
            Ok(Err(RecvError::Closed)) => {
                return Err("WebSocket event stream closed unexpectedly".into());
            }
            Err(_) => break,
        }
    }

    ws.disconnect().await;
    println!("   Disconnected cleanly (status: {:?})", ws.status().await);

    let block = first_block.ok_or_else(|| {
        format!(
            "Timed out after {:?} waiting for a live Block event from {}",
            WS_EVENT_TIMEOUT,
            ws.url()
        )
    })?;
    let fees = first_fees.ok_or_else(|| {
        format!(
            "Timed out after {:?} waiting for a live Fees event from {}",
            WS_EVENT_TIMEOUT,
            ws.url()
        )
    })?;

    println!(
        "   Live WS Block: height={} hash={}... txs={} total_fees={} sats median={:.2} sat/vB",
        block.height,
        block.hash.get(..16).unwrap_or(&block.hash),
        block.tx_count,
        block.total_fees,
        block.median_fee
    );
    println!(
        "   Live WS Fees:  fastest={} half_hour={} hour={} economy={} min={} sat/vB",
        fees.fastest_fee, fees.half_hour_fee, fees.hour_fee, fees.economy_fee, fees.minimum_fee
    );
    if let Some(info) = first_mempool_info {
        println!(
            "   Live WS MempoolInfo: {} txs, {} vB, {} sats total fees, {} bytes RAM",
            info.count, info.vsize, info.total_fee, info.usage
        );
    }
    if let Some(n) = first_projected_count {
        println!("   Live WS Projected Mempool Blocks: {}", n);
    }
    println!();

    // 2. REST Fee Estimates
    println!("2. Getting REST fee estimates...");
    let rest_fees = client.get_fees().await?;
    println!("   Next block (fastest): {} sat/vB", rest_fees.fastest_fee);
    println!("   30 minutes: {} sat/vB", rest_fees.half_hour_fee);
    println!("   1 hour: {} sat/vB", rest_fees.hour_fee);
    println!("   Economy (~6h): {} sat/vB", rest_fees.economy_fee);
    println!("   Minimum: {} sat/vB", rest_fees.minimum_fee);
    println!();

    // 3. REST Block Height
    println!("3. Getting current block height...");
    let height = client.get_block_height().await?;
    println!("   Current block height: {}", height);
    println!();

    // 4. REST Address Info & UTXOs (Satoshi's genesis address)
    let satoshi_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    println!("4. Getting address info for {}...", satoshi_addr);
    let info = client.get_address(satoshi_addr).await?;
    println!(
        "   Confirmed balance: {} sats ({:.8} BTC)",
        info.confirmed_balance(),
        info.confirmed_balance() as f64 / 100_000_000.0
    );
    println!("   Total transactions: {}", info.tx_count());

    match client.get_utxos(satoshi_addr).await {
        Ok(utxos) => {
            println!("   UTXOs: {} (showing up to 3)", utxos.len());
            for utxo in utxos.iter().take(3) {
                let status = if utxo.is_confirmed() {
                    "confirmed"
                } else {
                    "unconfirmed"
                };
                println!(
                    "     - {}...:{} = {} sats ({})",
                    utxo.txid.get(..16).unwrap_or(&utxo.txid),
                    utxo.vout,
                    utxo.value,
                    status
                );
            }
        }
        Err(rustywallet_mempool::MempoolError::ApiError { status, message }) => {
            println!("   UTXOs unavailable (HTTP {}): {}", status, message);
        }
        Err(e) => return Err(e.into()),
    }
    println!();

    // 5. REST Lightning Network & Mining Stats
    println!("5. Getting Lightning Network & Mining stats...");
    let ln_stats = client.get_lightning_stats().await?;
    println!(
        "   Lightning: {:.2} BTC across {} channels / {} nodes",
        ln_stats.latest.capacity_btc(),
        ln_stats.latest.channel_count,
        ln_stats.latest.node_count
    );

    let adj = client.get_difficulty_adjustment().await?;
    println!(
        "   Difficulty adjustment: {:.2}% ({} blocks remaining, retarget @ {})",
        adj.difficulty_change_percent(),
        adj.remaining_blocks,
        adj.next_retarget_height
    );
    println!();

    println!("=== Live Demo Complete! ===");
    Ok(())
}
