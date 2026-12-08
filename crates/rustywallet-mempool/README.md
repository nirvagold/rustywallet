# rustywallet-mempool

Async Mempool.space REST & WebSocket API client for Bitcoin fee estimation, address info, transaction tracking, Lightning/mining stats, and real-time block/fee streams.

## Features

- **REST API (`MempoolClient`)**:
  - **Fee estimation** — Recommended fee rates (`fastest`, `half_hour`, `hour`, `economy`, `minimum`)
  - **Address info** — Confirmed/unconfirmed balance, transaction counts, UTXOs, and history
  - **Transactions** — Transaction details, raw hex, and transaction broadcasting
  - **Blocks** — Current tip height, block hash by height, and block details
  - **Lightning stats** — Network capacity, node counts, channels, and rankings
  - **Mining stats** — Pool hashrate distribution, difficulty adjustment, and block rewards
- **Real-time WebSocket (`MempoolWsClient`)**:
  - Pure-Rust async transport via `tokio-tungstenite` + `rustls` (`ring`) + `webpki-roots` 1.0.x (no OpenSSL)
  - Speaks the Mempool.space WS protocol: `want` (`blocks`, `stats`, `mempool-blocks`), `init`, `ping`, `track-address` / `track-addresses`, and `track-tx` / `track-txs`
  - Live connection status transitions (`Connected`, `Disconnected`, `Reconnecting`, `Error`)
  - Keepalive pings with liveness timeout, bounded exponential-backoff reconnect that re-sends active subscriptions, bounded max message/frame sizes (4 MiB default), and graceful shutdown
- **Multi-network** — Mainnet, Testnet (testnet3), Testnet4, Signet, and custom self-hosted endpoints

## Quick Start (REST)

```rust
use rustywallet_mempool::MempoolClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = MempoolClient::new();

    // Get fee estimates
    let fees = client.get_fees().await?;
    println!("Next block: {} sat/vB", fees.fastest_fee);
    println!("1 hour: {} sat/vB", fees.hour_fee);

    // Get address balance
    let info = client.get_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
    println!("Balance: {} sats", info.confirmed_balance());

    // Get UTXOs
    let utxos = client.get_utxos("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
    println!("UTXOs: {}", utxos.len());

    Ok(())
}
```

## Quick Start (Live WebSocket)

```rust
use std::time::Duration;
use rustywallet_mempool::websocket::{MempoolWsClient, WsEvent, WsSubscription};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ws = MempoolWsClient::new();

    // Configure subscriptions before connecting (can also be updated while connected)
    let sub = WsSubscription::new()
        .with_blocks()
        .with_fees()
        .with_mempool_info()
        .with_mempool_blocks()
        .track_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    ws.set_subscription(sub).await;

    // Subscribe to the event channel before connecting so initial snapshots are captured
    let mut rx = ws.subscribe().await;
    ws.connect().await?;

    if let Ok(Ok(event)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
        match event {
            WsEvent::Block(b) => println!("Block #{} ({})", b.height, b.hash),
            WsEvent::Fees(f) => println!("Fastest fee: {} sat/vB", f.fastest_fee),
            WsEvent::MempoolInfo(m) => println!("Mempool: {} txs ({} vB)", m.count, m.vsize),
            WsEvent::MempoolBlocks(bs) => println!("Projected blocks: {}", bs.len()),
            other => println!("Event: {:?}", other),
        }
    }

    ws.disconnect().await;
    Ok(())
}
```

## Networks

Both `MempoolClient` (REST) and `MempoolWsClient` (WebSocket) support all four Bitcoin networks and custom endpoints:

```rust
use rustywallet_mempool::{MempoolClient, MempoolWsClient};

// REST
let mainnet = MempoolClient::new();        // https://mempool.space/api
let testnet = MempoolClient::testnet();    // https://mempool.space/testnet/api
let testnet4 = MempoolClient::testnet4();  // https://mempool.space/testnet4/api
let signet = MempoolClient::signet();      // https://mempool.space/signet/api
let custom = MempoolClient::with_base_url("https://my-mempool.example.com/api");

// WebSocket
let ws_mainnet = MempoolWsClient::new();       // wss://mempool.space/api/v1/ws
let ws_testnet = MempoolWsClient::testnet();   // wss://mempool.space/testnet/api/v1/ws
let ws_testnet4 = MempoolWsClient::testnet4(); // wss://mempool.space/testnet4/api/v1/ws
let ws_signet = MempoolWsClient::signet();     // wss://mempool.space/signet/api/v1/ws
let ws_custom = MempoolWsClient::with_url("wss://my-mempool.example.com/api/v1/ws");
```

## WebSocket Configuration (`WsConfig`)

Use `MempoolWsClient::with_config(url, WsConfig)` to customize timeouts, keepalive pings, backoff, and frame size caps:

- `connect_timeout` (default `15s`) — TCP + TLS + WS handshake timeout
- `ping_interval` / `pong_timeout` (default `30s` / `15s`) — Keepalive ping cadence and stale-socket timeout
- `write_timeout` (default `10s`) — Per-frame send timeout
- `auto_reconnect` (default `true`), `reconnect_initial_delay` (`1s`), `reconnect_max_delay` (`60s`), `max_reconnect_attempts` (`None`)
- `max_message_size` / `max_frame_size` (default `4 MiB` each) — Bounds incoming frame memory against DoS

## Protocol Notes & Limitations

- **Public server caps & rate limits:** Public `mempool.space` endpoints enforce rate limits and per-connection tracking limits (typically up to 50 addresses via `track-addresses` and a bounded number of transactions via `track-txs`); exceeding those limits causes the remote server to close the connection. For high-volume workloads, point `MempoolClient::with_base_url` / `MempoolWsClient::with_url` at a self-hosted Mempool instance.
- **Fractional WebSocket fee rates:** Mempool.space's WebSocket `fees` payload emits precise fractional `sat/vB` rates (e.g. `1.5`, `0.5`). `WsEvent::Fees(FeeEstimates)` rounds positive values up (`ceil`) to `u64` sat/vB so recommendations never underpay or truncate to `0`.
- **`txConfirmed` block metadata:** Mempool.space's `{"txConfirmed": "<txid>"}` and `tracked-txs` payloads do not repeat block height/hash inside the tx object itself. `TxConfirmedEvent::block_height` and `block_hash` are populated from the accompanying `block` payload when `blocks` is also subscribed (otherwise `0` / empty string).

## License

MIT
