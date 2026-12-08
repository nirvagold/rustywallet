# rustywallet-electrum

Async Electrum 1.4 protocol client for Bitcoin balance checking, UTXO fetching, real-time push subscriptions, and BIP352 Silent Payment scanning.

## Features

- **Balance checking** — Confirmed and unconfirmed balance for any Bitcoin address
- **Batch queries** — JSON-RPC batch requests with strict ID matching and response reordering
- **UTXO listing** — Unspent outputs for transaction building
- **Transaction operations** — Raw transaction lookup (`blockchain.transaction.get`), history, and broadcast
- **TLS & Certificate pinning** — `rustls` (ring) TLS with WebPKI roots and optional SHA-256 certificate pinning
- **Server discovery** — Built-in public server list with latency probing
- **Connection pooling** — Bounded reusable Electrum connection pool
- **Real-time push subscriptions** — Connection-level demultiplexer delivering server-initiated `blockchain.scripthash.subscribe` and `blockchain.headers.subscribe` push events (safe when interleaved with requests), disconnect notifications, and optional auto-reconnect with resubscription
- **BIP352 Silent Payment scanning** — Spec-compliant BIP352 input eligibility and key extraction (fetching prevout scripts via `blockchain.transaction.get`), verified against all 31 official BIP352 test vectors, plus a pluggable `BlockTxSource` trait for block scanning (with optional `esplora` feature)

## Installation

```toml
[dependencies]
rustywallet-electrum = "0.5"

# Optional: enable Esplora / Mempool.space REST BlockTxSource for scan_block()/scan_blocks()
# rustywallet-electrum = { version = "0.5", features = ["esplora"] }
```

## Quick Start

```rust
use rustywallet_electrum::{ElectrumClient, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Connect to a public Electrum server over TLS
    let client = ElectrumClient::new("electrum.blockstream.info").await?;

    // Check balance for an address
    let balance = client.get_balance("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
    println!("Confirmed: {} sats", balance.confirmed);
    println!("Unconfirmed: {} sats", balance.unconfirmed);

    // Batch check multiple addresses
    let addresses = vec![
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    ];
    let balances = client.get_balances(&addresses).await?;
    for (addr, bal) in addresses.iter().zip(balances.iter()) {
        println!("{}: {} sats", addr, bal.confirmed);
    }

    Ok(())
}
```

## Real-Time Subscriptions

`Transport` runs a background connection-level demultiplexer (with bounded line size `MAX_RESPONSE_BYTES` = 16 MiB and bounded in-flight request limit `DEFAULT_MAX_IN_FLIGHT` = 1024) that routes JSON-RPC responses by ID to awaiting requests and forwards server-initiated notifications (`method` without `id`) to `SubscriptionManager` / `SubscriptionClient` / `AddressWatcher`.

```rust
use rustywallet_electrum::{
    ClientConfig, ConnectionStatus, ReconnectConfig, SubscriptionClient, SubscriptionEvent,
};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reconnect = ReconnectConfig::enabled()
        .with_retry_delay(Duration::from_secs(2))
        .with_max_attempts(Some(5));

    let client = SubscriptionClient::with_reconnect(ClientConfig::default(), reconnect).await?;
    let mut rx = client.subscribe();

    // Subscribe to address status changes and new block headers
    let _initial_status = client.subscribe_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
    let tip = client.subscribe_headers().await?;
    println!("Current tip height: {}", tip.height);

    // Receive live server push events (also safe while calling client.ping() or other RPCs)
    while let Ok(event) = rx.recv().await {
        match event {
            SubscriptionEvent::AddressStatus(e) => {
                println!("Address {} status -> {:?}", e.address, e.status);
            }
            SubscriptionEvent::BlockHeader(h) => {
                println!("New block header at height {}", h.height);
            }
            SubscriptionEvent::ConnectionStatus(ConnectionStatus::Disconnected) => {
                println!("Disconnected from server");
            }
            SubscriptionEvent::ConnectionStatus(ConnectionStatus::Reconnecting) => {
                println!("Reconnecting and resubscribing...");
            }
            SubscriptionEvent::ConnectionStatus(ConnectionStatus::Connected) => {
                println!("Reconnected");
            }
        }
    }

    Ok(())
}
```

## Silent Payment Scanning (BIP352)

`SilentPaymentScanner` fetches each transaction and its spent prevout transactions via `blockchain.transaction.get` so input eligibility and public key extraction follow BIP352 v0 rules:

- **P2TR**: extracts the 32-byte x-only output key from the prevout `scriptPubKey` (lifted to even Y), strips any BIP341 annex (`0x50`) before checking script-path spends, and skips script-path spends whose control block internal key equals the BIP341 NUMS point `H`.
- **P2WPKH** and **P2SH-P2WPKH**: verifies `HASH160` commitments and extracts the 33-byte compressed public key from the witness stack (uncompressed keys are skipped).
- **P2PKH**: scans `scriptSig` backwards for a 33-byte compressed public key matching the prevout `HASH160` (handles third-party malleated `scriptSig`s; uncompressed keys are skipped).
- **SegWit v2+ & limits**: skips transactions spending any SegWit version > 1 prevout, skips coinbase transactions, uses all transaction outpoints for `BIP0352/Inputs`, and enforces `K_max = 2323`.

### Block Scanning Limitation & `BlockTxSource`

The standard Electrum 1.4 protocol does **not** have an RPC method to list all transaction IDs in a block.

- **Transaction scanning** (`scan_transaction`, `scan_transactions`, `scan_address_history`) works directly over any standard Electrum server.
- **Block scanning** (`scan_block`, `scan_blocks`) requires configuring a [`BlockTxSource`] via `SilentPaymentScanner::with_block_tx_source(...)`:
  - `StaticBlockTxSource` — supply txid lists from your own source (e.g. Bitcoin Core RPC, compact filters, or tests).
  - `EsploraBlockTxSource` (behind the optional `esplora` feature) — fetches `/api/block/:hash/txids` from an Esplora / Mempool.space REST API using the block hash computed as reversed `dSHA256(header)` from `blockchain.block.header`.
  - Calling `scan_block` / `scan_blocks` **without** a `BlockTxSource` returns `Err(ElectrumError::Unsupported(...))` (never an empty `Ok(vec![])`).

```rust
use std::sync::Arc;
use rustywallet_electrum::{
    ElectrumClient, SilentPaymentScanKey, SilentPaymentScanner, StaticBlockTxSource,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = ElectrumClient::new("electrum.blockstream.info").await?;
    let scan_key = SilentPaymentScanKey::new(scan_privkey, spend_privkey)?;

    let mut scanner = SilentPaymentScanner::new(client, scan_key);
    scanner.add_labels(5); // Optional: scan labels 0..5

    // Scan known txids directly over standard Electrum:
    let payments = scanner.scan_transactions(&["<txid>"], 850_000).await?;
    for payment in payments {
        println!(
            "Found payment: {} sats at {} (label: {:?})",
            payment.amount,
            payment.outpoint(),
            payment.label
        );
    }

    // Or attach a BlockTxSource (StaticBlockTxSource, or EsploraBlockTxSource with `esplora` feature):
    let source = Arc::new(
        StaticBlockTxSource::new().with_block_height(850_000, vec!["<txid>".to_string()]),
    );
    let scanner = scanner.with_block_tx_source(source);
    let _block_payments = scanner.scan_blocks(850_000, 850_000).await?;

    Ok(())
}
```

## Server Discovery, Pooling, Batching, and Pinning

- `ServerDiscovery` — probe built-in/custom Electrum servers for latency (`best_server`, `reachable_servers`)
- `ConnectionPool` — bounded connection pool with health checks and idle expiration
- `BatchRequest` / `ParallelBatchExecutor` / `GapLimitScanner` — batched balance/UTXO/history/tx queries
- `CertPinStore` / `PinningVerifier` / `PinningConfigBuilder` — SHA-256 TLS certificate pinning

## Known Limitations

- Public Electrum servers impose per-IP connection, bandwidth, and subscription limits; run your own Electrum server (e.g. Fulcrum or electrs) for heavy scanning or production workloads.
- Standard Electrum 1.4 cannot enumerate block transactions; `scan_block` / `scan_blocks` require a `BlockTxSource` (e.g. `EsploraBlockTxSource` with `--features esplora` or `StaticBlockTxSource`).
- `scan_transaction` fetches each unique prevout transaction via `blockchain.transaction.get` for transactions containing P2TR outputs; scanning full blocks over public servers can be slow without a local Electrum server.

## Address Support

All standard Bitcoin address types are supported:
- P2PKH (`1...`, `m...`/`n...`)
- P2SH (`3...`, `2...`)
- P2WPKH (`bc1q...`, `tb1q...`)
- P2WSH (`bc1q...`, `tb1q...`)
- P2TR (`bc1p...`, `tb1p...`)

## License

MIT
