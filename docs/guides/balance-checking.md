# Balance Checking & Blockchain Queries Guide

`rustywallet` provides three async network crates for blockchain data:

| Crate | Protocol | Rate Limits | Highlights |
| --- | --- | --- | --- |
| `rustywallet-electrum` | Electrum JSON-RPC over TLS | Server-dependent | `rustls` + `webpki-roots`, TLS 1.2/1.3 cert pinning, connection pool, batching, demultiplexed push subscriptions, BIP352 Silent Payment scanner (w/ `BlockTxSource`) |
| `rustywallet-mempool` | Mempool.space REST + `rustls` WS | Public API limits | Fee estimates, UTXOs, tx/block info, real-time WS feeds, Lightning & mining stats, **Mainnet / Testnet / Testnet4 / Signet** |
| `rustywallet-checker` | Multi-provider API + Electrum | Provider-dependent | Simple one-call BTC & ETH balance helpers |

---

## 1. Electrum Protocol (`rustywallet-electrum`)

### Basic TLS Connection & Queries

```rust
use rustywallet_electrum::ElectrumClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Connects over TLS (port 50002) using rustls + webpki-roots
    let client = ElectrumClient::new("electrum.blockstream.info").await?;

    let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let balance = client.get_balance(addr).await?;
    println!("Confirmed: {} sats | Unconfirmed: {} sats", balance.confirmed, balance.unconfirmed);

    // Batch multiple addresses in a single JSON-RPC batch (ID-reordered safely)
    let addrs = ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", addr];
    let balances = client.get_balances(&addrs).await?;
    let utxos = client.list_unspent(addr).await?;
    let history = client.get_history(addr).await?;

    println!("UTXOs: {} | History txs: {} | Batch count: {}", utxos.len(), history.len(), balances.len());
    Ok(())
}
```

### TLS Certificate Pinning (`ElectrumClient::with_pinning`)

```rust
use rustywallet_electrum::{
    pinning::{CertFingerprint, CertPinStore},
    ClientConfig, ElectrumClient,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut pins = CertPinStore::new();
    // Pin a server's leaf certificate SHA-256 fingerprint
    pins.add_pin(
        "electrum.example.com",
        CertFingerprint::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")?,
    );

    let config = ClientConfig::ssl("electrum.example.com");
    // allow_unpinned = false enforces strict pinning (full TLS 1.2/1.3 sig verification)
    let _client = ElectrumClient::with_pinning(config, pins, false).await?;
    Ok(())
}
```

### Connection Pooling & Broadcasting

```rust
use rustywallet_electrum::{
    pool::{ConnectionPool, PoolConfig},
    ClientConfig,
};

let pool = ConnectionPool::new(
    ClientConfig::ssl("electrum.blockstream.info"),
    PoolConfig::default(),
);
pool.initialize().await?;

let client = pool.acquire().await?;
let height = client.get_block_height().await?;
// Connection is returned synchronously to the pool on drop
println!("Tip height: {}", height);
```

To broadcast a signed transaction hex: `let txid = client.broadcast(&raw_tx_hex).await?;`. For real-time `blockchain.headers.subscribe` and `blockchain.scripthash.subscribe` push notifications with optional auto-reconnect, use `SubscriptionClient` / `AddressWatcher`.

---

## 2. Mempool.space Client (`rustywallet-mempool`)

`rustywallet-mempool` provides both a REST client (`MempoolClient`) and a real async `rustls` WebSocket client (`MempoolWsClient` over `tokio-tungstenite` + `webpki-roots`) across Mainnet, Testnet, Testnet4, and Signet:

```rust
use rustywallet_mempool::MempoolClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = MempoolClient::new();        // Mainnet
    // Also available: MempoolClient::testnet(), MempoolClient::testnet4(), MempoolClient::signet()

    let fees = client.get_fees().await?;
    println!(
        "Fees (sat/vB): fastest={} half_hour={} hour={} economy={} min={}",
        fees.fastest_fee, fees.half_hour_fee, fees.hour_fee, fees.economy_fee, fees.minimum_fee
    );

    let info = client.get_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
    let balance = info
        .chain_stats
        .funded_txo_sum
        .saturating_sub(info.chain_stats.spent_txo_sum);
    println!("Confirmed balance: {} sats", balance);

    let tx = client.get_tx("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b").await?;
    println!("Confirmed: {} | Fee: {} sats", tx.status.confirmed, tx.fee);
    Ok(())
}
```

---

## 3. Quick Multi-Provider Checker (`rustywallet-checker`)

```rust
use rustywallet_checker::{check_btc_balance, check_eth_balance};

let btc = check_btc_balance("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
println!("BTC confirmed: {} sats", btc.balance);

let eth = check_eth_balance("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045").await?;
println!("ETH balance: {} wei", eth.balance_wei);
```

## Next Steps

- [Transaction Building](./transactions.md)
- [Privacy Guide (Electrum Silent Payment Scanning)](./privacy.md)
- [Security Best Practices](../advanced/security.md)
