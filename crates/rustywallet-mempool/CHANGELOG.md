# Changelog

All notable changes to this project will be documented in this file.

## [0.4.0] - 2026-12-08

### Added
- **Real Async WebSocket Transport (`MempoolWsClient`)**:
  - Replaced the stub/simulation-only WebSocket client with a real async transport built on `tokio-tungstenite` 0.30 + `tokio-rustls` 0.26 + `rustls` 0.23 (`ring`) + `webpki-roots` 1.0.12 (no OpenSSL, no `webpki-roots` 0.26 / RUSTSEC-2026-0381).
  - Full Mempool.space WebSocket protocol support: `{"action":"want","data":["blocks","stats","mempool-blocks"]}`, `{"action":"init"}`, `{"action":"ping"}`, `track-address` / `track-addresses`, and `track-tx` / `track-txs`.
  - Real parsing of `block`, `blocks`, `fees` (including fractional sat/vB rates), `mempoolInfo` (BTC-to-satoshi conversion), `mempool-blocks`, `address-transactions`, `block-transactions`, `multi-address-transactions`, `txConfirmed`, `txReplaced`, `rbfTransaction`, and `tracked-txs`.
  - Added `connect()`, `disconnect()`, `is_connected()`, `request_init()`, `send_ping()`, `testnet4()`, `TESTNET4_WS_URL`, `WsConfig`, `MempoolBlockEvent`, `TxReplacedEvent`, `WsEvent::MempoolBlocks`, `WsEvent::TxReplaced`, `WsSubscription::mempool_blocks` / `.with_mempool_blocks()`, `DEFAULT_MAX_MESSAGE_SIZE`, and `DEFAULT_MAX_FRAME_SIZE`.
  - Implemented live `WsConnectionStatus` transitions, keepalive pings with pong timeout, bounded exponential-backoff reconnection that automatically re-sends active subscriptions, bounded max message/frame sizes, and graceful shutdown.
  - Added `#![forbid(unsafe_code)]`, offline local mock-server WebSocket tests (protocol parsing, reconnect subscription re-send, oversized-frame rejection, malformed JSON, ping/pong timeout, unreachable failure), and an `#[ignore]` live test against `wss://mempool.space/api/v1/ws`.

### Changed
- **Breaking:** Marked `WsEvent` as `#[non_exhaustive]` and added `WsEvent::MempoolBlocks` and `WsEvent::TxReplaced`; added `mempool_blocks: bool` to `WsSubscription`.

## [0.2.1] - 2026-12-07

### Changed
- Switched reqwest to `rustls-tls` (default features off) — the native-tls/openssl dependency tree is gone and builds no longer depend on the system OpenSSL version

### Fixed
- `clippy::unnecessary_sort_by` in `top_pools`

## [0.2.0] - 2026-01-03

### Added
- **WebSocket Support** (`websocket` module)
  - `MempoolWsClient` for real-time updates
  - `WsSubscription` for configuring subscriptions
  - `WsSubscriptionBuilder` for fluent subscription building
  - Event types: `BlockEvent`, `MempoolInfoEvent`, `AddressTxEvent`, `TxConfirmedEvent`
  - `WsConnectionStatus` for connection state tracking
  - WebSocket URLs for mainnet, testnet, signet
- **Lightning Network Stats** (`lightning` module)
  - `get_lightning_stats()` - Network capacity, nodes, channels
  - `get_lightning_node()` - Node information by pubkey
  - `get_node_channels()` - Channels for a node
  - `get_lightning_channel()` - Channel information
  - `get_top_nodes_by_capacity()` - Top nodes ranking
  - Types: `LightningStats`, `LightningNode`, `LightningChannel`
- **Mining Pool Stats** (`mining` module)
  - `get_hashrate_distribution()` - Pool hashrate shares
  - `get_difficulty_adjustment()` - Next difficulty change
  - `get_mining_pool()` - Pool information
  - `get_pool_blocks()` - Blocks mined by pool
  - `get_block_rewards()` - Block reward statistics
  - Types: `MiningPoolStats`, `HashrateDistribution`, `DifficultyAdjustment`, `PoolBlock`
- New error types: `WebSocketError`, `WebSocketClosed`, `LightningError`, `MiningError`
- `base_url()` and `http_client()` accessor methods on `MempoolClient`

## [0.1.0] - 2026-01-02

### Added
- Initial release
- `MempoolClient` for Mempool.space API communication
- Fee estimation (`get_fees`)
- Address methods (`get_address`, `get_utxos`, `get_address_txs`)
- Transaction methods (`get_tx`, `get_tx_hex`, `broadcast`)
- Block methods (`get_block_height`, `get_block_hash`, `get_block`)
- Support for mainnet, testnet, and signet
- Custom endpoint support
