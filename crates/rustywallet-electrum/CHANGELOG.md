# Changelog

All notable changes to this project will be documented in this file.

## [0.5.0] - 2026-12-08

### Breaking Changes
- Added `ElectrumError::Unsupported(String)` and `ElectrumError::TooManyInFlight(usize)` variants.
- `SilentPaymentScanner::scan_block()` and `scan_blocks()` now return `Err(ElectrumError::Unsupported(_))` when no `BlockTxSource` is configured (previously silently returned `Ok(Vec::new())`).

### Added
- Connection-level JSON-RPC demultiplexer in `Transport`: background reader task routes responses by request ID and forwards server-initiated notifications (`method` without `id`) concurrently without breaking in-flight requests or batch requests.
- Bounded in-flight request limit (`DEFAULT_MAX_IN_FLIGHT = 1024`, configurable via `Transport::set_max_in_flight`) alongside bounded response line size (`MAX_RESPONSE_BYTES = 16 MiB`).
- End-to-end push notification wiring for `blockchain.scripthash.subscribe` and `blockchain.headers.subscribe` in `SubscriptionManager`, `SubscriptionClient`, and `AddressWatcher`, including `ConnectionStatus::Disconnected` propagation, immediate error delivery to pending requests on disconnect, manual `reconnect()`, and optional auto-reconnect + resubscribe via `ReconnectConfig`.
- Pluggable `BlockTxSource` trait for `SilentPaymentScanner` (`with_block_tx_source` / `set_block_tx_source`), with `StaticBlockTxSource` (always available) and `EsploraBlockTxSource` (behind the optional `esplora` feature using `reqwest` with `rustls-tls`, calling `/api/block/:hash/txids`).
- Pure BIP352 helpers: `block_hash_from_header_hex`, `extract_bip352_input_pubkey`, `is_segwit_v2_or_higher`, `scan_transaction_with_prevouts`, `BIP352_NUMS_H`, and `BIP352_K_MAX`.
- Offline test suite covering all 31 official BIP352 `send_and_receive_test_vectors.json` test vectors and mock TCP/HTTP server tests for demultiplexing, interleaved notifications, disconnect/reconnect, prevout fetching, and Esplora block scanning.

### Fixed
- `SilentPaymentScanner::scan_transaction()` now fetches deduplicated prevout transactions via `blockchain.transaction.get` and enforces full BIP352 v0 input rules (Taproot output key from prevout `scriptPubKey`, BIP341 annex stripping, NUMS `H` script-path exclusion, P2WPKH, P2SH-P2WPKH, malleated P2PKH `scriptSig` scanning, skipping uncompressed keys, coinbase txs, and SegWit v2+ inputs, plus `K_max = 2323`).
- `SilentPaymentScanner::get_block_hash()` now computes the real display-order block hash (`dSHA256(header)` reversed) instead of returning the raw 80-byte header hex.
- Fixed `DetectedPayment::output_index` to report the real transaction `vout` index when non-P2TR outputs precede a Silent Payment output.
- Propagated errors from `scan_block`, `scan_transactions`, and `scan_address_history` instead of silently swallowing scan failures.
- Replaced `.unwrap()` in `ServerDiscovery::random_server()` with `ElectrumError::NoServersAvailable`.

## [0.4.0] - 2026-06-01

### Changed
- Workspace v0.4.0 release with rustls 0.23 / webpki-roots 1.0.x TLS hardening, bounded response reads, strict JSON-RPC ID checking, and secret zeroization.

## [0.3.0] - 2026-01-03

### Added
- **Silent Payment Scanning** (`silent_payment` module)
  - `SilentPaymentScanner` for BIP352 Silent Payment detection via Electrum
  - `SilentPaymentScanKey` for managing scan and spend private keys
  - `SilentPaymentLabel` for labeled address scanning
  - `DetectedPayment` struct with txid, output index, amount, spending key, label, and block height
  - `scan_blocks()` for scanning block ranges
  - `scan_block()` for scanning individual blocks
  - `scan_transaction()` for scanning individual transactions
  - `scan_transactions()` for batch transaction scanning
  - `scan_address_history()` for scanning P2TR address history
  - Label management: `add_label()`, `add_labels()`, `has_label()`, `remove_label()`, `clear_labels()`
  - Helper methods on `DetectedPayment`: `outpoint()`, `is_labeled()`, `is_confirmed()`, `spending_key_hex()`
- Integration with `rustywallet-silent` for core Silent Payment cryptography
- Property-based tests for Silent Payment detection

### Changed
- Bumped version to 0.3.0

### Dependencies
- Added `rustywallet-silent` dependency
- Added `rustywallet-keys` dependency
- Added `secp256k1` dependency

## [0.2.0] - 2026-01-03

### Added
- **SSL Certificate Pinning** (`pinning` module)
  - `CertFingerprint` for SHA-256 certificate fingerprints
  - `CertPinStore` for managing pins per server
  - `PinningVerifier` for TLS verification with pinning
  - `PinningConfigBuilder` for easy configuration
- **Server Discovery** (`discovery` module)
  - `ServerDiscovery` for DNS-based server discovery
  - `DiscoveredServer` with latency testing
  - `DNS_SEEDS` for mainnet and testnet
  - `best_server()`, `reachable_servers()`, `random_server()` methods
- **Connection Pooling** (`pool` module)
  - `ConnectionPool` for managing multiple connections
  - `PoolConfig` for pool configuration
  - `PooledClient` for borrowed connections
  - `PoolStats` for monitoring pool health
  - Automatic connection validation and cleanup
- **Real-time Subscriptions** (`subscription` module)
  - `SubscriptionManager` for managing subscriptions
  - `SubscriptionClient` for easy subscription handling
  - `AddressWatcher` for monitoring specific addresses
  - Address status change notifications
  - Block header notifications
  - `SubscriptionEvent` enum for event handling
- **Batch Request Optimization** (`batch` module)
  - `BatchRequest` builder for multi-query batching
  - `BatchResponse` with aggregated results
  - `ParallelBatchExecutor` for large address sets
  - `GapLimitScanner` for HD wallet scanning
  - `total_confirmed()`, `total_utxo_value()`, `funded_addresses()` helpers
- New error types: `CertificatePinningFailed`, `NoServersAvailable`, `PoolExhausted`, `SubscriptionError`

## [0.1.0] - 2026-01-02

### Added
- Initial release
- `ElectrumClient` for Electrum protocol communication
- TCP and TLS/SSL connection support
- Balance checking (`get_balance`, `get_balances`)
- UTXO listing (`list_unspent`)
- Transaction operations (`get_transaction`, `broadcast`, `get_history`)
- Server methods (`server_version`, `ping`, `get_block_height`, `estimate_fee`)
- Address to scripthash conversion for all address types (P2PKH, P2SH, P2WPKH, P2WSH, P2TR)
- JSON-RPC batch requests for efficient multi-address queries
- Configurable timeout and retry settings
- Built-in list of public Electrum servers
