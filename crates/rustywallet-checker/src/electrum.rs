//! Electrum backend for balance checking.
//!
//! Uses the Electrum protocol for direct blockchain queries without rate limits.

use crate::bitcoin::BitcoinBalance;
use crate::error::CheckerError;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// Maximum response line size for simple fallback Electrum TCP reads (1 MiB).
#[cfg(not(feature = "electrum"))]
const MAX_SIMPLE_ELECTRUM_LINE_BYTES: usize = 1024 * 1024;

/// Electrum backend configuration.
#[derive(Debug, Clone)]
pub struct ElectrumConfig {
    /// Primary server hostname
    pub server: String,
    /// Server port (default: 50002 for SSL)
    pub port: u16,
    /// Use SSL/TLS connection
    pub use_ssl: bool,
    /// Connection timeout
    pub timeout: Duration,
    /// Enable connection caching
    pub cache_connections: bool,
    /// Fallback to API providers on failure
    pub fallback_to_api: bool,
}

impl Default for ElectrumConfig {
    fn default() -> Self {
        Self {
            server: "electrum.blockstream.info".to_string(),
            port: 50002,
            use_ssl: true,
            timeout: Duration::from_secs(30),
            cache_connections: true,
            fallback_to_api: true,
        }
    }
}

impl ElectrumConfig {
    /// Create a new Electrum configuration.
    pub fn new(server: &str) -> Self {
        Self {
            server: server.to_string(),
            ..Default::default()
        }
    }

    /// Set the server port.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Enable or disable SSL.
    pub fn with_ssl(mut self, use_ssl: bool) -> Self {
        self.use_ssl = use_ssl;
        self
    }

    /// Set connection timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Enable or disable connection caching.
    pub fn with_cache(mut self, cache: bool) -> Self {
        self.cache_connections = cache;
        self
    }

    /// Enable or disable API fallback.
    pub fn with_fallback(mut self, fallback: bool) -> Self {
        self.fallback_to_api = fallback;
        self
    }
}

/// Cached connection state.
struct CachedConnection {
    #[allow(dead_code)]
    server: String,
    #[allow(dead_code)]
    connected_at: std::time::Instant,
}

/// Electrum balance checker with connection caching.
pub struct ElectrumChecker {
    config: ElectrumConfig,
    connection_cache: Arc<RwLock<Option<CachedConnection>>>,
}

impl ElectrumChecker {
    /// Create a new Electrum checker with default configuration.
    pub fn new() -> Self {
        Self::with_config(ElectrumConfig::default())
    }

    /// Create a new Electrum checker with custom configuration.
    pub fn with_config(config: ElectrumConfig) -> Self {
        Self {
            config,
            connection_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// Check balance for a single Bitcoin address using Electrum.
    pub async fn check_balance(&self, address: &str) -> Result<BitcoinBalance, CheckerError> {
        // Try Electrum first
        match self.check_via_electrum(address).await {
            Ok(balance) => Ok(balance),
            Err(e) => {
                // Fallback to API if enabled
                if self.config.fallback_to_api {
                    crate::bitcoin::check_btc_balance(address).await
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Check balances for multiple addresses in batch.
    ///
    /// This is more efficient than checking addresses one by one.
    pub async fn check_balances_batch(
        &self,
        addresses: &[&str],
    ) -> Result<Vec<BitcoinBalance>, CheckerError> {
        // Try Electrum batch first
        match self.check_batch_via_electrum(addresses).await {
            Ok(balances) => Ok(balances),
            Err(e) => {
                // Fallback to API if enabled
                if self.config.fallback_to_api {
                    let mut results = Vec::with_capacity(addresses.len());
                    for addr in addresses {
                        results.push(crate::bitcoin::check_btc_balance(addr).await?);
                    }
                    Ok(results)
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Internal: Check balance via Electrum protocol.
    async fn check_via_electrum(&self, address: &str) -> Result<BitcoinBalance, CheckerError> {
        // Use rustywallet-electrum if available
        #[cfg(feature = "electrum")]
        {
            use rustywallet_electrum::{ClientConfig, ElectrumClient};

            let config = if self.config.use_ssl {
                ClientConfig::ssl(&self.config.server)
                    .with_port(self.config.port)
                    .with_timeout(self.config.timeout)
            } else {
                ClientConfig::tcp(&self.config.server)
                    .with_port(self.config.port)
                    .with_timeout(self.config.timeout)
            };

            let client = ElectrumClient::with_config(config)
                .await
                .map_err(|e| CheckerError::Electrum(e.to_string()))?;

            // Update cache
            if self.config.cache_connections {
                let mut cache = self.connection_cache.write().await;
                *cache = Some(CachedConnection {
                    server: self.config.server.clone(),
                    connected_at: std::time::Instant::now(),
                });
            }

            let balance = client
                .get_balance(address)
                .await
                .map_err(|e| CheckerError::ApiError(e.to_string()))?;

            // Get transaction history for tx_count
            let history = client
                .get_history(address)
                .await
                .map_err(|e| CheckerError::ApiError(e.to_string()))?;

            Ok(BitcoinBalance {
                address: address.to_string(),
                balance: balance.confirmed,
                unconfirmed: balance.unconfirmed,
                total_received: balance.confirmed,
                total_sent: 0, // Would need full history analysis
                tx_count: history.len() as u64,
            })
        }

        #[cfg(not(feature = "electrum"))]
        {
            // Fallback: use simple TCP connection to Electrum server
            self.check_via_simple_electrum(address).await
        }
    }

    /// Internal: Check balances in batch via Electrum.
    async fn check_batch_via_electrum(
        &self,
        addresses: &[&str],
    ) -> Result<Vec<BitcoinBalance>, CheckerError> {
        #[cfg(feature = "electrum")]
        {
            use rustywallet_electrum::{ClientConfig, ElectrumClient};

            let config = if self.config.use_ssl {
                ClientConfig::ssl(&self.config.server)
                    .with_port(self.config.port)
                    .with_timeout(self.config.timeout)
            } else {
                ClientConfig::tcp(&self.config.server)
                    .with_port(self.config.port)
                    .with_timeout(self.config.timeout)
            };

            let client = ElectrumClient::with_config(config)
                .await
                .map_err(|e| CheckerError::Electrum(e.to_string()))?;

            // Batch query balances
            let balances = client
                .get_balances(addresses)
                .await
                .map_err(|e| CheckerError::ApiError(e.to_string()))?;

            let mut results = Vec::with_capacity(addresses.len());
            for (addr, balance) in addresses.iter().zip(balances.iter()) {
                results.push(BitcoinBalance {
                    address: addr.to_string(),
                    balance: balance.confirmed,
                    unconfirmed: balance.unconfirmed,
                    total_received: balance.confirmed,
                    total_sent: 0,
                    tx_count: 0, // Would need separate history query
                });
            }

            Ok(results)
        }

        #[cfg(not(feature = "electrum"))]
        {
            // Fallback: check one by one
            let mut results = Vec::with_capacity(addresses.len());
            for addr in addresses {
                results.push(self.check_via_simple_electrum(addr).await?);
            }
            Ok(results)
        }
    }

    /// Simple Electrum protocol implementation (fallback when electrum feature is disabled).
    #[cfg(not(feature = "electrum"))]
    async fn check_via_simple_electrum(
        &self,
        address: &str,
    ) -> Result<BitcoinBalance, CheckerError> {
        use tokio::io::{AsyncWriteExt, BufReader};
        use tokio::net::TcpStream;

        // Refuse to send plaintext TCP when SSL/TLS was requested
        if self.config.use_ssl {
            return Err(CheckerError::Electrum(
                "SSL/TLS Electrum connections require enabling the `electrum` feature".to_string(),
            ));
        }

        // Convert address to scripthash
        let scripthash = address_to_scripthash(address)?;

        // Connect to server
        let addr = format!("{}:{}", self.config.server, self.config.port);

        let stream = tokio::time::timeout(self.config.timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| CheckerError::IoError("Connection timeout".to_string()))?
            .map_err(|e| CheckerError::IoError(e.to_string()))?;

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        // Send balance request with timeout
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "blockchain.scripthash.get_balance",
            "params": [scripthash]
        });
        let request_line = format!("{}\n", request);

        tokio::time::timeout(self.config.timeout, async {
            writer.write_all(request_line.as_bytes()).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| CheckerError::IoError("Write timeout".to_string()))?
        .map_err(|e| CheckerError::IoError(e.to_string()))?;

        // Read response with timeout and 1 MiB line cap
        let response = tokio::time::timeout(
            self.config.timeout,
            read_bounded_line(&mut reader, MAX_SIMPLE_ELECTRUM_LINE_BYTES),
        )
        .await
        .map_err(|_| CheckerError::IoError("Read timeout".to_string()))??;

        let json: serde_json::Value =
            serde_json::from_str(&response).map_err(|e| CheckerError::ParseError(e.to_string()))?;

        let result = json
            .get("result")
            .ok_or_else(|| CheckerError::ApiError("No result in response".to_string()))?;

        let confirmed = result
            .get("confirmed")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let unconfirmed = result
            .get("unconfirmed")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        Ok(BitcoinBalance {
            address: address.to_string(),
            balance: confirmed,
            unconfirmed,
            total_received: confirmed,
            total_sent: 0,
            tx_count: 0,
        })
    }

    /// Clear the connection cache.
    pub async fn clear_cache(&self) {
        let mut cache = self.connection_cache.write().await;
        *cache = None;
    }

    /// Check if there's a cached connection.
    pub async fn has_cached_connection(&self) -> bool {
        let cache = self.connection_cache.read().await;
        cache.is_some()
    }
}

impl Default for ElectrumChecker {
    fn default() -> Self {
        Self::new()
    }
}

/// Read a single newline-delimited line up to `max_bytes` to prevent OOM.
#[cfg(not(feature = "electrum"))]
async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, CheckerError> {
    use tokio::io::AsyncBufReadExt;

    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| CheckerError::IoError(e.to_string()))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(CheckerError::IoError(
                    "Server closed connection".to_string(),
                ));
            }
            break;
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let take = newline_pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(CheckerError::ParseError(format!(
                    "Response exceeds maximum line length of {} bytes",
                    max_bytes
                )));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len().saturating_add(len) > max_bytes {
                return Err(CheckerError::ParseError(format!(
                    "Response exceeds maximum line length of {} bytes",
                    max_bytes
                )));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }

    String::from_utf8(buf).map_err(|e| CheckerError::ParseError(e.to_string()))
}

/// Convert a Bitcoin address to Electrum scripthash format.
#[cfg(not(feature = "electrum"))]
fn address_to_scripthash(address: &str) -> Result<String, CheckerError> {
    use sha2::{Digest, Sha256};

    // Decode address to script
    let script = address_to_script(address)?;

    // SHA256 hash
    let hash = Sha256::digest(&script);

    // Reverse bytes for Electrum format
    let reversed: Vec<u8> = hash.iter().rev().copied().collect();

    Ok(hex::encode(reversed))
}

/// Convert address to output script with full Base58Check and Bech32/Bech32m validation.
#[cfg(not(feature = "electrum"))]
fn address_to_script(address: &str) -> Result<Vec<u8>, CheckerError> {
    // Base58Check: P2PKH (1 / m / n) or P2SH (3 / 2)
    if let Ok((version, hash160)) = crate::bitcoin::decode_base58check(address) {
        match version {
            // Mainnet (0x00) or testnet (0x6f) P2PKH
            0x00 | 0x6f => {
                let mut script = Vec::with_capacity(25);
                script.extend_from_slice(&[0x76, 0xa9, 0x14]); // OP_DUP OP_HASH160 PUSH20
                script.extend_from_slice(&hash160);
                script.extend_from_slice(&[0x88, 0xac]); // OP_EQUALVERIFY OP_CHECKSIG
                return Ok(script);
            }
            // Mainnet (0x05) or testnet (0xc4) P2SH
            0x05 | 0xc4 => {
                let mut script = Vec::with_capacity(23);
                script.extend_from_slice(&[0xa9, 0x14]); // OP_HASH160 PUSH20
                script.extend_from_slice(&hash160);
                script.push(0x87); // OP_EQUAL
                return Ok(script);
            }
            _ => return Err(CheckerError::InvalidAddress(address.to_string())),
        }
    }

    // Bech32 / Bech32m SegWit (validates checksum, version <= 16, program len 2..=40)
    if let Ok((_hrp, version, program)) = crate::bitcoin::decode_segwit_address(address) {
        let mut script = Vec::with_capacity(2 + program.len());
        if version == 0 {
            script.push(0x00); // OP_0
        } else {
            script.push(0x50 + version); // OP_1 through OP_16
        }
        script.push(program.len() as u8);
        script.extend_from_slice(&program);
        return Ok(script);
    }

    Err(CheckerError::InvalidAddress(address.to_string()))
}

/// Check Bitcoin balance using Electrum backend.
///
/// This is a convenience function that creates a temporary ElectrumChecker.
///
/// # Example
///
/// ```no_run
/// use rustywallet_checker::electrum::check_btc_balance_electrum;
///
/// #[tokio::main]
/// async fn main() {
///     let balance = check_btc_balance_electrum("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await.unwrap();
///     println!("Balance: {} satoshis", balance.balance);
/// }
/// ```
pub async fn check_btc_balance_electrum(address: &str) -> Result<BitcoinBalance, CheckerError> {
    let checker = ElectrumChecker::new();
    checker.check_balance(address).await
}

/// Check multiple Bitcoin balances using Electrum backend.
///
/// More efficient than checking addresses one by one.
///
/// # Example
///
/// ```no_run
/// use rustywallet_checker::electrum::check_btc_balances_batch;
///
/// #[tokio::main]
/// async fn main() {
///     let addresses = vec![
///         "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
///         "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
///     ];
///     let balances = check_btc_balances_batch(&addresses).await.unwrap();
///     for balance in balances {
///         println!("{}: {} satoshis", balance.address, balance.balance);
///     }
/// }
/// ```
pub async fn check_btc_balances_batch(
    addresses: &[&str],
) -> Result<Vec<BitcoinBalance>, CheckerError> {
    let checker = ElectrumChecker::new();
    checker.check_balances_batch(addresses).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_electrum_config_default() {
        let config = ElectrumConfig::default();
        assert_eq!(config.server, "electrum.blockstream.info");
        assert_eq!(config.port, 50002);
        assert!(config.use_ssl);
        assert!(config.cache_connections);
        assert!(config.fallback_to_api);
    }

    #[test]
    fn test_electrum_config_builder() {
        let config = ElectrumConfig::new("custom.server.com")
            .with_port(50001)
            .with_ssl(false)
            .with_cache(false)
            .with_fallback(false);

        assert_eq!(config.server, "custom.server.com");
        assert_eq!(config.port, 50001);
        assert!(!config.use_ssl);
        assert!(!config.cache_connections);
        assert!(!config.fallback_to_api);
    }

    #[test]
    fn test_electrum_checker_creation() {
        let checker = ElectrumChecker::new();
        assert_eq!(checker.config.server, "electrum.blockstream.info");
    }

    #[cfg(not(feature = "electrum"))]
    #[test]
    fn test_address_to_scripthash_p2pkh() {
        // Known genesis test vector
        let address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let scripthash = address_to_scripthash(address).unwrap();
        assert_eq!(
            scripthash,
            "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161"
        );
    }

    #[cfg(not(feature = "electrum"))]
    #[test]
    fn test_address_to_script_validation() {
        // Valid P2PKH
        let script = address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
        assert_eq!(script[0], 0x76); // OP_DUP
        assert_eq!(script[1], 0xa9); // OP_HASH160

        // Valid P2SH
        let script = address_to_script("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap();
        assert_eq!(script[0], 0xa9);
        assert_eq!(script.len(), 23);

        // Valid Bech32 P2WPKH
        let script = address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        assert_eq!(script[0], 0x00);
        assert_eq!(script[1], 20);
        assert_eq!(script.len(), 22);

        // Valid Bech32m P2TR
        let script =
            address_to_script("bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297")
                .unwrap();
        assert_eq!(script[0], 0x51); // OP_1
        assert_eq!(script[1], 32);
        assert_eq!(script.len(), 34);

        // Invalid Base58Check checksum
        assert!(address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_err());

        // Invalid Bech32 checksum
        assert!(address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_err());

        // Invalid witness version (> 16): '2' maps to index 17 in Bech32 charset
        assert!(address_to_script("bc12w508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
    }

    #[cfg(not(feature = "electrum"))]
    #[tokio::test]
    async fn test_simple_electrum_rejects_ssl() {
        let config = ElectrumConfig::new("127.0.0.1")
            .with_port(50002)
            .with_ssl(true)
            .with_fallback(false);
        let checker = ElectrumChecker::with_config(config);

        let err = checker
            .check_balance("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
            .await
            .unwrap_err();
        assert!(matches!(err, CheckerError::Electrum(_)));
    }

    #[cfg(not(feature = "electrum"))]
    #[tokio::test]
    async fn test_simple_electrum_total_received_and_bounded_line() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // Test 1: Negative unconfirmed must not inflate total_received
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;
            let resp =
                r#"{"jsonrpc":"2.0","id":1,"result":{"confirmed":50000,"unconfirmed":-10000}}"#;
            let _ = w.write_all(format!("{}\n", resp).as_bytes()).await;
        });

        let config = ElectrumConfig::new("127.0.0.1")
            .with_port(port)
            .with_ssl(false)
            .with_fallback(false)
            .with_timeout(Duration::from_secs(5));
        let checker = ElectrumChecker::with_config(config);
        let bal = checker
            .check_balance("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
            .await
            .unwrap();
        assert_eq!(bal.balance, 50000);
        assert_eq!(bal.unconfirmed, -10000);
        assert_eq!(bal.total_received, 50000);

        // Test 2: Oversized line (> 1 MiB) is rejected
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (socket, _) = listener2.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..20 {
                if w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let config2 = ElectrumConfig::new("127.0.0.1")
            .with_port(port2)
            .with_ssl(false)
            .with_fallback(false)
            .with_timeout(Duration::from_secs(5));
        let checker2 = ElectrumChecker::with_config(config2);
        let err = checker2
            .check_balance("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
            .await
            .unwrap_err();
        assert!(matches!(err, CheckerError::ParseError(_)));
    }
}
