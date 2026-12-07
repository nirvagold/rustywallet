//! Mempool.space API client.

use std::time::Duration;

use reqwest::Client;

use crate::error::{MempoolError, Result};
use crate::types::{AddressInfo, BlockInfo, FeeEstimates, Transaction, Utxo};

/// Base URL for mainnet mempool.space API.
pub const MAINNET_URL: &str = "https://mempool.space/api";
/// Base URL for testnet mempool.space API.
pub const TESTNET_URL: &str = "https://mempool.space/testnet/api";
/// Base URL for testnet4 mempool.space API.
pub const TESTNET4_URL: &str = "https://mempool.space/testnet4/api";
/// Base URL for signet mempool.space API.
pub const SIGNET_URL: &str = "https://mempool.space/signet/api";

/// Maximum response body size in bytes (16 MiB) to prevent OOM DoS.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum error body size read for API error diagnostics (64 KiB).
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Default total request timeout.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default TCP/TLS connection timeout.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default User-Agent header value.
const USER_AGENT: &str = concat!("rustywallet-mempool/", env!("CARGO_PKG_VERSION"));

/// Validate that a URL path parameter does not contain path traversal or
/// URL control characters (`/`, `\`, `?`, `#`, `..`, `%`, whitespace, or
/// ASCII control characters).
pub(crate) fn is_safe_path_param(value: &str) -> bool {
    !value.is_empty()
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('?')
        && !value.contains('#')
        && !value.contains("..")
        && !value.contains('%')
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Build a configured `reqwest::Client` with connect/request timeouts and User-Agent.
fn build_http_client(timeout: Duration) -> Result<Client> {
    let connect_timeout = timeout.min(DEFAULT_CONNECT_TIMEOUT);
    Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .user_agent(USER_AGENT)
        .build()
        .map_err(MempoolError::HttpError)
}

/// Map a `reqwest::Error` to `MempoolError`, surfacing timeouts distinctly.
fn map_reqwest_err(err: reqwest::Error) -> MempoolError {
    if err.is_timeout() {
        MempoolError::Timeout
    } else {
        MempoolError::HttpError(err)
    }
}

/// Read an HTTP response body into memory with a strict byte cap.
async fn read_bounded_bytes(mut response: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(MempoolError::ParseError(format!(
                "Response size {} exceeds limit of {} bytes",
                len, max_bytes
            )));
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_err)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(MempoolError::ParseError(format!(
                "Response exceeds maximum size of {} bytes",
                max_bytes
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

/// Read an error response body best-effort with a small byte cap.
async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Mempool.space API client.
///
/// Provides methods for querying fee estimates, address information,
/// transactions, and broadcasting.
///
/// # Example
/// ```no_run
/// use rustywallet_mempool::MempoolClient;
///
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let client = MempoolClient::new();
///     
///     // Get fee estimates
///     let fees = client.get_fees().await?;
///     println!("Next block fee: {} sat/vB", fees.fastest_fee);
///     
///     // Get address info
///     let info = client.get_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await?;
///     println!("Balance: {} sats", info.confirmed_balance());
///     
///     Ok(())
/// }
/// ```
pub struct MempoolClient {
    client: Client,
    base_url: String,
    max_response_bytes: usize,
}

impl MempoolClient {
    /// Create a new client for mainnet.
    pub fn new() -> Self {
        Self::with_base_url(MAINNET_URL)
    }

    /// Create a new client for testnet (testnet3).
    pub fn testnet() -> Self {
        Self::with_base_url(TESTNET_URL)
    }

    /// Create a new client for testnet4.
    pub fn testnet4() -> Self {
        Self::with_base_url(TESTNET4_URL)
    }

    /// Create a new client for signet.
    pub fn signet() -> Self {
        Self::with_base_url(SIGNET_URL)
    }

    /// Create a new client with custom base URL.
    pub fn with_base_url(base_url: &str) -> Self {
        Self::try_with_base_url(base_url).expect("Failed to create HTTP client")
    }

    /// Fallibly create a new client with a custom base URL.
    pub fn try_with_base_url(base_url: &str) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(MempoolError::ParseError("Base URL cannot be empty".into()));
        }

        let client = build_http_client(DEFAULT_TIMEOUT)?;
        Ok(Self {
            client,
            base_url: trimmed.to_string(),
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    /// Return a new client configured with the specified request timeout.
    ///
    /// Connection timeout is capped at `min(timeout, 10s)`.
    pub fn with_timeout(self, timeout: Duration) -> Result<Self> {
        let client = build_http_client(timeout)?;
        Ok(Self {
            client,
            base_url: self.base_url,
            max_response_bytes: self.max_response_bytes,
        })
    }

    /// Get the base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Get the HTTP client (for internal use by extension modules).
    pub fn http_client(&self) -> &Client {
        &self.client
    }

    /// Perform a GET request, enforce status/rate-limit handling, and return
    /// the bounded response body bytes.
    pub(crate) async fn get_bytes(&self, endpoint: &str) -> Result<Vec<u8>> {
        let url = format!("{}{}", self.base_url, endpoint);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?;

        let status = response.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(MempoolError::RateLimited);
        }

        if !status.is_success() {
            let message = read_error_body(response).await;
            return Err(MempoolError::ApiError {
                status: status.as_u16(),
                message,
            });
        }

        read_bounded_bytes(response, self.max_response_bytes).await
    }

    /// Make a GET request and deserialize the JSON response.
    pub(crate) async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        endpoint: &str,
    ) -> Result<T> {
        let bytes = self.get_bytes(endpoint).await?;
        serde_json::from_slice(&bytes).map_err(|e| MempoolError::ParseError(e.to_string()))
    }

    /// Make a GET request and decode the response as UTF-8 text.
    pub(crate) async fn get_text(&self, endpoint: &str) -> Result<String> {
        let bytes = self.get_bytes(endpoint).await?;
        String::from_utf8(bytes).map_err(|e| MempoolError::ParseError(e.to_string()))
    }

    /// Make a POST request to the API.
    async fn post(&self, endpoint: &str, body: &str) -> Result<String> {
        let url = format!("{}{}", self.base_url, endpoint);

        let response = self
            .client
            .post(&url)
            .header("Content-Type", "text/plain")
            .body(body.to_string())
            .send()
            .await
            .map_err(map_reqwest_err)?;

        let status = response.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(MempoolError::RateLimited);
        }

        if !status.is_success() {
            let message = read_error_body(response).await;
            return Err(MempoolError::ApiError {
                status: status.as_u16(),
                message,
            });
        }

        let bytes = read_bounded_bytes(response, self.max_response_bytes).await?;
        String::from_utf8(bytes).map_err(|e| MempoolError::ParseError(e.to_string()))
    }

    // ========== Fee Estimation ==========

    /// Get recommended fee estimates.
    ///
    /// Returns fee rates in sat/vB for different confirmation targets.
    pub async fn get_fees(&self) -> Result<FeeEstimates> {
        self.get_json("/v1/fees/recommended").await
    }

    // ========== Address Methods ==========

    /// Get address information including balance and transaction count.
    pub async fn get_address(&self, address: &str) -> Result<AddressInfo> {
        if !is_safe_path_param(address) {
            return Err(MempoolError::InvalidAddress(address.to_string()));
        }
        self.get_json(&format!("/address/{}", address)).await
    }

    /// Get UTXOs for an address.
    pub async fn get_utxos(&self, address: &str) -> Result<Vec<Utxo>> {
        if !is_safe_path_param(address) {
            return Err(MempoolError::InvalidAddress(address.to_string()));
        }
        self.get_json(&format!("/address/{}/utxo", address)).await
    }

    /// Get transaction history for an address.
    ///
    /// Returns up to 50 most recent transactions.
    pub async fn get_address_txs(&self, address: &str) -> Result<Vec<Transaction>> {
        if !is_safe_path_param(address) {
            return Err(MempoolError::InvalidAddress(address.to_string()));
        }
        self.get_json(&format!("/address/{}/txs", address)).await
    }

    // ========== Transaction Methods ==========

    /// Get transaction details by txid.
    pub async fn get_tx(&self, txid: &str) -> Result<Transaction> {
        if !is_safe_path_param(txid) {
            return Err(MempoolError::InvalidTxid(txid.to_string()));
        }
        self.get_json(&format!("/tx/{}", txid)).await
    }

    /// Get raw transaction hex by txid.
    pub async fn get_tx_hex(&self, txid: &str) -> Result<String> {
        if !is_safe_path_param(txid) {
            return Err(MempoolError::InvalidTxid(txid.to_string()));
        }
        self.get_text(&format!("/tx/{}/hex", txid)).await
    }

    /// Broadcast a signed transaction.
    ///
    /// # Arguments
    /// * `hex` - Raw transaction in hex format
    ///
    /// # Returns
    /// * Transaction ID on success
    pub async fn broadcast(&self, hex: &str) -> Result<String> {
        self.post("/tx", hex).await
    }

    // ========== Block Methods ==========

    /// Get current block height.
    pub async fn get_block_height(&self) -> Result<u64> {
        let text = self.get_text("/blocks/tip/height").await?;
        text.trim()
            .parse()
            .map_err(|_| MempoolError::ParseError("Invalid block height".into()))
    }

    /// Get block hash by height.
    pub async fn get_block_hash(&self, height: u64) -> Result<String> {
        self.get_text(&format!("/block-height/{}", height)).await
    }

    /// Get block information by hash.
    pub async fn get_block(&self, hash: &str) -> Result<BlockInfo> {
        if !is_safe_path_param(hash) {
            return Err(MempoolError::ParseError(format!(
                "Invalid block hash: {}",
                hash
            )));
        }
        self.get_json(&format!("/block/{}", hash)).await
    }
}

impl Default for MempoolClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http(response: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = socket.read(&mut req_buf).await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{}", addr)
    }

    #[test]
    fn test_network_urls_and_constructors() {
        assert_eq!(MempoolClient::new().base_url(), MAINNET_URL);
        assert_eq!(MempoolClient::testnet().base_url(), TESTNET_URL);
        assert_eq!(MempoolClient::testnet4().base_url(), TESTNET4_URL);
        assert_eq!(TESTNET4_URL, "https://mempool.space/testnet4/api");
        assert_eq!(MempoolClient::signet().base_url(), SIGNET_URL);

        let custom = MempoolClient::try_with_base_url("https://example.com/api/")
            .unwrap()
            .with_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(custom.base_url(), "https://example.com/api");

        assert!(MempoolClient::try_with_base_url("   ").is_err());
    }

    #[tokio::test]
    async fn test_path_traversal_rejected() {
        let client = MempoolClient::try_with_base_url("http://127.0.0.1:1").unwrap();

        for bad in [
            "",
            "../admin",
            "foo/bar",
            "addr?x=1",
            "addr#frag",
            "addr with space",
            "addr%2f..%2f",
        ] {
            assert!(matches!(
                client.get_address(bad).await,
                Err(MempoolError::InvalidAddress(_))
            ));
            assert!(matches!(
                client.get_utxos(bad).await,
                Err(MempoolError::InvalidAddress(_))
            ));
            assert!(matches!(
                client.get_address_txs(bad).await,
                Err(MempoolError::InvalidAddress(_))
            ));
            assert!(matches!(
                client.get_tx(bad).await,
                Err(MempoolError::InvalidTxid(_))
            ));
            assert!(matches!(
                client.get_tx_hex(bad).await,
                Err(MempoolError::InvalidTxid(_))
            ));
            assert!(matches!(
                client.get_block(bad).await,
                Err(MempoolError::ParseError(_))
            ));
            assert!(matches!(
                client.get_lightning_node(bad).await,
                Err(MempoolError::LightningError(_))
            ));
            assert!(matches!(
                client.get_node_channels(bad).await,
                Err(MempoolError::LightningError(_))
            ));
            assert!(matches!(
                client.get_lightning_channel(bad).await,
                Err(MempoolError::LightningError(_))
            ));
            assert!(matches!(
                client.get_hashrate_distribution(bad).await,
                Err(MempoolError::MiningError(_))
            ));
            assert!(matches!(
                client.get_mining_pool(bad).await,
                Err(MempoolError::MiningError(_))
            ));
            assert!(matches!(
                client.get_pool_blocks(bad, None).await,
                Err(MempoolError::MiningError(_))
            ));
            assert!(matches!(
                client.get_block_rewards(bad).await,
                Err(MempoolError::MiningError(_))
            ));
        }
    }

    #[tokio::test]
    async fn test_rate_limit_handled_for_text_endpoints() {
        let resp_429 = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nrate limited".to_string();

        let url1 = spawn_mock_http(resp_429.clone()).await;
        let c1 = MempoolClient::try_with_base_url(&url1).unwrap();
        assert!(matches!(
            c1.get_tx_hex("abcd").await,
            Err(MempoolError::RateLimited)
        ));

        let url2 = spawn_mock_http(resp_429.clone()).await;
        let c2 = MempoolClient::try_with_base_url(&url2).unwrap();
        assert!(matches!(
            c2.get_block_height().await,
            Err(MempoolError::RateLimited)
        ));

        let url3 = spawn_mock_http(resp_429).await;
        let c3 = MempoolClient::try_with_base_url(&url3).unwrap();
        assert!(matches!(
            c3.get_block_hash(100).await,
            Err(MempoolError::RateLimited)
        ));
    }

    #[tokio::test]
    async fn test_bounded_response_size_cap() {
        let body = "a".repeat(2048);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let url = spawn_mock_http(resp).await;
        let mut client = MempoolClient::try_with_base_url(&url).unwrap();
        client.max_response_bytes = 512;

        let err = client.get_block_hash(1).await.unwrap_err();
        assert!(matches!(err, MempoolError::ParseError(_)));
    }
}
