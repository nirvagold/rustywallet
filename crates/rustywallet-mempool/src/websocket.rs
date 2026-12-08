//! WebSocket support for real-time Mempool.space data.
//!
//! This module provides an async WebSocket client ([`MempoolWsClient`]) using
//! `tokio-tungstenite` over `rustls` (with `webpki-roots` 1.0.x) that speaks
//! the real Mempool.space WebSocket protocol:
//!
//! - `{"action":"want","data":["blocks","stats","mempool-blocks"]}`
//! - `{"action":"init"}`
//! - `{"action":"ping"}`
//! - `{"track-address":"..."}` / `{"track-addresses":[...]}`
//! - `{"track-tx":"..."}` / `{"track-txs":[...]}`
//!
//! # Example
//!
//! ```no_run
//! use std::time::Duration;
//! use rustywallet_mempool::websocket::{MempoolWsClient, WsEvent, WsSubscription};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let ws = MempoolWsClient::new();
//!     ws.set_subscription(WsSubscription::new().with_blocks().with_fees()).await;
//!
//!     let mut rx = ws.subscribe().await;
//!     ws.connect().await?;
//!
//!     if let Ok(Ok(event)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
//!         println!("Event: {:?}", event);
//!     }
//!
//!     ws.disconnect().await;
//!     Ok(())
//! }
//! ```

use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, USER_AGENT};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;
use url::{Host, Url};

use crate::error::{MempoolError, Result};
use crate::types::FeeEstimates;

/// Mainnet WebSocket URL.
pub const MAINNET_WS_URL: &str = "wss://mempool.space/api/v1/ws";
/// Testnet (testnet3) WebSocket URL.
pub const TESTNET_WS_URL: &str = "wss://mempool.space/testnet/api/v1/ws";
/// Testnet4 WebSocket URL.
pub const TESTNET4_WS_URL: &str = "wss://mempool.space/testnet4/api/v1/ws";
/// Signet WebSocket URL.
pub const SIGNET_WS_URL: &str = "wss://mempool.space/signet/api/v1/ws";

/// Default maximum incoming WebSocket message size in bytes (4 MiB).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
/// Default maximum incoming WebSocket frame size in bytes (4 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// Default User-Agent header value for WebSocket upgrade requests.
const WS_USER_AGENT: &str = concat!("rustywallet-mempool/", env!("CARGO_PKG_VERSION"));

/// Maximum write buffer size for outgoing frames (1 MiB, strictly greater than
/// tungstenite's 128 KiB default `write_buffer_size`).
const MAX_WRITE_BUFFER_SIZE: usize = 1024 * 1024;

/// Maximum time to wait for a graceful WebSocket close handshake on shutdown.
const SHUTDOWN_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum time to wait for the background task to join on `disconnect()`.
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Command channel capacity for client -> background task messages.
const COMMAND_CHANNEL_CAPACITY: usize = 64;

/// WebSocket event types emitted by [`MempoolWsClient`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WsEvent {
    /// New block mined (or initial recent block snapshot from `want: ["blocks"]` / `init`).
    Block(BlockEvent),
    /// Mempool info update (`mempoolInfo` from `stats` / `init`).
    MempoolInfo(MempoolInfoEvent),
    /// Projected mempool blocks (`mempool-blocks` from `want: ["mempool-blocks"]` / `init`).
    MempoolBlocks(Vec<MempoolBlockEvent>),
    /// Fee rate update (`fees` from `stats` / `init`).
    ///
    /// Note: Mempool.space WebSocket `fees` payloads may include fractional sat/vB
    /// values; these are rounded up (`ceil`) to `u64` in [`FeeEstimates`] so
    /// positive fee rates never truncate below `1 sat/vB`.
    Fees(FeeEstimates),
    /// Address transaction detected (`address-transactions`, `block-transactions`,
    /// or `multi-address-transactions`).
    AddressTx(AddressTxEvent),
    /// Tracked transaction confirmed (`txConfirmed` or `tracked-txs`).
    TxConfirmed(TxConfirmedEvent),
    /// Tracked transaction replaced via RBF (`txReplaced`, `rbfTransaction`,
    /// or `tracked-txs` with `replacedBy`).
    TxReplaced(TxReplacedEvent),
    /// Connection status changed.
    ConnectionStatus(WsConnectionStatus),
}

/// Block event data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockEvent {
    /// Block height.
    pub height: u64,
    /// Block hash.
    pub hash: String,
    /// Block timestamp (Unix seconds).
    pub timestamp: u64,
    /// Number of transactions.
    pub tx_count: u32,
    /// Block size in bytes.
    pub size: u32,
    /// Block weight in weight units.
    pub weight: u32,
    /// Total fees in satoshis.
    pub total_fees: u64,
    /// Median fee rate in sat/vB.
    pub median_fee: f64,
}

/// Mempool info event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolInfoEvent {
    /// Number of transactions in mempool.
    pub count: u64,
    /// Total size in virtual bytes.
    pub vsize: u64,
    /// Total fees in satoshis.
    pub total_fee: u64,
    /// Memory usage in bytes.
    pub usage: u64,
}

/// Projected mempool block event data (from Mempool.space `mempool-blocks`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MempoolBlockEvent {
    /// Total size of transactions in bytes.
    pub block_size: u64,
    /// Total virtual size of transactions in vbytes.
    pub block_vsize: f64,
    /// Number of transactions in the projected block.
    pub n_tx: u32,
    /// Median fee rate in sat/vB.
    pub median_fee: f64,
    /// Total fees in satoshis.
    pub total_fees: u64,
    /// Fee rate percentiles in sat/vB (lowest to highest).
    pub fee_range: Vec<f64>,
}

/// Address transaction event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressTxEvent {
    /// The tracked address.
    pub address: String,
    /// Transaction ID.
    pub txid: String,
    /// Net value change for `address` in satoshis (positive = received, negative = sent).
    pub value: i64,
    /// Whether the transaction is confirmed in a block.
    pub confirmed: bool,
}

/// Transaction confirmed event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxConfirmedEvent {
    /// Transaction ID.
    pub txid: String,
    /// Block height (populated from the accompanying `block` payload when available, else `0`).
    pub block_height: u64,
    /// Block hash (populated from the accompanying `block` payload when available, else empty).
    pub block_hash: String,
}

/// Transaction RBF replacement event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxReplacedEvent {
    /// Original tracked transaction ID (empty if not included by the server and
    /// multiple transactions are tracked).
    pub txid: String,
    /// Replacement transaction ID.
    pub replaced_by: String,
}

/// WebSocket connection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsConnectionStatus {
    /// Connected to server.
    Connected,
    /// Disconnected from server.
    Disconnected,
    /// Reconnecting to server after an unexpected disconnect.
    Reconnecting,
    /// Connection or transport error occurred.
    Error,
}

/// Configuration for [`MempoolWsClient`] transport, keepalive, limits, and reconnects.
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// Timeout for establishing TCP + TLS + WebSocket handshake (default: 15s).
    pub connect_timeout: Duration,
    /// Interval between keepalive WebSocket ping frames (default: 30s).
    /// Setting this to `Duration::ZERO` disables periodic pings.
    pub ping_interval: Duration,
    /// Maximum time to wait for a pong or any server frame after sending a ping
    /// before treating the connection as stale (default: 15s).
    pub pong_timeout: Duration,
    /// Timeout for writing a single outgoing WebSocket frame (default: 10s).
    pub write_timeout: Duration,
    /// Whether to automatically reconnect after unexpected disconnects (default: `true`).
    pub auto_reconnect: bool,
    /// Initial backoff delay before the first reconnect attempt (default: 1s).
    pub reconnect_initial_delay: Duration,
    /// Maximum backoff delay between reconnect attempts (default: 60s).
    pub reconnect_max_delay: Duration,
    /// Maximum consecutive reconnect attempts (`None` = unlimited, default: `None`).
    pub max_reconnect_attempts: Option<u32>,
    /// Maximum incoming WebSocket message size in bytes (default: 4 MiB).
    pub max_message_size: usize,
    /// Maximum incoming WebSocket frame size in bytes (default: 4 MiB).
    pub max_frame_size: usize,
    /// Broadcast channel capacity for [`WsEvent`] subscribers (default: 1000).
    pub event_channel_capacity: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            ping_interval: Duration::from_secs(30),
            pong_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(10),
            auto_reconnect: true,
            reconnect_initial_delay: Duration::from_secs(1),
            reconnect_max_delay: Duration::from_secs(60),
            max_reconnect_attempts: None,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            event_channel_capacity: 1000,
        }
    }
}

impl WsConfig {
    /// Create a new configuration with sensible defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the connection handshake timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the keepalive ping interval (`Duration::ZERO` disables periodic pings).
    pub fn with_ping_interval(mut self, interval: Duration) -> Self {
        self.ping_interval = interval;
        self
    }

    /// Set the pong/liveness timeout after a keepalive ping is sent.
    pub fn with_pong_timeout(mut self, timeout: Duration) -> Self {
        self.pong_timeout = timeout;
        self
    }

    /// Set the per-frame write timeout.
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Enable or disable automatic reconnection on unexpected disconnects.
    pub fn with_auto_reconnect(mut self, enabled: bool) -> Self {
        self.auto_reconnect = enabled;
        self
    }

    /// Configure bounded exponential reconnect backoff delays.
    pub fn with_reconnect_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.reconnect_initial_delay = initial;
        self.reconnect_max_delay = max.max(initial);
        self
    }

    /// Set the maximum consecutive reconnect attempts (`None` = unlimited).
    pub fn with_max_reconnect_attempts(mut self, attempts: Option<u32>) -> Self {
        self.max_reconnect_attempts = attempts;
        self
    }

    /// Set the maximum incoming WebSocket message size in bytes.
    pub fn with_max_message_size(mut self, bytes: usize) -> Self {
        self.max_message_size = bytes.max(1);
        self
    }

    /// Set the maximum incoming WebSocket frame size in bytes.
    pub fn with_max_frame_size(mut self, bytes: usize) -> Self {
        self.max_frame_size = bytes.max(1);
        self
    }

    /// Set the event broadcast channel capacity.
    pub fn with_event_channel_capacity(mut self, capacity: usize) -> Self {
        self.event_channel_capacity = capacity.max(1);
        self
    }
}

/// WebSocket subscription configuration.
#[derive(Debug, Clone, Default)]
pub struct WsSubscription {
    /// Subscribe to new blocks (`want: ["blocks"]`).
    pub blocks: bool,
    /// Subscribe to mempool info updates (`want: ["stats"]`).
    pub mempool_info: bool,
    /// Subscribe to projected mempool blocks (`want: ["mempool-blocks"]`).
    pub mempool_blocks: bool,
    /// Subscribe to fee updates (`want: ["stats"]`).
    pub fees: bool,
    /// Addresses to track (`track-address` for 1, `track-addresses` for >1).
    ///
    /// Note: public Mempool.space servers enforce a per-connection address cap
    /// (typically 50 addresses).
    pub addresses: HashSet<String>,
    /// Transactions to track (`track-tx` for 1, `track-txs` for >1).
    ///
    /// Note: public Mempool.space servers enforce a per-connection transaction cap.
    pub transactions: HashSet<String>,
}

impl WsSubscription {
    /// Create a new empty subscription.
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribe to new blocks.
    pub fn with_blocks(mut self) -> Self {
        self.blocks = true;
        self
    }

    /// Subscribe to mempool info.
    pub fn with_mempool_info(mut self) -> Self {
        self.mempool_info = true;
        self
    }

    /// Subscribe to projected mempool blocks.
    pub fn with_mempool_blocks(mut self) -> Self {
        self.mempool_blocks = true;
        self
    }

    /// Subscribe to fee updates.
    pub fn with_fees(mut self) -> Self {
        self.fees = true;
        self
    }

    /// Track an address.
    pub fn track_address(mut self, address: impl Into<String>) -> Self {
        self.addresses.insert(address.into());
        self
    }

    /// Track multiple addresses.
    pub fn track_addresses(
        mut self,
        addresses: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.addresses.extend(addresses.into_iter().map(Into::into));
        self
    }

    /// Track a transaction.
    pub fn track_transaction(mut self, txid: impl Into<String>) -> Self {
        self.transactions.insert(txid.into());
        self
    }

    /// Track multiple transactions.
    pub fn track_transactions(
        mut self,
        txids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.transactions.extend(txids.into_iter().map(Into::into));
        self
    }

    /// Check if any subscriptions are active.
    pub fn has_subscriptions(&self) -> bool {
        self.blocks
            || self.mempool_info
            || self.mempool_blocks
            || self.fees
            || !self.addresses.is_empty()
            || !self.transactions.is_empty()
    }
}

/// Shared WebSocket client state holding active subscriptions, status, and event broadcaster.
pub struct WsClientState {
    /// Current subscription.
    pub subscription: WsSubscription,
    /// Connection status.
    pub status: WsConnectionStatus,
    /// Event broadcaster.
    event_tx: broadcast::Sender<WsEvent>,
}

impl WsClientState {
    /// Create new client state with default broadcast channel capacity (1000).
    pub fn new() -> Self {
        Self::with_capacity(1000)
    }

    /// Create new client state with a specific broadcast channel capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        let (event_tx, _) = broadcast::channel(capacity.max(1));
        Self {
            subscription: WsSubscription::new(),
            status: WsConnectionStatus::Disconnected,
            event_tx,
        }
    }

    /// Subscribe to events.
    pub fn subscribe(&self) -> broadcast::Receiver<WsEvent> {
        self.event_tx.subscribe()
    }

    /// Broadcast an event.
    pub fn broadcast(&self, event: WsEvent) {
        let _ = self.event_tx.send(event);
    }
}

impl Default for WsClientState {
    fn default() -> Self {
        Self::new()
    }
}

/// Internal commands sent from [`MempoolWsClient`] methods to the active transport task.
#[derive(Debug)]
enum WsCommand {
    /// Push updated subscriptions to the server.
    SyncSubscription,
    /// Send `{"action":"init"}`.
    SendInit,
    /// Send `{"action":"ping"}`.
    SendPing,
    /// Gracefully close the connection and stop the task.
    Shutdown,
}

/// Handle to the running background connection task.
struct ConnectionRuntime {
    cmd_tx: mpsc::Sender<WsCommand>,
    task: JoinHandle<()>,
}

/// Tracks which server-side tracking slots are active on the current socket so
/// updates cleanly clear slots when transitioning between 0, 1, and N tracked items.
#[derive(Debug, Default)]
struct SentSubscriptions {
    sent_want: bool,
    single_address: bool,
    multi_addresses: bool,
    single_tx: bool,
    multi_txs: bool,
}

/// Async transport stream supporting both plain TCP (`ws://`) and rustls TLS (`wss://`).
enum TransportStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for TransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

type ActiveWsStream = WebSocketStream<TransportStream>;

/// Parsed WebSocket endpoint components.
struct ParsedWsEndpoint {
    url: String,
    use_tls: bool,
    tcp_addr: String,
    server_name: Option<ServerName<'static>>,
}

/// Parse and validate a `ws://` or `wss://` endpoint URL.
fn parse_ws_endpoint(raw: &str) -> Result<ParsedWsEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MempoolError::WebSocketError(
            "WebSocket URL cannot be empty".into(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| MempoolError::WebSocketError(format!("Invalid WebSocket URL: {e}")))?;

    let use_tls = match parsed.scheme() {
        "wss" => true,
        "ws" => false,
        other => {
            return Err(MempoolError::WebSocketError(format!(
                "Unsupported WebSocket URL scheme '{other}': expected 'ws' or 'wss'"
            )));
        }
    };

    let host = parsed
        .host()
        .ok_or_else(|| MempoolError::WebSocketError("WebSocket URL is missing a host".into()))?;

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| MempoolError::WebSocketError("WebSocket URL is missing a port".into()))?;

    let (tcp_addr, server_name) = match host {
        Host::Domain(domain) => {
            if domain.is_empty() {
                return Err(MempoolError::WebSocketError(
                    "WebSocket URL has an empty host".into(),
                ));
            }
            let sn = if use_tls {
                Some(ServerName::try_from(domain.to_string()).map_err(|e| {
                    MempoolError::WebSocketError(format!("Invalid TLS server name '{domain}': {e}"))
                })?)
            } else {
                None
            };
            (format!("{domain}:{port}"), sn)
        }
        Host::Ipv4(ip) => (
            format!("{ip}:{port}"),
            use_tls.then_some(ServerName::IpAddress(ip.into())),
        ),
        Host::Ipv6(ip) => (
            format!("[{ip}]:{port}"),
            use_tls.then_some(ServerName::IpAddress(ip.into())),
        ),
    };

    Ok(ParsedWsEndpoint {
        url: parsed.to_string(),
        use_tls,
        tcp_addr,
        server_name,
    })
}

/// Return the `ring` TLS crypto provider.
///
/// `rustls 0.23.48` deprecated `ring::default_provider` because `ring` does not
/// implement post-quantum key exchange; `rustywallet-mempool` intentionally uses
/// `ring` to keep builds portable without requiring CMake/NASM (`aws-lc-rs`).
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Build a rustls [`rustls::ClientConfig`] using `webpki-roots` 1.0.x and `ring`.
fn build_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(ring_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| MempoolError::WebSocketError(format!("TLS configuration error: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Dial TCP, perform optional rustls TLS handshake, and complete the WebSocket
/// upgrade handshake with bounded message/frame limits and connect timeout.
async fn dial_websocket(ws_url: &str, config: &WsConfig) -> Result<ActiveWsStream> {
    let endpoint = parse_ws_endpoint(ws_url)?;
    let tls_config = if endpoint.use_tls {
        Some(build_tls_config()?)
    } else {
        None
    };

    let mut request =
        endpoint.url.as_str().into_client_request().map_err(|e| {
            MempoolError::WebSocketError(format!("Failed to build WS request: {e}"))
        })?;
    request
        .headers_mut()
        .insert(USER_AGENT, HeaderValue::from_static(WS_USER_AGENT));

    let max_msg = config.max_message_size.max(1);
    let max_frame = config.max_frame_size.max(1);
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(max_msg))
        .max_frame_size(Some(max_frame))
        .max_write_buffer_size(MAX_WRITE_BUFFER_SIZE);

    let connect_fut = async move {
        let tcp = TcpStream::connect(&endpoint.tcp_addr).await.map_err(|e| {
            MempoolError::WebSocketError(format!(
                "TCP connect to {} failed: {e}",
                endpoint.tcp_addr
            ))
        })?;
        let _ = tcp.set_nodelay(true);

        let transport = match (tls_config, endpoint.server_name) {
            (Some(cfg), Some(server_name)) => {
                let connector = TlsConnector::from(cfg);
                let tls = connector.connect(server_name, tcp).await.map_err(|e| {
                    MempoolError::WebSocketError(format!("TLS handshake failed: {e}"))
                })?;
                TransportStream::Tls(Box::new(tls))
            }
            _ => TransportStream::Plain(tcp),
        };

        let (ws_stream, _response) =
            tokio_tungstenite::client_async_with_config(request, transport, Some(ws_config))
                .await
                .map_err(|e| {
                    MempoolError::WebSocketError(format!("WebSocket handshake failed: {e}"))
                })?;

        Ok::<ActiveWsStream, MempoolError>(ws_stream)
    };

    match tokio::time::timeout(config.connect_timeout, connect_fut).await {
        Ok(res) => res,
        Err(_) => Err(MempoolError::Timeout),
    }
}

/// Send a single WebSocket message with a bounded write timeout.
async fn send_message_timeout(
    stream: &mut ActiveWsStream,
    msg: Message,
    timeout: Duration,
) -> Result<()> {
    match tokio::time::timeout(timeout, stream.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(MempoolError::WebSocketError(format!(
            "Failed to send WebSocket message: {e}"
        ))),
        Err(_) => Err(MempoolError::Timeout),
    }
}

/// Build the exact Mempool.space protocol JSON frames required to synchronize
/// `sub` on the current connection.
fn build_subscription_frames(sub: &WsSubscription, sent: &mut SentSubscriptions) -> Vec<String> {
    let mut frames = Vec::new();

    // 1. General `want` feeds (`blocks`, `stats`, `mempool-blocks`)
    let mut want_data: Vec<&'static str> = Vec::new();
    if sub.blocks {
        want_data.push("blocks");
    }
    if sub.fees || sub.mempool_info {
        want_data.push("stats");
    }
    if sub.mempool_blocks {
        want_data.push("mempool-blocks");
    }

    if !want_data.is_empty() || sent.sent_want {
        frames.push(json!({ "action": "want", "data": want_data }).to_string());
        sent.sent_want = !want_data.is_empty();
    }

    // 2. Address tracking (`track-address` for 1, `track-addresses` for >1)
    match sub.addresses.len() {
        0 => {
            if sent.single_address {
                frames.push(json!({ "track-address": "stop" }).to_string());
                sent.single_address = false;
            }
            if sent.multi_addresses {
                frames.push(json!({ "track-addresses": [] }).to_string());
                sent.multi_addresses = false;
            }
        }
        1 => {
            if sent.multi_addresses {
                frames.push(json!({ "track-addresses": [] }).to_string());
                sent.multi_addresses = false;
            }
            if let Some(addr) = sub.addresses.iter().next() {
                frames.push(json!({ "track-address": addr }).to_string());
                sent.single_address = true;
            }
        }
        _ => {
            if sent.single_address {
                frames.push(json!({ "track-address": "stop" }).to_string());
                sent.single_address = false;
            }
            let mut addrs: Vec<&str> = sub.addresses.iter().map(String::as_str).collect();
            addrs.sort_unstable();
            frames.push(json!({ "track-addresses": addrs }).to_string());
            sent.multi_addresses = true;
        }
    }

    // 3. Transaction tracking (`track-tx` for 1, `track-txs` for >1)
    match sub.transactions.len() {
        0 => {
            if sent.single_tx {
                frames.push(json!({ "track-tx": "stop" }).to_string());
                sent.single_tx = false;
            }
            if sent.multi_txs {
                frames.push(json!({ "track-txs": [] }).to_string());
                sent.multi_txs = false;
            }
        }
        1 => {
            if sent.multi_txs {
                frames.push(json!({ "track-txs": [] }).to_string());
                sent.multi_txs = false;
            }
            if let Some(txid) = sub.transactions.iter().next() {
                frames.push(json!({ "track-tx": txid }).to_string());
                sent.single_tx = true;
            }
        }
        _ => {
            if sent.single_tx {
                frames.push(json!({ "track-tx": "stop" }).to_string());
                sent.single_tx = false;
            }
            let mut txids: Vec<&str> = sub.transactions.iter().map(String::as_str).collect();
            txids.sort_unstable();
            frames.push(json!({ "track-txs": txids }).to_string());
            sent.multi_txs = true;
        }
    }

    frames
}

/// Transmit all subscription frames for `sub` over `stream`.
async fn send_subscriptions(
    stream: &mut ActiveWsStream,
    sub: &WsSubscription,
    sent: &mut SentSubscriptions,
    write_timeout: Duration,
) -> Result<()> {
    let frames = build_subscription_frames(sub, sent);
    for payload in frames {
        send_message_timeout(stream, Message::text(payload), write_timeout).await?;
    }
    Ok(())
}

/// Update stored connection status and emit [`WsEvent::ConnectionStatus`] when it changes.
async fn set_status(state: &Arc<RwLock<WsClientState>>, new_status: WsConnectionStatus) {
    let mut guard = state.write().await;
    if guard.status != new_status {
        guard.status = new_status;
        guard.broadcast(WsEvent::ConnectionStatus(new_status));
    }
}

/// Outcome of running a single active WebSocket session.
enum SessionOutcome {
    /// Graceful shutdown requested by the caller.
    GracefulShutdown,
    /// Server closed the socket cleanly.
    ServerClosed,
    /// Transport, timeout, or protocol/capacity error occurred.
    TransportError,
}

/// Run the background WebSocket event loop (active session + optional bounded
/// exponential-backoff reconnection with subscription re-send).
async fn run_connection_loop(
    mut stream: ActiveWsStream,
    mut sent: SentSubscriptions,
    ws_url: String,
    config: WsConfig,
    state: Arc<RwLock<WsClientState>>,
    mut cmd_rx: mpsc::Receiver<WsCommand>,
) {
    let mut last_block: Option<(u64, String)> = None;

    loop {
        let outcome = run_active_session(
            &mut stream,
            &mut sent,
            &config,
            &state,
            &mut cmd_rx,
            &mut last_block,
        )
        .await;

        match outcome {
            SessionOutcome::GracefulShutdown => {
                let _ =
                    send_message_timeout(&mut stream, Message::Close(None), SHUTDOWN_CLOSE_TIMEOUT)
                        .await;
                set_status(&state, WsConnectionStatus::Disconnected).await;
                return;
            }
            SessionOutcome::ServerClosed => {
                if !config.auto_reconnect {
                    set_status(&state, WsConnectionStatus::Disconnected).await;
                    return;
                }
            }
            SessionOutcome::TransportError => {
                set_status(&state, WsConnectionStatus::Error).await;
                if !config.auto_reconnect {
                    return;
                }
            }
        }

        // Bounded exponential-backoff reconnect loop
        let max_delay = config
            .reconnect_max_delay
            .max(config.reconnect_initial_delay);
        let mut delay = config.reconnect_initial_delay.min(max_delay);
        let mut attempt: u32 = 0;

        loop {
            if let Some(max_attempts) = config.max_reconnect_attempts {
                if attempt >= max_attempts {
                    set_status(&state, WsConnectionStatus::Disconnected).await;
                    return;
                }
            }

            set_status(&state, WsConnectionStatus::Reconnecting).await;

            // Wait for backoff while staying immediately responsive to Shutdown.
            let sleep = tokio::time::sleep(delay);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    _ = &mut sleep => break,
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(WsCommand::Shutdown) | None => {
                                set_status(&state, WsConnectionStatus::Disconnected).await;
                                return;
                            }
                            // Subscription updates are already persisted in `state` and will
                            // be sent immediately once the connection is re-established.
                            Some(WsCommand::SyncSubscription | WsCommand::SendInit | WsCommand::SendPing) => {}
                        }
                    }
                }
            }

            attempt = attempt.saturating_add(1);

            match dial_websocket(&ws_url, &config).await {
                Ok(mut new_stream) => {
                    let mut new_sent = SentSubscriptions::default();
                    let sub_snapshot = state.read().await.subscription.clone();
                    match send_subscriptions(
                        &mut new_stream,
                        &sub_snapshot,
                        &mut new_sent,
                        config.write_timeout,
                    )
                    .await
                    {
                        Ok(()) => {
                            stream = new_stream;
                            sent = new_sent;
                            set_status(&state, WsConnectionStatus::Connected).await;
                            break;
                        }
                        Err(_) => {
                            set_status(&state, WsConnectionStatus::Error).await;
                            delay = delay.saturating_mul(2).min(max_delay);
                        }
                    }
                }
                Err(_) => {
                    set_status(&state, WsConnectionStatus::Error).await;
                    delay = delay.saturating_mul(2).min(max_delay);
                }
            }
        }
    }
}

/// Drive a single established WebSocket connection until shutdown, close, or error.
async fn run_active_session(
    stream: &mut ActiveWsStream,
    sent: &mut SentSubscriptions,
    config: &WsConfig,
    state: &Arc<RwLock<WsClientState>>,
    cmd_rx: &mut mpsc::Receiver<WsCommand>,
    last_block: &mut Option<(u64, String)>,
) -> SessionOutcome {
    let ping_enabled = !config.ping_interval.is_zero();
    let mut ping_interval = if ping_enabled {
        let mut iv =
            tokio::time::interval_at(Instant::now() + config.ping_interval, config.ping_interval);
        iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Some(iv)
    } else {
        None
    };

    let mut awaiting_pong_deadline: Option<Instant> = None;

    loop {
        let ping_tick = async {
            match ping_interval.as_mut() {
                Some(iv) => {
                    iv.tick().await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        let pong_timeout_fut = async {
            match awaiting_pong_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(WsCommand::Shutdown) | None => {
                        return SessionOutcome::GracefulShutdown;
                    }
                    Some(WsCommand::SyncSubscription) => {
                        let sub = state.read().await.subscription.clone();
                        if send_subscriptions(stream, &sub, sent, config.write_timeout).await.is_err() {
                            return SessionOutcome::TransportError;
                        }
                    }
                    Some(WsCommand::SendInit) => {
                        let payload = json!({ "action": "init" }).to_string();
                        if send_message_timeout(stream, Message::text(payload), config.write_timeout).await.is_err() {
                            return SessionOutcome::TransportError;
                        }
                    }
                    Some(WsCommand::SendPing) => {
                        let payload = json!({ "action": "ping" }).to_string();
                        if send_message_timeout(stream, Message::text(payload), config.write_timeout).await.is_err() {
                            return SessionOutcome::TransportError;
                        }
                    }
                }
            }

            _ = ping_tick => {
                if awaiting_pong_deadline.is_none() {
                    if send_message_timeout(stream, Message::Ping(Default::default()), config.write_timeout).await.is_err() {
                        return SessionOutcome::TransportError;
                    }
                    awaiting_pong_deadline = Some(Instant::now() + config.pong_timeout);
                }
            }

            _ = pong_timeout_fut => {
                return SessionOutcome::TransportError;
            }

            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        awaiting_pong_deadline = None;
                        if text.len() > config.max_message_size {
                            return SessionOutcome::TransportError;
                        }
                        let (tracked_addrs, tracked_txs) = {
                            let guard = state.read().await;
                            (
                                guard.subscription.addresses.clone(),
                                guard.subscription.transactions.clone(),
                            )
                        };
                        let events = parse_server_message(
                            text.as_str(),
                            &tracked_addrs,
                            &tracked_txs,
                            last_block,
                        );
                        if !events.is_empty() {
                            let guard = state.read().await;
                            for event in events {
                                guard.broadcast(event);
                            }
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        awaiting_pong_deadline = None;
                        if bytes.len() > config.max_message_size {
                            return SessionOutcome::TransportError;
                        }
                        if let Ok(text) = std::str::from_utf8(&bytes) {
                            let (tracked_addrs, tracked_txs) = {
                                let guard = state.read().await;
                                (
                                    guard.subscription.addresses.clone(),
                                    guard.subscription.transactions.clone(),
                                )
                            };
                            let events = parse_server_message(
                                text,
                                &tracked_addrs,
                                &tracked_txs,
                                last_block,
                            );
                            if !events.is_empty() {
                                let guard = state.read().await;
                                for event in events {
                                    guard.broadcast(event);
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        awaiting_pong_deadline = None;
                        if send_message_timeout(stream, Message::Pong(payload), config.write_timeout).await.is_err() {
                            return SessionOutcome::TransportError;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        awaiting_pong_deadline = None;
                    }
                    Some(Ok(Message::Close(_))) => {
                        return SessionOutcome::ServerClosed;
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(_)) => {
                        return SessionOutcome::TransportError;
                    }
                    None => {
                        return SessionOutcome::ServerClosed;
                    }
                }
            }
        }
    }
}

// ============================================================================
// Mempool.space JSON Protocol Parsing
// ============================================================================

/// Convert a JSON number (integer or float) to a non-negative `u64`, clamping
/// on overflow and returning `None` for non-finite or negative values.
fn value_to_u64(val: &Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        return Some(u);
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f >= 0.0 {
            let rounded = f.round();
            if rounded >= u64::MAX as f64 {
                return Some(u64::MAX);
            }
            return Some(rounded as u64);
        }
    }
    None
}

/// Convert a JSON number to `u32`, saturating at `u32::MAX`.
fn value_to_u32_sat(val: &Value) -> Option<u32> {
    value_to_u64(val).map(|v| u32::try_from(v).unwrap_or(u32::MAX))
}

/// Convert a JSON number to a finite `f64`.
fn value_to_finite_f64(val: &Value) -> Option<f64> {
    val.as_f64().filter(|f| f.is_finite())
}

/// Convert a fee rate in sat/vB (which may be fractional on Mempool.space WS)
/// to `u64` using ceiling rounding so positive rates never drop below `1 sat/vB`.
fn fee_rate_to_u64(val: &Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        return Some(u);
    }
    let f = value_to_finite_f64(val)?;
    if f <= 0.0 {
        return Some(0);
    }
    let ceiled = f.ceil();
    if ceiled >= u64::MAX as f64 {
        Some(u64::MAX)
    } else {
        Some(ceiled as u64)
    }
}

/// Convert BTC (from Bitcoin Core `mempoolInfo.total_fee`) to satoshis safely.
fn btc_to_sats(btc: f64) -> u64 {
    if !btc.is_finite() || btc <= 0.0 {
        return 0;
    }
    let sats = (btc * 100_000_000.0).round();
    if sats >= u64::MAX as f64 {
        u64::MAX
    } else {
        sats as u64
    }
}

/// Parse a Mempool.space `BlockExtended` JSON object into a [`BlockEvent`].
fn parse_block_object(val: &Value) -> Option<BlockEvent> {
    let obj = val.as_object()?;
    let height = obj.get("height").and_then(value_to_u64)?;
    let hash = obj
        .get("id")
        .or_else(|| obj.get("hash"))
        .and_then(Value::as_str)?
        .to_string();

    let timestamp = obj.get("timestamp").and_then(value_to_u64).unwrap_or(0);
    let tx_count = obj.get("tx_count").and_then(value_to_u32_sat).unwrap_or(0);
    let size = obj.get("size").and_then(value_to_u32_sat).unwrap_or(0);
    let weight = obj.get("weight").and_then(value_to_u32_sat).unwrap_or(0);

    let extras = obj.get("extras").and_then(Value::as_object);
    let total_fees = extras
        .and_then(|e| e.get("totalFees"))
        .or_else(|| obj.get("total_fees"))
        .and_then(value_to_u64)
        .unwrap_or(0);
    let median_fee = extras
        .and_then(|e| e.get("medianFee"))
        .or_else(|| obj.get("median_fee"))
        .and_then(value_to_finite_f64)
        .unwrap_or(0.0);

    Some(BlockEvent {
        height,
        hash,
        timestamp,
        tx_count,
        size,
        weight,
        total_fees,
        median_fee,
    })
}

/// Parse a Mempool.space `fees` object into [`FeeEstimates`].
fn parse_fees_object(val: &Value) -> Option<FeeEstimates> {
    let obj = val.as_object()?;
    Some(FeeEstimates {
        fastest_fee: obj.get("fastestFee").and_then(fee_rate_to_u64)?,
        half_hour_fee: obj.get("halfHourFee").and_then(fee_rate_to_u64)?,
        hour_fee: obj.get("hourFee").and_then(fee_rate_to_u64)?,
        economy_fee: obj.get("economyFee").and_then(fee_rate_to_u64)?,
        minimum_fee: obj.get("minimumFee").and_then(fee_rate_to_u64)?,
    })
}

/// Parse a Mempool.space `mempoolInfo` object into [`MempoolInfoEvent`].
fn parse_mempool_info_object(val: &Value) -> Option<MempoolInfoEvent> {
    let obj = val.as_object()?;
    let count = obj
        .get("size")
        .or_else(|| obj.get("count"))
        .and_then(value_to_u64)?;
    let vsize = obj
        .get("bytes")
        .or_else(|| obj.get("vsize"))
        .and_then(value_to_u64)?;
    let usage = obj.get("usage").and_then(value_to_u64).unwrap_or(0);
    let total_fee = obj
        .get("total_fee")
        .and_then(value_to_finite_f64)
        .map(btc_to_sats)
        .unwrap_or(0);

    Some(MempoolInfoEvent {
        count,
        vsize,
        total_fee,
        usage,
    })
}

/// Parse a single projected block from Mempool.space `mempool-blocks`.
fn parse_mempool_block_object(val: &Value) -> Option<MempoolBlockEvent> {
    let obj = val.as_object()?;
    let block_size = obj.get("blockSize").and_then(value_to_u64)?;
    let block_vsize = obj.get("blockVSize").and_then(value_to_finite_f64)?;
    let n_tx = obj.get("nTx").and_then(value_to_u32_sat)?;
    let median_fee = obj
        .get("medianFee")
        .and_then(value_to_finite_f64)
        .unwrap_or(0.0);
    let total_fees = obj.get("totalFees").and_then(value_to_u64).unwrap_or(0);
    let fee_range = obj
        .get("feeRange")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(value_to_finite_f64)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    Some(MempoolBlockEvent {
        block_size,
        block_vsize,
        n_tx,
        median_fee,
        total_fees,
        fee_range,
    })
}

/// Compare two Bitcoin addresses (case-insensitive for Bech32/Bech32m, exact for Base58).
fn addresses_match(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let is_bech32_prefix = |s: &str| {
        let lower = s.as_bytes();
        (lower.len() > 3 && lower[..3].eq_ignore_ascii_case(b"bc1"))
            || (lower.len() > 3 && lower[..3].eq_ignore_ascii_case(b"tb1"))
            || (lower.len() > 5 && lower[..5].eq_ignore_ascii_case(b"bcrt1"))
    };
    is_bech32_prefix(a) && is_bech32_prefix(b) && a.eq_ignore_ascii_case(b)
}

/// Compute net satoshi delta (received - spent) for `address` in an Esplora/Mempool tx JSON.
fn compute_address_delta(tx_obj: &serde_json::Map<String, Value>, address: &str) -> i64 {
    let mut net: i128 = 0;

    if let Some(vouts) = tx_obj.get("vout").and_then(Value::as_array) {
        for vout in vouts {
            let vout_addr = vout.get("scriptpubkey_address").and_then(Value::as_str);
            if let Some(va) = vout_addr {
                if addresses_match(va, address) {
                    if let Some(val) = vout.get("value").and_then(value_to_u64) {
                        net = net.saturating_add(i128::from(val));
                    }
                }
            }
        }
    }

    if let Some(vins) = tx_obj.get("vin").and_then(Value::as_array) {
        for vin in vins {
            if let Some(prevout) = vin.get("prevout").and_then(Value::as_object) {
                let prev_addr = prevout.get("scriptpubkey_address").and_then(Value::as_str);
                if let Some(pa) = prev_addr {
                    if addresses_match(pa, address) {
                        if let Some(val) = prevout.get("value").and_then(value_to_u64) {
                            net = net.saturating_sub(i128::from(val));
                        }
                    }
                }
            }
        }
    }

    net.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Extract [`AddressTxEvent`]s from a single-address tx array (`address-transactions`
/// or `block-transactions`).
fn parse_address_tx_list(
    arr: &[Value],
    default_confirmed: bool,
    tracked_addresses: &HashSet<String>,
    out: &mut Vec<WsEvent>,
) {
    for tx in arr {
        let Some(tx_obj) = tx.as_object() else {
            continue;
        };
        let Some(txid) = tx_obj.get("txid").and_then(Value::as_str) else {
            continue;
        };
        let confirmed = tx_obj
            .get("status")
            .and_then(Value::as_object)
            .and_then(|s| s.get("confirmed"))
            .and_then(Value::as_bool)
            .unwrap_or(default_confirmed);

        // Identify which tracked addresses participate in this transaction.
        let mut matched: Vec<String> = Vec::new();
        for addr in tracked_addresses {
            let in_vout = tx_obj
                .get("vout")
                .and_then(Value::as_array)
                .is_some_and(|vouts| {
                    vouts.iter().any(|v| {
                        v.get("scriptpubkey_address")
                            .and_then(Value::as_str)
                            .is_some_and(|a| addresses_match(a, addr))
                    })
                });
            let in_vin = tx_obj
                .get("vin")
                .and_then(Value::as_array)
                .is_some_and(|vins| {
                    vins.iter().any(|v| {
                        v.get("prevout")
                            .and_then(|p| p.get("scriptpubkey_address"))
                            .and_then(Value::as_str)
                            .is_some_and(|a| addresses_match(a, addr))
                    })
                });
            if in_vout || in_vin {
                matched.push(addr.clone());
            }
        }
        matched.sort_unstable();

        if matched.is_empty() {
            // Fall back to the single tracked address (if only one is subscribed)
            // or the first output address if present.
            let fallback_addr = if tracked_addresses.len() == 1 {
                tracked_addresses.iter().next().cloned().unwrap_or_default()
            } else {
                tx_obj
                    .get("vout")
                    .and_then(Value::as_array)
                    .and_then(|vouts| {
                        vouts
                            .iter()
                            .find_map(|v| v.get("scriptpubkey_address").and_then(Value::as_str))
                    })
                    .unwrap_or_default()
                    .to_string()
            };
            let value = if fallback_addr.is_empty() {
                0
            } else {
                compute_address_delta(tx_obj, &fallback_addr)
            };
            out.push(WsEvent::AddressTx(AddressTxEvent {
                address: fallback_addr,
                txid: txid.to_string(),
                value,
                confirmed,
            }));
        } else {
            for addr in matched {
                let value = compute_address_delta(tx_obj, &addr);
                out.push(WsEvent::AddressTx(AddressTxEvent {
                    address: addr,
                    txid: txid.to_string(),
                    value,
                    confirmed,
                }));
            }
        }
    }
}

/// Parse a Mempool.space `multi-address-transactions` map.
fn parse_multi_address_txs(map: &serde_json::Map<String, Value>, out: &mut Vec<WsEvent>) {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();

    for address in keys {
        let Some(entry) = map.get(address).and_then(Value::as_object) else {
            continue;
        };

        for (field, is_confirmed) in [("mempool", false), ("confirmed", true)] {
            if let Some(txs) = entry.get(field).and_then(Value::as_array) {
                for tx in txs {
                    let Some(tx_obj) = tx.as_object() else {
                        continue;
                    };
                    let Some(txid) = tx_obj.get("txid").and_then(Value::as_str) else {
                        continue;
                    };
                    let value = compute_address_delta(tx_obj, address);
                    out.push(WsEvent::AddressTx(AddressTxEvent {
                        address: address.clone(),
                        txid: txid.to_string(),
                        value,
                        confirmed: is_confirmed,
                    }));
                }
            }
        }
    }
}

/// Parse a raw Mempool.space WebSocket JSON frame into zero or more [`WsEvent`]s.
///
/// Malformed JSON or unrecognized fields are ignored safely without panicking.
/// A single Mempool.space frame frequently contains multiple keys (for example
/// `blocks`, `fees`, `mempoolInfo`, and `mempool-blocks` together).
pub(crate) fn parse_server_message(
    text: &str,
    tracked_addresses: &HashSet<String>,
    tracked_txs: &HashSet<String>,
    last_block: &mut Option<(u64, String)>,
) -> Vec<WsEvent> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };

    let mut events = Vec::new();

    // 1. Parse `block` and `blocks` first so `last_block` is up to date for
    //    any `txConfirmed` / `tracked-txs` entries in the same JSON frame.
    if let Some(block_val) = root.get("block") {
        if let Some(block) = parse_block_object(block_val) {
            *last_block = Some((block.height, block.hash.clone()));
            events.push(WsEvent::Block(block));
        }
    }

    if let Some(blocks_arr) = root.get("blocks").and_then(Value::as_array) {
        for block_val in blocks_arr {
            if let Some(block) = parse_block_object(block_val) {
                let is_newer = last_block.as_ref().is_none_or(|(h, _)| block.height >= *h);
                if is_newer {
                    *last_block = Some((block.height, block.hash.clone()));
                }
                events.push(WsEvent::Block(block));
            }
        }
    }

    // 2. `fees` (recommended fee rates from `stats` / `init`)
    if let Some(fees_val) = root.get("fees") {
        if let Some(fees) = parse_fees_object(fees_val) {
            events.push(WsEvent::Fees(fees));
        }
    }

    // 3. `mempoolInfo` (mempool size / vsize / total_fee / memory usage)
    if let Some(info_val) = root.get("mempoolInfo") {
        if let Some(info) = parse_mempool_info_object(info_val) {
            events.push(WsEvent::MempoolInfo(info));
        }
    }

    // 4. `mempool-blocks` (projected upcoming blocks)
    if let Some(mb_arr) = root.get("mempool-blocks").and_then(Value::as_array) {
        let parsed_blocks: Vec<MempoolBlockEvent> = mb_arr
            .iter()
            .filter_map(parse_mempool_block_object)
            .collect();
        if !parsed_blocks.is_empty() || mb_arr.is_empty() {
            events.push(WsEvent::MempoolBlocks(parsed_blocks));
        }
    }

    // 5. Single-address tracking events (`address-transactions` and `block-transactions`)
    if let Some(txs) = root.get("address-transactions").and_then(Value::as_array) {
        parse_address_tx_list(txs, false, tracked_addresses, &mut events);
    }

    if let Some(txs) = root.get("block-transactions").and_then(Value::as_array) {
        parse_address_tx_list(txs, true, tracked_addresses, &mut events);
    }

    // 6. Multi-address tracking events (`multi-address-transactions`)
    if let Some(multi) = root
        .get("multi-address-transactions")
        .and_then(Value::as_object)
    {
        parse_multi_address_txs(multi, &mut events);
    }

    // 7. Single-transaction confirmation (`txConfirmed`)
    // Real Mempool.space sends `"txConfirmed": "<txid>"`; we also accept an
    // object `{"txid": "...", "block_height": ..., "block_hash": "..."}`.
    if let Some(confirmed_val) = root.get("txConfirmed") {
        if let Some(txid) = confirmed_val.as_str() {
            let (block_height, block_hash) =
                last_block.clone().unwrap_or_else(|| (0, String::new()));
            events.push(WsEvent::TxConfirmed(TxConfirmedEvent {
                txid: txid.to_string(),
                block_height,
                block_hash,
            }));
        } else if let Some(obj) = confirmed_val.as_object() {
            if let Some(txid) = obj.get("txid").and_then(Value::as_str) {
                let block_height = obj
                    .get("block_height")
                    .or_else(|| obj.get("blockHeight"))
                    .and_then(value_to_u64)
                    .or_else(|| last_block.as_ref().map(|(h, _)| *h))
                    .unwrap_or(0);
                let block_hash = obj
                    .get("block_hash")
                    .or_else(|| obj.get("blockHash"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| last_block.as_ref().map(|(_, hash)| hash.clone()))
                    .unwrap_or_default();
                events.push(WsEvent::TxConfirmed(TxConfirmedEvent {
                    txid: txid.to_string(),
                    block_height,
                    block_hash,
                }));
            }
        }
    }

    // 8. Single-transaction RBF replacement (`txReplaced` / `rbfTransaction`)
    for key in ["txReplaced", "rbfTransaction"] {
        if let Some(rbf_obj) = root.get(key).and_then(Value::as_object) {
            if let Some(replaced_by) = rbf_obj.get("txid").and_then(Value::as_str) {
                let original = if tracked_txs.len() == 1 {
                    tracked_txs.iter().next().cloned().unwrap_or_default()
                } else {
                    String::new()
                };
                events.push(WsEvent::TxReplaced(TxReplacedEvent {
                    txid: original,
                    replaced_by: replaced_by.to_string(),
                }));
            }
        }
    }

    // 9. Multi-transaction tracking updates (`tracked-txs`)
    if let Some(tracked_map) = root.get("tracked-txs").and_then(Value::as_object) {
        let mut txids: Vec<&String> = tracked_map.keys().collect();
        txids.sort_unstable();
        for txid in txids {
            let Some(info) = tracked_map.get(txid).and_then(Value::as_object) else {
                continue;
            };
            if info.get("confirmed").and_then(Value::as_bool) == Some(true) {
                let (block_height, block_hash) =
                    last_block.clone().unwrap_or_else(|| (0, String::new()));
                events.push(WsEvent::TxConfirmed(TxConfirmedEvent {
                    txid: txid.clone(),
                    block_height,
                    block_hash,
                }));
            }
            if let Some(replaced_by) = info.get("replacedBy").and_then(Value::as_str) {
                events.push(WsEvent::TxReplaced(TxReplacedEvent {
                    txid: txid.clone(),
                    replaced_by: replaced_by.to_string(),
                }));
            }
        }
    }

    events
}

// ============================================================================
// Public WebSocket Client
// ============================================================================

/// Real-time async WebSocket client for Mempool.space.
///
/// Connects over `wss://` (using `rustls` + `webpki-roots` 1.0.x) or `ws://`,
/// speaks the Mempool.space JSON WebSocket protocol, maintains keepalive pings,
/// enforces bounded frame/message sizes, and optionally reconnects with bounded
/// exponential backoff while automatically re-sending active subscriptions.
pub struct MempoolWsClient {
    ws_url: String,
    config: WsConfig,
    state: Arc<RwLock<WsClientState>>,
    runtime: Arc<Mutex<Option<ConnectionRuntime>>>,
}

impl MempoolWsClient {
    /// Create a new WebSocket client for mainnet (`wss://mempool.space/api/v1/ws`).
    pub fn new() -> Self {
        Self::with_url(MAINNET_WS_URL)
    }

    /// Create a new WebSocket client for testnet3 (`wss://mempool.space/testnet/api/v1/ws`).
    pub fn testnet() -> Self {
        Self::with_url(TESTNET_WS_URL)
    }

    /// Create a new WebSocket client for testnet4 (`wss://mempool.space/testnet4/api/v1/ws`).
    pub fn testnet4() -> Self {
        Self::with_url(TESTNET4_WS_URL)
    }

    /// Create a new WebSocket client for signet (`wss://mempool.space/signet/api/v1/ws`).
    pub fn signet() -> Self {
        Self::with_url(SIGNET_WS_URL)
    }

    /// Create a new WebSocket client with a custom WebSocket URL and default [`WsConfig`].
    pub fn with_url(url: &str) -> Self {
        Self::with_config(url, WsConfig::default())
    }

    /// Create a new WebSocket client with a custom URL and explicit [`WsConfig`].
    pub fn with_config(url: &str, config: WsConfig) -> Self {
        let capacity = config.event_channel_capacity.max(1);
        Self {
            ws_url: url.to_string(),
            config,
            state: Arc::new(RwLock::new(WsClientState::with_capacity(capacity))),
            runtime: Arc::new(Mutex::new(None)),
        }
    }

    /// Get the WebSocket URL.
    pub fn url(&self) -> &str {
        &self.ws_url
    }

    /// Get the client's transport and reconnect configuration.
    pub fn config(&self) -> &WsConfig {
        &self.config
    }

    /// Connect to the Mempool.space WebSocket server and start receiving events.
    ///
    /// Establishes the TCP/TLS/WebSocket handshake synchronously before returning
    /// (returning an error honestly if the server is unreachable, the URL is
    /// invalid, TLS verification fails, or the handshake times out), transmits
    /// any currently configured [`WsSubscription`], and spawns the background
    /// reader/keepalive/reconnect loop.
    ///
    /// Calling `connect()` while already connected is a no-op and returns `Ok(())`.
    pub async fn connect(&self) -> Result<()> {
        let mut runtime_guard = self.runtime.lock().await;
        if let Some(existing) = runtime_guard.as_ref() {
            if !existing.task.is_finished() {
                return Ok(());
            }
            *runtime_guard = None;
        }

        let mut stream = match dial_websocket(&self.ws_url, &self.config).await {
            Ok(s) => s,
            Err(err) => {
                set_status(&self.state, WsConnectionStatus::Error).await;
                return Err(err);
            }
        };

        let mut sent = SentSubscriptions::default();
        let sub_snapshot = self.state.read().await.subscription.clone();
        if let Err(err) = send_subscriptions(
            &mut stream,
            &sub_snapshot,
            &mut sent,
            self.config.write_timeout,
        )
        .await
        {
            set_status(&self.state, WsConnectionStatus::Error).await;
            return Err(err);
        }

        set_status(&self.state, WsConnectionStatus::Connected).await;

        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let task = tokio::spawn(run_connection_loop(
            stream,
            sent,
            self.ws_url.clone(),
            self.config.clone(),
            Arc::clone(&self.state),
            cmd_rx,
        ));

        *runtime_guard = Some(ConnectionRuntime { cmd_tx, task });
        Ok(())
    }

    /// Gracefully disconnect from the WebSocket server and stop background tasks.
    ///
    /// Sends a WebSocket Close frame when connected, waits for the background
    /// loop to shut down cleanly, and transitions status to
    /// [`WsConnectionStatus::Disconnected`].
    pub async fn disconnect(&self) {
        let runtime = {
            let mut guard = self.runtime.lock().await;
            guard.take()
        };

        if let Some(rt) = runtime {
            let _ = rt.cmd_tx.send(WsCommand::Shutdown).await;
            let mut task = rt.task;
            if tokio::time::timeout(SHUTDOWN_JOIN_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }

        set_status(&self.state, WsConnectionStatus::Disconnected).await;
    }

    /// Check whether the client is currently connected.
    pub async fn is_connected(&self) -> bool {
        self.status().await == WsConnectionStatus::Connected
    }

    /// Request a full initial state snapshot from the server (`{"action":"init"}`).
    ///
    /// Returns [`MempoolError::WebSocketClosed`] if the client is not connected.
    pub async fn request_init(&self) -> Result<()> {
        self.send_command(WsCommand::SendInit).await
    }

    /// Send an application-level ping (`{"action":"ping"}`) to the server.
    ///
    /// Returns [`MempoolError::WebSocketClosed`] if the client is not connected.
    pub async fn send_ping(&self) -> Result<()> {
        self.send_command(WsCommand::SendPing).await
    }

    /// Subscribe to incoming [`WsEvent`]s.
    ///
    /// Call this before [`MempoolWsClient::connect`] to ensure you do not miss
    /// the initial `ConnectionStatus::Connected` event or the immediate snapshot
    /// returned by the server upon subscribing.
    pub async fn subscribe(&self) -> broadcast::Receiver<WsEvent> {
        self.state.read().await.subscribe()
    }

    /// Get current connection status.
    pub async fn status(&self) -> WsConnectionStatus {
        self.state.read().await.status
    }

    /// Update subscription configuration.
    ///
    /// If the client is currently connected, the updated subscription is also
    /// pushed immediately to the server.
    pub async fn set_subscription(&self, subscription: WsSubscription) {
        {
            let mut state = self.state.write().await;
            state.subscription = subscription;
        }
        self.notify_subscription_change().await;
    }

    /// Get current subscription.
    pub async fn get_subscription(&self) -> WsSubscription {
        self.state.read().await.subscription.clone()
    }

    /// Track an address for transactions.
    ///
    /// If connected, updates the server subscription immediately.
    pub async fn track_address(&self, address: impl Into<String>) {
        {
            let mut state = self.state.write().await;
            state.subscription.addresses.insert(address.into());
        }
        self.notify_subscription_change().await;
    }

    /// Untrack an address.
    ///
    /// If connected, updates the server subscription immediately.
    pub async fn untrack_address(&self, address: &str) {
        {
            let mut state = self.state.write().await;
            state.subscription.addresses.remove(address);
        }
        self.notify_subscription_change().await;
    }

    /// Track a transaction for confirmation or RBF replacement.
    ///
    /// If connected, updates the server subscription immediately.
    pub async fn track_transaction(&self, txid: impl Into<String>) {
        {
            let mut state = self.state.write().await;
            state.subscription.transactions.insert(txid.into());
        }
        self.notify_subscription_change().await;
    }

    /// Untrack a transaction.
    ///
    /// If connected, updates the server subscription immediately.
    pub async fn untrack_transaction(&self, txid: &str) {
        {
            let mut state = self.state.write().await;
            state.subscription.transactions.remove(txid);
        }
        self.notify_subscription_change().await;
    }

    /// Send a command to the active background task, returning
    /// [`MempoolError::WebSocketClosed`] if not connected.
    async fn send_command(&self, cmd: WsCommand) -> Result<()> {
        let tx = {
            let guard = self.runtime.lock().await;
            guard
                .as_ref()
                .filter(|rt| !rt.task.is_finished())
                .map(|rt| rt.cmd_tx.clone())
        };

        match tx {
            Some(cmd_tx) => cmd_tx
                .send(cmd)
                .await
                .map_err(|_| MempoolError::WebSocketClosed),
            None => Err(MempoolError::WebSocketClosed),
        }
    }

    /// Best-effort notification to the background task that subscriptions changed.
    async fn notify_subscription_change(&self) {
        let tx = {
            let guard = self.runtime.lock().await;
            guard
                .as_ref()
                .filter(|rt| !rt.task.is_finished())
                .map(|rt| rt.cmd_tx.clone())
        };

        if let Some(cmd_tx) = tx {
            let _ = cmd_tx.send(WsCommand::SyncSubscription).await;
        }
    }

    /// Simulate receiving a block event (for unit testing).
    #[cfg(test)]
    pub async fn simulate_block(&self, event: BlockEvent) {
        let state = self.state.read().await;
        state.broadcast(WsEvent::Block(event));
    }

    /// Simulate receiving a fee update (for unit testing).
    #[cfg(test)]
    pub async fn simulate_fees(&self, fees: FeeEstimates) {
        let state = self.state.read().await;
        state.broadcast(WsEvent::Fees(fees));
    }
}

impl Default for MempoolWsClient {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MempoolWsClient {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.runtime.try_lock() {
            if let Some(rt) = guard.take() {
                if rt.cmd_tx.try_send(WsCommand::Shutdown).is_err() {
                    rt.task.abort();
                }
            }
        }
    }
}

/// Builder for WebSocket subscriptions.
pub struct WsSubscriptionBuilder {
    subscription: WsSubscription,
}

impl WsSubscriptionBuilder {
    /// Create a new builder.
    pub fn new() -> Self {
        Self {
            subscription: WsSubscription::new(),
        }
    }

    /// Subscribe to new blocks.
    pub fn blocks(mut self) -> Self {
        self.subscription.blocks = true;
        self
    }

    /// Subscribe to mempool info.
    pub fn mempool_info(mut self) -> Self {
        self.subscription.mempool_info = true;
        self
    }

    /// Subscribe to projected mempool blocks.
    pub fn mempool_blocks(mut self) -> Self {
        self.subscription.mempool_blocks = true;
        self
    }

    /// Subscribe to fee updates.
    pub fn fees(mut self) -> Self {
        self.subscription.fees = true;
        self
    }

    /// Track an address.
    pub fn address(mut self, address: impl Into<String>) -> Self {
        self.subscription.addresses.insert(address.into());
        self
    }

    /// Track a transaction.
    pub fn transaction(mut self, txid: impl Into<String>) -> Self {
        self.subscription.transactions.insert(txid.into());
        self
    }

    /// Build the subscription.
    pub fn build(self) -> WsSubscription {
        self.subscription
    }
}

impl Default for WsSubscriptionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    /// Wait for the next broadcast event matching `pred` within `timeout`.
    async fn recv_matching<F>(
        rx: &mut broadcast::Receiver<WsEvent>,
        timeout: Duration,
        mut pred: F,
    ) -> WsEvent
    where
        F: FnMut(&WsEvent) -> bool,
    {
        tokio::time::timeout(timeout, async {
            loop {
                match rx.recv().await {
                    Ok(ev) if pred(&ev) => return ev,
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => {
                        panic!("event channel closed before expected event arrived")
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for expected WsEvent")
    }

    #[test]
    fn test_ws_urls_and_constructors() {
        assert_eq!(MAINNET_WS_URL, "wss://mempool.space/api/v1/ws");
        assert_eq!(TESTNET_WS_URL, "wss://mempool.space/testnet/api/v1/ws");
        assert_eq!(TESTNET4_WS_URL, "wss://mempool.space/testnet4/api/v1/ws");
        assert_eq!(SIGNET_WS_URL, "wss://mempool.space/signet/api/v1/ws");

        assert_eq!(MempoolWsClient::new().url(), MAINNET_WS_URL);
        assert_eq!(MempoolWsClient::testnet().url(), TESTNET_WS_URL);
        assert_eq!(MempoolWsClient::testnet4().url(), TESTNET4_WS_URL);
        assert_eq!(MempoolWsClient::signet().url(), SIGNET_WS_URL);

        assert!(parse_ws_endpoint(MAINNET_WS_URL).is_ok());
        assert!(parse_ws_endpoint(TESTNET_WS_URL).is_ok());
        assert!(parse_ws_endpoint(TESTNET4_WS_URL).is_ok());
        assert!(parse_ws_endpoint(SIGNET_WS_URL).is_ok());
        assert!(parse_ws_endpoint("http://mempool.space").is_err());
        assert!(parse_ws_endpoint("").is_err());
    }

    #[test]
    fn test_ws_subscription() {
        let sub = WsSubscription::new()
            .with_blocks()
            .with_fees()
            .with_mempool_blocks()
            .track_address("addr1");

        assert!(sub.blocks);
        assert!(sub.fees);
        assert!(sub.mempool_blocks);
        assert!(!sub.mempool_info);
        assert!(sub.addresses.contains("addr1"));
        assert!(sub.has_subscriptions());
    }

    #[test]
    fn test_ws_subscription_builder() {
        let sub = WsSubscriptionBuilder::new()
            .blocks()
            .fees()
            .mempool_info()
            .mempool_blocks()
            .address("addr1")
            .transaction("txid1")
            .build();

        assert!(sub.blocks);
        assert!(sub.fees);
        assert!(sub.mempool_info);
        assert!(sub.mempool_blocks);
        assert!(sub.addresses.contains("addr1"));
        assert!(sub.transactions.contains("txid1"));
    }

    #[test]
    fn test_ws_connection_status() {
        assert_eq!(WsConnectionStatus::Connected, WsConnectionStatus::Connected);
        assert_ne!(
            WsConnectionStatus::Connected,
            WsConnectionStatus::Disconnected
        );
    }

    #[test]
    fn test_block_event() {
        let event = BlockEvent {
            height: 800000,
            hash: "abc123".to_string(),
            timestamp: 1234567890,
            tx_count: 1000,
            size: 1000000,
            weight: 4000000,
            total_fees: 50000000,
            median_fee: 10.5,
        };

        assert_eq!(event.height, 800000);
        assert_eq!(event.tx_count, 1000);
    }

    #[test]
    fn test_parse_recorded_mempool_frames() {
        let tracked_addr = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let tracked_tx = "a".repeat(64);
        let mut addrs = HashSet::new();
        addrs.insert(tracked_addr.to_string());
        let mut txs = HashSet::new();
        txs.insert(tracked_tx.clone());
        let mut last_block = None;

        // Combined initial response frame matching real Mempool.space WS format
        let recorded = json!({
            "blocks": [
                {
                    "id": "00000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7",
                    "height": 885000,
                    "timestamp": 1740000000u64,
                    "tx_count": 3120,
                    "size": 1650432,
                    "weight": 3993210,
                    "extras": {
                        "totalFees": 18450200u64,
                        "medianFee": 4.25
                    }
                }
            ],
            "fees": {
                "fastestFee": 5.5,
                "halfHourFee": 3.2,
                "hourFee": 2.0,
                "economyFee": 1.0,
                "minimumFee": 0.5
            },
            "mempoolInfo": {
                "loaded": true,
                "size": 14500,
                "bytes": 9200100,
                "usage": 48120000,
                "total_fee": 0.42500000
            },
            "mempool-blocks": [
                {
                    "blockSize": 1523000,
                    "blockVSize": 998420.5,
                    "nTx": 2410,
                    "medianFee": 5.2,
                    "totalFees": 6120000,
                    "feeRange": [3.0, 5.2, 12.5, 40.0]
                }
            ],
            "address-transactions": [
                {
                    "txid": "b".repeat(64),
                    "vin": [
                        {
                            "prevout": {
                                "scriptpubkey_address": tracked_addr,
                                "value": 50000
                            }
                        }
                    ],
                    "vout": [
                        {
                            "scriptpubkey_address": tracked_addr,
                            "value": 120000
                        },
                        {
                            "scriptpubkey_address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                            "value": 10000
                        }
                    ],
                    "status": { "confirmed": false }
                }
            ],
            "txConfirmed": tracked_tx,
            "txReplaced": { "txid": "c".repeat(64) }
        })
        .to_string();

        let events = parse_server_message(&recorded, &addrs, &txs, &mut last_block);

        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::Block(b)
                if b.height == 885000
                    && b.total_fees == 18_450_200
                    && (b.median_fee - 4.25).abs() < 1e-6
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::Fees(f)
                if f.fastest_fee == 6
                    && f.half_hour_fee == 4
                    && f.hour_fee == 2
                    && f.economy_fee == 1
                    && f.minimum_fee == 1
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::MempoolInfo(m)
                if m.count == 14500
                    && m.vsize == 9_200_100
                    && m.usage == 48_120_000
                    && m.total_fee == 42_500_000
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::MempoolBlocks(bs)
                if bs.len() == 1 && bs[0].n_tx == 2410 && bs[0].total_fees == 6_120_000
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::AddressTx(tx)
                if tx.address == tracked_addr && tx.value == 70_000 && !tx.confirmed
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::TxConfirmed(c)
                if c.txid == tracked_tx && c.block_height == 885000 && !c.block_hash.is_empty()
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::TxReplaced(r)
                if r.txid == tracked_tx && r.replaced_by == "c".repeat(64)
        )));

        // Also verify `block-transactions` (confirmed single-address tx)
        let block_tx_frame = json!({
            "block-transactions": [{
                "txid": "e".repeat(64),
                "vin": [{
                    "prevout": {
                        "scriptpubkey_address": tracked_addr,
                        "value": 90000
                    }
                }],
                "vout": [{
                    "scriptpubkey_address": tracked_addr,
                    "value": 10000
                }],
                "status": { "confirmed": true, "block_height": 885001 }
            }]
        })
        .to_string();
        let confirmed_events = parse_server_message(&block_tx_frame, &addrs, &txs, &mut last_block);
        assert!(confirmed_events.iter().any(|e| matches!(
            e,
            WsEvent::AddressTx(tx)
                if tx.address == tracked_addr && tx.value == -80_000 && tx.confirmed
        )));
    }

    #[test]
    fn test_parse_multi_address_and_tracked_txs() {
        let mut last_block = Some((900001, "0000blockhash".to_string()));
        let txid1 = "1".repeat(64);
        let txid2 = "2".repeat(64);
        let repl = "3".repeat(64);
        let frame = json!({
            "multi-address-transactions": {
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": {
                    "mempool": [],
                    "confirmed": [
                        {
                            "txid": txid1,
                            "vin": [],
                            "vout": [
                                { "scriptpubkey_address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "value": 25000 }
                            ]
                        }
                    ],
                    "removed": []
                }
            },
            "tracked-txs": {
                (txid1.clone()): { "confirmed": true },
                (txid2.clone()): { "replacedBy": repl.clone(), "confirmed": false }
            }
        })
        .to_string();

        let events =
            parse_server_message(&frame, &HashSet::new(), &HashSet::new(), &mut last_block);

        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::AddressTx(tx)
                if tx.address == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
                    && tx.value == 25_000
                    && tx.confirmed
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::TxConfirmed(c) if c.txid == txid1 && c.block_height == 900001
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            WsEvent::TxReplaced(r) if r.txid == txid2 && r.replaced_by == repl
        )));
    }

    #[test]
    fn test_parse_malformed_and_hostile_json_no_panic() {
        let mut last_block = None;
        let addrs = HashSet::new();
        let txs = HashSet::new();

        for payload in [
            "",
            "{not valid json",
            "null",
            "[1, 2, 3]",
            "\"just a string\"",
            r#"{"block": "not-an-object", "fees": 42, "mempoolInfo": [], "blocks": [null, {}]}"#,
            r#"{"fees": {"fastestFee": -5, "halfHourFee": 1e308, "hourFee": "bad", "economyFee": 1, "minimumFee": 1}}"#,
            r#"{"mempoolInfo": {"size": 1, "bytes": 2, "total_fee": 1e308}}"#,
            r#"{"address-transactions": [null, {}, {"txid": "abc", "vin": [{}], "vout": [{"value": 18446744073709551615, "scriptpubkey_address": "a"}]}]}"#,
            r#"{"pong": true}"#,
        ] {
            let _ = parse_server_message(payload, &addrs, &txs, &mut last_block);
        }
    }

    #[tokio::test]
    async fn test_offline_ws_connect_subscribe_parse_and_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();

            let mut received_cmds = Vec::new();
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Text(txt) => {
                        let v: Value = serde_json::from_str(txt.as_str()).unwrap();
                        received_cmds.push(v.clone());

                        if v.get("action").and_then(Value::as_str) == Some("want") {
                            let response = json!({
                                "blocks": [{
                                    "id": "00000000000000000002feedbeef000000000000000000000000000000000001",
                                    "height": 890123,
                                    "timestamp": 1741000000u64,
                                    "tx_count": 2100,
                                    "size": 1400000,
                                    "weight": 3990000,
                                    "extras": { "totalFees": 9500000, "medianFee": 3.5 }
                                }],
                                "fees": {
                                    "fastestFee": 4.2,
                                    "halfHourFee": 3.0,
                                    "hourFee": 2.0,
                                    "economyFee": 1.0,
                                    "minimumFee": 0.5
                                },
                                "mempoolInfo": {
                                    "size": 8000,
                                    "bytes": 4200000,
                                    "usage": 19000000,
                                    "total_fee": 0.15
                                },
                                "mempool-blocks": [{
                                    "blockSize": 1200000,
                                    "blockVSize": 950000.0,
                                    "nTx": 1800,
                                    "medianFee": 4.0,
                                    "totalFees": 3800000,
                                    "feeRange": [2.0, 4.0, 10.0]
                                }]
                            });
                            ws.send(Message::text(response.to_string())).await.unwrap();
                        } else if v.get("action").and_then(Value::as_str) == Some("init") {
                            let init_resp = json!({
                                "block": {
                                    "id": "00000000000000000002feedbeef000000000000000000000000000000000002",
                                    "height": 890124,
                                    "timestamp": 1741000600u64,
                                    "tx_count": 1500,
                                    "size": 1100000,
                                    "weight": 3500000,
                                    "extras": { "totalFees": 5000000, "medianFee": 2.1 }
                                }
                            });
                            ws.send(Message::text(init_resp.to_string())).await.unwrap();
                        } else if v.get("action").and_then(Value::as_str) == Some("ping") {
                            ws.send(Message::text(r#"{"pong":true}"#)).await.unwrap();
                        }
                    }
                    Message::Ping(p) => {
                        ws.send(Message::Pong(p)).await.unwrap();
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            received_cmds
        });

        let config = WsConfig::new()
            .with_auto_reconnect(false)
            .with_ping_interval(Duration::from_secs(60));
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        client
            .set_subscription(
                WsSubscription::new()
                    .with_blocks()
                    .with_fees()
                    .with_mempool_info()
                    .with_mempool_blocks()
                    .track_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            )
            .await;

        let mut rx = client.subscribe().await;
        assert_eq!(client.status().await, WsConnectionStatus::Disconnected);

        client.connect().await.unwrap();
        assert_eq!(client.status().await, WsConnectionStatus::Connected);

        let connected = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(e, WsEvent::ConnectionStatus(WsConnectionStatus::Connected))
        })
        .await;
        assert!(matches!(
            connected,
            WsEvent::ConnectionStatus(WsConnectionStatus::Connected)
        ));

        let block_ev = recv_matching(
            &mut rx,
            Duration::from_secs(2),
            |e| matches!(e, WsEvent::Block(b) if b.height == 890123),
        )
        .await;
        assert!(matches!(block_ev, WsEvent::Block(b) if b.height == 890123));

        let fees_ev = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(e, WsEvent::Fees(_))
        })
        .await;
        assert!(matches!(fees_ev, WsEvent::Fees(f) if f.fastest_fee == 5 && f.minimum_fee == 1));

        let info_ev = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(e, WsEvent::MempoolInfo(_))
        })
        .await;
        assert!(matches!(
            info_ev,
            WsEvent::MempoolInfo(m) if m.count == 8000 && m.total_fee == 15_000_000
        ));

        let mb_ev = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(e, WsEvent::MempoolBlocks(_))
        })
        .await;
        assert!(matches!(mb_ev, WsEvent::MempoolBlocks(b) if b.len() == 1));

        // Test explicit `init` and `ping`
        client.send_ping().await.unwrap();
        client.request_init().await.unwrap();

        let next_block = recv_matching(
            &mut rx,
            Duration::from_secs(2),
            |e| matches!(e, WsEvent::Block(b) if b.height == 890124),
        )
        .await;
        assert!(matches!(next_block, WsEvent::Block(b) if b.height == 890124));

        client.disconnect().await;
        assert_eq!(client.status().await, WsConnectionStatus::Disconnected);
        assert!(matches!(
            client.request_init().await,
            Err(MempoolError::WebSocketClosed)
        ));

        let cmds = server_task.await.unwrap();
        assert!(cmds.iter().any(|v| v["action"] == "want"));
        assert!(cmds
            .iter()
            .any(|v| v["track-address"] == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(cmds.iter().any(|v| v["action"] == "init"));
        assert!(cmds.iter().any(|v| v["action"] == "ping"));
    }

    #[tokio::test]
    async fn test_offline_ws_reconnect_resends_subscriptions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let conn_clone = Arc::clone(&connections);
        let tracked_tx = "d".repeat(64);
        let tracked_tx_srv = tracked_tx.clone();

        let server_task = tokio::spawn(async move {
            // Connection #1: verify initial subscription, send one frame, then drop abruptly
            let (tcp1, _) = listener.accept().await.unwrap();
            conn_clone.fetch_add(1, Ordering::SeqCst);
            let mut ws1 = tokio_tungstenite::accept_async(tcp1).await.unwrap();
            let mut saw_want_1 = false;
            let mut saw_tx_1 = false;
            while let Some(Ok(Message::Text(txt))) = ws1.next().await {
                let v: Value = serde_json::from_str(txt.as_str()).unwrap();
                if v.get("action").and_then(Value::as_str) == Some("want") {
                    saw_want_1 = true;
                }
                if v.get("track-tx").and_then(Value::as_str) == Some(tracked_tx_srv.as_str()) {
                    saw_tx_1 = true;
                }
                if saw_want_1 && saw_tx_1 {
                    let _ = ws1.send(Message::Close(None)).await;
                    break;
                }
            }
            drop(ws1);

            // Connection #2: client must reconnect and re-send BOTH `want` and `track-tx`
            let (tcp2, _) = listener.accept().await.unwrap();
            conn_clone.fetch_add(1, Ordering::SeqCst);
            let mut ws2 = tokio_tungstenite::accept_async(tcp2).await.unwrap();
            let mut saw_want_2 = false;
            let mut saw_tx_2 = false;
            while let Some(Ok(msg)) = ws2.next().await {
                match msg {
                    Message::Text(txt) => {
                        let v: Value = serde_json::from_str(txt.as_str()).unwrap();
                        if v.get("action").and_then(Value::as_str) == Some("want") {
                            saw_want_2 = true;
                        }
                        if v.get("track-tx").and_then(Value::as_str)
                            == Some(tracked_tx_srv.as_str())
                        {
                            saw_tx_2 = true;
                        }
                        if saw_want_2 && saw_tx_2 {
                            let resp = json!({
                                "block": {
                                    "id": "00000000000000000003reconnected",
                                    "height": 900000,
                                    "timestamp": 1742000000u64,
                                    "tx_count": 500,
                                    "size": 500000,
                                    "weight": 1500000
                                },
                                "txConfirmed": tracked_tx_srv
                            });
                            ws2.send(Message::text(resp.to_string())).await.unwrap();
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            (saw_want_1 && saw_tx_1, saw_want_2 && saw_tx_2)
        });

        let config = WsConfig::new()
            .with_auto_reconnect(true)
            .with_reconnect_backoff(Duration::from_millis(50), Duration::from_millis(200))
            .with_max_reconnect_attempts(Some(5))
            .with_ping_interval(Duration::ZERO);
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        client
            .set_subscription(
                WsSubscription::new()
                    .with_blocks()
                    .track_transaction(tracked_tx.clone()),
            )
            .await;

        let mut rx = client.subscribe().await;
        client.connect().await.unwrap();

        // Expect Reconnecting transition after server closes connection #1
        let _ = recv_matching(&mut rx, Duration::from_secs(3), |e| {
            matches!(
                e,
                WsEvent::ConnectionStatus(WsConnectionStatus::Reconnecting)
            )
        })
        .await;

        // Expect TxConfirmed pushed after connection #2 re-sent subscriptions
        let confirmed = recv_matching(&mut rx, Duration::from_secs(3), |e| {
            matches!(e, WsEvent::TxConfirmed(c) if c.txid == tracked_tx && c.block_height == 900000)
        })
        .await;
        assert!(matches!(confirmed, WsEvent::TxConfirmed(_)));

        client.disconnect().await;

        let (conn1_ok, conn2_ok) = server_task.await.unwrap();
        assert!(conn1_ok, "initial connection must send subscriptions");
        assert!(conn2_ok, "reconnected session must re-send subscriptions");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_offline_ws_rejects_oversized_frame_and_handles_malformed_json() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            // Wait for client's subscription frame
            let _ = ws.next().await;

            // 1. Send malformed JSON first — client must NOT panic or disconnect
            ws.send(Message::text("{this is not valid json!!!"))
                .await
                .unwrap();

            // 2. Send a valid small fee frame — proves client stayed healthy after bad JSON
            ws.send(Message::text(
                r#"{"fees":{"fastestFee":7,"halfHourFee":5,"hourFee":3,"economyFee":2,"minimumFee":1}}"#,
            ))
            .await
            .unwrap();

            // 3. Send an oversized frame exceeding client's 256-byte cap
            let huge_payload = format!(r#"{{"padding":"{}"}}"#, "x".repeat(4096));
            let _ = ws.send(Message::text(huge_payload)).await;

            // Keep socket briefly alive so client observes the oversized frame error
            let _ = tokio::time::timeout(Duration::from_secs(1), ws.next()).await;
        });

        let config = WsConfig::new()
            .with_auto_reconnect(false)
            .with_max_message_size(256)
            .with_max_frame_size(256)
            .with_ping_interval(Duration::ZERO);
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        client
            .set_subscription(WsSubscription::new().with_fees())
            .await;

        let mut rx = client.subscribe().await;
        client.connect().await.unwrap();

        // Client survives malformed JSON and still delivers the valid fees frame
        let fees = recv_matching(
            &mut rx,
            Duration::from_secs(2),
            |e| matches!(e, WsEvent::Fees(f) if f.fastest_fee == 7),
        )
        .await;
        assert!(matches!(fees, WsEvent::Fees(f) if f.fastest_fee == 7));

        // Oversized frame triggers ConnectionStatus::Error without panicking
        let err_status = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(e, WsEvent::ConnectionStatus(WsConnectionStatus::Error))
        })
        .await;
        assert!(matches!(
            err_status,
            WsEvent::ConnectionStatus(WsConnectionStatus::Error)
        ));
        assert_eq!(client.status().await, WsConnectionStatus::Error);

        client.disconnect().await;
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_offline_ws_connect_unreachable_fails_honestly() {
        // Bind and immediately drop a listener to get a guaranteed-unused local port
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let config = WsConfig::new()
            .with_connect_timeout(Duration::from_secs(2))
            .with_auto_reconnect(false);
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);

        let err = client.connect().await.unwrap_err();
        assert!(matches!(err, MempoolError::WebSocketError(_)));
        assert_eq!(client.status().await, WsConnectionStatus::Error);
    }

    #[tokio::test]
    async fn test_offline_ws_ping_pong_timeout_triggers_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            // Accept handshake, read subscription, then intentionally never answer pings
            let _ = ws.next().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let config = WsConfig::new()
            .with_auto_reconnect(false)
            .with_ping_interval(Duration::from_millis(80))
            .with_pong_timeout(Duration::from_millis(120));
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        client
            .set_subscription(WsSubscription::new().with_blocks())
            .await;

        let mut rx = client.subscribe().await;
        client.connect().await.unwrap();

        let status = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(e, WsEvent::ConnectionStatus(WsConnectionStatus::Error))
        })
        .await;
        assert!(matches!(
            status,
            WsEvent::ConnectionStatus(WsConnectionStatus::Error)
        ));
        client.disconnect().await;
    }

    #[tokio::test]
    async fn test_offline_ws_live_subscription_updates_and_server_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cmd_seen_tx, mut cmd_seen_rx) = mpsc::channel::<Value>(16);

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();

            // Send a server-initiated WS Ping and require Pong reply
            ws.send(Message::Ping(vec![1u8, 2, 3, 4].into()))
                .await
                .unwrap();

            let mut saw_pong = false;
            let mut cmds = Vec::new();
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Pong(p) if p.as_ref() == [1u8, 2, 3, 4] => {
                        saw_pong = true;
                    }
                    Message::Text(txt) => {
                        let v: Value = serde_json::from_str(txt.as_str()).unwrap();
                        cmds.push(v.clone());
                        let _ = cmd_seen_tx.send(v).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            (saw_pong, cmds)
        });

        let config = WsConfig::new()
            .with_auto_reconnect(false)
            .with_ping_interval(Duration::ZERO);
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        client.connect().await.unwrap();

        // Transition 0 -> 1 address: sends `track-address`
        client
            .track_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
            .await;
        let msg1 = tokio::time::timeout(Duration::from_secs(2), cmd_seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg1["track-address"], "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");

        // Transition 1 -> 2 addresses: clears `track-address` and sends `track-addresses`
        client
            .track_address("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")
            .await;
        let msg2 = tokio::time::timeout(Duration::from_secs(2), cmd_seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let msg3 = tokio::time::timeout(Duration::from_secs(2), cmd_seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg2["track-address"], "stop");
        assert!(msg3["track-addresses"].is_array());
        assert_eq!(msg3["track-addresses"].as_array().unwrap().len(), 2);

        // Transition 2 -> 0 addresses: clears `track-addresses`
        client.set_subscription(WsSubscription::new()).await;
        let msg4 = tokio::time::timeout(Duration::from_secs(2), cmd_seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg4["track-addresses"], json!([]));

        client.disconnect().await;

        let (saw_pong, cmds) = server_task.await.unwrap();
        assert!(
            saw_pong,
            "client must answer server Ping with matching Pong"
        );
        assert_eq!(cmds.len(), 4);
    }

    #[tokio::test]
    async fn test_offline_ws_disconnect_interrupts_backoff_and_max_attempts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _server = tokio::spawn(async move {
            // Accept first connection then close immediately and drop listener so reconnect fails
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.send(Message::Close(None)).await;
            drop(ws);
            drop(listener);
        });

        // Large backoff (30s) — disconnect() must interrupt immediately (< 1s)
        let config = WsConfig::new()
            .with_auto_reconnect(true)
            .with_reconnect_backoff(Duration::from_secs(30), Duration::from_secs(60))
            .with_ping_interval(Duration::ZERO);
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        let mut rx = client.subscribe().await;
        client.connect().await.unwrap();

        let _ = recv_matching(&mut rx, Duration::from_secs(2), |e| {
            matches!(
                e,
                WsEvent::ConnectionStatus(WsConnectionStatus::Reconnecting)
            )
        })
        .await;

        let start = Instant::now();
        client.disconnect().await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "disconnect() must interrupt backoff sleep promptly"
        );
        assert_eq!(client.status().await, WsConnectionStatus::Disconnected);
    }

    #[tokio::test]
    async fn test_offline_ws_max_reconnect_attempts_stops_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.send(Message::Close(None)).await;
            drop(ws);
            drop(listener);
        });

        let config = WsConfig::new()
            .with_auto_reconnect(true)
            .with_connect_timeout(Duration::from_millis(500))
            .with_reconnect_backoff(Duration::from_millis(20), Duration::from_millis(40))
            .with_max_reconnect_attempts(Some(2))
            .with_ping_interval(Duration::ZERO);
        let client = MempoolWsClient::with_config(&format!("ws://{addr}"), config);
        let mut rx = client.subscribe().await;
        client.connect().await.unwrap();

        // After 2 failed reconnect attempts, status must transition to Disconnected
        let final_status = recv_matching(&mut rx, Duration::from_secs(3), |e| {
            matches!(
                e,
                WsEvent::ConnectionStatus(WsConnectionStatus::Disconnected)
            )
        })
        .await;
        assert!(matches!(
            final_status,
            WsEvent::ConnectionStatus(WsConnectionStatus::Disconnected)
        ));
        assert_eq!(client.status().await, WsConnectionStatus::Disconnected);
    }

    #[tokio::test]
    #[ignore = "Requires live network access to wss://mempool.space/api/v1/ws"]
    async fn test_live_mempool_space_websocket() {
        let config = WsConfig::new()
            .with_connect_timeout(Duration::from_secs(15))
            .with_auto_reconnect(false);
        let client = MempoolWsClient::with_config(MAINNET_WS_URL, config);
        client
            .set_subscription(
                WsSubscription::new()
                    .with_blocks()
                    .with_fees()
                    .with_mempool_info()
                    .with_mempool_blocks(),
            )
            .await;

        let mut rx = client.subscribe().await;
        client
            .connect()
            .await
            .expect("connect to wss://mempool.space");

        let mut got_block = false;
        let mut got_fees = false;
        let mut got_mempool_info = false;
        let mut got_mempool_blocks = false;
        let deadline = Instant::now() + Duration::from_secs(15);

        while !(got_block && got_fees && got_mempool_info && got_mempool_blocks)
            && Instant::now() < deadline
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(WsEvent::Block(b))) => {
                    assert!(b.height > 800_000);
                    assert_eq!(b.hash.len(), 64);
                    got_block = true;
                }
                Ok(Ok(WsEvent::Fees(f))) => {
                    assert!(f.fastest_fee >= f.minimum_fee);
                    got_fees = true;
                }
                Ok(Ok(WsEvent::MempoolInfo(info))) => {
                    assert!(info.usage > 0 || info.count == 0);
                    got_mempool_info = true;
                }
                Ok(Ok(WsEvent::MempoolBlocks(blocks))) => {
                    got_mempool_blocks = !blocks.is_empty();
                }
                Ok(Ok(_)) => {}
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(broadcast::error::RecvError::Closed)) => break,
                Err(_) => break,
            }
        }

        client.disconnect().await;
        assert!(got_block, "expected at least one live Block event");
        assert!(got_fees, "expected at least one live Fees event");
        assert!(
            got_mempool_info,
            "expected at least one live MempoolInfo event"
        );
        assert!(
            got_mempool_blocks,
            "expected at least one live MempoolBlocks event"
        );
    }
}
