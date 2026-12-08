//! Transport layer for Electrum protocol communication.
//!
//! Handles TCP and TLS connections with JSON-RPC framing, bounded response
//! reads, timeouts on both reads and writes, strict JSON-RPC ID matching, and
//! connection-level demultiplexing so responses and server-initiated
//! notifications can be interleaved safely on a single connection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig as RustlsConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{ElectrumError, Result};
use crate::pinning::{CertPinStore, PinningVerifier};
use crate::types::ClientConfig;

/// Maximum response line size (16 MiB) to prevent OOM DoS from malicious servers.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum number of concurrent in-flight JSON-RPC requests per connection.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1024;

/// Capacity of the bounded server notification broadcast channel.
pub const NOTIFICATION_CHANNEL_CAPACITY: usize = 1024;

/// Maximum number of recently timed-out/cancelled request IDs remembered so
/// late responses for them can be discarded cleanly.
const MAX_STALE_IDS: usize = 1024;

/// Server-initiated JSON-RPC notification or transport lifecycle event.
#[derive(Debug, Clone)]
pub enum TransportEvent {
    /// A JSON-RPC notification from the server (`method` present, no request `id`).
    Notification {
        /// JSON-RPC method name (e.g. `"blockchain.scripthash.subscribe"`).
        method: String,
        /// Notification parameters.
        params: Vec<serde_json::Value>,
    },
    /// The underlying connection closed or encountered a fatal framing error.
    Disconnected(String),
}

/// Dummy certificate verifier that accepts any certificate (INSECURE).
#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crate::pinning::ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// JSON-RPC request structure.
#[derive(Debug, Serialize)]
pub struct JsonRpcRequest<'a> {
    /// JSON-RPC version (always "2.0")
    pub jsonrpc: &'static str,
    /// Request ID for matching responses
    pub id: u64,
    /// Method name to call
    pub method: &'a str,
    /// Method parameters
    pub params: Vec<serde_json::Value>,
}

impl<'a> JsonRpcRequest<'a> {
    /// Create a new JSON-RPC request.
    pub fn new(id: u64, method: &'a str, params: Vec<serde_json::Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            method,
            params,
        }
    }
}

/// JSON-RPC response structure.
#[derive(Debug, Deserialize)]
pub struct JsonRpcResponse {
    /// JSON-RPC version
    #[serde(default)]
    pub jsonrpc: String,
    /// Response ID matching request
    pub id: Option<u64>,
    /// Result value (if successful)
    pub result: Option<serde_json::Value>,
    /// Error (if failed)
    pub error: Option<JsonRpcError>,
}

/// JSON-RPC error structure.
#[derive(Debug, Deserialize)]
pub struct JsonRpcError {
    /// Error code
    pub code: i32,
    /// Error message
    pub message: String,
}

/// Incoming JSON-RPC object that may be either a response or a notification.
#[derive(Debug, Deserialize)]
struct IncomingObject {
    #[allow(dead_code)]
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Option<serde_json::Value>,
    #[serde(default)]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<JsonRpcError>,
}

/// Read a single newline-delimited JSON-RPC line up to `max_bytes`.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String> {
    let mut buf = Vec::new();

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(ElectrumError::Disconnected);
            }
            break;
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let take = newline_pos.saturating_add(1);
            if buf.len().saturating_add(take) > max_bytes {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Response exceeds maximum size of {} bytes",
                    max_bytes
                )));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len().saturating_add(len) > max_bytes {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Response exceeds maximum size of {} bytes",
                    max_bytes
                )));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }

    String::from_utf8(buf)
        .map_err(|e| ElectrumError::InvalidResponse(format!("Invalid UTF-8 response: {}", e)))
}

/// Read half of an Electrum connection.
enum ConnectionReader {
    Tcp(BufReader<tokio::net::tcp::OwnedReadHalf>),
    Tls(Box<BufReader<tokio::io::ReadHalf<TlsStream<TcpStream>>>>),
}

impl ConnectionReader {
    async fn read_line_bounded(&mut self, max_bytes: usize) -> Result<String> {
        match self {
            ConnectionReader::Tcp(reader) => read_bounded_line(reader, max_bytes).await,
            ConnectionReader::Tls(reader) => read_bounded_line(reader.as_mut(), max_bytes).await,
        }
    }
}

/// Write half of an Electrum connection.
enum ConnectionWriter {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    Tls(Box<tokio::io::WriteHalf<TlsStream<TcpStream>>>),
}

impl ConnectionWriter {
    async fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        match self {
            ConnectionWriter::Tcp(writer) => {
                writer.write_all(line).await?;
                writer.flush().await
            }
            ConnectionWriter::Tls(writer) => {
                writer.write_all(line).await?;
                writer.flush().await
            }
        }
    }
}

/// Split TCP or TLS stream.
type SplitConnection = (ConnectionReader, ConnectionWriter);

/// Terminal close reason for the background reader task.
#[derive(Debug, Clone)]
enum ClosedReason {
    Disconnected,
    InvalidResponse(String),
    Io(String),
}

impl ClosedReason {
    fn to_error(&self) -> ElectrumError {
        match self {
            ClosedReason::Disconnected | ClosedReason::Io(_) => ElectrumError::Disconnected,
            ClosedReason::InvalidResponse(msg) => ElectrumError::InvalidResponse(msg.clone()),
        }
    }

    fn summary(&self) -> String {
        match self {
            ClosedReason::Disconnected => "Server closed connection".to_string(),
            ClosedReason::InvalidResponse(msg) => msg.clone(),
            ClosedReason::Io(msg) => msg.clone(),
        }
    }
}

struct BatchPending {
    token: u64,
    expected_ids: HashSet<u64>,
    tx: oneshot::Sender<Result<Vec<JsonRpcResponse>>>,
}

struct PendingState {
    single: HashMap<u64, oneshot::Sender<Result<serde_json::Value>>>,
    batches: VecDeque<BatchPending>,
    stale_ids: HashSet<u64>,
    stale_order: VecDeque<u64>,
    closed: Option<ClosedReason>,
}

impl PendingState {
    fn new() -> Self {
        Self {
            single: HashMap::new(),
            batches: VecDeque::new(),
            stale_ids: HashSet::new(),
            stale_order: VecDeque::new(),
            closed: None,
        }
    }

    fn in_flight_count(&self) -> usize {
        self.single.len().saturating_add(self.batches.len())
    }

    fn has_active_id(&self, id: u64) -> bool {
        self.single.contains_key(&id) || self.batches.iter().any(|b| b.expected_ids.contains(&id))
    }

    fn record_stale_id(&mut self, id: u64) {
        if self.stale_ids.insert(id) {
            self.stale_order.push_back(id);
            while self.stale_order.len() > MAX_STALE_IDS {
                if let Some(oldest) = self.stale_order.pop_front() {
                    self.stale_ids.remove(&oldest);
                }
            }
        }
    }
}

/// Shared state between `Transport` callers and its background reader task.
struct DemuxState {
    pending: StdMutex<PendingState>,
    max_in_flight: AtomicUsize,
    max_response_bytes: AtomicUsize,
    connected: AtomicBool,
    next_batch_token: AtomicU64,
    event_tx: broadcast::Sender<TransportEvent>,
}

impl DemuxState {
    fn new(event_tx: broadcast::Sender<TransportEvent>) -> Self {
        Self {
            pending: StdMutex::new(PendingState::new()),
            max_in_flight: AtomicUsize::new(DEFAULT_MAX_IN_FLIGHT),
            max_response_bytes: AtomicUsize::new(MAX_RESPONSE_BYTES),
            connected: AtomicBool::new(true),
            next_batch_token: AtomicU64::new(1),
            event_tx,
        }
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, PendingState> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register_single(
        self: &Arc<Self>,
        id: u64,
        tx: oneshot::Sender<Result<serde_json::Value>>,
    ) -> Result<SingleGuard> {
        let mut p = self.lock_pending();
        if let Some(reason) = &p.closed {
            return Err(reason.to_error());
        }
        let limit = self.max_in_flight.load(Ordering::Relaxed);
        if p.in_flight_count() >= limit {
            return Err(ElectrumError::TooManyInFlight(limit));
        }
        if p.has_active_id(id) {
            return Err(ElectrumError::InvalidResponse(format!(
                "Duplicate in-flight request id {}",
                id
            )));
        }
        // Clear any old stale marker if caller reuses an id later
        p.stale_ids.remove(&id);
        p.single.insert(id, tx);
        Ok(SingleGuard {
            state: Arc::clone(self),
            id,
            armed: true,
        })
    }

    fn register_batch(
        self: &Arc<Self>,
        expected_ids: HashSet<u64>,
        tx: oneshot::Sender<Result<Vec<JsonRpcResponse>>>,
    ) -> Result<BatchGuard> {
        let mut p = self.lock_pending();
        if let Some(reason) = &p.closed {
            return Err(reason.to_error());
        }
        let limit = self.max_in_flight.load(Ordering::Relaxed);
        if p.in_flight_count() >= limit {
            return Err(ElectrumError::TooManyInFlight(limit));
        }
        for &id in &expected_ids {
            if p.has_active_id(id) {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Duplicate in-flight request id {}",
                    id
                )));
            }
        }
        let token = self.next_batch_token.fetch_add(1, Ordering::Relaxed);
        p.batches.push_back(BatchPending {
            token,
            expected_ids,
            tx,
        });
        Ok(BatchGuard {
            state: Arc::clone(self),
            token,
            armed: true,
        })
    }

    fn closed_error(&self) -> ElectrumError {
        let p = self.lock_pending();
        p.closed
            .as_ref()
            .map(ClosedReason::to_error)
            .unwrap_or(ElectrumError::Disconnected)
    }

    fn fail_all(&self, reason: ClosedReason) {
        self.connected.store(false, Ordering::SeqCst);
        let (singles, batches) = {
            let mut p = self.lock_pending();
            if p.closed.is_none() {
                p.closed = Some(reason.clone());
            }
            let singles: Vec<_> = p.single.drain().collect();
            let batches: Vec<_> = p.batches.drain(..).collect();
            (singles, batches)
        };

        for (_, tx) in singles {
            let _ = tx.send(Err(reason.to_error()));
        }
        for batch in batches {
            let _ = batch.tx.send(Err(reason.to_error()));
        }

        let _ = self
            .event_tx
            .send(TransportEvent::Disconnected(reason.summary()));
    }
}

struct SingleGuard {
    state: Arc<DemuxState>,
    id: u64,
    armed: bool,
}

impl SingleGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for SingleGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut p = self.state.lock_pending();
            if p.single.remove(&self.id).is_some() {
                p.record_stale_id(self.id);
            }
        }
    }
}

struct BatchGuard {
    state: Arc<DemuxState>,
    token: u64,
    armed: bool,
}

impl BatchGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut p = self.state.lock_pending();
            if let Some(pos) = p.batches.iter().position(|b| b.token == self.token) {
                p.batches.remove(pos);
            }
        }
    }
}

/// Dispatch one trimmed JSON-RPC line from the server.
fn dispatch_line(trimmed: &str, state: &DemuxState) -> std::result::Result<(), ClosedReason> {
    if trimmed.starts_with('[') {
        match serde_json::from_str::<Vec<JsonRpcResponse>>(trimmed) {
            Ok(responses) => {
                let matched = {
                    let mut p = state.lock_pending();
                    let pos = p
                        .batches
                        .iter()
                        .position(|b| {
                            responses
                                .iter()
                                .filter_map(|r| r.id)
                                .any(|id| b.expected_ids.contains(&id))
                        })
                        .or_else(|| if p.batches.is_empty() { None } else { Some(0) });
                    pos.and_then(|idx| p.batches.remove(idx))
                };
                if let Some(batch) = matched {
                    let _ = batch.tx.send(Ok(responses));
                }
                Ok(())
            }
            Err(e) => {
                let oldest = {
                    let mut p = state.lock_pending();
                    p.batches.pop_front()
                };
                if let Some(batch) = oldest {
                    let _ = batch.tx.send(Err(ElectrumError::InvalidResponse(format!(
                        "Invalid JSON batch response: {}",
                        e
                    ))));
                }
                Ok(())
            }
        }
    } else if trimmed.starts_with('{') {
        let obj: IncomingObject = serde_json::from_str(trimmed)
            .map_err(|e| ClosedReason::InvalidResponse(format!("Invalid JSON response: {}", e)))?;

        let id_is_absent_or_null =
            obj.id.is_none() || matches!(obj.id, Some(serde_json::Value::Null));

        // 1. Server-initiated notification: has `method` and no non-null `id`.
        if let (Some(method), true) = (obj.method, id_is_absent_or_null) {
            let params = match obj.params {
                Some(serde_json::Value::Array(arr)) => arr,
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(other) => vec![other],
            };
            let _ = state
                .event_tx
                .send(TransportEvent::Notification { method, params });
            return Ok(());
        }

        // 2. Response with numeric u64 id.
        if let Some(serde_json::Value::Number(ref n)) = obj.id {
            if let Some(resp_id) = n.as_u64() {
                enum Action {
                    Deliver(
                        oneshot::Sender<Result<serde_json::Value>>,
                        Result<serde_json::Value>,
                    ),
                    Ignore,
                }

                let action = {
                    let mut p = state.lock_pending();
                    if let Some(tx) = p.single.remove(&resp_id) {
                        let outcome = if let Some(err) = obj.error {
                            Err(ElectrumError::ServerError {
                                code: err.code,
                                message: err.message,
                            })
                        } else {
                            Ok(obj.result.unwrap_or(serde_json::Value::Null))
                        };
                        Action::Deliver(tx, outcome)
                    } else if p.stale_ids.remove(&resp_id) {
                        Action::Ignore
                    } else if p.single.len() == 1 && p.batches.is_empty() {
                        if let Some((&expected, _)) = p.single.iter().next() {
                            if let Some(tx) = p.single.remove(&expected) {
                                Action::Deliver(
                                    tx,
                                    Err(ElectrumError::IdMismatch {
                                        expected,
                                        got: resp_id,
                                    }),
                                )
                            } else {
                                Action::Ignore
                            }
                        } else {
                            Action::Ignore
                        }
                    } else {
                        Action::Ignore
                    }
                };

                if let Action::Deliver(tx, outcome) = action {
                    let _ = tx.send(outcome);
                }
                return Ok(());
            }
        }

        // 3. Missing / null / non-u64 id without a notification method.
        let single_target = {
            let mut p = state.lock_pending();
            if p.single.len() == 1 && p.batches.is_empty() {
                p.single.drain().next().map(|(_, tx)| tx)
            } else {
                None
            }
        };

        if let Some(tx) = single_target {
            let err = if let Some(rpc_err) = obj.error {
                ElectrumError::ServerError {
                    code: rpc_err.code,
                    message: rpc_err.message,
                }
            } else {
                ElectrumError::InvalidResponse("Missing response id".into())
            };
            let _ = tx.send(Err(err));
            return Ok(());
        }

        Err(ClosedReason::InvalidResponse("Missing response id".into()))
    } else {
        Err(ClosedReason::InvalidResponse(
            "Unexpected non-JSON-RPC message from server".into(),
        ))
    }
}

/// Background reader task that demultiplexes server responses and notifications.
async fn run_reader_loop(mut reader: ConnectionReader, state: Arc<DemuxState>) {
    loop {
        let max_bytes = state.max_response_bytes.load(Ordering::Relaxed);
        match reader.read_line_bounded(max_bytes).await {
            Ok(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Err(fatal) = dispatch_line(trimmed, &state) {
                    state.fail_all(fatal);
                    return;
                }
            }
            Err(ElectrumError::InvalidResponse(msg)) => {
                state.fail_all(ClosedReason::InvalidResponse(msg));
                return;
            }
            Err(ElectrumError::Disconnected) => {
                state.fail_all(ClosedReason::Disconnected);
                return;
            }
            Err(e) => {
                state.fail_all(ClosedReason::Io(e.to_string()));
                return;
            }
        }
    }
}

/// Transport layer for Electrum server communication.
///
/// Uses a background reader task to demultiplex JSON-RPC responses (matched by
/// request ID) and server-initiated notifications (`method` without `id`) on
/// the same connection.
pub struct Transport {
    writer: Mutex<ConnectionWriter>,
    state: Arc<DemuxState>,
    reader_task: JoinHandle<()>,
    config: ClientConfig,
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl Transport {
    /// Create a new transport connection.
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        let (transport, _initial_rx) = Self::connect_with_events(config).await?;
        Ok(transport)
    }

    /// Create a new transport connection and return an event receiver attached
    /// before the background reader starts (guaranteed not to miss early
    /// notifications or disconnects).
    pub async fn connect_with_events(
        config: ClientConfig,
    ) -> Result<(Self, broadcast::Receiver<TransportEvent>)> {
        let split = if config.use_tls {
            Self::connect_tls(&config, None).await?
        } else {
            Self::connect_tcp(&config).await?
        };
        Ok(Self::from_split(split, config))
    }

    /// Create a new TLS transport connection using certificate pinning.
    ///
    /// Returns an error if `config.use_tls` is `false` so pinned connections
    /// are never silently downgraded to plaintext TCP.
    pub async fn connect_with_pinning(
        config: ClientConfig,
        pin_store: CertPinStore,
        allow_unpinned: bool,
    ) -> Result<Self> {
        if !config.use_tls {
            return Err(ElectrumError::TlsError(
                "Certificate pinning requires TLS (use_tls = true)".into(),
            ));
        }

        let provider = Arc::new(crate::pinning::ring_provider());
        let verifier = PinningVerifier::new(pin_store, allow_unpinned);
        let tls_config = RustlsConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ElectrumError::TlsError(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();

        Self::connect_with_tls_config(config, Arc::new(tls_config)).await
    }

    /// Create a new TLS transport connection using a custom `rustls::ClientConfig`.
    pub async fn connect_with_tls_config(
        config: ClientConfig,
        tls_config: Arc<RustlsConfig>,
    ) -> Result<Self> {
        if !config.use_tls {
            return Err(ElectrumError::TlsError(
                "Custom TLS config requires TLS (use_tls = true)".into(),
            ));
        }

        let split = Self::connect_tls(&config, Some(tls_config)).await?;
        let (transport, _initial_rx) = Self::from_split(split, config);
        Ok(transport)
    }

    fn from_split(
        (reader, writer): SplitConnection,
        config: ClientConfig,
    ) -> (Self, broadcast::Receiver<TransportEvent>) {
        let (event_tx, event_rx) = broadcast::channel(NOTIFICATION_CHANNEL_CAPACITY);
        let state = Arc::new(DemuxState::new(event_tx));
        let reader_state = Arc::clone(&state);
        let reader_task = tokio::spawn(run_reader_loop(reader, reader_state));

        (
            Self {
                writer: Mutex::new(writer),
                state,
                reader_task,
                config,
            },
            event_rx,
        )
    }

    /// Connect via plain TCP.
    async fn connect_tcp(config: &ClientConfig) -> Result<SplitConnection> {
        let addr = config.address();
        let stream = tokio::time::timeout(config.timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ElectrumError::Timeout)?
            .map_err(|e| ElectrumError::ConnectionFailed(format!("{}: {}", addr, e)))?;

        stream.set_nodelay(true)?;
        let (read_half, write_half) = stream.into_split();
        Ok((
            ConnectionReader::Tcp(BufReader::new(read_half)),
            ConnectionWriter::Tcp(write_half),
        ))
    }

    /// Connect via TLS/SSL.
    async fn connect_tls(
        config: &ClientConfig,
        custom_tls_config: Option<Arc<RustlsConfig>>,
    ) -> Result<SplitConnection> {
        let addr = config.address();

        // Create TCP connection first
        let stream = tokio::time::timeout(config.timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ElectrumError::Timeout)?
            .map_err(|e| ElectrumError::ConnectionFailed(format!("{}: {}", addr, e)))?;

        stream.set_nodelay(true)?;

        // Setup TLS config with deterministic ring provider
        let tls_config = if let Some(custom) = custom_tls_config {
            custom
        } else {
            let provider = Arc::new(crate::pinning::ring_provider());
            let builder = RustlsConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ElectrumError::TlsError(e.to_string()))?;

            let cfg = if config.skip_tls_verify {
                // INSECURE: Skip certificate validation
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerifier))
                    .with_no_client_auth()
            } else {
                // Normal: Use webpki roots for validation (webpki-roots 1.0.x —
                // eMudhra leaked CA certificates excluded)
                let root_store =
                    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

                builder
                    .with_root_certificates(root_store)
                    .with_no_client_auth()
            };
            Arc::new(cfg)
        };

        let connector = TlsConnector::from(tls_config);

        let server_name = ServerName::try_from(config.server.as_str())
            .map_err(|e| ElectrumError::TlsError(format!("Invalid server name: {}", e)))?
            .to_owned();

        let tls_stream =
            tokio::time::timeout(config.timeout, connector.connect(server_name, stream))
                .await
                .map_err(|_| ElectrumError::Timeout)?
                .map_err(|e| ElectrumError::TlsError(e.to_string()))?;

        let (read_half, write_half) = tokio::io::split(tls_stream);
        Ok((
            ConnectionReader::Tls(Box::new(BufReader::new(read_half))),
            ConnectionWriter::Tls(Box::new(write_half)),
        ))
    }

    /// Subscribe to server-initiated notifications and disconnect events on this transport.
    pub fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.state.event_tx.subscribe()
    }

    /// Returns `true` if the underlying connection reader loop is still active.
    pub fn is_connected(&self) -> bool {
        self.state.connected.load(Ordering::SeqCst)
    }

    /// Returns the number of currently in-flight requests (single + batch).
    pub fn in_flight_count(&self) -> usize {
        self.state.lock_pending().in_flight_count()
    }

    /// Set the maximum allowed response line size in bytes.
    pub fn set_max_response_bytes(&self, max_bytes: usize) {
        self.state
            .max_response_bytes
            .store(max_bytes, Ordering::Relaxed);
    }

    /// Get the maximum allowed response line size in bytes.
    pub fn max_response_bytes(&self) -> usize {
        self.state.max_response_bytes.load(Ordering::Relaxed)
    }

    /// Set the maximum number of concurrent in-flight requests allowed on this transport.
    pub fn set_max_in_flight(&self, max_in_flight: usize) {
        self.state
            .max_in_flight
            .store(max_in_flight, Ordering::Relaxed);
    }

    /// Get the maximum number of concurrent in-flight requests allowed on this transport.
    pub fn max_in_flight(&self) -> usize {
        self.state.max_in_flight.load(Ordering::Relaxed)
    }

    /// Send a JSON-RPC request and await its matched response.
    pub async fn request(
        &self,
        id: u64,
        method: &str,
        params: Vec<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let request = JsonRpcRequest::new(id, method, params);
        let request_json = serde_json::to_string(&request)?;
        let request_line = format!("{}\n", request_json);

        // Register before sending so fast responses cannot race ahead of the table
        let (tx, rx) = oneshot::channel();
        let guard = self.state.register_single(id, tx)?;

        // Send request with newline delimiter and write timeout
        {
            let mut writer = self.writer.lock().await;
            tokio::time::timeout(
                self.config.timeout,
                writer.write_line(request_line.as_bytes()),
            )
            .await
            .map_err(|_| ElectrumError::Timeout)??;
        }

        // Await routed response with timeout (writer lock is not held)
        let response = tokio::time::timeout(self.config.timeout, rx)
            .await
            .map_err(|_| ElectrumError::Timeout)?;

        guard.disarm();
        match response {
            Ok(result) => result,
            Err(_) => Err(self.state.closed_error()),
        }
    }

    /// Send a batch of JSON-RPC requests and return results aligned to request order by ID.
    pub async fn batch_request(
        &self,
        requests: Vec<(u64, &str, Vec<serde_json::Value>)>,
    ) -> Result<Vec<serde_json::Value>> {
        if requests.is_empty() {
            return Ok(vec![]);
        }

        let mut expected_ids = HashSet::with_capacity(requests.len());
        for (id, _, _) in &requests {
            if !expected_ids.insert(*id) {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Duplicate id {} in batch request",
                    id
                )));
            }
        }

        let batch: Vec<JsonRpcRequest> = requests
            .iter()
            .map(|(id, method, params)| JsonRpcRequest::new(*id, method, params.clone()))
            .collect();

        let request_json = serde_json::to_string(&batch)?;
        let request_line = format!("{}\n", request_json);

        let (tx, rx) = oneshot::channel();
        let guard = self.state.register_batch(expected_ids, tx)?;

        // Send batch request with write timeout
        {
            let mut writer = self.writer.lock().await;
            tokio::time::timeout(
                self.config.timeout,
                writer.write_line(request_line.as_bytes()),
            )
            .await
            .map_err(|_| ElectrumError::Timeout)??;
        }

        // Wait for routed batch response
        let responses = tokio::time::timeout(self.config.timeout, rx)
            .await
            .map_err(|_| ElectrumError::Timeout)?;

        guard.disarm();
        let responses = match responses {
            Ok(Ok(resps)) => resps,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(self.state.closed_error()),
        };

        if responses.len() != requests.len() {
            return Err(ElectrumError::InvalidResponse(format!(
                "Batch response count mismatch: expected {}, got {}",
                requests.len(),
                responses.len()
            )));
        }

        // Index responses by ID, validating no missing/duplicate IDs or server errors
        let mut by_id: HashMap<u64, serde_json::Value> = HashMap::with_capacity(responses.len());
        for response in responses {
            if let Some(error) = response.error {
                return Err(ElectrumError::ServerError {
                    code: error.code,
                    message: error.message,
                });
            }
            let resp_id = response.id.ok_or_else(|| {
                ElectrumError::InvalidResponse("Missing id in batch response".into())
            })?;
            let result = response
                .result
                .ok_or_else(|| ElectrumError::InvalidResponse("Missing result".into()))?;
            if by_id.insert(resp_id, result).is_some() {
                return Err(ElectrumError::InvalidResponse(format!(
                    "Duplicate id {} in batch response",
                    resp_id
                )));
            }
        }

        // Reorder results to match the exact order of the input requests
        let mut results = Vec::with_capacity(requests.len());
        for (req_id, _, _) in &requests {
            let value = by_id.remove(req_id).ok_or_else(|| {
                ElectrumError::InvalidResponse(format!(
                    "Missing response for batch request id {}",
                    req_id
                ))
            })?;
            results.push(value);
        }

        Ok(results)
    }

    /// Get the current configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_bounded_line_overflow_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;
            // Stream oversized data with no newline
            let chunk = vec![b'x'; 4096];
            for _ in 0..8 {
                if w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let transport = Transport::connect(config).await.unwrap();
        transport.set_max_response_bytes(8192);

        let err = transport
            .request(1, "server.ping", vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, ElectrumError::InvalidResponse(_)));
    }

    #[tokio::test]
    async fn test_none_response_id_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;
            let _ = w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":\"ok\"}\n")
                .await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let transport = Transport::connect(config).await.unwrap();

        let err = transport
            .request(7, "server.ping", vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, ElectrumError::InvalidResponse(_)));
    }

    #[tokio::test]
    async fn test_batch_request_reorders_out_of_order_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;
            // Reply deliberately out of order: ids 30, 10, 20
            let resp = json!([
                {"jsonrpc": "2.0", "id": 30, "result": "third"},
                {"jsonrpc": "2.0", "id": 10, "result": "first"},
                {"jsonrpc": "2.0", "id": 20, "result": "second"}
            ]);
            let _ = w.write_all(format!("{}\n", resp).as_bytes()).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let transport = Transport::connect(config).await.unwrap();

        let results = transport
            .batch_request(vec![
                (10, "test.method", vec![json!(1)]),
                (20, "test.method", vec![json!(2)]),
                (30, "test.method", vec![json!(3)]),
            ])
            .await
            .unwrap();

        assert_eq!(
            results,
            vec![json!("first"), json!("second"), json!("third")]
        );
    }

    #[tokio::test]
    async fn test_batch_request_rejects_missing_and_mismatched_ids() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;
            // Wrong ID 99 instead of 20
            let resp = json!([
                {"jsonrpc": "2.0", "id": 10, "result": "first"},
                {"jsonrpc": "2.0", "id": 99, "result": "wrong"}
            ]);
            let _ = w.write_all(format!("{}\n", resp).as_bytes()).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let transport = Transport::connect(config).await.unwrap();

        let err = transport
            .batch_request(vec![
                (10, "test.method", vec![]),
                (20, "test.method", vec![]),
            ])
            .await
            .unwrap_err();
        assert!(matches!(err, ElectrumError::InvalidResponse(_)));
    }

    #[tokio::test]
    async fn test_connect_with_pinning_rejects_plaintext_tcp() {
        let config = ClientConfig::tcp("127.0.0.1").with_port(50001);
        let err = Transport::connect_with_pinning(config, CertPinStore::new(), false)
            .await
            .err()
            .expect("pinning on non-TLS config must fail");
        assert!(matches!(err, ElectrumError::TlsError(_)));
    }

    #[tokio::test]
    async fn test_demux_interleaved_notification_between_request_and_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;

            // Push a server notification BEFORE replying to request id 42
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.headers.subscribe",
                "params": [{"height": 900_001, "hex": "00".repeat(80)}]
            });
            let _ = w.write_all(format!("{}\n", notif).as_bytes()).await;

            // Now send the actual response for id 42
            let resp = json!({"jsonrpc": "2.0", "id": 42, "result": "pong"});
            let _ = w.write_all(format!("{}\n", resp).as_bytes()).await;
            let _ = w.flush().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let (transport, mut events) = Transport::connect_with_events(config).await.unwrap();

        let res = transport.request(42, "server.ping", vec![]).await.unwrap();
        assert_eq!(res, json!("pong"));

        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            TransportEvent::Notification { method, params } => {
                assert_eq!(method, "blockchain.headers.subscribe");
                assert_eq!(params[0]["height"], json!(900_001));
            }
            other => panic!("Expected notification, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_demux_concurrent_requests_out_of_order_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut ids = Vec::new();
            for _ in 0..3 {
                let mut line = String::new();
                let _ = br.read_line(&mut line).await;
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                ids.push(v["id"].as_u64().unwrap());
            }
            // Respond in reverse order
            for id in ids.into_iter().rev() {
                let resp = json!({"jsonrpc": "2.0", "id": id, "result": id * 10});
                let _ = w.write_all(format!("{}\n", resp).as_bytes()).await;
            }
            let _ = w.flush().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let transport = Arc::new(Transport::connect(config).await.unwrap());

        let t1 = Arc::clone(&transport);
        let t2 = Arc::clone(&transport);
        let t3 = Arc::clone(&transport);
        let (r1, r2, r3) = tokio::join!(
            t1.request(1, "test.a", vec![]),
            t2.request(2, "test.b", vec![]),
            t3.request(3, "test.c", vec![]),
        );

        assert_eq!(r1.unwrap(), json!(10));
        assert_eq!(r2.unwrap(), json!(20));
        assert_eq!(r3.unwrap(), json!(30));
        assert_eq!(transport.in_flight_count(), 0);
    }

    #[tokio::test]
    async fn test_demux_in_flight_limit_enforced() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            // Hold connection open without replying
            let _socket = socket;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let transport = Arc::new(Transport::connect(config).await.unwrap());
        transport.set_max_in_flight(2);

        let t1 = Arc::clone(&transport);
        let h1 = tokio::spawn(async move { t1.request(1, "slow", vec![]).await });
        let t2 = Arc::clone(&transport);
        let h2 = tokio::spawn(async move { t2.request(2, "slow", vec![]).await });

        // Wait until both are registered
        for _ in 0..50 {
            if transport.in_flight_count() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(transport.in_flight_count(), 2);

        // 3rd request must be rejected immediately with TooManyInFlight(2)
        let err = transport.request(3, "slow", vec![]).await.unwrap_err();
        assert!(matches!(err, ElectrumError::TooManyInFlight(2)));

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn test_demux_disconnect_fails_pending_and_notifies_events() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, _w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut line = String::new();
            let _ = br.read_line(&mut line).await;
            // Immediately drop connection without replying
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let (transport, mut events) = Transport::connect_with_events(config).await.unwrap();

        let err = transport
            .request(1, "server.ping", vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, ElectrumError::Disconnected));
        assert!(!transport.is_connected());

        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev, TransportEvent::Disconnected(_)));

        // Subsequent requests fail fast with Disconnected
        let err2 = transport
            .request(2, "server.ping", vec![])
            .await
            .unwrap_err();
        assert!(matches!(err2, ElectrumError::Disconnected));
    }

    #[tokio::test]
    async fn test_demux_interleaved_notification_during_batch_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut req = String::new();
            let _ = br.read_line(&mut req).await;

            // Interleave a notification BEFORE sending the batch response array
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.scripthash.subscribe",
                "params": ["deadbeef", "newstatus"]
            });
            let _ = w.write_all(format!("{}\n", notif).as_bytes()).await;

            let resp = json!([
                {"jsonrpc": "2.0", "id": 2, "result": "b"},
                {"jsonrpc": "2.0", "id": 1, "result": "a"}
            ]);
            let _ = w.write_all(format!("{}\n", resp).as_bytes()).await;
            let _ = w.flush().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let (transport, mut events) = Transport::connect_with_events(config).await.unwrap();

        let results = transport
            .batch_request(vec![(1, "m", vec![]), (2, "m", vec![])])
            .await
            .unwrap();
        assert_eq!(results, vec![json!("a"), json!("b")]);

        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev,
            TransportEvent::Notification { method, .. } if method == "blockchain.scripthash.subscribe"
        ));
    }

    #[tokio::test]
    async fn test_demux_stale_response_after_timeout_does_not_break_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);

            // Read req 1, delay longer than client timeout so req 1 times out
            let mut line = String::new();
            let _ = br.read_line(&mut line).await;
            // Wait for req 2 to arrive
            line.clear();
            let _ = br.read_line(&mut line).await;

            // Send stale response for id 1 FIRST, then real response for id 2
            let stale = json!({"jsonrpc": "2.0", "id": 1, "result": "stale"});
            let fresh = json!({"jsonrpc": "2.0", "id": 2, "result": "fresh"});
            let _ = w
                .write_all(format!("{}\n{}\n", stale, fresh).as_bytes())
                .await;
            let _ = w.flush().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_millis(80));
        let transport = Transport::connect(config).await.unwrap();

        // Request 1 times out
        let err = transport.request(1, "slow", vec![]).await.unwrap_err();
        assert!(matches!(err, ElectrumError::Timeout));

        // Request 2 must ignore the stale id=1 response and receive "fresh"
        let res = transport.request(2, "fast", vec![]).await.unwrap();
        assert_eq!(res, json!("fresh"));
    }
}
