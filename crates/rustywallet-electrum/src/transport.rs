//! Transport layer for Electrum protocol communication.
//!
//! Handles TCP and TLS connections with JSON-RPC framing, bounded response
//! reads, timeouts on both reads and writes, and strict JSON-RPC ID matching.

use std::collections::HashMap;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig as RustlsConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{ElectrumError, Result};
use crate::pinning::{CertPinStore, PinningVerifier};
use crate::types::ClientConfig;

/// Maximum response line size (16 MiB) to prevent OOM DoS from malicious servers.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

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
        rustls::crypto::ring::default_provider()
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

/// Read a single newline-delimited JSON-RPC response line up to `max_bytes`.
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
            let take = newline_pos + 1;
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

/// Transport connection type.
enum Connection {
    Tcp(BufReader<TcpStream>),
    Tls(Box<BufReader<TlsStream<TcpStream>>>),
}

impl Connection {
    async fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        match self {
            Connection::Tcp(reader) => {
                reader.get_mut().write_all(line).await?;
                reader.get_mut().flush().await
            }
            Connection::Tls(reader) => {
                reader.get_mut().write_all(line).await?;
                reader.get_mut().flush().await
            }
        }
    }

    async fn read_line_bounded(&mut self, max_bytes: usize) -> Result<String> {
        match self {
            Connection::Tcp(reader) => read_bounded_line(reader, max_bytes).await,
            Connection::Tls(reader) => read_bounded_line(reader.as_mut(), max_bytes).await,
        }
    }
}

/// Transport layer for Electrum server communication.
pub struct Transport {
    connection: Mutex<Connection>,
    config: ClientConfig,
    max_response_bytes: usize,
}

impl Transport {
    /// Create a new transport connection.
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        let connection = if config.use_tls {
            Self::connect_tls(&config, None).await?
        } else {
            Self::connect_tcp(&config).await?
        };

        Ok(Self {
            connection: Mutex::new(connection),
            config,
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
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

        let provider = Arc::new(rustls::crypto::ring::default_provider());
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

        let connection = Self::connect_tls(&config, Some(tls_config)).await?;
        Ok(Self {
            connection: Mutex::new(connection),
            config,
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    /// Connect via plain TCP.
    async fn connect_tcp(config: &ClientConfig) -> Result<Connection> {
        let addr = config.address();
        let stream = tokio::time::timeout(config.timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ElectrumError::Timeout)?
            .map_err(|e| ElectrumError::ConnectionFailed(format!("{}: {}", addr, e)))?;

        stream.set_nodelay(true)?;
        Ok(Connection::Tcp(BufReader::new(stream)))
    }

    /// Connect via TLS/SSL.
    async fn connect_tls(
        config: &ClientConfig,
        custom_tls_config: Option<Arc<RustlsConfig>>,
    ) -> Result<Connection> {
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
            let provider = Arc::new(rustls::crypto::ring::default_provider());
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

        Ok(Connection::Tls(Box::new(BufReader::new(tls_stream))))
    }

    /// Send a JSON-RPC request and receive response.
    pub async fn request(
        &self,
        id: u64,
        method: &str,
        params: Vec<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let request = JsonRpcRequest::new(id, method, params);
        let request_json = serde_json::to_string(&request)?;

        let mut conn = self.connection.lock().await;

        // Send request with newline delimiter and write timeout
        let request_line = format!("{}\n", request_json);
        tokio::time::timeout(
            self.config.timeout,
            conn.write_line(request_line.as_bytes()),
        )
        .await
        .map_err(|_| ElectrumError::Timeout)??;

        // Read bounded response line with timeout
        let response_line = tokio::time::timeout(
            self.config.timeout,
            conn.read_line_bounded(self.max_response_bytes),
        )
        .await
        .map_err(|_| ElectrumError::Timeout)??;

        // Parse response
        let response: JsonRpcResponse = serde_json::from_str(&response_line)?;

        // Check for server errors (still reject mismatched IDs)
        if let Some(error) = response.error {
            if let Some(resp_id) = response.id {
                if resp_id != id {
                    return Err(ElectrumError::IdMismatch {
                        expected: id,
                        got: resp_id,
                    });
                }
            }
            return Err(ElectrumError::ServerError {
                code: error.code,
                message: error.message,
            });
        }

        // Strictly verify response.id == Some(id) (reject None IDs)
        match response.id {
            Some(resp_id) if resp_id == id => {}
            Some(resp_id) => {
                return Err(ElectrumError::IdMismatch {
                    expected: id,
                    got: resp_id,
                });
            }
            None => {
                return Err(ElectrumError::InvalidResponse("Missing response id".into()));
            }
        }

        // Return result (null is valid for some methods like ping)
        Ok(response.result.unwrap_or(serde_json::Value::Null))
    }

    /// Send a batch of JSON-RPC requests and return results aligned to request order by ID.
    pub async fn batch_request(
        &self,
        requests: Vec<(u64, &str, Vec<serde_json::Value>)>,
    ) -> Result<Vec<serde_json::Value>> {
        if requests.is_empty() {
            return Ok(vec![]);
        }

        let batch: Vec<JsonRpcRequest> = requests
            .iter()
            .map(|(id, method, params)| JsonRpcRequest::new(*id, method, params.clone()))
            .collect();

        let request_json = serde_json::to_string(&batch)?;

        let mut conn = self.connection.lock().await;

        // Send batch request with write timeout
        let request_line = format!("{}\n", request_json);
        tokio::time::timeout(
            self.config.timeout,
            conn.write_line(request_line.as_bytes()),
        )
        .await
        .map_err(|_| ElectrumError::Timeout)??;

        // Read bounded response line with timeout
        let response_line = tokio::time::timeout(
            self.config.timeout,
            conn.read_line_bounded(self.max_response_bytes),
        )
        .await
        .map_err(|_| ElectrumError::Timeout)??;

        // Parse batch response
        let responses: Vec<JsonRpcResponse> = serde_json::from_str(&response_line)?;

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
        let mut transport = Transport::connect(config).await.unwrap();
        transport.max_response_bytes = 8192;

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
}
