//! Stateful MCP JSON-RPC 2.0 server loop and request dispatcher.

use crate::error::McpError;
use crate::ledger::{LedgerConfig, LedgerMode, EPHEMERAL_LEDGER_WARNING};
use crate::policy::{PolicyEngine, SpendingPolicy};
use crate::protocol::{
    Implementation, InitializeParams, InitializeResult, JsonRpcRequest, JsonRpcResponse,
    PromptGetParams, PromptsCapability, RequestId, ResourceReadParams, ResourcesCapability,
    ServerCapabilities, ToolCallParams, ToolsCapability, INVALID_PARAMS, INVALID_REQUEST,
    JSONRPC_VERSION, MCP_PROTOCOL_VERSION, METHOD_NOT_FOUND, PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::resources::{get_prompt, list_prompts, list_resources, read_resource};
use crate::tools::{call_tool, list_tools};
use crate::transport::{read_message, write_response, TransportError, TransportFraming};
use serde_json::{json, Value};
use std::fmt;
use tokio::io::{AsyncBufRead, AsyncWrite, BufReader};

/// Non-custodial, policy-guarded Bitcoin Model Context Protocol (MCP) server.
pub struct McpServer {
    policy_engine: PolicyEngine,
    initialized: bool,
    client_info: Option<Implementation>,
    last_framing: TransportFraming,
}

impl fmt::Debug for McpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServer")
            .field("policy_engine", &self.policy_engine)
            .field("initialized", &self.initialized)
            .field("client_info", &self.client_info)
            .field("last_framing", &self.last_framing)
            .finish()
    }
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new(SpendingPolicy::default())
    }
}

impl McpServer {
    /// Create a new in-memory (ephemeral) [`McpServer`] guarded by `policy`.
    ///
    /// For restart-proof and cross-process-safe budgets, use [`McpServer::with_ledger`] or
    /// [`McpServer::with_policy_engine`].
    pub fn new(policy: SpendingPolicy) -> Self {
        Self::with_policy_engine(PolicyEngine::new(policy))
    }

    /// Create a new [`McpServer`] wrapping an already-constructed [`PolicyEngine`].
    pub fn with_policy_engine(policy_engine: PolicyEngine) -> Self {
        Self {
            policy_engine,
            initialized: false,
            client_info: None,
            last_framing: TransportFraming::Newline,
        }
    }

    /// Create a new [`McpServer`] backed by the given [`SpendingPolicy`] and [`LedgerConfig`].
    ///
    /// In persistent mode, opens and validates the on-disk spend ledger immediately and fails
    /// closed if the file is unreadable or corrupt.
    pub fn with_ledger(
        policy: SpendingPolicy,
        ledger_config: LedgerConfig,
    ) -> Result<Self, McpError> {
        let engine = PolicyEngine::with_ledger(policy, ledger_config)?;
        Ok(Self::with_policy_engine(engine))
    }

    /// Borrow the server's active [`PolicyEngine`].
    pub fn policy_engine(&self) -> &PolicyEngine {
        &self.policy_engine
    }

    /// Mutably borrow the server's active [`PolicyEngine`].
    pub fn policy_engine_mut(&mut self) -> &mut PolicyEngine {
        &mut self.policy_engine
    }

    /// Return `true` after the client has sent `initialize`.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Run the MCP server over process `stdin` and `stdout` until EOF.
    pub async fn run_stdio(&mut self) -> Result<(), McpError> {
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        self.run_io(stdin, stdout).await
    }

    /// Run the MCP server loop over arbitrary async buffered reader and writer streams.
    ///
    /// Automatically preserves the client's framing mode (newline-delimited JSON or
    /// `Content-Length` headers) and never panics on malformed JSON, invalid UTF-8,
    /// or oversized payloads.
    pub async fn run_io<R, W>(&mut self, mut reader: R, mut writer: W) -> Result<(), McpError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match read_message(&mut reader).await {
                Ok(None) => return Ok(()),
                Ok(Some(frame)) => {
                    self.last_framing = frame.framing;
                    if let Some(resp) = self.handle_raw_json(&frame.payload).await {
                        write_response(&mut writer, &resp, frame.framing)
                            .await
                            .map_err(|e| McpError::Internal(e.to_string()))?;
                    }
                }
                Err(TransportError::InvalidUtf8 { framing }) => {
                    self.last_framing = framing;
                    let resp = JsonRpcResponse::err(
                        RequestId::Null,
                        PARSE_ERROR,
                        "Malformed UTF-8 in JSON-RPC payload",
                        None,
                    );
                    write_response(&mut writer, &resp, framing)
                        .await
                        .map_err(|e| McpError::Internal(e.to_string()))?;
                }
                Err(TransportError::MessageTooLarge {
                    max,
                    framing,
                    recoverable,
                }) => {
                    self.last_framing = framing;
                    let resp = JsonRpcResponse::err(
                        RequestId::Null,
                        INVALID_REQUEST,
                        format!("Message exceeds maximum allowed size of {} bytes", max),
                        None,
                    );
                    write_response(&mut writer, &resp, framing)
                        .await
                        .map_err(|e| McpError::Internal(e.to_string()))?;
                    if !recoverable {
                        return Ok(());
                    }
                }
                Err(TransportError::MalformedHeader(msg)) => {
                    let resp = JsonRpcResponse::err(
                        RequestId::Null,
                        INVALID_REQUEST,
                        format!("Malformed framing header: {}", msg),
                        None,
                    );
                    write_response(&mut writer, &resp, self.last_framing)
                        .await
                        .map_err(|e| McpError::Internal(e.to_string()))?;
                    return Ok(());
                }
                Err(TransportError::UnexpectedEof) => return Ok(()),
                Err(TransportError::Io(e)) => return Err(McpError::Io(e)),
            }
        }
    }

    /// Parse and process a single raw JSON-RPC 2.0 string.
    ///
    /// Returns `None` for notifications (requests without an `id`), or `Some(JsonRpcResponse)`.
    pub async fn handle_raw_json(&mut self, raw: &str) -> Option<JsonRpcResponse> {
        let value: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                return Some(JsonRpcResponse::err(
                    RequestId::Null,
                    PARSE_ERROR,
                    format!("Invalid JSON: {}", e),
                    None,
                ));
            }
        };

        if !value.is_object() {
            return Some(JsonRpcResponse::err(
                RequestId::Null,
                INVALID_REQUEST,
                "JSON-RPC request must be a JSON object",
                None,
            ));
        }

        // Preserve request id even if other fields fail structural deserialization
        let fallback_id = value
            .get("id")
            .and_then(|v| serde_json::from_value::<RequestId>(v.clone()).ok());

        let req: JsonRpcRequest = match serde_json::from_value(value) {
            Ok(r) => r,
            Err(e) => {
                return Some(JsonRpcResponse::err(
                    fallback_id.unwrap_or(RequestId::Null),
                    INVALID_REQUEST,
                    format!("Invalid JSON-RPC request structure: {}", e),
                    None,
                ));
            }
        };

        self.handle_request(req).await
    }

    /// Dispatch a parsed [`JsonRpcRequest`].
    ///
    /// Returns `None` for JSON-RPC notifications (`id.is_none()`).
    pub async fn handle_request(&mut self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        if req.jsonrpc != JSONRPC_VERSION {
            return Some(JsonRpcResponse::err(
                req.id.unwrap_or(RequestId::Null),
                INVALID_REQUEST,
                format!("Unsupported jsonrpc version '{}'", req.jsonrpc),
                None,
            ));
        }

        // Handle notifications without emitting responses
        if req.id.is_none() {
            if req.method == "notifications/initialized" {
                self.initialized = true;
            }
            return None;
        }

        let id = req.id.unwrap_or(RequestId::Null);
        let outcome = self.dispatch_method(&req.method, req.params).await;

        Some(match outcome {
            Ok(result) => JsonRpcResponse::ok(id, result),
            Err(err) => JsonRpcResponse::err(id, err.rpc_code(), err.to_string(), None),
        })
    }

    async fn dispatch_method(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        match method {
            "initialize" => {
                let init_params: InitializeParams = match params {
                    Some(v) => serde_json::from_value(v).map_err(|e| {
                        McpError::InvalidParams(format!("Invalid initialize params: {}", e))
                    })?,
                    None => InitializeParams::default(),
                };
                self.client_info = init_params.client_info;
                self.initialized = true;

                let negotiated_version = init_params
                    .protocol_version
                    .as_deref()
                    .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                    .unwrap_or(MCP_PROTOCOL_VERSION)
                    .to_string();

                let instructions = match self.policy_engine.ledger_mode() {
                    LedgerMode::Persistent => {
                        let path_desc = self
                            .policy_engine
                            .ledger_path()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<persistent>".to_string());
                        format!(
                            "Watch-only, non-custodial Bitcoin MCP server guarded by a SpendingPolicy \
                             with a persistent rolling 24h spend ledger ({}). Never pass private keys \
                             (xprv/WIF/seed phrases). Read `rustywallet://policy` to inspect active \
                             spending limits and remaining budget before building unsigned PSBTs.",
                            path_desc
                        )
                    }
                    LedgerMode::Ephemeral => format!(
                        "{} Watch-only, non-custodial Bitcoin MCP server guarded by a SpendingPolicy. \
                         Never pass private keys (xprv/WIF/seed phrases). Read `rustywallet://policy` \
                         to inspect active spending limits before building unsigned PSBTs.",
                        EPHEMERAL_LEDGER_WARNING
                    ),
                };

                let result = InitializeResult {
                    protocol_version: negotiated_version,
                    capabilities: ServerCapabilities {
                        tools: Some(ToolsCapability {
                            list_changed: false,
                        }),
                        resources: Some(ResourcesCapability {
                            subscribe: false,
                            list_changed: false,
                        }),
                        prompts: Some(PromptsCapability {
                            list_changed: false,
                        }),
                    },
                    server_info: Implementation {
                        name: "rustywallet-mcp".to_string(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                    },
                    instructions: Some(instructions),
                };

                serde_json::to_value(&result)
                    .map_err(|e| McpError::Internal(format!("Serialize initialize failed: {}", e)))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": list_tools() })),
            "tools/call" => {
                let call_params: ToolCallParams =
                    serde_json::from_value(params.unwrap_or(Value::Null)).map_err(|e| {
                        McpError::InvalidParams(format!("Invalid tools/call params: {}", e))
                    })?;

                let result = call_tool(
                    &call_params.name,
                    &call_params.arguments,
                    &mut self.policy_engine,
                )
                .await?;
                serde_json::to_value(&result)
                    .map_err(|e| McpError::Internal(format!("Serialize tool result failed: {}", e)))
            }
            "resources/list" => Ok(json!({ "resources": list_resources() })),
            "resources/read" => {
                let read_params: ResourceReadParams =
                    serde_json::from_value(params.unwrap_or(Value::Null)).map_err(|e| {
                        McpError::InvalidParams(format!("Invalid resources/read params: {}", e))
                    })?;
                let content = read_resource(&read_params.uri, &self.policy_engine)?;
                Ok(json!({ "contents": [content] }))
            }
            "prompts/list" => Ok(json!({ "prompts": list_prompts() })),
            "prompts/get" => {
                let get_params: PromptGetParams =
                    serde_json::from_value(params.unwrap_or(Value::Null)).map_err(|e| {
                        McpError::InvalidParams(format!("Invalid prompts/get params: {}", e))
                    })?;
                let rendered = get_prompt(&get_params.name, &get_params.arguments)?;
                serde_json::to_value(&rendered)
                    .map_err(|e| McpError::Internal(format!("Serialize prompt failed: {}", e)))
            }
            other => Err(McpError::MethodNotFound(format!(
                "Unsupported MCP method '{}'",
                other
            ))),
        }
    }
}

/// Convenience helper to launch a stdio MCP server with the given [`SpendingPolicy`].
///
/// Uses a persistent rolling 24-hour spend ledger configured via `RUSTYWALLET_MCP_STATE` or the
/// default platform state path (`$XDG_STATE_HOME/rustywallet/mcp-ledger.json`,
/// `~/.local/state/rustywallet/mcp-ledger.json`, or `%LOCALAPPDATA%\rustywallet\mcp-ledger.json`),
/// failing closed if the ledger file is unreadable or corrupt.
///
/// Ideal for embedding into CLI entrypoints such as `rustywallet mcp`.
pub async fn run_stdio(policy: SpendingPolicy) -> Result<(), McpError> {
    let ledger_config = LedgerConfig::from_env()?;
    run_stdio_with_ledger(policy, ledger_config).await
}

/// Launch a stdio MCP server with an explicit [`LedgerConfig`].
pub async fn run_stdio_with_ledger(
    policy: SpendingPolicy,
    ledger_config: LedgerConfig,
) -> Result<(), McpError> {
    let mut server = McpServer::with_ledger(policy, ledger_config)?;
    server.run_stdio().await
}

#[allow(dead_code)]
const _ASSERT_CODES: (i64, i64) = (METHOD_NOT_FOUND, INVALID_PARAMS);
