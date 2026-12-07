//! Model Context Protocol (MCP) and JSON-RPC 2.0 wire types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON-RPC version string required by JSON-RPC 2.0.
pub const JSONRPC_VERSION: &str = "2.0";

/// Default MCP protocol revision advertised by this server.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Supported MCP protocol revisions accepted during `initialize`.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// JSON-RPC 2.0 Parse Error (`-32700`).
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 Invalid Request (`-32600`).
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 Method Not Found (`-32601`).
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 Invalid Params (`-32602`).
pub const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 Internal Error (`-32603`).
pub const INTERNAL_ERROR: i64 = -32603;

/// JSON-RPC 2.0 request identifier (integer, string, or null).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    /// Numeric identifier.
    Number(i64),
    /// String identifier.
    String(String),
    /// Null identifier (used on parse errors when id cannot be extracted).
    Null,
}

/// Incoming JSON-RPC 2.0 request or notification envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Optional request identifier (`None` indicates a notification).
    #[serde(default)]
    pub id: Option<RequestId>,
    /// Target RPC method name.
    pub method: String,
    /// Optional method parameters object or array.
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request identifier (or `null` for parse errors).
    pub id: RequestId,
    /// Result payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Build a successful JSON-RPC 2.0 response.
    pub fn ok(id: RequestId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Build a JSON-RPC 2.0 error response.
    pub fn err(id: RequestId, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Standard JSON-RPC 2.0 error code.
    pub code: i64,
    /// Short human-readable error message.
    pub message: String,
    /// Optional structured diagnostic metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Client parameters for MCP `initialize`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    /// Protocol version requested by the client.
    #[serde(default)]
    pub protocol_version: Option<String>,
    /// Client capabilities object.
    #[serde(default)]
    pub capabilities: Option<Value>,
    /// Client implementation info.
    #[serde(default)]
    pub client_info: Option<Implementation>,
}

/// Implementation name and version metadata exchanged during `initialize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Implementation {
    /// Implementation name.
    pub name: String,
    /// Semantic version string.
    pub version: String,
}

/// Server result for MCP `initialize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    /// Negotiated MCP protocol version.
    pub protocol_version: String,
    /// Advertised MCP server capabilities.
    pub capabilities: ServerCapabilities,
    /// Server implementation metadata.
    pub server_info: Implementation,
    /// High-level instructions for AI clients using this server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
}

/// Capabilities supported by this MCP server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCapabilities {
    /// Tool execution capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolsCapability>,
    /// Resource inspection capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesCapability>,
    /// Prompt template capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompts: Option<PromptsCapability>,
}

/// Tools capability flags.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolsCapability {
    /// Whether `notifications/tools/list_changed` is emitted.
    pub list_changed: bool,
}

/// Resources capability flags.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourcesCapability {
    /// Whether resource subscriptions are supported.
    pub subscribe: bool,
    /// Whether `notifications/resources/list_changed` is emitted.
    pub list_changed: bool,
}

/// Prompts capability flags.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptsCapability {
    /// Whether `notifications/prompts/list_changed` is emitted.
    pub list_changed: bool,
}

/// Tool schema descriptor returned by `tools/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    /// Unique tool name (e.g. `"bitcoin_address_inspect"`).
    pub name: String,
    /// Concise description for the LLM.
    pub description: String,
    /// JSON Schema (`type: "object"`) describing tool arguments.
    pub input_schema: Value,
}

/// Parameters passed to `tools/call`.
#[derive(Debug, Clone, Deserialize)]
pub struct ToolCallParams {
    /// Target tool name.
    pub name: String,
    /// Tool argument object (defaults to empty JSON object).
    #[serde(default)]
    pub arguments: Value,
}

/// A single content item returned by `tools/call` or `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    /// Plain text or JSON-encoded text payload.
    Text {
        /// UTF-8 text payload.
        text: String,
    },
}

impl ContentBlock {
    /// Construct a text content block.
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }
}

/// Result returned by `tools/call`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    /// Structured content blocks for the LLM.
    pub content: Vec<ContentBlock>,
    /// Indicates whether the tool call ended in a domain/policy error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl ToolCallResult {
    /// Return a successful JSON-serialized tool result.
    pub fn ok_json(value: &Value) -> Self {
        let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
        Self {
            content: vec![ContentBlock::text(text)],
            is_error: Some(false),
        }
    }

    /// Return a domain or policy error result as structured JSON with `isError: true`.
    pub fn err_json(value: &Value) -> Self {
        let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
        Self {
            content: vec![ContentBlock::text(text)],
            is_error: Some(true),
        }
    }

    /// Return a plain error message with `isError: true`.
    pub fn err_text(msg: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::text(msg)],
            is_error: Some(true),
        }
    }
}

/// Resource descriptor returned by `resources/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDefinition {
    /// Unique URI (e.g. `"rustywallet://policy"`).
    pub uri: String,
    /// Human-readable resource name.
    pub name: String,
    /// Resource description.
    pub description: String,
    /// MIME type of the resource payload.
    pub mime_type: String,
}

/// Resource body entry returned by `resources/read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContents {
    /// Resource URI.
    pub uri: String,
    /// MIME type.
    pub mime_type: String,
    /// UTF-8 text content.
    pub text: String,
}

/// Parameters for `resources/read`.
#[derive(Debug, Clone, Deserialize)]
pub struct ResourceReadParams {
    /// Target resource URI.
    pub uri: String,
}

/// Prompt argument metadata returned by `prompts/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptArgument {
    /// Argument name.
    pub name: String,
    /// Description of what the caller should supply.
    pub description: String,
    /// Whether the argument is mandatory.
    pub required: bool,
}

/// Prompt descriptor returned by `prompts/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptDefinition {
    /// Prompt identifier.
    pub name: String,
    /// Prompt description.
    pub description: String,
    /// Declared prompt arguments.
    pub arguments: Vec<PromptArgument>,
}

/// Parameters for `prompts/get`.
#[derive(Debug, Clone, Deserialize)]
pub struct PromptGetParams {
    /// Prompt identifier.
    pub name: String,
    /// Optional key-value string arguments.
    #[serde(default)]
    pub arguments: std::collections::BTreeMap<String, String>,
}

/// A single prompt message returned by `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptMessage {
    /// Role (`"user"` or `"assistant"`).
    pub role: String,
    /// Message content block.
    pub content: ContentBlock,
}

/// Result returned by `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptGetResult {
    /// Description of the rendered prompt.
    pub description: String,
    /// Ordered messages making up the prompt template.
    pub messages: Vec<PromptMessage>,
}
