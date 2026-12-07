//! Error types for `rustywallet-mcp`.

use crate::protocol::{
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
};
use thiserror::Error;

/// Unified error type returned by MCP transport, protocol, policy, and tool operations.
#[derive(Debug, Error)]
pub enum McpError {
    /// Failed to parse JSON or UTF-8 message payload (`-32700`).
    #[error("Parse error: {0}")]
    ParseError(String),

    /// Request violated JSON-RPC 2.0 or framing rules (`-32600`).
    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    /// Requested JSON-RPC method, tool, resource, or prompt does not exist (`-32601`).
    #[error("Method not found: {0}")]
    MethodNotFound(String),

    /// Missing or invalid parameters supplied to a method or tool (`-32602`).
    #[error("Invalid params: {0}")]
    InvalidParams(String),

    /// Action was blocked by the active non-custodial spending policy.
    #[error("Policy denied: {0}")]
    PolicyDenied(String),

    /// Watch-only boundary violation (e.g. private key material passed to MCP tool).
    #[error("Security violation: {0}")]
    WatchOnlyViolation(String),

    /// Underlying I/O error on stdio or policy file loading.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Internal server or cryptographic execution error (`-32603`).
    #[error("Internal error: {0}")]
    Internal(String),
}

impl McpError {
    /// Map this error to a standard JSON-RPC 2.0 error code.
    pub fn rpc_code(&self) -> i64 {
        match self {
            McpError::ParseError(_) => PARSE_ERROR,
            McpError::InvalidRequest(_) => INVALID_REQUEST,
            McpError::MethodNotFound(_) => METHOD_NOT_FOUND,
            McpError::InvalidParams(_) | McpError::WatchOnlyViolation(_) => INVALID_PARAMS,
            McpError::PolicyDenied(_) | McpError::Io(_) | McpError::Internal(_) => INTERNAL_ERROR,
        }
    }
}
