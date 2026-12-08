//! # rustywallet-mcp
//!
//! Non-custodial, policy-guarded Bitcoin Model Context Protocol (MCP) server in Rust.
//!
//! `rustywallet-mcp` enables AI agents (Claude Code, Cursor, Codex, Antigravity,
//! OpenClaw, and custom MCP hosts) to safely inspect Bitcoin addresses, derive
//! watch-only keys and BIP380 descriptors, decode transactions and Lightning
//! invoices/offers, verify signatures, create watch-only multi-party signing
//! proposals (ECDSA / MuSig2 / FROST), and construct **policy-enforced unsigned PSBTs**
//! over JSON-RPC 2.0 stdio without ever exposing private keys.
//!
//! ## Safety & Security Model
//!
//! - **Strictly watch-only**: Private keys (`xprv`/`tprv`/WIF) are rejected on sight
//!   and never echoed in logs or outputs.
//! - **Testnet-safe by default**: [`SpendingPolicy::default`] sets `allow_mainnet = false`.
//! - **Rolling 24-hour spend budget**: [`PolicyEngine`] tracks cumulative spend and
//!   enforces per-tx caps, daily caps, destination allowlists, fee ceilings, and
//!   human-approval thresholds.
//! - **Hardened stdio transport**: Supports both newline-delimited JSON-RPC and
//!   `Content-Length` framing with a strict 4 MiB ([`MAX_MESSAGE_BYTES`]) cap and zero
//!   panics on malformed UTF-8 or JSON.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use rustywallet_mcp::{McpServer, SpendingPolicy};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), rustywallet_mcp::McpError> {
//!     let policy = SpendingPolicy::default(); // allow_mainnet = false
//!     let mut server = McpServer::new(policy);
//!     server.run_stdio().await
//! }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod ledger;
pub mod policy;
pub mod protocol;
pub mod resources;
pub mod server;
pub mod tools;
pub mod transport;
pub mod tx_codec;

pub use error::McpError;
pub use ledger::{
    default_ledger_path, resolve_ledger_path_from_env, LedgerConfig, LedgerMode,
    DEFAULT_LOCK_TIMEOUT, DEFAULT_STALE_LOCK_AFTER, ENV_STATE_FILE, EPHEMERAL_LEDGER_WARNING,
    LEDGER_SCHEMA_VERSION, MAX_LEDGER_ENTRIES, MAX_LEDGER_FILE_BYTES,
};
pub use policy::{
    LedgerSnapshot, PolicyDecision, PolicyEngine, PolicyEvaluationReport, ProposedOutput,
    ProposedSpend, SpendRecord, SpendingPolicy, ROLLING_WINDOW_SECS,
};
pub use protocol::{
    ContentBlock, Implementation, InitializeParams, InitializeResult, JsonRpcError, JsonRpcRequest,
    JsonRpcResponse, PromptArgument, PromptDefinition, PromptGetParams, PromptGetResult,
    PromptMessage, RequestId, ResourceContents, ResourceDefinition, ResourceReadParams,
    ServerCapabilities, ToolCallParams, ToolCallResult, ToolDefinition, INTERNAL_ERROR,
    INVALID_PARAMS, INVALID_REQUEST, JSONRPC_VERSION, MCP_PROTOCOL_VERSION, METHOD_NOT_FOUND,
    PARSE_ERROR,
};
pub use resources::{
    get_prompt, list_prompts, list_resources, read_resource, RESOURCE_URI_CAPABILITIES,
    RESOURCE_URI_POLICY,
};
pub use server::{run_stdio, run_stdio_with_ledger, McpServer};
pub use tools::{call_tool, list_tools};
pub use transport::{
    read_message, write_response, InboundFrame, TransportError, TransportFraming, MAX_MESSAGE_BYTES,
};
pub use tx_codec::{
    classify_script_pubkey, decode_raw_transaction, electrum_scripthash, format_btc,
    inspect_address, parse_bitcoin_address, parse_psbt, reject_private_key_material,
    AddressInspection, BitcoinNetworkKind, DecodedTx, DecodedTxInput, DecodedTxOutput,
    ParsedBitcoinAddress, ScriptClassification,
};

/// Convenient re-exports for embedding `rustywallet-mcp`.
pub mod prelude {
    pub use crate::{
        run_stdio, run_stdio_with_ledger, BitcoinNetworkKind, LedgerConfig, LedgerMode,
        LedgerSnapshot, McpError, McpServer, PolicyDecision, PolicyEngine, ProposedOutput,
        ProposedSpend, SpendingPolicy,
    };
}
