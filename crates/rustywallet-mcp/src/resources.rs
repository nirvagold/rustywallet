//! Built-in MCP resources and prompt templates for `rustywallet-mcp`.

use crate::error::McpError;
use crate::ledger::{LedgerMode, EPHEMERAL_LEDGER_WARNING};
use crate::policy::{PolicyEngine, ROLLING_WINDOW_SECS};
use crate::protocol::{
    ContentBlock, PromptArgument, PromptDefinition, PromptGetResult, PromptMessage,
    ResourceContents, ResourceDefinition, MCP_PROTOCOL_VERSION,
};
use crate::tools::list_tools;
use serde_json::json;
use std::collections::BTreeMap;

/// URI of the active spending policy & daily budget resource.
pub const RESOURCE_URI_POLICY: &str = "rustywallet://policy";

/// URI of the server capabilities & feature summary resource.
pub const RESOURCE_URI_CAPABILITIES: &str = "rustywallet://capabilities";

/// List all MCP resources exposed by this server.
pub fn list_resources() -> Vec<ResourceDefinition> {
    vec![
        ResourceDefinition {
            uri: RESOURCE_URI_POLICY.to_string(),
            name: "Active Spending Policy".to_string(),
            description: "Active non-custodial SpendingPolicy rules, rolling 24h spend total, and remaining daily budget.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDefinition {
            uri: RESOURCE_URI_CAPABILITIES.to_string(),
            name: "Server Capabilities".to_string(),
            description: "Watch-only security guarantees, enabled features (offline vs network), and available tools, resources, and prompts.".to_string(),
            mime_type: "application/json".to_string(),
        },
    ]
}

/// Read an MCP resource by URI.
pub fn read_resource(
    uri: &str,
    policy_engine: &PolicyEngine,
) -> Result<ResourceContents, McpError> {
    match uri.trim() {
        RESOURCE_URI_POLICY => {
            let snapshot = policy_engine.ledger_snapshot()?;
            let mut payload = json!({
                "watch_only": true,
                "policy": policy_engine.policy(),
                "rolling_window_secs": ROLLING_WINDOW_SECS,
                "spent_last_24h_sats": snapshot.spent_last_24h_sats,
                "remaining_daily_budget_sats": snapshot.remaining_daily_budget_sats,
                "ledger_entries": snapshot.ledger_entries,
                "ledger_mode": snapshot.ledger_mode,
                "ledger_path": snapshot.ledger_path,
                "requires_human_approval_reserves_budget": true,
            });
            if snapshot.ledger_mode == LedgerMode::Ephemeral {
                payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
            }
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|e| McpError::Internal(format!("Failed to serialize resource: {}", e)))?;
            Ok(ResourceContents {
                uri: RESOURCE_URI_POLICY.to_string(),
                mime_type: "application/json".to_string(),
                text,
            })
        }
        RESOURCE_URI_CAPABILITIES => {
            let tool_names: Vec<String> = list_tools().into_iter().map(|t| t.name).collect();
            let prompt_names: Vec<String> = list_prompts().into_iter().map(|p| p.name).collect();
            let resource_uris: Vec<String> = list_resources().into_iter().map(|r| r.uri).collect();
            let ledger_mode = policy_engine.ledger_mode();
            let mut payload = json!({
                "server": "rustywallet-mcp",
                "version": env!("CARGO_PKG_VERSION"),
                "protocol_version": MCP_PROTOCOL_VERSION,
                "watch_only": true,
                "private_keys_handled": false,
                "network_feature_enabled": cfg!(feature = "network"),
                "allow_mainnet_spending": policy_engine.policy().allow_mainnet,
                "ledger_mode": ledger_mode,
                "ledger_path": policy_engine.ledger_path().map(|p| p.display().to_string()),
                "tool_count": tool_names.len(),
                "tools": tool_names,
                "resources": resource_uris,
                "prompts": prompt_names,
            });
            if ledger_mode == LedgerMode::Ephemeral {
                payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
            }
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|e| McpError::Internal(format!("Failed to serialize resource: {}", e)))?;
            Ok(ResourceContents {
                uri: RESOURCE_URI_CAPABILITIES.to_string(),
                mime_type: "application/json".to_string(),
                text,
            })
        }
        other => Err(McpError::InvalidParams(format!(
            "Unknown resource URI '{}'",
            other
        ))),
    }
}

/// List all built-in MCP prompt templates.
pub fn list_prompts() -> Vec<PromptDefinition> {
    vec![
        PromptDefinition {
            name: "audit_psbt".to_string(),
            description: "Step-by-step security audit checklist for an unsigned or partially signed Bitcoin PSBT before hardware-wallet signing.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "psbt".to_string(),
                    description: "Base64 or hex-encoded PSBT to audit".to_string(),
                    required: true,
                },
                PromptArgument {
                    name: "network".to_string(),
                    description: "Expected Bitcoin network (testnet, signet, regtest, or mainnet)".to_string(),
                    required: false,
                },
            ],
        },
        PromptDefinition {
            name: "plan_fee_bump".to_string(),
            description: "Analyze a stuck Bitcoin transaction and plan a safe BIP125 RBF replacement or CPFP fee bump.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "raw_tx_hex".to_string(),
                    description: "Raw hex of the unconfirmed transaction".to_string(),
                    required: true,
                },
                PromptArgument {
                    name: "target_fee_rate_sat_vb".to_string(),
                    description: "Desired confirmation fee rate in sat/vB".to_string(),
                    required: false,
                },
            ],
        },
        PromptDefinition {
            name: "verify_receive_descriptor".to_string(),
            description: "Verify a watch-only BIP380 output descriptor checksum and cross-check derived receive addresses against a hardware wallet.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "descriptor".to_string(),
                    description: "Watch-only BIP380 output descriptor".to_string(),
                    required: true,
                },
                PromptArgument {
                    name: "network".to_string(),
                    description: "Target Bitcoin network (default: testnet)".to_string(),
                    required: false,
                },
                PromptArgument {
                    name: "expected_address".to_string(),
                    description: "Optional address displayed on the hardware wallet to confirm at index 0".to_string(),
                    required: false,
                },
            ],
        },
    ]
}

/// Render a built-in prompt template with caller-supplied arguments.
pub fn get_prompt(
    name: &str,
    arguments: &BTreeMap<String, String>,
) -> Result<PromptGetResult, McpError> {
    match name {
        "audit_psbt" => {
            let psbt = arguments
                .get("psbt")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    McpError::InvalidParams(
                        "Prompt 'audit_psbt' requires non-empty argument 'psbt'".to_string(),
                    )
                })?;
            let network = arguments
                .get("network")
                .map(String::as_str)
                .unwrap_or("testnet");
            let text = format!(
                "Audit the following Bitcoin PSBT for safety before signing on a hardware wallet.\n\
                 Expected network: {network}\n\
                 PSBT: {psbt}\n\n\
                 Follow this checklist using the rustywallet-mcp tools:\n\
                 1. Call `bitcoin_psbt_inspect` with the PSBT and network.\n\
                 2. Call `bitcoin_policy_check` with the PSBT and network to verify active SpendingPolicy compliance.\n\
                 3. Confirm every input includes `witness_utxo` so the fee is cryptographically verifiable.\n\
                 4. Verify every destination address, amount (sats & BTC), change output, RBF signaling, locktime, and fee rate.\n\
                 5. Summarize any warnings, policy blocks, or human-approval requirements clearly before recommending signing."
            );
            Ok(PromptGetResult {
                description: "Non-custodial PSBT security audit workflow".to_string(),
                messages: vec![PromptMessage {
                    role: "user".to_string(),
                    content: ContentBlock::text(text),
                }],
            })
        }
        "plan_fee_bump" => {
            let raw_tx_hex = arguments
                .get("raw_tx_hex")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    McpError::InvalidParams(
                        "Prompt 'plan_fee_bump' requires non-empty argument 'raw_tx_hex'"
                            .to_string(),
                    )
                })?;
            let target_rate = arguments
                .get("target_fee_rate_sat_vb")
                .map(String::as_str)
                .unwrap_or("live recommended fastest rate");
            let text = format!(
                "Analyze this unconfirmed Bitcoin transaction and plan a fee bump (target rate: {target_rate} sat/vB).\n\
                 Raw TX hex: {raw_tx_hex}\n\n\
                 Steps:\n\
                 1. Call `bitcoin_tx_inspect` to inspect txid, vsize, outputs, and whether BIP125 RBF is signaled.\n\
                 2. If live network tools are enabled, call `bitcoin_mempool_fees` to confirm current fee rates.\n\
                 3. Call `bitcoin_tx_estimate_fee` to calculate the replacement (RBF) or child (CPFP) fee in sats.\n\
                 4. Read `rustywallet://policy` to confirm the bumped fee stays within `max_fee_sats` and `max_fee_rate_sat_vb`.\n\
                 5. Recommend either an RBF replacement PSBT (if `rbf_enabled` is true) or a CPFP child PSBT."
            );
            Ok(PromptGetResult {
                description: "Bitcoin transaction fee-bump (RBF / CPFP) planning workflow"
                    .to_string(),
                messages: vec![PromptMessage {
                    role: "user".to_string(),
                    content: ContentBlock::text(text),
                }],
            })
        }
        "verify_receive_descriptor" => {
            let descriptor = arguments
                .get("descriptor")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    McpError::InvalidParams(
                        "Prompt 'verify_receive_descriptor' requires non-empty argument 'descriptor'"
                            .to_string(),
                    )
                })?;
            let network = arguments
                .get("network")
                .map(String::as_str)
                .unwrap_or("testnet");
            let expected = arguments
                .get("expected_address")
                .map(|a| format!("\nExpected address at index 0: {a}"))
                .unwrap_or_default();
            let text = format!(
                "Verify this watch-only Bitcoin output descriptor before receiving funds.\n\
                 Network: {network}\n\
                 Descriptor: {descriptor}{expected}\n\n\
                 Steps:\n\
                 1. Call `bitcoin_descriptor_inspect` to validate syntax, BIP380 checksum, script type, and confirm watch-only safety.\n\
                 2. Call `bitcoin_descriptor_derive` for indices 0..5 on `{network}`.\n\
                 3. Call `bitcoin_address_inspect` on index 0 to double-check scriptPubKey and Electrum scripthash.\n\
                 4. Confirm index 0 matches the expected hardware-wallet address (if supplied) and report the canonical checksummed descriptor."
            );
            Ok(PromptGetResult {
                description: "Watch-only BIP380 descriptor verification workflow".to_string(),
                messages: vec![PromptMessage {
                    role: "user".to_string(),
                    content: ContentBlock::text(text),
                }],
            })
        }
        other => Err(McpError::InvalidParams(format!(
            "Unknown prompt '{}'",
            other
        ))),
    }
}
