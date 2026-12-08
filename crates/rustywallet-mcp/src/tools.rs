//! Watch-only Bitcoin MCP tool registry and implementations.
//!
//! Exposes 15 offline Bitcoin tools (always available) plus 3 optional
//! `network`-feature tools (Electrum balance/UTXOs and Mempool fee estimates).
//! Private keys are strictly refused and never exposed in tool outputs.

use crate::error::McpError;
use crate::ledger::{LedgerMode, EPHEMERAL_LEDGER_WARNING};
use crate::policy::{PolicyDecision, PolicyEngine, ProposedOutput, ProposedSpend};
use crate::protocol::{ToolCallResult, ToolDefinition};
use crate::tx_codec::{
    classify_script_pubkey, decode_base58check, decode_raw_transaction, electrum_scripthash,
    encode_base58check, format_btc, hash160, inspect_address, parse_bitcoin_address, parse_psbt,
    reject_private_key_material, BitcoinNetworkKind,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bech32::Hrp;
use rustywallet_address::{P2PKHAddress, P2WPKHAddress};
use rustywallet_descriptor::{
    add_checksum, derive_address as descriptor_derive_address, generate_script_pubkey,
    strip_checksum, verify_checksum, Descriptor,
};
use rustywallet_frost::prelude::{GroupPublicKey, Identifier, PublicKeyPackage, VerificationShare};
use rustywallet_hd::{ExtendedPublicKey, Network as HdNetwork};
use rustywallet_keys::public_key::PublicKey;
use rustywallet_lightning::{Bolt11Invoice, Bolt12Offer};
use rustywallet_multisig::{CoordinatorSession, EcdsaScriptType, MultisigWallet};
use rustywallet_musig::KeyAggContext;
use rustywallet_psbt::{Psbt, TxOut};
use rustywallet_signer::{
    bitcoin::verify_bitcoin_message,
    ethereum::{format_address as format_eth_address, recover_ethereum_address},
    recover_public_key,
    signature::{RecoverableSignature, Signature},
    SchnorrSignature, SchnorrVerifier, XOnlyPublicKey as SignerXOnlyPublicKey,
};
use rustywallet_taproot::{
    compute_tweak, tweak_public_key, TapNodeHash, TaprootOutput, XOnlyPublicKey,
};
use rustywallet_tx::{is_dust, Transaction, TxInput, TxOutput};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Maximum number of addresses derived in a single MCP tool invocation.
const MAX_DERIVE_COUNT: u32 = 100;

/// Maximum number of PSBTs combined in a single `bitcoin_psbt_combine` call.
const MAX_COMBINE_PSBTS: usize = 32;

/// Maximum number of inputs or outputs accepted in `bitcoin_psbt_build_unsigned`.
const MAX_BUILD_IO: usize = 500;

/// Return metadata and JSON Schemas for all tools available in this build.
pub fn list_tools() -> Vec<ToolDefinition> {
    #[cfg_attr(not(feature = "network"), allow(unused_mut))]
    let mut tools = vec![
        ToolDefinition {
            name: "bitcoin_address_inspect".to_string(),
            description: "Inspect and validate any Bitcoin (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352 Silent Payment) or Ethereum address, returning network, script type, payload, scriptPubKey hex, and Electrum scripthash.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "description": "Bitcoin or Ethereum address string to inspect"
                    }
                },
                "required": ["address"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_xpub_derive".to_string(),
            description: "Watch-only BIP44/49/84/86 address derivation from an extended public key (xpub/tpub/ypub/zpub/upub/vpub). Refuses private keys (xprv/tprv).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "xpub": {
                        "type": "string",
                        "description": "Account-level extended public key (xpub, tpub, ypub, zpub, upub, or vpub)"
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["bip44", "bip49", "bip84", "bip86"],
                        "description": "Address derivation standard (default inferred from SLIP-132 prefix or bip84)"
                    },
                    "change": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 1,
                        "default": 0,
                        "description": "Chain branch: 0 for external receive, 1 for internal change"
                    },
                    "start_index": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Starting child address index (non-hardened)"
                    },
                    "count": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 5,
                        "description": "Number of addresses to derive (1..=100)"
                    },
                    "network": {
                        "type": "string",
                        "enum": ["mainnet", "testnet", "signet", "regtest"],
                        "description": "Optional network override (inferred from xpub version bytes if omitted)"
                    }
                },
                "required": ["xpub"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_descriptor_inspect".to_string(),
            description: "Parse and inspect a watch-only BIP380-386 output descriptor, validating or computing its BIP380 checksum and reporting script/SegWit/Taproot/wildcard properties.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "descriptor": {
                        "type": "string",
                        "description": "Watch-only BIP380 output descriptor (with or without #checksum)"
                    }
                },
                "required": ["descriptor"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_descriptor_derive".to_string(),
            description: "Derive watch-only Bitcoin addresses, scriptPubKeys, and Electrum scripthashes from a BIP380 output descriptor over an index range.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "descriptor": {
                        "type": "string",
                        "description": "Watch-only BIP380 output descriptor"
                    },
                    "network": {
                        "type": "string",
                        "enum": ["mainnet", "testnet", "signet", "regtest"],
                        "default": "testnet",
                        "description": "Target Bitcoin network for address encoding"
                    },
                    "start_index": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "First derivation index (used when descriptor has wildcard)"
                    },
                    "count": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 5,
                        "description": "Number of addresses to derive (1..=100)"
                    }
                },
                "required": ["descriptor"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_tx_inspect".to_string(),
            description: "Decode a raw Bitcoin transaction hex (legacy or SegWit) into txid, wtxid, version, weight, vsize, locktime, RBF signaling, inputs, and classified outputs.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "raw_tx_hex": {
                        "type": "string",
                        "description": "Consensus-serialized raw Bitcoin transaction in hex"
                    }
                },
                "required": ["raw_tx_hex"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_tx_estimate_fee".to_string(),
            description: "Estimate Bitcoin transaction weight units, virtual size (vB), total fee (sats/BTC), and dust threshold for a given input/output shape and fee rate.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "inputs": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Number of transaction inputs"
                    },
                    "outputs": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Number of transaction outputs"
                    },
                    "input_type": {
                        "type": "string",
                        "enum": ["p2wpkh", "p2tr", "p2pkh", "p2sh-p2wpkh"],
                        "default": "p2wpkh",
                        "description": "Input script type"
                    },
                    "output_type": {
                        "type": "string",
                        "enum": ["p2wpkh", "p2tr", "p2pkh", "p2sh"],
                        "default": "p2wpkh",
                        "description": "Output script type"
                    },
                    "fee_rate_sat_vb": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Target fee rate in sat/vB"
                    },
                    "check_dust_sats": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional output value in satoshis to test against the dust relay threshold"
                    }
                },
                "required": ["inputs", "outputs", "fee_rate_sat_vb"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_psbt_inspect".to_string(),
            description: "Inspect a BIP174/BIP370 PSBT (base64 or hex): version, inputs, outputs, UTXOs, fee, signing progress, decoded unsigned transaction, and non-mutating spending policy preview.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "psbt": {
                        "type": "string",
                        "description": "Base64 or hex-encoded PSBT"
                    },
                    "network": {
                        "type": "string",
                        "enum": ["mainnet", "testnet", "signet", "regtest"],
                        "description": "Optional network context for address rendering and policy preview"
                    }
                },
                "required": ["psbt"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_psbt_build_unsigned".to_string(),
            description: "Build a policy-enforced unsigned BIP174 PSBT from UTXOs, recipient outputs, optional change address, and fee rate. Enforces active SpendingPolicy (mainnet guard, per-tx cap, 24h rolling limit, allowlist, fee caps, human approval threshold).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "enum": ["testnet", "signet", "regtest", "mainnet"],
                        "default": "testnet",
                        "description": "Target Bitcoin network (mainnet blocked unless policy allow_mainnet=true)"
                    },
                    "utxos": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "txid": { "type": "string", "description": "Previous TXID (64 hex chars, display byte order)" },
                                "vout": { "type": "integer", "minimum": 0 },
                                "value_sats": { "type": "integer", "minimum": 1 },
                                "address": { "type": "string", "description": "Optional UTXO address (used to derive scriptPubKey)" },
                                "script_pubkey_hex": { "type": "string", "description": "Optional raw scriptPubKey hex if address omitted" },
                                "sequence": { "type": "integer", "minimum": 0, "description": "Optional explicit nSequence override" }
                            },
                            "required": ["txid", "vout", "value_sats"],
                            "additionalProperties": false
                        }
                    },
                    "outputs": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "address": { "type": "string", "description": "Destination Bitcoin address" },
                                "amount_sats": { "type": "integer", "minimum": 1 }
                            },
                            "required": ["address", "amount_sats"],
                            "additionalProperties": false
                        }
                    },
                    "change_address": {
                        "type": "string",
                        "description": "Optional change address for excess satoshis above dust"
                    },
                    "fee_rate_sat_vb": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Target fee rate in sat/vB"
                    },
                    "rbf": {
                        "type": "boolean",
                        "default": true,
                        "description": "Enable BIP125 Replace-By-Fee signaling (nSequence = 0xfffffffd)"
                    },
                    "locktime": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Transaction nLockTime"
                    }
                },
                "required": ["utxos", "outputs", "fee_rate_sat_vb"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_psbt_combine".to_string(),
            description: "Combine two or more compatible PSBTs (base64 or hex) containing partial signatures from separate hardware or remote signers.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "psbts": {
                        "type": "array",
                        "minItems": 2,
                        "maxItems": 32,
                        "items": { "type": "string" },
                        "description": "List of base64 or hex-encoded PSBTs to merge"
                    }
                },
                "required": ["psbts"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_psbt_finalize_extract".to_string(),
            description: "Finalize a signed PSBT (if not already finalized) and extract the broadcast-ready consensus raw transaction hex and TXID.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "psbt": {
                        "type": "string",
                        "description": "Signed PSBT in base64 or hex"
                    }
                },
                "required": ["psbt"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_lightning_decode".to_string(),
            description: "Auto-detect and decode a Lightning Network BOLT11 invoice (lnbc/lntb/lnbcrt) or BOLT12 reusable offer (lno1).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "payment_request": {
                        "type": "string",
                        "description": "BOLT11 invoice or BOLT12 offer string (optional lightning: prefix accepted)"
                    }
                },
                "required": ["payment_request"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_verify_signature".to_string(),
            description: "Verify cryptographic signatures without private keys: BIP-137 Bitcoin signed messages, EIP-191 Ethereum personal_sign, and BIP340 Schnorr signatures.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "scheme": {
                        "type": "string",
                        "enum": ["bip137", "eip191", "bip340"],
                        "description": "Signature scheme to verify"
                    },
                    "target": {
                        "type": "string",
                        "description": "Bitcoin address/pubkey (bip137), Ethereum 0x address (eip191), or 32-byte x-only/33-byte compressed pubkey hex (bip340)"
                    },
                    "message": {
                        "type": "string",
                        "description": "Original UTF-8 message (or 64-char hex 32-byte digest for bip340 when hash_message=false)"
                    },
                    "signature": {
                        "type": "string",
                        "description": "Base64 signature (bip137) or hex signature (65-byte eip191 / 64-byte bip340)"
                    },
                    "hash_message": {
                        "type": "boolean",
                        "default": true,
                        "description": "For bip340: if true, SHA-256 hash UTF-8 message; if false, parse message as 32-byte hex digest"
                    }
                },
                "required": ["scheme", "target", "message", "signature"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_policy_check".to_string(),
            description: "Dry-run a proposed spend or PSBT against the active non-custodial SpendingPolicy without mutating the 24h spend ledger.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "psbt": {
                        "type": "string",
                        "description": "Optional base64 or hex PSBT to evaluate"
                    },
                    "network": {
                        "type": "string",
                        "enum": ["mainnet", "testnet", "signet", "regtest"],
                        "description": "Target Bitcoin network (required when evaluating raw outputs; optional context for PSBT)"
                    },
                    "outputs": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "address": { "type": "string" },
                                "amount_sats": { "type": "integer", "minimum": 0 },
                                "is_change": { "type": "boolean", "default": false }
                            },
                            "required": ["amount_sats"],
                            "additionalProperties": false
                        },
                        "description": "Proposed outputs when evaluating without a PSBT"
                    },
                    "fee_sats": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Proposed transaction fee in satoshis"
                    },
                    "vsize": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional estimated virtual size in vB"
                    },
                    "fee_rate_sat_vb": {
                        "type": "number",
                        "minimum": 0,
                        "description": "Optional explicit fee rate in sat/vB"
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_multisig_session_create".to_string(),
            description: "Create a watch-only coordinator-side multi-party signing session proposal (CoordinatorSession) for ECDSA M-of-N, BIP327 MuSig2, or FROST threshold Schnorr without touching private keys.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "scheme": {
                        "type": "string",
                        "enum": ["ecdsa", "musig2", "frost"],
                        "description": "Multi-party signing scheme"
                    },
                    "message_hex": {
                        "type": "string",
                        "description": "32-byte sighash or message digest in hex (64 hex chars)"
                    },
                    "network": {
                        "type": "string",
                        "enum": ["testnet", "signet", "regtest", "mainnet"],
                        "default": "testnet",
                        "description": "Network for address derivation"
                    },
                    "script_type": {
                        "type": "string",
                        "enum": ["p2wsh", "p2sh", "p2sh_p2wsh"],
                        "default": "p2wsh",
                        "description": "Output script type for ECDSA multisig"
                    },
                    "threshold": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Required signature threshold (required for ecdsa and frost)"
                    },
                    "pubkeys": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "33-byte compressed participant public keys in hex (for ecdsa and musig2)"
                    },
                    "group_pubkey": {
                        "type": "string",
                        "description": "33-byte compressed FROST group public key in hex (for frost)"
                    },
                    "verification_shares": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "integer", "minimum": 1 },
                                "pubkey": { "type": "string" }
                            },
                            "required": ["id", "pubkey"],
                            "additionalProperties": false
                        },
                        "description": "FROST participant verification shares (for frost)"
                    },
                    "taproot_tweak": {
                        "type": "boolean",
                        "default": true,
                        "description": "Apply BIP341 key-path Taproot tweak for musig2/frost Taproot signing"
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional session expiration window in seconds"
                    }
                },
                "required": ["scheme", "message_hex"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "bitcoin_taproot_tweak".to_string(),
            description: "Compute a BIP341 Taproot tweaked output key, parity, scriptPubKey, and P2TR address from an internal public key and optional MAST merkle root.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "internal_pubkey": {
                        "type": "string",
                        "description": "32-byte x-only or 33-byte compressed internal public key in hex"
                    },
                    "merkle_root_hex": {
                        "type": "string",
                        "description": "Optional 32-byte TapTree merkle root in hex (omit for key-path only)"
                    },
                    "network": {
                        "type": "string",
                        "enum": ["mainnet", "testnet", "signet", "regtest"],
                        "default": "testnet",
                        "description": "Target Bitcoin network for P2TR address encoding"
                    }
                },
                "required": ["internal_pubkey"],
                "additionalProperties": false
            }),
        },
    ];

    #[cfg(feature = "network")]
    {
        tools.push(ToolDefinition {
            name: "bitcoin_electrum_balance".to_string(),
            description: "Query confirmed and unconfirmed Bitcoin address balance from an Electrum server over TLS or TCP.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "address": { "type": "string", "description": "Bitcoin address to query" },
                    "server": { "type": "string", "default": "electrum.blockstream.info", "description": "Electrum server hostname" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional server port (default 50002 SSL / 50001 TCP)" },
                    "use_ssl": { "type": "boolean", "default": true, "description": "Use TLS/SSL connection" }
                },
                "required": ["address"],
                "additionalProperties": false
            }),
        });
        tools.push(ToolDefinition {
            name: "bitcoin_electrum_utxos".to_string(),
            description: "List unspent transaction outputs (UTXOs) for a Bitcoin address from an Electrum server.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "address": { "type": "string", "description": "Bitcoin address to query" },
                    "server": { "type": "string", "default": "electrum.blockstream.info", "description": "Electrum server hostname" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional server port (default 50002 SSL / 50001 TCP)" },
                    "use_ssl": { "type": "boolean", "default": true, "description": "Use TLS/SSL connection" }
                },
                "required": ["address"],
                "additionalProperties": false
            }),
        });
        tools.push(ToolDefinition {
            name: "bitcoin_mempool_fees".to_string(),
            description: "Fetch live recommended Bitcoin fee rates (fastest, 30m, 1h, economy, minimum) from Mempool.space or a custom Esplora/Mempool API endpoint.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "network": {
                        "type": "string",
                        "enum": ["mainnet", "testnet", "testnet4", "signet"],
                        "default": "mainnet",
                        "description": "Mempool.space network"
                    },
                    "base_url": {
                        "type": "string",
                        "description": "Optional custom Mempool API base URL"
                    }
                },
                "additionalProperties": false
            }),
        });
    }

    tools
}

/// Dispatch a `tools/call` invocation by name against the active [`PolicyEngine`].
pub async fn call_tool(
    name: &str,
    arguments: &Value,
    policy_engine: &mut PolicyEngine,
) -> Result<ToolCallResult, McpError> {
    let args = match arguments {
        Value::Object(_) => arguments,
        Value::Null => &Value::Object(serde_json::Map::new()),
        _ => {
            return Err(McpError::InvalidParams(
                "Tool arguments must be a JSON object".to_string(),
            ));
        }
    };

    match name {
        "bitcoin_address_inspect" => tool_address_inspect(args),
        "bitcoin_xpub_derive" => tool_xpub_derive(args),
        "bitcoin_descriptor_inspect" => tool_descriptor_inspect(args),
        "bitcoin_descriptor_derive" => tool_descriptor_derive(args),
        "bitcoin_tx_inspect" => tool_tx_inspect(args),
        "bitcoin_tx_estimate_fee" => tool_tx_estimate_fee(args),
        "bitcoin_psbt_inspect" => tool_psbt_inspect(args, policy_engine),
        "bitcoin_psbt_build_unsigned" => tool_psbt_build_unsigned(args, policy_engine),
        "bitcoin_psbt_combine" => tool_psbt_combine(args),
        "bitcoin_psbt_finalize_extract" => tool_psbt_finalize_extract(args),
        "bitcoin_lightning_decode" => tool_lightning_decode(args),
        "bitcoin_verify_signature" => tool_verify_signature(args),
        "bitcoin_policy_check" => tool_policy_check(args, policy_engine),
        "bitcoin_multisig_session_create" => tool_multisig_session_create(args),
        "bitcoin_taproot_tweak" => tool_taproot_tweak(args),
        #[cfg(feature = "network")]
        "bitcoin_electrum_balance" => tool_electrum_balance(args).await,
        #[cfg(feature = "network")]
        "bitcoin_electrum_utxos" => tool_electrum_utxos(args).await,
        #[cfg(feature = "network")]
        "bitcoin_mempool_fees" => tool_mempool_fees(args).await,
        unknown => Err(McpError::MethodNotFound(format!(
            "Unknown tool '{}'",
            unknown
        ))),
    }
}

// ---------------------------------------------------------------------------
// Argument extraction helpers (strict, zero-panic)
// ---------------------------------------------------------------------------

fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, McpError> {
    args.get(field).and_then(Value::as_str).ok_or_else(|| {
        McpError::InvalidParams(format!("Missing required string field '{}'", field))
    })
}

fn opt_str<'a>(args: &'a Value, field: &str) -> Result<Option<&'a str>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpError::InvalidParams(format!(
            "Field '{}' must be a string",
            field
        ))),
    }
}

fn req_u64(args: &Value, field: &str) -> Result<u64, McpError> {
    args.get(field).and_then(Value::as_u64).ok_or_else(|| {
        McpError::InvalidParams(format!("Missing required non-negative integer '{}'", field))
    })
}

fn opt_u64(args: &Value, field: &str) -> Result<Option<u64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            McpError::InvalidParams(format!("Field '{}' must be a non-negative integer", field))
        }),
    }
}

fn opt_bool(args: &Value, field: &str, default: bool) -> Result<bool, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(McpError::InvalidParams(format!(
            "Field '{}' must be a boolean",
            field
        ))),
    }
}

fn strip_0x(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
}

fn decode_hex_32(s: &str, label: &str) -> Result<[u8; 32], McpError> {
    let bytes = hex::decode(strip_0x(s))
        .map_err(|e| McpError::InvalidParams(format!("Invalid {} hex: {}", label, e)))?;
    if bytes.len() != 32 {
        return Err(McpError::InvalidParams(format!(
            "{} must be 32 bytes (64 hex chars), got {} bytes",
            label,
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_hex_33(s: &str, label: &str) -> Result<[u8; 33], McpError> {
    let bytes = hex::decode(strip_0x(s))
        .map_err(|e| McpError::InvalidParams(format!("Invalid {} hex: {}", label, e)))?;
    if bytes.len() != 33 {
        return Err(McpError::InvalidParams(format!(
            "{} must be 33-byte compressed pubkey (66 hex chars), got {} bytes",
            label,
            bytes.len()
        )));
    }
    // Validate point on secp256k1
    secp256k1::PublicKey::from_slice(&bytes)
        .map_err(|e| McpError::InvalidParams(format!("Invalid {} public key: {}", label, e)))?;
    let mut out = [0u8; 33];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tool 1: bitcoin_address_inspect
// ---------------------------------------------------------------------------

fn tool_address_inspect(args: &Value) -> Result<ToolCallResult, McpError> {
    let address = req_str(args, "address")?;
    let inspection = inspect_address(address);
    let val = serde_json::to_value(&inspection)
        .map_err(|e| McpError::Internal(format!("Serialize failed: {}", e)))?;
    Ok(ToolCallResult::ok_json(&val))
}

// ---------------------------------------------------------------------------
// Tool 2: bitcoin_xpub_derive
// ---------------------------------------------------------------------------

/// Normalize SLIP-132 public extended key prefixes (`ypub`/`zpub`/`upub`/`vpub`) to standard
/// BIP32 `xpub`/`tpub` while returning the inferred network and default derivation scheme.
fn normalize_extended_pubkey(
    raw: &str,
) -> Result<(ExtendedPublicKey, BitcoinNetworkKind, &'static str), McpError> {
    let trimmed = raw.trim();
    reject_private_key_material(trimmed)?;

    let mut payload = decode_base58check(trimmed)?;
    if payload.len() != 78 {
        return Err(McpError::InvalidParams(format!(
            "Invalid extended public key payload length: expected 78 bytes, got {}",
            payload.len()
        )));
    }

    let version = [payload[0], payload[1], payload[2], payload[3]];
    let (normalized_ver, net, default_scheme) = match version {
        // xpub (mainnet BIP44/84/86)
        [0x04, 0x88, 0xb2, 0x1e] => (
            [0x04, 0x88, 0xb2, 0x1e],
            BitcoinNetworkKind::Mainnet,
            "bip84",
        ),
        // ypub (mainnet BIP49 P2SH-P2WPKH)
        [0x04, 0x9d, 0x7c, 0xb2] => (
            [0x04, 0x88, 0xb2, 0x1e],
            BitcoinNetworkKind::Mainnet,
            "bip49",
        ),
        // zpub (mainnet BIP84 P2WPKH)
        [0x04, 0xb2, 0x47, 0x46] => (
            [0x04, 0x88, 0xb2, 0x1e],
            BitcoinNetworkKind::Mainnet,
            "bip84",
        ),
        // tpub (testnet BIP44/84/86)
        [0x04, 0x35, 0x87, 0xcf] => (
            [0x04, 0x35, 0x87, 0xcf],
            BitcoinNetworkKind::Testnet,
            "bip84",
        ),
        // upub (testnet BIP49 P2SH-P2WPKH)
        [0x04, 0x4a, 0x52, 0x62] => (
            [0x04, 0x35, 0x87, 0xcf],
            BitcoinNetworkKind::Testnet,
            "bip49",
        ),
        // vpub (testnet BIP84 P2WPKH)
        [0x04, 0x5f, 0x1c, 0xf6] => (
            [0x04, 0x35, 0x87, 0xcf],
            BitcoinNetworkKind::Testnet,
            "bip84",
        ),
        // Private version bytes explicitly rejected
        [0x04, 0x88, 0xad, 0xe4]
        | [0x04, 0x9d, 0x78, 0x78]
        | [0x04, 0xb2, 0x43, 0x0c]
        | [0x04, 0x35, 0x83, 0x94]
        | [0x04, 0x4a, 0x4e, 0x28]
        | [0x04, 0x5f, 0x18, 0xbc] => {
            payload.zeroize();
            return Err(McpError::WatchOnlyViolation(
                "Refusing extended private key version bytes in watch-only MCP server".to_string(),
            ));
        }
        _ => {
            return Err(McpError::InvalidParams(format!(
                "Unsupported extended public key version bytes: {:02x}{:02x}{:02x}{:02x}",
                version[0], version[1], version[2], version[3]
            )));
        }
    };

    payload[0..4].copy_from_slice(&normalized_ver);
    let normalized_xpub = bs58::encode(&payload).with_check().into_string();
    let xpub = ExtendedPublicKey::from_xpub(&normalized_xpub)
        .map_err(|e| McpError::InvalidParams(format!("Invalid extended public key: {}", e)))?;

    // Confirm HdNetwork matches
    let _ = match xpub.network() {
        HdNetwork::Mainnet => BitcoinNetworkKind::Mainnet,
        HdNetwork::Testnet => BitcoinNetworkKind::Testnet,
    };

    Ok((xpub, net, default_scheme))
}

fn derive_address_for_scheme(
    pubkey: &PublicKey,
    scheme: &str,
    network: BitcoinNetworkKind,
) -> Result<(String, Vec<u8>), McpError> {
    let compressed = pubkey.to_compressed();
    let addr_net = network.to_address_network();

    match scheme {
        "bip44" => {
            let addr = P2PKHAddress::from_public_key(pubkey, addr_net)
                .map_err(|e| McpError::Internal(format!("P2PKH derivation failed: {}", e)))?
                .to_string();
            let h = hash160(&compressed);
            let mut spk = Vec::with_capacity(25);
            spk.extend_from_slice(&[0x76, 0xa9, 0x14]);
            spk.extend_from_slice(&h);
            spk.extend_from_slice(&[0x88, 0xac]);
            Ok((addr, spk))
        }
        "bip49" => {
            let pkh = hash160(&compressed);
            let mut redeem = Vec::with_capacity(22);
            redeem.extend_from_slice(&[0x00, 0x14]);
            redeem.extend_from_slice(&pkh);
            let sh = hash160(&redeem);
            let ver = if network.is_mainnet() { 0x05 } else { 0xc4 };
            let addr = encode_base58check(ver, &sh);
            let mut spk = Vec::with_capacity(23);
            spk.extend_from_slice(&[0xa9, 0x14]);
            spk.extend_from_slice(&sh);
            spk.push(0x87);
            Ok((addr, spk))
        }
        "bip84" => {
            let pkh = hash160(&compressed);
            let addr = if network == BitcoinNetworkKind::Regtest {
                let hrp = Hrp::parse("bcrt")
                    .map_err(|e| McpError::Internal(format!("HRP parse error: {}", e)))?;
                bech32::segwit::encode(hrp, bech32::segwit::VERSION_0, &pkh)
                    .map_err(|e| McpError::Internal(format!("Bech32 encode error: {}", e)))?
            } else {
                P2WPKHAddress::from_public_key(pubkey, addr_net)
                    .map_err(|e| McpError::Internal(format!("P2WPKH derivation failed: {}", e)))?
                    .to_string()
            };
            let mut spk = Vec::with_capacity(22);
            spk.extend_from_slice(&[0x00, 0x14]);
            spk.extend_from_slice(&pkh);
            Ok((addr, spk))
        }
        "bip86" => {
            let secp_pk = secp256k1::PublicKey::from_slice(&compressed)
                .map_err(|e| McpError::Internal(format!("Invalid pubkey: {}", e)))?;
            let (xonly_inner, _) = secp_pk.x_only_public_key();
            let internal = XOnlyPublicKey::from_inner(xonly_inner);
            let output = TaprootOutput::key_path_only(internal)
                .map_err(|e| McpError::Internal(format!("Taproot tweak failed: {}", e)))?;
            let addr = output
                .address(network.to_taproot_network())
                .map_err(|e| McpError::Internal(format!("P2TR encode failed: {}", e)))?;
            Ok((addr, output.script_pubkey()))
        }
        other => Err(McpError::InvalidParams(format!(
            "Unsupported scheme '{}' (expected bip44, bip49, bip84, or bip86)",
            other
        ))),
    }
}

fn tool_xpub_derive(args: &Value) -> Result<ToolCallResult, McpError> {
    let xpub_str = req_str(args, "xpub")?;
    let (xpub, inferred_net, default_scheme) = normalize_extended_pubkey(xpub_str)?;

    let scheme = opt_str(args, "scheme")?
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| default_scheme.to_string());
    let network = match opt_str(args, "network")? {
        Some(n) => n.parse::<BitcoinNetworkKind>()?,
        None => inferred_net,
    };

    let change_u64 = opt_u64(args, "change")?.unwrap_or(0);
    if change_u64 > 1 {
        return Err(McpError::InvalidParams(
            "Field 'change' must be 0 (receive) or 1 (change)".to_string(),
        ));
    }
    let change = change_u64 as u32;

    let start_u64 = opt_u64(args, "start_index")?.unwrap_or(0);
    let count_u64 = opt_u64(args, "count")?.unwrap_or(5);
    if count_u64 == 0 || count_u64 > u64::from(MAX_DERIVE_COUNT) {
        return Err(McpError::InvalidParams(format!(
            "Field 'count' must be between 1 and {}",
            MAX_DERIVE_COUNT
        )));
    }
    let start_index = u32::try_from(start_u64)
        .map_err(|_| McpError::InvalidParams("start_index exceeds u32".to_string()))?;
    let count = count_u64 as u32;
    let end_index = start_index
        .checked_add(count)
        .ok_or_else(|| McpError::InvalidParams("Derivation index overflow".to_string()))?;
    if end_index >= 0x8000_0000 {
        return Err(McpError::InvalidParams(
            "Watch-only derivation cannot use hardened child indices (>= 2^31)".to_string(),
        ));
    }

    let branch = xpub.derive_child(change).map_err(|e| {
        McpError::InvalidParams(format!("Failed to derive branch {}: {}", change, e))
    })?;

    let mut derived = Vec::with_capacity(count as usize);
    for idx in start_index..end_index {
        let child = branch.derive_child(idx).map_err(|e| {
            McpError::InvalidParams(format!("Failed to derive child {}/{}: {}", change, idx, e))
        })?;
        let pk = child.public_key();
        let (address, spk) = derive_address_for_scheme(&pk, &scheme, network)?;
        derived.push(json!({
            "index": idx,
            "relative_path": format!("{}/{}", change, idx),
            "public_key_hex": hex::encode(pk.to_compressed()),
            "address": address,
            "script_pubkey_hex": hex::encode(&spk),
            "electrum_scripthash": electrum_scripthash(&spk),
        }));
    }

    Ok(ToolCallResult::ok_json(&json!({
        "watch_only": true,
        "fingerprint": hex::encode(xpub.fingerprint()),
        "depth": xpub.depth(),
        "network": network.to_string(),
        "scheme": scheme,
        "change": change,
        "start_index": start_index,
        "count": derived.len(),
        "addresses": derived,
    })))
}

// ---------------------------------------------------------------------------
// Tool 3 & 4: bitcoin_descriptor_inspect & bitcoin_descriptor_derive
// ---------------------------------------------------------------------------

fn tool_descriptor_inspect(args: &Value) -> Result<ToolCallResult, McpError> {
    let raw = req_str(args, "descriptor")?.trim();
    reject_private_key_material(raw)?;

    let has_checksum = raw.contains('#');
    let checksum_valid = if has_checksum {
        verify_checksum(raw).is_ok()
    } else {
        true
    };
    let parsed = Descriptor::parse(raw)
        .map_err(|e| McpError::InvalidParams(format!("Invalid BIP380 descriptor: {}", e)))?;

    let body = strip_checksum(raw);
    let canonical_with_checksum = add_checksum(body);
    let checksum = canonical_with_checksum
        .rsplit_once('#')
        .map(|(_, c)| c.to_string())
        .unwrap_or_default();

    let sample_script = generate_script_pubkey(&parsed, 0).ok();
    let sample_script_type = sample_script
        .as_ref()
        .map(|s| format!("{:?}", s.script_type()));

    Ok(ToolCallResult::ok_json(&json!({
        "valid": true,
        "watch_only": true,
        "descriptor_type": parsed.descriptor_type(),
        "is_segwit": parsed.is_segwit(),
        "is_taproot": parsed.is_taproot(),
        "has_wildcard": parsed.has_wildcard(),
        "has_checksum": has_checksum,
        "checksum_valid": checksum_valid,
        "checksum": checksum,
        "canonical_with_checksum": canonical_with_checksum,
        "sample_script_type": sample_script_type,
    })))
}

fn tool_descriptor_derive(args: &Value) -> Result<ToolCallResult, McpError> {
    let raw = req_str(args, "descriptor")?.trim();
    reject_private_key_material(raw)?;

    let network = match opt_str(args, "network")? {
        Some(n) => n.parse::<BitcoinNetworkKind>()?,
        None => BitcoinNetworkKind::Testnet,
    };
    let start_u64 = opt_u64(args, "start_index")?.unwrap_or(0);
    let count_u64 = opt_u64(args, "count")?.unwrap_or(5);
    if count_u64 == 0 || count_u64 > u64::from(MAX_DERIVE_COUNT) {
        return Err(McpError::InvalidParams(format!(
            "Field 'count' must be between 1 and {}",
            MAX_DERIVE_COUNT
        )));
    }
    let start_index = u32::try_from(start_u64)
        .map_err(|_| McpError::InvalidParams("start_index exceeds u32".to_string()))?;

    let desc = Descriptor::parse(raw)
        .map_err(|e| McpError::InvalidParams(format!("Invalid BIP380 descriptor: {}", e)))?;

    let effective_count = if desc.has_wildcard() {
        count_u64 as u32
    } else {
        1
    };
    let end_index = start_index
        .checked_add(effective_count)
        .ok_or_else(|| McpError::InvalidParams("Descriptor index overflow".to_string()))?;

    let addr_net = network.to_address_network();
    let mut entries = Vec::with_capacity(effective_count as usize);

    for idx in start_index..end_index {
        let spk = generate_script_pubkey(&desc, idx).map_err(|e| {
            McpError::InvalidParams(format!("Failed to generate scriptPubKey at {}: {}", idx, e))
        })?;
        let spk_bytes = spk.as_bytes();
        // Use classified regtest address when regtest requested, otherwise descriptor_derive_address
        let address = if network == BitcoinNetworkKind::Regtest {
            classify_script_pubkey(spk_bytes)
                .address_regtest
                .ok_or_else(|| {
                    McpError::InvalidParams(
                        "Descriptor scriptPubKey has no standard regtest address".to_string(),
                    )
                })?
        } else {
            descriptor_derive_address(&desc, addr_net, idx).map_err(|e| {
                McpError::InvalidParams(format!("Failed to derive address at {}: {}", idx, e))
            })?
        };
        entries.push(json!({
            "index": idx,
            "address": address,
            "script_type": format!("{:?}", spk.script_type()),
            "script_pubkey_hex": hex::encode(spk_bytes),
            "electrum_scripthash": electrum_scripthash(spk_bytes),
        }));
    }

    Ok(ToolCallResult::ok_json(&json!({
        "watch_only": true,
        "descriptor_type": desc.descriptor_type(),
        "has_wildcard": desc.has_wildcard(),
        "network": network.to_string(),
        "count": entries.len(),
        "derived": entries,
    })))
}

// ---------------------------------------------------------------------------
// Tool 5 & 6: bitcoin_tx_inspect & bitcoin_tx_estimate_fee
// ---------------------------------------------------------------------------

fn tool_tx_inspect(args: &Value) -> Result<ToolCallResult, McpError> {
    let raw_hex = strip_0x(req_str(args, "raw_tx_hex")?);
    let raw_bytes = hex::decode(raw_hex)
        .map_err(|e| McpError::InvalidParams(format!("Invalid raw_tx_hex: {}", e)))?;
    let decoded = decode_raw_transaction(&raw_bytes)?;
    let val = serde_json::to_value(&decoded)
        .map_err(|e| McpError::Internal(format!("Serialize failed: {}", e)))?;
    Ok(ToolCallResult::ok_json(&val))
}

fn checked_calculate_fee(vsize: usize, fee_rate_sat_vb: u64) -> Result<u64, McpError> {
    let vsize_u64 = u64::try_from(vsize)
        .map_err(|_| McpError::InvalidParams("Fee calculation overflow".to_string()))?;
    vsize_u64
        .checked_mul(fee_rate_sat_vb)
        .ok_or_else(|| McpError::InvalidParams("Fee calculation overflow".to_string()))
}

fn tool_tx_estimate_fee(args: &Value) -> Result<ToolCallResult, McpError> {
    let inputs_u64 = req_u64(args, "inputs")?;
    let outputs_u64 = req_u64(args, "outputs")?;
    let fee_rate = req_u64(args, "fee_rate_sat_vb")?;
    let check_dust_sats = opt_u64(args, "check_dust_sats")?;

    if inputs_u64 == 0 || outputs_u64 == 0 {
        return Err(McpError::InvalidParams(
            "Both 'inputs' and 'outputs' must be at least 1".to_string(),
        ));
    }
    if fee_rate == 0 {
        return Err(McpError::InvalidParams(
            "Field 'fee_rate_sat_vb' must be at least 1".to_string(),
        ));
    }
    let inputs = usize::try_from(inputs_u64)
        .map_err(|_| McpError::InvalidParams("inputs exceeds usize".to_string()))?;
    let outputs = usize::try_from(outputs_u64)
        .map_err(|_| McpError::InvalidParams("outputs exceeds usize".to_string()))?;

    let input_type = opt_str(args, "input_type")?.unwrap_or("p2wpkh");
    let output_type = opt_str(args, "output_type")?.unwrap_or("p2wpkh");

    let (in_wu, segwit) = match input_type {
        "p2pkh" => (592usize, false),
        "p2sh-p2wpkh" => (364usize, true),
        "p2wpkh" => (272usize, true),
        "p2tr" => (230usize, true),
        other => {
            return Err(McpError::InvalidParams(format!(
                "Invalid input_type '{}' (expected p2wpkh, p2tr, p2pkh, or p2sh-p2wpkh)",
                other
            )));
        }
    };

    let (out_wu, out_segwit, dust_threshold) = match output_type {
        "p2pkh" => (136usize, false, 546u64),
        "p2sh" => (128usize, false, 540u64),
        "p2wpkh" => (124usize, true, 294u64),
        "p2tr" => (172usize, true, 330u64),
        other => {
            return Err(McpError::InvalidParams(format!(
                "Invalid output_type '{}' (expected p2wpkh, p2tr, p2pkh, or p2sh)",
                other
            )));
        }
    };

    let overhead_wu = if segwit { 42usize } else { 40usize };
    let estimated_weight = overhead_wu
        .checked_add(
            inputs
                .checked_mul(in_wu)
                .ok_or_else(|| McpError::InvalidParams("Input weight overflow".to_string()))?,
        )
        .and_then(|w| w.checked_add(outputs.checked_mul(out_wu)?))
        .ok_or_else(|| McpError::InvalidParams("Transaction weight overflow".to_string()))?;
    let estimated_vsize = estimated_weight.div_ceil(4);
    let estimated_fee_sats = checked_calculate_fee(estimated_vsize, fee_rate)?;

    let dust_flag = check_dust_sats.map(|amt| is_dust(amt, out_segwit) || amt < dust_threshold);

    Ok(ToolCallResult::ok_json(&json!({
        "inputs": inputs,
        "outputs": outputs,
        "input_type": input_type,
        "output_type": output_type,
        "fee_rate_sat_vb": fee_rate,
        "estimated_weight_wu": estimated_weight,
        "estimated_vsize": estimated_vsize,
        "estimated_fee_sats": estimated_fee_sats,
        "estimated_fee_btc": format_btc(estimated_fee_sats),
        "dust_threshold_sats": dust_threshold,
        "checked_amount_sats": check_dust_sats,
        "is_dust": dust_flag,
    })))
}

// ---------------------------------------------------------------------------
// Tool 7: bitcoin_psbt_inspect
// ---------------------------------------------------------------------------

fn tool_psbt_inspect(
    args: &Value,
    policy_engine: &PolicyEngine,
) -> Result<ToolCallResult, McpError> {
    let raw = req_str(args, "psbt")?;
    let network_hint = match opt_str(args, "network")? {
        Some(n) => Some(n.parse::<BitcoinNetworkKind>()?),
        None => None,
    };

    let psbt = parse_psbt(raw)?;
    let decoded_tx = psbt
        .unsigned_tx()
        .and_then(|bytes| decode_raw_transaction(bytes).ok());

    let inputs: Vec<Value> = psbt
        .inputs
        .iter()
        .enumerate()
        .map(|(i, inp)| {
            json!({
                "index": i,
                "finalized": inp.is_finalized(),
                "has_witness_utxo": inp.witness_utxo.is_some(),
                "has_non_witness_utxo": inp.non_witness_utxo.is_some(),
                "utxo_value_sats": inp.utxo_value(),
                "utxo_script_pubkey_hex": inp.utxo_script().map(hex::encode),
                "partial_sig_count": inp.partial_sigs.len(),
                "has_tap_key_sig": inp.tap_key_sig.is_some(),
                "tap_script_sig_count": inp.tap_script_sigs.len(),
                "bip32_derivation_count": inp.bip32_derivation.len(),
            })
        })
        .collect();

    let outputs: Vec<Value> = psbt
        .outputs
        .iter()
        .enumerate()
        .map(|(i, out)| {
            json!({
                "index": i,
                "amount_sats": out.amount,
                "has_redeem_script": out.redeem_script.is_some(),
                "has_witness_script": out.witness_script.is_some(),
                "bip32_derivation_count": out.bip32_derivation.len(),
            })
        })
        .collect();

    let snapshot = policy_engine.ledger_snapshot()?;
    let policy_preview = policy_engine.evaluate_psbt(&psbt, network_hint).ok();

    let mut payload = json!({
        "version": psbt.version(),
        "is_v2": psbt.is_v2(),
        "is_finalized": psbt.is_finalized(),
        "input_count": psbt.input_count(),
        "output_count": psbt.output_count(),
        "unsigned_txid": decoded_tx.as_ref().map(|t| t.txid.clone()),
        "total_input_sats": psbt.total_input_value(),
        "total_output_sats": decoded_tx.as_ref().map(|t| t.total_output_sats),
        "fee_sats": psbt.fee(),
        "xpub_count": psbt.global.xpubs.len(),
        "inputs": inputs,
        "outputs": outputs,
        "unsigned_tx": decoded_tx,
        "policy_preview": policy_preview,
        "ledger_mode": snapshot.ledger_mode,
        "ledger_path": snapshot.ledger_path,
        "spent_last_24h_sats": snapshot.spent_last_24h_sats,
        "remaining_daily_budget_sats": snapshot.remaining_daily_budget_sats,
    });
    if snapshot.ledger_mode == LedgerMode::Ephemeral {
        payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
    }

    Ok(ToolCallResult::ok_json(&payload))
}

// ---------------------------------------------------------------------------
// Tool 8: bitcoin_psbt_build_unsigned (Policy-Enforced!)
// ---------------------------------------------------------------------------

fn networks_compatible(addr_net: BitcoinNetworkKind, target: BitcoinNetworkKind) -> bool {
    match (addr_net, target) {
        (BitcoinNetworkKind::Mainnet, BitcoinNetworkKind::Mainnet) => true,
        (
            BitcoinNetworkKind::Testnet | BitcoinNetworkKind::Signet,
            BitcoinNetworkKind::Testnet | BitcoinNetworkKind::Signet,
        ) => true,
        (BitcoinNetworkKind::Regtest, BitcoinNetworkKind::Regtest) => true,
        // Regtest P2PKH/P2SH Base58Check shares version bytes with testnet
        (BitcoinNetworkKind::Testnet, BitcoinNetworkKind::Regtest) => true,
        _ => false,
    }
}

fn input_weight_units_for_script(spk: &[u8]) -> (usize, bool) {
    if spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
        (230, true) // P2TR
    } else if spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14 {
        (272, true) // P2WPKH
    } else if spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 {
        (364, true) // P2SH-P2WPKH estimate
    } else if spk.len() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 {
        (592, false) // P2PKH
    } else {
        (364, true)
    }
}

fn output_weight_and_dust(spk: &[u8]) -> (usize, u64) {
    if spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14 {
        (124, 294) // P2WPKH
    } else if spk.len() == 34 && (spk[0] == 0x51 || spk[0] == 0x00) && spk[1] == 0x20 {
        (172, 330) // P2TR or P2WSH
    } else if spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 {
        (128, 540) // P2SH
    } else {
        (136, 546) // P2PKH / fallback
    }
}

fn tool_psbt_build_unsigned(
    args: &Value,
    policy_engine: &mut PolicyEngine,
) -> Result<ToolCallResult, McpError> {
    let network = match opt_str(args, "network")? {
        Some(n) => n.parse::<BitcoinNetworkKind>()?,
        None => BitcoinNetworkKind::Testnet,
    };
    let fee_rate = req_u64(args, "fee_rate_sat_vb")?;
    if fee_rate == 0 {
        return Err(McpError::InvalidParams(
            "fee_rate_sat_vb must be at least 1".to_string(),
        ));
    }
    let rbf = opt_bool(args, "rbf", true)?;
    let locktime_u64 = opt_u64(args, "locktime")?.unwrap_or(0);
    let locktime = u32::try_from(locktime_u64)
        .map_err(|_| McpError::InvalidParams("locktime exceeds u32".to_string()))?;

    let utxos_arr = args
        .get("utxos")
        .and_then(Value::as_array)
        .ok_or_else(|| McpError::InvalidParams("Missing required array 'utxos'".to_string()))?;
    let outputs_arr = args
        .get("outputs")
        .and_then(Value::as_array)
        .ok_or_else(|| McpError::InvalidParams("Missing required array 'outputs'".to_string()))?;

    if utxos_arr.is_empty() || utxos_arr.len() > MAX_BUILD_IO {
        return Err(McpError::InvalidParams(format!(
            "utxos count must be in 1..={}",
            MAX_BUILD_IO
        )));
    }
    if outputs_arr.is_empty() || outputs_arr.len() > MAX_BUILD_IO {
        return Err(McpError::InvalidParams(format!(
            "outputs count must be in 1..={}",
            MAX_BUILD_IO
        )));
    }

    struct ParsedUtxo {
        txid_le: [u8; 32],
        vout: u32,
        value_sats: u64,
        script_pubkey: Vec<u8>,
        sequence: u32,
    }

    let mut parsed_utxos = Vec::with_capacity(utxos_arr.len());
    let mut total_input_sats: u64 = 0;
    let mut total_in_wu: usize = 0;
    let mut any_segwit = false;

    for (idx, u) in utxos_arr.iter().enumerate() {
        let txid_hex = req_str(u, "txid")?;
        let mut txid_le = decode_hex_32(txid_hex, &format!("utxos[{}].txid", idx))?;
        txid_le.reverse(); // Display order -> internal Bitcoin LE wire order

        let vout_u64 = req_u64(u, "vout")?;
        let vout = u32::try_from(vout_u64)
            .map_err(|_| McpError::InvalidParams(format!("utxos[{}].vout exceeds u32", idx)))?;
        let value_sats = req_u64(u, "value_sats")?;
        if value_sats == 0 {
            return Err(McpError::InvalidParams(format!(
                "utxos[{}].value_sats must be > 0",
                idx
            )));
        }

        let script_pubkey = if let Some(addr_str) = opt_str(u, "address")? {
            let parsed = parse_bitcoin_address(addr_str)?;
            if !networks_compatible(parsed.network, network) {
                return Err(McpError::InvalidParams(format!(
                    "utxos[{}].address belongs to {} which mismatches requested network {}",
                    idx, parsed.network, network
                )));
            }
            parsed.script_pubkey
        } else if let Some(spk_hex) = opt_str(u, "script_pubkey_hex")? {
            let bytes = hex::decode(strip_0x(spk_hex)).map_err(|e| {
                McpError::InvalidParams(format!("Invalid utxos[{}].script_pubkey_hex: {}", idx, e))
            })?;
            if bytes.is_empty() {
                return Err(McpError::InvalidParams(format!(
                    "utxos[{}].script_pubkey_hex cannot be empty",
                    idx
                )));
            }
            bytes
        } else {
            return Err(McpError::InvalidParams(format!(
                "utxos[{}] must specify either 'address' or 'script_pubkey_hex'",
                idx
            )));
        };

        let seq = match opt_u64(u, "sequence")? {
            Some(s) => u32::try_from(s).map_err(|_| {
                McpError::InvalidParams(format!("utxos[{}].sequence exceeds u32", idx))
            })?,
            None => {
                if rbf {
                    0xffff_fffd
                } else {
                    0xffff_ffff
                }
            }
        };

        let (wu, is_sw) = input_weight_units_for_script(&script_pubkey);
        total_in_wu = total_in_wu.saturating_add(wu);
        any_segwit |= is_sw;
        total_input_sats = total_input_sats
            .checked_add(value_sats)
            .ok_or_else(|| McpError::InvalidParams("Total UTXO value overflow".to_string()))?;

        parsed_utxos.push(ParsedUtxo {
            txid_le,
            vout,
            value_sats,
            script_pubkey,
            sequence: seq,
        });
    }

    let mut tx_outputs = Vec::with_capacity(outputs_arr.len() + 1);
    let mut policy_outputs = Vec::with_capacity(outputs_arr.len() + 1);
    let mut total_recipient_sats: u64 = 0;
    let mut total_out_wu: usize = 0;

    for (idx, o) in outputs_arr.iter().enumerate() {
        let addr_str = req_str(o, "address")?;
        let amount_sats = req_u64(o, "amount_sats")?;
        let parsed = parse_bitcoin_address(addr_str)?;
        if !networks_compatible(parsed.network, network) {
            return Err(McpError::InvalidParams(format!(
                "outputs[{}].address belongs to {} which mismatches requested network {}",
                idx, parsed.network, network
            )));
        }
        let (out_wu, dust_limit) = output_weight_and_dust(&parsed.script_pubkey);
        if amount_sats < dust_limit {
            return Err(McpError::InvalidParams(format!(
                "outputs[{}] amount {} sats is below dust threshold {} sats for {}",
                idx, amount_sats, dust_limit, parsed.address_type
            )));
        }
        total_recipient_sats = total_recipient_sats
            .checked_add(amount_sats)
            .ok_or_else(|| McpError::InvalidParams("Total output value overflow".to_string()))?;
        total_out_wu = total_out_wu.saturating_add(out_wu);

        tx_outputs.push(TxOutput::new(amount_sats, parsed.script_pubkey.clone()));
        policy_outputs.push(ProposedOutput {
            address: Some(parsed.canonical),
            script_pubkey_hex: Some(hex::encode(&parsed.script_pubkey)),
            amount_sats,
            is_change: false,
        });
    }

    let parsed_change = match opt_str(args, "change_address")? {
        Some(ch_str) => {
            let parsed = parse_bitcoin_address(ch_str)?;
            if !networks_compatible(parsed.network, network) {
                return Err(McpError::InvalidParams(format!(
                    "change_address belongs to {} which mismatches requested network {}",
                    parsed.network, network
                )));
            }
            Some(parsed)
        }
        None => None,
    };

    let overhead_wu = if any_segwit { 42usize } else { 40usize };
    let base_wu_no_change = overhead_wu
        .saturating_add(total_in_wu)
        .saturating_add(total_out_wu);

    let (estimated_vsize, change_sats, actual_fee_sats) = if let Some(ref ch) = parsed_change {
        let (ch_wu, ch_dust) = output_weight_and_dust(&ch.script_pubkey);
        let vsize_with_change = base_wu_no_change.saturating_add(ch_wu).div_ceil(4);
        let fee_with_change = checked_calculate_fee(vsize_with_change, fee_rate)?;
        let needed_with_change = total_recipient_sats
            .checked_add(fee_with_change)
            .ok_or_else(|| McpError::InvalidParams("Transaction amount overflow".to_string()))?;

        if total_input_sats >= needed_with_change {
            let candidate_change = total_input_sats - needed_with_change;
            if candidate_change >= ch_dust {
                tx_outputs.push(TxOutput::new(candidate_change, ch.script_pubkey.clone()));
                policy_outputs.push(ProposedOutput {
                    address: Some(ch.canonical.clone()),
                    script_pubkey_hex: Some(hex::encode(&ch.script_pubkey)),
                    amount_sats: candidate_change,
                    is_change: true,
                });
                (vsize_with_change, candidate_change, fee_with_change)
            } else {
                // Sub-dust change folds into miner fee
                let vsize_no_change = base_wu_no_change.div_ceil(4);
                let fee_total = total_input_sats - total_recipient_sats;
                (vsize_no_change, 0, fee_total)
            }
        } else {
            // Check if sufficient without change output
            let vsize_no_change = base_wu_no_change.div_ceil(4);
            let min_fee = checked_calculate_fee(vsize_no_change, fee_rate)?;
            let needed = total_recipient_sats.checked_add(min_fee).ok_or_else(|| {
                McpError::InvalidParams("Transaction amount overflow".to_string())
            })?;
            if total_input_sats < needed {
                return Err(McpError::InvalidParams(format!(
                    "Insufficient funds: inputs total {} sats, need at least {} sats (outputs {} + min fee {})",
                    total_input_sats, needed, total_recipient_sats, min_fee
                )));
            }
            (vsize_no_change, 0, total_input_sats - total_recipient_sats)
        }
    } else {
        let vsize_no_change = base_wu_no_change.div_ceil(4);
        let min_fee = checked_calculate_fee(vsize_no_change, fee_rate)?;
        let needed = total_recipient_sats
            .checked_add(min_fee)
            .ok_or_else(|| McpError::InvalidParams("Transaction amount overflow".to_string()))?;
        if total_input_sats < needed {
            return Err(McpError::InvalidParams(format!(
                "Insufficient funds: inputs total {} sats, need at least {} sats (outputs {} + min fee {})",
                total_input_sats, needed, total_recipient_sats, min_fee
            )));
        }
        (vsize_no_change, 0, total_input_sats - total_recipient_sats)
    };

    let effective_fee_rate = actual_fee_sats as f64 / estimated_vsize.max(1) as f64;

    // Fast pre-check against the active policy (and live disk ledger) before constructing the PSBT.
    let proposed = ProposedSpend {
        network,
        outputs: policy_outputs,
        fee_sats: actual_fee_sats,
        fee_rate_sat_vb: None,
        vsize: Some(estimated_vsize),
    };
    let pre_decision = policy_engine.try_evaluate_spend(&proposed)?;

    if let PolicyDecision::Denied { ref reason } = pre_decision {
        let snapshot = policy_engine.ledger_snapshot()?;
        let mut payload = json!({
            "allowed": false,
            "policy_decision": pre_decision,
            "reason": reason,
            "network": network.to_string(),
            "total_recipient_sats": total_recipient_sats,
            "fee_sats": actual_fee_sats,
            "estimated_vsize": estimated_vsize,
            "effective_fee_rate_sat_vb": effective_fee_rate,
            "spent_last_24h_sats": snapshot.spent_last_24h_sats,
            "remaining_daily_budget_sats": snapshot.remaining_daily_budget_sats,
            "ledger_mode": snapshot.ledger_mode,
            "ledger_path": snapshot.ledger_path,
        });
        if snapshot.ledger_mode == LedgerMode::Ephemeral {
            payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
        }
        return Ok(ToolCallResult::err_json(&payload));
    }

    // Construct unsigned transaction (BIP174 requires non-witness legacy serialization with empty scriptSigs)
    let mut tx = Transaction {
        version: 2,
        inputs: Vec::with_capacity(parsed_utxos.len()),
        outputs: tx_outputs,
        locktime,
    };
    for u in &parsed_utxos {
        let mut inp = TxInput::new(u.txid_le, u.vout);
        inp.sequence = u.sequence;
        tx.inputs.push(inp);
    }

    let unsigned_tx_bytes = tx.serialize_legacy();
    let unsigned_txid = hex::encode(tx.txid());

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx_bytes)
        .map_err(|e| McpError::Internal(format!("Failed to build PSBT: {}", e)))?;
    for (idx, u) in parsed_utxos.iter().enumerate() {
        psbt.update_input_with_utxo(idx, TxOut::new(u.value_sats, u.script_pubkey.clone()))
            .map_err(|e| McpError::Internal(format!("Failed to attach witness_utxo: {}", e)))?;
    }

    // Atomically lock, re-read disk ledger, re-check budget, and reserve spend for every emitted
    // PSBT (both Allowed and RequiresHumanApproval) before returning the PSBT to the caller.
    let decision =
        policy_engine.evaluate_and_record_spend(&proposed, Some(unsigned_txid.clone()))?;

    if let PolicyDecision::Denied { ref reason } = decision {
        let mut payload = json!({
            "allowed": false,
            "policy_decision": decision,
            "reason": reason,
            "network": network.to_string(),
            "total_recipient_sats": total_recipient_sats,
            "fee_sats": actual_fee_sats,
            "estimated_vsize": estimated_vsize,
            "effective_fee_rate_sat_vb": effective_fee_rate,
            "spent_last_24h_sats": policy_engine.spent_last_24h(),
            "remaining_daily_budget_sats": policy_engine.remaining_daily_budget(),
            "ledger_mode": policy_engine.ledger_mode(),
            "ledger_path": policy_engine.ledger_path().map(|p| p.display().to_string()),
        });
        if policy_engine.is_ephemeral() {
            payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
        }
        return Ok(ToolCallResult::err_json(&payload));
    }

    let human_approval_required = decision.requires_human_approval();
    let mut payload = json!({
        "allowed": true,
        "human_approval_required": human_approval_required,
        "policy_decision": decision,
        "network": network.to_string(),
        "unsigned_txid": unsigned_txid,
        "psbt_base64": psbt.to_base64(),
        "psbt_hex": hex::encode(psbt.to_bytes()),
        "input_count": psbt.input_count(),
        "output_count": psbt.output_count(),
        "total_input_sats": total_input_sats,
        "total_recipient_sats": total_recipient_sats,
        "budget_reserved_sats": total_recipient_sats,
        "change_sats": change_sats,
        "fee_sats": actual_fee_sats,
        "estimated_vsize": estimated_vsize,
        "effective_fee_rate_sat_vb": effective_fee_rate,
        "rbf_enabled": rbf,
        "spent_last_24h_sats": policy_engine.spent_last_24h(),
        "remaining_daily_budget_sats": policy_engine.remaining_daily_budget(),
        "ledger_mode": policy_engine.ledger_mode(),
        "ledger_path": policy_engine.ledger_path().map(|p| p.display().to_string()),
        "note": if human_approval_required {
            "Unsigned PSBT prepared for human review (budget reserved conservatively upon emission). Present to operator for verification and hardware-wallet signing."
        } else {
            "Unsigned PSBT created (budget reserved in 24h ledger). Export to a hardware wallet or external signer to sign."
        }
    });
    if policy_engine.is_ephemeral() {
        payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
    }

    Ok(ToolCallResult::ok_json(&payload))
}

// ---------------------------------------------------------------------------
// Tool 9 & 10: bitcoin_psbt_combine & bitcoin_psbt_finalize_extract
// ---------------------------------------------------------------------------

fn tool_psbt_combine(args: &Value) -> Result<ToolCallResult, McpError> {
    let arr = args
        .get("psbts")
        .and_then(Value::as_array)
        .ok_or_else(|| McpError::InvalidParams("Missing required array 'psbts'".to_string()))?;

    if arr.len() < 2 || arr.len() > MAX_COMBINE_PSBTS {
        return Err(McpError::InvalidParams(format!(
            "Field 'psbts' must contain between 2 and {} PSBTs",
            MAX_COMBINE_PSBTS
        )));
    }

    let mut parsed = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            McpError::InvalidParams(format!("psbts[{}] must be a base64 or hex string", idx))
        })?;
        parsed.push(parse_psbt(s)?);
    }

    let combined = Psbt::combine(&parsed)
        .map_err(|e| McpError::InvalidParams(format!("Failed to combine PSBTs: {}", e)))?;

    let partial_sig_counts: Vec<usize> = combined
        .inputs
        .iter()
        .map(|i| {
            i.partial_sigs.len() + usize::from(i.tap_key_sig.is_some()) + i.tap_script_sigs.len()
        })
        .collect();

    Ok(ToolCallResult::ok_json(&json!({
        "psbt_base64": combined.to_base64(),
        "psbt_hex": hex::encode(combined.to_bytes()),
        "input_count": combined.input_count(),
        "output_count": combined.output_count(),
        "is_finalized": combined.is_finalized(),
        "partial_sig_counts": partial_sig_counts,
    })))
}

fn tool_psbt_finalize_extract(args: &Value) -> Result<ToolCallResult, McpError> {
    let raw = req_str(args, "psbt")?;
    let mut psbt = parse_psbt(raw)?;

    if !psbt.is_finalized() {
        psbt.finalize()
            .map_err(|e| McpError::InvalidParams(format!("Failed to finalize PSBT: {}", e)))?;
    }

    let raw_tx = psbt
        .extract_tx()
        .map_err(|e| McpError::InvalidParams(format!("Failed to extract signed tx: {}", e)))?;
    let decoded = decode_raw_transaction(&raw_tx)?;

    Ok(ToolCallResult::ok_json(&json!({
        "txid": decoded.txid,
        "wtxid": decoded.wtxid,
        "segwit": decoded.segwit,
        "size_bytes": decoded.size_bytes,
        "weight_wu": decoded.weight_wu,
        "vsize": decoded.vsize,
        "raw_tx_hex": hex::encode(&raw_tx),
        "psbt_finalized_base64": psbt.to_base64(),
    })))
}

// ---------------------------------------------------------------------------
// Tool 11: bitcoin_lightning_decode
// ---------------------------------------------------------------------------

fn tool_lightning_decode(args: &Value) -> Result<ToolCallResult, McpError> {
    let raw = req_str(args, "payment_request")?.trim();
    let stripped = raw
        .strip_prefix("lightning:")
        .or_else(|| raw.strip_prefix("LIGHTNING:"))
        .unwrap_or(raw)
        .trim();

    if stripped.is_empty() {
        return Err(McpError::InvalidParams(
            "payment_request cannot be empty".to_string(),
        ));
    }

    let lower = stripped.to_ascii_lowercase();
    if lower.starts_with("lno1") {
        let offer = Bolt12Offer::parse(stripped)
            .map_err(|e| McpError::InvalidParams(format!("Invalid BOLT12 offer: {}", e)))?;
        let amount_msat = offer.amount().and_then(|a| a.as_msats());
        return Ok(ToolCallResult::ok_json(&json!({
            "kind": "bolt12_offer",
            "offer_id": offer.offer_id_hex(),
            "description": offer.description(),
            "amount_msat": amount_msat,
            "amount_sats": amount_msat.map(|m| m as f64 / 1000.0),
            "issuer": offer.issuer(),
            "node_id": offer.node_id().map(|pk| hex::encode(pk.serialize())),
            "expiry": offer.expiry(),
            "is_expired": offer.is_expired(),
            "supports_mainnet": offer.supports_bitcoin_mainnet(),
            "blinded_paths": offer.paths().len(),
        })));
    }

    let inv = Bolt11Invoice::parse(stripped)
        .map_err(|e| McpError::InvalidParams(format!("Invalid BOLT11 invoice: {}", e)))?;
    let amount_msat = inv.amount_msat();

    Ok(ToolCallResult::ok_json(&json!({
        "kind": "bolt11_invoice",
        "network": format!("{:?}", inv.network()),
        "amount_msat": amount_msat,
        "amount_sats": amount_msat.map(|m| m as f64 / 1000.0),
        "payment_hash": inv.payment_hash().map(|h| h.to_hex()),
        "description": inv.description(),
        "payee_pubkey": inv.payee_pubkey().map(hex::encode),
        "signature_valid": inv.verify_signature(),
        "timestamp": inv.timestamp(),
        "expiry_secs": inv.expiry(),
        "is_expired": inv.is_expired(),
    })))
}

// ---------------------------------------------------------------------------
// Tool 12: bitcoin_verify_signature
// ---------------------------------------------------------------------------

fn bitcoin_signed_message_hash(message: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(26 + message.len());
    data.extend_from_slice(b"\x18Bitcoin Signed Message:\n");
    let len = message.len();
    if len < 0xfd {
        data.push(len as u8);
    } else if len <= 0xffff {
        data.push(0xfd);
        data.extend_from_slice(&(len as u16).to_le_bytes());
    } else if len <= 0xffff_ffff {
        data.push(0xfe);
        data.extend_from_slice(&(len as u32).to_le_bytes());
    } else {
        data.push(0xff);
        data.extend_from_slice(&(len as u64).to_le_bytes());
    }
    data.extend_from_slice(message);
    let h1 = Sha256::digest(&data);
    Sha256::digest(h1).into()
}

fn recover_bip137_pubkey(message: &str, signature_b64: &str) -> Result<PublicKey, McpError> {
    let sig_bytes = STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| McpError::InvalidParams(format!("Invalid base64 BIP-137 signature: {}", e)))?;
    if sig_bytes.len() != 65 {
        return Err(McpError::InvalidParams(format!(
            "Invalid BIP-137 signature length: expected 65 bytes, got {}",
            sig_bytes.len()
        )));
    }
    let header = sig_bytes[0];
    if !(27..=42).contains(&header) {
        return Err(McpError::InvalidParams(format!(
            "Invalid BIP-137 header byte: {}",
            header
        )));
    }
    let recovery_id = (header - 27) & 3;
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig_bytes[1..33]);
    s.copy_from_slice(&sig_bytes[33..65]);
    let rec = RecoverableSignature::new(Signature::new(r, s), recovery_id)
        .map_err(|e| McpError::InvalidParams(format!("Invalid recoverable signature: {}", e)))?;
    let hash = bitcoin_signed_message_hash(message.as_bytes());
    recover_public_key(&rec, &hash)
        .map_err(|e| McpError::InvalidParams(format!("Public key recovery failed: {}", e)))
}

fn tool_verify_signature(args: &Value) -> Result<ToolCallResult, McpError> {
    let scheme = req_str(args, "scheme")?.trim().to_ascii_lowercase();
    let target = req_str(args, "target")?.trim();
    let message = req_str(args, "message")?;
    let signature = req_str(args, "signature")?.trim();
    let hash_message = opt_bool(args, "hash_message", true)?;

    let (valid, recovered): (bool, Option<String>) = match scheme.as_str() {
        "bip137" | "bitcoin" => {
            let lower = target.to_ascii_lowercase();
            if lower.starts_with("bc1q") || lower.starts_with("tb1q") || lower.starts_with("bcrt1q")
            {
                let (_hrp, version, program) = bech32::segwit::decode(target).map_err(|e| {
                    McpError::InvalidParams(format!("Invalid Bech32 target address: {}", e))
                })?;
                if version.to_u8() != 0 || program.len() != 20 {
                    return Err(McpError::InvalidParams(
                        "Only P2WPKH (v0 20-byte) Bech32 addresses support BIP-137 verification"
                            .to_string(),
                    ));
                }
                let pk = recover_bip137_pubkey(message, signature)?;
                let pk_hash = hash160(&pk.to_compressed());
                (
                    pk_hash.as_slice() == program.as_slice(),
                    Some(hex::encode(pk.to_compressed())),
                )
            } else {
                let stripped = strip_0x(target);
                if (stripped.len() == 66 || stripped.len() == 130)
                    && stripped.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let expected = PublicKey::from_hex(stripped).map_err(|e| {
                        McpError::InvalidParams(format!("Invalid target pubkey hex: {}", e))
                    })?;
                    let pk = recover_bip137_pubkey(message, signature)?;
                    (
                        pk.to_compressed() == expected.to_compressed(),
                        Some(hex::encode(pk.to_compressed())),
                    )
                } else {
                    let ok = verify_bitcoin_message(target, message, signature).map_err(|e| {
                        McpError::InvalidParams(format!("BIP-137 verification error: {}", e))
                    })?;
                    let rec = recover_bip137_pubkey(message, signature)
                        .ok()
                        .map(|pk| hex::encode(pk.to_compressed()));
                    (ok, rec)
                }
            }
        }
        "eip191" | "ethereum" => {
            let sig_bytes = hex::decode(strip_0x(signature)).map_err(|e| {
                McpError::InvalidParams(format!("Invalid EIP-191 signature hex: {}", e))
            })?;
            if sig_bytes.len() != 65 {
                return Err(McpError::InvalidParams(format!(
                    "EIP-191 signature must be 65 bytes, got {}",
                    sig_bytes.len()
                )));
            }
            let rec = RecoverableSignature::from_ethereum_format(&sig_bytes).map_err(|e| {
                McpError::InvalidParams(format!("Invalid EIP-191 signature: {}", e))
            })?;
            let recovered_addr = recover_ethereum_address(&rec, message.as_bytes())
                .map_err(|e| McpError::InvalidParams(format!("Ethereum recovery failed: {}", e)))?;
            let formatted = format_eth_address(&recovered_addr);
            (target.eq_ignore_ascii_case(&formatted), Some(formatted))
        }
        "bip340" | "schnorr" => {
            let digest: [u8; 32] = if hash_message {
                Sha256::digest(message.as_bytes()).into()
            } else {
                decode_hex_32(message, "message")?
            };
            let pk_bytes = hex::decode(strip_0x(target)).map_err(|e| {
                McpError::InvalidParams(format!("Invalid BIP340 pubkey hex: {}", e))
            })?;
            let xonly_bytes: [u8; 32] = match pk_bytes.len() {
                32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&pk_bytes);
                    arr
                }
                33 => {
                    let _ = secp256k1::PublicKey::from_slice(&pk_bytes).map_err(|e| {
                        McpError::InvalidParams(format!("Invalid 33-byte compressed pubkey: {}", e))
                    })?;
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&pk_bytes[1..33]);
                    arr
                }
                n => {
                    return Err(McpError::InvalidParams(format!(
                        "BIP340 pubkey must be 32 or 33 bytes, got {}",
                        n
                    )));
                }
            };
            let xonly = SignerXOnlyPublicKey::from_bytes(xonly_bytes)
                .map_err(|e| McpError::InvalidParams(format!("Invalid x-only pubkey: {}", e)))?;
            let sig_bytes = hex::decode(strip_0x(signature)).map_err(|e| {
                McpError::InvalidParams(format!("Invalid BIP340 signature hex: {}", e))
            })?;
            let sig = SchnorrSignature::from_slice(&sig_bytes).map_err(|e| {
                McpError::InvalidParams(format!("Invalid 64-byte Schnorr signature: {}", e))
            })?;
            (xonly.verify_schnorr(&sig, &digest), None)
        }
        other => {
            return Err(McpError::InvalidParams(format!(
                "Unsupported signature scheme '{}' (expected bip137, eip191, or bip340)",
                other
            )));
        }
    };

    Ok(ToolCallResult::ok_json(&json!({
        "valid": valid,
        "scheme": scheme,
        "target": target,
        "recovered": recovered,
    })))
}

// ---------------------------------------------------------------------------
// Tool 13: bitcoin_policy_check
// ---------------------------------------------------------------------------

fn tool_policy_check(
    args: &Value,
    policy_engine: &PolicyEngine,
) -> Result<ToolCallResult, McpError> {
    let network_hint = match opt_str(args, "network")? {
        Some(n) => Some(n.parse::<BitcoinNetworkKind>()?),
        None => None,
    };

    if let Some(psbt_str) = opt_str(args, "psbt")? {
        let psbt = parse_psbt(psbt_str)?;
        let report = policy_engine.evaluate_psbt(&psbt, network_hint)?;
        let mut val = serde_json::to_value(&report)
            .map_err(|e| McpError::Internal(format!("Serialize failed: {}", e)))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "ledger_mode".to_string(),
                json!(policy_engine.ledger_mode()),
            );
            obj.insert(
                "ledger_path".to_string(),
                json!(policy_engine.ledger_path().map(|p| p.display().to_string())),
            );
            if policy_engine.is_ephemeral() {
                obj.insert(
                    "ephemeral_warning".to_string(),
                    json!(EPHEMERAL_LEDGER_WARNING),
                );
            }
        }
        return Ok(ToolCallResult::ok_json(&val));
    }

    let outputs_arr = args
        .get("outputs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            McpError::InvalidParams(
                "Must provide either 'psbt' or 'outputs' + 'fee_sats' for policy check".to_string(),
            )
        })?;
    if outputs_arr.is_empty() || outputs_arr.len() > MAX_BUILD_IO {
        return Err(McpError::InvalidParams(format!(
            "outputs count must be in 1..={}",
            MAX_BUILD_IO
        )));
    }

    let fee_sats = req_u64(args, "fee_sats")?;
    let vsize = opt_u64(args, "vsize")?
        .map(|v| {
            usize::try_from(v)
                .map_err(|_| McpError::InvalidParams("vsize exceeds usize".to_string()))
        })
        .transpose()?;
    let fee_rate_sat_vb = match args.get("fee_rate_sat_vb") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_f64().ok_or_else(|| {
            McpError::InvalidParams("fee_rate_sat_vb must be a number".to_string())
        })?),
    };

    let mut outputs = Vec::with_capacity(outputs_arr.len());
    let mut inferred_network = network_hint;

    for (idx, o) in outputs_arr.iter().enumerate() {
        let amount_sats = req_u64(o, "amount_sats")?;
        let is_change = opt_bool(o, "is_change", false)?;
        let address = opt_str(o, "address")?.map(ToString::to_string);

        if let Some(ref addr) = address {
            let parsed = parse_bitcoin_address(addr)?;
            if inferred_network.is_none() {
                inferred_network = Some(parsed.network);
            } else if let Some(net) = inferred_network {
                if !networks_compatible(parsed.network, net) {
                    return Err(McpError::InvalidParams(format!(
                        "outputs[{}].address network {} mismatches {}",
                        idx, parsed.network, net
                    )));
                }
            }
        }

        outputs.push(ProposedOutput {
            address,
            script_pubkey_hex: None,
            amount_sats,
            is_change,
        });
    }

    // Fail-closed: if network is still unknown, assume mainnet
    let network = inferred_network.unwrap_or(BitcoinNetworkKind::Mainnet);
    let proposed = ProposedSpend {
        network,
        outputs: outputs.clone(),
        fee_sats,
        fee_rate_sat_vb,
        vsize,
    };

    let snapshot = policy_engine.ledger_snapshot()?;
    let decision = policy_engine.try_evaluate_spend(&proposed)?;
    let total_spend_sats = proposed.total_external_spend_sats().unwrap_or(u64::MAX);

    let mut payload = json!({
        "dry_run": true,
        "decision": decision,
        "network": network.to_string(),
        "total_spend_sats": total_spend_sats,
        "fee_sats": fee_sats,
        "vsize": vsize,
        "effective_fee_rate_sat_vb": proposed.effective_fee_rate_sat_vb(),
        "spent_last_24h_sats": snapshot.spent_last_24h_sats,
        "remaining_daily_budget_sats": snapshot.remaining_daily_budget_sats,
        "ledger_mode": snapshot.ledger_mode,
        "ledger_path": snapshot.ledger_path,
        "outputs": outputs,
    });
    if snapshot.ledger_mode == LedgerMode::Ephemeral {
        payload["ephemeral_warning"] = json!(EPHEMERAL_LEDGER_WARNING);
    }

    Ok(ToolCallResult::ok_json(&payload))
}

// ---------------------------------------------------------------------------
// Tool 14: bitcoin_multisig_session_create
// ---------------------------------------------------------------------------

fn tool_multisig_session_create(args: &Value) -> Result<ToolCallResult, McpError> {
    let scheme = req_str(args, "scheme")?.trim().to_ascii_lowercase();
    let message = decode_hex_32(req_str(args, "message_hex")?, "message_hex")?;
    let network = match opt_str(args, "network")? {
        Some(n) => n.parse::<BitcoinNetworkKind>()?,
        None => BitcoinNetworkKind::Testnet,
    };
    let timeout_secs = opt_u64(args, "timeout_secs")?;
    let now_unix = PolicyEngine::now_unix();

    match scheme.as_str() {
        "ecdsa" => {
            let threshold_u64 = req_u64(args, "threshold")?;
            let threshold = u8::try_from(threshold_u64).map_err(|_| {
                McpError::InvalidParams("threshold must fit in u8 (1..=15)".to_string())
            })?;
            let pubkeys_arr = args
                .get("pubkeys")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpError::InvalidParams("ECDSA multisig requires 'pubkeys' array".to_string())
                })?;
            if pubkeys_arr.is_empty() || pubkeys_arr.len() > 15 {
                return Err(McpError::InvalidParams(
                    "ECDSA multisig pubkeys count must be in 1..=15".to_string(),
                ));
            }
            let mut pubkeys = Vec::with_capacity(pubkeys_arr.len());
            for (idx, pk) in pubkeys_arr.iter().enumerate() {
                let s = pk.as_str().ok_or_else(|| {
                    McpError::InvalidParams(format!("pubkeys[{}] must be a hex string", idx))
                })?;
                pubkeys.push(decode_hex_33(s, &format!("pubkeys[{}]", idx))?);
            }

            let script_type = match opt_str(args, "script_type")?.unwrap_or("p2wsh") {
                "p2sh" => EcdsaScriptType::P2sh,
                "p2wsh" => EcdsaScriptType::P2wsh,
                "p2sh_p2wsh" | "p2sh-p2wsh" => EcdsaScriptType::P2shP2wsh,
                other => {
                    return Err(McpError::InvalidParams(format!(
                        "Invalid script_type '{}' (expected p2wsh, p2sh, or p2sh_p2wsh)",
                        other
                    )));
                }
            };

            let wallet =
                MultisigWallet::from_pubkeys(threshold, pubkeys, network.to_multisig_network())
                    .map_err(|e| {
                        McpError::InvalidParams(format!("Invalid multisig wallet: {}", e))
                    })?;

            let addr_p2sh = wallet.address_p2sh.clone();
            let addr_p2wsh = wallet.address_p2wsh.clone();
            let addr_p2sh_p2wsh = wallet.address_p2sh_p2wsh.clone();
            let redeem_hex = hex::encode(&wallet.redeem_script);

            let session =
                CoordinatorSession::new_ecdsa(wallet, script_type, message, now_unix, timeout_secs);
            let proposal = session.proposal_message();
            let (nonces_have, nonces_need) = session.nonce_progress();
            let (sigs_have, sigs_need) = session.signature_progress();

            Ok(ToolCallResult::ok_json(&json!({
                "watch_only": true,
                "session_id": session.id().to_hex(),
                "scheme": session.scheme(),
                "state": session.state(),
                "network": network.to_string(),
                "threshold": session.threshold(),
                "total_participants": session.total_participants(),
                "expires_at": session.expires_at(),
                "nonce_progress": { "collected": nonces_have, "target": nonces_need },
                "signature_progress": { "collected": sigs_have, "target": sigs_need },
                "addresses": {
                    "p2sh": addr_p2sh,
                    "p2wsh": addr_p2wsh,
                    "p2sh_p2wsh": addr_p2sh_p2wsh,
                },
                "redeem_script_hex": redeem_hex,
                "proposal_message": proposal,
            })))
        }
        "musig2" => {
            let pubkeys_arr = args
                .get("pubkeys")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpError::InvalidParams("MuSig2 session requires 'pubkeys' array".to_string())
                })?;
            if pubkeys_arr.len() < 2 || pubkeys_arr.len() > 100 {
                return Err(McpError::InvalidParams(
                    "MuSig2 requires between 2 and 100 participant pubkeys".to_string(),
                ));
            }
            let mut pubkeys = Vec::with_capacity(pubkeys_arr.len());
            for (idx, pk) in pubkeys_arr.iter().enumerate() {
                let s = pk.as_str().ok_or_else(|| {
                    McpError::InvalidParams(format!("pubkeys[{}] must be a hex string", idx))
                })?;
                pubkeys.push(decode_hex_33(s, &format!("pubkeys[{}]", idx))?);
            }

            let taproot_tweak = opt_bool(args, "taproot_tweak", true)?;
            let mut key_agg = KeyAggContext::new(&pubkeys).map_err(|e| {
                McpError::InvalidParams(format!("MuSig2 key aggregation failed: {}", e))
            })?;
            let internal_xonly = *key_agg.xonly_pubkey();

            if taproot_tweak {
                key_agg.apply_taproot_tweak(None).map_err(|e| {
                    McpError::Internal(format!("MuSig2 Taproot tweak failed: {}", e))
                })?;
            }

            let output_xonly = XOnlyPublicKey::from_bytes(*key_agg.xonly_pubkey())
                .map_err(|e| McpError::Internal(format!("Invalid x-only key: {}", e)))?;
            let taproot_addr = TaprootOutput::from_output_key(output_xonly)
                .address(network.to_taproot_network())
                .map_err(|e| McpError::Internal(format!("Taproot address failed: {}", e)))?;

            let session =
                CoordinatorSession::new_musig2(key_agg, message.to_vec(), now_unix, timeout_secs)
                    .map_err(|e| {
                    McpError::InvalidParams(format!("Failed to create MuSig2 session: {}", e))
                })?;
            let proposal = session.proposal_message();
            let (nonces_have, nonces_need) = session.nonce_progress();
            let (sigs_have, sigs_need) = session.signature_progress();

            Ok(ToolCallResult::ok_json(&json!({
                "watch_only": true,
                "session_id": session.id().to_hex(),
                "scheme": session.scheme(),
                "state": session.state(),
                "network": network.to_string(),
                "threshold": session.threshold(),
                "total_participants": session.total_participants(),
                "expires_at": session.expires_at(),
                "taproot_tweaked": taproot_tweak,
                "internal_xonly_pubkey_hex": hex::encode(internal_xonly),
                "output_xonly_pubkey_hex": hex::encode(output_xonly.serialize()),
                "taproot_address": taproot_addr,
                "nonce_progress": { "collected": nonces_have, "target": nonces_need },
                "signature_progress": { "collected": sigs_have, "target": sigs_need },
                "proposal_message": proposal,
            })))
        }
        "frost" => {
            let threshold_u64 = req_u64(args, "threshold")?;
            let threshold = usize::try_from(threshold_u64)
                .map_err(|_| McpError::InvalidParams("threshold exceeds usize".to_string()))?;
            let gpk_hex = req_str(args, "group_pubkey")?;
            let gpk = GroupPublicKey::from_hex(strip_0x(gpk_hex))
                .map_err(|e| McpError::InvalidParams(format!("Invalid group_pubkey: {}", e)))?;

            let shares_arr = args
                .get("verification_shares")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpError::InvalidParams(
                        "FROST session requires 'verification_shares' array".to_string(),
                    )
                })?;
            if shares_arr.is_empty() || shares_arr.len() > 100 {
                return Err(McpError::InvalidParams(
                    "verification_shares count must be in 1..=100".to_string(),
                ));
            }
            if threshold == 0 || threshold > shares_arr.len() {
                return Err(McpError::InvalidParams(format!(
                    "FROST threshold {} must be in 1..={}",
                    threshold,
                    shares_arr.len()
                )));
            }

            let mut shares = Vec::with_capacity(shares_arr.len());
            let mut seen_ids = std::collections::HashSet::new();
            for (idx, item) in shares_arr.iter().enumerate() {
                let id_u64 = req_u64(item, "id")?;
                let id_u32 = u32::try_from(id_u64).map_err(|_| {
                    McpError::InvalidParams(format!("verification_shares[{}].id exceeds u32", idx))
                })?;
                if !seen_ids.insert(id_u32) {
                    return Err(McpError::InvalidParams(format!(
                        "Duplicate FROST participant id {}",
                        id_u32
                    )));
                }
                let identifier = Identifier::new(id_u32).map_err(|e| {
                    McpError::InvalidParams(format!("Invalid FROST identifier {}: {}", id_u32, e))
                })?;
                let pk = decode_hex_33(
                    req_str(item, "pubkey")?,
                    &format!("verification_shares[{}].pubkey", idx),
                )?;
                shares.push(VerificationShare::new(identifier, pk));
            }

            let taproot_tweak = opt_bool(args, "taproot_tweak", true)?;
            let mut pkg = PublicKeyPackage::new(shares, gpk, threshold);
            let internal_xonly = pkg
                .group_public_key()
                .to_xonly()
                .map_err(|e| McpError::Internal(format!("Invalid group x-only key: {}", e)))?;

            if taproot_tweak {
                pkg = pkg.tweak_taproot(None).map_err(|e| {
                    McpError::Internal(format!("FROST Taproot tweak failed: {}", e))
                })?;
            }

            let out_xonly_bytes = pkg
                .group_public_key()
                .to_xonly()
                .map_err(|e| McpError::Internal(format!("Invalid tweaked x-only key: {}", e)))?;
            let output_xonly = XOnlyPublicKey::from_bytes(out_xonly_bytes)
                .map_err(|e| McpError::Internal(format!("Invalid x-only key: {}", e)))?;
            let taproot_addr = TaprootOutput::from_output_key(output_xonly)
                .address(network.to_taproot_network())
                .map_err(|e| McpError::Internal(format!("Taproot address failed: {}", e)))?;

            let session =
                CoordinatorSession::new_frost(pkg, message.to_vec(), now_unix, timeout_secs);
            let proposal = session.proposal_message();
            let (nonces_have, nonces_need) = session.nonce_progress();
            let (sigs_have, sigs_need) = session.signature_progress();

            Ok(ToolCallResult::ok_json(&json!({
                "watch_only": true,
                "session_id": session.id().to_hex(),
                "scheme": session.scheme(),
                "state": session.state(),
                "network": network.to_string(),
                "threshold": session.threshold(),
                "total_participants": session.total_participants(),
                "expires_at": session.expires_at(),
                "taproot_tweaked": taproot_tweak,
                "internal_xonly_pubkey_hex": hex::encode(internal_xonly),
                "output_xonly_pubkey_hex": hex::encode(out_xonly_bytes),
                "taproot_address": taproot_addr,
                "nonce_progress": { "collected": nonces_have, "target": nonces_need },
                "signature_progress": { "collected": sigs_have, "target": sigs_need },
                "proposal_message": proposal,
            })))
        }
        other => Err(McpError::InvalidParams(format!(
            "Unsupported multisig scheme '{}' (expected ecdsa, musig2, or frost)",
            other
        ))),
    }
}

// ---------------------------------------------------------------------------
// Tool 15: bitcoin_taproot_tweak
// ---------------------------------------------------------------------------

fn tool_taproot_tweak(args: &Value) -> Result<ToolCallResult, McpError> {
    let raw_pk = strip_0x(req_str(args, "internal_pubkey")?);
    let pk_bytes = hex::decode(raw_pk)
        .map_err(|e| McpError::InvalidParams(format!("Invalid internal_pubkey hex: {}", e)))?;
    let internal_bytes: [u8; 32] = match pk_bytes.len() {
        32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&pk_bytes);
            arr
        }
        33 => {
            let _ = secp256k1::PublicKey::from_slice(&pk_bytes).map_err(|e| {
                McpError::InvalidParams(format!("Invalid 33-byte compressed pubkey: {}", e))
            })?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&pk_bytes[1..33]);
            arr
        }
        n => {
            return Err(McpError::InvalidParams(format!(
                "internal_pubkey must be 32-byte x-only or 33-byte compressed hex, got {} bytes",
                n
            )));
        }
    };

    let internal_key = XOnlyPublicKey::from_bytes(internal_bytes)
        .map_err(|e| McpError::InvalidParams(format!("Invalid x-only internal pubkey: {}", e)))?;
    let merkle_root = match opt_str(args, "merkle_root_hex")? {
        Some(hex_str) => Some(TapNodeHash::from_bytes(decode_hex_32(
            hex_str,
            "merkle_root_hex",
        )?)),
        None => None,
    };
    let network = match opt_str(args, "network")? {
        Some(n) => n.parse::<BitcoinNetworkKind>()?,
        None => BitcoinNetworkKind::Testnet,
    };

    let tweak_scalar = compute_tweak(&internal_key, merkle_root.as_ref());
    let (output_key, parity) = tweak_public_key(&internal_key, merkle_root.as_ref())
        .map_err(|e| McpError::Internal(format!("Taproot tweak failed: {}", e)))?;

    let taproot_output = TaprootOutput {
        output_key,
        parity,
        internal_key,
        merkle_root,
    };
    let address = taproot_output
        .address(network.to_taproot_network())
        .map_err(|e| McpError::Internal(format!("P2TR address encoding failed: {}", e)))?;
    let spk = taproot_output.script_pubkey();

    Ok(ToolCallResult::ok_json(&json!({
        "network": network.to_string(),
        "key_path_only": merkle_root.is_none(),
        "internal_key_xonly_hex": hex::encode(internal_key.serialize()),
        "merkle_root_hex": merkle_root.map(|m| hex::encode(m.as_bytes())),
        "tweak_hex": hex::encode(tweak_scalar),
        "output_key_xonly_hex": hex::encode(output_key.serialize()),
        "output_key_parity": format!("{:?}", parity).to_ascii_lowercase(),
        "address": address,
        "script_pubkey_hex": hex::encode(&spk),
        "electrum_scripthash": electrum_scripthash(&spk),
    })))
}

// ---------------------------------------------------------------------------
// Optional `network` feature tools (16-18): Electrum & Mempool
// ---------------------------------------------------------------------------

#[cfg(feature = "network")]
async fn connect_electrum(
    args: &Value,
) -> Result<(rustywallet_electrum::ElectrumClient, String), McpError> {
    let server = opt_str(args, "server")?.unwrap_or("electrum.blockstream.info");
    let use_ssl = opt_bool(args, "use_ssl", true)?;
    let port_opt = opt_u64(args, "port")?
        .map(|p| {
            u16::try_from(p)
                .map_err(|_| McpError::InvalidParams("port must be in 1..=65535".to_string()))
        })
        .transpose()?;

    let mut cfg = if use_ssl {
        rustywallet_electrum::ClientConfig::ssl(server)
    } else {
        rustywallet_electrum::ClientConfig::tcp(server)
    };
    if let Some(port) = port_opt {
        cfg = cfg.with_port(port);
    }
    let endpoint = format!("{}:{}", cfg.server, cfg.port);
    let client = rustywallet_electrum::ElectrumClient::with_config(cfg)
        .await
        .map_err(|e| {
            McpError::Internal(format!("Electrum connect to {} failed: {}", endpoint, e))
        })?;
    Ok((client, endpoint))
}

#[cfg(feature = "network")]
async fn tool_electrum_balance(args: &Value) -> Result<ToolCallResult, McpError> {
    let address = req_str(args, "address")?.trim();
    // Validate address locally before touching the network
    let parsed = parse_bitcoin_address(address)?;
    let (client, endpoint) = connect_electrum(args).await?;

    let bal = client
        .get_balance(&parsed.canonical)
        .await
        .map_err(|e| McpError::Internal(format!("Electrum get_balance failed: {}", e)))?;

    Ok(ToolCallResult::ok_json(&json!({
        "address": parsed.canonical,
        "network": parsed.network.to_string(),
        "server": endpoint,
        "confirmed_sats": bal.confirmed,
        "unconfirmed_sats": bal.unconfirmed,
        "total_sats": bal.total(),
        "confirmed_btc": format_btc(bal.confirmed),
    })))
}

#[cfg(feature = "network")]
async fn tool_electrum_utxos(args: &Value) -> Result<ToolCallResult, McpError> {
    let address = req_str(args, "address")?.trim();
    let parsed = parse_bitcoin_address(address)?;
    let (client, endpoint) = connect_electrum(args).await?;

    let utxos = client
        .list_unspent(&parsed.canonical)
        .await
        .map_err(|e| McpError::Internal(format!("Electrum list_unspent failed: {}", e)))?;

    let mut total_sats = 0u64;
    let items: Vec<Value> = utxos
        .into_iter()
        .map(|u| {
            total_sats = total_sats.saturating_add(u.value);
            json!({
                "txid": u.txid,
                "vout": u.vout,
                "value_sats": u.value,
                "height": u.height,
                "confirmed": u.is_confirmed(),
            })
        })
        .collect();

    Ok(ToolCallResult::ok_json(&json!({
        "address": parsed.canonical,
        "network": parsed.network.to_string(),
        "server": endpoint,
        "count": items.len(),
        "total_sats": total_sats,
        "total_btc": format_btc(total_sats),
        "utxos": items,
    })))
}

#[cfg(feature = "network")]
async fn tool_mempool_fees(args: &Value) -> Result<ToolCallResult, McpError> {
    let network = opt_str(args, "network")?.unwrap_or("mainnet");
    let client = if let Some(url) = opt_str(args, "base_url")? {
        rustywallet_mempool::MempoolClient::with_base_url(url)
    } else {
        match network.to_ascii_lowercase().as_str() {
            "mainnet" => rustywallet_mempool::MempoolClient::new(),
            "testnet" | "testnet3" => rustywallet_mempool::MempoolClient::testnet(),
            "testnet4" => {
                rustywallet_mempool::MempoolClient::with_base_url(rustywallet_mempool::TESTNET4_URL)
            }
            "signet" => rustywallet_mempool::MempoolClient::signet(),
            other => {
                return Err(McpError::InvalidParams(format!(
                    "Unsupported mempool network '{}' (expected mainnet, testnet, testnet4, or signet)",
                    other
                )));
            }
        }
    };

    let fees = client
        .get_fees()
        .await
        .map_err(|e| McpError::Internal(format!("Mempool get_fees failed: {}", e)))?;

    Ok(ToolCallResult::ok_json(&json!({
        "network": network,
        "fastest_fee_sat_vb": fees.fastest_fee,
        "half_hour_fee_sat_vb": fees.half_hour_fee,
        "hour_fee_sat_vb": fees.hour_fee,
        "economy_fee_sat_vb": fees.economy_fee,
        "minimum_fee_sat_vb": fees.minimum_fee,
    })))
}
