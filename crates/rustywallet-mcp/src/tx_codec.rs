//! Bounds-checked Bitcoin address, script, PSBT, and raw transaction codecs.
//!
//! All parsing functions in this module are strictly bounds-checked, cap
//! pre-allocations against OOM DoS, and never panic on untrusted inputs.

use crate::error::McpError;
use bech32::Hrp;
use ripemd::Ripemd160;
use rustywallet_address::EthereumAddress;
use rustywallet_psbt::Psbt;
use rustywallet_silent::SilentPaymentAddress;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;
use zeroize::Zeroize;

/// Maximum pre-allocation count from untrusted transaction inputs/outputs.
const MAX_PREALLOC: usize = 1024;
/// Hard cap on inputs or outputs in a single decoded transaction.
const MAX_IO_COUNT: usize = 100_000;
/// Hard cap on witness stack items per input.
const MAX_WITNESS_ITEMS: usize = 10_000;
/// Maximum raw transaction size accepted (4 MiB).
const MAX_RAW_TX_BYTES: usize = 4 * 1024 * 1024;

/// Bitcoin network classification used across policy checks and tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BitcoinNetworkKind {
    /// Bitcoin mainnet (`bc1...`, `1...`, `3...`).
    Mainnet,
    /// Bitcoin testnet (`tb1...`, `m...`, `n...`, `2...`).
    Testnet,
    /// Bitcoin signet (`tb1...`, `m...`, `n...`, `2...`).
    Signet,
    /// Bitcoin regtest (`bcrt1...`).
    Regtest,
}

impl BitcoinNetworkKind {
    /// Return `true` if this network is Bitcoin mainnet.
    pub const fn is_mainnet(self) -> bool {
        matches!(self, Self::Mainnet)
    }

    /// Convert to [`rustywallet_address::Network`].
    pub const fn to_address_network(self) -> rustywallet_address::Network {
        match self {
            Self::Mainnet => rustywallet_address::Network::BitcoinMainnet,
            Self::Testnet | Self::Signet | Self::Regtest => {
                rustywallet_address::Network::BitcoinTestnet
            }
        }
    }

    /// Convert to [`rustywallet_taproot::Network`].
    pub const fn to_taproot_network(self) -> rustywallet_taproot::Network {
        match self {
            Self::Mainnet => rustywallet_taproot::Network::Mainnet,
            Self::Testnet => rustywallet_taproot::Network::Testnet,
            Self::Signet => rustywallet_taproot::Network::Signet,
            Self::Regtest => rustywallet_taproot::Network::Regtest,
        }
    }

    /// Convert to [`rustywallet_multisig::Network`].
    pub const fn to_multisig_network(self) -> rustywallet_multisig::Network {
        match self {
            Self::Mainnet => rustywallet_multisig::Network::Mainnet,
            Self::Testnet | Self::Signet | Self::Regtest => rustywallet_multisig::Network::Testnet,
        }
    }

    /// Bech32/Bech32m HRP for this network.
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "bc",
            Self::Testnet | Self::Signet => "tb",
            Self::Regtest => "bcrt",
        }
    }
}

impl fmt::Display for BitcoinNetworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mainnet => f.write_str("mainnet"),
            Self::Testnet => f.write_str("testnet"),
            Self::Signet => f.write_str("signet"),
            Self::Regtest => f.write_str("regtest"),
        }
    }
}

impl FromStr for BitcoinNetworkKind {
    type Err = McpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "bitcoin" | "main" => Ok(Self::Mainnet),
            "testnet" | "testnet3" | "testnet4" | "test" => Ok(Self::Testnet),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            other => Err(McpError::InvalidParams(format!(
                "Unsupported Bitcoin network '{}' (expected mainnet, testnet, signet, or regtest)",
                other
            ))),
        }
    }
}

/// Reject inputs that appear to contain private key material (xprv/tprv/WIF).
///
/// Never echoes the suspect input back in the error message.
pub fn reject_private_key_material(input: &str) -> Result<(), McpError> {
    const EXTENDED_PRIV_PREFIXES: &[&str] = &[
        "xprv", "tprv", "yprv", "zprv", "uprv", "vprv", "Yprv", "Zprv", "Uprv", "Vprv",
    ];

    for prefix in EXTENDED_PRIV_PREFIXES {
        if input.contains(prefix) {
            return Err(McpError::WatchOnlyViolation(
                "Refusing private key material (extended private key) in watch-only MCP server. Provide xpub/tpub or watch-only descriptors instead.".to_string(),
            ));
        }
    }

    // Scan Base58 tokens inside descriptors or standalone strings for valid WIF keys
    for token in input.split(|c: char| !c.is_ascii_alphanumeric()) {
        if (50..=53).contains(&token.len()) {
            let first = token.as_bytes()[0];
            if matches!(first, b'5' | b'K' | b'L' | b'9' | b'c') {
                if let Ok(mut decoded) = bs58::decode(token).with_check(None).into_vec() {
                    let is_wif = (decoded.len() == 33 || decoded.len() == 34)
                        && matches!(decoded[0], 0x80 | 0xef);
                    decoded.zeroize();
                    if is_wif {
                        return Err(McpError::WatchOnlyViolation(
                            "Refusing WIF private key material in watch-only MCP server. Provide public keys or watch-only descriptors instead.".to_string(),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Compute HASH160 = RIPEMD160(SHA256(data)).
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let mut ripemd = Ripemd160::new();
    ripemd.update(sha);
    ripemd.finalize().into()
}

/// Compute Bitcoin double-SHA256.
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let h1 = Sha256::digest(data);
    Sha256::digest(h1).into()
}

/// Compute Electrum scripthash = reversed `SHA256(scriptPubKey)` as 64-char lowercase hex.
pub fn electrum_scripthash(script_pubkey: &[u8]) -> String {
    let mut hash: [u8; 32] = Sha256::digest(script_pubkey).into();
    hash.reverse();
    hex::encode(hash)
}

/// Format satoshis as a fixed 8-decimal BTC string (e.g. `"0.00100000"`).
pub fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{}.{:08}", whole, frac)
}

/// Encode a Base58Check address from version byte + payload.
pub fn encode_base58check(version: u8, payload: &[u8]) -> String {
    let mut buf = Vec::with_capacity(1 + payload.len() + 4);
    buf.push(version);
    buf.extend_from_slice(payload);
    let check = double_sha256(&buf);
    buf.extend_from_slice(&check[..4]);
    bs58::encode(buf).into_string()
}

/// Decode a Base58Check string with full 4-byte double-SHA256 checksum validation.
pub fn decode_base58check(input: &str) -> Result<Vec<u8>, McpError> {
    let decoded = bs58::decode(input)
        .into_vec()
        .map_err(|e| McpError::InvalidParams(format!("Invalid Base58 encoding: {}", e)))?;
    if decoded.len() < 5 {
        return Err(McpError::InvalidParams(
            "Base58Check payload too short".to_string(),
        ));
    }
    let split = decoded.len() - 4;
    let (payload, checksum) = decoded.split_at(split);
    let expected = double_sha256(payload);
    if &expected[..4] != checksum {
        return Err(McpError::InvalidParams(
            "Invalid Base58Check checksum".to_string(),
        ));
    }
    Ok(payload.to_vec())
}

/// Parsed standard Bitcoin address info needed for script generation and policy checks.
#[derive(Debug, Clone)]
pub struct ParsedBitcoinAddress {
    /// Detected network (note: testnet and signet share address prefixes).
    pub network: BitcoinNetworkKind,
    /// Human-readable address type (P2PKH, P2SH, P2WPKH, P2WSH, P2TR).
    pub address_type: &'static str,
    /// Optional witness program version (0 or 1).
    pub witness_version: Option<u8>,
    /// Raw witness program or 20-byte hash payload.
    pub payload: Vec<u8>,
    /// Consensus locking script (`scriptPubKey`).
    pub script_pubkey: Vec<u8>,
    /// Canonical encoded address string.
    pub canonical: String,
}

/// Parse any standard Bitcoin spendable address into its network, type, payload, and `scriptPubKey`.
pub fn parse_bitcoin_address(address: &str) -> Result<ParsedBitcoinAddress, McpError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(McpError::InvalidParams(
            "Bitcoin address cannot be empty".to_string(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        let (hrp, version, program) = bech32::segwit::decode(trimmed).map_err(|e| {
            McpError::InvalidParams(format!("Invalid Bech32/Bech32m address: {}", e))
        })?;
        let hrp_lower = hrp.to_string().to_ascii_lowercase();
        let network = match hrp_lower.as_str() {
            "bc" => BitcoinNetworkKind::Mainnet,
            "tb" => BitcoinNetworkKind::Testnet,
            "bcrt" => BitcoinNetworkKind::Regtest,
            other => {
                return Err(McpError::InvalidParams(format!(
                    "Unsupported Bech32 HRP: {}",
                    other
                )));
            }
        };

        let ver = version.to_u8();
        let (addr_type, spk) = match (ver, program.len()) {
            (0, 20) => {
                let mut s = Vec::with_capacity(22);
                s.extend_from_slice(&[0x00, 0x14]);
                s.extend_from_slice(&program);
                ("P2WPKH", s)
            }
            (0, 32) => {
                let mut s = Vec::with_capacity(34);
                s.extend_from_slice(&[0x00, 0x20]);
                s.extend_from_slice(&program);
                ("P2WSH", s)
            }
            (1, 32) => {
                let mut s = Vec::with_capacity(34);
                s.extend_from_slice(&[0x51, 0x20]);
                s.extend_from_slice(&program);
                ("P2TR", s)
            }
            (v, len) => {
                return Err(McpError::InvalidParams(format!(
                    "Unsupported SegWit version {} with program length {}",
                    v, len
                )));
            }
        };

        return Ok(ParsedBitcoinAddress {
            network,
            address_type: addr_type,
            witness_version: Some(ver),
            payload: program,
            script_pubkey: spk,
            canonical: lower,
        });
    }

    // Legacy Base58Check (P2PKH / P2SH)
    let payload = decode_base58check(trimmed)?;
    if payload.len() != 21 {
        return Err(McpError::InvalidParams(format!(
            "Invalid Base58Check address payload length: expected 21, got {}",
            payload.len()
        )));
    }

    let version = payload[0];
    let hash = payload[1..21].to_vec();
    let (network, addr_type, spk) = match version {
        0x00 => {
            let mut s = Vec::with_capacity(25);
            s.extend_from_slice(&[0x76, 0xa9, 0x14]);
            s.extend_from_slice(&hash);
            s.extend_from_slice(&[0x88, 0xac]);
            (BitcoinNetworkKind::Mainnet, "P2PKH", s)
        }
        0x6f => {
            let mut s = Vec::with_capacity(25);
            s.extend_from_slice(&[0x76, 0xa9, 0x14]);
            s.extend_from_slice(&hash);
            s.extend_from_slice(&[0x88, 0xac]);
            (BitcoinNetworkKind::Testnet, "P2PKH", s)
        }
        0x05 => {
            let mut s = Vec::with_capacity(23);
            s.extend_from_slice(&[0xa9, 0x14]);
            s.extend_from_slice(&hash);
            s.push(0x87);
            (BitcoinNetworkKind::Mainnet, "P2SH", s)
        }
        0xc4 => {
            let mut s = Vec::with_capacity(23);
            s.extend_from_slice(&[0xa9, 0x14]);
            s.extend_from_slice(&hash);
            s.push(0x87);
            (BitcoinNetworkKind::Testnet, "P2SH", s)
        }
        v => {
            return Err(McpError::InvalidParams(format!(
                "Unsupported Base58Check version byte: 0x{:02x}",
                v
            )));
        }
    };

    Ok(ParsedBitcoinAddress {
        network,
        address_type: addr_type,
        witness_version: None,
        payload: hash,
        script_pubkey: spk,
        canonical: trimmed.to_string(),
    })
}

/// Structured output returned by `bitcoin_address_inspect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressInspection {
    /// Original trimmed input string.
    pub input: String,
    /// Whether the address passed full format & checksum validation.
    pub valid: bool,
    /// Blockchain family (`"Bitcoin"` or `"Ethereum"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// Network (`"mainnet"`, `"testnet"`, `"regtest"`, or `"ethereum"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Address classification (e.g. `"P2WPKH"`, `"P2TR"`, `"Silent Payment (BIP352)"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_type: Option<String>,
    /// SegWit witness version if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_version: Option<u8>,
    /// Hex-encoded hash or witness program payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
    /// Hex-encoded consensus `scriptPubKey`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_pubkey_hex: Option<String>,
    /// Reversed `SHA256(scriptPubKey)` Electrum scripthash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub electrum_scripthash: Option<String>,
    /// EIP-55 checksum validity for Ethereum addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_valid: Option<bool>,
    /// Canonical string representation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical: Option<String>,
    /// Failure reason when `valid == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Inspect any Bitcoin (P2PKH/P2SH/P2WPKH/P2WSH/P2TR/BIP352) or Ethereum address.
pub fn inspect_address(raw: &str) -> AddressInspection {
    let addr = raw.trim();

    if addr.starts_with("0x") || addr.starts_with("0X") {
        if !addr.is_ascii() {
            return invalid_address_inspection(
                addr,
                "Ethereum address must contain ASCII hex characters only".to_string(),
            );
        }
        return match addr.parse::<EthereumAddress>() {
            Ok(eth) => {
                let checksum_ok = EthereumAddress::validate_checksum(addr).is_ok();
                let canonical = eth.to_checksum_string();
                let payload = canonical.trim_start_matches("0x").to_ascii_lowercase();
                AddressInspection {
                    input: addr.to_string(),
                    valid: true,
                    chain: Some("Ethereum".to_string()),
                    network: Some("ethereum".to_string()),
                    address_type: Some("EOA / Contract (20-byte)".to_string()),
                    witness_version: None,
                    payload_hex: Some(payload),
                    script_pubkey_hex: None,
                    electrum_scripthash: None,
                    checksum_valid: Some(checksum_ok),
                    canonical: Some(canonical),
                    error: None,
                }
            }
            Err(e) => invalid_address_inspection(addr, e.to_string()),
        };
    }

    let lower = addr.to_ascii_lowercase();
    if lower.starts_with("sp1") || lower.starts_with("tsp1") {
        return match addr.parse::<SilentPaymentAddress>() {
            Ok(sp) => {
                let net = if lower.starts_with("sp1") {
                    "mainnet"
                } else {
                    "testnet"
                };
                let mut payload = Vec::with_capacity(66);
                payload.extend_from_slice(sp.scan_pubkey());
                payload.extend_from_slice(sp.spend_pubkey());
                AddressInspection {
                    input: addr.to_string(),
                    valid: true,
                    chain: Some("Bitcoin".to_string()),
                    network: Some(net.to_string()),
                    address_type: Some("Silent Payment (BIP352)".to_string()),
                    witness_version: Some(0),
                    payload_hex: Some(hex::encode(payload)),
                    script_pubkey_hex: None,
                    electrum_scripthash: None,
                    checksum_valid: None,
                    canonical: Some(lower),
                    error: None,
                }
            }
            Err(e) => invalid_address_inspection(addr, e.to_string()),
        };
    }

    match parse_bitcoin_address(addr) {
        Ok(parsed) => {
            let spk_hex = hex::encode(&parsed.script_pubkey);
            let scripthash = electrum_scripthash(&parsed.script_pubkey);
            AddressInspection {
                input: addr.to_string(),
                valid: true,
                chain: Some("Bitcoin".to_string()),
                network: Some(parsed.network.to_string()),
                address_type: Some(parsed.address_type.to_string()),
                witness_version: parsed.witness_version,
                payload_hex: Some(hex::encode(&parsed.payload)),
                script_pubkey_hex: Some(spk_hex),
                electrum_scripthash: Some(scripthash),
                checksum_valid: None,
                canonical: Some(parsed.canonical),
                error: None,
            }
        }
        Err(e) => invalid_address_inspection(addr, e.to_string()),
    }
}

fn invalid_address_inspection(addr: &str, reason: String) -> AddressInspection {
    AddressInspection {
        input: addr.to_string(),
        valid: false,
        chain: None,
        network: None,
        address_type: None,
        witness_version: None,
        payload_hex: None,
        script_pubkey_hex: None,
        electrum_scripthash: None,
        checksum_valid: None,
        canonical: None,
        error: Some(reason),
    }
}

/// Parse a PSBT from either Base64 or hex (auto-detected via PSBT magic `70736274ff`).
pub fn parse_psbt(raw: &str) -> Result<Psbt, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(McpError::InvalidParams("PSBT cannot be empty".to_string()));
    }
    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("70736274ff"))
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let bytes = hex::decode(trimmed)
            .map_err(|e| McpError::InvalidParams(format!("Invalid PSBT hex: {}", e)))?;
        return Psbt::from_bytes(&bytes)
            .map_err(|e| McpError::InvalidParams(format!("Invalid PSBT binary: {}", e)));
    }
    Psbt::from_base64(trimmed)
        .map_err(|e| McpError::InvalidParams(format!("Invalid PSBT base64: {}", e)))
}

/// Decoded Bitcoin transaction input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTxInput {
    /// Zero-based input index.
    pub index: usize,
    /// Previous transaction ID (display byte order, 64 hex chars).
    pub txid: String,
    /// Previous output index.
    pub vout: u32,
    /// Whether this input is a coinbase input.
    pub is_coinbase: bool,
    /// Hex-encoded `scriptSig`.
    pub script_sig_hex: String,
    /// Input `nSequence` value.
    pub sequence: u32,
    /// Whether this input signals BIP125 RBF (`sequence < 0xfffffffe`).
    pub rbf: bool,
    /// Number of witness stack items.
    pub witness_items: usize,
    /// Hex-encoded witness stack items.
    pub witness_hex: Vec<String>,
}

/// Decoded Bitcoin transaction output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTxOutput {
    /// Zero-based output index.
    pub index: usize,
    /// Value in satoshis.
    pub value_sats: u64,
    /// Value formatted in BTC (8 decimals).
    pub value_btc: String,
    /// Classified script type (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`, `OP_RETURN`, `Unknown`).
    pub script_type: String,
    /// Hex-encoded `scriptPubKey`.
    pub script_pubkey_hex: String,
    /// Derived mainnet address if standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_mainnet: Option<String>,
    /// Derived testnet/signet address if standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_testnet: Option<String>,
    /// Derived regtest address if standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_regtest: Option<String>,
    /// Printable UTF-8 payload for `OP_RETURN` outputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_utf8: Option<String>,
}

/// Decoded Bitcoin transaction summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTx {
    /// Transaction ID (reversed double-SHA256 of non-witness serialization).
    pub txid: String,
    /// Witness transaction ID (reversed double-SHA256 of full serialization).
    pub wtxid: String,
    /// Transaction version (`nVersion`).
    pub version: i32,
    /// Whether witness serialization (`0x00 0x01`) is present.
    pub segwit: bool,
    /// Total serialized byte length.
    pub size_bytes: usize,
    /// Non-witness serialized byte length.
    pub base_size_bytes: usize,
    /// Transaction weight in weight units (WU).
    pub weight_wu: usize,
    /// Transaction virtual size in vbytes (`ceil(weight / 4)`).
    pub vsize: usize,
    /// Transaction `nLockTime`.
    pub locktime: u32,
    /// Whether any input signals BIP125 Replace-By-Fee.
    pub rbf_enabled: bool,
    /// Sum of all output values in satoshis.
    pub total_output_sats: u64,
    /// Total output formatted in BTC.
    pub total_output_btc: String,
    /// Decoded inputs.
    pub inputs: Vec<DecodedTxInput>,
    /// Decoded outputs.
    pub outputs: Vec<DecodedTxOutput>,
}

/// Classified `scriptPubKey` details.
#[derive(Debug, Clone)]
pub struct ScriptClassification {
    /// Standard script type label.
    pub script_type: &'static str,
    /// Mainnet address representation, if standard.
    pub address_mainnet: Option<String>,
    /// Testnet/signet address representation, if standard.
    pub address_testnet: Option<String>,
    /// Regtest address representation, if standard.
    pub address_regtest: Option<String>,
    /// Printable UTF-8 payload if `OP_RETURN`.
    pub op_return_utf8: Option<String>,
}

impl ScriptClassification {
    /// Pick the address matching the given network.
    pub fn address_for_network(&self, network: BitcoinNetworkKind) -> Option<&str> {
        match network {
            BitcoinNetworkKind::Mainnet => self.address_mainnet.as_deref(),
            BitcoinNetworkKind::Testnet | BitcoinNetworkKind::Signet => {
                self.address_testnet.as_deref()
            }
            BitcoinNetworkKind::Regtest => self.address_regtest.as_deref(),
        }
    }
}

/// Classify a consensus `scriptPubKey` and encode addresses for mainnet, testnet, and regtest.
pub fn classify_script_pubkey(script: &[u8]) -> ScriptClassification {
    // P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    if script.len() == 25
        && script[0] == 0x76
        && script[1] == 0xa9
        && script[2] == 0x14
        && script[23] == 0x88
        && script[24] == 0xac
    {
        let h = &script[3..23];
        let test = Some(encode_base58check(0x6f, h));
        return ScriptClassification {
            script_type: "P2PKH",
            address_mainnet: Some(encode_base58check(0x00, h)),
            address_testnet: test.clone(),
            address_regtest: test,
            op_return_utf8: None,
        };
    }

    // P2SH: OP_HASH160 <20> OP_EQUAL
    if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        let h = &script[2..22];
        let test = Some(encode_base58check(0xc4, h));
        return ScriptClassification {
            script_type: "P2SH",
            address_mainnet: Some(encode_base58check(0x05, h)),
            address_testnet: test.clone(),
            address_regtest: test,
            op_return_utf8: None,
        };
    }

    // P2WPKH: OP_0 <20>
    if script.len() == 22 && script[0] == 0x00 && script[1] == 0x14 {
        let prog = &script[2..22];
        return ScriptClassification {
            script_type: "P2WPKH",
            address_mainnet: encode_segwit("bc", bech32::segwit::VERSION_0, prog),
            address_testnet: encode_segwit("tb", bech32::segwit::VERSION_0, prog),
            address_regtest: encode_segwit("bcrt", bech32::segwit::VERSION_0, prog),
            op_return_utf8: None,
        };
    }

    // P2WSH: OP_0 <32>
    if script.len() == 34 && script[0] == 0x00 && script[1] == 0x20 {
        let prog = &script[2..34];
        return ScriptClassification {
            script_type: "P2WSH",
            address_mainnet: encode_segwit("bc", bech32::segwit::VERSION_0, prog),
            address_testnet: encode_segwit("tb", bech32::segwit::VERSION_0, prog),
            address_regtest: encode_segwit("bcrt", bech32::segwit::VERSION_0, prog),
            op_return_utf8: None,
        };
    }

    // P2TR: OP_1 <32>
    if script.len() == 34 && script[0] == 0x51 && script[1] == 0x20 {
        let prog = &script[2..34];
        return ScriptClassification {
            script_type: "P2TR",
            address_mainnet: encode_segwit("bc", bech32::segwit::VERSION_1, prog),
            address_testnet: encode_segwit("tb", bech32::segwit::VERSION_1, prog),
            address_regtest: encode_segwit("bcrt", bech32::segwit::VERSION_1, prog),
            op_return_utf8: None,
        };
    }

    // OP_RETURN
    if !script.is_empty() && script[0] == 0x6a {
        let payload = if script.len() >= 2 {
            let push = script[1] as usize;
            if push <= 0x4b && script.len() >= 2 + push {
                &script[2..2 + push]
            } else {
                &script[1..]
            }
        } else {
            &[]
        };
        let utf8 = std::str::from_utf8(payload)
            .ok()
            .filter(|s| s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t'))
            .map(ToString::to_string);
        return ScriptClassification {
            script_type: "OP_RETURN",
            address_mainnet: None,
            address_testnet: None,
            address_regtest: None,
            op_return_utf8: utf8,
        };
    }

    ScriptClassification {
        script_type: "Unknown",
        address_mainnet: None,
        address_testnet: None,
        address_regtest: None,
        op_return_utf8: None,
    }
}

fn encode_segwit(hrp_str: &str, version: bech32::Fe32, prog: &[u8]) -> Option<String> {
    let hrp = Hrp::parse(hrp_str).ok()?;
    bech32::segwit::encode(hrp, version, prog).ok()
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], McpError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| McpError::InvalidParams("Transaction offset overflow".to_string()))?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| {
            McpError::InvalidParams(format!(
                "Unexpected end of transaction at byte {} (needed {}, {} remaining)",
                self.pos,
                len,
                self.remaining()
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, McpError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16, McpError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32_le(&mut self) -> Result<u32, McpError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32_le(&mut self) -> Result<i32, McpError> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, McpError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_varint(&mut self) -> Result<usize, McpError> {
        let first = self.read_u8()?;
        let val: u64 = match first {
            0x00..=0xfc => u64::from(first),
            0xfd => u64::from(self.read_u16_le()?),
            0xfe => u64::from(self.read_u32_le()?),
            0xff => self.read_u64_le()?,
        };
        usize::try_from(val)
            .map_err(|_| McpError::InvalidParams("CompactSize exceeds usize".to_string()))
    }
}

fn push_varint(buf: &mut Vec<u8>, n: usize) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&(n as u64).to_le_bytes());
    }
}

/// Decode a raw consensus-serialized Bitcoin transaction (legacy or SegWit).
pub fn decode_raw_transaction(raw: &[u8]) -> Result<DecodedTx, McpError> {
    if raw.len() < 10 {
        return Err(McpError::InvalidParams(format!(
            "Raw transaction too short ({} bytes, minimum 10)",
            raw.len()
        )));
    }
    if raw.len() > MAX_RAW_TX_BYTES {
        return Err(McpError::InvalidParams(format!(
            "Raw transaction exceeds maximum size ({} bytes)",
            MAX_RAW_TX_BYTES
        )));
    }

    let mut cur = Cursor::new(raw);
    let version = cur.read_i32_le()?;

    let mut segwit = false;
    if raw.get(cur.pos) == Some(&0x00) && raw.get(cur.pos + 1) == Some(&0x01) {
        cur.read_bytes(2)?;
        segwit = true;
    }

    let mut legacy_bytes = Vec::with_capacity(raw.len());
    legacy_bytes.extend_from_slice(&version.to_le_bytes());

    let input_count = cur.read_varint()?;
    if input_count > MAX_IO_COUNT {
        return Err(McpError::InvalidParams(format!(
            "Input count {} exceeds maximum {}",
            input_count, MAX_IO_COUNT
        )));
    }
    push_varint(&mut legacy_bytes, input_count);

    let mut inputs = Vec::with_capacity(input_count.min(MAX_PREALLOC));
    for idx in 0..input_count {
        let prev_txid_le = cur.read_bytes(32)?;
        let vout = cur.read_u32_le()?;
        let script_len = cur.read_varint()?;
        let script_sig = cur.read_bytes(script_len)?;
        let sequence = cur.read_u32_le()?;

        legacy_bytes.extend_from_slice(prev_txid_le);
        legacy_bytes.extend_from_slice(&vout.to_le_bytes());
        push_varint(&mut legacy_bytes, script_len);
        legacy_bytes.extend_from_slice(script_sig);
        legacy_bytes.extend_from_slice(&sequence.to_le_bytes());

        let is_coinbase = prev_txid_le.iter().all(|&b| b == 0) && vout == u32::MAX;
        let mut display_txid = [0u8; 32];
        display_txid.copy_from_slice(prev_txid_le);
        display_txid.reverse();

        inputs.push(DecodedTxInput {
            index: idx,
            txid: hex::encode(display_txid),
            vout,
            is_coinbase,
            script_sig_hex: hex::encode(script_sig),
            sequence,
            rbf: sequence < 0xffff_fffe,
            witness_items: 0,
            witness_hex: Vec::new(),
        });
    }

    let output_count = cur.read_varint()?;
    if output_count > MAX_IO_COUNT {
        return Err(McpError::InvalidParams(format!(
            "Output count {} exceeds maximum {}",
            output_count, MAX_IO_COUNT
        )));
    }
    push_varint(&mut legacy_bytes, output_count);

    let mut outputs = Vec::with_capacity(output_count.min(MAX_PREALLOC));
    let mut total_output_sats: u64 = 0;

    for idx in 0..output_count {
        let value = cur.read_u64_le()?;
        let script_len = cur.read_varint()?;
        let script_pubkey = cur.read_bytes(script_len)?;

        legacy_bytes.extend_from_slice(&value.to_le_bytes());
        push_varint(&mut legacy_bytes, script_len);
        legacy_bytes.extend_from_slice(script_pubkey);

        total_output_sats = total_output_sats
            .checked_add(value)
            .ok_or_else(|| McpError::InvalidParams("Output satoshi sum overflow".to_string()))?;

        let classified = classify_script_pubkey(script_pubkey);
        outputs.push(DecodedTxOutput {
            index: idx,
            value_sats: value,
            value_btc: format_btc(value),
            script_type: classified.script_type.to_string(),
            script_pubkey_hex: hex::encode(script_pubkey),
            address_mainnet: classified.address_mainnet,
            address_testnet: classified.address_testnet,
            address_regtest: classified.address_regtest,
            op_return_utf8: classified.op_return_utf8,
        });
    }

    if segwit {
        for input in &mut inputs {
            let stack_count = cur.read_varint()?;
            if stack_count > MAX_WITNESS_ITEMS {
                return Err(McpError::InvalidParams(format!(
                    "Witness item count {} exceeds maximum {}",
                    stack_count, MAX_WITNESS_ITEMS
                )));
            }
            input.witness_items = stack_count;
            let mut items = Vec::with_capacity(stack_count.min(64));
            for _ in 0..stack_count {
                let item_len = cur.read_varint()?;
                let item = cur.read_bytes(item_len)?;
                items.push(hex::encode(item));
            }
            input.witness_hex = items;
        }
    }

    let locktime = cur.read_u32_le()?;
    legacy_bytes.extend_from_slice(&locktime.to_le_bytes());

    if cur.remaining() != 0 {
        return Err(McpError::InvalidParams(format!(
            "Trailing bytes in raw transaction: {} unexpected bytes",
            cur.remaining()
        )));
    }

    let mut txid_bytes = double_sha256(&legacy_bytes);
    txid_bytes.reverse();
    let txid = hex::encode(txid_bytes);

    let wtxid = if segwit {
        let mut w = double_sha256(raw);
        w.reverse();
        hex::encode(w)
    } else {
        txid.clone()
    };

    let size_bytes = raw.len();
    let base_size_bytes = legacy_bytes.len();
    let weight_wu = base_size_bytes
        .checked_mul(3)
        .and_then(|v| v.checked_add(size_bytes))
        .ok_or_else(|| McpError::InvalidParams("Transaction weight overflow".to_string()))?;
    let vsize = weight_wu.div_ceil(4);
    let rbf_enabled = inputs.iter().any(|i| i.rbf);

    Ok(DecodedTx {
        txid,
        wtxid,
        version,
        segwit,
        size_bytes,
        base_size_bytes,
        weight_wu,
        vsize,
        locktime,
        rbf_enabled,
        total_output_sats,
        total_output_btc: format_btc(total_output_sats),
        inputs,
        outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustywallet_keys::private_key::PrivateKey;

    #[test]
    fn test_reject_private_key_material_catches_wif_and_xprv() {
        let sk = PrivateKey::random();
        let wif_main = sk.to_wif(rustywallet_keys::network::Network::Mainnet);
        let wif_test = sk.to_wif(rustywallet_keys::network::Network::Testnet);

        let err1 = reject_private_key_material(&wif_main).unwrap_err();
        assert!(!err1.to_string().contains(&wif_main));

        let wrapped = format!("wpkh({})", wif_test);
        let err2 = reject_private_key_material(&wrapped).unwrap_err();
        assert!(!err2.to_string().contains(&wif_test));

        let err3 = reject_private_key_material("wpkh(xprv9s21ZrQH143K/0/*)").unwrap_err();
        assert!(!err3.to_string().contains("xprv9s21ZrQH143K"));

        // Watch-only public descriptor must pass cleanly
        assert!(reject_private_key_material(
            "wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)"
        )
        .is_ok());
    }

    #[test]
    fn test_address_parsing_across_all_standard_types() {
        for (addr, expected_type, expected_net) in [
            (
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                "P2PKH",
                BitcoinNetworkKind::Mainnet,
            ),
            (
                "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
                "P2SH",
                BitcoinNetworkKind::Mainnet,
            ),
            (
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "P2WPKH",
                BitcoinNetworkKind::Mainnet,
            ),
            (
                "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                "P2TR",
                BitcoinNetworkKind::Mainnet,
            ),
            (
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                "P2WPKH",
                BitcoinNetworkKind::Testnet,
            ),
        ] {
            let parsed = parse_bitcoin_address(addr).unwrap();
            assert_eq!(parsed.address_type, expected_type);
            assert_eq!(parsed.network, expected_net);
        }
    }

    #[test]
    fn test_decode_op_return_and_bounds_safety() {
        // Real 1-input, 1-OP_RETURN-output transaction ("hi")
        let mut tx = rustywallet_tx::Transaction::new();
        tx.inputs.push(rustywallet_tx::TxInput::new([0x11; 32], 0));
        tx.outputs.push(rustywallet_tx::TxOutput::new(
            0,
            vec![0x6a, 0x02, b'h', b'i'],
        ));
        let raw = tx.serialize_legacy();
        let decoded = decode_raw_transaction(&raw).unwrap();
        assert_eq!(decoded.inputs.len(), 1);
        assert_eq!(decoded.outputs.len(), 1);
        assert_eq!(decoded.outputs[0].script_type, "OP_RETURN");
        assert_eq!(decoded.outputs[0].op_return_utf8.as_deref(), Some("hi"));

        // Truncated bytes never panic
        assert!(decode_raw_transaction(&[]).is_err());
        assert!(decode_raw_transaction(&[0x02, 0x00, 0x00, 0x00, 0xff]).is_err());
    }
}
