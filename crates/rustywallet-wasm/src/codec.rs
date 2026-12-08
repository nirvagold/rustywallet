//! Bounds-checked Bitcoin address, script, raw transaction, and PSBT inspection codecs.
//!
//! All parsers in this module are strictly bounds-checked, cap pre-allocations
//! against untrusted inputs, and never panic on malformed data.

use bech32::Hrp;
use rustywallet_address::EthereumAddress;
use rustywallet_psbt::Psbt;
use rustywallet_silent::SilentPaymentAddress;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum pre-allocation count from untrusted transaction inputs/outputs.
const MAX_PREALLOC: usize = 1024;
/// Hard cap on inputs or outputs in a single decoded transaction.
const MAX_IO_COUNT: usize = 100_000;
/// Hard cap on witness stack items per input.
const MAX_WITNESS_ITEMS: usize = 10_000;
/// Maximum raw transaction size accepted (4 MiB).
const MAX_RAW_TX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum input string length for PSBT/TX hex (8 MiB hex = 4 MiB binary).
const MAX_HEX_OR_B64_CHARS: usize = 8 * 1024 * 1024;

/// Compute Bitcoin double-SHA256.
pub(crate) fn double_sha256(data: &[u8]) -> [u8; 32] {
    let h1 = Sha256::digest(data);
    Sha256::digest(h1).into()
}

/// Compute Electrum scripthash = reversed `SHA256(scriptPubKey)` as 64-char lowercase hex.
pub(crate) fn electrum_scripthash(script_pubkey: &[u8]) -> String {
    let mut hash: [u8; 32] = Sha256::digest(script_pubkey).into();
    hash.reverse();
    hex::encode(hash)
}

/// Format satoshis as a fixed 8-decimal BTC string (e.g. `"0.00100000"`).
pub(crate) fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}

/// Encode a Base58Check address from version byte + payload.
fn encode_base58check(version: u8, payload: &[u8]) -> String {
    let mut buf = Vec::with_capacity(1 + payload.len() + 4);
    buf.push(version);
    buf.extend_from_slice(payload);
    let check = double_sha256(&buf);
    buf.extend_from_slice(&check[..4]);
    bs58::encode(buf).into_string()
}

/// Decode a Base58Check string with full 4-byte double-SHA256 checksum validation.
fn decode_base58check(input: &str) -> Result<Vec<u8>, String> {
    let decoded = bs58::decode(input)
        .into_vec()
        .map_err(|e| format!("Invalid Base58 encoding: {e}"))?;
    if decoded.len() < 5 {
        return Err("Base58Check payload too short".to_string());
    }
    let split = decoded.len() - 4;
    let (payload, checksum) = decoded.split_at(split);
    let expected = double_sha256(payload);
    if &expected[..4] != checksum {
        return Err("Invalid Base58Check checksum".to_string());
    }
    Ok(payload.to_vec())
}

fn encode_segwit(hrp_str: &str, version: bech32::Fe32, prog: &[u8]) -> Option<String> {
    let hrp = Hrp::parse(hrp_str).ok()?;
    bech32::segwit::encode(hrp, version, prog).ok()
}

/// Structured output returned by [`inspect_address_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressInspection {
    /// Original trimmed input string.
    pub input: String,
    /// Whether the address passed full format and checksum validation.
    pub valid: bool,
    /// Blockchain family (`"Bitcoin"` or `"Ethereum"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// Network (`"mainnet"`, `"testnet"`, `"regtest"`, or `"ethereum"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Address classification (e.g. `"P2PKH"`, `"P2SH"`, `"P2WPKH"`, `"P2WSH"`, `"P2TR"`, `"Silent Payment (BIP352)"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_type: Option<String>,
    /// SegWit witness version if applicable (`0` or `1`).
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

fn invalid_address(addr: &str, reason: String) -> AddressInspection {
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

/// Inspect any Bitcoin (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352 Silent Payment) or Ethereum address.
pub fn inspect_address_inner(raw: &str) -> AddressInspection {
    let addr = raw.trim();
    if addr.is_empty() {
        return invalid_address(addr, "Address cannot be empty".to_string());
    }
    if addr.len() > 256 {
        return invalid_address(addr, "Address exceeds maximum supported length".to_string());
    }

    // Ethereum (0x...)
    if addr.starts_with("0x") || addr.starts_with("0X") {
        if !addr.is_ascii() {
            return invalid_address(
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
            Err(e) => invalid_address(addr, e.to_string()),
        };
    }

    let lower = addr.to_ascii_lowercase();

    // Silent Payments (BIP352: sp1... / tsp1...)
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
            Err(e) => invalid_address(addr, e.to_string()),
        };
    }

    // Bech32 / Bech32m SegWit & Taproot
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        let (hrp, version, program) = match bech32::segwit::decode(addr) {
            Ok(decoded) => decoded,
            Err(e) => return invalid_address(addr, format!("Invalid Bech32/Bech32m address: {e}")),
        };
        let hrp_lower = hrp.to_string().to_ascii_lowercase();
        let network = match hrp_lower.as_str() {
            "bc" => "mainnet",
            "tb" => "testnet",
            "bcrt" => "regtest",
            other => return invalid_address(addr, format!("Unsupported Bech32 HRP: {other}")),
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
                return invalid_address(
                    addr,
                    format!("Unsupported SegWit version {v} with program length {len}"),
                );
            }
        };

        let spk_hex = hex::encode(&spk);
        let scripthash = electrum_scripthash(&spk);
        return AddressInspection {
            input: addr.to_string(),
            valid: true,
            chain: Some("Bitcoin".to_string()),
            network: Some(network.to_string()),
            address_type: Some(addr_type.to_string()),
            witness_version: Some(ver),
            payload_hex: Some(hex::encode(&program)),
            script_pubkey_hex: Some(spk_hex),
            electrum_scripthash: Some(scripthash),
            checksum_valid: None,
            canonical: Some(lower),
            error: None,
        };
    }

    // Legacy Base58Check (P2PKH / P2SH)
    let payload = match decode_base58check(addr) {
        Ok(p) => p,
        Err(e) => return invalid_address(addr, e),
    };
    if payload.len() != 21 {
        return invalid_address(
            addr,
            format!(
                "Invalid Base58Check address payload length: expected 21, got {}",
                payload.len()
            ),
        );
    }

    let version = payload[0];
    let hash = &payload[1..21];
    let (network, addr_type, spk) = match version {
        0x00 => {
            let mut s = Vec::with_capacity(25);
            s.extend_from_slice(&[0x76, 0xa9, 0x14]);
            s.extend_from_slice(hash);
            s.extend_from_slice(&[0x88, 0xac]);
            ("mainnet", "P2PKH", s)
        }
        0x6f => {
            let mut s = Vec::with_capacity(25);
            s.extend_from_slice(&[0x76, 0xa9, 0x14]);
            s.extend_from_slice(hash);
            s.extend_from_slice(&[0x88, 0xac]);
            ("testnet", "P2PKH", s)
        }
        0x05 => {
            let mut s = Vec::with_capacity(23);
            s.extend_from_slice(&[0xa9, 0x14]);
            s.extend_from_slice(hash);
            s.push(0x87);
            ("mainnet", "P2SH", s)
        }
        0xc4 => {
            let mut s = Vec::with_capacity(23);
            s.extend_from_slice(&[0xa9, 0x14]);
            s.extend_from_slice(hash);
            s.push(0x87);
            ("testnet", "P2SH", s)
        }
        v => {
            return invalid_address(
                addr,
                format!("Unsupported Base58Check version byte: 0x{v:02x}"),
            );
        }
    };

    let spk_hex = hex::encode(&spk);
    let scripthash = electrum_scripthash(&spk);

    AddressInspection {
        input: addr.to_string(),
        valid: true,
        chain: Some("Bitcoin".to_string()),
        network: Some(network.to_string()),
        address_type: Some(addr_type.to_string()),
        witness_version: None,
        payload_hex: Some(hex::encode(hash)),
        script_pubkey_hex: Some(spk_hex),
        electrum_scripthash: Some(scripthash),
        checksum_valid: None,
        canonical: Some(addr.to_string()),
        error: None,
    }
}

/// Classified `scriptPubKey` details.
#[derive(Debug, Clone)]
pub(crate) struct ScriptClassification {
    pub script_type: &'static str,
    pub address_mainnet: Option<String>,
    pub address_testnet: Option<String>,
    pub address_regtest: Option<String>,
    pub op_return_utf8: Option<String>,
}

/// Classify a consensus `scriptPubKey` and encode addresses for mainnet, testnet, and regtest.
pub(crate) fn classify_script_pubkey(script: &[u8]) -> ScriptClassification {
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

/// Decoded Bitcoin transaction summary returned by [`inspect_tx_inner`].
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

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "Transaction offset overflow".to_string())?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| {
            format!(
                "Unexpected end of transaction at byte {} (needed {}, {} remaining)",
                self.pos,
                len,
                self.remaining()
            )
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16, String> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32_le(&mut self) -> Result<u32, String> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32_le(&mut self) -> Result<i32, String> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, String> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_varint(&mut self) -> Result<usize, String> {
        let first = self.read_u8()?;
        let val: u64 = match first {
            0x00..=0xfc => u64::from(first),
            0xfd => u64::from(self.read_u16_le()?),
            0xfe => u64::from(self.read_u32_le()?),
            0xff => self.read_u64_le()?,
        };
        usize::try_from(val).map_err(|_| "CompactSize exceeds usize".to_string())
    }
}

fn push_varint(buf: &mut Vec<u8>, n: usize) {
    let n = n as u64;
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
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

/// Decode a raw consensus-serialized Bitcoin transaction byte slice (legacy or SegWit).
pub fn decode_raw_transaction(raw: &[u8]) -> Result<DecodedTx, String> {
    if raw.len() < 10 {
        return Err(format!(
            "Raw transaction too short ({} bytes, minimum 10)",
            raw.len()
        ));
    }
    if raw.len() > MAX_RAW_TX_BYTES {
        return Err(format!(
            "Raw transaction exceeds maximum size ({MAX_RAW_TX_BYTES} bytes)"
        ));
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
        return Err(format!(
            "Input count {input_count} exceeds maximum {MAX_IO_COUNT}"
        ));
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
        return Err(format!(
            "Output count {output_count} exceeds maximum {MAX_IO_COUNT}"
        ));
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
            .ok_or_else(|| "Output satoshi sum overflow".to_string())?;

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
                return Err(format!(
                    "Witness item count {stack_count} exceeds maximum {MAX_WITNESS_ITEMS}"
                ));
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
        return Err(format!(
            "Trailing bytes in raw transaction: {} unexpected bytes",
            cur.remaining()
        ));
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
        .ok_or_else(|| "Transaction weight overflow".to_string())?;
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

/// Inspect a raw hex-encoded Bitcoin transaction.
pub fn inspect_tx_inner(raw_hex: &str) -> Result<DecodedTx, String> {
    let compact: String = raw_hex.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("Raw transaction hex cannot be empty".to_string());
    }
    if compact.len() > MAX_HEX_OR_B64_CHARS {
        return Err("Raw transaction hex exceeds maximum allowed size".to_string());
    }
    let cleaned = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    let bytes = hex::decode(cleaned).map_err(|e| format!("Invalid raw transaction hex: {e}"))?;
    decode_raw_transaction(&bytes)
}

/// Decoded PSBT input summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsbtInputSummary {
    /// Zero-based input index.
    pub index: usize,
    /// Whether this input has a final `scriptSig` or `scriptWitness`.
    pub finalized: bool,
    /// Whether `PSBT_IN_WITNESS_UTXO` is present.
    pub has_witness_utxo: bool,
    /// Whether `PSBT_IN_NON_WITNESS_UTXO` is present.
    pub has_non_witness_utxo: bool,
    /// UTXO value in satoshis, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utxo_value_sats: Option<u64>,
    /// Classified UTXO script type, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utxo_script_type: Option<String>,
    /// Hex-encoded UTXO `scriptPubKey`, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utxo_script_pubkey_hex: Option<String>,
    /// Count of ECDSA partial signatures.
    pub partial_sig_count: usize,
    /// Hex-encoded public keys that have attached partial ECDSA signatures.
    pub partial_signers: Vec<String>,
    /// Whether a Taproot key-path Schnorr signature is present.
    pub has_tap_key_sig: bool,
    /// Count of Taproot script-path signatures.
    pub tap_script_sig_count: usize,
    /// Count of BIP32 derivation entries.
    pub bip32_derivation_count: usize,
    /// Whether `final_script_sig` is present.
    pub has_final_script_sig: bool,
    /// Whether `final_script_witness` is present.
    pub has_final_script_witness: bool,
    /// Human-readable witness / signing status (`"finalized"`, `"partially_signed"`, `"utxo_attached"`, or `"unsigned"`).
    pub witness_status: String,
}

/// Decoded PSBT output summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsbtOutputSummary {
    /// Zero-based output index.
    pub index: usize,
    /// Output amount in satoshis, if determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_sats: Option<u64>,
    /// Output amount formatted in BTC, if determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_btc: Option<String>,
    /// Classified output script type, if determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_type: Option<String>,
    /// Hex-encoded output `scriptPubKey`, if determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_pubkey_hex: Option<String>,
    /// Mainnet address representation, if standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_mainnet: Option<String>,
    /// Testnet/signet address representation, if standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_testnet: Option<String>,
    /// Whether `PSBT_OUT_REDEEM_SCRIPT` is present.
    pub has_redeem_script: bool,
    /// Whether `PSBT_OUT_WITNESS_SCRIPT` is present.
    pub has_witness_script: bool,
    /// Count of BIP32 derivation entries.
    pub bip32_derivation_count: usize,
}

/// Decoded BIP174/BIP370 PSBT inspection returned by [`inspect_psbt_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsbtInspection {
    /// PSBT version (`0` for BIP174, `2` for BIP370).
    pub version: u32,
    /// Whether this is a BIP370 PSBT v2.
    pub is_v2: bool,
    /// Whether every input in the PSBT is finalized.
    pub is_finalized: bool,
    /// Number of inputs.
    pub input_count: usize,
    /// Number of outputs.
    pub output_count: usize,
    /// Unsigned transaction ID (for PSBT v0), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsigned_txid: Option<String>,
    /// Sum of all known input UTXO values (satoshis).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_input_sats: Option<u64>,
    /// Sum of all output values (satoshis), if determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_output_sats: Option<u64>,
    /// Calculated transaction fee in satoshis, if all input UTXO values are known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_sats: Option<u64>,
    /// Calculated transaction fee formatted in BTC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_btc: Option<String>,
    /// Conservative estimated signed virtual size in vbytes.
    pub estimated_vsize: usize,
    /// Effective fee rate in sat/vB, if fee is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_rate_sat_vb: Option<f64>,
    /// Number of global extended public keys.
    pub xpub_count: usize,
    /// Per-input inspection details.
    pub inputs: Vec<PsbtInputSummary>,
    /// Per-output inspection details.
    pub outputs: Vec<PsbtOutputSummary>,
}

/// Parse a PSBT from Base64 or hex (auto-detected via `70736274ff` magic).
pub(crate) fn parse_psbt_any(raw: &str) -> Result<Psbt, String> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("PSBT input cannot be empty".to_string());
    }
    if compact.len() > MAX_HEX_OR_B64_CHARS {
        return Err("PSBT input exceeds maximum allowed size".to_string());
    }
    let hex_candidate = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if hex_candidate
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("70736274ff"))
        && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let bytes = hex::decode(hex_candidate).map_err(|e| format!("Invalid PSBT hex: {e}"))?;
        return Psbt::from_bytes(&bytes).map_err(|e| format!("Invalid PSBT binary: {e}"));
    }
    Psbt::from_base64(&compact).map_err(|e| format!("Invalid PSBT base64: {e}"))
}

fn estimate_psbt_vsize(psbt: &Psbt, output_count: usize) -> usize {
    let mut weight_wu: usize = 42;
    for inp in &psbt.inputs {
        let in_wu = match inp.utxo_script() {
            Some(s) if s.len() == 34 && s[0] == 0x51 && s[1] == 0x20 => 230, // P2TR
            Some(s) if s.len() == 22 && s[0] == 0x00 && s[1] == 0x14 => 272, // P2WPKH
            Some(s) if s.len() == 25 && s[0] == 0x76 && s[1] == 0xa9 => 592, // P2PKH
            _ => 272,
        };
        weight_wu = weight_wu.saturating_add(in_wu);
    }
    weight_wu = weight_wu.saturating_add(output_count.saturating_mul(136));
    weight_wu.div_ceil(4).max(1)
}

/// Inspect a BIP174/BIP370 PSBT encoded as Base64 or hex.
pub fn inspect_psbt_inner(input: &str) -> Result<PsbtInspection, String> {
    let psbt = parse_psbt_any(input)?;

    let decoded_unsigned = psbt
        .unsigned_tx()
        .and_then(|bytes| decode_raw_transaction(bytes).ok());
    let unsigned_txid = decoded_unsigned.as_ref().map(|tx| tx.txid.clone());

    let inputs: Vec<PsbtInputSummary> = psbt
        .inputs
        .iter()
        .enumerate()
        .map(|(i, inp)| {
            let finalized = inp.is_finalized();
            let has_sigs = !inp.partial_sigs.is_empty()
                || inp.tap_key_sig.is_some()
                || !inp.tap_script_sigs.is_empty();
            let has_utxo = inp.witness_utxo.is_some() || inp.non_witness_utxo.is_some();

            let witness_status = if finalized {
                "finalized"
            } else if has_sigs {
                "partially_signed"
            } else if has_utxo {
                "utxo_attached"
            } else {
                "unsigned"
            }
            .to_string();

            let (utxo_script_type, utxo_script_pubkey_hex) = match inp.utxo_script() {
                Some(script) => (
                    Some(classify_script_pubkey(script).script_type.to_string()),
                    Some(hex::encode(script)),
                ),
                None => (None, None),
            };

            let mut partial_signers: Vec<String> =
                inp.partial_sigs.keys().map(hex::encode).collect();
            partial_signers.sort();

            PsbtInputSummary {
                index: i,
                finalized,
                has_witness_utxo: inp.witness_utxo.is_some(),
                has_non_witness_utxo: inp.non_witness_utxo.is_some(),
                utxo_value_sats: inp.utxo_value(),
                utxo_script_type,
                utxo_script_pubkey_hex,
                partial_sig_count: inp.partial_sigs.len(),
                partial_signers,
                has_tap_key_sig: inp.tap_key_sig.is_some(),
                tap_script_sig_count: inp.tap_script_sigs.len(),
                bip32_derivation_count: inp.bip32_derivation.len(),
                has_final_script_sig: inp.final_script_sig.is_some(),
                has_final_script_witness: inp.final_script_witness.is_some(),
                witness_status,
            }
        })
        .collect();

    let mut outputs: Vec<PsbtOutputSummary> = Vec::with_capacity(psbt.output_count());
    let mut total_output_sats: Option<u64> = Some(0);

    for (i, o) in psbt.outputs.iter().enumerate() {
        let tx_out = decoded_unsigned.as_ref().and_then(|tx| tx.outputs.get(i));

        let amount_sats = o.amount.or_else(|| tx_out.map(|t| t.value_sats));
        total_output_sats = match (total_output_sats, amount_sats) {
            (Some(acc), Some(v)) => acc.checked_add(v),
            _ => None,
        };

        let (script_type, script_pubkey_hex, address_mainnet, address_testnet) =
            if let Some(script) = o.script.as_deref() {
                let c = classify_script_pubkey(script);
                (
                    Some(c.script_type.to_string()),
                    Some(hex::encode(script)),
                    c.address_mainnet,
                    c.address_testnet,
                )
            } else if let Some(t) = tx_out {
                (
                    Some(t.script_type.clone()),
                    Some(t.script_pubkey_hex.clone()),
                    t.address_mainnet.clone(),
                    t.address_testnet.clone(),
                )
            } else {
                (None, None, None, None)
            };

        outputs.push(PsbtOutputSummary {
            index: i,
            amount_sats,
            amount_btc: amount_sats.map(format_btc),
            script_type,
            script_pubkey_hex,
            address_mainnet,
            address_testnet,
            has_redeem_script: o.redeem_script.is_some(),
            has_witness_script: o.witness_script.is_some(),
            bip32_derivation_count: o.bip32_derivation.len(),
        });
    }

    let fee_sats = psbt.fee();
    let estimated_vsize = estimate_psbt_vsize(&psbt, outputs.len());
    let fee_rate_sat_vb = fee_sats.map(|f| {
        let rate = f as f64 / estimated_vsize as f64;
        (rate * 100.0).round() / 100.0
    });

    Ok(PsbtInspection {
        version: psbt.version(),
        is_v2: psbt.is_v2(),
        is_finalized: psbt.is_finalized(),
        input_count: psbt.input_count(),
        output_count: psbt.output_count(),
        unsigned_txid,
        total_input_sats: psbt.total_input_value(),
        total_output_sats,
        fee_sats,
        fee_btc: fee_sats.map(format_btc),
        estimated_vsize,
        fee_rate_sat_vb,
        xpub_count: psbt.global.xpubs.len(),
        inputs,
        outputs,
    })
}
