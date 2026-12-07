use anyhow::{anyhow, Result};
use bech32::Hrp;
use ripemd::Ripemd160;
use rustywallet::address::{
    EthereumAddress, Network as AddressNetwork, P2PKHAddress, P2TRAddress, P2WPKHAddress,
};
use rustywallet::import::{detect_format, import_hex, import_mini_key, import_wif, ImportFormat};
use rustywallet::keys::private_key::PrivateKey;
use rustywallet::keys::public_key::PublicKey;
use rustywallet::WalletNetwork;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, Read};

/// Read a string argument, supporting `"-"` to read from stdin or an environment variable fallback.
pub fn resolve_secret(arg: Option<&str>, env_var: &str, label: &str) -> Result<String> {
    if let Some(raw) = arg {
        if raw == "-" {
            return read_stdin_trimmed(label);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("{} cannot be empty", label));
        }
        return Ok(trimmed.to_string());
    }

    if let Ok(env_val) = std::env::var(env_var) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    Err(anyhow!(
        "Missing {}. Pass it via flag, '-' to read from stdin, or set {}",
        label,
        env_var
    ))
}

/// Resolve an optional secret (e.g. passphrase) supporting `"-"` for stdin and an env var fallback.
pub fn resolve_optional_secret(arg: Option<&str>, env_var: &str) -> Result<Option<String>> {
    if let Some(raw) = arg {
        if raw == "-" {
            return Ok(Some(read_stdin_trimmed("secret")?));
        }
        return Ok(Some(raw.to_string()));
    }
    if let Ok(env_val) = std::env::var(env_var) {
        if !env_val.is_empty() {
            return Ok(Some(env_val));
        }
    }
    Ok(None)
}

/// Read an arbitrary input string, treating `"-"` as stdin.
pub fn resolve_input(raw: &str, label: &str) -> Result<String> {
    if raw == "-" {
        read_stdin_trimmed(label)
    } else {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("{} cannot be empty", label));
        }
        Ok(trimmed.to_string())
    }
}

fn read_stdin_trimmed(label: &str) -> Result<String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| anyhow!("Failed to read {} from stdin: {}", label, e))?;
    let trimmed = buf.trim().to_string();
    if trimmed.is_empty() {
        return Err(anyhow!("Empty {} provided on stdin", label));
    }
    Ok(trimmed)
}

/// Parse a private key from hex, WIF, or Casascius mini-key format.
///
/// Uses length-aware detection via `rustywallet-import` so 64-character hex keys
/// starting with `'5'`, `'9'`, or `'c'` are never misclassified as WIF.
pub fn parse_private_key(input: &str) -> Result<PrivateKey> {
    let input = input.trim();

    match detect_format(input) {
        Some(ImportFormat::Hex) => {
            import_hex(input).map_err(|e| anyhow!("Invalid hex private key: {}", e))
        }
        Some(ImportFormat::Wif) => import_wif(input)
            .map(|(k, _, _)| k)
            .map_err(|e| anyhow!("Invalid WIF private key: {}", e)),
        Some(ImportFormat::MiniKey) => {
            import_mini_key(input).map_err(|e| anyhow!("Invalid mini private key: {}", e))
        }
        _ => {
            // Fallback: try hex then WIF so helpful error messages are surfaced
            let hex_input = input
                .strip_prefix("0x")
                .or_else(|| input.strip_prefix("0X"))
                .unwrap_or(input);
            if hex_input.len() == 64 && hex_input.chars().all(|c| c.is_ascii_hexdigit()) {
                return PrivateKey::from_hex(hex_input)
                    .map_err(|e| anyhow!("Invalid hex private key: {}", e));
            }
            PrivateKey::from_wif(input).map_err(|_| {
                anyhow!("Invalid private key: expected 64-char hex, WIF (51-52 chars), or mini-key")
            })
        }
    }
}

/// Parse a CLI network string into [`WalletNetwork`].
pub fn parse_network(network: &str) -> Result<WalletNetwork> {
    network
        .parse::<WalletNetwork>()
        .map_err(|e| anyhow!("{}", e))
}

/// Derive all 4 standard addresses for a public key on a given network.
#[derive(Debug, Clone, Serialize)]
pub struct AllAddresses {
    pub legacy: String,
    pub segwit: String,
    pub taproot: String,
    pub ethereum: String,
}

pub fn derive_all_addresses(
    public_key: &PublicKey,
    network: WalletNetwork,
) -> Result<AllAddresses> {
    let addr_net: AddressNetwork = network.into();
    let legacy = P2PKHAddress::from_public_key(public_key, addr_net)
        .map_err(|e| anyhow!("Failed to derive P2PKH address: {}", e))?
        .to_string();
    let segwit = P2WPKHAddress::from_public_key(public_key, addr_net)
        .map_err(|e| anyhow!("Failed to derive P2WPKH address: {}", e))?
        .to_string();
    let taproot = P2TRAddress::from_public_key(public_key, addr_net)
        .map_err(|e| anyhow!("Failed to derive P2TR address: {}", e))?
        .to_string();
    let ethereum = EthereumAddress::from_public_key(public_key)
        .map_err(|e| anyhow!("Failed to derive Ethereum address: {}", e))?
        .to_checksum_string();
    Ok(AllAddresses {
        legacy,
        segwit,
        taproot,
        ethereum,
    })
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

/// Compute Electrum scripthash = reversed SHA256(scriptPubKey) as 64-char lowercase hex.
pub fn electrum_scripthash(script_pubkey: &[u8]) -> String {
    let mut hash: [u8; 32] = Sha256::digest(script_pubkey).into();
    hash.reverse();
    hex::encode(hash)
}

/// Decode a Base58Check payload (validates 4-byte double-SHA256 checksum).
pub fn decode_base58check(input: &str) -> Result<Vec<u8>> {
    let decoded = bs58::decode(input)
        .into_vec()
        .map_err(|e| anyhow!("Invalid Base58: {}", e))?;
    if decoded.len() < 5 {
        return Err(anyhow!("Base58Check payload too short"));
    }
    let split = decoded.len() - 4;
    let (payload, checksum) = decoded.split_at(split);
    let expected = double_sha256(payload);
    if &expected[..4] != checksum {
        return Err(anyhow!("Invalid Base58Check checksum"));
    }
    Ok(payload.to_vec())
}

/// Encode a Base58Check address from version byte + 20-byte hash.
pub fn encode_base58check(version: u8, payload: &[u8]) -> String {
    let mut buf = Vec::with_capacity(1 + payload.len() + 4);
    buf.push(version);
    buf.extend_from_slice(payload);
    let check = double_sha256(&buf);
    buf.extend_from_slice(&check[..4]);
    bs58::encode(buf).into_string()
}

/// Parse a 32-byte digest from either 64-char hex or SHA-256 of a UTF-8 message (`hash_msg == true`).
pub fn parse_message_digest(message: &str, hash_msg: bool) -> Result<[u8; 32]> {
    if hash_msg {
        return Ok(Sha256::digest(message.as_bytes()).into());
    }
    let hex_str = message
        .trim()
        .strip_prefix("0x")
        .or_else(|| message.trim().strip_prefix("0X"))
        .unwrap_or(message.trim());
    let bytes = hex::decode(hex_str).map_err(|_| {
        anyhow!("Expected 32-byte (64-char) hex digest (or pass --hash to SHA-256 hash a UTF-8 message)")
    })?;
    if bytes.len() != 32 {
        return Err(anyhow!(
            "Invalid digest length: expected 32 bytes (64 hex chars), got {} bytes (pass --hash to SHA-256 hash text)",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Bounds-checked raw Bitcoin transaction decoder for `tx inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct DecodedTx {
    pub txid: String,
    pub wtxid: String,
    pub version: i32,
    pub segwit: bool,
    pub size: usize,
    pub base_size: usize,
    pub weight: usize,
    pub vsize: usize,
    pub locktime: u32,
    pub rbf_enabled: bool,
    pub total_output_sats: u64,
    pub inputs: Vec<DecodedTxInput>,
    pub outputs: Vec<DecodedTxOutput>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedTxInput {
    pub index: usize,
    pub txid: String,
    pub vout: u32,
    pub is_coinbase: bool,
    pub script_sig: String,
    pub sequence: u32,
    pub rbf: bool,
    pub witness_items: usize,
    pub witness: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedTxOutput {
    pub index: usize,
    pub value_sats: u64,
    pub value_btc: String,
    pub script_type: String,
    pub script_pubkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_mainnet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_testnet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_utf8: Option<String>,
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

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("Transaction offset overflow"))?;
        if end > self.data.len() {
            return Err(anyhow!(
                "Unexpected end of transaction at byte {} (needed {} bytes, {} remaining)",
                self.pos,
                len,
                self.remaining()
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32_le(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32_le(&mut self) -> Result<i32> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_varint(&mut self) -> Result<usize> {
        let first = self.read_u8()?;
        let val: u64 = match first {
            0x00..=0xfc => first as u64,
            0xfd => self.read_u16_le()? as u64,
            0xfe => self.read_u32_le()? as u64,
            0xff => self.read_u64_le()?,
        };
        usize::try_from(val).map_err(|_| anyhow!("Varint exceeds platform usize"))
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

/// Classify a `scriptPubKey` and derive mainnet/testnet addresses when standard.
pub fn classify_script_pubkey(
    script: &[u8],
) -> (String, Option<String>, Option<String>, Option<String>) {
    // P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    if script.len() == 25
        && script[0] == 0x76
        && script[1] == 0xa9
        && script[2] == 0x14
        && script[23] == 0x88
        && script[24] == 0xac
    {
        let h = &script[3..23];
        return (
            "P2PKH".to_string(),
            Some(encode_base58check(0x00, h)),
            Some(encode_base58check(0x6f, h)),
            None,
        );
    }

    // P2SH: OP_HASH160 <20> OP_EQUAL
    if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        let h = &script[2..22];
        return (
            "P2SH".to_string(),
            Some(encode_base58check(0x05, h)),
            Some(encode_base58check(0xc4, h)),
            None,
        );
    }

    // P2WPKH: OP_0 <20>
    if script.len() == 22 && script[0] == 0x00 && script[1] == 0x14 {
        let prog = &script[2..22];
        let main = Hrp::parse("bc")
            .ok()
            .and_then(|hrp| bech32::segwit::encode(hrp, bech32::segwit::VERSION_0, prog).ok());
        let test = Hrp::parse("tb")
            .ok()
            .and_then(|hrp| bech32::segwit::encode(hrp, bech32::segwit::VERSION_0, prog).ok());
        return ("P2WPKH".to_string(), main, test, None);
    }

    // P2WSH: OP_0 <32>
    if script.len() == 34 && script[0] == 0x00 && script[1] == 0x20 {
        let prog = &script[2..34];
        let main = Hrp::parse("bc")
            .ok()
            .and_then(|hrp| bech32::segwit::encode(hrp, bech32::segwit::VERSION_0, prog).ok());
        let test = Hrp::parse("tb")
            .ok()
            .and_then(|hrp| bech32::segwit::encode(hrp, bech32::segwit::VERSION_0, prog).ok());
        return ("P2WSH".to_string(), main, test, None);
    }

    // P2TR: OP_1 <32>
    if script.len() == 34 && script[0] == 0x51 && script[1] == 0x20 {
        let prog = &script[2..34];
        let main = Hrp::parse("bc")
            .ok()
            .and_then(|hrp| bech32::segwit::encode(hrp, bech32::segwit::VERSION_1, prog).ok());
        let test = Hrp::parse("tb")
            .ok()
            .and_then(|hrp| bech32::segwit::encode(hrp, bech32::segwit::VERSION_1, prog).ok());
        return ("P2TR".to_string(), main, test, None);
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
        return ("OP_RETURN".to_string(), None, None, utf8);
    }

    ("Unknown".to_string(), None, None, None)
}

/// Decode a raw Bitcoin transaction from raw bytes (zero-panic, bounds-checked).
pub fn decode_raw_transaction(raw: &[u8]) -> Result<DecodedTx> {
    if raw.len() < 10 {
        return Err(anyhow!(
            "Raw transaction too short ({} bytes, minimum 10)",
            raw.len()
        ));
    }

    let mut cur = Cursor::new(raw);
    let version = cur.read_i32_le()?;

    // Detect SegWit marker (0x00) + flag (0x01)
    let mut segwit = false;
    if cur.remaining() >= 2 && raw[cur.pos] == 0x00 && raw[cur.pos + 1] == 0x01 {
        cur.read_bytes(2)?;
        segwit = true;
    }

    let mut legacy_bytes = Vec::with_capacity(raw.len());
    legacy_bytes.extend_from_slice(&version.to_le_bytes());

    let input_count = cur.read_varint()?;
    if input_count > 100_000 {
        return Err(anyhow!("Unreasonable input count: {}", input_count));
    }
    push_varint(&mut legacy_bytes, input_count);

    let mut inputs = Vec::with_capacity(input_count.min(1024));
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
            script_sig: hex::encode(script_sig),
            sequence,
            rbf: sequence < 0xffff_fffe,
            witness_items: 0,
            witness: Vec::new(),
        });
    }

    let output_count = cur.read_varint()?;
    if output_count > 100_000 {
        return Err(anyhow!("Unreasonable output count: {}", output_count));
    }
    push_varint(&mut legacy_bytes, output_count);

    let mut outputs = Vec::with_capacity(output_count.min(1024));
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
            .ok_or_else(|| anyhow!("Output satoshi total overflow"))?;

        let (script_type, addr_main, addr_test, op_return_utf8) =
            classify_script_pubkey(script_pubkey);

        outputs.push(DecodedTxOutput {
            index: idx,
            value_sats: value,
            value_btc: format_btc(value),
            script_type,
            script_pubkey: hex::encode(script_pubkey),
            address_mainnet: addr_main,
            address_testnet: addr_test,
            op_return_utf8,
        });
    }

    if segwit {
        for input in &mut inputs {
            let stack_count = cur.read_varint()?;
            if stack_count > 10_000 {
                return Err(anyhow!("Unreasonable witness item count: {}", stack_count));
            }
            input.witness_items = stack_count;
            let mut items = Vec::with_capacity(stack_count.min(64));
            for _ in 0..stack_count {
                let item_len = cur.read_varint()?;
                let item = cur.read_bytes(item_len)?;
                items.push(hex::encode(item));
            }
            input.witness = items;
        }
    }

    let locktime = cur.read_u32_le()?;
    legacy_bytes.extend_from_slice(&locktime.to_le_bytes());

    if cur.remaining() != 0 {
        return Err(anyhow!(
            "Trailing garbage in raw transaction: {} unexpected bytes",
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

    let size = raw.len();
    let base_size = legacy_bytes.len();
    let weight = base_size * 3 + size;
    let vsize = weight.div_ceil(4);
    let rbf_enabled = inputs.iter().any(|i| i.rbf);

    Ok(DecodedTx {
        txid,
        wtxid,
        version,
        segwit,
        size,
        base_size,
        weight,
        vsize,
        locktime,
        rbf_enabled,
        total_output_sats,
        inputs,
        outputs,
    })
}

/// Format satoshis as a fixed 8-decimal BTC string (e.g. `"0.00100000"`).
pub fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{}.{:08}", whole, frac)
}
