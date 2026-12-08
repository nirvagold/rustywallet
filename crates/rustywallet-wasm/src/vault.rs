//! Taproot vault policy compiler (Inheritance, Social Recovery via `OP_CHECKSIGADD`, HTLC).

use rustywallet_airgap::policy::{nums_internal_key, VaultPolicy};
use rustywallet_airgap::qr::{EcLevel, QrCode};
use rustywallet_airgap::{Parity, TaprootNetwork, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

use crate::codec::electrum_scripthash;

/// JSON input schema for [`compile_vault_policy_inner`].
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VaultPolicyRequest {
    /// Owner immediate key-path spend + heir CSV-delayed script-path.
    Inheritance {
        /// Bitcoin network (`"mainnet"`, `"testnet"`, `"signet"`, `"regtest"`). Defaults to `"mainnet"`.
        #[serde(default = "default_network")]
        network: String,
        /// Owner 32-byte x-only or 33-byte compressed public key hex.
        owner_key: String,
        /// Heir 32-byte x-only or 33-byte compressed public key hex.
        heir_key: String,
        /// BIP68 relative timelock in blocks (`1..=65535`).
        csv_blocks: u32,
    },
    /// Owner immediate key-path spend + M-of-N BIP342 `OP_CHECKSIGADD` guardian recovery after CSV delay.
    SocialRecovery {
        /// Bitcoin network (`"mainnet"`, `"testnet"`, `"signet"`, `"regtest"`). Defaults to `"mainnet"`.
        #[serde(default = "default_network")]
        network: String,
        /// Owner 32-byte x-only or 33-byte compressed public key hex.
        owner_key: String,
        /// Distinct guardian public keys (32-byte x-only or 33-byte compressed hex).
        guardians: Vec<String>,
        /// Required guardian signature threshold (`1..=guardians.len()`).
        threshold: usize,
        /// BIP68 relative timelock in blocks (`1..=65535`).
        csv_blocks: u32,
    },
    /// 2-leaf Taproot HTLC (SHA-256 preimage claim leaf + CSV timeout refund leaf).
    Htlc {
        /// Bitcoin network (`"mainnet"`, `"testnet"`, `"signet"`, `"regtest"`). Defaults to `"mainnet"`.
        #[serde(default = "default_network")]
        network: String,
        /// Optional cooperative key-path internal key hex; omits to use BIP341 unspendable NUMS point `H`.
        #[serde(default)]
        internal_key: Option<String>,
        /// Receiver public key hex on the SHA-256 claim leaf.
        receiver_key: String,
        /// Refund public key hex on the CSV timeout leaf.
        refund_key: String,
        /// 32-byte SHA-256 payment hash (64 hex chars).
        payment_hash: String,
        /// BIP68 relative timelock in blocks (`1..=65535`) for the refund leaf.
        csv_blocks: u32,
    },
}

fn default_network() -> String {
    "mainnet".to_string()
}

/// Compiled Tapscript leaf with ASM disassembly and BIP341 `ControlBlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledVaultLeaf {
    /// Logical spending path name (`"inheritance"`, `"social_recovery"`, `"htlc_claim"`, `"htlc_refund"`).
    pub name: String,
    /// Tapscript leaf version hex (`"0xc0"`).
    pub leaf_version: String,
    /// BIP341 `TapLeaf` tagged hash (32 bytes hex).
    pub leaf_hash: String,
    /// Depth of this leaf in the MAST tree.
    pub depth: usize,
    /// Raw Tapscript bytecode hex.
    pub script_hex: String,
    /// Human-readable Bitcoin Script ASM disassembly.
    pub script_asm: String,
    /// Tapscript byte length.
    pub script_bytes: usize,
    /// Serialized BIP341 `ControlBlock` hex.
    pub control_block_hex: String,
    /// Serialized `ControlBlock` byte length.
    pub control_block_bytes: usize,
    /// Sibling node hashes along the Merkle proof path from leaf to root.
    pub merkle_path_hashes: Vec<String>,
}

/// Complete compiled BIP341/BIP342 Taproot vault output returned by [`compile_vault_policy_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledVaultPolicy {
    /// Policy template (`"inheritance"`, `"social_recovery"`, or `"htlc"`).
    pub policy_type: String,
    /// Target Bitcoin network.
    pub network: String,
    /// BIP341 Bech32m P2TR address.
    pub address: String,
    /// 34-byte P2TR `scriptPubKey` (`5120<output_key>`).
    pub script_pubkey_hex: String,
    /// Electrum scripthash for the P2TR `scriptPubKey`.
    pub electrum_scripthash: String,
    /// Untweaked 32-byte internal x-only public key hex.
    pub internal_key: String,
    /// `true` when `internal_key` is the BIP341 provably unspendable NUMS point `H`.
    pub internal_key_is_nums: bool,
    /// Tweaked 32-byte x-only output key hex committed on-chain.
    pub output_key: String,
    /// Tweaked output key Y-coordinate parity (`"even"` or `"odd"`).
    pub output_key_parity: String,
    /// BIP341 TapTree merkle root hash (32 bytes hex).
    pub merkle_root: String,
    /// `true` if every compiled leaf's `ControlBlock` passed BIP341 commitment verification.
    pub control_blocks_verified: bool,
    /// Compiled MAST script-path leaves.
    pub leaves: Vec<CompiledVaultLeaf>,
    /// Standalone vector SVG QR code encoding the P2TR address.
    pub address_qr_svg: String,
}

fn parse_taproot_network(network: &str) -> Result<(&'static str, TaprootNetwork), String> {
    match network.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" | "bitcoin" | "btc" => Ok(("mainnet", TaprootNetwork::Mainnet)),
        "testnet" | "testnet3" | "testnet4" | "test" => Ok(("testnet", TaprootNetwork::Testnet)),
        "signet" => Ok(("signet", TaprootNetwork::Signet)),
        "regtest" => Ok(("regtest", TaprootNetwork::Regtest)),
        other => Err(format!(
            "Unsupported Taproot network '{other}' (expected mainnet, testnet, signet, or regtest)"
        )),
    }
}

fn parse_xonly_pubkey(raw: &str, label: &str) -> Result<XOnlyPublicKey, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(stripped).map_err(|e| format!("Invalid hex for {label}: {e}"))?;

    match bytes.len() {
        32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            XOnlyPublicKey::from_bytes(arr)
                .map_err(|e| format!("Invalid 32-byte x-only public key for {label}: {e}"))
        }
        33 => {
            if bytes[0] != 0x02 && bytes[0] != 0x03 {
                return Err(format!(
                    "Invalid compressed public key prefix 0x{:02x} for {label} (expected 0x02 or 0x03)",
                    bytes[0]
                ));
            }
            let mut arr = [0u8; 33];
            arr.copy_from_slice(&bytes);
            let (xonly, _) = XOnlyPublicKey::from_compressed(&arr)
                .map_err(|e| format!("Invalid 33-byte compressed public key for {label}: {e}"))?;
            Ok(xonly)
        }
        other => Err(format!(
            "Invalid public key length for {label}: expected 32 bytes (x-only) or 33 bytes (compressed), got {other} bytes"
        )),
    }
}

fn parse_hash32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(stripped).map_err(|e| format!("Invalid hex for {label}: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "Invalid {label} length: expected 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Disassemble Tapscript bytes into readable Bitcoin Script ASM tokens.
fn disassemble_tapscript(script: &[u8]) -> String {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x00 => tokens.push("OP_0".to_string()),
            0x01..=0x4b => {
                let n = op as usize;
                let end = i.saturating_add(n).min(script.len());
                let slice = &script[i..end];
                i = end;
                if slice.len() <= 4 {
                    // Decode minimal CScriptNum for readable timelock / threshold display
                    let num = decode_script_num_preview(slice);
                    tokens.push(format!("{num} (0x{})", hex::encode(slice)));
                } else {
                    tokens.push(format!("<{}>", hex::encode(slice)));
                }
            }
            0x4f => tokens.push("OP_1NEGATE".to_string()),
            0x51..=0x60 => tokens.push(format!("OP_{}", op - 0x50)),
            0x75 => tokens.push("OP_DROP".to_string()),
            0x88 => tokens.push("OP_EQUALVERIFY".to_string()),
            0x9c => tokens.push("OP_NUMEQUAL".to_string()),
            0xa8 => tokens.push("OP_SHA256".to_string()),
            0xac => tokens.push("OP_CHECKSIG".to_string()),
            0xb2 => tokens.push("OP_CHECKSEQUENCEVERIFY".to_string()),
            0xba => tokens.push("OP_CHECKSIGADD".to_string()),
            other => tokens.push(format!("OP_0x{other:02x}")),
        }
    }
    tokens.join(" ")
}

fn decode_script_num_preview(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut result: i64 = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        result |= i64::from(b) << (8 * idx);
    }
    let last = bytes[bytes.len() - 1];
    if (last & 0x80) != 0 {
        let sign_mask = 0x80i64 << (8 * (bytes.len() - 1));
        -(result & !sign_mask)
    } else {
        result
    }
}

/// Compile a JSON-encoded Taproot vault policy into BIP341 P2TR address, MAST leaves, and verified `ControlBlock`s.
pub fn compile_vault_policy_inner(policy_json: &str) -> Result<CompiledVaultPolicy, String> {
    let trimmed = policy_json.trim();
    if trimmed.is_empty() {
        return Err("Policy JSON cannot be empty".to_string());
    }
    if trimmed.len() > 256 * 1024 {
        return Err("Policy JSON exceeds maximum allowed size".to_string());
    }

    let req: VaultPolicyRequest =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid vault policy JSON: {e}"))?;

    let (policy_type, net_label, tap_net, policy) = match req {
        VaultPolicyRequest::Inheritance {
            network,
            owner_key,
            heir_key,
            csv_blocks,
        } => {
            let (net_label, tap_net) = parse_taproot_network(&network)?;
            let owner = parse_xonly_pubkey(&owner_key, "owner_key")?;
            let heir = parse_xonly_pubkey(&heir_key, "heir_key")?;
            let pol = VaultPolicy::inheritance(owner, heir, csv_blocks)
                .map_err(|e| format!("Invalid inheritance policy: {e}"))?;
            ("inheritance", net_label, tap_net, pol)
        }
        VaultPolicyRequest::SocialRecovery {
            network,
            owner_key,
            guardians,
            threshold,
            csv_blocks,
        } => {
            let (net_label, tap_net) = parse_taproot_network(&network)?;
            let owner = parse_xonly_pubkey(&owner_key, "owner_key")?;
            if guardians.len() > 32 {
                return Err("Social recovery playground policy supports up to 32 guardians".into());
            }
            let mut parsed_guardians = Vec::with_capacity(guardians.len());
            for (idx, g) in guardians.iter().enumerate() {
                parsed_guardians.push(parse_xonly_pubkey(g, &format!("guardians[{idx}]"))?);
            }
            let pol = VaultPolicy::social_recovery(owner, parsed_guardians, threshold, csv_blocks)
                .map_err(|e| format!("Invalid social_recovery policy: {e}"))?;
            ("social_recovery", net_label, tap_net, pol)
        }
        VaultPolicyRequest::Htlc {
            network,
            internal_key,
            receiver_key,
            refund_key,
            payment_hash,
            csv_blocks,
        } => {
            let (net_label, tap_net) = parse_taproot_network(&network)?;
            let internal = match internal_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(k) => parse_xonly_pubkey(k, "internal_key")?,
                None => nums_internal_key(),
            };
            let receiver = parse_xonly_pubkey(&receiver_key, "receiver_key")?;
            let refund = parse_xonly_pubkey(&refund_key, "refund_key")?;
            let hash = parse_hash32(&payment_hash, "payment_hash")?;
            let pol = VaultPolicy::htlc(internal, receiver, hash, refund, csv_blocks)
                .map_err(|e| format!("Invalid HTLC policy: {e}"))?;
            ("htlc", net_label, tap_net, pol)
        }
    };

    let spend_info = policy
        .compile()
        .map_err(|e| format!("Taproot policy compilation failed: {e}"))?;
    let address = spend_info
        .address(tap_net)
        .map_err(|e| format!("Failed to encode P2TR address: {e}"))?;
    let verified = spend_info
        .verify_all_control_blocks()
        .map_err(|e| format!("Control block verification failed: {e}"))?;

    let spk = spend_info.script_pubkey();
    let scripthash = electrum_scripthash(&spk);
    let is_nums = spend_info.internal_key() == nums_internal_key();
    let parity_str = match spend_info.output_key_parity() {
        Parity::Even => "even",
        Parity::Odd => "odd",
    };

    let leaves: Vec<CompiledVaultLeaf> = spend_info
        .leaves()
        .iter()
        .map(|l| {
            let cb_bytes = l.control_block.serialize();
            let merkle_path_hashes = l
                .control_block
                .merkle_path
                .iter()
                .map(|h| hex::encode(h.as_bytes()))
                .collect::<Vec<_>>();
            CompiledVaultLeaf {
                name: l.name.clone(),
                leaf_version: format!("0x{:02x}", l.leaf.version.0),
                leaf_hash: hex::encode(l.leaf_hash.as_bytes()),
                depth: l.control_block.merkle_path.len(),
                script_hex: hex::encode(&l.leaf.script),
                script_asm: disassemble_tapscript(&l.leaf.script),
                script_bytes: l.leaf.script.len(),
                control_block_hex: hex::encode(&cb_bytes),
                control_block_bytes: cb_bytes.len(),
                merkle_path_hashes,
            }
        })
        .collect();

    let address_qr_svg = QrCode::encode_str(&address, EcLevel::Low)
        .map_err(|e| format!("Failed to render P2TR address QR: {e}"))?
        .render_svg();

    Ok(CompiledVaultPolicy {
        policy_type: policy_type.to_string(),
        network: net_label.to_string(),
        address,
        script_pubkey_hex: hex::encode(&spk),
        electrum_scripthash: scripthash,
        internal_key: hex::encode(spend_info.internal_key().serialize()),
        internal_key_is_nums: is_nums,
        output_key: hex::encode(spend_info.output_key().serialize()),
        output_key_parity: parity_str.to_string(),
        merkle_root: hex::encode(spend_info.merkle_root().as_bytes()),
        control_blocks_verified: verified,
        leaves,
        address_qr_svg,
    })
}
