use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustywallet::address::EthereumAddress;
use rustywallet::airgap::bbqr::{
    split_bbqr, BbqrJoiner, Encoding as BbqrEncoding, FileType as BbqrFileType, SplitOptions,
};
use rustywallet::airgap::policy::{
    nums_internal_key, xonly_from_public_key, VaultPolicy, OP_0, OP_1, OP_1NEGATE,
    OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGADD, OP_DROP, OP_EQUALVERIFY, OP_NUMEQUAL,
    OP_SHA256,
};
use rustywallet::airgap::qr::{EcLevel, QrCode};
use rustywallet::airgap::{Parity, TaprootNetwork, XOnlyPublicKey};
use rustywallet::descriptor::{
    add_checksum, compute_checksum, derive_address, generate_script_pubkey, strip_checksum,
    verify_checksum, Descriptor,
};
use rustywallet::keys::private_key::PrivateKey;
use rustywallet::lightning::{Bolt11Invoice, Bolt12Offer};
use rustywallet::mnemonic::{Mnemonic, WordCount};
use rustywallet::psbt::Psbt;
use rustywallet::silent::SilentPaymentAddress;
use rustywallet::wallet::{AddressKind, Wallet};
use rustywallet::WalletNetwork;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::utils::{decode_base58check, decode_raw_transaction, electrum_scripthash, format_btc};

use super::samples::{
    inspector_samples, parse_xonly_hex, qr_presets, InspectorSample, QrPreset, VAULT_GUARDIAN2_HEX,
    VAULT_GUARDIAN3_HEX, VAULT_HEIR_HEX, VAULT_OWNER_HEX, VAULT_PAYMENT_HASH_HEX,
};

const MAX_INSPECTOR_INPUT_BYTES: usize = 64 * 1024;
const WALLET_ADDRESS_COUNT: u32 = 6;
const CSV_STEP_BLOCKS: u32 = 144;
const CSV_MIN_BLOCKS: u32 = 1;
const CSV_MAX_BLOCKS: u32 = 65_535;
const MIN_QR_FPS: u8 = 1;
const MAX_QR_FPS: u8 = 10;

/// The 5 top-level tabs of the `rustywallet tui` workbench.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabId {
    Wallet = 0,
    Inspect = 1,
    Vault = 2,
    Qr = 3,
    Network = 4,
}

impl TabId {
    pub const ALL: [TabId; 5] = [
        TabId::Wallet,
        TabId::Inspect,
        TabId::Vault,
        TabId::Qr,
        TabId::Network,
    ];

    pub fn from_cli_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "wallet" | "hd" | "1" => Ok(TabId::Wallet),
            "inspect" | "inspector" | "2" => Ok(TabId::Inspect),
            "vault" | "vaults" | "policy" | "3" => Ok(TabId::Vault),
            "qr" | "bbqr" | "airgap" | "4" => Ok(TabId::Qr),
            "network" | "fees" | "mempool" | "5" => Ok(TabId::Network),
            other => Err(anyhow!(
                "Unsupported --tab '{}' (expected wallet, inspect, vault, qr, or network)",
                other
            )),
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn title(self) -> &'static str {
        match self {
            TabId::Wallet => "[1] Wallet & HD",
            TabId::Inspect => "[2] Universal Inspector",
            TabId::Vault => "[3] Taproot Vaults",
            TabId::Qr => "[4] Air-Gap BBQr QR",
            TabId::Network => "[5] Network & Fees",
        }
    }

    pub fn next(self) -> Self {
        let idx = (self.index() + 1) % Self::ALL.len();
        Self::ALL[idx]
    }

    pub fn prev(self) -> Self {
        let idx = (self.index() + Self::ALL.len() - 1) % Self::ALL.len();
        Self::ALL[idx]
    }
}

/// Row in the Tab 1 live HD receive address table.
#[derive(Debug, Clone)]
pub struct WalletAddressRow {
    pub index: u32,
    pub segwit: String,
    pub taproot: String,
    pub legacy: String,
}

/// State for Tab 1 (`[1] Wallet & HD`).
#[derive(Debug)]
pub struct WalletState {
    pub network: WalletNetwork,
    pub mnemonic: Zeroizing<String>,
    pub fingerprint: String,
    pub account_xpub_bip84: String,
    pub account_xpub_bip86: String,
    pub descriptor_bip86: String,
    pub secrets_visible: bool,
    pub rows: Vec<WalletAddressRow>,
    pub selected_row: usize,
    pub error: Option<String>,
}

impl WalletState {
    pub fn generate(network: WalletNetwork) -> Self {
        let mnemonic = Mnemonic::generate(WordCount::Words12);
        let phrase = Zeroizing::new(mnemonic.to_phrase());
        Self::from_phrase(phrase, network)
    }

    fn from_phrase(mnemonic: Zeroizing<String>, network: WalletNetwork) -> Self {
        let mut state = Self {
            network,
            mnemonic,
            fingerprint: String::new(),
            account_xpub_bip84: String::new(),
            account_xpub_bip86: String::new(),
            descriptor_bip86: String::new(),
            secrets_visible: false,
            rows: Vec::new(),
            selected_row: 0,
            error: None,
        };
        state.rederive();
        state
    }

    pub fn regenerate(&mut self) {
        let mnemonic = Mnemonic::generate(WordCount::Words12);
        self.mnemonic = Zeroizing::new(mnemonic.to_phrase());
        self.selected_row = 0;
        self.rederive();
    }

    pub fn toggle_network(&mut self) {
        self.network = toggle_wallet_network(self.network);
        self.rederive();
    }

    pub fn toggle_secrets(&mut self) {
        self.secrets_visible = !self.secrets_visible;
    }

    pub fn select_prev(&mut self) {
        self.selected_row = self.selected_row.saturating_sub(1);
    }

    pub fn select_next(&mut self) {
        if !self.rows.is_empty() {
            self.selected_row = (self.selected_row + 1).min(self.rows.len() - 1);
        }
    }

    pub fn selected_taproot_address(&self) -> Option<&str> {
        self.rows
            .get(self.selected_row)
            .map(|row| row.taproot.as_str())
    }

    fn rederive(&mut self) {
        self.error = None;
        self.rows.clear();
        let wallet = match Wallet::from_mnemonic(&self.mnemonic, "", self.network) {
            Ok(w) => w,
            Err(e) => {
                self.error = Some(format!("Wallet derivation error: {e}"));
                return;
            }
        };

        self.fingerprint = wallet.fingerprint_hex();
        self.account_xpub_bip84 = wallet
            .account_xpub(AddressKind::SegWit)
            .unwrap_or_else(|e| format!("error: {e}"));
        self.account_xpub_bip86 = wallet
            .account_xpub(AddressKind::Taproot)
            .unwrap_or_else(|e| format!("error: {e}"));
        self.descriptor_bip86 = wallet
            .descriptor(AddressKind::Taproot)
            .unwrap_or_else(|e| format!("error: {e}"));

        for idx in 0..WALLET_ADDRESS_COUNT {
            let segwit = wallet
                .address(AddressKind::SegWit, idx)
                .map(|a| a.address)
                .unwrap_or_else(|_| "<err>".to_string());
            let taproot = wallet
                .address(AddressKind::Taproot, idx)
                .map(|a| a.address)
                .unwrap_or_else(|_| "<err>".to_string());
            let legacy = wallet
                .address(AddressKind::Legacy, idx)
                .map(|a| a.address)
                .unwrap_or_else(|_| "<err>".to_string());
            self.rows.push(WalletAddressRow {
                index: idx,
                segwit,
                taproot,
                legacy,
            });
        }
        if self.selected_row >= self.rows.len() {
            self.selected_row = 0;
        }
    }
}

/// Decoded output displayed in Tab 2 (`[2] Universal Inspector`).
#[derive(Debug, Clone)]
pub struct InspectorDecoded {
    pub detected_type: String,
    pub valid: bool,
    pub badge: String,
    pub fields: Vec<(String, String)>,
    pub details: Vec<String>,
    pub error: Option<String>,
}

/// State for Tab 2 (`[2] Universal Inspector`).
#[derive(Debug)]
pub struct InspectorState {
    pub samples: Vec<InspectorSample>,
    pub sample_idx: usize,
    pub input: String,
    pub editing: bool,
    pub edit_backup: String,
    pub scroll: u16,
    pub decoded: InspectorDecoded,
}

impl InspectorState {
    pub fn new() -> Self {
        let samples = inspector_samples();
        let initial_input = samples
            .first()
            .map(|s| s.payload.clone())
            .unwrap_or_default();
        let decoded = decode_universal(&initial_input);
        Self {
            samples,
            sample_idx: 0,
            input: initial_input,
            editing: false,
            edit_backup: String::new(),
            scroll: 0,
            decoded,
        }
    }

    pub fn current_sample_label(&self) -> &str {
        self.samples
            .get(self.sample_idx)
            .map(|s| s.label)
            .unwrap_or("Custom")
    }

    pub fn cycle_sample(&mut self) {
        if self.samples.is_empty() {
            return;
        }
        self.sample_idx = (self.sample_idx + 1) % self.samples.len();
        self.input = self.samples[self.sample_idx].payload.clone();
        self.scroll = 0;
        self.decoded = decode_universal(&self.input);
    }

    pub fn start_editing(&mut self) {
        self.edit_backup = self.input.clone();
        self.editing = true;
    }

    pub fn cancel_editing(&mut self) {
        self.input = std::mem::take(&mut self.edit_backup);
        self.editing = false;
    }

    pub fn submit_editing(&mut self) {
        self.editing = false;
        self.edit_backup.clear();
        self.scroll = 0;
        self.decoded = decode_universal(&self.input);
    }

    pub fn redecode(&mut self) {
        self.scroll = 0;
        self.decoded = decode_universal(&self.input);
    }

    pub fn scroll_up(&mut self) {
        self.scroll = self.scroll.saturating_sub(1);
    }

    pub fn scroll_down(&mut self) {
        let max_scroll = (self.decoded.fields.len() + self.decoded.details.len()) as u16;
        if self.scroll < max_scroll {
            self.scroll = self.scroll.saturating_add(1);
        }
    }
}

/// Supported Taproot vault templates in Tab 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultTemplate {
    Inheritance,
    SocialRecovery,
    Htlc,
}

impl VaultTemplate {
    pub fn next(self) -> Self {
        match self {
            VaultTemplate::Inheritance => VaultTemplate::SocialRecovery,
            VaultTemplate::SocialRecovery => VaultTemplate::Htlc,
            VaultTemplate::Htlc => VaultTemplate::Inheritance,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            VaultTemplate::Inheritance => "Inheritance (Owner Key-Path + Heir CSV)",
            VaultTemplate::SocialRecovery => "Social Recovery (Owner + 2-of-3 OP_CHECKSIGADD)",
            VaultTemplate::Htlc => "Taproot HTLC (2-Leaf SHA-256 Claim + CSV Refund)",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            VaultTemplate::Inheritance => "Inheritance",
            VaultTemplate::SocialRecovery => "Social Recovery",
            VaultTemplate::Htlc => "Taproot HTLC",
        }
    }

    pub fn default_csv_blocks(self) -> u32 {
        match self {
            VaultTemplate::Inheritance => 52_560,   // ~1 year
            VaultTemplate::SocialRecovery => 4_320, // ~30 days
            VaultTemplate::Htlc => 144,             // ~1 day
        }
    }
}

/// Compiled MAST script leaf details for Tab 3.
#[derive(Debug, Clone)]
pub struct VaultLeafInfo {
    pub name: String,
    pub leaf_version: String,
    pub leaf_hash: String,
    pub script_hex: String,
    pub script_asm: String,
    pub control_block_hex: String,
    pub control_block_bytes: usize,
}

/// Compiled Taproot policy summary for Tab 3.
#[derive(Debug, Clone)]
pub struct CompiledVaultSummary {
    pub address: String,
    pub script_pubkey: String,
    pub internal_key: String,
    pub internal_key_is_nums: bool,
    pub output_key: String,
    pub output_key_parity: String,
    pub merkle_root: String,
    pub control_blocks_verified: bool,
    pub leaves: Vec<VaultLeafInfo>,
}

/// State for Tab 3 (`[3] Taproot Vaults`).
#[derive(Debug)]
pub struct VaultState {
    pub template: VaultTemplate,
    pub network: WalletNetwork,
    pub csv_blocks: u32,
    pub owner_key: XOnlyPublicKey,
    pub heir_key: XOnlyPublicKey,
    pub guardian2_key: XOnlyPublicKey,
    pub guardian3_key: XOnlyPublicKey,
    pub payment_hash: [u8; 32],
    pub compiled: Option<CompiledVaultSummary>,
    pub selected_leaf: usize,
    pub error: Option<String>,
}

impl VaultState {
    pub fn new(network: WalletNetwork) -> Self {
        let fallback_key = nums_internal_key();
        let owner_key = parse_xonly_hex(VAULT_OWNER_HEX).unwrap_or(fallback_key);
        let heir_key = parse_xonly_hex(VAULT_HEIR_HEX).unwrap_or(fallback_key);
        let guardian2_key = parse_xonly_hex(VAULT_GUARDIAN2_HEX).unwrap_or(fallback_key);
        let guardian3_key = parse_xonly_hex(VAULT_GUARDIAN3_HEX).unwrap_or(fallback_key);
        let mut payment_hash = [0x42u8; 32];
        if let Ok(bytes) = hex::decode(VAULT_PAYMENT_HASH_HEX) {
            if bytes.len() == 32 {
                payment_hash.copy_from_slice(&bytes);
            }
        }

        let mut state = Self {
            template: VaultTemplate::Inheritance,
            network,
            csv_blocks: VaultTemplate::Inheritance.default_csv_blocks(),
            owner_key,
            heir_key,
            guardian2_key,
            guardian3_key,
            payment_hash,
            compiled: None,
            selected_leaf: 0,
            error: None,
        };
        state.recompile();
        state
    }

    pub fn cycle_template(&mut self) {
        self.template = self.template.next();
        self.csv_blocks = self.template.default_csv_blocks();
        self.selected_leaf = 0;
        self.recompile();
    }

    pub fn increment_csv(&mut self) {
        let next = if self.csv_blocks < CSV_STEP_BLOCKS {
            CSV_STEP_BLOCKS
        } else {
            self.csv_blocks
                .saturating_add(CSV_STEP_BLOCKS)
                .min(CSV_MAX_BLOCKS)
        };
        self.csv_blocks = next;
        self.recompile();
    }

    pub fn decrement_csv(&mut self) {
        let next = self
            .csv_blocks
            .saturating_sub(CSV_STEP_BLOCKS)
            .max(CSV_MIN_BLOCKS);
        self.csv_blocks = next;
        self.recompile();
    }

    pub fn toggle_network(&mut self) {
        self.network = toggle_wallet_network(self.network);
        self.recompile();
    }

    pub fn regenerate_keys(&mut self) {
        let gen_xonly = || -> Option<XOnlyPublicKey> {
            let sk = PrivateKey::random();
            xonly_from_public_key(&sk.public_key()).ok()
        };
        if let Some(k) = gen_xonly() {
            self.owner_key = k;
        }
        if let Some(k) = gen_xonly() {
            self.heir_key = k;
        }
        if let Some(k) = gen_xonly() {
            self.guardian2_key = k;
        }
        if let Some(k) = gen_xonly() {
            self.guardian3_key = k;
        }
        let entropy = PrivateKey::random();
        self.payment_hash = Sha256::digest(entropy.to_bytes()).into();
        self.recompile();
    }

    pub fn select_prev_leaf(&mut self) {
        self.selected_leaf = self.selected_leaf.saturating_sub(1);
    }

    pub fn select_next_leaf(&mut self) {
        if let Some(ref c) = self.compiled {
            if !c.leaves.is_empty() {
                self.selected_leaf = (self.selected_leaf + 1).min(c.leaves.len() - 1);
            }
        }
    }

    pub fn recompile(&mut self) {
        self.error = None;
        let policy_res = match self.template {
            VaultTemplate::Inheritance => {
                VaultPolicy::inheritance(self.owner_key, self.heir_key, self.csv_blocks)
            }
            VaultTemplate::SocialRecovery => VaultPolicy::social_recovery(
                self.owner_key,
                vec![self.heir_key, self.guardian2_key, self.guardian3_key],
                2,
                self.csv_blocks,
            ),
            VaultTemplate::Htlc => VaultPolicy::htlc(
                nums_internal_key(),
                self.heir_key,
                self.payment_hash,
                self.owner_key,
                self.csv_blocks,
            ),
        };

        let policy = match policy_res {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(format!("Policy validation error: {e}"));
                self.compiled = None;
                return;
            }
        };

        let spend_info = match policy.compile() {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(format!("Taproot compilation error: {e}"));
                self.compiled = None;
                return;
            }
        };

        let tap_net = match self.network {
            WalletNetwork::Mainnet => TaprootNetwork::Mainnet,
            WalletNetwork::Testnet => TaprootNetwork::Testnet,
        };

        let address = match spend_info.address(tap_net) {
            Ok(a) => a,
            Err(e) => {
                self.error = Some(format!("P2TR address encoding error: {e}"));
                self.compiled = None;
                return;
            }
        };

        let control_blocks_verified = spend_info.verify_all_control_blocks().unwrap_or(false);
        let nums = nums_internal_key();
        let internal_key_is_nums = spend_info.internal_key() == nums;
        let parity = match spend_info.output_key_parity() {
            Parity::Even => "even",
            Parity::Odd => "odd",
        };

        let leaves = spend_info
            .leaves()
            .iter()
            .map(|leaf| {
                let cb_bytes = leaf.control_block.serialize();
                VaultLeafInfo {
                    name: leaf.name.clone(),
                    leaf_version: format!("0x{:02x}", leaf.leaf.version.0),
                    leaf_hash: hex::encode(leaf.leaf_hash.as_bytes()),
                    script_hex: hex::encode(&leaf.leaf.script),
                    script_asm: disassemble_tapscript(&leaf.leaf.script),
                    control_block_bytes: cb_bytes.len(),
                    control_block_hex: hex::encode(&cb_bytes),
                }
            })
            .collect::<Vec<_>>();

        if self.selected_leaf >= leaves.len() {
            self.selected_leaf = 0;
        }

        self.compiled = Some(CompiledVaultSummary {
            address,
            script_pubkey: hex::encode(spend_info.script_pubkey()),
            internal_key: hex::encode(spend_info.internal_key().serialize()),
            internal_key_is_nums,
            output_key: hex::encode(spend_info.output_key().serialize()),
            output_key_parity: parity.to_string(),
            merkle_root: hex::encode(spend_info.merkle_root().as_bytes()),
            control_blocks_verified,
            leaves,
        });
    }
}

/// Pre-encoded BBQr frame and ISO/IEC 18004 QR matrix for instant zero-jank playback.
#[derive(Debug, Clone)]
pub struct QrFrameData {
    pub raw_frame: String,
    pub qr: QrCode,
}

/// State for Tab 4 (`[4] Air-Gap BBQr QR`).
#[derive(Debug)]
pub struct QrState {
    pub presets: Vec<QrPreset>,
    pub preset_idx: usize,
    pub source_title: String,
    pub source_subtitle: String,
    pub file_type_label: String,
    pub payload_bytes_len: usize,
    pub frames: Vec<QrFrameData>,
    pub frame_idx: usize,
    pub playing: bool,
    pub fps: u8,
    pub inverted: bool,
    pub roundtrip_verified: bool,
    pub last_advance: Instant,
    pub error: Option<String>,
}

impl QrState {
    pub fn new() -> Self {
        let presets = qr_presets();
        let mut state = Self {
            presets,
            preset_idx: 0,
            source_title: String::new(),
            source_subtitle: String::new(),
            file_type_label: String::new(),
            payload_bytes_len: 0,
            frames: Vec::new(),
            frame_idx: 0,
            playing: true,
            fps: 3,
            inverted: false,
            roundtrip_verified: false,
            last_advance: Instant::now(),
            error: None,
        };
        state.load_preset(0);
        state
    }

    pub fn load_preset(&mut self, idx: usize) {
        if let Some(preset) = self.presets.get(idx).cloned() {
            self.preset_idx = idx;
            self.load_payload(
                preset.title.to_string(),
                preset.subtitle.to_string(),
                &preset.bytes,
                preset.file_type,
                preset.max_chunk_chars,
            );
        }
    }

    pub fn cycle_preset(&mut self) {
        if self.presets.is_empty() {
            return;
        }
        let next = (self.preset_idx + 1) % self.presets.len();
        self.load_preset(next);
    }

    pub fn load_text_payload(&mut self, title: String, subtitle: String, text: &str) {
        self.load_payload(
            title,
            subtitle,
            text.as_bytes(),
            BbqrFileType::UnicodeText,
            56,
        );
    }

    pub fn load_payload(
        &mut self,
        title: String,
        subtitle: String,
        bytes: &[u8],
        file_type: BbqrFileType,
        max_chunk_chars: usize,
    ) {
        self.error = None;
        self.source_title = title;
        self.source_subtitle = subtitle;
        self.file_type_label = format!("{} ({})", file_type_name(file_type), file_type.as_char());
        self.payload_bytes_len = bytes.len();
        self.frame_idx = 0;
        self.last_advance = Instant::now();
        self.frames.clear();
        self.roundtrip_verified = false;

        let mut opts = SplitOptions::with_max_version(10);
        opts.max_chunk_chars = Some(max_chunk_chars.max(24));

        let raw_frames = match split_bbqr(bytes, file_type, BbqrEncoding::Base32, opts) {
            Ok(f) => f,
            Err(e) => {
                self.error = Some(format!("BBQr split failed: {e}"));
                return;
            }
        };

        // Self-verify BBQr roundtrip integrity via BbqrJoiner
        let mut joiner = BbqrJoiner::new();
        let mut join_ok = true;
        for f in &raw_frames {
            if joiner.add_part(f).is_err() {
                join_ok = false;
                break;
            }
        }
        if join_ok && joiner.is_complete() {
            if let Ok(decoded) = joiner.finish() {
                self.roundtrip_verified = decoded.data == bytes;
            }
        }

        for frame_str in raw_frames {
            match QrCode::encode_str(&frame_str, EcLevel::Low) {
                Ok(qr) => self.frames.push(QrFrameData {
                    raw_frame: frame_str,
                    qr,
                }),
                Err(e) => {
                    self.error = Some(format!("QR matrix encoding failed: {e}"));
                    return;
                }
            }
        }
    }

    pub fn current_frame(&self) -> Option<&QrFrameData> {
        self.frames.get(self.frame_idx)
    }

    pub fn toggle_playing(&mut self) {
        self.playing = !self.playing;
        self.last_advance = Instant::now();
    }

    pub fn toggle_inverted(&mut self) {
        self.inverted = !self.inverted;
    }

    pub fn step_next(&mut self) {
        if !self.frames.is_empty() {
            self.frame_idx = (self.frame_idx + 1) % self.frames.len();
            self.last_advance = Instant::now();
        }
    }

    pub fn step_prev(&mut self) {
        if !self.frames.is_empty() {
            self.frame_idx = (self.frame_idx + self.frames.len() - 1) % self.frames.len();
            self.last_advance = Instant::now();
        }
    }

    pub fn reset_frame(&mut self) {
        self.frame_idx = 0;
        self.last_advance = Instant::now();
    }

    pub fn increase_fps(&mut self) {
        self.fps = self.fps.saturating_add(1).min(MAX_QR_FPS);
    }

    pub fn decrease_fps(&mut self) {
        self.fps = self.fps.saturating_sub(1).max(MIN_QR_FPS);
    }

    pub fn on_tick(&mut self, now: Instant) {
        if !self.playing || self.frames.len() <= 1 {
            return;
        }
        let interval_ms = 1000u64 / u64::from(self.fps.max(1));
        if now.duration_since(self.last_advance) >= Duration::from_millis(interval_ms) {
            self.frame_idx = (self.frame_idx + 1) % self.frames.len();
            self.last_advance = now;
        }
    }
}

/// Recommended fee snapshot from Mempool.space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeSnapshot {
    pub fastest_fee: u64,
    pub half_hour_fee: u64,
    pub hour_fee: u64,
    pub economy_fee: u64,
    pub minimum_fee: u64,
    pub tip_height: Option<u64>,
    pub endpoint: String,
}

/// Live fetch status for Tab 5 (`[5] Network & Fees`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkFetchStatus {
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    Idle,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    Loading,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    Loaded,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    Error(String),
    #[cfg_attr(feature = "network", allow(dead_code))]
    Disabled,
}

/// State for Tab 5 (`[5] Network & Fees`).
pub struct NetworkState {
    pub network: WalletNetwork,
    pub status: NetworkFetchStatus,
    pub snapshot: Option<FeeSnapshot>,
    pub spinner_tick: usize,
    pub scroll: u16,
    #[cfg(feature = "network")]
    rx: Option<std::sync::mpsc::Receiver<std::result::Result<FeeSnapshot, String>>>,
}

impl NetworkState {
    pub fn new(network: WalletNetwork) -> Self {
        #[cfg(feature = "network")]
        let status = NetworkFetchStatus::Idle;
        #[cfg(not(feature = "network"))]
        let status = NetworkFetchStatus::Disabled;

        Self {
            network,
            status,
            snapshot: None,
            spinner_tick: 0,
            scroll: 0,
            #[cfg(feature = "network")]
            rx: None,
        }
    }

    pub fn toggle_network(&mut self) {
        self.network = toggle_wallet_network(self.network);
        self.snapshot = None;
        #[cfg(feature = "network")]
        {
            self.rx = None;
            self.status = NetworkFetchStatus::Idle;
        }
    }

    pub fn scroll_up(&mut self) {
        self.scroll = self.scroll.saturating_sub(1);
    }

    pub fn scroll_down(&mut self) {
        self.scroll = self.scroll.saturating_add(1).min(8);
    }

    /// Manually trigger a non-blocking background fetch from Mempool.space.
    /// Never called automatically on startup so air-gapped usage stays 100% offline.
    pub fn trigger_refresh(&mut self) {
        #[cfg(not(feature = "network"))]
        {
            self.status = NetworkFetchStatus::Disabled;
        }

        #[cfg(feature = "network")]
        {
            if matches!(self.status, NetworkFetchStatus::Loading) {
                return;
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let net = self.network;
            self.rx = Some(rx);
            self.status = NetworkFetchStatus::Loading;

            let _ = std::thread::Builder::new()
                .name("rustywallet-tui-mempool".to_string())
                .spawn(move || {
                    let result = fetch_mempool_blocking(net);
                    let _ = tx.send(result);
                });
        }
    }

    /// Poll background network fetch channel without blocking the UI thread.
    pub fn poll(&mut self) {
        if matches!(self.status, NetworkFetchStatus::Loading) {
            self.spinner_tick = self.spinner_tick.wrapping_add(1);
        }

        #[cfg(feature = "network")]
        {
            let maybe_msg = if let Some(ref rx) = self.rx {
                match rx.try_recv() {
                    Ok(res) => Some(Ok(res)),
                    Err(std::sync::mpsc::TryRecvError::Empty) => None,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err(
                        "Background fetch worker exited unexpectedly".to_string(),
                    )),
                }
            } else {
                None
            };

            if let Some(outcome) = maybe_msg {
                self.rx = None;
                match outcome {
                    Ok(Ok(snap)) => {
                        self.snapshot = Some(snap);
                        self.status = NetworkFetchStatus::Loaded;
                    }
                    Ok(Err(err)) | Err(err) => {
                        self.status = NetworkFetchStatus::Error(err);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "network")]
fn fetch_mempool_blocking(network: WalletNetwork) -> std::result::Result<FeeSnapshot, String> {
    let (client, endpoint) = match network {
        WalletNetwork::Mainnet => (
            rustywallet::mempool::MempoolClient::new(),
            "https://mempool.space/api".to_string(),
        ),
        WalletNetwork::Testnet => (
            rustywallet::mempool::MempoolClient::testnet(),
            "https://mempool.space/testnet/api".to_string(),
        ),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to create async runtime: {e}"))?;

    rt.block_on(async move {
        let fut = async {
            let fees = client
                .get_fees()
                .await
                .map_err(|e| format!("Mempool.space unreachable ({e})"))?;
            let tip_height = client.get_block_height().await.ok();
            Ok::<FeeSnapshot, String>(FeeSnapshot {
                fastest_fee: fees.fastest_fee,
                half_hour_fee: fees.half_hour_fee,
                hour_fee: fees.hour_fee,
                economy_fee: fees.economy_fee,
                minimum_fee: fees.minimum_fee,
                tip_height,
                endpoint,
            })
        };

        tokio::time::timeout(Duration::from_secs(8), fut)
            .await
            .map_err(|_| "Request timed out after 8s (offline or unreachable)".to_string())?
    })
}

/// Top-level application state for `rustywallet tui`.
pub struct App {
    pub active_tab: TabId,
    pub show_help: bool,
    pub should_quit: bool,
    pub status_notice: String,
    pub wallet: WalletState,
    pub inspector: InspectorState,
    pub vault: VaultState,
    pub qr: QrState,
    pub network: NetworkState,
}

impl App {
    pub fn new(initial_tab: TabId, initial_network: WalletNetwork) -> Self {
        Self {
            active_tab: initial_tab,
            show_help: false,
            should_quit: false,
            status_notice: "Offline-first workbench ready · Press ? for all shortcuts".to_string(),
            wallet: WalletState::generate(initial_network),
            inspector: InspectorState::new(),
            vault: VaultState::new(initial_network),
            qr: QrState::new(),
            network: NetworkState::new(initial_network),
        }
    }

    /// Periodic UI tick: advances animated BBQr QR playback and polls async network channel.
    pub fn on_tick(&mut self, now: Instant) {
        if self.active_tab == TabId::Qr {
            self.qr.on_tick(now);
        }
        self.network.poll();
    }

    /// Handle a single keyboard press event.
    pub fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+C always quits cleanly
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.should_quit = true;
            return;
        }

        // Inspector text edit mode intercepts character keys cleanly
        if self.active_tab == TabId::Inspect && self.inspector.editing {
            self.handle_inspector_edit_key(key);
            return;
        }

        // Help overlay toggle / dismissal
        if self.show_help {
            match key.code {
                KeyCode::Char('?') | KeyCode::Esc => {
                    self.show_help = false;
                    return;
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                    return;
                }
                _ => {
                    self.show_help = false;
                }
            }
        }

        // Global navigation & quit keys
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('?') => {
                self.show_help = !self.show_help;
                return;
            }
            KeyCode::Char('1') => {
                self.active_tab = TabId::Wallet;
                return;
            }
            KeyCode::Char('2') => {
                self.active_tab = TabId::Inspect;
                return;
            }
            KeyCode::Char('3') => {
                self.active_tab = TabId::Vault;
                return;
            }
            KeyCode::Char('4') => {
                self.active_tab = TabId::Qr;
                return;
            }
            KeyCode::Char('5') => {
                self.active_tab = TabId::Network;
                return;
            }
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                return;
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.prev();
                return;
            }
            _ => {}
        }

        // Tab-specific actions
        match self.active_tab {
            TabId::Wallet => self.handle_wallet_key(key),
            TabId::Inspect => self.handle_inspector_key(key),
            TabId::Vault => self.handle_vault_key(key),
            TabId::Qr => self.handle_qr_key(key),
            TabId::Network => self.handle_network_key(key),
        }
    }

    fn handle_inspector_edit_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.inspector.cancel_editing();
                self.status_notice = "Edit cancelled".to_string();
            }
            KeyCode::Enter => {
                self.inspector.submit_editing();
                self.status_notice = format!("Decoded: {}", self.inspector.decoded.detected_type);
            }
            KeyCode::Backspace => {
                self.inspector.input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.inspector.input.clear();
            }
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT)
                    && self.inspector.input.len() + c.len_utf8() <= MAX_INSPECTOR_INPUT_BYTES =>
            {
                self.inspector.input.push(c);
            }
            _ => {}
        }
    }

    fn handle_wallet_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('r') => {
                self.wallet.regenerate();
                self.status_notice = format!(
                    "Generated fresh ephemeral BIP39 wallet (fingerprint {})",
                    self.wallet.fingerprint
                );
            }
            KeyCode::Char('s') => {
                self.wallet.toggle_secrets();
                self.status_notice = if self.wallet.secrets_visible {
                    "Mnemonic & xpub REVEALED — press 's' to mask".to_string()
                } else {
                    "Mnemonic & xpub MASKED".to_string()
                };
            }
            KeyCode::Char('n') => {
                self.wallet.toggle_network();
                self.status_notice = format!("Wallet switched to {}", self.wallet.network);
            }
            KeyCode::Up | KeyCode::Char('k') => self.wallet.select_prev(),
            KeyCode::Down | KeyCode::Char('j') => self.wallet.select_next(),
            KeyCode::Char('g') => {
                if let Some(addr) = self.wallet.selected_taproot_address().map(str::to_string) {
                    let idx = self.wallet.selected_row;
                    self.qr.load_text_payload(
                        format!("Wallet BIP86 Receive #{} ({})", idx, self.wallet.network),
                        addr.clone(),
                        &addr,
                    );
                    self.active_tab = TabId::Qr;
                    self.status_notice =
                        format!("Sent BIP86 receive address #{idx} to Air-Gap BBQr QR");
                }
            }
            _ => {}
        }
    }

    fn handle_inspector_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('s') => {
                self.inspector.cycle_sample();
                self.status_notice = format!(
                    "Loaded sample: {} ({})",
                    self.inspector.current_sample_label(),
                    self.inspector.decoded.detected_type
                );
            }
            KeyCode::Char('e') | KeyCode::Char('/') => {
                self.inspector.start_editing();
                self.status_notice =
                    "Edit mode: paste/type payload, Enter to decode, Ctrl+U clear, Esc cancel"
                        .to_string();
            }
            KeyCode::Char('r') => {
                self.inspector.redecode();
                self.status_notice = "Re-decoded inspector payload".to_string();
            }
            KeyCode::Up | KeyCode::Char('k') => self.inspector.scroll_up(),
            KeyCode::Down | KeyCode::Char('j') => self.inspector.scroll_down(),
            KeyCode::Char('g') => {
                let payload = self.inspector.input.trim().to_string();
                if !payload.is_empty() {
                    let kind = self.inspector.decoded.detected_type.clone();
                    self.qr.load_text_payload(
                        format!("Inspected {kind}"),
                        truncate_chars(&payload, 64),
                        &payload,
                    );
                    self.active_tab = TabId::Qr;
                    self.status_notice = "Sent inspected payload to Air-Gap BBQr QR".to_string();
                }
            }
            _ => {}
        }
    }

    fn handle_vault_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('m') => {
                self.vault.cycle_template();
                self.status_notice = format!(
                    "Vault policy: {} (CSV {} blocks)",
                    self.vault.template.short_name(),
                    self.vault.csv_blocks
                );
            }
            KeyCode::Char('+') | KeyCode::Char('=') | KeyCode::Char(']') => {
                self.vault.increment_csv();
                self.status_notice = format!(
                    "CSV timelock set to {} blocks ({})",
                    self.vault.csv_blocks,
                    format_blocks_duration(self.vault.csv_blocks)
                );
            }
            KeyCode::Char('-') | KeyCode::Char('[') => {
                self.vault.decrement_csv();
                self.status_notice = format!(
                    "CSV timelock set to {} blocks ({})",
                    self.vault.csv_blocks,
                    format_blocks_duration(self.vault.csv_blocks)
                );
            }
            KeyCode::Char('n') => {
                self.vault.toggle_network();
                self.status_notice = format!("Vault network switched to {}", self.vault.network);
            }
            KeyCode::Char('r') => {
                self.vault.regenerate_keys();
                self.status_notice = "Regenerated fresh Taproot vault participant keys".to_string();
            }
            KeyCode::Up | KeyCode::Char('k') => self.vault.select_prev_leaf(),
            KeyCode::Down | KeyCode::Char('j') => self.vault.select_next_leaf(),
            KeyCode::Char('g') => {
                if let Some(ref compiled) = self.vault.compiled {
                    let addr = compiled.address.clone();
                    let title = format!(
                        "{} Vault P2TR ({} · CSV {})",
                        self.vault.template.short_name(),
                        self.vault.network,
                        self.vault.csv_blocks
                    );
                    self.qr.load_text_payload(title, addr.clone(), &addr);
                    self.active_tab = TabId::Qr;
                    self.status_notice =
                        "Sent compiled Taproot vault P2TR address to BBQr QR tab".to_string();
                }
            }
            _ => {}
        }
    }

    fn handle_qr_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char(' ') => {
                self.qr.toggle_playing();
                self.status_notice = if self.qr.playing {
                    format!("BBQr animation PLAYING at {} FPS", self.qr.fps)
                } else {
                    "BBQr animation PAUSED — use ←/→ to step frames".to_string()
                };
            }
            KeyCode::Left | KeyCode::Char('h') => {
                self.qr.step_prev();
                self.status_notice = format!(
                    "BBQr frame {}/{}",
                    self.qr.frame_idx + 1,
                    self.qr.frames.len().max(1)
                );
            }
            KeyCode::Right | KeyCode::Char('l') => {
                self.qr.step_next();
                self.status_notice = format!(
                    "BBQr frame {}/{}",
                    self.qr.frame_idx + 1,
                    self.qr.frames.len().max(1)
                );
            }
            KeyCode::Char('+') | KeyCode::Char('=') => {
                self.qr.increase_fps();
                self.status_notice = format!("BBQr playback speed: {} FPS", self.qr.fps);
            }
            KeyCode::Char('-') => {
                self.qr.decrease_fps();
                self.status_notice = format!("BBQr playback speed: {} FPS", self.qr.fps);
            }
            KeyCode::Char('i') => {
                self.qr.toggle_inverted();
                self.status_notice = if self.qr.inverted {
                    "QR contrast INVERTED (light modules on dark)".to_string()
                } else {
                    "QR contrast STANDARD (dark modules on white)".to_string()
                };
            }
            KeyCode::Char('s') | KeyCode::Char('e') => {
                self.qr.cycle_preset();
                self.status_notice = format!("Loaded BBQr preset: {}", self.qr.source_title);
            }
            KeyCode::Char('r') => {
                self.qr.reset_frame();
                self.status_notice = "Reset BBQr playback to Frame 1".to_string();
            }
            _ => {}
        }
    }

    fn handle_network_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('f') | KeyCode::Char('r') => {
                self.network.trigger_refresh();
                self.status_notice = match self.network.status {
                    NetworkFetchStatus::Loading => {
                        format!("Fetching Mempool.space fees ({})...", self.network.network)
                    }
                    NetworkFetchStatus::Disabled => {
                        "Network feature disabled (air-gapped build)".to_string()
                    }
                    _ => "Fee refresh requested".to_string(),
                };
            }
            KeyCode::Char('n') => {
                self.network.toggle_network();
                self.status_notice = format!(
                    "Network tab switched to {} — press 'f' to fetch",
                    self.network.network
                );
            }
            KeyCode::Up | KeyCode::Char('k') => self.network.scroll_up(),
            KeyCode::Down | KeyCode::Char('j') => self.network.scroll_down(),
            _ => {}
        }
    }
}

fn toggle_wallet_network(net: WalletNetwork) -> WalletNetwork {
    match net {
        WalletNetwork::Mainnet => WalletNetwork::Testnet,
        WalletNetwork::Testnet => WalletNetwork::Mainnet,
    }
}

/// Human-friendly duration approximation for Bitcoin CSV block counts (10 min / block).
pub fn format_blocks_duration(blocks: u32) -> String {
    let total_minutes = u64::from(blocks).saturating_mul(10);
    if total_minutes >= 1_440 {
        let days = total_minutes as f64 / 1_440.0;
        format!("~{days:.1} days")
    } else if total_minutes >= 60 {
        let hours = total_minutes as f64 / 60.0;
        format!("~{hours:.1} hours")
    } else {
        format!("~{total_minutes} min")
    }
}

/// UTF-8 safe character truncation with ellipsis.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

/// Disassemble BIP342 Tapscript bytes into a concise, readable opcode summary.
pub fn disassemble_tapscript(script: &[u8]) -> String {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            OP_0 => tokens.push("OP_0".to_string()),
            0x01..=0x4b => {
                let len = usize::from(op);
                let end = i.saturating_add(len).min(script.len());
                let slice = &script[i..end];
                i = end;
                if slice.len() == 32 {
                    let h = hex::encode(slice);
                    tokens.push(format!("<32B:{}..{}>", &h[..8], &h[56..]));
                } else if slice.len() <= 4 {
                    tokens.push(format!(
                        "<{} (0x{})>",
                        decode_small_scriptnum(slice),
                        hex::encode(slice)
                    ));
                } else {
                    tokens.push(format!("<{}B:0x{}>", slice.len(), hex::encode(slice)));
                }
            }
            OP_1NEGATE => tokens.push("OP_1NEGATE".to_string()),
            op @ OP_1..=0x60 => tokens.push(format!("OP_{}", op - OP_1 + 1)),
            OP_DROP => tokens.push("OP_DROP".to_string()),
            OP_EQUALVERIFY => tokens.push("OP_EQUALVERIFY".to_string()),
            OP_NUMEQUAL => tokens.push("OP_NUMEQUAL".to_string()),
            OP_SHA256 => tokens.push("OP_SHA256".to_string()),
            OP_CHECKSIG => tokens.push("OP_CHECKSIG".to_string()),
            OP_CHECKSEQUENCEVERIFY => tokens.push("OP_CHECKSEQUENCEVERIFY".to_string()),
            OP_CHECKSIGADD => tokens.push("OP_CHECKSIGADD".to_string()),
            other => tokens.push(format!("OP_0x{other:02x}")),
        }
    }
    tokens.join(" ")
}

fn decode_small_scriptnum(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut result: i64 = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        result |= i64::from(b) << (8 * idx);
    }
    let last = bytes[bytes.len() - 1];
    if (last & 0x80) != 0 {
        let mask = 0x80i64 << (8 * (bytes.len() - 1));
        -(result & !mask)
    } else {
        result
    }
}

fn file_type_name(ft: BbqrFileType) -> &'static str {
    match ft {
        BbqrFileType::Psbt => "PSBT",
        BbqrFileType::Transaction => "Raw TX",
        BbqrFileType::Json => "JSON",
        BbqrFileType::Cbor => "CBOR",
        BbqrFileType::UnicodeText => "Unicode Text",
        BbqrFileType::Binary => "Binary",
    }
}

/// Auto-detect and decode any Bitcoin address, BIP380 descriptor, PSBT, raw TX hex,
/// BOLT11 invoice, or BOLT12 offer with zero panics.
pub fn decode_universal(raw_input: &str) -> InspectorDecoded {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return InspectorDecoded {
            detected_type: "Empty".to_string(),
            valid: false,
            badge: "EMPTY".to_string(),
            fields: vec![],
            details: vec!["Press 's' to cycle built-in samples or 'e' to paste an address, descriptor, raw TX, PSBT, or BOLT11 invoice.".to_string()],
            error: Some("Input is empty".to_string()),
        };
    }

    let lower = trimmed.to_ascii_lowercase();

    // 1. Lightning BOLT11 invoice
    if lower.starts_with("lnbc") || lower.starts_with("lntb") {
        return match Bolt11Invoice::parse(trimmed) {
            Ok(inv) => {
                let mut fields = vec![
                    ("Network".to_string(), format!("{:?}", inv.network())),
                    (
                        "Amount".to_string(),
                        match inv.amount_msat() {
                            Some(msat) => format!("{msat} msat ({:.3} sats)", msat as f64 / 1000.0),
                            None => "any (amountless)".to_string(),
                        },
                    ),
                    (
                        "Signature".to_string(),
                        if inv.verify_signature() {
                            "VERIFIED (secp256k1 recoverable)".to_string()
                        } else {
                            "INVALID".to_string()
                        },
                    ),
                    ("Timestamp".to_string(), inv.timestamp().to_string()),
                    (
                        "Expiry".to_string(),
                        format!("{}s (expired={})", inv.expiry(), inv.is_expired()),
                    ),
                ];
                if let Some(ph) = inv.payment_hash() {
                    fields.push(("Payment Hash".to_string(), ph.to_hex()));
                }
                if let Some(desc) = inv.description() {
                    fields.push(("Description".to_string(), desc.to_string()));
                }
                if let Some(pk) = inv.payee_pubkey() {
                    fields.push(("Payee Pubkey".to_string(), hex::encode(pk)));
                }
                InspectorDecoded {
                    detected_type: "BOLT11 Lightning Invoice".to_string(),
                    valid: true,
                    badge: "BOLT11".to_string(),
                    fields,
                    details: vec![],
                    error: None,
                }
            }
            Err(e) => decode_error("BOLT11 Lightning Invoice", format!("{e}")),
        };
    }

    // 2. Lightning BOLT12 offer
    if lower.starts_with("lno1") {
        return match Bolt12Offer::parse(trimmed) {
            Ok(offer) => {
                let mut fields = vec![
                    ("Offer ID".to_string(), offer.offer_id_hex()),
                    ("Description".to_string(), offer.description().to_string()),
                    (
                        "Supports Mainnet".to_string(),
                        offer.supports_bitcoin_mainnet().to_string(),
                    ),
                    ("Blinded Paths".to_string(), offer.paths().len().to_string()),
                    ("Expired".to_string(), offer.is_expired().to_string()),
                ];
                if let Some(msat) = offer.amount().and_then(|a| a.as_msats()) {
                    fields.push(("Amount".to_string(), format!("{msat} msat")));
                }
                if let Some(issuer) = offer.issuer() {
                    fields.push(("Issuer".to_string(), issuer.to_string()));
                }
                if let Some(node) = offer.node_id() {
                    fields.push(("Node ID".to_string(), hex::encode(node.serialize())));
                }
                InspectorDecoded {
                    detected_type: "BOLT12 Lightning Offer".to_string(),
                    valid: true,
                    badge: "BOLT12".to_string(),
                    fields,
                    details: vec![],
                    error: None,
                }
            }
            Err(e) => decode_error("BOLT12 Lightning Offer", format!("{e}")),
        };
    }

    // 3. BIP174 / BIP370 PSBT (base64 `cHNidP8` or hex `70736274ff`)
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let is_psbt_hex = compact
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("70736274ff"))
        && compact.bytes().all(|b| b.is_ascii_hexdigit());
    let is_psbt_b64 = compact.starts_with("cHNidP8");
    if is_psbt_hex || is_psbt_b64 {
        let parsed = if is_psbt_hex {
            hex::decode(&compact)
                .map_err(|e| format!("Invalid PSBT hex: {e}"))
                .and_then(|b| Psbt::from_bytes(&b).map_err(|e| format!("Invalid PSBT: {e}")))
        } else {
            Psbt::from_base64(&compact)
                .or_else(|_| {
                    BASE64
                        .decode(&compact)
                        .map_err(|e| {
                            rustywallet::psbt::error::PsbtError::InvalidFormat(format!("{e}"))
                        })
                        .and_then(|b| Psbt::from_bytes(&b))
                })
                .map_err(|e| format!("Invalid PSBT base64: {e}"))
        };

        return match parsed {
            Ok(psbt) => {
                let mut fields = vec![
                    ("PSBT Version".to_string(), format!("v{}", psbt.version())),
                    ("Finalized".to_string(), psbt.is_finalized().to_string()),
                    (
                        "Inputs / Outputs".to_string(),
                        format!("{} in / {} out", psbt.input_count(), psbt.output_count()),
                    ),
                    (
                        "Global Xpubs".to_string(),
                        psbt.global.xpubs.len().to_string(),
                    ),
                ];

                let mut details = Vec::new();
                if let Some(unsigned_bytes) = psbt.unsigned_tx() {
                    if let Ok(tx) = decode_raw_transaction(unsigned_bytes) {
                        fields.push(("Unsigned TXID".to_string(), tx.txid));
                        fields.push((
                            "Unsigned Size".to_string(),
                            format!("{} bytes ({} vB, {} WU)", tx.size, tx.vsize, tx.weight),
                        ));
                        fields.push((
                            "Total Output".to_string(),
                            format!(
                                "{} sats ({} BTC)",
                                tx.total_output_sats,
                                format_btc(tx.total_output_sats)
                            ),
                        ));
                        for out in &tx.outputs {
                            let dest = out
                                .address_mainnet
                                .as_deref()
                                .or(out.op_return_utf8.as_deref())
                                .unwrap_or(&out.script_pubkey);
                            details.push(format!(
                                "OUT[{}] {:>9} sats [{}] -> {}",
                                out.index, out.value_sats, out.script_type, dest
                            ));
                        }
                    }
                }
                if let Some(total_in) = psbt.total_input_value() {
                    fields.push((
                        "Total Input".to_string(),
                        format!("{total_in} sats ({} BTC)", format_btc(total_in)),
                    ));
                }
                if let Some(fee) = psbt.fee() {
                    fields.push((
                        "Implied Fee".to_string(),
                        format!("{fee} sats ({} BTC)", format_btc(fee)),
                    ));
                }
                for (idx, inp) in psbt.inputs.iter().enumerate() {
                    details.push(format!(
                        "IN [{idx}] finalized={} witness_utxo={} sigs={} tap_key_sig={} utxo={}",
                        inp.is_finalized(),
                        inp.witness_utxo.is_some(),
                        inp.partial_sigs.len(),
                        inp.tap_key_sig.is_some(),
                        inp.utxo_value()
                            .map(|v| format!("{v} sats"))
                            .unwrap_or_else(|| "unknown".to_string())
                    ));
                }

                InspectorDecoded {
                    detected_type: format!("BIP174/370 PSBT v{}", psbt.version()),
                    valid: true,
                    badge: "PSBT".to_string(),
                    fields,
                    details,
                    error: None,
                }
            }
            Err(e) => decode_error("PSBT", e),
        };
    }

    // 4. BIP380-386 Output Descriptor
    if trimmed.contains('(') && trimmed.contains(')') {
        return match Descriptor::parse(trimmed) {
            Ok(parsed) => {
                let stripped = strip_checksum(trimmed);
                let has_cs = trimmed.contains('#');
                let cs_valid = if has_cs {
                    Some(verify_checksum(trimmed).is_ok())
                } else {
                    None
                };
                let cs = compute_checksum(stripped);
                let canonical = add_checksum(stripped);

                let addr_net: rustywallet::address::Network = WalletNetwork::Mainnet.into();
                let mut fields = vec![
                    (
                        "Descriptor Type".to_string(),
                        parsed.descriptor_type().to_string(),
                    ),
                    ("SegWit".to_string(), parsed.is_segwit().to_string()),
                    (
                        "Taproot".to_string(),
                        (parsed.descriptor_type() == "tr").to_string(),
                    ),
                    (
                        "Wildcard / Ranged".to_string(),
                        parsed.has_wildcard().to_string(),
                    ),
                    (
                        "BIP380 Checksum".to_string(),
                        match cs_valid {
                            Some(true) => format!("#{cs} (VALID)"),
                            Some(false) => format!("#{cs} (MISMATCH)"),
                            None => format!("#{cs} (computed)"),
                        },
                    ),
                    ("Canonical".to_string(), canonical),
                ];

                if let Ok(spk) = generate_script_pubkey(&parsed, 0) {
                    let spk_bytes = spk.as_bytes();
                    fields.push(("scriptPubKey [0]".to_string(), hex::encode(spk_bytes)));
                    fields.push((
                        "Electrum Scripthash".to_string(),
                        electrum_scripthash(spk_bytes),
                    ));
                }

                let mut details = Vec::new();
                let derive_count = if parsed.has_wildcard() { 3 } else { 1 };
                for idx in 0..derive_count {
                    if let Ok(addr) = derive_address(&parsed, addr_net, idx) {
                        details.push(format!("Address [{idx}] -> {addr}"));
                    }
                }

                InspectorDecoded {
                    detected_type: format!("BIP380 Descriptor ({})", parsed.descriptor_type()),
                    valid: true,
                    badge: "DESCRIPTOR".to_string(),
                    fields,
                    details,
                    error: None,
                }
            }
            Err(e) => decode_error("BIP380 Output Descriptor", format!("{e}")),
        };
    }

    // 5. Raw Bitcoin Transaction Hex (not 0x-prefixed 42-char Ethereum address!)
    let stripped_hex = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    let looks_like_eth =
        (compact.starts_with("0x") || compact.starts_with("0X")) && compact.len() == 42;
    if !looks_like_eth
        && stripped_hex.len() >= 20
        && stripped_hex.len() % 2 == 0
        && stripped_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(raw_bytes) = hex::decode(stripped_hex) {
            match decode_raw_transaction(&raw_bytes) {
                Ok(tx) => {
                    let mut fields = vec![
                        ("TXID".to_string(), tx.txid),
                        ("Version".to_string(), tx.version.to_string()),
                        ("SegWit".to_string(), tx.segwit.to_string()),
                        (
                            "Size / Weight / vSize".to_string(),
                            format!(
                                "{} B (base {} B) · {} WU · {} vB",
                                tx.size, tx.base_size, tx.weight, tx.vsize
                            ),
                        ),
                        ("Locktime".to_string(), tx.locktime.to_string()),
                        ("RBF Signaling".to_string(), tx.rbf_enabled.to_string()),
                        (
                            "Total Output".to_string(),
                            format!(
                                "{} sats ({} BTC)",
                                tx.total_output_sats,
                                format_btc(tx.total_output_sats)
                            ),
                        ),
                    ];
                    if tx.segwit {
                        fields.insert(1, ("WTXID".to_string(), tx.wtxid));
                    }

                    let mut details = Vec::new();
                    for inp in &tx.inputs {
                        if inp.is_coinbase {
                            details.push(format!(
                                "IN [{}] COINBASE (seq=0x{:08x})",
                                inp.index, inp.sequence
                            ));
                        } else {
                            details.push(format!(
                                "IN [{}] {}:{} (seq=0x{:08x}, rbf={}, wit={})",
                                inp.index,
                                truncate_chars(&inp.txid, 18),
                                inp.vout,
                                inp.sequence,
                                inp.rbf,
                                inp.witness_items
                            ));
                        }
                    }
                    for out in &tx.outputs {
                        let dest = out
                            .address_mainnet
                            .as_deref()
                            .or(out.op_return_utf8.as_deref())
                            .unwrap_or(&out.script_pubkey);
                        details.push(format!(
                            "OUT[{}] {:>9} sats ({} BTC) [{}] -> {}",
                            out.index, out.value_sats, out.value_btc, out.script_type, dest
                        ));
                    }

                    return InspectorDecoded {
                        detected_type: "Raw Bitcoin Transaction".to_string(),
                        valid: true,
                        badge: "RAW TX".to_string(),
                        fields,
                        details,
                        error: None,
                    };
                }
                Err(e) => return decode_error("Raw Bitcoin Transaction", format!("{e}")),
            }
        }
    }

    // 6. Bitcoin / Taproot / Silent Payment / Ethereum Address
    decode_address_for_inspector(trimmed)
}

fn decode_address_for_inspector(addr: &str) -> InspectorDecoded {
    // Ethereum
    if addr.starts_with("0x") || addr.starts_with("0X") {
        return match addr.parse::<EthereumAddress>() {
            Ok(eth) => {
                let checksum_ok = EthereumAddress::validate_checksum(addr).is_ok();
                let canonical = eth.to_checksum_string();
                let payload = canonical.trim_start_matches("0x").to_lowercase();
                InspectorDecoded {
                    detected_type: "Ethereum Address (EIP-55)".to_string(),
                    valid: true,
                    badge: "ETH".to_string(),
                    fields: vec![
                        ("Chain".to_string(), "Ethereum".to_string()),
                        ("Type".to_string(), "EOA / Contract (20-byte)".to_string()),
                        ("EIP-55 Checksum".to_string(), checksum_ok.to_string()),
                        ("Payload Hex".to_string(), payload),
                        ("Canonical".to_string(), canonical),
                    ],
                    details: vec![],
                    error: None,
                }
            }
            Err(e) => decode_error("Ethereum Address", format!("{e}")),
        };
    }

    let lower = addr.to_ascii_lowercase();

    // Silent Payment (BIP352)
    if lower.starts_with("sp1") || lower.starts_with("tsp1") {
        return match addr.parse::<SilentPaymentAddress>() {
            Ok(sp) => {
                let net = if lower.starts_with("sp1") {
                    "mainnet"
                } else {
                    "testnet"
                };
                InspectorDecoded {
                    detected_type: "Silent Payment Address (BIP352)".to_string(),
                    valid: true,
                    badge: "BIP352".to_string(),
                    fields: vec![
                        ("Chain".to_string(), "Bitcoin".to_string()),
                        ("Network".to_string(), net.to_string()),
                        ("Scan Pubkey".to_string(), hex::encode(sp.scan_pubkey())),
                        ("Spend Pubkey".to_string(), hex::encode(sp.spend_pubkey())),
                    ],
                    details: vec![],
                    error: None,
                }
            }
            Err(e) => decode_error("Silent Payment Address", format!("{e}")),
        };
    }

    // SegWit / Taproot (Bech32 / Bech32m)
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        return match bech32::segwit::decode(addr) {
            Ok((hrp, version, program)) => {
                let hrp_str = hrp.to_string().to_ascii_lowercase();
                let net = match hrp_str.as_str() {
                    "bc" => "mainnet",
                    "tb" => "testnet",
                    "bcrt" => "regtest",
                    _ => "unknown",
                };
                let v = version.to_u8();
                let (addr_type, badge, spk) = match (v, program.len()) {
                    (0, 20) => {
                        let mut s = vec![0x00, 0x14];
                        s.extend_from_slice(&program);
                        ("P2WPKH (Native SegWit v0)", "P2WPKH", s)
                    }
                    (0, 32) => {
                        let mut s = vec![0x00, 0x20];
                        s.extend_from_slice(&program);
                        ("P2WSH (Native SegWit v0)", "P2WSH", s)
                    }
                    (1, 32) => {
                        let mut s = vec![0x51, 0x20];
                        s.extend_from_slice(&program);
                        ("P2TR (Taproot v1)", "P2TR", s)
                    }
                    (ver, len) => {
                        let mut s = vec![if ver == 0 { 0x00 } else { 0x50 + ver }, len as u8];
                        s.extend_from_slice(&program);
                        ("SegWit (Unknown Program)", "SEGWIT", s)
                    }
                };
                let sh = electrum_scripthash(&spk);
                InspectorDecoded {
                    detected_type: addr_type.to_string(),
                    valid: true,
                    badge: badge.to_string(),
                    fields: vec![
                        ("Chain".to_string(), "Bitcoin".to_string()),
                        ("Network".to_string(), net.to_string()),
                        ("Type".to_string(), addr_type.to_string()),
                        ("Witness Version".to_string(), format!("v{v}")),
                        ("Witness Program".to_string(), hex::encode(&program)),
                        ("scriptPubKey".to_string(), hex::encode(&spk)),
                        ("Electrum Scripthash".to_string(), sh),
                        ("Canonical".to_string(), lower),
                    ],
                    details: vec![],
                    error: None,
                }
            }
            Err(e) => decode_error("Bech32 / Bech32m Address", format!("{e}")),
        };
    }

    // Legacy Base58Check (P2PKH / P2SH)
    if let Ok(payload) = decode_base58check(addr) {
        if payload.len() == 21 {
            let version = payload[0];
            let hash = &payload[1..21];
            let (net, addr_type, badge, spk) = match version {
                0x00 => {
                    let mut s = vec![0x76, 0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.extend_from_slice(&[0x88, 0xac]);
                    ("mainnet", "P2PKH (Legacy)", "P2PKH", s)
                }
                0x6f => {
                    let mut s = vec![0x76, 0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.extend_from_slice(&[0x88, 0xac]);
                    ("testnet", "P2PKH (Legacy)", "P2PKH", s)
                }
                0x05 => {
                    let mut s = vec![0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.push(0x87);
                    ("mainnet", "P2SH (Script Hash)", "P2SH", s)
                }
                0xc4 => {
                    let mut s = vec![0xa9, 0x14];
                    s.extend_from_slice(hash);
                    s.push(0x87);
                    ("testnet", "P2SH (Script Hash)", "P2SH", s)
                }
                v => {
                    return decode_error(
                        "Base58Check Address",
                        format!("Unsupported Base58Check version byte: 0x{v:02x}"),
                    );
                }
            };
            let sh = electrum_scripthash(&spk);
            return InspectorDecoded {
                detected_type: addr_type.to_string(),
                valid: true,
                badge: badge.to_string(),
                fields: vec![
                    ("Chain".to_string(), "Bitcoin".to_string()),
                    ("Network".to_string(), net.to_string()),
                    ("Type".to_string(), addr_type.to_string()),
                    ("Hash160 Payload".to_string(), hex::encode(hash)),
                    ("scriptPubKey".to_string(), hex::encode(&spk)),
                    ("Electrum Scripthash".to_string(), sh),
                ],
                details: vec![],
                error: None,
            };
        }
    }

    decode_error(
        "Unrecognized Payload",
        "Expected a Bitcoin/Ethereum/SilentPayment address, BIP380 descriptor, raw TX hex, PSBT (base64/hex), BOLT11 invoice, or BOLT12 offer".to_string(),
    )
}

fn decode_error(kind: &str, message: String) -> InspectorDecoded {
    InspectorDecoded {
        detected_type: kind.to_string(),
        valid: false,
        badge: "INVALID".to_string(),
        fields: vec![],
        details: vec![
            "Supported inputs: bc1p.../bc1q.../1.../3.../0x..., wpkh(...)/tr(...), raw TX hex, PSBT base64/hex, lnbc.../lno1...".to_string(),
        ],
        error: Some(message),
    }
}
