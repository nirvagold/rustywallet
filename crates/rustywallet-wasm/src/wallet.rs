//! Ephemeral in-browser HD wallet generation (BIP39 + BIP44/84/86) and watch-only xpub derivation.

use rustywallet_address::{Network as AddressNetwork, P2PKHAddress, P2TRAddress, P2WPKHAddress};
use rustywallet_descriptor::add_checksum;
use rustywallet_hd::{
    DerivationPath, DerivationPathBuilder, ExtendedPrivateKey, ExtendedPublicKey,
    Network as HdNetwork,
};
use rustywallet_mnemonic::{Mnemonic, WordCount};
use serde::{Deserialize, Serialize};

/// Explicit safety notice included with every browser-generated ephemeral wallet.
pub const EPHEMERAL_WALLET_WARNING: &str =
    "Ephemeral browser-generated wallet for development, education, and testing only. Do not send real funds to keys generated in a web browser.";

/// Maximum number of addresses derived in a single browser call.
const MAX_DERIVE_COUNT: u32 = 100;

/// Single derived receive address entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedAddressEntry {
    /// Child address index (`0..count`).
    pub index: u32,
    /// Full or relative derivation path.
    pub path: String,
    /// Encoded Bitcoin address.
    pub address: String,
    /// Compressed secp256k1 public key hex (33 bytes).
    pub public_key: String,
}

/// Account-level summary for one BIP standard (BIP84 SegWit, BIP86 Taproot, or BIP44 Legacy).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Standard label (`"BIP84"`, `"BIP86"`, or `"BIP44"`).
    pub standard: String,
    /// Address type (`"P2WPKH"`, `"P2TR"`, or `"P2PKH"`).
    pub address_type: String,
    /// Account derivation path (e.g. `m/84'/0'/0'`).
    pub account_path: String,
    /// Account extended public key (`xpub` or `tpub`).
    pub xpub: String,
    /// BIP380 receive output descriptor with checksum.
    pub descriptor: String,
    /// First batch of derived external receive addresses (`0/0`..`0/4`).
    pub addresses: Vec<DerivedAddressEntry>,
}

/// Complete ephemeral wallet bundle returned by [`generate_wallet_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedWallet {
    /// Explicit educational/testing warning notice.
    pub warning: String,
    /// Always `true` — keys are ephemeral and exist only in browser memory.
    pub ephemeral: bool,
    /// BIP39 word count (`12`, `15`, `18`, `21`, or `24`).
    pub words: u8,
    /// Normalized network (`"mainnet"` or `"testnet"`).
    pub network: String,
    /// BIP39 English mnemonic phrase.
    pub mnemonic: String,
    /// 4-byte BIP32 master key fingerprint (8 lowercase hex chars).
    pub fingerprint: String,
    /// Primary BIP84 Native SegWit address (`0/0`).
    pub segwit_address: String,
    /// Primary BIP86 Taproot address (`0/0`).
    pub taproot_address: String,
    /// Primary BIP44 Legacy address (`0/0`).
    pub legacy_address: String,
    /// Primary BIP84 account extended public key (`xpub`/`tpub`).
    pub xpub: String,
    /// Primary BIP84 receive descriptor with BIP380 checksum.
    pub descriptor: String,
    /// BIP84 Native SegWit account details.
    pub segwit: AccountSummary,
    /// BIP86 Taproot account details.
    pub taproot: AccountSummary,
    /// BIP44 Legacy account details.
    pub legacy: AccountSummary,
}

/// Watch-only xpub derivation output returned by [`derive_xpub_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchOnlyDerivation {
    /// Detected network (`"mainnet"` or `"testnet"`).
    pub network: String,
    /// Requested address type (`"segwit"`, `"taproot"`, or `"legacy"`).
    pub address_type: String,
    /// 4-byte extended key fingerprint (8 lowercase hex chars).
    pub fingerprint: String,
    /// Input extended public key.
    pub xpub: String,
    /// Constructed BIP380 receive descriptor with checksum.
    pub descriptor: String,
    /// Derived receive addresses (`0/0..count`).
    pub addresses: Vec<DerivedAddressEntry>,
}

fn parse_word_count(words: u8) -> Result<WordCount, String> {
    match words {
        12 => Ok(WordCount::Words12),
        15 => Ok(WordCount::Words15),
        18 => Ok(WordCount::Words18),
        21 => Ok(WordCount::Words21),
        24 => Ok(WordCount::Words24),
        other => Err(format!(
            "Unsupported mnemonic word count {other} (expected 12, 15, 18, 21, or 24)"
        )),
    }
}

fn parse_wallet_network(
    network: &str,
) -> Result<(&'static str, HdNetwork, AddressNetwork, u32), String> {
    match network.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" | "bitcoin" | "btc" => Ok((
            "mainnet",
            HdNetwork::Mainnet,
            AddressNetwork::BitcoinMainnet,
            0,
        )),
        "testnet" | "testnet3" | "testnet4" | "signet" | "regtest" | "test" => Ok((
            "testnet",
            HdNetwork::Testnet,
            AddressNetwork::BitcoinTestnet,
            1,
        )),
        other => Err(format!(
            "Unsupported network '{other}' (expected 'mainnet' or 'testnet')"
        )),
    }
}

struct AccountSpec {
    purpose: u32,
    coin_type: u32,
    standard: &'static str,
    address_type: &'static str,
    desc_fn: &'static str,
}

fn derive_account(
    master: &ExtendedPrivateKey,
    master_fp: &str,
    spec: &AccountSpec,
    addr_net: AddressNetwork,
    count: u32,
) -> Result<AccountSummary, String> {
    let account_path = DerivationPathBuilder::new()
        .hardened(spec.purpose)
        .hardened(spec.coin_type)
        .hardened(0)
        .build()
        .map_err(|e| format!("Failed to build account path: {e}"))?;
    let account_xprv = master
        .derive_path(&account_path)
        .map_err(|e| format!("Failed to derive {} account: {e}", spec.standard))?;
    let account_xpub = account_xprv.extended_public_key();
    let xpub_str = account_xpub.to_xpub();

    let origin_path = format!("{}h/{}h/0h", spec.purpose, spec.coin_type);
    let raw_desc = format!(
        "{}([{master_fp}/{origin_path}]{xpub_str}/0/*)",
        spec.desc_fn
    );
    let descriptor = add_checksum(&raw_desc);

    let mut addresses = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let rel_path: DerivationPath = format!("m/0/{idx}")
            .parse()
            .map_err(|e| format!("Invalid relative path: {e}"))?;
        let child = account_xpub
            .derive_path(&rel_path)
            .map_err(|e| format!("Failed to derive child {idx}: {e}"))?;
        let pubkey = child.public_key();
        let addr = match spec.purpose {
            84 => P2WPKHAddress::from_public_key(&pubkey, addr_net)
                .map(|a| a.to_string())
                .map_err(|e| format!("P2WPKH address error: {e}"))?,
            86 => P2TRAddress::from_public_key(&pubkey, addr_net)
                .map(|a| a.to_string())
                .map_err(|e| format!("P2TR address error: {e}"))?,
            _ => P2PKHAddress::from_public_key(&pubkey, addr_net)
                .map(|a| a.to_string())
                .map_err(|e| format!("P2PKH address error: {e}"))?,
        };

        addresses.push(DerivedAddressEntry {
            index: idx,
            path: format!("m/{}'/{}'/0'/0/{idx}", spec.purpose, spec.coin_type),
            address: addr,
            public_key: hex::encode(pubkey.to_compressed()),
        });
    }

    Ok(AccountSummary {
        standard: spec.standard.to_string(),
        address_type: spec.address_type.to_string(),
        account_path: format!("m/{}'/{}'/0'", spec.purpose, spec.coin_type),
        xpub: xpub_str,
        descriptor,
        addresses,
    })
}

/// Generate a fresh ephemeral BIP39 wallet with BIP84 SegWit, BIP86 Taproot, and BIP44 Legacy accounts.
pub fn generate_wallet_inner(words: u8, network: &str) -> Result<GeneratedWallet, String> {
    let word_count = parse_word_count(words)?;
    let (net_label, hd_net, addr_net, coin_type) = parse_wallet_network(network)?;

    let mnemonic = Mnemonic::generate(word_count);
    let phrase = mnemonic.to_phrase();
    let seed = mnemonic.to_seed("");
    let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), hd_net)
        .map_err(|e| format!("Master key derivation failed: {e}"))?;
    let fingerprint = hex::encode(master.fingerprint());

    let segwit = derive_account(
        &master,
        &fingerprint,
        &AccountSpec {
            purpose: 84,
            coin_type,
            standard: "BIP84",
            address_type: "P2WPKH",
            desc_fn: "wpkh",
        },
        addr_net,
        5,
    )?;
    let taproot = derive_account(
        &master,
        &fingerprint,
        &AccountSpec {
            purpose: 86,
            coin_type,
            standard: "BIP86",
            address_type: "P2TR",
            desc_fn: "tr",
        },
        addr_net,
        5,
    )?;
    let legacy = derive_account(
        &master,
        &fingerprint,
        &AccountSpec {
            purpose: 44,
            coin_type,
            standard: "BIP44",
            address_type: "P2PKH",
            desc_fn: "pkh",
        },
        addr_net,
        5,
    )?;

    let segwit_address = segwit.addresses[0].address.clone();
    let taproot_address = taproot.addresses[0].address.clone();
    let legacy_address = legacy.addresses[0].address.clone();
    let xpub = segwit.xpub.clone();
    let descriptor = segwit.descriptor.clone();

    Ok(GeneratedWallet {
        warning: EPHEMERAL_WALLET_WARNING.to_string(),
        ephemeral: true,
        words,
        network: net_label.to_string(),
        mnemonic: phrase,
        fingerprint,
        segwit_address,
        taproot_address,
        legacy_address,
        xpub,
        descriptor,
        segwit,
        taproot,
        legacy,
    })
}

/// Derive a range of watch-only receive addresses (`0/0..count`) from an `xpub` or `tpub`.
pub fn derive_xpub_inner(
    xpub_str: &str,
    address_type: &str,
    count: u32,
) -> Result<WatchOnlyDerivation, String> {
    let trimmed = xpub_str.trim();
    if trimmed.is_empty() {
        return Err("Extended public key (xpub/tpub) cannot be empty".to_string());
    }
    if count == 0 || count > MAX_DERIVE_COUNT {
        return Err(format!("count must be between 1 and {MAX_DERIVE_COUNT}"));
    }

    let xpub = ExtendedPublicKey::from_xpub(trimmed)
        .map_err(|e| format!("Invalid extended public key: {e}"))?;
    let (net_label, addr_net) = match xpub.network() {
        HdNetwork::Mainnet => ("mainnet", AddressNetwork::BitcoinMainnet),
        HdNetwork::Testnet => ("testnet", AddressNetwork::BitcoinTestnet),
    };

    let (kind_norm, desc_fn) = match address_type.trim().to_ascii_lowercase().as_str() {
        "segwit" | "p2wpkh" | "bip84" | "wpkh" => ("segwit", "wpkh"),
        "taproot" | "p2tr" | "bip86" | "tr" => ("taproot", "tr"),
        "legacy" | "p2pkh" | "bip44" | "pkh" => ("legacy", "pkh"),
        other => {
            return Err(format!(
                "Unsupported address_type '{other}' (expected segwit, taproot, or legacy)"
            ));
        }
    };

    let descriptor = add_checksum(&format!("{desc_fn}({trimmed}/0/*)"));
    let fingerprint = hex::encode(xpub.fingerprint());

    let mut addresses = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let rel: DerivationPath = format!("m/0/{idx}")
            .parse()
            .map_err(|e| format!("Invalid relative path: {e}"))?;
        let child = xpub
            .derive_path(&rel)
            .map_err(|e| format!("Derivation failed at index {idx}: {e}"))?;
        let pubkey = child.public_key();
        let addr = match kind_norm {
            "segwit" => P2WPKHAddress::from_public_key(&pubkey, addr_net)
                .map(|a| a.to_string())
                .map_err(|e| format!("P2WPKH error: {e}"))?,
            "taproot" => P2TRAddress::from_public_key(&pubkey, addr_net)
                .map(|a| a.to_string())
                .map_err(|e| format!("P2TR error: {e}"))?,
            _ => P2PKHAddress::from_public_key(&pubkey, addr_net)
                .map(|a| a.to_string())
                .map_err(|e| format!("P2PKH error: {e}"))?,
        };
        addresses.push(DerivedAddressEntry {
            index: idx,
            path: format!("0/{idx}"),
            address: addr,
            public_key: hex::encode(pubkey.to_compressed()),
        });
    }

    Ok(WatchOnlyDerivation {
        network: net_label.to_string(),
        address_type: kind_norm.to_string(),
        fingerprint,
        xpub: trimmed.to_string(),
        descriptor,
        addresses,
    })
}
