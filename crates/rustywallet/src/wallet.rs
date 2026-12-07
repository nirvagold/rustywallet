//! High-level ergonomic [`Wallet`] facade for Bitcoin & multi-chain HD wallets.
//!
//! Combines BIP39 mnemonics, BIP32/44/84/86 derivation, address generation,
//! watch-only `xpub` derivation, descriptor export, and message/Schnorr signing
//! behind a single, hard-to-misuse API.
//!
//! # Quick Start
//!
//! ```rust
//! use rustywallet::prelude::*;
//!
//! // Create a fresh 12-word mainnet wallet
//! let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet).unwrap();
//!
//! // Derive a Native SegWit (BIP84) receive address at index 0
//! let segwit = wallet.address(AddressKind::SegWit, 0).unwrap();
//! assert!(segwit.address.starts_with("bc1q"));
//!
//! // Derive a Taproot (BIP86) receive address at index 0
//! let taproot = wallet.address(AddressKind::Taproot, 0).unwrap();
//! assert!(taproot.address.starts_with("bc1p"));
//!
//! // Export watch-only account xpub and recreate a watch-only wallet
//! let xpub = wallet.account_xpub(AddressKind::SegWit).unwrap();
//! let watch = Wallet::from_xpub(&xpub).unwrap();
//! assert!(watch.is_watch_only());
//! assert_eq!(
//!     watch.address(AddressKind::SegWit, 0).unwrap().address,
//!     segwit.address
//! );
//! ```

use std::fmt;
use std::str::FromStr;

use crate::address::{
    EthereumAddress, Network as AddressNetwork, P2PKHAddress, P2TRAddress, P2WPKHAddress,
};
use crate::hd::{
    DerivationPath, DerivationPathBuilder, ExtendedPrivateKey, ExtendedPublicKey,
    Network as HdNetwork,
};
use crate::keys::private_key::PrivateKey;
use crate::keys::public_key::PublicKey;
use crate::mnemonic::{Mnemonic, WordCount};
use crate::network::WalletNetwork;

/// Errors returned by [`Wallet`] operations.
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    /// Operation requires private keys, but the wallet was constructed as watch-only.
    #[error("wallet is watch-only and cannot perform private-key operations")]
    WatchOnly,

    /// Operation requires a mnemonic, but the wallet was constructed from an xprv/xpub.
    #[error("wallet does not hold a mnemonic phrase")]
    NoMnemonic,

    /// Invalid mnemonic phrase.
    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    /// HD key derivation failed.
    #[error("key derivation failed: {0}")]
    Derivation(String),

    /// Invalid derivation path string.
    #[error("invalid derivation path '{path}': {reason}")]
    InvalidPath {
        /// The path that failed to parse.
        path: String,
        /// Reason parsing failed.
        reason: String,
    },

    /// Address encoding or derivation failed.
    #[error("address derivation failed: {0}")]
    Address(String),

    /// Unsupported address kind for the requested operation.
    #[error("unsupported address kind '{0}' for this operation")]
    UnsupportedAddressKind(String),

    /// Signing or verification failed.
    #[cfg(feature = "signer")]
    #[error("signing error: {0}")]
    Signing(String),

    /// Invalid argument or range.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Standard wallet address kinds mapped to their canonical BIP derivation paths.
///
/// | Kind | Standard | Mainnet Path | Testnet Path |
/// |------|----------|--------------|--------------|
/// | [`AddressKind::Legacy`] | BIP44 (P2PKH) | `m/44'/0'/account'/change/index` | `m/44'/1'/account'/change/index` |
/// | [`AddressKind::SegWit`] | BIP84 (P2WPKH) | `m/84'/0'/account'/change/index` | `m/84'/1'/account'/change/index` |
/// | [`AddressKind::Taproot`] | BIP86 (P2TR) | `m/86'/0'/account'/change/index` | `m/86'/1'/account'/change/index` |
/// | [`AddressKind::Ethereum`] | BIP44 (EIP-55) | `m/44'/60'/account'/0/index` | `m/44'/60'/account'/0/index` |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AddressKind {
    /// Bitcoin Legacy P2PKH (`1...` / `m`/`n...`, BIP44).
    Legacy,
    /// Bitcoin Native SegWit P2WPKH (`bc1q...` / `tb1q...`, BIP84).
    #[default]
    SegWit,
    /// Bitcoin Taproot P2TR (`bc1p...` / `tb1p...`, BIP86).
    Taproot,
    /// Ethereum EIP-55 checksummed address (`0x...`, BIP44 coin 60).
    Ethereum,
}

impl AddressKind {
    /// BIP purpose number (`44`, `84`, or `86`).
    #[inline]
    pub const fn purpose(self) -> u32 {
        match self {
            AddressKind::Legacy | AddressKind::Ethereum => 44,
            AddressKind::SegWit => 84,
            AddressKind::Taproot => 86,
        }
    }

    /// BIP44 coin type for the given network (`60` for Ethereum, `0`/`1` for Bitcoin).
    #[inline]
    pub const fn coin_type(self, network: WalletNetwork) -> u32 {
        match self {
            AddressKind::Ethereum => 60,
            _ => network.coin_type(),
        }
    }

    /// Account-level derivation path (`m/purpose'/coin'/account'`).
    pub fn account_path(
        self,
        network: WalletNetwork,
        account: u32,
    ) -> Result<DerivationPath, WalletError> {
        DerivationPathBuilder::new()
            .hardened(self.purpose())
            .hardened(self.coin_type(network))
            .hardened(account)
            .build()
            .map_err(|e| WalletError::Derivation(e.to_string()))
    }

    /// Full address derivation path (`m/purpose'/coin'/account'/change/index`).
    pub fn derivation_path(
        self,
        network: WalletNetwork,
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<DerivationPath, WalletError> {
        let effective_change = match self {
            AddressKind::Ethereum => 0,
            _ => change,
        };
        DerivationPathBuilder::new()
            .hardened(self.purpose())
            .hardened(self.coin_type(network))
            .hardened(account)
            .normal(effective_change)
            .normal(index)
            .build()
            .map_err(|e| WalletError::Derivation(e.to_string()))
    }

    /// Canonical lowercase name (`"legacy"`, `"segwit"`, `"taproot"`, `"ethereum"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            AddressKind::Legacy => "legacy",
            AddressKind::SegWit => "segwit",
            AddressKind::Taproot => "taproot",
            AddressKind::Ethereum => "ethereum",
        }
    }

    /// Output descriptor function wrapper (`"pkh"`, `"wpkh"`, `"tr"`), or `None` for Ethereum.
    #[inline]
    pub const fn descriptor_fn(self) -> Option<&'static str> {
        match self {
            AddressKind::Legacy => Some("pkh"),
            AddressKind::SegWit => Some("wpkh"),
            AddressKind::Taproot => Some("tr"),
            AddressKind::Ethereum => None,
        }
    }
}

impl fmt::Display for AddressKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AddressKind {
    type Err = WalletError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "legacy" | "p2pkh" | "bip44" => Ok(AddressKind::Legacy),
            "segwit" | "p2wpkh" | "bech32" | "bip84" => Ok(AddressKind::SegWit),
            "taproot" | "p2tr" | "bech32m" | "bip86" => Ok(AddressKind::Taproot),
            "ethereum" | "eth" => Ok(AddressKind::Ethereum),
            other => Err(WalletError::UnsupportedAddressKind(other.to_string())),
        }
    }
}

/// A derived address together with its metadata and public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedAddress {
    /// Encoded address string (e.g. `bc1q...`, `bc1p...`, `1...`, `0x...`).
    pub address: String,
    /// Address kind (`Legacy`, `SegWit`, `Taproot`, or `Ethereum`).
    pub kind: AddressKind,
    /// Network used for encoding.
    pub network: WalletNetwork,
    /// Derivation path (full path for signing wallets, relative `change/index` for watch-only).
    pub path: String,
    /// Child address index.
    pub index: u32,
    /// Derived secp256k1 public key.
    pub public_key: PublicKey,
}

impl DerivedAddress {
    /// Compressed public key hex (66 hex chars / 33 bytes).
    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key.to_compressed())
    }
}

impl fmt::Display for DerivedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.address)
    }
}

/// Internal backing key material for a [`Wallet`].
enum WalletKeyMaterial {
    /// Full signing wallet rooted at a master [`ExtendedPrivateKey`] (plus optional mnemonic).
    Signing {
        mnemonic: Option<Mnemonic>,
        master: ExtendedPrivateKey,
    },
    /// Watch-only wallet rooted at an account-level [`ExtendedPublicKey`].
    WatchOnly { account_xpub: ExtendedPublicKey },
}

/// High-level Bitcoin & multi-chain HD wallet facade.
///
/// Supports both full signing wallets (from BIP39 mnemonic or `xprv`/`tprv`) and
/// watch-only wallets (from an account `xpub`/`tpub`).
///
/// # Security
///
/// - Underlying [`Mnemonic`] and [`ExtendedPrivateKey`] zeroize secret material on drop.
/// - [`fmt::Debug`] is redacted and never prints private keys or mnemonic words.
pub struct Wallet {
    material: WalletKeyMaterial,
    network: WalletNetwork,
    account: u32,
}

impl fmt::Debug for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet")
            .field("network", &self.network)
            .field("account", &self.account)
            .field("watch_only", &self.is_watch_only())
            .field("fingerprint", &self.fingerprint_hex())
            .finish()
    }
}

impl Wallet {
    /// Generate a brand-new HD wallet backed by a fresh CSPRNG BIP39 mnemonic.
    pub fn generate(word_count: WordCount, network: WalletNetwork) -> Result<Self, WalletError> {
        let mnemonic = Mnemonic::generate(word_count);
        let seed = mnemonic.to_seed("");
        let hd_net: HdNetwork = network.into();
        let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), hd_net)
            .map_err(|e| WalletError::Derivation(e.to_string()))?;

        Ok(Self {
            material: WalletKeyMaterial::Signing {
                mnemonic: Some(mnemonic),
                master,
            },
            network,
            account: 0,
        })
    }

    /// Restore an HD wallet from an existing BIP39 mnemonic phrase and optional passphrase.
    ///
    /// Pass `""` for `passphrase` when no BIP39 passphrase is used.
    pub fn from_mnemonic(
        phrase: &str,
        passphrase: &str,
        network: WalletNetwork,
    ) -> Result<Self, WalletError> {
        let mnemonic = Mnemonic::from_phrase(phrase)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let seed = mnemonic.to_seed(passphrase);
        let hd_net: HdNetwork = network.into();
        let master = ExtendedPrivateKey::from_seed(seed.as_bytes(), hd_net)
            .map_err(|e| WalletError::Derivation(e.to_string()))?;

        Ok(Self {
            material: WalletKeyMaterial::Signing {
                mnemonic: Some(mnemonic),
                master,
            },
            network,
            account: 0,
        })
    }

    /// Restore a signing wallet from a BIP32 extended private key (`xprv` / `tprv`).
    ///
    /// The network is automatically detected from the key's version bytes.
    pub fn from_xprv(xprv: &str) -> Result<Self, WalletError> {
        let master = ExtendedPrivateKey::from_xprv(xprv.trim())
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        let network: WalletNetwork = master.network().into();

        Ok(Self {
            material: WalletKeyMaterial::Signing {
                mnemonic: None,
                master,
            },
            network,
            account: 0,
        })
    }

    /// Create a watch-only wallet from an account-level BIP32 extended public key (`xpub` / `tpub`).
    ///
    /// Addresses are derived at `<account_xpub>/<change>/<index>` (`0/i` for external receive,
    /// `1/i` for internal change). Network is automatically detected from version bytes.
    pub fn from_xpub(xpub: &str) -> Result<Self, WalletError> {
        let account_xpub = ExtendedPublicKey::from_xpub(xpub.trim())
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        let network: WalletNetwork = account_xpub.network().into();

        Ok(Self {
            material: WalletKeyMaterial::WatchOnly { account_xpub },
            network,
            account: 0,
        })
    }

    /// Select the BIP44/84/86 account index (default `0`).
    #[inline]
    pub fn with_account(mut self, account: u32) -> Self {
        self.account = account;
        self
    }

    /// Return the wallet's network.
    #[inline]
    pub const fn network(&self) -> WalletNetwork {
        self.network
    }

    /// Return the active BIP44/84/86 account index.
    #[inline]
    pub const fn account(&self) -> u32 {
        self.account
    }

    /// Return `true` if this wallet was created from an `xpub`/`tpub` and cannot sign.
    #[inline]
    pub const fn is_watch_only(&self) -> bool {
        matches!(self.material, WalletKeyMaterial::WatchOnly { .. })
    }

    /// Return the BIP39 mnemonic phrase if this wallet was generated or restored from a mnemonic.
    pub fn mnemonic_phrase(&self) -> Option<String> {
        match &self.material {
            WalletKeyMaterial::Signing {
                mnemonic: Some(m), ..
            } => Some(m.to_phrase()),
            _ => None,
        }
    }

    /// Return the 4-byte BIP32 fingerprint of the root key (`master` or watch `account_xpub`).
    pub fn fingerprint(&self) -> [u8; 4] {
        match &self.material {
            WalletKeyMaterial::Signing { master, .. } => master.fingerprint(),
            WalletKeyMaterial::WatchOnly { account_xpub } => account_xpub.fingerprint(),
        }
    }

    /// Return the 8-character lowercase hex fingerprint of the root key.
    pub fn fingerprint_hex(&self) -> String {
        encode_hex(&self.fingerprint())
    }

    /// Export the master extended private key (`xprv` / `tprv`).
    pub fn master_xprv(&self) -> Result<String, WalletError> {
        match &self.material {
            WalletKeyMaterial::Signing { master, .. } => Ok(master.to_xprv()),
            WalletKeyMaterial::WatchOnly { .. } => Err(WalletError::WatchOnly),
        }
    }

    /// Export the account-level extended private key (`m/purpose'/coin'/account'`).
    pub fn account_xprv(&self, kind: AddressKind) -> Result<String, WalletError> {
        match &self.material {
            WalletKeyMaterial::Signing { master, .. } => {
                let path = kind.account_path(self.network, self.account)?;
                let acct = master
                    .derive_path(&path)
                    .map_err(|e| WalletError::Derivation(e.to_string()))?;
                Ok(acct.to_xprv())
            }
            WalletKeyMaterial::WatchOnly { .. } => Err(WalletError::WatchOnly),
        }
    }

    /// Export the account-level extended public key (`xpub` / `tpub`).
    ///
    /// For signing wallets this derives `m/purpose'/coin'/account'` and returns its `xpub`.
    /// For watch-only wallets this returns the watch `xpub` directly.
    pub fn account_xpub(&self, kind: AddressKind) -> Result<String, WalletError> {
        match &self.material {
            WalletKeyMaterial::Signing { master, .. } => {
                let path = kind.account_path(self.network, self.account)?;
                let acct = master
                    .derive_path(&path)
                    .map_err(|e| WalletError::Derivation(e.to_string()))?;
                Ok(acct.extended_public_key().to_xpub())
            }
            WalletKeyMaterial::WatchOnly { account_xpub } => Ok(account_xpub.to_xpub()),
        }
    }

    /// Derive a [`PrivateKey`] at an arbitrary BIP32 path string (e.g. `"m/84'/0'/0'/0/0"`).
    pub fn derive_private_key(&self, path: &str) -> Result<PrivateKey, WalletError> {
        let master = match &self.material {
            WalletKeyMaterial::Signing { master, .. } => master,
            WalletKeyMaterial::WatchOnly { .. } => return Err(WalletError::WatchOnly),
        };
        let parsed = DerivationPath::parse(path).map_err(|e| WalletError::InvalidPath {
            path: path.to_string(),
            reason: e.to_string(),
        })?;
        let child = master
            .derive_path(&parsed)
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        child
            .private_key()
            .map_err(|e| WalletError::Derivation(e.to_string()))
    }

    /// Derive a [`PrivateKey`] for the given [`AddressKind`], `change` (`0` external / `1` internal), and `index`.
    pub fn private_key_at(
        &self,
        kind: AddressKind,
        change: u32,
        index: u32,
    ) -> Result<PrivateKey, WalletError> {
        let master = match &self.material {
            WalletKeyMaterial::Signing { master, .. } => master,
            WalletKeyMaterial::WatchOnly { .. } => return Err(WalletError::WatchOnly),
        };
        let path = kind.derivation_path(self.network, self.account, change, index)?;
        let child = master
            .derive_path(&path)
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        child
            .private_key()
            .map_err(|e| WalletError::Derivation(e.to_string()))
    }

    /// Derive an external receive address (`change = 0`) at `index`.
    pub fn address(&self, kind: AddressKind, index: u32) -> Result<DerivedAddress, WalletError> {
        self.derive_address_at(kind, 0, index)
    }

    /// Derive an internal change address (`change = 1`) at `index`.
    pub fn change_address(
        &self,
        kind: AddressKind,
        index: u32,
    ) -> Result<DerivedAddress, WalletError> {
        self.derive_address_at(kind, 1, index)
    }

    /// Derive an address at a specific `change` branch and `index`.
    pub fn derive_address_at(
        &self,
        kind: AddressKind,
        change: u32,
        index: u32,
    ) -> Result<DerivedAddress, WalletError> {
        let effective_change = match kind {
            AddressKind::Ethereum => 0,
            _ => change,
        };

        let (public_key, path_str) = match &self.material {
            WalletKeyMaterial::Signing { master, .. } => {
                let path =
                    kind.derivation_path(self.network, self.account, effective_change, index)?;
                let child = master
                    .derive_path(&path)
                    .map_err(|e| WalletError::Derivation(e.to_string()))?;
                (child.public_key(), path.to_string())
            }
            WalletKeyMaterial::WatchOnly { account_xpub } => {
                let branch = account_xpub
                    .derive_child(effective_change)
                    .map_err(|e| WalletError::Derivation(e.to_string()))?;
                let child = branch
                    .derive_child(index)
                    .map_err(|e| WalletError::Derivation(e.to_string()))?;
                (
                    child.public_key(),
                    format!("m/{}/{}", effective_change, index),
                )
            }
        };

        let address = encode_address(&public_key, kind, self.network)?;
        Ok(DerivedAddress {
            address,
            kind,
            network: self.network,
            path: path_str,
            index,
            public_key,
        })
    }

    /// Derive a contiguous range of external receive addresses `[start, start + count)`.
    pub fn derive_range(
        &self,
        kind: AddressKind,
        start: u32,
        count: u32,
    ) -> Result<Vec<DerivedAddress>, WalletError> {
        let end = start
            .checked_add(count)
            .ok_or_else(|| WalletError::InvalidArgument("address index range overflow".into()))?;
        let mut results = Vec::with_capacity(count as usize);
        for idx in start..end {
            results.push(self.address(kind, idx)?);
        }
        Ok(results)
    }

    /// Build a BIP380/386 watch-only output descriptor for external receive addresses (`.../0/*`).
    ///
    /// When the `descriptor` feature is enabled, a valid BIP380 `#checksum` is automatically appended.
    pub fn descriptor(&self, kind: AddressKind) -> Result<String, WalletError> {
        self.branch_descriptor(kind, 0)
    }

    /// Build a BIP380/386 watch-only output descriptor for internal change addresses (`.../1/*`).
    ///
    /// When the `descriptor` feature is enabled, a valid BIP380 `#checksum` is automatically appended.
    pub fn change_descriptor(&self, kind: AddressKind) -> Result<String, WalletError> {
        self.branch_descriptor(kind, 1)
    }

    fn branch_descriptor(&self, kind: AddressKind, change: u32) -> Result<String, WalletError> {
        let wrapper = kind
            .descriptor_fn()
            .ok_or_else(|| WalletError::UnsupportedAddressKind(kind.to_string()))?;

        let xpub = self.account_xpub(kind)?;
        let body = match &self.material {
            WalletKeyMaterial::Signing { master, .. } => {
                let fp = encode_hex(&master.fingerprint());
                let purpose = kind.purpose();
                let coin = kind.coin_type(self.network);
                format!(
                    "{}([{}/{}h/{}h/{}h]{}/{}/*)",
                    wrapper, fp, purpose, coin, self.account, xpub, change
                )
            }
            WalletKeyMaterial::WatchOnly { .. } => {
                format!("{}({}/{}/*)", wrapper, xpub, change)
            }
        };

        #[cfg(feature = "descriptor")]
        {
            Ok(crate::descriptor::add_checksum(&body))
        }
        #[cfg(not(feature = "descriptor"))]
        {
            Ok(body)
        }
    }

    /// Sign an arbitrary UTF-8 message using the key at `(kind, 0, index)`.
    ///
    /// - For Bitcoin address kinds (`Legacy`, `SegWit`, `Taproot`), produces a base64 BIP-137 signature.
    /// - For [`AddressKind::Ethereum`], produces a `0x`-prefixed 65-byte EIP-191 `personal_sign` hex signature.
    #[cfg(feature = "signer")]
    pub fn sign_message(
        &self,
        kind: AddressKind,
        index: u32,
        message: &str,
    ) -> Result<String, WalletError> {
        let key = self.private_key_at(kind, 0, index)?;
        match kind {
            AddressKind::Ethereum => {
                let sig = crate::signer::ethereum::sign_ethereum_message(&key, message.as_bytes())
                    .map_err(|e| WalletError::Signing(e.to_string()))?;
                Ok(sig.to_ethereum_hex())
            }
            AddressKind::Legacy | AddressKind::SegWit | AddressKind::Taproot => {
                crate::signer::bitcoin::sign_bitcoin_message(&key, message)
                    .map_err(|e| WalletError::Signing(e.to_string()))
            }
        }
    }

    /// Sign a 32-byte digest with BIP340 Schnorr using the Taproot key at `m/86'/.../account'/0/index`.
    #[cfg(feature = "signer")]
    pub fn sign_schnorr(
        &self,
        index: u32,
        msg_hash: &[u8; 32],
    ) -> Result<crate::signer::SchnorrSignature, WalletError> {
        use crate::signer::SchnorrSigner;
        let key = self.private_key_at(AddressKind::Taproot, 0, index)?;
        key.sign_schnorr(msg_hash)
            .map_err(|e| WalletError::Signing(e.to_string()))
    }

    /// Verify a BIP340 Schnorr signature against the wallet's Taproot x-only public key at `index`.
    ///
    /// Works for both signing and watch-only wallets.
    #[cfg(feature = "signer")]
    pub fn verify_schnorr(
        &self,
        index: u32,
        msg_hash: &[u8; 32],
        signature: &crate::signer::SchnorrSignature,
    ) -> Result<bool, WalletError> {
        use crate::signer::{SchnorrVerifier, XOnlyPublicKey};
        let derived = self.address(AddressKind::Taproot, index)?;
        let compressed = derived.public_key.to_compressed();
        let mut xonly_bytes = [0u8; 32];
        xonly_bytes.copy_from_slice(&compressed[1..33]);
        let xonly = XOnlyPublicKey::from_bytes(xonly_bytes)
            .map_err(|e| WalletError::Signing(e.to_string()))?;
        Ok(xonly.verify_schnorr(signature, msg_hash))
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_address(
    public_key: &PublicKey,
    kind: AddressKind,
    network: WalletNetwork,
) -> Result<String, WalletError> {
    let addr_net: AddressNetwork = network.into();
    match kind {
        AddressKind::Legacy => P2PKHAddress::from_public_key(public_key, addr_net)
            .map(|a| a.to_string())
            .map_err(|e| WalletError::Address(e.to_string())),
        AddressKind::SegWit => P2WPKHAddress::from_public_key(public_key, addr_net)
            .map(|a| a.to_string())
            .map_err(|e| WalletError::Address(e.to_string())),
        AddressKind::Taproot => P2TRAddress::from_public_key(public_key, addr_net)
            .map(|a| a.to_string())
            .map_err(|e| WalletError::Address(e.to_string())),
        AddressKind::Ethereum => EthereumAddress::from_public_key(public_key)
            .map(|a| a.to_checksum_string())
            .map_err(|e| WalletError::Address(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn test_wallet_generate_and_redacted_debug() {
        let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet).unwrap();
        assert!(!wallet.is_watch_only());
        assert_eq!(wallet.network(), WalletNetwork::Mainnet);
        assert_eq!(wallet.account(), 0);

        let phrase = wallet.mnemonic_phrase().unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);

        // Debug must never leak mnemonic or xprv
        let debug_str = format!("{:?}", wallet);
        assert!(!debug_str.contains(&phrase));
        assert!(!debug_str.contains("xprv"));
        assert!(debug_str.contains("Wallet"));
    }

    #[test]
    fn test_wallet_bip84_and_bip86_vectors() {
        let wallet = Wallet::from_mnemonic(TEST_MNEMONIC, "", WalletNetwork::Mainnet).unwrap();

        // BIP84 standard vector for "abandon...about" m/84'/0'/0'/0/0
        let segwit0 = wallet.address(AddressKind::SegWit, 0).unwrap();
        assert_eq!(
            segwit0.address,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(segwit0.path, "m/84'/0'/0'/0/0");

        // BIP86 standard vector for "abandon...about" m/86'/0'/0'/0/0
        let taproot0 = wallet.address(AddressKind::Taproot, 0).unwrap();
        assert_eq!(
            taproot0.address,
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
        assert_eq!(taproot0.path, "m/86'/0'/0'/0/0");

        // Legacy P2PKH m/44'/0'/0'/0/0
        let legacy0 = wallet.address(AddressKind::Legacy, 0).unwrap();
        assert!(legacy0.address.starts_with('1'));
        assert_eq!(legacy0.path, "m/44'/0'/0'/0/0");

        // Ethereum m/44'/60'/0'/0/0
        let eth0 = wallet.address(AddressKind::Ethereum, 0).unwrap();
        assert!(eth0.address.starts_with("0x"));
        assert_eq!(eth0.path, "m/44'/60'/0'/0/0");
    }

    #[test]
    fn test_wallet_watch_only_xpub_matches_signing_wallet() {
        let wallet = Wallet::from_mnemonic(TEST_MNEMONIC, "", WalletNetwork::Mainnet).unwrap();
        let xpub = wallet.account_xpub(AddressKind::SegWit).unwrap();
        let watch = Wallet::from_xpub(&xpub).unwrap();

        assert!(watch.is_watch_only());
        assert_eq!(watch.network(), WalletNetwork::Mainnet);
        assert!(watch.master_xprv().is_err());
        assert!(watch.mnemonic_phrase().is_none());

        let expected = wallet.derive_range(AddressKind::SegWit, 0, 5).unwrap();
        let actual = watch.derive_range(AddressKind::SegWit, 0, 5).unwrap();
        for (e, a) in expected.iter().zip(actual.iter()) {
            assert_eq!(e.address, a.address);
            assert_eq!(e.public_key_hex(), a.public_key_hex());
        }

        // Change address matches too
        assert_eq!(
            wallet
                .change_address(AddressKind::SegWit, 2)
                .unwrap()
                .address,
            watch
                .change_address(AddressKind::SegWit, 2)
                .unwrap()
                .address
        );
    }

    #[test]
    fn test_wallet_from_xprv_and_testnet() {
        let wallet = Wallet::from_mnemonic(TEST_MNEMONIC, "", WalletNetwork::Testnet).unwrap();
        let xprv = wallet.master_xprv().unwrap();
        assert!(xprv.starts_with("tprv"));

        let restored = Wallet::from_xprv(&xprv).unwrap();
        assert_eq!(restored.network(), WalletNetwork::Testnet);
        assert!(!restored.is_watch_only());
        assert!(restored.mnemonic_phrase().is_none());

        let addr = restored.address(AddressKind::SegWit, 0).unwrap();
        assert!(addr.address.starts_with("tb1q"));
        assert_eq!(
            addr.address,
            wallet.address(AddressKind::SegWit, 0).unwrap().address
        );
    }

    #[test]
    fn test_wallet_descriptors() {
        let wallet = Wallet::from_mnemonic(TEST_MNEMONIC, "", WalletNetwork::Mainnet).unwrap();
        let wpkh_desc = wallet.descriptor(AddressKind::SegWit).unwrap();
        assert!(wpkh_desc.starts_with("wpkh(["));
        assert!(wpkh_desc.contains("/84h/0h/0h]xpub"));
        assert!(wpkh_desc.contains("/0/*)"));

        let tr_change = wallet.change_descriptor(AddressKind::Taproot).unwrap();
        assert!(tr_change.starts_with("tr(["));
        assert!(tr_change.contains("/86h/0h/0h]xpub"));
        assert!(tr_change.contains("/1/*)"));

        assert!(wallet.descriptor(AddressKind::Ethereum).is_err());
    }

    #[cfg(feature = "signer")]
    #[test]
    fn test_wallet_sign_message_and_schnorr() {
        let wallet = Wallet::from_mnemonic(TEST_MNEMONIC, "", WalletNetwork::Mainnet).unwrap();

        let btc_sig = wallet
            .sign_message(AddressKind::Legacy, 0, "Hello rustywallet")
            .unwrap();
        let legacy_addr = wallet.address(AddressKind::Legacy, 0).unwrap();
        assert!(crate::signer::bitcoin::verify_bitcoin_message(
            &legacy_addr.address,
            "Hello rustywallet",
            &btc_sig
        )
        .unwrap());

        let eth_sig = wallet
            .sign_message(AddressKind::Ethereum, 0, "Hello Ethereum")
            .unwrap();
        assert!(eth_sig.starts_with("0x"));
        assert_eq!(eth_sig.len(), 132);

        let digest = [0x42u8; 32];
        let schnorr_sig = wallet.sign_schnorr(0, &digest).unwrap();
        assert!(wallet.verify_schnorr(0, &digest, &schnorr_sig).unwrap());

        // Watch-only wallet can verify Schnorr signatures too
        let tr_xpub = wallet.account_xpub(AddressKind::Taproot).unwrap();
        let watch = Wallet::from_xpub(&tr_xpub).unwrap();
        assert!(watch.verify_schnorr(0, &digest, &schnorr_sig).unwrap());
        assert!(watch.sign_schnorr(0, &digest).is_err());
    }
}
