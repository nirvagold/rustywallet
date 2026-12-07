//! Unified network type bridging all `rustywallet-*` sub-crates.
//!
//! Individual sub-crates define their own lightweight `Network` enums so they can
//! be used standalone without pulling in each other. [`WalletNetwork`] unifies
//! them with zero-cost `From`/`Into` conversions across every enabled feature.

use std::fmt;
use std::str::FromStr;

/// Unified Bitcoin network selector across the `rustywallet` SDK.
///
/// Implements `From`/`Into` conversions for every enabled sub-crate's `Network`
/// enum (`keys`, `address`, `hd`, `taproot`, `silent`, `multisig`, `export`, `mcp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WalletNetwork {
    /// Bitcoin Mainnet (`bc1...`, `1...`, `xprv`/`xpub`).
    #[default]
    Mainnet,
    /// Bitcoin Testnet / Testnet4 / Signet (`tb1...`, `m`/`n...`, `tprv`/`tpub`).
    Testnet,
}

impl WalletNetwork {
    /// BIP44/49/84/86 coin type (`0` for Mainnet, `1` for Testnet).
    #[inline]
    pub const fn coin_type(self) -> u32 {
        match self {
            WalletNetwork::Mainnet => 0,
            WalletNetwork::Testnet => 1,
        }
    }

    /// Returns `true` if this is Bitcoin Mainnet.
    #[inline]
    pub const fn is_mainnet(self) -> bool {
        matches!(self, WalletNetwork::Mainnet)
    }

    /// Returns `true` if this is Bitcoin Testnet.
    #[inline]
    pub const fn is_testnet(self) -> bool {
        matches!(self, WalletNetwork::Testnet)
    }

    /// Canonical lowercase string identifier (`"mainnet"` or `"testnet"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            WalletNetwork::Mainnet => "mainnet",
            WalletNetwork::Testnet => "testnet",
        }
    }
}

impl fmt::Display for WalletNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`WalletNetwork`] from a string fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unsupported network '{0}' (expected 'mainnet' or 'testnet')")]
pub struct ParseNetworkError(pub String);

impl FromStr for WalletNetwork {
    type Err = ParseNetworkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "main" | "bitcoin" | "btc" => Ok(WalletNetwork::Mainnet),
            "testnet" | "test" | "testnet3" | "testnet4" | "signet" | "regtest" => {
                Ok(WalletNetwork::Testnet)
            }
            _ => Err(ParseNetworkError(s.to_string())),
        }
    }
}

// ---- Conversions for `rustywallet-keys` ----

#[cfg(feature = "keys")]
impl From<WalletNetwork> for crate::keys::network::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "keys")]
impl From<crate::keys::network::Network> for WalletNetwork {
    #[inline]
    fn from(n: crate::keys::network::Network) -> Self {
        match n {
            crate::keys::network::Network::Mainnet => WalletNetwork::Mainnet,
            crate::keys::network::Network::Testnet => WalletNetwork::Testnet,
        }
    }
}

// ---- Conversions for `rustywallet-hd` ----

#[cfg(feature = "hd")]
impl From<WalletNetwork> for crate::hd::network::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "hd")]
impl From<crate::hd::network::Network> for WalletNetwork {
    #[inline]
    fn from(n: crate::hd::network::Network) -> Self {
        match n {
            crate::hd::network::Network::Mainnet => WalletNetwork::Mainnet,
            crate::hd::network::Network::Testnet => WalletNetwork::Testnet,
        }
    }
}

// ---- Conversions for `rustywallet-address` ----

#[cfg(feature = "address")]
impl From<WalletNetwork> for crate::address::network::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::BitcoinMainnet,
            WalletNetwork::Testnet => Self::BitcoinTestnet,
        }
    }
}

#[cfg(feature = "address")]
impl TryFrom<crate::address::network::Network> for WalletNetwork {
    type Error = ParseNetworkError;

    #[inline]
    fn try_from(n: crate::address::network::Network) -> Result<Self, Self::Error> {
        match n {
            crate::address::network::Network::BitcoinMainnet => Ok(WalletNetwork::Mainnet),
            crate::address::network::Network::BitcoinTestnet => Ok(WalletNetwork::Testnet),
            crate::address::network::Network::Ethereum => {
                Err(ParseNetworkError("ethereum".to_string()))
            }
        }
    }
}

// ---- Conversions for `rustywallet-taproot` ----

#[cfg(feature = "taproot")]
impl From<WalletNetwork> for crate::taproot::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "taproot")]
impl From<crate::taproot::Network> for WalletNetwork {
    #[inline]
    fn from(n: crate::taproot::Network) -> Self {
        match n {
            crate::taproot::Network::Mainnet => WalletNetwork::Mainnet,
            crate::taproot::Network::Testnet
            | crate::taproot::Network::Signet
            | crate::taproot::Network::Regtest => WalletNetwork::Testnet,
        }
    }
}

// ---- Conversions for `rustywallet-silent` ----

#[cfg(feature = "silent")]
impl From<WalletNetwork> for crate::silent::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "silent")]
impl From<crate::silent::Network> for WalletNetwork {
    #[inline]
    fn from(n: crate::silent::Network) -> Self {
        match n {
            crate::silent::Network::Mainnet => WalletNetwork::Mainnet,
            crate::silent::Network::Testnet => WalletNetwork::Testnet,
        }
    }
}

// ---- Conversions for `rustywallet-multisig` ----

#[cfg(feature = "multisig")]
impl From<WalletNetwork> for crate::multisig::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "multisig")]
impl From<crate::multisig::Network> for WalletNetwork {
    #[inline]
    fn from(n: crate::multisig::Network) -> Self {
        match n {
            crate::multisig::Network::Mainnet => WalletNetwork::Mainnet,
            crate::multisig::Network::Testnet => WalletNetwork::Testnet,
        }
    }
}

// ---- Conversions for `rustywallet-export` ----

#[cfg(feature = "export")]
impl From<WalletNetwork> for crate::export::Network {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "export")]
impl From<crate::export::Network> for WalletNetwork {
    #[inline]
    fn from(n: crate::export::Network) -> Self {
        match n {
            crate::export::Network::Mainnet => WalletNetwork::Mainnet,
            crate::export::Network::Testnet => WalletNetwork::Testnet,
        }
    }
}

// ---- Conversions for `rustywallet-mcp` ----

#[cfg(feature = "mcp")]
impl From<WalletNetwork> for crate::mcp::BitcoinNetworkKind {
    #[inline]
    fn from(n: WalletNetwork) -> Self {
        match n {
            WalletNetwork::Mainnet => Self::Mainnet,
            WalletNetwork::Testnet => Self::Testnet,
        }
    }
}

#[cfg(feature = "mcp")]
impl From<crate::mcp::BitcoinNetworkKind> for WalletNetwork {
    #[inline]
    fn from(n: crate::mcp::BitcoinNetworkKind) -> Self {
        match n {
            crate::mcp::BitcoinNetworkKind::Mainnet => WalletNetwork::Mainnet,
            crate::mcp::BitcoinNetworkKind::Testnet
            | crate::mcp::BitcoinNetworkKind::Signet
            | crate::mcp::BitcoinNetworkKind::Regtest => WalletNetwork::Testnet,
        }
    }
}
