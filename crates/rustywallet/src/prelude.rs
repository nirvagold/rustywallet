//! Common imports for `rustywallet`.
//!
//! Re-exports the most frequently used types across every enabled feature without
//! name collisions, so `use rustywallet::prelude::*;` compiles cleanly under any
//! feature combination (including `--all-features` and `--no-default-features`).
//!
//! # Example
//!
//! ```rust
//! use rustywallet::prelude::*;
//! # #[cfg(feature = "keys")]
//! # {
//! let key = PrivateKey::random();
//! let pubkey = key.public_key();
//! assert_eq!(pubkey.to_compressed().len(), 33);
//! # }
//! ```

// Unified network (always available)
pub use crate::network::{ParseNetworkError, WalletNetwork};

// Unified high-level Wallet facade
#[cfg(all(
    feature = "keys",
    feature = "address",
    feature = "mnemonic",
    feature = "hd"
))]
pub use crate::wallet::{AddressKind, DerivedAddress, Wallet, WalletError};

// Keys
#[cfg(feature = "keys")]
pub use crate::keys::network::Network;
#[cfg(feature = "keys")]
pub use crate::keys::private_key::PrivateKey;
#[cfg(feature = "keys")]
pub use crate::keys::public_key::{PublicKey, PublicKeyFormat};

// Address
#[cfg(feature = "address")]
pub use crate::address::bitcoin::{
    BitcoinAddress, BitcoinAddressType, P2PKHAddress, P2TRAddress, P2WPKHAddress,
};
#[cfg(feature = "address")]
pub use crate::address::ethereum::EthereumAddress;
#[cfg(feature = "address")]
pub use crate::address::network::Network as AddressNetwork;
#[cfg(feature = "address")]
pub use crate::address::Address;

// Mnemonic
#[cfg(feature = "mnemonic")]
pub use crate::mnemonic::{Language, Mnemonic, Seed, WordCount};

// HD
#[cfg(feature = "hd")]
pub use crate::hd::extended_key::{ExtendedPrivateKey, ExtendedPublicKey};
#[cfg(feature = "hd")]
pub use crate::hd::network::Network as HdNetwork;
#[cfg(feature = "hd")]
pub use crate::hd::path::{DerivationPath, DerivationPathBuilder};
#[cfg(feature = "hd")]
pub use crate::hd::{Bip85, Slip39};

// Signer
#[cfg(feature = "signer")]
pub use crate::signer::signature::{RecoverableSignature, Signature};
#[cfg(feature = "signer")]
pub use crate::signer::{
    recover_public_key, sign, sign_recoverable, sign_schnorr, verify, verify_schnorr,
    SchnorrSigner, SchnorrVerifier,
};

// Taproot
#[cfg(feature = "taproot")]
pub use crate::taproot::{
    ControlBlock, SchnorrSignature, TapLeaf, TapTree, TapTreeBuilder, TaprootOutput,
    TaprootSighashType, XOnlyPublicKey,
};

// Transaction
#[cfg(feature = "tx")]
pub use crate::tx::{
    estimate_fee, estimate_vsize, BatchBuilder, CpfpBuilder, RbfBuilder, Transaction, TxBuilder,
    TxInput, TxOutput, UnsignedTx, Utxo,
};

// PSBT
#[cfg(feature = "psbt")]
pub use crate::psbt::{Psbt, PsbtError, PsbtSighashType};

// Descriptor
#[cfg(feature = "descriptor")]
pub use crate::descriptor::{
    add_checksum as descriptor_add_checksum, derive_address, derive_addresses, Descriptor,
    TaprootDescriptor,
};

// MuSig2
#[cfg(feature = "musig")]
pub use crate::musig::{AggregatedNonce, KeyAggContext, PublicNonce, SecretNonce, SigningSession};

// FROST
#[cfg(feature = "frost")]
pub use crate::frost::dkg::DkgParticipant;
#[cfg(feature = "frost")]
pub use crate::frost::identifier::Identifier as FrostIdentifier;
#[cfg(feature = "frost")]
pub use crate::frost::keys::{
    KeyPackage as FrostKeyPackage, PublicKeyPackage as FrostPublicKeyPackage,
};

// Multisig
#[cfg(feature = "multisig")]
pub use crate::multisig::{combine_shares, split_secret, MultisigConfig, MultisigWallet};

// Silent Payments
#[cfg(feature = "silent")]
pub use crate::silent::{SilentPaymentAddress, SilentPaymentOutput, SilentPaymentScanner};

// Lightning
#[cfg(feature = "lightning")]
pub use crate::lightning::{
    Bolt11Invoice, Bolt12Offer, NodeIdentity, PaymentHash, PaymentPreimage,
};

// CoinJoin & PayJoin
#[cfg(feature = "coinjoin")]
pub use crate::coinjoin::{CoinJoinBuilder, CoinJoinSession, PayJoinReceiver, PayJoinSender};

// Import
#[cfg(feature = "import")]
pub use crate::import::{
    detect_format, import_any, import_bip38, import_wif, ImportFormat, ImportResult,
};

// Export
#[cfg(feature = "export")]
pub use crate::export::{
    export_bip38, export_descriptor, export_json, export_wif, to_bip21_uri, to_paper_wallet,
    PaperWallet,
};

// Batch
#[cfg(feature = "batch")]
pub use crate::batch::{
    BatchAddressGenerator, BatchConfig, BatchGenerator, FastKeyGenerator, KeyScanner,
};

// Vanity
#[cfg(feature = "vanity")]
pub use crate::vanity::{DifficultyEstimate, VanityGenerator, VanityResult};

// Bloom
#[cfg(feature = "bloom")]
pub use crate::bloom::{BloomFilter, CountingBloomFilter};

// Electrum
#[cfg(feature = "electrum")]
pub use crate::electrum::{
    Balance as ElectrumBalance, ClientConfig as ElectrumClientConfig, ElectrumClient,
};

// Mempool
#[cfg(feature = "mempool")]
pub use crate::mempool::{AddressInfo as MempoolAddressInfo, FeeEstimates, MempoolClient};

// Balance checker
#[cfg(feature = "checker")]
pub use crate::checker::{check_btc_balance, check_eth_balance, BitcoinBalance, EthereumBalance};

// Wallet recovery
#[cfg(feature = "recovery")]
pub use crate::recovery::{
    ElectrumBackend, ParallelRecoveryScanner, RecoveryConfig, RecoveryResult, RecoveryScanner,
    ScanPath,
};

// Air-gapped custody, BBQr QR, BIP-329 labels, encrypted vaults & Taproot vault policies
#[cfg(feature = "airgap")]
pub use crate::airgap::{
    export_jsonl, parse_jsonl, split_bbqr, split_psbt, try_join, AirgapError, BbqrHeader,
    BbqrJoiner, BbqrPayload, CompiledLeaf, EcLevel, Encoding as BbqrEncoding, EncryptedVault,
    FileType as BbqrFileType, JoinStatus, KdfParams, LabelRecord, LabelStore, QrCode, QrMode,
    RecordType, SplitOptions, TaprootSpendInfo, VaultPayload, VaultPolicy,
};

// Non-custodial Bitcoin MCP server & spending policy engine
#[cfg(feature = "mcp")]
pub use crate::mcp::{
    run_stdio as run_mcp_stdio, BitcoinNetworkKind, McpError, McpServer, PolicyDecision,
    PolicyEngine, PolicyEvaluationReport, ProposedOutput, ProposedSpend, SpendingPolicy,
};
