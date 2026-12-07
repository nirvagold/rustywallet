//! Error types for `rustywallet-airgap`.

use thiserror::Error;

/// Unified result type for `rustywallet-airgap`.
pub type Result<T> = std::result::Result<T, AirgapError>;

/// Errors produced by `rustywallet-airgap` modules.
#[derive(Debug, Error)]
pub enum AirgapError {
    /// BBQr protocol framing, encoding, or joining error.
    #[error("BBQr error: {0}")]
    Bbqr(String),

    /// QR code encoding or capacity error.
    #[error("QR code error: {0}")]
    Qr(String),

    /// BIP-329 wallet label parsing or validation error.
    #[error("BIP-329 label error: {0}")]
    Bip329(String),

    /// Encrypted vault key derivation, encryption, or format error.
    #[error("Vault error: {0}")]
    Vault(String),

    /// Vault HMAC authentication failed (wrong password or tampered envelope).
    #[error("Vault authentication failed: wrong password or tampered data")]
    VaultAuthenticationFailed,

    /// Taproot vault policy validation or compilation error.
    #[error("Vault policy error: {0}")]
    Policy(String),

    /// Invalid BIP68 CSV relative timelock sequence value.
    #[error("Invalid BIP68 CSV sequence: {0}")]
    InvalidCsvSequence(String),

    /// Underlying `rustywallet-taproot` error.
    #[error("Taproot error: {0}")]
    Taproot(#[from] rustywallet_taproot::TaprootError),

    /// Underlying `rustywallet-psbt` error.
    #[error("PSBT error: {0}")]
    Psbt(#[from] rustywallet_psbt::PsbtError),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
