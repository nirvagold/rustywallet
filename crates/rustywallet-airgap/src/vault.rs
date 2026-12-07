//! Authenticated encrypted local vault for air-gapped wallet state.
//!
//! Stores wallet descriptors, xpubs, optional encrypted secrets, BIP-329 labels, and custom
//! metadata inside a versioned JSON envelope protected by:
//!
//! 1. **Key Derivation**: `scrypt` (`Params` configurable; strong default `N=2^15, r=8, p=1` +
//!    fast preset for testing) with a fresh 32-byte `OsRng` salt.
//! 2. **Domain-Separated Subkeys**: HKDF-SHA256 (RFC 5869) derives independent 256-bit
//!    encryption (`enc_key`) and authentication (`mac_key`) keys.
//! 3. **Encryption**: Pure-Rust IETF RFC 8439 ChaCha20 stream cipher (zero `unsafe`, ARX
//!    constant-time, 12-byte `OsRng` nonce).
//! 4. **Authentication**: Encrypt-then-MAC `HMAC-SHA256` binding the format version, KDF
//!    parameters, salt, nonce, and ciphertext, verified in constant time via
//!    [`subtle::ConstantTimeEq`] **before** decrypting.
//! 5. **Memory Hygiene**: All derived keys, cipher states, and plaintext buffers use
//!    [`zeroize::Zeroizing`] / [`zeroize::ZeroizeOnDrop`], and [`VaultPayload`] redacts
//!    `secrets` in [`std::fmt::Debug`].

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rustywallet_descriptor::{Descriptor, TaprootDescriptor};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bip329::{LabelRecord, LabelStore};
use crate::error::{AirgapError, Result};

type HmacSha256 = Hmac<Sha256>;

/// Current encrypted vault JSON envelope format version.
pub const VAULT_FORMAT_VERSION: u32 = 1;

/// Cipher suite identifier stored in the vault envelope.
pub const VAULT_CIPHER_ID: &str = "chacha20-hmac-sha256";

/// KDF algorithm identifier stored in the vault envelope.
pub const VAULT_KDF_ALGORITHM: &str = "scrypt";

/// Random salt size in bytes.
pub const SALT_LEN: usize = 32;

/// Random ChaCha20 nonce size in bytes (IETF RFC 8439).
pub const NONCE_LEN: usize = 12;

/// HMAC-SHA256 authentication tag size in bytes.
pub const MAC_LEN: usize = 32;

/// Maximum encrypted vault file size accepted by [`EncryptedVault::load_from_file`] (64 MiB).
pub const MAX_VAULT_FILE_BYTES: u64 = 64 * 1024 * 1024;

const ENC_KEY_INFO: &[u8] = b"rustywallet-airgap-vault-v1-enc";
const MAC_KEY_INFO: &[u8] = b"rustywallet-airgap-vault-v1-mac";
const MAC_TRANSCRIPT_DOMAIN: &[u8] = b"rustywallet-airgap-vault-mac-v1";

const MAX_SCRYPT_LOG_N: u8 = 20;
const MAX_SCRYPT_R: u32 = 64;
const MAX_SCRYPT_P: u32 = 16;

/// Maximum combined `scrypt` RAM (`128 * r * 2^log_n`) allowed when sealing or opening a vault (256 MiB).
pub const MAX_SCRYPT_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Configurable `scrypt` key derivation parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Base-2 logarithm of the CPU/memory cost `N = 2^log_n` (`1..=20`).
    pub log_n: u8,
    /// Block size parameter `r` (`1..=64`).
    pub r: u32,
    /// Parallelization parameter `p` (`1..=16`).
    pub p: u32,
}

impl KdfParams {
    /// Production-strength default (`N = 32768`, `r = 8`, `p = 1`, 32 MiB RAM).
    pub const fn strong() -> Self {
        Self {
            log_n: 15,
            r: 8,
            p: 1,
        }
    }

    /// Fast preset (`N = 1024`, `r = 8`, `p = 1`) intended ONLY for unit/integration tests.
    pub const fn fast_for_testing() -> Self {
        Self {
            log_n: 10,
            r: 8,
            p: 1,
        }
    }

    /// Create custom `scrypt` parameters and validate safe bounds.
    pub fn new(log_n: u8, r: u32, p: u32) -> Result<Self> {
        let params = Self { log_n, r, p };
        params.validate()?;
        Ok(params)
    }

    /// Validate that parameters are within safe, DoS-resistant bounds.
    pub fn validate(&self) -> Result<scrypt::Params> {
        if self.log_n == 0 || self.log_n > MAX_SCRYPT_LOG_N {
            return Err(AirgapError::Vault(format!(
                "invalid scrypt log_n {}: must be in 1..={MAX_SCRYPT_LOG_N}",
                self.log_n
            )));
        }
        if self.r == 0 || self.r > MAX_SCRYPT_R {
            return Err(AirgapError::Vault(format!(
                "invalid scrypt r {}: must be in 1..={MAX_SCRYPT_R}",
                self.r
            )));
        }
        if self.p == 0 || self.p > MAX_SCRYPT_P {
            return Err(AirgapError::Vault(format!(
                "invalid scrypt p {}: must be in 1..={MAX_SCRYPT_P}",
                self.p
            )));
        }
        let memory_bytes = 128u64
            .checked_mul(u64::from(self.r))
            .and_then(|v| v.checked_mul(1u64 << self.log_n))
            .ok_or_else(|| AirgapError::Vault("scrypt memory cost overflow".into()))?;
        if memory_bytes > MAX_SCRYPT_MEMORY_BYTES {
            return Err(AirgapError::Vault(format!(
                "scrypt memory requirement ({memory_bytes} bytes) exceeds maximum allowed {MAX_SCRYPT_MEMORY_BYTES} bytes"
            )));
        }
        scrypt::Params::new(self.log_n, self.r, self.p, 32)
            .map_err(|e| AirgapError::Vault(format!("invalid scrypt parameters: {e}")))
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::strong()
    }
}

/// Decrypted wallet vault payload stored inside [`EncryptedVault`].
///
/// Automatically zeroizes all fields on drop and redacts `secrets` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct VaultPayload {
    /// Human-readable vault or wallet name.
    pub name: String,
    /// Bitcoin network name (e.g. `"mainnet"`, `"testnet"`, `"signet"`, `"regtest"`).
    pub network: String,
    /// Watch-only or spending BIP-380 output descriptors.
    #[serde(default)]
    pub descriptors: Vec<String>,
    /// Account extended public keys (`xpub`, `tpub`, `zpub`, etc.).
    #[serde(default)]
    pub xpubs: Vec<String>,
    /// Optional sensitive secret entries (e.g. mnemonic, passphrase, WIF) — redacted in `Debug`.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Embedded BIP-329 wallet label records.
    #[serde(default)]
    pub labels: Vec<LabelRecord>,
    /// Arbitrary non-secret metadata (e.g. master fingerprint, creation date, notes).
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl VaultPayload {
    /// Create a new empty vault payload for a named wallet on `network`.
    pub fn new(name: impl Into<String>, network: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            network: network.into(),
            descriptors: Vec::new(),
            xpubs: Vec::new(),
            secrets: BTreeMap::new(),
            labels: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    /// Add a descriptor if not already present.
    pub fn add_descriptor(&mut self, descriptor: impl Into<String>) {
        let d = descriptor.into();
        if !self.descriptors.contains(&d) {
            self.descriptors.push(d);
        }
    }

    /// Parse and validate a BIP-380 / BIP-386 output descriptor before adding it to the vault.
    pub fn add_validated_descriptor(&mut self, descriptor: &str) -> Result<()> {
        validate_descriptor_str(descriptor)?;
        self.add_descriptor(descriptor);
        Ok(())
    }

    /// Validate all descriptors currently stored in this vault payload.
    pub fn validate_descriptors(&self) -> Result<()> {
        for desc in &self.descriptors {
            validate_descriptor_str(desc)?;
        }
        Ok(())
    }

    /// Add an extended public key if not already present.
    pub fn add_xpub(&mut self, xpub: impl Into<String>) {
        let x = xpub.into();
        if !self.xpubs.contains(&x) {
            self.xpubs.push(x);
        }
    }

    /// Insert or overwrite a named secret entry (encrypted when sealed, redacted in `Debug`).
    ///
    /// Any previously stored secret under `key` is zeroized before being dropped.
    pub fn insert_secret(&mut self, key: impl Into<String>, value: impl Into<String>) {
        if let Some(mut previous) = self.secrets.insert(key.into(), value.into()) {
            previous.zeroize();
        }
    }

    /// Validate and append/merge a BIP-329 label record into the vault.
    pub fn add_label(&mut self, record: LabelRecord) -> Result<()> {
        record.validate()?;
        let mut store = self.label_store()?;
        store.upsert_merge(record)?;
        self.labels = store.into_records();
        Ok(())
    }

    /// Build a deduplicated [`LabelStore`] from the vault's embedded BIP-329 labels.
    pub fn label_store(&self) -> Result<LabelStore> {
        let mut store = LabelStore::new();
        store.merge_records(self.labels.iter().cloned())?;
        Ok(store)
    }

    /// Replace the vault's embedded labels with the contents of `store`.
    pub fn set_labels_from_store(&mut self, store: &LabelStore) {
        for label in &mut self.labels {
            label.zeroize();
        }
        self.labels = store.records().cloned().collect();
    }
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("name", &self.name)
            .field("network", &self.network)
            .field("descriptors", &self.descriptors)
            .field("xpubs", &self.xpubs)
            .field(
                "secrets",
                &format!("[REDACTED ({} entries)]", self.secrets.len()),
            )
            .field("labels_count", &self.labels.len())
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl Zeroize for VaultPayload {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.network.zeroize();
        for d in &mut self.descriptors {
            d.zeroize();
        }
        self.descriptors.clear();
        for x in &mut self.xpubs {
            x.zeroize();
        }
        self.xpubs.clear();
        while let Some((mut k, mut v)) = self.secrets.pop_first() {
            k.zeroize();
            v.zeroize();
        }
        for l in &mut self.labels {
            l.zeroize();
        }
        self.labels.clear();
        while let Some((mut k, mut v)) = self.metadata.pop_first() {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultPayload {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct KdfEnvelope {
    algorithm: String,
    log_n: u8,
    r: u32,
    p: u32,
}

/// Versioned, authenticated encrypted vault envelope (`format_version: 1`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVault {
    /// Envelope schema version (currently `1`).
    pub format_version: u32,
    /// KDF algorithm and cost parameters.
    kdf: KdfEnvelope,
    /// Cipher suite identifier (`"chacha20-hmac-sha256"`).
    pub cipher: String,
    /// Base64-encoded 32-byte random salt.
    pub salt: String,
    /// Base64-encoded 12-byte random ChaCha20 nonce.
    pub nonce: String,
    /// Base64-encoded ciphertext bytes.
    pub ciphertext: String,
    /// Base64-encoded 32-byte HMAC-SHA256 authentication tag.
    pub mac: String,
}

impl fmt::Debug for EncryptedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVault")
            .field("format_version", &self.format_version)
            .field("kdf", &self.kdf)
            .field("cipher", &self.cipher)
            .field("ciphertext_b64_len", &self.ciphertext.len())
            .field("mac", &"[REDACTED]")
            .finish()
    }
}

impl EncryptedVault {
    /// Encrypt and authenticate `payload` under `password` using [`KdfParams::strong()`].
    pub fn seal_default(payload: &VaultPayload, password: &str) -> Result<Self> {
        Self::seal(payload, password, KdfParams::strong())
    }

    /// Encrypt and authenticate `payload` under `password` with explicit [`KdfParams`].
    pub fn seal(payload: &VaultPayload, password: &str, kdf_params: KdfParams) -> Result<Self> {
        if password.is_empty() {
            return Err(AirgapError::Vault(
                "vault password must not be empty".into(),
            ));
        }
        // Validate embedded BIP-329 labels before encrypting.
        for record in &payload.labels {
            record.validate()?;
        }

        let scrypt_params = kdf_params.validate()?;

        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let subkeys = derive_subkeys(password.as_bytes(), &salt, &scrypt_params)?;

        let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);
        let mut ciphertext = plaintext.to_vec();
        chacha20_apply_keystream(&subkeys.enc_key, &nonce, 1, &mut ciphertext)?;

        let mac = compute_vault_mac(
            &subkeys.mac_key,
            VAULT_FORMAT_VERSION,
            kdf_params,
            &salt,
            &nonce,
            &ciphertext,
        )?;

        Ok(Self {
            format_version: VAULT_FORMAT_VERSION,
            kdf: KdfEnvelope {
                algorithm: VAULT_KDF_ALGORITHM.to_string(),
                log_n: kdf_params.log_n,
                r: kdf_params.r,
                p: kdf_params.p,
            },
            cipher: VAULT_CIPHER_ID.to_string(),
            salt: BASE64.encode(salt),
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(ciphertext),
            mac: BASE64.encode(mac),
        })
    }

    /// Verify the HMAC-SHA256 tag in constant time and decrypt the vault payload.
    ///
    /// Fails with [`AirgapError::VaultAuthenticationFailed`] on wrong password or ANY
    /// tampering of ciphertext, MAC tag, salt, nonce, or KDF parameters.
    pub fn open(&self, password: &str) -> Result<VaultPayload> {
        if self.format_version != VAULT_FORMAT_VERSION {
            return Err(AirgapError::Vault(format!(
                "unsupported vault format_version {} (expected {VAULT_FORMAT_VERSION})",
                self.format_version
            )));
        }
        if self.kdf.algorithm != VAULT_KDF_ALGORITHM {
            return Err(AirgapError::Vault(format!(
                "unsupported vault KDF algorithm '{}'",
                self.kdf.algorithm
            )));
        }
        if self.cipher != VAULT_CIPHER_ID {
            return Err(AirgapError::Vault(format!(
                "unsupported vault cipher '{}'",
                self.cipher
            )));
        }
        if password.is_empty() {
            return Err(AirgapError::VaultAuthenticationFailed);
        }

        let kdf_params = KdfParams {
            log_n: self.kdf.log_n,
            r: self.kdf.r,
            p: self.kdf.p,
        };
        let scrypt_params = kdf_params.validate()?;

        let salt = decode_fixed_b64::<SALT_LEN>(&self.salt, "salt")?;
        let nonce = decode_fixed_b64::<NONCE_LEN>(&self.nonce, "nonce")?;
        let stored_mac = decode_fixed_b64::<MAC_LEN>(&self.mac, "mac")?;
        let ciphertext = BASE64
            .decode(&self.ciphertext)
            .map_err(|e| AirgapError::Vault(format!("invalid base64 ciphertext: {e}")))?;

        let subkeys = derive_subkeys(password.as_bytes(), &salt, &scrypt_params)?;
        let expected_mac = compute_vault_mac(
            &subkeys.mac_key,
            self.format_version,
            kdf_params,
            &salt,
            &nonce,
            &ciphertext,
        )?;

        // Constant-time Encrypt-then-MAC verification BEFORE decrypting.
        if !bool::from(expected_mac.ct_eq(&stored_mac)) {
            return Err(AirgapError::VaultAuthenticationFailed);
        }

        let mut plaintext = Zeroizing::new(ciphertext);
        chacha20_apply_keystream(&subkeys.enc_key, &nonce, 1, &mut plaintext)?;

        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        Ok(payload)
    }

    /// Return the KDF parameters recorded in this envelope.
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            log_n: self.kdf.log_n,
            r: self.kdf.r,
            p: self.kdf.p,
        }
    }

    /// Serialize this encrypted vault envelope as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Deserialize an encrypted vault envelope from JSON.
    pub fn from_json(json: &str) -> Result<Self> {
        let vault: Self = serde_json::from_str(json)?;
        if vault.format_version != VAULT_FORMAT_VERSION {
            return Err(AirgapError::Vault(format!(
                "unsupported vault format_version {} (expected {VAULT_FORMAT_VERSION})",
                vault.format_version
            )));
        }
        Ok(vault)
    }

    /// Atomically persist the encrypted vault to `path` (`write tmp -> fsync -> rename`).
    ///
    /// On Unix systems, the file is created with restrictive `0600` owner-only permissions.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let target = path.as_ref();
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut rand_suffix = [0u8; 8];
        OsRng.fill_bytes(&mut rand_suffix);
        let file_stem = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vault");
        let tmp_name = format!(".{file_stem}.{}.tmp", hex::encode(rand_suffix));
        let tmp_path = parent.join(tmp_name);

        let serialized = self.to_json()?;

        let write_result = (|| -> Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        Ok(())
    }

    /// Load an encrypted vault envelope from `path` with a bounded file-size guard.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let target = path.as_ref();
        let metadata = fs::metadata(target)?;
        if metadata.len() > MAX_VAULT_FILE_BYTES {
            return Err(AirgapError::Vault(format!(
                "vault file exceeds maximum allowed size of {MAX_VAULT_FILE_BYTES} bytes"
            )));
        }
        let content = fs::read_to_string(target)?;
        Self::from_json(&content)
    }
}

fn validate_descriptor_str(descriptor: &str) -> Result<()> {
    let trimmed = descriptor.trim();
    if trimmed.is_empty() {
        return Err(AirgapError::Vault("descriptor must not be empty".into()));
    }
    if trimmed.starts_with("tr(") {
        TaprootDescriptor::parse(trimmed)
            .map(|_| ())
            .map_err(|e| AirgapError::Vault(format!("invalid Taproot descriptor: {e}")))
    } else {
        Descriptor::parse(trimmed)
            .map(|_| ())
            .map_err(|e| AirgapError::Vault(format!("invalid output descriptor: {e}")))
    }
}

fn decode_fixed_b64<const N: usize>(encoded: &str, field: &str) -> Result<[u8; N]> {
    let bytes = BASE64
        .decode(encoded)
        .map_err(|e| AirgapError::Vault(format!("invalid base64 in vault '{field}': {e}")))?;
    if bytes.len() != N {
        return Err(AirgapError::Vault(format!(
            "invalid vault '{field}' length: expected {N} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

struct DerivedSubkeys {
    enc_key: Zeroizing<[u8; 32]>,
    mac_key: Zeroizing<[u8; 32]>,
}

/// Derive independent 32-byte encryption & MAC keys using `scrypt` + HKDF-SHA256 (RFC 5869).
fn derive_subkeys(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &scrypt::Params,
) -> Result<DerivedSubkeys> {
    let mut master = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password, salt, params, &mut master[..])
        .map_err(|e| AirgapError::Vault(format!("scrypt key derivation failed: {e}")))?;

    // HKDF-Extract: PRK = HMAC-SHA256(salt, master)
    let mut extract = HmacSha256::new_from_slice(salt)
        .map_err(|e| AirgapError::Vault(format!("HMAC init error: {e}")))?;
    extract.update(&master[..]);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&extract.finalize().into_bytes());

    let enc_key = hkdf_expand_32(&prk, ENC_KEY_INFO)?;
    let mac_key = hkdf_expand_32(&prk, MAC_KEY_INFO)?;
    Ok(DerivedSubkeys { enc_key, mac_key })
}

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut mac = HmacSha256::new_from_slice(prk)
        .map_err(|e| AirgapError::Vault(format!("HKDF-Expand init error: {e}")))?;
    mac.update(info);
    mac.update(&[0x01]);
    let mut okm = Zeroizing::new([0u8; 32]);
    okm.copy_from_slice(&mac.finalize().into_bytes());
    Ok(okm)
}

fn compute_vault_mac(
    mac_key: &[u8; 32],
    format_version: u32,
    kdf: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<[u8; MAC_LEN]> {
    let mut mac = HmacSha256::new_from_slice(mac_key)
        .map_err(|e| AirgapError::Vault(format!("HMAC init error: {e}")))?;
    mac.update(MAC_TRANSCRIPT_DOMAIN);
    mac.update(&format_version.to_le_bytes());
    mac.update(&[kdf.log_n]);
    mac.update(&kdf.r.to_le_bytes());
    mac.update(&kdf.p.to_le_bytes());
    mac.update(salt);
    mac.update(nonce);
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(ciphertext);

    let mut tag = [0u8; MAC_LEN];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    Ok(tag)
}

// ============================================================================
// Pure-Rust IETF RFC 8439 ChaCha20 Stream Cipher (constant-time ARX, zero unsafe)
// ============================================================================

const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> Zeroizing<[u8; 64]> {
    let mut initial = Zeroizing::new([0u32; 16]);
    initial[0..4].copy_from_slice(&CHACHA20_CONSTANTS);
    for (i, chunk) in key.chunks_exact(4).enumerate() {
        initial[4 + i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    initial[12] = counter;
    for (i, chunk) in nonce.chunks_exact(4).enumerate() {
        initial[13 + i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    let mut working = Zeroizing::new(*initial);
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = Zeroizing::new([0u8; 64]);
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_apply_keystream(
    key: &[u8; 32],
    nonce: &[u8; 12],
    initial_counter: u32,
    buf: &mut [u8],
) -> Result<()> {
    let mut counter = initial_counter;
    for chunk in buf.chunks_mut(64) {
        let block = chacha20_block(key, counter, nonce);
        for (dst, &ks) in chunk.iter_mut().zip(block.iter()) {
            *dst ^= ks;
        }
        if chunk.len() == 64 {
            counter = counter
                .checked_add(1)
                .ok_or_else(|| AirgapError::Vault("ChaCha20 block counter overflow".into()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bip329::RecordType;

    #[test]
    fn rfc8439_section_2_3_2_and_2_4_2_chacha20_vectors() {
        // RFC 8439 Section 2.3.2 Test Vector
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected_block = hex::decode(concat!(
            "10f1e7e4d13b5915500fdd1fa32071c4",
            "c7d1f4c733c068030422aa9ac3d46c4e",
            "d2826446079faa0914c2d705d98b02a2",
            "b5129cd1de164eb9cbd083e8a2503c4e"
        ))
        .unwrap();
        assert_eq!(&block[..], &expected_block[..]);

        // RFC 8439 Section 2.4.2 Encryption Test Vector
        let nonce_242: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = plaintext.to_vec();
        chacha20_apply_keystream(&key, &nonce_242, 1, &mut buf).unwrap();
        let expected_ct = hex::decode(concat!(
            "6e2e359a2568f98041ba0728dd0d6981",
            "e97e7aec1d4360c20a27afccfd9fae0b",
            "f91b65c5524733ab8f593dabcd62b357",
            "1639d624e65152ab8f530c359f0861d8",
            "07ca0dbf500d6a6156a38e088a22b65e",
            "52bc514d16ccf806818ce91ab7793736",
            "5af90bbf74a35be6b40b8eedf2785e42",
            "874d"
        ))
        .unwrap();
        assert_eq!(buf, expected_ct);

        // Decrypt back
        chacha20_apply_keystream(&key, &nonce_242, 1, &mut buf).unwrap();
        assert_eq!(&buf[..], &plaintext[..]);
    }

    fn sample_payload() -> VaultPayload {
        let mut payload = VaultPayload::new("Coldcard Treasury", "mainnet");
        payload.add_descriptor(
            "tr([d34db33f/86'/0'/0']xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)",
        );
        payload.add_xpub(
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        );
        payload.insert_secret("backup_seed", "abandon abandon abandon about");
        payload
            .add_label(
                LabelRecord::new(RecordType::Output, "deadbeef:0")
                    .with_label("Cold Vault UTXO")
                    .with_spendable(true),
            )
            .unwrap();
        payload
            .metadata
            .insert("fingerprint".into(), "d34db33f".into());
        payload
    }

    #[test]
    fn seal_open_roundtrip_and_debug_redaction() {
        let payload = sample_payload();
        let debug_str = format!("{payload:?}");
        assert!(
            !debug_str.contains("abandon"),
            "Debug must redact secret values"
        );
        assert!(debug_str.contains("REDACTED"));

        let vault = EncryptedVault::seal(
            &payload,
            "correct-horse-battery",
            KdfParams::fast_for_testing(),
        )
        .expect("seal vault");
        assert_eq!(vault.format_version, VAULT_FORMAT_VERSION);

        let vault_debug = format!("{vault:?}");
        assert!(vault_debug.contains("REDACTED"));

        let json = vault.to_json().expect("serialize vault");
        assert!(!json.contains("abandon"));
        assert!(!json.contains("Coldcard Treasury"));

        let parsed = EncryptedVault::from_json(&json).expect("parse vault");
        let decrypted = parsed.open("correct-horse-battery").expect("open vault");
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn wrong_password_and_tampering_all_fail_cleanly() {
        let payload = sample_payload();
        let password = "ultra-strong-passphrase";
        let vault =
            EncryptedVault::seal(&payload, password, KdfParams::fast_for_testing()).expect("seal");

        // 1. Wrong password
        assert!(matches!(
            vault.open("wrong-passphrase"),
            Err(AirgapError::VaultAuthenticationFailed)
        ));
        assert!(matches!(
            vault.open(""),
            Err(AirgapError::VaultAuthenticationFailed)
        ));

        // 2. Tampered ciphertext (single bit flip)
        let mut bad_ct = vault.clone();
        let mut ct_bytes = BASE64.decode(&bad_ct.ciphertext).unwrap();
        ct_bytes[0] ^= 0x01;
        bad_ct.ciphertext = BASE64.encode(ct_bytes);
        assert!(matches!(
            bad_ct.open(password),
            Err(AirgapError::VaultAuthenticationFailed)
        ));

        // 3. Tampered MAC tag (single bit flip)
        let mut bad_mac = vault.clone();
        let mut mac_bytes = BASE64.decode(&bad_mac.mac).unwrap();
        mac_bytes[15] ^= 0x80;
        bad_mac.mac = BASE64.encode(mac_bytes);
        assert!(matches!(
            bad_mac.open(password),
            Err(AirgapError::VaultAuthenticationFailed)
        ));

        // 4. Tampered salt (single bit flip)
        let mut bad_salt = vault.clone();
        let mut salt_bytes = BASE64.decode(&bad_salt.salt).unwrap();
        salt_bytes[3] ^= 0x04;
        bad_salt.salt = BASE64.encode(salt_bytes);
        assert!(matches!(
            bad_salt.open(password),
            Err(AirgapError::VaultAuthenticationFailed)
        ));

        // 5. Tampered nonce (single bit flip)
        let mut bad_nonce = vault.clone();
        let mut nonce_bytes = BASE64.decode(&bad_nonce.nonce).unwrap();
        nonce_bytes[0] ^= 0x10;
        bad_nonce.nonce = BASE64.encode(nonce_bytes);
        assert!(matches!(
            bad_nonce.open(password),
            Err(AirgapError::VaultAuthenticationFailed)
        ));

        // 6. Tampered KDF parameter (MAC binds KDF params!)
        let mut bad_kdf = vault.clone();
        bad_kdf.kdf.log_n = 9;
        assert!(matches!(
            bad_kdf.open(password),
            Err(AirgapError::VaultAuthenticationFailed)
        ));

        // 7. Unsupported format version
        let mut bad_ver = vault.clone();
        bad_ver.format_version = 99;
        assert!(bad_ver.open(password).is_err());

        // 8. Empty password rejected on seal
        assert!(EncryptedVault::seal(&payload, "", KdfParams::fast_for_testing()).is_err());

        // 9. OOM DoS scrypt parameter combination (log_n=20, r=64, p=16 -> 8 GiB) rejected before KDF
        assert!(KdfParams::new(20, 64, 16).is_err());
        let mut oom_vault = vault.clone();
        oom_vault.kdf.log_n = 20;
        oom_vault.kdf.r = 64;
        oom_vault.kdf.p = 16;
        assert!(matches!(
            oom_vault.open(password),
            Err(AirgapError::Vault(msg)) if msg.contains("exceeds maximum allowed")
        ));
    }

    #[test]
    fn atomic_file_save_and_load_roundtrip() {
        let payload = sample_payload();
        let vault = EncryptedVault::seal(&payload, "disk-secret", KdfParams::fast_for_testing())
            .expect("seal");

        let mut dir = std::env::temp_dir();
        let mut suffix = [0u8; 8];
        OsRng.fill_bytes(&mut suffix);
        dir.push(format!(
            "rustywallet-airgap-vault-test-{}",
            hex::encode(suffix)
        ));
        let file_path = dir.join("wallet.vault.json");

        vault.save_to_file(&file_path).expect("atomic save");
        assert!(file_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vault file must be 0600 on Unix");
        }

        let loaded = EncryptedVault::load_from_file(&file_path).expect("load");
        let opened = loaded.open("disk-secret").expect("open");
        assert_eq!(opened, payload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validated_descriptor_helper() {
        let mut payload = VaultPayload::new("Descriptors", "mainnet");
        payload
            .add_validated_descriptor(
                "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
            )
            .expect("valid wpkh");
        payload
            .add_validated_descriptor(
                "tr(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
            )
            .expect("valid tr");
        assert!(payload.validate_descriptors().is_ok());
        assert!(payload
            .add_validated_descriptor("not_a_descriptor()")
            .is_err());
        assert!(payload.add_validated_descriptor("").is_err());
    }
}
