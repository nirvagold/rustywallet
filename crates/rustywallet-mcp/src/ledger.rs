//! Persistent, cross-process-safe rolling 24-hour spend ledger for `rustywallet-mcp`.
//!
//! ## Design & Security Properties
//!
//! - **Versioned JSON schema** (`version = 1`) with strict deserialization (`deny_unknown_fields`).
//! - **Fail closed**: missing/unreadable/corrupt/oversized/symlinked/wrong-version ledger files
//!   refuse to load unless the operator explicitly resets the ledger (`reset_ledger = true`).
//! - **Clock-skew safe**: entries dated in the future (`timestamp_unix > now_unix`) are retained
//!   and counted toward the rolling 24-hour budget so backward clock jumps cannot reset limits.
//! - **Atomic writes**: serialized to a unique temporary file in the same directory with `0600`
//!   permissions on Unix, `sync_all()`ed, and atomically renamed into place (followed by a
//!   best-effort parent-directory `sync_all()` on Unix).
//! - **Cross-process exclusive locking**: uses `OpenOptions::create_new` on `<state_file>.lock`
//!   (MSRV 1.85 compatible, `#![forbid(unsafe_code)]`) with PID liveness inspection (on Linux
//!   via `/proc`) and configurable stale-lock timeout + serialized `.reclaim` cleanup.

use crate::error::McpError;
use crate::policy::{SpendRecord, ROLLING_WINDOW_SECS};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Current on-disk JSON schema version for the spend ledger.
pub const LEDGER_SCHEMA_VERSION: u32 = 1;

/// Maximum ledger file size accepted on load or written on save (4 MiB).
pub const MAX_LEDGER_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of spend records retained in a single ledger file.
pub const MAX_LEDGER_ENTRIES: usize = 50_000;

/// Environment variable overriding the persistent ledger file path.
pub const ENV_STATE_FILE: &str = "RUSTYWALLET_MCP_STATE";

/// Default maximum time to wait for the cross-process lockfile before failing closed.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Default age after which an unowned or stuck lockfile is reclaimed as stale.
pub const DEFAULT_STALE_LOCK_AFTER: Duration = Duration::from_secs(30);

/// Prominent warning surfaced in server instructions, resources, tools, and stderr when
/// running in ephemeral (in-memory only) mode.
pub const EPHEMERAL_LEDGER_WARNING: &str = "WARNING: Running in EPHEMERAL LEDGER mode (--ephemeral-ledger). \
     Rolling 24h spend tracking is IN-MEMORY ONLY and resets on every server restart or across concurrent \
     instances. Do NOT rely on ephemeral mode for production or unattended spend budgets.";

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Persistence mode of the rolling 24-hour spend ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerMode {
    /// Spend entries are persisted atomically to a versioned JSON file with lockfile coordination.
    Persistent,
    /// Spend entries live in memory only and reset on restart (explicit opt-out).
    Ephemeral,
}

impl fmt::Display for LedgerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerMode::Persistent => write!(f, "persistent"),
            LedgerMode::Ephemeral => write!(f, "ephemeral"),
        }
    }
}

/// Configuration controlling how [`crate::PolicyEngine`] stores its rolling 24-hour spend ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerConfig {
    /// Persistence mode (`Persistent` or `Ephemeral`).
    pub mode: LedgerMode,
    /// Path to the persistent ledger JSON file (`Some` when `Persistent`, `None` when `Ephemeral`).
    pub state_file: Option<PathBuf>,
    /// When `true`, explicitly overwrite/reinitialize the ledger file on startup (required to
    /// recover from a corrupt or unreadable ledger file).
    pub reset_ledger: bool,
    /// Maximum wait duration when acquiring the exclusive cross-process lockfile.
    pub lock_timeout: Duration,
    /// Age threshold after which a lockfile is treated as stale and reclaimed.
    pub stale_lock_after: Duration,
}

impl LedgerConfig {
    /// Build a persistent configuration pointing at an explicit ledger file path.
    pub fn persistent(path: impl Into<PathBuf>) -> Self {
        Self {
            mode: LedgerMode::Persistent,
            state_file: Some(path.into()),
            reset_ledger: false,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            stale_lock_after: DEFAULT_STALE_LOCK_AFTER,
        }
    }

    /// Build a persistent configuration using the default platform state path:
    /// `$XDG_STATE_HOME/rustywallet/mcp-ledger.json` (falling back to
    /// `~/.local/state/rustywallet/mcp-ledger.json` on Unix or
    /// `%LOCALAPPDATA%\rustywallet\mcp-ledger.json` on Windows).
    pub fn default_persistent() -> Result<Self, McpError> {
        let path = default_ledger_path()?;
        Ok(Self::persistent(path))
    }

    /// Build a persistent configuration honoring `RUSTYWALLET_MCP_STATE`, falling back to
    /// [`default_ledger_path`].
    pub fn from_env() -> Result<Self, McpError> {
        let path = resolve_ledger_path_from_env(None)?;
        Ok(Self::persistent(path))
    }

    /// Build an explicit opt-out ephemeral (in-memory only) ledger configuration.
    pub fn ephemeral() -> Self {
        Self {
            mode: LedgerMode::Ephemeral,
            state_file: None,
            reset_ledger: false,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            stale_lock_after: DEFAULT_STALE_LOCK_AFTER,
        }
    }

    /// Enable or disable explicit ledger reset on startup.
    pub fn with_reset_ledger(mut self, reset: bool) -> Self {
        self.reset_ledger = reset;
        self
    }

    /// Override the maximum time spent waiting for the exclusive lockfile.
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Override the stale-lock reclamation age threshold.
    pub fn with_stale_lock_after(mut self, stale_after: Duration) -> Self {
        self.stale_lock_after = stale_after;
        self
    }
}

/// Resolve the default persistent ledger path from platform environment variables.
///
/// - Unix/macOS: `$XDG_STATE_HOME/rustywallet/mcp-ledger.json`, falling back to
///   `$HOME/.local/state/rustywallet/mcp-ledger.json`.
/// - Windows: `$XDG_STATE_HOME/rustywallet/mcp-ledger.json`, falling back to
///   `%LOCALAPPDATA%\rustywallet\mcp-ledger.json`, then `%USERPROFILE%\.local\state\rustywallet\mcp-ledger.json`.
pub fn default_ledger_path() -> Result<PathBuf, McpError> {
    default_ledger_path_with(|key| std::env::var_os(key))
}

/// Resolve the persistent ledger path with precedence:
/// 1. Explicit `cli_state_file` (`--state-file`)
/// 2. `RUSTYWALLET_MCP_STATE` environment variable
/// 3. [`default_ledger_path`]
pub fn resolve_ledger_path_from_env(cli_state_file: Option<&Path>) -> Result<PathBuf, McpError> {
    resolve_ledger_path_with(cli_state_file, |key| std::env::var_os(key))
}

pub(crate) fn resolve_ledger_path_with<F>(
    cli_state_file: Option<&Path>,
    mut get_env: F,
) -> Result<PathBuf, McpError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    if let Some(p) = cli_state_file {
        validate_ledger_path(p)?;
        return Ok(p.to_path_buf());
    }
    if let Some(env_path) = get_env(ENV_STATE_FILE) {
        if !env_path.is_empty() {
            let p = PathBuf::from(env_path);
            validate_ledger_path(&p)?;
            return Ok(p);
        }
    }
    default_ledger_path_with(get_env)
}

pub(crate) fn default_ledger_path_with<F>(mut get_env: F) -> Result<PathBuf, McpError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    if let Some(xdg) = get_env("XDG_STATE_HOME") {
        if !xdg.is_empty() {
            let base = PathBuf::from(xdg);
            if base.is_absolute() {
                return Ok(base.join("rustywallet").join("mcp-ledger.json"));
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = get_env("LOCALAPPDATA") {
            if !local_app_data.is_empty() {
                return Ok(PathBuf::from(local_app_data)
                    .join("rustywallet")
                    .join("mcp-ledger.json"));
            }
        }
        if let Some(profile) = get_env("USERPROFILE") {
            if !profile.is_empty() {
                return Ok(PathBuf::from(profile)
                    .join(".local")
                    .join("state")
                    .join("rustywallet")
                    .join("mcp-ledger.json"));
            }
        }
        Err(McpError::Internal(
            "Cannot determine default spend ledger path: set RUSTYWALLET_MCP_STATE, \
             XDG_STATE_HOME, or LOCALAPPDATA (or pass --state-file)"
                .to_string(),
        ))
    }

    #[cfg(not(windows))]
    {
        if let Some(home) = get_env("HOME") {
            if !home.is_empty() {
                return Ok(PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("rustywallet")
                    .join("mcp-ledger.json"));
            }
        }
        Err(McpError::Internal(
            "Cannot determine default spend ledger path: neither XDG_STATE_HOME nor HOME is set \
             (pass --state-file or set RUSTYWALLET_MCP_STATE)"
                .to_string(),
        ))
    }
}

fn validate_ledger_path(path: &Path) -> Result<(), McpError> {
    if path.as_os_str().is_empty() {
        return Err(McpError::InvalidParams(
            "Spend ledger state file path must not be empty".to_string(),
        ));
    }
    if path.file_name().is_none() {
        return Err(McpError::InvalidParams(format!(
            "Spend ledger state file path '{}' must point to a file, not a directory",
            path.display()
        )));
    }
    Ok(())
}

/// On-disk versioned JSON format for the spend ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedLedgerDoc {
    version: u32,
    updated_at_unix: u64,
    entries: Vec<PersistedSpendEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSpendEntry {
    timestamp_unix: u64,
    amount_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
}

impl From<&SpendRecord> for PersistedSpendEntry {
    fn from(r: &SpendRecord) -> Self {
        Self {
            timestamp_unix: r.timestamp_unix,
            amount_sats: r.amount_sats,
            reference: r.reference.clone(),
        }
    }
}

impl From<PersistedSpendEntry> for SpendRecord {
    fn from(e: PersistedSpendEntry) -> Self {
        Self {
            timestamp_unix: e.timestamp_unix,
            amount_sats: e.amount_sats,
            reference: e.reference,
        }
    }
}

/// Lockfile metadata serialized into `<state_file>.lock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LockMetadata {
    pid: u32,
    created_at_unix: u64,
    nonce: u64,
}

/// Prune entries strictly older than `now_unix - ROLLING_WINDOW_SECS`.
///
/// Future-dated entries (`timestamp_unix > now_unix`) are intentionally **retained** so backward
/// clock skew can never erase or bypass recorded spends.
pub(crate) fn prune_entries(entries: &mut Vec<SpendRecord>, now_unix: u64) -> usize {
    let cutoff = now_unix.saturating_sub(ROLLING_WINDOW_SECS);
    let before = entries.len();
    entries.retain(|rec| rec.timestamp_unix >= cutoff);
    before.saturating_sub(entries.len())
}

/// Compute total satoshis spent within the trailing 24-hour window ending at `now_unix`.
///
/// Future-dated entries (`timestamp_unix > now_unix`) still count (fail-closed on clock skew).
pub(crate) fn sum_entries_24h(entries: &[SpendRecord], now_unix: u64) -> u64 {
    let cutoff = now_unix.saturating_sub(ROLLING_WINDOW_SECS);
    entries
        .iter()
        .filter(|rec| rec.timestamp_unix >= cutoff)
        .fold(0u64, |acc, rec| acc.saturating_add(rec.amount_sats))
}

/// Persistent file-backed spend ledger handle with cross-process lockfile coordination.
#[derive(Debug, Clone)]
pub(crate) struct PersistentLedger {
    path: PathBuf,
    lock_timeout: Duration,
    stale_lock_after: Duration,
}

impl PersistentLedger {
    /// Open (or initialize/reset) the persistent ledger at startup and return its pruned entries.
    ///
    /// Fails closed if the existing file is unreadable, corrupt, oversized, a symlink/directory,
    /// or has an unsupported schema version — unless `config.reset_ledger` is `true`.
    pub(crate) fn open(
        config: &LedgerConfig,
        now_unix: u64,
    ) -> Result<(Self, Vec<SpendRecord>), McpError> {
        let path = config.state_file.clone().ok_or_else(|| {
            McpError::Internal(
                "Persistent ledger configuration is missing state_file path".to_string(),
            )
        })?;
        validate_ledger_path(&path)?;
        ensure_parent_dir(&path)?;

        let handle = Self {
            path,
            lock_timeout: config.lock_timeout,
            stale_lock_after: config.stale_lock_after,
        };

        let _guard = handle.acquire_lock()?;

        // Refuse symlink or directory even when resetting.
        reject_symlink_or_dir(&handle.path)?;

        if config.reset_ledger {
            let empty: Vec<SpendRecord> = Vec::new();
            write_ledger_atomic(&handle.path, &empty, now_unix)?;
            return Ok((handle, empty));
        }

        match read_and_validate_ledger(&handle.path) {
            Ok(Some(mut entries)) => {
                let pruned = prune_entries(&mut entries, now_unix);
                if pruned > 0 {
                    write_ledger_atomic(&handle.path, &entries, now_unix)?;
                }
                Ok((handle, entries))
            }
            Ok(None) => {
                // First run: initialize an empty versioned ledger atomically with 0600 permissions
                // so writability and permissions are verified at startup.
                let empty: Vec<SpendRecord> = Vec::new();
                write_ledger_atomic(&handle.path, &empty, now_unix)?;
                Ok((handle, empty))
            }
            Err(reason) => Err(McpError::Internal(format!(
                "Refusing to start (fail-closed): spend ledger '{}' is unreadable or corrupt ({}). \
                 Pass --reset-ledger to explicitly reset the rolling 24h ledger.",
                handle.path.display(),
                reason
            ))),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Re-read and validate the ledger from disk under the exclusive lock and prune expired entries
    /// in memory.
    ///
    /// Fails closed if the ledger file vanished or became corrupt mid-session.
    pub(crate) fn load_fresh(&self, now_unix: u64) -> Result<Vec<SpendRecord>, McpError> {
        let _guard = self.acquire_lock()?;
        reject_symlink_or_dir(&self.path)?;
        let mut entries = match read_and_validate_ledger(&self.path) {
            Ok(Some(e)) => e,
            Ok(None) => {
                return Err(McpError::Internal(format!(
                    "Spend ledger '{}' disappeared mid-session (fail-closed)",
                    self.path.display()
                )));
            }
            Err(reason) => {
                return Err(McpError::Internal(format!(
                    "Spend ledger '{}' is unreadable or corrupt (fail-closed): {}",
                    self.path.display(),
                    reason
                )));
            }
        };
        prune_entries(&mut entries, now_unix);
        Ok(entries)
    }

    /// Atomically acquire the exclusive lock, re-read the ledger from disk, prune expired entries,
    /// run `mutate(&mut entries)`, and if `mutate` indicates persistence is needed (`should_write`),
    /// prune and atomically write the updated ledger back to disk before releasing the lock.
    pub(crate) fn with_exclusive_update<T, F>(
        &self,
        now_unix: u64,
        mutate: F,
    ) -> Result<(T, Vec<SpendRecord>), McpError>
    where
        F: FnOnce(&mut Vec<SpendRecord>) -> Result<(T, bool), McpError>,
    {
        let _guard = self.acquire_lock()?;
        reject_symlink_or_dir(&self.path)?;

        let mut entries = match read_and_validate_ledger(&self.path) {
            Ok(Some(e)) => e,
            Ok(None) => {
                return Err(McpError::Internal(format!(
                    "Spend ledger '{}' disappeared mid-session (fail-closed)",
                    self.path.display()
                )));
            }
            Err(reason) => {
                return Err(McpError::Internal(format!(
                    "Spend ledger '{}' is unreadable or corrupt (fail-closed): {}",
                    self.path.display(),
                    reason
                )));
            }
        };

        prune_entries(&mut entries, now_unix);

        let (outcome, should_write) = mutate(&mut entries)?;
        if should_write {
            prune_entries(&mut entries, now_unix);
            write_ledger_atomic(&self.path, &entries, now_unix)?;
        }

        Ok((outcome, entries))
    }

    fn acquire_lock(&self) -> Result<LedgerLockGuard, McpError> {
        LedgerLockGuard::acquire(&self.path, self.lock_timeout, self.stale_lock_after)
    }
}

/// RAII exclusive lockfile guard using `OpenOptions::create_new`.
struct LedgerLockGuard {
    lock_path: PathBuf,
}

impl Drop for LedgerLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

struct ReclaimGuard {
    path: PathBuf,
}

impl Drop for ReclaimGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl LedgerLockGuard {
    fn acquire(
        ledger_path: &Path,
        timeout: Duration,
        stale_after: Duration,
    ) -> Result<Self, McpError> {
        let lock_path = append_suffix(ledger_path, ".lock");
        let reclaim_path = append_suffix(ledger_path, ".lock.reclaim");
        let start = Instant::now();
        let pid = std::process::id();
        let mut backoff_ms: u64 = 2;

        loop {
            match create_exclusive_file(&lock_path) {
                Ok(mut file) => {
                    let meta = LockMetadata {
                        pid,
                        created_at_unix: now_unix_secs(),
                        nonce: next_nonce(),
                    };
                    let write_res = serde_json::to_vec(&meta)
                        .map_err(|e| std::io::Error::other(e.to_string()))
                        .and_then(|bytes| {
                            file.write_all(&bytes)?;
                            file.flush()?;
                            Ok(())
                        });
                    if let Err(e) = write_res {
                        drop(file);
                        let _ = fs::remove_file(&lock_path);
                        return Err(McpError::Internal(format!(
                            "Failed to write spend ledger lock metadata '{}': {}",
                            lock_path.display(),
                            e
                        )));
                    }
                    return Ok(Self { lock_path });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if is_lock_stale(&lock_path, stale_after) {
                        try_reclaim_stale_lock(&lock_path, &reclaim_path, stale_after);
                        continue;
                    }
                    if start.elapsed() >= timeout {
                        return Err(McpError::Internal(format!(
                            "Timed out after {:?} waiting for spend ledger lock '{}' (fail-closed)",
                            timeout,
                            lock_path.display()
                        )));
                    }
                    // Short jittered sleep to reduce lockstep contention across processes/threads.
                    let jitter = (next_nonce() ^ u64::from(pid)) % 5;
                    std::thread::sleep(Duration::from_millis(backoff_ms + jitter));
                    backoff_ms = backoff_ms.saturating_mul(2).min(20);
                }
                Err(e) => {
                    return Err(McpError::Internal(format!(
                        "Failed to acquire spend ledger lock '{}': {}",
                        lock_path.display(),
                        e
                    )));
                }
            }
        }
    }
}

fn try_reclaim_stale_lock(lock_path: &Path, reclaim_path: &Path, stale_after: Duration) {
    match create_exclusive_file(reclaim_path) {
        Ok(_f) => {
            let _reclaim_guard = ReclaimGuard {
                path: reclaim_path.to_path_buf(),
            };
            // Re-verify staleness after winning the reclaim mutex so we never remove a fresh lock.
            if is_lock_stale(lock_path, stale_after) {
                let _ = fs::remove_file(lock_path);
            }
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            // If a crashed reclaimer left `.reclaim` behind, clear it after a generous threshold.
            let reclaim_stale = stale_after.max(Duration::from_secs(5));
            if let Ok(meta) = fs::symlink_metadata(reclaim_path) {
                if let Ok(modified) = meta.modified() {
                    if SystemTime::now()
                        .duration_since(modified)
                        .unwrap_or(Duration::ZERO)
                        >= reclaim_stale
                    {
                        let _ = fs::remove_file(reclaim_path);
                    }
                }
            }
        }
        Err(_) => {}
    }
}

fn is_lock_stale(lock_path: &Path, stale_after: Duration) -> bool {
    let meta = match fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(_) => return false,
    };

    let mtime_age = meta
        .modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .unwrap_or(Duration::ZERO);

    let mut raw = Vec::new();
    let parsed_meta = File::open(lock_path).ok().and_then(|f| {
        f.take(4096).read_to_end(&mut raw).ok()?;
        serde_json::from_slice::<LockMetadata>(&raw).ok()
    });

    if let Some(lock_meta) = parsed_meta {
        if is_pid_definitely_dead(lock_meta.pid) {
            return true;
        }
        if mtime_age >= stale_after {
            return true;
        }
        if stale_after >= Duration::from_secs(1) {
            let now = now_unix_secs();
            if now.saturating_sub(lock_meta.created_at_unix) >= stale_after.as_secs() {
                return true;
            }
        }
        return false;
    }

    // Unparseable or empty lockfile: could be mid-write by a live process or left by a crash.
    // Only reclaim once its mtime exceeds stale_after (with at least 2s floor if stale_after >= 2s).
    let unparseable_threshold = if stale_after >= Duration::from_secs(2) {
        stale_after
    } else {
        stale_after.max(Duration::from_millis(50))
    };
    mtime_age >= unparseable_threshold
}

fn is_pid_definitely_dead(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    if pid == std::process::id() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new("/proc/self").exists() {
            let proc_dir = PathBuf::from(format!("/proc/{}", pid));
            if !proc_dir.exists() {
                return true;
            }
            if let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) {
                if let Some(after_comm) = stat.rfind(')') {
                    let state = stat[after_comm + 1..].trim_start().chars().next();
                    if state == Some('Z') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn ensure_parent_dir(path: &Path) -> Result<(), McpError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if !parent.exists() {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(parent).map_err(|e| {
                    McpError::Internal(format!(
                        "Failed to create ledger directory '{}': {}",
                        parent.display(),
                        e
                    ))
                })?;
            }
            let meta = fs::metadata(parent).map_err(|e| {
                McpError::Internal(format!(
                    "Failed to inspect ledger directory '{}': {}",
                    parent.display(),
                    e
                ))
            })?;
            if !meta.is_dir() {
                return Err(McpError::Internal(format!(
                    "Ledger parent path '{}' is not a directory",
                    parent.display()
                )));
            }
        }
    }
    Ok(())
}

fn reject_symlink_or_dir(path: &Path) -> Result<(), McpError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(McpError::Internal(format!(
                    "Refusing to use symlinked spend ledger path '{}'",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(McpError::Internal(format!(
                    "Spend ledger path '{}' is a directory, not a regular file",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(McpError::Internal(format!(
                    "Spend ledger path '{}' is not a regular file",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(McpError::Internal(format!(
            "Cannot inspect spend ledger '{}': {}",
            path.display(),
            e
        ))),
    }
}

/// Read and strictly validate an existing ledger file.
///
/// Returns `Ok(None)` if the file does not exist yet, `Ok(Some(entries))` if valid,
/// or `Err(reason)` if unreadable, oversized, malformed, or wrong schema version.
fn read_and_validate_ledger(path: &Path) -> Result<Option<Vec<SpendRecord>>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("open failed: {}", e)),
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("metadata failed: {}", e))?;
    if !meta.is_file() {
        return Err("path is not a regular file".to_string());
    }
    if meta.len() > MAX_LEDGER_FILE_BYTES {
        return Err(format!(
            "file size {} bytes exceeds maximum of {} bytes",
            meta.len(),
            MAX_LEDGER_FILE_BYTES
        ));
    }

    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(64 * 1024));
    file.take(MAX_LEDGER_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read failed: {}", e))?;

    if bytes.len() as u64 > MAX_LEDGER_FILE_BYTES {
        return Err(format!(
            "file exceeds maximum size of {} bytes",
            MAX_LEDGER_FILE_BYTES
        ));
    }

    let raw = std::str::from_utf8(&bytes).map_err(|e| format!("invalid UTF-8: {}", e))?;
    let doc: PersistedLedgerDoc =
        serde_json::from_str(raw).map_err(|e| format!("invalid ledger JSON: {}", e))?;

    if doc.version != LEDGER_SCHEMA_VERSION {
        return Err(format!(
            "unsupported ledger version {} (expected {})",
            doc.version, LEDGER_SCHEMA_VERSION
        ));
    }
    if doc.entries.len() > MAX_LEDGER_ENTRIES {
        return Err(format!(
            "ledger contains {} entries, exceeding maximum of {}",
            doc.entries.len(),
            MAX_LEDGER_ENTRIES
        ));
    }

    Ok(Some(doc.entries.into_iter().map(Into::into).collect()))
}

/// Atomically persist the ledger via a temp file in the same directory -> 0600 -> fsync -> rename.
fn write_ledger_atomic(
    path: &Path,
    entries: &[SpendRecord],
    now_unix: u64,
) -> Result<(), McpError> {
    if entries.len() > MAX_LEDGER_ENTRIES {
        return Err(McpError::Internal(format!(
            "Refusing to persist {} ledger entries (max {})",
            entries.len(),
            MAX_LEDGER_ENTRIES
        )));
    }

    let doc = PersistedLedgerDoc {
        version: LEDGER_SCHEMA_VERSION,
        updated_at_unix: now_unix,
        entries: entries.iter().map(PersistedSpendEntry::from).collect(),
    };

    let mut bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| McpError::Internal(format!("Failed to serialize spend ledger: {}", e)))?;
    bytes.push(b'\n');

    if bytes.len() as u64 > MAX_LEDGER_FILE_BYTES {
        return Err(McpError::Internal(format!(
            "Serialized spend ledger ({} bytes) exceeds maximum size of {} bytes",
            bytes.len(),
            MAX_LEDGER_FILE_BYTES
        )));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp-ledger.json");

    let (tmp_path, mut tmp_file) = create_temp_file_in_dir(parent, file_name)?;

    let write_and_sync = (|| -> std::io::Result<()> {
        enforce_owner_only_permissions(&tmp_file)?;
        tmp_file.write_all(&bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_and_sync {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(McpError::Internal(format!(
            "Failed to write temporary spend ledger '{}': {}",
            tmp_path.display(),
            e
        )));
    }

    drop(tmp_file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(McpError::Internal(format!(
            "Failed to atomically replace spend ledger '{}': {}",
            path.display(),
            e
        )));
    }

    // Best-effort parent directory fsync on Unix for rename durability.
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

fn create_temp_file_in_dir(parent: &Path, base_name: &str) -> Result<(PathBuf, File), McpError> {
    let pid = std::process::id();
    for _ in 0..32 {
        let nonce = next_nonce();
        let tmp_name = format!(".{}.tmp.{}.{}", base_name, pid, nonce);
        let tmp_path = parent.join(tmp_name);
        match create_exclusive_file(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(McpError::Internal(format!(
                    "Failed to create temporary ledger file in '{}': {}",
                    parent.display(),
                    e
                )));
            }
        }
    }
    Err(McpError::Internal(format!(
        "Failed to allocate unique temporary ledger file in '{}'",
        parent.display()
    )))
}

fn create_exclusive_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn enforce_owner_only_permissions(file: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_nonce() -> u64 {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    seq.wrapping_mul(6364136223846793005).wrapping_add(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_default_ledger_path_resolution() {
        let mut env = HashMap::<&str, OsString>::new();
        env.insert("XDG_STATE_HOME", OsString::from("/custom/xdg"));
        env.insert("HOME", OsString::from("/home/alice"));

        // Explicit CLI --state-file wins over everything
        let cli = PathBuf::from("/explicit/ledger.json");
        let resolved = resolve_ledger_path_with(Some(&cli), |k| env.get(k).cloned()).unwrap();
        assert_eq!(resolved, cli);

        // RUSTYWALLET_MCP_STATE wins over XDG_STATE_HOME
        env.insert(ENV_STATE_FILE, OsString::from("/env/override.json"));
        let resolved = resolve_ledger_path_with(None, |k| env.get(k).cloned()).unwrap();
        assert_eq!(resolved, PathBuf::from("/env/override.json"));

        // XDG_STATE_HOME fallback
        env.remove(ENV_STATE_FILE);
        let resolved = resolve_ledger_path_with(None, |k| env.get(k).cloned()).unwrap();
        assert_eq!(
            resolved,
            PathBuf::from("/custom/xdg/rustywallet/mcp-ledger.json")
        );

        // Relative XDG_STATE_HOME is ignored per XDG spec -> falls back to HOME/.local/state
        env.insert("XDG_STATE_HOME", OsString::from("relative/path"));
        let resolved = resolve_ledger_path_with(None, |k| env.get(k).cloned()).unwrap();
        #[cfg(not(windows))]
        assert_eq!(
            resolved,
            PathBuf::from("/home/alice/.local/state/rustywallet/mcp-ledger.json")
        );

        // Missing both XDG_STATE_HOME and HOME fails closed
        env.clear();
        assert!(resolve_ledger_path_with(None, |k| env.get(k).cloned()).is_err());
    }

    #[test]
    fn test_prune_and_sum_keep_future_dated_entries() {
        let t0 = 2_000_000u64;
        let mut entries = vec![
            SpendRecord {
                timestamp_unix: t0 - ROLLING_WINDOW_SECS - 1,
                amount_sats: 11_111,
                reference: Some("expired".into()),
            },
            SpendRecord {
                timestamp_unix: t0 - ROLLING_WINDOW_SECS,
                amount_sats: 22_222,
                reference: Some("boundary".into()),
            },
            SpendRecord {
                timestamp_unix: t0 + 3600,
                amount_sats: 33_333,
                reference: Some("future_skew".into()),
            },
        ];

        assert_eq!(sum_entries_24h(&entries, t0), 55_555);
        let pruned = prune_entries(&mut entries, t0);
        assert_eq!(pruned, 1);
        assert_eq!(entries.len(), 2);
        assert_eq!(sum_entries_24h(&entries, t0), 55_555);
    }

    #[test]
    fn test_stale_lock_with_dead_pid_is_reclaimed() {
        let dir = std::env::temp_dir().join(format!(
            "rustywallet_mcp_stale_lock_{}_{}",
            std::process::id(),
            next_nonce()
        ));
        fs::create_dir_all(&dir).unwrap();
        let ledger_path = dir.join("mcp-ledger.json");
        let lock_path = append_suffix(&ledger_path, ".lock");

        // Plant a stale lockfile with a dead PID and old timestamp.
        let stale_meta = LockMetadata {
            pid: 999_999_999,
            created_at_unix: 1,
            nonce: 7,
        };
        fs::write(&lock_path, serde_json::to_vec(&stale_meta).unwrap()).unwrap();

        let cfg = LedgerConfig::persistent(&ledger_path)
            .with_lock_timeout(Duration::from_secs(2))
            .with_stale_lock_after(Duration::from_secs(1));
        let (handle, entries) = PersistentLedger::open(&cfg, 1_700_000_000).unwrap();
        assert!(entries.is_empty());
        assert!(handle.path().exists());
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
