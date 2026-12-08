//! Non-custodial spending policy engine with rolling 24-hour budget enforcement.
//!
//! By default ([`SpendingPolicy::default`]), mainnet spending is **disabled**
//! (`allow_mainnet = false`) so AI agents can safely operate on testnet, signet,
//! and regtest unless an operator explicitly enables mainnet with explicit caps.

use crate::error::McpError;
use crate::ledger::{prune_entries, sum_entries_24h, LedgerConfig, LedgerMode, PersistentLedger};
use crate::tx_codec::{classify_script_pubkey, decode_raw_transaction, BitcoinNetworkKind};
use rustywallet_psbt::Psbt;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Rolling budget window in seconds (24 hours).
pub const ROLLING_WINDOW_SECS: u64 = 86_400;

/// Maximum policy configuration file size loaded from disk (1 MiB).
const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

fn default_max_sats_per_tx() -> u64 {
    100_000
}

fn default_daily_limit_sats() -> u64 {
    500_000
}

fn default_human_approval_threshold() -> Option<u64> {
    Some(50_000)
}

fn default_max_fee_rate() -> u64 {
    100
}

fn default_max_fee_sats() -> u64 {
    50_000
}

/// JSON-serializable non-custodial spending guardrails for AI agents.
///
/// Implements redacted [`fmt::Debug`] so allowlisted destinations are not leaked
/// into diagnostic logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendingPolicy {
    /// Permit mainnet transaction construction/spending (default: `false`).
    #[serde(default)]
    pub allow_mainnet: bool,
    /// Maximum external spend allowed in any single transaction (satoshis).
    #[serde(default = "default_max_sats_per_tx")]
    pub max_sats_per_tx: u64,
    /// Maximum cumulative external spend allowed across a rolling 24-hour window (satoshis).
    #[serde(default = "default_daily_limit_sats")]
    pub daily_limit_sats: u64,
    /// When `true`, every transaction output MUST match an entry in `allowed_destinations`.
    #[serde(default)]
    pub require_allowlist: bool,
    /// Allowlisted recipient (and trusted change) Bitcoin addresses.
    #[serde(default)]
    pub allowed_destinations: Vec<String>,
    /// Optional threshold above which any allowed spend requires explicit human approval.
    #[serde(default = "default_human_approval_threshold")]
    pub require_human_approval_above_sats: Option<u64>,
    /// Maximum fee rate allowed in sat/vB.
    #[serde(default = "default_max_fee_rate")]
    pub max_fee_rate_sat_vb: u64,
    /// Absolute maximum transaction fee allowed in satoshis.
    #[serde(default = "default_max_fee_sats")]
    pub max_fee_sats: u64,
}

impl Default for SpendingPolicy {
    fn default() -> Self {
        Self {
            allow_mainnet: false,
            max_sats_per_tx: default_max_sats_per_tx(),
            daily_limit_sats: default_daily_limit_sats(),
            require_allowlist: false,
            allowed_destinations: Vec::new(),
            require_human_approval_above_sats: default_human_approval_threshold(),
            max_fee_rate_sat_vb: default_max_fee_rate(),
            max_fee_sats: default_max_fee_sats(),
        }
    }
}

impl fmt::Debug for SpendingPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendingPolicy")
            .field("allow_mainnet", &self.allow_mainnet)
            .field("max_sats_per_tx", &self.max_sats_per_tx)
            .field("daily_limit_sats", &self.daily_limit_sats)
            .field("require_allowlist", &self.require_allowlist)
            .field(
                "allowed_destinations",
                &format!("[{} redacted entries]", self.allowed_destinations.len()),
            )
            .field(
                "require_human_approval_above_sats",
                &self.require_human_approval_above_sats,
            )
            .field("max_fee_rate_sat_vb", &self.max_fee_rate_sat_vb)
            .field("max_fee_sats", &self.max_fee_sats)
            .finish()
    }
}

impl SpendingPolicy {
    /// Parse a [`SpendingPolicy`] from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, McpError> {
        serde_json::from_str(json)
            .map_err(|e| McpError::InvalidParams(format!("Invalid spending policy JSON: {}", e)))
    }

    /// Load a [`SpendingPolicy`] from a JSON file on disk (capped at 1 MiB).
    pub fn from_file(path: &Path) -> Result<Self, McpError> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_POLICY_FILE_BYTES {
            return Err(McpError::InvalidParams(format!(
                "Policy file exceeds maximum size of {} bytes",
                MAX_POLICY_FILE_BYTES
            )));
        }
        let raw = std::fs::read_to_string(path)?;
        Self::from_json_str(&raw)
    }

    /// Serialize this policy to formatted JSON.
    pub fn to_json_pretty(&self) -> Result<String, McpError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| McpError::Internal(format!("Failed to serialize policy: {}", e)))
    }
}

/// Decision returned by [`PolicyEngine`] when evaluating a spend or PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Spend satisfies all active policy constraints.
    Allowed,
    /// Spend passes hard caps but exceeds the human-approval threshold.
    RequiresHumanApproval {
        /// Explanation of why human approval is required.
        reason: String,
    },
    /// Spend violates one or more hard policy rules and MUST be blocked.
    Denied {
        /// Concrete rule violation explanation.
        reason: String,
    },
}

impl PolicyDecision {
    /// Return `true` if the decision is [`PolicyDecision::Allowed`].
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// Return `true` if the decision is [`PolicyDecision::RequiresHumanApproval`].
    pub fn requires_human_approval(&self) -> bool {
        matches!(self, Self::RequiresHumanApproval { .. })
    }

    /// Return `true` if the decision is [`PolicyDecision::Denied`].
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied { .. })
    }
}

/// Single output within a [`ProposedSpend`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedOutput {
    /// Optional recipient address string.
    #[serde(default)]
    pub address: Option<String>,
    /// Optional `scriptPubKey` hex if no standard address exists.
    #[serde(default)]
    pub script_pubkey_hex: Option<String>,
    /// Output amount in satoshis.
    pub amount_sats: u64,
    /// Whether this output represents change back to the wallet.
    #[serde(default)]
    pub is_change: bool,
}

/// Structured spend intent submitted for policy evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedSpend {
    /// Target Bitcoin network.
    pub network: BitcoinNetworkKind,
    /// Transaction outputs.
    pub outputs: Vec<ProposedOutput>,
    /// Transaction fee in satoshis.
    pub fee_sats: u64,
    /// Optional explicit fee rate in sat/vB (derived from `fee_sats / vsize` if omitted).
    #[serde(default)]
    pub fee_rate_sat_vb: Option<f64>,
    /// Optional virtual size in vbytes for fee-rate computation.
    #[serde(default)]
    pub vsize: Option<usize>,
}

impl ProposedSpend {
    /// Compute the total external spend across non-change outputs using checked arithmetic.
    pub fn total_external_spend_sats(&self) -> Option<u64> {
        let mut total = 0u64;
        for out in &self.outputs {
            if !out.is_change {
                total = total.checked_add(out.amount_sats)?;
            }
        }
        Some(total)
    }

    /// Compute effective fee rate in sat/vB when either `fee_rate_sat_vb` or `vsize > 0` is set.
    pub fn effective_fee_rate_sat_vb(&self) -> Option<f64> {
        if let Some(rate) = self.fee_rate_sat_vb {
            if rate.is_finite() && rate >= 0.0 {
                return Some(rate);
            }
            return None;
        }
        self.vsize
            .filter(|&v| v > 0)
            .map(|v| self.fee_sats as f64 / v as f64)
    }
}

/// Entry recorded in the rolling 24-hour spend ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendRecord {
    /// Unix timestamp (seconds) when the spend was recorded.
    pub timestamp_unix: u64,
    /// Spend amount in satoshis.
    pub amount_sats: u64,
    /// Optional non-sensitive reference (e.g. unsigned TXID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// Complete report produced when evaluating a PSBT against [`PolicyEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluationReport {
    /// Policy decision (`allowed`, `requires_human_approval`, or `denied`).
    pub decision: PolicyDecision,
    /// Network used for evaluation.
    pub network: BitcoinNetworkKind,
    /// Total external spend evaluated (satoshis).
    pub total_spend_sats: u64,
    /// Fee evaluated (satoshis), if determinable from PSBT UTXOs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_sats: Option<u64>,
    /// Estimated virtual size in vbytes, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_vsize: Option<usize>,
    /// Effective fee rate in sat/vB, if determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_rate_sat_vb: Option<f64>,
    /// Cumulative spend recorded in the trailing 24-hour window.
    pub spent_last_24h_sats: u64,
    /// Remaining daily budget before this spend.
    pub remaining_daily_budget_sats: u64,
    /// Evaluated output destinations.
    pub outputs: Vec<ProposedOutput>,
}

/// Snapshot of the current rolling 24-hour spend ledger state and persistence metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerSnapshot {
    /// Persistence mode (`persistent` or `ephemeral`).
    pub ledger_mode: LedgerMode,
    /// Persistent ledger file path, or `None` when running in ephemeral mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger_path: Option<String>,
    /// Cumulative satoshis spent within the trailing 24-hour window (including future-dated entries).
    pub spent_last_24h_sats: u64,
    /// Remaining daily satoshi budget available in the current 24-hour window.
    pub remaining_daily_budget_sats: u64,
    /// Number of active entries retained in the rolling ledger.
    pub ledger_entries: usize,
}

/// Stateful non-custodial policy evaluator and rolling 24-hour spend ledger.
#[derive(Clone)]
pub struct PolicyEngine {
    policy: SpendingPolicy,
    ledger: Vec<SpendRecord>,
    persistence: Option<PersistentLedger>,
}

impl fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("policy", &self.policy)
            .field("ledger_mode", &self.ledger_mode())
            .field("ledger_path", &self.ledger_path())
            .field("ledger_entries", &self.ledger.len())
            .finish()
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new(SpendingPolicy::default())
    }
}

impl PolicyEngine {
    /// Create a new in-memory (ephemeral) [`PolicyEngine`] enforcing `policy`.
    ///
    /// For restart-proof and cross-process-safe budgets, use [`PolicyEngine::with_ledger`] or
    /// [`PolicyEngine::with_persistent_ledger`].
    pub fn new(policy: SpendingPolicy) -> Self {
        Self {
            policy,
            ledger: Vec::new(),
            persistence: None,
        }
    }

    /// Explicitly create an in-memory (ephemeral) [`PolicyEngine`] that does not persist across
    /// server restarts.
    pub fn ephemeral(policy: SpendingPolicy) -> Self {
        Self::new(policy)
    }

    /// Create a [`PolicyEngine`] configured according to `ledger_config` at the current wall-clock
    /// time.
    ///
    /// In persistent mode, this loads and validates the on-disk ledger (pruning entries older than
    /// 24 hours) and **fails closed** if the file is unreadable or corrupt unless
    /// `ledger_config.reset_ledger` is `true`.
    pub fn with_ledger(
        policy: SpendingPolicy,
        ledger_config: LedgerConfig,
    ) -> Result<Self, McpError> {
        Self::with_ledger_at(policy, ledger_config, Self::now_unix())
    }

    /// Deterministic variant of [`PolicyEngine::with_ledger`] evaluated at `now_unix`.
    pub fn with_ledger_at(
        policy: SpendingPolicy,
        ledger_config: LedgerConfig,
        now_unix: u64,
    ) -> Result<Self, McpError> {
        match ledger_config.mode {
            LedgerMode::Ephemeral => Ok(Self::ephemeral(policy)),
            LedgerMode::Persistent => {
                let (handle, entries) = PersistentLedger::open(&ledger_config, now_unix)?;
                Ok(Self {
                    policy,
                    ledger: entries,
                    persistence: Some(handle),
                })
            }
        }
    }

    /// Create a [`PolicyEngine`] backed by a persistent spend ledger at `path`.
    pub fn with_persistent_ledger(
        policy: SpendingPolicy,
        path: impl Into<PathBuf>,
    ) -> Result<Self, McpError> {
        Self::with_ledger(policy, LedgerConfig::persistent(path))
    }

    /// Borrow the active [`SpendingPolicy`].
    pub fn policy(&self) -> &SpendingPolicy {
        &self.policy
    }

    /// Return the active ledger persistence mode (`Persistent` or `Ephemeral`).
    pub fn ledger_mode(&self) -> LedgerMode {
        if self.persistence.is_some() {
            LedgerMode::Persistent
        } else {
            LedgerMode::Ephemeral
        }
    }

    /// Return the persistent ledger file path, or `None` when running in ephemeral mode.
    pub fn ledger_path(&self) -> Option<&Path> {
        self.persistence.as_ref().map(PersistentLedger::path)
    }

    /// Return `true` if this engine is running in ephemeral (in-memory only) mode.
    pub fn is_ephemeral(&self) -> bool {
        self.persistence.is_none()
    }

    /// Return current Unix epoch seconds.
    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Reload the in-memory ledger cache from disk (no-op in ephemeral mode).
    ///
    /// Fails closed if the persistent ledger file is missing, unreadable, or corrupt.
    pub fn reload_ledger(&mut self) -> Result<(), McpError> {
        self.reload_ledger_at(Self::now_unix())
    }

    /// Deterministic variant of [`PolicyEngine::reload_ledger`] evaluated at `now_unix`.
    pub fn reload_ledger_at(&mut self, now_unix: u64) -> Result<(), McpError> {
        if let Some(ref handle) = self.persistence {
            self.ledger = handle.load_fresh(now_unix)?;
        } else {
            prune_entries(&mut self.ledger, now_unix);
        }
        Ok(())
    }

    /// Return a live snapshot of ledger spend, remaining daily budget, and persistence metadata.
    ///
    /// When persistent, reads fresh state from disk under the exclusive lock so concurrent
    /// server processes observe each other's spends immediately (failing closed on corruption).
    pub fn ledger_snapshot(&self) -> Result<LedgerSnapshot, McpError> {
        self.ledger_snapshot_at(Self::now_unix())
    }

    /// Deterministic variant of [`PolicyEngine::ledger_snapshot`] evaluated at `now_unix`.
    pub fn ledger_snapshot_at(&self, now_unix: u64) -> Result<LedgerSnapshot, McpError> {
        let entries = match &self.persistence {
            Some(handle) => handle.load_fresh(now_unix)?,
            None => {
                let mut cloned = self.ledger.clone();
                prune_entries(&mut cloned, now_unix);
                cloned
            }
        };
        let spent_last_24h_sats = sum_entries_24h(&entries, now_unix);
        let remaining_daily_budget_sats = self
            .policy
            .daily_limit_sats
            .saturating_sub(spent_last_24h_sats);
        Ok(LedgerSnapshot {
            ledger_mode: self.ledger_mode(),
            ledger_path: self.ledger_path().map(|p| p.display().to_string()),
            spent_last_24h_sats,
            remaining_daily_budget_sats,
            ledger_entries: entries.len(),
        })
    }

    /// Record an approved spend in the rolling 24-hour ledger at the current wall-clock time.
    #[deprecated(
        since = "0.1.2",
        note = "use try_record_spend or evaluate_and_record_spend for fallible persistent ledger writes"
    )]
    pub fn record_spend(&mut self, amount_sats: u64) {
        #[allow(deprecated)]
        self.record_spend_at(amount_sats, Self::now_unix(), None);
    }

    /// Record an approved spend at an explicit Unix timestamp with an optional reference.
    #[deprecated(
        since = "0.1.2",
        note = "use try_record_spend_at or evaluate_and_record_spend_at for fallible persistent ledger writes"
    )]
    pub fn record_spend_at(&mut self, amount_sats: u64, now_unix: u64, reference: Option<String>) {
        if self.persistence.is_some() {
            let _ = self.try_record_spend_at(amount_sats, now_unix, reference);
            return;
        }
        prune_entries(&mut self.ledger, now_unix);
        self.ledger.push(SpendRecord {
            timestamp_unix: now_unix,
            amount_sats,
            reference,
        });
    }

    /// Atomically check the rolling 24-hour budget and record a spend at the current wall-clock
    /// time.
    ///
    /// In persistent mode, acquires the exclusive lockfile, re-reads the ledger from disk,
    /// re-checks `daily_limit_sats`, appends the entry, prunes expired entries, and writes
    /// atomically before releasing the lock.
    pub fn try_record_spend(&mut self, amount_sats: u64) -> Result<(), McpError> {
        self.try_record_spend_at(amount_sats, Self::now_unix(), None)
    }

    /// Deterministic variant of [`PolicyEngine::try_record_spend`] at `now_unix`.
    pub fn try_record_spend_at(
        &mut self,
        amount_sats: u64,
        now_unix: u64,
        reference: Option<String>,
    ) -> Result<(), McpError> {
        let daily_limit = self.policy.daily_limit_sats;

        let check_and_push = |entries: &mut Vec<SpendRecord>| -> Result<((), bool), McpError> {
            let spent = sum_entries_24h(entries, now_unix);
            let projected = spent.checked_add(amount_sats).ok_or_else(|| {
                McpError::PolicyDenied("Rolling 24h spend total overflowed u64".to_string())
            })?;
            if projected > daily_limit {
                return Err(McpError::PolicyDenied(format!(
                    "Spend of {} sats would bring 24h total to {} sats, exceeding daily_limit_sats of {} sats (remaining: {} sats)",
                    amount_sats,
                    projected,
                    daily_limit,
                    daily_limit.saturating_sub(spent)
                )));
            }
            entries.push(SpendRecord {
                timestamp_unix: now_unix,
                amount_sats,
                reference,
            });
            Ok(((), true))
        };

        if let Some(ref handle) = self.persistence {
            let (_, updated) = handle.with_exclusive_update(now_unix, check_and_push)?;
            self.ledger = updated;
            Ok(())
        } else {
            prune_entries(&mut self.ledger, now_unix);
            let _ = check_and_push(&mut self.ledger)?;
            Ok(())
        }
    }

    /// Atomically evaluate a [`ProposedSpend`] and reserve its external spend in the rolling
    /// 24-hour ledger whenever the decision permits emitting a PSBT.
    ///
    /// Both [`PolicyDecision::Allowed`] and [`PolicyDecision::RequiresHumanApproval`] reserve
    /// budget conservatively so an agent cannot bypass `daily_limit_sats` by emitting unbounded
    /// approval-gated PSBTs. [`PolicyDecision::Denied`] never mutates the ledger.
    ///
    /// In persistent mode, the check-and-append runs inside the exclusive cross-process lockfile
    /// against freshly re-read disk state, preventing concurrent processes from double-spending
    /// the budget.
    pub fn evaluate_and_record_spend(
        &mut self,
        spend: &ProposedSpend,
        reference: Option<String>,
    ) -> Result<PolicyDecision, McpError> {
        self.evaluate_and_record_spend_at(spend, Self::now_unix(), reference)
    }

    /// Deterministic variant of [`PolicyEngine::evaluate_and_record_spend`] at `now_unix`.
    pub fn evaluate_and_record_spend_at(
        &mut self,
        spend: &ProposedSpend,
        now_unix: u64,
        reference: Option<String>,
    ) -> Result<PolicyDecision, McpError> {
        let policy = &self.policy;

        let eval_and_reserve =
            |entries: &mut Vec<SpendRecord>| -> Result<(PolicyDecision, bool), McpError> {
                let decision = evaluate_spend_against_entries(policy, entries, spend, now_unix);
                if decision.is_denied() {
                    return Ok((decision, false));
                }
                let total_spend = spend.total_external_spend_sats().ok_or_else(|| {
                    McpError::PolicyDenied("Proposed spend output sum overflowed u64".to_string())
                })?;
                entries.push(SpendRecord {
                    timestamp_unix: now_unix,
                    amount_sats: total_spend,
                    reference,
                });
                Ok((decision, true))
            };

        if let Some(ref handle) = self.persistence {
            let (decision, updated) = handle.with_exclusive_update(now_unix, eval_and_reserve)?;
            self.ledger = updated;
            Ok(decision)
        } else {
            prune_entries(&mut self.ledger, now_unix);
            let (decision, _) = eval_and_reserve(&mut self.ledger)?;
            Ok(decision)
        }
    }

    /// Return total satoshis spent within the last 24 hours from the local ledger view.
    ///
    /// Future-dated entries (clock skew) still count toward the total.
    pub fn spent_last_24h(&self) -> u64 {
        self.spent_last_24h_at(Self::now_unix())
    }

    /// Return total satoshis spent within the 24-hour window ending at `now_unix`.
    ///
    /// Future-dated entries (`timestamp_unix > now_unix`) still count so backward clock skew
    /// cannot bypass the rolling daily budget.
    pub fn spent_last_24h_at(&self, now_unix: u64) -> u64 {
        sum_entries_24h(&self.ledger, now_unix)
    }

    /// Return remaining satoshi budget available in the current 24-hour window.
    pub fn remaining_daily_budget(&self) -> u64 {
        self.remaining_daily_budget_at(Self::now_unix())
    }

    /// Return remaining satoshi budget available at `now_unix`.
    pub fn remaining_daily_budget_at(&self, now_unix: u64) -> u64 {
        self.policy
            .daily_limit_sats
            .saturating_sub(self.spent_last_24h_at(now_unix))
    }

    /// Return the number of entries currently retained in the rolling ledger.
    pub fn ledger_count(&self) -> usize {
        self.ledger.len()
    }

    /// Evaluate a [`ProposedSpend`] at the current wall-clock time without mutating the ledger.
    ///
    /// In persistent mode, refreshes from disk and fails closed (`PolicyDecision::Denied`) if the
    /// ledger file is unreadable or corrupt.
    pub fn evaluate_spend(&self, spend: &ProposedSpend) -> PolicyDecision {
        self.evaluate_spend_at(spend, Self::now_unix())
    }

    /// Evaluate a [`ProposedSpend`] deterministically at `now_unix`.
    ///
    /// Hard denials always take precedence over `RequiresHumanApproval`. In persistent mode,
    /// reads fresh state from disk and fails closed (`PolicyDecision::Denied`) if the ledger is
    /// unreadable or corrupt.
    pub fn evaluate_spend_at(&self, spend: &ProposedSpend, now_unix: u64) -> PolicyDecision {
        match self.try_evaluate_spend_at(spend, now_unix) {
            Ok(decision) => decision,
            Err(e) => PolicyDecision::Denied {
                reason: format!("Spend ledger unavailable (fail-closed): {}", e),
            },
        }
    }

    /// Fallible variant of [`PolicyEngine::evaluate_spend`] that surfaces persistent ledger I/O
    /// or corruption errors as `Err(McpError)`.
    pub fn try_evaluate_spend(&self, spend: &ProposedSpend) -> Result<PolicyDecision, McpError> {
        self.try_evaluate_spend_at(spend, Self::now_unix())
    }

    /// Deterministic variant of [`PolicyEngine::try_evaluate_spend`] at `now_unix`.
    pub fn try_evaluate_spend_at(
        &self,
        spend: &ProposedSpend,
        now_unix: u64,
    ) -> Result<PolicyDecision, McpError> {
        if let Some(ref handle) = self.persistence {
            let entries = handle.load_fresh(now_unix)?;
            Ok(evaluate_spend_against_entries(
                &self.policy,
                &entries,
                spend,
                now_unix,
            ))
        } else {
            Ok(evaluate_spend_against_entries(
                &self.policy,
                &self.ledger,
                spend,
                now_unix,
            ))
        }
    }

    /// Evaluate a BIP174/BIP370 [`Psbt`] at the current wall-clock time.
    pub fn evaluate_psbt(
        &self,
        psbt: &Psbt,
        network_hint: Option<BitcoinNetworkKind>,
    ) -> Result<PolicyEvaluationReport, McpError> {
        self.evaluate_psbt_at(psbt, network_hint, Self::now_unix())
    }

    /// Evaluate a BIP174/BIP370 [`Psbt`] deterministically at `now_unix`.
    ///
    /// Fails closed if network cannot be inferred (assumes mainnet) or if UTXO
    /// values are missing so the transaction fee cannot be verified.
    pub fn evaluate_psbt_at(
        &self,
        psbt: &Psbt,
        network_hint: Option<BitcoinNetworkKind>,
        now_unix: u64,
    ) -> Result<PolicyEvaluationReport, McpError> {
        let network = network_hint
            .or_else(|| infer_psbt_network(psbt))
            .unwrap_or(BitcoinNetworkKind::Mainnet);

        let mut outputs = Vec::new();
        let mut total_output_sats: u64 = 0;

        if psbt.is_v2() {
            for out in &psbt.outputs {
                let amount = out.amount.unwrap_or(0);
                total_output_sats = total_output_sats
                    .checked_add(amount)
                    .ok_or_else(|| McpError::InvalidParams("PSBT output sum overflow".into()))?;
                let (addr, spk_hex) = match out.script.as_deref() {
                    Some(script) => {
                        let classified = classify_script_pubkey(script);
                        (
                            classified
                                .address_for_network(network)
                                .map(ToString::to_string),
                            Some(hex::encode(script)),
                        )
                    }
                    None => (None, None),
                };
                outputs.push(ProposedOutput {
                    address: addr,
                    script_pubkey_hex: spk_hex,
                    amount_sats: amount,
                    is_change: false,
                });
            }
        } else if let Some(tx_bytes) = psbt.unsigned_tx() {
            let decoded = decode_raw_transaction(tx_bytes)?;
            total_output_sats = decoded.total_output_sats;
            for out in decoded.outputs {
                let addr = match network {
                    BitcoinNetworkKind::Mainnet => out.address_mainnet,
                    BitcoinNetworkKind::Testnet | BitcoinNetworkKind::Signet => out.address_testnet,
                    BitcoinNetworkKind::Regtest => out.address_regtest,
                };
                outputs.push(ProposedOutput {
                    address: addr,
                    script_pubkey_hex: Some(out.script_pubkey_hex),
                    amount_sats: out.value_sats,
                    is_change: false,
                });
            }
        } else {
            return Err(McpError::InvalidParams(
                "PSBT v0 is missing unsigned transaction".to_string(),
            ));
        }

        let fresh_entries = match &self.persistence {
            Some(handle) => Some(handle.load_fresh(now_unix)?),
            None => None,
        };
        let entries_ref = fresh_entries.as_deref().unwrap_or(&self.ledger);
        let spent_last_24h_sats = sum_entries_24h(entries_ref, now_unix);
        let remaining_daily_budget_sats = self
            .policy
            .daily_limit_sats
            .saturating_sub(spent_last_24h_sats);

        // Estimate signed vsize conservatively from input & output counts
        let estimated_vsize = estimate_psbt_vsize(psbt, outputs.len());

        // Fail closed when PSBT lacks UTXO values to verify fee
        let Some(fee_sats) = psbt.fee() else {
            let reason = if psbt.total_input_value().is_none() {
                "Cannot verify PSBT fee: one or more inputs are missing witness_utxo value"
                    .to_string()
            } else {
                "Invalid PSBT: total outputs exceed total input value".to_string()
            };
            return Ok(PolicyEvaluationReport {
                decision: PolicyDecision::Denied { reason },
                network,
                total_spend_sats: total_output_sats,
                fee_sats: None,
                estimated_vsize: Some(estimated_vsize),
                fee_rate_sat_vb: None,
                spent_last_24h_sats,
                remaining_daily_budget_sats,
                outputs,
            });
        };

        let fee_rate_sat_vb = if estimated_vsize > 0 {
            Some(fee_sats as f64 / estimated_vsize as f64)
        } else {
            None
        };

        let spend = ProposedSpend {
            network,
            outputs: outputs.clone(),
            fee_sats,
            fee_rate_sat_vb: None,
            vsize: Some(estimated_vsize),
        };
        let decision = evaluate_spend_against_entries(&self.policy, entries_ref, &spend, now_unix);

        Ok(PolicyEvaluationReport {
            decision,
            network,
            total_spend_sats: total_output_sats,
            fee_sats: Some(fee_sats),
            estimated_vsize: Some(estimated_vsize),
            fee_rate_sat_vb,
            spent_last_24h_sats,
            remaining_daily_budget_sats,
            outputs,
        })
    }
}

fn evaluate_spend_against_entries(
    policy: &SpendingPolicy,
    entries: &[SpendRecord],
    spend: &ProposedSpend,
    now_unix: u64,
) -> PolicyDecision {
    // 1. Network safety check (mainnet disabled by default)
    if spend.network.is_mainnet() && !policy.allow_mainnet {
        return PolicyDecision::Denied {
            reason: "Mainnet spending is disabled by policy (allow_mainnet = false)".to_string(),
        };
    }

    // 2. Output list sanity
    if spend.outputs.is_empty() {
        return PolicyDecision::Denied {
            reason: "Proposed spend contains zero outputs".to_string(),
        };
    }

    // 3. Allowlist check (checks ALL outputs including change to prevent change-address exfiltration)
    if policy.require_allowlist {
        for (idx, out) in spend.outputs.iter().enumerate() {
            match out.address.as_deref() {
                Some(addr) if is_address_allowlisted(policy, addr) => {}
                Some(addr) => {
                    return PolicyDecision::Denied {
                        reason: format!(
                            "Output #{} destination '{}' is not in allowed_destinations",
                            idx, addr
                        ),
                    };
                }
                None => {
                    return PolicyDecision::Denied {
                        reason: format!(
                            "Output #{} has no standard address and cannot satisfy require_allowlist",
                            idx
                        ),
                    };
                }
            }
        }
    }

    // 4. External spend sum & per-transaction limit
    let Some(total_spend) = spend.total_external_spend_sats() else {
        return PolicyDecision::Denied {
            reason: "Proposed spend output sum overflowed u64".to_string(),
        };
    };

    if total_spend > policy.max_sats_per_tx {
        return PolicyDecision::Denied {
            reason: format!(
                "Spend of {} sats exceeds max_sats_per_tx limit of {} sats",
                total_spend, policy.max_sats_per_tx
            ),
        };
    }

    // 5. Rolling 24-hour daily budget (future-dated entries still count)
    let spent_24h = sum_entries_24h(entries, now_unix);
    let projected_24h = match spent_24h.checked_add(total_spend) {
        Some(v) => v,
        None => {
            return PolicyDecision::Denied {
                reason: "Rolling 24h spend total overflowed u64".to_string(),
            };
        }
    };
    if projected_24h > policy.daily_limit_sats {
        return PolicyDecision::Denied {
            reason: format!(
                "Spend of {} sats would bring 24h total to {} sats, exceeding daily_limit_sats of {} sats (remaining: {} sats)",
                total_spend,
                projected_24h,
                policy.daily_limit_sats,
                policy.daily_limit_sats.saturating_sub(spent_24h)
            ),
        };
    }

    // 6. Absolute fee cap
    if spend.fee_sats > policy.max_fee_sats {
        return PolicyDecision::Denied {
            reason: format!(
                "Transaction fee of {} sats exceeds max_fee_sats limit of {} sats",
                spend.fee_sats, policy.max_fee_sats
            ),
        };
    }

    // 7. Fee rate cap
    if let Some(rate) = spend.fee_rate_sat_vb {
        if !rate.is_finite() || rate < 0.0 {
            return PolicyDecision::Denied {
                reason: "Invalid non-finite or negative fee rate".to_string(),
            };
        }
        if rate > policy.max_fee_rate_sat_vb as f64 {
            return PolicyDecision::Denied {
                reason: format!(
                    "Fee rate {:.2} sat/vB exceeds max_fee_rate_sat_vb of {} sat/vB",
                    rate, policy.max_fee_rate_sat_vb
                ),
            };
        }
    } else if let Some(vsize) = spend.vsize {
        if vsize == 0 {
            return PolicyDecision::Denied {
                reason: "Invalid transaction vsize of 0".to_string(),
            };
        }
        let max_fee_for_vsize = policy.max_fee_rate_sat_vb.saturating_mul(vsize as u64);
        if spend.fee_sats > max_fee_for_vsize {
            let effective = spend.fee_sats as f64 / vsize as f64;
            return PolicyDecision::Denied {
                reason: format!(
                    "Effective fee rate {:.2} sat/vB exceeds max_fee_rate_sat_vb of {} sat/vB",
                    effective, policy.max_fee_rate_sat_vb
                ),
            };
        }
    }

    // 8. Human approval threshold (soft guardrail: unsigned PSBT may be prepared for review)
    if let Some(threshold) = policy.require_human_approval_above_sats {
        if total_spend > threshold {
            return PolicyDecision::RequiresHumanApproval {
                reason: format!(
                    "Spend of {} sats exceeds require_human_approval_above_sats threshold of {} sats",
                    total_spend, threshold
                ),
            };
        }
    }

    PolicyDecision::Allowed
}

fn is_address_allowlisted(policy: &SpendingPolicy, addr: &str) -> bool {
    let trimmed = addr.trim();
    let is_bech32 = {
        let l = trimmed.to_ascii_lowercase();
        l.starts_with("bc1") || l.starts_with("tb1") || l.starts_with("bcrt1")
    };
    policy.allowed_destinations.iter().any(|allowed| {
        let a = allowed.trim();
        if is_bech32 {
            a.eq_ignore_ascii_case(trimmed)
        } else {
            a == trimmed
        }
    })
}

/// Infer mainnet vs testnet from PSBT global xpub version bytes when present.
fn infer_psbt_network(psbt: &Psbt) -> Option<BitcoinNetworkKind> {
    for entry in &psbt.global.xpubs {
        if entry.xpub.len() >= 4 {
            match [entry.xpub[0], entry.xpub[1], entry.xpub[2], entry.xpub[3]] {
                [0x04, 0x88, 0xb2, 0x1e] | [0x04, 0x9d, 0x7c, 0xb2] | [0x04, 0xb2, 0x47, 0x46] => {
                    return Some(BitcoinNetworkKind::Mainnet)
                }
                [0x04, 0x35, 0x87, 0xcf] | [0x04, 0x4a, 0x52, 0x62] | [0x04, 0x5f, 0x1c, 0xf6] => {
                    return Some(BitcoinNetworkKind::Testnet)
                }
                _ => {}
            }
        }
    }
    None
}

/// Estimate signed vsize for a PSBT based on known input scriptPubKeys and output count.
fn estimate_psbt_vsize(psbt: &Psbt, output_count: usize) -> usize {
    let mut weight_wu: usize = 42; // 10B base + 2 WU SegWit marker/flag
    for inp in &psbt.inputs {
        let in_wu = match inp.utxo_script() {
            Some(s) if s.len() == 34 && s[0] == 0x51 && s[1] == 0x20 => 230, // P2TR (~57.5 vB)
            Some(s) if s.len() == 22 && s[0] == 0x00 && s[1] == 0x14 => 272, // P2WPKH (~68 vB)
            Some(s) if s.len() == 25 && s[0] == 0x76 && s[1] == 0xa9 => 592, // P2PKH (~148 vB)
            _ => 272,                                                        // Default P2WPKH
        };
        weight_wu = weight_wu.saturating_add(in_wu);
    }
    weight_wu = weight_wu.saturating_add(output_count.saturating_mul(136));
    weight_wu.div_ceil(4).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_policy_is_safe_and_debug_redacted() {
        let mut policy = SpendingPolicy::default();
        assert!(!policy.allow_mainnet);
        assert_eq!(policy.max_sats_per_tx, 100_000);
        assert_eq!(policy.daily_limit_sats, 500_000);
        assert_eq!(policy.require_human_approval_above_sats, Some(50_000));

        let secret_dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        policy.allowed_destinations.push(secret_dest.to_string());
        let dbg = format!("{:?}", policy);
        assert!(!dbg.contains(secret_dest));
        assert!(dbg.contains("1 redacted entries"));
    }

    #[test]
    fn test_policy_json_roundtrip_and_fee_caps() {
        let raw = r#"{
            "allow_mainnet": true,
            "max_sats_per_tx": 200000,
            "daily_limit_sats": 1000000,
            "require_allowlist": false,
            "require_human_approval_above_sats": null,
            "max_fee_rate_sat_vb": 20,
            "max_fee_sats": 5000
        }"#;
        let policy = SpendingPolicy::from_json_str(raw).unwrap();
        assert!(policy.allow_mainnet);
        assert_eq!(policy.max_fee_sats, 5_000);
        let serialized = policy.to_json_pretty().unwrap();
        let reparsed = SpendingPolicy::from_json_str(&serialized).unwrap();
        assert_eq!(policy, reparsed);

        let engine = PolicyEngine::new(policy);
        let over_fee = ProposedSpend {
            network: BitcoinNetworkKind::Mainnet,
            outputs: vec![ProposedOutput {
                address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string()),
                script_pubkey_hex: None,
                amount_sats: 10_000,
                is_change: false,
            }],
            fee_sats: 5_001,
            fee_rate_sat_vb: Some(10.0),
            vsize: Some(500),
        };
        assert!(engine.evaluate_spend_at(&over_fee, 1000).is_denied());

        let nan_rate = ProposedSpend {
            fee_sats: 100,
            fee_rate_sat_vb: Some(f64::NAN),
            ..over_fee
        };
        assert!(engine.evaluate_spend_at(&nan_rate, 1000).is_denied());
    }

    #[test]
    fn test_rolling_window_prunes_expired_entries() {
        let mut engine = PolicyEngine::new(SpendingPolicy::default());
        let t0 = 2_000_000u64;
        engine
            .try_record_spend_at(30_000, t0, Some("tx1".to_string()))
            .unwrap();
        engine
            .try_record_spend_at(20_000, t0 + 10, Some("tx2".to_string()))
            .unwrap();
        assert_eq!(engine.spent_last_24h_at(t0 + 20), 50_000);
        assert_eq!(engine.remaining_daily_budget_at(t0 + 20), 450_000);

        let t1 = t0 + ROLLING_WINDOW_SECS + 100;
        engine
            .try_record_spend_at(10_000, t1, Some("tx3".to_string()))
            .unwrap();
        assert_eq!(engine.ledger_count(), 1);
        assert_eq!(engine.spent_last_24h_at(t1), 10_000);
        assert_eq!(engine.remaining_daily_budget_at(t1), 490_000);
    }
}
