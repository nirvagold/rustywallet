//! Integration tests for persistent, restart-proof, cross-process-safe spend budgets.

use rustywallet_mcp::{
    BitcoinNetworkKind, JsonRpcResponse, LedgerConfig, LedgerMode, McpServer, PolicyEngine,
    ProposedOutput, ProposedSpend, SpendingPolicy, ENV_STATE_FILE, LEDGER_SCHEMA_VERSION,
    MAX_LEDGER_FILE_BYTES, ROLLING_WINDOW_SECS,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustywallet_mcp_ledger_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_testnet_spend(amount_sats: u64) -> ProposedSpend {
    ProposedSpend {
        network: BitcoinNetworkKind::Testnet,
        outputs: vec![ProposedOutput {
            address: Some("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string()),
            script_pubkey_hex: None,
            amount_sats,
            is_change: false,
        }],
        fee_sats: 500,
        fee_rate_sat_vb: None,
        vsize: Some(141),
    }
}

fn build_psbt_rpc_line(id: i64, amount_sats: u64) -> String {
    let addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "bitcoin_psbt_build_unsigned",
            "arguments": {
                "network": "testnet",
                "utxos": [{
                    "txid": "33".repeat(32),
                    "vout": 0,
                    "value_sats": amount_sats + 20_000,
                    "address": addr
                }],
                "outputs": [{
                    "address": addr,
                    "amount_sats": amount_sats
                }],
                "change_address": addr,
                "fee_rate_sat_vb": 5
            }
        }
    });
    format!("{}\n", serde_json::to_string(&req).unwrap())
}

async fn call_tool_json(
    server: &mut McpServer,
    id: i64,
    tool_name: &str,
    arguments: Value,
) -> (Value, bool) {
    let raw = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    }))
    .unwrap();
    let resp = server.handle_raw_json(&raw).await.unwrap();
    assert!(
        resp.error.is_none(),
        "Unexpected RPC error on {}: {:?}",
        tool_name,
        resp.error
    );
    let result = resp.result.unwrap();
    let is_err = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"].as_str().unwrap();
    (serde_json::from_str(text).unwrap(), is_err)
}

#[tokio::test]
async fn test_restart_persistence_and_human_approval_budget_reservation() {
    let tmp = TempDirGuard::new("restart");
    let ledger_path = tmp.path().join("state").join("mcp-ledger.json");

    let policy = SpendingPolicy {
        allow_mainnet: false,
        max_sats_per_tx: 80_000,
        daily_limit_sats: 100_000,
        require_allowlist: false,
        allowed_destinations: Vec::new(),
        require_human_approval_above_sats: Some(40_000),
        max_fee_rate_sat_vb: 50,
        max_fee_sats: 10_000,
    };

    let addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    // Session 1: emit an Allowed PSBT (35,000) and a RequiresHumanApproval PSBT (50,000).
    // Both must reserve budget -> total 85,000 spent, 15,000 remaining.
    {
        let mut server =
            McpServer::with_ledger(policy.clone(), LedgerConfig::persistent(&ledger_path)).unwrap();

        let (r1, err1) = call_tool_json(
            &mut server,
            1,
            "bitcoin_psbt_build_unsigned",
            json!({
                "network": "testnet",
                "utxos": [{ "txid": "11".repeat(32), "vout": 0, "value_sats": 60_000, "address": addr }],
                "outputs": [{ "address": addr, "amount_sats": 35_000 }],
                "change_address": addr,
                "fee_rate_sat_vb": 5
            }),
        )
        .await;
        assert!(!err1);
        assert_eq!(r1["policy_decision"]["status"], "allowed");
        assert_eq!(r1["budget_reserved_sats"], 35_000);
        assert_eq!(r1["remaining_daily_budget_sats"], 65_000);
        assert_eq!(r1["ledger_mode"], "persistent");
        assert_eq!(r1["ledger_path"], ledger_path.display().to_string());

        let (r2, err2) = call_tool_json(
            &mut server,
            2,
            "bitcoin_psbt_build_unsigned",
            json!({
                "network": "testnet",
                "utxos": [{ "txid": "22".repeat(32), "vout": 0, "value_sats": 80_000, "address": addr }],
                "outputs": [{ "address": addr, "amount_sats": 50_000 }],
                "change_address": addr,
                "fee_rate_sat_vb": 5
            }),
        )
        .await;
        assert!(!err2);
        assert_eq!(r2["human_approval_required"], true);
        assert_eq!(r2["policy_decision"]["status"], "requires_human_approval");
        assert_eq!(r2["budget_reserved_sats"], 50_000);
        assert_eq!(r2["spent_last_24h_sats"], 85_000);
        assert_eq!(r2["remaining_daily_budget_sats"], 15_000);
    }

    // Verify on-disk versioned JSON schema
    let raw_disk: Value = serde_json::from_str(&fs::read_to_string(&ledger_path).unwrap()).unwrap();
    assert_eq!(raw_disk["version"], LEDGER_SCHEMA_VERSION);
    assert_eq!(raw_disk["entries"].as_array().unwrap().len(), 2);

    // Session 2 (fresh McpServer instance after restart): remaining budget MUST still be 15,000
    {
        let mut server =
            McpServer::with_ledger(policy.clone(), LedgerConfig::persistent(&ledger_path)).unwrap();

        // Check rustywallet://policy resource exposes persistence metadata and surviving budget
        let resp = server
            .handle_raw_json(
                r#"{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"rustywallet://policy"}}"#,
            )
            .await
            .unwrap();
        let policy_res: Value = serde_json::from_str(
            resp.result.unwrap()["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(policy_res["ledger_mode"], "persistent");
        assert_eq!(policy_res["ledger_path"], ledger_path.display().to_string());
        assert_eq!(policy_res["spent_last_24h_sats"], 85_000);
        assert_eq!(policy_res["remaining_daily_budget_sats"], 15_000);
        assert_eq!(policy_res["ledger_entries"], 2);
        assert_eq!(policy_res["requires_human_approval_reserves_budget"], true);
        assert!(policy_res.get("ephemeral_warning").is_none());

        // Attempting a 20,000 sat spend MUST be DENIED across restart (85k + 20k > 100k)
        let (denied, is_err) = call_tool_json(
            &mut server,
            11,
            "bitcoin_psbt_build_unsigned",
            json!({
                "network": "testnet",
                "utxos": [{ "txid": "44".repeat(32), "vout": 0, "value_sats": 50_000, "address": addr }],
                "outputs": [{ "address": addr, "amount_sats": 20_000 }],
                "change_address": addr,
                "fee_rate_sat_vb": 5
            }),
        )
        .await;
        assert!(is_err);
        assert_eq!(denied["allowed"], false);
        assert_eq!(denied["policy_decision"]["status"], "denied");
        assert_eq!(denied["remaining_daily_budget_sats"], 15_000);
        assert_eq!(denied["ledger_mode"], "persistent");
        assert!(denied.get("psbt_base64").is_none());

        // Check bitcoin_policy_check exposes ledger metadata and fresh remaining budget
        let (chk, chk_err) = call_tool_json(
            &mut server,
            12,
            "bitcoin_policy_check",
            json!({
                "network": "testnet",
                "outputs": [{ "address": addr, "amount_sats": 10_000 }],
                "fee_sats": 500,
                "vsize": 141
            }),
        )
        .await;
        assert!(!chk_err);
        assert_eq!(chk["decision"]["status"], "allowed");
        assert_eq!(chk["spent_last_24h_sats"], 85_000);
        assert_eq!(chk["remaining_daily_budget_sats"], 15_000);
        assert_eq!(chk["ledger_mode"], "persistent");
        assert_eq!(chk["ledger_path"], ledger_path.display().to_string());

        // Emit a valid 10,000 sat PSBT, then inspect & policy-check that PSBT on a second live
        // server instance sharing the same ledger file (verifying live cross-instance visibility)
        let (ok_psbt, ok_err) = call_tool_json(
            &mut server,
            13,
            "bitcoin_psbt_build_unsigned",
            json!({
                "network": "testnet",
                "utxos": [{ "txid": "55".repeat(32), "vout": 0, "value_sats": 30_000, "address": addr }],
                "outputs": [{ "address": addr, "amount_sats": 10_000 }],
                "change_address": addr,
                "fee_rate_sat_vb": 5
            }),
        )
        .await;
        assert!(!ok_err);
        let psbt_b64 = ok_psbt["psbt_base64"].as_str().unwrap().to_string();
        assert_eq!(ok_psbt["remaining_daily_budget_sats"], 5_000);

        let mut peer_server =
            McpServer::with_ledger(policy.clone(), LedgerConfig::persistent(&ledger_path)).unwrap();
        let (inspected, insp_err) = call_tool_json(
            &mut peer_server,
            14,
            "bitcoin_psbt_inspect",
            json!({ "psbt": psbt_b64, "network": "testnet" }),
        )
        .await;
        assert!(!insp_err);
        assert_eq!(inspected["ledger_mode"], "persistent");
        assert_eq!(inspected["ledger_path"], ledger_path.display().to_string());
        assert_eq!(inspected["spent_last_24h_sats"], 95_000);
        assert_eq!(inspected["remaining_daily_budget_sats"], 5_000);

        let (psbt_chk, psbt_chk_err) = call_tool_json(
            &mut peer_server,
            15,
            "bitcoin_policy_check",
            json!({ "psbt": psbt_b64, "network": "testnet" }),
        )
        .await;
        assert!(!psbt_chk_err);
        assert_eq!(psbt_chk["ledger_mode"], "persistent");
        assert_eq!(psbt_chk["ledger_path"], ledger_path.display().to_string());
        assert_eq!(psbt_chk["spent_last_24h_sats"], 95_000);
        assert_eq!(psbt_chk["remaining_daily_budget_sats"], 5_000);
    }
}

#[test]
fn test_expiry_pruning_on_load_and_write_and_clock_skew_future_entry() {
    let tmp = TempDirGuard::new("expiry_skew");
    let ledger_path = tmp.path().join("mcp-ledger.json");

    let t0 = 1_800_000_000u64;
    let initial = json!({
        "version": LEDGER_SCHEMA_VERSION,
        "updated_at_unix": t0 - 10,
        "entries": [
            { "timestamp_unix": t0 - ROLLING_WINDOW_SECS - 5, "amount_sats": 90_000, "reference": "expired_old" },
            { "timestamp_unix": t0 - 1_000, "amount_sats": 25_000, "reference": "recent" },
            { "timestamp_unix": t0 + 7_200, "amount_sats": 35_000, "reference": "future_clock_skew" }
        ]
    });
    fs::write(&ledger_path, serde_json::to_vec_pretty(&initial).unwrap()).unwrap();

    let policy = SpendingPolicy {
        daily_limit_sats: 100_000,
        max_sats_per_tx: 100_000,
        require_human_approval_above_sats: None,
        ..SpendingPolicy::default()
    };

    // Load at t0: expired entry (90k) is pruned both in memory and on disk;
    // future-dated entry (35k) MUST STILL COUNT alongside recent (25k) => 60k spent!
    let mut engine =
        PolicyEngine::with_ledger_at(policy, LedgerConfig::persistent(&ledger_path), t0).unwrap();
    assert_eq!(engine.ledger_count(), 2);
    assert_eq!(engine.spent_last_24h_at(t0), 60_000);
    assert_eq!(engine.remaining_daily_budget_at(t0), 40_000);

    // Confirm on-disk file was pruned on load
    let after_load: Value =
        serde_json::from_str(&fs::read_to_string(&ledger_path).unwrap()).unwrap();
    assert_eq!(after_load["entries"].as_array().unwrap().len(), 2);

    // 45,000 sat spend at t0 MUST be denied because future-dated 35k still counts (60k + 45k > 100k)
    let decision = engine
        .evaluate_and_record_spend_at(&sample_testnet_spend(45_000), t0, Some("over".into()))
        .unwrap();
    assert!(decision.is_denied());

    // Advance time so "recent" (t0 - 1000) expires, while "future_clock_skew" (t0 + 7200) is still active
    let t1 = t0 + ROLLING_WINDOW_SECS - 500;
    let dec_t1 = engine
        .evaluate_and_record_spend_at(&sample_testnet_spend(50_000), t1, Some("tx_t1".into()))
        .unwrap();
    assert!(dec_t1.is_allowed());
    // Remaining entries on disk after write: future_clock_skew (35k) + tx_t1 (50k) = 85k
    assert_eq!(engine.ledger_count(), 2);
    assert_eq!(engine.spent_last_24h_at(t1), 85_000);
    let after_write: Value =
        serde_json::from_str(&fs::read_to_string(&ledger_path).unwrap()).unwrap();
    assert_eq!(after_write["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn test_corrupt_and_unreadable_ledger_fail_closed_and_reset_recovers() {
    let tmp = TempDirGuard::new("fail_closed");
    let policy = SpendingPolicy::default();

    // 1. Corrupt JSON
    let corrupt_path = tmp.path().join("corrupt.json");
    fs::write(&corrupt_path, b"{this is not json").unwrap();
    let err = PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&corrupt_path))
        .unwrap_err()
        .to_string();
    assert!(err.contains("fail-closed") || err.contains("Refusing to start"));
    assert!(err.contains("--reset-ledger"));

    // 2. Unsupported schema version
    let wrong_ver = tmp.path().join("wrong_ver.json");
    fs::write(
        &wrong_ver,
        r#"{"version": 99, "updated_at_unix": 1700000000, "entries": []}"#,
    )
    .unwrap();
    let err = PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&wrong_ver))
        .unwrap_err()
        .to_string();
    assert!(err.contains("unsupported ledger version"));

    // 3. Wrong JSON file (e.g., a SpendingPolicy JSON accidentally passed as --state-file)
    let wrong_file = tmp.path().join("policy_not_ledger.json");
    fs::write(&wrong_file, policy.to_json_pretty().unwrap()).unwrap();
    assert!(
        PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&wrong_file)).is_err()
    );

    // 4. Oversized file (> MAX_LEDGER_FILE_BYTES)
    let oversized = tmp.path().join("oversized.json");
    let big = vec![b' '; (MAX_LEDGER_FILE_BYTES + 64) as usize];
    fs::write(&oversized, big).unwrap();
    let err = PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&oversized))
        .unwrap_err()
        .to_string();
    assert!(err.contains("exceeds maximum"), "unexpected error: {}", err);

    // 5. Explicit reset_ledger=true recovers a corrupt file cleanly
    let recovered = PolicyEngine::with_ledger(
        policy.clone(),
        LedgerConfig::persistent(&corrupt_path).with_reset_ledger(true),
    )
    .unwrap();
    assert_eq!(recovered.ledger_mode(), LedgerMode::Persistent);
    assert_eq!(recovered.spent_last_24h(), 0);
    assert_eq!(recovered.ledger_count(), 0);

    // 6. Unix-only: unreadable (0000) file and symlink fail closed
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let symlink_path = tmp.path().join("symlink.json");
        symlink(&corrupt_path, &symlink_path).unwrap();
        let err =
            PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&symlink_path))
                .unwrap_err()
                .to_string();
        assert!(err.contains("symlink"));

        // Skip unreadable permission check if running as root (root bypasses 0000 DAC perms)
        let is_root = fs::metadata("/proc/self")
            .ok()
            .map(|_| std::env::var("USER").as_deref() == Ok("root"))
            .unwrap_or(false);
        if !is_root {
            let unreadable = tmp.path().join("unreadable.json");
            fs::write(
                &unreadable,
                r#"{"version":1,"updated_at_unix":1,"entries":[]}"#,
            )
            .unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            let res =
                PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&unreadable));
            // Restore permissions before TempDirGuard cleanup
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
            assert!(res.is_err());
        }
    }
}

#[cfg(unix)]
#[test]
fn test_unix_file_and_dir_permissions_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("perms");
    let state_dir = tmp.path().join("nested_state");
    let ledger_path = state_dir.join("mcp-ledger.json");

    let mut engine = PolicyEngine::with_ledger(
        SpendingPolicy::default(),
        LedgerConfig::persistent(&ledger_path),
    )
    .unwrap();

    let dir_mode = fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "state dir should be 0700, got {:o}",
        dir_mode
    );

    let file_mode = fs::metadata(&ledger_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        file_mode, 0o600,
        "initial ledger file should be 0600, got {:o}",
        file_mode
    );

    // After atomic rewrite, replaced file MUST still have 0600 permissions
    engine.try_record_spend(12_345).unwrap();
    let updated_mode = fs::metadata(&ledger_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        updated_mode, 0o600,
        "updated ledger file should remain 0600, got {:o}",
        updated_mode
    );
}

#[test]
fn test_concurrent_threads_cannot_double_spend_budget() {
    let tmp = TempDirGuard::new("threads");
    let ledger_path = tmp.path().join("shared-ledger.json");

    let policy = SpendingPolicy {
        allow_mainnet: false,
        max_sats_per_tx: 50_000,
        daily_limit_sats: 100_000,
        require_allowlist: false,
        allowed_destinations: Vec::new(),
        require_human_approval_above_sats: None,
        max_fee_rate_sat_vb: 50,
        max_fee_sats: 10_000,
    };

    // Initialize once before spawning threads
    let _init =
        PolicyEngine::with_ledger(policy.clone(), LedgerConfig::persistent(&ledger_path)).unwrap();

    let thread_count = 8usize;
    let attempts_per_thread = 4usize;
    let spend_each = 20_000u64; // Budget = 100,000 => EXACTLY 5 total spends allowed!

    let barrier = Arc::new(Barrier::new(thread_count));
    let mut handles = Vec::with_capacity(thread_count);

    for tid in 0..thread_count {
        let p = policy.clone();
        let path = ledger_path.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut engine = PolicyEngine::with_ledger(
                p,
                LedgerConfig::persistent(&path).with_lock_timeout(Duration::from_secs(15)),
            )
            .unwrap();
            b.wait();
            let mut allowed_count = 0usize;
            for attempt in 0..attempts_per_thread {
                let dec = engine
                    .evaluate_and_record_spend(
                        &sample_testnet_spend(spend_each),
                        Some(format!("t{}_a{}", tid, attempt)),
                    )
                    .unwrap();
                if !dec.is_denied() {
                    allowed_count += 1;
                }
            }
            allowed_count
        }));
    }

    let total_allowed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(
        total_allowed, 5,
        "Expected exactly 5 spends of 20k against 100k budget, got {}",
        total_allowed
    );

    let verifier =
        PolicyEngine::with_ledger(policy, LedgerConfig::persistent(&ledger_path)).unwrap();
    assert_eq!(verifier.spent_last_24h(), 100_000);
    assert_eq!(verifier.remaining_daily_budget(), 0);
    assert_eq!(verifier.ledger_count(), 5);
}

#[test]
fn test_concurrent_processes_cannot_double_spend_budget() {
    let tmp = TempDirGuard::new("procs");
    let ledger_path = tmp.path().join("proc-ledger.json");
    let bin = env!("CARGO_BIN_EXE_rustywallet-mcp");

    // Pre-initialize ledger so all child processes start against a valid file
    let init_policy = SpendingPolicy {
        max_sats_per_tx: 50_000,
        daily_limit_sats: 100_000,
        ..SpendingPolicy::default()
    };
    let _ = PolicyEngine::with_ledger(init_policy, LedgerConfig::persistent(&ledger_path)).unwrap();

    // Spawn 6 concurrent OS processes, each requesting a 40,000 sat PSBT against a 100,000 daily cap.
    // At most 2 (and since all 6 are valid, exactly 2) MUST succeed (80,000 <= 100,000).
    let proc_count = 6usize;
    let mut children = Vec::with_capacity(proc_count);

    for idx in 0..proc_count {
        let mut child = Command::new(bin)
            .args([
                "--state-file",
                ledger_path.to_str().unwrap(),
                "--max-tx-sats",
                "50000",
                "--daily-limit-sats",
                "100000",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let stdin = child.stdin.as_mut().unwrap();
            stdin
                .write_all(build_psbt_rpc_line((idx + 1) as i64, 40_000).as_bytes())
                .unwrap();
        }
        children.push(child);
    }

    let mut emitted_count = 0usize;
    let mut denied_count = 0usize;

    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "child stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let line = stdout.lines().next().unwrap();
        let resp: JsonRpcResponse = serde_json::from_str(line).unwrap();
        assert!(
            resp.error.is_none(),
            "unexpected rpc error: {:?}",
            resp.error
        );
        let res = resp.result.unwrap();
        let is_err = res.get("isError").and_then(Value::as_bool).unwrap_or(false);
        let payload: Value =
            serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        if !is_err && payload.get("psbt_base64").is_some() {
            emitted_count += 1;
        } else {
            assert_eq!(payload["policy_decision"]["status"], "denied");
            denied_count += 1;
        }
    }

    assert_eq!(
        emitted_count, 2,
        "Expected exactly 2 concurrent processes to emit 40k PSBTs against 100k cap, got {} emitted / {} denied",
        emitted_count, denied_count
    );
    assert_eq!(denied_count, proc_count - 2);

    // Final ledger on disk must record exactly 80,000 sats
    let verify_engine = PolicyEngine::with_ledger(
        SpendingPolicy {
            max_sats_per_tx: 50_000,
            daily_limit_sats: 100_000,
            ..SpendingPolicy::default()
        },
        LedgerConfig::persistent(&ledger_path),
    )
    .unwrap();
    assert_eq!(verify_engine.spent_last_24h(), 80_000);
    assert_eq!(verify_engine.remaining_daily_budget(), 20_000);
}

#[test]
fn test_binary_env_var_xdg_default_ephemeral_and_corrupt_reset_flags() {
    let tmp = TempDirGuard::new("cli_modes");
    let bin = env!("CARGO_BIN_EXE_rustywallet-mcp");

    // 1. RUSTYWALLET_MCP_STATE env var persists across binary restarts
    let env_ledger = tmp.path().join("env-ledger.json");
    for run_idx in 0..2 {
        let mut child = Command::new(bin)
            .env(ENV_STATE_FILE, &env_ledger)
            .args(["--max-tx-sats", "60000", "--daily-limit-sats", "100000"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let stdin = child.stdin.as_mut().unwrap();
            stdin
                .write_all(build_psbt_rpc_line(1, 60_000).as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let resp: JsonRpcResponse =
            serde_json::from_str(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
        let res = resp.result.unwrap();
        let is_err = res.get("isError").and_then(Value::as_bool).unwrap_or(false);
        if run_idx == 0 {
            assert!(!is_err, "first 60k PSBT must succeed");
        } else {
            assert!(is_err, "second 60k PSBT after restart must be denied");
        }
    }

    // 2. XDG_STATE_HOME default path works when RUSTYWALLET_MCP_STATE is unset
    let xdg_dir = tmp.path().join("xdg_home");
    fs::create_dir_all(&xdg_dir).unwrap();
    let expected_xdg_ledger = xdg_dir.join("rustywallet").join("mcp-ledger.json");
    let mut child = Command::new(bin)
        .env_remove(ENV_STATE_FILE)
        .env("XDG_STATE_HOME", &xdg_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"uri\":\"rustywallet://policy\"}}\n",
            )
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(expected_xdg_ledger.exists());

    // 3. Corrupt ledger causes non-zero exit (fail closed), and --reset-ledger recovers
    fs::write(&env_ledger, b"CORRUPTED").unwrap();
    let fail_out = Command::new(bin)
        .args(["--state-file", env_ledger.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(fail_stderr.contains("--reset-ledger"));

    let reset_out = Command::new(bin)
        .args([
            "--state-file",
            env_ledger.to_str().unwrap(),
            "--reset-ledger",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        reset_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reset_out.stderr)
    );
    assert!(String::from_utf8_lossy(&reset_out.stderr).contains("--reset-ledger"));

    // 4. --ephemeral-ledger prints loud warnings in stderr, initialize, policy, and capabilities
    let mut eph_child = Command::new(bin)
        .args(["--ephemeral-ledger"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = eph_child.stdin.as_mut().unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .unwrap();
        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"resources/read\",\"params\":{\"uri\":\"rustywallet://policy\"}}\n",
            )
            .unwrap();
        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/read\",\"params\":{\"uri\":\"rustywallet://capabilities\"}}\n",
            )
            .unwrap();
    }
    let eph_out = eph_child.wait_with_output().unwrap();
    assert!(eph_out.status.success());
    let eph_stderr = String::from_utf8_lossy(&eph_out.stderr);
    assert!(eph_stderr.contains("EPHEMERAL LEDGER"));

    let lines: Vec<String> = String::from_utf8(eph_out.stdout)
        .unwrap()
        .lines()
        .map(ToString::to_string)
        .collect();
    assert_eq!(lines.len(), 3);

    let init_resp: JsonRpcResponse = serde_json::from_str(&lines[0]).unwrap();
    assert!(init_resp.result.unwrap()["instructions"]
        .as_str()
        .unwrap()
        .contains("EPHEMERAL LEDGER"));

    let pol_resp: JsonRpcResponse = serde_json::from_str(&lines[1]).unwrap();
    let pol_json: Value = serde_json::from_str(
        pol_resp.result.unwrap()["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pol_json["ledger_mode"], "ephemeral");
    assert!(pol_json["ledger_path"].is_null());
    assert!(pol_json["ephemeral_warning"]
        .as_str()
        .unwrap()
        .contains("EPHEMERAL LEDGER"));

    let cap_resp: JsonRpcResponse = serde_json::from_str(&lines[2]).unwrap();
    let cap_json: Value = serde_json::from_str(
        cap_resp.result.unwrap()["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cap_json["ledger_mode"], "ephemeral");
    assert!(cap_json["ephemeral_warning"]
        .as_str()
        .unwrap()
        .contains("EPHEMERAL LEDGER"));
}
