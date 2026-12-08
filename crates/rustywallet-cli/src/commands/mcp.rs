use anyhow::{anyhow, Result};
use rustywallet::mcp::{
    resolve_ledger_path_from_env, LedgerConfig, LedgerMode, McpServer, PolicyEngine,
    SpendingPolicy, EPHEMERAL_LEDGER_WARNING,
};
use std::path::Path;

pub struct McpRunArgs<'a> {
    pub policy_path: Option<&'a str>,
    pub allow_mainnet: bool,
    pub max_tx_sats: Option<u64>,
    pub daily_limit_sats: Option<u64>,
    pub state_file: Option<&'a str>,
    pub ephemeral_ledger: bool,
    pub reset_ledger: bool,
}

fn build_policy(args: &McpRunArgs<'_>) -> Result<SpendingPolicy> {
    let mut policy = match args.policy_path {
        Some(path) => SpendingPolicy::from_file(Path::new(path))
            .map_err(|e| anyhow!("Failed to load MCP spending policy '{}': {}", path, e))?,
        None => SpendingPolicy::default(),
    };

    if args.allow_mainnet {
        policy.allow_mainnet = true;
    }
    if let Some(max_tx) = args.max_tx_sats {
        policy.max_sats_per_tx = max_tx;
    }
    if let Some(daily) = args.daily_limit_sats {
        policy.daily_limit_sats = daily;
    }

    Ok(policy)
}

fn build_ledger_config(args: &McpRunArgs<'_>) -> Result<LedgerConfig> {
    if args.ephemeral_ledger && args.state_file.is_some() {
        return Err(anyhow!(
            "--ephemeral-ledger and --state-file are mutually exclusive; choose one"
        ));
    }
    if args.ephemeral_ledger && args.reset_ledger {
        return Err(anyhow!(
            "--reset-ledger cannot be combined with --ephemeral-ledger"
        ));
    }
    if args.ephemeral_ledger {
        return Ok(LedgerConfig::ephemeral());
    }

    let path = resolve_ledger_path_from_env(args.state_file.map(Path::new))
        .map_err(|e| anyhow!("Failed to resolve MCP spend ledger path: {}", e))?;
    Ok(LedgerConfig::persistent(path).with_reset_ledger(args.reset_ledger))
}

pub fn run(args: McpRunArgs<'_>) -> Result<()> {
    let policy = build_policy(&args)?;
    let ledger_config = build_ledger_config(&args)?;

    // Validate/open the ledger synchronously so corrupt or unreadable ledgers fail closed
    // before accepting any JSON-RPC messages.
    let engine = PolicyEngine::with_ledger(policy, ledger_config)
        .map_err(|e| anyhow!("Failed to initialize MCP spend ledger: {}", e))?;

    match engine.ledger_mode() {
        LedgerMode::Persistent => {
            if let Some(path) = engine.ledger_path() {
                if args.reset_ledger {
                    eprintln!(
                        "rustywallet mcp: WARNING: --reset-ledger explicitly reset persistent spend ledger at {}",
                        path.display()
                    );
                }
                eprintln!(
                    "rustywallet mcp: persistent spend ledger active at {} (remaining 24h budget: {} sats)",
                    path.display(),
                    engine.remaining_daily_budget()
                );
            }
        }
        LedgerMode::Ephemeral => {
            eprintln!("rustywallet mcp: {}", EPHEMERAL_LEDGER_WARNING);
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow!("Failed to initialize async runtime for MCP server: {}", e))?;

    let mut server = McpServer::with_policy_engine(engine);
    rt.block_on(server.run_stdio())
        .map_err(|e| anyhow!("MCP stdio server error: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_mcp_policy_and_ledger_flags_parity() {
        let dir =
            std::env::temp_dir().join(format!("rustywallet_cli_mcp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ledger_path = dir.join("mcp-ledger.json");
        let ledger_str = ledger_path.to_str().unwrap();

        let args = McpRunArgs {
            policy_path: None,
            allow_mainnet: false,
            max_tx_sats: Some(25_000),
            daily_limit_sats: Some(100_000),
            state_file: Some(ledger_str),
            ephemeral_ledger: false,
            reset_ledger: false,
        };
        let policy = build_policy(&args).unwrap();
        assert!(!policy.allow_mainnet);
        assert_eq!(policy.max_sats_per_tx, 25_000);
        assert_eq!(policy.daily_limit_sats, 100_000);

        let cfg = build_ledger_config(&args).unwrap();
        assert_eq!(cfg.mode, LedgerMode::Persistent);
        assert_eq!(cfg.state_file.as_deref(), Some(ledger_path.as_path()));
        assert!(!cfg.reset_ledger);

        // Fresh persistent ledger initializes cleanly and persists spend across restarts
        {
            let mut engine = PolicyEngine::with_ledger(policy.clone(), cfg.clone()).unwrap();
            assert_eq!(engine.ledger_mode(), LedgerMode::Persistent);
            engine.try_record_spend(20_000).unwrap();
            assert_eq!(engine.remaining_daily_budget(), 80_000);
        }
        {
            let engine = PolicyEngine::with_ledger(policy.clone(), cfg.clone()).unwrap();
            assert_eq!(engine.spent_last_24h(), 20_000);
            assert_eq!(engine.remaining_daily_budget(), 80_000);
        }

        // Corrupt ledger fails closed without --reset-ledger
        std::fs::write(&ledger_path, b"{not-valid-json").unwrap();
        assert!(PolicyEngine::with_ledger(policy.clone(), cfg).is_err());

        // --reset-ledger explicitly recovers from corrupt ledger
        let reset_args = McpRunArgs {
            reset_ledger: true,
            ..args
        };
        let reset_cfg = build_ledger_config(&reset_args).unwrap();
        assert!(reset_cfg.reset_ledger);
        let recovered = PolicyEngine::with_ledger(policy, reset_cfg).unwrap();
        assert_eq!(recovered.spent_last_24h(), 0);
        assert_eq!(recovered.remaining_daily_budget(), 100_000);

        // --ephemeral-ledger works and rejects conflicts with --state-file / --reset-ledger
        let eph_args = McpRunArgs {
            policy_path: None,
            allow_mainnet: false,
            max_tx_sats: None,
            daily_limit_sats: None,
            state_file: None,
            ephemeral_ledger: true,
            reset_ledger: false,
        };
        assert_eq!(
            build_ledger_config(&eph_args).unwrap().mode,
            LedgerMode::Ephemeral
        );

        let conflict_state = McpRunArgs {
            state_file: Some(ledger_str),
            ..eph_args
        };
        assert!(build_ledger_config(&conflict_state).is_err());

        let conflict_reset = McpRunArgs {
            reset_ledger: true,
            ..eph_args
        };
        assert!(build_ledger_config(&conflict_reset).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
