use anyhow::{anyhow, Result};
use rustywallet::mcp::{run_stdio, SpendingPolicy};
use std::path::Path;

pub fn run(
    policy_path: Option<&str>,
    allow_mainnet: bool,
    max_tx_sats: Option<u64>,
    daily_limit_sats: Option<u64>,
) -> Result<()> {
    let mut policy = match policy_path {
        Some(path) => SpendingPolicy::from_file(Path::new(path))
            .map_err(|e| anyhow!("Failed to load MCP spending policy '{}': {}", path, e))?,
        None => SpendingPolicy::default(),
    };

    if allow_mainnet {
        policy.allow_mainnet = true;
    }
    if let Some(max_tx) = max_tx_sats {
        policy.max_sats_per_tx = max_tx;
    }
    if let Some(daily) = daily_limit_sats {
        policy.daily_limit_sats = daily;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow!("Failed to initialize async runtime for MCP server: {}", e))?;

    rt.block_on(run_stdio(policy))
        .map_err(|e| anyhow!("MCP stdio server error: {}", e))
}
