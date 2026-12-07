//! CLI binary entrypoint for `rustywallet-mcp`.
//!
//! Runs a non-custodial, policy-guarded Bitcoin Model Context Protocol (MCP)
//! JSON-RPC 2.0 server over `stdin`/`stdout`. All diagnostic messages go strictly
//! to `stderr` so `stdout` remains clean JSON-RPC.

#![forbid(unsafe_code)]

use rustywallet_mcp::{run_stdio, McpError, SpendingPolicy};
use std::path::PathBuf;
use std::process::ExitCode;

struct CliOptions {
    policy_path: Option<PathBuf>,
    allow_mainnet: bool,
    max_tx_sats: Option<u64>,
    daily_limit_sats: Option<u64>,
    show_help: bool,
    show_version: bool,
}

fn print_help() {
    eprintln!(
        "rustywallet-mcp {} — Non-custodial, policy-guarded Bitcoin MCP server (stdio JSON-RPC 2.0)\n\n\
         USAGE:\n\
         \x20 rustywallet-mcp [OPTIONS]\n\n\
         OPTIONS:\n\
         \x20 --policy <PATH>           Load SpendingPolicy JSON file\n\
         \x20 --allow-mainnet           Permit mainnet spending (disabled by default)\n\
         \x20 --max-tx-sats <SATS>      Override per-transaction spending limit\n\
         \x20 --daily-limit-sats <SATS> Override rolling 24-hour spending limit\n\
         \x20 -h, --help                Print help information\n\
         \x20 -V, --version             Print version information",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        policy_path: None,
        allow_mainnet: false,
        max_tx_sats: None,
        daily_limit_sats: None,
        show_help: false,
        show_version: false,
    };

    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => opts.show_help = true,
            "-V" | "--version" => opts.show_version = true,
            "--allow-mainnet" => opts.allow_mainnet = true,
            "--policy" => {
                let path = iter
                    .next()
                    .ok_or_else(|| "Missing path after --policy".to_string())?;
                opts.policy_path = Some(PathBuf::from(path));
            }
            "--max-tx-sats" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing satoshi integer after --max-tx-sats".to_string())?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --max-tx-sats value: '{}'", val))?;
                opts.max_tx_sats = Some(parsed);
            }
            "--daily-limit-sats" => {
                let val = iter.next().ok_or_else(|| {
                    "Missing satoshi integer after --daily-limit-sats".to_string()
                })?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --daily-limit-sats value: '{}'", val))?;
                opts.daily_limit_sats = Some(parsed);
            }
            other => {
                return Err(format!("Unknown argument: '{}' (run with --help)", other));
            }
        }
    }

    Ok(opts)
}

fn build_policy(opts: &CliOptions) -> Result<SpendingPolicy, McpError> {
    let mut policy = match &opts.policy_path {
        Some(path) => SpendingPolicy::from_file(path)?,
        None => SpendingPolicy::default(),
    };

    if opts.allow_mainnet {
        policy.allow_mainnet = true;
    }
    if let Some(max_tx) = opts.max_tx_sats {
        policy.max_sats_per_tx = max_tx;
    }
    if let Some(daily) = opts.daily_limit_sats {
        policy.daily_limit_sats = daily;
    }

    Ok(policy)
}

#[tokio::main]
async fn main() -> ExitCode {
    let opts = match parse_args(std::env::args()) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("error: {}", msg);
            return ExitCode::from(2);
        }
    };

    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if opts.show_version {
        println!("rustywallet-mcp {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let policy = match build_policy(&opts) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(1);
        }
    };

    if let Err(e) = run_stdio(policy).await {
        eprintln!("rustywallet-mcp error: {}", e);
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_arg_parsing_and_policy_overrides() {
        let opts = parse_args([
            "rustywallet-mcp".to_string(),
            "--allow-mainnet".to_string(),
            "--max-tx-sats".to_string(),
            "250000".to_string(),
            "--daily-limit-sats".to_string(),
            "1000000".to_string(),
        ])
        .unwrap();
        let policy = build_policy(&opts).unwrap();
        assert!(policy.allow_mainnet);
        assert_eq!(policy.max_sats_per_tx, 250_000);
        assert_eq!(policy.daily_limit_sats, 1_000_000);

        assert!(parse_args(["rustywallet-mcp".to_string(), "--bogus".to_string()]).is_err());
        assert!(parse_args([
            "rustywallet-mcp".to_string(),
            "--max-tx-sats".to_string(),
            "abc".to_string()
        ])
        .is_err());
    }
}
