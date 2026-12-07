//! Bitcoin Core `-regtest` consensus verification and adversarial parser stress suite
//! for `rustywallet`.
//!
//! This crate exposes a lightweight, async Bitcoin Core JSON-RPC client ([`rpc::BitcoinRpcClient`])
//! and an auto-discovering regtest harness ([`rpc::RegtestHarness`]) used by the integration test
//! suites in `tests/regtest_consensus.rs` and `tests/parser_adversarial_stress.rs`.

pub mod rpc;

pub use rpc::{
    BitcoinRpcClient, BlockchainInfo, FundedUtxo, MempoolAcceptResult, RegtestHarness, Result,
    RpcError,
};
