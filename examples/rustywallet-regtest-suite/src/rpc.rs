//! Minimal, resilient Bitcoin Core JSON-RPC 1.0/2.0 client and `-regtest` node harness.
//!
//! Supports either:
//! 1. Connecting to an externally managed `bitcoind -regtest` via `BITCOIND_RPC_URL`
//!    (plus optional `BITCOIND_RPC_USER` / `BITCOIND_RPC_PASS`, defaulting to
//!    `rustywallet` / `rustywallet`).
//! 2. Automatically spawning an isolated temporary `bitcoind -regtest` daemon if
//!    `bitcoind` is present on `PATH`.
//!
//! When neither is available, [`RegtestHarness::connect_or_spawn`] returns `Ok(None)` so
//! local test runs skip gracefully — unless `REQUIRE_BITCOIND=1` is set (as in CI), in
//! which case missing `bitcoind` returns an explicit [`RpcError::MissingBitcoind`].

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default RPC username used for regtest automation.
pub const DEFAULT_RPC_USER: &str = "rustywallet";

/// Default RPC password used for regtest automation.
pub const DEFAULT_RPC_PASS: &str = "rustywallet";

/// Default wallet name created/loaded on the regtest node.
pub const DEFAULT_WALLET_NAME: &str = "rustywallet_regtest";

/// Result alias for Bitcoin Core RPC operations.
pub type Result<T> = std::result::Result<T, RpcError>;

/// Errors returned by [`BitcoinRpcClient`] and [`RegtestHarness`].
#[derive(Debug, Error)]
pub enum RpcError {
    /// Transport-level HTTP failure.
    #[error("HTTP error communicating with bitcoind: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Structured JSON-RPC error returned by Bitcoin Core.
    #[error("Bitcoin Core RPC error {code}: {message}")]
    Rpc {
        /// Bitcoin Core JSON-RPC numeric error code.
        code: i64,
        /// Human-readable error message from Bitcoin Core.
        message: String,
    },

    /// Local filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Hex decoding failure.
    #[error("Hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    /// Connected node is not running on regtest.
    #[error("Refusing to run regtest suite against non-regtest chain '{chain}'")]
    NotRegtest {
        /// Chain identifier reported by `getblockchaininfo`.
        chain: String,
    },

    /// `REQUIRE_BITCOIND=1` was set, but neither `BITCOIND_RPC_URL` nor `bitcoind` in PATH exists.
    #[error("bitcoind is required (REQUIRE_BITCOIND=1) but unavailable: {0}")]
    MissingBitcoind(String),

    /// Unexpected or missing fields in a Bitcoin Core response.
    #[error("Unexpected Bitcoin Core RPC response: {0}")]
    UnexpectedResponse(String),

    /// Timed out waiting for `bitcoind` RPC readiness.
    #[error("Timed out waiting for bitcoind RPC readiness: {0}")]
    Timeout(String),
}

#[derive(Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: Value,
}

#[derive(Deserialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    result: Option<Value>,
    error: Option<JsonRpcErrorObj>,
}

/// Subset of fields returned by Bitcoin Core's `getblockchaininfo` RPC.
#[derive(Debug, Clone, Deserialize)]
pub struct BlockchainInfo {
    /// Active chain name (`"regtest"`, `"main"`, `"test"`, `"signet"`).
    pub chain: String,
    /// Current validated block height.
    pub blocks: u64,
    /// Current best known header height.
    pub headers: u64,
    /// Hex hash of the current best block.
    pub bestblockhash: String,
}

/// Single entry returned by Bitcoin Core's `testmempoolaccept` RPC.
#[derive(Debug, Clone, Deserialize)]
pub struct MempoolAcceptResult {
    /// Display-order transaction ID.
    pub txid: String,
    /// Whether the transaction passed mempool & consensus validation.
    pub allowed: bool,
    /// Optional rejection reason when `allowed == false`.
    #[serde(rename = "reject-reason")]
    pub reject_reason: Option<String>,
    /// Virtual size in vbytes when accepted.
    pub vsize: Option<u64>,
}

/// Metadata describing a confirmed funding UTXO created on regtest.
#[derive(Debug, Clone)]
pub struct FundedUtxo {
    /// Display-order txid hex returned by Bitcoin Core.
    pub txid_hex: String,
    /// Wire-order (reversed) 32-byte txid ready for `TxInput::new`.
    pub wire_txid: [u8; 32],
    /// Output index (`n`) matching the funded scriptPubKey.
    pub vout: u32,
    /// Exact output value in satoshis.
    pub value: u64,
    /// Exact funded `scriptPubKey` bytes.
    pub script_pubkey: Vec<u8>,
}

/// Async HTTP JSON-RPC client for Bitcoin Core.
#[derive(Clone)]
pub struct BitcoinRpcClient {
    http: reqwest::Client,
    url: String,
    rpc_user: String,
    rpc_pass: String,
    request_id: Arc<AtomicU64>,
}

impl fmt::Debug for BitcoinRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinRpcClient")
            .field("url", &self.url)
            .field("rpc_user", &self.rpc_user)
            .field("rpc_pass", &"[REDACTED]")
            .finish()
    }
}

impl BitcoinRpcClient {
    /// Create a new Bitcoin Core JSON-RPC client with HTTP Basic Auth.
    pub fn new(
        url: impl Into<String>,
        rpc_user: impl Into<String>,
        rpc_pass: impl Into<String>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;

        Ok(Self {
            http,
            url: url.into(),
            rpc_user: rpc_user.into(),
            rpc_pass: rpc_pass.into(),
            request_id: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Return the configured endpoint URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Return a cloned client scoped to `/wallet/<wallet_name>`.
    pub fn with_wallet(&self, wallet_name: &str) -> Self {
        let base = strip_wallet_path(&self.url);
        let wallet_url = format!("{}/wallet/{}", base.trim_end_matches('/'), wallet_name);
        Self {
            http: self.http.clone(),
            url: wallet_url,
            rpc_user: self.rpc_user.clone(),
            rpc_pass: self.rpc_pass.clone(),
            request_id: Arc::clone(&self.request_id),
        }
    }

    /// Invoke an arbitrary Bitcoin Core JSON-RPC method and deserialize its `result`.
    pub async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let value = self.call_raw(method, params).await?;
        Ok(serde_json::from_value(value)?)
    }

    /// Invoke an arbitrary Bitcoin Core JSON-RPC method and return the raw JSON `result`.
    pub async fn call_raw(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.request_id.fetch_add(1, Ordering::Relaxed);
        let payload = JsonRpcRequest {
            jsonrpc: "1.0",
            id,
            method,
            params,
        };

        let response = self
            .http
            .post(&self.url)
            .basic_auth(&self.rpc_user, Some(&self.rpc_pass))
            .json(&payload)
            .send()
            .await?;

        let status = response.status();
        let body = response.text().await?;

        // Bitcoin Core returns HTTP 500 with a structured JSON-RPC error object on RPC failures.
        if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse>(&body) {
            if let Some(err) = parsed.error {
                return Err(RpcError::Rpc {
                    code: err.code,
                    message: err.message,
                });
            }
            if status.is_success() {
                return Ok(parsed.result.unwrap_or(Value::Null));
            }
        }

        Err(RpcError::UnexpectedResponse(format!(
            "HTTP {} from {} for method '{}': {}",
            status, self.url, method, body
        )))
    }

    /// Call `createwallet`.
    pub async fn createwallet(&self, wallet_name: &str) -> Result<Value> {
        self.call_raw("createwallet", json!([wallet_name])).await
    }

    /// Call `loadwallet`.
    pub async fn loadwallet(&self, wallet_name: &str) -> Result<Value> {
        self.call_raw("loadwallet", json!([wallet_name])).await
    }

    /// Call `listwallets`.
    pub async fn listwallets(&self) -> Result<Vec<String>> {
        self.call("listwallets", json!([])).await
    }

    /// Ensure `wallet_name` exists and is loaded, returning a wallet-scoped client.
    pub async fn ensure_wallet(&self, wallet_name: &str) -> Result<BitcoinRpcClient> {
        let loaded = self.listwallets().await?;
        if loaded.iter().any(|w| w == wallet_name) {
            return Ok(self.with_wallet(wallet_name));
        }

        match self.createwallet(wallet_name).await {
            Ok(_) => Ok(self.with_wallet(wallet_name)),
            Err(RpcError::Rpc { code, message })
                if code == -4
                    || code == -35
                    || message.to_ascii_lowercase().contains("already exists") =>
            {
                match self.loadwallet(wallet_name).await {
                    Ok(_) => Ok(self.with_wallet(wallet_name)),
                    Err(RpcError::Rpc {
                        message: load_msg, ..
                    }) if load_msg.to_ascii_lowercase().contains("already loaded") => {
                        Ok(self.with_wallet(wallet_name))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Call `getbalance` (in BTC).
    pub async fn getbalance(&self) -> Result<f64> {
        self.call("getbalance", json!([])).await
    }

    /// Call `getnewaddress`.
    pub async fn getnewaddress(
        &self,
        label: Option<&str>,
        address_type: Option<&str>,
    ) -> Result<String> {
        let params = match (label, address_type) {
            (Some(l), Some(t)) => json!([l, t]),
            (Some(l), None) => json!([l]),
            (None, Some(t)) => json!(["", t]),
            (None, None) => json!([]),
        };
        self.call("getnewaddress", params).await
    }

    /// Call `generatetoaddress`.
    pub async fn generatetoaddress(&self, nblocks: u64, address: &str) -> Result<Vec<String>> {
        self.call("generatetoaddress", json!([nblocks, address]))
            .await
    }

    /// Call `sendtoaddress` using exact satoshi-to-BTC decimal formatting.
    pub async fn sendtoaddress(&self, address: &str, amount_sats: u64) -> Result<String> {
        let amount_btc = format_sats_as_btc(amount_sats);
        self.call("sendtoaddress", json!([address, amount_btc]))
            .await
    }

    /// Call `sendrawtransaction`.
    pub async fn sendrawtransaction(&self, tx_hex: &str) -> Result<String> {
        self.call("sendrawtransaction", json!([tx_hex])).await
    }

    /// Call `getrawtransaction`.
    pub async fn getrawtransaction(&self, txid: &str, verbose: bool) -> Result<Value> {
        self.call_raw("getrawtransaction", json!([txid, verbose]))
            .await
    }

    /// Call `gettxout`. Returns `Ok(None)` when the outpoint is spent or unknown.
    pub async fn gettxout(
        &self,
        txid: &str,
        vout: u32,
        include_mempool: bool,
    ) -> Result<Option<Value>> {
        let val = self
            .call_raw("gettxout", json!([txid, vout, include_mempool]))
            .await?;
        if val.is_null() {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }

    /// Call `testmempoolaccept`.
    pub async fn testmempoolaccept(&self, raw_txs: &[&str]) -> Result<Vec<MempoolAcceptResult>> {
        self.call("testmempoolaccept", json!([raw_txs])).await
    }

    /// Call `getmempoolentry`.
    pub async fn getmempoolentry(&self, txid: &str) -> Result<Value> {
        self.call_raw("getmempoolentry", json!([txid])).await
    }

    /// Call `getblockchaininfo`.
    pub async fn getblockchaininfo(&self) -> Result<BlockchainInfo> {
        self.call("getblockchaininfo", json!([])).await
    }

    /// Call `stop`.
    pub async fn stop(&self) -> Result<String> {
        self.call("stop", json!([])).await
    }

    /// Inspect a transaction via `getrawtransaction(txid, true)` and locate the output matching
    /// `expected_script_pubkey`, returning `(vout, value_sats)`.
    pub async fn find_utxo_in_tx(
        &self,
        txid: &str,
        expected_script_pubkey: &[u8],
    ) -> Result<(u32, u64)> {
        let expected_hex = hex::encode(expected_script_pubkey);
        let raw_tx = self.getrawtransaction(txid, true).await?;
        let vouts = raw_tx
            .get("vout")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                RpcError::UnexpectedResponse(format!(
                    "getrawtransaction({txid}, true) missing 'vout' array"
                ))
            })?;

        for out in vouts {
            let spk_hex = out
                .get("scriptPubKey")
                .and_then(|s| s.get("hex"))
                .and_then(Value::as_str);
            if spk_hex == Some(expected_hex.as_str()) {
                let n = out.get("n").and_then(Value::as_u64).ok_or_else(|| {
                    RpcError::UnexpectedResponse(format!("vout entry in {txid} missing 'n'"))
                })?;
                let vout = u32::try_from(n).map_err(|_| {
                    RpcError::UnexpectedResponse(format!("vout index {n} overflows u32"))
                })?;
                let value_sats = btc_value_to_sats(out.get("value").unwrap_or(&Value::Null))?;
                return Ok((vout, value_sats));
            }
        }

        Err(RpcError::UnexpectedResponse(format!(
            "No output with scriptPubKey {expected_hex} found in tx {txid}"
        )))
    }
}

struct ManagedBitcoind {
    child: Child,
    datadir: PathBuf,
}

impl Drop for ManagedBitcoind {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

/// High-level regtest harness connecting to either an external `bitcoind` or an auto-spawned
/// temporary `bitcoind -regtest` instance.
pub struct RegtestHarness {
    root_client: BitcoinRpcClient,
    wallet_client: BitcoinRpcClient,
    miner_address: String,
    _managed: Option<ManagedBitcoind>,
}

impl RegtestHarness {
    /// Connect to `BITCOIND_RPC_URL` if configured, otherwise spawn a temporary local
    /// `bitcoind -regtest` if `bitcoind` is in `PATH`.
    ///
    /// Returns `Ok(None)` when neither is available and `REQUIRE_BITCOIND` is not `"1"`.
    pub async fn connect_or_spawn(test_name: &str) -> Result<Option<Self>> {
        let require = std::env::var("REQUIRE_BITCOIND")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        let (root_client, managed) = if let Ok(url) = std::env::var("BITCOIND_RPC_URL") {
            let trimmed = url.trim();
            if trimmed.is_empty() {
                return Self::handle_unavailable(
                    test_name,
                    require,
                    "BITCOIND_RPC_URL is set but empty",
                );
            }
            let user =
                std::env::var("BITCOIND_RPC_USER").unwrap_or_else(|_| DEFAULT_RPC_USER.to_string());
            let pass =
                std::env::var("BITCOIND_RPC_PASS").unwrap_or_else(|_| DEFAULT_RPC_PASS.to_string());
            let client = BitcoinRpcClient::new(trimmed.to_string(), user, pass)?;
            (client, None)
        } else if is_bitcoind_in_path() {
            let (client, managed_proc) = spawn_local_bitcoind()?;
            (client, Some(managed_proc))
        } else {
            return Self::handle_unavailable(
                test_name,
                require,
                "neither BITCOIND_RPC_URL is set nor 'bitcoind' is found in PATH",
            );
        };

        wait_for_rpc_ready(&root_client, Duration::from_secs(30)).await?;

        let info = root_client.getblockchaininfo().await?;
        if info.chain != "regtest" {
            return Err(RpcError::NotRegtest { chain: info.chain });
        }

        let wallet_client = root_client.ensure_wallet(DEFAULT_WALLET_NAME).await?;
        let miner_address = wallet_client
            .getnewaddress(Some("miner"), Some("bech32"))
            .await?;

        // Ensure coinbase maturity (101 blocks) and spendable balance >= 1 BTC.
        if info.blocks < 101 {
            let to_mine = 101 - info.blocks;
            wallet_client
                .generatetoaddress(to_mine, &miner_address)
                .await?;
        }
        let balance = wallet_client.getbalance().await?;
        if balance < 1.0 {
            wallet_client.generatetoaddress(101, &miner_address).await?;
        }

        Ok(Some(Self {
            root_client,
            wallet_client,
            miner_address,
            _managed: managed,
        }))
    }

    fn handle_unavailable(test_name: &str, require: bool, reason: &str) -> Result<Option<Self>> {
        if require {
            Err(RpcError::MissingBitcoind(format!("{test_name}: {reason}")))
        } else {
            eprintln!(
                "[SKIP] {test_name}: {reason}. Set BITCOIND_RPC_URL or install bitcoind in PATH \
                 (set REQUIRE_BITCOIND=1 to fail instead of skipping)."
            );
            Ok(None)
        }
    }

    /// Access the root (non-wallet-scoped) RPC client.
    pub fn root(&self) -> &BitcoinRpcClient {
        &self.root_client
    }

    /// Access the wallet-scoped RPC client.
    pub fn wallet(&self) -> &BitcoinRpcClient {
        &self.wallet_client
    }

    /// Return the miner payout address used for `generatetoaddress`.
    pub fn miner_address(&self) -> &str {
        &self.miner_address
    }

    /// Mine `count` regtest blocks to the harness's miner address.
    pub async fn mine_blocks(&self, count: u64) -> Result<Vec<String>> {
        self.wallet_client
            .generatetoaddress(count, &self.miner_address)
            .await
    }

    /// Allocate a fresh regtest bech32 sink address and return `(address, script_pubkey)`.
    pub async fn new_sink_address(&self) -> Result<(String, Vec<u8>)> {
        let addr_str = self
            .wallet_client
            .getnewaddress(Some("sink"), Some("bech32"))
            .await?;
        let parsed = addr_str
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| RpcError::UnexpectedResponse(format!("Invalid bitcoind address: {e}")))?
            .require_network(bitcoin::Network::Regtest)
            .map_err(|e| {
                RpcError::UnexpectedResponse(format!("bitcoind address not regtest: {e}"))
            })?;
        Ok((addr_str, parsed.script_pubkey().into_bytes()))
    }

    /// Fund `address` with `amount_sats`, mine 1 block, and return the confirmed [`FundedUtxo`].
    pub async fn fund_address(
        &self,
        address: &str,
        expected_script_pubkey: &[u8],
        amount_sats: u64,
    ) -> Result<FundedUtxo> {
        let txid_hex = self
            .wallet_client
            .sendtoaddress(address, amount_sats)
            .await?;
        self.mine_blocks(1).await?;

        let (vout, value) = self
            .wallet_client
            .find_utxo_in_tx(&txid_hex, expected_script_pubkey)
            .await?;
        let wire_txid = txid_hex_to_wire(&txid_hex)?;

        Ok(FundedUtxo {
            txid_hex,
            wire_txid,
            vout,
            value,
            script_pubkey: expected_script_pubkey.to_vec(),
        })
    }

    /// Cleanly stop an auto-spawned local `bitcoind` (no-op for externally managed nodes).
    pub async fn shutdown(self) -> Result<()> {
        if self._managed.is_some() {
            let _ = self.root_client.stop().await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(())
    }
}

/// Convert a 64-char display-order Bitcoin txid hex string into 32-byte wire byte order
/// (the order used in serialized transaction inputs and `TxInput::new`).
pub fn txid_hex_to_wire(txid_hex: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(txid_hex.trim())?;
    if bytes.len() != 32 {
        return Err(RpcError::UnexpectedResponse(format!(
            "Expected 32-byte txid hex, got {} bytes",
            bytes.len()
        )));
    }
    let mut wire = [0u8; 32];
    wire.copy_from_slice(&bytes);
    wire.reverse();
    Ok(wire)
}

/// Format an integer satoshi amount as an exact 8-decimal BTC string (`"0.00100000"`).
pub fn format_sats_as_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

/// Convert a JSON BTC value returned by Bitcoin Core into integer satoshis.
pub fn btc_value_to_sats(value: &Value) -> Result<u64> {
    if let Some(f) = value.as_f64() {
        if !f.is_finite() || f < 0.0 {
            return Err(RpcError::UnexpectedResponse(format!(
                "Invalid BTC amount: {f}"
            )));
        }
        return Ok((f * 100_000_000.0).round() as u64);
    }
    if let Some(u) = value.as_u64() {
        return u
            .checked_mul(100_000_000)
            .ok_or_else(|| RpcError::UnexpectedResponse(format!("BTC amount overflow: {u}")));
    }
    Err(RpcError::UnexpectedResponse(format!(
        "Expected numeric BTC value, got {value}"
    )))
}

fn strip_wallet_path(url: &str) -> &str {
    match url.find("/wallet/") {
        Some(idx) => &url[..idx],
        None => url,
    }
}

fn is_bitcoind_in_path() -> bool {
    Command::new("bitcoind")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn pick_unused_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn spawn_local_bitcoind() -> Result<(BitcoinRpcClient, ManagedBitcoind)> {
    let rpc_port = pick_unused_port()?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let datadir = std::env::temp_dir().join(format!(
        "rustywallet-regtest-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&datadir)?;

    let child = Command::new("bitcoind")
        .arg("-regtest")
        .arg("-server=1")
        .arg("-txindex=1")
        .arg("-fallbackfee=0.0002")
        .arg("-listen=0")
        .arg("-rpcbind=127.0.0.1")
        .arg("-rpcallowip=127.0.0.1")
        .arg(format!("-rpcport={rpc_port}"))
        .arg(format!("-rpcuser={DEFAULT_RPC_USER}"))
        .arg(format!("-rpcpassword={DEFAULT_RPC_PASS}"))
        .arg(format!("-datadir={}", datadir.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let url = format!("http://127.0.0.1:{rpc_port}");
    let client = BitcoinRpcClient::new(url, DEFAULT_RPC_USER, DEFAULT_RPC_PASS)?;
    Ok((client, ManagedBitcoind { child, datadir }))
}

async fn wait_for_rpc_ready(client: &BitcoinRpcClient, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();

    while Instant::now() < deadline {
        match client.getblockchaininfo().await {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }

    Err(RpcError::Timeout(format!(
        "bitcoind at {} did not respond within {:?}: {last_err}",
        client.url(),
        timeout
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_sats_as_btc_is_exact() {
        assert_eq!(format_sats_as_btc(0), "0.00000000");
        assert_eq!(format_sats_as_btc(1), "0.00000001");
        assert_eq!(format_sats_as_btc(100_000), "0.00100000");
        assert_eq!(format_sats_as_btc(100_000_000), "1.00000000");
        assert_eq!(format_sats_as_btc(123_456_789), "1.23456789");
    }

    #[test]
    fn txid_hex_to_wire_reverses_bytes() {
        let display = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let wire = txid_hex_to_wire(display).unwrap();
        assert_eq!(wire[0], 0x20);
        assert_eq!(wire[31], 0x01);
    }

    #[test]
    fn client_debug_redacts_password_and_scopes_wallet() {
        let client = BitcoinRpcClient::new("http://127.0.0.1:18443", "user", "s3cr3t").unwrap();
        let dbg = format!("{client:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("s3cr3t"));

        let w1 = client.with_wallet("alice");
        assert_eq!(w1.url(), "http://127.0.0.1:18443/wallet/alice");
        let w2 = w1.with_wallet("bob");
        assert_eq!(w2.url(), "http://127.0.0.1:18443/wallet/bob");
    }

    #[test]
    fn btc_value_to_sats_handles_floats_and_rejects_invalid() {
        assert_eq!(btc_value_to_sats(&json!(0.001)).unwrap(), 100_000);
        assert_eq!(btc_value_to_sats(&json!(0.00099999)).unwrap(), 99_999);
        assert_eq!(btc_value_to_sats(&json!(1)).unwrap(), 100_000_000);
        assert!(btc_value_to_sats(&json!(-0.1)).is_err());
        assert!(btc_value_to_sats(&json!("not-a-number")).is_err());
    }
}
