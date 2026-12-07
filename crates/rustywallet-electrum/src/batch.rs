//! Optimized batch request utilities.
//!
//! This module provides utilities for efficiently batching multiple
//! Electrum requests into single network round-trips.

use std::collections::HashMap;

use crate::client::ElectrumClient;
use crate::error::Result;
use crate::types::{Balance, TxHistory, Utxo};

/// Maximum number of requests per batch.
pub const MAX_BATCH_SIZE: usize = 100;

/// Batch request builder for efficient multi-address queries.
pub struct BatchRequest<'a> {
    client: &'a ElectrumClient,
    balance_addresses: Vec<String>,
    utxo_addresses: Vec<String>,
    history_addresses: Vec<String>,
    transactions: Vec<String>,
}

impl<'a> BatchRequest<'a> {
    /// Create a new batch request builder.
    pub fn new(client: &'a ElectrumClient) -> Self {
        Self {
            client,
            balance_addresses: Vec::new(),
            utxo_addresses: Vec::new(),
            history_addresses: Vec::new(),
            transactions: Vec::new(),
        }
    }

    /// Add addresses for balance queries.
    pub fn balances(mut self, addresses: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.balance_addresses
            .extend(addresses.into_iter().map(|a| a.into()));
        self
    }

    /// Add a single address for balance query.
    pub fn balance(mut self, address: impl Into<String>) -> Self {
        self.balance_addresses.push(address.into());
        self
    }

    /// Add addresses for UTXO queries.
    pub fn utxos(mut self, addresses: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.utxo_addresses
            .extend(addresses.into_iter().map(|a| a.into()));
        self
    }

    /// Add a single address for UTXO query.
    pub fn utxo(mut self, address: impl Into<String>) -> Self {
        self.utxo_addresses.push(address.into());
        self
    }

    /// Add addresses for history queries.
    pub fn histories(mut self, addresses: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.history_addresses
            .extend(addresses.into_iter().map(|a| a.into()));
        self
    }

    /// Add a single address for history query.
    pub fn history(mut self, address: impl Into<String>) -> Self {
        self.history_addresses.push(address.into());
        self
    }

    /// Add transaction IDs to fetch.
    pub fn transactions(mut self, txids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.transactions
            .extend(txids.into_iter().map(|t| t.into()));
        self
    }

    /// Add a single transaction ID to fetch.
    pub fn transaction(mut self, txid: impl Into<String>) -> Self {
        self.transactions.push(txid.into());
        self
    }

    /// Execute the batch request.
    pub async fn execute(self) -> Result<BatchResponse> {
        let mut response = BatchResponse::new();

        // Execute balance queries in batches
        for chunk in self.balance_addresses.chunks(MAX_BATCH_SIZE) {
            let addresses: Vec<&str> = chunk.iter().map(|s| s.as_str()).collect();
            let balances = self.client.get_balances(&addresses).await?;

            for (addr, bal) in chunk.iter().zip(balances) {
                response.balances.insert(addr.clone(), bal);
            }
        }

        // Execute UTXO queries in batches over transport.batch_request
        for chunk in self.utxo_addresses.chunks(MAX_BATCH_SIZE) {
            let addresses: Vec<&str> = chunk.iter().map(|s| s.as_str()).collect();
            let utxos_list = self.client.list_unspent_batch(&addresses).await?;

            for (addr, utxos) in chunk.iter().zip(utxos_list) {
                response.utxos.insert(addr.clone(), utxos);
            }
        }

        // Execute history queries in batches over transport.batch_request
        for chunk in self.history_addresses.chunks(MAX_BATCH_SIZE) {
            let addresses: Vec<&str> = chunk.iter().map(|s| s.as_str()).collect();
            let histories = self.client.get_histories(&addresses).await?;

            for (addr, history) in chunk.iter().zip(histories) {
                response.histories.insert(addr.clone(), history);
            }
        }

        // Execute transaction queries in batches over transport.batch_request
        for chunk in self.transactions.chunks(MAX_BATCH_SIZE) {
            let txids: Vec<&str> = chunk.iter().map(|s| s.as_str()).collect();
            let txs = self.client.get_transactions(&txids).await?;

            for (txid, tx) in chunk.iter().zip(txs) {
                response.transactions.insert(txid.clone(), tx);
            }
        }

        Ok(response)
    }
}

/// Response from a batch request.
#[derive(Debug, Clone, Default)]
pub struct BatchResponse {
    /// Balance results by address
    pub balances: HashMap<String, Balance>,
    /// UTXO results by address
    pub utxos: HashMap<String, Vec<Utxo>>,
    /// History results by address
    pub histories: HashMap<String, Vec<TxHistory>>,
    /// Transaction results by txid
    pub transactions: HashMap<String, String>,
}

impl BatchResponse {
    /// Create a new empty response.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get balance for an address.
    pub fn get_balance(&self, address: &str) -> Option<&Balance> {
        self.balances.get(address)
    }

    /// Get UTXOs for an address.
    pub fn get_utxos(&self, address: &str) -> Option<&[Utxo]> {
        self.utxos.get(address).map(|v| v.as_slice())
    }

    /// Get history for an address.
    pub fn get_history(&self, address: &str) -> Option<&[TxHistory]> {
        self.histories.get(address).map(|v| v.as_slice())
    }

    /// Get a transaction by txid.
    pub fn get_transaction(&self, txid: &str) -> Option<&str> {
        self.transactions.get(txid).map(|s| s.as_str())
    }

    /// Get total confirmed balance across all addresses.
    pub fn total_confirmed(&self) -> u64 {
        self.balances
            .values()
            .fold(0u64, |acc, b| acc.saturating_add(b.confirmed))
    }

    /// Get total unconfirmed balance across all addresses.
    pub fn total_unconfirmed(&self) -> i64 {
        self.balances
            .values()
            .fold(0i64, |acc, b| acc.saturating_add(b.unconfirmed))
    }

    /// Get all UTXOs across all addresses.
    pub fn all_utxos(&self) -> Vec<(&str, &Utxo)> {
        self.utxos
            .iter()
            .flat_map(|(addr, utxos)| utxos.iter().map(move |u| (addr.as_str(), u)))
            .collect()
    }

    /// Get total UTXO value across all addresses.
    pub fn total_utxo_value(&self) -> u64 {
        self.utxos
            .values()
            .flat_map(|v| v.iter())
            .fold(0u64, |acc, u| acc.saturating_add(u.value))
    }

    /// Get addresses with non-zero balance.
    pub fn funded_addresses(&self) -> Vec<&str> {
        self.balances
            .iter()
            .filter(|(_, b)| b.has_balance())
            .map(|(a, _)| a.as_str())
            .collect()
    }

    /// Check if any address has balance.
    pub fn has_any_balance(&self) -> bool {
        self.balances.values().any(|b| b.has_balance())
    }
}

/// Parallel batch executor for very large address sets.
pub struct ParallelBatchExecutor<'a> {
    client: &'a ElectrumClient,
    chunk_size: usize,
}

impl<'a> ParallelBatchExecutor<'a> {
    /// Create a new parallel executor.
    pub fn new(client: &'a ElectrumClient) -> Self {
        Self {
            client,
            chunk_size: MAX_BATCH_SIZE,
        }
    }

    /// Set the chunk size for parallel execution.
    pub fn chunk_size(mut self, size: usize) -> Self {
        self.chunk_size = size.clamp(1, MAX_BATCH_SIZE);
        self
    }

    /// Get balances for many addresses in parallel chunks.
    pub async fn get_balances(&self, addresses: &[&str]) -> Result<HashMap<String, Balance>> {
        let mut results = HashMap::new();

        for chunk in addresses.chunks(self.chunk_size) {
            let balances = self.client.get_balances(chunk).await?;

            for (addr, bal) in chunk.iter().zip(balances) {
                results.insert(addr.to_string(), bal);
            }
        }

        Ok(results)
    }

    /// Get UTXOs for many addresses in batched chunks.
    pub async fn list_unspent(&self, addresses: &[&str]) -> Result<HashMap<String, Vec<Utxo>>> {
        let mut results = HashMap::new();

        for chunk in addresses.chunks(self.chunk_size) {
            let utxos_list = self.client.list_unspent_batch(chunk).await?;
            for (addr, utxos) in chunk.iter().zip(utxos_list) {
                results.insert(addr.to_string(), utxos);
            }
        }

        Ok(results)
    }

    /// Get history for many addresses in batched chunks.
    pub async fn get_histories(
        &self,
        addresses: &[&str],
    ) -> Result<HashMap<String, Vec<TxHistory>>> {
        let mut results = HashMap::new();

        for chunk in addresses.chunks(self.chunk_size) {
            let histories = self.client.get_histories(chunk).await?;
            for (addr, history) in chunk.iter().zip(histories) {
                results.insert(addr.to_string(), history);
            }
        }

        Ok(results)
    }
}

/// Scan addresses until gap limit is reached.
pub struct GapLimitScanner<'a> {
    client: &'a ElectrumClient,
    gap_limit: usize,
}

impl<'a> GapLimitScanner<'a> {
    /// Create a new gap limit scanner.
    pub fn new(client: &'a ElectrumClient, gap_limit: usize) -> Self {
        Self { client, gap_limit }
    }

    /// Scan addresses and return those with balance.
    ///
    /// Stops when `gap_limit` consecutive addresses have no history.
    pub async fn scan<F>(&self, mut address_generator: F) -> Result<Vec<(usize, String, Balance)>>
    where
        F: FnMut(usize) -> String,
    {
        let mut results = Vec::new();
        let mut consecutive_empty = 0;
        let mut index = 0;

        while consecutive_empty < self.gap_limit {
            let address = address_generator(index);
            let history = self.client.get_history(&address).await?;

            if history.is_empty() {
                consecutive_empty += 1;
            } else {
                consecutive_empty = 0;
                let balance = self.client.get_balance(&address).await?;
                results.push((index, address, balance));
            }

            index += 1;
        }

        Ok(results)
    }

    /// Scan with batch queries for better performance.
    pub async fn scan_batch<F>(
        &self,
        mut address_generator: F,
        batch_size: usize,
    ) -> Result<Vec<(usize, String, Balance)>>
    where
        F: FnMut(usize) -> String,
    {
        let batch_size = batch_size.max(1);
        let mut results = Vec::new();
        let mut consecutive_empty = 0;
        let mut index = 0;

        while consecutive_empty < self.gap_limit {
            // Generate a batch of addresses
            let batch: Vec<(usize, String)> = (0..batch_size)
                .map(|i| {
                    let idx = index + i;
                    (idx, address_generator(idx))
                })
                .collect();

            let addresses: Vec<&str> = batch.iter().map(|(_, a)| a.as_str()).collect();
            let balances = self.client.get_balances(&addresses).await?;

            let mut batch_empty = true;
            for ((idx, addr), balance) in batch.into_iter().zip(balances) {
                if balance.has_balance() {
                    results.push((idx, addr, balance));
                    consecutive_empty = 0;
                    batch_empty = false;
                } else {
                    consecutive_empty += 1;
                    if consecutive_empty >= self.gap_limit {
                        break;
                    }
                }
            }

            if batch_empty {
                // All addresses in batch were empty
                break;
            }

            index += batch_size;
        }

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_batch_response() {
        let mut response = BatchResponse::new();

        response.balances.insert(
            "addr1".to_string(),
            Balance {
                confirmed: 1000,
                unconfirmed: 0,
            },
        );
        response.balances.insert(
            "addr2".to_string(),
            Balance {
                confirmed: 2000,
                unconfirmed: 100,
            },
        );

        assert_eq!(response.total_confirmed(), 3000);
        assert_eq!(response.total_unconfirmed(), 100);
        assert!(response.has_any_balance());
        assert_eq!(response.funded_addresses().len(), 2);
    }

    #[test]
    fn test_batch_response_utxos() {
        let mut response = BatchResponse::new();

        response.utxos.insert(
            "addr1".to_string(),
            vec![
                Utxo {
                    txid: "tx1".into(),
                    vout: 0,
                    value: 1000,
                    height: 100,
                },
                Utxo {
                    txid: "tx2".into(),
                    vout: 1,
                    value: 2000,
                    height: 101,
                },
            ],
        );

        assert_eq!(response.total_utxo_value(), 3000);
        assert_eq!(response.all_utxos().len(), 2);
    }

    #[test]
    fn test_max_batch_size() {
        // Compile-time invariant: MAX_BATCH_SIZE in (0, 1000]
        const _: () = assert!(MAX_BATCH_SIZE > 0 && MAX_BATCH_SIZE <= 1000);
    }

    #[tokio::test]
    async fn test_batch_request_batches_utxos_histories_and_txs() {
        use crate::types::ClientConfig;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let batch_frames_seen = Arc::new(AtomicUsize::new(0));
        let frames_counter = Arc::clone(&batch_frames_seen);

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let reqs: Vec<serde_json::Value> = serde_json::from_str(&line).unwrap();
                        frames_counter.fetch_add(1, Ordering::SeqCst);
                        // Reply in reverse order to also verify ID-matching!
                        let resps: Vec<serde_json::Value> = reqs
                            .iter()
                            .rev()
                            .map(|req| {
                                let id = req["id"].as_u64().unwrap();
                                let method = req["method"].as_str().unwrap();
                                let result = match method {
                                    "blockchain.scripthash.listunspent" => json!([
                                        {"tx_hash": format!("utxo_{}", id), "tx_pos": 0, "value": 1000, "height": 100}
                                    ]),
                                    "blockchain.scripthash.get_history" => json!([
                                        {"tx_hash": format!("hist_{}", id), "height": 100}
                                    ]),
                                    "blockchain.transaction.get" => json!(format!("rawtx_{}", req["params"][0].as_str().unwrap())),
                                    _ => json!({"confirmed": 500, "unconfirmed": 0}),
                                };
                                json!({"jsonrpc": "2.0", "id": id, "result": result})
                            })
                            .collect();
                        let _ = w
                            .write_all(format!("{}\n", serde_json::Value::Array(resps)).as_bytes())
                            .await;
                    }
                }
            }
        });

        let client = ElectrumClient::with_config(
            ClientConfig::tcp("127.0.0.1")
                .with_port(port)
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap();

        let addr1 = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let addr2 = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";

        let resp = BatchRequest::new(&client)
            .utxos([addr1, addr2])
            .histories([addr1, addr2])
            .transactions(["tx_a", "tx_b"])
            .execute()
            .await
            .unwrap();

        // 3 batched JSON-RPC round-trips total (1 for utxos, 1 for histories, 1 for txs)
        // instead of 6 individual round-trips!
        assert_eq!(batch_frames_seen.load(Ordering::SeqCst), 3);
        assert_eq!(resp.get_utxos(addr1).unwrap().len(), 1);
        assert_eq!(resp.get_utxos(addr2).unwrap().len(), 1);
        assert_eq!(resp.get_history(addr1).unwrap().len(), 1);
        assert_eq!(resp.get_history(addr2).unwrap().len(), 1);
        assert_eq!(resp.get_transaction("tx_a"), Some("rawtx_tx_a"));
        assert_eq!(resp.get_transaction("tx_b"), Some("rawtx_tx_b"));
    }
}
