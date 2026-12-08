//! Real-time subscriptions for Electrum protocol.
//!
//! This module provides real-time push notification support for Bitcoin
//! address status changes (`blockchain.scripthash.subscribe`) and new block
//! headers (`blockchain.headers.subscribe`) backed by the connection-level
//! demultiplexer in [`crate::transport::Transport`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, Mutex, Notify, RwLock};
use tokio::task::JoinHandle;

use crate::error::{ElectrumError, Result};
use crate::scripthash::address_to_scripthash;
use crate::transport::{Transport, TransportEvent};
use crate::types::ClientConfig;

/// Subscription event types.
#[derive(Debug, Clone)]
pub enum SubscriptionEvent {
    /// Address status changed (new transaction)
    AddressStatus(AddressStatusEvent),
    /// New block header received
    BlockHeader(BlockHeaderEvent),
    /// Connection status changed
    ConnectionStatus(ConnectionStatus),
}

/// Address status change event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddressStatusEvent {
    /// The address that changed
    pub address: String,
    /// The scripthash
    pub scripthash: String,
    /// New status hash (null if no history)
    pub status: Option<String>,
}

/// Block header event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeaderEvent {
    /// Block height
    pub height: u64,
    /// Block header hex
    pub hex: String,
}

/// Connection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStatus {
    /// Connected to server
    Connected,
    /// Disconnected from server
    Disconnected,
    /// Reconnecting to server
    Reconnecting,
}

/// Configuration for automatic reconnect and resubscription on disconnect.
#[derive(Debug, Clone)]
pub struct ReconnectConfig {
    /// Whether to automatically reconnect and resubscribe after a disconnect.
    pub enabled: bool,
    /// Delay between reconnection attempts.
    pub retry_delay: Duration,
    /// Maximum number of reconnection attempts (`None` means unlimited while running).
    pub max_attempts: Option<u32>,
}

impl ReconnectConfig {
    /// Disable automatic reconnection (disconnect events are still emitted).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            retry_delay: Duration::from_secs(2),
            max_attempts: Some(5),
        }
    }

    /// Enable automatic reconnection with sensible defaults.
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            retry_delay: Duration::from_secs(2),
            max_attempts: Some(5),
        }
    }

    /// Set the delay between reconnection attempts.
    pub fn with_retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Set the maximum number of reconnection attempts (`None` for unlimited).
    pub fn with_max_attempts(mut self, max_attempts: Option<u32>) -> Self {
        self.max_attempts = max_attempts;
        self
    }
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

#[derive(Debug, Clone)]
struct AddressSubEntry {
    address: String,
    last_status: Option<String>,
}

struct SubscriptionState {
    transport: RwLock<Arc<Transport>>,
    config: ClientConfig,
    reconnect_config: ReconnectConfig,
    /// Active address subscriptions (scripthash -> entry)
    address_subs: RwLock<HashMap<String, AddressSubEntry>>,
    /// Whether header subscription is active
    header_sub_active: RwLock<bool>,
    /// Last observed block header height
    last_header_height: RwLock<Option<u64>>,
    /// Event broadcaster
    event_tx: broadcast::Sender<SubscriptionEvent>,
    /// Request ID counter
    request_id: AtomicU64,
    /// Running flag
    running: AtomicBool,
    /// Shutdown signal for the background event dispatcher
    shutdown_notify: Notify,
    /// Serializes reconnect attempts
    reconnect_lock: Mutex<()>,
}

impl SubscriptionState {
    fn next_id(&self) -> u64 {
        self.request_id.fetch_add(1, Ordering::SeqCst)
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn broadcast(&self, event: SubscriptionEvent) {
        let _ = self.event_tx.send(event);
    }

    async fn current_transport(&self) -> Arc<Transport> {
        Arc::clone(&*self.transport.read().await)
    }

    async fn process_notification(&self, method: &str, params: &[serde_json::Value]) -> Result<()> {
        match method {
            "blockchain.scripthash.subscribe" => {
                if params.len() >= 2 {
                    let Some(scripthash) = params[0].as_str() else {
                        return Ok(());
                    };
                    let status = params[1].as_str().map(|s| s.to_string());

                    let address = {
                        let mut subs = self.address_subs.write().await;
                        if let Some(entry) = subs.get_mut(scripthash) {
                            entry.last_status = status.clone();
                            Some(entry.address.clone())
                        } else {
                            None
                        }
                    };

                    if let Some(address) = address {
                        self.broadcast(SubscriptionEvent::AddressStatus(AddressStatusEvent {
                            address,
                            scripthash: scripthash.to_string(),
                            status,
                        }));
                    }
                }
            }
            "blockchain.headers.subscribe" => {
                if let Some(header) = params.first() {
                    let Some(height) = header.get("height").and_then(|h| h.as_u64()) else {
                        return Ok(());
                    };
                    let hex = header
                        .get("hex")
                        .and_then(|h| h.as_str())
                        .unwrap_or("")
                        .to_string();

                    *self.last_header_height.write().await = Some(height);
                    self.broadcast(SubscriptionEvent::BlockHeader(BlockHeaderEvent {
                        height,
                        hex,
                    }));
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// Reconnect transport and resubscribe all active subscriptions.
    async fn reconnect_and_resubscribe(&self) -> Result<broadcast::Receiver<TransportEvent>> {
        let _guard = self.reconnect_lock.lock().await;

        let (new_transport, new_event_rx) =
            Transport::connect_with_events(self.config.clone()).await?;
        let new_transport = Arc::new(new_transport);

        // Snapshot active subscriptions before sending resubscribe RPCs
        let address_snapshot: Vec<(String, AddressSubEntry)> = {
            let subs = self.address_subs.read().await;
            subs.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let headers_active = *self.header_sub_active.read().await;

        // Swap transport first so any concurrent reads see the live connection
        *self.transport.write().await = Arc::clone(&new_transport);

        // Resubscribe addresses
        for (scripthash, prev) in address_snapshot {
            let id = self.next_id();
            let result = new_transport
                .request(
                    id,
                    "blockchain.scripthash.subscribe",
                    vec![json!(scripthash)],
                )
                .await?;
            let new_status = result.as_str().map(|s| s.to_string());

            let status_changed = {
                let mut subs = self.address_subs.write().await;
                if let Some(entry) = subs.get_mut(&scripthash) {
                    let changed = entry.last_status != new_status;
                    entry.last_status = new_status.clone();
                    changed
                } else {
                    false
                }
            };

            if status_changed {
                self.broadcast(SubscriptionEvent::AddressStatus(AddressStatusEvent {
                    address: prev.address,
                    scripthash,
                    status: new_status,
                }));
            }
        }

        // Resubscribe headers
        if headers_active {
            let id = self.next_id();
            let result = new_transport
                .request(id, "blockchain.headers.subscribe", vec![])
                .await?;

            if let Some(height) = result.get("height").and_then(|h| h.as_u64()) {
                let hex = result
                    .get("hex")
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .to_string();

                let changed = {
                    let mut last = self.last_header_height.write().await;
                    let changed = *last != Some(height);
                    *last = Some(height);
                    changed
                };

                if changed {
                    self.broadcast(SubscriptionEvent::BlockHeader(BlockHeaderEvent {
                        height,
                        hex,
                    }));
                }
            }
        }

        self.broadcast(SubscriptionEvent::ConnectionStatus(
            ConnectionStatus::Connected,
        ));
        Ok(new_event_rx)
    }
}

/// Background loop routing `TransportEvent`s into `SubscriptionState` and
/// optionally reconnecting/resubscribing on disconnect.
async fn run_event_dispatcher(
    state: Arc<SubscriptionState>,
    mut event_rx: broadcast::Receiver<TransportEvent>,
) {
    loop {
        if !state.is_running() {
            return;
        }

        let next = tokio::select! {
            _ = state.shutdown_notify.notified() => return,
            ev = event_rx.recv() => ev,
        };

        match next {
            Ok(TransportEvent::Notification { method, params }) => {
                let _ = state.process_notification(&method, &params).await;
            }
            Ok(TransportEvent::Disconnected(_)) | Err(broadcast::error::RecvError::Closed) => {
                if !state.is_running() {
                    return;
                }
                state.broadcast(SubscriptionEvent::ConnectionStatus(
                    ConnectionStatus::Disconnected,
                ));

                if !state.reconnect_config.enabled {
                    return;
                }

                // Automatic reconnect & resubscribe loop
                let mut attempts: u32 = 0;
                let mut reconnected = false;
                loop {
                    if !state.is_running() {
                        return;
                    }
                    if let Some(max) = state.reconnect_config.max_attempts {
                        if attempts >= max {
                            break;
                        }
                    }
                    attempts = attempts.saturating_add(1);
                    state.broadcast(SubscriptionEvent::ConnectionStatus(
                        ConnectionStatus::Reconnecting,
                    ));

                    // Wait retry_delay (cancellable on stop)
                    if !state.reconnect_config.retry_delay.is_zero() {
                        tokio::select! {
                            _ = state.shutdown_notify.notified() => return,
                            _ = tokio::time::sleep(state.reconnect_config.retry_delay) => {}
                        }
                    }

                    if !state.is_running() {
                        return;
                    }

                    if let Ok(new_rx) = state.reconnect_and_resubscribe().await {
                        event_rx = new_rx;
                        reconnected = true;
                        break;
                    }
                }

                if !reconnected {
                    state.broadcast(SubscriptionEvent::ConnectionStatus(
                        ConnectionStatus::Disconnected,
                    ));
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // Slow subscriber lagged on the internal broadcast; continue consuming newer events.
                continue;
            }
        }
    }
}

/// Subscription manager for real-time Electrum push updates.
pub struct SubscriptionManager {
    state: Arc<SubscriptionState>,
    dispatcher_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for SubscriptionManager {
    fn drop(&mut self) {
        self.state.running.store(false, Ordering::SeqCst);
        self.state.shutdown_notify.notify_waiters();
        let mut guard = self
            .dispatcher_task
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = guard.take() {
            handle.abort();
        }
    }
}

impl SubscriptionManager {
    /// Create a new subscription manager (with automatic reconnection disabled).
    pub async fn new(config: ClientConfig) -> Result<Self> {
        Self::with_reconnect(config, ReconnectConfig::disabled()).await
    }

    /// Create a new subscription manager with explicit reconnect/resubscribe configuration.
    pub async fn with_reconnect(
        config: ClientConfig,
        reconnect_config: ReconnectConfig,
    ) -> Result<Self> {
        let (transport, event_rx) = Transport::connect_with_events(config.clone()).await?;
        let (event_tx, _) = broadcast::channel(1000);

        let state = Arc::new(SubscriptionState {
            transport: RwLock::new(Arc::new(transport)),
            config,
            reconnect_config,
            address_subs: RwLock::new(HashMap::new()),
            header_sub_active: RwLock::new(false),
            last_header_height: RwLock::new(None),
            event_tx,
            request_id: AtomicU64::new(1),
            running: AtomicBool::new(true),
            shutdown_notify: Notify::new(),
            reconnect_lock: Mutex::new(()),
        });

        let dispatcher_state = Arc::clone(&state);
        let handle = tokio::spawn(run_event_dispatcher(dispatcher_state, event_rx));

        Ok(Self {
            state,
            dispatcher_task: StdMutex::new(Some(handle)),
        })
    }

    /// Subscribe to receive push events.
    pub fn subscribe(&self) -> broadcast::Receiver<SubscriptionEvent> {
        self.state.event_tx.subscribe()
    }

    /// Subscribe to address status changes (`blockchain.scripthash.subscribe`).
    ///
    /// Returns the current status hash (or `None` if the address has no history).
    pub async fn subscribe_address(&self, address: &str) -> Result<Option<String>> {
        let scripthash = address_to_scripthash(address)?;

        // Register before sending RPC so a fast notification cannot be dropped
        let prev_entry = {
            let mut subs = self.state.address_subs.write().await;
            subs.insert(
                scripthash.clone(),
                AddressSubEntry {
                    address: address.to_string(),
                    last_status: None,
                },
            )
        };

        let id = self.state.next_id();
        let transport = self.state.current_transport().await;
        let result = match transport
            .request(
                id,
                "blockchain.scripthash.subscribe",
                vec![json!(scripthash)],
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let mut subs = self.state.address_subs.write().await;
                match prev_entry {
                    Some(prev) => {
                        subs.insert(scripthash, prev);
                    }
                    None => {
                        subs.remove(&scripthash);
                    }
                }
                return Err(e);
            }
        };

        let status = result.as_str().map(|s| s.to_string());
        {
            let mut subs = self.state.address_subs.write().await;
            if let Some(entry) = subs.get_mut(&scripthash) {
                if entry.last_status.is_none() {
                    entry.last_status = status.clone();
                }
            }
        }

        Ok(status)
    }

    /// Unsubscribe from address status changes (`blockchain.scripthash.unsubscribe`).
    pub async fn unsubscribe_address(&self, address: &str) -> Result<bool> {
        let scripthash = address_to_scripthash(address)?;

        let id = self.state.next_id();
        let transport = self.state.current_transport().await;
        let result = transport
            .request(
                id,
                "blockchain.scripthash.unsubscribe",
                vec![json!(scripthash)],
            )
            .await?;

        let mut subs = self.state.address_subs.write().await;
        subs.remove(&scripthash);

        Ok(result.as_bool().unwrap_or(false))
    }

    /// Subscribe to new block headers (`blockchain.headers.subscribe`).
    ///
    /// Returns the current tip header.
    pub async fn subscribe_headers(&self) -> Result<BlockHeaderEvent> {
        let id = self.state.next_id();
        let transport = self.state.current_transport().await;
        let result = transport
            .request(id, "blockchain.headers.subscribe", vec![])
            .await?;

        let height = result
            .get("height")
            .and_then(|h| h.as_u64())
            .ok_or_else(|| ElectrumError::InvalidResponse("Missing height".into()))?;

        let hex = result
            .get("hex")
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string();

        *self.state.header_sub_active.write().await = true;
        *self.state.last_header_height.write().await = Some(height);

        Ok(BlockHeaderEvent { height, hex })
    }

    /// Send a `server.ping` keepalive over the active subscription connection.
    pub async fn ping(&self) -> Result<()> {
        let id = self.state.next_id();
        let transport = self.state.current_transport().await;
        transport.request(id, "server.ping", vec![]).await?;
        Ok(())
    }

    /// Manually reconnect to the server and resubscribe all active subscriptions.
    pub async fn reconnect(&self) -> Result<()> {
        self.state.running.store(true, Ordering::SeqCst);
        let new_event_rx = self.state.reconnect_and_resubscribe().await?;

        let dispatcher_state = Arc::clone(&self.state);
        let new_handle = tokio::spawn(run_event_dispatcher(dispatcher_state, new_event_rx));

        let mut guard = self
            .dispatcher_task
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(old) = guard.replace(new_handle) {
            old.abort();
        }
        Ok(())
    }

    /// Returns `true` if the underlying transport connection is currently alive.
    pub async fn is_connected(&self) -> bool {
        self.state.current_transport().await.is_connected()
    }

    /// Get all subscribed addresses.
    pub async fn subscribed_addresses(&self) -> Vec<String> {
        let subs = self.state.address_subs.read().await;
        subs.values().map(|e| e.address.clone()).collect()
    }

    /// Check if headers subscription is active.
    pub async fn is_headers_subscribed(&self) -> bool {
        *self.state.header_sub_active.read().await
    }

    /// Get subscription count.
    pub async fn subscription_count(&self) -> usize {
        let subs = self.state.address_subs.read().await;
        let header_active = *self.state.header_sub_active.read().await;
        subs.len().saturating_add(usize::from(header_active))
    }

    /// Process a notification from the server directly.
    ///
    /// Note that incoming server notifications are automatically routed here
    /// by the connection-level demultiplexer; this method remains public for
    /// custom/manual testing or external framing integrations.
    pub async fn process_notification(
        &self,
        method: &str,
        params: &[serde_json::Value],
    ) -> Result<()> {
        self.state.process_notification(method, params).await
    }

    /// Stop the subscription manager and terminate its background dispatcher.
    pub async fn stop(&self) {
        self.state.running.store(false, Ordering::SeqCst);
        self.state.shutdown_notify.notify_waiters();
        let handle = {
            let mut guard = self
                .dispatcher_task
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(h) = handle {
            h.abort();
        }
    }

    /// Check if the manager is running.
    pub async fn is_running(&self) -> bool {
        self.state.is_running()
    }
}

/// Builder for subscription-enabled client.
pub struct SubscriptionClientBuilder {
    config: ClientConfig,
    addresses: Vec<String>,
    subscribe_headers: bool,
    reconnect_config: ReconnectConfig,
}

impl SubscriptionClientBuilder {
    /// Create a new builder.
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            addresses: Vec::new(),
            subscribe_headers: false,
            reconnect_config: ReconnectConfig::disabled(),
        }
    }

    /// Add an address to subscribe to.
    pub fn subscribe_address(mut self, address: impl Into<String>) -> Self {
        self.addresses.push(address.into());
        self
    }

    /// Add multiple addresses to subscribe to.
    pub fn subscribe_addresses(
        mut self,
        addresses: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.addresses
            .extend(addresses.into_iter().map(|a| a.into()));
        self
    }

    /// Subscribe to block headers.
    pub fn subscribe_headers(mut self) -> Self {
        self.subscribe_headers = true;
        self
    }

    /// Configure automatic reconnection and resubscription on disconnect.
    pub fn with_reconnect(mut self, reconnect_config: ReconnectConfig) -> Self {
        self.reconnect_config = reconnect_config;
        self
    }

    /// Enable or disable automatic reconnection with default retry settings.
    pub fn auto_reconnect(mut self, enabled: bool) -> Self {
        self.reconnect_config.enabled = enabled;
        self
    }

    /// Build and connect the subscription client.
    pub async fn build(self) -> Result<SubscriptionClient> {
        let manager =
            SubscriptionManager::with_reconnect(self.config, self.reconnect_config).await?;

        for address in &self.addresses {
            manager.subscribe_address(address).await?;
        }

        if self.subscribe_headers {
            manager.subscribe_headers().await?;
        }

        Ok(SubscriptionClient { manager })
    }
}

/// Client with real-time Electrum subscription support.
pub struct SubscriptionClient {
    manager: SubscriptionManager,
}

impl SubscriptionClient {
    /// Create a new subscription client.
    pub async fn new(config: ClientConfig) -> Result<Self> {
        let manager = SubscriptionManager::new(config).await?;
        Ok(Self { manager })
    }

    /// Create a new subscription client with explicit reconnect/resubscribe configuration.
    pub async fn with_reconnect(
        config: ClientConfig,
        reconnect_config: ReconnectConfig,
    ) -> Result<Self> {
        let manager = SubscriptionManager::with_reconnect(config, reconnect_config).await?;
        Ok(Self { manager })
    }

    /// Get a builder for configuring subscriptions.
    pub fn builder(config: ClientConfig) -> SubscriptionClientBuilder {
        SubscriptionClientBuilder::new(config)
    }

    /// Subscribe to events.
    pub fn subscribe(&self) -> broadcast::Receiver<SubscriptionEvent> {
        self.manager.subscribe()
    }

    /// Subscribe to an address.
    pub async fn subscribe_address(&self, address: &str) -> Result<Option<String>> {
        self.manager.subscribe_address(address).await
    }

    /// Unsubscribe from an address.
    pub async fn unsubscribe_address(&self, address: &str) -> Result<bool> {
        self.manager.unsubscribe_address(address).await
    }

    /// Subscribe to block headers.
    pub async fn subscribe_headers(&self) -> Result<BlockHeaderEvent> {
        self.manager.subscribe_headers().await
    }

    /// Send a keepalive `server.ping` request on the subscription connection.
    pub async fn ping(&self) -> Result<()> {
        self.manager.ping().await
    }

    /// Manually reconnect and resubscribe all active subscriptions.
    pub async fn reconnect(&self) -> Result<()> {
        self.manager.reconnect().await
    }

    /// Returns `true` if the underlying transport connection is currently alive.
    pub async fn is_connected(&self) -> bool {
        self.manager.is_connected().await
    }

    /// Get all subscribed addresses.
    pub async fn subscribed_addresses(&self) -> Vec<String> {
        self.manager.subscribed_addresses().await
    }

    /// Get subscription count.
    pub async fn subscription_count(&self) -> usize {
        self.manager.subscription_count().await
    }

    /// Stop the client.
    pub async fn stop(&self) {
        self.manager.stop().await;
    }
}

/// Address watcher for monitoring specific addresses.
pub struct AddressWatcher {
    client: SubscriptionClient,
    addresses: Vec<String>,
}

impl AddressWatcher {
    /// Create a new address watcher.
    pub async fn new(config: ClientConfig, addresses: Vec<String>) -> Result<Self> {
        Self::with_reconnect(config, addresses, ReconnectConfig::disabled()).await
    }

    /// Create a new address watcher with reconnect/resubscribe configuration.
    pub async fn with_reconnect(
        config: ClientConfig,
        addresses: Vec<String>,
        reconnect_config: ReconnectConfig,
    ) -> Result<Self> {
        let client = SubscriptionClient::with_reconnect(config, reconnect_config).await?;

        for address in &addresses {
            client.subscribe_address(address).await?;
        }

        Ok(Self { client, addresses })
    }

    /// Subscribe to events.
    pub fn subscribe(&self) -> broadcast::Receiver<SubscriptionEvent> {
        self.client.subscribe()
    }

    /// Get watched addresses.
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// Add an address to watch.
    pub async fn watch(&mut self, address: impl Into<String>) -> Result<()> {
        let addr = address.into();
        self.client.subscribe_address(&addr).await?;
        self.addresses.push(addr);
        Ok(())
    }

    /// Stop watching an address.
    pub async fn unwatch(&mut self, address: &str) -> Result<()> {
        self.client.unsubscribe_address(address).await?;
        self.addresses.retain(|a| a != address);
        Ok(())
    }

    /// Manually reconnect and resubscribe all watched addresses.
    pub async fn reconnect(&self) -> Result<()> {
        self.client.reconnect().await
    }

    /// Stop the watcher.
    pub async fn stop(&self) {
        self.client.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn test_address_status_event() {
        let event = AddressStatusEvent {
            address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            scripthash: "abc123".to_string(),
            status: Some("def456".to_string()),
        };

        assert_eq!(event.address, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        assert!(event.status.is_some());
    }

    #[test]
    fn test_block_header_event() {
        let event = BlockHeaderEvent {
            height: 800000,
            hex: "0100000000000000".to_string(),
        };

        assert_eq!(event.height, 800000);
    }

    #[test]
    fn test_connection_status() {
        assert_eq!(ConnectionStatus::Connected, ConnectionStatus::Connected);
        assert_ne!(ConnectionStatus::Connected, ConnectionStatus::Disconnected);
    }

    #[tokio::test]
    async fn test_scripthash_subscribe_receives_push_notification() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let expected_sh = address_to_scripthash(addr).unwrap();
        let server_sh = expected_sh.clone();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);

            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["method"], "blockchain.scripthash.subscribe");
            assert_eq!(req["params"][0], server_sh);

            // Initial response with status_v1
            let resp = json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": "status_v1"
            });
            w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            // Server-initiated push notification
            tokio::time::sleep(Duration::from_millis(20)).await;
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.scripthash.subscribe",
                "params": [server_sh, "status_v2_new_tx"]
            });
            w.write_all(format!("{}\n", notif).as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let client = SubscriptionClient::new(config).await.unwrap();
        let mut rx = client.subscribe();

        let initial = client.subscribe_address(addr).await.unwrap();
        assert_eq!(initial.as_deref(), Some("status_v1"));

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            SubscriptionEvent::AddressStatus(e) => {
                assert_eq!(e.address, addr);
                assert_eq!(e.scripthash, expected_sh);
                assert_eq!(e.status.as_deref(), Some("status_v2_new_tx"));
            }
            other => panic!("Expected AddressStatus, got {:?}", other),
        }

        client.stop().await;
    }

    #[tokio::test]
    async fn test_headers_subscribe_and_interleaved_notification_during_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
        let sh = address_to_scripthash(addr).unwrap();
        let server_sh = sh.clone();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);

            // 1. Headers subscribe
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req1: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req1["method"], "blockchain.headers.subscribe");
            let resp1 = json!({
                "jsonrpc": "2.0",
                "id": req1["id"],
                "result": {"height": 850_000, "hex": "aa".repeat(80)}
            });
            w.write_all(format!("{}\n", resp1).as_bytes())
                .await
                .unwrap();

            // 2. Address subscribe
            line.clear();
            br.read_line(&mut line).await.unwrap();
            let req2: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req2["method"], "blockchain.scripthash.subscribe");
            let resp2 = json!({
                "jsonrpc": "2.0",
                "id": req2["id"],
                "result": null
            });
            w.write_all(format!("{}\n", resp2).as_bytes())
                .await
                .unwrap();

            // 3. Client sends server.ping; server deliberately interleaves BOTH
            //    a header notification and a scripthash notification BEFORE replying!
            line.clear();
            br.read_line(&mut line).await.unwrap();
            let req3: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req3["method"], "server.ping");

            let hdr_notif = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.headers.subscribe",
                "params": [{"height": 850_001, "hex": "bb".repeat(80)}]
            });
            w.write_all(format!("{}\n", hdr_notif).as_bytes())
                .await
                .unwrap();

            let addr_notif = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.scripthash.subscribe",
                "params": [server_sh, "confirmed_status_abc"]
            });
            w.write_all(format!("{}\n", addr_notif).as_bytes())
                .await
                .unwrap();

            // Now reply to ping
            let resp3 = json!({
                "jsonrpc": "2.0",
                "id": req3["id"],
                "result": null
            });
            w.write_all(format!("{}\n", resp3).as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let client = SubscriptionClient::new(config).await.unwrap();
        let mut rx = client.subscribe();

        let tip = client.subscribe_headers().await.unwrap();
        assert_eq!(tip.height, 850_000);
        assert_eq!(client.subscribe_address(addr).await.unwrap(), None);

        // Interleaved notifications arrive mid-ping; ping must still succeed!
        client.ping().await.unwrap();

        let ev1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();

        match ev1 {
            SubscriptionEvent::BlockHeader(h) => {
                assert_eq!(h.height, 850_001);
                assert_eq!(h.hex, "bb".repeat(80));
            }
            other => panic!("Expected BlockHeader, got {:?}", other),
        }
        match ev2 {
            SubscriptionEvent::AddressStatus(a) => {
                assert_eq!(a.address, addr);
                assert_eq!(a.scripthash, sh);
                assert_eq!(a.status.as_deref(), Some("confirmed_status_abc"));
            }
            other => panic!("Expected AddressStatus, got {:?}", other),
        }

        client.stop().await;
    }

    #[tokio::test]
    async fn test_address_watcher_receives_push_notifications() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let sh = address_to_scripthash(addr).unwrap();
        let server_sh = sh.clone();

        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (r, mut w) = socket.into_split();
            let mut br = BufReader::new(r);

            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            let resp = json!({"jsonrpc": "2.0", "id": req["id"], "result": "init"});
            w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(40)).await;
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "blockchain.scripthash.subscribe",
                "params": [server_sh, "updated_hash"]
            });
            w.write_all(format!("{}\n", notif).as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let watcher = AddressWatcher::new(config, vec![addr.to_string()])
            .await
            .unwrap();
        let mut rx = watcher.subscribe();

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            SubscriptionEvent::AddressStatus(e) => {
                assert_eq!(e.address, addr);
                assert_eq!(e.status.as_deref(), Some("updated_hash"));
            }
            other => panic!("Expected AddressStatus, got {:?}", other),
        }

        watcher.stop().await;
    }

    #[tokio::test]
    async fn test_disconnect_emits_event_and_auto_reconnect_resubscribes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let sh = address_to_scripthash(addr).unwrap();
        let server_sh = sh.clone();

        tokio::spawn(async move {
            // Connection #1: accept subscribe, then forcefully drop connection
            {
                let (socket, _) = listener.accept().await.unwrap();
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);

                for _ in 0..2 {
                    let mut line = String::new();
                    br.read_line(&mut line).await.unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let resp = match req["method"].as_str().unwrap() {
                        "blockchain.scripthash.subscribe" => {
                            json!({"jsonrpc": "2.0", "id": req["id"], "result": "s1"})
                        }
                        "blockchain.headers.subscribe" => {
                            json!({"jsonrpc": "2.0", "id": req["id"], "result": {"height": 100, "hex": "11".repeat(80)}})
                        }
                        _ => json!({"jsonrpc": "2.0", "id": req["id"], "result": null}),
                    };
                    w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
                }
                w.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
                // Drop socket -> simulates server disconnect
            }

            // Connection #2: client must reconnect and resubscribe both
            {
                let (socket, _) = listener.accept().await.unwrap();
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);

                let mut saw_addr_resub = false;
                let mut saw_hdr_resub = false;
                for _ in 0..2 {
                    let mut line = String::new();
                    br.read_line(&mut line).await.unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let resp = match req["method"].as_str().unwrap() {
                        "blockchain.scripthash.subscribe" => {
                            saw_addr_resub = true;
                            assert_eq!(req["params"][0], server_sh);
                            json!({"jsonrpc": "2.0", "id": req["id"], "result": "s1"})
                        }
                        "blockchain.headers.subscribe" => {
                            saw_hdr_resub = true;
                            json!({"jsonrpc": "2.0", "id": req["id"], "result": {"height": 100, "hex": "11".repeat(80)}})
                        }
                        _ => json!({"jsonrpc": "2.0", "id": req["id"], "result": null}),
                    };
                    w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
                }
                assert!(saw_addr_resub && saw_hdr_resub);

                // Push new notification on the reconnected socket
                let notif = json!({
                    "jsonrpc": "2.0",
                    "method": "blockchain.scripthash.subscribe",
                    "params": [server_sh, "s2_after_reconnect"]
                });
                w.write_all(format!("{}\n", notif).as_bytes())
                    .await
                    .unwrap();
                w.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let reconnect = ReconnectConfig::enabled()
            .with_retry_delay(Duration::from_millis(20))
            .with_max_attempts(Some(5));

        let client = SubscriptionClient::with_reconnect(config, reconnect)
            .await
            .unwrap();
        let mut rx = client.subscribe();

        client.subscribe_address(addr).await.unwrap();
        client.subscribe_headers().await.unwrap();

        let mut saw_disconnected = false;
        let mut saw_reconnecting = false;
        let mut saw_connected = false;
        let mut saw_push_after_reconnect = false;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && !saw_push_after_reconnect {
            let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            match ev {
                SubscriptionEvent::ConnectionStatus(ConnectionStatus::Disconnected) => {
                    saw_disconnected = true;
                }
                SubscriptionEvent::ConnectionStatus(ConnectionStatus::Reconnecting) => {
                    saw_reconnecting = true;
                }
                SubscriptionEvent::ConnectionStatus(ConnectionStatus::Connected) => {
                    saw_connected = true;
                }
                SubscriptionEvent::AddressStatus(e)
                    if e.status.as_deref() == Some("s2_after_reconnect") =>
                {
                    saw_push_after_reconnect = true;
                }
                _ => {}
            }
        }

        assert!(saw_disconnected, "must emit Disconnected event");
        assert!(saw_reconnecting, "must emit Reconnecting event");
        assert!(saw_connected, "must emit Connected event after reconnect");
        assert!(
            saw_push_after_reconnect,
            "must receive push notification after resubscribe"
        );

        client.stop().await;
    }

    #[tokio::test]
    async fn test_disconnect_without_auto_reconnect_and_manual_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            // Connection #1: reply to headers.subscribe, then drop when ping arrives
            {
                let (socket, _) = listener.accept().await.unwrap();
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);

                let mut line = String::new();
                br.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {"height": 800_000, "hex": "aa".repeat(80)}
                });
                w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
                w.flush().await.unwrap();

                // Read ping and immediately close socket without replying
                line.clear();
                let _ = br.read_line(&mut line).await;
            }

            // Connection #2: manual reconnect resubscribes headers with newer height 800_001
            {
                let (socket, _) = listener.accept().await.unwrap();
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);

                let mut line = String::new();
                br.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(req["method"], "blockchain.headers.subscribe");
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {"height": 800_001, "hex": "bb".repeat(80)}
                });
                w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
                w.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });

        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let client = SubscriptionClient::new(config).await.unwrap();
        let mut rx = client.subscribe();

        let tip = client.subscribe_headers().await.unwrap();
        assert_eq!(tip.height, 800_000);

        // Pending ping fails with Disconnected when server drops connection
        let err = client.ping().await.unwrap_err();
        assert!(matches!(err, ElectrumError::Disconnected));

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev,
            SubscriptionEvent::ConnectionStatus(ConnectionStatus::Disconnected)
        ));

        // Manual reconnect resubscribes headers and reports the new height + Connected
        client.reconnect().await.unwrap();
        assert!(client.is_connected().await);

        let ev1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev1,
            SubscriptionEvent::BlockHeader(BlockHeaderEvent {
                height: 800_001,
                ..
            })
        ));
        assert!(matches!(
            ev2,
            SubscriptionEvent::ConnectionStatus(ConnectionStatus::Connected)
        ));

        client.stop().await;
    }
}
