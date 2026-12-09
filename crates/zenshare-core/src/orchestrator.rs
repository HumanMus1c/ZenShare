//! Application orchestrator owning device discovery, device memory, transfer queue, and history.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{debug, error, info, warn};
use zenshare_mta::archive::collect_zip_inputs;
use zenshare_mta::{OemBrand, ProtocolKind, RadioStatus, ReceiveHealth, ScanHealth, TransferPhase};
use zenshare_transport::{
    DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, ReceiverConfig, ReceiverEvent,
    ReceiverHandle, TransferCancelToken, TransferError, TransferEvent,
};

use crate::config::{Config, ConfigFile};
use crate::device_memory::RememberedDeviceStore;
use crate::device_merge::merge_peers;
use crate::history::{TransferDirection, TransferHistoryStore, TransferOutcome, TransferRecord};
use crate::model::{
    ActiveTransfer, ConfigCommandError, IncomingTransferPrompt, MishareHotspot,
    TransferCommandError,
};
use crate::observable::ObservableState;

const PEER_STALE_TIMEOUT: Duration = Duration::from_secs(15);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn to_radio_status(check: RadioCheck) -> RadioStatus {
    RadioStatus {
        bluetooth_available: check.bluetooth_available,
        wifi_direct_available: check.wifi_direct_available,
        ble_peripheral_supported: check.ble_peripheral_supported,
        bluetooth_detail: check.bluetooth_detail,
        wifi_direct_detail: check.wifi_direct_detail,
        ble_peripheral_detail: check.ble_peripheral_detail,
    }
}

struct RunningTransfer {
    id: u64,
    cancel: TransferCancelToken,
}

struct TransferRecordMeta {
    peer_key: String,
    peer_display_name: String,
    peer: LivePeer,
    transfer_id: u64,
    file_names: Vec<String>,
    file_count: usize,
    total_bytes: u64,
    started_unix: u64,
    primary_file_name: String,
}

fn spawn_progress_tracker(
    mut ev_rx: mpsc::UnboundedReceiver<TransferEvent>,
    observable: Arc<ObservableState>,
    mut live_transfer: ActiveTransfer,
) -> tokio::task::JoinHandle<ActiveTransfer> {
    tokio::spawn(async move {
        let mut speed_window_start = Instant::now();
        let mut speed_window_bytes = 0u64;
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TransferEvent::Phase(phase) => {
                    debug!(
                        transfer_id = live_transfer.id,
                        ?phase,
                        "[TRANSFER] phase changed"
                    );
                    live_transfer.phase = phase;
                }
                TransferEvent::Hotspot { ssid, psk } => {
                    live_transfer.hotspot = Some(MishareHotspot { ssid, psk });
                }
                TransferEvent::Progress {
                    bytes_sent,
                    total_bytes,
                } => {
                    let delta = bytes_sent.saturating_sub(live_transfer.bytes_sent);
                    speed_window_bytes = speed_window_bytes.saturating_add(delta);
                    let elapsed = speed_window_start.elapsed();
                    if elapsed >= Duration::from_millis(250) {
                        let duration_secs = elapsed.as_secs_f64();
                        if duration_secs > 0.0 {
                            #[expect(
                                clippy::cast_possible_truncation,
                                clippy::cast_sign_loss,
                                clippy::cast_precision_loss,
                                reason = "speed in bytes/sec is approximate non-negative f64 fitting in u64"
                            )]
                            let bps = (speed_window_bytes as f64 / duration_secs) as u64;
                            live_transfer.speed_bps = bps;
                        }
                        speed_window_start = Instant::now();
                        speed_window_bytes = 0;
                    }
                    live_transfer.bytes_sent = bytes_sent;
                    live_transfer.total_bytes = total_bytes;
                }
            }
            observable.set_active_transfer(Some(live_transfer.clone()));
        }
        live_transfer
    })
}

/// Callback invoked when a transfer reaches a terminal state (e.g. desktop toast notification).
pub type TransferCompletionHook = Arc<dyn Fn(&ActiveTransfer) + Send + Sync>;

/// Callback invoked when a nearby phone offers an incoming transfer requiring user action.
pub type IncomingOfferHook = Arc<dyn Fn(&IncomingTransferPrompt) + Send + Sync>;

struct InnerState {
    config: Config,
    config_file: ConfigFile,
    remembered: RememberedDeviceStore,
    history: TransferHistoryStore,
    live_peers: HashMap<String, LivePeer>,
    mta_addrs_by_name: HashMap<(OemBrand, String), (u64, Instant)>,
    discovery_handle: Option<DiscoveryHandle>,
    receiver_handle: Option<ReceiverHandle>,
    running_transfer: Option<RunningTransfer>,
    pending_offer: Option<(u64, oneshot::Sender<bool>)>,
    incoming_cancel: Option<(u64, TransferCancelToken)>,
    next_transfer_id: AtomicU64,
}

const fn is_oplus_brand(brand: OemBrand) -> bool {
    matches!(brand, OemBrand::Oppo | OemBrand::OnePlus | OemBrand::Realme)
}

/// Coordinates transport adapters, device memory, transfer queue, and [`ObservableState`].
#[derive(Clone)]
pub struct Orchestrator {
    adapter: Arc<dyn ProtocolAdapter>,
    observable: Arc<ObservableState>,
    inner: Arc<Mutex<InnerState>>,
    on_complete: Option<TransferCompletionHook>,
    on_incoming: Option<IncomingOfferHook>,
}

fn ingest_live_peer_into_state(
    guard: &mut InnerState,
    mut peer: LivePeer,
    now_i: Instant,
    now_unix_ts: u64,
) {
    guard
        .mta_addrs_by_name
        .retain(|_, (_, seen)| now_i.saturating_duration_since(*seen) <= PEER_STALE_TIMEOUT);

    if peer.key.starts_with("ble:")
        && (peer.brand == OemBrand::Xiaomi || is_oplus_brand(peer.brand))
    {
        if let Some(addr) = peer.ble_address {
            guard
                .mta_addrs_by_name
                .insert((peer.brand, peer.name.clone()), (addr, now_i));
        }
        let target_is_xiaomi = peer.brand == OemBrand::Xiaomi;
        if let Some(existing) = guard.live_peers.values_mut().find(|existing| {
            existing.name == peer.name
                && now_i.saturating_duration_since(existing.seen_at) <= PEER_STALE_TIMEOUT
                && if target_is_xiaomi {
                    existing.xiaomi_device_id.is_some()
                } else {
                    existing.protocol == ProtocolKind::OppoOShare
                }
        }) {
            existing.seen_at = now_i;
            if peer.rssi.is_some() {
                existing.rssi = peer.rssi;
            }
            if peer.ble_address.is_some() {
                existing.ble_address = peer.ble_address;
            }
            if guard.remembered.observe_sighting(
                &existing.key,
                &existing.name,
                existing.brand,
                existing.protocol,
                existing.ble_address,
                existing.supports_5ghz,
                now_unix_ts,
            ) {
                let _ = guard.remembered.save();
            }
            return;
        }
    }

    if peer.protocol == ProtocolKind::OppoOShare {
        if let Some((_, &(mta_addr, _))) = guard
            .mta_addrs_by_name
            .iter()
            .filter(|((brand, name), (_, seen))| {
                is_oplus_brand(*brand)
                    && name == &peer.name
                    && now_i.saturating_duration_since(*seen) <= PEER_STALE_TIMEOUT
            })
            .max_by_key(|(_, (_, seen))| *seen)
        {
            peer.ble_address = Some(mta_addr);
        }
        guard.live_peers.retain(|k, p| {
            !(k.starts_with("ble:") && is_oplus_brand(p.brand) && p.name == peer.name)
        });
    } else if peer.xiaomi_device_id.is_some() {
        if let Some(&(mta_addr, seen)) = guard
            .mta_addrs_by_name
            .get(&(OemBrand::Xiaomi, peer.name.clone()))
            && now_i.saturating_duration_since(seen) <= PEER_STALE_TIMEOUT
        {
            peer.ble_address = Some(mta_addr);
        }
        guard.live_peers.retain(|k, p| {
            !(k.starts_with("ble:") && p.brand == OemBrand::Xiaomi && p.name == peer.name)
        });
    }

    let changed_mem = guard.remembered.observe_sighting(
        &peer.key,
        &peer.name,
        peer.brand,
        peer.protocol,
        peer.ble_address,
        peer.supports_5ghz,
        now_unix_ts,
    );
    if changed_mem {
        let _ = guard.remembered.save();
    }
    guard.live_peers.insert(peer.key.clone(), peer);
}

impl Orchestrator {
    #[must_use]
    pub fn new(
        adapter: Arc<dyn ProtocolAdapter>,
        observable: Arc<ObservableState>,
        config: Config,
        config_file: ConfigFile,
        remembered: RememberedDeviceStore,
        history: TransferHistoryStore,
        on_complete: Option<TransferCompletionHook>,
    ) -> Self {
        Self {
            adapter,
            observable,
            inner: Arc::new(Mutex::new(InnerState {
                config,
                config_file,
                remembered,
                history,
                live_peers: HashMap::new(),
                mta_addrs_by_name: HashMap::new(),
                discovery_handle: None,
                receiver_handle: None,
                running_transfer: None,
                pending_offer: None,
                incoming_cancel: None,
                next_transfer_id: AtomicU64::new(1),
            })),
            on_complete,
            on_incoming: None,
        }
    }

    #[must_use]
    pub fn with_incoming_hook(mut self, hook: IncomingOfferHook) -> Self {
        self.on_incoming = Some(hook);
        self
    }

    /// Start periodic radio probing, stale-peer sweeping, and (if configured) auto-scanning & receiving.
    pub async fn start_background_tasks(&self) {
        let radio = to_radio_status(self.adapter.probe_radios().await);
        let (auto_scan, receive_enabled) = {
            let guard = self.inner.lock().await;
            (guard.config.auto_scan_on_open, guard.config.receive_enabled)
        };
        self.observable.set_scan_and_radio(ScanHealth::Idle, radio);
        self.publish_merged_peers().await;

        if auto_scan {
            self.set_scanning(true).await;
        }
        if receive_enabled {
            self.set_receiving(true).await;
        } else {
            self.observable.set_receive_health(ReceiveHealth::Idle);
        }

        let this = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(4));
            loop {
                interval.tick().await;
                this.sweep_stale_and_publish().await;
            }
        });
    }

    /// Start or restart passive BLE GATT receiving according to current config.
    pub async fn set_receiving(&self, enabled: bool) {
        let rx_cfg = {
            let mut guard = self.inner.lock().await;
            guard.receiver_handle = None;
            guard.pending_offer = None;
            if !enabled {
                drop(guard);
                self.observable.set_incoming_prompt(None);
                self.observable.set_receive_health(ReceiveHealth::Idle);
                info!("[RECEIVE] Stopped BLE GATT receiver");
                return;
            }
            ReceiverConfig {
                local_device_name: guard.config.device_name.clone(),
                prefer_5ghz: guard.config.prefer_5ghz,
                save_dir: guard.config.effective_save_dir(),
                auto_accept: guard.config.auto_accept,
            }
        };

        let save_dir = rx_cfg.save_dir.clone();
        let (rx_tx, rx_ev) = mpsc::unbounded_channel::<ReceiverEvent>();
        match self.adapter.start_receiver(rx_cfg, rx_tx).await {
            Ok(handle) => {
                self.inner.lock().await.receiver_handle = Some(handle);
                self.observable.set_receive_health(ReceiveHealth::Listening);
                info!(save_dir = %save_dir.display(), "[RECEIVE] Started BLE GATT receiver");
                let this = self.clone();
                tokio::spawn(async move {
                    this.process_receiver_events(rx_ev, save_dir).await;
                });
            }
            Err(reason) => {
                warn!(%reason, "[RECEIVE] Failed starting BLE GATT receiver");
                self.observable
                    .set_receive_health(ReceiveHealth::Unavailable { reason });
            }
        }
    }

    pub async fn stop_receiver(&self) {
        self.set_receiving(false).await;
    }

    pub async fn respond_incoming_transfer(&self, id: u64, accept: bool) -> bool {
        let tx_opt = {
            let mut guard = self.inner.lock().await;
            if guard
                .pending_offer
                .as_ref()
                .is_some_and(|(oid, _)| *oid == id)
            {
                guard.pending_offer.take().map(|(_, tx)| tx)
            } else {
                None
            }
        };
        if accept && tx_opt.is_some() {
            self.adapter.cancel_prewarm(None).await;
        }
        self.observable.set_incoming_prompt(None);
        let delivered = tx_opt.is_some_and(|tx| tx.send(accept).is_ok());
        info!(
            id,
            accept, delivered, "[RECEIVE] Responded to incoming offer"
        );
        delivered
    }

    pub fn trigger_mock_incoming(&self) -> Result<(), String> {
        self.adapter.trigger_mock_incoming()
    }

    pub async fn stop_discovery(&self) {
        let mut guard = self.inner.lock().await;
        if guard.discovery_handle.take().is_some() {
            info!("[SCAN] Stopped discovery");
        }
    }

    pub async fn set_scanning(&self, enabled: bool) {
        let radio = to_radio_status(self.adapter.probe_radios().await);
        let mut guard = self.inner.lock().await;
        if !enabled {
            guard.discovery_handle = None;
            drop(guard);
            self.observable.set_scan_and_radio(ScanHealth::Idle, radio);
            info!("[SCAN] Discovery stopped");
            return;
        }
        if guard.discovery_handle.is_some() {
            drop(guard);
            self.observable
                .set_scan_and_radio(ScanHealth::Scanning, radio);
            return;
        }
        drop(guard);

        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel::<LivePeer>();
        match self.adapter.start_discovery(peer_tx).await {
            Ok(handle) => {
                self.inner.lock().await.discovery_handle = Some(handle);
                self.observable
                    .set_scan_and_radio(ScanHealth::Scanning, radio);
                info!("[SCAN] Discovery started");

                let this = self.clone();
                tokio::spawn(async move {
                    while let Some(peer) = peer_rx.recv().await {
                        this.ingest_live_peer(peer).await;
                    }
                });
            }
            Err(reason) => {
                warn!(%reason, "Failed starting discovery");
                self.observable
                    .set_scan_and_radio(ScanHealth::Unavailable { reason }, radio);
            }
        }
    }

    async fn ingest_live_peer(&self, peer: LivePeer) {
        let now_i = Instant::now();
        let now = now_unix();
        let merged = {
            let mut guard = self.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, peer, now_i, now);
            merge_peers(
                &guard.live_peers,
                &guard.remembered,
                now_i,
                now,
                PEER_STALE_TIMEOUT,
            )
        };
        self.observable.set_peers(merged);
    }

    async fn sweep_stale_and_publish(&self) {
        let now_i = Instant::now();
        let now_u = now_unix();
        let merged = {
            let mut guard = self.inner.lock().await;
            guard
                .live_peers
                .retain(|_, p| now_i.saturating_duration_since(p.seen_at) <= PEER_STALE_TIMEOUT);
            merge_peers(
                &guard.live_peers,
                &guard.remembered,
                now_i,
                now_u,
                PEER_STALE_TIMEOUT,
            )
        };
        self.observable.set_peers(merged);
    }

    async fn publish_merged_peers(&self) {
        let now_i = Instant::now();
        let now_u = now_unix();
        let merged = {
            let guard = self.inner.lock().await;
            merge_peers(
                &guard.live_peers,
                &guard.remembered,
                now_i,
                now_u,
                PEER_STALE_TIMEOUT,
            )
        };
        self.observable.set_peers(merged);
    }

    /// Opportunistically pre-warm `peer_key` in the background while no transfer is running.
    pub async fn prewarm_peer(&self, peer_key: String) {
        let peer_opt = {
            let guard = self.inner.lock().await;
            if guard.running_transfer.is_some() {
                None
            } else {
                guard.live_peers.get(&peer_key).cloned()
            }
        };
        if let Some(peer) = peer_opt {
            debug!(
                peer_key = %peer.key,
                peer_name = %peer.name,
                "[PREWARM] Requesting adapter pre-warm"
            );
            self.adapter.prewarm_peer(peer).await;
        }
    }

    /// Cancel an in-flight or held background pre-warm session (`None` cancels any active session).
    pub async fn cancel_prewarm(&self, peer_key: Option<String>) {
        self.adapter.cancel_prewarm(peer_key).await;
    }

    /// Start sending `paths` to `peer_key`.
    pub async fn send_files(
        &self,
        peer_key: String,
        paths: Vec<PathBuf>,
    ) -> Result<u64, TransferCommandError> {
        let (_, specs) = collect_zip_inputs(&paths).map_err(|e| {
            let message = e.to_string();
            warn!(peer_key = %peer_key, error = %message, "[TRANSFER] Invalid input files for send");
            TransferCommandError::InvalidFiles { message }
        })?;
        let total_bytes: u64 = specs.iter().map(|s| s.size).sum();
        let file_count = specs.len();
        let primary_file_name = specs.first().map_or_else(String::new, |s| s.name.clone());
        let file_names: Vec<String> = specs.iter().take(5).map(|s| s.name.clone()).collect();

        let (transfer_id, local_device_name, prefer_5ghz, peer, cancel, peer_display_name) = {
            let mut guard = self.inner.lock().await;
            if guard.running_transfer.is_some() {
                warn!(peer_key = %peer_key, "[TRANSFER] Rejected send_files because another transfer is active");
                return Err(TransferCommandError::Busy);
            }
            let Some(peer) = guard.live_peers.get(&peer_key).cloned() else {
                warn!(peer_key = %peer_key, "[TRANSFER] Rejected send_files because peer is offline or unknown");
                return Err(TransferCommandError::UnknownPeer { key: peer_key });
            };
            let peer_display = guard
                .remembered
                .get(&peer_key)
                .map_or_else(|| peer.name.clone(), |m| m.effective_name().to_owned());
            let id = guard.next_transfer_id.fetch_add(1, Ordering::AcqRel);
            let cancel = TransferCancelToken::new();
            guard.running_transfer = Some(RunningTransfer {
                id,
                cancel: cancel.clone(),
            });
            (
                id,
                guard.config.device_name.clone(),
                guard.config.prefer_5ghz,
                peer,
                cancel,
                peer_display,
            )
        };

        if peer.brand != OemBrand::Xiaomi {
            self.adapter.cancel_prewarm(None).await;
        }

        self.observable.set_pending_intent(None);

        let initial = ActiveTransfer {
            id: transfer_id,
            direction: TransferDirection::Send,
            peer_key: peer_key.clone(),
            peer_name: peer_display_name.clone(),
            phase: TransferPhase::Preparing,
            bytes_sent: 0,
            total_bytes,
            speed_bps: 0,
            file_count,
            primary_file_name: primary_file_name.clone(),
            save_dir: None,
            hotspot: None,
        };
        self.observable.set_active_transfer(Some(initial.clone()));

        let (ev_tx, ev_rx) = mpsc::unbounded_channel::<TransferEvent>();
        let ev_task = spawn_progress_tracker(ev_rx, Arc::clone(&self.observable), initial);

        let this = self.clone();
        let started_unix = now_unix();
        info!(
            transfer_id,
            peer_key = %peer_key,
            peer_name = %peer_display_name,
            file_count,
            total_bytes,
            ?file_names,
            "[TRANSFER] Starting outbound transfer"
        );
        let meta = TransferRecordMeta {
            peer_key,
            peer_display_name,
            peer,
            transfer_id,
            file_names,
            file_count,
            total_bytes,
            started_unix,
            primary_file_name,
        };
        tokio::spawn(async move {
            this.run_transfer_task(
                meta,
                paths,
                local_device_name,
                prefer_5ghz,
                cancel,
                ev_tx,
                ev_task,
            )
            .await;
        });

        Ok(transfer_id)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal transfer background task receives prepared state atomically"
    )]
    async fn run_transfer_task(
        self,
        meta: TransferRecordMeta,
        paths: Vec<PathBuf>,
        local_device_name: String,
        prefer_5ghz: bool,
        cancel: TransferCancelToken,
        ev_tx: mpsc::UnboundedSender<TransferEvent>,
        ev_task: tokio::task::JoinHandle<ActiveTransfer>,
    ) {
        let result = self
            .adapter
            .send_files(
                local_device_name,
                meta.peer.clone(),
                paths,
                prefer_5ghz,
                cancel,
                ev_tx,
            )
            .await;

        let mut final_transfer = ev_task.await.unwrap_or_else(|_| ActiveTransfer {
            id: meta.transfer_id,
            direction: TransferDirection::Send,
            peer_key: meta.peer_key.clone(),
            peer_name: meta.peer_display_name.clone(),
            phase: TransferPhase::Preparing,
            bytes_sent: 0,
            total_bytes: meta.total_bytes,
            speed_bps: 0,
            file_count: meta.file_count,
            primary_file_name: meta.primary_file_name.clone(),
            save_dir: None,
            hotspot: None,
        });

        let outcome = classify_tx_outcome(&result, &meta, &mut final_transfer);

        let finished_unix = now_unix();
        let history_snapshot = {
            let mut guard = self.inner.lock().await;
            guard.running_transfer = None;
            if let Ok(info) = &result {
                guard.remembered.record_transfer(
                    &meta.peer.key,
                    &meta.peer.name,
                    meta.peer.brand,
                    meta.peer.protocol,
                    meta.peer.ble_address,
                    info.peer_p2p_mac.clone(),
                    meta.peer.supports_5ghz,
                    finished_unix,
                );
                let _ = guard.remembered.save();
            }
            guard.history.push(TransferRecord {
                id: meta.transfer_id,
                direction: TransferDirection::Send,
                peer_key: meta.peer.key.clone(),
                peer_name: meta.peer_display_name,
                peer_brand: meta.peer.brand,
                file_names: meta.file_names,
                file_count: meta.file_count,
                total_bytes: meta.total_bytes,
                started_unix: meta.started_unix,
                finished_unix,
                outcome,
            });
            let _ = guard.history.save();
            guard.history.records().to_vec()
        };

        self.observable
            .set_active_transfer(Some(final_transfer.clone()));
        self.observable.set_history(history_snapshot);
        self.publish_merged_peers().await;

        if let Some(cb) = &self.on_complete {
            cb(&final_transfer);
        }
    }

    pub async fn cancel_transfer(&self, transfer_id: u64) -> Result<(), TransferCommandError> {
        let guard = self.inner.lock().await;
        if let Some(running) = &guard.running_transfer
            && running.id == transfer_id
        {
            info!(
                transfer_id,
                direction = "send",
                "[TRANSFER] Cancelling active transfer"
            );
            running.cancel.cancel();
            return Ok(());
        }
        if let Some((rx_id, cancel)) = &guard.incoming_cancel
            && *rx_id == transfer_id
        {
            info!(
                transfer_id,
                direction = "receive",
                "[TRANSFER] Cancelling incoming transfer"
            );
            cancel.cancel();
            return Ok(());
        }
        warn!(transfer_id, "[TRANSFER] No active transfer found to cancel");
        Err(TransferCommandError::NoActiveTransfer { id: transfer_id })
    }

    pub async fn update_remembered_device(
        &self,
        peer_key: String,
        alias: Option<String>,
        pinned: bool,
    ) -> Result<(), ConfigCommandError> {
        {
            let mut guard = self.inner.lock().await;
            if guard.remembered.get(&peer_key).is_none() {
                if let Some(live) = guard.live_peers.get(&peer_key).cloned() {
                    guard.remembered.upsert(
                        &live.key,
                        live.name,
                        live.brand,
                        live.protocol,
                        live.ble_address,
                        live.supports_5ghz,
                        now_unix(),
                    );
                } else {
                    warn!(peer_key = %peer_key, "[DEVICE] Cannot pin/rename unknown offline peer");
                    return Err(ConfigCommandError::UnknownPeer { key: peer_key });
                }
            }
            guard
                .remembered
                .set_alias_and_pin(&peer_key, alias.clone(), pinned);
            guard.remembered.save().map_err(|e| {
                let message = e.to_string();
                warn!(peer_key = %peer_key, error = %message, "[DEVICE] Failed saving device memory");
                ConfigCommandError::SaveFailed { message }
            })?;
            info!(peer_key = %peer_key, ?alias, pinned, "[DEVICE] Updated remembered device");
        }
        self.publish_merged_peers().await;
        Ok(())
    }

    pub async fn forget_device(&self, peer_key: String) -> Result<(), ConfigCommandError> {
        {
            let mut guard = self.inner.lock().await;
            if !guard.remembered.forget(&peer_key) {
                warn!(peer_key = %peer_key, "[DEVICE] Cannot forget unknown device");
                return Err(ConfigCommandError::UnknownPeer { key: peer_key });
            }
            guard.remembered.save().map_err(|e| {
                let message = e.to_string();
                warn!(peer_key = %peer_key, error = %message, "[DEVICE] Failed saving after forget");
                ConfigCommandError::SaveFailed { message }
            })?;
            info!(peer_key = %peer_key, "[DEVICE] Forgot remembered device");
        }
        self.publish_merged_peers().await;
        Ok(())
    }

    pub async fn apply_config(&self, config: Config) -> Result<(), ConfigCommandError> {
        let restart_receiver = {
            let mut guard = self.inner.lock().await;
            guard.config_file.save(&config).map_err(|e| {
                let message = e.to_string();
                warn!(error = %message, "[CONFIG] Failed saving config.toml");
                ConfigCommandError::SaveFailed { message }
            })?;
            let prev = &guard.config;
            let need_restart = prev.receive_enabled != config.receive_enabled
                || (config.receive_enabled
                    && (prev.device_name != config.device_name
                        || prev.prefer_5ghz != config.prefer_5ghz
                        || prev.save_dir != config.save_dir
                        || prev.auto_accept != config.auto_accept));
            guard.config = config.clone();
            info!(
                device_name = %config.device_name,
                log_level = config.log_level.as_str(),
                log_dir = ?config.log_dir,
                save_dir = ?config.save_dir,
                receive_enabled = config.receive_enabled,
                "[CONFIG] Saved config.toml"
            );
            need_restart
        };
        self.observable.set_config(config.clone());
        if restart_receiver {
            self.set_receiving(config.receive_enabled).await;
        }
        Ok(())
    }

    async fn process_receiver_events(
        self,
        mut rx_ev: mpsc::UnboundedReceiver<ReceiverEvent>,
        save_dir: PathBuf,
    ) {
        let mut sessions: HashMap<u64, IncomingSessionMeta> = HashMap::new();
        while let Some(ev) = rx_ev.recv().await {
            match ev {
                ReceiverEvent::Offer(offer) => {
                    self.handle_rx_offer(offer, &save_dir, &mut sessions).await;
                }
                ReceiverEvent::TransferStarted {
                    id,
                    sender_name,
                    file_name,
                    file_count,
                    total_bytes,
                    cancel,
                } => {
                    self.handle_rx_started(
                        id,
                        sender_name,
                        file_name,
                        file_count,
                        total_bytes,
                        cancel,
                        &save_dir,
                        &mut sessions,
                    )
                    .await;
                }
                ReceiverEvent::Progress {
                    id,
                    phase,
                    bytes_received,
                    total_bytes,
                } => {
                    self.handle_rx_progress(id, phase, bytes_received, total_bytes, &mut sessions);
                }
                ReceiverEvent::TransferFinished {
                    id,
                    sender_name,
                    saved_files,
                    text_content,
                    total_bytes,
                    result,
                } => {
                    self.handle_rx_finished(
                        id,
                        sender_name,
                        saved_files,
                        text_content,
                        total_bytes,
                        result,
                        &save_dir,
                        &mut sessions,
                    )
                    .await;
                }
                ReceiverEvent::ReceiverError(reason) => {
                    warn!(%reason, "[RECEIVE] Receiver reported error");
                    self.observable
                        .set_receive_health(ReceiveHealth::Unavailable { reason });
                }
            }
        }
    }

    async fn handle_rx_offer(
        &self,
        offer: zenshare_transport::IncomingTransferOffer,
        save_dir: &Path,
        sessions: &mut HashMap<u64, IncomingSessionMeta>,
    ) {
        let prompt = IncomingTransferPrompt {
            id: offer.id,
            sender_name: offer.sender_name.clone(),
            file_name: offer.file_name.clone(),
            file_count: offer.file_count,
            total_bytes: offer.total_bytes,
            text_preview: offer.text_content.clone(),
        };
        let meta = sessions.entry(offer.id).or_insert_with(|| {
            IncomingSessionMeta::new(
                offer.id,
                &offer.sender_name,
                &offer.file_name,
                offer.file_count,
                offer.total_bytes,
                TransferPhase::WaitingPeerAccept,
                save_dir.to_path_buf(),
            )
        });
        meta.update_details(
            &offer.sender_name,
            &offer.file_name,
            offer.file_count,
            offer.total_bytes,
        );

        {
            let mut guard = self.inner.lock().await;
            guard.incoming_cancel = Some((offer.id, offer.cancel));
            guard.pending_offer = Some((offer.id, offer.decision_tx));
        }
        self.observable.set_incoming_prompt(Some(prompt.clone()));
        if let Some(cb) = &self.on_incoming {
            cb(&prompt);
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors ReceiverEvent::TransferStarted payload cleanly without extra wrapper structs"
    )]
    async fn handle_rx_started(
        &self,
        id: u64,
        sender_name: String,
        file_name: String,
        file_count: usize,
        total_bytes: u64,
        cancel: TransferCancelToken,
        save_dir: &Path,
        sessions: &mut HashMap<u64, IncomingSessionMeta>,
    ) {
        {
            let mut guard = self.inner.lock().await;
            guard.incoming_cancel = Some((id, cancel));
        }
        self.observable.set_incoming_prompt(None);
        let meta = sessions.entry(id).or_insert_with(|| {
            IncomingSessionMeta::new(
                id,
                &sender_name,
                &file_name,
                file_count,
                total_bytes,
                TransferPhase::ConnectingWifi,
                save_dir.to_path_buf(),
            )
        });
        meta.update_details(&sender_name, &file_name, file_count, total_bytes);
        self.observable
            .set_active_transfer(Some(meta.active.clone()));
    }

    fn handle_rx_progress(
        &self,
        id: u64,
        phase: TransferPhase,
        bytes_received: u64,
        total_bytes: u64,
        sessions: &mut HashMap<u64, IncomingSessionMeta>,
    ) {
        let Some(meta) = sessions.get_mut(&id) else {
            return;
        };
        let delta = bytes_received.saturating_sub(meta.active.bytes_sent);
        meta.speed_window_bytes = meta.speed_window_bytes.saturating_add(delta);
        let elapsed = meta.speed_window_start.elapsed();
        if elapsed >= Duration::from_millis(250) {
            let secs = elapsed.as_secs_f64();
            if secs > 0.0 {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    clippy::cast_precision_loss,
                    reason = "speed in bytes/sec fits in u64"
                )]
                let bps = (meta.speed_window_bytes as f64 / secs) as u64;
                meta.active.speed_bps = bps;
            }
            meta.speed_window_start = Instant::now();
            meta.speed_window_bytes = 0;
        }
        meta.active.phase = phase;
        meta.active.bytes_sent = bytes_received;
        if total_bytes > 0 {
            meta.active.total_bytes = total_bytes;
        }
        self.observable
            .set_active_transfer(Some(meta.active.clone()));
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors ReceiverEvent::TransferFinished payload"
    )]
    async fn handle_rx_finished(
        &self,
        id: u64,
        sender_name: String,
        saved_files: Vec<zenshare_mta::archive::ExtractedFile>,
        text_content: Option<String>,
        total_bytes: u64,
        result: Result<(), TransferError>,
        save_dir: &Path,
        sessions: &mut HashMap<u64, IncomingSessionMeta>,
    ) {
        let meta = sessions.remove(&id);
        let started_unix = meta.as_ref().map_or_else(now_unix, |m| m.started_unix);
        let mut final_transfer = meta.map_or_else(
            || ActiveTransfer {
                id,
                direction: TransferDirection::Receive,
                peer_key: format!("rx:{id}"),
                peer_name: sender_name.clone(),
                phase: TransferPhase::Transferring,
                bytes_sent: 0,
                total_bytes,
                speed_bps: 0,
                file_count: saved_files.len().max(1),
                primary_file_name: saved_files
                    .first()
                    .map_or_else(|| "文件".to_owned(), |f| f.name.clone()),
                save_dir: Some(save_dir.to_path_buf()),
                hotspot: None,
            },
            |m| m.active,
        );

        let outcome = classify_rx_outcome(
            &result,
            &sender_name,
            &saved_files,
            text_content.as_ref(),
            total_bytes,
            &mut final_transfer,
        );
        let file_names: Vec<String> = if saved_files.is_empty() {
            vec![final_transfer.primary_file_name.clone()]
        } else {
            saved_files.iter().take(5).map(|f| f.name.clone()).collect()
        };

        let history_snapshot = {
            let mut guard = self.inner.lock().await;
            if guard
                .pending_offer
                .as_ref()
                .is_some_and(|(oid, _)| *oid == id)
            {
                guard.pending_offer = None;
            }
            if guard
                .incoming_cancel
                .as_ref()
                .is_some_and(|(cid, _)| *cid == id)
            {
                guard.incoming_cancel = None;
            }
            guard.history.push(TransferRecord {
                id,
                direction: TransferDirection::Receive,
                peer_key: final_transfer.peer_key.clone(),
                peer_name: sender_name,
                peer_brand: OemBrand::GenericMta,
                file_names,
                file_count: final_transfer.file_count,
                total_bytes: final_transfer.total_bytes,
                started_unix,
                finished_unix: now_unix(),
                outcome,
            });
            let _ = guard.history.save();
            guard.history.records().to_vec()
        };

        self.observable.set_incoming_prompt(None);
        self.observable
            .set_active_transfer(Some(final_transfer.clone()));
        self.observable.set_history(history_snapshot);
        if let Some(cb) = &self.on_complete {
            cb(&final_transfer);
        }
    }
}

struct IncomingSessionMeta {
    started_unix: u64,
    active: ActiveTransfer,
    speed_window_start: Instant,
    speed_window_bytes: u64,
}

impl IncomingSessionMeta {
    fn new(
        id: u64,
        sender_name: &str,
        file_name: &str,
        file_count: usize,
        total_bytes: u64,
        phase: TransferPhase,
        save_dir: PathBuf,
    ) -> Self {
        Self {
            started_unix: now_unix(),
            active: ActiveTransfer {
                id,
                direction: TransferDirection::Receive,
                peer_key: format!("rx:{id}"),
                peer_name: sender_name.to_owned(),
                phase,
                bytes_sent: 0,
                total_bytes,
                speed_bps: 0,
                file_count,
                primary_file_name: file_name.to_owned(),
                save_dir: Some(save_dir),
                hotspot: None,
            },
            speed_window_start: Instant::now(),
            speed_window_bytes: 0,
        }
    }

    fn update_details(
        &mut self,
        sender_name: &str,
        file_name: &str,
        file_count: usize,
        total_bytes: u64,
    ) {
        sender_name.clone_into(&mut self.active.peer_name);
        file_name.clone_into(&mut self.active.primary_file_name);
        self.active.file_count = file_count;
        self.active.total_bytes = total_bytes;
    }
}

fn classify_tx_outcome(
    result: &Result<zenshare_transport::TransferOutcomeInfo, TransferError>,
    meta: &TransferRecordMeta,
    final_transfer: &mut ActiveTransfer,
) -> TransferOutcome {
    match result {
        Ok(info) => {
            final_transfer.phase = TransferPhase::Completed;
            final_transfer.bytes_sent = final_transfer.total_bytes;
            info!(
                transfer_id = meta.transfer_id,
                peer = %meta.peer.name,
                peer_key = %meta.peer.key,
                bytes = info.bytes_sent,
                "[TRANSFER] Transfer completed"
            );
            TransferOutcome::Completed
        }
        Err(TransferError::Rejected) => {
            warn!(
                transfer_id = meta.transfer_id,
                peer = %meta.peer.name,
                peer_key = %meta.peer.key,
                "[TRANSFER] Recipient rejected transfer"
            );
            final_transfer.phase = TransferPhase::Rejected;
            TransferOutcome::Rejected
        }
        Err(TransferError::Cancelled) => {
            info!(
                transfer_id = meta.transfer_id,
                peer = %meta.peer.name,
                peer_key = %meta.peer.key,
                "[TRANSFER] Transfer cancelled"
            );
            final_transfer.phase = TransferPhase::Cancelled;
            TransferOutcome::Cancelled
        }
        Err(err) => {
            let msg = err.to_string();
            error!(
                transfer_id = meta.transfer_id,
                peer = %meta.peer.name,
                peer_key = %meta.peer.key,
                error = %msg,
                "[TRANSFER] Transfer failed"
            );
            final_transfer.phase = TransferPhase::Failed {
                message: msg.clone(),
            };
            TransferOutcome::Failed { message: msg }
        }
    }
}

fn classify_rx_outcome(
    result: &Result<(), TransferError>,
    sender_name: &str,
    saved_files: &[zenshare_mta::archive::ExtractedFile],
    text_content: Option<&String>,
    total_bytes: u64,
    final_transfer: &mut ActiveTransfer,
) -> TransferOutcome {
    match result {
        Ok(()) => {
            final_transfer.phase = TransferPhase::Completed;
            final_transfer.total_bytes = total_bytes.max(final_transfer.total_bytes);
            final_transfer.bytes_sent = final_transfer.total_bytes;
            if !saved_files.is_empty() {
                final_transfer.file_count = saved_files.len();
                final_transfer
                    .primary_file_name
                    .clone_from(&saved_files[0].name);
            } else if text_content.is_some() {
                "分享文本".clone_into(&mut final_transfer.primary_file_name);
            }
            info!(
                sender = %sender_name,
                files = saved_files.len(),
                total_bytes,
                "[RECEIVE] Transfer completed"
            );
            TransferOutcome::Completed
        }
        Err(TransferError::Rejected) => {
            warn!(sender = %sender_name, "[RECEIVE] Transfer rejected");
            final_transfer.phase = TransferPhase::Rejected;
            TransferOutcome::Rejected
        }
        Err(TransferError::Cancelled) => {
            info!(sender = %sender_name, "[RECEIVE] Transfer cancelled");
            final_transfer.phase = TransferPhase::Cancelled;
            TransferOutcome::Cancelled
        }
        Err(err) => {
            let msg = err.to_string();
            error!(sender = %sender_name, error = %msg, "[RECEIVE] Transfer failed");
            final_transfer.phase = TransferPhase::Failed {
                message: msg.clone(),
            };
            TransferOutcome::Failed { message: msg }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zenshare_transport::mock::MockMtaAdapter;

    #[tokio::test]
    async fn progress_tracker_records_v1_hotspot_credentials() {
        let obs = Arc::new(ObservableState::new(
            "0.1.0".to_owned(),
            Config::default(),
            Vec::new(),
        ));
        let (tx, rx) = mpsc::unbounded_channel();
        let active = ActiveTransfer {
            id: 1,
            direction: TransferDirection::Send,
            peer_key: "mishare:1".to_owned(),
            peer_name: "phone".to_owned(),
            phase: TransferPhase::Preparing,
            bytes_sent: 0,
            total_bytes: 0,
            speed_bps: 0,
            file_count: 1,
            primary_file_name: "a.txt".to_owned(),
            save_dir: None,
            hotspot: None,
        };
        let task = spawn_progress_tracker(rx, Arc::clone(&obs), active);
        let _ = tx.send(TransferEvent::Hotspot {
            ssid: "ap_mishare_1234".to_owned(),
            psk: "12345678".to_owned(),
        });
        drop(tx);
        let Ok(final_active) = task.await else {
            panic!("progress tracker task failed");
        };
        let hotspot = final_active.hotspot.expect("hotspot");
        assert_eq!(hotspot.ssid, "ap_mishare_1234");
        assert_eq!(hotspot.psk, "12345678");
        assert!(
            obs.snapshot()
                .active_transfer
                .expect("active")
                .hotspot
                .is_some()
        );
    }

    #[tokio::test]
    async fn mock_orchestrator_discovers_transfers_and_remembers_peer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        let dev_path = dir.path().join("devices.toml");
        let hist_path = dir.path().join("history.toml");

        let (cfg, cfg_file) = ConfigFile::load_or_default_at(&cfg_path).expect("cfg");
        let mem = RememberedDeviceStore::load_or_default_at(&dev_path).expect("mem");
        let hist = TransferHistoryStore::load_or_default_at(&hist_path).expect("hist");

        let obs = Arc::new(ObservableState::new(
            "0.1.0-mock".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        let orch = Orchestrator::new(
            Arc::new(MockMtaAdapter::new()),
            Arc::clone(&obs),
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        );
        orch.start_background_tasks().await;

        for _ in 0..20 {
            if !obs.snapshot().peers.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let peers = obs.snapshot().peers;
        assert_ne!(peers, []);

        let file = dir.path().join("sample.txt");
        std::fs::write(&file, b"hello mock transfer").expect("write");

        let target = peers[0].key.clone();
        orch.send_files(target.clone(), vec![file])
            .await
            .expect("send_files");

        for _ in 0..40 {
            if let Some(active) = obs.snapshot().active_transfer
                && active.phase == TransferPhase::Completed
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let snap = obs.snapshot();
        assert_eq!(
            snap.active_transfer.expect("active").phase,
            TransferPhase::Completed
        );
        assert_eq!(snap.history.len(), 1);
        assert!(
            snap.peers
                .iter()
                .any(|p| p.key == target && p.remembered && p.transfer_count == 1)
        );
    }

    #[tokio::test]
    async fn mock_orchestrator_receives_and_accepts_incoming_transfer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let save_dir = dir.path().join("rx-out");
        let (mut cfg, cfg_file) =
            ConfigFile::load_or_default_at(dir.path().join("config.toml")).expect("cfg");
        cfg.save_dir = Some(save_dir.clone());
        cfg.auto_scan_on_open = false;
        cfg.receive_enabled = true;
        cfg.auto_accept = false;
        let mem = RememberedDeviceStore::load_or_default_at(dir.path().join("devices.toml"))
            .expect("mem");
        let hist = TransferHistoryStore::load_or_default_at(dir.path().join("history.toml"))
            .expect("hist");

        let obs = Arc::new(ObservableState::new(
            "0.1.0-mock".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        let orch = Orchestrator::new(
            Arc::new(MockMtaAdapter::new()),
            Arc::clone(&obs),
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        );
        orch.start_background_tasks().await;
        assert_eq!(obs.snapshot().status.receive, ReceiveHealth::Listening);

        orch.trigger_mock_incoming().expect("trigger mock");

        let mut prompt_id = None;
        for _ in 0..30 {
            if let Some(prompt) = obs.snapshot().incoming_prompt {
                prompt_id = Some(prompt.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let offer_id = prompt_id.expect("incoming prompt appeared");
        assert!(orch.respond_incoming_transfer(offer_id, true).await);

        for _ in 0..40 {
            if let Some(active) = obs.snapshot().active_transfer
                && active.phase == TransferPhase::Completed
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        let snap = obs.snapshot();
        let active = snap.active_transfer.expect("active");
        assert_eq!(active.direction, TransferDirection::Receive);
        assert_eq!(active.phase, TransferPhase::Completed);
        assert_eq!(snap.history.len(), 1);
        assert_eq!(snap.history[0].direction, TransferDirection::Receive);
        assert_eq!(snap.history[0].outcome, TransferOutcome::Completed);
        assert!(save_dir.join("旅行照片.jpg").exists());
    }

    #[tokio::test]
    async fn mock_orchestrator_rejects_incoming_transfer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let save_dir = dir.path().join("rx-rej");
        let (mut cfg, cfg_file) =
            ConfigFile::load_or_default_at(dir.path().join("config.toml")).expect("cfg");
        cfg.save_dir = Some(save_dir.clone());
        cfg.auto_scan_on_open = false;
        cfg.receive_enabled = true;
        cfg.auto_accept = false;
        let mem = RememberedDeviceStore::load_or_default_at(dir.path().join("devices.toml"))
            .expect("mem");
        let hist = TransferHistoryStore::load_or_default_at(dir.path().join("history.toml"))
            .expect("hist");

        let obs = Arc::new(ObservableState::new(
            "0.1.0-mock".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        let orch = Orchestrator::new(
            Arc::new(MockMtaAdapter::new()),
            Arc::clone(&obs),
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        );
        orch.start_background_tasks().await;
        orch.trigger_mock_incoming().expect("trigger mock");

        let mut prompt_id = None;
        for _ in 0..30 {
            if let Some(prompt) = obs.snapshot().incoming_prompt {
                prompt_id = Some(prompt.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let offer_id = prompt_id.expect("incoming prompt");
        assert!(orch.respond_incoming_transfer(offer_id, false).await);

        for _ in 0..30 {
            if !obs.snapshot().history.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let snap = obs.snapshot();
        assert_eq!(snap.history[0].direction, TransferDirection::Receive);
        assert_eq!(snap.history[0].outcome, TransferOutcome::Rejected);
        assert!(!save_dir.exists());
    }

    #[tokio::test]
    async fn deduplicates_xiaomi_mishare_and_ble_sightings_in_either_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cfg, cfg_file) =
            ConfigFile::load_or_default_at(dir.path().join("config.toml")).expect("cfg");
        let mem = RememberedDeviceStore::load_or_default_at(dir.path().join("devices.toml"))
            .expect("mem");
        let hist = TransferHistoryStore::load_or_default_at(dir.path().join("history.toml"))
            .expect("hist");
        let obs = Arc::new(ObservableState::new(
            "0.1.0-test".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        let orch = Orchestrator::new(
            Arc::new(MockMtaAdapter::new()),
            obs,
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        );

        let now = Instant::now();
        let ble_peer = LivePeer {
            key: "ble:5f:c1:11:22:33:44".to_owned(),
            name: "Mi 10S".to_owned(),
            brand: OemBrand::Xiaomi,
            brand_id: Some(31),
            protocol: zenshare_mta::ProtocolKind::Mta,
            ble_address: Some(0x5FC1_1122_3344),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-60),
            seen_at: now,
        };
        let mishare_peer = LivePeer {
            key: "mishare:dab7".to_owned(),
            name: "Mi 10S".to_owned(),
            brand: OemBrand::Xiaomi,
            brand_id: Some(31),
            protocol: zenshare_mta::ProtocolKind::XiaomiMiShare,
            ble_address: Some(0x75EF_C71D_B492),
            lan_address: None,
            xiaomi_device_id: Some(0xDAB7),
            supports_5ghz: true,
            rssi: Some(-52),
            seen_at: now,
        };

        // Order 1: generic BLE arrives first, then Xiaomi MiShare 0x038F replaces it keeping MTA GATT MAC.
        {
            let mut guard = orch.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, ble_peer.clone(), now, 100);
            ingest_live_peer_into_state(&mut guard, mishare_peer.clone(), now, 101);
            assert_eq!(guard.live_peers.len(), 1);
            let surviving = guard.live_peers.get("mishare:dab7").expect("mishare key");
            assert_eq!(surviving.xiaomi_device_id, Some(0xDAB7));
            assert_eq!(surviving.ble_address, Some(0x5FC1_1122_3344));
            assert_eq!(
                surviving.protocol,
                zenshare_mta::ProtocolKind::XiaomiMiShare
            );

            // Order 2: MiShare arrived first in a fresh state, then generic BLE updates GATT MAC & RSSI.
            guard.live_peers.clear();
            guard.mta_addrs_by_name.clear();
            ingest_live_peer_into_state(&mut guard, mishare_peer, now, 102);
            let mut ble_later = ble_peer;
            ble_later.rssi = Some(-45);
            ble_later.ble_address = Some(0x7711_2233_4455);
            ingest_live_peer_into_state(&mut guard, ble_later, now + Duration::from_secs(1), 103);
            assert_eq!(guard.live_peers.len(), 1);
            let updated = guard.live_peers.get("mishare:dab7").expect("mishare key");
            assert_eq!(updated.xiaomi_device_id, Some(0xDAB7));
            assert_eq!(updated.ble_address, Some(0x7711_2233_4455));
            assert_eq!(updated.rssi, Some(-45));
        }
    }

    #[tokio::test]
    async fn deduplicates_oppo_oshare_and_ble_sightings_in_either_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::default();
        let cfg_file = ConfigFile::load_or_default_at(dir.path().join("config.toml"))
            .expect("config")
            .1;
        let mem = RememberedDeviceStore::load_or_default_at(dir.path().join("devices.toml"))
            .expect("mem");
        let hist = TransferHistoryStore::load_or_default_at(dir.path().join("history.toml"))
            .expect("hist");
        let obs = Arc::new(ObservableState::new(
            "0.1.0-mock".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        let orch = Orchestrator::new(
            Arc::new(MockMtaAdapter::new()),
            obs,
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        );

        let now = Instant::now();
        let ble_peer = LivePeer {
            key: "ble:5d:08:1e:5b:b4:34".to_owned(),
            name: "OPPO R15".to_owned(),
            brand: OemBrand::Oppo,
            brand_id: Some(10),
            protocol: ProtocolKind::Mta,
            ble_address: Some(0x5d08_1e5b_b434),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-62),
            seen_at: now,
        };
        let oshare_peer = LivePeer {
            key: "oshare:x5up0x".to_owned(),
            name: "OPPO R15".to_owned(),
            brand: OemBrand::Oppo,
            brand_id: Some(10),
            protocol: ProtocolKind::OppoOShare,
            ble_address: Some(0x6042_8686_8c55),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-59),
            seen_at: now,
        };

        // Order 1: generic MTA BLE arrives first, then OShare replaces it keeping MTA GATT MAC.
        {
            let mut guard = orch.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, ble_peer.clone(), now, 100);
            ingest_live_peer_into_state(&mut guard, oshare_peer.clone(), now, 101);
            assert_eq!(guard.live_peers.len(), 1);
            let surviving = guard.live_peers.get("oshare:x5up0x").expect("oshare key");
            assert_eq!(surviving.protocol, ProtocolKind::OppoOShare);
            assert_eq!(surviving.ble_address, Some(0x5d08_1e5b_b434));

            // Order 2: OShare arrived earlier in a fresh state, then MTA updates GATT MAC & RSSI.
            guard.live_peers.clear();
            guard.mta_addrs_by_name.clear();
            ingest_live_peer_into_state(&mut guard, oshare_peer, now, 102);
            let mut ble_later = ble_peer;
            ble_later.rssi = Some(-48);
            ble_later.ble_address = Some(0x7711_2233_4455);
            ingest_live_peer_into_state(&mut guard, ble_later, now + Duration::from_secs(1), 103);
            assert_eq!(guard.live_peers.len(), 1);
            let updated = guard.live_peers.get("oshare:x5up0x").expect("oshare key");
            assert_eq!(updated.ble_address, Some(0x7711_2233_4455));
            assert_eq!(updated.rssi, Some(-48));
        }
    }

    struct PrewarmSpyAdapter {
        prewarm_calls: Arc<std::sync::atomic::AtomicUsize>,
        cancel_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ProtocolAdapter for PrewarmSpyAdapter {
        fn kind(&self) -> ProtocolKind {
            ProtocolKind::Mta
        }
        fn probe_radios(&self) -> zenshare_transport::adapter::BoxFuture<'_, RadioCheck> {
            Box::pin(async { RadioCheck::default() })
        }
        fn start_discovery(
            &self,
            _tx: mpsc::UnboundedSender<LivePeer>,
        ) -> zenshare_transport::adapter::BoxFuture<'_, Result<DiscoveryHandle, String>> {
            Box::pin(async {
                let (stop_tx, _stop_rx) = oneshot::channel();
                Ok(DiscoveryHandle::new(stop_tx))
            })
        }
        fn send_files(
            &self,
            _name: String,
            _peer: LivePeer,
            _paths: Vec<PathBuf>,
            _p5: bool,
            _c: TransferCancelToken,
            _ev: mpsc::UnboundedSender<TransferEvent>,
        ) -> zenshare_transport::adapter::BoxFuture<
            '_,
            Result<zenshare_transport::TransferOutcomeInfo, TransferError>,
        > {
            Box::pin(async { Ok(zenshare_transport::TransferOutcomeInfo::default()) })
        }
        fn prewarm_peer(&self, _peer: LivePeer) -> zenshare_transport::adapter::BoxFuture<'_, ()> {
            self.prewarm_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async {})
        }
        fn cancel_prewarm(
            &self,
            _peer_key: Option<String>,
        ) -> zenshare_transport::adapter::BoxFuture<'_, ()> {
            self.cancel_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn prewarm_peer_skips_when_busy_and_forwards_when_idle() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::default();
        let cfg_file = ConfigFile::load_or_default_at(dir.path().join("config.toml"))
            .expect("config")
            .1;
        let mem = RememberedDeviceStore::load_or_default_at(dir.path().join("devices.toml"))
            .expect("mem");
        let hist = TransferHistoryStore::load_or_default_at(dir.path().join("history.toml"))
            .expect("hist");
        let obs = Arc::new(ObservableState::new(
            "0.1.0-test".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        let prewarm_calls = Arc::new(AtomicUsize::new(0));
        let cancel_calls = Arc::new(AtomicUsize::new(0));
        let orch = Orchestrator::new(
            Arc::new(PrewarmSpyAdapter {
                prewarm_calls: Arc::clone(&prewarm_calls),
                cancel_calls: Arc::clone(&cancel_calls),
            }),
            obs,
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        );

        let peer = LivePeer {
            key: "mishare:1234".to_owned(),
            name: "Mi 10S".to_owned(),
            brand: OemBrand::Xiaomi,
            brand_id: Some(30),
            protocol: ProtocolKind::Mta,
            ble_address: Some(0x1122_3344_5566),
            lan_address: None,
            xiaomi_device_id: Some(0x1234),
            supports_5ghz: true,
            rssi: Some(-55),
            seen_at: Instant::now(),
        };
        {
            let mut guard = orch.inner.lock().await;
            guard.live_peers.insert(peer.key.clone(), peer);
            guard.running_transfer = Some(RunningTransfer {
                id: 99,
                cancel: TransferCancelToken::new(),
            });
        }

        orch.prewarm_peer("mishare:1234".to_owned()).await;
        assert_eq!(prewarm_calls.load(Ordering::Acquire), 0);

        {
            let mut guard = orch.inner.lock().await;
            guard.running_transfer = None;
        }
        orch.prewarm_peer("mishare:1234".to_owned()).await;
        assert_eq!(prewarm_calls.load(Ordering::Acquire), 1);

        orch.cancel_prewarm(Some("mishare:1234".to_owned())).await;
        assert_eq!(cancel_calls.load(Ordering::Acquire), 1);
    }
}
