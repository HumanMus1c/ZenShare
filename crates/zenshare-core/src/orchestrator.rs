//! Application orchestrator owning device discovery, device memory, transfer queue, and history.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{Mutex, mpsc};
use tracing::{debug, info, warn};
use zenshare_mta::archive::collect_zip_inputs;
use zenshare_mta::{RadioStatus, ScanHealth, TransferPhase};
use zenshare_transport::{
    DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken, TransferError,
    TransferEvent,
};

use crate::config::{Config, ConfigFile};
use crate::device_memory::RememberedDeviceStore;
use crate::device_merge::merge_peers;
use crate::history::{TransferDirection, TransferHistoryStore, TransferOutcome, TransferRecord};
use crate::model::{ActiveTransfer, ConfigCommandError, TransferCommandError};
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
        bluetooth_detail: check.bluetooth_detail,
        wifi_direct_detail: check.wifi_direct_detail,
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

struct InnerState {
    config: Config,
    config_file: ConfigFile,
    remembered: RememberedDeviceStore,
    history: TransferHistoryStore,
    live_peers: HashMap<String, LivePeer>,
    discovery_handle: Option<DiscoveryHandle>,
    running_transfer: Option<RunningTransfer>,
    next_transfer_id: AtomicU64,
}

/// Coordinates transport adapters, device memory, transfer queue, and [`ObservableState`].
#[derive(Clone)]
pub struct Orchestrator {
    adapter: Arc<dyn ProtocolAdapter>,
    observable: Arc<ObservableState>,
    inner: Arc<Mutex<InnerState>>,
    on_complete: Option<TransferCompletionHook>,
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
                discovery_handle: None,
                running_transfer: None,
                next_transfer_id: AtomicU64::new(1),
            })),
            on_complete,
        }
    }

    /// Start periodic radio probing, stale-peer sweeping, and (if configured) auto-scanning.
    pub async fn start_background_tasks(&self) {
        let radio = to_radio_status(self.adapter.probe_radios().await);
        let auto_scan = self.inner.lock().await.config.auto_scan_on_open;
        self.observable.set_scan_and_radio(ScanHealth::Idle, radio);
        self.publish_merged_peers().await;

        if auto_scan {
            self.set_scanning(true).await;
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

    pub async fn stop_discovery(&self) {
        let mut guard = self.inner.lock().await;
        guard.discovery_handle = None;
    }

    pub async fn set_scanning(&self, enabled: bool) {
        let radio = to_radio_status(self.adapter.probe_radios().await);
        let mut guard = self.inner.lock().await;
        if !enabled {
            guard.discovery_handle = None;
            drop(guard);
            self.observable.set_scan_and_radio(ScanHealth::Idle, radio);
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
        let now = now_unix();
        let merged = {
            let mut guard = self.inner.lock().await;
            let changed_mem = guard.remembered.observe_sighting(
                &peer.key,
                &peer.name,
                peer.brand,
                peer.ble_address,
                peer.supports_5ghz,
                now,
            );
            if changed_mem {
                let _ = guard.remembered.save();
            }
            guard.live_peers.insert(peer.key.clone(), peer);
            merge_peers(
                &guard.live_peers,
                &guard.remembered,
                Instant::now(),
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

    /// Start sending `paths` to `peer_key`.
    pub async fn send_files(
        &self,
        peer_key: String,
        paths: Vec<PathBuf>,
    ) -> Result<u64, TransferCommandError> {
        let (_, specs) =
            collect_zip_inputs(&paths).map_err(|e| TransferCommandError::InvalidFiles {
                message: e.to_string(),
            })?;
        let total_bytes: u64 = specs.iter().map(|s| s.size).sum();
        let file_count = specs.len();
        let primary_file_name = specs.first().map_or_else(String::new, |s| s.name.clone());
        let file_names: Vec<String> = specs.iter().take(5).map(|s| s.name.clone()).collect();

        let (transfer_id, local_device_name, prefer_5ghz, peer, cancel, peer_display_name) = {
            let mut guard = self.inner.lock().await;
            if guard.running_transfer.is_some() {
                return Err(TransferCommandError::Busy);
            }
            let Some(peer) = guard.live_peers.get(&peer_key).cloned() else {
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

        self.observable.set_pending_intent(None);

        let initial = ActiveTransfer {
            id: transfer_id,
            peer_key: peer_key.clone(),
            peer_name: peer_display_name.clone(),
            phase: TransferPhase::Preparing,
            bytes_sent: 0,
            total_bytes,
            speed_bps: 0,
            file_count,
            primary_file_name: primary_file_name.clone(),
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
            peer_key: meta.peer_key.clone(),
            peer_name: meta.peer_display_name.clone(),
            phase: TransferPhase::Preparing,
            bytes_sent: 0,
            total_bytes: meta.total_bytes,
            speed_bps: 0,
            file_count: meta.file_count,
            primary_file_name: meta.primary_file_name,
        });

        let outcome = match &result {
            Ok(info) => {
                final_transfer.phase = TransferPhase::Completed;
                final_transfer.bytes_sent = final_transfer.total_bytes;
                info!(peer = %meta.peer.name, bytes = info.bytes_sent, "Transfer completed");
                TransferOutcome::Completed
            }
            Err(TransferError::Rejected) => {
                final_transfer.phase = TransferPhase::Rejected;
                TransferOutcome::Rejected
            }
            Err(TransferError::Cancelled) => {
                final_transfer.phase = TransferPhase::Cancelled;
                TransferOutcome::Cancelled
            }
            Err(err) => {
                let msg = err.to_string();
                warn!(peer = %meta.peer.name, error = %msg, "Transfer failed");
                final_transfer.phase = TransferPhase::Failed {
                    message: msg.clone(),
                };
                TransferOutcome::Failed { message: msg }
            }
        };

        let finished_unix = now_unix();
        let history_snapshot = {
            let mut guard = self.inner.lock().await;
            guard.running_transfer = None;
            if let Ok(info) = &result {
                guard.remembered.record_transfer(
                    &meta.peer.key,
                    &meta.peer.name,
                    meta.peer.brand,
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
        let Some(running) = &guard.running_transfer else {
            return Err(TransferCommandError::NoActiveTransfer { id: transfer_id });
        };
        if running.id != transfer_id {
            return Err(TransferCommandError::NoActiveTransfer { id: transfer_id });
        }
        running.cancel.cancel();
        Ok(())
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
                        live.ble_address,
                        live.supports_5ghz,
                        now_unix(),
                    );
                } else {
                    return Err(ConfigCommandError::UnknownPeer { key: peer_key });
                }
            }
            guard.remembered.set_alias_and_pin(&peer_key, alias, pinned);
            guard
                .remembered
                .save()
                .map_err(|e| ConfigCommandError::SaveFailed {
                    message: e.to_string(),
                })?;
        }
        self.publish_merged_peers().await;
        Ok(())
    }

    pub async fn forget_device(&self, peer_key: String) -> Result<(), ConfigCommandError> {
        {
            let mut guard = self.inner.lock().await;
            if !guard.remembered.forget(&peer_key) {
                return Err(ConfigCommandError::UnknownPeer { key: peer_key });
            }
            guard
                .remembered
                .save()
                .map_err(|e| ConfigCommandError::SaveFailed {
                    message: e.to_string(),
                })?;
        }
        self.publish_merged_peers().await;
        Ok(())
    }

    pub async fn apply_config(&self, config: Config) -> Result<(), ConfigCommandError> {
        {
            let mut guard = self.inner.lock().await;
            guard
                .config_file
                .save(&config)
                .map_err(|e| ConfigCommandError::SaveFailed {
                    message: e.to_string(),
                })?;
            guard.config = config.clone();
        }
        self.observable.set_config(config);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zenshare_transport::mock::MockMtaAdapter;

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
}
