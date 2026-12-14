//! Application orchestrator owning device discovery, device memory, transfer queue, and history.

use std::collections::{BTreeSet, HashMap};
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
use crate::device_identity::{
    BrandFamily, extract_lan_fingerprint, extract_oshare_device_id, mint_logical_device_key,
    names_compatible, prefer_better_display_name, prefer_more_specific_brand,
};
use crate::device_memory::{PeerIdentityObservation, RememberedDeviceStore};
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
                TransferEvent::PinCode(pin) => {
                    live_transfer.pin_code = Some(pin);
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

#[derive(Debug, Clone)]
struct LivePeerEntry {
    peer: LivePeer,
    mta_ble_address: Option<u64>,
    lan_fingerprint: Option<String>,
    oshare_device_id: Option<String>,
    observed_names: BTreeSet<String>,
    known_protocols: BTreeSet<ProtocolKind>,
}

struct InnerState {
    config: Config,
    config_file: ConfigFile,
    remembered: RememberedDeviceStore,
    history: TransferHistoryStore,
    live_peers: HashMap<String, LivePeerEntry>,
    mta_addrs_by_name: Vec<(BrandFamily, String, u64, Instant)>,
    discovery_handle: Option<DiscoveryHandle>,
    receiver_handle: Option<ReceiverHandle>,
    running_transfer: Option<RunningTransfer>,
    pending_offer: Option<(u64, oneshot::Sender<bool>)>,
    incoming_cancel: Option<(u64, TransferCancelToken)>,
    next_transfer_id: AtomicU64,
}

const fn protocol_priority(protocol: ProtocolKind) -> u8 {
    match protocol {
        ProtocolKind::LanDirect | ProtocolKind::NearbyShare => 4,
        ProtocolKind::OppoOShare | ProtocolKind::XiaomiMiShare => 3,
        ProtocolKind::Mta | ProtocolKind::HuaweiShare => 1,
    }
}

fn live_peer_map(live_peers: &HashMap<String, LivePeerEntry>) -> HashMap<String, LivePeer> {
    live_peers
        .iter()
        .map(|(k, entry)| (k.clone(), entry.peer.clone()))
        .collect()
}

fn live_entry_matches_name(entry: &LivePeerEntry, incoming: &LivePeer) -> bool {
    let entry_family = BrandFamily::from_brand_and_name(entry.peer.brand, &entry.peer.name);
    let inc_family = BrandFamily::from_brand_and_name(incoming.brand, &incoming.name);
    if !entry_family.is_compatible(inc_family) {
        return false;
    }
    if names_compatible(
        &entry.peer.name,
        Some(entry.peer.protocol),
        &incoming.name,
        Some(incoming.protocol),
    ) {
        return true;
    }
    entry.observed_names.iter().any(|hist| {
        if names_compatible(
            hist,
            Some(entry.peer.protocol),
            &incoming.name,
            Some(incoming.protocol),
        ) {
            return true;
        }
        entry.known_protocols.iter().any(|&proto| {
            names_compatible(hist, Some(proto), &incoming.name, Some(incoming.protocol))
        })
    })
}

fn resolve_live_entry_key(
    live_peers: &HashMap<String, LivePeerEntry>,
    incoming: &LivePeer,
    incoming_lan_fp: Option<&str>,
    incoming_oshare_id: Option<&str>,
) -> Option<String> {
    if let Some(fp) = incoming_lan_fp
        && let Some((key, _)) = live_peers
            .iter()
            .find(|(_, entry)| entry.lan_fingerprint.as_deref() == Some(fp))
    {
        return Some(key.clone());
    }

    if let Some(id) = incoming_oshare_id
        && let Some((key, _)) = live_peers
            .iter()
            .find(|(_, entry)| entry.oshare_device_id.as_deref() == Some(id))
    {
        return Some(key.clone());
    }

    if let Some((key, _)) = live_peers
        .iter()
        .find(|(_, entry)| entry.peer.key == incoming.key)
    {
        return Some(key.clone());
    }

    live_peers
        .iter()
        .find(|(_, entry)| {
            if let (Some(a), Some(b)) = (incoming_lan_fp, entry.lan_fingerprint.as_deref())
                && a != b
            {
                return false;
            }
            if let (Some(a), Some(b)) = (incoming_oshare_id, entry.oshare_device_id.as_deref())
                && a != b
            {
                return false;
            }
            live_entry_matches_name(entry, incoming)
        })
        .map(|(key, _)| key.clone())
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

fn record_mta_ble_address(
    mta_addrs: &mut Vec<(BrandFamily, String, u64, Instant)>,
    incoming: &LivePeer,
    now_i: Instant,
) {
    if incoming.protocol != ProtocolKind::Mta {
        return;
    }
    let Some(addr) = incoming.ble_address else {
        return;
    };
    let inc_family = BrandFamily::from_brand_and_name(incoming.brand, &incoming.name);
    if let Some((_, name, existing_addr, seen)) =
        mta_addrs.iter_mut().find(|(family, name, _, _)| {
            family.is_compatible(inc_family)
                && names_compatible(
                    name,
                    Some(ProtocolKind::Mta),
                    &incoming.name,
                    Some(ProtocolKind::Mta),
                )
        })
    {
        *name = prefer_better_display_name(name, &incoming.name);
        *existing_addr = addr;
        *seen = now_i;
    } else {
        mta_addrs.push((inc_family, incoming.name.clone(), addr, now_i));
    }
}

fn merge_into_live_entry(
    entry: &mut LivePeerEntry,
    incoming: LivePeer,
    incoming_lan_fp: Option<String>,
    incoming_oshare_id: Option<String>,
    now_i: Instant,
) {
    let strong_anchor_match = incoming_lan_fp
        .as_deref()
        .is_some_and(|fp| entry.lan_fingerprint.as_deref() == Some(fp))
        || incoming_oshare_id
            .as_deref()
            .is_some_and(|id| entry.oshare_device_id.as_deref() == Some(id));

    entry.peer.seen_at = now_i;
    entry.peer.brand = prefer_more_specific_brand(entry.peer.brand, incoming.brand);
    entry.peer.brand_id = incoming.brand_id.or(entry.peer.brand_id);
    entry.peer.supports_5ghz |= incoming.supports_5ghz;
    if incoming.rssi.is_some() {
        entry.peer.rssi = incoming.rssi;
    }
    if incoming.xiaomi_device_id.is_some() {
        entry.peer.xiaomi_device_id = incoming.xiaomi_device_id;
    }
    if incoming.lan_address.is_some() {
        entry.peer.lan_address = incoming.lan_address.clone();
    }
    if incoming.protocol == ProtocolKind::Mta && incoming.ble_address.is_some() {
        entry.mta_ble_address = incoming.ble_address;
        entry.peer.ble_address = incoming.ble_address;
    }
    if let Some(fp) = incoming_lan_fp {
        entry.lan_fingerprint = Some(fp);
    }
    if let Some(id) = incoming_oshare_id {
        entry.oshare_device_id = Some(id);
    }

    entry.peer.name = if strong_anchor_match
        && !names_compatible(
            &entry.peer.name,
            Some(entry.peer.protocol),
            &incoming.name,
            Some(incoming.protocol),
        ) {
        incoming.name.clone()
    } else {
        prefer_better_display_name(&entry.peer.name, &incoming.name)
    };
    let trimmed = incoming.name.trim();
    if !trimmed.is_empty() {
        entry.observed_names.insert(trimmed.to_owned());
    }
    entry.known_protocols.insert(incoming.protocol);

    if protocol_priority(incoming.protocol) >= protocol_priority(entry.peer.protocol) {
        entry.peer.protocol = incoming.protocol;
        entry.peer.key = incoming.key;
    }
    entry.peer.ble_address = entry
        .mta_ble_address
        .or(incoming.ble_address)
        .or(entry.peer.ble_address);
}

fn build_new_live_entry(
    mta_addrs: &[(BrandFamily, String, u64, Instant)],
    mut incoming: LivePeer,
    incoming_lan_fp: Option<String>,
    incoming_oshare_id: Option<String>,
    now_i: Instant,
) -> LivePeerEntry {
    let mut mta_ble_address = if incoming.protocol == ProtocolKind::Mta {
        incoming.ble_address
    } else {
        None
    };
    if matches!(
        incoming.protocol,
        ProtocolKind::XiaomiMiShare | ProtocolKind::OppoOShare
    ) {
        let inc_family = BrandFamily::from_brand_and_name(incoming.brand, &incoming.name);
        if let Some(&(_, _, mta_addr, _)) = mta_addrs
            .iter()
            .filter(|(family, name, _, seen)| {
                now_i.saturating_duration_since(*seen) <= PEER_STALE_TIMEOUT
                    && family.is_compatible(inc_family)
                    && names_compatible(
                        name,
                        Some(ProtocolKind::Mta),
                        &incoming.name,
                        Some(incoming.protocol),
                    )
            })
            .max_by_key(|(_, _, _, seen)| *seen)
        {
            mta_ble_address = Some(mta_addr);
            incoming.ble_address = Some(mta_addr);
        }
    }

    let mut observed_names = BTreeSet::new();
    let trimmed = incoming.name.trim();
    if !trimmed.is_empty() {
        observed_names.insert(trimmed.to_owned());
    }
    let mut known_protocols = BTreeSet::new();
    known_protocols.insert(incoming.protocol);

    LivePeerEntry {
        peer: incoming,
        mta_ble_address,
        lan_fingerprint: incoming_lan_fp,
        oshare_device_id: incoming_oshare_id,
        observed_names,
        known_protocols,
    }
}

fn ingest_live_peer_into_state(
    guard: &mut InnerState,
    incoming: LivePeer,
    now_i: Instant,
    now_unix_ts: u64,
) {
    guard
        .mta_addrs_by_name
        .retain(|(_, _, _, seen)| now_i.saturating_duration_since(*seen) <= PEER_STALE_TIMEOUT);
    guard.live_peers.retain(|_, entry| {
        now_i.saturating_duration_since(entry.peer.seen_at) <= PEER_STALE_TIMEOUT
    });

    record_mta_ble_address(&mut guard.mta_addrs_by_name, &incoming, now_i);

    let incoming_lan_fp = extract_lan_fingerprint(&incoming.key).map(str::to_owned);
    let incoming_oshare_id = extract_oshare_device_id(&incoming.key).map(str::to_owned);

    let obs = PeerIdentityObservation {
        transport_key: &incoming.key,
        display_name: &incoming.name,
        brand: incoming.brand,
        protocol: incoming.protocol,
        ble_address: incoming.ble_address,
        xiaomi_device_id: incoming.xiaomi_device_id,
        supports_5ghz: incoming.supports_5ghz,
    };

    let logical_key = if let Some(existing_live_key) = resolve_live_entry_key(
        &guard.live_peers,
        &incoming,
        incoming_lan_fp.as_deref(),
        incoming_oshare_id.as_deref(),
    ) {
        existing_live_key
    } else if let Some(remembered_key) = guard
        .remembered
        .resolve_remembered_key(&obs, |cand_key, _| guard.live_peers.contains_key(cand_key))
    {
        remembered_key
    } else if incoming_lan_fp.is_some() || incoming_oshare_id.is_some() {
        incoming.key.clone()
    } else {
        mint_logical_device_key()
    };

    if let Some(entry) = guard.live_peers.get_mut(&logical_key) {
        merge_into_live_entry(entry, incoming, incoming_lan_fp, incoming_oshare_id, now_i);
    } else {
        let entry = build_new_live_entry(
            &guard.mta_addrs_by_name,
            incoming,
            incoming_lan_fp,
            incoming_oshare_id,
            now_i,
        );
        guard.live_peers.insert(logical_key.clone(), entry);
    }

    let changed_mem = if let Some(entry) = guard.live_peers.get(&logical_key) {
        let merged_obs = PeerIdentityObservation {
            transport_key: &entry.peer.key,
            display_name: &entry.peer.name,
            brand: entry.peer.brand,
            protocol: entry.peer.protocol,
            ble_address: entry.peer.ble_address,
            xiaomi_device_id: entry.peer.xiaomi_device_id,
            supports_5ghz: entry.peer.supports_5ghz,
        };
        guard
            .remembered
            .observe_peer(&logical_key, &merged_obs, now_unix_ts)
    } else {
        false
    };
    if changed_mem {
        let _ = guard.remembered.save();
    }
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
                mta_addrs_by_name: Vec::new(),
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
            let live = live_peer_map(&guard.live_peers);
            merge_peers(&live, &guard.remembered, now_i, now, PEER_STALE_TIMEOUT)
        };
        self.observable.set_peers(merged);
    }

    async fn sweep_stale_and_publish(&self) {
        let now_i = Instant::now();
        let now_u = now_unix();
        let merged = {
            let mut guard = self.inner.lock().await;
            guard.live_peers.retain(|_, entry| {
                now_i.saturating_duration_since(entry.peer.seen_at) <= PEER_STALE_TIMEOUT
            });
            let live = live_peer_map(&guard.live_peers);
            merge_peers(&live, &guard.remembered, now_i, now_u, PEER_STALE_TIMEOUT)
        };
        self.observable.set_peers(merged);
    }

    async fn publish_merged_peers(&self) {
        let now_i = Instant::now();
        let now_u = now_unix();
        let merged = {
            let guard = self.inner.lock().await;
            let live = live_peer_map(&guard.live_peers);
            merge_peers(&live, &guard.remembered, now_i, now_u, PEER_STALE_TIMEOUT)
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
                guard.live_peers.get(&peer_key).map(|e| e.peer.clone())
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
        let resolved = match peer_key {
            Some(k) => {
                let guard = self.inner.lock().await;
                Some(
                    guard
                        .live_peers
                        .get(&k)
                        .map_or(k, |entry| entry.peer.key.clone()),
                )
            }
            None => None,
        };
        self.adapter.cancel_prewarm(resolved).await;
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
            let Some(peer) = guard.live_peers.get(&peer_key).map(|e| e.peer.clone()) else {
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
            pin_code: None,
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
            pin_code: None,
        });

        let outcome = classify_tx_outcome(&result, &meta, &mut final_transfer);

        let finished_unix = now_unix();
        let history_snapshot = {
            let mut guard = self.inner.lock().await;
            guard.running_transfer = None;
            if let Ok(info) = &result {
                let obs = PeerIdentityObservation {
                    transport_key: &meta.peer.key,
                    display_name: &meta.peer.name,
                    brand: meta.peer.brand,
                    protocol: meta.peer.protocol,
                    ble_address: meta.peer.ble_address,
                    xiaomi_device_id: meta.peer.xiaomi_device_id,
                    supports_5ghz: meta.peer.supports_5ghz,
                };
                guard.remembered.record_peer_transfer(
                    &meta.peer_key,
                    &obs,
                    info.peer_p2p_mac.clone(),
                    finished_unix,
                );
                let _ = guard.remembered.save();
            }
            guard.history.push(TransferRecord {
                id: meta.transfer_id,
                direction: TransferDirection::Send,
                peer_key: meta.peer_key.clone(),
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
                if let Some(live) = guard.live_peers.get(&peer_key).map(|e| e.peer.clone()) {
                    let obs = PeerIdentityObservation {
                        transport_key: &live.key,
                        display_name: &live.name,
                        brand: live.brand,
                        protocol: live.protocol,
                        ble_address: live.ble_address,
                        xiaomi_device_id: live.xiaomi_device_id,
                        supports_5ghz: live.supports_5ghz,
                    };
                    guard.remembered.upsert_peer(&peer_key, &obs, now_unix());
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
            pin_code: offer.pin_code.clone(),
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
                pin_code: None,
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
                pin_code: None,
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
            pin_code: None,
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
            let (logical_key, entry) = guard.live_peers.iter().next().expect("one entry");
            assert!(logical_key.starts_with("dev:"));
            assert_eq!(entry.peer.key, "mishare:dab7");
            assert_eq!(entry.peer.xiaomi_device_id, Some(0xDAB7));
            assert_eq!(entry.peer.ble_address, Some(0x5FC1_1122_3344));
            assert_eq!(
                entry.peer.protocol,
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
            let (logical_key2, updated) = guard.live_peers.iter().next().expect("one entry");
            assert!(logical_key2.starts_with("dev:"));
            assert_eq!(updated.peer.key, "mishare:dab7");
            assert_eq!(updated.peer.xiaomi_device_id, Some(0xDAB7));
            assert_eq!(updated.peer.ble_address, Some(0x7711_2233_4455));
            assert_eq!(updated.peer.rssi, Some(-45));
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
            let (logical_key, surviving) = guard.live_peers.iter().next().expect("oshare entry");
            assert!(logical_key.starts_with("dev:"));
            assert_eq!(surviving.peer.key, "oshare:x5up0x");
            assert_eq!(surviving.oshare_device_id.as_deref(), Some("x5up0x"));
            assert_eq!(surviving.peer.protocol, ProtocolKind::OppoOShare);
            assert_eq!(surviving.peer.ble_address, Some(0x5d08_1e5b_b434));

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
            assert_eq!(updated.peer.ble_address, Some(0x7711_2233_4455));
            assert_eq!(updated.peer.rssi, Some(-48));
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
            guard.live_peers.insert(
                peer.key.clone(),
                LivePeerEntry {
                    peer,
                    mta_ble_address: Some(0x1122_3344_5566),
                    lan_fingerprint: None,
                    oshare_device_id: None,
                    observed_names: BTreeSet::from(["Mi 10S".to_owned()]),
                    known_protocols: BTreeSet::from([ProtocolKind::Mta]),
                },
            );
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

    fn make_test_orchestrator(dir: &Path) -> Orchestrator {
        let cfg = Config::default();
        let cfg_file = ConfigFile::load_or_default_at(dir.join("config.toml"))
            .expect("config")
            .1;
        let mem = RememberedDeviceStore::load_or_default_at(dir.join("devices.toml")).expect("mem");
        let hist =
            TransferHistoryStore::load_or_default_at(dir.join("history.toml")).expect("hist");
        let obs = Arc::new(ObservableState::new(
            "0.1.0-test".to_owned(),
            cfg.clone(),
            Vec::new(),
        ));
        Orchestrator::new(
            Arc::new(MockMtaAdapter::new()),
            obs,
            cfg,
            cfg_file,
            mem,
            hist,
            None,
        )
    }

    fn make_xiaomi_pair(
        mishare_key: &str,
        xiaomi_id: u16,
        ble_key: &str,
        ble_addr: u64,
        seen_at: Instant,
    ) -> (LivePeer, LivePeer) {
        let mishare = LivePeer {
            key: mishare_key.to_owned(),
            name: "Xiaomi 15 Pr".to_owned(),
            brand: OemBrand::Xiaomi,
            brand_id: Some(31),
            protocol: ProtocolKind::XiaomiMiShare,
            ble_address: None,
            lan_address: None,
            xiaomi_device_id: Some(xiaomi_id),
            supports_5ghz: true,
            rssi: Some(-56),
            seen_at,
        };
        let ble = LivePeer {
            key: ble_key.to_owned(),
            name: "Xiaomi 15 Pro P…".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::Mta,
            ble_address: Some(ble_addr),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-60),
            seen_at,
        };
        (mishare, ble)
    }

    #[tokio::test]
    async fn remembers_xiaomi_device_across_mishare_id_ble_rpa_and_truncation_rotations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orch = make_test_orchestrator(dir.path());
        let t0 = Instant::now();

        // Session 1: MiShare 0xe3a6 ("Xiaomi 15 Pr") + MTA GenericMta ("Xiaomi 15 Pro P…")
        let (s1_mishare, s1_ble) = make_xiaomi_pair(
            "mishare:e3a6",
            0xE3A6,
            "ble:43:f6:fb:d6:f8:37",
            0x43f6_fbd6_f837,
            t0,
        );

        let logical_key = {
            let mut guard = orch.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, s1_mishare, t0, 1_000);
            ingest_live_peer_into_state(&mut guard, s1_ble, t0, 1_001);
            assert_eq!(guard.live_peers.len(), 1);
            let (lk, peer) = guard
                .live_peers
                .iter()
                .next()
                .map(|(k, entry)| (k.clone(), entry.peer.clone()))
                .expect("entry");
            assert_eq!(peer.ble_address, Some(0x43f6_fbd6_f837));
            assert_eq!(peer.xiaomi_device_id, Some(0xE3A6));
            let obs = PeerIdentityObservation {
                transport_key: &peer.key,
                display_name: &peer.name,
                brand: peer.brand,
                protocol: peer.protocol,
                ble_address: peer.ble_address,
                xiaomi_device_id: peer.xiaomi_device_id,
                supports_5ghz: peer.supports_5ghz,
            };
            guard
                .remembered
                .record_peer_transfer(&lk, &obs, None, 1_002);
            guard
                .remembered
                .set_alias_and_pin(&lk, Some("主力机".to_owned()), true);
            guard.remembered.save().expect("save");
            lk
        };

        // Session 2 (simulated app restart): new MiShare ID 0x927a + new BLE RPA
        drop(orch);
        let orch2 = make_test_orchestrator(dir.path());
        let t1 = t0 + Duration::from_secs(30);
        let (s2_mishare, s2_ble) = make_xiaomi_pair(
            "mishare:927a",
            0x927A,
            "ble:54:5f:69:54:0c:1d",
            0x545f_6954_0c1d,
            t1,
        );

        {
            let mut guard = orch2.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, s2_mishare, t1, 2_000);
            ingest_live_peer_into_state(&mut guard, s2_ble, t1, 2_001);
            assert_eq!(guard.live_peers.len(), 1);
            assert_eq!(guard.remembered.iter().count(), 1);
            let live = live_peer_map(&guard.live_peers);
            let merged = merge_peers(&live, &guard.remembered, t1, 2_001, PEER_STALE_TIMEOUT);
            assert_eq!(merged.len(), 1);
            assert_eq!(merged[0].key, logical_key);
            assert_eq!(merged[0].presence, zenshare_mta::PeerPresence::Online);
            assert!(merged[0].pinned);
            assert_eq!(merged[0].alias.as_deref(), Some("主力机"));
            assert_eq!(merged[0].transfer_count, 1);
        }
    }

    #[tokio::test]
    async fn remembers_mta_device_across_ble_rpa_rotations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orch = make_test_orchestrator(dir.path());
        let t0 = Instant::now();

        let p1 = LivePeer {
            key: "ble:6a:aa:11:13:f2:83".to_owned(),
            name: "Mi 10S".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::Mta,
            ble_address: Some(0x6aaa_1113_f283),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-63),
            seen_at: t0,
        };
        let logical_key = {
            let mut guard = orch.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, p1, t0, 1_000);
            let (lk, peer) = guard
                .live_peers
                .iter()
                .next()
                .map(|(k, entry)| (k.clone(), entry.peer.clone()))
                .expect("entry");
            let obs = PeerIdentityObservation {
                transport_key: &peer.key,
                display_name: &peer.name,
                brand: peer.brand,
                protocol: peer.protocol,
                ble_address: peer.ble_address,
                xiaomi_device_id: peer.xiaomi_device_id,
                supports_5ghz: peer.supports_5ghz,
            };
            guard.remembered.upsert_peer(&lk, &obs, 1_001);
            guard.remembered.set_alias_and_pin(&lk, None, true);
            guard.remembered.save().expect("save");
            lk
        };

        drop(orch);
        let orch2 = make_test_orchestrator(dir.path());
        let t1 = t0 + Duration::from_secs(20);
        let p2 = LivePeer {
            key: "ble:7f:02:7c:08:74:e5".to_owned(),
            name: "Mi 10S".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::Mta,
            ble_address: Some(0x7f02_7c08_74e5),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-66),
            seen_at: t1,
        };

        let mut guard = orch2.inner.lock().await;
        ingest_live_peer_into_state(&mut guard, p2, t1, 2_000);
        let live = live_peer_map(&guard.live_peers);
        let merged = merge_peers(&live, &guard.remembered, t1, 2_000, PEER_STALE_TIMEOUT);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].key, logical_key);
        assert!(merged[0].pinned);
        assert_eq!(merged[0].presence, zenshare_mta::PeerPresence::Online);
    }

    #[tokio::test]
    async fn remembers_lan_device_across_rename_via_persistent_fingerprint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orch = make_test_orchestrator(dir.path());
        let t0 = Instant::now();

        let p1 = LivePeer {
            key: "lan:abcd1234".to_owned(),
            name: "HUMANMUSIC (PC)".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::LanDirect,
            ble_address: None,
            lan_address: Some("192.168.10.2:53317".to_owned()),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: t0,
        };
        {
            let mut guard = orch.inner.lock().await;
            ingest_live_peer_into_state(&mut guard, p1, t0, 1_000);
            let peer = guard
                .live_peers
                .get("lan:abcd1234")
                .expect("lan entry")
                .peer
                .clone();
            let obs = PeerIdentityObservation {
                transport_key: &peer.key,
                display_name: &peer.name,
                brand: peer.brand,
                protocol: peer.protocol,
                ble_address: peer.ble_address,
                xiaomi_device_id: peer.xiaomi_device_id,
                supports_5ghz: peer.supports_5ghz,
            };
            guard
                .remembered
                .record_peer_transfer("lan:abcd1234", &obs, None, 1_001);
            guard.remembered.save().expect("save");
        }

        // Same fingerprint reappears with a brand-new hostname and IP.
        drop(orch);
        let orch2 = make_test_orchestrator(dir.path());
        let t1 = t0 + Duration::from_secs(30);
        let p2 = LivePeer {
            key: "lan:abcd1234".to_owned(),
            name: "StudioWorkstation".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::LanDirect,
            ble_address: None,
            lan_address: Some("192.168.10.99:53317".to_owned()),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: t1,
        };
        let mut guard = orch2.inner.lock().await;
        ingest_live_peer_into_state(&mut guard, p2, t1, 2_000);
        assert_eq!(guard.remembered.iter().count(), 1);
        let dev = guard.remembered.get("lan:abcd1234").expect("remembered");
        assert_eq!(dev.display_name, "StudioWorkstation");
        assert_eq!(dev.transfer_count, 1);
    }

    #[tokio::test]
    async fn keeps_simultaneous_same_name_lan_devices_separate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orch = make_test_orchestrator(dir.path());
        let t0 = Instant::now();

        let pc1 = LivePeer {
            key: "lan:fp_alpha".to_owned(),
            name: "Workstation".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::LanDirect,
            ble_address: None,
            lan_address: Some("192.168.10.10:53317".to_owned()),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: t0,
        };
        let pc2 = LivePeer {
            key: "lan:fp_beta".to_owned(),
            name: "Workstation".to_owned(),
            brand: OemBrand::GenericMta,
            brand_id: None,
            protocol: ProtocolKind::LanDirect,
            ble_address: None,
            lan_address: Some("192.168.10.11:53317".to_owned()),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: t0,
        };

        let mut guard = orch.inner.lock().await;
        ingest_live_peer_into_state(&mut guard, pc1, t0, 1_000);
        ingest_live_peer_into_state(&mut guard, pc2, t0, 1_000);
        assert_eq!(guard.live_peers.len(), 2);
        assert!(guard.live_peers.contains_key("lan:fp_alpha"));
        assert!(guard.live_peers.contains_key("lan:fp_beta"));
    }
}
