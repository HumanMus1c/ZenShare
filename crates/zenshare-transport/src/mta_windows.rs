//! Windows native MTA adapter wiring WinRT BLE + Wi-Fi Direct + TLS/WSS/HTTPS.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use zenshare_mta::archive::collect_zip_inputs;
use zenshare_mta::ble::{BleSightingAccumulator, format_ble_mac};
use zenshare_mta::models::{
    P2pInfo, generate_random_psk, generate_random_ssid, generate_sender_id,
};
use zenshare_mta::{OemBrand, ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck,
    ReceiverConfig, ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError,
    TransferEvent, TransferOutcomeInfo,
};
use crate::ble_bus::{BleAdvFrame, BleRadioBus};
use crate::http_receiver::run_mta_receive_session;
use crate::http_sender::{MtaSenderServer, WS_CONNECT_TIMEOUT};
use crate::windows_ble::{GattP2pCredentials, MtaGattSession, probe_bluetooth_radio};
use crate::windows_ble_peripheral::{probe_bluetooth_peripheral, start_ble_receiver};
use crate::windows_wfd::{
    HostWifiDirectInfo, WfdStartMode, WifiAdapterSnapshot, WinRtWifiDirectAp, list_wifi_adapters,
    probe_wifi_direct_radio, query_arp_entries_for_adapter, query_recent_wlan_autoconfig_events,
    wait_for_active_adapter_diff, wait_for_wfd_adapters_down, wfd_start_mode_override_from_env,
};
use crate::windows_wifi_sta::WifiStaSession;

pub(crate) struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn summarize_adapters(adapters: &[WifiAdapterSnapshot]) -> Vec<String> {
    adapters
        .iter()
        .map(|a| {
            format!(
                "[if={} wfd={} up={} status={} mac={} ips={:?} desc=\"{}\"]",
                a.if_index,
                a.is_wfd_virtual,
                a.is_up,
                a.oper_status,
                a.mac.as_deref().unwrap_or("-"),
                a.ipv4s,
                a.desc
            )
        })
        .collect()
}

pub(crate) fn spawn_wait_heartbeat(
    adapter_info: &HostWifiDirectInfo,
    tcp_accepted: Arc<AtomicUsize>,
) -> AbortOnDrop {
    let hb_if_index = adapter_info.if_index;
    let hb_ips = adapter_info.ipv4_addrs.clone();
    let hb_started = Instant::now();
    AbortOnDrop(tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let ips_copy = hb_ips.clone();
            let (arp_subnet, arp_if_entries, wfd_up_adapters) =
                tokio::task::spawn_blocking(move || {
                    let (sub, if_ent) = query_arp_entries_for_adapter(hb_if_index, &ips_copy);
                    let up: Vec<String> = list_wifi_adapters()
                        .into_iter()
                        .filter(|a| a.is_wfd_virtual && a.is_up)
                        .map(|a| format!("{}[if={}, {:?}]", a.desc, a.if_index, a.ipv4s))
                        .collect();
                    (sub, if_ent, up)
                })
                .await
                .unwrap_or_default();
            debug!(
                elapsed_secs = hb_started.elapsed().as_secs(),
                tcp_accepted = tcp_accepted.load(Ordering::Relaxed),
                ?arp_subnet,
                ?arp_if_entries,
                ?wfd_up_adapters,
                "[WIFI] Waiting for peer heartbeat"
            );
        }
    }))
}

pub(crate) async fn diagnose_ws_timeout(
    msg: &str,
    adapter_info: &HostWifiDirectInfo,
    wfd_ap: &WinRtWifiDirectAp,
    port: u16,
    local_mac: &str,
    ssid: &str,
) -> TransferError {
    let go_ips = adapter_info.ipv4_addrs.clone();
    let if_index = adapter_info.if_index;
    let (arp_subnet, arp_if_entries, wlan_events) = tokio::task::spawn_blocking(move || {
        let (sub, if_ent) = query_arp_entries_for_adapter(if_index, &go_ips);
        let events = query_recent_wlan_autoconfig_events(12);
        (sub, if_ent, events)
    })
    .await
    .unwrap_or_default();
    let pub_status = wfd_ap.status_snapshot();
    warn!(
        ?arp_subnet,
        ?arp_if_entries,
        ?pub_status,
        ?wlan_events,
        port,
        %local_mac,
        %ssid,
        "[WIFI] WebSocket connect timed out with 0 TCP connections"
    );
    if !arp_subnet.is_empty() {
        return TransferError::Timeout(format!(
            "对方已连入热点 ({}) 但未连通本机端口 {}：可能被 Windows 防火墙（公用网络）拦截，请在 ZenShare 点击「申请放行防火墙」或运行 zenshare-cli firewall allow",
            arp_subnet.join(", "),
            port
        ));
    }
    if !arp_if_entries.is_empty() {
        return TransferError::Timeout(format!(
            "检测到对端可能连入接口但未拿到有效 DHCP IP ({})，无法连通端口 {}：请检查 Windows 移动热点/ICS DHCP 服务",
            arp_if_entries.join(", "),
            port
        ));
    }
    if wfd_ap.should_omit_ssid_psk() {
        return TransferError::Timeout(format!(
            "{msg}（等待超时前未检测到对端接入 P2P MAC {local_mac}；若为首次传输，请点击 ZenShare「免切网配对」按引导在手机「设置 → WLAN → WLAN 直连」点选本机一次，无需输入 PIN）"
        ));
    }
    TransferError::Timeout(format!(
        "{msg}（等待超时前未检测到对端接入热点 {ssid} / MAC {local_mac}，请确认对端未处于锁屏；若手机已扫码入网仍超时，请检查 Windows 防火墙是否放行端口 {port}）"
    ))
}

fn select_local_mac(adapter_info: &HostWifiDirectInfo) -> (&'static str, String) {
    if let Some(dev_mac) = &adapter_info.p2p_device_mac {
        return ("device", dev_mac.clone());
    }
    if let Some(bssid) = &adapter_info.p2p_mac {
        return ("bssid-fallback", bssid.clone());
    }
    ("zero-fallback", "02:00:00:00:00:00".to_owned())
}

/// A stale Wi-Fi Direct adapter means the previous group is still tearing down;
/// only that case justifies paying for a second publisher start.
/// Whether a failed WFD publisher start should be retried once.
///
/// Historically this required `had_stale_adapter`, but on 2026-12-10 the P2P-MAC →
/// V1 SoftAP fallback hit `Status(3) Aborted` even though the virtual adapter was
/// already Down: WinRT's internal GO state had not fully released. Retrying once
/// after a short grace period recovers that case. A single retry keeps the change
/// bounded; genuine conflicts (Hotspot / Cast) still fail on the second attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublisherRetry {
    No,
    AfterGrace,
}

fn publisher_retry(err: &TransferError) -> PublisherRetry {
    if matches!(err, TransferError::WifiDirect(_)) {
        PublisherRetry::AfterGrace
    } else {
        PublisherRetry::No
    }
}

pub(crate) async fn start_wfd_and_wait_adapter_with_mode(
    ssid: &str,
    psk: &str,
    mode: WfdStartMode,
) -> Result<(WinRtWifiDirectAp, HostWifiDirectInfo), TransferError> {
    let mut before_adapters = tokio::task::spawn_blocking(list_wifi_adapters)
        .await
        .unwrap_or_default();
    let already_up_wfd: Vec<String> = before_adapters
        .iter()
        .filter(|a| a.is_wfd_virtual && a.is_up)
        .map(|a| format!("{} (if={}, ips={:?})", a.desc, a.if_index, a.ipv4s))
        .collect();
    debug!(adapters = ?summarize_adapters(&before_adapters), "[WIFI] Adapter snapshot before Start()");
    let had_stale_adapter = !already_up_wfd.is_empty();
    if had_stale_adapter {
        warn!(
            ?already_up_wfd,
            "[WIFI] Wi-Fi Direct virtual adapter was already Up before Start(); waiting for the previous group to tear down"
        );
        let still_up = wait_for_wfd_adapters_down(Duration::from_secs(3)).await;
        if still_up.is_empty() {
            info!("[WIFI] Previous Wi-Fi Direct group released its virtual adapter");
        } else {
            warn!(
                adapters = ?summarize_adapters(&still_up),
                "[WIFI] Wi-Fi Direct virtual adapter still Up after grace period (Mobile Hotspot or another P2P app may hold it)"
            );
        }
        // Re-baseline: the adapter wait below must not mistake a dying adapter for ours.
        before_adapters = tokio::task::spawn_blocking(list_wifi_adapters)
            .await
            .unwrap_or_default();
    }

    let wfd_ap = match WinRtWifiDirectAp::start_with_mode(ssid, psk, mode).await {
        Ok(ap) => ap,
        Err(err) if publisher_retry(&err) == PublisherRetry::AfterGrace => {
            warn!(
                error = %err,
                had_stale_adapter,
                "[WIFI] Publisher start failed; retrying once after grace period"
            );
            let still_up = wait_for_wfd_adapters_down(Duration::from_secs(4)).await;
            debug!(
                adapters = ?summarize_adapters(&still_up),
                "[WIFI] Adapters before publisher retry"
            );
            WinRtWifiDirectAp::start_with_mode(ssid, psk, mode).await?
        }
        Err(err) => return Err(err),
    };
    let mut adapter_info =
        wait_for_active_adapter_diff(&before_adapters, Duration::from_secs(3)).await;
    if !adapter_info.has_routable_ipv4() {
        // DHCP/ICS on some drivers assigns 192.168.x.1 only after a short delay.
        // Give it a second window instead of letting the phone join an IP-less AP.
        warn!(
            ipv4s = ?adapter_info.ipv4_addrs,
            "[WIFI] SoftAP has no routable IPv4 yet; waiting once more before advertising"
        );
        adapter_info = wait_for_active_adapter_diff(&before_adapters, Duration::from_secs(5)).await;
    }
    let after_adapters = tokio::task::spawn_blocking(list_wifi_adapters)
        .await
        .unwrap_or_default();
    if let Some(if_idx) = adapter_info.if_index
        && let Some(latest) = after_adapters.iter().find(|a| a.if_index == if_idx)
    {
        for ip in &latest.ipv4s {
            if !adapter_info.ipv4_addrs.contains(ip) {
                adapter_info.ipv4_addrs.push(*ip);
            }
        }
        adapter_info.is_up = latest.is_up;
    }
    if !adapter_info.has_routable_ipv4() {
        warn!(
            ipv4s = ?adapter_info.ipv4_addrs,
            "[WIFI] SoftAP still has no routable IPv4; the phone may fail to obtain a DHCP lease"
        );
    }
    debug!(adapters = ?summarize_adapters(&after_adapters), "[WIFI] Adapter snapshot after Start()");
    Ok((wfd_ap, adapter_info))
}

/// Which wire protocol a discovered peer should be sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendPath {
    /// Xiaomi peers prefer concurrent MTA P2P (with automatic Stage 1 warmup and `0x038F` V1 fallback);
    /// all other peers take generic MTA.
    Auto,
    /// Force the generic MTA flow (`0x3331` + GATT + P2P + WSS) even for Xiaomi peers.
    PureMta,
    /// Force the native Xiaomi MiShare flow; fails when the peer has no `0x038F` device id.
    XiaomiOnly,
}

/// Runtime switch selecting the PC → phone send path (`auto` / `mta` / `mishare`).
const SEND_PATH_ENV: &str = "ZENSHARE_SEND_PATH";
/// Opt out of Stage 1 synthetic P2P warmup for Xiaomi peers (`1`/`true`/`yes`/`on`).
const SKIP_WARMUP_ENV: &str = "ZENSHARE_MTA_SKIP_WARMUP";
/// Lifetime during which a Xiaomi peer's `WifiP2pService.mPeers` entry is assumed warm.
const XIAOMI_P2P_WARM_TTL: Duration = Duration::from_secs(60);
/// Maximum duration to hold an idle pre-warmed WFD AP + GATT session awaiting Send.
const XIAOMI_PREWARM_HOLD_TTL: Duration = Duration::from_secs(30);
/// Maximum time a Send waits for an in-flight background pre-warm to finish Stage 1.
const XIAOMI_PREWARM_WAIT_TIMEOUT: Duration = Duration::from_secs(16);
/// Bounded wait when tearing down an in-flight pre-warm session before starting another.
const XIAOMI_PREWARM_CANCEL_TIMEOUT: Duration = Duration::from_millis(1500);
/// Dummy port written during Stage 1 pre-warm (no listener is bound until Send starts).
const WARMUP_DUMMY_PORT: u16 = 11321;
const XIAOMI_WARMUP_WAIT: Duration = Duration::from_millis(9900);
const XIAOMI_WARMUP_POLL_TIMEOUT: Duration = Duration::from_millis(4500);
const XIAOMI_WARMUP_POLL_INTERVAL: Duration = Duration::from_millis(150);
const STAGE2_GATT_GRACE: Duration = Duration::from_millis(60);
/// Hard ceiling for the Xiaomi concurrent P2P attempt before falling back to
/// the `0x038F` V1 hotspot.
///
/// Unattended sends no longer stall on a 150s WPS PIN dialog: §13.10 proved
/// Xiaomi/HyperOS phones never complete WinRT `ProvidePin` WPS PIN, while
/// already-paired phones REINVOKE within seconds. Unpaired devices should fall
/// back promptly (~18s) to the V1 hotspot instead of hanging for nearly three
/// minutes.
const XIAOMI_MTA_FALLBACK_WS_TIMEOUT: Duration = Duration::from_secs(18);
const MTA_BLE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

static XIAOMI_P2P_WARM_CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
static XIAOMI_PREWARM: OnceLock<XiaomiPrewarmCoordinator> = OnceLock::new();

fn xiaomi_warm_cache() -> &'static Mutex<HashMap<String, Instant>> {
    XIAOMI_P2P_WARM_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn xiaomi_warmup_cache_key(peer: &LivePeer, ble_addr: u64) -> String {
    let trimmed = peer.name.trim();
    if trimmed.is_empty() {
        format!("addr:{ble_addr:012x}")
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn is_warm_in_cache(cache: &HashMap<String, Instant>, key: &str, now: Instant) -> bool {
    cache
        .get(key)
        .is_some_and(|seen| now.saturating_duration_since(*seen) < XIAOMI_P2P_WARM_TTL)
}

fn record_warm_in_cache(cache: &mut HashMap<String, Instant>, key: &str, now: Instant) {
    cache.retain(|_, seen| now.saturating_duration_since(*seen) < XIAOMI_P2P_WARM_TTL);
    cache.insert(key.to_owned(), now);
}

fn invalidate_warm_in_cache(cache: &mut HashMap<String, Instant>, key: &str) -> bool {
    cache.remove(key).is_some()
}

const fn should_prewarm_xiaomi_peer(
    brand: OemBrand,
    send_path: SendPath,
    wfd_mode: WfdStartMode,
    skip_env: bool,
) -> bool {
    matches!(brand, OemBrand::Xiaomi)
        && !matches!(send_path, SendPath::XiaomiOnly)
        && wfd_mode.should_omit_ssid_psk()
        && !skip_env
}

struct PrewarmBundle {
    wifi: PreparedMtaWifi,
    gatt_session: MtaGattSession,
    ble_addr: u64,
    ready_at: Instant,
}

enum PrewarmState {
    InFlight {
        done_tx: tokio::sync::watch::Sender<bool>,
    },
    Ready(Box<PrewarmBundle>),
}

struct PrewarmEntry {
    id: u64,
    cache_key: String,
    peer_key: String,
    cancel: TransferCancelToken,
    state: PrewarmState,
}

#[derive(Default)]
struct XiaomiPrewarmCoordinator {
    slot: tokio::sync::Mutex<Option<PrewarmEntry>>,
    next_id: AtomicU64,
}

fn xiaomi_prewarm_coordinator() -> &'static XiaomiPrewarmCoordinator {
    XIAOMI_PREWARM.get_or_init(XiaomiPrewarmCoordinator::default)
}

struct PrewarmSignalGuard(Option<tokio::sync::watch::Sender<bool>>);

impl Drop for PrewarmSignalGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(true);
        }
    }
}

async fn teardown_prewarm_entry(entry: PrewarmEntry) {
    entry.cancel.cancel();
    match entry.state {
        PrewarmState::Ready(bundle) => {
            drop(bundle);
        }
        PrewarmState::InFlight { done_tx } => {
            let mut rx = done_tx.subscribe();
            if !*rx.borrow() {
                let _ = tokio::time::timeout(XIAOMI_PREWARM_CANCEL_TIMEOUT, rx.changed()).await;
            }
        }
    }
}

async fn execute_xiaomi_prewarm_flow(
    ble_bus: &Arc<BleRadioBus>,
    peer: &LivePeer,
    cache_key: &str,
    cancel: &TransferCancelToken,
) -> Option<PrewarmBundle> {
    let ble_addr = resolve_mta_ble_address(ble_bus, peer, MTA_BLE_RESOLVE_TIMEOUT, cancel).await?;
    if cancel.is_cancelled() {
        return None;
    }

    let (wifi_res, gatt_res) = tokio::join!(
        prepare_mta_wifi_session(peer),
        MtaGattSession::open(ble_addr)
    );
    let wifi = match wifi_res {
        Ok(w) => w,
        Err(err) => {
            debug!(peer = %peer.name, error = %err, "[PREWARM] WFD preparation failed");
            return None;
        }
    };
    let gatt_session = match gatt_res {
        Ok(g) => g,
        Err(err) => {
            debug!(peer = %peer.name, error = %err, "[PREWARM] GATT open failed");
            return None;
        }
    };
    if cancel.is_cancelled() {
        return None;
    }

    let is_warm = xiaomi_warm_cache()
        .lock()
        .is_ok_and(|cache| is_warm_in_cache(&cache, cache_key, Instant::now()));
    if !is_warm
        && !env_flag_enabled(SKIP_WARMUP_ENV)
        && let Err(err) = run_xiaomi_p2p_warmup(
            &gatt_session,
            cache_key,
            &wifi.local_mac,
            WARMUP_DUMMY_PORT,
            cancel,
        )
        .await
    {
        debug!(peer = %peer.name, error = %err, "[PREWARM] Stage 1 warmup aborted");
        return None;
    }
    if cancel.is_cancelled() {
        return None;
    }

    Some(PrewarmBundle {
        wifi,
        gatt_session,
        ble_addr,
        ready_at: Instant::now(),
    })
}

fn spawn_prewarm_expiry_timer(id: u64) {
    tokio::spawn(async move {
        tokio::time::sleep(XIAOMI_PREWARM_HOLD_TTL).await;
        let coord = xiaomi_prewarm_coordinator();
        let expired = {
            let mut slot = coord.slot.lock().await;
            if slot
                .as_ref()
                .is_some_and(|e| e.id == id && matches!(e.state, PrewarmState::Ready(_)))
            {
                slot.take()
            } else {
                None
            }
        };
        if let Some(entry) = expired {
            info!(
                cache_key = %entry.cache_key,
                "[PREWARM] Dropping unclaimed pre-warmed WFD AP + GATT session after TTL"
            );
            drop(entry);
        }
    });
}

async fn run_xiaomi_prewarm_task(
    id: u64,
    ble_bus: Arc<BleRadioBus>,
    peer: LivePeer,
    cache_key: String,
    cancel: TransferCancelToken,
    done_tx: tokio::sync::watch::Sender<bool>,
) {
    let signal_guard = PrewarmSignalGuard(Some(done_tx.clone()));
    let bundle_opt = execute_xiaomi_prewarm_flow(&ble_bus, &peer, &cache_key, &cancel).await;

    let coord = xiaomi_prewarm_coordinator();
    let mut ready_installed = false;
    {
        let mut slot = coord.slot.lock().await;
        if slot.as_ref().is_some_and(|e| e.id == id) {
            if let Some(bundle) = bundle_opt
                && !cancel.is_cancelled()
            {
                if let Some(entry) = slot.as_mut() {
                    entry.state = PrewarmState::Ready(Box::new(bundle));
                    ready_installed = true;
                }
            } else {
                let _ = slot.take();
            }
        }
    }
    drop(signal_guard);
    if ready_installed {
        info!(peer = %peer.name, %cache_key, "[PREWARM] Ready for instant Stage 2 claim");
        spawn_prewarm_expiry_timer(id);
    }
}

pub(crate) async fn prewarm_xiaomi_peer(ble_bus: Arc<BleRadioBus>, peer: LivePeer) {
    let strategy = select_mta_send_strategy(wfd_start_mode_override_from_env());
    let send_path = send_path_from_env();
    let skip_env = env_flag_enabled(SKIP_WARMUP_ENV);
    if !should_prewarm_xiaomi_peer(peer.brand, send_path, strategy.wfd_mode, skip_env) {
        return;
    }

    let cache_key = xiaomi_warmup_cache_key(&peer, peer.ble_address.unwrap_or(0));
    let coord = xiaomi_prewarm_coordinator();
    let stale_to_teardown = {
        let mut slot = coord.slot.lock().await;
        match slot.as_ref() {
            Some(entry) if entry.cache_key == cache_key => match &entry.state {
                PrewarmState::InFlight { .. } => return,
                PrewarmState::Ready(bundle)
                    if bundle.ready_at.elapsed() < XIAOMI_PREWARM_HOLD_TTL =>
                {
                    return;
                }
                PrewarmState::Ready(_) => slot.take(),
            },
            Some(_) => slot.take(),
            None => None,
        }
    };
    if let Some(old) = stale_to_teardown {
        teardown_prewarm_entry(old).await;
    }

    let id = coord.next_id.fetch_add(1, Ordering::AcqRel) + 1;
    let cancel = TransferCancelToken::new();
    let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
    {
        let mut slot = coord.slot.lock().await;
        if slot.is_some() {
            return;
        }
        *slot = Some(PrewarmEntry {
            id,
            cache_key: cache_key.clone(),
            peer_key: peer.key.clone(),
            cancel: cancel.clone(),
            state: PrewarmState::InFlight {
                done_tx: done_tx.clone(),
            },
        });
    }

    info!(peer = %peer.name, %cache_key, "[PREWARM] Started background Xiaomi Stage 1 warmup");
    tokio::spawn(run_xiaomi_prewarm_task(
        id, ble_bus, peer, cache_key, cancel, done_tx,
    ));
}

pub(crate) async fn cancel_xiaomi_prewarm(peer_key: Option<String>) {
    let coord = xiaomi_prewarm_coordinator();
    let removed = {
        let mut slot = coord.slot.lock().await;
        let matches = slot.as_ref().is_some_and(|entry| {
            peer_key
                .as_ref()
                .is_none_or(|target| entry.peer_key == *target)
        });
        if matches { slot.take() } else { None }
    };
    if let Some(entry) = removed {
        debug!(peer_key = %entry.peer_key, "[PREWARM] Cancelling Xiaomi pre-warm session");
        teardown_prewarm_entry(entry).await;
    }
}

enum ClaimDecision {
    Ready(Box<PrewarmBundle>),
    WaitInFlight {
        id: u64,
        prewarm_cancel: TransferCancelToken,
        done_rx: tokio::sync::watch::Receiver<bool>,
    },
    CleanupOther(PrewarmEntry),
    None,
}

async fn await_inflight_prewarm(
    id: u64,
    prewarm_cancel: TransferCancelToken,
    mut done_rx: tokio::sync::watch::Receiver<bool>,
    send_cancel: &TransferCancelToken,
) {
    let deadline = tokio::time::Instant::now() + XIAOMI_PREWARM_WAIT_TIMEOUT;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !*done_rx.borrow() {
        if send_cancel.is_cancelled() {
            prewarm_cancel.cancel();
            let coord = xiaomi_prewarm_coordinator();
            let cancelled = {
                let mut slot = coord.slot.lock().await;
                if slot.as_ref().is_some_and(|e| e.id == id) {
                    slot.take()
                } else {
                    None
                }
            };
            if let Some(entry) = cancelled {
                teardown_prewarm_entry(entry).await;
            }
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            warn!(id, "[PREWARM] Timed out awaiting in-flight Stage 1 warmup");
            prewarm_cancel.cancel();
            return;
        }
        tokio::select! {
            res = done_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            _ = tick.tick() => {}
        }
    }
}

async fn claim_or_await_prewarm(
    cache_key: &str,
    send_cancel: &TransferCancelToken,
) -> Option<PrewarmBundle> {
    let coord = xiaomi_prewarm_coordinator();
    let decision = {
        let mut slot = coord.slot.lock().await;
        match slot.as_ref() {
            None => ClaimDecision::None,
            Some(entry) if entry.cache_key != cache_key => slot
                .take()
                .map_or(ClaimDecision::None, ClaimDecision::CleanupOther),
            Some(entry) => match &entry.state {
                PrewarmState::Ready(bundle)
                    if bundle.ready_at.elapsed() < XIAOMI_PREWARM_HOLD_TTL =>
                {
                    match slot.take().map(|e| e.state) {
                        Some(PrewarmState::Ready(b)) => ClaimDecision::Ready(b),
                        _ => ClaimDecision::None,
                    }
                }
                PrewarmState::Ready(_) => slot
                    .take()
                    .map_or(ClaimDecision::None, ClaimDecision::CleanupOther),
                PrewarmState::InFlight { done_tx } => ClaimDecision::WaitInFlight {
                    id: entry.id,
                    prewarm_cancel: entry.cancel.clone(),
                    done_rx: done_tx.subscribe(),
                },
            },
        }
    };

    match decision {
        ClaimDecision::Ready(bundle) => Some(*bundle),
        ClaimDecision::CleanupOther(old) => {
            teardown_prewarm_entry(old).await;
            None
        }
        ClaimDecision::WaitInFlight {
            id,
            prewarm_cancel,
            done_rx,
        } => {
            info!(%cache_key, "[PREWARM] Joining in-flight background Stage 1 warmup");
            await_inflight_prewarm(id, prewarm_cancel, done_rx, send_cancel).await;
            let mut slot = coord.slot.lock().await;
            let matches_fresh = slot.as_ref().is_some_and(|e| {
                e.id == id
                    && matches!(
                        &e.state,
                        PrewarmState::Ready(b) if b.ready_at.elapsed() < XIAOMI_PREWARM_HOLD_TTL
                    )
            });
            if !matches_fresh {
                return None;
            }
            match slot.take().map(|e| e.state) {
                Some(PrewarmState::Ready(b)) => Some(*b),
                _ => None,
            }
        }
        ClaimDecision::None => None,
    }
}

fn should_run_xiaomi_p2p_warmup(
    brand: OemBrand,
    wfd_mode: WfdStartMode,
    ssid: &str,
    is_warm: bool,
    skip_env: bool,
) -> bool {
    brand == OemBrand::Xiaomi
        && wfd_mode.should_omit_ssid_psk()
        && ssid.is_empty()
        && !is_warm
        && !skip_env
}

/// A BLE failure before TCP accept is often a stale P2P group still tearing
/// down (observed as `CHAR_STATUS GattCommunicationStatus(3)` on 2026-12-12).
/// Retry MTA once after a short grace instead of immediately switching to V1.
fn should_retry_mta_after_transient_ble(
    err: &TransferError,
    tcp_accepted_before_err: bool,
    cancelled: bool,
) -> bool {
    !tcp_accepted_before_err && !cancelled && matches!(err, TransferError::Ble(_))
}

fn should_fallback_to_xiaomi_mishare(err: &TransferError, tcp_accepted_before_err: bool) -> bool {
    if tcp_accepted_before_err {
        return false;
    }
    matches!(
        err,
        TransferError::Timeout(_) | TransferError::Ble(_) | TransferError::WifiDirect(_)
    )
}

fn generate_warmup_ssid() -> String {
    let bytes = uuid::Uuid::new_v4();
    let raw = bytes.as_bytes();
    format!("DIRECT-WU-{:02X}{:02X}{:02X}", raw[0], raw[1], raw[2])
}

async fn sleep_cancellable(
    duration: Duration,
    cancel: &TransferCancelToken,
) -> Result<(), TransferError> {
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        if cancel.is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let step = (deadline - now).min(Duration::from_millis(100));
        tokio::time::sleep(step).await;
    }
}

async fn resolve_mta_ble_address(
    ble_bus: &Arc<BleRadioBus>,
    peer: &LivePeer,
    timeout: Duration,
    cancel: &TransferCancelToken,
) -> Option<u64> {
    if let Some(addr) = peer.ble_address {
        return Some(addr);
    }
    if cancel.is_cancelled() {
        return None;
    }
    let Ok(mut sub) = ble_bus.subscribe() else {
        return None;
    };
    let mut accumulator = BleSightingAccumulator::new();
    let mut seen_peers: HashMap<String, (String, bool)> = HashMap::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut tick = tokio::time::interval(Duration::from_millis(150));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if cancel.is_cancelled() || tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::select! {
            maybe_frame = sub.recv() => {
                let frame = maybe_frame?;
                if let Some(mta_peer) = decode_mta_peer(&frame, &mut accumulator, &mut seen_peers)
                    && mta_peer.brand == peer.brand
                    && mta_peer.name == peer.name
                    && let Some(addr) = mta_peer.ble_address
                {
                    debug!(
                        peer = %peer.name,
                        ble_mac = %format_ble_mac(addr),
                        "[BLE] Resolved live MTA GATT address from discovery bus"
                    );
                    return Some(addr);
                }
            }
            _ = tick.tick() => {}
        }
    }
}

fn env_flag_enabled(key: &str) -> bool {
    std::env::var(key).is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn parse_send_path(raw: Option<&str>) -> SendPath {
    let normalized = raw.map(str::trim).map(str::to_ascii_lowercase);
    match normalized.as_deref() {
        Some("mta" | "pure-mta" | "pure_mta") => SendPath::PureMta,
        Some("mishare" | "mi-share" | "mi_share" | "xiaomi") => SendPath::XiaomiOnly,
        _ => SendPath::Auto,
    }
}

pub(crate) fn send_path_from_env() -> SendPath {
    parse_send_path(std::env::var(SEND_PATH_ENV).ok().as_deref())
}

pub(crate) async fn run_send_files(
    ble_bus: Arc<BleRadioBus>,
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let path = send_path_from_env();
    let is_xiaomi = peer.brand == OemBrand::Xiaomi || peer.xiaomi_device_id.is_some();

    debug!(
        ?path,
        is_xiaomi,
        xiaomi_device_id = ?peer.xiaomi_device_id,
        peer = %peer.name,
        ble = ?peer.ble_address,
        "[SEND] protocol path selected"
    );

    match path {
        SendPath::PureMta => {
            let mut mta_peer = peer;
            if mta_peer.ble_address.is_none() {
                mta_peer.ble_address =
                    resolve_mta_ble_address(&ble_bus, &mta_peer, MTA_BLE_RESOLVE_TIMEOUT, &cancel)
                        .await;
            }
            if cancel.is_cancelled() {
                return Err(TransferError::Cancelled);
            }
            run_send_generic_mta(local_device_name, mta_peer, paths, cancel, events_tx).await
        }
        SendPath::XiaomiOnly => {
            let target_phone_id = peer.xiaomi_device_id.ok_or_else(|| {
                TransferError::Ble(
                    "ZENSHARE_SEND_PATH=mishare 需要 0x038F 设备号，请改选 mishare:* 设备条目"
                        .to_owned(),
                )
            })?;
            crate::xiaomi_mishare_send::run_send_xiaomi_mishare(
                ble_bus,
                local_device_name,
                peer,
                target_phone_id,
                paths,
                cancel,
                events_tx,
            )
            .await
        }
        SendPath::Auto if !is_xiaomi => {
            run_send_generic_mta(local_device_name, peer, paths, cancel, events_tx).await
        }
        SendPath::Auto => {
            run_send_xiaomi_auto(ble_bus, local_device_name, peer, paths, cancel, events_tx).await
        }
    }
}

async fn run_xiaomi_mta_with_transient_retry(
    local_device_name: String,
    mta_peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
    connect_timeout: Duration,
    prewarmed: Option<PrewarmBundle>,
) -> Result<TransferOutcomeInfo, (TransferError, bool)> {
    let peer_name = mta_peer.name.clone();
    let mut attempt = run_send_generic_mta_with_options(
        local_device_name.clone(),
        mta_peer.clone(),
        paths.clone(),
        cancel.clone(),
        events_tx.clone(),
        connect_timeout,
        prewarmed,
    )
    .await;

    if let Err((err, tcp_accepted)) = &attempt
        && should_retry_mta_after_transient_ble(err, *tcp_accepted, cancel.is_cancelled())
    {
        warn!(
            peer = %peer_name,
            error = %err,
            "[WIFI] Transient BLE/GATT failure before pairing; waiting for stale P2P group teardown and retrying MTA once"
        );
        tokio::time::sleep(Duration::from_secs(4)).await;
        if cancel.is_cancelled() {
            return Err((TransferError::Cancelled, false));
        }
        attempt = run_send_generic_mta_with_options(
            local_device_name,
            mta_peer,
            paths,
            cancel,
            events_tx,
            connect_timeout,
            None,
        )
        .await;
    }
    attempt
}

async fn run_send_xiaomi_auto(
    ble_bus: Arc<BleRadioBus>,
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let cache_key = xiaomi_warmup_cache_key(&peer, peer.ble_address.unwrap_or(0));
    let prewarmed = claim_or_await_prewarm(&cache_key, &cancel).await;
    if cancel.is_cancelled() {
        return Err(TransferError::Cancelled);
    }
    let ble_addr = if let Some(ref bundle) = prewarmed {
        Some(bundle.ble_addr)
    } else {
        resolve_mta_ble_address(&ble_bus, &peer, MTA_BLE_RESOLVE_TIMEOUT, &cancel).await
    };
    if let Some(ble_addr) = ble_addr {
        let mut mta_peer = peer.clone();
        mta_peer.ble_address = Some(ble_addr);
        let connect_timeout = if peer.xiaomi_device_id.is_some() {
            XIAOMI_MTA_FALLBACK_WS_TIMEOUT
        } else {
            WS_CONNECT_TIMEOUT
        };
        match run_xiaomi_mta_with_transient_retry(
            local_device_name.clone(),
            mta_peer,
            paths.clone(),
            cancel.clone(),
            events_tx.clone(),
            connect_timeout,
            prewarmed,
        )
        .await
        {
            Ok(outcome) => return Ok(outcome),
            Err((err, tcp_accepted)) => {
                let Some(target_phone_id) = peer.xiaomi_device_id else {
                    return Err(err);
                };
                if !should_fallback_to_xiaomi_mishare(&err, tcp_accepted) {
                    return Err(err);
                }
                warn!(
                    peer = %peer.name,
                    phone_id = format_args!("{target_phone_id:04x}"),
                    error = %err,
                    "[SEND] Xiaomi concurrent MTA P2P did not connect; falling back to 0x038F MiShare V1"
                );
                return crate::xiaomi_mishare_send::run_send_xiaomi_mishare(
                    ble_bus,
                    local_device_name,
                    peer,
                    target_phone_id,
                    paths,
                    cancel,
                    events_tx,
                )
                .await;
            }
        }
    }

    if cancel.is_cancelled() {
        return Err(TransferError::Cancelled);
    }

    if let Some(target_phone_id) = peer.xiaomi_device_id {
        info!(
            peer = %peer.name,
            phone_id = format_args!("{target_phone_id:04x}"),
            "[SEND] Xiaomi peer has no live MTA BLE address within discovery window; using 0x038F MiShare V1"
        );
        return crate::xiaomi_mishare_send::run_send_xiaomi_mishare(
            ble_bus,
            local_device_name,
            peer,
            target_phone_id,
            paths,
            cancel,
            events_tx,
        )
        .await;
    }

    run_send_generic_mta(local_device_name, peer, paths, cancel, events_tx).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MtaSendStrategy {
    wfd_mode: WfdStartMode,
    allow_empty_creds: bool,
    reason: &'static str,
}

fn select_mta_send_strategy(wfd_mode_override: Option<WfdStartMode>) -> MtaSendStrategy {
    match wfd_mode_override {
        Some(mode) => MtaSendStrategy {
            wfd_mode: mode,
            allow_empty_creds: mode.should_omit_ssid_psk(),
            reason: "env-override",
        },
        None => MtaSendStrategy {
            wfd_mode: WfdStartMode::P2pMacAutoGo,
            allow_empty_creds: true,
            reason: "mta-p2p-mac-concurrent",
        },
    }
}

/// Resolve the `(ssid, psk)` that will travel inside `P2pInfo`.
fn resolve_go_credentials(
    wfd_ap: &WinRtWifiDirectAp,
    omit_ssid_psk: bool,
    strategy_reason: &'static str,
) -> (String, String) {
    if !omit_ssid_psk {
        let (ssid, psk) = wfd_ap.active_credentials();
        return (ssid.to_owned(), psk.to_owned());
    }
    debug!(
        strategy = strategy_reason,
        "[MTA] Skipping WFD profile lookup; proceeding with P2P device MAC concurrent group formation"
    );
    (String::new(), String::new())
}

/// MTA carries Wi-Fi credentials inside `P2pInfo`. The SoftAP arm needs real credentials, while
/// the pure-P2P arm may omit them and rely on the GO's P2P device MAC (WPS group formation).
fn ensure_mta_credentials(ssid: &str, psk: &str, allow_empty: bool) -> Result<(), TransferError> {
    if allow_empty {
        return Ok(());
    }
    if ssid.is_empty() || psk.is_empty() {
        return Err(TransferError::WifiDirect(
            "当前 Wi-Fi Direct 模式不提供 SSID/PSK，而 MTA 的 P2pInfo 必须携带真实凭据；\
             请改用 ZENSHARE_WFD_MODE=legacy-custom"
                .to_owned(),
        ));
    }
    Ok(())
}

struct PreparedMtaWifi {
    wfd_ap: WinRtWifiDirectAp,
    adapter_info: HostWifiDirectInfo,
    ssid: String,
    psk: String,
    local_mac: String,
}

async fn prepare_mta_wifi_session(peer: &LivePeer) -> Result<PreparedMtaWifi, TransferError> {
    let strategy = select_mta_send_strategy(wfd_start_mode_override_from_env());
    info!(
        peer = %peer.name,
        brand = ?peer.brand,
        strategy = strategy.reason,
        wfd_mode = ?strategy.wfd_mode,
        allow_empty_creds = strategy.allow_empty_creds,
        "[MTA] Send strategy selected"
    );

    let ssid = generate_random_ssid();
    let psk = generate_random_psk();
    let (wfd_ap, adapter_info) =
        start_wfd_and_wait_adapter_with_mode(&ssid, &psk, strategy.wfd_mode).await?;
    let wfd_mode = wfd_ap.mode();
    let omit_ssid_psk = wfd_ap.should_omit_ssid_psk();
    let (actual_ssid, actual_psk) = resolve_go_credentials(&wfd_ap, omit_ssid_psk, strategy.reason);

    let (mac_mode, local_mac) = select_local_mac(&adapter_info);
    ensure_mta_credentials(&actual_ssid, &actual_psk, strategy.allow_empty_creds)?;
    if strategy.allow_empty_creds && (actual_ssid.is_empty() || actual_psk.is_empty()) {
        if strategy.reason == "env-override" {
            warn!(
                go_p2p_mac = %local_mac,
                strategy = strategy.reason,
                "[MTA] P2pInfo carrying empty SSID/PSK + GO P2P MAC (explicit env override)"
            );
        } else {
            info!(
                go_p2p_mac = %local_mac,
                strategy = strategy.reason,
                "[MTA] P2pInfo carrying empty SSID/PSK + GO P2P MAC for concurrent P2P"
            );
        }
    }
    info!(
        ?wfd_mode,
        omit_ssid_psk,
        ssid = %actual_ssid,
        adapter = ?adapter_info.adapter_desc,
        if_index = ?adapter_info.if_index,
        mac_mode,
        %local_mac,
        go_bssid_mac = ?adapter_info.p2p_mac,
        p2p_device_mac = ?adapter_info.p2p_device_mac,
        ipv4s = ?adapter_info.ipv4_addrs,
        is_up = adapter_info.is_up,
        "[WIFI] Wi-Fi Direct network interface ready"
    );

    Ok(PreparedMtaWifi {
        wfd_ap,
        adapter_info,
        ssid: actual_ssid,
        psk: actual_psk,
        local_mac,
    })
}

async fn run_xiaomi_p2p_warmup(
    gatt_session: &MtaGattSession,
    cache_key: &str,
    local_mac: &str,
    server_port: u16,
    cancel: &TransferCancelToken,
) -> Result<(), TransferError> {
    let warmup_ssid = generate_warmup_ssid();
    let warmup_psk = generate_random_psk();
    let warmup_sender_id = generate_sender_id();
    info!(
        %warmup_ssid,
        %local_mac,
        server_port,
        "[MTA] Stage 1: sending synthetic FAST P2P warmup on open GATT session"
    );
    gatt_session
        .write_p2p_credentials(
            GattP2pCredentials {
                sender_id: warmup_sender_id,
                ssid: warmup_ssid,
                psk: warmup_psk,
                local_p2p_mac: local_mac.to_owned(),
                server_port,
            },
            Duration::ZERO,
        )
        .await?;

    sleep_cancellable(XIAOMI_WARMUP_WAIT, cancel).await?;

    let poll_deadline = tokio::time::Instant::now() + XIAOMI_WARMUP_POLL_TIMEOUT;
    let mut idle_confirmed = false;
    while tokio::time::Instant::now() < poll_deadline {
        if cancel.is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        match gatt_session.read_device_info().await {
            Ok(info) if info.state == 0 => {
                info!(
                    state = info.state,
                    "[MTA] Stage 1 warmup settled (peer DeviceInfo.state=0 IDLE)"
                );
                idle_confirmed = true;
                break;
            }
            Ok(info) => {
                debug!(
                    state = info.state,
                    "[MTA] Peer still busy after Stage 1 warmup; polling again"
                );
            }
            Err(err) => {
                debug!(
                    error = %err,
                    "[MTA] GATT DeviceInfo poll during Stage 1 warmup failed; retrying"
                );
            }
        }
        let remaining = poll_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        sleep_cancellable(remaining.min(XIAOMI_WARMUP_POLL_INTERVAL), cancel).await?;
    }
    if !idle_confirmed {
        sleep_cancellable(Duration::from_millis(500), cancel).await?;
    }

    if let Ok(mut cache) = xiaomi_warm_cache().lock() {
        record_warm_in_cache(&mut cache, cache_key, Instant::now());
    }
    Ok(())
}

pub(crate) async fn run_send_generic_mta(
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    run_send_generic_mta_with_options(
        local_device_name,
        peer,
        paths,
        cancel,
        events_tx,
        WS_CONNECT_TIMEOUT,
        None,
    )
    .await
    .map_err(|(err, _)| err)
}

async fn maybe_run_xiaomi_p2p_warmup(
    peer: &LivePeer,
    gatt_session: &MtaGattSession,
    cache_key: &str,
    wifi: &PreparedMtaWifi,
    server_port: u16,
    cancel: &TransferCancelToken,
) -> Result<(), TransferError> {
    let is_warm = xiaomi_warm_cache()
        .lock()
        .is_ok_and(|cache| is_warm_in_cache(&cache, cache_key, Instant::now()));
    if should_run_xiaomi_p2p_warmup(
        peer.brand,
        wifi.wfd_ap.mode(),
        &wifi.ssid,
        is_warm,
        env_flag_enabled(SKIP_WARMUP_ENV),
    ) {
        run_xiaomi_p2p_warmup(
            gatt_session,
            cache_key,
            &wifi.local_mac,
            server_port,
            cancel,
        )
        .await?;
    }
    Ok(())
}

async fn acquire_mta_wifi_and_gatt(
    peer: &LivePeer,
    ble_addr: u64,
    prewarmed: Option<PrewarmBundle>,
) -> Result<(PreparedMtaWifi, MtaGattSession), TransferError> {
    if let Some(bundle) = prewarmed {
        info!(
            peer = %peer.name,
            prewarm_age_ms = bundle.ready_at.elapsed().as_millis(),
            "[MTA] Reusing pre-warmed WFD AP + GATT session"
        );
        return Ok((bundle.wifi, bundle.gatt_session));
    }
    cancel_xiaomi_prewarm(None).await;
    let (wifi_res, gatt_res) = tokio::join!(
        prepare_mta_wifi_session(peer),
        MtaGattSession::open(ble_addr)
    );
    Ok((wifi_res?, gatt_res?))
}

async fn run_send_generic_mta_with_options(
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
    ws_connect_timeout: Duration,
    prewarmed: Option<PrewarmBundle>,
) -> Result<TransferOutcomeInfo, (TransferError, bool)> {
    let Some(ble_addr) = peer.ble_address else {
        return Err((
            TransferError::Ble("该设备当前缺少在线蓝牙地址，请等待扫描刷新后再试".to_owned()),
            false,
        ));
    };

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Preparing));
    let (zip_files, specs) = collect_zip_inputs(&paths)
        .map_err(|e| (TransferError::InvalidFiles(e.to_string()), false))?;

    if cancel.is_cancelled() {
        return Err((TransferError::Cancelled, false));
    }

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::StartingWifiDirect));
    let (wifi, gatt_session) = acquire_mta_wifi_and_gatt(&peer, ble_addr, prewarmed)
        .await
        .map_err(|e| (e, false))?;
    let sender_id = generate_sender_id();

    let (server, outcome_rx) = MtaSenderServer::bind(
        local_device_name,
        sender_id.clone(),
        zip_files,
        specs,
        &wifi.adapter_info.ipv4_addrs,
        cancel.clone(),
        events_tx.clone(),
    )
    .await
    .map_err(|e| (e, false))?;
    let tcp_accepted_handle = server.tcp_accepted_handle();

    if cancel.is_cancelled() {
        let accepted = tcp_accepted_handle.load(Ordering::Relaxed) > 0;
        server.shutdown();
        return Err((TransferError::Cancelled, accepted));
    }

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::GattHandshake));

    let cache_key = xiaomi_warmup_cache_key(&peer, ble_addr);
    if let Err(err) = maybe_run_xiaomi_p2p_warmup(
        &peer,
        &gatt_session,
        &cache_key,
        &wifi,
        server.port(),
        &cancel,
    )
    .await
    {
        let accepted = tcp_accepted_handle.load(Ordering::Relaxed) > 0;
        server.shutdown();
        return Err((err, accepted));
    }

    let peer_info = match gatt_session
        .write_p2p_credentials(
            GattP2pCredentials {
                sender_id,
                ssid: wifi.ssid.clone(),
                psk: wifi.psk.clone(),
                local_p2p_mac: wifi.local_mac.clone(),
                server_port: server.port(),
            },
            STAGE2_GATT_GRACE,
        )
        .await
    {
        Ok(info) => info,
        Err(err) => {
            let accepted = tcp_accepted_handle.load(Ordering::Relaxed) > 0;
            server.shutdown();
            return Err((err, accepted));
        }
    };
    drop(gatt_session);

    info!(
        peer = %peer.name,
        port = server.port(),
        peer_mac = %peer_info.mac,
        "[BLE] GATT credentials written, waiting for peer Wi-Fi Direct & WSS"
    );

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerConnect));
    let bytes_sent = await_wss_transfer_completion(
        &server,
        outcome_rx,
        &wifi,
        peer.brand,
        &cache_key,
        ws_connect_timeout,
    )
    .await?;

    Ok(TransferOutcomeInfo {
        peer_p2p_mac: Some(peer_info.mac),
        bytes_sent,
    })
}

async fn await_wss_transfer_completion(
    server: &MtaSenderServer,
    outcome_rx: oneshot::Receiver<crate::http_sender::WsOutcome>,
    wifi: &PreparedMtaWifi,
    brand: OemBrand,
    cache_key: &str,
    ws_connect_timeout: Duration,
) -> Result<u64, (TransferError, bool)> {
    let tcp_accepted_handle = server.tcp_accepted_handle();
    let heartbeat_guard =
        spawn_wait_heartbeat(&wifi.adapter_info, Arc::clone(&tcp_accepted_handle));
    let wait_res = server
        .wait_for_completion_with_connect_timeout(outcome_rx, ws_connect_timeout)
        .await;
    drop(heartbeat_guard);

    match wait_res {
        Ok(bytes) => {
            if brand == OemBrand::Xiaomi
                && let Ok(mut cache) = xiaomi_warm_cache().lock()
            {
                record_warm_in_cache(&mut cache, cache_key, Instant::now());
            }
            Ok(bytes)
        }
        Err(TransferError::Timeout(msg)) if server.tcp_accepted_count() == 0 => {
            if brand == OemBrand::Xiaomi
                && let Ok(mut cache) = xiaomi_warm_cache().lock()
                && invalidate_warm_in_cache(&mut cache, cache_key)
            {
                debug!(%cache_key, "[MTA] Invalidated Xiaomi P2P warm cache after WSS connect timeout");
            }
            Err((
                diagnose_ws_timeout(
                    &msg,
                    &wifi.adapter_info,
                    &wifi.wfd_ap,
                    server.port(),
                    &wifi.local_mac,
                    &wifi.ssid,
                )
                .await,
                false,
            ))
        }
        Err(err) => {
            let accepted = tcp_accepted_handle.load(Ordering::Relaxed) > 0;
            Err((err, accepted))
        }
    }
}

pub(crate) async fn probe_windows_radios() -> RadioCheck {
    let ((bt_ok, bt_detail), (wfd_ok, wfd_detail), (periph_ok, periph_detail)) = tokio::join!(
        probe_bluetooth_radio(),
        probe_wifi_direct_radio(),
        probe_bluetooth_peripheral(),
    );
    RadioCheck {
        bluetooth_available: bt_ok,
        wifi_direct_available: wfd_ok,
        ble_peripheral_supported: periph_ok,
        bluetooth_detail: bt_detail,
        wifi_direct_detail: wfd_detail,
        ble_peripheral_detail: periph_detail,
    }
}

fn decode_mta_peer(
    frame: &BleAdvFrame,
    accumulator: &mut BleSightingAccumulator,
    seen_peers: &mut HashMap<String, (String, bool)>,
) -> Option<LivePeer> {
    let parsed_pairs = frame.parsed_service_data_16();
    let raw = frame.as_mta_raw_frame(&parsed_pairs);
    let sighting = accumulator.ingest(&raw, frame.received_at)?;
    let mac = format_ble_mac(sighting.ble_address);
    let peer = LivePeer {
        key: format!("ble:{mac}"),
        name: sighting.name,
        brand: sighting.brand,
        brand_id: sighting.brand_id,
        protocol: ProtocolKind::Mta,
        ble_address: Some(sighting.ble_address),
        lan_address: None,
        xiaomi_device_id: None,
        supports_5ghz: sighting.supports_5ghz,
        rssi: Some(sighting.rssi),
        seen_at: frame.received_at,
    };
    let signature = (peer.name.clone(), peer.supports_5ghz);
    if seen_peers.get(&peer.key) != Some(&signature) {
        seen_peers.insert(peer.key.clone(), signature);
        let service_data_tags: Vec<String> = parsed_pairs
            .iter()
            .map(|(u16_id, payload)| format!("0x{u16_id:04x}:{}", payload.len()))
            .collect();
        debug!(
            key = %peer.key,
            name = %peer.name,
            brand = ?peer.brand,
            brand_id = ?peer.brand_id,
            rssi = ?peer.rssi,
            supports_5ghz = peer.supports_5ghz,
            service_uuids = ?frame.service_uuids,
            ?service_data_tags,
            "[SCAN] Discovered MTA peer"
        );
    }
    Some(peer)
}

#[derive(Debug)]
pub struct MtaWindowsAdapter {
    ble_bus: Arc<BleRadioBus>,
}

impl Default for MtaWindowsAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl MtaWindowsAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::with_ble_bus(BleRadioBus::windows_shared())
    }

    #[must_use]
    pub const fn with_ble_bus(ble_bus: Arc<BleRadioBus>) -> Self {
        Self { ble_bus }
    }
}

impl ProtocolAdapter for MtaWindowsAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::Mta
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(probe_windows_radios())
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        let ble_bus = Arc::clone(&self.ble_bus);
        Box::pin(async move {
            let mut sub = ble_bus.subscribe()?;
            let (stop_tx, mut stop_rx) = oneshot::channel();
            tokio::spawn(async move {
                let mut accumulator = BleSightingAccumulator::new();
                let mut seen_peers: HashMap<String, (String, bool)> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        maybe_frame = sub.recv() => {
                            let Some(frame) = maybe_frame else { break };
                            if let Some(peer) = decode_mta_peer(&frame, &mut accumulator, &mut seen_peers)
                                && peer_tx.send(peer).is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(DiscoveryHandle::new(stop_tx))
        })
    }

    fn send_files(
        &self,
        local_device_name: String,
        peer: LivePeer,
        paths: Vec<PathBuf>,
        _prefer_5ghz: bool,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
        let ble_bus = Arc::clone(&self.ble_bus);
        Box::pin(run_send_files(
            ble_bus,
            local_device_name,
            peer,
            paths,
            cancel,
            events_tx,
        ))
    }

    fn prewarm_peer(&self, peer: LivePeer) -> BoxFuture<'_, ()> {
        let ble_bus = Arc::clone(&self.ble_bus);
        Box::pin(prewarm_xiaomi_peer(ble_bus, peer))
    }

    fn cancel_prewarm(&self, peer_key: Option<String>) -> BoxFuture<'_, ()> {
        Box::pin(cancel_xiaomi_prewarm(peer_key))
    }

    fn start_receiver(
        &self,
        config: ReceiverConfig,
        events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        Box::pin(async move {
            let local_mac = tokio::task::spawn_blocking(|| {
                list_wifi_adapters()
                    .into_iter()
                    .find(|a| !a.is_wfd_virtual && a.mac.is_some())
                    .and_then(|a| a.mac)
                    .unwrap_or_else(|| "02:00:00:00:00:00".to_owned())
            })
            .await
            .unwrap_or_else(|_| "02:00:00:00:00:00".to_owned());

            let busy = Arc::new(AtomicBool::new(false));
            let (p2p_tx, mut p2p_rx) = mpsc::unbounded_channel::<P2pInfo>();
            let guard = start_ble_receiver(
                config.local_device_name.clone(),
                config.prefer_5ghz,
                local_mac,
                Arc::clone(&busy),
                p2p_tx,
            )
            .await?;

            let (stop_tx, mut stop_rx) = oneshot::channel();
            let next_id = Arc::new(AtomicU64::new(1));
            tokio::spawn(async move {
                let _ble_guard = guard;
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        maybe_p2p = p2p_rx.recv() => {
                            let Some(p2p) = maybe_p2p else {
                                break;
                            };
                            if busy.swap(true, Ordering::AcqRel) {
                                warn!(ssid = %p2p.ssid, "[BLE-RX] Receiver busy; ignoring overlapping P2pInfo");
                                continue;
                            }
                            let transfer_id = next_id.fetch_add(1, Ordering::AcqRel);
                            let cfg_clone = config.clone();
                            let tx_clone = events_tx.clone();
                            let busy_clone = Arc::clone(&busy);
                            tokio::spawn(async move {
                                run_windows_incoming_session(
                                    transfer_id,
                                    p2p,
                                    cfg_clone,
                                    tx_clone,
                                ).await;
                                busy_clone.store(false, Ordering::Release);
                            });
                        }
                    }
                }
            });

            Ok(ReceiverHandle::new(stop_tx))
        })
    }
}

fn spawn_rx_progress_forwarder(
    id: u64,
    mut ev_rx: mpsc::UnboundedReceiver<TransferEvent>,
    fwd_tx: mpsc::UnboundedSender<ReceiverEvent>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_phase = TransferPhase::ConnectingWifi;
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                TransferEvent::Phase(phase) => {
                    last_phase = phase.clone();
                    let _ = fwd_tx.send(ReceiverEvent::Progress {
                        id,
                        phase,
                        bytes_received: 0,
                        total_bytes: 0,
                    });
                }
                TransferEvent::Hotspot { .. } | TransferEvent::PinCode(_) => {}
                TransferEvent::Progress {
                    bytes_sent,
                    total_bytes,
                } => {
                    let _ = fwd_tx.send(ReceiverEvent::Progress {
                        id,
                        phase: last_phase.clone(),
                        bytes_received: bytes_sent,
                        total_bytes,
                    });
                }
            }
        }
    })
}

async fn connect_sta_for_incoming(
    id: u64,
    p2p: &P2pInfo,
    peer_label: &str,
    cancel: &TransferCancelToken,
    events_tx: &mpsc::UnboundedSender<ReceiverEvent>,
) -> Option<WifiStaSession> {
    let ssid = p2p.ssid.clone();
    let psk = p2p.psk.clone();
    let cancel_sta = cancel.clone();
    let res = tokio::task::spawn_blocking(move || {
        WifiStaSession::connect_blocking(&ssid, &psk, || cancel_sta.is_cancelled())
    })
    .await
    .map_err(|e| TransferError::WifiDirect(format!("Wi-Fi STA 连接任务异常: {e}")))
    .and_then(|r| r);

    match res {
        Ok(sta) => Some(sta),
        Err(err) => {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name: peer_label.to_owned(),
                saved_files: Vec::new(),
                text_content: None,
                total_bytes: 0,
                result: Err(err),
            });
            None
        }
    }
}

async fn run_windows_incoming_session(
    id: u64,
    p2p: P2pInfo,
    config: ReceiverConfig,
    events_tx: mpsc::UnboundedSender<ReceiverEvent>,
) {
    let cancel = TransferCancelToken::new();
    let peer_label = format!("MTA ({})", p2p.id.as_deref().unwrap_or("peer"));
    let _ = events_tx.send(ReceiverEvent::TransferStarted {
        id,
        sender_name: peer_label.clone(),
        file_name: "准备接收…".to_owned(),
        file_count: 1,
        total_bytes: 0,
        cancel: cancel.clone(),
    });
    let _ = events_tx.send(ReceiverEvent::Progress {
        id,
        phase: TransferPhase::ConnectingWifi,
        bytes_received: 0,
        total_bytes: 0,
    });

    let Some(sta) = connect_sta_for_incoming(id, &p2p, &peer_label, &cancel, &events_tx).await
    else {
        return;
    };

    let host = sta.gateway_ip.to_string();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<TransferEvent>();
    let forwarder = spawn_rx_progress_forwarder(id, ev_rx, events_tx.clone());

    let auto_accept = config.auto_accept;
    let cancel_offer = cancel.clone();
    let offer_events_tx = events_tx.clone();
    let session_res = run_mta_receive_session(
        &host,
        p2p.port,
        config.save_dir,
        false,
        cancel,
        ev_tx,
        move |offer| async move {
            if auto_accept {
                let _ = offer_events_tx.send(ReceiverEvent::TransferStarted {
                    id,
                    sender_name: offer.sender_name,
                    file_name: offer.file_name,
                    file_count: offer.file_count,
                    total_bytes: offer.total_bytes,
                    cancel: cancel_offer,
                });
                return true;
            }
            let (decision_tx, decision_rx) = oneshot::channel();
            if offer_events_tx
                .send(ReceiverEvent::Offer(IncomingTransferOffer {
                    id,
                    sender_name: offer.sender_name,
                    file_name: offer.file_name,
                    file_count: offer.file_count,
                    total_bytes: offer.total_bytes,
                    text_content: offer.text_content,
                    pin_code: None,
                    cancel: cancel_offer,
                    decision_tx,
                }))
                .is_err()
            {
                return false;
            }
            decision_rx.await.unwrap_or(false)
        },
    )
    .await;

    drop(sta);
    let _ = forwarder.await;

    match session_res {
        Ok(done) => {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name: done.sender_name,
                saved_files: done.saved_files,
                text_content: done.text_content,
                total_bytes: done.total_bytes,
                result: Ok(()),
            });
        }
        Err(err) => {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name: peer_label,
                saved_files: Vec::new(),
                text_content: None,
                total_bytes: 0,
                result: Err(err),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_local_mac_defaults_to_p2p_device_mac_with_fallbacks() {
        let full = HostWifiDirectInfo {
            p2p_mac: Some("b2:a4:60:33:6d:dc".to_owned()),
            p2p_device_mac: Some("b0:a4:60:33:6d:dd".to_owned()),
            ..HostWifiDirectInfo::default()
        };
        assert_eq!(
            select_local_mac(&full),
            ("device", "b0:a4:60:33:6d:dd".to_owned())
        );

        let only_bssid = HostWifiDirectInfo {
            p2p_mac: Some("b2:a4:60:33:6d:dc".to_owned()),
            p2p_device_mac: None,
            ..HostWifiDirectInfo::default()
        };
        assert_eq!(
            select_local_mac(&only_bssid),
            ("bssid-fallback", "b2:a4:60:33:6d:dc".to_owned())
        );

        let empty = HostWifiDirectInfo::default();
        assert_eq!(
            select_local_mac(&empty),
            ("zero-fallback", "02:00:00:00:00:00".to_owned())
        );
    }

    #[test]
    fn mta_send_defaults_to_concurrent_p2p_mac_with_env_overrides() {
        assert_eq!(
            select_mta_send_strategy(None),
            MtaSendStrategy {
                wfd_mode: WfdStartMode::P2pMacAutoGo,
                allow_empty_creds: true,
                reason: "mta-p2p-mac-concurrent",
            }
        );

        assert_eq!(
            select_mta_send_strategy(Some(WfdStartMode::LegacyCustom)),
            MtaSendStrategy {
                wfd_mode: WfdStartMode::LegacyCustom,
                allow_empty_creds: false,
                reason: "env-override",
            }
        );
        assert_eq!(
            select_mta_send_strategy(Some(WfdStartMode::P2pMacAutoGo)),
            MtaSendStrategy {
                wfd_mode: WfdStartMode::P2pMacAutoGo,
                allow_empty_creds: true,
                reason: "env-override",
            }
        );
    }

    #[test]
    fn mta_send_requires_real_hotspot_credentials() {
        assert!(ensure_mta_credentials("DIRECT-AB-123456", "Passw0rd", false).is_ok());
        assert!(matches!(
            ensure_mta_credentials("", "Passw0rd", false),
            Err(TransferError::WifiDirect(_))
        ));
        assert!(matches!(
            ensure_mta_credentials("DIRECT-AB-123456", "", false),
            Err(TransferError::WifiDirect(_))
        ));
        // Concurrent P2P-MAC carries empty SSID/PSK and connects via GO P2P MAC.
        assert!(ensure_mta_credentials("", "", true).is_ok());
    }

    #[test]
    fn send_path_override_parses_and_clears() {
        assert_eq!(parse_send_path(None), SendPath::Auto);
        assert_eq!(parse_send_path(Some("  Pure-MTA  ")), SendPath::PureMta);
        assert_eq!(parse_send_path(Some("MiShare")), SendPath::XiaomiOnly);
        assert_eq!(parse_send_path(Some("auto")), SendPath::Auto);
        assert_eq!(parse_send_path(Some("unknown")), SendPath::Auto);
    }

    #[test]
    fn publisher_retries_wifi_direct_errors_regardless_of_stale_adapter() {
        let aborted = TransferError::WifiDirect("aborted".to_owned());
        assert_eq!(publisher_retry(&aborted), PublisherRetry::AfterGrace);
        assert_eq!(
            publisher_retry(&TransferError::Cancelled),
            PublisherRetry::No
        );
    }

    #[test]
    fn xiaomi_p2p_warmup_policy_gates_on_brand_mode_cache_and_env() {
        assert!(should_run_xiaomi_p2p_warmup(
            OemBrand::Xiaomi,
            WfdStartMode::P2pMacAutoGo,
            "",
            false,
            false
        ));
        assert!(!should_run_xiaomi_p2p_warmup(
            OemBrand::Oppo,
            WfdStartMode::P2pMacAutoGo,
            "",
            false,
            false
        ));
        assert!(!should_run_xiaomi_p2p_warmup(
            OemBrand::Xiaomi,
            WfdStartMode::LegacyCustom,
            "",
            false,
            false
        ));
        assert!(!should_run_xiaomi_p2p_warmup(
            OemBrand::Xiaomi,
            WfdStartMode::P2pMacAutoGo,
            "DIRECT-XY",
            false,
            false
        ));
        assert!(!should_run_xiaomi_p2p_warmup(
            OemBrand::Xiaomi,
            WfdStartMode::P2pMacAutoGo,
            "",
            true,
            false
        ));
        assert!(!should_run_xiaomi_p2p_warmup(
            OemBrand::Xiaomi,
            WfdStartMode::P2pMacAutoGo,
            "",
            false,
            true
        ));
    }

    #[test]
    fn xiaomi_fallback_only_allows_pre_wss_connection_failures() {
        assert!(should_fallback_to_xiaomi_mishare(
            &TransferError::Timeout("ws timeout".to_owned()),
            false
        ));
        assert!(should_fallback_to_xiaomi_mishare(
            &TransferError::Ble("0x9955 missing".to_owned()),
            false
        ));
        assert!(should_fallback_to_xiaomi_mishare(
            &TransferError::WifiDirect("aborted".to_owned()),
            false
        ));
        assert!(!should_fallback_to_xiaomi_mishare(
            &TransferError::Timeout("user accept timeout".to_owned()),
            true
        ));
        assert!(!should_fallback_to_xiaomi_mishare(
            &TransferError::Rejected,
            false
        ));
        assert!(!should_fallback_to_xiaomi_mishare(
            &TransferError::Cancelled,
            false
        ));
        assert!(!should_fallback_to_xiaomi_mishare(
            &TransferError::InvalidFiles("missing".to_owned()),
            false
        ));
    }

    #[test]
    fn transient_ble_failure_retries_before_v1_fallback() {
        assert!(should_retry_mta_after_transient_ble(
            &TransferError::Ble("CHAR_STATUS GattCommunicationStatus(3)".to_owned()),
            false,
            false
        ));
        assert!(!should_retry_mta_after_transient_ble(
            &TransferError::Ble("CHAR_STATUS GattCommunicationStatus(3)".to_owned()),
            true,
            false
        ));
        assert!(!should_retry_mta_after_transient_ble(
            &TransferError::Ble("CHAR_STATUS GattCommunicationStatus(3)".to_owned()),
            false,
            true
        ));
        assert!(!should_retry_mta_after_transient_ble(
            &TransferError::WifiDirect("aborted".to_owned()),
            false,
            false
        ));
        assert!(!should_retry_mta_after_transient_ble(
            &TransferError::Timeout("ws timeout".to_owned()),
            false,
            false
        ));
    }

    #[test]
    fn xiaomi_warm_cache_respects_ttl_and_prunes_stale_entries() {
        let mut cache = HashMap::new();
        let t0 = Instant::now();
        assert_eq!(XIAOMI_P2P_WARM_TTL, Duration::from_secs(60));
        record_warm_in_cache(&mut cache, "mi 10s", t0);

        let t_within = t0 + Duration::from_secs(45);
        assert!(is_warm_in_cache(&cache, "mi 10s", t_within));

        let t_expired = t0 + XIAOMI_P2P_WARM_TTL + Duration::from_secs(1);
        assert!(!is_warm_in_cache(&cache, "mi 10s", t_expired));

        record_warm_in_cache(&mut cache, "xiaomi 15", t_expired);
        assert!(!cache.contains_key("mi 10s"));
        assert!(is_warm_in_cache(&cache, "xiaomi 15", t_expired));

        assert!(invalidate_warm_in_cache(&mut cache, "xiaomi 15"));
        assert!(!invalidate_warm_in_cache(&mut cache, "xiaomi 15"));
    }

    #[test]
    fn xiaomi_prewarm_policy_only_allows_xiaomi_concurrent_p2p() {
        assert!(should_prewarm_xiaomi_peer(
            OemBrand::Xiaomi,
            SendPath::Auto,
            WfdStartMode::P2pMacAutoGo,
            false
        ));
        assert!(should_prewarm_xiaomi_peer(
            OemBrand::Xiaomi,
            SendPath::PureMta,
            WfdStartMode::P2pMacAutoGo,
            false
        ));
        assert!(!should_prewarm_xiaomi_peer(
            OemBrand::Xiaomi,
            SendPath::XiaomiOnly,
            WfdStartMode::P2pMacAutoGo,
            false
        ));
        assert!(!should_prewarm_xiaomi_peer(
            OemBrand::Oppo,
            SendPath::Auto,
            WfdStartMode::P2pMacAutoGo,
            false
        ));
        assert!(!should_prewarm_xiaomi_peer(
            OemBrand::Xiaomi,
            SendPath::Auto,
            WfdStartMode::LegacyCustom,
            false
        ));
        assert!(!should_prewarm_xiaomi_peer(
            OemBrand::Xiaomi,
            SendPath::Auto,
            WfdStartMode::P2pMacAutoGo,
            true
        ));
    }

    #[test]
    fn generated_warmup_ssid_uses_synthetic_direct_prefix() {
        let ssid = generate_warmup_ssid();
        assert!(ssid.starts_with("DIRECT-WU-"), "unexpected ssid: {ssid}");
        assert_eq!(ssid.len(), "DIRECT-WU-001122".len());
    }

    #[test]
    fn wifi_direct_abort_is_retried_even_without_stale_adapter() {
        // Regression guard: P2P-MAC -> V1 fallback hit Status(3) Aborted with the
        // virtual adapter already Down; old condition skipped the retry and failed.
        let abort = TransferError::WifiDirect("启动被中止".to_owned());
        assert_eq!(publisher_retry(&abort), PublisherRetry::AfterGrace);
        let timeout = TransferError::Timeout("connect timed out".to_owned());
        assert_eq!(publisher_retry(&timeout), PublisherRetry::No);
    }

    #[test]
    fn xiaomi_mta_fallback_timeout_does_not_stall_on_unpaired_peers() {
        assert!(XIAOMI_MTA_FALLBACK_WS_TIMEOUT <= Duration::from_secs(20));
    }
}
