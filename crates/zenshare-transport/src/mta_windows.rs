//! Windows native MTA adapter wiring WinRT BLE + Wi-Fi Direct + TLS/WSS/HTTPS.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use zenshare_mta::archive::collect_zip_inputs;
use zenshare_mta::models::{
    P2pInfo, generate_random_psk, generate_random_ssid, generate_sender_id,
};
use zenshare_mta::xiaomi_mishare::{
    MISHARE_HTTPS_PORT, XiaomiMiShareSessionParams, XiaomiMiShareVersion, build_cancel_packet,
    build_transfer_request_packet, derive_session_credentials, sanitize_pc_short_name,
};
use zenshare_mta::{ProtocolKind, TransferPhase, runtime_env};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck,
    ReceiverConfig, ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError,
    TransferEvent, TransferOutcomeInfo,
};
use crate::http_receiver::run_mta_receive_session;
use crate::http_sender::MtaSenderServer;
use crate::windows_ble::{
    gatt_exchange_p2p_credentials, probe_bluetooth_radio, start_ble_discovery,
    start_xiaomi_mishare_adv, subscribe_xiaomi_mishare_responses,
};
use crate::windows_ble_peripheral::{probe_bluetooth_peripheral, start_ble_receiver};
use crate::windows_wfd::{
    HostWifiDirectInfo, WfdStartMode, WifiAdapterSnapshot, WinRtWifiDirectAp, list_wifi_adapters,
    probe_wifi_direct_radio, query_arp_entries_for_adapter, query_recent_wlan_autoconfig_events,
    wait_for_active_adapter_diff, wait_for_wfd_adapters_down,
};
use crate::windows_wifi_sta::{WifiStaSession, read_wfd_group_owner_credentials};
use crate::xiaomi_mishare_server::{XiaomiMiShareServer, prepare_mishare_files};

struct AbortOnDrop(tokio::task::JoinHandle<()>);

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

fn spawn_wait_heartbeat(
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

async fn diagnose_ws_timeout(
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
            "{msg}（等待超时前未检测到对端接入 P2P MAC {local_mac}，首次配对请在手机端打开「WLAN 直连」页面保持可发现；若手机弹出 8 位 WPS PIN 码，请通过配对流程完成验证）"
        ));
    }
    TransferError::Timeout(format!(
        "{msg}（等待超时前未检测到对端接入热点 {ssid} / MAC {local_mac}，请确认对端未处于锁屏；若手机已扫码入网仍超时，请检查 Windows 防火墙是否放行端口 {port}）"
    ))
}

fn select_local_mac_with_mode(
    adapter_info: &HostWifiDirectInfo,
    mode_override: Option<&str>,
) -> (&'static str, String) {
    if let Some(mode) = mode_override {
        if mode.eq_ignore_ascii_case("zero") {
            return ("zero", "02:00:00:00:00:00".to_owned());
        }
        if mode.eq_ignore_ascii_case("bssid") {
            if let Some(bssid) = &adapter_info.p2p_mac {
                return ("bssid", bssid.clone());
            }
            let fallback = adapter_info
                .p2p_device_mac
                .clone()
                .unwrap_or_else(|| "02:00:00:00:00:00".to_owned());
            return ("bssid-fallback", fallback);
        }
    }

    if let Some(dev_mac) = &adapter_info.p2p_device_mac {
        return ("device", dev_mac.clone());
    }
    if let Some(bssid) = &adapter_info.p2p_mac {
        return ("bssid-fallback", bssid.clone());
    }
    ("zero-fallback", "02:00:00:00:00:00".to_owned())
}

fn select_local_mac(adapter_info: &HostWifiDirectInfo) -> (&'static str, String) {
    let mode_override = std::env::var("ZENSHARE_WFD_MAC").ok();
    select_local_mac_with_mode(adapter_info, mode_override.as_deref())
}

/// v1 requires a human to unlock the phone, open the MiShare notification and
/// optionally scan the hotspot QR, so its wait windows are intentionally longer
/// than the v2 experiment (which the phone drives automatically).
const MISHARE_V1_ACCEPT_TIMEOUT: Duration = Duration::from_secs(120);
const MISHARE_V1_CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
const MISHARE_V2_ACCEPT_TIMEOUT: Duration = Duration::from_secs(45);
const MISHARE_V2_CONNECT_TIMEOUT: Duration = Duration::from_secs(45);

/// `(accept_timeout, connect_timeout)` for the MiShare version under test.
const fn mishare_wait_timeouts(version: XiaomiMiShareVersion) -> (Duration, Duration) {
    match version {
        XiaomiMiShareVersion::V1SoftAp => (MISHARE_V1_ACCEPT_TIMEOUT, MISHARE_V1_CONNECT_TIMEOUT),
        XiaomiMiShareVersion::V2WifiP2p => (MISHARE_V2_ACCEPT_TIMEOUT, MISHARE_V2_CONNECT_TIMEOUT),
    }
}

/// Prefer the OS-confirmed SoftAP credentials so the QR never advertises a
/// requested SSID/PSK that Windows silently replaced.
fn resolve_hotspot_credentials(
    requested_ssid: &str,
    requested_psk: &str,
    actual_ssid: &str,
    actual_psk: &str,
) -> (String, String) {
    let ssid = if actual_ssid.is_empty() {
        requested_ssid
    } else {
        actual_ssid
    };
    let psk = if actual_psk.is_empty() {
        requested_psk
    } else {
        actual_psk
    };
    (ssid.to_owned(), psk.to_owned())
}

/// A stale Wi-Fi Direct adapter means the previous group is still tearing down;
/// only that case justifies paying for a second publisher start.
fn should_retry_publisher_start(had_stale_adapter: bool, err: &TransferError) -> bool {
    had_stale_adapter && matches!(err, TransferError::WifiDirect(_))
}

async fn start_wfd_and_wait_adapter(
    ssid: &str,
    psk: &str,
) -> Result<(WinRtWifiDirectAp, HostWifiDirectInfo), TransferError> {
    start_wfd_and_wait_adapter_with_mode(ssid, psk, crate::windows_wfd::wfd_start_mode_from_env())
        .await
}

async fn start_wfd_and_wait_adapter_with_mode(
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
        Err(err) if should_retry_publisher_start(had_stale_adapter, &err) => {
            warn!(
                error = %err,
                "[WIFI] Publisher start failed while a stale Wi-Fi Direct adapter existed; retrying once"
            );
            let still_up = wait_for_wfd_adapters_down(Duration::from_secs(4)).await;
            debug!(
                adapters = ?summarize_adapters(&still_up),
                "[WIFI] Stale adapters before publisher retry"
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
    let (after_adapters, wlan_events) = tokio::task::spawn_blocking(|| {
        (list_wifi_adapters(), query_recent_wlan_autoconfig_events(6))
    })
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
    debug!(?wlan_events, "[WIFI] WLAN-AutoConfig events after Start()");
    Ok((wfd_ap, adapter_info))
}

fn random_mishare_session_ids() -> (u16, u16, u16) {
    let b = uuid::Uuid::new_v4();
    let raw = b.as_bytes();
    let pc_id = u16::from_le_bytes([raw[0], raw[1]]).max(1);
    let task_id = u16::from_le_bytes([raw[2], raw[3]]).max(1);
    let nonce = u16::from_le_bytes([raw[4], raw[5]]).max(1);
    (pc_id, task_id, nonce)
}

fn mishare_port_from_env() -> u16 {
    zenshare_mta::runtime_env::get("ZENSHARE_MISHARE_PORT")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(MISHARE_HTTPS_PORT)
}

fn mishare_channel_from_env() -> u8 {
    zenshare_mta::runtime_env::get("ZENSHARE_MISHARE_CHANNEL")
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(0)
}

fn mishare_version_from_env() -> XiaomiMiShareVersion {
    if zenshare_mta::runtime_env::is_enabled("ZENSHARE_MISHARE_V2") {
        XiaomiMiShareVersion::V2WifiP2p
    } else {
        XiaomiMiShareVersion::V1SoftAp
    }
}

async fn send_xiaomi_cancel_burst(pc_device_id: u16, target_phone_id: u16, task_id: u16) {
    let cancel_pkt = build_cancel_packet(pc_device_id, target_phone_id, task_id);
    if let Ok(Ok(guard)) =
        tokio::task::spawn_blocking(move || start_xiaomi_mishare_adv(&cancel_pkt)).await
    {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(guard);
    }
}

async fn run_send_xiaomi_mishare(
    local_device_name: String,
    peer: LivePeer,
    target_phone_id: u16,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Preparing));
    let items = tokio::task::spawn_blocking(move || prepare_mishare_files(&paths))
        .await
        .map_err(|e| TransferError::InvalidFiles(format!("准备小米互传文件任务异常: {e}")))??;

    if cancel.is_cancelled() {
        return Err(TransferError::Cancelled);
    }

    let (pc_device_id, task_id, nonce) = random_mishare_session_ids();
    let short_name = sanitize_pc_short_name(&local_device_name);
    let version = mishare_version_from_env();
    let (ssid, psk) = derive_session_credentials(pc_device_id, &short_name, nonce, version);
    let channel = mishare_channel_from_env();
    let https_port = mishare_port_from_env();

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::StartingWifiDirect));
    let file_count = items.len();
    // Reserve port 9999 before touching Wi-Fi Direct: a conflict with
    // micont_service should fail fast instead of leaving a half-created SoftAP.
    let (server, mut outcome_rx) = XiaomiMiShareServer::bind_any(
        https_port,
        target_phone_id.to_string(),
        task_id.to_string(),
        items,
        cancel.clone(),
        events_tx.clone(),
    )?;
    let wfd_mode = crate::windows_wfd::wfd_start_mode_from_env();
    let (wfd_ap, adapter_info) =
        start_wfd_and_wait_adapter_with_mode(&ssid, &psk, wfd_mode).await?;
    let (actual_ssid, actual_psk) = wfd_ap.active_credentials();
    let (hotspot_ssid, hotspot_psk) =
        resolve_hotspot_credentials(&ssid, &psk, actual_ssid, actual_psk);
    if version == XiaomiMiShareVersion::V1SoftAp {
        if hotspot_ssid != ssid {
            warn!(
                requested_ssid = %ssid,
                actual_ssid = %hotspot_ssid,
                "[MISHARE] Windows SoftAP SSID differs from the MiShare-derived value; phone auto-join will fail, QR advertises the actual SSID"
            );
        }
        if hotspot_psk != psk {
            warn!(
                requested_psk_len = psk.len(),
                actual_psk_len = hotspot_psk.len(),
                "[MISHARE] Windows SoftAP passphrase differs from the MiShare-derived value; phone auto-join will fail, QR advertises the actual passphrase"
            );
        }
    }

    info!(
        peer = %peer.name,
        phone_id = format_args!("{target_phone_id:04x}"),
        pc_id = format_args!("{pc_device_id:04x}"),
        task_id = format_args!("{task_id:04x}"),
        ?version,
        ?wfd_mode,
        channel,
        %hotspot_ssid,
        https_port = server.port(),
        ipv4s = ?adapter_info.ipv4_addrs,
        "[MISHARE] SoftAP ready and HTTPS /api/1.0/* server listening"
    );

    // Emit the QR only once both the hotspot and the HTTPS server are ready: an
    // earlier event would show credentials for a transfer that is already dying.
    if version == XiaomiMiShareVersion::V1SoftAp {
        info!(
            ssid = %hotspot_ssid,
            port = server.port(),
            "[MISHARE] v1 hotspot QR credentials available"
        );
        let _ = events_tx.send(TransferEvent::Hotspot {
            ssid: hotspot_ssid.clone(),
            psk: hotspot_psk.clone(),
        });
    }

    if cancel.is_cancelled() {
        server.shutdown();
        return Err(TransferError::Cancelled);
    }

    let mut resp_rx = subscribe_xiaomi_mishare_responses();
    let req_pkt = build_transfer_request_packet(&XiaomiMiShareSessionParams {
        pc_device_id,
        target_phone_device_id: target_phone_id,
        task_id,
        nonce,
        short_name,
        file_count,
        channel,
        version,
    });
    let mut adv_guard = Some(
        tokio::task::spawn_blocking(move || start_xiaomi_mishare_adv(&req_pkt))
            .await
            .map_err(|e| TransferError::Ble(format!("启动 Xiaomi BLE 广播任务异常: {e}")))??,
    );

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerAccept));
    let heartbeat_guard = spawn_wait_heartbeat(&adapter_info, server.tcp_accepted_handle());
    let connected_notify = server.client_connected_notify();
    let client_notified = connected_notify.notified();
    tokio::pin!(client_notified);

    let mut accepted_ble = false;
    let mut connected_http = false;
    let (accept_timeout, connect_timeout) = mishare_wait_timeouts(version);
    let mut deadline = tokio::time::Instant::now() + accept_timeout;
    let mut poll_tick = tokio::time::interval(Duration::from_millis(150));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let result = loop {
        tokio::select! {
            res = &mut outcome_rx => {
                adv_guard.take();
                break match res {
                    Ok(inner) => inner,
                    Err(_) => Err(TransferError::Server("小米互传传输通道意外关闭".to_owned())),
                };
            }
            resp_res = resp_rx.recv(), if !accepted_ble && !connected_http => {
                match resp_res {
                    Ok(resp) if resp.target_pc_device_id == pc_device_id && resp.task_id == task_id => {
                        adv_guard.take();
                        if !resp.accepted {
                            if resp.error_code == 0x10 {
                                break Err(TransferError::Rejected);
                            }
                            break Err(TransferError::Ble(format!(
                                "对端手机当前无法接收（响应码 0x{:02x}）",
                                resp.error_code
                            )));
                        }
                        accepted_ble = true;
                        deadline = tokio::time::Instant::now() + connect_timeout;
                        let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerConnect));
                        info!(
                            phone_id = format_args!("{:04x}", resp.phone_device_id),
                            "[MISHARE] Phone accepted transfer, waiting for Wi-Fi join & HTTPS /api/1.0/fileinfo"
                        );
                    }
                    Ok(_)
                    | Err(
                        tokio::sync::broadcast::error::RecvError::Lagged(_)
                        | tokio::sync::broadcast::error::RecvError::Closed,
                    ) => {}
                }
            }
            () = &mut client_notified, if !connected_http => {
                adv_guard.take();
                connected_http = true;
                info!("[MISHARE] Phone connected to HTTPS /api/1.0/* server");
            }
            _ = poll_tick.tick() => {
                if cancel.is_cancelled() {
                    adv_guard.take();
                    send_xiaomi_cancel_burst(pc_device_id, target_phone_id, task_id).await;
                    break Err(TransferError::Cancelled);
                }
                if !connected_http && tokio::time::Instant::now() >= deadline {
                    adv_guard.take();
                    send_xiaomi_cancel_burst(pc_device_id, target_phone_id, task_id).await;
                    let timeout_msg = if accepted_ble {
                        format!(
                            "对方已同意接收，但在 {} 秒内未能连入电脑热点（可让手机扫描活动卡片上的 Wi-Fi 二维码后重试）",
                            connect_timeout.as_secs()
                        )
                    } else {
                        format!(
                            "等待对方在小米互传通知点击「接收」超时（{} 秒）；可让手机扫描活动卡片上的 Wi-Fi 二维码加入热点，再回到通知点「接收」",
                            accept_timeout.as_secs()
                        )
                    };
                    break Err(diagnose_ws_timeout(
                        &timeout_msg,
                        &adapter_info,
                        &wfd_ap,
                        server.port(),
                        &peer.key,
                        &hotspot_ssid,
                    ).await);
                }
            }
        }
    };

    drop(heartbeat_guard);
    if result.is_ok() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    server.shutdown();
    drop(wfd_ap);

    result.map(|bytes_sent| TransferOutcomeInfo {
        peer_p2p_mac: None,
        bytes_sent,
    })
}

/// Which wire protocol a discovered peer should be sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendPath {
    /// Xiaomi peers take the native `0x038F` flow, everything else takes MTA.
    Auto,
    /// Force the generic MTA flow (`0x3331` + GATT + P2P + WSS) even for Xiaomi peers.
    PureMta,
    /// Force the native Xiaomi MiShare flow; fails when the peer has no `0x038F` device id.
    XiaomiOnly,
}

/// Runtime switch selecting the PC → phone send path (`auto` / `mta` / `mishare`).
const SEND_PATH_ENV: &str = "ZENSHARE_SEND_PATH";

fn send_path_from_env() -> SendPath {
    let raw = runtime_env::get(SEND_PATH_ENV);
    let normalized = raw.as_deref().map(str::trim).map(str::to_ascii_lowercase);
    match normalized.as_deref() {
        Some("mta" | "pure-mta" | "pure_mta") => SendPath::PureMta,
        Some("mishare" | "mi-share" | "mi_share" | "xiaomi") => SendPath::XiaomiOnly,
        _ => SendPath::Auto,
    }
}

async fn run_send_files(
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let path = send_path_from_env();
    let xiaomi_target = match path {
        SendPath::PureMta => None,
        SendPath::Auto => peer.xiaomi_device_id,
        SendPath::XiaomiOnly => Some(peer.xiaomi_device_id.ok_or_else(|| {
            TransferError::Ble(
                "ZENSHARE_SEND_PATH=mishare 需要 0x038F 设备号，请改选 mishare:* 设备条目"
                    .to_owned(),
            )
        })?),
    };

    debug!(
        ?path,
        xiaomi_device_id = ?peer.xiaomi_device_id,
        peer = %peer.name,
        ble = ?peer.ble_address,
        "[SEND] protocol path selected"
    );

    if let Some(target_phone_id) = xiaomi_target {
        return run_send_xiaomi_mishare(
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

/// Resolve the `(ssid, psk)` that will travel inside `P2pInfo`.
async fn resolve_go_credentials(
    wfd_ap: &WinRtWifiDirectAp,
    omit_ssid_psk: bool,
    allow_empty_creds: bool,
) -> Result<(String, String), TransferError> {
    if !omit_ssid_psk {
        let (ssid, psk) = wfd_ap.active_credentials();
        return Ok((ssid.to_owned(), psk.to_owned()));
    }
    // `p2p-mac` lets Windows generate the GO SSID/PSK; MTA must still send them to the phone,
    // so read the real values back from the group-owner profile (driver-dependent).
    let creds = tokio::task::spawn_blocking(read_wfd_group_owner_credentials)
        .await
        .map_err(|e| TransferError::WifiDirect(format!("读取 P2P GO 凭据任务失败: {e}")))?;
    match creds {
        Ok((ssid, psk)) => Ok((ssid, psk)),
        Err(err) if allow_empty_creds => {
            warn!(
                error = %err,
                "[MTA] 无法读回 P2P GO 凭据；因启用 ZENSHARE_MTA_ALLOW_EMPTY_CREDS=1，继续以空 SSID/PSK + P2P MAC 试验组网"
            );
            Ok((String::new(), String::new()))
        }
        Err(err) => Err(TransferError::WifiDirect(format!(
            "无法读取 P2P GO 凭据: {err}；请改用 ZENSHARE_WFD_MODE=legacy-custom，或设置 \
             ZENSHARE_MTA_ALLOW_EMPTY_CREDS=1 试验 P2P MAC 组网"
        ))),
    }
}

/// MTA carries Wi-Fi credentials inside `P2pInfo`. The SoftAP arm needs real credentials, while
/// the pure-P2P arm may deliberately omit them and rely on the GO's P2P device MAC (WPS group
/// formation) — opt-in only, because phone-side support is unverified.
fn ensure_mta_credentials(ssid: &str, psk: &str, allow_empty: bool) -> Result<(), TransferError> {
    if allow_empty {
        return Ok(());
    }
    if ssid.is_empty() || psk.is_empty() {
        return Err(TransferError::WifiDirect(
            "当前 Wi-Fi Direct 模式不提供 SSID/PSK，而 MTA 的 P2pInfo 必须携带真实凭据；\
             请改用 ZENSHARE_WFD_MODE=legacy-custom，或设置 \
             ZENSHARE_MTA_ALLOW_EMPTY_CREDS=1 试验 P2P MAC 组网"
                .to_owned(),
        ));
    }
    Ok(())
}

async fn run_send_generic_mta(
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let Some(ble_addr) = peer.ble_address else {
        return Err(TransferError::Ble(
            "该设备当前缺少在线蓝牙地址，请等待扫描刷新后再试".to_owned(),
        ));
    };

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Preparing));
    let (zip_files, specs) =
        collect_zip_inputs(&paths).map_err(|e| TransferError::InvalidFiles(e.to_string()))?;

    if cancel.is_cancelled() {
        return Err(TransferError::Cancelled);
    }

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::StartingWifiDirect));
    let ssid = generate_random_ssid();
    let psk = generate_random_psk();
    let sender_id = generate_sender_id();
    let (wfd_ap, adapter_info) = start_wfd_and_wait_adapter(&ssid, &psk).await?;
    let wfd_mode = wfd_ap.mode();
    let omit_ssid_psk = wfd_ap.should_omit_ssid_psk();
    let allow_empty_creds = runtime_env::is_enabled("ZENSHARE_MTA_ALLOW_EMPTY_CREDS");
    let (actual_ssid, actual_psk) =
        resolve_go_credentials(&wfd_ap, omit_ssid_psk, allow_empty_creds).await?;

    let (mac_mode, local_mac) = select_local_mac(&adapter_info);
    ensure_mta_credentials(&actual_ssid, &actual_psk, allow_empty_creds)?;
    if allow_empty_creds && (actual_ssid.is_empty() || actual_psk.is_empty()) {
        warn!(
            go_p2p_mac = %local_mac,
            "[MTA] P2pInfo 将携带空 SSID/PSK，仅保留 GO 的 P2P MAC；这是未验证的 P2P MAC 组网实验"
        );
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

    let (server, outcome_rx) = MtaSenderServer::bind(
        local_device_name,
        sender_id.clone(),
        zip_files,
        specs,
        &adapter_info.ipv4_addrs,
        cancel.clone(),
        events_tx.clone(),
    )
    .await?;

    if cancel.is_cancelled() {
        server.shutdown();
        return Err(TransferError::Cancelled);
    }

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::GattHandshake));
    let peer_info = gatt_exchange_p2p_credentials(
        ble_addr,
        sender_id,
        actual_ssid.clone(),
        actual_psk,
        local_mac.clone(),
        server.port(),
    )
    .await?;

    info!(
        peer = %peer.name,
        port = server.port(),
        peer_mac = %peer_info.mac,
        "[BLE] GATT credentials written, waiting for peer Wi-Fi Direct & WSS"
    );

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerConnect));
    let heartbeat_guard = spawn_wait_heartbeat(&adapter_info, server.tcp_accepted_handle());
    let wait_res = server.wait_for_completion(outcome_rx).await;
    drop(heartbeat_guard);

    let bytes_sent = match wait_res {
        Ok(bytes) => bytes,
        Err(TransferError::Timeout(msg)) if server.tcp_accepted_count() == 0 => {
            return Err(diagnose_ws_timeout(
                &msg,
                &adapter_info,
                &wfd_ap,
                server.port(),
                &local_mac,
                &actual_ssid,
            )
            .await);
        }
        Err(err) => return Err(err),
    };

    Ok(TransferOutcomeInfo {
        peer_p2p_mac: Some(peer_info.mac),
        bytes_sent,
    })
}

#[derive(Debug, Default)]
pub struct MtaWindowsAdapter;

impl MtaWindowsAdapter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ProtocolAdapter for MtaWindowsAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::Mta
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(async move {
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
        })
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        Box::pin(async move { start_ble_discovery(peer_tx) })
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
        Box::pin(run_send_files(
            local_device_name,
            peer,
            paths,
            cancel,
            events_tx,
        ))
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
                TransferEvent::Hotspot { .. } => {}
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
            select_local_mac_with_mode(&full, None),
            ("device", "b0:a4:60:33:6d:dd".to_owned())
        );
        assert_eq!(
            select_local_mac_with_mode(&full, Some("device")),
            ("device", "b0:a4:60:33:6d:dd".to_owned())
        );
        assert_eq!(
            select_local_mac_with_mode(&full, Some("bssid")),
            ("bssid", "b2:a4:60:33:6d:dc".to_owned())
        );
        assert_eq!(
            select_local_mac_with_mode(&full, Some("zero")),
            ("zero", "02:00:00:00:00:00".to_owned())
        );

        let only_bssid = HostWifiDirectInfo {
            p2p_mac: Some("b2:a4:60:33:6d:dc".to_owned()),
            p2p_device_mac: None,
            ..HostWifiDirectInfo::default()
        };
        assert_eq!(
            select_local_mac_with_mode(&only_bssid, None),
            ("bssid-fallback", "b2:a4:60:33:6d:dc".to_owned())
        );
    }

    #[test]
    fn v1_waits_longer_than_v2_for_human_actions() {
        let (v1_accept, v1_connect) = mishare_wait_timeouts(XiaomiMiShareVersion::V1SoftAp);
        let (v2_accept, v2_connect) = mishare_wait_timeouts(XiaomiMiShareVersion::V2WifiP2p);
        assert!(v1_accept > v2_accept);
        assert!(v1_connect > v2_connect);
        assert_eq!(v1_accept, Duration::from_secs(120));
        assert_eq!(v1_connect, Duration::from_secs(90));
    }

    #[test]
    fn hotspot_credentials_prefer_os_confirmed_values() {
        assert_eq!(
            resolve_hotspot_credentials(
                "ap_mishare_1234",
                "derived1",
                "ap_mishare_1234",
                "derived1"
            ),
            ("ap_mishare_1234".to_owned(), "derived1".to_owned())
        );
        assert_eq!(
            resolve_hotspot_credentials(
                "ap_mishare_1234",
                "derived1",
                "ap_mishare_9999",
                "actual22"
            ),
            ("ap_mishare_9999".to_owned(), "actual22".to_owned())
        );
        // Drivers that do not echo credentials fall back to the derived values.
        assert_eq!(
            resolve_hotspot_credentials("ap_mishare_1234", "derived1", "", ""),
            ("ap_mishare_1234".to_owned(), "derived1".to_owned())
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
        // The P2P-MAC experiment explicitly opts out of the credential requirement.
        assert!(ensure_mta_credentials("", "", true).is_ok());
    }

    #[test]
    fn send_path_override_parses_and_clears() {
        assert_eq!(send_path_from_env(), SendPath::Auto);

        runtime_env::set(SEND_PATH_ENV, Some("  Pure-MTA  ".to_owned())).expect("set mta");
        assert_eq!(send_path_from_env(), SendPath::PureMta);

        runtime_env::set(SEND_PATH_ENV, Some("MiShare".to_owned())).expect("set mishare");
        assert_eq!(send_path_from_env(), SendPath::XiaomiOnly);

        runtime_env::set(SEND_PATH_ENV, Some("auto".to_owned())).expect("set auto");
        assert_eq!(send_path_from_env(), SendPath::Auto);

        runtime_env::set(SEND_PATH_ENV, Some("unknown".to_owned())).expect("set unknown");
        assert_eq!(send_path_from_env(), SendPath::Auto);

        runtime_env::set(SEND_PATH_ENV, None).expect("clear");
        assert_eq!(send_path_from_env(), SendPath::Auto);
    }

    #[test]
    fn publisher_retry_only_when_a_stale_adapter_existed() {
        let aborted = TransferError::WifiDirect("aborted".to_owned());
        assert!(should_retry_publisher_start(true, &aborted));
        assert!(!should_retry_publisher_start(false, &aborted));
        assert!(!should_retry_publisher_start(
            true,
            &TransferError::Cancelled
        ));
    }
}
