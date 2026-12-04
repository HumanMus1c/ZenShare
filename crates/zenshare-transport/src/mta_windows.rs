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
use zenshare_mta::{ProtocolKind, TransferPhase};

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
    wait_for_active_adapter_diff,
};
use crate::windows_wifi_sta::WifiStaSession;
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
            "{msg}（35s 内未检测到对端接入 P2P MAC {local_mac}，首次配对请在手机端打开「WLAN 直连」页面保持可发现；若手机弹出 8 位 WPS PIN 码，请通过配对流程完成验证）"
        ));
    }
    TransferError::Timeout(format!(
        "{msg}（35s 内未检测到对端接入热点 {ssid} / MAC {local_mac}，请确认对端未处于锁屏且本机未开启 Windows 移动热点；若小米/澎湃 OS 手机拒绝无 P2P IE 的热点，可尝试设置 ZENSHARE_WFD_MODE=p2p-mac）"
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
    let before_adapters = tokio::task::spawn_blocking(list_wifi_adapters)
        .await
        .unwrap_or_default();
    let already_up_wfd: Vec<String> = before_adapters
        .iter()
        .filter(|a| a.is_wfd_virtual && a.is_up)
        .map(|a| format!("{} (if={}, ips={:?})", a.desc, a.if_index, a.ipv4s))
        .collect();
    debug!(adapters = ?summarize_adapters(&before_adapters), "[WIFI] Adapter snapshot before Start()");
    if !already_up_wfd.is_empty() {
        warn!(
            ?already_up_wfd,
            "[WIFI] Wi-Fi Direct virtual adapter was already Up before Start() (Mobile Hotspot or existing P2P group may conflict)"
        );
    }

    let wfd_ap = WinRtWifiDirectAp::start_with_mode(ssid, psk, mode).await?;
    let mut adapter_info =
        wait_for_active_adapter_diff(&before_adapters, Duration::from_secs(3)).await;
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
    std::env::var("ZENSHARE_MISHARE_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(MISHARE_HTTPS_PORT)
}

fn mishare_channel_from_env() -> u8 {
    std::env::var("ZENSHARE_MISHARE_CHANNEL")
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(0)
}

fn mishare_version_from_env() -> XiaomiMiShareVersion {
    if std::env::var("ZENSHARE_MISHARE_V2")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
    {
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
    let (wfd_ap, adapter_info) =
        start_wfd_and_wait_adapter_with_mode(&ssid, &psk, WfdStartMode::LegacyCustom).await?;

    info!(
        peer = %peer.name,
        phone_id = format_args!("{target_phone_id:04x}"),
        pc_id = format_args!("{pc_device_id:04x}"),
        task_id = format_args!("{task_id:04x}"),
        ?version,
        channel,
        %ssid,
        https_port,
        ipv4s = ?adapter_info.ipv4_addrs,
        "[MISHARE] SoftAP ready, binding HTTPS /api/1.0/* server"
    );

    let file_count = items.len();
    let (server, mut outcome_rx) = XiaomiMiShareServer::bind_any(
        https_port,
        target_phone_id.to_string(),
        task_id.to_string(),
        items,
        cancel.clone(),
        events_tx.clone(),
    )?;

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
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(45);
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
                        deadline = tokio::time::Instant::now() + Duration::from_secs(45);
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
                        "对方已同意接收，但未能连入电脑热点或端口 9999"
                    } else {
                        "等待对方在小米手机系统弹窗点击「接收」超时"
                    };
                    break Err(diagnose_ws_timeout(
                        timeout_msg,
                        &adapter_info,
                        &wfd_ap,
                        server.port(),
                        &peer.key,
                        &ssid,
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

async fn run_send_files(
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    if let Some(target_phone_id) = peer.xiaomi_device_id {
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
    let (actual_ssid, actual_psk) = if omit_ssid_psk {
        (String::new(), String::new())
    } else {
        let (s, p) = wfd_ap.active_credentials();
        (s.to_owned(), p.to_owned())
    };

    let (mac_mode, local_mac) = select_local_mac(&adapter_info);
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
}
