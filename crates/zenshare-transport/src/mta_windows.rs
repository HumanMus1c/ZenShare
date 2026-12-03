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
};
use crate::windows_ble_peripheral::{probe_bluetooth_peripheral, start_ble_receiver};
use crate::windows_wfd::{
    HostWifiDirectInfo, WifiAdapterSnapshot, WinRtWifiDirectAp, list_wifi_adapters,
    probe_wifi_direct_radio, query_arp_entries_for_adapter, query_recent_wlan_autoconfig_events,
    wait_for_active_adapter_diff,
};
use crate::windows_wifi_sta::WifiStaSession;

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

    let wfd_ap = WinRtWifiDirectAp::start(ssid, psk).await?;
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

async fn run_send_files(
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
