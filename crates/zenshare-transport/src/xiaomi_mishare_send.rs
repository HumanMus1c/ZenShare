//! Xiaomi MiShare (`0x038F` BLE + SoftAP/HTTPS `/api/1.0/*`) send adapter for Windows.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use zenshare_mta::ble::format_ble_mac;
use zenshare_mta::xiaomi_mishare::{
    MISHARE_COMPANY_ID, MISHARE_HTTPS_PORT, XiaomiMiShareEvent, XiaomiMiShareResponse,
    XiaomiMiShareSessionParams, XiaomiMiShareVersion, build_cancel_packet,
    build_transfer_request_packet, derive_session_credentials, diagnose_manufacturer_payload,
    parse_manufacturer_payload, sanitize_pc_short_name,
};
use zenshare_mta::{OemBrand, ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken,
    TransferError, TransferEvent, TransferOutcomeInfo,
};
use crate::ble_bus::{BleAdvFrame, BleRadioBus};
use crate::mta_windows::{
    SendPath, diagnose_ws_timeout, probe_windows_radios, run_send_generic_mta, send_path_from_env,
    spawn_wait_heartbeat, start_wfd_and_wait_adapter_with_mode,
};
use crate::windows_ble::{hex_encode, start_xiaomi_mishare_adv};
use crate::windows_wfd::wfd_start_mode_from_env;
use crate::xiaomi_mishare_server::{XiaomiMiShareServer, prepare_mishare_files};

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

fn decode_xiaomi_mishare_ability(
    frame: &BleAdvFrame,
    seen_peers: &mut HashMap<String, (String, u64)>,
) -> Option<LivePeer> {
    for (company_id, bytes) in &frame.manufacturer_sections {
        if *company_id != MISHARE_COMPANY_ID {
            continue;
        }
        debug!(
            ble_mac = %format_ble_mac(frame.ble_address),
            payload = %hex_encode(bytes),
            verdict = diagnose_manufacturer_payload(bytes),
            "[SCAN] Xiaomi 0x038F ManufacturerData"
        );
        if let Some(XiaomiMiShareEvent::Ability(sighting)) = parse_manufacturer_payload(bytes) {
            let key = format!("mishare:{:04x}", sighting.device_id);
            let signature = (sighting.name.clone(), frame.ble_address);
            if seen_peers.get(&key) != Some(&signature) {
                seen_peers.insert(key.clone(), signature);
                debug!(
                    %key,
                    name = %sighting.name,
                    xiaomi_id = format_args!("0x{:04x}", sighting.device_id),
                    rssi = frame.rssi,
                    "[SCAN] Discovered MiShare peer"
                );
            }
            return Some(LivePeer {
                key,
                name: sighting.name,
                brand: OemBrand::Xiaomi,
                brand_id: Some(31),
                protocol: ProtocolKind::XiaomiMiShare,
                ble_address: Some(frame.ble_address),
                lan_address: None,
                xiaomi_device_id: Some(sighting.device_id),
                supports_5ghz: true,
                rssi: Some(frame.rssi),
                seen_at: frame.received_at,
            });
        }
    }
    None
}

fn extract_xiaomi_response(
    frame: &BleAdvFrame,
    pc_device_id: u16,
    task_id: u16,
) -> Option<XiaomiMiShareResponse> {
    for (company_id, bytes) in &frame.manufacturer_sections {
        if *company_id != MISHARE_COMPANY_ID {
            continue;
        }
        if let Some(XiaomiMiShareEvent::Response(resp)) = parse_manufacturer_payload(bytes) {
            info!(
                phone_id = format_args!("{:04x}", resp.phone_device_id),
                pc_id = format_args!("{:04x}", resp.target_pc_device_id),
                task_id = format_args!("{:04x}", resp.task_id),
                accepted = resp.accepted,
                error_code = resp.error_code,
                "[MISHARE-BLE] Received phone response frame"
            );
            if resp.target_pc_device_id == pc_device_id && resp.task_id == task_id {
                return Some(resp);
            }
        }
    }
    None
}

/// Send files to a Xiaomi peer using the proprietary `0x038F` BLE + HTTPS `/api/1.0/*` protocol.
pub(crate) async fn run_send_xiaomi_mishare(
    ble_bus: Arc<BleRadioBus>,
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
    let wfd_mode = wfd_start_mode_from_env();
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

    let mut resp_sub = ble_bus.subscribe().map_err(TransferError::Ble)?;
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
            maybe_frame = resp_sub.recv(), if !accepted_ble && !connected_http => {
                if let Some(frame) = maybe_frame
                    && let Some(resp) = extract_xiaomi_response(&frame, pc_device_id, task_id)
                {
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

    drop(resp_sub);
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

/// Windows adapter for Xiaomi proprietary MiShare (`0x038F` BLE discovery/response + HTTPS `/api/1.0/*`).
#[derive(Debug)]
pub struct XiaomiMiShareAdapter {
    ble_bus: Arc<BleRadioBus>,
}

impl Default for XiaomiMiShareAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl XiaomiMiShareAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::with_ble_bus(BleRadioBus::windows_shared())
    }

    #[must_use]
    pub const fn with_ble_bus(ble_bus: Arc<BleRadioBus>) -> Self {
        Self { ble_bus }
    }
}

impl ProtocolAdapter for XiaomiMiShareAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::XiaomiMiShare
    }

    fn supports_receive(&self) -> bool {
        false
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
                let mut seen_peers: HashMap<String, (String, u64)> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        maybe_frame = sub.recv() => {
                            let Some(frame) = maybe_frame else { break };
                            if let Some(peer) = decode_xiaomi_mishare_ability(&frame, &mut seen_peers)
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
        Box::pin(async move {
            if send_path_from_env() == SendPath::PureMta {
                return run_send_generic_mta(local_device_name, peer, paths, cancel, events_tx)
                    .await;
            }
            let target_phone_id = peer.xiaomi_device_id.ok_or_else(|| {
                TransferError::Ble("小米互传需要 0x038F 设备号，请重新扫描设备".to_owned())
            })?;
            run_send_xiaomi_mishare(
                ble_bus,
                local_device_name,
                peer,
                target_phone_id,
                paths,
                cancel,
                events_tx,
            )
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn make_oppo_frames() -> (BleAdvFrame, BleAdvFrame) {
        let now = std::time::Instant::now();
        let mut s1 = vec![0x0A, 0x01];
        s1.extend_from_slice(b"X5uP0x");
        let mut s2 = vec![0x03, 0x07];
        s2.extend_from_slice(&[
            0x77, 0x4b, 0x72, 0x5a, 0x30, 0x30, 0x78, 0x78, 0x78, 0x78, b'O', b'P', b'P', b'O',
            b' ', b'R', b'1', b'5', 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        let f1 = BleAdvFrame {
            ble_address: 0x6ae5_121b_5e02,
            rssi: -58,
            local_name: None,
            service_uuids: Vec::new(),
            service_data_16_raw: vec![s1],
            manufacturer_sections: Vec::new(),
            received_at: now,
        };
        let f2 = BleAdvFrame {
            ble_address: 0x6ae5_121b_5e02,
            rssi: -61,
            local_name: None,
            service_uuids: Vec::new(),
            service_data_16_raw: vec![s2],
            manufacturer_sections: Vec::new(),
            received_at: now,
        };
        (f1, f2)
    }

    fn make_mi10s_frame() -> BleAdvFrame {
        BleAdvFrame {
            ble_address: 0x43f6_fbd6_f837,
            rssi: -52,
            local_name: None,
            service_uuids: Vec::new(),
            service_data_16_raw: Vec::new(),
            manufacturer_sections: vec![(
                MISHARE_COMPANY_ID,
                vec![
                    0x12, 0x11, 0x00, 0x11, 0x12, 0x63, b'M', b'i', b' ', b'1', b'0', b'S', 0x24,
                    0xb7, 0xda, 0x38, 0x48, 0x78, 0x00,
                ],
            )],
            received_at: std::time::Instant::now(),
        }
    }

    #[tokio::test]
    async fn composite_mta_and_xiaomi_share_one_ble_bus_and_decode_both_protocols() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let starts = Arc::new(AtomicUsize::new(0));
        let injector_slot: Arc<Mutex<Option<mpsc::UnboundedSender<BleAdvFrame>>>> =
            Arc::new(Mutex::new(None));
        let starts_c = Arc::clone(&starts);
        let inj_c = Arc::clone(&injector_slot);

        let bus = BleRadioBus::with_starter(Arc::new(move |tx| {
            starts_c.fetch_add(1, Ordering::AcqRel);
            *inj_c.lock().expect("lock") = Some(tx);
            let (stop_tx, _stop_rx) = oneshot::channel();
            Ok(DiscoveryHandle::new(stop_tx))
        }));

        let composite = crate::composite::CompositeAdapter::from_adapters(vec![
            Arc::new(crate::mta_windows::MtaWindowsAdapter::with_ble_bus(
                Arc::clone(&bus),
            )),
            Arc::new(XiaomiMiShareAdapter::with_ble_bus(Arc::clone(&bus))),
        ]);

        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel();
        let disc = composite
            .start_discovery(peer_tx)
            .await
            .expect("composite discovery starts");
        assert_eq!(starts.load(Ordering::Acquire), 1);
        assert_eq!(bus.subscriber_count(), 2);

        let raw_tx = injector_slot
            .lock()
            .expect("lock")
            .clone()
            .expect("injector");
        let (oppo_1, oppo_2) = make_oppo_frames();
        raw_tx.send(oppo_1).expect("oppo p1");
        raw_tx.send(oppo_2).expect("oppo p2");
        raw_tx.send(make_mi10s_frame()).expect("mi10s");

        let p1 = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
            .await
            .expect("first peer")
            .expect("some");
        let p2 = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
            .await
            .expect("second peer")
            .expect("some");
        let peers = [p1, p2];
        assert!(
            peers
                .iter()
                .any(|p| p.protocol == ProtocolKind::Mta && p.name == "OPPO R15")
        );
        assert!(peers.iter().any(|p| {
            p.protocol == ProtocolKind::XiaomiMiShare
                && p.key == "mishare:dab7"
                && p.xiaomi_device_id == Some(0xDAB7)
        }));

        drop(disc);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!bus.is_running());
        assert_eq!(bus.subscriber_count(), 0);
    }
}
