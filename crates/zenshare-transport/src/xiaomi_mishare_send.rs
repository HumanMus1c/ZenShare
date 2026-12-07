//! Xiaomi MiShare (`0x038F` BLE + SoftAP/HTTPS `/api/1.0/*`) send adapter for Windows.

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{info, warn};
use zenshare_mta::xiaomi_mishare::{
    MISHARE_HTTPS_PORT, XiaomiMiShareSessionParams, XiaomiMiShareVersion, build_cancel_packet,
    build_transfer_request_packet, derive_session_credentials, sanitize_pc_short_name,
};
use zenshare_mta::{ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken,
    TransferError, TransferEvent, TransferOutcomeInfo,
};
use crate::mta_windows::{
    SendPath, diagnose_ws_timeout, probe_windows_radios, run_send_generic_mta, send_path_from_env,
    spawn_wait_heartbeat, start_wfd_and_wait_adapter_with_mode,
};
use crate::windows_ble::{start_xiaomi_mishare_adv, subscribe_xiaomi_mishare_responses};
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

/// Send files to a Xiaomi peer using the proprietary `0x038F` BLE + HTTPS `/api/1.0/*` protocol.
pub(crate) async fn run_send_xiaomi_mishare(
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

/// Windows adapter for Xiaomi proprietary MiShare (`0x038F` BLE + HTTPS `/api/1.0/*`).
///
/// Discovery currently shares [`crate::mta_windows::MtaWindowsAdapter`]'s single WinRT BLE
/// watcher (`supports_discovery() == false`) to avoid duplicate OS radio watchers before the shared
/// BLE bus lands.
#[derive(Debug, Default)]
pub struct XiaomiMiShareAdapter;

impl XiaomiMiShareAdapter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ProtocolAdapter for XiaomiMiShareAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::XiaomiMiShare
    }

    fn supports_discovery(&self) -> bool {
        false
    }

    fn supports_receive(&self) -> bool {
        false
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(probe_windows_radios())
    }

    fn start_discovery(
        &self,
        _peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        Box::pin(async {
            let (stop_tx, _stop_rx) = tokio::sync::oneshot::channel();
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
        Box::pin(async move {
            if send_path_from_env() == SendPath::PureMta {
                return run_send_generic_mta(local_device_name, peer, paths, cancel, events_tx)
                    .await;
            }
            let target_phone_id = peer.xiaomi_device_id.ok_or_else(|| {
                TransferError::Ble("小米互传需要 0x038F 设备号，请重新扫描设备".to_owned())
            })?;
            run_send_xiaomi_mishare(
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
}
