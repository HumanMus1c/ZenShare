//! Windows native MTA adapter wiring WinRT BLE + Wi-Fi Direct + TLS/WSS/HTTPS.

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{info, warn};
use zenshare_mta::archive::collect_zip_inputs;
use zenshare_mta::models::{generate_random_psk, generate_random_ssid, generate_sender_id};
use zenshare_mta::{ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken,
    TransferError, TransferEvent, TransferOutcomeInfo,
};
use crate::http_sender::MtaSenderServer;
use crate::windows_ble::{
    gatt_exchange_p2p_credentials, probe_bluetooth_radio, start_ble_discovery,
};
use crate::windows_wfd::{
    WinRtWifiDirectAp, probe_wifi_direct_radio, query_arp_neighbors_on_subnet,
    wait_for_active_adapter,
};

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
            let ((bt_ok, bt_detail), (wfd_ok, wfd_detail)) =
                tokio::join!(probe_bluetooth_radio(), probe_wifi_direct_radio());
            RadioCheck {
                bluetooth_available: bt_ok,
                wifi_direct_available: wfd_ok,
                bluetooth_detail: bt_detail,
                wifi_direct_detail: wfd_detail,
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
        Box::pin(async move {
            let Some(ble_addr) = peer.ble_address else {
                return Err(TransferError::Ble(
                    "该设备当前缺少在线蓝牙地址，请等待扫描刷新后再试".to_owned(),
                ));
            };

            let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Preparing));
            let (zip_files, specs) = collect_zip_inputs(&paths)
                .map_err(|e| TransferError::InvalidFiles(e.to_string()))?;

            if cancel.is_cancelled() {
                return Err(TransferError::Cancelled);
            }

            let _ = events_tx.send(TransferEvent::Phase(TransferPhase::StartingWifiDirect));
            let ssid = generate_random_ssid();
            let psk = generate_random_psk();
            let sender_id = generate_sender_id();
            let _wfd_ap = WinRtWifiDirectAp::start(&ssid, &psk).await?;

            let adapter_info = wait_for_active_adapter(Duration::from_secs(3)).await;
            let local_mac = adapter_info
                .p2p_mac
                .clone()
                .unwrap_or_else(|| "02:00:00:00:00:00".to_owned());
            info!(
                %ssid,
                adapter = ?adapter_info.adapter_desc,
                %local_mac,
                ipv4s = ?adapter_info.ipv4_addrs,
                is_up = adapter_info.is_up,
                "Wi-Fi Direct Autonomous GO network interface ready"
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
                ssid.clone(),
                psk,
                local_mac.clone(),
                server.port(),
            )
            .await?;

            info!(
                peer = %peer.name,
                port = server.port(),
                peer_mac = %peer_info.mac,
                "GATT credentials written, waiting for peer Wi-Fi Direct & WSS"
            );

            let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerConnect));
            let bytes_sent = match server.wait_for_completion(outcome_rx).await {
                Ok(bytes) => bytes,
                Err(TransferError::Timeout(msg)) if server.tcp_accepted_count() == 0 => {
                    let go_ips = adapter_info.ipv4_addrs.clone();
                    let arp_peers =
                        tokio::task::spawn_blocking(move || query_arp_neighbors_on_subnet(&go_ips))
                            .await
                            .unwrap_or_default();
                    warn!(
                        ?arp_peers,
                        port = server.port(),
                        %local_mac,
                        %ssid,
                        "WebSocket connect timed out with 0 TCP connections"
                    );
                    if !arp_peers.is_empty() {
                        return Err(TransferError::Timeout(format!(
                            "对方已连入热点 ({}) 但未连通本机端口 {}：可能被 Windows 防火墙（公用网络）拦截，请运行 tools\\配置防火墙.bat 或在防火墙放行 ZenShare.exe",
                            arp_peers.join(", "),
                            server.port()
                        )));
                    }
                    return Err(TransferError::Timeout(format!(
                        "{msg}（35s 内未检测到对端接入热点 {ssid} / MAC {local_mac}，请确认对端未处于锁屏且本机未开启 Windows 移动热点）"
                    )));
                }
                Err(err) => return Err(err),
            };

            Ok(TransferOutcomeInfo {
                peer_p2p_mac: Some(peer_info.mac),
                bytes_sent,
            })
        })
    }
}
