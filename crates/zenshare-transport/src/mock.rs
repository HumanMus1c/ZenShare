//! Scripted `--mock` MTA adapter for testing UI, IPC, CLI, and context menu without radios.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use zenshare_core::brand::OemBrand;
use zenshare_ipc::{ProtocolKind, TransferPhase};
use zenshare_mta::archive::collect_zip_inputs;

use crate::adapter::{
    BoxFuture, DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken,
    TransferError, TransferEvent, TransferOutcomeInfo,
};

/// Scripted Chinese OEM demo devices emitted under `--mock`.
#[derive(Debug, Default)]
pub struct MockMtaAdapter;

impl MockMtaAdapter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    #[must_use]
    pub fn demo_peers(now: Instant) -> Vec<LivePeer> {
        vec![
            LivePeer {
                key: "mock:xiaomi-15-pro".to_owned(),
                name: "Xiaomi 15 Pro".to_owned(),
                brand: OemBrand::Xiaomi,
                brand_id: Some(31),
                protocol: ProtocolKind::Mta,
                ble_address: Some(0xAA11_2233_4401),
                supports_5ghz: true,
                rssi: Some(-42),
                seen_at: now,
            },
            LivePeer {
                key: "mock:oneplus-13".to_owned(),
                name: "OnePlus 13".to_owned(),
                brand: OemBrand::OnePlus,
                brand_id: Some(41),
                protocol: ProtocolKind::Mta,
                ble_address: Some(0xAA11_2233_4402),
                supports_5ghz: true,
                rssi: Some(-49),
                seen_at: now,
            },
            LivePeer {
                key: "mock:vivo-x200-pro".to_owned(),
                name: "vivo X200 Pro".to_owned(),
                brand: OemBrand::Vivo,
                brand_id: Some(21),
                protocol: ProtocolKind::Mta,
                ble_address: Some(0xAA11_2233_4403),
                supports_5ghz: true,
                rssi: Some(-55),
                seen_at: now,
            },
            LivePeer {
                key: "mock:oppo-find-x8".to_owned(),
                name: "OPPO Find X8".to_owned(),
                brand: OemBrand::Oppo,
                brand_id: Some(10),
                protocol: ProtocolKind::Mta,
                ble_address: Some(0xAA11_2233_4404),
                supports_5ghz: true,
                rssi: Some(-58),
                seen_at: now,
            },
            LivePeer {
                key: "mock:honor-magic7".to_owned(),
                name: "Honor Magic7 Pro".to_owned(),
                brand: OemBrand::Honor,
                brand_id: Some(81),
                protocol: ProtocolKind::Mta,
                ble_address: Some(0xAA11_2233_4405),
                supports_5ghz: false,
                rssi: Some(-63),
                seen_at: now,
            },
        ]
    }
}

impl ProtocolAdapter for MockMtaAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::Mta
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(async move {
            RadioCheck {
                bluetooth_available: true,
                wifi_direct_available: true,
                bluetooth_detail: None,
                wifi_direct_detail: None,
            }
        })
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        Box::pin(async move {
            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                loop {
                    let now = Instant::now();
                    for peer in Self::demo_peers(now) {
                        if peer_tx.send(peer).is_err() {
                            return;
                        }
                    }
                    tokio::select! {
                        _ = &mut stop_rx => return,
                        () = tokio::time::sleep(Duration::from_secs(3)) => {}
                    }
                }
            });
            Ok(DiscoveryHandle::new(stop_tx))
        })
    }

    fn send_files(
        &self,
        _local_device_name: String,
        peer: LivePeer,
        paths: Vec<PathBuf>,
        _prefer_5ghz: bool,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
        Box::pin(async move {
            let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Preparing));
            let (_, specs) = collect_zip_inputs(&paths)
                .map_err(|e| TransferError::InvalidFiles(e.to_string()))?;
            let total_bytes: u64 = specs.iter().map(|s| s.size).sum();

            for phase in [
                TransferPhase::StartingWifiDirect,
                TransferPhase::GattHandshake,
                TransferPhase::WaitingPeerConnect,
                TransferPhase::WaitingPeerAccept,
            ] {
                if cancel.is_cancelled() {
                    return Err(TransferError::Cancelled);
                }
                let _ = events_tx.send(TransferEvent::Phase(phase));
                tokio::time::sleep(Duration::from_millis(80)).await;
            }

            let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Transferring));
            let steps = 5u64;
            for step in 1..=steps {
                if cancel.is_cancelled() {
                    return Err(TransferError::Cancelled);
                }
                let sent = (total_bytes * step) / steps;
                let _ = events_tx.send(TransferEvent::Progress {
                    bytes_sent: sent,
                    total_bytes,
                });
                tokio::time::sleep(Duration::from_millis(60)).await;
            }

            Ok(TransferOutcomeInfo {
                peer_p2p_mac: Some(format!("02:00:00:00:00:{:02x}", peer.brand_id.unwrap_or(1))),
                bytes_sent: total_bytes,
            })
        })
    }
}
