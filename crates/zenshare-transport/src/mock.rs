//! Scripted `--mock` MTA adapter for testing UI, IPC, CLI, and context menu without radios.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc, oneshot};
use zenshare_mta::archive::{ExtractedFile, collect_zip_inputs};
use zenshare_mta::{OemBrand, ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck,
    ReceiverConfig, ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError,
    TransferEvent, TransferOutcomeInfo,
};

/// Scripted Chinese OEM demo devices emitted under `--mock`.
#[derive(Debug, Default)]
pub struct MockMtaAdapter {
    mock_incoming_notify: Arc<Notify>,
    next_rx_id: AtomicU64,
}

impl MockMtaAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
                lan_address: None,
                xiaomi_device_id: None,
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
                lan_address: None,
                xiaomi_device_id: None,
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
                lan_address: None,
                xiaomi_device_id: None,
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
                lan_address: None,
                xiaomi_device_id: None,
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
                lan_address: None,
                xiaomi_device_id: None,
                supports_5ghz: false,
                rssi: Some(-63),
                seen_at: now,
            },
            LivePeer {
                key: "mock:lan-mi10s".to_owned(),
                name: "Mi 10S (局域网)".to_owned(),
                brand: OemBrand::Xiaomi,
                brand_id: None,
                protocol: ProtocolKind::LanDirect,
                ble_address: None,
                lan_address: Some("192.168.10.25:53317".to_owned()),
                xiaomi_device_id: None,
                supports_5ghz: true,
                rssi: None,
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
                ble_peripheral_supported: true,
                bluetooth_detail: None,
                wifi_direct_detail: None,
                ble_peripheral_detail: None,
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

    fn start_receiver(
        &self,
        config: ReceiverConfig,
        events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        let notify = Arc::clone(&self.mock_incoming_notify);
        let id = self
            .next_rx_id
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1000);
        Box::pin(async move {
            let (stop_tx, mut stop_rx) = oneshot::channel();
            tokio::spawn(async move {
                let mut seq = id;
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => return,
                        () = notify.notified() => {
                            seq = seq.saturating_add(1);
                            run_mock_incoming_transfer(seq, &config, &events_tx).await;
                        }
                    }
                }
            });
            Ok(ReceiverHandle::new(stop_tx))
        })
    }

    fn trigger_mock_incoming(&self) -> Result<(), String> {
        self.mock_incoming_notify.notify_one();
        Ok(())
    }
}

struct MockOfferMeta<'a> {
    id: u64,
    sender_name: &'a str,
    file_name: &'a str,
    file_count: usize,
    total_bytes: u64,
}

async fn await_mock_decision(
    offer: &MockOfferMeta<'_>,
    cancel: &TransferCancelToken,
    auto_accept: bool,
    events_tx: &mpsc::UnboundedSender<ReceiverEvent>,
) -> bool {
    if auto_accept {
        return true;
    }
    let (decision_tx, decision_rx) = oneshot::channel();
    if events_tx
        .send(ReceiverEvent::Offer(IncomingTransferOffer {
            id: offer.id,
            sender_name: offer.sender_name.to_owned(),
            file_name: offer.file_name.to_owned(),
            file_count: offer.file_count,
            total_bytes: offer.total_bytes,
            text_content: None,
            pin_code: None,
            cancel: cancel.clone(),
            decision_tx,
        }))
        .is_err()
    {
        return false;
    }
    let accepted = decision_rx.await.unwrap_or(false);
    if !accepted || cancel.is_cancelled() {
        let err = if cancel.is_cancelled() {
            TransferError::Cancelled
        } else {
            TransferError::Rejected
        };
        let _ = events_tx.send(ReceiverEvent::TransferFinished {
            id: offer.id,
            sender_name: offer.sender_name.to_owned(),
            saved_files: Vec::new(),
            text_content: None,
            total_bytes: offer.total_bytes,
            result: Err(err),
        });
        return false;
    }
    true
}

async fn run_mock_incoming_transfer(
    id: u64,
    config: &ReceiverConfig,
    events_tx: &mpsc::UnboundedSender<ReceiverEvent>,
) {
    let sender_name = "Xiaomi 15 Pro".to_owned();
    let file_name = "旅行照片.jpg".to_owned();
    let file_count = 2usize;
    let total_bytes = 128 * 1024u64;
    let cancel = TransferCancelToken::new();
    let offer = MockOfferMeta {
        id,
        sender_name: &sender_name,
        file_name: &file_name,
        file_count,
        total_bytes,
    };

    if !await_mock_decision(&offer, &cancel, config.auto_accept, events_tx).await {
        return;
    }

    let _ = events_tx.send(ReceiverEvent::TransferStarted {
        id,
        sender_name: sender_name.clone(),
        file_name: file_name.clone(),
        file_count,
        total_bytes,
        cancel: cancel.clone(),
    });
    let _ = events_tx.send(ReceiverEvent::Progress {
        id,
        phase: TransferPhase::ConnectingWifi,
        bytes_received: 0,
        total_bytes,
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    for step in 1..=4u64 {
        if cancel.is_cancelled() {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name,
                saved_files: Vec::new(),
                text_content: None,
                total_bytes,
                result: Err(TransferError::Cancelled),
            });
            return;
        }
        let _ = events_tx.send(ReceiverEvent::Progress {
            id,
            phase: TransferPhase::Transferring,
            bytes_received: (total_bytes * step) / 4,
            total_bytes,
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let mut saved_files = Vec::new();
    if let Err(err) = tokio::fs::create_dir_all(&config.save_dir).await {
        let _ = events_tx.send(ReceiverEvent::TransferFinished {
            id,
            sender_name,
            saved_files,
            text_content: None,
            total_bytes,
            result: Err(TransferError::Server(format!("create save_dir: {err}"))),
        });
        return;
    }

    let mut target = config.save_dir.join(&file_name);
    if target.exists() {
        target = config.save_dir.join(format!("旅行照片 ({id}).jpg"));
    }
    let sample = b"ZenShare mock received MTA file payload\n";
    match tokio::fs::write(&target, sample).await {
        Ok(()) => {
            saved_files.push(ExtractedFile {
                path: target,
                name: file_name,
                size: sample.len() as u64,
            });
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name,
                saved_files,
                text_content: None,
                total_bytes,
                result: Ok(()),
            });
        }
        Err(err) => {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name,
                saved_files,
                text_content: None,
                total_bytes,
                result: Err(TransferError::Server(format!("write sample file: {err}"))),
            });
        }
    }
}
