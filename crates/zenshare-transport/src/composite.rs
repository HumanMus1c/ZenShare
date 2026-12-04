//! Composite adapter multiplexing native MTA (BLE / Wi-Fi Direct) and same-LAN LocalSend v2.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{mpsc, oneshot};
use tracing::warn;
use zenshare_mta::ProtocolKind;

use crate::adapter::{
    BoxFuture, DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck,
    ReceiverConfig, ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError,
    TransferEvent, TransferOutcomeInfo,
};

/// Combines native MTA discovery/receive with bidirectional same-LAN LocalSend v2 transfer.
pub struct CompositeAdapter {
    mta: Arc<dyn ProtocolAdapter>,
    lan: Arc<dyn ProtocolAdapter>,
}

impl CompositeAdapter {
    #[must_use]
    pub fn new(mta: Arc<dyn ProtocolAdapter>, lan: Arc<dyn ProtocolAdapter>) -> Self {
        Self { mta, lan }
    }
}

fn spawn_receiver_forwarder(
    label: &'static str,
    mut src_rx: mpsc::UnboundedReceiver<ReceiverEvent>,
    dst_tx: mpsc::UnboundedSender<ReceiverEvent>,
    next_global_id: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut id_map: HashMap<u64, u64> = HashMap::new();
        while let Some(ev) = src_rx.recv().await {
            let mapped = match ev {
                ReceiverEvent::Offer(offer) => {
                    let gid = *id_map
                        .entry(offer.id)
                        .or_insert_with(|| next_global_id.fetch_add(1, Ordering::AcqRel));
                    ReceiverEvent::Offer(IncomingTransferOffer {
                        id: gid,
                        sender_name: offer.sender_name,
                        file_name: offer.file_name,
                        file_count: offer.file_count,
                        total_bytes: offer.total_bytes,
                        text_content: offer.text_content,
                        cancel: offer.cancel,
                        decision_tx: offer.decision_tx,
                    })
                }
                ReceiverEvent::TransferStarted {
                    id,
                    sender_name,
                    file_name,
                    file_count,
                    total_bytes,
                    cancel,
                } => {
                    let gid = *id_map
                        .entry(id)
                        .or_insert_with(|| next_global_id.fetch_add(1, Ordering::AcqRel));
                    ReceiverEvent::TransferStarted {
                        id: gid,
                        sender_name,
                        file_name,
                        file_count,
                        total_bytes,
                        cancel,
                    }
                }
                ReceiverEvent::Progress {
                    id,
                    phase,
                    bytes_received,
                    total_bytes,
                } => {
                    let gid = *id_map
                        .entry(id)
                        .or_insert_with(|| next_global_id.fetch_add(1, Ordering::AcqRel));
                    ReceiverEvent::Progress {
                        id: gid,
                        phase,
                        bytes_received,
                        total_bytes,
                    }
                }
                ReceiverEvent::TransferFinished {
                    id,
                    sender_name,
                    saved_files,
                    text_content,
                    total_bytes,
                    result,
                } => {
                    let gid = id_map
                        .remove(&id)
                        .unwrap_or_else(|| next_global_id.fetch_add(1, Ordering::AcqRel));
                    ReceiverEvent::TransferFinished {
                        id: gid,
                        sender_name,
                        saved_files,
                        text_content,
                        total_bytes,
                        result,
                    }
                }
                ReceiverEvent::ReceiverError(msg) => {
                    warn!(transport = label, %msg, "[COMPOSITE] Child receiver error");
                    continue;
                }
            };
            let _ = dst_tx.send(mapped);
        }
    })
}

impl ProtocolAdapter for CompositeAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::Mta
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        self.mta.probe_radios()
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        let mta = Arc::clone(&self.mta);
        let lan = Arc::clone(&self.lan);
        Box::pin(async move {
            let (mta_res, lan_res) = tokio::join!(
                mta.start_discovery(peer_tx.clone()),
                lan.start_discovery(peer_tx)
            );
            match (mta_res, lan_res) {
                (Err(e1), Err(e2)) => Err(format!("MTA 与局域网扫描均启动失败 ({e1}; {e2})")),
                (mta_ok, lan_ok) => {
                    if let Err(ref e) = mta_ok {
                        warn!(error = %e, "[COMPOSITE] MTA discovery unavailable; continuing with LAN");
                    }
                    if let Err(ref e) = lan_ok {
                        warn!(error = %e, "[COMPOSITE] LAN discovery unavailable; continuing with MTA");
                    }
                    let mta_handle = mta_ok.ok();
                    let lan_handle = lan_ok.ok();
                    let (stop_tx, stop_rx) = oneshot::channel();
                    tokio::spawn(async move {
                        let _ = stop_rx.await;
                        drop(mta_handle);
                        drop(lan_handle);
                    });
                    Ok(DiscoveryHandle::new(stop_tx))
                }
            }
        })
    }

    fn send_files(
        &self,
        local_device_name: String,
        peer: LivePeer,
        paths: Vec<PathBuf>,
        prefer_5ghz: bool,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
        match peer.protocol {
            ProtocolKind::LanDirect => self.lan.send_files(
                local_device_name,
                peer,
                paths,
                prefer_5ghz,
                cancel,
                events_tx,
            ),
            ProtocolKind::Mta => self.mta.send_files(
                local_device_name,
                peer,
                paths,
                prefer_5ghz,
                cancel,
                events_tx,
            ),
            ProtocolKind::HuaweiShare => Box::pin(async {
                Err(TransferError::Server("华为分享协议尚未启用".to_owned()))
            }),
        }
    }

    fn start_receiver(
        &self,
        config: ReceiverConfig,
        events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        let mta = Arc::clone(&self.mta);
        let lan = Arc::clone(&self.lan);
        Box::pin(async move {
            let (lan_tx, lan_rx) = mpsc::unbounded_channel();
            let (mta_tx, mta_rx) = mpsc::unbounded_channel();
            let (lan_res, mta_res) = tokio::join!(
                lan.start_receiver(config.clone(), lan_tx),
                mta.start_receiver(config, mta_tx),
            );

            match (lan_res, mta_res) {
                (Err(e1), Err(e2)) => Err(format!("LAN 与 MTA 接收端均启动失败 ({e1}; {e2})")),
                (lan_ok, mta_ok) => {
                    let next_id = Arc::new(AtomicU64::new(1));
                    let mut tasks = Vec::new();
                    let lan_handle = match lan_ok {
                        Ok(h) => {
                            tasks.push(spawn_receiver_forwarder(
                                "lan",
                                lan_rx,
                                events_tx.clone(),
                                Arc::clone(&next_id),
                            ));
                            Some(h)
                        }
                        Err(e) => {
                            warn!(error = %e, "[COMPOSITE] LAN receiver unavailable");
                            None
                        }
                    };
                    let mta_handle = match mta_ok {
                        Ok(h) => {
                            tasks.push(spawn_receiver_forwarder(
                                "mta",
                                mta_rx,
                                events_tx,
                                Arc::clone(&next_id),
                            ));
                            Some(h)
                        }
                        Err(e) => {
                            warn!(error = %e, "[COMPOSITE] MTA receiver unavailable");
                            None
                        }
                    };

                    let (stop_tx, stop_rx) = oneshot::channel();
                    tokio::spawn(async move {
                        let _ = stop_rx.await;
                        drop(lan_handle);
                        drop(mta_handle);
                        for t in tasks {
                            t.abort();
                        }
                    });
                    Ok(ReceiverHandle::new(stop_tx))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    use super::*;
    use crate::lan_direct::LanDirectAdapter;
    use crate::mock::MockMtaAdapter;
    use zenshare_mta::OemBrand;

    #[tokio::test]
    async fn composite_routes_send_by_protocol_and_starts_when_one_receiver_fails() {
        struct FailingMta;
        impl ProtocolAdapter for FailingMta {
            fn kind(&self) -> ProtocolKind {
                ProtocolKind::Mta
            }
            fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
                Box::pin(async { RadioCheck::default() })
            }
            fn start_discovery(
                &self,
                _tx: mpsc::UnboundedSender<LivePeer>,
            ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
                Box::pin(async { Err("bt off".to_owned()) })
            }
            fn send_files(
                &self,
                _name: String,
                _peer: LivePeer,
                _paths: Vec<PathBuf>,
                _p5: bool,
                _c: TransferCancelToken,
                _ev: mpsc::UnboundedSender<TransferEvent>,
            ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
                Box::pin(async { Ok(TransferOutcomeInfo::default()) })
            }
        }

        let lan = Arc::new(LanDirectAdapter::with_test_options(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            false,
        ));
        let composite = CompositeAdapter::new(Arc::new(FailingMta), Arc::clone(&lan) as _);

        // Discovery still succeeds via LAN even when MTA fails
        let (peer_tx, _peer_rx) = mpsc::unbounded_channel();
        let disc = composite.start_discovery(peer_tx).await.expect("disc ok");

        // Receiver still succeeds via LAN even when MTA receiver returns unsupported error
        let dir = tempfile::tempdir().expect("tempdir");
        let (rx_ev_tx, _rx_ev_rx) = mpsc::unbounded_channel();
        let rx_handle = composite
            .start_receiver(
                ReceiverConfig {
                    local_device_name: "Host".to_owned(),
                    prefer_5ghz: true,
                    save_dir: dir.path().to_path_buf(),
                    auto_accept: true,
                },
                rx_ev_tx,
            )
            .await
            .expect("rx ok");
        assert!(lan.bound_port() > 0);

        // Protocol routing check: Mta peer goes to FailingMta (which returns Ok default)
        let mta_peer = LivePeer {
            key: "ble:11".to_owned(),
            name: "Phone".to_owned(),
            brand: OemBrand::Xiaomi,
            brand_id: Some(31),
            protocol: ProtocolKind::Mta,
            ble_address: Some(11),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: Some(-40),
            seen_at: Instant::now(),
        };
        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        assert!(
            composite
                .send_files(
                    "Host".to_owned(),
                    mta_peer,
                    Vec::new(),
                    true,
                    TransferCancelToken::new(),
                    ev_tx,
                )
                .await
                .is_ok()
        );

        drop(rx_handle);
        drop(disc);
        let _ = MockMtaAdapter::demo_peers(Instant::now());
    }
}
