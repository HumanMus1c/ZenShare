//! Composite adapter multiplexing protocol adapters (MTA, OEM enhancements, same-LAN LocalSend v2).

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

/// Combines multiple protocol adapters (MTA baseline, OEM-specific adapters, LAN direct transfer)
/// and dynamically dispatches `send_files` by `peer.protocol`.
pub struct CompositeAdapter {
    adapters: Vec<Arc<dyn ProtocolAdapter>>,
}

impl CompositeAdapter {
    /// Construct a composite adapter from an ordered list of protocol adapters.
    ///
    /// If multiple entries report the same [`ProtocolKind`], the later entry replaces the earlier one.
    #[must_use]
    pub fn from_adapters(adapters: Vec<Arc<dyn ProtocolAdapter>>) -> Self {
        let mut out = Self {
            adapters: Vec::with_capacity(adapters.len()),
        };
        for adapter in adapters {
            out = out.with_adapter(adapter);
        }
        out
    }

    /// Register or replace the adapter handling `adapter.kind()`.
    #[must_use]
    pub fn with_adapter(mut self, adapter: Arc<dyn ProtocolAdapter>) -> Self {
        let kind = adapter.kind();
        if let Some(slot) = self.adapters.iter_mut().find(|a| a.kind() == kind) {
            *slot = adapter;
        } else {
            self.adapters.push(adapter);
        }
        self
    }

    #[must_use]
    pub fn new(mta: Arc<dyn ProtocolAdapter>, lan: Arc<dyn ProtocolAdapter>) -> Self {
        Self::from_adapters(vec![mta, lan])
    }

    #[must_use]
    pub fn registered_kinds(&self) -> Vec<ProtocolKind> {
        self.adapters.iter().map(|a| a.kind()).collect()
    }

    fn primary_radio_adapter(&self) -> Option<&Arc<dyn ProtocolAdapter>> {
        self.adapters
            .iter()
            .find(|a| a.kind() == ProtocolKind::Mta)
            .or_else(|| self.adapters.first())
    }
}

const fn protocol_label(kind: ProtocolKind) -> &'static str {
    match kind {
        ProtocolKind::Mta => "mta",
        ProtocolKind::LanDirect => "lan",
        ProtocolKind::NearbyShare => "nearby",
        ProtocolKind::HuaweiShare => "huawei",
        ProtocolKind::XiaomiMiShare => "mishare",
        ProtocolKind::OppoOShare => "oshare",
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
                        pin_code: offer.pin_code,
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
        if self.adapters.iter().any(|a| a.kind() == ProtocolKind::Mta) {
            ProtocolKind::Mta
        } else {
            self.adapters
                .first()
                .map_or(ProtocolKind::Mta, |a| a.kind())
        }
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        if let Some(adapter) = self.primary_radio_adapter() {
            adapter.probe_radios()
        } else {
            Box::pin(async { RadioCheck::default() })
        }
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        let active: Vec<Arc<dyn ProtocolAdapter>> = self
            .adapters
            .iter()
            .filter(|a| a.supports_discovery())
            .cloned()
            .collect();
        Box::pin(async move {
            if active.is_empty() {
                return Err("未注册任何支持扫描的传输协议适配器".to_owned());
            }

            let mut tasks = Vec::with_capacity(active.len());
            for adapter in active {
                let kind = adapter.kind();
                let tx = peer_tx.clone();
                tasks.push(tokio::spawn(async move {
                    let res = adapter.start_discovery(tx).await;
                    (kind, res)
                }));
            }

            let mut handles = Vec::new();
            let mut errors = Vec::new();
            for task in tasks {
                match task.await {
                    Ok((_kind, Ok(handle))) => handles.push(handle),
                    Ok((kind, Err(err))) => {
                        warn!(protocol = ?kind, error = %err, "[COMPOSITE] Child discovery unavailable");
                        errors.push(format!("{}: {err}", protocol_label(kind)));
                    }
                    Err(join_err) => {
                        errors.push(format!("task join error: {join_err}"));
                    }
                }
            }

            if handles.is_empty() {
                return Err(format!("所有传输扫描均启动失败 ({})", errors.join("; ")));
            }

            let (stop_tx, stop_rx) = oneshot::channel();
            tokio::spawn(async move {
                let _ = stop_rx.await;
                drop(handles);
            });
            Ok(DiscoveryHandle::new(stop_tx))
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
        if let Some(adapter) = self.adapters.iter().find(|a| a.kind() == peer.protocol) {
            adapter.send_files(
                local_device_name,
                peer,
                paths,
                prefer_5ghz,
                cancel,
                events_tx,
            )
        } else {
            let protocol = peer.protocol;
            Box::pin(async move {
                Err(TransferError::Server(format!(
                    "未注册传输协议适配器: {protocol:?}"
                )))
            })
        }
    }

    fn prewarm_peer(&self, peer: LivePeer) -> BoxFuture<'_, ()> {
        if let Some(adapter) = self.adapters.iter().find(|a| a.kind() == peer.protocol) {
            adapter.prewarm_peer(peer)
        } else {
            Box::pin(async {})
        }
    }

    fn cancel_prewarm(&self, peer_key: Option<String>) -> BoxFuture<'_, ()> {
        let adapters = self.adapters.clone();
        Box::pin(async move {
            for adapter in adapters {
                adapter.cancel_prewarm(peer_key.clone()).await;
            }
        })
    }

    fn start_receiver(
        &self,
        config: ReceiverConfig,
        events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        let active: Vec<Arc<dyn ProtocolAdapter>> = self
            .adapters
            .iter()
            .filter(|a| a.supports_receive())
            .cloned()
            .collect();
        Box::pin(async move {
            if active.is_empty() {
                return Err("未注册任何支持接收的传输协议适配器".to_owned());
            }

            let mut tasks = Vec::with_capacity(active.len());
            for adapter in active {
                let kind = adapter.kind();
                let cfg = config.clone();
                tasks.push(tokio::spawn(async move {
                    let (tx, rx) = mpsc::unbounded_channel();
                    let res = adapter.start_receiver(cfg, tx).await;
                    (kind, rx, res)
                }));
            }

            let next_id = Arc::new(AtomicU64::new(1));
            let mut handles = Vec::new();
            let mut forwarders = Vec::new();
            let mut errors = Vec::new();

            for task in tasks {
                match task.await {
                    Ok((kind, rx, Ok(handle))) => {
                        forwarders.push(spawn_receiver_forwarder(
                            protocol_label(kind),
                            rx,
                            events_tx.clone(),
                            Arc::clone(&next_id),
                        ));
                        handles.push(handle);
                    }
                    Ok((kind, _rx, Err(err))) => {
                        warn!(protocol = ?kind, error = %err, "[COMPOSITE] Child receiver unavailable");
                        errors.push(format!("{}: {err}", protocol_label(kind)));
                    }
                    Err(join_err) => {
                        errors.push(format!("task join error: {join_err}"));
                    }
                }
            }

            if handles.is_empty() {
                return Err(format!("所有传输接收端均启动失败 ({})", errors.join("; ")));
            }

            let (stop_tx, stop_rx) = oneshot::channel();
            tokio::spawn(async move {
                let _ = stop_rx.await;
                drop(handles);
                for t in forwarders {
                    t.abort();
                }
            });
            Ok(ReceiverHandle::new(stop_tx))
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

    struct RecordingAdapter {
        kind: ProtocolKind,
        discoverable: bool,
        receivable: bool,
        fail_discovery: bool,
        send_calls: Arc<std::sync::atomic::AtomicUsize>,
        prewarm_calls: Arc<std::sync::atomic::AtomicUsize>,
        cancel_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ProtocolAdapter for RecordingAdapter {
        fn kind(&self) -> ProtocolKind {
            self.kind
        }
        fn supports_discovery(&self) -> bool {
            self.discoverable
        }
        fn supports_receive(&self) -> bool {
            self.receivable
        }
        fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
            Box::pin(async { RadioCheck::default() })
        }
        fn start_discovery(
            &self,
            _tx: mpsc::UnboundedSender<LivePeer>,
        ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
            let fail = self.fail_discovery;
            Box::pin(async move {
                if fail {
                    Err("active adapter failed".to_owned())
                } else {
                    let (stop_tx, _stop_rx) = oneshot::channel();
                    Ok(DiscoveryHandle::new(stop_tx))
                }
            })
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
            self.send_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async {
                Ok(TransferOutcomeInfo {
                    bytes_sent: 42,
                    peer_p2p_mac: None,
                })
            })
        }
        fn prewarm_peer(&self, _peer: LivePeer) -> BoxFuture<'_, ()> {
            self.prewarm_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async {})
        }
        fn cancel_prewarm(&self, _peer_key: Option<String>) -> BoxFuture<'_, ()> {
            self.cancel_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async {})
        }
    }

    fn test_peer(protocol: ProtocolKind) -> LivePeer {
        LivePeer {
            key: "k".to_owned(),
            name: "Phone".to_owned(),
            brand: OemBrand::Xiaomi,
            brand_id: Some(31),
            protocol,
            ble_address: Some(11),
            lan_address: None,
            xiaomi_device_id: Some(0x1234),
            supports_5ghz: true,
            rssi: Some(-40),
            seen_at: Instant::now(),
        }
    }

    #[tokio::test]
    async fn composite_registry_routes_oem_adapters_and_skips_inactive_stubs() {
        use std::sync::atomic::AtomicUsize;

        let mta_calls = Arc::new(AtomicUsize::new(0));
        let mishare_calls = Arc::new(AtomicUsize::new(0));
        let mishare_calls_replaced = Arc::new(AtomicUsize::new(0));
        let mta_prewarm = Arc::new(AtomicUsize::new(0));
        let mishare_prewarm = Arc::new(AtomicUsize::new(0));
        let mta_cancel = Arc::new(AtomicUsize::new(0));
        let mishare_cancel = Arc::new(AtomicUsize::new(0));

        let composite = CompositeAdapter::from_adapters(vec![
            Arc::new(RecordingAdapter {
                kind: ProtocolKind::Mta,
                discoverable: true,
                receivable: false,
                fail_discovery: true,
                send_calls: Arc::clone(&mta_calls),
                prewarm_calls: Arc::clone(&mta_prewarm),
                cancel_calls: Arc::clone(&mta_cancel),
            }),
            Arc::new(RecordingAdapter {
                kind: ProtocolKind::XiaomiMiShare,
                discoverable: false,
                receivable: false,
                fail_discovery: false,
                send_calls: Arc::clone(&mishare_calls),
                prewarm_calls: Arc::new(AtomicUsize::new(0)),
                cancel_calls: Arc::new(AtomicUsize::new(0)),
            }),
            Arc::new(crate::extensions::HuaweiShareStubAdapter),
        ])
        .with_adapter(Arc::new(RecordingAdapter {
            kind: ProtocolKind::XiaomiMiShare,
            discoverable: false,
            receivable: false,
            fail_discovery: false,
            send_calls: Arc::clone(&mishare_calls_replaced),
            prewarm_calls: Arc::clone(&mishare_prewarm),
            cancel_calls: Arc::clone(&mishare_cancel),
        }));

        assert_eq!(
            composite.registered_kinds(),
            vec![
                ProtocolKind::Mta,
                ProtocolKind::XiaomiMiShare,
                ProtocolKind::HuaweiShare
            ]
        );

        // Stub adapters (`supports_discovery() == false`) must NOT mask failure of active adapters.
        let (peer_tx, _peer_rx) = mpsc::unbounded_channel();
        assert!(composite.start_discovery(peer_tx).await.is_err());

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let out = composite
            .send_files(
                "Host".to_owned(),
                test_peer(ProtocolKind::XiaomiMiShare),
                Vec::new(),
                true,
                TransferCancelToken::new(),
                ev_tx.clone(),
            )
            .await
            .expect("xiaomi mishare routed");
        assert_eq!(out.bytes_sent, 42);
        assert_eq!(mishare_calls.load(Ordering::Acquire), 0);
        assert_eq!(mishare_calls_replaced.load(Ordering::Acquire), 1);
        assert_eq!(mta_calls.load(Ordering::Acquire), 0);

        let huawei_err = composite
            .send_files(
                "Host".to_owned(),
                test_peer(ProtocolKind::HuaweiShare),
                Vec::new(),
                true,
                TransferCancelToken::new(),
                ev_tx.clone(),
            )
            .await
            .expect_err("huawei stub fails");
        assert!(matches!(huawei_err, TransferError::Server(_)));

        let unregistered_err = composite
            .send_files(
                "Host".to_owned(),
                test_peer(ProtocolKind::OppoOShare),
                Vec::new(),
                true,
                TransferCancelToken::new(),
                ev_tx,
            )
            .await
            .expect_err("oppo oshare unregistered");
        assert!(
            matches!(unregistered_err, TransferError::Server(msg) if msg.contains("OppoOShare"))
        );

        composite
            .prewarm_peer(test_peer(ProtocolKind::XiaomiMiShare))
            .await;
        assert_eq!(mishare_prewarm.load(Ordering::Acquire), 1);
        assert_eq!(mta_prewarm.load(Ordering::Acquire), 0);

        composite.cancel_prewarm(None).await;
        assert_eq!(mishare_cancel.load(Ordering::Acquire), 1);
        assert_eq!(mta_cancel.load(Ordering::Acquire), 1);
    }
}
