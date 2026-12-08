//! OPPO / OnePlus / realme OShare (`0x3333` / `0x3334` BLE discovery + concurrent P2P-MAC send) adapter.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use tracing::debug;
use zenshare_mta::oppo_oshare::OppoOShareAccumulator;
use zenshare_mta::{OemBrand, ProtocolKind};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken,
    TransferError, TransferEvent, TransferOutcomeInfo,
};
use crate::ble_bus::{BleAdvFrame, BleRadioBus};
use crate::mta_windows::{probe_windows_radios, run_send_generic_mta};

pub(crate) fn decode_oshare_peer(
    frame: &BleAdvFrame,
    accumulator: &mut OppoOShareAccumulator,
    seen_peers: &mut HashMap<String, (String, u64)>,
) -> Option<LivePeer> {
    let parsed_pairs = frame.parsed_service_data_16();
    let sighting = accumulator.ingest(
        frame.ble_address,
        frame.rssi,
        &parsed_pairs,
        frame.received_at,
    )?;

    let key = format!("oshare:{}", sighting.device_id.to_ascii_lowercase());
    let signature = (sighting.name.clone(), sighting.ble_address);
    if seen_peers.get(&key) != Some(&signature) {
        seen_peers.insert(key.clone(), signature);
        debug!(
            %key,
            name = %sighting.name,
            device_id = %sighting.device_id,
            tag = %sighting.tag,
            capability = %sighting.capability_suffix,
            rssi = sighting.rssi,
            "[SCAN] Discovered OShare peer"
        );
    }

    Some(LivePeer {
        key,
        name: sighting.name,
        brand: OemBrand::Oppo,
        brand_id: Some(10),
        protocol: ProtocolKind::OppoOShare,
        ble_address: Some(sighting.ble_address),
        lan_address: None,
        xiaomi_device_id: None,
        supports_5ghz: sighting.supports_5ghz,
        rssi: Some(sighting.rssi),
        seen_at: frame.received_at,
    })
}

/// Windows adapter for OPPO OShare (`0x3333` / `0x3334` BLE discovery paired with OPLUS concurrent P2P-MAC transfer).
#[derive(Debug)]
pub struct OppoOShareAdapter {
    ble_bus: Arc<BleRadioBus>,
}

impl Default for OppoOShareAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl OppoOShareAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::with_ble_bus(BleRadioBus::windows_shared())
    }

    #[must_use]
    pub const fn with_ble_bus(ble_bus: Arc<BleRadioBus>) -> Self {
        Self { ble_bus }
    }
}

impl ProtocolAdapter for OppoOShareAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::OppoOShare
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
                let mut accumulator = OppoOShareAccumulator::new();
                let mut seen_peers: HashMap<String, (String, u64)> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        maybe_frame = sub.recv() => {
                            let Some(frame) = maybe_frame else { break };
                            if let Some(peer) = decode_oshare_peer(&frame, &mut accumulator, &mut seen_peers)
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
        Box::pin(run_send_generic_mta(
            local_device_name,
            peer,
            paths,
            cancel,
            events_tx,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;
    use zenshare_mta::xiaomi_mishare::MISHARE_COMPANY_ID;

    fn make_mta_oppo_frames(now: Instant) -> (BleAdvFrame, BleAdvFrame) {
        let mut s1 = vec![0x0A, 0x01];
        s1.extend_from_slice(b"X5uP0x");
        let mut s2 = vec![0x03, 0x07];
        s2.extend_from_slice(&[
            0x77, 0x4b, 0x72, 0x5a, 0x30, 0x30, 0x78, 0x78, 0x78, 0x78, b'O', b'P', b'P', b'O',
            b' ', b'R', b'1', b'5', 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        let base = |secs| BleAdvFrame {
            ble_address: 0x5d08_1e5b_b434,
            rssi: -62,
            local_name: None,
            service_uuids: Vec::new(),
            service_data_16_raw: secs,
            manufacturer_sections: Vec::new(),
            received_at: now,
        };
        (base(vec![s1]), base(vec![s2]))
    }

    fn make_oshare_oppo_frames(now: Instant) -> (BleAdvFrame, BleAdvFrame) {
        let mut s_name = vec![0x34, 0x33];
        s_name.extend_from_slice(b"OPPO R15");
        let mut s_meta = vec![0x33, 0x33];
        s_meta.extend_from_slice(b"X5uP0xwKrZ00-r-1-0-4-9");
        let base = |secs| BleAdvFrame {
            ble_address: 0x6042_8686_8c55,
            rssi: -59,
            local_name: None,
            service_uuids: Vec::new(),
            service_data_16_raw: secs,
            manufacturer_sections: Vec::new(),
            received_at: now,
        };
        (base(vec![s_name]), base(vec![s_meta]))
    }

    fn make_mi10s_frame(now: Instant) -> BleAdvFrame {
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
            received_at: now,
        }
    }

    #[tokio::test]
    async fn three_ble_adapters_share_one_bus_and_decode_mta_oshare_and_mishare() {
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
            Arc::new(
                crate::xiaomi_mishare_send::XiaomiMiShareAdapter::with_ble_bus(Arc::clone(&bus)),
            ),
            Arc::new(OppoOShareAdapter::with_ble_bus(Arc::clone(&bus))),
        ]);

        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel();
        let disc = composite
            .start_discovery(peer_tx)
            .await
            .expect("composite discovery starts");
        assert_eq!(starts.load(Ordering::Acquire), 1);
        assert_eq!(bus.subscriber_count(), 3);

        let now = Instant::now();
        let raw_tx = injector_slot
            .lock()
            .expect("lock")
            .clone()
            .expect("injector");
        let (mta1, mta2) = make_mta_oppo_frames(now);
        let (osh1, osh2) = make_oshare_oppo_frames(now);
        raw_tx.send(mta1).expect("mta1");
        raw_tx.send(mta2).expect("mta2");
        raw_tx.send(osh1).expect("osh1");
        raw_tx.send(osh2).expect("osh2");
        raw_tx.send(make_mi10s_frame(now)).expect("mi10s");

        let mut peers = Vec::with_capacity(3);
        for _ in 0..3 {
            peers.push(
                tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
                    .await
                    .expect("peer timeout")
                    .expect("peer closed"),
            );
        }

        assert!(
            peers
                .iter()
                .any(|p| p.protocol == ProtocolKind::Mta && p.name == "OPPO R15")
        );
        assert!(peers.iter().any(|p| {
            p.protocol == ProtocolKind::OppoOShare
                && p.key == "oshare:x5up0x"
                && p.name == "OPPO R15"
        }));
        assert!(
            peers
                .iter()
                .any(|p| { p.protocol == ProtocolKind::XiaomiMiShare && p.key == "mishare:dab7" })
        );

        drop(disc);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!bus.is_running());
        assert_eq!(bus.subscriber_count(), 0);
    }
}
