//! Pure fusion of live BLE/LAN sightings and persistent remembered devices.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use zenshare_mta::PeerPresence;
use zenshare_transport::LivePeer;

use crate::device_memory::RememberedDeviceStore;
use crate::model::PeerRecord;

/// Merge currently live sightings with remembered devices into a deterministic sorted list.
///
/// Sort order:
/// 1. Online & Pinned
/// 2. Online & Remembered
/// 3. Online (fresh sighting)
/// 4. Offline & Pinned
/// 5. Offline & Remembered
#[must_use]
pub fn merge_peers<S: std::hash::BuildHasher>(
    live: &HashMap<String, LivePeer, S>,
    remembered: &RememberedDeviceStore,
    now_instant: Instant,
    now_unix: u64,
    stale_after: Duration,
) -> Vec<PeerRecord> {
    let mut records = Vec::new();

    for (logical_key, peer) in live {
        if now_instant.saturating_duration_since(peer.seen_at) > stale_after {
            continue;
        }
        let mem = remembered.get(logical_key);
        records.push(PeerRecord {
            key: logical_key.clone(),
            name: peer.name.clone(),
            alias: mem.and_then(|m| m.alias.clone()),
            brand: peer.brand,
            brand_id: peer.brand_id,
            protocol: peer.protocol,
            lan_address: peer.lan_address.clone(),
            presence: PeerPresence::Online,
            supports_5ghz: peer.supports_5ghz,
            rssi: peer.rssi,
            pinned: mem.is_some_and(|m| m.pinned),
            remembered: mem.is_some(),
            last_seen_unix: now_unix,
            last_transfer_unix: mem.and_then(|m| m.last_transfer_unix),
            transfer_count: mem.map_or(0, |m| m.transfer_count),
        });
    }

    for mem in remembered.iter() {
        let is_live = live
            .get(&mem.key)
            .is_some_and(|p| now_instant.saturating_duration_since(p.seen_at) <= stale_after);
        if is_live {
            continue;
        }
        records.push(PeerRecord {
            key: mem.key.clone(),
            name: mem.display_name.clone(),
            alias: mem.alias.clone(),
            brand: mem.brand,
            brand_id: None,
            protocol: mem.protocol,
            lan_address: None,
            presence: PeerPresence::Offline,
            supports_5ghz: mem.supports_5ghz,
            rssi: None,
            pinned: mem.pinned,
            remembered: true,
            last_seen_unix: mem.last_seen_unix,
            last_transfer_unix: mem.last_transfer_unix,
            transfer_count: mem.transfer_count,
        });
    }

    records.sort_by(|a, b| {
        sort_rank(a)
            .cmp(&sort_rank(b))
            .then_with(|| b.last_transfer_unix.cmp(&a.last_transfer_unix))
            .then_with(|| b.last_seen_unix.cmp(&a.last_seen_unix))
            .then_with(|| a.display_name().cmp(b.display_name()))
    });

    records
}

const fn sort_rank(peer: &PeerRecord) -> u8 {
    match (peer.presence, peer.pinned, peer.remembered) {
        (PeerPresence::Online, true, _) => 0,
        (PeerPresence::Online, false, true) => 1,
        (PeerPresence::Online, false, false) => 2,
        (PeerPresence::Offline, true, _) => 3,
        (PeerPresence::Offline, false, _) => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zenshare_mta::{OemBrand, ProtocolKind};

    #[test]
    fn sorts_pinned_online_first_and_keeps_offline_remembered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = RememberedDeviceStore::load_or_default_at(dir.path().join("devices.toml"))
            .expect("store");
        store.record_transfer(
            "ble:01",
            "Offline Pin",
            OemBrand::Oppo,
            ProtocolKind::Mta,
            Some(1),
            None,
            true,
            100,
        );
        store.set_alias_and_pin("ble:01", None, true);
        store.record_transfer(
            "ble:02",
            "Online Remembered",
            OemBrand::Xiaomi,
            ProtocolKind::Mta,
            Some(2),
            None,
            true,
            200,
        );

        let now = Instant::now();
        let mut live = HashMap::new();
        live.insert(
            "ble:02".to_owned(),
            LivePeer {
                key: "ble:02".to_owned(),
                name: "Online Remembered".to_owned(),
                brand: OemBrand::Xiaomi,
                brand_id: Some(31),
                protocol: ProtocolKind::Mta,
                ble_address: Some(2),
                lan_address: None,
                xiaomi_device_id: None,
                supports_5ghz: true,
                rssi: Some(-50),
                seen_at: now,
            },
        );
        live.insert(
            "ble:03".to_owned(),
            LivePeer {
                key: "ble:03".to_owned(),
                name: "Online Guest".to_owned(),
                brand: OemBrand::Vivo,
                brand_id: Some(21),
                protocol: ProtocolKind::Mta,
                ble_address: Some(3),
                lan_address: None,
                xiaomi_device_id: None,
                supports_5ghz: false,
                rssi: Some(-60),
                seen_at: now,
            },
        );

        let merged = merge_peers(&live, &store, now, 300, Duration::from_secs(15));
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].key, "ble:02");
        assert_eq!(merged[1].key, "ble:03");
        assert_eq!(merged[2].key, "ble:01");
        assert_eq!(merged[2].presence, PeerPresence::Offline);
    }
}
