//! Remembered peer devices persisted in `devices.toml`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};
use zenshare_mta::{OemBrand, ProtocolKind};

use crate::config::atomic_write_text;
use crate::device_identity::{
    BrandFamily, extract_lan_fingerprint, extract_oshare_device_id, names_compatible,
    prefer_better_display_name, prefer_more_specific_brand,
};
use crate::paths::{self, PathsError};

const SIGHTING_SAVE_INTERVAL_SECS: u64 = 60;

/// Live peer attributes fed into [`RememberedDeviceStore`] for resolution and updates.
#[derive(Debug, Clone, Copy)]
pub struct PeerIdentityObservation<'a> {
    pub transport_key: &'a str,
    pub display_name: &'a str,
    pub brand: OemBrand,
    pub protocol: ProtocolKind,
    pub ble_address: Option<u64>,
    pub xiaomi_device_id: Option<u16>,
    pub supports_5ghz: bool,
}

/// A previously seen or pinned MTA/LAN device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedDevice {
    /// Stable logical device key (e.g. `"dev:..."`, `"lan:<fingerprint>"`, `"oshare:<id>"`).
    pub key: String,
    /// Name broadcast by the device.
    pub display_name: String,
    /// Optional user-assigned friendly alias.
    pub alias: Option<String>,
    /// Detected OEM brand.
    pub brand: OemBrand,
    /// Preferred transport protocol (`Mta`, `XiaomiMiShare`, `OppoOShare`, or `LanDirect`).
    #[serde(default)]
    pub protocol: ProtocolKind,
    /// Persistent LocalSend v2 TLS certificate SHA-256 fingerprint (strong anchor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_fingerprint: Option<String>,
    /// OPPO/OPLUS OShare 6-character device identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oshare_device_id: Option<String>,
    /// Most recent Xiaomi 0x038F 16-bit device ID (ephemeral across toggles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xiaomi_device_id: Option<u16>,
    /// Historical broadcast names observed for this logical device across protocols.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub observed_names: BTreeSet<String>,
    /// Protocols this device has been seen advertising.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub known_protocols: BTreeSet<ProtocolKind>,
    /// Raw 48-bit Bluetooth address when discovered over BLE.
    pub ble_address: Option<u64>,
    /// Last known Wi-Fi Direct P2P MAC address if observed from GATT `DeviceInfo`.
    pub p2p_mac: Option<String>,
    /// Whether the peer advertised 5 GHz Wi-Fi Direct support.
    pub supports_5ghz: bool,
    /// Pinned devices sort to the top and remain visible even when offline.
    pub pinned: bool,
    /// Last seen timestamp in Unix seconds.
    pub last_seen_unix: u64,
    /// Last successful transfer timestamp in Unix seconds.
    pub last_transfer_unix: Option<u64>,
    /// Total completed transfers to this device.
    pub transfer_count: u32,
}

impl RememberedDevice {
    /// Name shown in UI: user alias if non-empty, otherwise broadcast display name.
    #[must_use]
    pub fn effective_name(&self) -> &str {
        self.alias
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.display_name)
    }

    fn backfill_indices(&mut self) {
        if self.lan_fingerprint.is_none()
            && let Some(fp) = extract_lan_fingerprint(&self.key)
        {
            self.lan_fingerprint = Some(fp.to_owned());
        }
        if self.oshare_device_id.is_none()
            && let Some(id) = extract_oshare_device_id(&self.key)
        {
            self.oshare_device_id = Some(id.to_owned());
        }
        let trimmed = self.display_name.trim();
        if !trimmed.is_empty() {
            self.observed_names.insert(trimmed.to_owned());
        }
        self.known_protocols.insert(self.protocol);
    }

    fn matches_observation_by_name(&self, obs: &PeerIdentityObservation<'_>) -> bool {
        let self_family = BrandFamily::from_brand_and_name(self.brand, &self.display_name);
        let obs_family = BrandFamily::from_brand_and_name(obs.brand, obs.display_name);
        if !self_family.is_compatible(obs_family) {
            return false;
        }
        if names_compatible(
            &self.display_name,
            Some(self.protocol),
            obs.display_name,
            Some(obs.protocol),
        ) {
            return true;
        }
        self.observed_names.iter().any(|hist| {
            if names_compatible(
                hist,
                Some(self.protocol),
                obs.display_name,
                Some(obs.protocol),
            ) {
                return true;
            }
            self.known_protocols.iter().any(|&proto| {
                names_compatible(hist, Some(proto), obs.display_name, Some(obs.protocol))
            })
        })
    }

    fn can_compact_with(&self, other: &Self, both_have_persisted_lan_fp: bool) -> bool {
        if both_have_persisted_lan_fp
            && let (Some(a), Some(b)) = (&self.lan_fingerprint, &other.lan_fingerprint)
        {
            return a == b;
        }
        if let (Some(a), Some(b)) = (&self.lan_fingerprint, &other.lan_fingerprint)
            && a == b
        {
            return true;
        }
        if let (Some(a), Some(b)) = (&self.oshare_device_id, &other.oshare_device_id) {
            return a == b;
        }
        let a_family = BrandFamily::from_brand_and_name(self.brand, &self.display_name);
        let b_family = BrandFamily::from_brand_and_name(other.brand, &other.display_name);
        if !a_family.is_compatible(b_family) {
            return false;
        }
        for name_a in self
            .observed_names
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(self.display_name.as_str()))
        {
            for name_b in other
                .observed_names
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(other.display_name.as_str()))
            {
                if names_compatible(name_a, Some(self.protocol), name_b, Some(other.protocol)) {
                    return true;
                }
                for &pa in &self.known_protocols {
                    for &pb in &other.known_protocols {
                        if names_compatible(name_a, Some(pa), name_b, Some(pb)) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn merge_duplicate_from(&mut self, mut dup: Self) {
        let dup_is_fresher = dup.last_seen_unix >= self.last_seen_unix;
        self.display_name = prefer_better_display_name(&self.display_name, &dup.display_name);
        let self_has_alias = self
            .alias
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !self_has_alias
            && dup
                .alias
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
        {
            self.alias = dup.alias.take();
        }
        self.brand = prefer_more_specific_brand(self.brand, dup.brand);
        if protocol_rank(dup.protocol) > protocol_rank(self.protocol) {
            self.protocol = dup.protocol;
        }
        if dup_is_fresher {
            if dup.lan_fingerprint.is_some() {
                self.lan_fingerprint = dup.lan_fingerprint.take();
            }
            if dup.oshare_device_id.is_some() {
                self.oshare_device_id = dup.oshare_device_id.take();
            }
            if dup.xiaomi_device_id.is_some() {
                self.xiaomi_device_id = dup.xiaomi_device_id;
            }
            if dup.ble_address.is_some() {
                self.ble_address = dup.ble_address;
            }
            if dup.p2p_mac.is_some() {
                self.p2p_mac = dup.p2p_mac.take();
            }
        } else {
            if self.lan_fingerprint.is_none() {
                self.lan_fingerprint = dup.lan_fingerprint.take();
            }
            if self.oshare_device_id.is_none() {
                self.oshare_device_id = dup.oshare_device_id.take();
            }
            if self.xiaomi_device_id.is_none() {
                self.xiaomi_device_id = dup.xiaomi_device_id;
            }
            if self.ble_address.is_none() {
                self.ble_address = dup.ble_address;
            }
            if self.p2p_mac.is_none() {
                self.p2p_mac = dup.p2p_mac.take();
            }
        }
        self.observed_names.extend(dup.observed_names);
        self.known_protocols.extend(dup.known_protocols);
        self.supports_5ghz |= dup.supports_5ghz;
        self.pinned |= dup.pinned;
        self.last_seen_unix = self.last_seen_unix.max(dup.last_seen_unix);
        self.last_transfer_unix = match (self.last_transfer_unix, dup.last_transfer_unix) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        self.transfer_count = self.transfer_count.saturating_add(dup.transfer_count);
    }
}

const fn protocol_rank(protocol: ProtocolKind) -> u8 {
    match protocol {
        ProtocolKind::LanDirect | ProtocolKind::NearbyShare => 4,
        ProtocolKind::XiaomiMiShare | ProtocolKind::OppoOShare => 3,
        ProtocolKind::Mta | ProtocolKind::HuaweiShare => 1,
    }
}

fn compact_duplicates(
    mut devices: Vec<RememberedDevice>,
) -> (BTreeMap<String, RememberedDevice>, bool) {
    let original_len = devices.len();
    let mut tagged: Vec<(RememberedDevice, bool)> = devices
        .drain(..)
        .map(|mut dev| {
            let had_persisted_lan_fp = dev.lan_fingerprint.is_some();
            dev.backfill_indices();
            (dev, had_persisted_lan_fp)
        })
        .collect();
    tagged.sort_by(|(a, _), (b, _)| {
        (!a.pinned)
            .cmp(&(!b.pinned))
            .then_with(|| Reverse(a.transfer_count).cmp(&Reverse(b.transfer_count)))
            .then_with(|| Reverse(a.last_seen_unix).cmp(&Reverse(b.last_seen_unix)))
            .then_with(|| a.key.cmp(&b.key))
    });

    let mut survivors: Vec<(RememberedDevice, bool)> = Vec::with_capacity(tagged.len());
    for (dev, dev_persisted_fp) in tagged {
        if let Some((existing, existing_persisted_fp)) =
            survivors.iter_mut().find(|(s, s_persisted_fp)| {
                s.can_compact_with(&dev, *s_persisted_fp && dev_persisted_fp)
            })
        {
            existing.merge_duplicate_from(dev);
            *existing_persisted_fp = *existing_persisted_fp || dev_persisted_fp;
        } else {
            survivors.push((dev, dev_persisted_fp));
        }
    }
    let compacted = survivors.len() < original_len;
    let map = survivors
        .into_iter()
        .map(|(dev, _)| (dev.key.clone(), dev))
        .collect();
    (map, compacted)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreDoc {
    #[serde(default)]
    devices: Vec<RememberedDevice>,
}

/// Errors loading or persisting `devices.toml`.
#[derive(Debug, Error)]
pub enum DeviceMemoryError {
    #[error("could not resolve devices store path")]
    Paths(#[from] PathsError),
    #[error("failed reading devices store {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed parsing devices store {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("failed serializing devices store: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("failed writing devices store {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// In-memory + TOML-backed store of remembered devices.
#[derive(Debug, Clone)]
pub struct RememberedDeviceStore {
    path: PathBuf,
    entries: BTreeMap<String, RememberedDevice>,
    last_persisted_unix: HashMap<String, u64>,
}

impl RememberedDeviceStore {
    /// Load from the default XDG config path, or initialize empty.
    pub fn load_or_default() -> Result<Self, DeviceMemoryError> {
        Self::load_or_default_at(paths::devices_path()?)
    }

    /// Load from an explicit path, compacting any legacy duplicate records, or initialize empty.
    pub fn load_or_default_at(path: impl Into<PathBuf>) -> Result<Self, DeviceMemoryError> {
        let path = path.into();
        let (entries, compacted, raw_count) = match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let doc: StoreDoc =
                    toml::from_str(&raw).map_err(|source| DeviceMemoryError::Parse {
                        path: path.clone(),
                        source: Box::new(source),
                    })?;
                let raw_count = doc.devices.len();
                let (entries, compacted) = compact_duplicates(doc.devices);
                (entries, compacted, raw_count)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (BTreeMap::new(), false, 0),
            Err(source) => return Err(DeviceMemoryError::Read { path, source }),
        };

        let last_persisted_unix = entries
            .iter()
            .map(|(k, dev)| (k.clone(), dev.last_seen_unix))
            .collect();
        let store = Self {
            path,
            entries,
            last_persisted_unix,
        };
        if compacted {
            info!(
                before = raw_count,
                after = store.entries.len(),
                path = %store.path.display(),
                "[DEVICE] Compacted duplicate remembered device entries"
            );
            if let Err(err) = store.save() {
                warn!(
                    path = %store.path.display(),
                    error = %err,
                    "[DEVICE] Failed persisting compacted device memory"
                );
            }
        }
        Ok(store)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&RememberedDevice> {
        self.entries.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RememberedDevice> {
        self.entries.values()
    }

    /// Resolve a live observation to an existing remembered logical device key using
    /// strong cryptographic/protocol anchors first, then compatible brand + name matching.
    #[must_use]
    pub fn resolve_remembered_key<F>(
        &self,
        obs: &PeerIdentityObservation<'_>,
        mut is_excluded: F,
    ) -> Option<String>
    where
        F: FnMut(&str, &RememberedDevice) -> bool,
    {
        if let Some(dev) = self.entries.get(obs.transport_key)
            && !is_excluded(obs.transport_key, dev)
        {
            return Some(obs.transport_key.to_owned());
        }

        if let Some(lan_fp) = extract_lan_fingerprint(obs.transport_key)
            && let Some((key, _)) = self.entries.iter().find(|(k, dev)| {
                dev.lan_fingerprint.as_deref() == Some(lan_fp) && !is_excluded(k, dev)
            })
        {
            return Some(key.clone());
        }

        if let Some(oshare_id) = extract_oshare_device_id(obs.transport_key)
            && let Some((key, _)) = self.entries.iter().find(|(k, dev)| {
                dev.oshare_device_id.as_deref() == Some(oshare_id) && !is_excluded(k, dev)
            })
        {
            return Some(key.clone());
        }

        let obs_lan_fp = extract_lan_fingerprint(obs.transport_key);
        let obs_oshare_id = extract_oshare_device_id(obs.transport_key);
        self.entries
            .iter()
            .filter(|(k, dev)| {
                if is_excluded(k, dev) {
                    return false;
                }
                if let (Some(a), Some(b)) = (obs_lan_fp, dev.lan_fingerprint.as_deref())
                    && a != b
                {
                    return false;
                }
                if let (Some(a), Some(b)) = (obs_oshare_id, dev.oshare_device_id.as_deref())
                    && a != b
                {
                    return false;
                }
                dev.matches_observation_by_name(obs)
            })
            .max_by_key(|(k, dev)| {
                (
                    dev.pinned,
                    dev.transfer_count,
                    dev.last_seen_unix,
                    std::cmp::Reverse((*k).clone()),
                )
            })
            .map(|(k, _)| k.clone())
    }

    /// Record or update a live sighting for an already-remembered `logical_key`.
    ///
    /// Returns `true` only when metadata changed or `SIGHTING_SAVE_INTERVAL_SECS` elapsed
    /// since the last persisted sighting for this device.
    pub fn observe_peer(
        &mut self,
        logical_key: &str,
        obs: &PeerIdentityObservation<'_>,
        now_unix: u64,
    ) -> bool {
        let Some(existing) = self.entries.get_mut(logical_key) else {
            return false;
        };

        let obs_lan_fp = extract_lan_fingerprint(obs.transport_key);
        let obs_oshare_id = extract_oshare_device_id(obs.transport_key);
        let strong_anchor_match = (obs_lan_fp.is_some()
            && existing.lan_fingerprint.as_deref() == obs_lan_fp)
            || (obs_oshare_id.is_some() && existing.oshare_device_id.as_deref() == obs_oshare_id);

        let next_name = if strong_anchor_match
            && !names_compatible(
                &existing.display_name,
                Some(existing.protocol),
                obs.display_name,
                Some(obs.protocol),
            ) {
            obs.display_name.to_owned()
        } else {
            prefer_better_display_name(&existing.display_name, obs.display_name)
        };
        let next_brand = prefer_more_specific_brand(existing.brand, obs.brand);
        let next_protocol = if protocol_rank(obs.protocol) >= protocol_rank(existing.protocol) {
            obs.protocol
        } else {
            existing.protocol
        };
        let next_supports_5ghz = existing.supports_5ghz || obs.supports_5ghz;
        let next_ble = obs.ble_address.or(existing.ble_address);
        let next_xiaomi = obs.xiaomi_device_id.or(existing.xiaomi_device_id);
        let next_lan_fp = obs_lan_fp
            .map(str::to_owned)
            .or_else(|| existing.lan_fingerprint.clone());
        let next_oshare_id = obs_oshare_id
            .map(str::to_owned)
            .or_else(|| existing.oshare_device_id.clone());

        let trimmed_name = obs.display_name.trim();
        let added_name =
            !trimmed_name.is_empty() && !existing.observed_names.contains(trimmed_name);
        let added_proto = !existing.known_protocols.contains(&obs.protocol);

        let metadata_changed = existing.display_name != next_name
            || existing.brand != next_brand
            || existing.protocol != next_protocol
            || existing.ble_address != next_ble
            || existing.xiaomi_device_id != next_xiaomi
            || existing.lan_fingerprint != next_lan_fp
            || existing.oshare_device_id != next_oshare_id
            || existing.supports_5ghz != next_supports_5ghz
            || added_name
            || added_proto;

        existing.display_name = next_name;
        existing.brand = next_brand;
        existing.protocol = next_protocol;
        existing.ble_address = next_ble;
        existing.xiaomi_device_id = next_xiaomi;
        existing.lan_fingerprint = next_lan_fp;
        existing.oshare_device_id = next_oshare_id;
        existing.supports_5ghz = next_supports_5ghz;
        if !trimmed_name.is_empty() {
            existing.observed_names.insert(trimmed_name.to_owned());
        }
        existing.known_protocols.insert(obs.protocol);
        existing.last_seen_unix = existing.last_seen_unix.max(now_unix);

        let last_saved = self
            .last_persisted_unix
            .get(logical_key)
            .copied()
            .unwrap_or(0);
        let interval_elapsed = now_unix.saturating_sub(last_saved) >= SIGHTING_SAVE_INTERVAL_SECS;
        if metadata_changed || interval_elapsed {
            self.last_persisted_unix
                .insert(logical_key.to_owned(), now_unix);
            true
        } else {
            false
        }
    }

    /// Record or update a live sighting (only persists if pinned or already remembered;
    /// callers may also explicitly remember any discovered device).
    #[expect(
        clippy::too_many_arguments,
        reason = "tracks all live peer observation fields atomically"
    )]
    pub fn observe_sighting(
        &mut self,
        key: &str,
        display_name: &str,
        brand: OemBrand,
        protocol: ProtocolKind,
        ble_address: Option<u64>,
        supports_5ghz: bool,
        now_unix: u64,
    ) -> bool {
        let obs = PeerIdentityObservation {
            transport_key: key,
            display_name,
            brand,
            protocol,
            ble_address,
            xiaomi_device_id: None,
            supports_5ghz,
        };
        self.observe_peer(key, &obs, now_unix)
    }

    /// Remember or update a logical device using full [`PeerIdentityObservation`] metadata.
    pub fn upsert_peer(
        &mut self,
        logical_key: &str,
        obs: &PeerIdentityObservation<'_>,
        now_unix: u64,
    ) -> &mut RememberedDevice {
        if self.entries.contains_key(logical_key) {
            let _ = self.observe_peer(logical_key, obs, now_unix);
            self.last_persisted_unix
                .insert(logical_key.to_owned(), now_unix);
            return self
                .entries
                .get_mut(logical_key)
                .unwrap_or_else(|| unreachable!("checked contains_key"));
        }

        let mut observed_names = BTreeSet::new();
        let trimmed = obs.display_name.trim();
        if !trimmed.is_empty() {
            observed_names.insert(trimmed.to_owned());
        }
        let mut known_protocols = BTreeSet::new();
        known_protocols.insert(obs.protocol);

        self.last_persisted_unix
            .insert(logical_key.to_owned(), now_unix);
        self.entries
            .entry(logical_key.to_owned())
            .or_insert_with(|| RememberedDevice {
                key: logical_key.to_owned(),
                display_name: obs.display_name.to_owned(),
                alias: None,
                brand: obs.brand,
                protocol: obs.protocol,
                lan_fingerprint: extract_lan_fingerprint(obs.transport_key).map(str::to_owned),
                oshare_device_id: extract_oshare_device_id(obs.transport_key).map(str::to_owned),
                xiaomi_device_id: obs.xiaomi_device_id,
                observed_names,
                known_protocols,
                ble_address: obs.ble_address,
                p2p_mac: None,
                supports_5ghz: obs.supports_5ghz,
                pinned: false,
                last_seen_unix: now_unix,
                last_transfer_unix: None,
                transfer_count: 0,
            })
    }

    /// Remember a device (creates if absent, updates metadata if present).
    #[expect(
        clippy::too_many_arguments,
        reason = "upserts all remembered peer fields atomically"
    )]
    pub fn upsert(
        &mut self,
        key: &str,
        display_name: &str,
        brand: OemBrand,
        protocol: ProtocolKind,
        ble_address: Option<u64>,
        supports_5ghz: bool,
        now_unix: u64,
    ) -> &mut RememberedDevice {
        let obs = PeerIdentityObservation {
            transport_key: key,
            display_name,
            brand,
            protocol,
            ble_address,
            xiaomi_device_id: None,
            supports_5ghz,
        };
        self.upsert_peer(key, &obs, now_unix)
    }

    /// Record a completed transfer against a logical device key.
    pub fn record_peer_transfer(
        &mut self,
        logical_key: &str,
        obs: &PeerIdentityObservation<'_>,
        p2p_mac: Option<String>,
        now_unix: u64,
    ) {
        let entry = self.upsert_peer(logical_key, obs, now_unix);
        if p2p_mac.is_some() {
            entry.p2p_mac = p2p_mac;
        }
        entry.last_transfer_unix = Some(now_unix);
        entry.transfer_count = entry.transfer_count.saturating_add(1);
    }

    /// Record a completed transfer (auto-remembers the target device for future one-click send).
    #[expect(
        clippy::too_many_arguments,
        reason = "records all observed peer attributes atomically"
    )]
    pub fn record_transfer(
        &mut self,
        key: &str,
        display_name: &str,
        brand: OemBrand,
        protocol: ProtocolKind,
        ble_address: Option<u64>,
        p2p_mac: Option<String>,
        supports_5ghz: bool,
        now_unix: u64,
    ) {
        let obs = PeerIdentityObservation {
            transport_key: key,
            display_name,
            brand,
            protocol,
            ble_address,
            xiaomi_device_id: None,
            supports_5ghz,
        };
        self.record_peer_transfer(key, &obs, p2p_mac, now_unix);
    }

    /// Update alias and pinned state for a remembered device. Returns `false` if not found.
    pub fn set_alias_and_pin(&mut self, key: &str, alias: Option<String>, pinned: bool) -> bool {
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        entry.alias = alias.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        entry.pinned = pinned;
        true
    }

    /// Remove a device from remembered storage. Returns `true` if it existed.
    pub fn forget(&mut self, key: &str) -> bool {
        self.last_persisted_unix.remove(key);
        self.entries.remove(key).is_some()
    }

    /// Atomically persist all remembered devices to `devices.toml`.
    pub fn save(&self) -> Result<(), DeviceMemoryError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| DeviceMemoryError::Write {
                path: self.path.clone(),
                source,
            })?;
        }
        let doc = StoreDoc {
            devices: self.entries.values().cloned().collect(),
        };
        let body = toml::to_string_pretty(&doc)?;
        atomic_write_text(&self.path, &body).map_err(|source| DeviceMemoryError::Write {
            path: self.path.clone(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_pin_rename_and_forget_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("devices.toml");

        let mut store = RememberedDeviceStore::load_or_default_at(&path).expect("load");
        store.record_transfer(
            "ble:aa:bb:cc:dd:ee:ff",
            "Xiaomi 15 Pro",
            OemBrand::Xiaomi,
            ProtocolKind::Mta,
            Some(0xAABB_CCDD_EEFF),
            Some("02:11:22:33:44:55".to_owned()),
            true,
            1_700_000_000,
        );
        assert!(store.set_alias_and_pin("ble:aa:bb:cc:dd:ee:ff", Some("主力机".to_owned()), true));
        store.save().expect("save");

        let mut reloaded = RememberedDeviceStore::load_or_default_at(&path).expect("reload");
        let dev = reloaded.get("ble:aa:bb:cc:dd:ee:ff").expect("present");
        assert_eq!(dev.effective_name(), "主力机");
        assert!(dev.pinned);
        assert_eq!(dev.transfer_count, 1);

        assert!(reloaded.forget("ble:aa:bb:cc:dd:ee:ff"));
        assert!(reloaded.get("ble:aa:bb:cc:dd:ee:ff").is_none());
    }

    #[test]
    fn compacts_legacy_humanmusic_duplicates_on_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("devices.toml");
        let legacy_toml = r#"
[[devices]]
key = "ble:54:5f:69:54:0c:1d"
display_name = "Xiaomi 15 Pro P…"
brand = "GenericMta"
protocol = "Mta"
ble_address = 92768765742109
supports_5ghz = true
pinned = true
last_seen_unix = 1795931233
transfer_count = 0

[[devices]]
key = "mishare:e3a6"
display_name = "Xiaomi 15 Pr"
brand = "Xiaomi"
protocol = "XiaomiMiShare"
supports_5ghz = true
pinned = false
last_seen_unix = 1796400000
last_transfer_unix = 1796400000
transfer_count = 1

[[devices]]
key = "mishare:927a"
display_name = "Xiaomi 15 Pr"
brand = "Xiaomi"
protocol = "XiaomiMiShare"
supports_5ghz = true
pinned = false
last_seen_unix = 1796480000
last_transfer_unix = 1796480000
transfer_count = 2

[[devices]]
key = "lan:6deed6dfbd79d757579d28745f95fee582524bf83e6bb431050ef5186dffd27b"
display_name = "DESKTOP-38QH2UA (PC)"
brand = "GenericMta"
protocol = "LanDirect"
supports_5ghz = true
pinned = false
last_seen_unix = 1796401000
transfer_count = 0

[[devices]]
key = "lan:8252e15b18d1147549397946dcfff9536d0575d2123493998f879329c982d987"
display_name = "DESKTOP-38QH2UA (PC)"
brand = "GenericMta"
protocol = "LanDirect"
supports_5ghz = true
pinned = false
last_seen_unix = 1796402000
last_transfer_unix = 1796402000
transfer_count = 1
"#;
        std::fs::write(&path, legacy_toml).expect("write legacy");

        let store = RememberedDeviceStore::load_or_default_at(&path).expect("compact load");
        let all: Vec<_> = store.iter().collect();
        assert_eq!(all.len(), 2, "expected 2 logical devices, got {all:?}");

        let xiaomi = store.get("ble:54:5f:69:54:0c:1d").expect("pinned survivor");
        assert!(xiaomi.pinned);
        assert_eq!(xiaomi.brand, OemBrand::Xiaomi);
        assert_eq!(xiaomi.transfer_count, 3);
        assert_eq!(xiaomi.last_seen_unix, 1_796_480_000);
        assert_eq!(xiaomi.last_transfer_unix, Some(1_796_480_000));
        assert!(xiaomi.observed_names.contains("Xiaomi 15 Pro P…"));
        assert!(xiaomi.observed_names.contains("Xiaomi 15 Pr"));

        let desktop = store
            .get("lan:8252e15b18d1147549397946dcfff9536d0575d2123493998f879329c982d987")
            .expect("latest desktop survivor");
        assert_eq!(desktop.transfer_count, 1);

        // Reloading a second time is idempotent.
        let reloaded = RememberedDeviceStore::load_or_default_at(&path).expect("reload");
        assert_eq!(reloaded.iter().count(), 2);
    }

    #[test]
    fn preserves_distinct_persisted_lan_fingerprints_with_same_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("devices.toml");
        let mut store = RememberedDeviceStore::load_or_default_at(&path).expect("load");
        store.record_transfer(
            "lan:fp_pc_a",
            "Workstation",
            OemBrand::GenericMta,
            ProtocolKind::LanDirect,
            None,
            None,
            true,
            1_000,
        );
        store.record_transfer(
            "lan:fp_pc_b",
            "Workstation",
            OemBrand::GenericMta,
            ProtocolKind::LanDirect,
            None,
            None,
            true,
            1_010,
        );
        store.save().expect("save");

        let reloaded = RememberedDeviceStore::load_or_default_at(&path).expect("reload");
        assert_eq!(reloaded.iter().count(), 2);
    }

    #[test]
    fn throttles_last_seen_disk_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("devices.toml");
        let mut store = RememberedDeviceStore::load_or_default_at(&path).expect("load");
        store.record_transfer(
            "dev:1",
            "Mi 10S",
            OemBrand::Xiaomi,
            ProtocolKind::XiaomiMiShare,
            Some(0x1122_3344_5566),
            None,
            true,
            1_000,
        );

        let obs = PeerIdentityObservation {
            transport_key: "mishare:aaaa",
            display_name: "Mi 10S",
            brand: OemBrand::Xiaomi,
            protocol: ProtocolKind::XiaomiMiShare,
            ble_address: Some(0x1122_3344_5566),
            xiaomi_device_id: Some(0xAAAA),
            supports_5ghz: true,
        };
        // First observation adds xiaomi_device_id metadata -> saves immediately.
        assert!(store.observe_peer("dev:1", &obs, 1_001));
        // Repeated sighting 5 seconds later with unchanged metadata -> throttled (false).
        assert!(!store.observe_peer("dev:1", &obs, 1_006));
        assert_eq!(store.get("dev:1").expect("dev").last_seen_unix, 1_006);
        // Sighting >= 60 seconds after last persistence -> triggers save (true).
        assert!(store.observe_peer("dev:1", &obs, 1_062));
    }
}
