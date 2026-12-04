//! Remembered peer devices persisted in `devices.toml`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zenshare_mta::{OemBrand, ProtocolKind};

use crate::config::atomic_write_text;
use crate::paths::{self, PathsError};

/// A previously seen or pinned MTA/LAN device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedDevice {
    /// Stable device key (e.g. `"ble:a4:50:46:11:22:33"` or `"lan:..."`).
    pub key: String,
    /// Name broadcast by the device.
    pub display_name: String,
    /// Optional user-assigned friendly alias.
    pub alias: Option<String>,
    /// Detected OEM brand.
    pub brand: OemBrand,
    /// Preferred transport protocol (`Mta` or `LanDirect`).
    #[serde(default)]
    pub protocol: ProtocolKind,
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
}

impl RememberedDeviceStore {
    /// Load from the default XDG config path, or initialize empty.
    pub fn load_or_default() -> Result<Self, DeviceMemoryError> {
        Self::load_or_default_at(paths::devices_path()?)
    }

    /// Load from an explicit path, or initialize empty.
    pub fn load_or_default_at(path: impl Into<PathBuf>) -> Result<Self, DeviceMemoryError> {
        let path = path.into();
        let entries = match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let doc: StoreDoc =
                    toml::from_str(&raw).map_err(|source| DeviceMemoryError::Parse {
                        path: path.clone(),
                        source: Box::new(source),
                    })?;
                doc.devices
                    .into_iter()
                    .map(|dev| (dev.key.clone(), dev))
                    .collect()
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(source) => return Err(DeviceMemoryError::Read { path, source }),
        };
        Ok(Self { path, entries })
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
        if let Some(existing) = self.entries.get_mut(key) {
            let changed = existing.display_name != display_name
                || existing.brand != brand
                || existing.protocol != protocol
                || existing.ble_address != ble_address
                || existing.supports_5ghz != supports_5ghz
                || existing.last_seen_unix != now_unix;
            display_name.clone_into(&mut existing.display_name);
            existing.brand = brand;
            existing.protocol = protocol;
            if ble_address.is_some() {
                existing.ble_address = ble_address;
            }
            existing.supports_5ghz = supports_5ghz;
            existing.last_seen_unix = now_unix;
            changed
        } else {
            false
        }
    }

    /// Remember a device (creates if absent, updates metadata if present).
    #[expect(
        clippy::too_many_arguments,
        reason = "upserts all remembered peer fields atomically"
    )]
    pub fn upsert(
        &mut self,
        key: &str,
        display_name: String,
        brand: OemBrand,
        protocol: ProtocolKind,
        ble_address: Option<u64>,
        supports_5ghz: bool,
        now_unix: u64,
    ) -> &mut RememberedDevice {
        self.entries
            .entry(key.to_owned())
            .and_modify(|existing| {
                existing.display_name.clone_from(&display_name);
                existing.brand = brand;
                existing.protocol = protocol;
                if ble_address.is_some() {
                    existing.ble_address = ble_address;
                }
                existing.supports_5ghz = supports_5ghz;
                existing.last_seen_unix = now_unix;
            })
            .or_insert_with(|| RememberedDevice {
                key: key.to_owned(),
                display_name,
                alias: None,
                brand,
                protocol,
                ble_address,
                p2p_mac: None,
                supports_5ghz,
                pinned: false,
                last_seen_unix: now_unix,
                last_transfer_unix: None,
                transfer_count: 0,
            })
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
        let entry = self.upsert(
            key,
            display_name.to_owned(),
            brand,
            protocol,
            ble_address,
            supports_5ghz,
            now_unix,
        );
        if p2p_mac.is_some() {
            entry.p2p_mac = p2p_mac;
        }
        entry.last_transfer_unix = Some(now_unix);
        entry.transfer_count = entry.transfer_count.saturating_add(1);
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
}
