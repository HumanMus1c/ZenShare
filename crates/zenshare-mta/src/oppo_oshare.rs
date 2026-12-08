//! Sans-IO OPPO OShare (`0x3333` / `0x3334` BLE service data) parser and accumulator.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// 16-bit Service Data UUID carrying OShare device identifier, tag, and capability flags (`0x3333`).
pub const OSHARE_META_UUID16: u16 = 0x3333;

/// 16-bit Service Data UUID carrying the UTF-8 device display name (`0x3334`).
pub const OSHARE_NAME_UUID16: u16 = 0x3334;

/// Decoded metadata from an OPPO OShare `0x3333` service data section (e.g. `X5uP0xwKrZ00-r-1-0-4-9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OppoOShareMeta {
    pub device_id: String,
    pub tag: String,
    pub capability_suffix: String,
    pub supports_5ghz: bool,
}

/// Complete OPPO OShare BLE sighting assembled from `0x3333` and `0x3334` sections for one MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OppoOShareSighting {
    pub ble_address: u64,
    pub device_id: String,
    pub tag: String,
    pub capability_suffix: String,
    pub name: String,
    pub supports_5ghz: bool,
    pub rssi: i16,
    pub seen_at: Instant,
}

/// Parse an `0x3333` OPPO OShare metadata payload (`<6-char device_id><6-char tag>[capability suffix]`).
#[must_use]
pub fn parse_oshare_meta_data(payload: &[u8]) -> Option<OppoOShareMeta> {
    let trimmed_len = payload
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |last| last + 1);
    let raw = std::str::from_utf8(&payload[..trimmed_len]).ok()?.trim();
    if !raw.is_ascii() || raw.len() < 12 {
        return None;
    }

    let (device_id, rest) = raw.split_at(6);
    let (tag, capability_suffix) = rest.split_at(6);
    if !device_id.bytes().all(|b| b.is_ascii_alphanumeric())
        || !tag.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    if !capability_suffix.is_empty() && !capability_suffix.starts_with('-') {
        return None;
    }

    Some(OppoOShareMeta {
        device_id: device_id.to_owned(),
        tag: tag.to_owned(),
        capability_suffix: capability_suffix.to_owned(),
        supports_5ghz: true,
    })
}

/// Parse an `0x3334` OPPO OShare UTF-8 device name payload.
#[must_use]
pub fn parse_oshare_name_data(payload: &[u8]) -> Option<String> {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    let name = String::from_utf8_lossy(&payload[..end]).trim().to_owned();
    if name.is_empty() { None } else { Some(name) }
}

#[derive(Debug, Clone)]
struct PartialOShare {
    meta: Option<OppoOShareMeta>,
    name: Option<String>,
    rssi: i16,
    updated_at: Instant,
}

/// Accumulates split `0x3333` and `0x3334` BLE frames per `ble_address` into [`OppoOShareSighting`]s.
#[derive(Debug, Default)]
pub struct OppoOShareAccumulator {
    partials: HashMap<u64, PartialOShare>,
}

impl OppoOShareAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed `(uuid16, payload)` service data pairs from one BLE advertisement frame.
    pub fn ingest(
        &mut self,
        ble_address: u64,
        rssi: i16,
        service_data_16: &[(u16, &[u8])],
        now: Instant,
    ) -> Option<OppoOShareSighting> {
        self.evict_stale(now, Duration::from_secs(30));

        let mut frame_meta = None;
        let mut frame_name = None;
        for (uuid16, payload) in service_data_16 {
            match *uuid16 {
                OSHARE_META_UUID16 => {
                    if let Some(meta) = parse_oshare_meta_data(payload) {
                        frame_meta = Some(meta);
                    }
                }
                OSHARE_NAME_UUID16 => {
                    if let Some(name) = parse_oshare_name_data(payload) {
                        frame_name = Some(name);
                    }
                }
                _ => {}
            }
        }

        if frame_meta.is_none() && frame_name.is_none() && !self.partials.contains_key(&ble_address)
        {
            return None;
        }

        let entry = self.partials.entry(ble_address).or_insert(PartialOShare {
            meta: None,
            name: None,
            rssi,
            updated_at: now,
        });
        entry.rssi = rssi;
        entry.updated_at = now;
        if let Some(meta) = frame_meta {
            entry.meta = Some(meta);
        }
        if let Some(name) = frame_name {
            entry.name = Some(name);
        }

        let (meta, name) = (entry.meta.as_ref()?, entry.name.as_ref()?);
        Some(OppoOShareSighting {
            ble_address,
            device_id: meta.device_id.clone(),
            tag: meta.tag.clone(),
            capability_suffix: meta.capability_suffix.clone(),
            name: name.clone(),
            supports_5ghz: meta.supports_5ghz,
            rssi: entry.rssi,
            seen_at: now,
        })
    }

    pub fn evict_stale(&mut self, now: Instant, max_age: Duration) {
        self.partials
            .retain(|_, partial| now.saturating_duration_since(partial.updated_at) <= max_age);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_oppo_r15_oshare_meta_and_name() {
        let meta =
            parse_oshare_meta_data(b"X5uP0xwKrZ00-r-1-0-4-9").expect("valid real 0x3333 payload");
        assert_eq!(meta.device_id, "X5uP0x");
        assert_eq!(meta.tag, "wKrZ00");
        assert_eq!(meta.capability_suffix, "-r-1-0-4-9");
        assert!(meta.supports_5ghz);

        let no_suffix = parse_oshare_meta_data(b"Ab12CdEf34Gh").expect("valid 12-char meta");
        assert_eq!(no_suffix.device_id, "Ab12Cd");
        assert_eq!(no_suffix.tag, "Ef34Gh");
        assert_eq!(no_suffix.capability_suffix, "");

        assert_eq!(
            parse_oshare_name_data(b"OPPO R15\0\0").as_deref(),
            Some("OPPO R15")
        );
    }

    #[test]
    fn rejects_invalid_oshare_payloads() {
        assert_eq!(parse_oshare_meta_data(b"short"), None);
        assert_eq!(parse_oshare_meta_data(b"X5uP0x*KrZ00"), None);
        assert_eq!(parse_oshare_meta_data(b"X5uP0xwKrZ00bad"), None);
        assert_eq!(parse_oshare_meta_data(&[0xff, 0xfe, 0xfd, 0xfc]), None);
        assert_eq!(parse_oshare_name_data(b"  \0\0 "), None);
        assert_eq!(parse_oshare_name_data(b""), None);
    }

    #[test]
    fn accumulator_handles_either_arrival_order_and_evicts_stale() {
        let t0 = Instant::now();
        let mut acc = OppoOShareAccumulator::new();

        // Order 1: 0x3333 then 0x3334 on 0x6042_8686_8c55
        assert!(
            acc.ingest(
                0x6042_8686_8c55,
                -59,
                &[(OSHARE_META_UUID16, b"X5uP0xwKrZ00-r-1-0-4-9")],
                t0,
            )
            .is_none()
        );
        let sighting = acc
            .ingest(
                0x6042_8686_8c55,
                -57,
                &[(OSHARE_NAME_UUID16, b"OPPO R15")],
                t0 + Duration::from_millis(200),
            )
            .expect("sighting after name");
        assert_eq!(sighting.device_id, "X5uP0x");
        assert_eq!(sighting.name, "OPPO R15");
        assert_eq!(sighting.rssi, -57);

        // Order 2: 0x3334 then 0x3333 on a second MAC
        assert!(
            acc.ingest(
                0x1122_3344_5566,
                -60,
                &[(OSHARE_NAME_UUID16, b"OnePlus 13")],
                t0,
            )
            .is_none()
        );
        let s2 = acc
            .ingest(
                0x1122_3344_5566,
                -58,
                &[(OSHARE_META_UUID16, b"Op13IdTag001-r-1-0-4-9")],
                t0 + Duration::from_millis(100),
            )
            .expect("sighting after meta");
        assert_eq!(s2.device_id, "Op13Id");
        assert_eq!(s2.name, "OnePlus 13");

        // Stale eviction drops older partials after >30s
        acc.evict_stale(t0 + Duration::from_secs(35), Duration::from_secs(30));
        assert!(acc.partials.is_empty());
    }
}
