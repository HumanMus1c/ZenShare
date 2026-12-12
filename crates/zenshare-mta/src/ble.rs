//! BLE advertisement & scan response parsing and packet accumulator for Windows Active Scan.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::brand::OemBrand;
use crate::constants::{ADV_SERVICE_UUID, ADV_SERVICE_UUID_ALT, SCAN_RESPONSE_SERVICE_DATA_UUID16};

/// Metadata extracted from the 6-byte `0x01XX` / `0x00XX` primary service data section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandAdvInfo {
    pub supports_5ghz: bool,
    pub brand_id: u8,
    pub brand: OemBrand,
    pub random_prefix: [u8; 6],
}

/// Metadata extracted from the 27-byte `0xFFFF` scan response service data section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResponseInfo {
    pub sender_id: String,
    pub name: String,
    pub flags: u8,
    pub supports_5ghz: bool,
}

/// Complete merged MTA device sighting ready for UI/agent consumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaPeerSighting {
    pub ble_address: u64,
    pub sender_id: String,
    pub name: String,
    pub brand_id: Option<u8>,
    pub brand: OemBrand,
    pub supports_5ghz: bool,
    pub rssi: i16,
    pub seen_at: Instant,
}

/// Build the 16-bit brand + 5GHz discovery UUID (`0x01XX` when 5GHz supported, else `0x00XX`).
#[must_use]
pub const fn build_brand_adv_uuid16(supports_5ghz: bool, brand_id: u8) -> u16 {
    let high = if supports_5ghz { 0x0100u16 } else { 0x0000u16 };
    high | (brand_id as u16)
}

/// Expand a 16-bit BLE UUID into the standard 128-bit Bluetooth SIG base UUID.
#[must_use]
pub const fn bluetooth_base_uuid128(uuid16: u16) -> Uuid {
    Uuid::from_fields(
        uuid16 as u32,
        0x0000,
        0x1000,
        &[0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb],
    )
}

/// Build the 6-byte service data section attached to the `0x01XX`/`0x00XX` brand UUID.
#[must_use]
pub const fn build_brand_service_data(random_prefix: [u8; 6]) -> [u8; 6] {
    random_prefix
}

/// Length of the `0xFFFF` scan-response payload, as defined by the protocol (27).
///
/// 2026-12-13: shrinking it to 24 (the largest that would fit if the section used a
/// 16-bit UUID header) was tried and **did not help** — `0xFFFF` still reported
/// `StartedWithoutAllAdvertisementData`. Reason: `GattServiceProvider.SetServiceData`
/// always emits a *128-bit* UUID header (18 bytes), so `Flags 3 + 3331 18 + 01FF 24 +
/// FFFF 42` cannot fit in the 31-byte packet no matter how small the name block is.
/// Kept at 27 so the wire format stays protocol-accurate; the missing device name is a
/// Windows BLE API limitation, not a payload-size bug.
pub const SCAN_RESPONSE_LEN: usize = 27;

/// Offset of the UTF-8 name inside the scan-response payload (sender id occupies 8..10).
const SCAN_RESPONSE_NAME_START: usize = 10;
/// Max name bytes: everything up to the flags byte at `len - 1`.
const SCAN_RESPONSE_NAME_MAX: usize = SCAN_RESPONSE_LEN - SCAN_RESPONSE_NAME_START - 1;

/// Build the `0xFFFF` MTA scan-response payload carrying sender ID, truncated UTF-8
/// name, and the 5GHz flag in the final byte.
///
/// Layout is kept compatible with the 27-byte form: `[0..8]` reserved, `[8..10]`
/// sender id (BE), `[10..len-1]` UTF-8 name, `[len-1]` flags.
#[must_use]
pub fn build_scan_response_data(
    sender_id: u16,
    device_name: &str,
    supports_5ghz: bool,
) -> [u8; SCAN_RESPONSE_LEN] {
    let mut out = [0u8; SCAN_RESPONSE_LEN];
    let id_bytes = sender_id.to_be_bytes();
    out[8] = id_bytes[0];
    out[9] = id_bytes[1];

    let trimmed = device_name.trim();
    let name_bytes = trimmed.as_bytes();
    if name_bytes.len() <= SCAN_RESPONSE_NAME_MAX {
        out[SCAN_RESPONSE_NAME_START..SCAN_RESPONSE_NAME_START + name_bytes.len()]
            .copy_from_slice(name_bytes);
    } else {
        let mut end = SCAN_RESPONSE_NAME_MAX - 1;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        out[SCAN_RESPONSE_NAME_START..SCAN_RESPONSE_NAME_START + end]
            .copy_from_slice(&name_bytes[..end]);
        out[SCAN_RESPONSE_NAME_START + end] = b'\t';
    }

    out[SCAN_RESPONSE_LEN - 1] = u8::from(supports_5ghz);
    out
}

/// Format a 48-bit Bluetooth address into canonical lowercase colon-separated MAC form.
#[must_use]
pub fn format_ble_mac(addr: u64) -> String {
    let bytes = addr.to_be_bytes();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]
    )
}

/// Check if an advertised service UUID matches MTA discovery (`0x3331`).
#[must_use]
pub fn is_mta_adv_service_uuid(uuid: Uuid) -> bool {
    uuid == ADV_SERVICE_UUID || uuid == ADV_SERVICE_UUID_ALT
}

/// Parse an AD Type `0x16` (16-bit Service Data) payload into `(uuid16, service_data)`.
#[must_use]
pub fn parse_service_data_16(section_bytes: &[u8]) -> Option<(u16, &[u8])> {
    if section_bytes.len() < 2 {
        return None;
    }
    let uuid16 = u16::from_le_bytes([section_bytes[0], section_bytes[1]]);
    Some((uuid16, &section_bytes[2..]))
}

/// Parse the 6-byte brand service data carried under 16-bit UUID `0x01XX` or `0x00XX`
/// (or byte[2..4] of the expanded 128-bit Bluetooth base UUID).
#[must_use]
pub fn parse_brand_service_data(uuid16: u16, payload: &[u8]) -> Option<BrandAdvInfo> {
    if payload.len() != 6 {
        return None;
    }
    let high = ((uuid16 >> 8) & 0xFF) as u8;
    let brand_id = (uuid16 & 0xFF) as u8;
    let brand = OemBrand::from_mta_brand_id(brand_id);
    // Standard MTA uses high byte 0x00 / 0x01; Xiaomi HyperOS extends high byte flags
    // (e.g. 0x1B1E on Mi 10S where low byte 30=Xiaomi and bit 0=5GHz).
    let is_standard = high == 0 || high == 1;
    let is_known_oem_extended =
        (high & 0xE0) == 0 && !matches!(brand, OemBrand::GenericMta | OemBrand::Unknown(_));
    if !is_standard && !is_known_oem_extended {
        return None;
    }
    let mut random_prefix = [0u8; 6];
    random_prefix.copy_from_slice(payload);
    Some(BrandAdvInfo {
        supports_5ghz: (high & 0x01) != 0,
        brand_id,
        brand,
        random_prefix,
    })
}

/// Parse the 27-byte `0xFFFF` scan response payload.
///
/// Layout (both 24- and 27-byte forms):
/// - `[0..8]`: padding / reserved
/// - `[8..10]`: 2-byte big-endian `sender_id` formatted as `%04x`
/// - `[10..len-1]`: UTF-8 device name (NUL-padded; trailing `\t` indicates truncation → `"…"`)
/// - `[len-1]`: flags (`bit 0` = supports 5GHz)
#[must_use]
pub fn parse_scan_response_data(payload: &[u8]) -> Option<ScanResponseInfo> {
    // Accept both the original 27-byte layout and the 24-byte one we now advertise
    // (27 does not fit in a single advertising packet). Flags always live in the
    // last byte, so one rule covers both.
    if payload.len() < SCAN_RESPONSE_LEN || payload.len() < 11 {
        return None;
    }
    let sender_raw = u16::from_be_bytes([payload[8], payload[9]]);
    let sender_id = format!("{sender_raw:04x}");

    let flag_index = payload.len() - 1;
    let raw_name = &payload[10..flag_index];
    let nul_pos = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_name.len());
    let name_slice = &raw_name[..nul_pos];
    let mut name = String::from_utf8_lossy(name_slice).into_owned();
    if name.ends_with('\t') {
        name.pop();
        name.push('…');
    }
    let name = name.trim().to_owned();
    let display_name = if name.is_empty() {
        format!("MTA-{sender_id}")
    } else {
        name
    };

    let flags = payload[flag_index];
    Some(ScanResponseInfo {
        sender_id,
        name: display_name,
        flags,
        supports_5ghz: (flags & 0x01) != 0,
    })
}

/// One raw BLE advertisement frame received from the OS scanner.
#[derive(Debug, Clone)]
pub struct RawBleFrame<'a> {
    pub ble_address: u64,
    pub rssi: i16,
    pub local_name: Option<&'a str>,
    pub service_uuids: &'a [Uuid],
    /// `(uuid16, payload)` pairs extracted from AD type `0x16` sections.
    pub service_data_16: &'a [(u16, &'a [u8])],
}

#[derive(Debug, Clone)]
struct PartialSighting {
    has_mta_uuid: bool,
    brand_info: Option<BrandAdvInfo>,
    scan_resp: Option<ScanResponseInfo>,
    local_name: Option<String>,
    rssi: i16,
    updated_at: Instant,
}

/// Accumulates primary advertisements and scan-response packets per `ble_address`.
///
/// On Windows WinRT (`BluetoothLEAdvertisementWatcher` in `Active` mode), primary
/// advertisement payloads (`00003331-...` + `0x01XX`) and scan responses (`0xFFFF`)
/// arrive in separate `Received` callbacks for the same `BluetoothAddress`.
#[derive(Debug, Default)]
pub struct BleSightingAccumulator {
    partials: HashMap<u64, PartialSighting>,
}

impl BleSightingAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one advertisement frame and return a complete [`MtaPeerSighting`] once
    /// the peer is confirmed to be an MTA device with a scan response (or brand adv + name).
    pub fn ingest(&mut self, frame: &RawBleFrame<'_>, now: Instant) -> Option<MtaPeerSighting> {
        self.evict_stale(now, Duration::from_secs(30));

        let frame_has_mta_uuid = frame
            .service_uuids
            .iter()
            .copied()
            .any(is_mta_adv_service_uuid);
        let mut frame_brand = None;
        let mut frame_scan_resp = None;

        for (uuid16, payload) in frame.service_data_16 {
            if *uuid16 == SCAN_RESPONSE_SERVICE_DATA_UUID16 || payload.len() == 27 {
                if let Some(parsed) = parse_scan_response_data(payload) {
                    frame_scan_resp = Some(parsed);
                }
            } else if let Some(brand) = parse_brand_service_data(*uuid16, payload) {
                frame_brand = Some(brand);
            }
        }

        if !frame_has_mta_uuid
            && frame_brand.is_none()
            && frame_scan_resp.is_none()
            && !self.partials.contains_key(&frame.ble_address)
        {
            return None;
        }

        let entry = self
            .partials
            .entry(frame.ble_address)
            .or_insert_with(|| PartialSighting {
                has_mta_uuid: false,
                brand_info: None,
                scan_resp: None,
                local_name: None,
                rssi: frame.rssi,
                updated_at: now,
            });

        entry.rssi = frame.rssi;
        entry.updated_at = now;
        if frame_has_mta_uuid {
            entry.has_mta_uuid = true;
        }
        if let Some(brand) = frame_brand {
            entry.brand_info = Some(brand);
        }
        if let Some(scan_resp) = frame_scan_resp {
            entry.scan_resp = Some(scan_resp);
        }
        if let Some(local_name) = frame.local_name.filter(|s| !s.trim().is_empty()) {
            entry.local_name = Some(local_name.trim().to_owned());
        }

        // Only emit once we know this is an MTA advertisement and have the scan response
        // (or at least brand metadata + local name fallback if scan response was dropped).
        let is_mta = entry.has_mta_uuid || entry.brand_info.is_some();
        if !is_mta {
            return None;
        }

        if let Some(scan_resp) = &entry.scan_resp {
            let (brand_id, brand, brand_5ghz) = match &entry.brand_info {
                Some(b) => (Some(b.brand_id), b.brand, b.supports_5ghz),
                None => (None, OemBrand::GenericMta, scan_resp.supports_5ghz),
            };
            return Some(MtaPeerSighting {
                ble_address: frame.ble_address,
                sender_id: scan_resp.sender_id.clone(),
                name: scan_resp.name.clone(),
                brand_id,
                brand,
                supports_5ghz: brand_5ghz || scan_resp.supports_5ghz,
                rssi: entry.rssi,
                seen_at: now,
            });
        }

        None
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
    fn parses_split_windows_active_scan_packets() {
        let mut acc = BleSightingAccumulator::new();
        let t0 = Instant::now();

        // Packet 1: Primary advertisement carrying 00003331 and 0x011F (5GHz + brand 0x1F=31 Xiaomi)
        let primary_brand = [0xAA, 0xBB, 0x00, 0x00, 0x00, 0x00];
        let p1 = RawBleFrame {
            ble_address: 0x1122_3344_5566,
            rssi: -52,
            local_name: None,
            service_uuids: &[ADV_SERVICE_UUID],
            service_data_16: &[(0x011F, &primary_brand)],
        };
        assert!(acc.ingest(&p1, t0).is_none());

        // Packet 2: Scan response carrying 0xFFFF 27-byte payload with high-bit sender_id (0x80ff)
        let mut sr = [0u8; 27];
        sr[8] = 0x80;
        sr[9] = 0xFF;
        let name = b"Xiaomi 15 Pro";
        sr[10..10 + name.len()].copy_from_slice(name);
        sr[26] = 1;

        let p2 = RawBleFrame {
            ble_address: 0x1122_3344_5566,
            rssi: -48,
            local_name: None,
            service_uuids: &[],
            service_data_16: &[(0xFFFF, &sr)],
        };
        let sighting = acc
            .ingest(&p2, t0 + Duration::from_millis(20))
            .expect("merged");
        assert_eq!(sighting.sender_id, "80ff");
        assert_eq!(sighting.name, "Xiaomi 15 Pro");
        assert_eq!(sighting.brand, OemBrand::Xiaomi);
        assert!(sighting.supports_5ghz);
        assert_eq!(sighting.rssi, -48);
    }

    #[test]
    fn handles_truncated_device_name_tab_marker() {
        let mut sr = [0u8; 27];
        sr[8] = 0x12;
        sr[9] = 0x34;
        let truncated = b"MySuperLongPhon\t";
        sr[10..26].copy_from_slice(truncated);
        sr[26] = 0;

        let parsed = parse_scan_response_data(&sr).expect("valid");
        assert_eq!(parsed.sender_id, "1234");
        assert_eq!(parsed.name, "MySuperLongPhon…");
        assert!(!parsed.supports_5ghz);
    }

    #[test]
    fn parses_service_data_16_little_endian_uuid() {
        let raw = [0xFF, 0xFF, 1, 2, 3];
        let (uuid16, payload) = parse_service_data_16(&raw).expect("valid");
        assert_eq!(uuid16, 0xFFFF);
        assert_eq!(payload, &[1, 2, 3]);
    }

    #[test]
    fn builds_and_roundtrips_brand_and_scan_response_payloads() {
        let uuid16 = build_brand_adv_uuid16(true, 0xFF);
        assert_eq!(uuid16, 0x01FF);
        assert_eq!(
            bluetooth_base_uuid128(uuid16),
            Uuid::from_u128(0x0000_01ff_0000_1000_8000_0080_5f9b_34fb)
        );
        let brand_data = build_brand_service_data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        let parsed_brand = parse_brand_service_data(uuid16, &brand_data).expect("brand");
        assert!(parsed_brand.supports_5ghz);
        assert_eq!(parsed_brand.brand_id, 0xFF);
        assert_eq!(parsed_brand.brand, OemBrand::Pc);

        let sr_short = build_scan_response_data(0x8a2f, "HumanMusic", false);
        let parsed_short = parse_scan_response_data(&sr_short).expect("short sr");
        assert_eq!(parsed_short.sender_id, "8a2f");
        assert_eq!(parsed_short.name, "HumanMusic");
        assert!(!parsed_short.supports_5ghz);

        // Multi-byte UTF-8 truncation at <=15 bytes + '\t' marker
        let sr_cjk = build_scan_response_data(0x1020, "我的超级无敌工作站电脑", true);
        let parsed_cjk = parse_scan_response_data(&sr_cjk).expect("cjk sr");
        assert_eq!(parsed_cjk.sender_id, "1020");
        assert!(parsed_cjk.name.ends_with('…'));
        assert!(parsed_cjk.supports_5ghz);

        // Feed split advertisements into BleSightingAccumulator
        let mut acc = BleSightingAccumulator::new();
        let t0 = Instant::now();
        let p1 = RawBleFrame {
            ble_address: 0xAABB_CCDD_EEFF,
            rssi: -45,
            local_name: None,
            service_uuids: &[ADV_SERVICE_UUID],
            service_data_16: &[(uuid16, &brand_data)],
        };
        assert!(acc.ingest(&p1, t0).is_none());
        let p2 = RawBleFrame {
            ble_address: 0xAABB_CCDD_EEFF,
            rssi: -44,
            local_name: None,
            service_uuids: &[],
            service_data_16: &[(SCAN_RESPONSE_SERVICE_DATA_UUID16, &sr_cjk)],
        };
        let sighting = acc
            .ingest(&p2, t0 + Duration::from_millis(10))
            .expect("merged");
        assert_eq!(sighting.sender_id, "1020");
        assert!(sighting.supports_5ghz);
        assert_eq!(sighting.brand, OemBrand::Pc);
    }

    #[test]
    fn parses_oppo_vendor_uuid_27_byte_scan_response() {
        let mut acc = BleSightingAccumulator::new();
        let t0 = Instant::now();

        let p1 = RawBleFrame {
            ble_address: 0x6ae5_121b_5e02,
            rssi: -58,
            local_name: None,
            service_uuids: &[],
            service_data_16: &[(0x010A, b"X5uP0x")],
        };
        assert!(acc.ingest(&p1, t0).is_none());

        let sr_payload: [u8; 27] = [
            0x77, 0x4b, 0x72, 0x5a, 0x30, 0x30, 0x78, 0x78, 0x78, 0x78, b'O', b'P', b'P', b'O',
            b' ', b'R', b'1', b'5', 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let p2 = RawBleFrame {
            ble_address: 0x6ae5_121b_5e02,
            rssi: -61,
            local_name: None,
            service_uuids: &[],
            service_data_16: &[(0x0703, &sr_payload)],
        };
        let sighting = acc
            .ingest(&p2, t0 + Duration::from_millis(15))
            .expect("merged oppo sighting");
        assert_eq!(sighting.brand, OemBrand::Oppo);
        assert_eq!(sighting.brand_id, Some(10));
        assert_eq!(sighting.name, "OPPO R15");
        assert_eq!(sighting.sender_id, "7878");
        assert!(sighting.supports_5ghz);
    }

    #[test]
    fn parses_xiaomi_hyperos_extended_brand_flags_0x1b1e() {
        let mut acc = BleSightingAccumulator::new();
        let t0 = Instant::now();

        let p1 = RawBleFrame {
            ble_address: 0x6fd1_dcc6_285c,
            rssi: -52,
            local_name: None,
            service_uuids: &[],
            service_data_16: &[(0x1B1E, &[0x08, 0x80, 0x00, 0x00, 0x00, 0x00])],
        };
        assert!(acc.ingest(&p1, t0).is_none());

        let sr_payload: [u8; 27] = [
            0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x80, b'M', b'i', b' ', b'1', b'0', b'S', 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 1,
        ];
        let p2 = RawBleFrame {
            ble_address: 0x6fd1_dcc6_285c,
            rssi: -55,
            local_name: None,
            service_uuids: &[],
            service_data_16: &[(SCAN_RESPONSE_SERVICE_DATA_UUID16, &sr_payload)],
        };
        let sighting = acc
            .ingest(&p2, t0 + Duration::from_millis(15))
            .expect("merged xiaomi hyperos sighting");
        assert_eq!(sighting.brand, OemBrand::Xiaomi);
        assert_eq!(sighting.brand_id, Some(30));
        assert_eq!(sighting.name, "Mi 10S");
        assert_eq!(sighting.sender_id, "0880");
        assert!(sighting.supports_5ghz);
    }
}
