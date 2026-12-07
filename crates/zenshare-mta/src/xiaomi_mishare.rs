//! Sans-IO Xiaomi native PC MiShare (`0x038F` BLE + `ap_mishare_` SoftAP + `/api/1.0/*` DTOs & MD5).

use std::fmt::Write as _;

use aes::Aes128;
use aes::cipher::{BlockEncrypt as _, KeyInit as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

/// Bluetooth SIG Company ID used by Xiaomi MiShare PC discovery & control packets (`911`).
pub const MISHARE_COMPANY_ID: u16 = 0x038F;

/// Fixed HTTPS server port used by `MIShare.apk` when `remoteDeviceType == 0` (PC).
pub const MISHARE_HTTPS_PORT: u16 = 9999;

const PASSWORD_AES_KEY: [u8; 16] = [
    0x15, 0xc8, 0x76, 0x1d, 0x9e, 0x36, 0x45, 0x6b, 0x9a, 0xf3, 0x5e, 0x1d, 0x08, 0x46, 0x65, 0xa5,
];

const PASSWORD_AES_IV: [u8; 16] = [
    0x02, 0x05, 0x0b, 0x11, 0x17, 0x1f, 0x29, 0x2f, 0x3b, 0x43, 0x49, 0x53, 0x61, 0x67, 0x6d, 0x7f,
];

/// Idle phone ability packet (`actionType == 0`) decoded from Xiaomi `0x038F` BLE manufacturer data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XiaomiMiShareSighting {
    pub device_id: u16,
    pub name: String,
    pub busy: bool,
}

/// Phone accept/reject/busy response (`actionType == 3`) decoded from `0x038F` BLE manufacturer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XiaomiMiShareResponse {
    pub phone_device_id: u16,
    pub target_pc_device_id: u16,
    pub task_id: u16,
    pub accepted: bool,
    pub error_code: u8,
}

/// Decoded event from a `0x038F` manufacturer-specific advertisement payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XiaomiMiShareEvent {
    Ability(XiaomiMiShareSighting),
    Response(XiaomiMiShareResponse),
}

/// Xiaomi PC MiShare wireless join protocol version (`isSupport2_0` bit in `0x038F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XiaomiMiShareVersion {
    /// v1.0 (`isSupport2_0 = false`): `ap_mishare_<hex4>`, phone joins via primary `WifiManager`.
    #[default]
    V1SoftAp,
    /// v2.0 (`isSupport2_0 = true`): `DIRECT-<hex4>`, phone joins via `WifiP2pManager` (`p2p0`).
    V2WifiP2p,
}

/// Parameters for encoding a PC → Phone `actionType == 1` BLE transfer control packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XiaomiMiShareSessionParams {
    pub pc_device_id: u16,
    pub target_phone_device_id: u16,
    pub task_id: u16,
    pub nonce: u16,
    pub short_name: String,
    pub file_count: usize,
    pub channel: u8,
    pub version: XiaomiMiShareVersion,
}

/// Envelope returned by PC `/api/1.0/*` endpoints.
#[derive(Debug, Clone, Serialize)]
pub struct MiShareResponse<T> {
    pub status: i32,
    pub data: T,
}

/// File entry returned by `GET /api/1.0/fileinfo`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MiShareFileInfo {
    pub id: String,
    pub name: String,
    pub size: u64,
    #[serde(rename = "type")]
    pub file_type: i32,
    pub path: String,
}

/// Reason object returned by `/api/1.0/fileverify` and `/api/1.0/report`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MiShareReasonData {
    pub reason: String,
}

/// Response payload returned by `POST /api/1.0/taskcomplete`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MiShareTaskCompleteData {
    pub nexttaskid: String,
    pub nexttaskfilecnt: i32,
}

/// Client request envelope sent by `MIShare.apk` to `/api/1.0/fileverify`, `/report`, `/taskcomplete`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MiShareClientEnvelope {
    pub status: Option<i32>,
    pub data: Option<MiShareClientData>,
}

/// Inner `data` payload sent by `MIShare.apk`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MiShareClientData {
    pub id: Option<String>,
    pub md5: Option<String>,
    pub code: Option<i32>,
    pub cur: Option<u64>,
    pub total: Option<u64>,
    pub reason: Option<String>,
    pub srcname: Option<String>,
}

/// Clamp PC display name to strictly `< 6` UTF-8 bytes (`p1.f.a` in `MIShare.apk`).
#[must_use]
pub fn sanitize_pc_short_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "ZenPC".to_owned();
    }
    let mut end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > 5 {
            break;
        }
        end = next;
    }
    if end == 0 {
        "ZenPC".to_owned()
    } else {
        trimmed[..end].to_owned()
    }
}

/// Derive SoftAP SSID for `isSupport2_0 = false` (`n1.b.q` + `n1.b.s`).
#[must_use]
pub fn derive_ap_ssid(pc_device_id: u16) -> String {
    format!("ap_mishare_{pc_device_id:04x}")
}

/// Derive P2P SoftAP SSID for `isSupport2_0 = true` (`n1.b.r` + `n1.b.s`, matching `F1.f.z`).
#[must_use]
pub fn derive_p2p_ssid(pc_device_id: u16) -> String {
    format!("DIRECT-{pc_device_id:04x}")
}

/// Derive `(ssid, psk)` for a PC → Phone MiShare session according to protocol version (`o1.c.b.a`).
#[must_use]
pub fn derive_session_credentials(
    pc_device_id: u16,
    short_name: &str,
    nonce: u16,
    version: XiaomiMiShareVersion,
) -> (String, String) {
    match version {
        XiaomiMiShareVersion::V1SoftAp => (
            derive_ap_ssid(pc_device_id),
            derive_ap_password(pc_device_id, short_name, nonce),
        ),
        XiaomiMiShareVersion::V2WifiP2p => (
            derive_p2p_ssid(pc_device_id),
            derive_ap_password(pc_device_id, "", nonce),
        ),
    }
}

/// Derive 8-char SoftAP WPA2 passphrase (`n1.b.d` + `r1.a.c`: AES-128-CBC + PKCS7 -> Base64[..8]).
#[must_use]
pub fn derive_ap_password(pc_device_id: u16, short_name: &str, nonce: u16) -> String {
    let id_le = pc_device_id.to_le_bytes();
    let nonce_le = nonce.to_le_bytes();
    let name_bytes = short_name.as_bytes();

    // Plaintext is 8 bytes; PKCS#7 padding appends 8 bytes of value 0x08 to form one 16-byte block.
    let mut block = [0x08u8; 16];
    block[0] = id_le[0];
    block[1] = id_le[1];
    block[2] = nonce_le[0];
    block[3] = nonce_le[1];
    for idx in 0..4 {
        block[4 + idx] = name_bytes.get(idx).copied().unwrap_or(0);
    }

    for (dst, iv) in block.iter_mut().zip(PASSWORD_AES_IV) {
        *dst ^= iv;
    }

    let cipher = Aes128::new(&PASSWORD_AES_KEY.into());
    cipher.encrypt_block((&mut block).into());

    let encoded = BASE64.encode(block);
    encoded.chars().take(8).collect()
}

/// Parse a Xiaomi `0x038F` manufacturer-specific payload (`p1.c.b` + `p1.c.c`).
#[must_use]
pub fn parse_manufacturer_payload(data: &[u8]) -> Option<XiaomiMiShareEvent> {
    if data.len() < 6 || data[0] < 3 || data[1] != 0x11 {
        return None;
    }

    let mut pos = 2usize;
    let mut device_id: Option<u16> = None;
    let mut name: Option<String> = None;

    for _ in 0..16 {
        if pos >= data.len() {
            break;
        }
        let header = data[pos];
        let tag = header & 0x0F;
        let len = usize::from((header >> 4) & 0x0F);

        match tag {
            0 | 1 | 2 | 15 => {
                pos += 1;
            }
            3 => {
                let start = pos + 1;
                let end = start.checked_add(len)?;
                let raw = data.get(start..end)?;
                if len > 0 {
                    name = Some(String::from_utf8_lossy(raw).into_owned());
                }
                pos = end;
            }
            4 => {
                let start = pos + 1;
                let end = start.checked_add(len.max(2))?;
                let bytes = data.get(start..start + 2)?;
                device_id = Some(u16::from_le_bytes([bytes[0], bytes[1]]));
                pos = end;
            }
            8 => {
                let start = pos + 1;
                let end = start.checked_add(len)?;
                let app = data.get(start..end)?;
                if app.is_empty() {
                    return None;
                }
                let action_type = app[0] & 0x07;
                match action_type {
                    0 => {
                        let id = device_id?;
                        let dev_name = name.filter(|s| !s.is_empty())?;
                        let busy = ((app[0] >> 7) & 1) != 0;
                        return Some(XiaomiMiShareEvent::Ability(XiaomiMiShareSighting {
                            device_id: id,
                            name: dev_name,
                            busy,
                        }));
                    }
                    3 if app.len() >= 5 => {
                        let phone_device_id = device_id?;
                        let flags = app[0] & 0xF8;
                        let accepted = flags == 0x20;
                        let target_pc_device_id = u16::from_le_bytes([app[1], app[2]]);
                        let task_id = u16::from_le_bytes([app[3], app[4]]);
                        return Some(XiaomiMiShareEvent::Response(XiaomiMiShareResponse {
                            phone_device_id,
                            target_pc_device_id,
                            task_id,
                            accepted,
                            error_code: flags,
                        }));
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    None
}

/// Explain why a `0x038F` payload could not be decoded, for live diagnostics.
#[must_use]
pub fn diagnose_manufacturer_payload(data: &[u8]) -> &'static str {
    if parse_manufacturer_payload(data).is_some() {
        return "decoded";
    }
    if data.len() < 6 {
        return "too-short";
    }
    if data[0] < 3 {
        return "length-prefix-below-3";
    }
    if data[1] != 0x11 {
        return "unexpected-second-byte";
    }

    let mut pos = 2usize;
    let mut has_device_id = false;
    let mut has_name = false;
    let mut action_type: Option<u8> = None;
    while pos < data.len() {
        let header = data[pos];
        let tag = header & 0x0F;
        let len = usize::from((header >> 4) & 0x0F);
        match tag {
            0 | 1 | 2 | 15 => pos += 1,
            3 | 4 | 8 => {
                let start = pos + 1;
                let Some(end) = start.checked_add(len) else {
                    return "tlv-overflow";
                };
                if end > data.len() {
                    return "truncated-tlv";
                }
                match tag {
                    3 => has_name = len > 0,
                    4 => has_device_id = len >= 2,
                    8 => action_type = data.get(start).copied(),
                    _ => {}
                }
                pos = end;
            }
            _ => return "unsupported-tlv-tag",
        }
    }

    match action_type {
        Some(action) if !matches!(action & 0x07, 0 | 3) => "unsupported-action-type",
        _ if !has_device_id => "missing-device-id",
        _ if !has_name => "missing-name",
        _ => "undecodable",
    }
}

/// Encode a PC → Phone `actionType == 1` BLE manufacturer payload (`o1.d.e`).
#[must_use]
pub fn build_transfer_request_packet(params: &XiaomiMiShareSessionParams) -> Vec<u8> {
    let clean_name = sanitize_pc_short_name(&params.short_name);
    let name_bytes = clean_name.as_bytes();
    let name_len = name_bytes.len().min(5);
    let name_slice = &name_bytes[..name_len];

    let total_len_byte = u8::try_from(name_len + 17).unwrap_or(22);
    let app_nibble = u8::try_from(name_len + 9).unwrap_or(14);
    let count_byte = if params.file_count > 250 {
        255
    } else {
        u8::try_from(params.file_count).unwrap_or(1)
    };
    let action_flags = match params.version {
        XiaomiMiShareVersion::V1SoftAp => 0x01, // actionType=1, remoteDeviceType=0 (PC), isSupport2_0=false
        XiaomiMiShareVersion::V2WifiP2p => 0x11, // actionType=1, remoteDeviceType=0 (PC), isSupport2_0=true (bit 4)
    };

    let pc_id_le = params.pc_device_id.to_le_bytes();
    let phone_id_le = params.target_phone_device_id.to_le_bytes();
    let task_id_le = params.task_id.to_le_bytes();
    let nonce_le = params.nonce.to_le_bytes();

    let mut out = Vec::with_capacity(18 + name_len);
    out.extend_from_slice(&[
        total_len_byte,
        0x11,
        0x00,
        0x11,
        0x02,
        0x24,
        pc_id_le[0],
        pc_id_le[1],
        (app_nibble << 4) | 0x08,
        action_flags,
        count_byte,
        params.channel,
        phone_id_le[0],
        phone_id_le[1],
        task_id_le[0],
        task_id_le[1],
        nonce_le[0],
        nonce_le[1],
    ]);
    out.extend_from_slice(name_slice);
    out
}

/// Encode a 14-byte cancel packet (`o1.d.b`).
#[must_use]
pub fn build_cancel_packet(
    pc_device_id: u16,
    target_phone_device_id: u16,
    task_id: u16,
) -> [u8; 14] {
    let pc_le = pc_device_id.to_le_bytes();
    let phone_le = target_phone_device_id.to_le_bytes();
    let task_le = task_id.to_le_bytes();
    [
        0x0D,
        0x11,
        0x00,
        0x11,
        0x12,
        0x24,
        pc_le[0],
        pc_le[1],
        0x58,
        0x0A,
        phone_le[0],
        phone_le[1],
        task_le[0],
        task_le[1],
    ]
}

const MD5_SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Streaming RFC 1321 MD5 hasher producing lowercase 32-char hex digests matching `r1.a.a`.
#[derive(Debug, Clone)]
pub struct Md5 {
    state: [u32; 4],
    total_bytes: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            total_bytes: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(input.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }

        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    #[must_use]
    pub fn finalize_bytes(mut self) -> [u8; 16] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = [0u8; 64];
            let rem = 64 - self.buf_len;
            self.update(&pad[..rem]);
        }
        if self.buf_len < 56 {
            let pad = [0u8; 56];
            self.update(&pad[..56 - self.buf_len]);
        }
        let len_le = bit_len.to_le_bytes();
        self.buf[56..64].copy_from_slice(&len_le);
        let final_block = self.buf;
        self.compress(&final_block);

        let mut digest = [0u8; 16];
        for (idx, word) in self.state.iter().enumerate() {
            digest[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        digest
    }

    #[must_use]
    pub fn finalize_hex(self) -> String {
        let bytes = self.finalize_bytes();
        let mut out = String::with_capacity(32);
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut words = [0u32; 16];
        for (idx, word) in words.iter_mut().enumerate() {
            let base = idx * 4;
            *word = u32::from_le_bytes([
                block[base],
                block[base + 1],
                block[base + 2],
                block[base + 3],
            ]);
        }

        let [mut a, mut b, mut c, mut d] = self.state;
        for step in 0..64 {
            let (func, word_idx) = match step {
                0..=15 => ((b & c) | ((!b) & d), step),
                16..=31 => ((d & b) | ((!d) & c), (5 * step + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * step + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * step) % 16),
            };
            let temp = a
                .wrapping_add(func)
                .wrapping_add(MD5_K[step])
                .wrapping_add(words[word_idx]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(temp.rotate_left(MD5_SHIFTS[step]));
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// Compute lowercase 32-char hex MD5 digest of an in-memory buffer.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_mi10s_ble_ability_packet() {
        let raw = [
            0x12, 0x11, 0x00, 0x11, 0x12, 0x63, b'M', b'i', b' ', b'1', b'0', b'S', 0x24, 0xb7,
            0xda, 0x38, 0xc8, 0x78, 0x00,
        ];
        assert_eq!(
            parse_manufacturer_payload(&raw),
            Some(XiaomiMiShareEvent::Ability(XiaomiMiShareSighting {
                device_id: 0xDAB7,
                name: "Mi 10S".to_owned(),
                busy: true,
            }))
        );

        let mut idle_pkt = raw;
        idle_pkt[16] = 0x48;
        assert_eq!(
            parse_manufacturer_payload(&idle_pkt),
            Some(XiaomiMiShareEvent::Ability(XiaomiMiShareSighting {
                device_id: 0xDAB7,
                name: "Mi 10S".to_owned(),
                busy: false,
            }))
        );
    }

    #[test]
    fn parses_phone_accept_and_reject_responses() {
        let accept = [
            0x0D, 0x11, 0x00, 0x11, 0x12, 0x24, 0xb7, 0xda, 0x58, 0x23, 0x34, 0x12, 0x78, 0x56,
        ];
        assert_eq!(
            parse_manufacturer_payload(&accept),
            Some(XiaomiMiShareEvent::Response(XiaomiMiShareResponse {
                phone_device_id: 0xDAB7,
                target_pc_device_id: 0x1234,
                task_id: 0x5678,
                accepted: true,
                error_code: 0x20,
            }))
        );

        let mut reject = accept;
        reject[9] = 0x13;
        assert_eq!(
            parse_manufacturer_payload(&reject),
            Some(XiaomiMiShareEvent::Response(XiaomiMiShareResponse {
                phone_device_id: 0xDAB7,
                target_pc_device_id: 0x1234,
                task_id: 0x5678,
                accepted: false,
                error_code: 0x10,
            }))
        );
    }

    #[test]
    fn diagnoses_mishare_payload_variants() {
        let ability = [
            0x12, 0x11, 0x00, 0x11, 0x12, 0x63, b'M', b'i', b' ', b'1', b'0', b'S', 0x24, 0xb7,
            0xda, 0x38, 0xc8, 0x78, 0x00,
        ];
        assert_eq!(diagnose_manufacturer_payload(&ability), "decoded");

        let response = [
            0x0D, 0x11, 0x00, 0x11, 0x12, 0x24, 0xb7, 0xda, 0x58, 0x23, 0x34, 0x12, 0x78, 0x56,
        ];
        assert_eq!(diagnose_manufacturer_payload(&response), "decoded");

        assert_eq!(diagnose_manufacturer_payload(&[0x01, 0x11]), "too-short");
        assert_eq!(
            diagnose_manufacturer_payload(&[0x12, 0x10, 0x00, 0x11, 0x12, 0x63]),
            "unexpected-second-byte"
        );

        let mut bad_tag = ability;
        bad_tag[2] = 0x7A;
        assert_eq!(
            diagnose_manufacturer_payload(&bad_tag),
            "unsupported-tlv-tag"
        );

        let mut unknown_action = ability;
        unknown_action[16] = 0x02;
        assert_eq!(
            diagnose_manufacturer_payload(&unknown_action),
            "unsupported-action-type"
        );
    }

    #[test]
    fn builds_valid_transfer_request_matching_android_scan_filter() {
        let pkt = build_transfer_request_packet(&XiaomiMiShareSessionParams {
            pc_device_id: 0x1234,
            target_phone_device_id: 0xDAB7,
            task_id: 0x9ABC,
            nonce: 0x04D2,
            short_name: "ZenShare-Desktop".to_owned(),
            file_count: 3,
            channel: 6,
            version: XiaomiMiShareVersion::V1SoftAp,
        });
        assert_eq!(pkt.len(), 23);
        assert_eq!(pkt[0], 22);
        assert_eq!(pkt[1], 0x11);
        assert_eq!(pkt[4], 0x02);
        assert_eq!(pkt[5], 0x24);
        assert_eq!(&pkt[6..8], &[0x34, 0x12]);
        assert_eq!(pkt[8], (14 << 4) | 8);
        assert_eq!(pkt[9], 0x01);
        assert_eq!(pkt[9] & 0x07, 1);
        assert_eq!(pkt[10], 3);
        assert_eq!(pkt[11], 6);
        assert_eq!(&pkt[12..14], &[0xb7, 0xda]);
        assert_eq!(&pkt[14..16], &[0xbc, 0x9a]);
        assert_eq!(&pkt[16..18], &[0xd2, 0x04]);
        assert_eq!(&pkt[18..], b"ZenSh");
    }

    #[test]
    fn builds_valid_v2_transfer_request_with_is_support_2_0_bit() {
        let pkt = build_transfer_request_packet(&XiaomiMiShareSessionParams {
            pc_device_id: 0x1234,
            target_phone_device_id: 0xDAB7,
            task_id: 0x9ABC,
            nonce: 0x04D2,
            short_name: "ZenShare-Desktop".to_owned(),
            file_count: 3,
            channel: 36,
            version: XiaomiMiShareVersion::V2WifiP2p,
        });
        assert_eq!(pkt.len(), 23);
        assert_eq!(pkt[9], 0x11);
        assert_eq!(pkt[9] & 0x07, 1);
        assert_eq!((pkt[9] >> 3) & 1, 0);
        assert_eq!((pkt[9] >> 4) & 1, 1);
        assert_eq!(pkt[10], 3);
        assert_eq!(pkt[11], 36);
        assert_eq!(&pkt[12..14], &[0xb7, 0xda]);
        assert_eq!(&pkt[14..16], &[0xbc, 0x9a]);
        assert_eq!(&pkt[16..18], &[0xd2, 0x04]);
        assert_eq!(&pkt[18..], b"ZenSh");
    }

    #[test]
    fn derives_v2_direct_ssid_and_empty_name_password() {
        let (v2_ssid, v2_psk) =
            derive_session_credentials(0x0A3F, "ZenPC", 0x04D2, XiaomiMiShareVersion::V2WifiP2p);
        let (v1_ssid, v1_psk) =
            derive_session_credentials(0x0A3F, "ZenPC", 0x04D2, XiaomiMiShareVersion::V1SoftAp);
        assert_eq!(v1_ssid, "ap_mishare_0a3f");
        assert_eq!(v2_ssid, "DIRECT-0a3f");
        assert_eq!(v2_psk, derive_ap_password(0x0A3F, "", 0x04D2));
        assert_eq!(v2_psk.len(), 8);
        assert_ne!(v2_psk, v1_psk);
    }

    #[test]
    fn sanitizes_pc_short_name_respecting_utf8_boundaries() {
        assert_eq!(sanitize_pc_short_name("ZenPC"), "ZenPC");
        assert_eq!(sanitize_pc_short_name("Desktop-123"), "Deskt");
        assert_eq!(sanitize_pc_short_name("我的电脑"), "我");
        assert_eq!(sanitize_pc_short_name("   "), "ZenPC");
    }

    #[test]
    fn derives_deterministic_ap_ssid_and_password() {
        assert_eq!(derive_ap_ssid(0x0A3F), "ap_mishare_0a3f");
        let p1 = derive_ap_password(0x1234, "ZenPC", 0x04D2);
        let p2 = derive_ap_password(0x1234, "ZenPC", 0x04D2);
        assert_eq!(p1.len(), 8);
        assert_eq!(p1, p2);
        assert_ne!(p1, derive_ap_password(0x1234, "ZenPC", 0x04D3));
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }
}
