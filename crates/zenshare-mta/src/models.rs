//! Wire JSON models and credential generators for MTA.

use rand::Rng as _;
use serde::{Deserialize, Serialize};

/// Peer GATT `CHAR_STATUS` JSON payload (`00009954`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub state: i32,
    pub key: Option<String>,
    #[serde(default)]
    pub mac: String,
    #[serde(rename = "catShare", default)]
    pub cat_share: Option<i32>,
}

/// Sender GATT `CHAR_P2P` JSON payload (`00009953`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub ssid: String,
    pub psk: String,
    pub mac: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(rename = "catShare", default, skip_serializing_if = "Option::is_none")]
    pub cat_share: Option<i32>,
}

/// Specification of a single file or text snippet in a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    pub name: String,
    pub size: u64,
    pub mime_type: String,
    pub text_content: Option<String>,
}

/// `sendRequest` WebSocket payload sent by the sender.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendRequest {
    pub task_id: String,
    pub id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub file_name: String,
    pub mime_type: String,
    pub file_count: usize,
    pub total_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cat_share_text: Option<String>,
}

/// `status` WebSocket payload (`type`: 1=ok, 2=error, 3=user refuse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferStatus {
    pub task_id: String,
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type")]
    pub status_type: i32,
    #[serde(default)]
    pub reason: String,
}

/// Generate a Wi-Fi Direct Spec §3.2.1 compliant `DIRECT-XX-YYYYYY` SSID.
#[must_use]
pub fn generate_random_ssid() -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = rand::thread_rng();
    let mut pick = |len: usize| -> String {
        (0..len)
            .map(|_| {
                let idx = rng.gen_range(0..CHARS.len());
                char::from(CHARS[idx])
            })
            .collect()
    };
    let prefix2 = pick(2);
    let suffix6 = pick(6);
    format!("DIRECT-{prefix2}-{suffix6}")
}

/// Generate an 8-character alphanumeric WPA2 passphrase.
#[must_use]
pub fn generate_random_psk() -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    (0..8)
        .map(|_| {
            let idx = rng.gen_range(0..CHARS.len());
            char::from(CHARS[idx])
        })
        .collect()
}

/// Generate a 4-hex-digit sender ID (`%04x`).
#[must_use]
pub fn generate_sender_id() -> String {
    let id: u16 = rand::thread_rng().r#gen();
    format!("{id:04x}")
}

/// Generate a fresh unique numeric transfer task ID (matching CatShare / mtapy).
#[must_use]
pub fn generate_task_id() -> String {
    let id: u32 = rand::thread_rng().gen_range(100_000..=999_999);
    id.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ssid_matches_wifi_p2p_two_hyphen_format() {
        for _ in 0..16 {
            let ssid = generate_random_ssid();
            assert_eq!(ssid.len(), 16);
            assert!(ssid.starts_with("DIRECT-"));
            assert_eq!(ssid.as_bytes()[9], b'-');
            assert!(
                ssid.as_bytes()[7..9]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            );
            assert!(
                ssid.as_bytes()[10..]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            );
        }
    }

    #[test]
    fn p2p_info_omits_cat_share_when_none() {
        let plain = P2pInfo {
            id: Some("1234".to_owned()),
            ssid: "DIRECT-AB-123456".to_owned(),
            psk: "Passw0rd".to_owned(),
            mac: "36:03:c8:3e:4d:2f".to_owned(),
            port: 8443,
            frequency: None,
            freq: None,
            key: None,
            cat_share: None,
        };
        let plain_json = serde_json::to_string(&plain).expect("serialize plain");
        assert!(!plain_json.contains("catShare"));
        assert!(!plain_json.contains("\"key\""));
        assert!(!plain_json.contains("frequency"));
        assert!(!plain_json.contains("freq"));

        let compat = P2pInfo {
            cat_share: Some(1),
            frequency: Some(2437),
            freq: Some(2437),
            ..plain
        };
        let compat_json = serde_json::to_string(&compat).expect("serialize compat");
        assert!(compat_json.contains("\"catShare\":1"));
        assert!(compat_json.contains("\"frequency\":2437"));
        assert!(compat_json.contains("\"freq\":2437"));
    }

    #[test]
    fn device_info_busy_payload_allows_missing_mac() {
        let busy_json = r#"{"state":1,"reason":0,"key":"MFkwEwYHKoZIzj0CAQY=","frequency":5180}"#;
        let info: DeviceInfo =
            serde_json::from_str(busy_json).expect("deserialize busy DeviceInfo");
        assert_eq!(info.state, 1);
        assert_eq!(info.mac, "");
        assert_eq!(info.key.as_deref(), Some("MFkwEwYHKoZIzj0CAQY="));
        assert_eq!(info.cat_share, None);
    }
}
