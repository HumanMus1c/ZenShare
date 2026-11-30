//! Wire JSON models and credential generators for MTA.

use rand::Rng as _;
use serde::{Deserialize, Serialize};

/// Peer GATT `CHAR_STATUS` JSON payload (`00009954`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub state: i32,
    pub key: Option<String>,
    pub mac: String,
    #[serde(rename = "catShare", default)]
    pub cat_share: Option<i32>,
}

/// Sender GATT `CHAR_P2P` JSON payload (`00009953`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pInfo {
    #[serde(default)]
    pub id: Option<String>,
    pub ssid: String,
    pub psk: String,
    pub mac: String,
    pub port: u16,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(rename = "catShare", default)]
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

/// Generate a `DIRECT-XXXXXXXX` Wi-Fi Direct SSID (matching `P2pSenderService.kt`).
#[must_use]
pub fn generate_random_ssid() -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = rand::thread_rng();
    let suffix: String = (0..8)
        .map(|_| {
            let idx = rng.gen_range(0..CHARS.len());
            char::from(CHARS[idx])
        })
        .collect();
    format!("DIRECT-{suffix}")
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
