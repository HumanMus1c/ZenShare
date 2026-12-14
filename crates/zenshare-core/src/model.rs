//! In-process application state models shared across orchestrator, UI, and CLI.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zenshare_mta::{
    OemBrand, PeerPresence, ProtocolKind, RadioStatus, ReceiveHealth, ScanHealth, TransferPhase,
};

use crate::config::Config;
use crate::device_source::MOCK_VERSION_SUFFIX;
use crate::history::{TransferDirection, TransferRecord};

/// Merged live + remembered peer entry exposed to GUI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub key: String,
    pub name: String,
    pub alias: Option<String>,
    pub brand: OemBrand,
    pub brand_id: Option<u8>,
    pub protocol: ProtocolKind,
    pub lan_address: Option<String>,
    pub presence: PeerPresence,
    pub supports_5ghz: bool,
    pub rssi: Option<i16>,
    pub pinned: bool,
    pub remembered: bool,
    pub last_seen_unix: u64,
    pub last_transfer_unix: Option<u64>,
    pub transfer_count: u32,
}

impl PeerRecord {
    #[must_use]
    pub fn display_name(&self) -> &str {
        self.alias
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.name)
    }
}

/// Files queued from Windows Explorer right-click / SendTo or CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSendIntent {
    pub id: u64,
    pub files: Vec<PathBuf>,
    pub total_bytes: u64,
    pub file_count: usize,
}

/// Pending incoming transfer confirmation prompt from a nearby phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingTransferPrompt {
    pub id: u64,
    pub sender_name: String,
    pub file_name: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub text_preview: Option<String>,
    pub pin_code: Option<String>,
}

/// v1 MiShare SoftAP credentials exposed while waiting for the phone to accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MishareHotspot {
    pub ssid: String,
    pub psk: String,
}

/// Live transfer state displayed in the GUI card and CLI output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTransfer {
    pub id: u64,
    pub direction: TransferDirection,
    pub peer_key: String,
    pub peer_name: String,
    pub phase: TransferPhase,
    pub bytes_sent: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub file_count: usize,
    pub primary_file_name: String,
    pub save_dir: Option<PathBuf>,
    pub hotspot: Option<MishareHotspot>,
    pub pin_code: Option<String>,
}

/// Application runtime health and configuration summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStatus {
    pub app_version: String,
    pub scan: ScanHealth,
    pub receive: ReceiveHealth,
    pub radio: RadioStatus,
    pub launch_at_login: bool,
    pub show_in_tray: bool,
}

impl AppStatus {
    #[must_use]
    pub fn is_mock(&self) -> bool {
        self.app_version.ends_with(MOCK_VERSION_SUFFIX)
    }
}

/// Complete atomic snapshot of application state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSnapshot {
    pub status: AppStatus,
    pub peers: Vec<PeerRecord>,
    pub pending_intent: Option<PendingSendIntent>,
    pub incoming_prompt: Option<IncomingTransferPrompt>,
    pub active_transfer: Option<ActiveTransfer>,
    pub history: Vec<TransferRecord>,
    pub config: Config,
}

/// Typed refusal returned by transfer commands.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransferCommandError {
    #[error("another transfer is already in progress")]
    Busy,
    #[error("peer {key} is offline or unknown")]
    UnknownPeer { key: String },
    #[error("invalid file selection: {message}")]
    InvalidFiles { message: String },
    #[error("no active transfer matches id {id}")]
    NoActiveTransfer { id: u64 },
    #[error("transfer subsystem unavailable: {message}")]
    Unavailable { message: String },
}

/// Typed refusal returned by configuration/device-memory commands.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigCommandError {
    #[error("remembered device {key} was not found")]
    UnknownPeer { key: String },
    #[error("invalid configuration: {message}")]
    Invalid { message: String },
    #[error("failed saving configuration: {message}")]
    SaveFailed { message: String },
}

/// Human-readable byte size formatter (`B`, `KB`, `MB`, `GB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    #[expect(
        clippy::cast_precision_loss,
        reason = "human-readable size display does not need >53-bit precision"
    )]
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
