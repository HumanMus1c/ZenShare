//! Append-only tarpc service contract between the ZenShare agent and its clients.

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zenshare_core::brand::OemBrand;
use zenshare_core::config::Config;
use zenshare_core::device_source::MOCK_VERSION_SUFFIX;
use zenshare_core::history::TransferRecord;

/// Wire-protocol version. Bumped on breaking changes to wire-positional types.
///
/// v1: Initial ZenShare Windows MTA IPC contract.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum time the agent holds an `observe` request before returning a heartbeat.
pub const OBSERVE_HOLD: Duration = Duration::from_secs(20);

/// Monotonic generation stamp on [`AgentSnapshot`]. `0` is the client "nothing seen" sentinel.
pub type Generation = u64;

/// Which client process is connecting to the agent. Append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientKind {
    Gui,
    Cli,
    ContextMenu,
}

/// Discovery scanner state. Append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanHealth {
    Idle,
    Scanning,
    Unavailable { reason: String },
}

/// Host wireless hardware availability for MTA.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioStatus {
    pub bluetooth_available: bool,
    pub wifi_direct_available: bool,
    pub bluetooth_detail: Option<String>,
    pub wifi_direct_detail: Option<String>,
}

/// Transport protocol family for a discovered or remembered peer. Append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProtocolKind {
    #[default]
    Mta,
    LanDirect,
    HuaweiShare,
}

/// Live presence of a peer in the merged device list. Append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerPresence {
    Online,
    Offline,
}

/// Merged live + remembered peer entry exposed to GUI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub key: String,
    pub name: String,
    pub alias: Option<String>,
    pub brand: OemBrand,
    pub brand_id: Option<u8>,
    pub protocol: ProtocolKind,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSendIntent {
    pub id: u64,
    pub files: Vec<PathBuf>,
    pub total_bytes: u64,
    pub file_count: usize,
}

/// Stage of an in-flight or recently finished transfer. Append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferPhase {
    Preparing,
    GattHandshake,
    StartingWifiDirect,
    WaitingPeerConnect,
    WaitingPeerAccept,
    Transferring,
    Completed,
    Rejected,
    Cancelled,
    Failed { message: String },
}

impl TransferPhase {
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Rejected | Self::Cancelled | Self::Failed { .. }
        )
    }
}

/// Live transfer state displayed in the GUI card and CLI output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTransfer {
    pub id: u64,
    pub peer_key: String,
    pub peer_name: String,
    pub phase: TransferPhase,
    pub bytes_sent: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub file_count: usize,
    pub primary_file_name: String,
}

/// Agent process health and configuration flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    pub protocol_version: u32,
    pub agent_version: String,
    pub scan: ScanHealth,
    pub radio: RadioStatus,
    pub launch_at_login: bool,
    pub show_in_tray: bool,
}

impl AgentStatus {
    #[must_use]
    pub fn is_mock(&self) -> bool {
        self.agent_version.ends_with(MOCK_VERSION_SUFFIX)
    }
}

/// Complete atomic snapshot of agent state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSnapshot {
    pub status: AgentStatus,
    pub peers: Vec<PeerRecord>,
    pub pending_intent: Option<PendingSendIntent>,
    pub active_transfer: Option<ActiveTransfer>,
    pub history: Vec<TransferRecord>,
    pub config: Config,
}

/// Snapshot paired with its monotonic generation counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub generation: Generation,
    pub snapshot: AgentSnapshot,
}

/// Typed refusal returned by transfer RPCs. Append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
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

/// Typed refusal returned by configuration/device-memory RPCs. Append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ConfigCommandError {
    #[error("remembered device {key} was not found")]
    UnknownPeer { key: String },
    #[error("invalid configuration: {message}")]
    Invalid { message: String },
    #[error("failed saving configuration: {message}")]
    SaveFailed { message: String },
}

/// Append-only tarpc RPC interface served by `zenshare-agent`.
///
/// Method order is wire-positional in bincode/tarpc: `protocol_version` MUST remain method 0.
#[tarpc::service]
pub trait Agent {
    /// Method 0: wire-stable protocol version probe.
    async fn protocol_version() -> u32;
    /// Declare client role after version agreement.
    async fn declare_client(kind: ClientKind);
    /// Probe current agent status without declaring a client.
    async fn status() -> AgentStatus;
    /// Request graceful agent teardown (used when switching between mock/hardware).
    async fn request_shutdown();
    /// Long-poll until snapshot generation differs from `since` or [`OBSERVE_HOLD`] elapses.
    async fn observe(since: Generation) -> Observation;
    /// Enable or pause BLE discovery scanning.
    async fn set_scanning(enabled: bool);
    /// Enqueue file paths from Windows Explorer right-click or CLI into the debounced intent batcher.
    async fn enqueue_send_intent(paths: Vec<PathBuf>) -> u64;
    /// Clear the current pending quick-send file batch.
    async fn clear_send_intent();
    /// Start sending `paths` to `peer_key`, returning the assigned transfer ID.
    async fn send_files(peer_key: String, paths: Vec<PathBuf>)
    -> Result<u64, TransferCommandError>;
    /// Cancel an active transfer by ID.
    async fn cancel_transfer(transfer_id: u64) -> Result<(), TransferCommandError>;
    /// Update user alias and pinned flag for a peer (remembers it if only online so far).
    async fn update_remembered_device(
        peer_key: String,
        alias: Option<String>,
        pinned: bool,
    ) -> Result<(), ConfigCommandError>;
    /// Remove a device from persistent remembered storage.
    async fn forget_device(peer_key: String) -> Result<(), ConfigCommandError>;
    /// Re-read `config.toml` from disk and reconcile tray/autostart/device name.
    async fn reload_config() -> Result<(), ConfigCommandError>;
}
