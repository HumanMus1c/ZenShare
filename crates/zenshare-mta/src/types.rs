//! Pure domain value types shared across MTA protocol, transport adapters, core engine, and UI.

use serde::{Deserialize, Serialize};

/// Discovery scanner state.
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

/// Transport protocol family for a discovered or remembered peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProtocolKind {
    #[default]
    Mta,
    LanDirect,
    HuaweiShare,
}

/// Live presence of a peer in the merged device list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerPresence {
    Online,
    Offline,
}

/// Stage of an in-flight or recently finished transfer.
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
