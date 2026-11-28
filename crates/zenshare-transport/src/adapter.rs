//! Abstract transport adapter boundary shared by hardware, mock, and future protocols.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use thiserror::Error;
use tokio::sync::mpsc;
use zenshare_core::brand::OemBrand;
use zenshare_ipc::{ProtocolKind, TransferPhase};

/// Live sighting of a nearby peer emitted by a [`ProtocolAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePeer {
    pub key: String,
    pub name: String,
    pub brand: OemBrand,
    pub brand_id: Option<u8>,
    pub protocol: ProtocolKind,
    pub ble_address: Option<u64>,
    pub supports_5ghz: bool,
    pub rssi: Option<i16>,
    pub seen_at: Instant,
}

/// Live radio readiness snapshot reported by an adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RadioCheck {
    pub bluetooth_available: bool,
    pub wifi_direct_available: bool,
    pub bluetooth_detail: Option<String>,
    pub wifi_direct_detail: Option<String>,
}

/// Cooperative cancellation token for an in-flight transfer.
#[derive(Debug, Clone, Default)]
pub struct TransferCancelToken {
    cancelled: Arc<AtomicBool>,
}

impl TransferCancelToken {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Progress/phase events emitted during a transfer.
#[derive(Debug, Clone)]
pub enum TransferEvent {
    Phase(TransferPhase),
    Progress { bytes_sent: u64, total_bytes: u64 },
}

/// Terminal metadata from a completed transfer (used to update device memory).
#[derive(Debug, Clone, Default)]
pub struct TransferOutcomeInfo {
    pub peer_p2p_mac: Option<String>,
    pub bytes_sent: u64,
}

/// Failures surfaced by a transport adapter.
#[derive(Debug, Error)]
pub enum TransferError {
    #[error("peer rejected the transfer")]
    Rejected,
    #[error("transfer cancelled")]
    Cancelled,
    #[error("no files to send: {0}")]
    InvalidFiles(String),
    #[error("BLE/GATT error: {0}")]
    Ble(String),
    #[error("Wi-Fi Direct error: {0}")]
    WifiDirect(String),
    #[error("HTTP/WebSocket server error: {0}")]
    Server(String),
    #[error("timed out waiting for peer: {0}")]
    Timeout(String),
}

/// Handle controlling a running discovery stream (drops/stops on drop).
pub struct DiscoveryHandle {
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl DiscoveryHandle {
    #[must_use]
    pub fn new(stop_tx: tokio::sync::oneshot::Sender<()>) -> Self {
        Self {
            stop_tx: Some(stop_tx),
        }
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for DiscoveryHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable discovery + send transport (MTA WinRT, Mock, future LAN/Huawei).
pub trait ProtocolAdapter: Send + Sync {
    fn kind(&self) -> ProtocolKind;

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck>;

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>>;

    fn send_files(
        &self,
        local_device_name: String,
        peer: LivePeer,
        paths: Vec<PathBuf>,
        prefer_5ghz: bool,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>>;
}
