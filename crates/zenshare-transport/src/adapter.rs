//! Abstract transport adapter boundary shared by hardware, mock, and future protocols.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use zenshare_mta::archive::ExtractedFile;
use zenshare_mta::{OemBrand, ProtocolKind, TransferPhase};

/// Live sighting of a nearby peer emitted by a [`ProtocolAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePeer {
    pub key: String,
    pub name: String,
    pub brand: OemBrand,
    pub brand_id: Option<u8>,
    pub protocol: ProtocolKind,
    pub ble_address: Option<u64>,
    pub lan_address: Option<String>,
    pub xiaomi_device_id: Option<u16>,
    pub supports_5ghz: bool,
    pub rssi: Option<i16>,
    pub seen_at: Instant,
}

/// Live radio readiness snapshot reported by an adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RadioCheck {
    pub bluetooth_available: bool,
    pub wifi_direct_available: bool,
    pub ble_peripheral_supported: bool,
    pub bluetooth_detail: Option<String>,
    pub wifi_direct_detail: Option<String>,
    pub ble_peripheral_detail: Option<String>,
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
    Progress {
        bytes_sent: u64,
        total_bytes: u64,
    },
    /// v1 SoftAP credentials, emitted once the hotspot is ready and before peer accept.
    Hotspot {
        ssid: String,
        psk: String,
    },
    /// Out-of-band 4-digit verification PIN negotiated via UKEY2 (Nearby Share / Quick Share).
    PinCode(String),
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

/// Configuration passed to [`ProtocolAdapter::start_receiver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverConfig {
    pub local_device_name: String,
    pub prefer_5ghz: bool,
    pub save_dir: PathBuf,
    pub auto_accept: bool,
}

/// Interactive incoming transfer prompt emitted to the core orchestrator / UI.
#[derive(Debug)]
pub struct IncomingTransferOffer {
    pub id: u64,
    pub sender_name: String,
    pub file_name: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub text_content: Option<String>,
    pub pin_code: Option<String>,
    pub cancel: TransferCancelToken,
    pub decision_tx: oneshot::Sender<bool>,
}

/// Lifecycle events emitted by a running passive receiver.
#[derive(Debug)]
pub enum ReceiverEvent {
    Offer(IncomingTransferOffer),
    TransferStarted {
        id: u64,
        sender_name: String,
        file_name: String,
        file_count: usize,
        total_bytes: u64,
        cancel: TransferCancelToken,
    },
    Progress {
        id: u64,
        phase: TransferPhase,
        bytes_received: u64,
        total_bytes: u64,
    },
    TransferFinished {
        id: u64,
        sender_name: String,
        saved_files: Vec<ExtractedFile>,
        text_content: Option<String>,
        total_bytes: u64,
        result: Result<(), TransferError>,
    },
    ReceiverError(String),
}

/// Handle controlling a running passive receiver (stops advertising/server on drop).
pub struct ReceiverHandle {
    stop_tx: Option<oneshot::Sender<()>>,
}

impl ReceiverHandle {
    #[must_use]
    pub fn new(stop_tx: oneshot::Sender<()>) -> Self {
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

impl Drop for ReceiverHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable discovery + send + receive transport (MTA WinRT, Mock, future LAN/Huawei).
pub trait ProtocolAdapter: Send + Sync {
    fn kind(&self) -> ProtocolKind;

    /// Whether this adapter runs an active discovery stream when registered in a composite.
    fn supports_discovery(&self) -> bool {
        true
    }

    /// Whether this adapter runs an active receiver server when registered in a composite.
    fn supports_receive(&self) -> bool {
        true
    }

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

    fn start_receiver(
        &self,
        _config: ReceiverConfig,
        _events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        Box::pin(async move { Err("此传输协议暂不支持接收文件".to_owned()) })
    }

    fn trigger_mock_incoming(&self) -> Result<(), String> {
        Err("not in mock mode".to_owned())
    }

    /// Opportunistically prepare underlying transport/P2P state while the user picks files.
    fn prewarm_peer(&self, _peer: LivePeer) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Cancel an in-flight or held background pre-warm session (`None` cancels any active session).
    fn cancel_prewarm(&self, _peer_key: Option<String>) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}
