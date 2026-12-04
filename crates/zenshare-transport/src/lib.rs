//! Transport adapters: Windows WinRT MTA (BLE + Wi-Fi Direct + TLS/WSS/HTTPS),
//! same-LAN LocalSend Protocol v2 (`LanDirectAdapter`), composite multiplexer,
//! `--mock` scripted adapter, and extension stubs.

pub mod adapter;
pub mod composite;
pub mod extensions;
pub mod http_receiver;
pub mod http_sender;
pub mod lan_direct;
pub mod lan_protocol;
pub mod mock;
pub mod tls;
pub mod web_share;

#[cfg(target_os = "windows")]
pub mod mta_windows;
#[cfg(target_os = "windows")]
pub mod windows_ble;
#[cfg(target_os = "windows")]
pub mod windows_ble_peripheral;
#[cfg(target_os = "windows")]
pub mod windows_wfd;
#[cfg(target_os = "windows")]
pub mod windows_wifi_sta;

pub use adapter::{
    DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck, ReceiverConfig,
    ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError, TransferEvent,
    TransferOutcomeInfo,
};
pub use composite::CompositeAdapter;
pub use lan_direct::LanDirectAdapter;
pub use web_share::{WebShareServer, WebShareSnapshot};
