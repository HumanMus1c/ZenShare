//! Transport adapters: Windows WinRT MTA (BLE + Wi-Fi Direct + TLS/WSS/HTTPS),
//! `--mock` scripted adapter, and extension stubs (LAN mDNS / Huawei Share).

pub mod adapter;
pub mod extensions;
pub mod http_receiver;
pub mod http_sender;
pub mod mock;
pub mod tls;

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
