//! Transport adapters: Windows WinRT MTA (BLE + Wi-Fi Direct + TLS/WSS/HTTPS),
//! same-LAN LocalSend Protocol v2 (`LanDirectAdapter`), Google Nearby Share / Quick Share
//! (`NearbyShareAdapter`), composite multiplexer, `--mock` scripted adapter, and stubs.

pub mod adapter;
pub mod ble_bus;
pub mod composite;
pub mod extensions;
pub mod http_receiver;
pub mod http_sender;
pub mod lan_direct;
pub mod lan_protocol;
pub mod mock;
pub mod nearby_share;
pub mod tls;
pub mod xiaomi_mishare_server;
pub mod xiaomi_mishare_tls;

#[cfg(target_os = "windows")]
pub mod mta_windows;
#[cfg(target_os = "windows")]
pub mod oppo_oshare_windows;
#[cfg(target_os = "windows")]
pub mod windows_ble;
#[cfg(target_os = "windows")]
pub mod windows_ble_peripheral;
#[cfg(target_os = "windows")]
pub mod windows_wfd;
#[cfg(target_os = "windows")]
pub mod windows_wifi_sta;
#[cfg(target_os = "windows")]
pub mod xiaomi_mishare_send;

use std::sync::Arc;

pub use adapter::{
    DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck, ReceiverConfig,
    ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError, TransferEvent,
    TransferOutcomeInfo,
};
pub use ble_bus::{BleAdvFrame, BleRadioBus, BleScanSubscription};
pub use composite::CompositeAdapter;
pub use lan_direct::LanDirectAdapter;
pub use nearby_share::NearbyShareAdapter;
#[cfg(target_os = "windows")]
pub use oppo_oshare_windows::OppoOShareAdapter;
#[cfg(target_os = "windows")]
pub use xiaomi_mishare_send::XiaomiMiShareAdapter;

/// Build the default Windows multi-protocol adapter registry:
/// MTA baseline (`MtaWindowsAdapter`), OEM proprietary enhancements (`XiaomiMiShareAdapter`,
/// `OppoOShareAdapter`), same-LAN protocols (`LanDirectAdapter`, `NearbyShareAdapter`),
/// all sharing a single [`BleRadioBus`].
#[cfg(target_os = "windows")]
#[must_use]
pub fn build_default_windows_adapter() -> Arc<dyn ProtocolAdapter> {
    build_default_windows_adapter_with_lan_identity(None)
}

/// Build the default Windows multi-protocol adapter registry while persisting the
/// LocalSend v2 LAN TLS identity at `lan_identity_path` (when provided).
#[cfg(target_os = "windows")]
#[must_use]
pub fn build_default_windows_adapter_with_lan_identity(
    lan_identity_path: Option<std::path::PathBuf>,
) -> Arc<dyn ProtocolAdapter> {
    let ble_bus = BleRadioBus::windows_shared();
    Arc::new(CompositeAdapter::from_adapters(vec![
        Arc::new(mta_windows::MtaWindowsAdapter::with_ble_bus(Arc::clone(
            &ble_bus,
        ))),
        Arc::new(XiaomiMiShareAdapter::with_ble_bus(Arc::clone(&ble_bus))),
        Arc::new(OppoOShareAdapter::with_ble_bus(Arc::clone(&ble_bus))),
        Arc::new(LanDirectAdapter::with_identity_path(lan_identity_path)),
        Arc::new(NearbyShareAdapter::with_ble_bus(ble_bus)),
    ]))
}
