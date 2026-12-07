//! Extension slots for Huawei Share (LAN direct transfer lives in `crate::lan_direct`).

use std::path::PathBuf;

use tokio::sync::mpsc;
use zenshare_mta::ProtocolKind;

use crate::adapter::{
    BoxFuture, DiscoveryHandle, LivePeer, ProtocolAdapter, RadioCheck, TransferCancelToken,
    TransferError, TransferEvent, TransferOutcomeInfo,
};

/// Reserved adapter slot for same-LAN mDNS / HTTP direct transfer (`_zenshare._tcp.local`).
#[derive(Debug, Default)]
pub struct LanDirectStubAdapter;

impl ProtocolAdapter for LanDirectStubAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::LanDirect
    }

    fn supports_discovery(&self) -> bool {
        false
    }

    fn supports_receive(&self) -> bool {
        false
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(async { RadioCheck::default() })
    }

    fn start_discovery(
        &self,
        _peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        Box::pin(async {
            let (stop_tx, _stop_rx) = tokio::sync::oneshot::channel();
            Ok(DiscoveryHandle::new(stop_tx))
        })
    }

    fn send_files(
        &self,
        _local_device_name: String,
        _peer: LivePeer,
        _paths: Vec<PathBuf>,
        _prefer_5ghz: bool,
        _cancel: TransferCancelToken,
        _events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
        Box::pin(async {
            Err(TransferError::Server(
                "LAN mDNS direct adapter is not enabled in this build".to_owned(),
            ))
        })
    }
}

/// Reserved adapter slot for HarmonyOS / Huawei Share (`0xFE35` / `0xFDE2`).
#[derive(Debug, Default)]
pub struct HuaweiShareStubAdapter;

impl ProtocolAdapter for HuaweiShareStubAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::HuaweiShare
    }

    fn supports_discovery(&self) -> bool {
        false
    }

    fn supports_receive(&self) -> bool {
        false
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(async { RadioCheck::default() })
    }

    fn start_discovery(
        &self,
        _peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        Box::pin(async {
            let (stop_tx, _stop_rx) = tokio::sync::oneshot::channel();
            Ok(DiscoveryHandle::new(stop_tx))
        })
    }

    fn send_files(
        &self,
        _local_device_name: String,
        _peer: LivePeer,
        _paths: Vec<PathBuf>,
        _prefer_5ghz: bool,
        _cancel: TransferCancelToken,
        _events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
        Box::pin(async {
            Err(TransferError::Server(
                "Huawei Share adapter is reserved for future protocol implementation".to_owned(),
            ))
        })
    }
}
