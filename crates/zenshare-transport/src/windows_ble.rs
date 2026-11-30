//! Windows WinRT BLE Active Scanner and GATT Client (`00003331` / `00009955`).

use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementWatcherStoppedEventArgs,
    BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCommunicationStatus, GattSession, GattWriteOption,
};
use windows::Devices::Bluetooth::{BluetoothAdapter, BluetoothCacheMode, BluetoothLEDevice};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter, IBuffer};
use windows_core::GUID;
use zenshare_mta::ProtocolKind;
use zenshare_mta::ble::{
    BleSightingAccumulator, RawBleFrame, format_ble_mac, parse_service_data_16,
};
use zenshare_mta::constants::{
    AD_TYPE_SERVICE_DATA_16, CATSHARE_COMPAT_VERSION, CHAR_P2P_UUID, CHAR_STATUS_UUID,
    GATT_SERVICE_UUID,
};
use zenshare_mta::crypto::BleSecurity;
use zenshare_mta::models::{DeviceInfo, P2pInfo};

use crate::adapter::{DiscoveryHandle, LivePeer, TransferError};

fn uuid_to_guid(id: Uuid) -> GUID {
    GUID::from_u128(id.as_u128())
}

fn guid_to_uuid(guid: GUID) -> Uuid {
    Uuid::from_u128(guid.to_u128())
}

fn read_ibuffer(buffer: &IBuffer) -> Result<Vec<u8>, String> {
    let reader =
        DataReader::FromBuffer(buffer).map_err(|e| format!("DataReader::FromBuffer: {e}"))?;
    let len = reader
        .UnconsumedBufferLength()
        .map_err(|e| format!("UnconsumedBufferLength: {e}"))?;
    let mut bytes = vec![0u8; len as usize];
    if len > 0 {
        reader
            .ReadBytes(&mut bytes)
            .map_err(|e| format!("ReadBytes: {e}"))?;
    }
    Ok(bytes)
}

fn write_ibuffer(data: &[u8]) -> Result<IBuffer, String> {
    let writer = DataWriter::new().map_err(|e| format!("DataWriter::new: {e}"))?;
    writer
        .WriteBytes(data)
        .map_err(|e| format!("WriteBytes: {e}"))?;
    writer
        .DetachBuffer()
        .map_err(|e| format!("DetachBuffer: {e}"))
}

/// Probe whether the local host has a BLE-capable Bluetooth adapter.
pub async fn probe_bluetooth_radio() -> (bool, Option<String>) {
    tokio::task::spawn_blocking(|| {
        let Ok(op) = BluetoothAdapter::GetDefaultAsync() else {
            return (false, Some("无法查询系统蓝牙适配器".to_owned()));
        };
        match op.join() {
            Ok(adapter) => match adapter.IsLowEnergySupported() {
                Ok(true) => (true, None),
                Ok(false) => (
                    false,
                    Some("当前蓝牙适配器不支持低功耗蓝牙 (BLE)".to_owned()),
                ),
                Err(e) => (false, Some(format!("读取 BLE 能力失败: {e}"))),
            },
            Err(e) => (false, Some(format!("未检测到可用蓝牙适配器 ({e})"))),
        }
    })
    .await
    .unwrap_or_else(|e| (false, Some(format!("蓝牙探测任务异常: {e}"))))
}

/// Raw BLE advertisement packet paired with any MTA peer decoded from it.
#[derive(Debug, Clone)]
pub struct RawBlePacket {
    pub ble_address: u64,
    pub rssi: i16,
    pub local_name: Option<String>,
    pub service_uuids: Vec<Uuid>,
    pub raw_sections: Vec<Vec<u8>>,
    pub parsed_peer: Option<LivePeer>,
}

/// Start a WinRT BLE active watcher forwarding MTA peers over `peer_tx`.
pub fn start_ble_discovery(
    peer_tx: mpsc::UnboundedSender<LivePeer>,
) -> Result<DiscoveryHandle, String> {
    start_watcher(Some(peer_tx), None)
}

/// Start a diagnostic WinRT BLE active watcher emitting raw frames + parsed MTA sightings.
pub fn start_raw_ble_scan(
    raw_tx: mpsc::UnboundedSender<RawBlePacket>,
) -> Result<DiscoveryHandle, String> {
    start_watcher(None, Some(raw_tx))
}

fn start_watcher(
    peer_tx: Option<mpsc::UnboundedSender<LivePeer>>,
    raw_tx: Option<mpsc::UnboundedSender<RawBlePacket>>,
) -> Result<DiscoveryHandle, String> {
    let watcher =
        BluetoothLEAdvertisementWatcher::new().map_err(|e| format!("创建 BLE 扫描器失败: {e}"))?;
    watcher
        .SetScanningMode(BluetoothLEScanningMode::Active)
        .map_err(|e| format!("设置 BLE Active 扫描模式失败: {e}"))?;

    let accumulator = Arc::new(Mutex::new(BleSightingAccumulator::new()));
    let acc_clone = Arc::clone(&accumulator);

    let recv_token = watcher
        .Received(&TypedEventHandler::new(
            move |_sender: windows_core::Ref<'_, BluetoothLEAdvertisementWatcher>,
                  args: windows_core::Ref<'_, windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementReceivedEventArgs>| {
                handle_ble_received(args.as_ref(), &acc_clone, peer_tx.as_ref(), raw_tx.as_ref());
                Ok(())
            },
        ))
        .map_err(|e| format!("注册 BLE Received 回调失败: {e}"))?;

    let stop_token =
        watcher
            .Stopped(
                &TypedEventHandler::new(
                    |_sender: windows_core::Ref<'_, BluetoothLEAdvertisementWatcher>,
                     args: windows_core::Ref<
                        '_,
                        BluetoothLEAdvertisementWatcherStoppedEventArgs,
                    >| {
                        if let Some(args) = args.as_ref()
                            && let Ok(err) = args.Error()
                        {
                            debug!(?err, "WinRT BLE watcher stopped");
                        }
                        Ok(())
                    },
                ),
            )
            .ok();

    watcher
        .Start()
        .map_err(|e| format!("启动 WinRT BLE 扫描失败（请检查系统蓝牙开关）: {e}"))?;
    info!("WinRT BLE active discovery started");

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = stop_rx.await;
        let _ = watcher.Stop();
        let _ = watcher.RemoveReceived(recv_token);
        if let Some(tok) = stop_token {
            let _ = watcher.RemoveStopped(tok);
        }
        info!("WinRT BLE active discovery stopped");
    });

    Ok(DiscoveryHandle::new(stop_tx))
}

fn handle_ble_received(
    args: Option<
        &windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementReceivedEventArgs,
    >,
    accumulator: &Arc<Mutex<BleSightingAccumulator>>,
    peer_tx: Option<&mpsc::UnboundedSender<LivePeer>>,
    raw_tx: Option<&mpsc::UnboundedSender<RawBlePacket>>,
) {
    let Some(args) = args else {
        return;
    };
    let Ok(ble_address) = args.BluetoothAddress() else {
        return;
    };
    let rssi = args.RawSignalStrengthInDBm().unwrap_or(-70);
    let Ok(adv) = args.Advertisement() else {
        return;
    };

    let local_name = adv.LocalName().ok().map(|s| s.to_string());
    let mut service_uuids = Vec::new();
    if let Ok(uuids) = adv.ServiceUuids() {
        let count = uuids.Size().unwrap_or(0);
        for i in 0..count {
            if let Ok(guid) = uuids.GetAt(i) {
                service_uuids.push(guid_to_uuid(guid));
            }
        }
    }

    let mut raw_sections: Vec<Vec<u8>> = Vec::new();
    if let Ok(sections) = adv.DataSections() {
        let count = sections.Size().unwrap_or(0);
        for i in 0..count {
            if let Ok(sec) = sections.GetAt(i)
                && sec.DataType() == Ok(AD_TYPE_SERVICE_DATA_16)
                && let Ok(buf) = sec.Data()
                && let Ok(bytes) = read_ibuffer(&buf)
            {
                raw_sections.push(bytes);
            }
        }
    }

    let mut parsed_pairs: Vec<(u16, &[u8])> = Vec::new();
    for sec in &raw_sections {
        if let Some((uuid16, payload)) = parse_service_data_16(sec) {
            parsed_pairs.push((uuid16, payload));
        }
    }

    let frame = RawBleFrame {
        ble_address,
        rssi,
        local_name: local_name.as_deref(),
        service_uuids: &service_uuids,
        service_data_16: &parsed_pairs,
    };

    let now = Instant::now();
    let parsed_peer = accumulator
        .lock()
        .ok()
        .and_then(|mut guard| guard.ingest(&frame, now))
        .map(|sighting| {
            let mac = format_ble_mac(sighting.ble_address);
            LivePeer {
                key: format!("ble:{mac}"),
                name: sighting.name,
                brand: sighting.brand,
                brand_id: sighting.brand_id,
                protocol: ProtocolKind::Mta,
                ble_address: Some(sighting.ble_address),
                supports_5ghz: sighting.supports_5ghz,
                rssi: Some(sighting.rssi),
                seen_at: now,
            }
        });

    if let (Some(tx), Some(peer)) = (peer_tx, &parsed_peer) {
        let _ = tx.send(peer.clone());
    }
    if let Some(tx) = raw_tx {
        let _ = tx.send(RawBlePacket {
            ble_address,
            rssi,
            local_name,
            service_uuids,
            raw_sections,
            parsed_peer,
        });
    }
}

/// Connect via WinRT GATT to `ble_address`, read `DeviceInfo`, and write encrypted `P2pInfo`.
pub async fn gatt_exchange_p2p_credentials(
    ble_address: u64,
    sender_id: String,
    ssid: String,
    psk: String,
    local_p2p_mac: String,
    server_port: u16,
) -> Result<DeviceInfo, TransferError> {
    tokio::task::spawn_blocking(move || {
        gatt_exchange_blocking(
            ble_address,
            &sender_id,
            &ssid,
            &psk,
            &local_p2p_mac,
            server_port,
        )
    })
    .await
    .map_err(|e| TransferError::Ble(format!("GATT worker panicked: {e}")))?
}

fn gatt_exchange_blocking(
    ble_address: u64,
    sender_id: &str,
    ssid: &str,
    psk: &str,
    local_p2p_mac: &str,
    server_port: u16,
) -> Result<DeviceInfo, TransferError> {
    let device = BluetoothLEDevice::FromBluetoothAddressAsync(ble_address)
        .map_err(|e| TransferError::Ble(format!("FromBluetoothAddressAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("连接 BLE 设备失败: {e}")))?;

    let max_pdu_size = device
        .BluetoothDeviceId()
        .and_then(|dev_id| GattSession::FromDeviceIdAsync(&dev_id))
        .and_then(|op| op.join())
        .and_then(|session| session.MaxPduSize())
        .ok();

    let services_res = device
        .GetGattServicesForUuidAsync(uuid_to_guid(GATT_SERVICE_UUID))
        .map_err(|e| TransferError::Ble(format!("GetGattServicesForUuidAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("发现 GATT 服务失败: {e}")))?;

    let status = services_res
        .Status()
        .map_err(|e| TransferError::Ble(format!("GATT status: {e}")))?;
    if status != GattCommunicationStatus::Success {
        return Err(TransferError::Ble(format!(
            "GATT 服务发现状态异常: {status:?}"
        )));
    }

    let services = services_res
        .Services()
        .map_err(|e| TransferError::Ble(format!("Services(): {e}")))?;
    if services.Size().unwrap_or(0) == 0 {
        return Err(TransferError::Ble(
            "目标设备未暴露 MTA GATT 服务 (0x9955)".to_owned(),
        ));
    }
    let service = services
        .GetAt(0)
        .map_err(|e| TransferError::Ble(format!("GetAt(0): {e}")))?;

    let peer_info = read_peer_device_info(&service)?;
    let p2p_json =
        build_encrypted_p2p_payload(&peer_info, sender_id, ssid, psk, local_p2p_mac, server_port)?;
    info!(
        payload_bytes = p2p_json.len(),
        ?max_pdu_size,
        %sender_id,
        %local_p2p_mac,
        server_port,
        "Prepared encrypted GATT P2pInfo payload"
    );
    write_p2p_credentials(&service, &p2p_json)?;

    let _ = service.Close();
    let _ = device.Close();
    Ok(peer_info)
}

fn read_peer_device_info(
    service: &windows::Devices::Bluetooth::GenericAttributeProfile::GattDeviceService,
) -> Result<DeviceInfo, TransferError> {
    let status_chars = service
        .GetCharacteristicsForUuidAsync(uuid_to_guid(CHAR_STATUS_UUID))
        .map_err(|e| TransferError::Ble(format!("GetCharacteristics(0x9954): {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("获取 STATUS 特征失败: {e}")))?;
    let status_vec = status_chars
        .Characteristics()
        .map_err(|e| TransferError::Ble(format!("STATUS Characteristics: {e}")))?;
    if status_vec.Size().unwrap_or(0) == 0 {
        return Err(TransferError::Ble(
            "未找到 MTA CHAR_STATUS (0x9954)".to_owned(),
        ));
    }
    let status_char = status_vec
        .GetAt(0)
        .map_err(|e| TransferError::Ble(format!("STATUS GetAt(0): {e}")))?;

    let read_res = status_char
        .ReadValueWithCacheModeAsync(BluetoothCacheMode::Uncached)
        .map_err(|e| TransferError::Ble(format!("ReadValueAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("读取对端 DeviceInfo 失败: {e}")))?;
    if read_res.Status().ok() != Some(GattCommunicationStatus::Success) {
        return Err(TransferError::Ble(
            "读取对端 DeviceInfo 返回失败状态".to_owned(),
        ));
    }
    let raw_buf = read_res
        .Value()
        .map_err(|e| TransferError::Ble(format!("ReadResult::Value: {e}")))?;
    let raw_bytes = read_ibuffer(&raw_buf).map_err(TransferError::Ble)?;
    let peer_info: DeviceInfo = serde_json::from_slice(&raw_bytes)
        .map_err(|e| TransferError::Ble(format!("解析对端 DeviceInfo JSON 失败: {e}")))?;

    info!(
        mac = %peer_info.mac,
        state = peer_info.state,
        cat_share = ?peer_info.cat_share,
        has_key = peer_info.key.is_some(),
        key_len = peer_info.key.as_ref().map(String::len),
        "Read peer MTA DeviceInfo"
    );
    Ok(peer_info)
}

fn build_encrypted_p2p_payload(
    peer_info: &DeviceInfo,
    sender_id: &str,
    ssid: &str,
    psk: &str,
    local_p2p_mac: &str,
    server_port: u16,
) -> Result<Vec<u8>, TransferError> {
    let security = BleSecurity::new();
    let cipher = match peer_info.key.as_deref() {
        Some(pk) if !pk.trim().is_empty() => Some(
            security
                .derive_session_cipher(pk)
                .map_err(|e| TransferError::Ble(format!("ECDH 密钥派生失败: {e}")))?,
        ),
        _ => None,
    };

    let p2p_info = match &cipher {
        Some(c) => P2pInfo {
            id: Some(sender_id.to_owned()),
            ssid: c.encrypt(ssid),
            psk: c.encrypt(psk),
            mac: c.encrypt(local_p2p_mac),
            port: server_port,
            key: Some(security.encoded_public_key()),
            cat_share: Some(CATSHARE_COMPAT_VERSION),
        },
        None => P2pInfo {
            id: Some(sender_id.to_owned()),
            ssid: ssid.to_owned(),
            psk: psk.to_owned(),
            mac: local_p2p_mac.to_owned(),
            port: server_port,
            key: None,
            cat_share: Some(CATSHARE_COMPAT_VERSION),
        },
    };

    serde_json::to_vec(&p2p_info)
        .map_err(|e| TransferError::Ble(format!("序列化 P2pInfo 失败: {e}")))
}

fn write_p2p_credentials(
    service: &windows::Devices::Bluetooth::GenericAttributeProfile::GattDeviceService,
    p2p_json: &[u8],
) -> Result<(), TransferError> {
    let p2p_chars = service
        .GetCharacteristicsForUuidAsync(uuid_to_guid(CHAR_P2P_UUID))
        .map_err(|e| TransferError::Ble(format!("GetCharacteristics(0x9953): {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("获取 P2P 特征失败: {e}")))?;
    let p2p_vec = p2p_chars
        .Characteristics()
        .map_err(|e| TransferError::Ble(format!("P2P Characteristics: {e}")))?;
    if p2p_vec.Size().unwrap_or(0) == 0 {
        return Err(TransferError::Ble(
            "未找到 MTA CHAR_P2P (0x9953)".to_owned(),
        ));
    }
    let p2p_char = p2p_vec
        .GetAt(0)
        .map_err(|e| TransferError::Ble(format!("P2P GetAt(0): {e}")))?;

    let write_buf = write_ibuffer(p2p_json).map_err(TransferError::Ble)?;
    let write_status = p2p_char
        .WriteValueWithOptionAsync(&write_buf, GattWriteOption::WriteWithResponse)
        .map_err(|e| TransferError::Ble(format!("WriteValueWithOptionAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("写入 P2P 凭据失败: {e}")))?;
    if write_status != GattCommunicationStatus::Success {
        warn!(?write_status, "CHAR_P2P write did not report Success");
        return Err(TransferError::Ble(format!(
            "写入 P2P 凭据状态异常: {write_status:?}"
        )));
    }
    Ok(())
}
