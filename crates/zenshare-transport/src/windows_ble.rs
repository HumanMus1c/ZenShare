//! Windows WinRT BLE Active Scanner and GATT Client (`00003331` / `00009955`).

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};
use uuid::Uuid;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
    BluetoothLEAdvertisementPublisherStatusChangedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEAdvertisementWatcherStoppedEventArgs, BluetoothLEManufacturerData,
    BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattCommunicationStatus, GattDeviceService, GattSession, GattWriteOption,
};
use windows::Devices::Bluetooth::{
    BluetoothAdapter, BluetoothAddressType, BluetoothCacheMode, BluetoothLEDevice,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter, IBuffer};
use windows_core::GUID;
use zenshare_mta::ble::{BleSightingAccumulator, format_ble_mac};
use zenshare_mta::constants::{
    AD_TYPE_SERVICE_DATA_16, CATSHARE_COMPAT_VERSION, CHAR_P2P_UUID, CHAR_STATUS_UUID,
    GATT_SERVICE_UUID,
};
use zenshare_mta::crypto::BleSecurity;
use zenshare_mta::models::{DeviceInfo, P2pInfo};
use zenshare_mta::oppo_oshare::OppoOShareAccumulator;
use zenshare_mta::xiaomi_mishare::{
    MISHARE_COMPANY_ID, XiaomiMiShareEvent, parse_manufacturer_payload,
};
use zenshare_mta::{OemBrand, ProtocolKind};

use crate::adapter::{DiscoveryHandle, LivePeer, TransferError};
use crate::ble_bus::{BleAdvFrame, BleRadioBus};

static ADDR_TYPE_CACHE: OnceLock<Mutex<HashMap<u64, BluetoothAddressType>>> = OnceLock::new();

/// Guard owning a running WinRT ManufacturerData BLE advertisement publisher.
pub struct BleManufacturerAdvGuard {
    publisher: BluetoothLEAdvertisementPublisher,
    status_token: Option<i64>,
    label: &'static str,
}

/// Backwards-compatible alias for [`BleManufacturerAdvGuard`].
pub type XiaomiBlePublisherGuard = BleManufacturerAdvGuard;

impl Drop for BleManufacturerAdvGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.status_token.take() {
            let _ = self.publisher.RemoveStatusChanged(tok);
        }
        let _ = self.publisher.Stop();
        debug!(
            label = self.label,
            "[BLE-ADV] Stopped manufacturer publisher"
        );
    }
}

/// Start advertising a ManufacturerData (`0xFF`) packet for `company_id` via WinRT BLE.
pub fn start_manufacturer_adv(
    company_id: u16,
    payload: &[u8],
    label: &'static str,
) -> Result<BleManufacturerAdvGuard, TransferError> {
    let publisher = BluetoothLEAdvertisementPublisher::new()
        .map_err(|e| TransferError::Ble(format!("创建 {label} BLE 广播失败: {e}")))?;
    let adv = publisher
        .Advertisement()
        .map_err(|e| TransferError::Ble(format!("获取 BLE Advertisement 失败: {e}")))?;
    let mfg_list = adv
        .ManufacturerData()
        .map_err(|e| TransferError::Ble(format!("获取 ManufacturerData 集合失败: {e}")))?;
    let data_buf = write_ibuffer(payload).map_err(TransferError::Ble)?;
    let mfg = BluetoothLEManufacturerData::Create(company_id, &data_buf)
        .map_err(|e| TransferError::Ble(format!("构造 {label} 广播负载失败: {e}")))?;
    mfg_list
        .Append(&mfg)
        .map_err(|e| TransferError::Ble(format!("写入 ManufacturerData 失败: {e}")))?;

    let status_token = publisher
        .StatusChanged(&TypedEventHandler::new(
            move |_sender: windows_core::Ref<'_, BluetoothLEAdvertisementPublisher>,
                  args: windows_core::Ref<
                '_,
                BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
            >| {
                if let Some(args) = args.as_ref()
                    && let Ok(status) = args.Status()
                {
                    let err = args.Error().ok();
                    if status == BluetoothLEAdvertisementPublisherStatus::Aborted {
                        warn!(label, ?status, ?err, "[BLE-ADV] Publisher aborted");
                    } else {
                        debug!(label, ?status, ?err, "[BLE-ADV] Publisher status");
                    }
                }
                Ok(())
            },
        ))
        .ok();

    publisher
        .Start()
        .map_err(|e| TransferError::Ble(format!("启动 {label} BLE 广播失败: {e}")))?;
    info!(
        label,
        company_id = format_args!("0x{company_id:04x}"),
        payload_len = payload.len(),
        "[BLE-ADV] Started manufacturer advertisement"
    );
    Ok(BleManufacturerAdvGuard {
        publisher,
        status_token,
        label,
    })
}

/// Start advertising a Xiaomi `0x038F` PC transfer/cancel manufacturer packet via WinRT BLE.
pub fn start_xiaomi_mishare_adv(payload: &[u8]) -> Result<BleManufacturerAdvGuard, TransferError> {
    start_manufacturer_adv(MISHARE_COMPANY_ID, payload, "0x038F")
}

fn addr_type_cache() -> &'static Mutex<HashMap<u64, BluetoothAddressType>> {
    ADDR_TYPE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember_addr_type(ble_address: u64, addr_type: BluetoothAddressType) {
    if addr_type == BluetoothAddressType::Unspecified {
        return;
    }
    let Ok(mut cache) = addr_type_cache().lock() else {
        return;
    };
    if cache.len() >= 512 && !cache.contains_key(&ble_address) {
        cache.clear();
    }
    cache.insert(ble_address, addr_type);
}

fn lookup_addr_type(ble_address: u64) -> Option<BluetoothAddressType> {
    addr_type_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(&ble_address).copied())
}

pub(crate) fn uuid_to_guid(id: Uuid) -> GUID {
    GUID::from_u128(id.as_u128())
}

fn guid_to_uuid(guid: GUID) -> Uuid {
    Uuid::from_u128(guid.to_u128())
}

pub(crate) fn read_ibuffer(buffer: &IBuffer) -> Result<Vec<u8>, String> {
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

pub(crate) fn write_ibuffer(data: &[u8]) -> Result<IBuffer, String> {
    let writer = DataWriter::new().map_err(|e| format!("DataWriter::new: {e}"))?;
    writer
        .WriteBytes(data)
        .map_err(|e| format!("WriteBytes: {e}"))?;
    writer
        .DetachBuffer()
        .map_err(|e| format!("DetachBuffer: {e}"))
}

fn probe_bluetooth_radio_blocking() -> (bool, Option<String>) {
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
}

/// Probe whether the local host has a BLE-capable Bluetooth adapter.
///
/// `spawn_blocking` requires a Tokio reactor; callers outside one (for example GPUI's executor)
/// would otherwise panic with "there is no reactor running" and abort the process.
pub async fn probe_bluetooth_radio() -> (bool, Option<String>) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::spawn_blocking(probe_bluetooth_radio_blocking)
            .await
            .unwrap_or_else(|e| (false, Some(format!("蓝牙探测任务异常: {e}"))))
    } else {
        probe_bluetooth_radio_blocking()
    }
}

/// Raw BLE advertisement packet paired with any MTA peer decoded from it.
#[derive(Debug, Clone)]
pub struct RawBlePacket {
    pub ble_address: u64,
    pub rssi: i16,
    pub local_name: Option<String>,
    pub service_uuids: Vec<Uuid>,
    pub raw_sections: Vec<Vec<u8>>,
    pub manufacturer_sections: Vec<(u16, Vec<u8>)>,
    pub parsed_peer: Option<LivePeer>,
}

/// Start a diagnostic BLE watcher on the shared [`BleRadioBus`] emitting raw frames + decoded sightings.
pub fn start_raw_ble_scan(
    raw_tx: mpsc::UnboundedSender<RawBlePacket>,
) -> Result<DiscoveryHandle, String> {
    let mut sub = BleRadioBus::windows_shared().subscribe()?;
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut accumulator = BleSightingAccumulator::new();
        let mut oshare_accumulator = OppoOShareAccumulator::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                maybe_frame = sub.recv() => {
                    let Some(frame) = maybe_frame else { break };
                    let packet = decode_raw_ble_packet(&frame, &mut accumulator, &mut oshare_accumulator);
                    if raw_tx.send(packet).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Ok(DiscoveryHandle::new(stop_tx))
}

fn decode_raw_ble_packet(
    frame: &BleAdvFrame,
    accumulator: &mut BleSightingAccumulator,
    oshare_accumulator: &mut OppoOShareAccumulator,
) -> RawBlePacket {
    let xiaomi_peer = frame
        .manufacturer_sections
        .iter()
        .filter(|(company_id, _)| *company_id == MISHARE_COMPANY_ID)
        .find_map(|(_, bytes)| match parse_manufacturer_payload(bytes) {
            Some(XiaomiMiShareEvent::Ability(sighting)) => Some(LivePeer {
                key: format!("mishare:{:04x}", sighting.device_id),
                name: sighting.name,
                brand: OemBrand::Xiaomi,
                brand_id: Some(31),
                protocol: ProtocolKind::XiaomiMiShare,
                ble_address: Some(frame.ble_address),
                lan_address: None,
                xiaomi_device_id: Some(sighting.device_id),
                supports_5ghz: true,
                rssi: Some(frame.rssi),
                seen_at: frame.received_at,
            }),
            _ => None,
        });

    let service_data_16 = frame.parsed_service_data_16();
    let raw_mta = frame.as_mta_raw_frame(&service_data_16);
    let mta_peer = accumulator
        .ingest(&raw_mta, frame.received_at)
        .map(|sighting| LivePeer {
            key: format!("ble:{}", format_ble_mac(sighting.ble_address)),
            name: sighting.name,
            brand: sighting.brand,
            brand_id: sighting.brand_id,
            protocol: ProtocolKind::Mta,
            ble_address: Some(sighting.ble_address),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: sighting.supports_5ghz,
            rssi: Some(sighting.rssi),
            seen_at: frame.received_at,
        });

    let oshare_peer = oshare_accumulator
        .ingest(
            frame.ble_address,
            frame.rssi,
            &service_data_16,
            frame.received_at,
        )
        .map(|sighting| LivePeer {
            key: format!("oshare:{}", sighting.device_id.to_ascii_lowercase()),
            name: sighting.name,
            brand: OemBrand::Oppo,
            brand_id: Some(10),
            protocol: ProtocolKind::OppoOShare,
            ble_address: Some(sighting.ble_address),
            lan_address: None,
            xiaomi_device_id: None,
            supports_5ghz: sighting.supports_5ghz,
            rssi: Some(sighting.rssi),
            seen_at: frame.received_at,
        });

    RawBlePacket {
        ble_address: frame.ble_address,
        rssi: frame.rssi,
        local_name: frame.local_name.clone(),
        service_uuids: frame.service_uuids.clone(),
        raw_sections: frame.service_data_16_raw.clone(),
        manufacturer_sections: frame.manufacturer_sections.clone(),
        parsed_peer: xiaomi_peer.or(oshare_peer).or(mta_peer),
    }
}

/// Start the single WinRT BLE active watcher forwarding protocol-agnostic [`BleAdvFrame`]s to [`BleRadioBus`].
pub(crate) fn start_raw_ble_frame_watcher(
    frame_tx: mpsc::UnboundedSender<BleAdvFrame>,
) -> Result<DiscoveryHandle, String> {
    let watcher =
        BluetoothLEAdvertisementWatcher::new().map_err(|e| format!("创建 BLE 扫描器失败: {e}"))?;
    watcher
        .SetScanningMode(BluetoothLEScanningMode::Active)
        .map_err(|e| format!("设置 BLE Active 扫描模式失败: {e}"))?;

    let recv_token = watcher
        .Received(&TypedEventHandler::new(
            move |_sender: windows_core::Ref<'_, BluetoothLEAdvertisementWatcher>,
                  args: windows_core::Ref<'_, windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementReceivedEventArgs>| {
                if let Some(frame) = extract_ble_adv_frame(args.as_ref()) {
                    let _ = frame_tx.send(frame);
                }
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

fn extract_ble_adv_frame(
    args: Option<
        &windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementReceivedEventArgs,
    >,
) -> Option<BleAdvFrame> {
    let args = args?;
    let ble_address = args.BluetoothAddress().ok()?;
    if let Ok(addr_type) = args.BluetoothAddressType() {
        remember_addr_type(ble_address, addr_type);
    }
    let rssi = args.RawSignalStrengthInDBm().unwrap_or(-70);
    let adv = args.Advertisement().ok()?;

    let local_name = adv.LocalName().ok().map(|s| s.to_string());
    let (service_uuids, service_data_16_raw) = read_service_uuids_and_sections(&adv);
    let manufacturer_sections = read_manufacturer_sections(&adv);

    trace!(
        ble_mac = %format_ble_mac(ble_address),
        rssi,
        ?local_name,
        ?service_uuids,
        raw_sections = service_data_16_raw.len(),
        manufacturer_sections = manufacturer_sections.len(),
        "[SCAN] Raw BLE frame"
    );
    if !manufacturer_sections.is_empty() {
        trace!(
            ble_mac = %format_ble_mac(ble_address),
            rssi,
            sections = ?format_manufacturer_sections(&manufacturer_sections),
            "[SCAN] Raw manufacturer data"
        );
    }

    Some(BleAdvFrame {
        ble_address,
        rssi,
        local_name,
        service_uuids,
        service_data_16_raw,
        manufacturer_sections,
        received_at: Instant::now(),
    })
}

fn read_service_uuids_and_sections(
    adv: &windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisement,
) -> (Vec<Uuid>, Vec<Vec<u8>>) {
    let mut service_uuids = Vec::new();
    if let Ok(uuids) = adv.ServiceUuids() {
        let count = uuids.Size().unwrap_or(0);
        for i in 0..count {
            if let Ok(guid) = uuids.GetAt(i) {
                service_uuids.push(guid_to_uuid(guid));
            }
        }
    }

    let mut raw_sections = Vec::new();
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
    (service_uuids, raw_sections)
}

/// Collect every Manufacturer Data section (AD type `0xFF`) from an advertisement.
///
/// Xiaomi MiShare ability/response frames live here, not in Service Data, so the raw diagnostic
/// scanner must forward them even when the strict payload parser rejects a variant.
fn read_manufacturer_sections(
    adv: &windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisement,
) -> Vec<(u16, Vec<u8>)> {
    let mut sections = Vec::new();
    let Ok(mfg_list) = adv.ManufacturerData() else {
        return sections;
    };
    let count = mfg_list.Size().unwrap_or(0);
    for i in 0..count {
        let Ok(mfg) = mfg_list.GetAt(i) else {
            continue;
        };
        let Ok(company_id) = mfg.CompanyId() else {
            continue;
        };
        let Ok(buf) = mfg.Data() else {
            continue;
        };
        if let Ok(bytes) = read_ibuffer(&buf) {
            sections.push((company_id, bytes));
        }
    }
    sections
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Render manufacturer sections for the raw CLI / GUI diagnostic output.
#[must_use]
pub fn format_manufacturer_sections(sections: &[(u16, Vec<u8>)]) -> Vec<String> {
    sections
        .iter()
        .map(|(company_id, payload)| format!("{company_id:04x}:{}", hex_encode(payload)))
        .collect()
}

/// Credentials delivered over MTA GATT `CHAR_P2P`.
#[derive(Debug, Clone)]
pub struct GattP2pCredentials {
    pub sender_id: String,
    pub ssid: String,
    pub psk: String,
    pub local_p2p_mac: String,
    pub server_port: u16,
}

enum GattSessionCmd {
    ReadDeviceInfo {
        reply: tokio::sync::oneshot::Sender<Result<DeviceInfo, TransferError>>,
    },
    WriteP2pCredentials {
        creds: GattP2pCredentials,
        grace: Duration,
        reply: tokio::sync::oneshot::Sender<Result<DeviceInfo, TransferError>>,
    },
}

struct OpenGattHandles {
    ble_address: u64,
    device: BluetoothLEDevice,
    session_guard: GattSessionGuard,
    service: GattDeviceService,
    status_char: GattCharacteristic,
    p2p_char: GattCharacteristic,
    peer_info: DeviceInfo,
}

impl OpenGattHandles {
    fn connect(ble_address: u64) -> Result<Self, TransferError> {
        let t0 = Instant::now();
        let (device, requested_addr_type) = open_ble_device(ble_address)?;
        let connect_ms = t0.elapsed().as_millis();
        debug!(
            ble_mac = %format_ble_mac(ble_address),
            ?requested_addr_type,
            conn_status = ?device.ConnectionStatus().ok(),
            addr_type = ?device.BluetoothAddressType().ok(),
            connect_ms,
            "[BLE] Connected BluetoothLEDevice"
        );

        let session_guard = GattSessionGuard::open(&device);
        let max_pdu_initial = session_guard.current_pdu();

        let (service, discover_ms) =
            discover_mta_gatt_service(&device, ble_address, &session_guard)?;
        let max_pdu_after_discover = session_guard.current_pdu();

        let status_char = resolve_characteristic(&service, CHAR_STATUS_UUID, "CHAR_STATUS")?;
        let p2p_char = resolve_characteristic(&service, CHAR_P2P_UUID, "CHAR_P2P")?;

        let t_read = Instant::now();
        let peer_info = read_device_info_from_char(&status_char)?;
        let read_ms = t_read.elapsed().as_millis();
        let max_pdu_after_read = session_guard.current_pdu();

        if max_pdu_after_read == Some(23) {
            session_guard.wait_for_mtu_upgrade(Duration::from_millis(400));
        }
        let max_pdu_at_open = session_guard.current_pdu();
        info!(
            ble_mac = %format_ble_mac(ble_address),
            ?max_pdu_initial,
            ?max_pdu_after_discover,
            ?max_pdu_after_read,
            ?max_pdu_at_open,
            connect_ms,
            discover_ms,
            read_ms,
            "[BLE] Opened persistent MTA GATT session"
        );

        Ok(Self {
            ble_address,
            device,
            session_guard,
            service,
            status_char,
            p2p_char,
            peer_info,
        })
    }

    fn reconnect(&mut self) -> Result<(), TransferError> {
        let _ = self.service.Close();
        let _ = self.device.Close();
        *self = Self::connect(self.ble_address)?;
        Ok(())
    }
}

impl Drop for OpenGattHandles {
    fn drop(&mut self) {
        let _ = self.service.Close();
        let _ = self.device.Close();
    }
}

/// Reusable WinRT GATT `0x9955` session kept open across warmup writes, status polls, and Stage 2.
pub struct MtaGattSession {
    cmd_tx: Option<std::sync::mpsc::Sender<GattSessionCmd>>,
}

impl Drop for MtaGattSession {
    fn drop(&mut self) {
        drop(self.cmd_tx.take());
    }
}

impl MtaGattSession {
    /// Open a persistent BLE GATT `0x9955` connection, resolving `CHAR_STATUS`, `CHAR_P2P`, and initial `DeviceInfo`.
    pub async fn open(ble_address: u64) -> Result<Self, TransferError> {
        let (open_tx, open_rx) = tokio::sync::oneshot::channel();
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<GattSessionCmd>();
        std::thread::Builder::new()
            .name("mta-gatt-session".to_owned())
            .spawn(move || run_gatt_session_worker(ble_address, open_tx, &cmd_rx))
            .map_err(|e| TransferError::Ble(format!("启动 GATT 会话线程失败: {e}")))?;

        open_rx
            .await
            .map_err(|_| TransferError::Ble("GATT 会话线程提前退出".to_owned()))??;
        Ok(Self {
            cmd_tx: Some(cmd_tx),
        })
    }

    /// Read the peer's current `DeviceInfo` on the open handle (reconnecting once if dropped).
    pub async fn read_device_info(&self) -> Result<DeviceInfo, TransferError> {
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| TransferError::Ble("GATT 会话已关闭".to_owned()))?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(GattSessionCmd::ReadDeviceInfo { reply: reply_tx })
            .map_err(|_| TransferError::Ble("GATT 会话线程已断开".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| TransferError::Ble("读取 GATT DeviceInfo 响应丢失".to_owned()))?
    }

    /// Encrypt and write `P2pInfo` directly on the open `CHAR_P2P` handle (reconnecting once if dropped).
    pub async fn write_p2p_credentials(
        &self,
        creds: GattP2pCredentials,
        grace: Duration,
    ) -> Result<DeviceInfo, TransferError> {
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| TransferError::Ble("GATT 会话已关闭".to_owned()))?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(GattSessionCmd::WriteP2pCredentials {
            creds,
            grace,
            reply: reply_tx,
        })
        .map_err(|_| TransferError::Ble("GATT 会话线程已断开".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| TransferError::Ble("写入 GATT P2pInfo 响应丢失".to_owned()))?
    }
}

fn run_gatt_session_worker(
    ble_address: u64,
    open_tx: tokio::sync::oneshot::Sender<Result<(), TransferError>>,
    cmd_rx: &std::sync::mpsc::Receiver<GattSessionCmd>,
) {
    let mut handles = match OpenGattHandles::connect(ble_address) {
        Ok(h) => {
            let _ = open_tx.send(Ok(()));
            h
        }
        Err(err) => {
            let _ = open_tx.send(Err(err));
            return;
        }
    };

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            GattSessionCmd::ReadDeviceInfo { reply } => {
                let res = match read_device_info_from_char(&handles.status_char) {
                    Ok(info) => {
                        let merged = merge_polled_device_info(&handles.peer_info, info);
                        handles.peer_info = merged.clone();
                        Ok(merged)
                    }
                    Err(err) => {
                        debug!(
                            error = %err,
                            "[BLE] In-place CHAR_STATUS read failed; reconnecting once"
                        );
                        handles.reconnect().map(|()| handles.peer_info.clone())
                    }
                };
                let _ = reply.send(res);
            }
            GattSessionCmd::WriteP2pCredentials {
                creds,
                grace,
                reply,
            } => {
                let res = write_with_reconnect(&mut handles, &creds, grace);
                let _ = reply.send(res);
            }
        }
    }
}

fn merge_polled_device_info(cached: &DeviceInfo, mut polled: DeviceInfo) -> DeviceInfo {
    if polled.mac.is_empty() && !cached.mac.is_empty() {
        polled.mac.clone_from(&cached.mac);
    }
    if polled.key.is_none() && cached.key.is_some() {
        polled.key.clone_from(&cached.key);
    }
    polled
}

fn write_with_reconnect(
    handles: &mut OpenGattHandles,
    creds: &GattP2pCredentials,
    grace: Duration,
) -> Result<DeviceInfo, TransferError> {
    let first_attempt = try_encrypt_and_write(handles, creds);
    match first_attempt {
        Ok(()) => {}
        Err(err) => {
            debug!(
                error = %err,
                "[BLE] In-place CHAR_P2P write failed; reconnecting once"
            );
            handles.reconnect()?;
            try_encrypt_and_write(handles, creds)?;
        }
    }
    if !grace.is_zero() {
        std::thread::sleep(grace);
    }
    Ok(handles.peer_info.clone())
}

fn try_encrypt_and_write(
    handles: &OpenGattHandles,
    creds: &GattP2pCredentials,
) -> Result<(), TransferError> {
    let max_pdu_at_write = handles.session_guard.current_pdu();
    let p2p_json = build_encrypted_p2p_payload(
        &handles.peer_info,
        &creds.sender_id,
        &creds.ssid,
        &creds.psk,
        &creds.local_p2p_mac,
        creds.server_port,
    )?;
    write_p2p_to_char(&handles.p2p_char, &p2p_json, max_pdu_at_write)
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
    let session = MtaGattSession::open(ble_address).await?;
    session
        .write_p2p_credentials(
            GattP2pCredentials {
                sender_id,
                ssid,
                psk,
                local_p2p_mac,
                server_port,
            },
            Duration::from_millis(150),
        )
        .await
}

struct GattSessionGuard {
    session: Option<GattSession>,
    pdu_token: Option<i64>,
    pdu_state: Arc<(Mutex<u16>, Condvar)>,
}

impl GattSessionGuard {
    fn open(device: &BluetoothLEDevice) -> Self {
        let session = device
            .BluetoothDeviceId()
            .and_then(|dev_id| GattSession::FromDeviceIdAsync(&dev_id))
            .and_then(|op| op.join())
            .ok();

        let initial_pdu = session
            .as_ref()
            .and_then(|s| s.MaxPduSize().ok())
            .unwrap_or(23);
        let pdu_state = Arc::new((Mutex::new(initial_pdu), Condvar::new()));

        let pdu_token = session.as_ref().and_then(|sess| {
            let maintain_res = sess.SetMaintainConnection(true);
            debug!(?maintain_res, initial_pdu, "[BLE] GattSession opened");
            let state_ref = Arc::clone(&pdu_state);
            sess.MaxPduSizeChanged(&TypedEventHandler::new(
                move |sender: windows_core::Ref<'_, GattSession>,
                      _args: windows_core::Ref<'_, windows_core::IInspectable>| {
                    if let Some(s) = sender.as_ref()
                        && let Ok(new_pdu) = s.MaxPduSize()
                        && let Ok(mut guard) = state_ref.0.lock()
                    {
                        let old_pdu = *guard;
                        *guard = new_pdu;
                        state_ref.1.notify_all();
                        info!(old_pdu, new_pdu, "[BLE] GATT MaxPduSize updated");
                    }
                    Ok(())
                },
            ))
            .ok()
        });

        Self {
            session,
            pdu_token,
            pdu_state,
        }
    }

    fn current_pdu(&self) -> Option<u16> {
        self.session.as_ref().and_then(|s| s.MaxPduSize().ok())
    }

    fn wait_for_mtu_upgrade(&self, timeout: Duration) {
        if self.current_pdu().is_some_and(|pdu| pdu > 23) {
            return;
        }
        let Ok(guard) = self.pdu_state.0.lock() else {
            return;
        };
        if *guard > 23 {
            return;
        }
        let _ = self
            .pdu_state
            .1
            .wait_timeout_while(guard, timeout, |pdu| *pdu <= 23);
    }
}

impl Drop for GattSessionGuard {
    fn drop(&mut self) {
        if let Some(sess) = &self.session {
            if let Some(tok) = self.pdu_token {
                let _ = sess.RemoveMaxPduSizeChanged(tok);
            }
            let _ = sess.Close();
        }
    }
}

fn open_ble_device(
    ble_address: u64,
) -> Result<(BluetoothLEDevice, Option<BluetoothAddressType>), TransferError> {
    let requested_addr_type = lookup_addr_type(ble_address);
    if let Some(addr_type) = requested_addr_type
        && let Ok(op) = BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(
            ble_address,
            addr_type,
        )
        && let Ok(device) = op.join()
    {
        return Ok((device, requested_addr_type));
    }
    let device = BluetoothLEDevice::FromBluetoothAddressAsync(ble_address)
        .map_err(|e| TransferError::Ble(format!("FromBluetoothAddressAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("连接 BLE 设备失败: {e}")))?;
    Ok((device, requested_addr_type))
}

fn format_missing_service_error(exposed_uuids: &[Uuid]) -> String {
    if exposed_uuids.is_empty() {
        return "目标设备未暴露 MTA GATT 服务 (0x9955)（Uncached 发现为空，请确认手机亮屏解锁且已开启互传接收开关）".to_owned();
    }
    let preview: Vec<String> = exposed_uuids.iter().take(6).map(Uuid::to_string).collect();
    let suffix = if exposed_uuids.len() > 6 {
        format!(" 等共 {} 个", exposed_uuids.len())
    } else {
        String::new()
    };
    format!(
        "目标设备未暴露 MTA GATT 服务 (0x9955)（已发现服务: {}{suffix}）",
        preview.join(", ")
    )
}

fn discover_mta_gatt_service(
    device: &BluetoothLEDevice,
    ble_address: u64,
    session_guard: &GattSessionGuard,
) -> Result<(GattDeviceService, u128), TransferError> {
    let ble_mac = format_ble_mac(ble_address);
    let target_guid = uuid_to_guid(GATT_SERVICE_UUID);
    let mut last_status = None;

    for attempt in 1..=3u8 {
        let t_discover = Instant::now();
        let services_res = device
            .GetGattServicesForUuidWithCacheModeAsync(target_guid, BluetoothCacheMode::Uncached)
            .map_err(|e| {
                TransferError::Ble(format!("GetGattServicesForUuidWithCacheModeAsync: {e}"))
            })?
            .join()
            .map_err(|e| TransferError::Ble(format!("发现 GATT 服务失败: {e}")))?;
        let discover_ms = t_discover.elapsed().as_millis();
        let status = services_res
            .Status()
            .map_err(|e| TransferError::Ble(format!("GATT status: {e}")))?;
        let services = services_res
            .Services()
            .map_err(|e| TransferError::Ble(format!("Services(): {e}")))?;
        let service_count = services.Size().unwrap_or(0);
        last_status = Some(status);
        debug!(
            attempt,
            %ble_mac,
            ?status,
            service_count,
            discover_ms,
            conn_status = ?device.ConnectionStatus().ok(),
            max_pdu = ?session_guard.current_pdu(),
            "[BLE] Uncached GATT 0x9955 lookup"
        );
        if status == GattCommunicationStatus::Success && service_count > 0 {
            let service = services
                .GetAt(0)
                .map_err(|e| TransferError::Ble(format!("GetAt(0): {e}")))?;
            return Ok((service, discover_ms));
        }
        if attempt < 3 {
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    let t_full = Instant::now();
    let full_res = device
        .GetGattServicesWithCacheModeAsync(BluetoothCacheMode::Uncached)
        .map_err(|e| TransferError::Ble(format!("GetGattServicesWithCacheModeAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("全量发现 GATT 服务失败: {e}")))?;
    let full_status = full_res
        .Status()
        .map_err(|e| TransferError::Ble(format!("全量 GATT status: {e}")))?;
    let full_services = full_res
        .Services()
        .map_err(|e| TransferError::Ble(format!("全量 Services(): {e}")))?;
    let full_count = full_services.Size().unwrap_or(0);

    let mut exposed_uuids = Vec::with_capacity(full_count as usize);
    let mut matched: Option<GattDeviceService> = None;
    for idx in 0..full_count {
        let Ok(svc) = full_services.GetAt(idx) else {
            continue;
        };
        let uuid = svc.Uuid().map(guid_to_uuid).unwrap_or_default();
        exposed_uuids.push(uuid);
        if matched.is_none() && uuid == GATT_SERVICE_UUID {
            matched = Some(svc);
        } else {
            let _ = svc.Close();
        }
    }

    if let Some(svc) = matched {
        info!(
            %ble_mac,
            exposed_count = exposed_uuids.len(),
            "[BLE] Found MTA GATT service 0x9955 via full uncached enumeration"
        );
        return Ok((svc, t_full.elapsed().as_millis()));
    }

    warn!(
        %ble_mac,
        ?last_status,
        ?full_status,
        exposed_services = ?exposed_uuids,
        "[BLE] MTA GATT service 0x9955 missing after uncached discovery"
    );
    Err(TransferError::Ble(format_missing_service_error(
        &exposed_uuids,
    )))
}

fn resolve_characteristic(
    service: &GattDeviceService,
    uuid: Uuid,
    label: &str,
) -> Result<GattCharacteristic, TransferError> {
    let chars = service
        .GetCharacteristicsForUuidWithCacheModeAsync(
            uuid_to_guid(uuid),
            BluetoothCacheMode::Uncached,
        )
        .map_err(|e| TransferError::Ble(format!("GetCharacteristicsWithCacheMode({label}): {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("获取 {label} 特征失败: {e}")))?;
    let status = chars
        .Status()
        .map_err(|e| TransferError::Ble(format!("{label} Characteristics status: {e}")))?;
    if status != GattCommunicationStatus::Success {
        return Err(TransferError::Ble(format!(
            "获取 {label} 特征状态异常: {status:?}"
        )));
    }
    let vec = chars
        .Characteristics()
        .map_err(|e| TransferError::Ble(format!("{label} Characteristics: {e}")))?;
    if vec.Size().unwrap_or(0) == 0 {
        return Err(TransferError::Ble(format!("未找到 MTA {label} ({uuid})")));
    }
    vec.GetAt(0)
        .map_err(|e| TransferError::Ble(format!("{label} GetAt(0): {e}")))
}

fn read_device_info_from_char(
    status_char: &GattCharacteristic,
) -> Result<DeviceInfo, TransferError> {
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
    debug!(
        raw_bytes = raw_bytes.len(),
        raw_json = %String::from_utf8_lossy(&raw_bytes),
        "[BLE] Raw DeviceInfo payload"
    );
    let peer_info: DeviceInfo = serde_json::from_slice(&raw_bytes)
        .map_err(|e| TransferError::Ble(format!("解析对端 DeviceInfo JSON 失败: {e}")))?;

    info!(
        mac = %peer_info.mac,
        state = peer_info.state,
        cat_share = ?peer_info.cat_share,
        has_key = peer_info.key.is_some(),
        key_len = peer_info.key.as_ref().map(String::len),
        "[BLE] Read peer MTA DeviceInfo"
    );
    Ok(peer_info)
}

fn wfd_freq_from_env() -> Option<u32> {
    zenshare_mta::runtime_env::get("ZENSHARE_WFD_FREQ")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&f| f > 0)
}

fn build_encrypted_p2p_payload(
    peer_info: &DeviceInfo,
    sender_id: &str,
    ssid: &str,
    psk: &str,
    local_p2p_mac: &str,
    server_port: u16,
) -> Result<Vec<u8>, TransferError> {
    let negotiated = match peer_info.key.as_deref() {
        Some(pk) if !pk.trim().is_empty() => Some(
            BleSecurity::new_compatible_with_peer(pk)
                .map_err(|e| TransferError::Ble(format!("ECDH 密钥派生失败: {e}")))?,
        ),
        _ => None,
    };

    let compat_version = peer_info.cat_share.map(|_| CATSHARE_COMPAT_VERSION);
    let freq = wfd_freq_from_env();
    let p2p_info = match &negotiated {
        Some((security, cipher)) => P2pInfo {
            id: Some(sender_id.to_owned()),
            ssid: cipher.encrypt(ssid),
            psk: cipher.encrypt(psk),
            mac: cipher.encrypt(local_p2p_mac),
            port: server_port,
            frequency: freq,
            freq,
            key: Some(security.encoded_public_key()),
            cat_share: compat_version,
        },
        None => P2pInfo {
            id: Some(sender_id.to_owned()),
            ssid: ssid.to_owned(),
            psk: psk.to_owned(),
            mac: local_p2p_mac.to_owned(),
            port: server_port,
            frequency: freq,
            freq,
            key: None,
            cat_share: compat_version,
        },
    };

    let json_bytes = serde_json::to_vec(&p2p_info)
        .map_err(|e| TransferError::Ble(format!("序列化 P2pInfo 失败: {e}")))?;
    let payload_keys: Vec<&'static str> = [
        p2p_info.id.as_ref().map(|_| "id"),
        Some("ssid"),
        Some("psk"),
        Some("mac"),
        Some("port"),
        p2p_info.frequency.map(|_| "frequency"),
        p2p_info.freq.map(|_| "freq"),
        p2p_info.key.as_ref().map(|_| "key"),
        p2p_info.cat_share.map(|_| "catShare"),
    ]
    .into_iter()
    .flatten()
    .collect();
    debug!(
        ssid,
        mac = local_p2p_mac,
        psk_len = psk.len(),
        port = server_port,
        frequency = ?p2p_info.frequency,
        sender_id,
        cat_share = ?p2p_info.cat_share,
        encrypted = negotiated.is_some(),
        local_pub_key_len = p2p_info.key.as_ref().map_or(0, String::len),
        payload_bytes = json_bytes.len(),
        ?payload_keys,
        "[BLE] P2pInfo payload fields"
    );
    Ok(json_bytes)
}

fn write_p2p_to_char(
    p2p_char: &GattCharacteristic,
    p2p_json: &[u8],
    max_pdu_at_write: Option<u16>,
) -> Result<(), TransferError> {
    debug!(
        props = ?p2p_char.CharacteristicProperties().ok(),
        "[BLE] CHAR_P2P properties"
    );

    let t_write = Instant::now();
    let write_buf = write_ibuffer(p2p_json).map_err(TransferError::Ble)?;
    let write_res = p2p_char
        .WriteValueWithResultAndOptionAsync(&write_buf, GattWriteOption::WriteWithResponse)
        .map_err(|e| TransferError::Ble(format!("WriteValueWithResultAndOptionAsync: {e}")))?
        .join()
        .map_err(|e| TransferError::Ble(format!("写入 P2P 凭据失败: {e}")))?;
    let write_ms = t_write.elapsed().as_millis();
    let write_status = write_res
        .Status()
        .map_err(|e| TransferError::Ble(format!("GattWriteResult::Status: {e}")))?;
    let protocol_error = write_res.ProtocolError().ok().and_then(|r| r.Value().ok());
    info!(
        ?write_status,
        ?protocol_error,
        ?max_pdu_at_write,
        payload_bytes = p2p_json.len(),
        write_ms,
        "[BLE] CHAR_P2P write result"
    );
    if write_status != GattCommunicationStatus::Success {
        warn!(
            ?write_status,
            ?protocol_error,
            "[BLE] CHAR_P2P write did not report Success"
        );
        return Err(TransferError::Ble(format!(
            "写入 P2P 凭据状态异常: {write_status:?} (protocol_error={protocol_error:?})"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_service_error_handles_empty_and_truncated_lists() {
        let empty = format_missing_service_error(&[]);
        assert!(empty.contains("Uncached 发现为空"));

        let few = format_missing_service_error(&[Uuid::nil()]);
        assert!(few.contains("00000000-0000-0000-0000-000000000000"));
        assert!(!few.contains("等共"));

        let many: Vec<Uuid> = (1..=8u128).map(Uuid::from_u128).collect();
        let truncated = format_missing_service_error(&many);
        assert!(truncated.contains("等共 8 个"));
    }

    #[test]
    fn radio_probes_never_panic_without_a_tokio_runtime() {
        let _ = futures::executor::block_on(async {
            futures::join!(
                probe_bluetooth_radio(),
                crate::windows_ble_peripheral::probe_bluetooth_peripheral(),
                crate::windows_wfd::probe_wifi_direct_radio(),
            )
        });
    }

    #[test]
    fn formats_manufacturer_sections_for_raw_diagnostics() {
        let sections = vec![
            (MISHARE_COMPANY_ID, vec![0x12, 0x11, 0x00, 0xAB]),
            (0x004C, vec![0x10, 0x05]),
        ];
        assert_eq!(
            format_manufacturer_sections(&sections),
            vec!["038f:121100ab".to_owned(), "004c:1005".to_owned()]
        );
        assert_eq!(format_manufacturer_sections(&[]), Vec::<String>::new());
    }

    #[test]
    fn addr_type_cache_ignores_unspecified_and_stores_random() {
        let addr = 0x1122_3344_5566;
        remember_addr_type(addr, BluetoothAddressType::Unspecified);
        assert_eq!(lookup_addr_type(addr), None);

        remember_addr_type(addr, BluetoothAddressType::Random);
        assert_eq!(lookup_addr_type(addr), Some(BluetoothAddressType::Random));
    }

    #[test]
    fn merge_polled_device_info_preserves_cached_mac_and_key() {
        let cached = DeviceInfo {
            state: 0,
            key: Some("cached-key".to_owned()),
            mac: "3e:b8:0b:53:ea:57".to_owned(),
            cat_share: None,
        };
        let busy_poll = DeviceInfo {
            state: 1,
            key: None,
            mac: String::new(),
            cat_share: None,
        };

        let merged = merge_polled_device_info(&cached, busy_poll);
        assert_eq!(merged.state, 1);
        assert_eq!(merged.mac, "3e:b8:0b:53:ea:57");
        assert_eq!(merged.key.as_deref(), Some("cached-key"));
    }
}
