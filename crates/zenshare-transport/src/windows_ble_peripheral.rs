//! Windows WinRT BLE Peripheral Advertisement (`0x3331` / `0x01XX` / `0xFFFF`)
//! and GATT Server (`00009955` / `00009954` Read / `00009953` Write).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristicProperties, GattLocalCharacteristicParameters, GattProtectionLevel,
    GattReadRequestedEventArgs, GattServiceProvider, GattServiceProviderAdvertisementStatus,
    GattServiceProviderAdvertisementStatusChangedEventArgs,
    GattServiceProviderAdvertisingParameters, GattWriteOption, GattWriteRequestedEventArgs,
};
use windows::Devices::Bluetooth::{BluetoothAdapter, BluetoothError};
use windows::Foundation::TypedEventHandler;
use zenshare_mta::ble::{
    bluetooth_base_uuid128, build_brand_adv_uuid16, build_brand_service_data,
    build_scan_response_data,
};
use zenshare_mta::constants::{
    ADV_SERVICE_UUID, CATSHARE_COMPAT_VERSION, CHAR_P2P_UUID, CHAR_STATUS_UUID, GATT_SERVICE_UUID,
    SCAN_RESPONSE_SERVICE_DATA_UUID16,
};
use zenshare_mta::crypto::BleSecurity;
use zenshare_mta::models::{DeviceInfo, P2pInfo};
use zenshare_mta::nearby_share::{NEARBY_FAST_INIT_NOTIFY_V1, NEARBY_FAST_INIT_UUID16};

use crate::windows_ble::{read_ibuffer, uuid_to_guid, write_ibuffer};

fn probe_bluetooth_peripheral_blocking() -> (bool, Option<String>) {
    let Ok(op) = BluetoothAdapter::GetDefaultAsync() else {
        return (false, Some("无法查询系统蓝牙适配器".to_owned()));
    };
    let Ok(adapter) = op.join() else {
        return (false, Some("未检测到可用蓝牙适配器".to_owned()));
    };
    if adapter.IsLowEnergySupported() != Ok(true) {
        return (
            false,
            Some("当前蓝牙适配器不支持低功耗蓝牙 (BLE)".to_owned()),
        );
    }
    match adapter.IsPeripheralRoleSupported() {
        Ok(true) => (true, None),
        Ok(false) => (
            false,
            Some(
                "当前蓝牙适配器驱动不支持 BLE 外围广播模式 (Peripheral Role)，无法被手机端发现接收"
                    .to_owned(),
            ),
        ),
        Err(e) => (false, Some(format!("查询 BLE Peripheral 能力失败: {e}"))),
    }
}

/// Probe whether the default Bluetooth adapter supports BLE Peripheral Role (needed to receive from phones).
pub async fn probe_bluetooth_peripheral() -> (bool, Option<String>) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::spawn_blocking(probe_bluetooth_peripheral_blocking)
            .await
            .unwrap_or_else(|e| (false, Some(format!("蓝牙外围能力探测异常: {e}"))))
    } else {
        probe_bluetooth_peripheral_blocking()
    }
}

struct AdvertisedProvider {
    provider: GattServiceProvider,
    status_token: i64,
}

impl Drop for AdvertisedProvider {
    fn drop(&mut self) {
        let _ = self
            .provider
            .RemoveAdvertisementStatusChanged(self.status_token);
        let _ = self.provider.StopAdvertising();
    }
}

/// Active WinRT BLE GATT Server + MTA discovery advertisements. Stops advertising on [`Drop`].
pub struct BleReceiverGuard {
    _providers: Vec<AdvertisedProvider>,
}

fn create_provider_blocking(
    label: &'static str,
    uuid: uuid::Uuid,
) -> Result<GattServiceProvider, String> {
    let op = GattServiceProvider::CreateAsync(uuid_to_guid(uuid))
        .map_err(|e| format!("GattServiceProvider::CreateAsync({label}): {e}"))?;
    let res = op
        .join()
        .map_err(|e| format!("GattServiceProvider::CreateAsync({label}).join: {e}"))?;
    let err = res
        .Error()
        .map_err(|e| format!("GattServiceProviderResult::Error({label}): {e}"))?;
    if err != BluetoothError::Success {
        return Err(format!("创建 BLE 服务 {label} 失败 ({err:?})"));
    }
    res.ServiceProvider()
        .map_err(|e| format!("ServiceProvider({label}): {e}"))
}

fn attach_status_logger(label: &'static str, provider: GattServiceProvider) -> AdvertisedProvider {
    let token = provider
        .AdvertisementStatusChanged(&TypedEventHandler::new(
            move |_sender: windows_core::Ref<'_, GattServiceProvider>,
                  args: windows_core::Ref<'_, GattServiceProviderAdvertisementStatusChangedEventArgs>| {
                if let Some(args) = args.as_ref()
                    && let Ok(status) = args.Status()
                {
                    let err = args.Error().ok();
                    if matches!(
                        status,
                        GattServiceProviderAdvertisementStatus::Aborted
                            | GattServiceProviderAdvertisementStatus::StartedWithoutAllAdvertisementData
                    ) {
                        warn!(
                            provider = label,
                            ?status,
                            ?err,
                            "[BLE-RX] GATT provider advertisement warning/aborted"
                        );
                    } else {
                        debug!(
                            provider = label,
                            ?status,
                            ?err,
                            "[BLE-RX] GATT provider advertisement status"
                        );
                    }
                }
                Ok(())
            },
        ))
        .unwrap_or(0);

    AdvertisedProvider {
        provider,
        status_token: token,
    }
}

fn handle_status_read_request(
    args: Option<&GattReadRequestedEventArgs>,
    security: &Arc<BleSecurity>,
    local_mac: &str,
    busy: &Arc<AtomicBool>,
) {
    let Some(args) = args else {
        return;
    };
    let deferral = args.GetDeferral().ok();
    let req = args.GetRequestAsync().ok().and_then(|op| op.join().ok());
    if let Some(req) = req {
        let info = DeviceInfo {
            state: i32::from(busy.load(Ordering::Acquire)),
            key: Some(security.encoded_public_key()),
            mac: local_mac.to_owned(),
            cat_share: Some(CATSHARE_COMPAT_VERSION),
        };
        let payload = serde_json::to_vec(&info).unwrap_or_default();
        let offset = req.Offset().unwrap_or(0) as usize;
        let slice = payload.get(offset..).unwrap_or(&[]);
        debug!(
            offset,
            len = slice.len(),
            state = info.state,
            "[BLE-RX] Read CHAR_STATUS"
        );
        if let Ok(buf) = write_ibuffer(slice) {
            let _ = req.RespondWithValue(&buf);
        }
    }
    if let Some(d) = deferral {
        let _ = d.Complete();
    }
}

fn handle_p2p_write_request(
    args: Option<&GattWriteRequestedEventArgs>,
    security: &Arc<BleSecurity>,
    p2p_tx: &mpsc::UnboundedSender<P2pInfo>,
) {
    let Some(args) = args else {
        return;
    };
    let deferral = args.GetDeferral().ok();
    let req = args.GetRequestAsync().ok().and_then(|op| op.join().ok());
    if let Some(req) = req {
        let value = req.Value().ok().and_then(|buf| read_ibuffer(&buf).ok());
        if req.Option().ok() == Some(GattWriteOption::WriteWithResponse) {
            let _ = req.Respond();
        }
        if let Some(raw) = value {
            match decode_and_decrypt_p2p(&raw, security) {
                Ok(p2p) => {
                    let psk_len = p2p.psk.len();
                    let psk_printable =
                        !p2p.psk.is_empty() && p2p.psk.bytes().all(|b| b.is_ascii_graphic());
                    info!(
                        id = p2p.id.as_deref().unwrap_or("-"),
                        ssid = %p2p.ssid,
                        port = p2p.port,
                        psk_len,
                        psk_printable,
                        mac = %p2p.mac,
                        "[BLE-RX] Received decrypted sender P2pInfo via CHAR_P2P"
                    );
                    let _ = p2p_tx.send(p2p);
                }
                Err(err) => {
                    warn!(%err, "[BLE-RX] Ignoring invalid CHAR_P2P payload");
                }
            }
        }
    }
    if let Some(d) = deferral {
        let _ = d.Complete();
    }
}

fn decode_and_decrypt_p2p(raw: &[u8], security: &BleSecurity) -> Result<P2pInfo, String> {
    let mut info: P2pInfo =
        serde_json::from_slice(raw).map_err(|e| format!("P2pInfo JSON parse failed: {e}"))?;
    if let Some(peer_key) = info.key.as_deref()
        && !peer_key.trim().is_empty()
    {
        let cipher = security
            .derive_session_cipher(peer_key)
            .map_err(|e| format!("ECDH session derive failed: {e}"))?;
        info.ssid = cipher
            .decrypt(&info.ssid)
            .map_err(|e| format!("decrypt ssid failed: {e}"))?;
        info.psk = cipher
            .decrypt(&info.psk)
            .map_err(|e| format!("decrypt psk failed: {e}"))?;
        info.mac = cipher
            .decrypt(&info.mac)
            .map_err(|e| format!("decrypt mac failed: {e}"))?;
    }
    Ok(info)
}

fn random_sender_and_prefix() -> (u16, [u8; 6]) {
    let uuid = uuid::Uuid::new_v4();
    let b = uuid.as_bytes();
    let sender_id = u16::from_be_bytes([b[0], b[1]]);
    let mut prefix = [0u8; 6];
    prefix.copy_from_slice(&b[2..8]);
    (sender_id, prefix)
}

fn setup_gatt_server_blocking(
    security: &Arc<BleSecurity>,
    local_mac: &str,
    busy: &Arc<AtomicBool>,
    p2p_tx: mpsc::UnboundedSender<P2pInfo>,
) -> Result<AdvertisedProvider, String> {
    let gatt_provider = create_provider_blocking("00009955", GATT_SERVICE_UUID)?;
    let service = gatt_provider
        .Service()
        .map_err(|e| format!("gatt_provider.Service: {e}"))?;

    let status_params = GattLocalCharacteristicParameters::new()
        .map_err(|e| format!("GattLocalCharacteristicParameters: {e}"))?;
    status_params
        .SetCharacteristicProperties(GattCharacteristicProperties::Read)
        .map_err(|e| format!("SetCharacteristicProperties(Read): {e}"))?;
    status_params
        .SetReadProtectionLevel(GattProtectionLevel::Plain)
        .map_err(|e| format!("SetReadProtectionLevel: {e}"))?;
    let status_char = service
        .CreateCharacteristicAsync(uuid_to_guid(CHAR_STATUS_UUID), &status_params)
        .map_err(|e| format!("CreateCharacteristicAsync(STATUS): {e}"))?
        .join()
        .map_err(|e| format!("CreateCharacteristicAsync(STATUS).join: {e}"))?
        .Characteristic()
        .map_err(|e| format!("STATUS Characteristic(): {e}"))?;

    let sec_read = Arc::clone(security);
    let mac_read = local_mac.to_owned();
    let busy_read = Arc::clone(busy);
    status_char
        .ReadRequested(&TypedEventHandler::new(
            move |_sender, args: windows_core::Ref<'_, GattReadRequestedEventArgs>| {
                handle_status_read_request(args.as_ref(), &sec_read, &mac_read, &busy_read);
                Ok(())
            },
        ))
        .map_err(|e| format!("status_char.ReadRequested: {e}"))?;

    let p2p_params = GattLocalCharacteristicParameters::new()
        .map_err(|e| format!("GattLocalCharacteristicParameters(P2P): {e}"))?;
    p2p_params
        .SetCharacteristicProperties(
            GattCharacteristicProperties::Write
                | GattCharacteristicProperties::WriteWithoutResponse,
        )
        .map_err(|e| format!("SetCharacteristicProperties(Write): {e}"))?;
    p2p_params
        .SetWriteProtectionLevel(GattProtectionLevel::Plain)
        .map_err(|e| format!("SetWriteProtectionLevel: {e}"))?;
    let p2p_char = service
        .CreateCharacteristicAsync(uuid_to_guid(CHAR_P2P_UUID), &p2p_params)
        .map_err(|e| format!("CreateCharacteristicAsync(P2P): {e}"))?
        .join()
        .map_err(|e| format!("CreateCharacteristicAsync(P2P).join: {e}"))?
        .Characteristic()
        .map_err(|e| format!("P2P Characteristic(): {e}"))?;

    let sec_write = Arc::clone(security);
    p2p_char
        .WriteRequested(&TypedEventHandler::new(
            move |_sender, args: windows_core::Ref<'_, GattWriteRequestedEventArgs>| {
                handle_p2p_write_request(args.as_ref(), &sec_write, &p2p_tx);
                Ok(())
            },
        ))
        .map_err(|e| format!("p2p_char.WriteRequested: {e}"))?;

    let gatt_guard = attach_status_logger("00009955", gatt_provider);
    let gatt_adv = GattServiceProviderAdvertisingParameters::new()
        .map_err(|e| format!("GattServiceProviderAdvertisingParameters: {e}"))?;
    let _ = gatt_adv.SetIsConnectable(true);
    let _ = gatt_adv.SetIsDiscoverable(false);
    gatt_guard
        .provider
        .StartAdvertisingWithParameters(&gatt_adv)
        .map_err(|e| format!("StartAdvertisingWithParameters(9955): {e}"))?;
    Ok(gatt_guard)
}

fn start_service_data_provider(
    label: &'static str,
    uuid: uuid::Uuid,
    service_data: &[u8],
    discoverable: bool,
) -> Result<AdvertisedProvider, String> {
    let prov = attach_status_logger(label, create_provider_blocking(label, uuid)?);
    let params = GattServiceProviderAdvertisingParameters::new()
        .map_err(|e| format!("AdvParams({label}): {e}"))?;
    let _ = params.SetIsConnectable(true);
    // NOTE: WinRT reports `StartedWithoutAllData` for these payloads and the phone never
    // receives the 27-byte `0xFFFF` name block, so the peer shows as an unnamed PC. Only a
    // raw `BluetoothLEAdvertisementPublisher` could carry a Local Name instead.
    let _ = params.SetIsDiscoverable(discoverable);
    params
        .SetServiceData(&write_ibuffer(service_data)?)
        .map_err(|e| format!("SetServiceData({label}): {e}"))?;
    prov.provider
        .StartAdvertisingWithParameters(&params)
        .map_err(|e| format!("StartAdvertising({label}): {e}"))?;
    Ok(prov)
}

/// Start WinRT BLE GATT Server (`00009955`) + MTA discovery broadcasts (`00003331`, `0x01FF`, `0xFFFF`).
pub async fn start_ble_receiver(
    local_device_name: String,
    prefer_5ghz: bool,
    local_mac: String,
    busy: Arc<AtomicBool>,
    p2p_tx: mpsc::UnboundedSender<P2pInfo>,
) -> Result<BleReceiverGuard, String> {
    let (capable, detail) = probe_bluetooth_peripheral().await;
    if !capable {
        return Err(detail.unwrap_or_else(|| "当前蓝牙适配器不支持 BLE Peripheral 模式".to_owned()));
    }

    tokio::task::spawn_blocking(move || {
        let security = Arc::new(BleSecurity::new());
        let (sender_id, prefix) = random_sender_and_prefix();
        let gatt_guard = setup_gatt_server_blocking(&security, &local_mac, &busy, p2p_tx)?;

        let adv3331 = attach_status_logger(
            "00003331",
            create_provider_blocking("00003331", ADV_SERVICE_UUID)?,
        );
        let adv3331_params = GattServiceProviderAdvertisingParameters::new()
            .map_err(|e| format!("AdvParams(3331): {e}"))?;
        let _ = adv3331_params.SetIsConnectable(true);
        // MTA scanners look for this UUID, so it must stay discoverable.
        let _ = adv3331_params.SetIsDiscoverable(true);
        adv3331
            .provider
            .StartAdvertisingWithParameters(&adv3331_params)
            .map_err(|e| format!("StartAdvertising(3331): {e}"))?;

        let brand_uuid16 = build_brand_adv_uuid16(prefer_5ghz, 0xFF);
        let brand_bytes = build_brand_service_data(prefix);
        let adv_brand = start_service_data_provider(
            "0x01FF",
            bluetooth_base_uuid128(brand_uuid16),
            &brand_bytes,
            false,
        )?;

        let sr_bytes = build_scan_response_data(sender_id, &local_device_name, prefer_5ghz);
        let adv_sr = start_service_data_provider(
            "0xFFFF",
            bluetooth_base_uuid128(SCAN_RESPONSE_SERVICE_DATA_UUID16),
            &sr_bytes,
            false,
        )?;

        info!(
            device_name = %local_device_name,
            sender_id = format_args!("{sender_id:04x}"),
            prefer_5ghz,
            "[BLE-RX] MTA GATT server & discovery advertisements started"
        );

        Ok(BleReceiverGuard {
            _providers: vec![gatt_guard, adv3331, adv_brand, adv_sr],
        })
    })
    .await
    .map_err(|e| format!("BLE receiver startup task panic: {e}"))?
}

/// Active WinRT BLE `0xFE2C` Fast Initiation wake beacon for Nearby Share / Quick Share.
pub struct NearbyFastInitGuard {
    _provider: AdvertisedProvider,
}

/// Broadcast a Google Nearby Share Fast Initiation (`0xFE2C`) wake beacon so nearby Android
/// phones open their Quick Share mDNS service.
pub async fn start_nearby_fast_init_advertiser() -> Result<NearbyFastInitGuard, String> {
    let (capable, detail) = probe_bluetooth_peripheral().await;
    if !capable {
        return Err(detail.unwrap_or_else(|| "当前蓝牙适配器不支持 BLE Peripheral 模式".to_owned()));
    }

    tokio::task::spawn_blocking(move || {
        let provider = start_service_data_provider(
            "0xFE2C",
            bluetooth_base_uuid128(NEARBY_FAST_INIT_UUID16),
            &NEARBY_FAST_INIT_NOTIFY_V1,
            true,
        )?;
        info!("[NEARBY-BLE] Started 0xFE2C Fast Initiation wake beacon");
        Ok(NearbyFastInitGuard {
            _provider: provider,
        })
    })
    .await
    .map_err(|e| format!("Nearby Share 0xFE2C advertiser task panic: {e}"))?
}
