//! Windows WinRT Wi-Fi Direct Autonomous Group Owner (Legacy SoftAP), adapter MAC query, and ARP diagnostics.

#![expect(
    unsafe_code,
    reason = "Win32 GetAdaptersAddresses & GetIpNetTable query active Wi-Fi Direct adapter MAC/IP and ARP neighbors"
)]

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::process::CommandExt as _;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{info, warn};
use windows::Devices::Enumeration::{
    DeviceInformation, DevicePairingKinds, DevicePairingProtectionLevel,
    DevicePairingRequestedEventArgs, DevicePairingResultStatus,
};
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisement, WiFiDirectAdvertisementListenStateDiscoverability,
    WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatus,
    WiFiDirectAdvertisementPublisherStatusChangedEventArgs, WiFiDirectConfigurationMethod,
    WiFiDirectConnectionListener, WiFiDirectConnectionParameters,
    WiFiDirectConnectionRequestedEventArgs, WiFiDirectDevice, WiFiDirectInformationElement,
    WiFiDirectLegacySettings, WiFiDirectPairingProcedure,
};
use windows::Foundation::TypedEventHandler;
use windows::Security::Credentials::PasswordCredential;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIpNetTable, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPNETROW_LH, MIB_IPNETTABLE,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_core::HSTRING;

use crate::adapter::TransferError;

/// Connection/advertising mode for [`WinRtWifiDirectAp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfdStartMode {
    /// Autonomous GO + Legacy SoftAP with caller-supplied custom SSID/PSK.
    LegacyCustom,
    /// Autonomous GO + Legacy SoftAP using Windows auto-generated SSID/PSK.
    LegacyDefault,
    /// Autonomous GO without Legacy SoftAP (peer connects by P2P device MAC).
    P2pMacAutoGo,
    /// Non-autonomous Wi-Fi Direct negotiation without Legacy SoftAP.
    P2pMacNegotiate,
}

impl WfdStartMode {
    #[must_use]
    pub const fn is_legacy_enabled(self) -> bool {
        matches!(self, Self::LegacyCustom | Self::LegacyDefault)
    }

    #[must_use]
    pub const fn is_autonomous_go(self) -> bool {
        matches!(
            self,
            Self::LegacyCustom | Self::LegacyDefault | Self::P2pMacAutoGo
        )
    }

    #[must_use]
    pub const fn should_omit_ssid_psk(self) -> bool {
        matches!(self, Self::P2pMacAutoGo | Self::P2pMacNegotiate)
    }
}

fn parse_wfd_start_mode_override(raw: Option<&str>) -> Option<WfdStartMode> {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("legacy-custom") => Some(WfdStartMode::LegacyCustom),
        Some("legacy-default") => Some(WfdStartMode::LegacyDefault),
        Some("p2p-mac") => Some(WfdStartMode::P2pMacAutoGo),
        Some("p2p-mac-nego") => Some(WfdStartMode::P2pMacNegotiate),
        _ => None,
    }
}

/// Resolve an explicit `ZENSHARE_WFD_MODE` override if set, returning `None` when callers
/// should choose a protocol/brand-appropriate default strategy.
#[must_use]
pub fn wfd_start_mode_override_from_env() -> Option<WfdStartMode> {
    parse_wfd_start_mode_override(zenshare_mta::runtime_env::get("ZENSHARE_WFD_MODE").as_deref())
}

/// Resolve temporary live-diagnostic WFD mode from `ZENSHARE_WFD_MODE` (defaulting to
/// `LegacyCustom` when unset).
#[must_use]
pub fn wfd_start_mode_from_env() -> WfdStartMode {
    wfd_start_mode_override_from_env().unwrap_or(WfdStartMode::LegacyCustom)
}

const XIAOMI_IE_OUI: [u8; 3] = [0x80, 0xAD, 0x16];
const XIAOMI_IE_OUI_TYPE: u8 = 1;
const XIAOMI_IE_VALUE: [u8; 5] = [0x01, 0x00, 0x00, 0x00, 0x30];
const WFA_P2P_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
const WFA_P2P_OUI_TYPE: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WfdIeMode {
    None,
    Xiaomi,
    P2p,
    Both,
}

fn wfd_ie_mode_from_env() -> WfdIeMode {
    match zenshare_mta::runtime_env::get("ZENSHARE_WFD_IE")
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("xiaomi") => WfdIeMode::Xiaomi,
        Some("p2p") => WfdIeMode::P2p,
        Some("both") => WfdIeMode::Both,
        _ => WfdIeMode::None,
    }
}

fn radioopt_compat_from_env() -> bool {
    zenshare_mta::runtime_env::is_enabled("ZENSHARE_WFD_RADIOOPT")
}

fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let mut parts = mac.split([':', '-']);
    let mut out = [0u8; 6];
    for slot in &mut out {
        let hex = parts.next()?;
        if hex.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(hex, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn resolve_local_p2p_ie_mac() -> [u8; 6] {
    list_wifi_adapters()
        .into_iter()
        .find_map(|a| {
            a.is_wfd_virtual
                .then(|| a.mac.as_deref().and_then(parse_mac_bytes))
                .flatten()
        })
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
}

fn build_wfa_p2p_ie_value(mac: [u8; 6], device_name: &str) -> Vec<u8> {
    let name_bytes = device_name.as_bytes();
    let name_len = name_bytes.len().min(32);
    let mut val = Vec::with_capacity(64);
    // Attribute 2: P2P Capability (len=2, DeviceCap=0x25, GroupCap=0x01 GO)
    val.extend_from_slice(&[0x02, 0x02, 0x00, 0x25, 0x01]);
    // Attribute 3: P2P Device ID (attribute id + 2-byte length + 6-byte MAC, no reserved byte)
    val.extend_from_slice(&[0x03, 0x06]);
    val.extend_from_slice(&mac);
    // Attribute 13: P2P Device Info
    // Body: dev_addr(6) + config_methods(2, BE PBC=0x0080) + primary_dev_type(8) + num_sec(1) + name_tlv(4 + name_len)
    let attr13_len = 6 + 2 + 8 + 1 + 4 + name_len;
    let len_le = u16::try_from(attr13_len).unwrap_or(u16::MAX).to_le_bytes();
    val.push(0x0D);
    val.extend_from_slice(&len_le);
    val.extend_from_slice(&mac);
    val.extend_from_slice(&[0x00, 0x80]); // Config Methods: PushButton (0x0080)
    val.extend_from_slice(&[0x00, 0x01, 0x00, 0x50, 0xF2, 0x04, 0x00, 0x01]); // Primary Device Type: Computer/PC
    val.push(0x00); // Number of Secondary Device Types
    let name_len_be = u16::try_from(name_len).unwrap_or(0).to_be_bytes();
    val.extend_from_slice(&[0x10, 0x11]); // WPS Device Name TLV
    val.extend_from_slice(&name_len_be);
    val.extend_from_slice(&name_bytes[..name_len]);
    val
}

fn build_ie_entry(
    oui: [u8; 3],
    oui_type: u8,
    value: &[u8],
) -> Result<WiFiDirectInformationElement, String> {
    let ie = WiFiDirectInformationElement::new()
        .map_err(|e| format!("WiFiDirectInformationElement::new: {e}"))?;
    let oui_buf = crate::windows_ble::write_ibuffer(&oui)?;
    let val_buf = crate::windows_ble::write_ibuffer(value)?;
    ie.SetOui(&oui_buf).map_err(|e| format!("SetOui: {e}"))?;
    ie.SetOuiType(oui_type)
        .map_err(|e| format!("SetOuiType({oui_type}): {e}"))?;
    ie.SetValue(&val_buf)
        .map_err(|e| format!("SetValue(len={}): {e}", value.len()))?;
    Ok(ie)
}

fn attach_diagnostic_ies(adv: &WiFiDirectAdvertisement, ie_mode: WfdIeMode) {
    if ie_mode == WfdIeMode::None {
        return;
    }
    let ies = match adv.InformationElements() {
        Ok(v) => v,
        Err(err) => {
            warn!(error = %err, "[WIFI] Failed to get Advertisement.InformationElements()");
            return;
        }
    };
    if matches!(ie_mode, WfdIeMode::Xiaomi | WfdIeMode::Both) {
        match build_ie_entry(XIAOMI_IE_OUI, XIAOMI_IE_OUI_TYPE, &XIAOMI_IE_VALUE) {
            Ok(ie) => match ies.Append(&ie) {
                Ok(()) => info!(
                    "[WIFI] Attached Xiaomi RadioOpt InformationElement (OUI 80:AD:16 type=1)"
                ),
                Err(err) => {
                    warn!(error = %err, "[WIFI] Failed to append Xiaomi InformationElement");
                }
            },
            Err(err) => warn!(error = %err, "[WIFI] Failed to construct Xiaomi InformationElement"),
        }
    }
    if matches!(ie_mode, WfdIeMode::P2p | WfdIeMode::Both) {
        let mac = resolve_local_p2p_ie_mac();
        let val = build_wfa_p2p_ie_value(mac, "ZenShare");
        match build_ie_entry(WFA_P2P_OUI, WFA_P2P_OUI_TYPE, &val) {
            Ok(ie) => match ies.Append(&ie) {
                Ok(()) => info!(
                    ?mac,
                    val_len = val.len(),
                    "[WIFI] Attached WFA P2P InformationElement (OUI 50:6F:9A type=9)"
                ),
                Err(err) => {
                    warn!(error = %err, "[WIFI] Failed to append WFA P2P InformationElement (OUI 50:6F:9A)");
                }
            },
            Err(err) => {
                warn!(error = %err, "[WIFI] Failed to construct WFA P2P InformationElement");
            }
        }
    }
}

fn configure_advertisement_settings(
    adv: &WiFiDirectAdvertisement,
    ssid: &str,
    passphrase: &str,
    mode: WfdStartMode,
    pbc_only: bool,
    ie_mode: WfdIeMode,
    radioopt_compat: bool,
) -> Result<WiFiDirectLegacySettings, TransferError> {
    adv.SetIsAutonomousGroupOwnerEnabled(mode.is_autonomous_go())
        .map_err(|e| TransferError::WifiDirect(format!("设置 Autonomous GO 失败: {e}")))?;

    if radioopt_compat {
        info!(
            ?ie_mode,
            "[WIFI] RadioOpt compat enabled: skipping ListenStateDiscoverability and SupportedConfigurationMethods"
        );
    } else {
        adv.SetListenStateDiscoverability(
            WiFiDirectAdvertisementListenStateDiscoverability::Intensive,
        )
        .map_err(|e| TransferError::WifiDirect(format!("设置可发现性失败: {e}")))?;

        match adv.SupportedConfigurationMethods() {
            Ok(methods) => {
                for &method in supported_config_methods(pbc_only) {
                    if let Err(err) = methods.Append(method) {
                        warn!(?method, error = %err, "[WIFI] Failed to append configuration method");
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "[WIFI] Could not access SupportedConfigurationMethods");
            }
        }
    }

    attach_diagnostic_ies(adv, ie_mode);

    let legacy = adv
        .LegacySettings()
        .map_err(|e| TransferError::WifiDirect(format!("获取 LegacySettings 失败: {e}")))?;
    legacy
        .SetIsEnabled(mode.is_legacy_enabled())
        .map_err(|e| TransferError::WifiDirect(format!("设置 Legacy SoftAP 状态失败: {e}")))?;

    if mode == WfdStartMode::LegacyCustom {
        if radioopt_compat && let Ok(existing_cred) = legacy.Passphrase() {
            existing_cred
                .SetPassword(&HSTRING::from(passphrase))
                .map_err(|e| TransferError::WifiDirect(format!("设置密码失败: {e}")))?;
            legacy
                .SetSsid(&HSTRING::from(ssid))
                .map_err(|e| TransferError::WifiDirect(format!("设置 SSID 失败: {e}")))?;
        } else {
            let cred = PasswordCredential::new()
                .map_err(|e| TransferError::WifiDirect(format!("创建凭据失败: {e}")))?;
            cred.SetPassword(&HSTRING::from(passphrase))
                .map_err(|e| TransferError::WifiDirect(format!("设置密码失败: {e}")))?;
            legacy
                .SetPassphrase(&cred)
                .map_err(|e| TransferError::WifiDirect(format!("绑定 Wi-Fi 密码失败: {e}")))?;
            legacy
                .SetSsid(&HSTRING::from(ssid))
                .map_err(|e| TransferError::WifiDirect(format!("设置 SSID 失败: {e}")))?;
        }
    }
    Ok(legacy)
}

fn pbc_only_from_env() -> bool {
    std::env::var("ZENSHARE_WFD_CONFIG_METHODS")
        .is_ok_and(|val| val.trim().eq_ignore_ascii_case("pbc"))
}

fn supported_config_methods(pbc_only: bool) -> &'static [WiFiDirectConfigurationMethod] {
    if pbc_only {
        &[WiFiDirectConfigurationMethod::PushButton]
    } else {
        &[
            WiFiDirectConfigurationMethod::PushButton,
            WiFiDirectConfigurationMethod::DisplayPin,
            WiFiDirectConfigurationMethod::ProvidePin,
        ]
    }
}

fn wait_for_wfd_pin_from_env() -> Option<String> {
    if let Ok(pin) = std::env::var("ZENSHARE_WFD_PIN") {
        let trimmed = pin.trim().to_owned();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let pin_file = std::env::var("ZENSHARE_WFD_PIN_FILE").ok()?;
    let pin_file = pin_file.trim();
    if pin_file.is_empty() {
        return None;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if let Ok(contents) = std::fs::read_to_string(pin_file) {
            let trimmed = contents.trim().to_owned();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

/// Snapshot of a Windows Wi-Fi / Wireless / Wi-Fi Direct network adapter.
#[derive(Debug, Clone)]
pub struct WifiAdapterSnapshot {
    pub desc: String,
    pub friendly_name: String,
    pub if_index: u32,
    pub mac: Option<String>,
    pub ipv4s: Vec<IpAddr>,
    pub oper_status: i32,
    pub is_up: bool,
    pub is_wfd_virtual: bool,
}

/// Active WinRT Wi-Fi Direct session. Stops automatically on [`Drop`].
pub struct WinRtWifiDirectAp {
    publisher: WiFiDirectAdvertisementPublisher,
    status_token: i64,
    listener: Option<WiFiDirectConnectionListener>,
    conn_token: Option<i64>,
    accepted_peers: Arc<Mutex<Vec<WiFiDirectDevice>>>,
    mode: WfdStartMode,
    active_ssid: String,
    active_psk: String,
}

fn handle_custom_pairing_requested(args: &DevicePairingRequestedEventArgs) {
    let deferral = args.GetDeferral().ok();
    let kind = args.PairingKind().ok();
    let pin = args.Pin().ok().map(|s| s.to_string_lossy());
    info!(?kind, ?pin, "[WIFI] CustomPairing PairingRequested");
    match kind {
        Some(DevicePairingKinds::ConfirmOnly | DevicePairingKinds::DisplayPin) => {
            if let Err(err) = args.Accept() {
                warn!(error = %err, "[WIFI] CustomPairing Accept failed");
            }
        }
        Some(DevicePairingKinds::ProvidePin) => {
            if let Some(supplied_pin) = wait_for_wfd_pin_from_env() {
                info!(
                    pin_len = supplied_pin.len(),
                    "[WIFI] Accepting ProvidePin with supplied PIN"
                );
                if let Err(err) = args.AcceptWithPin(&HSTRING::from(supplied_pin)) {
                    warn!(error = %err, "[WIFI] CustomPairing AcceptWithPin failed");
                }
            } else {
                warn!(
                    "[WIFI] Peer requested ProvidePin and no ZENSHARE_WFD_PIN / ZENSHARE_WFD_PIN_FILE was supplied"
                );
            }
        }
        other => {
            warn!(?other, "[WIFI] Unhandled PairingKind in CustomPairing");
        }
    }
    if let Some(d) = deferral {
        let _ = d.Complete();
    }
}

fn pair_p2p_device_custom(dev_info: &DeviceInformation, pbc_only: bool) -> bool {
    let Ok(pairing) = dev_info.Pairing() else {
        warn!("[WIFI] DeviceInformation.Pairing unavailable for P2P custom pairing");
        return false;
    };
    let Ok(custom) = pairing.Custom() else {
        warn!("[WIFI] DeviceInformationPairing.Custom unavailable");
        return false;
    };
    let Ok(params) = WiFiDirectConnectionParameters::new() else {
        warn!("[WIFI] WiFiDirectConnectionParameters::new failed");
        return false;
    };
    if let Err(err) = params.SetGroupOwnerIntent(14) {
        warn!(error = %err, "[WIFI] SetGroupOwnerIntent(14) failed");
    }
    if let Err(err) = params.SetPreferredPairingProcedure(WiFiDirectPairingProcedure::Invitation) {
        warn!(error = %err, "[WIFI] SetPreferredPairingProcedure(Invitation) failed");
    }
    if let Ok(methods) = params.PreferenceOrderedConfigurationMethods() {
        for &method in supported_config_methods(pbc_only) {
            if let Err(err) = methods.Append(method) {
                warn!(?method, error = %err, "[WIFI] Failed to append PreferenceOrderedConfigurationMethod");
            }
        }
    }
    let pairing_token = custom
        .PairingRequested(&TypedEventHandler::new(
            |_sender, args: windows_core::Ref<'_, DevicePairingRequestedEventArgs>| {
                if let Some(args) = args.as_ref() {
                    handle_custom_pairing_requested(args);
                }
                Ok(())
            },
        ))
        .ok();

    let kinds = if pbc_only {
        DevicePairingKinds::ConfirmOnly
    } else {
        DevicePairingKinds::ConfirmOnly
            | DevicePairingKinds::DisplayPin
            | DevicePairingKinds::ProvidePin
    };
    let paired = match custom
        .PairWithProtectionLevelAndSettingsAsync(
            kinds,
            DevicePairingProtectionLevel::Default,
            &params,
        )
        .and_then(|op| op.join())
    {
        Ok(res) => {
            let status = res.Status().ok();
            info!(?status, "[WIFI] CustomPairing result");
            let ok = matches!(
                status,
                Some(DevicePairingResultStatus::Paired | DevicePairingResultStatus::AlreadyPaired)
            );
            if !ok {
                warn!(?status, "[WIFI] CustomPairing did not reach Paired status");
            }
            ok
        }
        Err(err) => {
            warn!(error = %err, "[WIFI] CustomPairing PairWithProtectionLevelAndSettingsAsync failed");
            false
        }
    };
    if let Some(tok) = pairing_token {
        let _ = custom.RemovePairingRequested(tok);
    }
    paired
}

fn open_and_record_wfd_device(
    dev_id: &HSTRING,
    peers_clone: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
) -> Result<(), windows_core::Error> {
    let wfd_dev = WiFiDirectDevice::FromIdAsync(dev_id).and_then(|op| op.join())?;
    let conn_status = wfd_dev.ConnectionStatus().ok();
    let adapter_snapshot = query_wifi_direct_adapter();
    info!(
        ?conn_status,
        p2p_mac = ?adapter_snapshot.p2p_mac,
        ipv4s = ?adapter_snapshot.ipv4_addrs,
        "[WIFI] Accepted Wi-Fi Direct P2P peer connection"
    );
    if let Ok(mut guard) = peers_clone.lock() {
        guard.push(wfd_dev);
    }
    Ok(())
}

fn handle_incoming_connection_request(
    dev_id: &HSTRING,
    dev_name: &str,
    dev_info: &DeviceInformation,
    legacy_enabled: bool,
    pbc_only: bool,
    peers_clone: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
) {
    let pairing = dev_info.Pairing().ok();
    let is_paired = pairing
        .as_ref()
        .and_then(|p| p.IsPaired().ok())
        .unwrap_or(false);
    let id_str = dev_id.to_string_lossy();
    info!(
        device_name = %dev_name,
        device_id = %id_str,
        is_paired,
        legacy_enabled,
        pbc_only,
        "[WIFI] Handling Wi-Fi Direct P2P connection request"
    );

    if is_paired {
        match open_and_record_wfd_device(dev_id, peers_clone) {
            Ok(()) => return,
            Err(err) => {
                warn!(
                    error = %err,
                    "[WIFI] Already-paired WiFiDirectDevice::FromIdAsync failed; unpairing and re-pairing"
                );
                if let Some(p) = pairing
                    && let Ok(res) = p.UnpairAsync().and_then(|op| op.join())
                {
                    let status = res.Status().ok();
                    info!(?status, "[WIFI] Stale P2P unpair result");
                }
                std::thread::sleep(Duration::from_secs(1));
                let refreshed = DeviceInformation::CreateFromIdAsync(dev_id)
                    .and_then(|op| op.join())
                    .unwrap_or_else(|_| dev_info.clone());
                let _ = pair_p2p_device_custom(&refreshed, pbc_only);
            }
        }
    } else if !legacy_enabled {
        let _ = pair_p2p_device_custom(dev_info, pbc_only);
    }

    if let Err(err) = open_and_record_wfd_device(dev_id, peers_clone) {
        warn!(error = %err, "[WIFI] WiFiDirectDevice::FromIdAsync failed");
    }
}

fn create_connection_listener(
    accepted_peers: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
    legacy_enabled: bool,
    pbc_only: bool,
) -> (Option<WiFiDirectConnectionListener>, Option<i64>) {
    let listener = match WiFiDirectConnectionListener::new() {
        Ok(l) => l,
        Err(err) => {
            warn!(error = %err, "[WIFI] Could not create WiFiDirectConnectionListener; continuing");
            return (None, None);
        }
    };
    let peers_ref = Arc::clone(accepted_peers);
    match listener.ConnectionRequested(&TypedEventHandler::new(
        move |_sender: windows_core::Ref<'_, WiFiDirectConnectionListener>,
              args: windows_core::Ref<'_, WiFiDirectConnectionRequestedEventArgs>| {
            if let Some(args) = args.as_ref()
                && let Ok(req) = args.GetConnectionRequest()
                && let Ok(dev_info) = req.DeviceInformation()
                && let Ok(dev_id) = dev_info.Id()
            {
                let dev_name = dev_info
                    .Name()
                    .map_or_else(|_| "<unknown>".to_owned(), |s| s.to_string_lossy());
                let peers_clone = Arc::clone(&peers_ref);
                let dev_info_owned = dev_info.clone();
                std::thread::spawn(move || {
                    handle_incoming_connection_request(
                        &dev_id,
                        &dev_name,
                        &dev_info_owned,
                        legacy_enabled,
                        pbc_only,
                        &peers_clone,
                    );
                });
            }
            Ok(())
        },
    )) {
        Ok(token) => (Some(listener), Some(token)),
        Err(err) => {
            warn!(error = %err, "[WIFI] Could not attach WiFiDirectConnectionListener; continuing");
            (None, None)
        }
    }
}

impl WinRtWifiDirectAp {
    pub async fn start(ssid: &str, passphrase: &str) -> Result<Self, TransferError> {
        let mode = wfd_start_mode_from_env();
        Self::start_with_mode(ssid, passphrase, mode).await
    }

    pub async fn start_with_mode(
        ssid: &str,
        passphrase: &str,
        mode: WfdStartMode,
    ) -> Result<Self, TransferError> {
        let legacy_enabled = mode.is_legacy_enabled();
        let pbc_only = pbc_only_from_env();
        let ie_mode = wfd_ie_mode_from_env();
        let radioopt_compat = radioopt_compat_from_env();
        let accepted_peers: Arc<Mutex<Vec<WiFiDirectDevice>>> = Arc::new(Mutex::new(Vec::new()));
        let (listener, conn_token) =
            create_connection_listener(&accepted_peers, legacy_enabled, pbc_only);

        let publisher = WiFiDirectAdvertisementPublisher::new()
            .map_err(|e| TransferError::WifiDirect(format!("创建 Wi-Fi Direct 广播器失败: {e}")))?;
        let adv = publisher
            .Advertisement()
            .map_err(|e| TransferError::WifiDirect(format!("获取 Wi-Fi Direct 配置失败: {e}")))?;
        let legacy = configure_advertisement_settings(
            &adv,
            ssid,
            passphrase,
            mode,
            pbc_only,
            ie_mode,
            radioopt_compat,
        )?;

        let notify = Arc::new(Notify::new());
        let notify_cb = Arc::clone(&notify);
        let status_token = publisher
            .StatusChanged(&TypedEventHandler::new(
                move |_sender: windows_core::Ref<'_, WiFiDirectAdvertisementPublisher>,
                      args: windows_core::Ref<
                    '_,
                    WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
                >| {
                    if let Some(args) = args.as_ref()
                        && let Ok(status) = args.Status()
                    {
                        let error = args.Error().ok();
                        info!(
                            ?status,
                            ?error,
                            "[WIFI] Wi-Fi Direct publisher status changed"
                        );
                        notify_cb.notify_waiters();
                    }
                    Ok(())
                },
            ))
            .map_err(|e| TransferError::WifiDirect(format!("注册 StatusChanged 失败: {e}")))?;

        publisher
            .Start()
            .map_err(|e| TransferError::WifiDirect(format!("启动 Wi-Fi Direct 广播失败: {e}")))?;

        let (init_ssid, init_psk) = if legacy_enabled {
            (ssid.to_owned(), passphrase.to_owned())
        } else {
            (String::new(), String::new())
        };
        let mut ap = Self {
            publisher,
            status_token,
            listener,
            conn_token,
            accepted_peers,
            mode,
            active_ssid: init_ssid,
            active_psk: init_psk,
        };
        ap.wait_until_started(ssid, passphrase, &adv, &legacy, &notify)
            .await?;
        Ok(ap)
    }

    /// Resolve the actual P2P GO SSID from WLAN-AutoConfig events, retrying briefly because
    /// the event log can lag behind the publisher `Started` status.
    async fn resolve_actual_p2p_ssid(&self) -> Option<String> {
        let attempts = if self.mode == WfdStartMode::P2pMacAutoGo {
            10
        } else {
            1
        };
        for attempt in 0..attempts {
            let events = tokio::task::spawn_blocking(|| query_recent_wlan_autoconfig_events(8))
                .await
                .unwrap_or_default();
            if let Some(val) = extract_active_wfd_ssid(&events) {
                info!(
                    actual_ssid = %val,
                    attempt,
                    "[WIFI] Resolved actual P2P GO SSID from WLAN-AutoConfig events"
                );
                return Some(val);
            }
            if attempt + 1 < attempts {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        None
    }

    async fn wait_until_started(
        &mut self,
        ssid: &str,
        passphrase: &str,
        adv: &WiFiDirectAdvertisement,
        legacy: &WiFiDirectLegacySettings,
        notify: &Notify,
    ) -> Result<(), TransferError> {
        // Wait up to 4 seconds for Started state (or detect Aborted e.g. Mobile Hotspot conflict).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let legacy_enabled = self.mode.is_legacy_enabled();
        loop {
            let status = self
                .publisher
                .Status()
                .unwrap_or(WiFiDirectAdvertisementPublisherStatus::Created);
            match status {
                WiFiDirectAdvertisementPublisherStatus::Started => {
                    let (actual_ssid, actual_psk) = if legacy_enabled {
                        let s = legacy
                            .Ssid()
                            .ok()
                            .map(|v| v.to_string_lossy())
                            .filter(|v| !v.is_empty());
                        let p = legacy
                            .Passphrase()
                            .and_then(|c| c.Password())
                            .ok()
                            .map(|v| v.to_string_lossy())
                            .filter(|v| !v.is_empty());
                        if let Some(val) = &s {
                            self.active_ssid.clone_from(val);
                        }
                        if let Some(val) = &p {
                            self.active_psk.clone_from(val);
                        }
                        (s, p)
                    } else {
                        self.active_psk.clear();
                        let actual = self.resolve_actual_p2p_ssid().await;
                        if let Some(val) = &actual {
                            self.active_ssid.clone_from(val);
                        } else {
                            self.active_ssid.clear();
                        }
                        (actual, None)
                    };
                    let actual_psk_len = actual_psk.as_ref().map(String::len);
                    let actual_psk_matches = actual_psk.as_deref() == Some(passphrase);
                    if self.mode == WfdStartMode::P2pMacAutoGo
                        && let Some(actual) = actual_ssid.as_deref()
                        && actual != ssid
                    {
                        warn!(
                            requested_ssid = ssid,
                            actual_ssid = actual,
                            "[WIFI] Windows P2P GO SSID differs from MiShare-derived SSID; phone group-join cannot find it"
                        );
                    }
                    let is_go = adv.IsAutonomousGroupOwnerEnabled().ok();
                    let disc = adv.ListenStateDiscoverability().ok();
                    let ie_count = adv.InformationElements().and_then(|v| v.Size()).ok();
                    info!(
                        mode = ?self.mode,
                        requested_ssid = ssid,
                        ?actual_ssid,
                        ?actual_psk_len,
                        actual_psk_matches,
                        ?is_go,
                        ?disc,
                        ?ie_count,
                        "[WIFI] WinRT Wi-Fi Direct publisher started"
                    );
                    return Ok(());
                }
                WiFiDirectAdvertisementPublisherStatus::Aborted => {
                    let conflict = tokio::task::spawn_blocking(detect_wfd_conflict)
                        .await
                        .unwrap_or_default();
                    warn!(
                        ?conflict,
                        "[WIFI] Wi-Fi Direct publisher aborted; conflict diagnosis"
                    );
                    let msg = conflict.summary.unwrap_or_else(|| {
                        "Wi-Fi Direct 启动被中止（请检查无线网卡是否已启用，或关闭「投影到此电脑」/「移动热点」等占用 Wi-Fi Direct 的功能）".to_owned()
                    });
                    return Err(TransferError::WifiDirect(msg));
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                // Some drivers stay Created briefly until first client probes; allow proceeding with warning.
                warn!(
                    ?status,
                    "[WIFI] Wi-Fi Direct publisher did not report Started within 4s; continuing"
                );
                return Ok(());
            }
            let _ = tokio::time::timeout(Duration::from_millis(400), notify.notified()).await;
        }
    }

    /// Return the active [`WfdStartMode`] for this Wi-Fi Direct session.
    #[must_use]
    pub const fn mode(&self) -> WfdStartMode {
        self.mode
    }

    /// Whether GATT `P2pInfo` should omit SSID/PSK so the receiver connects by P2P MAC.
    #[must_use]
    pub const fn should_omit_ssid_psk(&self) -> bool {
        self.mode.should_omit_ssid_psk()
    }

    /// Return the actual OS-confirmed `(ssid, passphrase)` for the running SoftAP.
    #[must_use]
    pub fn active_credentials(&self) -> (&str, &str) {
        (&self.active_ssid, &self.active_psk)
    }

    #[must_use]
    pub fn status_snapshot(&self) -> (String, Option<String>) {
        let status = self
            .publisher
            .Status()
            .map_or_else(|e| format!("Err({e})"), |s| format!("{s:?}"));
        let ssid = self
            .publisher
            .Advertisement()
            .and_then(|adv| adv.LegacySettings())
            .and_then(|leg| leg.Ssid())
            .ok()
            .map(|s| s.to_string_lossy());
        (status, ssid)
    }
}

impl Drop for WinRtWifiDirectAp {
    fn drop(&mut self) {
        if let (Some(listener), Some(token)) = (&self.listener, self.conn_token) {
            let _ = listener.RemoveConnectionRequested(token);
        }
        if let Ok(mut guard) = self.accepted_peers.lock() {
            guard.clear();
        }
        let _ = self.publisher.RemoveStatusChanged(self.status_token);
        let _ = self.publisher.Stop();
        info!("[WIFI] WinRT Wi-Fi Direct Autonomous GO stopped");
    }
}

/// Discovered host Wi-Fi Direct virtual adapter MAC & IPv4 addresses.
#[derive(Debug, Clone, Default)]
pub struct HostWifiDirectInfo {
    pub adapter_desc: Option<String>,
    pub if_index: Option<u32>,
    pub p2p_mac: Option<String>,
    pub p2p_device_mac: Option<String>,
    pub ipv4_addrs: Vec<IpAddr>,
    pub is_up: bool,
}

impl HostWifiDirectInfo {
    #[must_use]
    pub fn has_routable_ipv4(&self) -> bool {
        has_routable_v4(&self.ipv4_addrs)
    }
}

fn is_routable_v4(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if !v4.is_link_local() && !v4.is_unspecified())
}

fn has_routable_v4(ipv4s: &[IpAddr]) -> bool {
    ipv4s.iter().any(is_routable_v4)
}

fn has_new_routable_v4(
    if_index: u32,
    ipv4s: &[IpAddr],
    before_ipv4s_by_if: &HashMap<u32, BTreeSet<IpAddr>>,
) -> bool {
    let prev = before_ipv4s_by_if.get(&if_index);
    ipv4s
        .iter()
        .any(|ip| is_routable_v4(ip) && !prev.is_some_and(|set| set.contains(ip)))
}

fn select_best_wfd_candidate(
    candidates: &[WifiAdapterSnapshot],
    before_up_if_indices: &BTreeSet<u32>,
    before_ipv4s_by_if: &HashMap<u32, BTreeSet<IpAddr>>,
) -> Option<HostWifiDirectInfo> {
    let ics_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1));
    candidates
        .iter()
        .filter(|c| c.is_wfd_virtual)
        .max_by_key(|c| {
            let routable = has_routable_v4(&c.ipv4s);
            let newly_up = c.is_up && !before_up_if_indices.contains(&c.if_index);
            let new_routable = has_new_routable_v4(c.if_index, &c.ipv4s, before_ipv4s_by_if);
            let has_ics = c.ipv4s.contains(&ics_ip);
            let new_ics = has_ics
                && !before_ipv4s_by_if
                    .get(&c.if_index)
                    .is_some_and(|s| s.contains(&ics_ip));
            let rank = if newly_up && (new_routable || new_ics) {
                5u8
            } else if newly_up && routable {
                4u8
            } else if c.is_up && new_routable {
                3u8
            } else if c.is_up && routable {
                2u8
            } else {
                u8::from(c.is_up)
            };
            (
                rank,
                has_ics,
                c.desc.to_ascii_lowercase().contains("#2"),
                c.mac.is_some(),
            )
        })
        .map(|best| {
            let p2p_device_mac = candidates
                .iter()
                .filter(|c| c.is_wfd_virtual && c.if_index != best.if_index && c.mac.is_some())
                .max_by_key(|c| !c.desc.to_ascii_lowercase().contains("#2"))
                .and_then(|c| c.mac.clone());
            HostWifiDirectInfo {
                adapter_desc: Some(best.desc.clone()),
                if_index: Some(best.if_index),
                p2p_mac: best.mac.clone(),
                p2p_device_mac,
                ipv4_addrs: best.ipv4s.clone(),
                is_up: best.is_up,
            }
        })
}

fn resolve_from_snapshots(
    snapshots: &[WifiAdapterSnapshot],
    before_up_if_indices: &BTreeSet<u32>,
    before_ipv4s_by_if: &HashMap<u32, BTreeSet<IpAddr>>,
) -> HostWifiDirectInfo {
    if let Some(best) =
        select_best_wfd_candidate(snapshots, before_up_if_indices, before_ipv4s_by_if)
    {
        return best;
    }
    let wlan_mac = snapshots.iter().find_map(|s| s.mac.clone());
    HostWifiDirectInfo {
        p2p_mac: wlan_mac,
        ..HostWifiDirectInfo::default()
    }
}

fn probe_wifi_direct_radio_blocking() -> (bool, Option<String>) {
    let info = query_wifi_direct_adapter();
    if info.p2p_mac.is_some() {
        (true, None)
    } else {
        (
            false,
            Some("未检测到无线网卡或 Microsoft Wi-Fi Direct Virtual Adapter".to_owned()),
        )
    }
}

/// Probe whether the machine exposes a Wi-Fi or Microsoft Wi-Fi Direct Virtual Adapter.
pub async fn probe_wifi_direct_radio() -> (bool, Option<String>) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::spawn_blocking(probe_wifi_direct_radio_blocking)
            .await
            .unwrap_or_else(|e| (false, Some(format!("Wi-Fi Direct 探测异常: {e}"))))
    } else {
        probe_wifi_direct_radio_blocking()
    }
}

/// Wait briefly for the active SoftAP `Microsoft Wi-Fi Direct Virtual Adapter` to report `Up`
/// with a newly assigned or routable IPv4 address (preferring `Down -> Up` after `Start()`).
pub async fn wait_for_active_adapter_diff(
    before: &[WifiAdapterSnapshot],
    timeout: Duration,
) -> HostWifiDirectInfo {
    let before_up_if_indices: BTreeSet<u32> = before
        .iter()
        .filter(|a| a.is_wfd_virtual && a.is_up)
        .map(|a| a.if_index)
        .collect();
    let before_ipv4s_by_if: HashMap<u32, BTreeSet<IpAddr>> = before
        .iter()
        .map(|a| (a.if_index, a.ipv4s.iter().copied().collect()))
        .collect();
    let up_grace = if before_up_if_indices.is_empty() {
        Duration::ZERO
    } else {
        Duration::from_millis(500)
    };
    let cached_ip_grace = Duration::from_millis(800);
    let start = tokio::time::Instant::now();
    let deadline = start + timeout;

    loop {
        let snapshots = tokio::task::spawn_blocking(list_wifi_adapters)
            .await
            .unwrap_or_default();
        let info = resolve_from_snapshots(&snapshots, &before_up_if_indices, &before_ipv4s_by_if);
        let is_newly_up = info.is_up
            && info
                .if_index
                .is_some_and(|idx| !before_up_if_indices.contains(&idx));
        let had_cached_routable = info.if_index.is_some_and(|idx| {
            before_ipv4s_by_if
                .get(&idx)
                .is_some_and(|ips| ips.iter().any(is_routable_v4))
        });
        let has_new_routable = info
            .if_index
            .is_some_and(|idx| has_new_routable_v4(idx, &info.ipv4_addrs, &before_ipv4s_by_if));
        let elapsed = start.elapsed();

        let ready_fresh =
            is_newly_up && info.has_routable_ipv4() && (!had_cached_routable || has_new_routable);
        let ready_after_grace = info.is_up
            && info.has_routable_ipv4()
            && elapsed
                >= up_grace.max(if had_cached_routable {
                    cached_ip_grace
                } else {
                    Duration::ZERO
                });

        if ready_fresh || ready_after_grace || tokio::time::Instant::now() >= deadline {
            return info;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Convenience wrapper for [`wait_for_active_adapter_diff`] with an empty baseline.
pub async fn wait_for_active_adapter(timeout: Duration) -> HostWifiDirectInfo {
    wait_for_active_adapter_diff(&[], timeout).await
}

/// Wait until no Wi-Fi Direct virtual adapter is `Up`, or `timeout` elapses.
///
/// A previous SoftAP / P2P group can need a few hundred milliseconds to tear down
/// after `WiFiDirectAdvertisementPublisher::Stop()`. Starting a new publisher while
/// the old virtual adapter is still `Up` makes WinRT abort the new one, so callers
/// wait for a clean slate before re-advertising.
///
/// Returns the adapters that were still up when the wait ended (empty on success).
pub async fn wait_for_wfd_adapters_down(timeout: Duration) -> Vec<WifiAdapterSnapshot> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let up: Vec<WifiAdapterSnapshot> = tokio::task::spawn_blocking(list_wifi_adapters)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|adapter| adapter.is_wfd_virtual && adapter.is_up)
            .collect();
        if up.is_empty() || tokio::time::Instant::now() >= deadline {
            return up;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

/// Enumerate all Wi-Fi / Wireless / Microsoft Wi-Fi Direct Virtual Adapter interfaces.
#[must_use]
pub fn list_wifi_adapters() -> Vec<WifiAdapterSnapshot> {
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(std::mem::size_of::<u64>())];

    // SAFETY: `buf` is 8-byte aligned (>= align_of::<IP_ADAPTER_ADDRESSES_LH>()) and bounded by `size`.
    let rc = unsafe {
        GetAdaptersAddresses(
            AF_INET.0.into(),
            GAA_FLAG_INCLUDE_PREFIX,
            None,
            Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
            &raw mut size,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW.0 {
        buf.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
        // SAFETY: resized 8-byte-aligned buffer matches `size` returned by Windows.
        let rc2 = unsafe {
            GetAdaptersAddresses(
                AF_INET.0.into(),
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &raw mut size,
            )
        };
        if rc2 != 0 {
            return Vec::new();
        }
    } else if rc != 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !ptr.is_null() {
        // SAFETY: linked list nodes live inside `buf` for the duration of this call.
        let node = unsafe { &*ptr };
        let desc = pwstr_to_string(node.Description.0);
        let lower = desc.to_ascii_lowercase();
        let is_wfd_virtual = lower.contains("wi-fi direct virtual adapter");
        let is_wifi = is_wfd_virtual
            || lower.contains("wi-fi")
            || lower.contains("wireless")
            || lower.contains("wlan");

        if is_wifi {
            let friendly_name = pwstr_to_string(node.FriendlyName.0);
            // SAFETY: `Anonymous1.Anonymous.IfIndex` holds the IPv4 interface index in `IP_ADAPTER_ADDRESSES_LH`.
            let if_index = unsafe { node.Anonymous1.Anonymous.IfIndex };
            let mac = if node.PhysicalAddressLength == 6 {
                Some(format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    node.PhysicalAddress[0],
                    node.PhysicalAddress[1],
                    node.PhysicalAddress[2],
                    node.PhysicalAddress[3],
                    node.PhysicalAddress[4],
                    node.PhysicalAddress[5]
                ))
            } else {
                None
            };

            let mut ipv4s = Vec::new();
            let mut uni = node.FirstUnicastAddress;
            while !uni.is_null() {
                // SAFETY: unicast address list lives inside `buf`.
                let ua = unsafe { &*uni };
                let sa = ua.Address.lpSockaddr;
                if !sa.is_null() {
                    // SAFETY: reading `sa_family` from valid sockaddr.
                    let family = unsafe { (*sa).sa_family };
                    if family == AF_INET {
                        // SAFETY: `sa_family == AF_INET` guarantees `SOCKADDR_IN`; read unaligned to avoid strict alignment assumptions.
                        let sin = unsafe { sa.cast::<SOCKADDR_IN>().read_unaligned() };
                        // SAFETY: `sin_addr.S_un.S_un_b` holds the initialized 4 IPv4 octets.
                        let octets = unsafe { sin.sin_addr.S_un.S_un_b };
                        ipv4s.push(IpAddr::V4(Ipv4Addr::new(
                            octets.s_b1,
                            octets.s_b2,
                            octets.s_b3,
                            octets.s_b4,
                        )));
                    }
                }
                uni = ua.Next;
            }

            out.push(WifiAdapterSnapshot {
                desc,
                friendly_name,
                if_index,
                mac,
                ipv4s,
                oper_status: node.OperStatus.0,
                is_up: node.OperStatus == IfOperStatusUp,
                is_wfd_virtual,
            });
        }

        ptr = node.Next;
    }

    out
}

fn is_rfc1918_private(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

fn is_virtual_lan_adapter(desc_lower: &str) -> bool {
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "hyper-v",
        "vethernet",
        "wsl",
        "vmware",
        "virtualbox",
        "wintun",
        "tap-",
        "tun",
        "wireguard",
        "tailscale",
        "zerotier",
        "mihomo",
        "clash",
        "sing-box",
    ];
    VIRTUAL_KEYWORDS.iter().any(|kw| desc_lower.contains(kw))
}

/// Enumerate active non-virtual IPv4 LAN addresses on this Windows host, preferring physical RFC1918 LAN interfaces first.
#[must_use]
pub fn list_lan_ipv4s() -> Vec<Ipv4Addr> {
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(std::mem::size_of::<u64>())];

    // SAFETY: `buf` is 8-byte aligned (>= align_of::<IP_ADAPTER_ADDRESSES_LH>()) and bounded by `size`.
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_INET.0.into(),
            GAA_FLAG_INCLUDE_PREFIX,
            None,
            Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
            &raw mut size,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW.0 {
        buf.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
        // SAFETY: resized 8-byte-aligned buffer matches `size` returned by Windows.
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET.0.into(),
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &raw mut size,
            )
        };
    }
    if rc != 0 {
        return Vec::new();
    }

    let mut candidates: Vec<(bool, bool, Ipv4Addr)> = Vec::new();
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !ptr.is_null() {
        // SAFETY: linked list nodes live inside `buf` for the duration of this call.
        let node = unsafe { &*ptr };
        if node.OperStatus == IfOperStatusUp {
            let desc_lower = pwstr_to_string(node.Description.0).to_ascii_lowercase();
            if !desc_lower.contains("wi-fi direct virtual adapter") {
                let is_virtual = is_virtual_lan_adapter(&desc_lower);
                let mut uni = node.FirstUnicastAddress;
                while !uni.is_null() {
                    // SAFETY: unicast address list lives inside `buf`.
                    let ua = unsafe { &*uni };
                    let sa = ua.Address.lpSockaddr;
                    if !sa.is_null() {
                        // SAFETY: reading `sa_family` from valid sockaddr.
                        let family = unsafe { (*sa).sa_family };
                        if family == AF_INET {
                            // SAFETY: `sa_family == AF_INET` guarantees `SOCKADDR_IN`.
                            let sin = unsafe { sa.cast::<SOCKADDR_IN>().read_unaligned() };
                            // SAFETY: `sin_addr.S_un.S_un_b` holds 4 initialized IPv4 octets.
                            let octets = unsafe { sin.sin_addr.S_un.S_un_b };
                            let ip =
                                Ipv4Addr::new(octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4);
                            if !ip.is_loopback()
                                && !ip.is_link_local()
                                && !ip.is_unspecified()
                                && !candidates.iter().any(|(_, _, existing)| *existing == ip)
                            {
                                candidates.push((is_virtual, !is_rfc1918_private(ip), ip));
                            }
                        }
                    }
                    uni = ua.Next;
                }
            }
        }
        ptr = node.Next;
    }

    candidates
        .sort_by_key(|(is_virtual, not_rfc1918, ip)| (*is_virtual, *not_rfc1918, ip.octets()));
    candidates.into_iter().map(|(_, _, ip)| ip).collect()
}

/// Query `GetAdaptersAddresses` for the best `Microsoft Wi-Fi Direct Virtual Adapter` candidate
/// (preferring `Up` + non-link-local IPv4, then `#2`), falling back to the physical WLAN MAC if none exists.
#[must_use]
pub fn query_wifi_direct_adapter() -> HostWifiDirectInfo {
    let snapshots = list_wifi_adapters();
    resolve_from_snapshots(&snapshots, &BTreeSet::new(), &HashMap::new())
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Query recent Windows `Microsoft-Windows-WLAN-AutoConfig/Operational` events as compact summaries.
#[must_use]
pub fn query_recent_wlan_autoconfig_events(max_events: usize) -> Vec<String> {
    if max_events == 0 {
        return Vec::new();
    }
    let count_arg = format!("/c:{max_events}");
    let Ok(output) = Command::new("wevtutil")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "qe",
            "Microsoft-Windows-WLAN-AutoConfig/Operational",
            &count_arg,
            "/rd:true",
            "/f:xml",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let xml = String::from_utf8_lossy(&output.stdout);
    parse_wlan_events_xml(&xml)
}

fn extract_xml_tag_value<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    Some(block[start..start + end].trim())
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    for quote in ['\'', '"'] {
        let prefix = format!("{attr}={quote}");
        if let Some(pos) = tag.find(&prefix) {
            let rest = &tag[pos + prefix.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(&rest[..end]);
            }
        }
    }
    None
}

fn parse_wlan_events_xml(xml: &str) -> Vec<String> {
    const INTERESTING_FIELDS: &[&str] = &[
        "InterfaceName",
        "InterfaceDescription",
        "ProfileName",
        "SSID",
        "MACAddress",
        "StationMACAddress",
        "PHYType",
        "Authentication",
        "AuthenticationAlgorithm",
        "Encryption",
        "CipherAlgorithm",
        "NonBroadcast",
        "Channel",
        "Reason",
        "ReasonCode",
        "FailureReason",
        "ErrorCode",
    ];
    let mut events = Vec::new();
    let mut cursor = xml;
    while let Some(ev_start) = cursor.find("<Event ") {
        let after_start = &cursor[ev_start..];
        let Some(ev_end) = after_start.find("</Event>") else {
            break;
        };
        let block = &after_start[..ev_end + "</Event>".len()];
        cursor = &after_start[ev_end + "</Event>".len()..];

        let event_id = extract_xml_tag_value(block, "EventID").unwrap_or("?");
        let system_time = block
            .find("<TimeCreated")
            .and_then(|pos| block[pos..].find('>').map(|end| &block[pos..pos + end]))
            .and_then(|tag| extract_xml_attr(tag, "SystemTime"))
            .unwrap_or("?");

        let mut parts = vec![format!("id={event_id}"), format!("time={system_time}")];
        let mut data_scan = block;
        while let Some(d_start) = data_scan.find("<Data Name=") {
            let after_d = &data_scan[d_start..];
            let Some(tag_end) = after_d.find('>') else {
                break;
            };
            let tag = &after_d[..tag_end];
            let rest = &after_d[tag_end + 1..];
            let Some(val_end) = rest.find("</Data>") else {
                data_scan = rest;
                continue;
            };
            let value = rest[..val_end].trim();
            if let Some(name) = extract_xml_attr(tag, "Name")
                && INTERESTING_FIELDS.contains(&name)
                && !value.is_empty()
            {
                parts.push(format!("{name}={value}"));
            }
            data_scan = &rest[val_end + "</Data>".len()..];
        }
        events.push(parts.join(" "));
    }
    events
}

/// Diagnosis of any active Windows service/app holding a Wi-Fi Direct virtual adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WfdConflictReport {
    pub active_wfd_adapters: Vec<String>,
    pub active_ssid: Option<String>,
    pub cast_srv_running: bool,
    pub mobile_hotspot_running: bool,
    pub summary: Option<String>,
}

fn extract_active_wfd_ssid(wlan_events: &[String]) -> Option<String> {
    for ev in wlan_events {
        let mut id = None;
        let mut ssid = None;
        for token in ev.split_whitespace() {
            if let Some(val) = token.strip_prefix("id=") {
                id = Some(val);
            } else if let Some(val) = token.strip_prefix("SSID=") {
                ssid = Some(val);
            }
        }
        match id {
            Some("8001" | "8006") => return ssid.map(str::to_owned),
            Some("8003" | "8008") => return None,
            _ => {}
        }
    }
    None
}

fn build_wfd_conflict_summary(
    active_wfd_adapters: &[String],
    active_ssid: Option<&str>,
    cast_srv_running: bool,
    mobile_hotspot_running: bool,
) -> Option<String> {
    if active_wfd_adapters.is_empty() && !mobile_hotspot_running {
        return None;
    }
    if mobile_hotspot_running {
        return Some(
            "检测到 Windows「移动热点」(icssvc) 正在运行并占用 Wi-Fi Direct 虚拟网卡，请打开「设置 → 网络和 Internet → 移动热点」关闭后再试".to_owned(),
        );
    }
    let ssid_suffix = active_ssid
        .filter(|s| !s.is_empty())
        .map_or_else(String::new, |s| format!(" ({s})"));
    if cast_srv_running {
        return Some(format!(
            "检测到 Windows「投影到此电脑 / 无线显示器」(CastSrv.exe) 正在占用 Wi-Fi Direct 热点{ssid_suffix}，与 ZenShare 互斥；请打开「设置 → 系统 → 投影到此电脑」将其设为「始终关闭」后再试"
        ));
    }
    Some(format!(
        "检测到已有其他程序占用 Wi-Fi Direct 虚拟网卡（{}{ssid_suffix}），请关闭投屏、热点或互联工具后再试",
        active_wfd_adapters.join(", ")
    ))
}

fn is_process_running(image_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {image_name}");
    let Ok(output) = Command::new("tasklist")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/FI", &filter, "/NH", "/FO", "CSV"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    String::from_utf8_lossy(&output.stdout)
        .to_ascii_lowercase()
        .contains(&image_name.to_ascii_lowercase())
}

fn is_service_running(service_name: &str) -> bool {
    let Ok(output) = Command::new("sc")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["query", service_name])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    String::from_utf8_lossy(&output.stdout).contains("RUNNING")
}

/// Detect whether Windows Mobile Hotspot (`icssvc`), Wireless Display (`CastSrv.exe`),
/// or another process is actively holding a Wi-Fi Direct virtual adapter.
#[must_use]
pub fn detect_wfd_conflict() -> WfdConflictReport {
    let active_wfd_adapters: Vec<String> = list_wifi_adapters()
        .into_iter()
        .filter(|a| a.is_wfd_virtual && a.is_up)
        .map(|a| format!("{} [if={}, {:?}]", a.desc, a.if_index, a.ipv4s))
        .collect();
    let mobile_hotspot_running = is_service_running("icssvc");
    if active_wfd_adapters.is_empty() && !mobile_hotspot_running {
        return WfdConflictReport {
            active_wfd_adapters,
            active_ssid: None,
            cast_srv_running: false,
            mobile_hotspot_running: false,
            summary: None,
        };
    }
    let cast_srv_running = is_process_running("CastSrv.exe");
    let active_ssid = if active_wfd_adapters.is_empty() {
        None
    } else {
        extract_active_wfd_ssid(&query_recent_wlan_autoconfig_events(8))
    };
    let summary = build_wfd_conflict_summary(
        &active_wfd_adapters,
        active_ssid.as_deref(),
        cast_srv_running,
        mobile_hotspot_running,
    );
    WfdConflictReport {
        active_wfd_adapters,
        active_ssid,
        cast_srv_running,
        mobile_hotspot_running,
        summary,
    }
}

/// Query ARP neighbor IPv4s in the same `/24` subnet as `go_ips` AND all ARP entries on `if_index`
/// (including `169.254.x.x` link-local neighbors if DHCP failed).
#[must_use]
pub fn query_arp_entries_for_adapter(
    if_index: Option<u32>,
    go_ips: &[IpAddr],
) -> (Vec<String>, Vec<String>) {
    let go_v4s: Vec<Ipv4Addr> = go_ips
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) if !v4.is_link_local() && !v4.is_unspecified() => Some(*v4),
            _ => None,
        })
        .collect();
    if go_v4s.is_empty() && if_index.is_none() {
        return (Vec::new(), Vec::new());
    }

    let mut size: u32 = 8 * 1024;
    let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(std::mem::size_of::<u64>())];

    // SAFETY: `buf` is 8-byte aligned (>= align_of::<MIB_IPNETTABLE>()) and bounded by `size`.
    let mut rc = unsafe {
        GetIpNetTable(
            Some(buf.as_mut_ptr().cast::<MIB_IPNETTABLE>()),
            &raw mut size,
            false,
        )
    };
    if rc == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize((size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
        // SAFETY: resized 8-byte-aligned buffer matches `size` reported by Windows.
        rc = unsafe {
            GetIpNetTable(
                Some(buf.as_mut_ptr().cast::<MIB_IPNETTABLE>()),
                &raw mut size,
                false,
            )
        };
    }
    if rc != NO_ERROR.0 || (size as usize) < std::mem::size_of::<u32>() {
        return (Vec::new(), Vec::new());
    }

    let byte_len = buf.len().saturating_mul(std::mem::size_of::<u64>());
    let table_ptr = buf.as_ptr().cast::<MIB_IPNETTABLE>();
    // SAFETY: `buf` is 8-byte aligned and holds at least `size_of::<u32>()` bytes for `dwNumEntries`.
    let num_entries = unsafe { (*table_ptr).dwNumEntries } as usize;
    let header_bytes = std::mem::offset_of!(MIB_IPNETTABLE, table);
    let max_rows = byte_len
        .saturating_sub(header_bytes)
        .checked_div(std::mem::size_of::<MIB_IPNETROW_LH>())
        .unwrap_or(0);
    let count = num_entries.min(max_rows);
    // SAFETY: `count` is clamped by the remaining buffer capacity.
    let rows = unsafe { std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count) };

    let mut subnet_neighbors = BTreeSet::new();
    let mut if_entries = BTreeSet::new();
    for row in rows {
        // SAFETY: `row.Anonymous.dwType` holds `MIB_IPNET_TYPE` (2=invalid, 3=dynamic, 4=static).
        let entry_type = unsafe { row.Anonymous.dwType };
        let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
        let oct = ip.octets();
        if oct[3] == 0 || oct[3] == 255 || ip.is_multicast() || ip.is_unspecified() {
            continue;
        }

        if let Some(target_idx) = if_index
            && row.dwIndex == target_idx
            && entry_type != 2
        {
            let mac_len = (row.dwPhysAddrLen as usize).min(row.bPhysAddr.len());
            let mac = if mac_len == 6 {
                format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    row.bPhysAddr[0],
                    row.bPhysAddr[1],
                    row.bPhysAddr[2],
                    row.bPhysAddr[3],
                    row.bPhysAddr[4],
                    row.bPhysAddr[5]
                )
            } else {
                "-".to_owned()
            };
            if_entries.insert(format!("{ip} ({mac}, type={entry_type})"));
        }

        if entry_type != 3 && entry_type != 4 {
            continue;
        }
        let matches_subnet = go_v4s.iter().any(|go| {
            let g = go.octets();
            *go != ip && g[0] == oct[0] && g[1] == oct[1] && g[2] == oct[2]
        });
        if matches_subnet {
            subnet_neighbors.insert(ip.to_string());
        }
    }

    (
        subnet_neighbors.into_iter().collect(),
        if_entries.into_iter().collect(),
    )
}

/// Query ARP neighbor IPv4s in the same `/24` subnet as any non-link-local IPv4 in `go_ips`.
#[must_use]
pub fn query_arp_neighbors_on_subnet(go_ips: &[IpAddr]) -> Vec<String> {
    query_arp_entries_for_adapter(None, go_ips).0
}

fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Windows adapter description strings are NUL-terminated UTF-16.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_up_routable_adapter_2_over_disconnected_adapter_1() {
        let candidates = vec![
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter".to_owned(),
                friendly_name: "Local Area Connection* 9".to_owned(),
                if_index: 13,
                mac: Some("9e:12:21:a1:1f:6d".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 231, 239))],
                oper_status: 2,
                is_up: false,
                is_wfd_virtual: true,
            },
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #2".to_owned(),
                friendly_name: "Local Area Connection* 10".to_owned(),
                if_index: 12,
                mac: Some("92:12:21:a1:1f:6d".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1))],
                oper_status: 1,
                is_up: true,
                is_wfd_virtual: true,
            },
        ];

        let selected = select_best_wfd_candidate(&candidates, &BTreeSet::new(), &HashMap::new())
            .expect("candidate");
        assert_eq!(
            selected.adapter_desc.as_deref(),
            Some("Microsoft Wi-Fi Direct Virtual Adapter #2")
        );
        assert_eq!(selected.if_index, Some(12));
        assert_eq!(selected.p2p_mac.as_deref(), Some("92:12:21:a1:1f:6d"));
        assert_eq!(
            selected.p2p_device_mac.as_deref(),
            Some("9e:12:21:a1:1f:6d")
        );
        assert!(selected.is_up);
        assert!(selected.has_routable_ipv4());
    }

    #[test]
    fn prefers_newly_up_adapter_over_already_up_adapter() {
        let candidates = vec![
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #2".to_owned(),
                friendly_name: "Local Area Connection* 10".to_owned(),
                if_index: 12,
                mac: Some("36:03:c8:3e:4d:2f".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(172, 23, 52, 1))],
                oper_status: 1,
                is_up: true,
                is_wfd_virtual: true,
            },
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter".to_owned(),
                friendly_name: "Local Area Connection* 9".to_owned(),
                if_index: 13,
                mac: Some("9e:12:21:a1:1f:6d".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1))],
                oper_status: 1,
                is_up: true,
                is_wfd_virtual: true,
            },
        ];
        let before_up = BTreeSet::from([12u32]);
        let selected =
            select_best_wfd_candidate(&candidates, &before_up, &HashMap::new()).expect("candidate");
        assert_eq!(selected.if_index, Some(13));
        assert_eq!(selected.p2p_mac.as_deref(), Some("9e:12:21:a1:1f:6d"));
        assert_eq!(
            selected.p2p_device_mac.as_deref(),
            Some("36:03:c8:3e:4d:2f")
        );
    }

    #[test]
    fn falls_back_to_adapter_2_when_both_disconnected() {
        let candidates = vec![
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter".to_owned(),
                friendly_name: "Local Area Connection* 9".to_owned(),
                if_index: 13,
                mac: Some("9e:12:21:a1:1f:6d".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 231, 239))],
                oper_status: 2,
                is_up: false,
                is_wfd_virtual: true,
            },
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #2".to_owned(),
                friendly_name: "Local Area Connection* 10".to_owned(),
                if_index: 12,
                mac: Some("92:12:21:a1:1f:6d".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 142, 204))],
                oper_status: 2,
                is_up: false,
                is_wfd_virtual: true,
            },
        ];

        let selected = select_best_wfd_candidate(&candidates, &BTreeSet::new(), &HashMap::new())
            .expect("candidate");
        assert_eq!(selected.p2p_mac.as_deref(), Some("92:12:21:a1:1f:6d"));
        assert_eq!(
            selected.p2p_device_mac.as_deref(),
            Some("9e:12:21:a1:1f:6d")
        );
    }

    #[test]
    fn extracts_p2p_device_mac_and_prefers_new_routable_ip() {
        let candidates = vec![
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter".to_owned(),
                friendly_name: "Local Area Connection* 9".to_owned(),
                if_index: 7,
                mac: Some("32:03:c8:3e:4d:2f".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 175, 48))],
                oper_status: 2,
                is_up: false,
                is_wfd_virtual: true,
            },
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #2".to_owned(),
                friendly_name: "Local Area Connection* 10".to_owned(),
                if_index: 9,
                mac: Some("36:03:c8:3e:4d:2f".to_owned()),
                ipv4s: vec![
                    IpAddr::V4(Ipv4Addr::new(172, 23, 52, 1)),
                    IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1)),
                ],
                oper_status: 1,
                is_up: true,
                is_wfd_virtual: true,
            },
        ];
        let before_ipv4s = HashMap::from([(
            9u32,
            BTreeSet::from([IpAddr::V4(Ipv4Addr::new(172, 23, 52, 1))]),
        )]);
        let selected = select_best_wfd_candidate(&candidates, &BTreeSet::new(), &before_ipv4s)
            .expect("candidate");
        assert_eq!(selected.if_index, Some(9));
        assert_eq!(selected.p2p_mac.as_deref(), Some("36:03:c8:3e:4d:2f"));
        assert_eq!(
            selected.p2p_device_mac.as_deref(),
            Some("32:03:c8:3e:4d:2f")
        );
        assert!(has_new_routable_v4(9, &selected.ipv4_addrs, &before_ipv4s));
    }

    #[test]
    fn parses_wlan_autoconfig_xml_summary() {
        let sample = r"<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>8001</EventID><TimeCreated SystemTime='2026-11-30T11:14:27.123Z'/></System><EventData><Data Name='SSID'>DIRECT-AB-123456</Data><Data Name='PHYType'>802.11n</Data><Data Name='Authentication'>WPA2-Personal</Data><Data Name='Encryption'>AES-CCMP</Data></EventData></Event></Events>";
        let parsed = parse_wlan_events_xml(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0],
            "id=8001 time=2026-11-30T11:14:27.123Z SSID=DIRECT-AB-123456 PHYType=802.11n Authentication=WPA2-Personal Encryption=AES-CCMP"
        );
    }

    #[test]
    fn parses_wlan_autoconfig_real_windows_event_fields() {
        let sample = r"<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>8001</EventID><TimeCreated SystemTime='2026-12-02T16:21:05.119Z'/></System><EventData><Data Name='InterfaceDescription'>Microsoft Wi-Fi Direct Virtual Adapter #6</Data><Data Name='ProfileName'>WFD_GROUP_OWNER_PROFILE</Data><Data Name='SSID'>DIRECT-ZZ-P2PIE3</Data><Data Name='AuthenticationAlgorithm'>WPA2-Personal</Data><Data Name='CipherAlgorithm'>AES-CCMP</Data><Data Name='NonBroadcast'>false</Data></EventData></Event></Events>";
        let parsed = parse_wlan_events_xml(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0],
            "id=8001 time=2026-12-02T16:21:05.119Z InterfaceDescription=Microsoft Wi-Fi Direct Virtual Adapter #6 ProfileName=WFD_GROUP_OWNER_PROFILE SSID=DIRECT-ZZ-P2PIE3 AuthenticationAlgorithm=WPA2-Personal CipherAlgorithm=AES-CCMP NonBroadcast=false"
        );
    }

    #[test]
    fn extracts_active_ssid_only_when_newest_event_is_started() {
        let running = vec![
            "id=8006 time=t2 SSID=DIRECT-WIHUMANMUSICmsGI".to_owned(),
            "id=8001 time=t1 SSID=DIRECT-WIHUMANMUSICmsGI".to_owned(),
            "id=8003 time=t0 SSID=DIRECT-OLD".to_owned(),
        ];
        assert_eq!(
            extract_active_wfd_ssid(&running).as_deref(),
            Some("DIRECT-WIHUMANMUSICmsGI")
        );

        let stopped = vec![
            "id=8008 time=t2 SSID=DIRECT-WIHUMANMUSICmsGI".to_owned(),
            "id=8003 time=t1 SSID=DIRECT-WIHUMANMUSICmsGI".to_owned(),
            "id=8006 time=t0 SSID=DIRECT-WIHUMANMUSICmsGI".to_owned(),
        ];
        assert_eq!(extract_active_wfd_ssid(&stopped), None);
    }

    #[test]
    fn formats_cast_srv_and_mobile_hotspot_conflict_summaries() {
        assert_eq!(build_wfd_conflict_summary(&[], None, false, false), None);

        let hotspot =
            build_wfd_conflict_summary(&["WFD #6".to_owned()], Some("DIRECT-TEST"), true, true)
                .expect("hotspot conflict");
        assert!(hotspot.contains("移动热点"));

        let cast = build_wfd_conflict_summary(
            &["Microsoft Wi-Fi Direct Virtual Adapter #6 [if=18, [192.168.137.1]]".to_owned()],
            Some("DIRECT-WIHUMANMUSICmsGI"),
            true,
            false,
        )
        .expect("cast conflict");
        assert!(cast.contains("CastSrv.exe"));
        assert!(cast.contains("DIRECT-WIHUMANMUSICmsGI"));

        let other = build_wfd_conflict_summary(
            &["Microsoft Wi-Fi Direct Virtual Adapter #2".to_owned()],
            None,
            false,
            false,
        )
        .expect("generic conflict");
        assert!(other.contains("Microsoft Wi-Fi Direct Virtual Adapter #2"));
    }

    #[test]
    fn builds_valid_wfa_p2p_ie_and_parses_mac() {
        let mac = parse_mac_bytes("b2:a4:60:33:6d:dc").expect("valid mac");
        assert_eq!(mac, [0xb2, 0xa4, 0x60, 0x33, 0x6d, 0xdc]);
        assert_eq!(parse_mac_bytes("bad-mac"), None);

        let val = build_wfa_p2p_ie_value(mac, "ZenShare");
        // Attr 2 (5B): 0x02, 0x02, 0x00, 0x25, 0x01
        assert_eq!(&val[0..5], &[0x02, 0x02, 0x00, 0x25, 0x01]);
        // Attr 3 (8B): attribute id 0x03, length 0x06, then the 6-byte MAC.
        assert_eq!(&val[5..7], &[0x03, 0x06]);
        assert_eq!(&val[7..13], &mac);
        // Attr 13 header: id=0x0D, len_le = 21 + 8 = 29
        assert_eq!(&val[13..16], &[0x0D, 29, 0x00]);
        assert_eq!(val.len(), 13 + 3 + 29);
    }

    #[test]
    fn classifies_virtual_lan_adapters_below_physical_nics() {
        assert!(is_virtual_lan_adapter("hyper-v virtual ethernet adapter"));
        assert!(is_virtual_lan_adapter("wintun userspace tunnel"));
        assert!(is_virtual_lan_adapter("clash-verge tun adapter"));
        assert!(!is_virtual_lan_adapter(
            "realtek pcie gbe family controller"
        ));
        assert!(!is_virtual_lan_adapter("intel(r) wi-fi 6e ax211 160mhz"));
    }

    #[test]
    fn parses_wfd_start_mode_overrides_cleanly() {
        assert_eq!(parse_wfd_start_mode_override(None), None);
        assert_eq!(parse_wfd_start_mode_override(Some("")), None);
        assert_eq!(parse_wfd_start_mode_override(Some("unknown")), None);
        assert_eq!(
            parse_wfd_start_mode_override(Some(" legacy-custom ")),
            Some(WfdStartMode::LegacyCustom)
        );
        assert_eq!(
            parse_wfd_start_mode_override(Some("legacy-default")),
            Some(WfdStartMode::LegacyDefault)
        );
        assert_eq!(
            parse_wfd_start_mode_override(Some("P2P-MAC")),
            Some(WfdStartMode::P2pMacAutoGo)
        );
        assert_eq!(
            parse_wfd_start_mode_override(Some("p2p-mac-nego")),
            Some(WfdStartMode::P2pMacNegotiate)
        );
    }
}
