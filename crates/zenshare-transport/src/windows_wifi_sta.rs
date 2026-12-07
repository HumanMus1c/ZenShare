//! Windows `wlanapi.dll` Wi-Fi STA client to temporarily join the sender's `DIRECT-*` SoftAP
//! and automatically restore the user's previous Wi-Fi connection on drop.

#![expect(
    unsafe_code,
    reason = "Win32 wlanapi.dll & GetAdaptersAddresses manage temporary Wi-Fi STA association and gateway lookup"
)]

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
    NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    DOT11_AUTH_ALGO_80211_OPEN, DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA3_SAE,
    DOT11_AUTH_ALGORITHM, DOT11_CIPHER_ALGORITHM, DOT11_SSID, L2_NOTIFICATION_DATA,
    WLAN_AVAILABLE_NETWORK_LIST, WLAN_CONNECTION_ATTRIBUTES, WLAN_CONNECTION_NOTIFICATION_DATA,
    WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO_LIST, WLAN_INTERFACE_STATE,
    WLAN_NOTIFICATION_SOURCE_ACM, WLAN_NOTIFICATION_SOURCE_NONE, WLAN_PROFILE_GET_PLAINTEXT_KEY,
    WLAN_PROFILE_USER, WLAN_RADIO_STATE, WLAN_REASON_CODE_DRIVER_DISCONNECTED,
    WLAN_REASON_CODE_KEY_MISMATCH, WLAN_REASON_CODE_MSMSEC_AUTH_START_TIMEOUT,
    WLAN_REASON_CODE_MSMSEC_G1_MISSING_KEY_DATA, WLAN_REASON_CODE_MSMSEC_KEY_START_TIMEOUT,
    WLAN_REASON_CODE_MSMSEC_NO_PAIRWISE_KEY, WLAN_REASON_CODE_MSMSEC_PR_IE_MATCHING,
    WLAN_REASON_CODE_NETWORK_NOT_AVAILABLE, WLAN_REASON_CODE_NETWORK_NOT_COMPATIBLE,
    WLAN_REASON_CODE_ROAMING_FAILURE, WLAN_REASON_CODE_SECURITY_TIMEOUT, WLAN_REASON_CODE_SUCCESS,
    WLAN_REASON_CODE_USER_CANCELLED, WlanCloseHandle, WlanConnect, WlanDeleteProfile,
    WlanDisconnect, WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList,
    WlanGetProfile, WlanOpenHandle, WlanQueryInterface, WlanRegisterNotification, WlanScan,
    WlanSetProfile, dot11_BSS_type_infrastructure, dot11_radio_state_off, dot11_radio_state_on,
    wlan_connection_mode_profile, wlan_interface_state_connected, wlan_interface_state_not_ready,
    wlan_intf_opcode_current_connection, wlan_intf_opcode_radio_state,
    wlan_notification_acm_connection_attempt_fail, wlan_notification_acm_connection_complete,
    wlan_notification_acm_connection_start, wlan_notification_acm_scan_complete,
    wlan_notification_acm_scan_fail, wlan_notification_acm_scan_list_refresh,
};
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN};
use windows_core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::adapter::TransferError;
use crate::windows_wfd::query_recent_wlan_autoconfig_events;

const DEFAULT_WFD_GO_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 49, 1);
const MAX_CONNECT_ATTEMPTS: u32 = 3;
const TOTAL_ASSOC_BUDGET: Duration = Duration::from_secs(28);
const SCAN_WAIT_BUDGET: Duration = Duration::from_secs(3);
const VISIBLE_ATTEMPT_CONNECT_BUDGET: Duration = Duration::from_secs(16);
const HIDDEN_ATTEMPT_CONNECT_BUDGET: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileSecurity {
    Wpa2Psk,
    Wpa3Sae,
    Open,
}

#[derive(Debug, Clone)]
struct AvailableNetworkSummary {
    ssid: String,
    signal: u32,
    bssids: u32,
    security_enabled: bool,
    auth: DOT11_AUTH_ALGORITHM,
    cipher: DOT11_CIPHER_ALGORITHM,
    connectable: bool,
    not_connectable_reason: u32,
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn ssid_hex(ssid: &str) -> String {
    let mut hex = String::with_capacity(ssid.len() * 2);
    for b in ssid.as_bytes() {
        let _ = write!(hex, "{b:02X}");
    }
    hex
}

/// Build a temporary Windows WLAN WPA2-PSK manual connection profile XML for `ssid` + `psk`.
#[must_use]
pub fn build_wpa2_profile_xml(ssid: &str, psk: &str) -> String {
    build_profile_xml(ssid, psk, ProfileSecurity::Wpa2Psk, true)
}

fn build_profile_xml(
    ssid: &str,
    psk: &str,
    security: ProfileSecurity,
    non_broadcast: bool,
) -> String {
    let escaped_name = xml_escape(ssid);
    let escaped_psk = xml_escape(psk);
    let hex = ssid_hex(ssid);
    let security_xml = match security {
        ProfileSecurity::Wpa2Psk => format!(
            r"<authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{escaped_psk}</keyMaterial>
            </sharedKey>"
        ),
        ProfileSecurity::Wpa3Sae => format!(
            r"<authEncryption>
                <authentication>WPA3SAE</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{escaped_psk}</keyMaterial>
            </sharedKey>"
        ),
        ProfileSecurity::Open => r"<authEncryption>
                <authentication>open</authentication>
                <encryption>none</encryption>
                <useOneX>false</useOneX>
            </authEncryption>"
            .to_owned(),
    };
    format!(
        r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{escaped_name}</name>
    <SSIDConfig>
        <SSID>
            <hex>{hex}</hex>
            <name>{escaped_name}</name>
        </SSID>
        <nonBroadcast>{non_broadcast}</nonBroadcast>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            {security_xml}
        </security>
    </MSM>
</WLANProfile>"#
    )
}

fn security_for_network(net: Option<&AvailableNetworkSummary>) -> ProfileSecurity {
    match net {
        Some(n) if !n.security_enabled || n.auth == DOT11_AUTH_ALGO_80211_OPEN => {
            ProfileSecurity::Open
        }
        Some(n) if n.auth == DOT11_AUTH_ALGO_WPA3_SAE => ProfileSecurity::Wpa3Sae,
        Some(_) | None => ProfileSecurity::Wpa2Psk,
    }
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn decode_dot11_ssid(ssid: &DOT11_SSID) -> String {
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    String::from_utf8_lossy(&ssid.ucSSID[..len]).into_owned()
}

fn format_wlan_reason_code(code: u32) -> String {
    let label = match code {
        WLAN_REASON_CODE_SUCCESS => "SUCCESS",
        WLAN_REASON_CODE_NETWORK_NOT_COMPATIBLE => "NETWORK_NOT_COMPATIBLE",
        WLAN_REASON_CODE_NETWORK_NOT_AVAILABLE => "NETWORK_NOT_AVAILABLE",
        WLAN_REASON_CODE_KEY_MISMATCH => "KEY_MISMATCH",
        WLAN_REASON_CODE_USER_CANCELLED => "USER_CANCELLED",
        WLAN_REASON_CODE_SECURITY_TIMEOUT => "SECURITY_TIMEOUT",
        WLAN_REASON_CODE_ROAMING_FAILURE => "ROAMING_FAILURE",
        WLAN_REASON_CODE_DRIVER_DISCONNECTED => "DRIVER_DISCONNECTED",
        WLAN_REASON_CODE_MSMSEC_AUTH_START_TIMEOUT => "MSMSEC_AUTH_START_TIMEOUT",
        WLAN_REASON_CODE_MSMSEC_KEY_START_TIMEOUT => "MSMSEC_KEY_START_TIMEOUT",
        WLAN_REASON_CODE_MSMSEC_PR_IE_MATCHING => "MSMSEC_PR_IE_MATCHING",
        WLAN_REASON_CODE_MSMSEC_NO_PAIRWISE_KEY => "MSMSEC_NO_PAIRWISE_KEY",
        WLAN_REASON_CODE_MSMSEC_G1_MISSING_KEY_DATA => "MSMSEC_G1_MISSING_KEY_DATA",
        _ => "WLAN_REASON",
    };
    format!("{label} ({code:#010x})")
}

fn auth_algo_name(auth: DOT11_AUTH_ALGORITHM) -> &'static str {
    if auth == DOT11_AUTH_ALGO_80211_OPEN {
        "Open"
    } else if auth == DOT11_AUTH_ALGO_RSNA_PSK {
        "WPA2PSK"
    } else if auth == DOT11_AUTH_ALGO_WPA3_SAE {
        "WPA3SAE"
    } else {
        "Other"
    }
}

struct WlanClientHandle(HANDLE);

// SAFETY: Win32 `wlanapi.dll` client handles are opaque OS handles safe to transfer across threads.
unsafe impl Send for WlanClientHandle {}

impl WlanClientHandle {
    fn open() -> Result<Self, TransferError> {
        let mut negotiated = 0u32;
        let mut handle = HANDLE::default();
        // SAFETY: Output pointers point to local stack variables initialized immediately on success.
        let code = unsafe { WlanOpenHandle(2, None, &raw mut negotiated, &raw mut handle) };
        if code != ERROR_SUCCESS.0 {
            return Err(TransferError::WifiDirect(format!(
                "WlanOpenHandle 失败 (win32={code})"
            )));
        }
        Ok(Self(handle))
    }

    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for WlanClientHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: Handle was returned by WlanOpenHandle and is closed exactly once on drop.
            let _ = unsafe { WlanCloseHandle(self.0, None) };
        }
    }
}

#[derive(Default)]
struct AcmEvents {
    scan_seq: u64,
    last_scan_fail: Option<u32>,
    conn_completed_ssid: Option<String>,
    last_conn_fail: Option<(String, u32)>,
    history: Vec<String>,
}

impl AcmEvents {
    fn push_history(&mut self, entry: String) {
        if self.history.len() >= 32 {
            self.history.remove(0);
        }
        self.history.push(entry);
    }
}

struct AcmState {
    target_iface: GUID,
    inner: Mutex<AcmEvents>,
    cv: Condvar,
}

struct WlanAcmListener {
    handle: HANDLE,
    state: Arc<AcmState>,
}

impl WlanAcmListener {
    fn register(handle: HANDLE, iface_guid: GUID) -> Option<Self> {
        let state = Arc::new(AcmState {
            target_iface: iface_guid,
            inner: Mutex::new(AcmEvents::default()),
            cv: Condvar::new(),
        });
        let ctx = Arc::as_ptr(&state).cast::<core::ffi::c_void>();
        // SAFETY: `ctx` points to `state` kept alive by `Self` until `Drop` unregisters notifications.
        let code = unsafe {
            WlanRegisterNotification(
                handle,
                WLAN_NOTIFICATION_SOURCE_ACM,
                false,
                Some(wlan_acm_callback),
                Some(ctx),
                None,
                None,
            )
        };
        if code != ERROR_SUCCESS.0 {
            warn!(
                win32 = code,
                "[WIFI-STA] WlanRegisterNotification(ACM) failed; continuing without ACM events"
            );
            return None;
        }
        Some(Self { handle, state })
    }

    fn scan_seq(&self) -> u64 {
        self.state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .scan_seq
    }

    fn clear_attempt_fail(&self) {
        let mut guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.last_conn_fail = None;
        guard.conn_completed_ssid = None;
    }

    fn wait_briefly(&self, timeout: Duration) {
        let guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = self.state.cv.wait_timeout(guard, timeout);
    }

    fn snapshot_attempt_status(&self) -> (Option<String>, Option<(String, u32)>) {
        let guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            guard.conn_completed_ssid.clone(),
            guard.last_conn_fail.clone(),
        )
    }

    fn snapshot_diagnostics(&self) -> (Vec<String>, Option<(String, u32)>, Option<u32>) {
        let guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            guard.history.clone(),
            guard.last_conn_fail.clone(),
            guard.last_scan_fail,
        )
    }
}

impl Drop for WlanAcmListener {
    fn drop(&mut self) {
        // SAFETY: Passing `WLAN_NOTIFICATION_SOURCE_NONE` unregisters the callback and waits for
        // any active callback invocation to finish before `self.state` (`Arc<AcmState>`) is dropped.
        let _ = unsafe {
            WlanRegisterNotification(
                self.handle,
                WLAN_NOTIFICATION_SOURCE_NONE,
                false,
                None,
                None,
                None,
                None,
            )
        };
    }
}

unsafe extern "system" fn wlan_acm_callback(
    data: *mut L2_NOTIFICATION_DATA,
    context: *mut core::ffi::c_void,
) {
    if data.is_null() || context.is_null() {
        return;
    }
    // SAFETY: Win32 guarantees `data` is a readable `L2_NOTIFICATION_DATA` and `context` is the
    // `AcmState` pointer registered via `WlanRegisterNotification` until unregister completes.
    unsafe {
        let notif = &*data;
        if notif.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM {
            return;
        }
        let state = &*context.cast::<AcmState>();
        if notif.InterfaceGuid != state.target_iface {
            return;
        }
        let code = i32::try_from(notif.NotificationCode).unwrap_or(-1);
        let mut guard = state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if code == wlan_notification_acm_scan_complete.0
            || code == wlan_notification_acm_scan_list_refresh.0
        {
            guard.scan_seq = guard.scan_seq.saturating_add(1);
            let tag = if code == wlan_notification_acm_scan_complete.0 {
                "scan_complete"
            } else {
                "scan_list_refresh"
            };
            guard.push_history(tag.to_owned());
            state.cv.notify_all();
        } else if code == wlan_notification_acm_scan_fail.0 {
            let reason = if !notif.pData.is_null() && notif.dwDataSize >= 4 {
                *notif.pData.cast::<u32>()
            } else {
                0
            };
            guard.scan_seq = guard.scan_seq.saturating_add(1);
            guard.last_scan_fail = Some(reason);
            guard.push_history(format!("scan_fail: {}", format_wlan_reason_code(reason)));
            state.cv.notify_all();
        } else if (code == wlan_notification_acm_connection_start.0
            || code == wlan_notification_acm_connection_complete.0
            || code == wlan_notification_acm_connection_attempt_fail.0)
            && !notif.pData.is_null()
            && (notif.dwDataSize as usize)
                >= core::mem::size_of::<WLAN_CONNECTION_NOTIFICATION_DATA>()
        {
            let conn = &*notif.pData.cast::<WLAN_CONNECTION_NOTIFICATION_DATA>();
            let ssid = decode_dot11_ssid(&conn.dot11Ssid);
            let reason = conn.wlanReasonCode;
            if code == wlan_notification_acm_connection_start.0 {
                guard.push_history(format!("conn_start({ssid})"));
            } else if code == wlan_notification_acm_connection_complete.0 {
                if reason == WLAN_REASON_CODE_SUCCESS {
                    guard.conn_completed_ssid = Some(ssid.clone());
                } else {
                    guard.last_conn_fail = Some((ssid.clone(), reason));
                }
                guard.push_history(format!(
                    "conn_complete({ssid}: {})",
                    format_wlan_reason_code(reason)
                ));
            } else {
                guard.last_conn_fail = Some((ssid.clone(), reason));
                guard.push_history(format!(
                    "conn_attempt_fail({ssid}: {})",
                    format_wlan_reason_code(reason)
                ));
            }
            state.cv.notify_all();
        }
    }
}

fn select_wlan_interface(
    handle: HANDLE,
) -> Result<(GUID, String, WLAN_INTERFACE_STATE), TransferError> {
    let mut list_ptr = std::ptr::null_mut::<WLAN_INTERFACE_INFO_LIST>();
    // SAFETY: `list_ptr` receives an OS-allocated WLAN interface list freed below via `WlanFreeMemory`.
    let code = unsafe { WlanEnumInterfaces(handle, None, &raw mut list_ptr) };
    if code != ERROR_SUCCESS.0 || list_ptr.is_null() {
        return Err(TransferError::WifiDirect(format!(
            "WlanEnumInterfaces 失败或无无线网卡 (win32={code})"
        )));
    }

    // SAFETY: `list_ptr` is non-null from WlanEnumInterfaces and contains `dwNumberOfItems` entries.
    let result = unsafe {
        let list = &*list_ptr;
        let count = list.dwNumberOfItems as usize;
        let entries = std::slice::from_raw_parts(list.InterfaceInfo.as_ptr(), count);
        for entry in entries {
            let desc = utf16_slice_to_string(&entry.strInterfaceDescription);
            info!(
                guid = %format_guid_braced(&entry.InterfaceGuid),
                %desc,
                state = entry.isState.0,
                "[WIFI-STA] Enumerated WLAN interface"
            );
        }
        let chosen = entries
            .iter()
            .find(|info| info.isState == wlan_interface_state_connected)
            .or_else(|| {
                entries
                    .iter()
                    .find(|info| info.isState != wlan_interface_state_not_ready)
            })
            .or_else(|| entries.first())
            .map(|info| {
                (
                    info.InterfaceGuid,
                    utf16_slice_to_string(&info.strInterfaceDescription),
                    info.isState,
                )
            });
        WlanFreeMemory(list_ptr.cast());
        chosen
    };

    result.ok_or_else(|| TransferError::WifiDirect("未检测到可用的 Wi-Fi 无线网卡".to_owned()))
}

/// Read the OS-generated Wi-Fi Direct group-owner `(ssid, passphrase)`.
///
/// Parse a `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` or bare UUID string into a Win32 `GUID`.
fn parse_braced_guid(s: &str) -> Option<GUID> {
    let trimmed = s.trim().trim_matches(|c| c == '{' || c == '}');
    uuid::Uuid::parse_str(trimmed)
        .ok()
        .map(|u| GUID::from_u128(u.as_u128()))
}

/// Enumerate `Microsoft Wi-Fi Direct Virtual Adapter` interface GUIDs from `GetAdaptersAddresses`,
/// ordered with currently Up adapters first. These virtual adapters do not appear in
/// `WlanEnumInterfaces`, so querying their GUIDs directly tests whether `WlanGetProfile` exposes
/// `WFD_GROUP_OWNER_PROFILE` on them.
fn enumerate_wfd_virtual_adapter_guids() -> Vec<(GUID, String)> {
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..3 {
        // SAFETY: Queries IPv4 adapter entries into `buf` with `size` updated by the OS.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET.0.into(),
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &raw mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW.0 || rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        if rc != NO_ERROR.0 {
            return Vec::new();
        }

        let mut found: Vec<(bool, GUID, String)> = Vec::new();
        let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            // SAFETY: Linked list entries reside inside `buf` populated by `GetAdaptersAddresses`.
            let adapter = unsafe { &*cur };
            let desc = if adapter.Description.0.is_null() {
                String::new()
            } else {
                // SAFETY: `Description` is a valid NUL-terminated UTF-16 string inside `buf`.
                unsafe { adapter.Description.to_string() }.unwrap_or_default()
            };
            if desc.to_ascii_lowercase().contains("wi-fi direct")
                && !adapter.AdapterName.0.is_null()
            {
                // SAFETY: `AdapterName` is a valid NUL-terminated ASCII GUID string from OS.
                let name = unsafe { std::ffi::CStr::from_ptr(adapter.AdapterName.0.cast()) }
                    .to_string_lossy();
                if let Some(guid) = parse_braced_guid(&name) {
                    let is_up = adapter.OperStatus == IfOperStatusUp;
                    found.push((is_up, guid, desc));
                }
            }
            cur = adapter.Next;
        }
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
        return found
            .into_iter()
            .map(|(_, guid, desc)| (guid, desc))
            .collect();
    }
    Vec::new()
}

/// When the publisher runs without `LegacySettings` (`p2p-mac`), Windows invents both the GO
/// SSID and the key itself. MTA still has to hand real credentials to the phone through GATT,
/// so they are read back from the `WFD_GROUP_OWNER_PROFILE` profile that the OS writes.
pub fn read_wfd_group_owner_credentials() -> Result<(String, String), String> {
    let handle = WlanClientHandle::open().map_err(|e| e.to_string())?;
    let mut list_ptr = std::ptr::null_mut::<WLAN_INTERFACE_INFO_LIST>();
    // SAFETY: `list_ptr` receives an OS-allocated list, freed by `WlanFreeMemory` below.
    let code = unsafe { WlanEnumInterfaces(handle.as_raw(), None, &raw mut list_ptr) };
    if code != ERROR_SUCCESS.0 || list_ptr.is_null() {
        return Err(format!("WlanEnumInterfaces 失败 (win32={code})"));
    }
    let interfaces: Vec<(GUID, String)> = {
        // SAFETY: `list_ptr` is non-null with `dwNumberOfItems` entries; freed before returning.
        unsafe {
            let list = &*list_ptr;
            let entries = std::slice::from_raw_parts(
                list.InterfaceInfo.as_ptr(),
                list.dwNumberOfItems as usize,
            );
            let collected = entries
                .iter()
                .map(|e| {
                    (
                        e.InterfaceGuid,
                        utf16_slice_to_string(&e.strInterfaceDescription),
                    )
                })
                .collect();
            WlanFreeMemory(list_ptr.cast());
            collected
        }
    };

    let mut candidates: Vec<(GUID, String)> = Vec::new();
    for (guid, desc) in enumerate_wfd_virtual_adapter_guids() {
        if !candidates.iter().any(|(existing, _)| existing == &guid) {
            candidates.push((guid, desc));
        }
    }
    let is_wfd = |desc: &str| desc.to_ascii_lowercase().contains("wi-fi direct");
    for (guid, desc) in interfaces
        .iter()
        .filter(|(_, desc)| is_wfd(desc))
        .chain(interfaces.iter().filter(|(_, desc)| !is_wfd(desc)))
    {
        if !candidates.iter().any(|(existing, _)| existing == guid) {
            candidates.push((*guid, desc.clone()));
        }
    }

    let mut failures = Vec::new();
    for (guid, desc) in &candidates {
        let attempt = read_wfd_profile_text(handle.as_raw(), guid).and_then(|xml| {
            parse_profile_credentials(&xml)
                .ok_or_else(|| "profile 缺少 SSID 或 keyMaterial".to_owned())
        });
        match attempt {
            Ok((ssid, psk)) => {
                info!(
                    %ssid,
                    psk_len = psk.chars().count(),
                    %desc,
                    guid = %format_guid_braced(guid),
                    "[WFD] Read OS-generated group-owner credentials"
                );
                return Ok((ssid, psk));
            }
            Err(err) => failures.push(format!("{desc} ({}): {err}", format_guid_braced(guid))),
        }
    }

    Err(format!(
        "未找到可用的 WFD_GROUP_OWNER_PROFILE ({})",
        failures.join("; ")
    ))
}

fn read_wfd_profile_text(handle: HANDLE, iface: &GUID) -> Result<String, String> {
    const PROFILE: &str = "WFD_GROUP_OWNER_PROFILE";
    let profile = HSTRING::from(PROFILE);
    let mut xml = PWSTR::null();
    let mut flags = WLAN_PROFILE_GET_PLAINTEXT_KEY;
    let mut granted = 0u32;
    // SAFETY: output pointers point to locals; the returned buffer is freed via `WlanFreeMemory`.
    let code = unsafe {
        WlanGetProfile(
            handle,
            iface,
            &profile,
            None,
            &raw mut xml,
            Some(&raw mut flags),
            Some(&raw mut granted),
        )
    };
    if code != ERROR_SUCCESS.0 || xml.is_null() {
        return Err(format!("WlanGetProfile({PROFILE}) win32={code}"));
    }
    // SAFETY: `xml` is a NUL-terminated string owned by wlanapi until `WlanFreeMemory`.
    let text = unsafe { xml.to_string() };
    // SAFETY: buffer came from WlanGetProfile and is freed exactly once.
    unsafe { WlanFreeMemory(xml.0.cast()) };
    text.map_err(|e| format!("profile XML 解码失败: {e}"))
}

/// Extract `(ssid, keyMaterial)` from a `WLANProfile` XML document.
fn parse_profile_credentials(xml: &str) -> Option<(String, String)> {
    let ssid_block = xml.split("<SSID>").nth(1)?;
    let ssid = tag_text(ssid_block, "name")?;
    let psk = tag_text(xml, "keyMaterial")?;
    if ssid.is_empty() || psk.is_empty() {
        return None;
    }
    Some((ssid, psk))
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim().to_owned())
}

fn check_wlan_radio_state(handle: HANDLE, iface: &GUID) -> Result<(), TransferError> {
    let mut data_size = 0u32;
    let mut data_ptr = std::ptr::null_mut::<core::ffi::c_void>();
    // SAFETY: Queries WLAN PHY radio states; OS buffer is freed immediately via `WlanFreeMemory`.
    let code = unsafe {
        WlanQueryInterface(
            handle,
            iface,
            wlan_intf_opcode_radio_state,
            None,
            &raw mut data_size,
            &raw mut data_ptr,
            None,
        )
    };
    if code != ERROR_SUCCESS.0 || data_ptr.is_null() {
        debug!(code, "[WIFI-STA] Could not query WLAN radio state");
        return Ok(());
    }

    // SAFETY: `data_ptr` holds a `WLAN_RADIO_STATE` when `code == ERROR_SUCCESS`.
    let (phy_count, any_on, hardware_off, software_off) = unsafe {
        let radio = &*data_ptr.cast::<WLAN_RADIO_STATE>();
        let count = (radio.dwNumberOfPhys as usize).min(radio.PhyRadioState.len());
        let phys = &radio.PhyRadioState[..count];
        let mut any_on = false;
        let mut hardware_off = count > 0;
        let mut software_off = count > 0;
        for phy in phys {
            info!(
                phy_index = phy.dwPhyIndex,
                sw_radio = phy.dot11SoftwareRadioState.0,
                hw_radio = phy.dot11HardwareRadioState.0,
                "[WIFI-STA] WLAN PHY radio state"
            );
            if phy.dot11SoftwareRadioState == dot11_radio_state_on
                && phy.dot11HardwareRadioState == dot11_radio_state_on
            {
                any_on = true;
            }
            if phy.dot11HardwareRadioState != dot11_radio_state_off {
                hardware_off = false;
            }
            if phy.dot11SoftwareRadioState != dot11_radio_state_off {
                software_off = false;
            }
        }
        WlanFreeMemory(data_ptr);
        (count, any_on, hardware_off, software_off)
    };

    if phy_count > 0 && !any_on {
        if hardware_off {
            return Err(TransferError::WifiDirect(
                "本机 Wi-Fi 硬件开关已关闭，请先开启 Wi-Fi 后重试".to_owned(),
            ));
        }
        if software_off {
            return Err(TransferError::WifiDirect(
                "本机 Wi-Fi 开关已关闭，请先在 Windows 设置中打开 Wi-Fi 后重试".to_owned(),
            ));
        }
    }
    Ok(())
}

fn query_current_connection(handle: HANDLE, iface: &GUID) -> Option<(String, String)> {
    let mut data_size = 0u32;
    let mut data_ptr = std::ptr::null_mut::<core::ffi::c_void>();
    // SAFETY: Queries current WLAN connection attributes; OS-allocated buffer is freed via `WlanFreeMemory`.
    let code = unsafe {
        WlanQueryInterface(
            handle,
            iface,
            wlan_intf_opcode_current_connection,
            None,
            &raw mut data_size,
            &raw mut data_ptr,
            None,
        )
    };
    if code != ERROR_SUCCESS.0 || data_ptr.is_null() {
        return None;
    }

    // SAFETY: `data_ptr` holds a valid `WLAN_CONNECTION_ATTRIBUTES` when `code == ERROR_SUCCESS`.
    unsafe {
        let attrs = &*data_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>();
        let connected = attrs.isState == wlan_interface_state_connected;
        let profile_name = utf16_slice_to_string(&attrs.strProfileName);
        let ssid = decode_dot11_ssid(&attrs.wlanAssociationAttributes.dot11Ssid);
        WlanFreeMemory(data_ptr);
        if connected {
            Some((profile_name, ssid))
        } else {
            None
        }
    }
}

fn trigger_wlan_scan(handle: HANDLE, iface: &GUID, target_ssid: Option<&str>) -> u32 {
    if let Some(ssid) = target_ssid {
        let mut dot11_ssid = DOT11_SSID::default();
        let bytes = ssid.as_bytes();
        let len = bytes.len().min(dot11_ssid.ucSSID.len());
        dot11_ssid.uSSIDLength = u32::try_from(len).unwrap_or(32);
        dot11_ssid.ucSSID[..len].copy_from_slice(&bytes[..len]);
        // SAFETY: `dot11_ssid` is stack-pinned across `WlanScan`.
        unsafe { WlanScan(handle, iface, Some(&raw const dot11_ssid), None, None) }
    } else {
        // SAFETY: Triggers wildcard WLAN scan on `iface`.
        unsafe { WlanScan(handle, iface, None, None, None) }
    }
}

fn list_available_networks(handle: HANDLE, iface: &GUID) -> Vec<AvailableNetworkSummary> {
    let mut list_ptr = std::ptr::null_mut::<WLAN_AVAILABLE_NETWORK_LIST>();
    // SAFETY: `dwFlags = 0` queries visible scanned networks; OS buffer freed below via `WlanFreeMemory`.
    let code = unsafe { WlanGetAvailableNetworkList(handle, iface, 0, None, &raw mut list_ptr) };
    if code != ERROR_SUCCESS.0 || list_ptr.is_null() {
        debug!(
            code,
            "[WIFI-STA] WlanGetAvailableNetworkList returned no list"
        );
        return Vec::new();
    }

    // SAFETY: `list_ptr` is non-null from `WlanGetAvailableNetworkList` and contains `dwNumberOfItems`.
    unsafe {
        let list = &*list_ptr;
        let count = list.dwNumberOfItems as usize;
        let entries = std::slice::from_raw_parts(list.Network.as_ptr(), count);
        let out = entries
            .iter()
            .map(|net| AvailableNetworkSummary {
                ssid: decode_dot11_ssid(&net.dot11Ssid),
                signal: net.wlanSignalQuality,
                bssids: net.uNumberOfBssids,
                security_enabled: net.bSecurityEnabled.as_bool(),
                auth: net.dot11DefaultAuthAlgorithm,
                cipher: net.dot11DefaultCipherAlgorithm,
                connectable: net.bNetworkConnectable.as_bool(),
                not_connectable_reason: net.wlanNotConnectableReason,
            })
            .collect();
        WlanFreeMemory(list_ptr.cast());
        out
    }
}

fn summarize_direct_ssids(networks: &[AvailableNetworkSummary]) -> Vec<String> {
    let mut seen = Vec::new();
    for net in networks {
        if net.ssid.starts_with("DIRECT-") && !seen.iter().any(|s: &String| s == &net.ssid) {
            seen.push(format!(
                "{}(sig={},auth={},bss={})",
                net.ssid,
                net.signal,
                auth_algo_name(net.auth),
                net.bssids
            ));
        }
    }
    seen
}

fn scan_for_target_ssid(
    handle: HANDLE,
    iface: &GUID,
    ssid: &str,
    directed: bool,
    acm: Option<&WlanAcmListener>,
    is_cancelled: &impl Fn() -> bool,
) -> (Option<AvailableNetworkSummary>, usize, Vec<String>) {
    let prev_seq = acm.map_or(0, WlanAcmListener::scan_seq);
    let scan_rc = trigger_wlan_scan(handle, iface, directed.then_some(ssid));
    debug!(directed, scan_rc, "[WIFI-STA] Triggered WlanScan");

    let scan_deadline = Instant::now() + SCAN_WAIT_BUDGET;
    while Instant::now() < scan_deadline {
        if is_cancelled() {
            break;
        }
        let networks = list_available_networks(handle, iface);
        if let Some(found) = networks
            .iter()
            .find(|n| n.ssid == ssid && n.bssids > 0)
            .cloned()
        {
            let total = networks.len();
            let direct = summarize_direct_ssids(&networks);
            return (Some(found), total, direct);
        }
        if let Some(listener) = acm {
            if listener.scan_seq() > prev_seq {
                let networks = list_available_networks(handle, iface);
                let found = networks
                    .iter()
                    .find(|n| n.ssid == ssid && n.bssids > 0)
                    .cloned();
                let total = networks.len();
                let direct = summarize_direct_ssids(&networks);
                return (found, total, direct);
            }
            listener.wait_briefly(Duration::from_millis(200));
        } else {
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    let networks = list_available_networks(handle, iface);
    let found = networks
        .iter()
        .find(|n| n.ssid == ssid && n.bssids > 0)
        .cloned();
    let total = networks.len();
    let direct = summarize_direct_ssids(&networks);
    (found, total, direct)
}

fn set_and_connect_profile(
    handle: HANDLE,
    iface: &GUID,
    profile_name: &str,
    xml: &str,
) -> Result<(), TransferError> {
    let xml_w = HSTRING::from(xml);
    let mut reason_code = 0u32;
    let mut scope = "all-user";
    // SAFETY: Installs temporary all-user WLAN profile first; falls back to per-user if denied.
    let mut set_code = unsafe {
        WlanSetProfile(
            handle,
            iface,
            0,
            &xml_w,
            PCWSTR::null(),
            true,
            None,
            &raw mut reason_code,
        )
    };
    if set_code == ERROR_ACCESS_DENIED.0 {
        scope = "per-user";
        reason_code = 0;
        // SAFETY: Retries `WlanSetProfile` with `WLAN_PROFILE_USER` when all-user scope lacks rights.
        set_code = unsafe {
            WlanSetProfile(
                handle,
                iface,
                WLAN_PROFILE_USER,
                &xml_w,
                PCWSTR::null(),
                true,
                None,
                &raw mut reason_code,
            )
        };
    }
    if set_code != ERROR_SUCCESS.0 {
        return Err(TransferError::WifiDirect(format!(
            "WlanSetProfile 失败 (win32={set_code}, reason={})",
            format_wlan_reason_code(reason_code)
        )));
    }
    debug!(profile_name, scope, "[WIFI-STA] Installed WLAN profile");

    let profile_w = HSTRING::from(profile_name);
    let params = WLAN_CONNECTION_PARAMETERS {
        wlanConnectionMode: wlan_connection_mode_profile,
        strProfile: PCWSTR(profile_w.as_ptr()),
        pDot11Ssid: std::ptr::null_mut(),
        pDesiredBssidList: std::ptr::null_mut(),
        dot11BssType: dot11_BSS_type_infrastructure,
        dwFlags: 0,
    };
    // SAFETY: `params.strProfile` points to `profile_w`, which stays pinned alive across `WlanConnect`.
    let conn_code = unsafe { WlanConnect(handle, iface, &raw const params, None) };
    if conn_code != ERROR_SUCCESS.0 {
        // SAFETY: Removes the profile just added above on error.
        let _ = unsafe { WlanDeleteProfile(handle, iface, &profile_w, None) };
        return Err(TransferError::WifiDirect(format!(
            "WlanConnect 失败 (win32={conn_code})"
        )));
    }
    Ok(())
}

enum AttemptOutcome {
    Connected,
    FailedAttempt(Option<u32>),
    Cancelled,
}

fn wait_for_single_attempt(
    handle: HANDLE,
    iface: &GUID,
    ssid: &str,
    deadline: Instant,
    acm: Option<&WlanAcmListener>,
    is_cancelled: &impl Fn() -> bool,
) -> AttemptOutcome {
    let attempt_started = Instant::now();
    while Instant::now() < deadline {
        if is_cancelled() {
            return AttemptOutcome::Cancelled;
        }
        if let Some((_, cur_ssid)) = query_current_connection(handle, iface)
            && cur_ssid == ssid
        {
            return AttemptOutcome::Connected;
        }
        if let Some(listener) = acm {
            let (completed_ssid, last_fail) = listener.snapshot_attempt_status();
            if completed_ssid.as_deref() == Some(ssid)
                && let Some((_, cur_ssid)) = query_current_connection(handle, iface)
                && cur_ssid == ssid
            {
                return AttemptOutcome::Connected;
            }
            if let Some((fail_ssid, reason)) = last_fail
                && (fail_ssid == ssid || fail_ssid.is_empty())
            {
                if reason == WLAN_REASON_CODE_USER_CANCELLED
                    && attempt_started.elapsed() < Duration::from_millis(600)
                {
                    listener.clear_attempt_fail();
                } else {
                    return AttemptOutcome::FailedAttempt(Some(reason));
                }
            }
            listener.wait_briefly(Duration::from_millis(200));
        } else {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    if let Some((_, cur_ssid)) = query_current_connection(handle, iface)
        && cur_ssid == ssid
    {
        return AttemptOutcome::Connected;
    }
    AttemptOutcome::FailedAttempt(None)
}

fn format_failure_message(
    ssid: &str,
    target_ever_seen: bool,
    total_networks: usize,
    last_conn_fail: Option<&(String, u32)>,
) -> String {
    if let Some((_, reason)) = last_conn_fail {
        if *reason == WLAN_REASON_CODE_KEY_MISMATCH
            || *reason == WLAN_REASON_CODE_MSMSEC_KEY_START_TIMEOUT
        {
            return format!(
                "加入对端热点 {ssid} 密码握手失败: {}",
                format_wlan_reason_code(*reason)
            );
        }
        if !target_ever_seen {
            return format!(
                "未在附近扫描到对端热点 {ssid}（可见无线网络 {total_networks} 个，失败原因: {}），请确认电脑 Wi-Fi 已开启且支持手机热点频段（2.4GHz/5GHz）",
                format_wlan_reason_code(*reason)
            );
        }
        return format!(
            "加入对端热点 {ssid} 失败: {}",
            format_wlan_reason_code(*reason)
        );
    }

    if !target_ever_seen {
        return format!(
            "未在附近扫描到对端热点 {ssid}（可见无线网络 {total_networks} 个），请确认电脑 Wi-Fi 已开启且支持手机热点频段（2.4GHz/5GHz）"
        );
    }
    format!("加入对端热点 {ssid} 超时（28s 内未关联成功）")
}

fn format_guid_braced(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

unsafe fn sockaddr_ipv4(sa: *const SOCKADDR) -> Option<Ipv4Addr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `sa` points to a readable OS `SOCKADDR` buffer from `GetAdaptersAddresses`.
    if unsafe { (*sa).sa_family } != AF_INET {
        return None;
    }
    // SAFETY: `sa_family == AF_INET` guarantees a `SOCKADDR_IN` payload; unaligned read handles 2-byte `SOCKADDR` alignment.
    let sin = unsafe { std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN>()) };
    // SAFETY: `sin.sin_addr.S_un.S_addr` is plain u32 union field in `SOCKADDR_IN`.
    let raw_ip = unsafe { sin.sin_addr.S_un.S_addr };
    Some(Ipv4Addr::from(u32::from_be(raw_ip)))
}

fn find_iface_ipv4_and_gateway(iface_guid: &GUID) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let target_name = format_guid_braced(iface_guid);
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..3 {
        // SAFETY: Queries IPv4 adapter addresses and gateways into `buf`.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET.0.into(),
                flags,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &raw mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW.0 || rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        if rc != NO_ERROR.0 {
            return None;
        }

        let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            // SAFETY: Linked list entries reside inside `buf` populated by `GetAdaptersAddresses`.
            let adapter = unsafe { &*cur };
            if adapter.OperStatus == IfOperStatusUp && !adapter.AdapterName.0.is_null() {
                // SAFETY: `AdapterName` is a valid NUL-terminated ASCII GUID string from OS.
                let name = unsafe { std::ffi::CStr::from_ptr(adapter.AdapterName.0.cast()) }
                    .to_string_lossy();
                if name.eq_ignore_ascii_case(&target_name) {
                    let mut local_ip = None;
                    let mut ua = adapter.FirstUnicastAddress;
                    while !ua.is_null() {
                        // SAFETY: Unicast address entry belongs to `buf`.
                        let ua_ref = unsafe { &*ua };
                        // SAFETY: `ua_ref.Address.lpSockaddr` points into `buf` for this unicast entry.
                        if let Some(ip) = unsafe { sockaddr_ipv4(ua_ref.Address.lpSockaddr) }
                            && !ip.is_link_local()
                            && !ip.is_loopback()
                            && !ip.is_unspecified()
                        {
                            local_ip = Some(ip);
                            break;
                        }
                        ua = ua_ref.Next;
                    }

                    let mut gateway_ip = None;
                    let mut gw = adapter.FirstGatewayAddress;
                    while !gw.is_null() {
                        // SAFETY: Gateway entry belongs to `buf`.
                        let gw_ref = unsafe { &*gw };
                        // SAFETY: `gw_ref.Address.lpSockaddr` points into `buf` for this gateway entry.
                        if let Some(ip) = unsafe { sockaddr_ipv4(gw_ref.Address.lpSockaddr) }
                            && !ip.is_unspecified()
                        {
                            gateway_ip = Some(ip);
                            break;
                        }
                        gw = gw_ref.Next;
                    }

                    if let Some(ip) = local_ip {
                        return Some((ip, gateway_ip.unwrap_or(DEFAULT_WFD_GO_IP)));
                    }
                }
            }
            cur = adapter.Next;
        }
        return None;
    }
    None
}

/// Active temporary Wi-Fi STA association with a peer `DIRECT-*` SoftAP.
///
/// Automatically disconnects, removes the temporary WLAN profile, and restores the previous
/// Wi-Fi profile when dropped.
pub struct WifiStaSession {
    handle: WlanClientHandle,
    iface_guid: GUID,
    temp_profile_name: String,
    previous_profile_name: Option<String>,
    pub local_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
}

struct AssocParams<'a> {
    handle: HANDLE,
    iface_guid: &'a GUID,
    ssid: &'a str,
    psk: &'a str,
    previous_profile_name: Option<&'a str>,
}

fn log_scan_observation(
    attempt: u32,
    directed_scan: bool,
    target_net: Option<&AvailableNetworkSummary>,
    total_nets: usize,
    direct_ssids: &[String],
) -> bool {
    if let Some(net) = target_net {
        info!(
            attempt,
            ssid = %net.ssid,
            signal = net.signal,
            bssids = net.bssids,
            security = net.security_enabled,
            auth = auth_algo_name(net.auth),
            cipher = net.cipher.0,
            connectable = net.connectable,
            not_connectable_reason = net.not_connectable_reason,
            total_nets,
            "[WIFI-STA] Target SoftAP visible in WLAN scan"
        );
        true
    } else {
        info!(
            attempt,
            directed_scan,
            total_nets,
            ?direct_ssids,
            "[WIFI-STA] Target SoftAP not yet visible in scan; attempting manual profile connect"
        );
        false
    }
}

fn associate_with_retries(
    params: &AssocParams<'_>,
    acm_listener: Option<&WlanAcmListener>,
    is_cancelled: &impl Fn() -> bool,
) -> Result<(), TransferError> {
    let total_deadline = Instant::now() + TOTAL_ASSOC_BUDGET;
    let mut target_ever_seen = false;
    let mut last_total_networks = 0usize;
    let mut last_direct_ssids = Vec::new();

    for attempt in 1..=MAX_CONNECT_ATTEMPTS {
        if Instant::now() >= total_deadline {
            break;
        }
        if is_cancelled() {
            return Err(TransferError::Cancelled);
        }

        let directed_scan = attempt % 2 == 1;
        let (target_net, total_nets, direct_ssids) = scan_for_target_ssid(
            params.handle,
            params.iface_guid,
            params.ssid,
            directed_scan,
            acm_listener,
            is_cancelled,
        );
        last_total_networks = total_nets;
        if log_scan_observation(
            attempt,
            directed_scan,
            target_net.as_ref(),
            total_nets,
            &direct_ssids,
        ) {
            target_ever_seen = true;
        }
        last_direct_ssids = direct_ssids;

        let sec = security_for_network(target_net.as_ref());
        let xml = build_profile_xml(params.ssid, params.psk, sec, target_net.is_none());
        if let Some(listener) = acm_listener {
            listener.clear_attempt_fail();
        }
        set_and_connect_profile(params.handle, params.iface_guid, params.ssid, &xml)?;

        let budget = if target_net.is_some() {
            VISIBLE_ATTEMPT_CONNECT_BUDGET
        } else {
            HIDDEN_ATTEMPT_CONNECT_BUDGET
        };
        let attempt_deadline = (Instant::now() + budget).min(total_deadline);
        match wait_for_single_attempt(
            params.handle,
            params.iface_guid,
            params.ssid,
            attempt_deadline,
            acm_listener,
            is_cancelled,
        ) {
            AttemptOutcome::Connected => return Ok(()),
            AttemptOutcome::Cancelled => return Err(TransferError::Cancelled),
            AttemptOutcome::FailedAttempt(reason) => {
                warn!(
                    attempt,
                    reason = reason.map_or_else(|| "timeout".to_owned(), format_wlan_reason_code),
                    "[WIFI-STA] Association attempt did not complete; will rescan and retry"
                );
                std::thread::sleep(Duration::from_millis(400));
            }
        }
    }

    let (acm_history, last_conn_fail, last_scan_fail) =
        acm_listener.map_or_else(Default::default, WlanAcmListener::snapshot_diagnostics);
    let autoconfig_events = query_recent_wlan_autoconfig_events(10);
    warn!(
        ssid = params.ssid,
        target_ever_seen,
        last_total_networks,
        ?last_direct_ssids,
        last_scan_fail = last_scan_fail.map(format_wlan_reason_code),
        last_conn_fail = last_conn_fail
            .as_ref()
            .map(|(s, r)| format!("{s}: {}", format_wlan_reason_code(*r))),
        ?acm_history,
        ?autoconfig_events,
        "[WIFI-STA] Failed to associate with sender SoftAP"
    );
    let msg = format_failure_message(
        params.ssid,
        target_ever_seen,
        last_total_networks,
        last_conn_fail.as_ref(),
    );
    Err(TransferError::Timeout(msg))
}

fn wait_for_dhcp_ip(
    iface_guid: &GUID,
    ssid: &str,
    is_cancelled: &impl Fn() -> bool,
) -> Result<(Ipv4Addr, Ipv4Addr), TransferError> {
    let dhcp_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dhcp_deadline {
        if is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        if let Some(pair) = find_iface_ipv4_and_gateway(iface_guid) {
            return Ok(pair);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    warn!(
        ssid,
        "[WIFI-STA] DHCP IPv4 missing after 10s; falling back to 192.168.49.1"
    );
    Ok((Ipv4Addr::UNSPECIFIED, DEFAULT_WFD_GO_IP))
}

impl WifiStaSession {
    /// Join the peer's `DIRECT-*` SoftAP synchronously (run on blocking thread) with cancel check.
    pub fn connect_blocking(
        ssid: &str,
        psk: &str,
        is_cancelled: impl Fn() -> bool,
    ) -> Result<Self, TransferError> {
        let handle = WlanClientHandle::open()?;
        let (iface_guid, iface_desc, iface_state) = select_wlan_interface(handle.as_raw())?;
        check_wlan_radio_state(handle.as_raw(), &iface_guid)?;
        let previous = query_current_connection(handle.as_raw(), &iface_guid);
        let previous_profile_name = previous
            .as_ref()
            .map(|(prof, _)| prof.clone())
            .filter(|p| !p.is_empty() && p != ssid);

        info!(
            ssid,
            iface_guid = %format_guid_braced(&iface_guid),
            %iface_desc,
            iface_state = iface_state.0,
            ?previous,
            "[WIFI-STA] Associating Windows Wi-Fi STA to sender P2P SoftAP"
        );

        let acm_listener = WlanAcmListener::register(handle.as_raw(), iface_guid);
        let assoc_params = AssocParams {
            handle: handle.as_raw(),
            iface_guid: &iface_guid,
            ssid,
            psk,
            previous_profile_name: previous_profile_name.as_deref(),
        };
        let assoc_res = associate_with_retries(&assoc_params, acm_listener.as_ref(), &is_cancelled);
        drop(acm_listener);
        if let Err(err) = assoc_res {
            cleanup_sta(
                handle.as_raw(),
                &iface_guid,
                ssid,
                assoc_params.previous_profile_name,
            );
            return Err(err);
        }

        info!(
            ssid,
            "[WIFI-STA] Associated; waiting for DHCP IPv4 & gateway"
        );
        let (local_ip, gateway_ip) = match wait_for_dhcp_ip(&iface_guid, ssid, &is_cancelled) {
            Ok(pair) => pair,
            Err(err) => {
                cleanup_sta(
                    handle.as_raw(),
                    &iface_guid,
                    ssid,
                    previous_profile_name.as_deref(),
                );
                return Err(err);
            }
        };

        info!(ssid, %local_ip, %gateway_ip, "[WIFI-STA] Ready to connect sender HTTP/WSS");
        Ok(Self {
            handle,
            iface_guid,
            temp_profile_name: ssid.to_owned(),
            previous_profile_name,
            local_ip,
            gateway_ip,
        })
    }
}

fn cleanup_sta(
    handle: HANDLE,
    iface_guid: &GUID,
    temp_profile: &str,
    previous_profile: Option<&str>,
) {
    // SAFETY: Disconnects from temporary SoftAP and deletes temporary WLAN profile.
    unsafe {
        let _ = WlanDisconnect(handle, iface_guid, None);
        let temp_w = HSTRING::from(temp_profile);
        let _ = WlanDeleteProfile(handle, iface_guid, &temp_w, None);
        if let Some(prev) = previous_profile {
            let prev_w = HSTRING::from(prev);
            let params = WLAN_CONNECTION_PARAMETERS {
                wlanConnectionMode: wlan_connection_mode_profile,
                strProfile: PCWSTR(prev_w.as_ptr()),
                pDot11Ssid: std::ptr::null_mut(),
                pDesiredBssidList: std::ptr::null_mut(),
                dot11BssType: dot11_BSS_type_infrastructure,
                dwFlags: 0,
            };
            let rc = WlanConnect(handle, iface_guid, &raw const params, None);
            debug!(
                previous = prev,
                rc, "[WIFI-STA] Restored previous Wi-Fi profile"
            );
        }
    }
}

impl Drop for WifiStaSession {
    fn drop(&mut self) {
        cleanup_sta(
            self.handle.as_raw(),
            &self.iface_guid,
            &self.temp_profile_name,
            self.previous_profile_name.as_deref(),
        );
        info!(
            temp_profile = %self.temp_profile_name,
            "[WIFI-STA] Cleaned up temporary SoftAP profile"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_escaped_wpa2_profile_xml() {
        let xml = build_wpa2_profile_xml("DIRECT-A&B", "p@ss<1>\"'2");
        assert!(xml.contains("<name>DIRECT-A&amp;B</name>"));
        assert!(xml.contains("<hex>4449524543542D412642</hex>"));
        assert!(xml.contains("<keyMaterial>p@ss&lt;1&gt;&quot;&apos;2</keyMaterial>"));
        assert!(xml.contains("<authentication>WPA2PSK</authentication>"));
        assert!(xml.contains("<nonBroadcast>true</nonBroadcast>"));
    }

    #[test]
    fn builds_wpa3_and_open_profile_xml() {
        let wpa3 = build_profile_xml("DIRECT-X", "12345678", ProfileSecurity::Wpa3Sae, false);
        assert!(wpa3.contains("<authentication>WPA3SAE</authentication>"));
        assert!(wpa3.contains("<encryption>AES</encryption>"));
        assert!(wpa3.contains("<keyMaterial>12345678</keyMaterial>"));
        assert!(wpa3.contains("<nonBroadcast>false</nonBroadcast>"));

        let open = build_profile_xml("DIRECT-Open", "", ProfileSecurity::Open, true);
        assert!(open.contains("<authentication>open</authentication>"));
        assert!(open.contains("<encryption>none</encryption>"));
        assert!(!open.contains("<sharedKey>"));
        assert!(open.contains("<nonBroadcast>true</nonBroadcast>"));
    }

    #[test]
    fn parses_wfd_group_owner_profile_credentials() {
        let xml = r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>WFD_GROUP_OWNER_PROFILE</name>
  <SSIDConfig>
    <SSID>
      <name>DIRECT-WIHUMANMUSICmsGI</name>
    </SSID>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <security>
    <authEncryption>
      <authentication>WPA2PSK</authentication>
      <encryption>AES</encryption>
    </authEncryption>
    <sharedKey>
      <keyType>passPhrase</keyType>
      <protected>false</protected>
      <keyMaterial>h3TLCftq</keyMaterial>
    </sharedKey>
  </security>
</WLANProfile>"#;
        assert_eq!(
            parse_profile_credentials(xml),
            Some(("DIRECT-WIHUMANMUSICmsGI".to_owned(), "h3TLCftq".to_owned()))
        );
        assert_eq!(parse_profile_credentials("<WLANProfile/>"), None);
        assert_eq!(
            parse_profile_credentials(
                "<WLANProfile><SSID><name>DIRECT-X</name></SSID></WLANProfile>"
            ),
            None
        );
    }

    #[test]
    fn formats_known_and_unknown_wlan_reason_codes() {
        let not_avail = format_wlan_reason_code(WLAN_REASON_CODE_NETWORK_NOT_AVAILABLE);
        assert!(not_avail.contains("NETWORK_NOT_AVAILABLE"));
        let key_mismatch = format_wlan_reason_code(WLAN_REASON_CODE_KEY_MISMATCH);
        assert!(key_mismatch.contains("KEY_MISMATCH"));
        let unknown = format_wlan_reason_code(0x1234_5678);
        assert_eq!(unknown, "WLAN_REASON (0x12345678)");
    }

    #[test]
    fn parses_braced_adapter_guid_roundtrip() {
        let sample = GUID::from_u128(0x1234_5678_9abc_def0_1122_3344_5566_7788);
        let formatted = format_guid_braced(&sample);
        assert_eq!(parse_braced_guid(&formatted), Some(sample));
        assert_eq!(parse_braced_guid("not-a-guid"), None);
    }
}
