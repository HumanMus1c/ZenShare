//! Windows `wlanapi.dll` Wi-Fi STA client to temporarily join the sender's `DIRECT-*` SoftAP
//! and automatically restore the user's previous Wi-Fi connection on drop.

#![expect(
    unsafe_code,
    reason = "Win32 wlanapi.dll & GetAdaptersAddresses manage temporary Wi-Fi STA association and gateway lookup"
)]

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO_LIST,
    WLAN_PROFILE_USER, WlanCloseHandle, WlanConnect, WlanDeleteProfile, WlanDisconnect,
    WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, WlanSetProfile,
    dot11_BSS_type_infrastructure, wlan_connection_mode_profile, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection,
};
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN};
use windows_core::{GUID, HSTRING, PCWSTR};

use crate::adapter::TransferError;

const DEFAULT_WFD_GO_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 49, 1);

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
    let escaped_name = xml_escape(ssid);
    let escaped_psk = xml_escape(psk);
    let hex = ssid_hex(ssid);
    format!(
        r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{escaped_name}</name>
    <SSIDConfig>
        <SSID>
            <hex>{hex}</hex>
            <name>{escaped_name}</name>
        </SSID>
        <nonBroadcast>true</nonBroadcast>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{escaped_psk}</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>"#
    )
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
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

fn select_wlan_interface(handle: HANDLE) -> Result<GUID, TransferError> {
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
        let chosen = entries
            .iter()
            .find(|info| info.isState == wlan_interface_state_connected)
            .or_else(|| entries.first())
            .map(|info| info.InterfaceGuid);
        WlanFreeMemory(list_ptr.cast());
        chosen
    };

    result.ok_or_else(|| TransferError::WifiDirect("未检测到可用的 Wi-Fi 无线网卡".to_owned()))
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
        let ssid_len = (attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
            .min(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
        let ssid =
            String::from_utf8_lossy(&attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len])
                .into_owned();
        WlanFreeMemory(data_ptr);
        if connected {
            Some((profile_name, ssid))
        } else {
            None
        }
    }
}

fn set_and_connect_profile(
    handle: HANDLE,
    iface: &GUID,
    profile_name: &str,
    xml: &str,
) -> Result<(), TransferError> {
    let xml_w = HSTRING::from(xml);
    let mut reason_code = 0u32;
    // SAFETY: Installs temporary user-scoped WPA2 profile onto `iface`.
    let set_code = unsafe {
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
    if set_code != ERROR_SUCCESS.0 {
        return Err(TransferError::WifiDirect(format!(
            "WlanSetProfile 失败 (win32={set_code}, reason={reason_code:#x})"
        )));
    }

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
        // Clean up unused temp profile if connect invocation itself failed.
        // SAFETY: Removes the profile just added above on error.
        let _ = unsafe { WlanDeleteProfile(handle, iface, &profile_w, None) };
        return Err(TransferError::WifiDirect(format!(
            "WlanConnect 失败 (win32={conn_code})"
        )));
    }
    Ok(())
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

impl WifiStaSession {
    /// Join the peer's `DIRECT-*` SoftAP synchronously (run on blocking thread) with cancel check.
    pub fn connect_blocking(
        ssid: &str,
        psk: &str,
        is_cancelled: impl Fn() -> bool,
    ) -> Result<Self, TransferError> {
        let handle = WlanClientHandle::open()?;
        let iface_guid = select_wlan_interface(handle.as_raw())?;
        let previous = query_current_connection(handle.as_raw(), &iface_guid);
        let previous_profile_name = previous
            .as_ref()
            .map(|(prof, _)| prof.clone())
            .filter(|p| !p.is_empty() && p != ssid);

        info!(
            ssid,
            ?previous,
            "[WIFI-STA] Associating Windows Wi-Fi STA to sender P2P SoftAP"
        );

        let xml = build_wpa2_profile_xml(ssid, psk);
        set_and_connect_profile(handle.as_raw(), &iface_guid, ssid, &xml)?;

        let assoc_deadline = Instant::now() + Duration::from_secs(15);
        let mut associated = false;
        while Instant::now() < assoc_deadline {
            if is_cancelled() {
                cleanup_sta(
                    handle.as_raw(),
                    &iface_guid,
                    ssid,
                    previous_profile_name.as_deref(),
                );
                return Err(TransferError::Cancelled);
            }
            if let Some((_, cur_ssid)) = query_current_connection(handle.as_raw(), &iface_guid)
                && cur_ssid == ssid
            {
                associated = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        if !associated {
            cleanup_sta(
                handle.as_raw(),
                &iface_guid,
                ssid,
                previous_profile_name.as_deref(),
            );
            return Err(TransferError::Timeout(format!(
                "加入对端热点 {ssid} 超时（15s 内未关联成功）"
            )));
        }

        info!(
            ssid,
            "[WIFI-STA] Associated; waiting for DHCP IPv4 & gateway"
        );
        let dhcp_deadline = Instant::now() + Duration::from_secs(10);
        let mut ip_pair = None;
        while Instant::now() < dhcp_deadline {
            if is_cancelled() {
                cleanup_sta(
                    handle.as_raw(),
                    &iface_guid,
                    ssid,
                    previous_profile_name.as_deref(),
                );
                return Err(TransferError::Cancelled);
            }
            if let Some(pair) = find_iface_ipv4_and_gateway(&iface_guid) {
                ip_pair = Some(pair);
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        let Some((local_ip, gateway_ip)) = ip_pair else {
            warn!(
                ssid,
                "[WIFI-STA] DHCP IPv4 missing after 10s; falling back to 192.168.49.1"
            );
            return Ok(Self {
                handle,
                iface_guid,
                temp_profile_name: ssid.to_owned(),
                previous_profile_name,
                local_ip: Ipv4Addr::UNSPECIFIED,
                gateway_ip: DEFAULT_WFD_GO_IP,
            });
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
}
