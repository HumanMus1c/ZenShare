//! Windows WinRT Wi-Fi Direct Autonomous Group Owner (Legacy SoftAP) & adapter MAC query.

#![expect(
    unsafe_code,
    reason = "Win32 GetAdaptersAddresses queries active Wi-Fi Direct virtual adapter MAC/IP"
)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{info, warn};
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
    WiFiDirectAdvertisementPublisherStatus, WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
};
use windows::Foundation::TypedEventHandler;
use windows::Security::Credentials::PasswordCredential;
use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_core::HSTRING;

use crate::adapter::TransferError;

/// Active WinRT Wi-Fi Direct Legacy SoftAP session. Stops automatically on [`Drop`].
pub struct WinRtWifiDirectAp {
    publisher: WiFiDirectAdvertisementPublisher,
    status_token: i64,
}

impl WinRtWifiDirectAp {
    pub async fn start(ssid: &str, passphrase: &str) -> Result<Self, TransferError> {
        let publisher = WiFiDirectAdvertisementPublisher::new()
            .map_err(|e| TransferError::WifiDirect(format!("创建 Wi-Fi Direct 广播器失败: {e}")))?;
        let adv = publisher
            .Advertisement()
            .map_err(|e| TransferError::WifiDirect(format!("获取 Wi-Fi Direct 配置失败: {e}")))?;
        adv.SetIsAutonomousGroupOwnerEnabled(true)
            .map_err(|e| TransferError::WifiDirect(format!("启用 Autonomous GO 失败: {e}")))?;
        adv.SetListenStateDiscoverability(
            WiFiDirectAdvertisementListenStateDiscoverability::Normal,
        )
        .map_err(|e| TransferError::WifiDirect(format!("设置可发现性失败: {e}")))?;

        let legacy = adv
            .LegacySettings()
            .map_err(|e| TransferError::WifiDirect(format!("获取 LegacySettings 失败: {e}")))?;
        legacy
            .SetIsEnabled(true)
            .map_err(|e| TransferError::WifiDirect(format!("启用 Legacy SoftAP 失败: {e}")))?;
        legacy
            .SetSsid(&HSTRING::from(ssid))
            .map_err(|e| TransferError::WifiDirect(format!("设置 SSID 失败: {e}")))?;

        let cred = PasswordCredential::new()
            .map_err(|e| TransferError::WifiDirect(format!("创建凭据失败: {e}")))?;
        cred.SetPassword(&HSTRING::from(passphrase))
            .map_err(|e| TransferError::WifiDirect(format!("设置密码失败: {e}")))?;
        legacy
            .SetPassphrase(&cred)
            .map_err(|e| TransferError::WifiDirect(format!("绑定 Wi-Fi 密码失败: {e}")))?;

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
                        info!(?status, "Wi-Fi Direct publisher status changed");
                        notify_cb.notify_waiters();
                    }
                    Ok(())
                },
            ))
            .map_err(|e| TransferError::WifiDirect(format!("注册 StatusChanged 失败: {e}")))?;

        publisher
            .Start()
            .map_err(|e| TransferError::WifiDirect(format!("启动 Wi-Fi Direct 热点失败: {e}")))?;

        let ap = Self {
            publisher,
            status_token,
        };

        // Wait up to 4 seconds for Started state (or detect Aborted e.g. Mobile Hotspot conflict).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let status = ap
                .publisher
                .Status()
                .unwrap_or(WiFiDirectAdvertisementPublisherStatus::Created);
            match status {
                WiFiDirectAdvertisementPublisherStatus::Started => {
                    info!(ssid, "WinRT Wi-Fi Direct Autonomous GO started");
                    return Ok(ap);
                }
                WiFiDirectAdvertisementPublisherStatus::Aborted => {
                    return Err(TransferError::WifiDirect(
                        "Wi-Fi Direct 启动被中止（请检查是否开启了 Windows“移动热点”或无线网卡被禁用）"
                            .to_owned(),
                    ));
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                // Some drivers stay Created briefly until first client probes; allow proceeding with warning.
                warn!(
                    ?status,
                    "Wi-Fi Direct publisher did not report Started within 4s; continuing"
                );
                return Ok(ap);
            }
            let _ = tokio::time::timeout(Duration::from_millis(400), notify.notified()).await;
        }
    }
}

impl Drop for WinRtWifiDirectAp {
    fn drop(&mut self) {
        let _ = self.publisher.RemoveStatusChanged(self.status_token);
        let _ = self.publisher.Stop();
        info!("WinRT Wi-Fi Direct Autonomous GO stopped");
    }
}

/// Discovered host Wi-Fi Direct virtual adapter MAC & IPv4 addresses.
#[derive(Debug, Clone, Default)]
pub struct HostWifiDirectInfo {
    pub p2p_mac: Option<String>,
    pub ipv4_addrs: Vec<IpAddr>,
}

/// Probe whether the machine exposes a Wi-Fi or Microsoft Wi-Fi Direct Virtual Adapter.
pub async fn probe_wifi_direct_radio() -> (bool, Option<String>) {
    tokio::task::spawn_blocking(|| {
        let info = query_wifi_direct_adapter();
        if info.p2p_mac.is_some() {
            (true, None)
        } else {
            (
                false,
                Some("未检测到无线网卡或 Microsoft Wi-Fi Direct Virtual Adapter".to_owned()),
            )
        }
    })
    .await
    .unwrap_or_else(|e| (false, Some(format!("Wi-Fi Direct 探测异常: {e}"))))
}

/// Query `GetAdaptersAddresses` for `Microsoft Wi-Fi Direct Virtual Adapter` MAC and IPv4s,
/// falling back to the physical WLAN MAC if the virtual adapter isn't enumerated yet.
#[must_use]
pub fn query_wifi_direct_adapter() -> HostWifiDirectInfo {
    let mut out = HostWifiDirectInfo::default();
    let mut wlan_mac: Option<String> = None;

    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; size as usize];

    // SAFETY: `GetAdaptersAddresses` writes into `buf` bounded by `size`, resizing if `ERROR_BUFFER_OVERFLOW`.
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
        buf.resize(size as usize, 0);
        // SAFETY: resized buffer now matches `size` returned by Windows.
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
            return out;
        }
    } else if rc != 0 {
        return out;
    }

    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !ptr.is_null() {
        // SAFETY: linked list nodes live inside `buf` for the duration of this call.
        let node = unsafe { &*ptr };
        let desc = pwstr_to_string(node.Description.0);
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

        let lower = desc.to_ascii_lowercase();
        if lower.contains("wi-fi direct virtual adapter") {
            if out.p2p_mac.is_none() {
                out.p2p_mac.clone_from(&mac);
            }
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
                        out.ipv4_addrs.push(IpAddr::V4(std::net::Ipv4Addr::new(
                            octets.s_b1,
                            octets.s_b2,
                            octets.s_b3,
                            octets.s_b4,
                        )));
                    }
                }
                uni = ua.Next;
            }
        } else if (lower.contains("wi-fi") || lower.contains("wireless") || lower.contains("wlan"))
            && wlan_mac.is_none()
        {
            wlan_mac = mac;
        }

        ptr = node.Next;
    }

    if out.p2p_mac.is_none() {
        out.p2p_mac = wlan_mac;
    }
    out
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
