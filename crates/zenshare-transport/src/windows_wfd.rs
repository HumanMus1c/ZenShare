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
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisement, WiFiDirectAdvertisementListenStateDiscoverability,
    WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatus,
    WiFiDirectAdvertisementPublisherStatusChangedEventArgs, WiFiDirectConfigurationMethod,
    WiFiDirectConnectionListener, WiFiDirectConnectionRequestedEventArgs, WiFiDirectDevice,
    WiFiDirectInformationElement, WiFiDirectLegacySettings,
};
use windows::Foundation::TypedEventHandler;
use windows::Security::Credentials::PasswordCredential;
use windows::Storage::Streams::{DataWriter, IBuffer};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIpNetTable, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPNETROW_LH, MIB_IPNETTABLE,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_core::HSTRING;

use crate::adapter::TransferError;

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

const WFA_P2P_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
const WFA_P2P_OUI_TYPE: u8 = 0x09;

/// Parse a colon- or hyphen-separated 6-byte MAC address string.
#[must_use]
pub fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    for (dst, part) in out.iter_mut().zip(parts) {
        if part.len() != 2 {
            return None;
        }
        *dst = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

/// Build the payload bytes (after 3-byte OUI `50-6F-9A` + 1-byte type `0x09`) for a Wi-Fi Direct
/// Group Owner P2P Information Element (Wi-Fi P2P Spec §4.2.1).
#[must_use]
pub fn build_p2p_go_ie_value(p2p_device_mac: Option<[u8; 6]>) -> Vec<u8> {
    // Attribute 2: P2P Capability (2 bytes len LO/HI = 0x02,0x00; DevCap=0x25, GroupCap=0x09 = GO|Intra-BSS).
    let mut out = vec![0x02, 0x02, 0x00, 0x25, 0x09];
    if let Some(mac) = p2p_device_mac {
        // Attribute 3: P2P Device ID (len=6).
        out.extend_from_slice(&[0x03, 0x06, 0x00]);
        out.extend_from_slice(&mac);
    }
    out
}

fn bytes_to_ibuffer(data: &[u8]) -> Result<IBuffer, String> {
    let writer = DataWriter::new().map_err(|e| format!("DataWriter::new: {e}"))?;
    writer
        .WriteBytes(data)
        .map_err(|e| format!("WriteBytes: {e}"))?;
    writer
        .DetachBuffer()
        .map_err(|e| format!("DetachBuffer: {e}"))
}

fn attach_p2p_go_ie(
    adv: &WiFiDirectAdvertisement,
    device_mac: Option<[u8; 6]>,
) -> Result<bool, String> {
    if std::env::var("ZENSHARE_WFD_P2P_IE").is_ok_and(|v| v == "0") {
        return Ok(false);
    }
    if let Ok(methods) = adv.SupportedConfigurationMethods() {
        let count = methods.Size().unwrap_or(0);
        let has_pbc = (0..count)
            .any(|i| methods.GetAt(i).ok() == Some(WiFiDirectConfigurationMethod::PushButton));
        if !has_pbc && let Err(err) = methods.Append(WiFiDirectConfigurationMethod::PushButton) {
            warn!(error = %err, "[WIFI] Failed to append PushButton configuration method");
        }
    }

    let ie = WiFiDirectInformationElement::new()
        .map_err(|e| format!("WiFiDirectInformationElement::new: {e}"))?;
    ie.SetOui(&bytes_to_ibuffer(&WFA_P2P_OUI)?)
        .map_err(|e| format!("SetOui: {e}"))?;
    ie.SetOuiType(WFA_P2P_OUI_TYPE)
        .map_err(|e| format!("SetOuiType: {e}"))?;
    let val = build_p2p_go_ie_value(device_mac);
    ie.SetValue(&bytes_to_ibuffer(&val)?)
        .map_err(|e| format!("SetValue: {e}"))?;
    adv.InformationElements()
        .map_err(|e| format!("InformationElements: {e}"))?
        .Append(&ie)
        .map_err(|e| format!("InformationElements::Append: {e}"))?;
    Ok(true)
}

fn select_prestart_p2p_device_mac() -> Option<[u8; 6]> {
    let adapters = list_wifi_adapters();
    adapters
        .iter()
        .filter(|a| a.is_wfd_virtual && a.mac.is_some())
        .min_by_key(|a| u8::from(a.desc.to_ascii_lowercase().contains("#6")))
        .and_then(|a| a.mac.as_deref())
        .and_then(parse_mac_bytes)
}

/// Active WinRT Wi-Fi Direct Legacy SoftAP session. Stops automatically on [`Drop`].
pub struct WinRtWifiDirectAp {
    publisher: WiFiDirectAdvertisementPublisher,
    status_token: i64,
    listener: Option<WiFiDirectConnectionListener>,
    conn_token: Option<i64>,
    accepted_peers: Arc<Mutex<Vec<WiFiDirectDevice>>>,
    active_ssid: String,
    active_psk: String,
    p2p_ie_attached: bool,
}

fn create_connection_listener(
    accepted_peers: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
) -> (Option<WiFiDirectConnectionListener>, Option<i64>) {
    let listener = match WiFiDirectConnectionListener::new() {
        Ok(l) => l,
        Err(err) => {
            warn!(error = %err, "[WIFI] Could not create WiFiDirectConnectionListener; continuing with Legacy SoftAP only");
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
            {
                let dev_id = dev_info.Id().ok();
                let dev_name = dev_info
                    .Name()
                    .map_or_else(|_| "<unknown>".to_owned(), |s| s.to_string_lossy());
                let id_str = dev_id
                    .as_ref()
                    .map_or_else(String::new, HSTRING::to_string_lossy);
                info!(
                    device_name = %dev_name,
                    device_id = %id_str,
                    "[WIFI] Wi-Fi Direct P2P connection requested"
                );
                if let Some(id) = dev_id {
                    let peers_clone = Arc::clone(&peers_ref);
                    std::thread::spawn(move || {
                        match WiFiDirectDevice::FromIdAsync(&id).and_then(|op| op.join()) {
                            Ok(wfd_dev) => {
                                info!("[WIFI] Accepted Wi-Fi Direct P2P peer connection");
                                if let Ok(mut guard) = peers_clone.lock() {
                                    guard.push(wfd_dev);
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "[WIFI] WiFiDirectDevice::FromIdAsync failed");
                            }
                        }
                    });
                }
            }
            Ok(())
        },
    )) {
        Ok(token) => (Some(listener), Some(token)),
        Err(err) => {
            warn!(error = %err, "[WIFI] Could not attach WiFiDirectConnectionListener; continuing with Legacy SoftAP only");
            (None, None)
        }
    }
}

impl WinRtWifiDirectAp {
    pub async fn start(ssid: &str, passphrase: &str) -> Result<Self, TransferError> {
        let device_mac = tokio::task::spawn_blocking(select_prestart_p2p_device_mac)
            .await
            .ok()
            .flatten();
        match Self::start_once(ssid, passphrase, true, device_mac).await {
            Ok(ap) => Ok(ap),
            Err(err) => {
                // Retry without custom P2P IE only when no external conflict was diagnosed.
                let conflict = tokio::task::spawn_blocking(detect_wfd_conflict)
                    .await
                    .unwrap_or_default();
                if conflict.summary.is_some() {
                    return Err(err);
                }
                warn!(
                    %err,
                    "[WIFI] Wi-Fi Direct start with custom P2P IE failed without host conflict; retrying without P2P IE"
                );
                Self::start_once(ssid, passphrase, false, device_mac).await
            }
        }
    }

    async fn start_once(
        ssid: &str,
        passphrase: &str,
        inject_p2p_ie: bool,
        device_mac: Option<[u8; 6]>,
    ) -> Result<Self, TransferError> {
        let accepted_peers: Arc<Mutex<Vec<WiFiDirectDevice>>> = Arc::new(Mutex::new(Vec::new()));
        let (listener, conn_token) = create_connection_listener(&accepted_peers);

        let publisher = WiFiDirectAdvertisementPublisher::new()
            .map_err(|e| TransferError::WifiDirect(format!("创建 Wi-Fi Direct 广播器失败: {e}")))?;
        let adv = publisher
            .Advertisement()
            .map_err(|e| TransferError::WifiDirect(format!("获取 Wi-Fi Direct 配置失败: {e}")))?;
        adv.SetIsAutonomousGroupOwnerEnabled(true)
            .map_err(|e| TransferError::WifiDirect(format!("启用 Autonomous GO 失败: {e}")))?;
        adv.SetListenStateDiscoverability(
            WiFiDirectAdvertisementListenStateDiscoverability::Intensive,
        )
        .map_err(|e| TransferError::WifiDirect(format!("设置可发现性失败: {e}")))?;

        let legacy = adv
            .LegacySettings()
            .map_err(|e| TransferError::WifiDirect(format!("获取 LegacySettings 失败: {e}")))?;
        legacy
            .SetIsEnabled(true)
            .map_err(|e| TransferError::WifiDirect(format!("启用 Legacy SoftAP 失败: {e}")))?;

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

        let p2p_ie_attached = if inject_p2p_ie {
            match attach_p2p_go_ie(&adv, device_mac) {
                Ok(attached) => {
                    info!(
                        p2p_ie_attached = attached,
                        ?device_mac,
                        "[WIFI] Attached Wi-Fi Direct P2P IE (50-6F-9A-09)"
                    );
                    attached
                }
                Err(err) => {
                    warn!(error = %err, "[WIFI] Failed to attach custom Wi-Fi Direct P2P IE; continuing without it");
                    false
                }
            }
        } else {
            false
        };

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
            .map_err(|e| TransferError::WifiDirect(format!("启动 Wi-Fi Direct 热点失败: {e}")))?;

        let mut ap = Self {
            publisher,
            status_token,
            listener,
            conn_token,
            accepted_peers,
            active_ssid: ssid.to_owned(),
            active_psk: passphrase.to_owned(),
            p2p_ie_attached,
        };
        ap.wait_until_started(ssid, passphrase, &adv, &legacy, &notify)
            .await?;
        Ok(ap)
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
        loop {
            let status = self
                .publisher
                .Status()
                .unwrap_or(WiFiDirectAdvertisementPublisherStatus::Created);
            match status {
                WiFiDirectAdvertisementPublisherStatus::Started => {
                    let actual_ssid = legacy
                        .Ssid()
                        .ok()
                        .map(|s| s.to_string_lossy())
                        .filter(|s| !s.is_empty());
                    let actual_psk = legacy
                        .Passphrase()
                        .and_then(|c| c.Password())
                        .ok()
                        .map(|s| s.to_string_lossy())
                        .filter(|s| !s.is_empty());
                    if let Some(s) = &actual_ssid {
                        self.active_ssid.clone_from(s);
                    }
                    if let Some(p) = &actual_psk {
                        self.active_psk.clone_from(p);
                    }
                    let actual_psk_len = actual_psk.as_ref().map(String::len);
                    let actual_psk_matches = actual_psk.as_deref() == Some(passphrase);
                    let is_go = adv.IsAutonomousGroupOwnerEnabled().ok();
                    let disc = adv.ListenStateDiscoverability().ok();
                    info!(
                        ssid,
                        ?actual_ssid,
                        ?actual_psk_len,
                        actual_psk_matches,
                        ?is_go,
                        ?disc,
                        "[WIFI] WinRT Wi-Fi Direct Autonomous GO started"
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

    /// Return the actual OS-confirmed `(ssid, passphrase)` for the running SoftAP.
    #[must_use]
    pub fn active_credentials(&self) -> (&str, &str) {
        (&self.active_ssid, &self.active_psk)
    }

    /// Whether a Wi-Fi Alliance P2P Information Element (`50-6F-9A-09`) was attached.
    #[must_use]
    pub const fn p2p_ie_attached(&self) -> bool {
        self.p2p_ie_attached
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
        "SSID",
        "MACAddress",
        "StationMACAddress",
        "PHYType",
        "Authentication",
        "Encryption",
        "Channel",
        "Reason",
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
    fn parses_colon_and_dash_mac_addresses() {
        assert_eq!(
            parse_mac_bytes("b0:a4:60:33:6d:dd"),
            Some([0xb0, 0xa4, 0x60, 0x33, 0x6d, 0xdd])
        );
        assert_eq!(
            parse_mac_bytes("B2-A4-60-33-6D-DC"),
            Some([0xb2, 0xa4, 0x60, 0x33, 0x6d, 0xdc])
        );
        assert_eq!(parse_mac_bytes("invalid"), None);
    }

    #[test]
    fn builds_spec_compliant_p2p_go_ie_with_capability_and_device_id() {
        let with_mac = build_p2p_go_ie_value(Some([0xb0, 0xa4, 0x60, 0x33, 0x6d, 0xdd]));
        assert_eq!(
            with_mac,
            vec![
                0x02, 0x02, 0x00, 0x25, 0x09, // P2P Capability (GO | Intra-BSS)
                0x03, 0x06, 0x00, 0xb0, 0xa4, 0x60, 0x33, 0x6d, 0xdd, // P2P Device ID
            ]
        );
        let without_mac = build_p2p_go_ie_value(None);
        assert_eq!(without_mac, vec![0x02, 0x02, 0x00, 0x25, 0x09]);
    }
}
