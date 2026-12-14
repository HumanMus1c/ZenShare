//! Windows WinRT Wi-Fi Direct Autonomous Group Owner (Legacy SoftAP), adapter MAC query, and ARP diagnostics.

#![expect(
    unsafe_code,
    reason = "Win32 GetAdaptersAddresses & GetIpNetTable query active Wi-Fi Direct adapter MAC/IP and ARP neighbors"
)]

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::process::CommandExt as _;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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
    WiFiDirectConnectionRequestedEventArgs, WiFiDirectDevice, WiFiDirectLegacySettings,
    WiFiDirectPairingProcedure,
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
    /// Autonomous GO without Legacy SoftAP (peer connects by P2P device MAC).
    P2pMacAutoGo,
}

impl WfdStartMode {
    #[must_use]
    pub const fn is_legacy_enabled(self) -> bool {
        matches!(self, Self::LegacyCustom)
    }

    #[must_use]
    pub const fn should_omit_ssid_psk(self) -> bool {
        matches!(self, Self::P2pMacAutoGo)
    }
}

fn parse_wfd_start_mode_override(raw: Option<&str>) -> Option<WfdStartMode> {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("legacy-custom") => Some(WfdStartMode::LegacyCustom),
        Some("p2p-mac") => Some(WfdStartMode::P2pMacAutoGo),
        _ => None,
    }
}

/// Resolve an explicit `ZENSHARE_WFD_MODE` override if set, returning `None` when callers
/// should choose a protocol/brand-appropriate default strategy.
#[must_use]
pub fn wfd_start_mode_override_from_env() -> Option<WfdStartMode> {
    parse_wfd_start_mode_override(std::env::var("ZENSHARE_WFD_MODE").ok().as_deref())
}

/// Resolve the fallback WFD mode from `ZENSHARE_WFD_MODE` (defaulting to
/// `LegacyCustom` when unset).
#[must_use]
pub fn wfd_start_mode_from_env() -> WfdStartMode {
    wfd_start_mode_override_from_env().unwrap_or(WfdStartMode::LegacyCustom)
}

/// WPS configuration methods advertised on the Wi-Fi Direct publisher.
///
/// Keep all three methods for every mode. WinRT aborts the advertisement
/// (`Status(3)` / `WiFiDirectError(0)`) when only `PushButton` is appended — observed
/// on 2026-12-10 with an otherwise identical P2P-MAC session. The actual pairing
/// decision belongs in [`handle_custom_pairing_requested`]: the unattended policy
/// cannot complete a PIN-only peer, so `zenshare-cli pair` installs a guided
/// PIN provider instead (see `docs/WINDOWS_TROUBLESHOOTING.md` §11–§12).
const SUPPORTED_CONFIG_METHODS: &[WiFiDirectConfigurationMethod] = &[
    WiFiDirectConfigurationMethod::PushButton,
    WiFiDirectConfigurationMethod::DisplayPin,
    WiFiDirectConfigurationMethod::ProvidePin,
];

/// Pairing kinds we are willing to handle for an unattended transfer.
///
/// This list must stay a superset of what the peer may request. Removing
/// `ProvidePin` made WinRT answer `DevicePairingResultStatus::RequiredHandlerNotRegistered
/// (16)` before our handler could run (measured 2026-12-11), which was worse than the
/// earlier `Failed (19)`. The actual unattended decision is made in
/// [`pairing_answer`], and the preference order below steers negotiation to PBC.
const PAIRING_KINDS: DevicePairingKinds = DevicePairingKinds(
    DevicePairingKinds::ConfirmOnly.0
        | DevicePairingKinds::DisplayPin.0
        | DevicePairingKinds::ProvidePin.0
        | DevicePairingKinds::ConfirmPinMatch.0,
);

fn configure_advertisement_settings(
    adv: &WiFiDirectAdvertisement,
    ssid: &str,
    passphrase: &str,
    mode: WfdStartMode,
) -> Result<WiFiDirectLegacySettings, TransferError> {
    adv.SetIsAutonomousGroupOwnerEnabled(true)
        .map_err(|e| TransferError::WifiDirect(format!("设置 Autonomous GO 失败: {e}")))?;

    adv.SetListenStateDiscoverability(WiFiDirectAdvertisementListenStateDiscoverability::Intensive)
        .map_err(|e| TransferError::WifiDirect(format!("设置可发现性失败: {e}")))?;

    match adv.SupportedConfigurationMethods() {
        Ok(methods) => {
            for &method in SUPPORTED_CONFIG_METHODS {
                if let Err(err) = methods.Append(method) {
                    warn!(?method, error = %err, "[WIFI] Failed to append configuration method");
                }
            }
        }
        Err(err) => {
            warn!(error = %err, "[WIFI] Could not access SupportedConfigurationMethods");
        }
    }

    let legacy = adv
        .LegacySettings()
        .map_err(|e| TransferError::WifiDirect(format!("获取 LegacySettings 失败: {e}")))?;
    legacy
        .SetIsEnabled(mode.is_legacy_enabled())
        .map_err(|e| TransferError::WifiDirect(format!("设置 Legacy SoftAP 状态失败: {e}")))?;

    if mode == WfdStartMode::LegacyCustom {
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
    Ok(legacy)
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
    pair_status: PairStatus,
}

/// Decide how to answer a WinRT custom-pairing request.
///
/// This is kept as a pure function so the unattended policy can be unit tested.
/// It must accept every requested kind to avoid `RequiredHandlerNotRegistered(17)`,
/// but an empty `ProvidePin` cannot actually complete PIN-only WPS: measured outcomes
/// were `Failed(19)` after ~9s with `Accept()` and `E_INVALIDARG` with `AcceptWithPin("")`.
/// For those peers use the guided helper, which supplies a real PIN from the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairingAnswer {
    Accept,
    AcceptWithProvidedPin,
    Reject,
}

fn pairing_answer(kind: Option<DevicePairingKinds>) -> PairingAnswer {
    match kind {
        Some(k) if k.contains(DevicePairingKinds::ConfirmOnly) => PairingAnswer::Accept,
        Some(k) if k.contains(DevicePairingKinds::DisplayPin) => PairingAnswer::Accept,
        Some(k) if k.contains(DevicePairingKinds::ConfirmPinMatch) => PairingAnswer::Accept,
        // `ProvidePin` means Windows itself must supply the PIN, so `Accept()` is the
        // wrong answer and stalls ~9s before `Failed(19)`. Route through
        // `AcceptWithPin`; an empty PIN is rejected immediately by WinRT, which is
        // still preferable to hanging the transfer callback. A real PIN comes from
        // the guided helper, not from this unattended policy.
        Some(k) if k.contains(DevicePairingKinds::ProvidePin) => {
            PairingAnswer::AcceptWithProvidedPin
        }
        _ => PairingAnswer::Reject,
    }
}

/// Prompt shown by the one-time `zenshare-cli pair` helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingPrompt {
    pub message: String,
    /// `true` only when the helper must collect a PIN from the console.
    pub needs_pin: bool,
}

/// Console-supplied PIN for the one-time `zenshare-cli pair` helper.
type PairingPinProvider = Arc<dyn Fn(&PairingPrompt) -> Option<String> + Send + Sync>;

static PAIRING_PIN_PROVIDER: OnceLock<PairingPinProvider> = OnceLock::new();

/// Install a PIN provider for guided pairing. Normal transfers never call this and
/// keep the unattended policy in [`pairing_answer`].
pub fn set_pairing_pin_provider(provider: PairingPinProvider) {
    let _ = PAIRING_PIN_PROVIDER.set(provider);
}

fn pairing_pin_provider() -> Option<&'static PairingPinProvider> {
    PAIRING_PIN_PROVIDER.get()
}

/// Guards against overlapping custom-pairing sessions for the same peer.
///
/// Android re-sends its P2P connection request while our first pairing is still
/// pending; a second `PairWithProtectionLevelAndSettingsAsync` in that window
/// fails with `Failed(19)` almost instantly and tears down the live session.
static PAIRING_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Answer chosen by the guided pairing helper.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GuidedPairingAnswer {
    Accept,
    AcceptWithPin(String),
    Reject,
}

/// Decide a guided answer. The provider is only called when a human must act:
/// print a Windows-generated PIN, or collect the PIN shown on the phone.
fn guided_pairing_answer(
    kind: Option<DevicePairingKinds>,
    pin: Option<&str>,
    provider: &dyn Fn(&PairingPrompt) -> Option<String>,
) -> GuidedPairingAnswer {
    match kind {
        Some(k) if k.contains(DevicePairingKinds::ConfirmOnly) => GuidedPairingAnswer::Accept,
        Some(k) if k.contains(DevicePairingKinds::DisplayPin) => {
            provider(&PairingPrompt {
                message: format!(
                    "请在手机上输入 Windows 生成的 PIN：{}",
                    pin.unwrap_or("<未提供>")
                ),
                needs_pin: false,
            });
            GuidedPairingAnswer::Accept
        }
        Some(k) if k.contains(DevicePairingKinds::ConfirmPinMatch) => {
            provider(&PairingPrompt {
                message: format!(
                    "请确认两端 PIN 一致，并在手机上确认：{}",
                    pin.unwrap_or("<未提供>")
                ),
                needs_pin: false,
            });
            GuidedPairingAnswer::Accept
        }
        Some(k) if k.contains(DevicePairingKinds::ProvidePin) => match pin {
            // The peer already supplied the PIN; echoing it back is enough.
            Some(p) if !p.is_empty() => GuidedPairingAnswer::AcceptWithPin(p.to_owned()),
            _ => {
                let prompt = PairingPrompt {
                    message: "ZenShare 配对助手：请输入手机「配对请求」弹窗里的 8 位 WPS PIN\
                              （不要填「加入热点邀请」里的热点密码）。输完点「确定」，\
                              程序会等你输入，期间不会切热点："
                        .to_owned(),
                    needs_pin: true,
                };
                match provider(&prompt) {
                    Some(p) if !p.is_empty() => GuidedPairingAnswer::AcceptWithPin(p),
                    _ => GuidedPairingAnswer::Reject,
                }
            }
        },
        _ => GuidedPairingAnswer::Reject,
    }
}

fn handle_custom_pairing_requested(args: &DevicePairingRequestedEventArgs) {
    let deferral = args.GetDeferral().ok();
    let kind = args.PairingKind().ok();
    let pin = args.Pin().ok().map(|s| s.to_string_lossy());
    info!(?kind, ?pin, "[WIFI] CustomPairing PairingRequested");

    // Guided helper: ask the console for a PIN instead of assuming Windows will
    // show a dialog. Classic desktop/console apps do not get the UWP consent UI.
    let (answer, guided_pin) = if let Some(provider) = pairing_pin_provider() {
        match guided_pairing_answer(kind, pin.as_deref(), provider.as_ref()) {
            GuidedPairingAnswer::Accept => (PairingAnswer::Accept, None),
            GuidedPairingAnswer::AcceptWithPin(p) => {
                (PairingAnswer::AcceptWithProvidedPin, Some(p))
            }
            GuidedPairingAnswer::Reject => (PairingAnswer::Reject, None),
        }
    } else {
        (pairing_answer(kind), None)
    };

    match answer {
        PairingAnswer::Accept => {
            if let Err(err) = args.Accept() {
                warn!(?answer, error = %err, "[WIFI] CustomPairing Accept failed");
            } else {
                info!(?answer, "[WIFI] CustomPairing accepted");
            }
        }
        PairingAnswer::AcceptWithProvidedPin => {
            let supplied = guided_pin.unwrap_or_else(|| pin.clone().unwrap_or_default());
            if let Err(err) = args.AcceptWithPin(&HSTRING::from(supplied.as_str())) {
                warn!(?answer, error = %err, "[WIFI] CustomPairing AcceptWithPin failed");
            } else {
                info!(?answer, "[WIFI] CustomPairing accepted with provided PIN");
            }
        }
        PairingAnswer::Reject => {
            warn!(
                ?kind,
                "[WIFI] CustomPairing rejected: no PIN was supplied for this pairing kind \
                 (dialog timed out/cancelled, or the kind needs no PIN); peer will see a pairing failure"
            );
        }
    }
    if let Some(d) = deferral {
        let _ = d.Complete();
    }
}

/// Pair with an explicit ceremony and config-method preference.
///
/// The ceremony is not fixed: `ProvidePin` (Windows asks the user for the PIN
/// shown on the phone) never completed on the Xiaomi 15 Pro, while `DisplayPin`
/// (Windows generates the PIN and the user types it on the phone) had never been
/// attempted. Isolating both makes the difference measurable instead of guessed.
fn pair_p2p_device_with_kinds(
    dev_info: &DeviceInformation,
    pair_status: &PairStatus,
    kinds: DevicePairingKinds,
    methods: &[WiFiDirectConfigurationMethod],
) -> bool {
    let peer_name = dev_info
        .Name()
        .map_or_else(|_| "<unknown>".to_owned(), |s| s.to_string_lossy());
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
    if let Ok(methods_slot) = params.PreferenceOrderedConfigurationMethods() {
        // Preference order (not the advertisement) decides WPS negotiation.
        for &method in methods {
            if let Err(err) = methods_slot.Append(method) {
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

    info!(?kinds, "[WIFI] CustomPairing starting");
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
            info!(?status, ?kinds, "[WIFI] CustomPairing result");
            let ok = matches!(
                status,
                Some(DevicePairingResultStatus::Paired | DevicePairingResultStatus::AlreadyPaired)
            );
            if ok {
                pair_status.record(PairEvent::Paired {
                    device_name: peer_name,
                });
            } else {
                pair_status.record(PairEvent::Note(format!(
                    "{peer_name}: pairing status {status:?}"
                )));
                warn!(?status, "[WIFI] CustomPairing did not reach Paired status");
            }
            ok
        }
        Err(err) => {
            warn!(error = %err, ?kinds, "[WIFI] CustomPairing PairWithProtectionLevelAndSettingsAsync failed");
            pair_status.record(PairEvent::Note(format!(
                "{peer_name}: pairing failed ({err})"
            )));
            false
        }
    };
    if let Some(tok) = pairing_token {
        let _ = custom.RemovePairingRequested(tok);
    }
    paired
}

/// Legacy flow: accept every ceremony and let WinRT pick, steering WPS to PBC.
fn pair_p2p_device_custom(dev_info: &DeviceInformation, pair_status: &PairStatus) -> bool {
    pair_p2p_device_with_kinds(
        dev_info,
        pair_status,
        PAIRING_KINDS,
        SUPPORTED_CONFIG_METHODS,
    )
}

/// Windows-generated PIN: we display it, the user types it on the phone.
///
/// Kept for peers that actually negotiate `DisplayPin`. On the Xiaomi 15 Pro this
/// is dead: the peer returns `RequiredHandlerNotRegistered(16)` because it only
/// requests `ProvidePin` (measured 2026-12-12 23:49).
#[expect(
    dead_code,
    reason = "Xiaomi 15 Pro answers RequiredHandlerNotRegistered(16); kept for peers that negotiate DisplayPin"
)]
fn pair_p2p_device_display_pin(dev_info: &DeviceInformation, pair_status: &PairStatus) -> bool {
    pair_p2p_device_with_kinds(
        dev_info,
        pair_status,
        DevicePairingKinds(DevicePairingKinds::DisplayPin.0),
        &[WiFiDirectConfigurationMethod::DisplayPin],
    )
}

/// Structured pairing event emitted during a guided Wi-Fi Direct pairing session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairEvent {
    /// Authoritative success signal (§13.10): `WiFiDirectDevice::FromIdAsync` accepted the peer.
    PeerConnected { device_name: String },
    /// `CustomPairing` completed with `Paired` or `AlreadyPaired`.
    Paired { device_name: String },
    /// Informational diagnostic (e.g. `CustomPairing` returned `Failed(19)` during Invitation flow).
    Note(String),
}

impl PairEvent {
    /// Whether this event indicates that a persistent Wi-Fi Direct group was established or reused.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::PeerConnected { .. } | Self::Paired { .. })
    }

    /// Name of the peer device associated with a successful pairing event, if any.
    #[must_use]
    pub fn peer_name(&self) -> Option<&str> {
        match self {
            Self::PeerConnected { device_name } | Self::Paired { device_name } => Some(device_name),
            Self::Note(_) => None,
        }
    }

    /// Human-readable one-line summary for CLI logs and diagnostics.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::PeerConnected { device_name } => {
                format!("{device_name}: PeerConnected (Wi-Fi Direct 持久组已就绪)")
            }
            Self::Paired { device_name } => format!("{device_name}: Paired"),
            Self::Note(msg) => msg.clone(),
        }
    }
}

/// Pairing events observed by a guided pairing session.
#[derive(Debug, Clone, Default)]
pub struct PairStatus {
    events: Arc<Mutex<Vec<PairEvent>>>,
}

impl PairStatus {
    fn record(&self, event: PairEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }

    /// Take all events since the last call.
    #[must_use]
    pub fn drain(&self) -> Vec<PairEvent> {
        self.events
            .lock()
            .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard))
    }
}

/// Host identity and active group details returned by [`start_pairing_group_owner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingHostInfo {
    pub device_name: String,
    pub p2p_device_mac: Option<String>,
    pub mode: WfdStartMode,
    pub legacy_ssid: Option<String>,
    pub legacy_psk: Option<String>,
}

/// Start a temporary Wi-Fi Direct Autonomous Group Owner for one-time pairing, shared by
/// both `zenshare-cli pair` and the desktop pairing guide.
///
/// Cancels any active background Xiaomi pre-warm session first so the WFD publisher never
/// collides with an in-flight transfer pre-warm, and retries once after a 4s teardown
/// grace period if a previous group is still releasing.
pub async fn start_pairing_group_owner(
    mode: WfdStartMode,
    legacy_ssid: &str,
    legacy_psk: &str,
) -> Result<(WinRtWifiDirectAp, PairingHostInfo), TransferError> {
    crate::mta_windows::cancel_xiaomi_prewarm(None).await;

    let (ssid, psk) = match mode {
        WfdStartMode::LegacyCustom => (legacy_ssid, legacy_psk),
        WfdStartMode::P2pMacAutoGo => ("", ""),
    };

    let ap = match WinRtWifiDirectAp::start_with_mode(ssid, psk, mode).await {
        Ok(ap) => ap,
        Err(TransferError::WifiDirect(err)) => {
            warn!(
                error = %err,
                "[WIFI] Pairing group owner start failed; waiting for adapter teardown and retrying once"
            );
            let _ = wait_for_wfd_adapters_down(Duration::from_secs(4)).await;
            WinRtWifiDirectAp::start_with_mode(ssid, psk, mode).await?
        }
        Err(err) => return Err(err),
    };

    let device_name = std::env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "本机".to_owned());
    let adapter = tokio::task::spawn_blocking(query_wifi_direct_adapter)
        .await
        .unwrap_or_default();
    let (active_ssid, active_psk) = ap.active_credentials();
    let (legacy_ssid, legacy_psk) = if mode == WfdStartMode::LegacyCustom {
        (Some(active_ssid.to_owned()), Some(active_psk.to_owned()))
    } else {
        (None, None)
    };

    Ok((
        ap,
        PairingHostInfo {
            device_name,
            p2p_device_mac: adapter.p2p_device_mac,
            mode,
            legacy_ssid,
            legacy_psk,
        },
    ))
}

fn open_and_record_wfd_device(
    dev_id: &HSTRING,
    dev_name: &str,
    peers_clone: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
    pair_status: &PairStatus,
) -> Result<(), windows_core::Error> {
    let wfd_dev = WiFiDirectDevice::FromIdAsync(dev_id).and_then(|op| op.join())?;
    let conn_status = wfd_dev.ConnectionStatus().ok();
    let adapter_snapshot = query_wifi_direct_adapter();
    info!(
        device_name = %dev_name,
        ?conn_status,
        p2p_mac = ?adapter_snapshot.p2p_mac,
        ipv4s = ?adapter_snapshot.ipv4_addrs,
        "[WIFI] Accepted Wi-Fi Direct P2P peer connection"
    );
    if let Ok(mut guard) = peers_clone.lock() {
        guard.push(wfd_dev);
    }
    pair_status.record(PairEvent::PeerConnected {
        device_name: dev_name.to_owned(),
    });
    Ok(())
}

fn handle_incoming_connection_request(
    dev_id: &HSTRING,
    dev_name: &str,
    dev_info: &DeviceInformation,
    legacy_enabled: bool,
    peers_clone: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
    pair_status: &PairStatus,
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
        "[WIFI] Handling Wi-Fi Direct P2P connection request"
    );

    if is_paired {
        match open_and_record_wfd_device(dev_id, dev_name, peers_clone, pair_status) {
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
                let _ = pair_p2p_device_custom(&refreshed, pair_status);
            }
        }
    } else if !legacy_enabled {
        // One pairing session at a time. The phone re-issues its connection request
        // while the first attempt is still pending; starting a second
        // `PairWithProtectionLevelAndSettingsAsync` in that window returns
        // `Failed(19)` in ~1 ms (measured 2026-12-12 23:49), which aborts the very
        // session the user is typing a PIN into.
        //
        // `DisplayPin` (`DevicePairingKinds(2)`) was also tried here and is dead:
        // the peer answers `RequiredHandlerNotRegistered(16)` in 145 ms, proving it
        // only ever asks for `ProvidePin` — i.e. the PIN direction was never reversed.
        if PAIRING_IN_PROGRESS.swap(true, Ordering::SeqCst) {
            info!(
                device_name = %dev_name,
                "[WIFI] Pairing already in progress; ignoring duplicate connection request"
            );
        } else {
            let _ = pair_p2p_device_custom(dev_info, pair_status);
            PAIRING_IN_PROGRESS.store(false, Ordering::SeqCst);
        }
    }

    if let Err(err) = open_and_record_wfd_device(dev_id, dev_name, peers_clone, pair_status) {
        warn!(error = %err, "[WIFI] WiFiDirectDevice::FromIdAsync failed");
    }
}

fn create_connection_listener(
    accepted_peers: &Arc<Mutex<Vec<WiFiDirectDevice>>>,
    legacy_enabled: bool,
    pair_status: &PairStatus,
) -> (Option<WiFiDirectConnectionListener>, Option<i64>) {
    let listener = match WiFiDirectConnectionListener::new() {
        Ok(l) => l,
        Err(err) => {
            warn!(error = %err, "[WIFI] Could not create WiFiDirectConnectionListener; continuing");
            return (None, None);
        }
    };
    let peers_ref = Arc::clone(accepted_peers);
    let pair_status_ref = pair_status.clone();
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
                let pair_status_clone = pair_status_ref.clone();
                std::thread::spawn(move || {
                    handle_incoming_connection_request(
                        &dev_id,
                        &dev_name,
                        &dev_info_owned,
                        legacy_enabled,
                        &peers_clone,
                        &pair_status_clone,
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
        let accepted_peers: Arc<Mutex<Vec<WiFiDirectDevice>>> = Arc::new(Mutex::new(Vec::new()));
        let pair_status = PairStatus::default();
        let (listener, conn_token) =
            create_connection_listener(&accepted_peers, legacy_enabled, &pair_status);

        let publisher = WiFiDirectAdvertisementPublisher::new()
            .map_err(|e| TransferError::WifiDirect(format!("创建 Wi-Fi Direct 广播器失败: {e}")))?;
        let adv = publisher
            .Advertisement()
            .map_err(|e| TransferError::WifiDirect(format!("获取 Wi-Fi Direct 配置失败: {e}")))?;
        let legacy = configure_advertisement_settings(&adv, ssid, passphrase, mode)?;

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
            pair_status,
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
                        self.active_ssid.clear();
                        self.active_psk.clear();
                        (None, None)
                    };
                    let actual_psk_len = actual_psk.as_ref().map(String::len);
                    let actual_psk_matches = actual_psk.as_deref() == Some(passphrase);
                    let is_go = adv.IsAutonomousGroupOwnerEnabled().ok();
                    let disc = adv.ListenStateDiscoverability().ok();
                    info!(
                        mode = ?self.mode,
                        requested_ssid = ssid,
                        ?actual_ssid,
                        ?actual_psk_len,
                        actual_psk_matches,
                        ?is_go,
                        ?disc,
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

    /// Cloneable handle to pairing outcomes observed by this session.
    #[must_use]
    pub fn pair_status(&self) -> PairStatus {
        self.pair_status.clone()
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

/// Parse the adapter ordinal from `"Microsoft Wi-Fi Direct Virtual Adapter #4"`.
/// Returns `u32::MAX` when no number is present so such adapters sort last.
fn wfd_adapter_number(desc: &str) -> u32 {
    desc.rsplit_once('#')
        .and_then(|(_, n)| n.trim().parse::<u32>().ok())
        .unwrap_or(u32::MAX)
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
            // The P2P Device MAC is the stable Microsoft Wi-Fi Direct Virtual Adapter
            // (normally the lowest-numbered one, e.g. "#4"). Pick by lowest adapter
            // number, NOT by "not #2": on 2026-12-10 a leftover "#7" adapter had the
            // same weight and won `max_by_key`, yielding b2:a4:...dd (a GO-side MAC)
            // instead of b0:a4:...dd; the phone then could not find the peer and never
            // connected. Prefer the lowest-numbered WFD adapter deterministically.
            let p2p_device_mac = candidates
                .iter()
                .filter(|c| c.is_wfd_virtual && c.if_index != best.if_index && c.mac.is_some())
                .min_by_key(|c| wfd_adapter_number(&c.desc))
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
    use std::cell::RefCell;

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
    fn p2p_device_mac_prefers_lowest_numbered_adapter_over_leftover_high_number() {
        // 2026-12-10 failure: "#4" held the correct P2P device MAC (b0:a4:...dd),
        // but a leftover "#7" (b2:a4:...dd) tied on the old `!contains("#2")` key and
        // won, so the phone could not find the peer. Lowest adapter number must win.
        let candidates = vec![
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #4".to_owned(),
                friendly_name: "Local Area Connection* 10".to_owned(),
                if_index: 22,
                mac: Some("b0:a4:60:33:6d:dd".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 94, 120))],
                oper_status: 2,
                is_up: false,
                is_wfd_virtual: true,
            },
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #6".to_owned(),
                friendly_name: "Local Area Connection* 12".to_owned(),
                if_index: 16,
                mac: Some("b2:a4:60:33:6d:dc".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1))],
                oper_status: 1,
                is_up: true,
                is_wfd_virtual: true,
            },
            WifiAdapterSnapshot {
                desc: "Microsoft Wi-Fi Direct Virtual Adapter #7".to_owned(),
                friendly_name: "Local Area Connection* 13".to_owned(),
                if_index: 71,
                mac: Some("b2:a4:60:33:6d:dd".to_owned()),
                ipv4s: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 205, 140))],
                oper_status: 2,
                is_up: false,
                is_wfd_virtual: true,
            },
        ];
        let selected = select_best_wfd_candidate(&candidates, &BTreeSet::new(), &HashMap::new())
            .expect("candidate");
        assert_eq!(selected.if_index, Some(16));
        assert_eq!(selected.p2p_mac.as_deref(), Some("b2:a4:60:33:6d:dc"));
        assert_eq!(
            selected.p2p_device_mac.as_deref(),
            Some("b0:a4:60:33:6d:dd"),
            "P2P device MAC must come from lowest-numbered #4, not leftover #7"
        );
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
        assert_eq!(parse_wfd_start_mode_override(Some("legacy-default")), None);
        assert_eq!(parse_wfd_start_mode_override(Some("p2p-mac-nego")), None);
        assert_eq!(
            parse_wfd_start_mode_override(Some(" legacy-custom ")),
            Some(WfdStartMode::LegacyCustom)
        );
        assert_eq!(
            parse_wfd_start_mode_override(Some("P2P-MAC")),
            Some(WfdStartMode::P2pMacAutoGo)
        );
    }

    #[test]
    fn pairing_kinds_cover_every_peer_request() {
        // Regression guard in both directions:
        // - omitting ProvidePin -> WinRT returns RequiredHandlerNotRegistered(16)
        // - including it -> handler decides via pairing_answer() (empty PIN => Accept)
        // Either way the peer must never hit an unhandled kind.
        assert!(PAIRING_KINDS.contains(DevicePairingKinds::ConfirmOnly));
        assert!(PAIRING_KINDS.contains(DevicePairingKinds::DisplayPin));
        assert!(PAIRING_KINDS.contains(DevicePairingKinds::ProvidePin));
        assert!(PAIRING_KINDS.contains(DevicePairingKinds::ConfirmPinMatch));
    }

    #[test]
    fn display_pin_ceremony_is_isolated_from_provide_pin() {
        // The DisplayPin attempt must negotiate *only* the Windows-generated PIN,
        // otherwise WinRT silently picks ProvidePin again and the phone is left
        // waiting for a PIN we never display (the 2026-12-12 stall).
        let display_only = DevicePairingKinds(DevicePairingKinds::DisplayPin.0);
        assert!(display_only.contains(DevicePairingKinds::DisplayPin));
        assert!(!display_only.contains(DevicePairingKinds::ProvidePin));
        assert!(!display_only.contains(DevicePairingKinds::ConfirmOnly));
    }

    #[test]
    fn all_wps_config_methods_are_advertised() {
        // Regression guard: PBC-only made WinRT abort the publisher with Status(3)
        // on 2026-12-10. All three methods must stay advertised.
        assert_eq!(
            SUPPORTED_CONFIG_METHODS,
            &[
                WiFiDirectConfigurationMethod::PushButton,
                WiFiDirectConfigurationMethod::DisplayPin,
                WiFiDirectConfigurationMethod::ProvidePin,
            ]
        );
    }

    #[test]
    fn pairing_answer_accepts_empty_pin_provide_pin() {
        // Xiaomi 15 Pro failure chain: Unhandled -> 17, then Accept() -> stalls 9s and
        // returns Failed(19). ProvidePin must always go through AcceptWithPin.
        assert_eq!(
            pairing_answer(Some(DevicePairingKinds::ProvidePin)),
            PairingAnswer::AcceptWithProvidedPin
        );
        assert_eq!(
            pairing_answer(Some(DevicePairingKinds::ProvidePin)),
            PairingAnswer::AcceptWithProvidedPin
        );
        assert_eq!(
            pairing_answer(Some(DevicePairingKinds::ConfirmOnly)),
            PairingAnswer::Accept
        );
        assert_eq!(
            pairing_answer(Some(DevicePairingKinds::DisplayPin)),
            PairingAnswer::Accept
        );
        assert_eq!(
            pairing_answer(Some(DevicePairingKinds::ConfirmPinMatch)),
            PairingAnswer::Accept
        );
        assert_eq!(pairing_answer(None), PairingAnswer::Reject);
        assert_eq!(
            pairing_answer(Some(DevicePairingKinds::ProvidePasswordCredential)),
            PairingAnswer::Reject
        );
    }

    #[test]
    fn guided_pairing_collects_pin_and_prints_generated_pin() {
        let prompts = RefCell::new(Vec::new());
        let provider = |prompt: &PairingPrompt| {
            prompts.borrow_mut().push(prompt.clone());
            Some("12345678".to_owned())
        };

        assert_eq!(
            guided_pairing_answer(Some(DevicePairingKinds::ProvidePin), None, &provider),
            GuidedPairingAnswer::AcceptWithPin("12345678".to_owned())
        );
        assert!(prompts.borrow()[0].message.contains("WPS PIN"));
        assert!(prompts.borrow()[0].needs_pin);

        // If the phone already put a PIN in the event, reuse it without prompting.
        assert_eq!(
            guided_pairing_answer(
                Some(DevicePairingKinds::ProvidePin),
                Some("87654321"),
                &provider,
            ),
            GuidedPairingAnswer::AcceptWithPin("87654321".to_owned())
        );
        assert_eq!(prompts.borrow().len(), 1);

        assert_eq!(
            guided_pairing_answer(
                Some(DevicePairingKinds::DisplayPin),
                Some("87654321"),
                &provider,
            ),
            GuidedPairingAnswer::Accept
        );
        assert!(prompts.borrow()[1].message.contains("87654321"));
        assert!(!prompts.borrow()[1].needs_pin);

        assert_eq!(
            guided_pairing_answer(Some(DevicePairingKinds::ConfirmOnly), None, &provider),
            GuidedPairingAnswer::Accept
        );
        assert_eq!(
            guided_pairing_answer(Some(DevicePairingKinds::ConfirmPinMatch), None, &provider),
            GuidedPairingAnswer::Accept
        );
        assert_eq!(
            guided_pairing_answer(
                Some(DevicePairingKinds::ProvidePasswordCredential),
                None,
                &provider
            ),
            GuidedPairingAnswer::Reject
        );
    }

    #[test]
    fn guided_pairing_rejects_when_no_pin_was_entered() {
        let provider = |_prompt: &PairingPrompt| None;
        assert_eq!(
            guided_pairing_answer(Some(DevicePairingKinds::ProvidePin), None, &provider),
            GuidedPairingAnswer::Reject
        );
        // DisplayPin is an acknowledgement, not a PIN collection step.
        assert_eq!(
            guided_pairing_answer(
                Some(DevicePairingKinds::DisplayPin),
                Some("1234"),
                &provider
            ),
            GuidedPairingAnswer::Accept
        );
    }

    #[test]
    fn pair_status_drains_events() {
        let status = PairStatus::default();
        status.record(PairEvent::Paired {
            device_name: "Xiaomi 15 Pro".to_owned(),
        });
        assert_eq!(
            status.drain(),
            vec![PairEvent::Paired {
                device_name: "Xiaomi 15 Pro".to_owned(),
            }]
        );
        assert_eq!(status.drain(), Vec::<PairEvent>::new());
    }

    #[test]
    fn pair_status_treats_peer_connected_after_failed_custom_pairing_as_success() {
        let status = PairStatus::default();
        status.record(PairEvent::Note(
            "Xiaomi 15 Pro: pairing failed (Some(Failed))".to_owned(),
        ));
        status.record(PairEvent::PeerConnected {
            device_name: "Xiaomi 15 Pro".to_owned(),
        });
        let events = status.drain();
        assert_eq!(events.len(), 2);
        assert!(!events[0].is_success());
        assert_eq!(events[0].peer_name(), None);
        assert!(events[1].is_success());
        assert_eq!(events[1].peer_name(), Some("Xiaomi 15 Pro"));
    }
}
