//! Embedded brand assets, accent colors, and locale helpers (`zh-CN` / `en`).

use zenshare_core::history::TransferDirection;
use zenshare_mta::{OemBrand, TransferPhase};

pub const APP_ICON_PNG: &[u8] = include_bytes!("../../../packaging/windows/app-icon.png");
pub const TRAY_DARK_PNG: &[u8] = include_bytes!("../assets/tray-dark.png");
pub const TRAY_LIGHT_PNG: &[u8] = include_bytes!("../assets/tray-light.png");

/// Accent color (0x00RRGGBB) associated with each OEM brand badge.
#[must_use]
pub const fn brand_accent_rgb(brand: OemBrand) -> u32 {
    match brand {
        OemBrand::Xiaomi => 0x00FF_6900,
        OemBrand::Oppo => 0x001E_A362,
        OemBrand::Realme => 0x00F5_B800,
        OemBrand::OnePlus => 0x00EB_0028,
        OemBrand::Vivo => 0x0041_5FFF,
        OemBrand::Honor => 0x0000_7DFF,
        OemBrand::Samsung => 0x0014_28A0,
        OemBrand::Google => 0x0042_85F4,
        OemBrand::Meizu => 0x0000_8CFF,
        OemBrand::Nubia | OemBrand::Huawei => 0x00CF_0A2C,
        OemBrand::Asus => 0x0000_539B,
        OemBrand::Lenovo => 0x00E2_231A,
        OemBrand::Pc => 0x0047_5569,
        OemBrand::GenericMta | OemBrand::Unknown(_) => 0x003B_82F6,
    }
}

/// Localized label for a transfer phase.
#[must_use]
pub fn phase_label(phase: &TransferPhase) -> String {
    match phase {
        TransferPhase::Preparing => rust_i18n::t!("transfer.preparing").into_owned(),
        TransferPhase::GattHandshake => rust_i18n::t!("transfer.gatt").into_owned(),
        TransferPhase::StartingWifiDirect => rust_i18n::t!("transfer.wfd_start").into_owned(),
        TransferPhase::ConnectingWifi => rust_i18n::t!("transfer.connecting_wifi").into_owned(),
        TransferPhase::WaitingPeerConnect => rust_i18n::t!("transfer.wfd_wait").into_owned(),
        TransferPhase::WaitingPeerAccept => rust_i18n::t!("transfer.accept_wait").into_owned(),
        TransferPhase::Transferring => rust_i18n::t!("transfer.sending").into_owned(),
        TransferPhase::Completed => rust_i18n::t!("transfer.completed").into_owned(),
        TransferPhase::Rejected => rust_i18n::t!("transfer.rejected").into_owned(),
        TransferPhase::Cancelled => rust_i18n::t!("transfer.cancelled").into_owned(),
        TransferPhase::Failed { message } => {
            format!("{}: {message}", rust_i18n::t!("transfer.failed"))
        }
    }
}

/// Localized label for a transfer phase adjusted for send vs receive direction.
#[must_use]
pub fn phase_label_for_direction(phase: &TransferPhase, direction: TransferDirection) -> String {
    if direction == TransferDirection::Receive {
        return match phase {
            TransferPhase::WaitingPeerAccept => {
                rust_i18n::t!("transfer.waiting_accept").into_owned()
            }
            TransferPhase::Transferring => rust_i18n::t!("transfer.receiving").into_owned(),
            TransferPhase::Completed => rust_i18n::t!("transfer.received").into_owned(),
            other => phase_label(other),
        };
    }
    phase_label(phase)
}

/// Activate locale globally.
pub fn set_locale(lang: Option<&str>) {
    let chosen = lang
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("zh-CN");
    rust_i18n::set_locale(chosen);
}

/// Look up a static localized string from the catalog.
#[must_use]
pub fn translate(key: &str) -> String {
    rust_i18n::t!(key).into_owned()
}

/// Localized tray tooltip showing active scanning device count.
#[must_use]
pub fn tray_tooltip_scanning(count: usize) -> String {
    rust_i18n::t!("tray.tooltip_scanning", count = count).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales_resolve_zh_cn_and_en_keys() {
        set_locale(Some("zh-CN"));
        assert_eq!(phase_label(&TransferPhase::Completed), "发送完成");
        assert_eq!(translate("app.show_panel"), "打开 ZenShare 面板");
        assert_eq!(
            tray_tooltip_scanning(3),
            "ZenShare · 正在扫描设备 (3 台在线)"
        );

        set_locale(Some("en"));
        assert_eq!(phase_label(&TransferPhase::Completed), "Transfer completed");
        assert_eq!(translate("app.show_panel"), "Open ZenShare");
        assert_eq!(tray_tooltip_scanning(2), "ZenShare · Scanning (2 online)");

        // Restore default locale for any subsequent test threads.
        set_locale(None);
    }
}
