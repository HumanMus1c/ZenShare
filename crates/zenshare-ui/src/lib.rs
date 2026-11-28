//! Shared brand badges, embedded PNG icons, and locale catalogs (`zh-CN` / `en`).

use zenshare_core::brand::OemBrand;
use zenshare_ipc::TransferPhase;

rust_i18n::i18n!("locales", fallback = "en");

pub const APP_ICON_PNG: &[u8] = include_bytes!("../assets/app-icon.png");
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
        OemBrand::Meizu => 0x0000_8CFF,
        OemBrand::Nubia | OemBrand::Huawei => 0x00CF_0A2C,
        OemBrand::Asus => 0x0000_539B,
        OemBrand::Lenovo => 0x00E2_231A,
        OemBrand::GenericMta | OemBrand::Unknown(_) => 0x003B_82F6,
    }
}

/// Human-readable byte size formatter (`KB`, `MB`, `GB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    #[expect(
        clippy::cast_precision_loss,
        reason = "human-readable size display does not need >53-bit precision"
    )]
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Localized label for a transfer phase.
#[must_use]
pub fn phase_label(phase: &TransferPhase) -> String {
    match phase {
        TransferPhase::Preparing => rust_i18n::t!("transfer.preparing").into_owned(),
        TransferPhase::GattHandshake => rust_i18n::t!("transfer.gatt").into_owned(),
        TransferPhase::StartingWifiDirect => rust_i18n::t!("transfer.wfd_start").into_owned(),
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

/// Activate locale globally for `zenshare-ui`.
pub fn set_locale(lang: Option<&str>) {
    let chosen = lang
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("zh-CN");
    rust_i18n::set_locale(chosen);
}

/// Look up a static localized string from the `zenshare-ui` catalog.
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
