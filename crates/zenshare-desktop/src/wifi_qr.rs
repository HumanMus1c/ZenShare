//! Wi-Fi join QR for the v1 MiShare SoftAP.
//!
//! The QR is a standard `WIFI:T:WPA;S:...;P:...;;` payload. Scanning it with the
//! phone camera joins `ap_mishare_xxxx`; the native MiShare BLE notification then
//! drives the existing HTTPS transfer. It does not create a web server.

use std::path::PathBuf;

use anyhow::{Context, Result};

/// A generated Wi-Fi QR image. Dropping it removes the temporary SVG.
pub struct HotspotQr {
    pub ssid: String,
    pub psk: String,
    pub svg_path: PathBuf,
}

impl Drop for HotspotQr {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.svg_path);
    }
}

/// Generate a Wi-Fi join QR for the v1 SoftAP credentials.
pub fn write_hotspot_qr(ssid: &str, psk: &str) -> Result<HotspotQr> {
    let payload = wifi_qr_payload(ssid, psk);
    let path = std::env::temp_dir().join(format!(
        "zenshare-wifi-qr-{}.svg",
        uuid::Uuid::new_v4().simple()
    ));
    write_qr_svg(&payload, &path)?;
    Ok(HotspotQr {
        ssid: ssid.to_owned(),
        psk: psk.to_owned(),
        svg_path: path,
    })
}

fn wifi_qr_payload(ssid: &str, psk: &str) -> String {
    format!(
        "WIFI:T:WPA;S:{};P:{};;",
        escape_wifi_value(ssid),
        escape_wifi_value(psk)
    )
}

fn escape_wifi_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn write_qr_svg(payload: &str, path: &std::path::Path) -> Result<()> {
    let code = qrcode::QrCode::new(payload.as_bytes()).context("生成二维码失败")?;
    // 512px keeps module edges crisp on every DPI scale; the card displays it
    // at 160 logical px and GPUI downscales it from the SVG.
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(512, 512)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#111827"))
        .light_color(qrcode::render::svg::Color("#FFFFFF"))
        .build();
    std::fs::write(path, svg).with_context(|| format!("写入二维码失败: {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{escape_wifi_value, wifi_qr_payload, write_hotspot_qr};

    #[test]
    fn builds_standard_wifi_qr_payload() {
        assert_eq!(
            wifi_qr_payload("ap_mishare_f5de", "h3TLCftq"),
            "WIFI:T:WPA;S:ap_mishare_f5de;P:h3TLCftq;;"
        );
    }

    #[test]
    fn escapes_wifi_special_characters() {
        assert_eq!(
            escape_wifi_value("a;b,c:d\"e\\f"),
            "a\\;b\\,c\\:d\\\"e\\\\f"
        );
    }

    #[test]
    fn keeps_base64_passphrases_intact() {
        // MiShare v1 derives an 8-char Base64 passphrase; `+`, `/` and `=` are
        // legal inside a WIFI: payload and must not be escaped or dropped.
        assert_eq!(
            wifi_qr_payload("ap_mishare_37b8", "ab+/c=d"),
            "WIFI:T:WPA;S:ap_mishare_37b8;P:ab+/c=d;;"
        );
    }

    #[test]
    fn writes_large_crisp_svg() {
        let qr = write_hotspot_qr("ap_mishare_f5de", "h3TLCftq");
        let Ok(qr) = qr else {
            panic!("QR generation failed");
        };
        let svg = std::fs::read_to_string(&qr.svg_path).unwrap_or_default();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("shape-rendering=\"crispEdges\""));
        let width = svg
            .split("width=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0);
        assert!(width >= 512, "unexpected SVG width {width}");
    }

    #[test]
    fn writes_svg_file() {
        let qr = write_hotspot_qr("ap_mishare_f5de", "h3TLCftq");
        let Ok(qr) = qr else {
            panic!("QR generation failed");
        };
        let svg = std::fs::read_to_string(&qr.svg_path);
        assert!(svg.is_ok());
        assert!(svg.unwrap_or_default().contains("<svg"));
    }
}
