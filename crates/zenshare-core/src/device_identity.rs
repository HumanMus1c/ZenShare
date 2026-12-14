//! Logical device identity helpers: brand families, name normalization, truncation matching, and anchor extraction.

use zenshare_mta::{OemBrand, ProtocolKind};

/// Coarse OEM ecosystem family used to prevent cross-brand collisions while tolerating
/// sub-brands (`OPPO`/`OnePlus`/`realme`) and `GenericMta` fallbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrandFamily {
    Xiaomi,
    Oplus,
    Vivo,
    Honor,
    Huawei,
    Samsung,
    Google,
    Meizu,
    Nubia,
    Asus,
    Lenovo,
    Pc,
    Unknown,
}

impl BrandFamily {
    #[must_use]
    pub const fn from_brand(brand: OemBrand) -> Self {
        match brand {
            OemBrand::Xiaomi => Self::Xiaomi,
            OemBrand::Oppo | OemBrand::OnePlus | OemBrand::Realme => Self::Oplus,
            OemBrand::Vivo => Self::Vivo,
            OemBrand::Honor => Self::Honor,
            OemBrand::Huawei => Self::Huawei,
            OemBrand::Samsung => Self::Samsung,
            OemBrand::Google => Self::Google,
            OemBrand::Meizu => Self::Meizu,
            OemBrand::Nubia => Self::Nubia,
            OemBrand::Asus => Self::Asus,
            OemBrand::Lenovo => Self::Lenovo,
            OemBrand::Pc => Self::Pc,
            OemBrand::GenericMta | OemBrand::Unknown(_) => Self::Unknown,
        }
    }

    #[must_use]
    pub fn from_brand_and_name(brand: OemBrand, name: &str) -> Self {
        let direct = Self::from_brand(brand);
        if direct != Self::Unknown {
            return direct;
        }
        let lower = name.trim().to_ascii_lowercase();
        if lower.contains("xiaomi")
            || lower.contains("redmi")
            || lower.contains("poco")
            || lower.starts_with("mi ")
            || lower.contains(" mi ")
        {
            Self::Xiaomi
        } else if lower.contains("oppo") || lower.contains("oneplus") || lower.contains("realme") {
            Self::Oplus
        } else if lower.contains("vivo") || lower.contains("iqoo") {
            Self::Vivo
        } else if lower.contains("honor") {
            Self::Honor
        } else if lower.contains("huawei") || lower.contains("harmony") {
            Self::Huawei
        } else if lower.contains("samsung") || lower.contains("galaxy") {
            Self::Samsung
        } else if lower.contains("pixel") || lower.contains("google") {
            Self::Google
        } else if lower.contains("meizu") {
            Self::Meizu
        } else if lower.contains("nubia") || lower.contains("zte") {
            Self::Nubia
        } else if lower.contains("asus") || lower.contains("rog") {
            Self::Asus
        } else if lower.contains("lenovo") || lower.contains("thinkpad") {
            Self::Lenovo
        } else if lower.ends_with("(pc)") {
            Self::Pc
        } else {
            Self::Unknown
        }
    }

    #[must_use]
    pub const fn is_compatible(self, other: Self) -> bool {
        matches!(self, Self::Unknown)
            || matches!(other, Self::Unknown)
            || (self as u8) == (other as u8)
    }
}

/// Whether `brand` carries a specific manufacturer identity rather than a generic fallback.
#[must_use]
pub const fn is_concrete_brand(brand: OemBrand) -> bool {
    !matches!(brand, OemBrand::GenericMta | OemBrand::Unknown(_))
}

/// Prefer a concrete OEM brand over `GenericMta` / `Unknown(_)`.
#[must_use]
pub const fn prefer_more_specific_brand(existing: OemBrand, incoming: OemBrand) -> OemBrand {
    if is_concrete_brand(incoming) {
        incoming
    } else if is_concrete_brand(existing) {
        existing
    } else {
        incoming
    }
}

/// Normalize a peer broadcast name for identity comparison by stripping trailing `(PC)`,
/// truncation markers (`…`, `...`, `\t`), collapsing whitespace, and lowercasing.
#[must_use]
pub fn normalize_device_name(raw: &str) -> String {
    let mut s = raw.trim().to_owned();
    loop {
        let before = s.len();
        s = s.trim_end().to_owned();
        if s.len() >= 4 && s.as_bytes()[s.len() - 4..].eq_ignore_ascii_case(b"(pc)") {
            s.truncate(s.len() - 4);
            s = s.trim_end().to_owned();
        }
        if let Some(stripped) = s.strip_suffix('…') {
            s = stripped.to_owned();
        } else if let Some(stripped) = s.strip_suffix("...") {
            s = stripped.to_owned();
        } else if let Some(stripped) = s.strip_suffix('\t') {
            s = stripped.to_owned();
        }
        if s.len() == before {
            break;
        }
    }

    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&word.to_lowercase());
    }
    out
}

/// Whether `raw` is a synthetic placeholder name (`MTA-xxxx`, `LAN (ip)`, or empty) that must
/// never be used for fuzzy name-based merging.
#[must_use]
pub fn is_fallback_placeholder_name(raw: &str) -> bool {
    let norm = normalize_device_name(raw);
    if norm.is_empty() {
        return true;
    }
    if let Some(hex) = norm.strip_prefix("mta-")
        && hex.len() == 4
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix("lan (")
        && let Some(inner) = rest.strip_suffix(')')
        && inner.parse::<std::net::IpAddr>().is_ok()
    {
        return true;
    }
    false
}

/// Whether `raw` exhibits protocol-specific truncation markers or length saturation.
#[must_use]
pub fn is_likely_truncated_name(raw: &str, protocol: Option<ProtocolKind>) -> bool {
    let trimmed = raw.trim_end();
    if trimmed.ends_with('…') || trimmed.ends_with("...") || trimmed.ends_with('\t') {
        return true;
    }
    match protocol {
        // Xiaomi 0x038F hard-truncates device names at ~12 UTF-8 bytes without an ellipsis.
        Some(ProtocolKind::XiaomiMiShare) => trimmed.len() >= 11,
        Some(ProtocolKind::Mta) => trimmed.len() >= 15,
        _ => false,
    }
}

/// Check whether two peer names plausibly belong to the same physical device across protocols
/// (exact normalized match, or strict prefix match when the shorter form was truncated).
#[must_use]
pub fn names_compatible(
    a_raw: &str,
    a_proto: Option<ProtocolKind>,
    b_raw: &str,
    b_proto: Option<ProtocolKind>,
) -> bool {
    if is_fallback_placeholder_name(a_raw) || is_fallback_placeholder_name(b_raw) {
        return false;
    }
    let a_norm = normalize_device_name(a_raw);
    let b_norm = normalize_device_name(b_raw);
    if a_norm.is_empty() || b_norm.is_empty() {
        return false;
    }
    if a_norm == b_norm {
        return true;
    }

    let (short_norm, short_raw, short_proto, long_norm) = match a_norm.len().cmp(&b_norm.len()) {
        std::cmp::Ordering::Less => (&a_norm, a_raw, a_proto, &b_norm),
        std::cmp::Ordering::Greater => (&b_norm, b_raw, b_proto, &a_norm),
        std::cmp::Ordering::Equal => return false,
    };

    (short_norm.len() >= 6 || short_norm.chars().count() >= 4)
        && long_norm.starts_with(short_norm.as_str())
        && is_likely_truncated_name(short_raw, short_proto)
}

fn has_truncation_marker(raw: &str) -> bool {
    let trimmed = raw.trim_end();
    trimmed.ends_with('…') || trimmed.ends_with("...") || trimmed.ends_with('\t')
}

/// Choose the cleaner, less truncated display name between `existing` and `incoming`.
#[must_use]
pub fn prefer_better_display_name(existing: &str, incoming: &str) -> String {
    let existing_placeholder = is_fallback_placeholder_name(existing);
    let incoming_placeholder = is_fallback_placeholder_name(incoming);
    if existing_placeholder && !incoming_placeholder {
        return incoming.to_owned();
    }
    if !existing_placeholder && incoming_placeholder {
        return existing.to_owned();
    }

    let existing_trunc = has_truncation_marker(existing);
    let incoming_trunc = has_truncation_marker(incoming);
    if existing_trunc && !incoming_trunc {
        return incoming.to_owned();
    }
    if !existing_trunc && incoming_trunc {
        return existing.to_owned();
    }

    let existing_len = normalize_device_name(existing).len();
    let incoming_len = normalize_device_name(incoming).len();
    match incoming_len.cmp(&existing_len) {
        std::cmp::Ordering::Greater | std::cmp::Ordering::Equal => incoming.to_owned(),
        std::cmp::Ordering::Less => existing.to_owned(),
    }
}

/// Extract the LocalSend v2 certificate SHA-256 fingerprint from a `lan:<fingerprint>` key.
#[must_use]
pub fn extract_lan_fingerprint(key: &str) -> Option<&str> {
    key.strip_prefix("lan:").filter(|s| !s.is_empty())
}

/// Extract the OPPO OShare 6-char device ID from an `oshare:<id>` key.
#[must_use]
pub fn extract_oshare_device_id(key: &str) -> Option<&str> {
    key.strip_prefix("oshare:").filter(|s| !s.is_empty())
}

/// Mint a stable internal logical device key (`dev:<32-hex>`).
#[must_use]
pub fn mint_logical_device_key() -> String {
    format!("dev:{}", uuid::Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_truncated_xiaomi_and_pc_suffix_names() {
        assert!(names_compatible(
            "Xiaomi 15 Pr",
            Some(ProtocolKind::XiaomiMiShare),
            "Xiaomi 15 Pro P…",
            Some(ProtocolKind::Mta),
        ));
        assert!(names_compatible(
            "Xiaomi 15 Pro P…",
            Some(ProtocolKind::Mta),
            "Xiaomi 15 Pro Plus",
            Some(ProtocolKind::LanDirect),
        ));
        assert!(names_compatible(
            "HUMANMUSIC (PC)",
            Some(ProtocolKind::LanDirect),
            "HUMANMUSIC",
            Some(ProtocolKind::Mta),
        ));
        assert!(names_compatible(
            "我的超级无敌工作…",
            Some(ProtocolKind::Mta),
            "我的超级无敌工作站电脑",
            Some(ProtocolKind::LanDirect),
        ));
    }

    #[test]
    fn rejects_distinct_models_and_placeholders() {
        assert!(!names_compatible(
            "Mi 10",
            Some(ProtocolKind::Mta),
            "Mi 10S",
            Some(ProtocolKind::Mta),
        ));
        assert!(!names_compatible(
            "Mi 10S",
            Some(ProtocolKind::XiaomiMiShare),
            "Mi 10S Pro",
            Some(ProtocolKind::Mta),
        ));
        assert!(!names_compatible(
            "MTA-12ab",
            Some(ProtocolKind::Mta),
            "MTA-12ab",
            Some(ProtocolKind::Mta),
        ));
        assert!(!names_compatible(
            "LAN (192.168.10.2)",
            Some(ProtocolKind::LanDirect),
            "LAN (192.168.10.2)",
            Some(ProtocolKind::LanDirect),
        ));
    }

    #[test]
    fn brand_family_compatibility_handles_oplus_and_generic_fallback() {
        assert!(BrandFamily::Oplus.is_compatible(BrandFamily::from_brand(OemBrand::Oppo)));
        assert!(BrandFamily::Oplus.is_compatible(BrandFamily::from_brand(OemBrand::OnePlus)));
        assert!(BrandFamily::Oplus.is_compatible(BrandFamily::from_brand(OemBrand::Realme)));
        assert!(!BrandFamily::Xiaomi.is_compatible(BrandFamily::Oplus));

        let inferred = BrandFamily::from_brand_and_name(OemBrand::GenericMta, "Xiaomi 15 Pro P…");
        assert_eq!(inferred, BrandFamily::Xiaomi);
        assert!(inferred.is_compatible(BrandFamily::Xiaomi));
        assert!(BrandFamily::Unknown.is_compatible(BrandFamily::Xiaomi));
    }

    #[test]
    fn prefers_concrete_brands_and_untruncated_names() {
        assert_eq!(
            prefer_more_specific_brand(OemBrand::Xiaomi, OemBrand::GenericMta),
            OemBrand::Xiaomi
        );
        assert_eq!(
            prefer_more_specific_brand(OemBrand::GenericMta, OemBrand::Xiaomi),
            OemBrand::Xiaomi
        );
        assert_eq!(
            prefer_better_display_name("Xiaomi 15 Pro P…", "Xiaomi 15 Pro Plus"),
            "Xiaomi 15 Pro Plus"
        );
        assert_eq!(
            prefer_better_display_name("Xiaomi 15 Pro", "Xiaomi 15 Pr"),
            "Xiaomi 15 Pro"
        );
        assert_eq!(prefer_better_display_name("MTA-abcd", "Mi 10S"), "Mi 10S");
    }
}
