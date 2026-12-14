//! Mutual Transfer Alliance (MTA) and Chinese OEM brand taxonomy.

use serde::{Deserialize, Serialize};

/// Device brand identified from BLE advertisement metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum OemBrand {
    Oppo,
    Realme,
    Vivo,
    Xiaomi,
    OnePlus,
    Meizu,
    Nubia,
    Samsung,
    Honor,
    Asus,
    Lenovo,
    Huawei,
    Google,
    /// Non-Android sender such as a Windows/macOS PC (`0xFF` in the MTA advertisement).
    Pc,
    #[default]
    GenericMta,
    Unknown(u8),
}

impl OemBrand {
    /// Map the MTA 1-byte brand identifier from BLE service data `0x01XX` to [`OemBrand`].
    ///
    /// Ranges are aligned with `ZenShare/CatShare` `DeviceUtils.deviceNameById` plus
    /// extended MTA alliance brand allocations (Honor, Nubia/ZTE, ASUS/ROG, Hisense/BlackShark).
    #[must_use]
    pub const fn from_mta_brand_id(id: u8) -> Self {
        match id {
            11 => Self::Realme,
            10..=19 => Self::Oppo,
            20..=29 => Self::Vivo,
            30..=39 => Self::Xiaomi,
            41..=45 => Self::OnePlus,
            50..=59 => Self::Meizu,
            60..=69 => Self::Nubia,
            70..=75 => Self::Samsung,
            80..=89 => Self::Honor,
            90..=99 => Self::Asus,
            100..=109 => Self::Lenovo,
            0 => Self::GenericMta,
            255 => Self::Pc,
            other => Self::Unknown(other),
        }
    }

    /// Canonical short display label for UI badges and CLI tables.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Oppo => "OPPO",
            Self::Realme => "realme",
            Self::Vivo => "vivo",
            Self::Xiaomi => "Xiaomi",
            Self::OnePlus => "OnePlus",
            Self::Meizu => "Meizu",
            Self::Nubia => "nubia",
            Self::Samsung => "Samsung",
            Self::Honor => "Honor",
            Self::Asus => "ASUS",
            Self::Lenovo => "Lenovo",
            Self::Huawei => "Huawei",
            Self::Google => "Google",
            Self::Pc => "PC",
            Self::GenericMta => "MTA",
            Self::Unknown(_) => "Android",
        }
    }

    /// Short 1-2 character monogram for compact avatar badges.
    #[must_use]
    pub const fn badge_code(self) -> &'static str {
        match self {
            Self::Oppo => "OP",
            Self::Realme => "RM",
            Self::Vivo => "VV",
            Self::Xiaomi => "MI",
            Self::OnePlus => "1+",
            Self::Meizu => "MZ",
            Self::Nubia => "NB",
            Self::Samsung => "SS",
            Self::Honor => "HN",
            Self::Asus => "AS",
            Self::Lenovo => "LN",
            Self::Huawei => "HW",
            Self::Google => "GG",
            Self::Pc => "PC",
            Self::GenericMta | Self::Unknown(_) => "MT",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OemBrand;

    #[test]
    fn maps_major_chinese_oems() {
        assert_eq!(OemBrand::from_mta_brand_id(10), OemBrand::Oppo);
        assert_eq!(OemBrand::from_mta_brand_id(11), OemBrand::Realme);
        assert_eq!(OemBrand::from_mta_brand_id(22), OemBrand::Vivo);
        assert_eq!(OemBrand::from_mta_brand_id(31), OemBrand::Xiaomi);
        assert_eq!(OemBrand::from_mta_brand_id(41), OemBrand::OnePlus);
        assert_eq!(OemBrand::from_mta_brand_id(50), OemBrand::Meizu);
        assert_eq!(OemBrand::from_mta_brand_id(61), OemBrand::Nubia);
        assert_eq!(OemBrand::from_mta_brand_id(72), OemBrand::Samsung);
        assert_eq!(OemBrand::from_mta_brand_id(81), OemBrand::Honor);
        assert_eq!(OemBrand::from_mta_brand_id(91), OemBrand::Asus);
        assert_eq!(OemBrand::from_mta_brand_id(100), OemBrand::Lenovo);
        assert_eq!(OemBrand::from_mta_brand_id(255), OemBrand::Pc);
        assert_eq!(OemBrand::from_mta_brand_id(0), OemBrand::GenericMta);
    }
}
