//! GPUI asset source combining embedded ZenShare logo and gpui-kit bundled Lucide icons.

use anyhow::Result;
use gpui_kit::assets::{Assets as KitAssets, icon_assets};
use gpui_kit::{AssetSource, SharedString};

use crate::i18n::APP_ICON_PNG;

icon_assets!(
    ExtraIcons,
    [CircleAlert, Close, File, Smartphone, Star, StarFill, Trash]
);

pub struct LocalAssets;

impl AssetSource for LocalAssets {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        let cleaned = path.trim_start_matches('/');
        if cleaned == "app-icon.png" {
            return Ok(Some(std::borrow::Cow::Borrowed(APP_ICON_PNG)));
        }
        if let Some(bytes) = ExtraIcons.load(cleaned)? {
            return Ok(Some(bytes));
        }
        Ok(KitAssets::get(cleaned).map(|asset| asset.data))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut list = ExtraIcons.list(path)?;
        list.extend(KitAssets.list(path)?);
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_logo_extra_icons_and_missing_assets_safely() {
        let assets = LocalAssets;
        assert!(assets.load("app-icon.png").expect("logo").is_some());
        assert!(assets.load("/app-icon.png").expect("/logo").is_some());

        for icon in [
            "icons/circle-alert.svg",
            "icons/close.svg",
            "icons/file.svg",
            "icons/smartphone.svg",
            "icons/star.svg",
            "icons/star-fill.svg",
            "icons/trash.svg",
            "icons/search.svg",
        ] {
            assert!(
                assets.load(icon).expect("icon load").is_some(),
                "missing icon {icon}"
            );
        }

        assert!(
            assets
                .load("nonexistent/optional.svg")
                .expect("missing asset should not error")
                .is_none()
        );
    }
}
