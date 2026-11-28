//! GPUI asset source combining embedded ZenShare logo and gpui-kit bundled Lucide icons.

use anyhow::Result;
use gpui_kit::assets::{Assets as KitAssets, icon_assets};
use gpui_kit::{AssetSource, SharedString};
use zenshare_ui::APP_ICON_PNG;

icon_assets!(
    ExtraIcons,
    [CircleAlert, Close, File, Smartphone, Star, StarFill, Trash]
);

pub struct LocalAssets;

impl AssetSource for LocalAssets {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        if path == "app-icon.png" || path == "/app-icon.png" {
            return Ok(Some(std::borrow::Cow::Borrowed(APP_ICON_PNG)));
        }
        if let Some(bytes) = ExtraIcons.load(path)? {
            return Ok(Some(bytes));
        }
        KitAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut list = ExtraIcons.list(path)?;
        list.extend(KitAssets.list(path)?);
        Ok(list)
    }
}
