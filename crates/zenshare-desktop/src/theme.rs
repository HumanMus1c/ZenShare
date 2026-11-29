//! GPUI Kit theme tokens with real Windows OS appearance sync and CJK font stack.

use gpui_kit::component::{ActiveTheme as _, Theme as KitTheme, ThemeMode};
use gpui_kit::{App, Hsla, Window, WindowAppearance, rgb};
use zenshare_core::config::Appearance;

pub struct Theme;

impl Theme {
    pub fn init(cx: &mut App, appearance: Appearance) {
        Self::install_ui_font(cx);
        Self::apply_appearance(appearance, None, cx);
    }

    /// Map user appearance preference + current OS window appearance to a concrete `ThemeMode`.
    #[must_use]
    pub fn resolve_mode(appearance: Appearance, os_appearance: WindowAppearance) -> ThemeMode {
        match appearance {
            Appearance::System => ThemeMode::from(os_appearance),
            Appearance::Light => ThemeMode::Light,
            Appearance::Dark => ThemeMode::Dark,
        }
    }

    fn install_ui_font(cx: &mut App) {
        const PREFERRED: [&str; 6] = [
            "MiSans VF",
            "MiSans",
            "OPPO Sans",
            "HarmonyOS Sans SC",
            "Microsoft YaHei UI",
            "Segoe UI",
        ];
        let available = cx.text_system().all_font_names();
        if let Some(family) = PREFERRED
            .iter()
            .find(|f| available.iter().any(|name| name == *f))
        {
            KitTheme::global_mut(cx).font_family = (*family).into();
        }
    }

    pub fn apply_appearance(appearance: Appearance, window: Option<&mut Window>, cx: &mut App) {
        let os_appearance = window
            .as_ref()
            .map_or_else(|| cx.window_appearance(), |w| w.appearance());
        let mode = Self::resolve_mode(appearance, os_appearance);
        KitTheme::change(mode, window, cx);
        Self::install_ui_font(cx);
        cx.refresh_windows();
    }

    pub fn is_dark(cx: &App) -> bool {
        cx.theme().mode.is_dark()
    }

    pub fn bg_base(cx: &App) -> Hsla {
        cx.theme().background
    }

    pub fn bg_card(cx: &App) -> Hsla {
        if Self::is_dark(cx) {
            rgb(0x0018_181b).into()
        } else {
            rgb(0x00ff_ffff).into()
        }
    }

    pub fn bg_subtle(cx: &App) -> Hsla {
        cx.theme().secondary
    }

    pub fn border_card(cx: &App) -> Hsla {
        cx.theme().border
    }

    pub fn text_primary(cx: &App) -> Hsla {
        cx.theme().foreground
    }

    pub fn text_muted(cx: &App) -> Hsla {
        cx.theme().muted_foreground
    }

    pub fn primary(cx: &App) -> Hsla {
        cx.theme().primary
    }

    pub fn success() -> Hsla {
        rgb(0x0016_a34a).into()
    }

    pub fn warning() -> Hsla {
        rgb(0x00d9_7706).into()
    }

    pub fn danger() -> Hsla {
        rgb(0x00dc_2626).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_mode_follows_system_or_explicit_override() {
        assert_eq!(
            Theme::resolve_mode(Appearance::System, WindowAppearance::Dark),
            ThemeMode::Dark
        );
        assert_eq!(
            Theme::resolve_mode(Appearance::System, WindowAppearance::VibrantDark),
            ThemeMode::Dark
        );
        assert_eq!(
            Theme::resolve_mode(Appearance::System, WindowAppearance::Light),
            ThemeMode::Light
        );
        assert_eq!(
            Theme::resolve_mode(Appearance::System, WindowAppearance::VibrantLight),
            ThemeMode::Light
        );
        assert_eq!(
            Theme::resolve_mode(Appearance::Light, WindowAppearance::Dark),
            ThemeMode::Light
        );
        assert_eq!(
            Theme::resolve_mode(Appearance::Dark, WindowAppearance::Light),
            ThemeMode::Dark
        );
    }
}
