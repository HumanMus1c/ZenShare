//! Settings view: device name, follow-system appearance selector, autostart, Windows Explorer context menu, and protocol info.

use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::group_box::{GroupBox, GroupBoxVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::{
    App, Context, FontWeight, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use zenshare_core::config::Appearance;

use crate::theme::Theme;
use crate::views::root::ZenShareRoot;

pub fn render(
    root: &ZenShareRoot,
    _window: &mut Window,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    div()
        .id("settings-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(16.0))
        .pb(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(general_group(root, cx))
        .child(context_menu_group(root, cx))
        .child(protocol_group(root, cx))
}

fn general_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let appearance_idx = match root.config.appearance {
        Appearance::System => 0,
        Appearance::Light => 1,
        Appearance::Dark => 2,
    };

    GroupBox::new()
        .id("group-general")
        .outline()
        .title("本机与外观")
        .child(control_row(
            "本机显示名称",
            "手机端扫描时将看到此名称（回车或失焦保存）",
            div()
                .w(px(165.0))
                .child(Input::new(&root.device_name_input)),
            cx,
        ))
        .child(control_row(
            "外观主题",
            "自动跟随 Windows 浅色/深色系统主题，或手动锁定",
            TabBar::new("sw-appearance")
                .segmented()
                .selected_index(appearance_idx)
                .on_click(cx.listener(|this, idx, window, cx| {
                    let next = match *idx {
                        1 => Appearance::Light,
                        2 => Appearance::Dark,
                        _ => Appearance::System,
                    };
                    this.set_appearance(next, window, cx);
                }))
                .child(Tab::new().label("跟随系统"))
                .child(Tab::new().label("浅色"))
                .child(Tab::new().label("深色")),
            cx,
        ))
        .child(switch_row(
            "优先使用 5 GHz 直连",
            "与支持 5 GHz 的设备传输时优先创建高速直连信道",
            Switch::new("sw-prefer-5ghz")
                .checked(root.config.prefer_5ghz)
                .on_change(cx.listener(|this, next, _, cx| {
                    let v = *next;
                    this.update_config(|cfg| cfg.prefer_5ghz = v, true, cx);
                })),
            cx,
        ))
        .child(switch_row(
            "开机自启后台服务",
            "登录 Windows 时自动在托盘运行 ZenShare 后台服务",
            Switch::new("sw-autostart")
                .checked(root.config.launch_at_login)
                .on_change(cx.listener(|this, next, _, cx| {
                    let v = *next;
                    this.update_config(|cfg| cfg.launch_at_login = v, true, cx);
                })),
            cx,
        ))
}

fn context_menu_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let cm = &root.context_menu;
    GroupBox::new()
        .id("group-context-menu")
        .outline()
        .title("Windows 右键菜单集成")
        .child(control_row(
            "资源管理器右键 & 发送到",
            if cm.classic_menu_installed {
                "已注册：右键文件/文件夹选择「使用 ZenShare 发送」即可一键唤起发送"
            } else {
                "未注册：点击右侧按钮免管理员权限写入 HKCU 右键菜单与 SendTo"
            },
            Button::new("btn-toggle-ctx-menu")
                .primary()
                .small()
                .label(if cm.classic_menu_installed {
                    "卸载菜单"
                } else {
                    "一键注册"
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_classic_context_menu(cx);
                })),
            cx,
        ))
        .child(control_row(
            "Win11 原生一级右键 (Sparse MSIX)",
            if cm.win11_sparse_registered {
                "已注册：直接在 Windows 11 现代右键一级菜单展示"
            } else {
                "未注册：可运行 packaging/windows/register-win11-menu.ps1 启用"
            },
            Button::new("btn-refresh-ctx-status")
                .outline()
                .small()
                .label("刷新状态")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.refresh_context_menu_status(cx);
                })),
            cx,
        ))
}

fn protocol_group(root: &ZenShareRoot, cx: &App) -> impl IntoElement {
    GroupBox::new()
        .id("group-protocol")
        .outline()
        .title("协议引擎与状态")
        .child(info_row(
            "主传输协议",
            "互传联盟 MTA (WinRT BLE 发现/GATT 鉴权 + Wi-Fi Direct + WSS/HTTPS)",
            cx,
        ))
        .child(info_row(
            "兼容品牌",
            "小米 / Redmi / OPPO / 一加 / realme / vivo / iQOO / 荣耀 / 魅族 / 联想 / 三星",
            cx,
        ))
        .child(info_row(
            "扩展插槽",
            "同局域网 mDNS 直连 & 华为分享（协议适配器架构已预留）",
            cx,
        ))
        .child(info_row(
            "后台版本",
            &format!(
                "{} (IPC v{})",
                root.status.agent_version, root.status.protocol_version
            ),
            cx,
        ))
}

fn switch_row(
    title: &'static str,
    desc: &'static str,
    control: Switch,
    cx: &App,
) -> impl IntoElement {
    control_row(title, desc, control.color(Theme::primary(cx)), cx)
}

fn control_row(
    title: &'static str,
    desc: &'static str,
    control: impl IntoElement,
    cx: &App,
) -> impl IntoElement {
    div()
        .w_full()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(Theme::text_primary(cx))
                        .child(title),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(desc),
                ),
        )
        .child(control)
}

fn info_row(title: &'static str, value: &str, cx: &App) -> impl IntoElement {
    div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(2.0))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Theme::text_primary(cx))
                .child(title),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(value.to_owned()),
        )
}
