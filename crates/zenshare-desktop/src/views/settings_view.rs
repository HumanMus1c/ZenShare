//! Settings view: device name, follow-system appearance selector, autostart, Windows Explorer context menu, and protocol info.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::group_box::{GroupBox, GroupBoxVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{Disableable as _, Sizable as _};
use gpui_kit::{
    App, Context, FontWeight, InteractiveElement as _, IntoElement, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, Window, div, px, rgb,
};
use zenshare_core::config::{Appearance, LogLevel};

use crate::theme::Theme;
use crate::views::pairing_guide::P2pPairingState;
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
        .child(receive_group(root, cx))
        .child(context_menu_group(root, cx))
        .child(p2p_pairing_group(root, cx))
        .child(network_firewall_group(root, cx))
        .child(diagnostics_group(root, cx))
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

fn receive_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let save_dir_text = root.config.effective_save_dir().display().to_string();
    GroupBox::new()
        .id("group-receive")
        .outline()
        .title("接收来自手机的文件")
        .child(switch_row(
            "允许手机及局域网设备发送到此电脑",
            "开启原生互传联盟 MTA (BLE GATT + Wi-Fi STA) 与局域网接收监听",
            Switch::new("sw-receive-enabled")
                .checked(root.config.receive_enabled)
                .on_change(cx.listener(|this, next, _, cx| {
                    let v = *next;
                    this.update_config(|cfg| cfg.receive_enabled = v, true, cx);
                })),
            cx,
        ))
        .child(switch_row(
            "自动接收（跳过弹窗确认）",
            "开启后，手机发起发送时将自动保存至下方目录，无需手动点击确认",
            Switch::new("sw-auto-accept")
                .checked(root.config.auto_accept)
                .on_change(cx.listener(|this, next, _, cx| {
                    let v = *next;
                    this.update_config(|cfg| cfg.auto_accept = v, true, cx);
                })),
            cx,
        ))
        .child(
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
                                .child("文件保存目录"),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(Theme::text_muted(cx))
                                .child(save_dir_text),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .flex_shrink_0()
                        .child(
                            Button::new("btn-pick-save-dir")
                                .outline()
                                .small()
                                .label("更改目录")
                                .on_click(cx.listener(|_this, _, _, cx| {
                                    ZenShareRoot::pick_save_dir(cx);
                                })),
                        )
                        .child(
                            Button::new("btn-open-save-dir")
                                .outline()
                                .small()
                                .label("打开")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.open_save_dir(cx);
                                })),
                        ),
                ),
        )
}

fn context_menu_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let cm = &root.context_menu;
    let win11_desc = if cm.win11_sparse_registered {
        "直接在 Windows 11 现代右键一级菜单展示「使用 ZenShare 发送」"
    } else if !cm.win11_env.shell_ext_dll_present {
        "未找到 zenshare_shell_ext.dll：请先完整编译工作区后再注册"
    } else if !cm.win11_env.developer_mode {
        "需先在 Windows「设置 → 开发者选项」开启开发人员模式，或使用签名脚本安装"
    } else {
        "点击右侧「一键注册」免管理员权限启用 Windows 11 现代右键一级菜单"
    };

    let win11_action_btn = if cm.win11_sparse_registered {
        Button::new("btn-toggle-win11-ctx-menu")
            .outline()
            .small()
            .label(if root.win11_menu_busy {
                "卸载中…"
            } else {
                "卸载菜单"
            })
    } else {
        Button::new("btn-toggle-win11-ctx-menu")
            .primary()
            .small()
            .label(if root.win11_menu_busy {
                "注册中…"
            } else {
                "一键注册"
            })
    }
    .disabled(root.win11_menu_busy)
    .on_click(cx.listener(|this, _, _, cx| {
        this.toggle_win11_context_menu(cx);
    }));

    GroupBox::new()
        .id("group-context-menu")
        .outline()
        .title("Windows 右键菜单集成")
        .child(status_control_row(
            "资源管理器右键 & 发送到",
            status_badge(cm.classic_menu_installed, false, cx),
            if cm.classic_menu_installed {
                "右键文件/文件夹选择「使用 ZenShare 发送」即可一键唤起发送"
            } else {
                "点击右侧按钮免管理员权限写入 HKCU 右键菜单与 SendTo"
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
        .child(status_control_row(
            "Win11 原生一级右键 (Sparse MSIX)",
            status_badge(cm.win11_sparse_registered, root.win11_menu_busy, cx),
            win11_desc,
            win11_action_btn,
            cx,
        ))
}

fn p2p_pairing_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let pairing_active = root.p2p_pairing.is_active();
    let pairing_succeeded = matches!(root.p2p_pairing, P2pPairingState::Succeeded { .. });
    let transfer_busy = root
        .active_transfer
        .as_ref()
        .is_some_and(|t| !t.phase.is_terminal());

    let btn = if pairing_active {
        Button::new("btn-settings-p2p-pairing")
            .outline()
            .small()
            .label("停止引导")
    } else {
        Button::new("btn-settings-p2p-pairing")
            .primary()
            .small()
            .disabled(transfer_busy)
            .label("开始配对引导")
    }
    .on_click(cx.listener(move |this, _, _, cx| {
        if pairing_active {
            this.stop_p2p_pairing(cx);
        } else {
            this.start_p2p_pairing(cx);
        }
    }));

    GroupBox::new()
        .id("group-p2p-pairing")
        .outline()
        .title("免切网直连配对")
        .child(status_control_row(
            "一次性 Wi-Fi Direct 持久组配对",
            status_badge_labeled(
                pairing_succeeded,
                pairing_active,
                "已完成",
                root.p2p_pairing.badge_label(),
                cx,
            ),
            "在手机「设置 → WLAN → WLAN 直连」点选本机一次（无需输入 PIN），建好持久组后发送不再切热点",
            btn,
            cx,
        ))
}

fn network_firewall_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let allowed = root.firewall_allowed;
    let busy = root.firewall_busy;
    let desc = if allowed {
        "当前 ZenShare.exe 路径已允许公用/专用网络入站（移动便携包目录后可点右侧重新申请）"
    } else {
        "Wi-Fi Direct 虚拟网卡属于未识别的公用网络，点击右侧按钮通过 UAC 管理员授权一键放行"
    };
    let action_btn = if allowed {
        Button::new("btn-request-firewall")
            .outline()
            .small()
            .label(if busy {
                "授权中…"
            } else {
                "重新申请放行"
            })
    } else {
        Button::new("btn-request-firewall")
            .primary()
            .small()
            .label(if busy {
                "授权中…"
            } else {
                "申请防火墙放行"
            })
    }
    .disabled(busy)
    .on_click(cx.listener(move |this, _, _, cx| {
        this.request_firewall_permission(allowed, cx);
    }));

    GroupBox::new()
        .id("group-network-firewall")
        .outline()
        .title("网络与防火墙")
        .child(status_control_row(
            "Windows 防火墙公用网络放行",
            status_badge_labeled(allowed, busy, "已放行", "未放行", cx),
            desc,
            action_btn,
            cx,
        ))
}

fn diagnostics_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let level_idx = match root.config.log_level {
        LogLevel::Trace => 2,
        LogLevel::Debug => 1,
        _ => 0,
    };

    GroupBox::new()
        .id("group-diagnostics")
        .outline()
        .title("诊断与日志")
        .child(control_row(
            "日志采集级别",
            "Debug 记录 BLE/Wi-Fi/WSS 握手全过程，Trace 含原始广播帧；若设置 ZENSHARE_LOG 则以环境变量为准",
            TabBar::new("sw-log-level")
                .segmented()
                .selected_index(level_idx)
                .on_click(cx.listener(|this, idx, _, cx| {
                    let next = match *idx {
                        0 => LogLevel::Info,
                        2 => LogLevel::Trace,
                        _ => LogLevel::Debug,
                    };
                    this.update_config(|cfg| cfg.log_level = next, true, cx);
                }))
                .child(Tab::new().label("Info"))
                .child(Tab::new().label("Debug"))
                .child(Tab::new().label("Trace")),
            cx,
        ))
        .child(log_file_row(root, cx))
}

fn log_file_row(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let env_override = zenshare_core::paths::log_dir_env_override().is_some();
    let active_log_path = zenshare_core::logging::active_log_path()
        .unwrap_or_else(|| root.config.effective_log_dir().join("zenshare.log"));
    let log_path_text = if env_override {
        format!(
            "{}（由环境变量 ZENSHARE_LOG_DIR 指定）",
            active_log_path.display()
        )
    } else {
        format!(
            "{}（单文件上限 5 MB，自动轮转保留 5 份）",
            active_log_path.display()
        )
    };

    let mut log_actions = div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .flex_shrink_0()
        .child(
            Button::new("btn-pick-log-dir")
                .outline()
                .small()
                .disabled(env_override)
                .label("更改目录")
                .on_click(cx.listener(|_this, _, _, cx| {
                    ZenShareRoot::pick_log_dir(cx);
                })),
        );
    if root.config.log_dir.is_some() && !env_override {
        log_actions = log_actions.child(
            Button::new("btn-reset-log-dir")
                .outline()
                .small()
                .label("恢复默认")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.reset_log_dir(cx);
                })),
        );
    }
    log_actions = log_actions.child(
        Button::new("btn-open-log-dir")
            .outline()
            .small()
            .label("打开目录")
            .on_click(cx.listener(|this, _, _, cx| {
                this.open_log_dir(cx);
            })),
    );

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
                        .child("运行日志文件"),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(log_path_text),
                ),
        )
        .child(log_actions)
}

fn protocol_group(root: &ZenShareRoot, cx: &App) -> impl IntoElement {
    GroupBox::new()
        .id("group-protocol")
        .outline()
        .title("协议引擎与状态")
        .child(info_row(
            "电脑 → 手机（免装 App）",
            "原生互传联盟 MTA 并发 P2P 优先；已配对的手机冷态预热后不切主网，未配对的手机首次会改用小米 0x038F V1 热点（主 Wi-Fi 短暂切换，完成一次配对后即可免热点）",
            cx,
        ))
        .child(info_row(
            "手机 → 电脑（免装 App）",
            "原生互传联盟 MTA (WinRT BLE GATT + Wi-Fi Direct STA，支持小米 / OPPO / vivo 系统互传)",
            cx,
        ))
        .child(info_row(
            "同局域网兼容协议",
            "Google Nearby Share / Quick Share (mDNS _FC9F5ED42C8A._tcp + UKEY2 P-256 + AES-256-CBC)；LocalSend v2 (UDP 224.0.0.167:53317 + HTTPS)",
            cx,
        ))
        .child(info_row(
            "兼容品牌",
            "小米 / Redmi / OPPO / 一加 / realme / vivo / iQOO / 荣耀 / Google Pixel / 魅族 / 联想 / 三星",
            cx,
        ))
        .child(info_row("软件版本", &root.status.app_version, cx))
}

fn switch_row(
    title: &'static str,
    desc: &'static str,
    control: Switch,
    cx: &App,
) -> impl IntoElement {
    control_row(title, desc, control.color(Theme::primary(cx)), cx)
}

fn status_badge(registered: bool, busy: bool, cx: &App) -> impl IntoElement {
    status_badge_labeled(registered, busy, "已注册", "未注册", cx)
}

fn status_badge_labeled(
    active: bool,
    busy: bool,
    active_label: &'static str,
    inactive_label: &'static str,
    cx: &App,
) -> impl IntoElement {
    let (label, bg, fg, border) = if busy {
        (
            "处理中…",
            Theme::warning(),
            rgb(0x00ff_ffff).into(),
            Theme::warning(),
        )
    } else if active {
        (
            active_label,
            Theme::success(),
            rgb(0x00ff_ffff).into(),
            Theme::success(),
        )
    } else {
        (
            inactive_label,
            Theme::bg_subtle(cx),
            Theme::text_muted(cx),
            Theme::border_card(cx),
        )
    };
    div()
        .flex_shrink_0()
        .px(px(6.0))
        .py(px(1.0))
        .rounded_full()
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(fg)
        .child(label)
}

fn status_control_row(
    title: &'static str,
    badge: impl IntoElement,
    desc: impl Into<SharedString>,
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
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Theme::text_primary(cx))
                                .child(title),
                        )
                        .child(badge),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(desc.into()),
                ),
        )
        .child(div().flex_shrink_0().child(control))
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
