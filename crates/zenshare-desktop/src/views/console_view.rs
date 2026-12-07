//! Debug console view: temporary MiShare v2 switches, bounded scans, log breakpoints and log tail.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::group_box::{GroupBox, GroupBoxVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{Disableable as _, Sizable as _};
use gpui_kit::{
    App, Context, FontWeight, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, Window, div, px,
};

use crate::theme::Theme;
use crate::views::root::ZenShareRoot;

const DEBUG_KEYS: [&str; 5] = [
    "ZENSHARE_MISHARE_V2",
    "ZENSHARE_MISHARE_CHANNEL",
    "ZENSHARE_WFD_IE",
    "ZENSHARE_WFD_RADIOOPT",
    "ZENSHARE_WFD_MODE",
];

pub fn render(
    root: &ZenShareRoot,
    _window: &mut Window,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    div()
        .id("console-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(16.0))
        .pb(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(mishare_group(root, cx))
        .child(scan_group(root, cx))
        .child(marker_group(root, cx))
        .child(peers_group(root, cx))
        .child(log_group(root, cx))
}

fn preset_row(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let label = match root.debug_preset {
        0 => "应用档位 1".to_owned(),
        1..=4 => format!("下一档 → {}", root.debug_preset + 1),
        5 => "回到档位 1".to_owned(),
        _ => "下一档 → 1".to_owned(),
    };
    let status = match root.debug_preset {
        0 => "未应用预设；档位 1 是 v1 可用基线".to_owned(),
        1 => "档位 1/5：v1 可用基线（推荐；无 IE / RadioOpt 关）".to_owned(),
        2 => "档位 2/5：v2 实验 + 仅小米 IE".to_owned(),
        3 => "档位 3/5：v2 实验 + 仅 P2P IE".to_owned(),
        4 => "档位 4/5：v2 实验 + 仅 RadioOpt".to_owned(),
        5 => "档位 5/5：v2 实验 + 双注入 + RadioOpt（会 Abort）".to_owned(),
        _ => "自定义参数（由「应用参数」写入）".to_owned(),
    };
    div()
        .w_full()
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(
            Button::new("console-next-preset")
                .primary()
                .small()
                .label(label)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.debug_next_preset(cx);
                })),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(status),
        )
}

fn v2_limitation_notice() -> impl IntoElement {
    div()
        .w_full()
        .text_xs()
        .text_color(Theme::warning())
        .child(
            "已知限制：Windows WinRT 无法把 P2P GO 的 SSID 固定为 DIRECT-{pc_id}，v2 发送不可用。档位 1 已切到 v1 可用基线；日常发送请保持 v2 关闭。",
        )
}

fn mishare_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    GroupBox::new()
        .id("console-mishare")
        .outline()
        .title("MiShare 调试（v1 默认可用）")
        .child(row(
            "v2.0 实验通道",
            "Windows 上 v2 发送不可用；仅用于协议诊断。日常发送请保持关闭（v1）",
            Switch::new("console-sw-v2")
                .checked(root.debug_v2)
                .on_change(cx.listener(|this, next, _, cx| {
                    this.debug_v2 = *next;
                    cx.notify();
                })),
            cx,
        ))
        .child(row(
            "WFD IE 注入",
            "Legacy SoftAP 信标注入 P2P / 小米 IE，用于试探手机端 P2P 接受度",
            TabBar::new("console-ie")
                .segmented()
                .selected_index(root.debug_wfd_ie)
                .on_click(cx.listener(|this, idx, _, cx| {
                    this.debug_wfd_ie = *idx;
                    cx.notify();
                }))
                .child(Tab::new().label("无"))
                .child(Tab::new().label("P2P"))
                .child(Tab::new().label("小米"))
                .child(Tab::new().label("双注入")),
            cx,
        ))
        .child(row(
            "RadioOpt 同信道",
            "将热点信道尽量对齐手机当前 Wi-Fi 信道，减少并发卡顿",
            Switch::new("console-sw-radioopt")
                .checked(root.debug_radioopt)
                .on_change(cx.listener(|this, next, _, cx| {
                    this.debug_radioopt = *next;
                    cx.notify();
                })),
            cx,
        ))
        .child(row(
            "热点信道",
            "0 表示自动；填写 1-196 的固定信道可与手机 Wi-Fi 对齐",
            div()
                .w(px(140.0))
                .child(Input::new(&root.debug_channel_input)),
            cx,
        ))
        .child(row(
            "WFD 启动模式",
            "LegacyCustom 为默认；P2P MAC 模式用于绕过无 P2P IE 的限制",
            TabBar::new("console-wfd-mode")
                .segmented()
                .selected_index(root.debug_wfd_mode)
                .on_click(cx.listener(|this, idx, _, cx| {
                    this.debug_wfd_mode = *idx;
                    cx.notify();
                }))
                .child(Tab::new().label("默认"))
                .child(Tab::new().label("P2P-MAC"))
                .child(Tab::new().label("协商"))
                .child(Tab::new().label("旧版")),
            cx,
        ))
        .child(preset_row(root, cx))
        .child(v2_limitation_notice())
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    Button::new("console-apply-debug")
                        .primary()
                        .small()
                        .label("应用参数")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.apply_mishare_debug(cx);
                        })),
                )
                .child(
                    Button::new("console-reset-debug")
                        .outline()
                        .small()
                        .label("恢复默认")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.reset_mishare_debug(cx);
                        })),
                ),
        )
        .child(effective_view(cx))
}

fn effective_view(cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let mut lines = div().flex().flex_col().gap(px(2.0));
    for (name, value) in zenshare_mta::runtime_env::snapshot(&DEBUG_KEYS) {
        let text = format!("{name} = {}", value.as_deref().unwrap_or("<未设置>"));
        lines = lines.child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(text),
        );
    }
    lines
}

fn scan_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    GroupBox::new()
        .id("console-scan")
        .outline()
        .title("原始广播与扫描")
        .child(row(
            "临时 Trace 日志",
            "仅本次运行生效，把 0x038F 原始载荷与解析判定写入 zenshare.log",
            Switch::new("console-sw-trace")
                .checked(root.debug_trace_enabled)
                .on_change(cx.listener(|this, next, _, cx| {
                    let enabled = *next;
                    this.debug_trace_enabled = enabled;
                    this.debug_set_trace(enabled, cx);
                })),
            cx,
        ))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    Button::new("console-scan-10s")
                        .primary()
                        .small()
                        .label(if root.debug_scan_busy {
                            "扫描中…"
                        } else {
                            "扫描 10 秒并记录断点"
                        })
                        .disabled(root.debug_scan_busy)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.debug_scan(10, cx);
                        })),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child("扫描前后各写一条 [BREAKPOINT]，确保日志区间可定位"),
                ),
        )
}

fn marker_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    GroupBox::new()
        .id("console-marker")
        .outline()
        .title("日志断点")
        .child(row(
            "手动标记",
            "写入一条带时间戳的 [BREAKPOINT]，即使日志级别为 Info 也强制落盘",
            div()
                .w(px(220.0))
                .child(Input::new(&root.debug_marker_input)),
            cx,
        ))
        .child(
            div().w_full().flex().items_center().gap(px(8.0)).child(
                Button::new("console-write-marker")
                    .outline()
                    .small()
                    .label("写入断点")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.debug_write_marker(cx);
                    })),
            ),
        )
}

fn peers_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let mishare_peers: Vec<_> = root
        .peers
        .iter()
        .filter(|peer| peer.key.starts_with("mishare:"))
        .collect();

    let mut group = GroupBox::new()
        .id("console-peers")
        .outline()
        .title("发现的小米互传设备");

    if mishare_peers.is_empty() {
        return group.child(
            div()
                .w_full()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child("当前没有 mishare:* 设备。请先亮屏并开启手机「小米互传」，再执行扫描。"),
        );
    }

    for (idx, peer) in mishare_peers.iter().enumerate() {
        let key = peer.key.clone();
        group = group.child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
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
                                .child(peer.name.clone()),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(Theme::text_muted(cx))
                                .child(format!("{} · rssi={:?}", peer.key, peer.rssi)),
                        ),
                )
                .child(
                    Button::new(format!("console-send-test-{idx}"))
                        .outline()
                        .small()
                        .label("测试发送")
                        .disabled(root.active_transfer.is_some())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.debug_send_test(key.clone(), cx);
                        })),
                ),
        );
    }
    group
}

fn log_group(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    GroupBox::new()
        .id("console-log")
        .outline()
        .title("日志尾部")
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    Button::new("console-refresh-log")
                        .outline()
                        .small()
                        .label("刷新日志")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.debug_refresh_log(cx);
                        })),
                )
                .child(
                    Button::new("console-open-log")
                        .outline()
                        .small()
                        .label("打开日志文件")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.debug_open_log_file(cx);
                        })),
                ),
        )
        .child(
            div()
                .id("console-log-tail")
                .w_full()
                .max_h(px(260.0))
                .overflow_y_scroll()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(if root.debug_log_tail.is_empty() {
                    "点击「刷新日志」显示最近 160 行。".to_owned()
                } else {
                    root.debug_log_tail.clone()
                }),
        )
}

fn row(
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
        .child(div().flex_shrink_0().child(control))
}
