//! Diagnostic console view: bounded scans, temporary trace logging, log breakpoints, discovered peers, and log tail.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::group_box::{GroupBox, GroupBoxVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Sizable as _};
use gpui_kit::{
    App, Context, FontWeight, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, Window, div, px,
};

use crate::theme::Theme;
use crate::views::root::ZenShareRoot;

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
        .child(scan_group(root, cx))
        .child(marker_group(root, cx))
        .child(peers_group(root, cx))
        .child(log_group(root, cx))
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
        .filter(|peer| {
            peer.protocol == zenshare_mta::ProtocolKind::XiaomiMiShare
                || peer.key.starts_with("mishare:")
        })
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
