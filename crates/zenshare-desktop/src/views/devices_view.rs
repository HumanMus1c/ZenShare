//! Devices view: radio warnings, online MTA peers (with one-click send), and remembered offline peers.

use std::fmt::Write as _;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::{Disableable as _, Icon, Sizable as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, App, Context, FontWeight, Hsla, InteractiveElement as _, IntoElement,
    ParentElement as _, SharedString, StatefulInteractiveElement as _, Styled as _, Window, div,
    px, rgb,
};
use zenshare_core::model::{PeerRecord, format_bytes};
use zenshare_mta::{PeerPresence, ProtocolKind, ReceiveHealth, ScanHealth};

use crate::i18n::brand_accent_rgb;
use crate::theme::Theme;
use crate::views::root::{ActiveWebShare, PendingBannerState, ZenShareRoot};

pub fn render(
    root: &ZenShareRoot,
    _window: &mut Window,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    let mut online: Vec<&PeerRecord> = Vec::new();
    let mut offline: Vec<&PeerRecord> = Vec::new();
    for peer in &root.peers {
        match peer.presence {
            PeerPresence::Online => online.push(peer),
            PeerPresence::Offline => offline.push(peer),
        }
    }

    let transfer_busy = root
        .active_transfer
        .as_ref()
        .is_some_and(|t| !t.phase.is_terminal());

    let mut content = div()
        .id("devices-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(16.0))
        .pb(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(render_receiver_strip(root, cx))
        .child(render_web_share_card(root, cx));

    if let Some(warning) = radio_warning(root) {
        content = content.child(warning_banner(warning, None, cx));
    }

    if !root.status.is_mock() && !root.firewall_allowed {
        let btn = Button::new("btn-banner-allow-firewall")
            .primary()
            .small()
            .disabled(root.firewall_busy)
            .label(if root.firewall_busy {
                "授权中…"
            } else {
                "申请放行"
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.request_firewall_permission(false, cx);
            }))
            .into_any_element();
        content = content.child(warning_banner(
            "Windows 公用网络防火墙尚未放行当前程序路径，手机扫码或直连端口可能超时".to_owned(),
            Some(btn),
            cx,
        ));
    }

    // Online section header
    content = content.child(section_header(
        "附近在线设备",
        format!("{} 台", online.len()),
        cx,
    ));

    if online.is_empty() {
        content = content.child(render_empty_state(&root.status.scan, cx));
    } else {
        for peer in online {
            content = content.child(render_peer_card(
                peer,
                root.pending_banner(),
                transfer_busy,
                cx,
            ));
        }
    }

    if !offline.is_empty() {
        content = content.child(section_header(
            "已记忆设备（离线）",
            format!("{} 台", offline.len()),
            cx,
        ));
        for peer in offline {
            content = content.child(render_peer_card(
                peer,
                root.pending_banner(),
                transfer_busy,
                cx,
            ));
        }
    }

    content
}

fn render_web_share_card(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    if let Some(share) = &root.web_share {
        return render_web_share_active(share, cx).into_any_element();
    }
    let has_pending = root.pending_banner().is_some();
    div()
        .p(px(10.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(Theme::border_card(cx))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .min_w_0()
                .flex_1()
                .child(
                    Icon::new(IconName::File)
                        .size(px(16.0))
                        .text_color(Theme::primary(cx)),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .flex_1()
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Theme::text_primary(cx))
                                .child("发往手机 · 扫码直传（手机免装 App）"),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(Theme::text_muted(cx))
                                .child("选文件生成局域网二维码，手机系统相机/浏览器扫码即传，无需装软件"),
                        ),
                ),
        )
        .child(
            Button::new("btn-start-web-share")
                .primary()
                .small()
                .label(if has_pending {
                    "生成二维码"
                } else {
                    "选文件生成二维码"
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.start_web_share_from_pending_or_pick(cx);
                })),
        )
        .into_any_element()
}

fn render_qr_matrix(size: usize, modules: &[bool]) -> impl IntoElement {
    if size == 0 || modules.len() != size * size {
        return div().into_any_element();
    }
    let cell_px = if size <= 29 { 4.5_f32 } else { 4.0_f32 };
    let mut grid = div()
        .p(px(8.0))
        .rounded_lg()
        .bg(rgb(0x00ff_ffff))
        .border_1()
        .border_color(rgb(0x00e2_e8f0))
        .flex()
        .flex_col()
        .flex_shrink_0();

    for y in 0..size {
        let mut row = div().flex().flex_row();
        for x in 0..size {
            let dark = modules[y * size + x];
            let cell = div().size(px(cell_px));
            row = row.child(if dark {
                cell.bg(rgb(0x0000_0000))
            } else {
                cell
            });
        }
        grid = grid.child(row);
    }
    grid.into_any_element()
}

fn render_web_share_active(
    share: &ActiveWebShare,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    let snap = share.live_snapshot();
    let url = share.current_url();
    let file_summary = if snap.file_count > 1 {
        format!(
            "{} 等 {} 个文件 · {}",
            snap.primary_file_name,
            snap.file_count,
            format_bytes(snap.total_bytes)
        )
    } else {
        format!(
            "{} · {}",
            snap.primary_file_name,
            format_bytes(snap.total_bytes)
        )
    };
    let stats = format!(
        "已下载 {} 次 · 已接收上传 {} 次 · {}",
        snap.downloads_completed,
        snap.uploads_received,
        format_bytes(snap.bytes_served)
    );
    let can_switch_ip = snap.candidate_ips.len() > 1;

    div()
        .p(px(12.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(Theme::primary(cx))
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(render_qr_matrix(share.qr_size, &share.qr_modules))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Theme::primary(cx))
                        .child("手机扫码下载 / 网页传回电脑（免装 App）"),
                )
                .child(
                    div()
                        .truncate()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Theme::text_primary(cx))
                        .child(file_summary),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(url),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(stats),
                )
                .child(render_web_share_actions(can_switch_ip, cx)),
        )
}

fn render_web_share_actions(
    can_switch_ip: bool,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    div()
        .pt(px(4.0))
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.0))
        .child(
            Button::new("btn-copy-web-url")
                .outline()
                .small()
                .label("复制链接")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.copy_web_share_url(cx);
                })),
        )
        .when(can_switch_ip, |el| {
            el.child(
                Button::new("btn-switch-web-ip")
                    .outline()
                    .small()
                    .label("切换网卡 IP")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cycle_web_share_ip(cx);
                    })),
            )
        })
        .child(
            Button::new("btn-stop-web-share")
                .ghost()
                .small()
                .label("停止分享")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.stop_web_share(cx);
                })),
        )
}

fn render_receiver_strip(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let listening = matches!(root.status.receive, ReceiveHealth::Listening);
    let (dot_color, title, sub) = match &root.status.receive {
        ReceiveHealth::Listening => (
            Theme::success(),
            "本机可被发现（手机原生互传免装接收已就绪）".to_owned(),
            format!("保存目录：{}", root.config.effective_save_dir().display()),
        ),
        ReceiveHealth::Idle => (
            Theme::text_muted(cx),
            "接收通道已暂停".to_owned(),
            "开启后，小米 / OPPO / vivo 等手机可在系统分享页直接发现并发送到此电脑".to_owned(),
        ),
        ReceiveHealth::Unavailable { reason } => (
            Theme::warning(),
            "当前无法开启接收通道".to_owned(),
            reason.clone(),
        ),
    };

    let row = div()
        .p(px(10.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(Theme::border_card(cx))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .size(px(8.0))
                        .rounded_full()
                        .bg(dot_color)
                        .flex_shrink_0(),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .flex_1()
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Theme::text_primary(cx))
                                .child(title),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(Theme::text_muted(cx))
                                .child(sub),
                        ),
                ),
        );

    let mut actions = div().flex().items_center().gap(px(6.0)).flex_shrink_0();
    if root.status.is_mock() && listening {
        actions = actions.child(
            Button::new("btn-mock-incoming")
                .outline()
                .small()
                .label("模拟接收")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.trigger_mock_incoming(cx);
                })),
        );
    }
    actions = actions.child(
        Button::new("btn-toggle-receive")
            .outline()
            .small()
            .label(if listening {
                "暂停接收"
            } else {
                "开启接收"
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.toggle_receiving(cx);
            })),
    );
    row.child(actions)
}

fn warning_banner(message: String, action: Option<AnyElement>, cx: &App) -> impl IntoElement {
    let mut row = div()
        .p(px(10.0))
        .rounded_lg()
        .bg(Theme::bg_subtle(cx))
        .border_1()
        .border_color(Theme::warning())
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(
            Icon::new(IconName::CircleAlert)
                .size(px(16.0))
                .text_color(Theme::warning()),
        )
        .child(
            div()
                .flex_1()
                .text_xs()
                .text_color(Theme::text_primary(cx))
                .child(message),
        );
    if let Some(el) = action {
        row = row.child(el);
    }
    row
}

fn render_empty_state(scan: &ScanHealth, cx: &App) -> impl IntoElement {
    let scan_hint = match scan {
        ScanHealth::Scanning => {
            "正在通过 BLE 扫描支持互传联盟的手机（请确认手机端已开启互传/分享）…"
        }
        ScanHealth::Idle => "扫描已暂停，点击右上角按钮开始发现附近设备",
        ScanHealth::Unavailable { reason } => reason.as_str(),
    };
    div()
        .p(px(20.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(Theme::border_card(cx))
        .flex()
        .flex_col()
        .items_center()
        .gap(px(8.0))
        .child(
            Icon::new(IconName::Smartphone)
                .size(px(28.0))
                .text_color(Theme::text_muted(cx)),
        )
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Theme::text_primary(cx))
                .child("暂未发现附近设备"),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(scan_hint.to_owned()),
        )
}

fn radio_warning(root: &ZenShareRoot) -> Option<String> {
    if root.status.is_mock() {
        return None;
    }
    if !root.status.radio.bluetooth_available {
        return Some(
            root.status
                .radio
                .bluetooth_detail
                .clone()
                .unwrap_or_else(|| "未检测到可用低功耗蓝牙适配器，无法扫描附近互传设备".to_owned()),
        );
    }
    if !root.status.radio.wifi_direct_available {
        return Some(
            root.status
                .radio
                .wifi_direct_detail
                .clone()
                .unwrap_or_else(|| "未检测到 Wi-Fi Direct 网卡支持，高速传输可能不可用".to_owned()),
        );
    }
    None
}

fn section_header(title: &'static str, count_text: String, cx: &App) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .pt(px(4.0))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Theme::text_muted(cx))
                .child(title),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(count_text),
        )
}

fn peer_meta_line(peer: &PeerRecord) -> String {
    let is_online = peer.presence == PeerPresence::Online;
    let brand_label = peer.brand.display_name();
    let mut meta = if peer.protocol == ProtocolKind::LanDirect {
        if is_online {
            format!(
                "{brand_label} · 局域网直连 · {}",
                peer.lan_address.as_deref().unwrap_or("LocalSend v2")
            )
        } else {
            format!("{brand_label} · 局域网直连 · 离线")
        }
    } else {
        let rssi_text = peer
            .rssi
            .map_or_else(|| "离线".to_owned(), |r| format!("{r} dBm"));
        let band_text = if peer.supports_5ghz { "5GHz" } else { "2.4GHz" };
        if is_online {
            format!("{brand_label} · {band_text} · {rssi_text} · 原生互传（手机→电脑免装）")
        } else {
            format!("{brand_label} · {band_text} · {rssi_text}")
        }
    };
    if peer.transfer_count > 0 {
        let _ = write!(meta, " · 已传 {} 次", peer.transfer_count);
    }
    meta
}

fn render_peer_card(
    peer: &PeerRecord,
    pending: Option<PendingBannerState<'_>>,
    transfer_busy: bool,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    let is_online = peer.presence == PeerPresence::Online;
    let is_lan = peer.protocol == ProtocolKind::LanDirect;
    let brand_color: Hsla = rgb(brand_accent_rgb(peer.brand)).into();
    let badge_text = peer.brand.badge_code();
    let meta = peer_meta_line(peer);

    let actions = render_peer_actions(peer, pending, transfer_busy, cx);

    div()
        .id(SharedString::from(format!("peer-card-{}", peer.key)))
        .p(px(12.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(Theme::border_card(cx))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .size(px(36.0))
                        .rounded_lg()
                        .bg(brand_color)
                        .flex()
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(0x00ff_ffff))
                        .child(badge_text),
                )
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
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .truncate()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(if is_online {
                                            Theme::text_primary(cx)
                                        } else {
                                            Theme::text_muted(cx)
                                        })
                                        .child(peer.display_name().to_owned()),
                                )
                                .when(is_online, |el| {
                                    el.child(
                                        div()
                                            .size(px(7.0))
                                            .rounded_full()
                                            .bg(Theme::success())
                                            .flex_shrink_0(),
                                    )
                                })
                                .when(is_lan, |el| {
                                    el.child(
                                        div()
                                            .px(px(5.0))
                                            .py(px(1.0))
                                            .rounded_md()
                                            .bg(Theme::bg_subtle(cx))
                                            .border_1()
                                            .border_color(Theme::border_card(cx))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(Theme::text_muted(cx))
                                            .child("LAN"),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(Theme::text_muted(cx))
                                .child(meta),
                        ),
                ),
        )
        .child(actions)
}

fn render_peer_actions(
    peer: &PeerRecord,
    pending: Option<PendingBannerState<'_>>,
    transfer_busy: bool,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement + use<> {
    let is_online = peer.presence == PeerPresence::Online;
    let is_lan = peer.protocol == ProtocolKind::LanDirect;
    let peer_key_pin = peer.key.clone();
    let peer_alias_pin = peer.alias.clone();
    let currently_pinned = peer.pinned;
    let peer_key_forget = peer.key.clone();
    let peer_key_send = peer.key.clone();
    let send_label = if !is_lan {
        "兼容直发"
    } else if pending.is_some() {
        "立即发送"
    } else {
        "选文件发送"
    };

    let mut actions = div().flex().items_center().gap(px(6.0)).flex_shrink_0();
    actions = actions.child(
        Button::new(SharedString::from(format!("pin-{}", peer.key)))
            .ghost()
            .compact()
            .tooltip(if currently_pinned {
                "取消置顶记忆"
            } else {
                "置顶并记忆设备"
            })
            .child(
                Icon::new(if currently_pinned {
                    IconName::StarFill
                } else {
                    IconName::Star
                })
                .size(px(14.0))
                .text_color(if currently_pinned {
                    Theme::warning()
                } else {
                    Theme::text_muted(cx)
                }),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.toggle_pin_peer(
                    peer_key_pin.clone(),
                    peer_alias_pin.clone(),
                    !currently_pinned,
                    cx,
                );
            })),
    );

    if !is_online && peer.remembered {
        actions = actions.child(
            Button::new(SharedString::from(format!("forget-{}", peer.key)))
                .ghost()
                .compact()
                .tooltip("忘记该设备")
                .child(
                    Icon::new(IconName::Trash)
                        .size(px(14.0))
                        .text_color(Theme::text_muted(cx)),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.forget_peer(peer_key_forget.clone(), cx);
                })),
        );
    }

    if is_online {
        let mut send_btn = Button::new(SharedString::from(format!("send-{}", peer.key)))
            .small()
            .disabled(transfer_busy)
            .label(send_label);
        if is_lan {
            send_btn = send_btn.primary();
        } else {
            send_btn = send_btn.outline().tooltip(
                "Windows 无法作为标准 P2P GO 让安卓直连；电脑→手机请用上方「扫码直传（免装 App）」",
            );
        }
        actions = actions.child(send_btn.on_click(cx.listener(move |this, _, _, cx| {
            this.send_to_peer(peer_key_send.clone(), cx);
        })));
    }

    actions
}
