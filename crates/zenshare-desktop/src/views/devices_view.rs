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
use zenshare_core::model::PeerRecord;
use zenshare_mta::{PeerPresence, ProtocolKind, ReceiveHealth, ScanHealth};

use crate::i18n::brand_accent_rgb;
use crate::theme::Theme;
use crate::views::root::{PendingBannerState, ZenShareRoot};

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
        .child(render_receiver_strip(root, transfer_busy, cx));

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
            "Windows 公用网络防火墙尚未放行当前程序路径，手机直连本机端口（含小米互传 9999）可能超时"
                .to_owned(),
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

fn render_receiver_strip(
    root: &ZenShareRoot,
    transfer_busy: bool,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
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

    row.child(render_receiver_actions(root, listening, transfer_busy, cx))
}

fn render_receiver_actions(
    root: &ZenShareRoot,
    listening: bool,
    transfer_busy: bool,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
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
    let pairing_active = root.p2p_pairing.is_active();
    actions
        .child(
            Button::new("btn-p2p-pairing-guide")
                .outline()
                .small()
                .disabled(transfer_busy && !pairing_active)
                .label(if pairing_active {
                    "停止配对"
                } else {
                    "免切网配对"
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if pairing_active {
                        this.stop_p2p_pairing(cx);
                    } else {
                        this.start_p2p_pairing(cx);
                    }
                })),
        )
        .child(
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
        )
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
    let mut meta = match peer.protocol {
        ProtocolKind::LanDirect => {
            if is_online {
                format!(
                    "{brand_label} · 局域网直连 · {}",
                    peer.lan_address.as_deref().unwrap_or("LocalSend v2")
                )
            } else {
                format!("{brand_label} · 局域网直连 · 离线")
            }
        }
        ProtocolKind::NearbyShare => {
            if is_online {
                format!(
                    "{brand_label} · Google Quick Share (LAN) · {}",
                    peer.lan_address.as_deref().unwrap_or("mDNS")
                )
            } else {
                format!("{brand_label} · Google Quick Share · 离线")
            }
        }
        ProtocolKind::XiaomiMiShare => {
            let rssi_text = peer
                .rssi
                .map_or_else(|| "离线".to_owned(), |r| format!("{r} dBm"));
            let band_text = if peer.supports_5ghz { "5GHz" } else { "2.4GHz" };
            format!("{brand_label} · {band_text} · {rssi_text} · 小米互传")
        }
        ProtocolKind::OppoOShare => {
            let rssi_text = peer
                .rssi
                .map_or_else(|| "离线".to_owned(), |r| format!("{r} dBm"));
            let band_text = if peer.supports_5ghz { "5GHz" } else { "2.4GHz" };
            format!("{brand_label} · {band_text} · {rssi_text} · OPPO 互传")
        }
        ProtocolKind::Mta | ProtocolKind::HuaweiShare => {
            let rssi_text = peer
                .rssi
                .map_or_else(|| "离线".to_owned(), |r| format!("{r} dBm"));
            let band_text = if peer.supports_5ghz { "5GHz" } else { "2.4GHz" };
            if is_online {
                format!("{brand_label} · {band_text} · {rssi_text} · 原生互传（手机→电脑免装）")
            } else {
                format!("{brand_label} · {band_text} · {rssi_text}")
            }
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
    let is_nearby = peer.protocol == ProtocolKind::NearbyShare;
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
                                .when(is_lan || is_nearby, |el| {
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
                                            .child(if is_nearby { "Nearby" } else { "LAN" }),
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
    let is_nearby = peer.protocol == ProtocolKind::NearbyShare;
    let peer_key_pin = peer.key.clone();
    let peer_alias_pin = peer.alias.clone();
    let currently_pinned = peer.pinned;
    let peer_key_forget = peer.key.clone();
    let peer_key_send = peer.key.clone();
    let is_mishare =
        peer.protocol == ProtocolKind::XiaomiMiShare || peer.key.starts_with("mishare:");
    let is_oplus_concurrent = matches!(
        peer.brand,
        zenshare_mta::OemBrand::Oppo
            | zenshare_mta::OemBrand::OnePlus
            | zenshare_mta::OemBrand::Realme
    );
    let primary_ready = is_lan || is_nearby || is_mishare || is_oplus_concurrent;
    let send_label = if !primary_ready {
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
        if primary_ready {
            send_btn = send_btn.primary();
        } else {
            send_btn = send_btn.outline().tooltip(
                "普通 MTA 设备在 Windows 下作为 P2P GO 可能受 WFA P2P IE 限制；小米设备请开启「小米互传」以走原生 MiShare 通道",
            );
        }
        actions = actions.child(send_btn.on_click(cx.listener(move |this, _, _, cx| {
            this.send_to_peer(peer_key_send.clone(), cx);
        })));
    }

    actions
}
