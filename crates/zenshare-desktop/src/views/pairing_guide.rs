//! One-time Wi-Fi Direct Invitation pairing guide card and Tokio session driver.

use std::time::{Duration, Instant};

use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::{
    App, Context, FontWeight, IntoElement, ParentElement as _, Styled as _, div, px, rgb,
};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::theme::Theme;
use crate::views::root::ZenShareRoot;

/// How long the one-time Wi-Fi Direct pairing broadcast stays active by default.
pub const PAIRING_WINDOW_SECS: u64 = 120;

/// UI state machine for the one-time no-hotspot Wi-Fi Direct pairing guide.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum P2pPairingState {
    #[default]
    Idle,
    Starting,
    Waiting {
        host_name: String,
        p2p_mac: Option<String>,
        remaining_secs: u64,
        last_note: Option<String>,
    },
    Succeeded {
        peer_name: String,
    },
    Failed {
        message: String,
    },
}

impl P2pPairingState {
    /// Whether a Wi-Fi Direct pairing broadcast is currently starting or active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Waiting { .. })
    }

    /// Whether the pairing guide card should be shown at the top of the main view.
    #[must_use]
    pub const fn is_visible(&self) -> bool {
        !matches!(self, Self::Idle)
    }

    /// Short status badge text for both the pairing guide card and the settings row.
    #[must_use]
    pub const fn badge_label(&self) -> &'static str {
        match self {
            Self::Idle => "未启动",
            Self::Starting => "启动中…",
            Self::Waiting { .. } => "等待连接",
            Self::Succeeded { .. } => "已配对",
            Self::Failed { .. } => "失败",
        }
    }
}

/// Cancels any active pairing session automatically when the view is dropped or replaced.
#[derive(Default)]
pub struct PairingStopGuard(Option<oneshot::Sender<()>>);

impl PairingStopGuard {
    /// Arm this guard with a fresh stop channel, cancelling any previously armed session.
    pub fn arm(&mut self, tx: oneshot::Sender<()>) {
        self.stop();
        self.0 = Some(tx);
    }

    /// Stop an active pairing session if one is currently armed.
    pub fn stop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }

    /// Clear the guard after the background session already reached a terminal state.
    pub fn clear(&mut self) {
        let _ = self.0.take();
    }
}

impl Drop for PairingStopGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Drive a mock pairing countdown for `--mock` UI verification without hardware radios.
pub async fn run_mock_pairing_session(
    ev_tx: mpsc::UnboundedSender<P2pPairingState>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let mut remaining = PAIRING_WINDOW_SECS;
    let host_name = "DESKTOP-MOCK".to_owned();
    let p2p_mac = Some("02:aa:bb:cc:dd:ee".to_owned());
    let _ = ev_tx.send(P2pPairingState::Waiting {
        host_name: host_name.clone(),
        p2p_mac: p2p_mac.clone(),
        remaining_secs: remaining,
        last_note: None,
    });

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = tick.tick().await;

    loop {
        tokio::select! {
            _ = &mut stop_rx => return,
            _ = tick.tick() => {
                if remaining <= 1 {
                    let _ = ev_tx.send(P2pPairingState::Failed {
                        message: "等待超时：演示配对窗口已结束，可点「重试」再次演示。".to_owned(),
                    });
                    return;
                }
                remaining -= 1;
                let _ = ev_tx.send(P2pPairingState::Waiting {
                    host_name: host_name.clone(),
                    p2p_mac: p2p_mac.clone(),
                    remaining_secs: remaining,
                    last_note: None,
                });
            }
        }
    }
}

/// Drive a live Windows `P2pMacAutoGo` Invitation pairing session and emit state updates.
#[cfg(target_os = "windows")]
pub async fn run_windows_pairing_session(
    ev_tx: mpsc::UnboundedSender<P2pPairingState>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    use zenshare_transport::windows_wfd::{WfdStartMode, start_pairing_group_owner};

    let (ap, host) = match start_pairing_group_owner(WfdStartMode::P2pMacAutoGo, "", "").await {
        Ok(pair) => pair,
        Err(err) => {
            warn!(error = %err, "[PAIR-UI] Failed starting P2P pairing group owner");
            let _ = ev_tx.send(P2pPairingState::Failed {
                message: err.to_string(),
            });
            return;
        }
    };

    info!(
        host_name = %host.device_name,
        p2p_mac = ?host.p2p_device_mac,
        "[PAIR-UI] Started P2pMacAutoGo pairing broadcast"
    );

    let pair_status = ap.pair_status();
    let deadline = Instant::now() + Duration::from_secs(PAIRING_WINDOW_SECS);
    let mut last_remaining = PAIRING_WINDOW_SECS;
    let mut last_note: Option<String> = None;

    let _ = ev_tx.send(P2pPairingState::Waiting {
        host_name: host.device_name.clone(),
        p2p_mac: host.p2p_device_mac.clone(),
        remaining_secs: last_remaining,
        last_note: None,
    });

    let mut poll = tokio::time::interval(Duration::from_millis(500));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = &mut stop_rx => {
                info!("[PAIR-UI] Pairing guide stopped by user");
                return;
            }
            _ = poll.tick() => {
                let mut note_updated = false;
                for event in pair_status.drain() {
                    info!(summary = %event.summary(), "[PAIR-UI] Observed pairing event");
                    if event.is_success() {
                        let peer_name = event
                            .peer_name()
                            .unwrap_or("手机设备")
                            .to_owned();
                        let _ = ev_tx.send(P2pPairingState::Succeeded { peer_name });
                        return;
                    }
                    last_note = Some(event.summary());
                    note_updated = true;
                }

                let (publisher_status, _) = ap.status_snapshot();
                if publisher_status.contains("Aborted") {
                    warn!(%publisher_status, "[PAIR-UI] WFD publisher aborted during pairing guide");
                    let _ = ev_tx.send(P2pPairingState::Failed {
                        message: "Wi-Fi Direct 广播被中止，请关闭移动热点或「投影到此电脑」后重试".to_owned(),
                    });
                    return;
                }

                let now = Instant::now();
                if now >= deadline {
                    let _ = ev_tx.send(P2pPairingState::Failed {
                        message: "等待超时：未检测到手机连接。请确认已打开手机系统「WLAN 直连」并点击本机名称后重试。".to_owned(),
                    });
                    return;
                }

                let remaining_secs = deadline.saturating_duration_since(now).as_secs().max(1);
                if remaining_secs != last_remaining || note_updated {
                    last_remaining = remaining_secs;
                    let _ = ev_tx.send(P2pPairingState::Waiting {
                        host_name: host.device_name.clone(),
                        p2p_mac: host.p2p_device_mac.clone(),
                        remaining_secs,
                        last_note: last_note.clone(),
                    });
                }
            }
        }
    }
}

/// Render the top-level one-time P2P pairing guide card.
pub fn render_card(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let border_color = match &root.p2p_pairing {
        P2pPairingState::Succeeded { .. } => Theme::success(),
        P2pPairingState::Failed { .. } => Theme::warning(),
        _ => Theme::primary(cx),
    };

    let mut card = div()
        .mx(px(16.0))
        .mb(px(10.0))
        .p(px(12.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(border_color)
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(render_header(root, cx));

    card = match &root.p2p_pairing {
        P2pPairingState::Idle => card,
        P2pPairingState::Starting => card.child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child("正在启动 Wi-Fi Direct 直连广播（如刚结束传输将等待旧连接释放）…"),
        ),
        P2pPairingState::Waiting {
            host_name,
            p2p_mac,
            remaining_secs,
            last_note,
        } => card.child(render_waiting_body(
            host_name,
            p2p_mac.as_deref(),
            *remaining_secs,
            last_note.as_deref(),
            cx,
        )),
        P2pPairingState::Succeeded { peer_name } => card.child(
            div()
                .text_xs()
                .text_color(Theme::text_primary(cx))
                .child(format!(
                    "已与 {peer_name} 建立 Wi-Fi Direct 持久组，后续发送将自动走免切主网直连。"
                )),
        ),
        P2pPairingState::Failed { message } => card.child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(message.clone()),
        ),
    };

    card
}

fn render_header_actions(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let mut actions = div().flex().items_center().gap(px(6.0)).flex_shrink_0();
    match &root.p2p_pairing {
        P2pPairingState::Starting | P2pPairingState::Waiting { .. } => {
            if root.demo && matches!(root.p2p_pairing, P2pPairingState::Waiting { .. }) {
                actions = actions.child(
                    Button::new("btn-mock-p2p-paired")
                        .outline()
                        .small()
                        .label("模拟手机已连接")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.simulate_mock_p2p_paired(cx);
                        })),
                );
            }
            actions = actions.child(
                Button::new("btn-stop-p2p-guide")
                    .outline()
                    .small()
                    .label("停止引导")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.stop_p2p_pairing(cx);
                    })),
            );
        }
        P2pPairingState::Failed { .. } => {
            actions = actions
                .child(
                    Button::new("btn-retry-p2p-guide")
                        .primary()
                        .small()
                        .label("重试")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_p2p_pairing(cx);
                        })),
                )
                .child(
                    Button::new("btn-close-p2p-guide")
                        .outline()
                        .small()
                        .label("关闭")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.stop_p2p_pairing(cx);
                        })),
                );
        }
        P2pPairingState::Succeeded { .. } => {
            actions = actions.child(
                Button::new("btn-done-p2p-guide")
                    .primary()
                    .small()
                    .label("完成")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.stop_p2p_pairing(cx);
                    })),
            );
        }
        P2pPairingState::Idle => {}
    }
    actions
}

fn render_header(root: &ZenShareRoot, cx: &mut Context<ZenShareRoot>) -> impl IntoElement {
    let (pill_bg, pill_text, pill_border) = match &root.p2p_pairing {
        P2pPairingState::Succeeded { .. } => {
            (Theme::success(), rgb(0x00ff_ffff).into(), Theme::success())
        }
        P2pPairingState::Failed { .. } => {
            (Theme::warning(), rgb(0x00ff_ffff).into(), Theme::warning())
        }
        P2pPairingState::Waiting { .. } | P2pPairingState::Starting => (
            Theme::primary(cx),
            rgb(0x00ff_ffff).into(),
            Theme::primary(cx),
        ),
        P2pPairingState::Idle => (
            Theme::bg_subtle(cx),
            Theme::text_muted(cx),
            Theme::border_card(cx),
        ),
    };

    div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .truncate()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Theme::text_primary(cx))
                        .child("免切网直连配对引导（一次性）"),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(6.0))
                        .py(px(1.0))
                        .rounded_full()
                        .bg(pill_bg)
                        .border_1()
                        .border_color(pill_border)
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pill_text)
                        .child(root.p2p_pairing.badge_label()),
                ),
        )
        .child(render_header_actions(root, cx))
}

fn render_waiting_body(
    host_name: &str,
    p2p_mac: Option<&str>,
    remaining_secs: u64,
    last_note: Option<&str>,
    cx: &App,
) -> impl IntoElement {
    let identity_line = match p2p_mac {
        Some(mac) => format!("本机 Wi-Fi Direct 名称：{host_name} · P2P MAC {mac}"),
        None => format!("本机 Wi-Fi Direct 名称：{host_name}"),
    };

    let mut body = div()
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(
            div()
                .px(px(8.0))
                .py(px(5.0))
                .rounded_lg()
                .bg(Theme::bg_subtle(cx))
                .border_1()
                .border_color(Theme::border_card(cx))
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Theme::text_primary(cx))
                .child(identity_line),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child("1. 打开手机「设置 → WLAN → WLAN 直连」（小米/HyperOS 请进入主「WLAN 直连」，勿选「SLAVE WLAN 直连」）"),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(format!("2. 等待列表出现「{host_name}」并点击连接")),
        )
        .child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child("3. 状态变为「可用 → 已邀请 → 已连接」即自动完成，无需输入 PIN"),
        )
        .child(
            div()
                .pt(px(2.0))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(Theme::primary(cx))
                .child(format!("正在广播等待手机连接…（剩余 {remaining_secs} 秒）")),
        );

    if let Some(note) = last_note {
        body = body.child(
            div()
                .text_xs()
                .text_color(Theme::text_muted(cx))
                .child(format!("最近事件：{note}")),
        );
    }

    body
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot;

    use super::{P2pPairingState, PairingStopGuard};

    #[test]
    fn pairing_state_visibility_and_badges_match_lifecycle() {
        let idle = P2pPairingState::Idle;
        assert!(!idle.is_visible());
        assert!(!idle.is_active());
        assert_eq!(idle.badge_label(), "未启动");

        let starting = P2pPairingState::Starting;
        assert!(starting.is_visible());
        assert!(starting.is_active());
        assert_eq!(starting.badge_label(), "启动中…");

        let waiting = P2pPairingState::Waiting {
            host_name: "HUMANMUSIC".to_owned(),
            p2p_mac: Some("b0:a4:60:33:6d:dd".to_owned()),
            remaining_secs: 90,
            last_note: None,
        };
        assert!(waiting.is_visible());
        assert!(waiting.is_active());
        assert_eq!(waiting.badge_label(), "等待连接");

        let succeeded = P2pPairingState::Succeeded {
            peer_name: "Xiaomi 15 Pro".to_owned(),
        };
        assert!(succeeded.is_visible());
        assert!(!succeeded.is_active());
        assert_eq!(succeeded.badge_label(), "已配对");

        let failed = P2pPairingState::Failed {
            message: "aborted".to_owned(),
        };
        assert!(failed.is_visible());
        assert!(!failed.is_active());
        assert_eq!(failed.badge_label(), "失败");
    }

    #[test]
    fn stop_guard_signals_cancellation_when_dropped() {
        let (tx, mut rx) = oneshot::channel();
        {
            let mut guard = PairingStopGuard::default();
            guard.arm(tx);
            assert!(rx.try_recv().is_err());
        }
        assert!(rx.try_recv().is_ok());
    }
}
