//! Root GPUI view: header, pending quick-send banner, active transfer progress, and tabs.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::progress::Progress;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, AppContext as _, Context, Entity, FontWeight, InteractiveElement as _, IntoElement,
    ParentElement as _, PathPromptOptions, Render, Styled as _, Subscription, Window, div, img, px,
    rgb,
};
use tracing::{debug, info, warn};
use zenshare_core::config::{Appearance, Config, LogLevel};
use zenshare_core::context_menu::{self, ContextMenuStatus, FirewallRequestOutcome};
use zenshare_core::history::{TransferDirection, TransferRecord};
use zenshare_core::model::{
    ActiveTransfer, AppSnapshot, AppStatus, IncomingTransferPrompt, PeerRecord, PendingSendIntent,
    format_bytes,
};
use zenshare_core::observable::ObservableState;
use zenshare_core::orchestrator::Orchestrator;
use zenshare_mta::{OemBrand, PeerPresence, ReceiveHealth, ScanHealth, TransferPhase};

use crate::i18n::phase_label_for_direction;
use crate::theme::Theme;
use crate::views::{console_view, devices_view, history_view, settings_view};
use crate::wifi_qr::HotspotQr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Devices = 0,
    History = 1,
    Settings = 2,
    Console = 3,
}

#[derive(Clone, Copy)]
pub struct PendingBannerState<'a> {
    pub primary_name: &'a str,
    pub file_count: usize,
    pub total_bytes: u64,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "top-level GPUI view tracks independent modal/busy/demo state flags"
)]
pub struct ZenShareRoot {
    pub active_tab: NavTab,
    pub status: AppStatus,
    pub peers: Vec<PeerRecord>,
    pub pending_intent: Option<PendingSendIntent>,
    pub incoming_prompt: Option<IncomingTransferPrompt>,
    pub local_selected_files: Vec<PathBuf>,
    pub local_selected_bytes: u64,
    pub hotspot_qr: Option<HotspotQr>,
    pub active_transfer: Option<ActiveTransfer>,
    pub history: Vec<TransferRecord>,
    pub config: Config,
    pub context_menu: ContextMenuStatus,
    pub win11_menu_busy: bool,
    pub firewall_allowed: bool,
    pub firewall_busy: bool,
    firewall_auto_prompted: bool,
    pub toast: Option<String>,
    pub demo: bool,
    pub device_name_input: Entity<InputState>,
    #[expect(dead_code, reason = "subscription must remain alive for view lifetime")]
    device_name_sub: Subscription,
    #[expect(dead_code, reason = "subscription keeps OS appearance tracking alive")]
    appearance_sub: Subscription,
    pub debug_v2: bool,
    pub debug_wfd_ie: usize,
    pub debug_radioopt: bool,
    pub debug_wfd_mode: usize,
    pub debug_channel_input: Entity<InputState>,
    pub debug_marker_input: Entity<InputState>,
    pub debug_log_tail: String,
    pub debug_scan_busy: bool,
    pub debug_trace_enabled: bool,
    pub debug_preset: usize,
    orchestrator: Orchestrator,
    observable: Arc<ObservableState>,
    rt: tokio::runtime::Handle,
}

impl ZenShareRoot {
    #[expect(
        clippy::too_many_lines,
        reason = "root constructor wires GPUI state, subscriptions and initial snapshot"
    )]
    pub fn new(
        orchestrator: Orchestrator,
        observable: Arc<ObservableState>,
        rt: tokio::runtime::Handle,
        demo: bool,
        quick_send: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial = observable.snapshot();
        let mut rx = observable.subscribe();

        let device_name_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial.config.device_name.clone())
        });
        let device_name_sub =
            cx.subscribe(&device_name_input, |this, state, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                    let next = state.read(cx).value().trim().to_owned();
                    if !next.is_empty() && next != this.config.device_name {
                        this.update_config(|cfg| cfg.device_name = next, false, cx);
                    }
                }
            });

        let weak_appearance = cx.entity().downgrade();
        let appearance_sub = window.observe_window_appearance(move |window, cx| {
            let should_follow = weak_appearance
                .read_with(cx, |view, _| view.config.appearance == Appearance::System)
                .unwrap_or(false);
            if should_follow {
                Theme::apply_appearance(Appearance::System, Some(window), cx);
            }
        });

        let debug_trace_enabled = initial.config.log_level == LogLevel::Trace;
        let root = Self {
            active_tab: NavTab::Devices,
            status: initial.status,
            peers: initial.peers,
            pending_intent: initial.pending_intent,
            incoming_prompt: initial.incoming_prompt,
            local_selected_files: Vec::new(),
            local_selected_bytes: 0,
            hotspot_qr: None,
            active_transfer: initial.active_transfer,
            history: initial.history,
            config: initial.config,
            context_menu: context_menu::query_status(),
            win11_menu_busy: false,
            firewall_allowed: context_menu::query_firewall_allowed(),
            firewall_busy: false,
            firewall_auto_prompted: false,
            toast: if quick_send {
                Some("请选择目标设备一键发送".to_owned())
            } else {
                None
            },
            demo,
            device_name_input,
            device_name_sub,
            appearance_sub,
            debug_v2: zenshare_mta::runtime_env::is_enabled("ZENSHARE_MISHARE_V2"),
            debug_wfd_ie: match zenshare_mta::runtime_env::get("ZENSHARE_WFD_IE")
                .as_deref()
                .unwrap_or_default()
            {
                "p2p" => 1,
                "xiaomi" => 2,
                "both" => 3,
                _ => 0,
            },
            debug_radioopt: zenshare_mta::runtime_env::is_enabled("ZENSHARE_WFD_RADIOOPT"),
            debug_wfd_mode: match zenshare_mta::runtime_env::get("ZENSHARE_WFD_MODE")
                .as_deref()
                .unwrap_or_default()
            {
                "p2p-mac" => 1,
                "p2p-mac-nego" => 2,
                "legacy-default" => 3,
                _ => 0,
            },
            debug_channel_input: cx.new(|cx| {
                InputState::new(window, cx).default_value(
                    zenshare_mta::runtime_env::get("ZENSHARE_MISHARE_CHANNEL")
                        .unwrap_or_else(|| "0".to_owned()),
                )
            }),
            debug_marker_input: cx.new(|cx| InputState::new(window, cx)),
            debug_log_tail: String::new(),
            debug_scan_busy: false,
            debug_trace_enabled,
            debug_preset: 0,
            orchestrator,
            observable,
            rt,
        };

        cx.spawn(async move |this, app| {
            while rx.changed().await.is_ok() {
                let snap = rx.borrow().clone();
                if this
                    .update(app, |view, cx| {
                        view.apply_snapshot(snap, cx);
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        root
    }

    pub fn on_external_wake(&mut self, quick_send: bool, cx: &mut Context<Self>) {
        info!(quick_send, "[UI] External wake applied to main window");
        self.active_tab = NavTab::Devices;
        self.firewall_allowed = context_menu::query_firewall_allowed();
        if quick_send {
            self.toast = Some("请选择目标设备一键发送".to_owned());
        }
        cx.notify();
    }

    fn apply_snapshot(&mut self, snap: AppSnapshot, cx: &mut Context<Self>) {
        let prev_appearance = self.config.appearance;
        let had_pending_intent = self.pending_intent.is_some();
        self.status = snap.status;
        self.peers = snap.peers;
        self.pending_intent = snap.pending_intent;
        if !had_pending_intent
            && self.pending_intent.is_some()
            && let Some(peer_key) = sole_online_xiaomi_peer_key(&self.peers)
        {
            self.trigger_prewarm(peer_key);
        }
        self.incoming_prompt = snap.incoming_prompt;
        self.active_transfer = snap.active_transfer;
        let next_hotspot = self
            .active_transfer
            .as_ref()
            .and_then(|active| active.hotspot.as_ref())
            .map(|hotspot| (hotspot.ssid.clone(), hotspot.psk.clone()));
        let needs_qr = match (&self.hotspot_qr, &next_hotspot) {
            (Some(qr), Some((ssid, psk))) => qr.ssid != *ssid || qr.psk != *psk,
            (None, None) => false,
            _ => true,
        };
        if needs_qr {
            self.hotspot_qr = next_hotspot.and_then(|(ssid, psk)| {
                match crate::wifi_qr::write_hotspot_qr(&ssid, &psk) {
                    Ok(qr) => Some(qr),
                    Err(err) => {
                        warn!(error = %err, "[UI] Failed to generate v1 hotspot QR");
                        None
                    }
                }
            });
        }
        self.history = snap.history;
        self.config = snap.config;
        if self.config.appearance != prev_appearance {
            Theme::apply_appearance(self.config.appearance, None, cx);
        }
        if self.pending_intent.is_some() || self.incoming_prompt.is_some() {
            self.active_tab = NavTab::Devices;
        }
    }

    pub fn pending_banner(&self) -> Option<PendingBannerState<'_>> {
        if let Some(intent) = &self.pending_intent
            && !intent.files.is_empty()
        {
            let name = intent
                .files
                .first()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("已选文件");
            return Some(PendingBannerState {
                primary_name: name,
                file_count: intent.file_count,
                total_bytes: intent.total_bytes,
            });
        }
        if !self.local_selected_files.is_empty() {
            let name = self
                .local_selected_files
                .first()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("已选文件");
            return Some(PendingBannerState {
                primary_name: name,
                file_count: self.local_selected_files.len(),
                total_bytes: self.local_selected_bytes,
            });
        }
        None
    }

    fn trigger_prewarm(&self, peer_key: String) {
        if self.demo
            || self
                .active_transfer
                .as_ref()
                .is_some_and(|t| !t.phase.is_terminal())
        {
            return;
        }
        let orch = self.orchestrator.clone();
        self.rt.spawn(async move {
            orch.prewarm_peer(peer_key).await;
        });
    }

    fn cancel_prewarm(&self, peer_key: Option<String>) {
        if self.demo {
            return;
        }
        let orch = self.orchestrator.clone();
        self.rt.spawn(async move {
            orch.cancel_prewarm(peer_key).await;
        });
    }

    pub fn pick_local_files(&self, cx: &mut Context<Self>) {
        let prewarmed_key = sole_online_xiaomi_peer_key(&self.peers);
        if let Some(ref key) = prewarmed_key {
            self.trigger_prewarm(key.clone());
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("选择要发送的文件".into()),
        });
        cx.spawn(async move |this, app| {
            if let Ok(Ok(Some(picked))) = receiver.await
                && !picked.is_empty()
            {
                let total: u64 = picked
                    .iter()
                    .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                    .sum();
                info!(
                    file_count = picked.len(),
                    total_bytes = total,
                    ?picked,
                    "[UI] Selected local files"
                );
                let _ = this.update(app, |view, cx| {
                    view.local_selected_files = picked;
                    view.local_selected_bytes = total;
                    view.active_tab = NavTab::Devices;
                    cx.notify();
                });
            } else if let Some(key) = prewarmed_key {
                let _ = this.update(app, |view, _cx| {
                    view.cancel_prewarm(Some(key));
                });
            }
        })
        .detach();
    }

    pub fn clear_pending_files(&mut self, cx: &mut Context<Self>) {
        debug!("[UI] Cleared pending files selection");
        self.local_selected_files.clear();
        self.local_selected_bytes = 0;
        if self.pending_intent.is_some() {
            self.observable.set_pending_intent(None);
            self.pending_intent = None;
        }
        self.cancel_prewarm(None);
        cx.notify();
    }

    pub fn send_to_peer(&mut self, peer_key: String, cx: &mut Context<Self>) {
        let existing_files = if let Some(intent) = &self.pending_intent
            && !intent.files.is_empty()
        {
            Some(intent.files.clone())
        } else if !self.local_selected_files.is_empty() {
            Some(std::mem::take(&mut self.local_selected_files))
        } else {
            None
        };

        if let Some(files) = existing_files {
            info!(peer_key = %peer_key, file_count = files.len(), "[UI] Triggered send with preselected files");
            self.local_selected_bytes = 0;
            self.toast = None;
            self.dispatch_send(peer_key, files, cx);
            cx.notify();
            return;
        }

        self.trigger_prewarm(peer_key.clone());
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("选择要发送的文件".into()),
        });
        cx.spawn(async move |this, app| {
            if let Ok(Ok(Some(picked))) = receiver.await
                && !picked.is_empty()
            {
                info!(peer_key = %peer_key, file_count = picked.len(), "[UI] Triggered send after file prompt");
                let _ = this.update(app, |view, cx| {
                    view.local_selected_bytes = 0;
                    view.toast = None;
                    view.dispatch_send(peer_key, picked, cx);
                    cx.notify();
                });
            } else {
                let _ = this.update(app, |view, _cx| {
                    view.cancel_prewarm(Some(peer_key));
                });
            }
        })
        .detach();
    }

    fn dispatch_send(&mut self, peer_key: String, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        if !self.demo
            && !self.firewall_allowed
            && !self.firewall_auto_prompted
            && !self.firewall_busy
        {
            self.firewall_allowed = context_menu::query_firewall_allowed();
            if !self.firewall_allowed {
                info!(peer_key = %peer_key, "[UI] Firewall public rule missing; prompting UAC before send");
                self.firewall_auto_prompted = true;
                self.firewall_busy = true;
                self.toast =
                    Some("检测到当前路径尚未放行公用网络防火墙，正在请求管理员授权…".to_owned());
                cx.notify();

                let (tx, rx) = tokio::sync::oneshot::channel();
                std::thread::spawn(move || {
                    let res = context_menu::request_firewall_allow(false);
                    let _ = tx.send(res);
                });

                cx.spawn(async move |this, app| {
                    let res = rx.await;
                    let _ = this.update(app, |view, cx| {
                        view.firewall_busy = false;
                        view.firewall_allowed = context_menu::query_firewall_allowed();
                        match res {
                            Ok(Ok(
                                FirewallRequestOutcome::Granted
                                | FirewallRequestOutcome::AlreadyAllowed,
                            )) => {
                                info!("[UI] Pre-send firewall allow succeeded");
                                view.toast = Some("防火墙已放行，正在开始传输…".to_owned());
                            }
                            Ok(Ok(FirewallRequestOutcome::CancelledByUser)) => {
                                warn!("[UI] User cancelled pre-send firewall UAC prompt");
                                view.toast = Some(
                                    "已跳过防火墙授权，将继续尝试发送（若连接超时请点击「申请放行」）"
                                        .to_owned(),
                                );
                            }
                            Ok(Err(err)) => {
                                warn!(error = %err, "[UI] Pre-send firewall allow failed");
                                view.toast =
                                    Some(format!("防火墙放行失败，将继续尝试发送: {err}"));
                            }
                            Err(_) => {
                                warn!("[UI] Pre-send firewall allow task aborted unexpectedly");
                                view.toast = Some("防火墙授权后台任务意外中止".to_owned());
                            }
                        }
                        view.dispatch_send_now(peer_key, paths, cx);
                        cx.notify();
                    });
                })
                .detach();
                return;
            }
        }
        self.dispatch_send_now(peer_key, paths, cx);
    }

    fn dispatch_send_now(&self, peer_key: String, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        info!(peer_key = %peer_key, file_count = paths.len(), ?paths, "[UI] Dispatching send_files");
        let peer_key_log = peer_key.clone();
        let orch = self.orchestrator.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.rt.spawn(async move {
            let res = orch.send_files(peer_key, paths).await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, app| match rx.await {
            Ok(Ok(id)) => {
                info!(transfer_id = id, peer_key = %peer_key_log, "[UI] Send dispatched");
            }
            Ok(Err(err)) => {
                warn!(peer_key = %peer_key_log, error = %err, "[UI] Send command failed");
                let _ = this.update(app, |view, cx| {
                    view.toast = Some(err.to_string());
                    cx.notify();
                });
            }
            Err(_) => {
                warn!(peer_key = %peer_key_log, "[UI] Send command channel dropped unexpectedly");
            }
        })
        .detach();
    }

    pub fn cancel_active_transfer(&mut self, transfer_id: u64, cx: &mut Context<Self>) {
        info!(transfer_id, "[UI] Requested cancel_active_transfer");
        let orch = self.orchestrator.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.rt.spawn(async move {
            let res = orch.cancel_transfer(transfer_id).await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, app| {
            if let Ok(Err(err)) = rx.await {
                warn!(transfer_id, error = %err, "[UI] cancel_active_transfer failed");
                let _ = this.update(app, |view, cx| {
                    view.toast = Some(err.to_string());
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    pub fn toggle_scanning(&mut self, cx: &mut Context<Self>) {
        let next = !matches!(self.status.scan, ScanHealth::Scanning);
        info!(next, "[UI] Toggled scanning");
        let orch = self.orchestrator.clone();
        self.rt.spawn(async move {
            orch.set_scanning(next).await;
        });
        cx.notify();
    }

    pub fn toggle_receiving(&mut self, cx: &mut Context<Self>) {
        let next = !matches!(self.status.receive, ReceiveHealth::Listening);
        info!(next, "[UI] Toggled receiving");
        self.update_config(|cfg| cfg.receive_enabled = next, false, cx);
    }

    pub fn respond_incoming(&mut self, offer_id: u64, accept: bool, cx: &mut Context<Self>) {
        info!(offer_id, accept, "[UI] Responded to incoming offer prompt");
        self.incoming_prompt = None;
        let orch = self.orchestrator.clone();
        self.rt.spawn(async move {
            let _ = orch.respond_incoming_transfer(offer_id, accept).await;
        });
        cx.notify();
    }

    pub fn trigger_mock_incoming(&mut self, cx: &mut Context<Self>) {
        info!("[UI] Triggered mock incoming transfer");
        if let Err(err) = self.orchestrator.trigger_mock_incoming() {
            warn!(error = %err, "[UI] trigger_mock_incoming failed");
            self.toast = Some(format!("触发模拟接收失败: {err}"));
            cx.notify();
        }
    }

    /// Apply the console's MiShare v2 switches as runtime overrides (no restart required).
    pub fn apply_mishare_debug(&mut self, cx: &mut Context<Self>) {
        let channel = self.debug_channel_input.read(cx).value().trim().to_owned();
        let channel = if channel.is_empty() {
            "0".to_owned()
        } else {
            channel
        };
        let v2 = if self.debug_v2 { "1" } else { "0" };
        let ie = match self.debug_wfd_ie {
            1 => "p2p",
            2 => "xiaomi",
            3 => "both",
            _ => "none",
        };
        let radioopt = if self.debug_radioopt { "1" } else { "0" };
        let mode = match self.debug_wfd_mode {
            1 => "p2p-mac",
            2 => "p2p-mac-nego",
            3 => "legacy-default",
            _ => "legacy-custom",
        };
        let entries: [(&'static str, Option<String>); 5] = [
            ("ZENSHARE_MISHARE_V2", Some(v2.to_owned())),
            ("ZENSHARE_MISHARE_CHANNEL", Some(channel.clone())),
            ("ZENSHARE_WFD_IE", Some(ie.to_owned())),
            ("ZENSHARE_WFD_RADIOOPT", Some(radioopt.to_owned())),
            ("ZENSHARE_WFD_MODE", Some(mode.to_owned())),
        ];
        match zenshare_mta::runtime_env::apply(&entries) {
            Ok(()) => {
                let detail =
                    format!("v2={v2} channel={channel} ie={ie} radioopt={radioopt} mode={mode}");
                let _ = zenshare_core::logging::write_breakpoint("MISHARE_DEBUG_APPLY", &detail);
                info!(detail = %detail, "[UI] Applied MiShare debug overrides");
                self.debug_preset = 6;
                self.toast = Some(format!("调试参数已应用：{detail}"));
            }
            Err(err) => {
                warn!(error = %err, "[UI] Failed applying MiShare debug overrides");
                self.toast = Some(format!("应用调试参数失败: {err}"));
            }
        }
        cx.notify();
    }

    /// Apply the next isolated diagnostic preset (1..5) and mirror it into the panel switches.
    ///
    /// Tiers: 1 = safe baseline, 2 = Xiaomi IE, 3 = P2P IE, 4 = RadioOpt, 5 = all combined.
    pub fn debug_next_preset(&mut self, cx: &mut Context<Self>) {
        let next = if self.debug_preset >= 5 {
            1
        } else {
            self.debug_preset + 1
        };
        let ie = match next {
            2 => "xiaomi",
            3 => "p2p",
            5 => "both",
            _ => "none",
        };
        let radioopt = matches!(next, 4 | 5);
        let radioopt_value = if radioopt { "1" } else { "0" };
        // Tier 1 is the usable v1 baseline. Tiers 2..5 keep v2 enabled for diagnostics only.
        let v2 = next > 1;
        let v2_value = if v2 { "1" } else { "0" };
        let entries: [(&'static str, Option<String>); 5] = [
            ("ZENSHARE_MISHARE_V2", Some(v2_value.to_owned())),
            ("ZENSHARE_MISHARE_CHANNEL", Some("0".to_owned())),
            ("ZENSHARE_WFD_IE", Some(ie.to_owned())),
            ("ZENSHARE_WFD_RADIOOPT", Some(radioopt_value.to_owned())),
            ("ZENSHARE_WFD_MODE", Some("legacy-custom".to_owned())),
        ];
        match zenshare_mta::runtime_env::apply(&entries) {
            Ok(()) => {
                self.debug_preset = next;
                self.debug_v2 = v2;
                self.debug_wfd_ie = match ie {
                    "xiaomi" => 2,
                    "p2p" => 1,
                    "both" => 3,
                    _ => 0,
                };
                self.debug_radioopt = radioopt;
                self.debug_wfd_mode = 0;
                let detail = format!(
                    "tier={next}/5 v2={v2_value} channel=0 ie={ie} radioopt={radioopt_value} mode=legacy-custom"
                );
                let _ = zenshare_core::logging::write_breakpoint("PRESET_APPLY", &detail);
                info!(detail = %detail, "[UI] Applied MiShare diagnostic preset");
                self.toast = Some(if v2 {
                    format!("已应用档位 {next}/5：v2 实验 / {ie} / RadioOpt={radioopt_value}")
                } else {
                    "已应用档位 1/5：v1 可用基线（推荐发送方式）".to_owned()
                });
            }
            Err(err) => {
                warn!(error = %err, "[UI] Failed applying MiShare diagnostic preset");
                self.toast = Some(format!("应用档位失败: {err}"));
            }
        }
        cx.notify();
    }

    /// Drop all runtime overrides so subsequent transfers use plain environment values.
    pub fn reset_mishare_debug(&mut self, cx: &mut Context<Self>) {
        match zenshare_mta::runtime_env::clear() {
            Ok(removed) => {
                let _ = zenshare_core::logging::write_breakpoint(
                    "MISHARE_DEBUG_RESET",
                    &format!("removed={removed}"),
                );
                info!(removed, "[UI] Cleared MiShare debug overrides");
                self.debug_preset = 0;
                self.toast = Some(format!("已清除 {removed} 项调试覆盖，回到环境变量/默认值"));
            }
            Err(err) => {
                self.toast = Some(format!("清除调试参数失败: {err}"));
            }
        }
        cx.notify();
    }

    /// Enable trace logging for this process only, without persisting the config file.
    pub fn debug_set_trace(&mut self, enabled: bool, cx: &mut Context<Self>) {
        let level = if enabled {
            LogLevel::Trace
        } else {
            self.config.log_level
        };
        zenshare_core::logging::apply_level(level);
        let label = level.as_str();
        let _ = zenshare_core::logging::write_breakpoint(
            "TRACE_TOGGLE",
            &format!("enabled={enabled} level={label}"),
        );
        info!(level = label, "[UI] Toggled temporary trace logging");
        self.toast = Some(format!("日志级别已切换为 {label}（仅本次运行）"));
        cx.notify();
    }

    /// Run a bounded discovery window with explicit log breakpoints at both ends.
    pub fn debug_scan(&mut self, secs: u64, cx: &mut Context<Self>) {
        if self.debug_scan_busy {
            return;
        }
        self.debug_scan_busy = true;
        let _ = zenshare_core::logging::write_breakpoint("SCAN_START", &format!("secs={secs}"));
        let orch = self.orchestrator.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        // `set_scanning` reaches `tokio::task::spawn_blocking` via radio probing, so this work
        // MUST run on the Tokio runtime. GPUI's executor has no Tokio reactor and would panic.
        drop(self.rt.spawn(async move {
            orch.set_scanning(true).await;
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            orch.set_scanning(false).await;
            let _ = zenshare_core::logging::write_breakpoint("SCAN_STOP", &format!("secs={secs}"));
            let _ = done_tx.send(());
        }));
        cx.spawn(async move |this, app| {
            let _ = done_rx.await;
            let _ = this.update(app, |view, cx| {
                view.debug_scan_busy = false;
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Append a user-labelled checkpoint to the log file even at `info` level.
    pub fn debug_write_marker(&mut self, cx: &mut Context<Self>) {
        let note = self.debug_marker_input.read(cx).value().trim().to_owned();
        let note = if note.is_empty() {
            "manual checkpoint".to_owned()
        } else {
            note
        };
        match zenshare_core::logging::write_breakpoint("MANUAL", &note) {
            Ok(()) => {
                self.toast = Some(format!("已写入断点：{note}"));
            }
            Err(err) => {
                self.toast = Some(format!("写入断点失败: {err}"));
            }
        }
        cx.notify();
    }

    /// Send a generated tiny probe file to a discovered MiShare peer using current debug switches.
    pub fn debug_send_test(&mut self, peer_key: String, cx: &mut Context<Self>) {
        if self.active_transfer.is_some() {
            self.toast = Some("已有传输进行中，请等待结束后再测试".to_owned());
            cx.notify();
            return;
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let path = std::env::temp_dir().join(format!("zenshare-mishare-debug-{stamp}.txt"));
        let content = format!("ZenShare MiShare debug probe {stamp}\n");
        match std::fs::write(&path, content) {
            Ok(()) => {
                let _ = zenshare_core::logging::write_breakpoint(
                    "DEBUG_SEND",
                    &format!("peer={peer_key} file={}", path.display()),
                );
                self.dispatch_send_now(peer_key, vec![path], cx);
            }
            Err(err) => {
                self.toast = Some(format!("生成测试文件失败: {err}"));
                cx.notify();
            }
        }
    }

    /// Refresh the inline log tail shown in the debug console.
    pub fn debug_refresh_log(&mut self, cx: &mut Context<Self>) {
        let path = zenshare_core::logging::active_log_path()
            .unwrap_or_else(|| self.config.effective_log_dir().join("zenshare.log"));
        match zenshare_core::logging::read_log_tail(&path, 160) {
            Ok(tail) => {
                self.debug_log_tail = tail;
                let _ = zenshare_core::logging::write_breakpoint(
                    "LOG_TAIL_READ",
                    &format!("path={} lines=160", path.display()),
                );
            }
            Err(err) => {
                self.toast = Some(format!("读取日志失败: {err}"));
            }
        }
        cx.notify();
    }

    /// Reveal the active log file in Explorer instead of only opening its directory.
    pub fn debug_open_log_file(&mut self, cx: &mut Context<Self>) {
        let path = zenshare_core::logging::active_log_path()
            .unwrap_or_else(|| self.config.effective_log_dir().join("zenshare.log"));
        #[cfg(target_os = "windows")]
        let res = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path.display()))
            .spawn();
        #[cfg(not(target_os = "windows"))]
        let res: std::io::Result<std::process::Child> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "revealing a log file is only implemented on Windows",
        ));
        if let Err(err) = res {
            self.toast = Some(format!("打开日志文件失败: {err}"));
            cx.notify();
        }
    }

    pub fn open_dir_in_explorer(
        &mut self,
        dir: &std::path::Path,
        label: &str,
        cx: &mut Context<Self>,
    ) {
        if let Err(err) = std::fs::create_dir_all(dir) {
            warn!(dir = %dir.display(), label, error = %err, "[UI] Failed creating directory");
            self.toast = Some(format!("创建{label}目录失败: {err}"));
            cx.notify();
            return;
        }
        #[cfg(target_os = "windows")]
        let res = std::process::Command::new("explorer.exe").arg(dir).spawn();
        #[cfg(not(target_os = "windows"))]
        let res: std::io::Result<std::process::Child> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "open_dir_in_explorer only implemented on Windows",
        ));
        if let Err(err) = res {
            warn!(dir = %dir.display(), label, error = %err, "[UI] Failed opening directory in Explorer");
            self.toast = Some(format!("打开{label}目录失败: {err}"));
            cx.notify();
        }
    }

    pub fn open_save_dir(&mut self, cx: &mut Context<Self>) {
        let dir = self.config.effective_save_dir();
        self.open_dir_in_explorer(&dir, "接收保存", cx);
    }

    pub fn pick_save_dir(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择接收文件保存目录".into()),
        });
        cx.spawn(async move |this, app| {
            if let Ok(Ok(Some(picked))) = receiver.await
                && let Some(dir) = picked.into_iter().next()
            {
                info!(save_dir = %dir.display(), "[UI] Picked new save directory");
                let _ = this.update(app, |view, cx| {
                    view.update_config(|cfg| cfg.save_dir = Some(dir), true, cx);
                });
            }
        })
        .detach();
    }

    pub fn toggle_pin_peer(
        &mut self,
        peer_key: String,
        alias: Option<String>,
        pinned: bool,
        cx: &mut Context<Self>,
    ) {
        let orch = self.orchestrator.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.rt.spawn(async move {
            let res = orch.update_remembered_device(peer_key, alias, pinned).await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, app| {
            if let Ok(Err(err)) = rx.await {
                let _ = this.update(app, |view, cx| {
                    view.toast = Some(err.to_string());
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    pub fn forget_peer(&mut self, peer_key: String, cx: &mut Context<Self>) {
        let orch = self.orchestrator.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.rt.spawn(async move {
            let res = orch.forget_device(peer_key).await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, app| {
            if let Ok(Err(err)) = rx.await {
                let _ = this.update(app, |view, cx| {
                    view.toast = Some(err.to_string());
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    pub fn set_appearance(
        &mut self,
        next: Appearance,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        Theme::apply_appearance(next, Some(window), cx);
        self.update_config(|cfg| cfg.appearance = next, false, cx);
    }

    pub fn open_log_dir(&mut self, cx: &mut Context<Self>) {
        let dir = zenshare_core::logging::active_log_dir()
            .unwrap_or_else(|| self.config.effective_log_dir());
        info!(dir = %dir.display(), "[UI] Opening log directory");
        self.open_dir_in_explorer(&dir, "日志", cx);
    }

    pub fn pick_log_dir(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择日志文件保存目录".into()),
        });
        cx.spawn(async move |this, app| {
            if let Ok(Ok(Some(picked))) = receiver.await
                && let Some(dir) = picked.into_iter().next()
            {
                let _ = this.update(app, |view, cx| {
                    view.set_log_dir(Some(dir), cx);
                });
            }
        })
        .detach();
    }

    pub fn reset_log_dir(&mut self, cx: &mut Context<Self>) {
        self.set_log_dir(None, cx);
    }

    pub fn set_log_dir(&mut self, next_dir: Option<PathBuf>, cx: &mut Context<Self>) {
        if zenshare_core::paths::log_dir_env_override().is_some() {
            warn!("[UI] Ignored log_dir change because ZENSHARE_LOG_DIR is set");
            self.toast =
                Some("当前受环境变量 ZENSHARE_LOG_DIR 指定，无法在设置中更改目录".to_owned());
            cx.notify();
            return;
        }
        let target_dir = zenshare_core::paths::effective_log_dir(next_dir.as_deref());
        match zenshare_core::logging::switch_log_dir(&target_dir) {
            Ok(new_path) => {
                self.update_config(|cfg| cfg.log_dir = next_dir, false, cx);
                self.toast = Some(format!("日志已切换并立即写入：{}", new_path.display()));
                cx.notify();
            }
            Err(err) => {
                warn!(dir = %target_dir.display(), error = %err, "[UI] Failed switching log directory");
                self.toast = Some(format!("切换日志目录失败: {err}"));
                cx.notify();
            }
        }
    }

    pub fn update_config(
        &mut self,
        mutate: impl FnOnce(&mut Config),
        notify_toast: bool,
        cx: &mut Context<Self>,
    ) {
        let prev_autostart = self.config.launch_at_login;
        let prev_log_level = self.config.log_level;
        mutate(&mut self.config);
        let updated = self.config.clone();

        if updated.log_level != prev_log_level {
            zenshare_core::logging::apply_level(updated.log_level);
        }

        #[cfg(target_os = "windows")]
        if !self.demo && updated.launch_at_login != prev_autostart {
            crate::autostart_windows::reconcile(updated.launch_at_login);
        }
        #[cfg(not(target_os = "windows"))]
        let _ = prev_autostart;

        let orch = self.orchestrator.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.rt.spawn(async move {
            let res = orch.apply_config(updated).await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, app| {
            if let Ok(res) = rx.await {
                let _ = this.update(app, |view, cx| {
                    match res {
                        Ok(()) => {
                            if notify_toast {
                                view.toast = Some("设置已保存".to_owned());
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "[UI] Failed saving config");
                            view.toast = Some(format!("保存配置失败: {err}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    pub fn toggle_classic_context_menu(&mut self, cx: &mut Context<Self>) {
        let installing = !self.context_menu.classic_menu_installed;
        let res = if self.context_menu.classic_menu_installed {
            context_menu::uninstall_classic_and_sendto()
        } else {
            context_menu::install_classic_and_sendto()
        };
        match res {
            Ok(st) => {
                info!(installing, "[UI] Updated classic context menu registration");
                self.context_menu = st;
                self.toast = Some(if self.context_menu.classic_menu_installed {
                    "已注册右键菜单与「发送到」快捷方式".to_owned()
                } else {
                    "已卸载右键菜单与「发送到」快捷方式".to_owned()
                });
            }
            Err(err) => {
                warn!(installing, error = %err, "[UI] Classic context menu toggle failed");
                self.toast = Some(format!("右键菜单操作失败: {err}"));
            }
        }
        cx.notify();
    }

    pub fn toggle_win11_context_menu(&mut self, cx: &mut Context<Self>) {
        if self.win11_menu_busy {
            return;
        }
        let currently_registered = self.context_menu.win11_sparse_registered;
        info!(
            unregister = currently_registered,
            "[UI] Toggling Win11 sparse context menu"
        );
        self.win11_menu_busy = true;
        self.toast = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let res = if currently_registered {
                context_menu::uninstall_win11_sparse()
            } else {
                context_menu::install_win11_sparse()
            };
            let _ = tx.send(res);
        });

        cx.spawn(async move |this, app| {
            let res = rx.await;
            let _ = this.update(app, |view, cx| {
                view.win11_menu_busy = false;
                match res {
                    Ok(Ok(st)) => {
                        info!(
                            registered = st.win11_sparse_registered,
                            "[UI] Updated Win11 context menu"
                        );
                        view.context_menu = st;
                        view.toast = Some(if view.context_menu.win11_sparse_registered {
                            "已注册 Windows 11 原生一级右键菜单".to_owned()
                        } else {
                            "已卸载 Windows 11 原生一级右键菜单".to_owned()
                        });
                    }
                    Ok(Err(err)) => {
                        warn!(error = %err, "[UI] Win11 context menu toggle failed");
                        view.context_menu = context_menu::query_status();
                        view.toast = Some(format!("Win11 右键菜单操作失败: {err}"));
                    }
                    Err(_) => {
                        warn!("[UI] Win11 context menu task aborted unexpectedly");
                        view.context_menu = context_menu::query_status();
                        view.toast = Some("Win11 右键菜单后台任务意外中止".to_owned());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn request_firewall_permission(&mut self, force_reapply: bool, cx: &mut Context<Self>) {
        if self.firewall_busy {
            return;
        }
        info!(
            force_reapply,
            "[UI] Requested Windows Firewall inbound allow"
        );
        self.firewall_busy = true;
        self.toast = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let res = context_menu::request_firewall_allow(force_reapply);
            let _ = tx.send(res);
        });

        cx.spawn(async move |this, app| {
            let res = rx.await;
            let _ = this.update(app, |view, cx| {
                view.firewall_busy = false;
                view.firewall_allowed = context_menu::query_firewall_allowed();
                match res {
                    Ok(Ok(FirewallRequestOutcome::Granted)) => {
                        info!("[UI] Windows Firewall inbound allow granted");
                        view.toast = Some(
                            "已为当前路径添加 Windows 防火墙（专用 + 公用网络）入站放行规则"
                                .to_owned(),
                        );
                    }
                    Ok(Ok(FirewallRequestOutcome::AlreadyAllowed)) => {
                        info!("[UI] Windows Firewall inbound rule already present");
                        view.toast =
                            Some("当前路径的 Windows 防火墙公用网络规则已处于放行状态".to_owned());
                    }
                    Ok(Ok(FirewallRequestOutcome::CancelledByUser)) => {
                        warn!("[UI] User cancelled firewall UAC prompt");
                        view.toast =
                            Some("已取消管理员权限授权（UAC），未修改防火墙规则".to_owned());
                    }
                    Ok(Err(err)) => {
                        warn!(error = %err, "[UI] Firewall allow failed");
                        view.toast = Some(format!("申请防火墙放行失败: {err}"));
                    }
                    Err(_) => {
                        warn!("[UI] Firewall task aborted unexpectedly");
                        view.toast = Some("防火墙配置后台任务意外中止".to_owned());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for ZenShareRoot {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let scanning = matches!(self.status.scan, ScanHealth::Scanning);
        let tab_index = self.active_tab as usize;

        let mut root = div()
            .id("zenshare-root")
            .size_full()
            .bg(Theme::bg_base(cx))
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(self.render_header(scanning, cx))
            .child(
                div().px(px(16.0)).pb(px(10.0)).child(
                    TabBar::new("main-nav-tabs")
                        .segmented()
                        .w_full()
                        .selected_index(tab_index)
                        .on_click(cx.listener(|this, idx, _, cx| {
                            this.active_tab = match *idx {
                                1 => NavTab::History,
                                2 => {
                                    this.context_menu = context_menu::query_status();
                                    this.firewall_allowed = context_menu::query_firewall_allowed();
                                    NavTab::Settings
                                }
                                3 => NavTab::Console,
                                _ => NavTab::Devices,
                            };
                            cx.notify();
                        }))
                        .child(Tab::new().label("设备"))
                        .child(Tab::new().label("记录"))
                        .child(Tab::new().label("设置"))
                        .child(Tab::new().label("控制台")),
                ),
            );

        if let Some(prompt) = &self.incoming_prompt {
            root = root.child(Self::render_incoming_prompt_card(prompt, cx));
        }

        if let Some(banner) = self.pending_banner() {
            root = root.child(Self::render_pending_banner(banner, cx));
        }

        if let Some(active) = &self.active_transfer {
            root = root.child(Self::render_active_transfer(
                active,
                self.hotspot_qr.as_ref(),
                self.firewall_allowed,
                cx,
            ));
        }

        if let Some(toast) = &self.toast {
            root = root.child(
                div()
                    .mx(px(16.0))
                    .mb(px(8.0))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded_lg()
                    .bg(Theme::bg_subtle(cx))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .text_xs()
                            .text_color(Theme::text_primary(cx))
                            .child(toast.clone()),
                    )
                    .child(
                        Button::new("dismiss-toast")
                            .ghost()
                            .compact()
                            .child(
                                Icon::new(IconName::Close)
                                    .size(px(12.0))
                                    .text_color(Theme::text_muted(cx)),
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toast = None;
                                cx.notify();
                            })),
                    ),
            );
        }

        let body: AnyElement = match self.active_tab {
            NavTab::Devices => devices_view::render(self, window, cx).into_any_element(),
            NavTab::History => history_view::render(self, cx).into_any_element(),
            NavTab::Settings => settings_view::render(self, window, cx).into_any_element(),
            NavTab::Console => console_view::render(self, window, cx).into_any_element(),
        };

        root.child(body)
    }
}

impl ZenShareRoot {
    fn render_header(&self, scanning: bool, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(16.0))
            .pt(px(14.0))
            .pb(px(10.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .min_w_0()
                    .child(img("app-icon.png").size(px(28.0)).rounded(px(7.0)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(Theme::text_primary(cx))
                                            .child("ZenShare"),
                                    )
                                    .when(self.status.is_mock(), |el| {
                                        el.child(
                                            div()
                                                .px(px(6.0))
                                                .py(px(1.0))
                                                .rounded_full()
                                                .bg(Theme::warning())
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(0x00ff_ffff))
                                                .child("演示"),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(Theme::text_muted(cx))
                                    .child("互传联盟 · 高速无线传输"),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        Button::new("btn-pick-files")
                            .outline()
                            .small()
                            .label("选文件")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pick_local_files(cx);
                            })),
                    )
                    .child(
                        Button::new("btn-toggle-scan")
                            .secondary()
                            .small()
                            .label(if scanning { "暂停扫描" } else { "扫描" })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_scanning(cx);
                            })),
                    ),
            )
    }

    fn render_pending_banner(
        banner: PendingBannerState<'_>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let desc = if banner.file_count > 1 {
            format!(
                "{} 等 {} 个文件 ({}) · 点击下方设备一键发送",
                banner.primary_name,
                banner.file_count,
                format_bytes(banner.total_bytes)
            )
        } else {
            format!(
                "{} ({}) · 点击下方设备一键发送",
                banner.primary_name,
                format_bytes(banner.total_bytes)
            )
        };
        div()
            .mx(px(16.0))
            .mb(px(10.0))
            .p(px(12.0))
            .rounded_xl()
            .bg(Theme::bg_card(cx))
            .border_1()
            .border_color(Theme::primary(cx))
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
                            .size(px(18.0))
                            .text_color(Theme::primary(cx)),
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
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Theme::primary(cx))
                                    .child("待发送文件"),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(Theme::text_primary(cx))
                                    .child(desc),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .flex_shrink_0()
                    .child(
                        Button::new("btn-clear-pending")
                            .ghost()
                            .small()
                            .label("清空")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_pending_files(cx);
                            })),
                    ),
            )
    }

    fn render_incoming_prompt_card(
        prompt: &IncomingTransferPrompt,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let offer_id = prompt.id;
        let desc = if let Some(text) = &prompt.text_preview {
            format!("文本分享：{text}")
        } else if prompt.file_count > 1 {
            format!(
                "{} 等 {} 个文件 ({})",
                prompt.file_name,
                prompt.file_count,
                format_bytes(prompt.total_bytes)
            )
        } else {
            format!(
                "{} ({})",
                prompt.file_name,
                format_bytes(prompt.total_bytes)
            )
        };

        div()
            .mx(px(16.0))
            .mb(px(10.0))
            .p(px(12.0))
            .rounded_xl()
            .bg(Theme::bg_card(cx))
            .border_1()
            .border_color(Theme::primary(cx))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        Icon::new(IconName::Smartphone)
                            .size(px(18.0))
                            .text_color(Theme::primary(cx)),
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
                                    .truncate()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Theme::text_primary(cx))
                                    .child(format!("{} 想要发送文件", prompt.sender_name)),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(Theme::text_muted(cx))
                                    .child(desc),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(
                        Button::new("btn-reject-incoming")
                            .outline()
                            .small()
                            .label("拒绝")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.respond_incoming(offer_id, false, cx);
                            })),
                    )
                    .child(
                        Button::new("btn-accept-incoming")
                            .primary()
                            .small()
                            .label("接收")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.respond_incoming(offer_id, true, cx);
                            })),
                    ),
            )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "active transfer card combines progress, actions and the v1 hotspot QR"
    )]
    fn render_active_transfer(
        active: &ActiveTransfer,
        hotspot_qr: Option<&HotspotQr>,
        firewall_allowed: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        #[expect(
            clippy::cast_precision_loss,
            reason = "progress bar percentage only displays 0..100 float fill"
        )]
        let pct = if active.total_bytes > 0 {
            ((active.bytes_sent as f32 / active.total_bytes as f32) * 100.0).clamp(0.0, 100.0)
        } else if active.phase == TransferPhase::Completed {
            100.0
        } else {
            0.0
        };
        let speed_text = if active.speed_bps > 0 {
            format!(" · {}/s", format_bytes(active.speed_bps))
        } else {
            String::new()
        };
        let detail = format!(
            "{} · {} / {}{}",
            phase_label_for_direction(&active.phase, active.direction),
            format_bytes(active.bytes_sent),
            format_bytes(active.total_bytes),
            speed_text
        );
        let transfer_id = active.id;
        let is_terminal = active.phase.is_terminal();
        let heading = match active.direction {
            TransferDirection::Send => format!("发送至 {}", active.peer_name),
            TransferDirection::Receive => format!("接收自 {}", active.peer_name),
        };
        let completed_save_dir = if active.direction == TransferDirection::Receive
            && active.phase == TransferPhase::Completed
        {
            active.save_dir.clone()
        } else {
            None
        };

        div()
            .mx(px(16.0))
            .mb(px(10.0))
            .p(px(12.0))
            .rounded_xl()
            .bg(Theme::bg_card(cx))
            .border_1()
            .border_color(Theme::border_card(cx))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .truncate()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Theme::text_primary(cx))
                                    .child(heading),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(Theme::text_muted(cx))
                                    .child(detail),
                            ),
                    )
                    .when(!is_terminal, |el| {
                        el.child(
                            Button::new("btn-cancel-transfer")
                                .outline()
                                .small()
                                .label("取消")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.cancel_active_transfer(transfer_id, cx);
                                })),
                        )
                    })
                    .when_some(completed_save_dir, |el, dir| {
                        el.child(
                            Button::new("btn-open-received-dir")
                                .outline()
                                .small()
                                .label("打开目录")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.open_dir_in_explorer(&dir, "接收保存", cx);
                                })),
                        )
                    }),
            )
            .when(hotspot_qr_phase(&active.phase), |el| {
                el.when_some(hotspot_qr, |el, qr| {
                    el.child(hotspot_qr_panel(qr, firewall_allowed, cx))
                })
            })
            .child(Progress::new("active-transfer-progress").value(pct))
    }
}

/// Keep the QR visible after BLE acceptance too: a phone that accepted but failed
/// to auto-join is exactly the case where a manual scan rescues the transfer.
fn hotspot_qr_phase(phase: &TransferPhase) -> bool {
    matches!(
        phase,
        TransferPhase::WaitingPeerAccept | TransferPhase::WaitingPeerConnect
    )
}

fn hotspot_qr_panel(
    qr: &HotspotQr,
    firewall_allowed: bool,
    cx: &mut Context<ZenShareRoot>,
) -> impl IntoElement {
    let copy_text = format!(
        "{}: {}\n{}: {}",
        crate::i18n::translate("hotspot.ssid"),
        qr.ssid,
        crate::i18n::translate("hotspot.password"),
        qr.psk
    );
    div()
        .flex()
        .items_start()
        .gap(px(10.0))
        .child(
            img(qr.svg_path.clone())
                .size(px(160.0))
                .flex_shrink_0()
                .rounded(px(8.0)),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.0))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Theme::text_primary(cx))
                        .child(crate::i18n::translate("hotspot.qr_title")),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(format!(
                            "{}: {}",
                            crate::i18n::translate("hotspot.ssid"),
                            qr.ssid
                        )),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(format!(
                            "{}: {}",
                            crate::i18n::translate("hotspot.password"),
                            qr.psk
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(crate::i18n::translate("hotspot.hint_keep")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child(crate::i18n::translate("hotspot.hint_accept")),
                )
                .when(!firewall_allowed, |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(Theme::text_muted(cx))
                            .child(crate::i18n::translate("hotspot.firewall_hint")),
                    )
                })
                .child(
                    Button::new("btn-copy-hotspot")
                        .outline()
                        .small()
                        .label(crate::i18n::translate("hotspot.copy"))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(gpui_kit::ClipboardItem::new_string(
                                copy_text.clone(),
                            ));
                            this.toast = Some(crate::i18n::translate("hotspot.copied"));
                            cx.notify();
                        })),
                ),
        )
}

fn sole_online_xiaomi_peer_key(peers: &[PeerRecord]) -> Option<String> {
    let mut online = peers.iter().filter(|p| p.presence == PeerPresence::Online);
    let first = online.next()?;
    if online.next().is_some() || first.brand != OemBrand::Xiaomi {
        return None;
    }
    Some(first.key.clone())
}

#[cfg(test)]
mod tests {
    use super::{hotspot_qr_phase, sole_online_xiaomi_peer_key};
    use zenshare_core::model::PeerRecord;
    use zenshare_mta::{OemBrand, PeerPresence, ProtocolKind, TransferPhase};

    fn sample_peer(key: &str, brand: OemBrand, presence: PeerPresence) -> PeerRecord {
        PeerRecord {
            key: key.to_owned(),
            name: "Phone".to_owned(),
            alias: None,
            brand,
            brand_id: None,
            protocol: ProtocolKind::Mta,
            lan_address: None,
            presence,
            supports_5ghz: true,
            rssi: None,
            pinned: false,
            remembered: false,
            last_seen_unix: 0,
            last_transfer_unix: None,
            transfer_count: 0,
        }
    }

    #[test]
    fn hotspot_qr_is_visible_while_the_phone_joins() {
        assert!(hotspot_qr_phase(&TransferPhase::WaitingPeerAccept));
        assert!(hotspot_qr_phase(&TransferPhase::WaitingPeerConnect));
        assert!(!hotspot_qr_phase(&TransferPhase::Transferring));
        assert!(!hotspot_qr_phase(&TransferPhase::Completed));
    }

    #[test]
    fn sole_online_xiaomi_peer_only_matches_unique_online_xiaomi() {
        let mi_online = sample_peer("mishare:1", OemBrand::Xiaomi, PeerPresence::Online);
        let oppo_offline = sample_peer("oshare:2", OemBrand::Oppo, PeerPresence::Offline);
        let oppo_online = sample_peer("oshare:3", OemBrand::Oppo, PeerPresence::Online);

        assert_eq!(
            sole_online_xiaomi_peer_key(&[mi_online.clone(), oppo_offline]),
            Some("mishare:1".to_owned())
        );
        assert_eq!(
            sole_online_xiaomi_peer_key(&[mi_online, oppo_online.clone()]),
            None
        );
        assert_eq!(sole_online_xiaomi_peer_key(&[oppo_online]), None);
    }
}
