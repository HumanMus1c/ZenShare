//! Root GPUI view: header, pending quick-send banner, active transfer progress, and tabs.

use std::path::PathBuf;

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
use zenshare_core::config::{Appearance, Config, ConfigFile};
use zenshare_core::context_menu::{self, ContextMenuStatus};
use zenshare_core::device_source::DeviceSource;
use zenshare_core::history::TransferRecord;
use zenshare_ipc::{
    ActiveTransfer, AgentStatus, PROTOCOL_VERSION, PeerRecord, PendingSendIntent, RadioStatus,
    ScanHealth,
};
use zenshare_ui::{format_bytes, phase_label};

use crate::ipc_client::{GuiUpdate, Handle as IpcHandle, UiCommand};
use crate::theme::Theme;
use crate::views::{devices_view, history_view, settings_view};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Devices = 0,
    History = 1,
    Settings = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStatus {
    Connecting,
    Connected,
    Reconnecting,
    Unreachable,
    OutdatedGui,
}

#[derive(Clone, Copy)]
pub struct PendingBannerState<'a> {
    pub primary_name: &'a str,
    pub file_count: usize,
    pub total_bytes: u64,
}

pub struct ZenShareRoot {
    pub active_tab: NavTab,
    pub link_status: LinkStatus,
    pub status: AgentStatus,
    pub peers: Vec<PeerRecord>,
    pub pending_intent: Option<PendingSendIntent>,
    pub local_selected_files: Vec<PathBuf>,
    pub local_selected_bytes: u64,
    pub active_transfer: Option<ActiveTransfer>,
    pub history: Vec<TransferRecord>,
    pub config: Config,
    pub config_file: Option<ConfigFile>,
    pub context_menu: ContextMenuStatus,
    pub win11_menu_busy: bool,
    pub toast: Option<String>,
    pub device_name_input: Entity<InputState>,
    #[expect(dead_code, reason = "subscription must remain alive for view lifetime")]
    device_name_sub: Subscription,
    #[expect(dead_code, reason = "subscription keeps OS appearance tracking alive")]
    appearance_sub: Subscription,
    ipc_tx: tokio::sync::mpsc::UnboundedSender<UiCommand>,
}

impl ZenShareRoot {
    pub fn new(
        initial_config: Config,
        config_file: Option<ConfigFile>,
        source: DeviceSource,
        quick_send: bool,
        ipc: IpcHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let IpcHandle {
            mut updates,
            commands,
        } = ipc;

        let device_name_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(initial_config.device_name.clone())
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

        let initial_version = if source.is_mock() {
            format!("{}-mock", env!("CARGO_PKG_VERSION"))
        } else {
            env!("CARGO_PKG_VERSION").to_owned()
        };

        let root = Self {
            active_tab: NavTab::Devices,
            link_status: LinkStatus::Connecting,
            status: AgentStatus {
                protocol_version: PROTOCOL_VERSION,
                agent_version: initial_version,
                scan: ScanHealth::Idle,
                radio: RadioStatus::default(),
                launch_at_login: initial_config.launch_at_login,
                show_in_tray: initial_config.show_in_tray,
            },
            peers: Vec::new(),
            pending_intent: None,
            local_selected_files: Vec::new(),
            local_selected_bytes: 0,
            active_transfer: None,
            history: Vec::new(),
            config: initial_config,
            config_file,
            context_menu: context_menu::query_status(),
            win11_menu_busy: false,
            toast: if quick_send {
                Some("请选择目标设备一键发送".to_owned())
            } else {
                None
            },
            device_name_input,
            device_name_sub,
            appearance_sub,
            ipc_tx: commands,
        };

        cx.spawn(async move |this, app| {
            while let Some(update) = updates.recv().await {
                if this
                    .update(app, |view, cx| {
                        view.apply_update(update, cx);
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

    fn apply_update(&mut self, update: GuiUpdate, cx: &mut Context<Self>) {
        match update {
            GuiUpdate::Snapshot(snap) => {
                let prev_appearance = self.config.appearance;
                self.link_status = LinkStatus::Connected;
                self.status = snap.status;
                self.peers = snap.peers;
                self.pending_intent = snap.pending_intent;
                self.active_transfer = snap.active_transfer;
                self.history = snap.history;
                self.config = snap.config;
                if self.config.appearance != prev_appearance {
                    Theme::apply_appearance(self.config.appearance, None, cx);
                }
                if self.pending_intent.is_some() {
                    self.active_tab = NavTab::Devices;
                }
            }
            GuiUpdate::Connecting => {
                self.link_status = LinkStatus::Connecting;
            }
            GuiUpdate::Reconnecting => {
                self.link_status = LinkStatus::Reconnecting;
            }
            GuiUpdate::Unreachable => {
                self.link_status = LinkStatus::Unreachable;
            }
            GuiUpdate::OutdatedGui => {
                self.link_status = LinkStatus::OutdatedGui;
            }
            GuiUpdate::CommandError(msg) | GuiUpdate::InfoToast(msg) => {
                self.toast = Some(msg);
            }
        }
        let _ = cx;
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

    pub fn pick_local_files(cx: &mut Context<Self>) {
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
                let _ = this.update(app, |view, cx| {
                    view.local_selected_files = picked;
                    view.local_selected_bytes = total;
                    view.active_tab = NavTab::Devices;
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn clear_pending_files(&mut self, cx: &mut Context<Self>) {
        self.local_selected_files.clear();
        self.local_selected_bytes = 0;
        if self.pending_intent.is_some() {
            let _ = self.ipc_tx.send(UiCommand::ClearIntent);
            self.pending_intent = None;
        }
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
            self.local_selected_bytes = 0;
            self.toast = None;
            let _ = self.ipc_tx.send(UiCommand::SendFiles {
                peer_key,
                paths: files,
            });
            cx.notify();
            return;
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
                let _ = this.update(app, |view, cx| {
                    view.local_selected_bytes = 0;
                    view.toast = None;
                    let _ = view.ipc_tx.send(UiCommand::SendFiles {
                        peer_key,
                        paths: picked,
                    });
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn cancel_active_transfer(&mut self, transfer_id: u64, cx: &mut Context<Self>) {
        let _ = self.ipc_tx.send(UiCommand::CancelTransfer(transfer_id));
        cx.notify();
    }

    pub fn toggle_scanning(&mut self, cx: &mut Context<Self>) {
        let next = !matches!(self.status.scan, ScanHealth::Scanning);
        let _ = self.ipc_tx.send(UiCommand::SetScanning(next));
        cx.notify();
    }

    pub fn toggle_pin_peer(
        &mut self,
        peer_key: String,
        alias: Option<String>,
        pinned: bool,
        cx: &mut Context<Self>,
    ) {
        let _ = self.ipc_tx.send(UiCommand::UpdateRememberedDevice {
            peer_key,
            alias,
            pinned,
        });
        cx.notify();
    }

    pub fn forget_peer(&mut self, peer_key: String, cx: &mut Context<Self>) {
        let _ = self.ipc_tx.send(UiCommand::ForgetDevice(peer_key));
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

    pub fn update_config(
        &mut self,
        mutate: impl FnOnce(&mut Config),
        notify_toast: bool,
        cx: &mut Context<Self>,
    ) {
        mutate(&mut self.config);
        if let Some(file) = &self.config_file {
            match file.save(&self.config) {
                Ok(()) => {
                    let _ = self.ipc_tx.send(UiCommand::ReloadConfig);
                    if notify_toast {
                        self.toast = Some("设置已保存".to_owned());
                    }
                }
                Err(err) => {
                    self.toast = Some(format!("保存配置失败: {err}"));
                }
            }
        }
        cx.notify();
    }

    pub fn toggle_classic_context_menu(&mut self, cx: &mut Context<Self>) {
        let res = if self.context_menu.classic_menu_installed {
            context_menu::uninstall_classic_and_sendto()
        } else {
            context_menu::install_classic_and_sendto()
        };
        match res {
            Ok(st) => {
                self.context_menu = st;
                self.toast = Some(if self.context_menu.classic_menu_installed {
                    "已注册右键菜单与「发送到」快捷方式".to_owned()
                } else {
                    "已卸载右键菜单与「发送到」快捷方式".to_owned()
                });
            }
            Err(err) => {
                self.toast = Some(format!("右键菜单操作失败: {err}"));
            }
        }
        cx.notify();
    }

    pub fn refresh_context_menu_status(&mut self, cx: &mut Context<Self>) {
        self.context_menu = context_menu::query_status();
        cx.notify();
    }

    pub fn toggle_win11_context_menu(&mut self, cx: &mut Context<Self>) {
        if self.win11_menu_busy {
            return;
        }
        let currently_registered = self.context_menu.win11_sparse_registered;
        self.win11_menu_busy = true;
        self.toast = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let res = if currently_registered {
                context_menu::uninstall_win11_sparse()
            } else {
                context_menu::install_win11_sparse(zenshare_ui::APP_ICON_PNG)
            };
            let _ = tx.send(res);
        });

        cx.spawn(async move |this, app| {
            let res = rx.await;
            let _ = this.update(app, |view, cx| {
                view.win11_menu_busy = false;
                match res {
                    Ok(Ok(st)) => {
                        view.context_menu = st;
                        view.toast = Some(if view.context_menu.win11_sparse_registered {
                            "已注册 Windows 11 原生一级右键菜单".to_owned()
                        } else {
                            "已卸载 Windows 11 原生一级右键菜单".to_owned()
                        });
                    }
                    Ok(Err(err)) => {
                        view.context_menu = context_menu::query_status();
                        view.toast = Some(format!("Win11 右键菜单操作失败: {err}"));
                    }
                    Err(_) => {
                        view.context_menu = context_menu::query_status();
                        view.toast = Some("Win11 右键菜单后台任务意外中止".to_owned());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn retry_agent_connect(&mut self, cx: &mut Context<Self>) {
        let _ = self.ipc_tx.send(UiCommand::RetryConnect);
        cx.notify();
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
                                    NavTab::Settings
                                }
                                _ => NavTab::Devices,
                            };
                            cx.notify();
                        }))
                        .child(Tab::new().label("设备"))
                        .child(Tab::new().label("记录"))
                        .child(Tab::new().label("设置")),
                ),
            );

        if self.link_status != LinkStatus::Connected {
            root = root.child(self.render_link_banner(cx));
        }

        if let Some(banner) = self.pending_banner() {
            root = root.child(Self::render_pending_banner(banner, cx));
        }

        if let Some(active) = &self.active_transfer {
            root = root.child(Self::render_active_transfer(active, cx));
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
                            .on_click(cx.listener(|_this, _, _, cx| {
                                Self::pick_local_files(cx);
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

    fn render_link_banner(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (msg, show_retry) = match self.link_status {
            LinkStatus::Connecting => ("正在连接后台传输服务…", false),
            LinkStatus::Reconnecting => ("后台服务重连中…", false),
            LinkStatus::Unreachable => ("后台服务未响应，请检查或重试连接", true),
            LinkStatus::OutdatedGui => ("后台服务协议版本不匹配，请重启 ZenShare", true),
            LinkStatus::Connected => ("", false),
        };
        div()
            .mx(px(16.0))
            .mb(px(8.0))
            .p(px(10.0))
            .rounded_lg()
            .bg(Theme::bg_subtle(cx))
            .border_1()
            .border_color(Theme::warning())
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .text_xs()
                    .text_color(Theme::text_primary(cx))
                    .child(msg),
            )
            .when(show_retry, |el| {
                el.child(
                    Button::new("btn-retry-ipc")
                        .secondary()
                        .small()
                        .label("重试")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.retry_agent_connect(cx);
                        })),
                )
            })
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
                Button::new("btn-clear-pending")
                    .ghost()
                    .small()
                    .label("清空")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.clear_pending_files(cx);
                    })),
            )
    }

    fn render_active_transfer(active: &ActiveTransfer, cx: &mut Context<Self>) -> impl IntoElement {
        #[expect(
            clippy::cast_precision_loss,
            reason = "progress bar percentage only displays 0..100 float fill"
        )]
        let pct = if active.total_bytes > 0 {
            ((active.bytes_sent as f32 / active.total_bytes as f32) * 100.0).clamp(0.0, 100.0)
        } else if active.phase == zenshare_ipc::TransferPhase::Completed {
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
            phase_label(&active.phase),
            format_bytes(active.bytes_sent),
            format_bytes(active.total_bytes),
            speed_text
        );
        let transfer_id = active.id;
        let is_terminal = active.phase.is_terminal();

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
                                    .child(format!("发送至 {}", active.peer_name)),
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
                    }),
            )
            .child(Progress::new("active-transfer-progress").value(pct))
    }
}
