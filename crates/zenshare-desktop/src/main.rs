//! Single-process GPUI Kit desktop application and background tray host for ZenShare (`ZenShare.exe`).

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

rust_i18n::i18n!("locales", fallback = "en");

mod assets;
#[cfg(target_os = "windows")]
mod autostart_windows;
mod i18n;
mod theme;
#[cfg(target_os = "windows")]
mod tray_windows;
mod views;
mod wifi_qr;

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use gpui_kit::{
    App, AppContext as _, AsyncApp, Bounds, GraphicalEnvironment, QuitMode, TitlebarOptions,
    WeakEntity, WindowBounds, WindowOptions, WindowingRequest, px, size,
};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use zenshare_core::config::{Config, ConfigFile, LogLevel};
use zenshare_core::device_memory::RememberedDeviceStore;
use zenshare_core::device_source::{DeviceSource, MOCK_VERSION_SUFFIX};
use zenshare_core::history::{TransferDirection, TransferHistoryStore};
use zenshare_core::intent_batcher::IntentBatcher;
use zenshare_core::model::format_bytes;
use zenshare_core::observable::ObservableState;
use zenshare_core::orchestrator::{IncomingOfferHook, Orchestrator, TransferCompletionHook};
use zenshare_core::single_instance::{self, InstanceError};
use zenshare_core::wake_pipe::{self, WakeCommand};
use zenshare_mta::TransferPhase;
use zenshare_transport::ProtocolAdapter;
use zenshare_transport::mock::MockMtaAdapter;

use crate::views::root::ZenShareRoot;

#[derive(Debug, Clone, Copy)]
enum AppEvent {
    OpenWindow { quick_send: bool },
    Quit,
}

struct LoadedStores {
    config: Config,
    config_file: ConfigFile,
    remembered: RememberedDeviceStore,
    history: TransferHistoryStore,
}

fn app_version(demo: bool) -> String {
    if demo {
        format!("{}{}", env!("CARGO_PKG_VERSION"), MOCK_VERSION_SUFFIX)
    } else {
        env!("CARGO_PKG_VERSION").to_owned()
    }
}

fn load_stores() -> Result<(LoadedStores, Vec<String>)> {
    let mut warnings = Vec::new();
    let (config, config_file) = match ConfigFile::load_or_default() {
        Ok(pair) => pair,
        Err(e) => {
            warnings.push(format!(
                "could not load config.toml ({e}); using temp fallback"
            ));
            let (_, f) = ConfigFile::load_or_default_at(
                std::env::temp_dir().join("zenshare-fallback-config.toml"),
            )?;
            (Config::default(), f)
        }
    };

    let remembered = match RememberedDeviceStore::load_or_default() {
        Ok(store) => store,
        Err(e) => {
            warnings.push(format!("could not load devices.toml ({e}); starting empty"));
            RememberedDeviceStore::load_or_default_at(
                std::env::temp_dir().join("zenshare-fallback-devices.toml"),
            )?
        }
    };

    let history = match TransferHistoryStore::load_or_default() {
        Ok(store) => store,
        Err(e) => {
            warnings.push(format!("could not load history.toml ({e}); starting empty"));
            TransferHistoryStore::load_or_default_at(
                std::env::temp_dir().join("zenshare-fallback-history.toml"),
            )?
        }
    };

    Ok((
        LoadedStores {
            config,
            config_file,
            remembered,
            history,
        },
        warnings,
    ))
}

fn build_completion_hook() -> TransferCompletionHook {
    Arc::new(|transfer| {
        #[cfg(target_os = "windows")]
        {
            let title = match (transfer.direction, &transfer.phase) {
                (TransferDirection::Send, TransferPhase::Completed) => {
                    format!("已发送至 {}", transfer.peer_name)
                }
                (TransferDirection::Send, TransferPhase::Rejected) => {
                    format!("{} 拒绝接收", transfer.peer_name)
                }
                (TransferDirection::Send, TransferPhase::Failed { .. }) => {
                    format!("发送至 {} 失败", transfer.peer_name)
                }
                (TransferDirection::Receive, TransferPhase::Completed) => {
                    format!("已接收来自 {}", transfer.peer_name)
                }
                (TransferDirection::Receive, TransferPhase::Rejected) => {
                    format!("已拒绝来自 {} 的文件", transfer.peer_name)
                }
                (TransferDirection::Receive, TransferPhase::Failed { .. }) => {
                    format!("接收来自 {} 失败", transfer.peer_name)
                }
                (_, TransferPhase::Cancelled) => "传输已取消".to_owned(),
                _ => return,
            };
            let body = match &transfer.phase {
                TransferPhase::Completed => format!(
                    "{} ({} 个文件 · {})",
                    transfer.primary_file_name,
                    transfer.file_count,
                    format_bytes(transfer.total_bytes)
                ),
                TransferPhase::Failed { message } => message.clone(),
                _ => transfer.primary_file_name.clone(),
            };
            tray_windows::show_balloon(&title, &body);
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (transfer, TransferDirection::Send, format_bytes(0));
        }
    })
}

fn build_incoming_hook(app_tx: mpsc::UnboundedSender<AppEvent>) -> IncomingOfferHook {
    Arc::new(move |prompt| {
        let _ = app_tx.send(AppEvent::OpenWindow { quick_send: false });
        #[cfg(target_os = "windows")]
        {
            let title = format!("收到来自 {} 的文件", prompt.sender_name);
            let body = if let Some(text) = &prompt.text_preview {
                text.clone()
            } else if prompt.file_count > 1 {
                format!(
                    "{} 等 {} 个文件 ({}) · 请在 ZenShare 窗口确认接收",
                    prompt.file_name,
                    prompt.file_count,
                    format_bytes(prompt.total_bytes)
                )
            } else {
                format!(
                    "{} ({}) · 请在 ZenShare 窗口确认接收",
                    prompt.file_name,
                    format_bytes(prompt.total_bytes)
                )
            };
            tray_windows::show_balloon(&title, &body);
        }
        #[cfg(not(target_os = "windows"))]
        let _ = (prompt, format_bytes(0));
    })
}

struct CliArgs {
    mock_flag: bool,
    background_flag: bool,
    quick_send_flag: bool,
    paths: Vec<PathBuf>,
}

fn parse_args() -> CliArgs {
    let mut mock_flag = false;
    let mut background_flag = false;
    let mut quick_send_flag = false;
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut args = std::env::args_os().skip(1);

    while let Some(arg) = args.next() {
        if arg == "--mock" {
            mock_flag = true;
        } else if arg == "--background" {
            background_flag = true;
        } else if arg == "--quick-send" {
            quick_send_flag = true;
        } else if arg == "--paths-file" {
            if let Some(list_path) = args.next() {
                let list_path = PathBuf::from(list_path);
                if let Ok(content) = std::fs::read_to_string(&list_path) {
                    for line in content.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let p = PathBuf::from(trimmed);
                        if p.exists() {
                            paths.push(p);
                        }
                    }
                }
                let _ = std::fs::remove_file(&list_path);
            }
        } else {
            let p = PathBuf::from(arg);
            if p.exists() {
                paths.push(p);
            }
        }
    }

    CliArgs {
        mock_flag,
        background_flag,
        quick_send_flag,
        paths,
    }
}

fn forward_to_existing_instance(parsed: CliArgs) {
    if !parsed.paths.is_empty() {
        if let Err(err) = wake_pipe::send_command(
            &WakeCommand::Send {
                paths: parsed.paths,
            },
            Duration::from_secs(3),
        ) {
            eprintln!("Failed forwarding paths to running ZenShare: {err}");
        }
    } else if !parsed.background_flag {
        let _ = wake_pipe::send_command(&WakeCommand::Show, Duration::from_secs(3));
    }
}

fn build_adapter(demo: bool) -> Arc<dyn ProtocolAdapter> {
    if demo {
        return Arc::new(MockMtaAdapter::new());
    }
    #[cfg(target_os = "windows")]
    {
        // A classic desktop process has no UWP consent UI. Install a PIN provider
        // so an unpaired Wi-Fi Direct peer pauses for console input instead of
        // immediately rejecting and forcing the V1 hotspot fallback.
        // Generous window: a real user reading an 8-digit PIN off the phone and
        // typing it needs far more than 20s. A too-short window previously fired
        // before the user finished, failed the pairing, and jumped to the V1
        // hotspot while the PIN dialog was still on screen.
        zenshare_transport::pairing_console::install_pairing_dialog_provider(
            std::time::Duration::from_secs(150),
        );
        zenshare_transport::build_default_windows_adapter_with_lan_identity(
            zenshare_core::paths::lan_identity_path().ok(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        Arc::new(MockMtaAdapter::new())
    }
}

fn spawn_background_services(
    runtime: &tokio::runtime::Runtime,
    orchestrator: &Orchestrator,
    observable: &Arc<ObservableState>,
    initial_paths: Vec<PathBuf>,
    show_in_tray: bool,
    demo: bool,
    app_tx: mpsc::UnboundedSender<AppEvent>,
) {
    let batcher = {
        let _guard = runtime.enter();
        let obs_intent = Arc::clone(observable);
        let app_tx_intent = app_tx.clone();
        IntentBatcher::spawn(move |intent| {
            info!(
                id = intent.id,
                files = intent.file_count,
                bytes = intent.total_bytes,
                "Coalesced send intent ready"
            );
            obs_intent.set_pending_intent(Some(intent));
            let _ = app_tx_intent.send(AppEvent::OpenWindow { quick_send: true });
        })
    };

    if !initial_paths.is_empty() {
        runtime.block_on(batcher.enqueue(initial_paths));
    }

    let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<WakeCommand>();
    runtime.spawn(async move {
        if let Err(err) = wake_pipe::serve(wake_tx).await {
            warn!(error = %err, "wake_pipe server exited");
        }
    });

    {
        let batcher_wake = batcher;
        let app_tx_wake = app_tx.clone();
        runtime.spawn(async move {
            while let Some(cmd) = wake_rx.recv().await {
                match cmd {
                    WakeCommand::Show => {
                        info!("[WAKE] Received Show command");
                        let _ = app_tx_wake.send(AppEvent::OpenWindow { quick_send: false });
                    }
                    WakeCommand::Send { paths } => {
                        info!(count = paths.len(), ?paths, "[WAKE] Received Send command");
                        batcher_wake.enqueue(paths).await;
                    }
                    WakeCommand::Quit => {
                        info!("[WAKE] Received Quit command");
                        let _ = app_tx_wake.send(AppEvent::Quit);
                        break;
                    }
                }
            }
        });
    }

    #[cfg(target_os = "windows")]
    {
        let (tray_tx, mut tray_rx) = mpsc::unbounded_channel::<tray_windows::TrayAction>();
        tray_windows::spawn(
            show_in_tray,
            Arc::clone(observable),
            runtime.handle().clone(),
            tray_tx,
            demo,
        );

        let orch_tray = orchestrator.clone();
        runtime.spawn(async move {
            while let Some(action) = tray_rx.recv().await {
                match action {
                    tray_windows::TrayAction::ShowGui => {
                        info!("[TRAY] Open GUI requested");
                        let _ = app_tx.send(AppEvent::OpenWindow { quick_send: false });
                    }
                    tray_windows::TrayAction::ToggleScan(enable) => {
                        info!(enable, "[TRAY] Toggle scan requested");
                        orch_tray.set_scanning(enable).await;
                    }
                    tray_windows::TrayAction::Quit => {
                        info!("[TRAY] Quit requested");
                        let _ = app_tx.send(AppEvent::Quit);
                        break;
                    }
                }
            }
        });
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (show_in_tray, demo, orchestrator, app_tx);
}

fn install_window_close_handler(
    active_root: &Rc<std::cell::RefCell<Option<WeakEntity<ZenShareRoot>>>>,
    cx: &mut App,
) {
    let detach_scheduled = Rc::new(Cell::new(false));
    let active_root_close = Rc::clone(active_root);
    cx.on_window_closed(move |cx, _| {
        if !cx.windows().is_empty() {
            return;
        }
        debug!("[WINDOW] Main window closed; scheduling Headless transition");
        *active_root_close.borrow_mut() = None;
        if detach_scheduled.get() {
            return;
        }
        detach_scheduled.set(true);
        let flag = Rc::clone(&detach_scheduled);
        cx.spawn(async move |cx| {
            // Defer past the current `trail()` call so `Box<Window>` is fully dropped
            // before `detach_gpu()` releases DirectX devices and stops VSync.
            cx.background_executor()
                .timer(Duration::from_millis(30))
                .await;
            cx.update(|cx| {
                flag.set(false);
                if cx.windows().is_empty() && cx.graphical_environment().is_some() {
                    debug!("[WINDOW] Switching windowing mode to Headless");
                    cx.request_windowing(WindowingRequest::Headless).detach();
                }
            });
        })
        .detach();
    })
    .detach();
}

fn spawn_app_event_loop(
    mut app_rx: mpsc::UnboundedReceiver<AppEvent>,
    orchestrator: Orchestrator,
    observable: Arc<ObservableState>,
    rt: tokio::runtime::Handle,
    demo: bool,
    active_root: Rc<std::cell::RefCell<Option<WeakEntity<ZenShareRoot>>>>,
    cx: &mut App,
) {
    cx.spawn(async move |cx| {
        while let Some(ev) = app_rx.recv().await {
            match ev {
                AppEvent::OpenWindow { quick_send } => {
                    info!(quick_send, "[WINDOW] Opening or focusing main window");
                    if let Err(err) = ensure_window_open_or_focus(
                        &orchestrator,
                        &observable,
                        &rt,
                        demo,
                        quick_send,
                        &active_root,
                        cx,
                    )
                    .await
                    {
                        warn!(error = %err, "Failed opening or focusing main window");
                    }
                }
                AppEvent::Quit => {
                    info!("[APP] Shutting down background services and quitting");
                    rt.block_on(async {
                        orchestrator.stop_discovery().await;
                        orchestrator.stop_receiver().await;
                    });
                    #[cfg(target_os = "windows")]
                    tray_windows::shutdown();
                    cx.update(|cx| cx.quit());
                    break;
                }
            }
        }
    })
    .detach();
}

fn log_startup_banner(
    demo: bool,
    background: bool,
    log_info: &zenshare_core::logging::LoggingInfo,
    config_log_level: LogLevel,
) {
    let exe_path = std::env::current_exe().ok();
    let cfg_dir = zenshare_core::paths::config_dir().ok();
    let fw_public_allowed =
        zenshare_core::context_menu::check_firewall_public_allowed(exe_path.as_deref());
    #[cfg(target_os = "windows")]
    let (wifi_summary, wfd_conflict): (Vec<String>, Option<String>) = (
        zenshare_transport::windows_wfd::list_wifi_adapters()
            .into_iter()
            .map(|a| {
                format!(
                    "{} [if={}, wfd={}, up={}, mac={}, ips={:?}]",
                    a.desc,
                    a.if_index,
                    a.is_wfd_virtual,
                    a.is_up,
                    a.mac.as_deref().unwrap_or("-"),
                    a.ipv4s
                )
            })
            .collect(),
        zenshare_transport::windows_wfd::detect_wfd_conflict().summary,
    );
    #[cfg(not(target_os = "windows"))]
    let (wifi_summary, wfd_conflict): (Vec<String>, Option<String>) = (Vec::new(), None);

    info!(
        version = %app_version(demo),
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        pid = std::process::id(),
        demo,
        background,
        ?exe_path,
        ?cfg_dir,
        log_path = ?log_info.log_path,
        effective_filter = %log_info.effective_filter,
        env_overridden = log_info.env_overridden,
        config_log_level = config_log_level.as_str(),
        firewall_public_allowed = fw_public_allowed,
        ?wfd_conflict,
        ?wifi_summary,
        "ZenShare starting"
    );
}

fn init_desktop_logging(
    demo: bool,
    background: bool,
    stores: &LoadedStores,
    store_warnings: Vec<String>,
) {
    let log_dir = stores.config.effective_log_dir();
    let log_info =
        zenshare_core::logging::init_app_file_in(&log_dir, "zenshare.log", stores.config.log_level);
    for msg in store_warnings {
        warn!("{msg}");
    }
    log_startup_banner(demo, background, &log_info, stores.config.log_level);
}

fn main() -> Result<()> {
    let parsed = parse_args();

    // Fast path before GPUI / Tokio initialization: if another ZenShare.exe holds the lock,
    // forward any files or show request over the synchronous Named Pipe and exit in <5ms.
    let _instance_guard = match single_instance::acquire() {
        Ok(g) => g,
        Err(InstanceError::AlreadyRunning { .. }) => {
            forward_to_existing_instance(parsed);
            return Ok(());
        }
        Err(e) => return Err(anyhow::Error::from(e)),
    };

    let demo = DeviceSource::requested(parsed.mock_flag).is_mock();
    let (stores, store_warnings) = load_stores()?;
    init_desktop_logging(demo, parsed.background_flag, &stores, store_warnings);
    i18n::set_locale(stores.config.language.as_deref());
    #[cfg(target_os = "windows")]
    if !demo {
        autostart_windows::reconcile(stores.config.launch_at_login);
    }

    let observable = Arc::new(ObservableState::new(
        app_version(demo),
        stores.config.clone(),
        stores.history.records().to_vec(),
    ));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let rt_handle = runtime.handle().clone();

    let (app_tx, app_rx) = mpsc::unbounded_channel::<AppEvent>();
    let orchestrator = Orchestrator::new(
        build_adapter(demo),
        Arc::clone(&observable),
        stores.config.clone(),
        stores.config_file,
        stores.remembered,
        stores.history,
        Some(build_completion_hook()),
    )
    .with_incoming_hook(build_incoming_hook(app_tx.clone()));
    runtime.block_on(orchestrator.start_background_tasks());

    let has_initial_paths = !parsed.paths.is_empty();
    let start_headless = parsed.background_flag && !has_initial_paths;
    let initial_windowing = if start_headless {
        WindowingRequest::Headless
    } else {
        WindowingRequest::Windowed(GraphicalEnvironment::detect())
    };
    let initial_appearance = stores.config.appearance;
    let initial_quick_send = parsed.quick_send_flag || has_initial_paths;
    spawn_background_services(
        &runtime,
        &orchestrator,
        &observable,
        parsed.paths,
        stores.config.show_in_tray,
        demo,
        app_tx,
    );

    gpui_kit::application()
        .with_quit_mode(QuitMode::Explicit)
        .with_windowing(initial_windowing)
        .with_assets(assets::LocalAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            theme::Theme::init(cx, initial_appearance);
            let active_root: Rc<std::cell::RefCell<Option<WeakEntity<ZenShareRoot>>>> =
                Rc::new(std::cell::RefCell::new(None));

            if !start_headless {
                open_main_window(
                    &orchestrator,
                    &observable,
                    &rt_handle,
                    demo,
                    initial_quick_send,
                    &active_root,
                    cx,
                );
                cx.activate(true);
            }

            install_window_close_handler(&active_root, cx);
            spawn_app_event_loop(
                app_rx,
                orchestrator,
                observable,
                rt_handle,
                demo,
                active_root,
                cx,
            );
        });

    runtime.shutdown_timeout(Duration::from_millis(500));
    Ok(())
}

fn open_main_window(
    orchestrator: &Orchestrator,
    observable: &Arc<ObservableState>,
    rt: &tokio::runtime::Handle,
    demo: bool,
    quick_send: bool,
    active_root: &Rc<std::cell::RefCell<Option<WeakEntity<ZenShareRoot>>>>,
    cx: &mut App,
) {
    let snap = observable.snapshot();
    let appearance = snap.config.appearance;
    let bounds = Bounds::centered(None, size(px(460.0), px(640.0)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(400.0), px(520.0))),
        app_id: Some("zenshare-desktop".into()),
        titlebar: Some(TitlebarOptions {
            title: Some("ZenShare · 互传联盟".into()),
            appears_transparent: false,
            traffic_light_position: None,
        }),
        focus: true,
        show: true,
        ..Default::default()
    };

    let orch = orchestrator.clone();
    let obs = Arc::clone(observable);
    let rt_handle = rt.clone();
    match gpui_kit::open_window(options, cx, move |window, cx| {
        theme::Theme::apply_appearance(appearance, Some(window), cx);
        cx.new(|cx| ZenShareRoot::new(orch, obs, rt_handle, demo, quick_send, window, cx))
    }) {
        Ok((_handle, root_entity)) => {
            *active_root.borrow_mut() = Some(root_entity.downgrade());
        }
        Err(err) => {
            error!(error = %err, "failed to open ZenShare main window");
        }
    }
}

async fn ensure_window_open_or_focus(
    orchestrator: &Orchestrator,
    observable: &Arc<ObservableState>,
    rt: &tokio::runtime::Handle,
    demo: bool,
    quick_send: bool,
    active_root: &Rc<std::cell::RefCell<Option<WeakEntity<ZenShareRoot>>>>,
    cx: &mut AsyncApp,
) -> Result<()> {
    let existing = cx.update(|cx| cx.windows().into_iter().next());
    if let Some(win) = existing {
        cx.update(|cx| {
            if let Some(root) = active_root.borrow().as_ref() {
                let _ = root.update(cx, |view, cx| {
                    view.on_external_wake(quick_send, cx);
                });
            }
            let _ = win.update(cx, |_, window, _| {
                window.activate_window();
            });
            cx.activate(true);
        });
        return Ok(());
    }

    let need_attach = cx.update(|cx| cx.graphical_environment().is_none());
    if need_attach {
        let attach_task = cx.update(|cx| {
            cx.request_windowing(WindowingRequest::Windowed(GraphicalEnvironment::detect()))
        });
        attach_task.await?;
    }

    cx.update(|cx| {
        open_main_window(
            orchestrator,
            observable,
            rt,
            demo,
            quick_send,
            active_root,
            cx,
        );
        cx.activate(true);
    });
    Ok(())
}
