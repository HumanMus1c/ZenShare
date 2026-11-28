//! Headless background agent for ZenShare.

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

#[cfg(target_os = "windows")]
mod autostart_windows;
mod gui_launcher;
mod server;
#[cfg(target_os = "windows")]
mod tray_windows;

use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::{info, warn};
use zenshare_agent_core::intent_batcher::IntentBatcher;
use zenshare_agent_core::observable::ObservableState;
use zenshare_agent_core::orchestrator::{Orchestrator, TransferCompletionHook};
use zenshare_core::config::{Config, ConfigFile};
use zenshare_core::device_memory::RememberedDeviceStore;
use zenshare_core::device_source::{DeviceSource, MOCK_VERSION_SUFFIX};
use zenshare_core::history::TransferHistoryStore;
use zenshare_core::single_instance::{self, InstanceError, Role};
use zenshare_ipc::TransferPhase;
use zenshare_transport::ProtocolAdapter;
use zenshare_transport::mock::MockMtaAdapter;
use zenshare_ui::format_bytes;

#[derive(Debug, Clone, Copy)]
pub enum ShutdownReason {
    Quit,
}

fn agent_version(demo: bool) -> String {
    if demo {
        format!("{}{}", env!("CARGO_PKG_VERSION"), MOCK_VERSION_SUFFIX)
    } else {
        env!("CARGO_PKG_VERSION").to_owned()
    }
}

struct LoadedStores {
    config: Config,
    config_file: ConfigFile,
    remembered: RememberedDeviceStore,
    history: TransferHistoryStore,
}

fn load_stores() -> Result<LoadedStores, ()> {
    let (config, config_file) = match ConfigFile::load_or_default() {
        Ok(pair) => pair,
        Err(e) => {
            warn!(error = %e, "could not load config.toml; using temp fallback");
            match ConfigFile::load_or_default_at(
                std::env::temp_dir().join("zenshare-fallback-config.toml"),
            ) {
                Ok((_, f)) => (Config::default(), f),
                Err(fallback_err) => {
                    warn!(error = %fallback_err, "fallback config path failed");
                    return Err(());
                }
            }
        }
    };

    zenshare_ui::set_locale(config.language.as_deref());

    let remembered = match RememberedDeviceStore::load_or_default() {
        Ok(store) => store,
        Err(e) => {
            warn!(error = %e, "could not load devices.toml; starting empty");
            match RememberedDeviceStore::load_or_default_at(
                std::env::temp_dir().join("zenshare-fallback-devices.toml"),
            ) {
                Ok(store) => store,
                Err(fallback_err) => {
                    warn!(error = %fallback_err, "fallback devices store failed");
                    return Err(());
                }
            }
        }
    };
    let history = match TransferHistoryStore::load_or_default() {
        Ok(store) => store,
        Err(e) => {
            warn!(error = %e, "could not load history.toml; starting empty");
            match TransferHistoryStore::load_or_default_at(
                std::env::temp_dir().join("zenshare-fallback-history.toml"),
            ) {
                Ok(store) => store,
                Err(fallback_err) => {
                    warn!(error = %fallback_err, "fallback history store failed");
                    return Err(());
                }
            }
        }
    };

    Ok(LoadedStores {
        config,
        config_file,
        remembered,
        history,
    })
}

fn build_completion_hook() -> TransferCompletionHook {
    Arc::new(|transfer| {
        #[cfg(target_os = "windows")]
        {
            let title = match &transfer.phase {
                TransferPhase::Completed => format!("已发送至 {}", transfer.peer_name),
                TransferPhase::Rejected => format!("{} 拒绝接收", transfer.peer_name),
                TransferPhase::Cancelled => "传输已取消".to_owned(),
                TransferPhase::Failed { .. } => format!("发送至 {} 失败", transfer.peer_name),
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
            let _ = (transfer, format_bytes(0));
        }
    })
}

fn main() -> ExitCode {
    zenshare_core::logging::init_agent_file("agent.log");

    let mock_flag = std::env::args_os().skip(1).any(|a| a == "--mock");
    let source = DeviceSource::requested(mock_flag);
    let demo = source.is_mock();
    info!(?source, "ZenShare agent starting");

    let _guard = match single_instance::acquire(Role::Agent) {
        Ok(g) => g,
        Err(InstanceError::AlreadyRunning { path }) => {
            info!(path = %path.display(), "another zenshare-agent is already running — exiting");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            warn!(error = %err, "single-instance lock failed");
            return ExitCode::FAILURE;
        }
    };

    let Ok(LoadedStores {
        config,
        config_file,
        remembered,
        history,
    }) = load_stores()
    else {
        return ExitCode::FAILURE;
    };

    #[cfg(target_os = "windows")]
    if !demo {
        autostart_windows::reconcile(config.launch_at_login);
    }

    let observable = Arc::new(ObservableState::new(
        agent_version(demo),
        config.clone(),
        history.records().to_vec(),
    ));

    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        warn!("failed creating tokio runtime");
        return ExitCode::FAILURE;
    };

    let (shutdown_tx, shutdown_rx) = mpsc::unbounded_channel::<ShutdownReason>();
    let adapter: Arc<dyn ProtocolAdapter> = if demo {
        Arc::new(MockMtaAdapter::new())
    } else {
        #[cfg(target_os = "windows")]
        {
            Arc::new(zenshare_transport::mta_windows::MtaWindowsAdapter::new())
        }
        #[cfg(not(target_os = "windows"))]
        {
            Arc::new(MockMtaAdapter::new())
        }
    };

    let orchestrator = Orchestrator::new(
        adapter,
        Arc::clone(&observable),
        config.clone(),
        config_file,
        remembered,
        history,
        Some(build_completion_hook()),
    );

    #[cfg(target_os = "windows")]
    let (tray_action_tx, tray_action_rx) = mpsc::unbounded_channel::<tray_windows::TrayAction>();

    #[cfg(target_os = "windows")]
    tray_windows::spawn(
        config.show_in_tray,
        Arc::clone(&observable),
        tray_action_tx,
        demo,
    );

    runtime.block_on(run_agent_loop(
        orchestrator,
        observable,
        shutdown_tx,
        shutdown_rx,
        demo,
        #[cfg(target_os = "windows")]
        tray_action_rx,
    ));

    ExitCode::SUCCESS
}

async fn run_agent_loop(
    orchestrator: Orchestrator,
    observable: Arc<ObservableState>,
    shutdown_tx: mpsc::UnboundedSender<ShutdownReason>,
    mut shutdown_rx: mpsc::UnboundedReceiver<ShutdownReason>,
    demo: bool,
    #[cfg(target_os = "windows")] mut tray_action_rx: mpsc::UnboundedReceiver<
        tray_windows::TrayAction,
    >,
) {
    orchestrator.start_background_tasks().await;

    let obs_intent = Arc::clone(&observable);
    let batcher = IntentBatcher::spawn(move |intent| {
        info!(
            id = intent.id,
            files = intent.file_count,
            bytes = intent.total_bytes,
            "Coalesced send intent ready"
        );
        obs_intent.set_pending_intent(Some(intent));
        gui_launcher::open_or_raise_gui(demo, true);
    });

    let ipc_task = tokio::spawn(server::serve(
        orchestrator.clone(),
        Arc::clone(&observable),
        batcher,
        shutdown_tx.clone(),
        demo,
    ));

    #[cfg(target_os = "windows")]
    let tray_task = {
        let orch_tray = orchestrator.clone();
        let sd_tray = shutdown_tx.clone();
        tokio::spawn(async move {
            while let Some(action) = tray_action_rx.recv().await {
                match action {
                    tray_windows::TrayAction::ShowGui => {
                        gui_launcher::open_or_raise_gui(demo, false);
                    }
                    tray_windows::TrayAction::ToggleScan(enable) => {
                        orch_tray.set_scanning(enable).await;
                    }
                    tray_windows::TrayAction::Quit => {
                        let _ = sd_tray.send(ShutdownReason::Quit);
                        break;
                    }
                }
            }
        })
    };

    tokio::select! {
        _ = shutdown_rx.recv() => info!("ZenShare agent shutting down via request"),
        _ = tokio::signal::ctrl_c() => info!("ZenShare agent shutting down via Ctrl+C"),
    }

    ipc_task.abort();
    #[cfg(target_os = "windows")]
    tray_task.abort();
}
