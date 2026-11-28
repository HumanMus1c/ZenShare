//! Background IPC worker driving `zenshare_ipc::client::Observer` and auto-spawning the agent.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tarpc::context;
use tokio::sync::mpsc;
use tracing::{info, warn};
use zenshare_core::device_source::DeviceSource;
use zenshare_ipc::client::{self, ConnectError, Observer};
use zenshare_ipc::{AgentClient, AgentSnapshot, ClientKind};

pub enum UiCommand {
    SetScanning(bool),
    ClearIntent,
    SendFiles {
        peer_key: String,
        paths: Vec<PathBuf>,
    },
    CancelTransfer(u64),
    UpdateRememberedDevice {
        peer_key: String,
        alias: Option<String>,
        pinned: bool,
    },
    ForgetDevice(String),
    ReloadConfig,
    RetryConnect,
}

pub enum GuiUpdate {
    Snapshot(Box<AgentSnapshot>),
    Connecting,
    Reconnecting,
    Unreachable,
    OutdatedGui,
    CommandError(String),
    InfoToast(String),
}

pub struct Handle {
    pub updates: mpsc::UnboundedReceiver<GuiUpdate>,
    pub commands: mpsc::UnboundedSender<UiCommand>,
}

pub fn spawn(source: DeviceSource, initial_paths: Vec<PathBuf>) -> Handle {
    let (up_tx, up_rx) = mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    let _ = std::thread::Builder::new()
        .name("zenshare-ipc".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            else {
                let _ = up_tx.send(GuiUpdate::Unreachable);
                return;
            };
            rt.block_on(run_loop(source, initial_paths, up_tx, cmd_rx));
        });

    Handle {
        updates: up_rx,
        commands: cmd_tx,
    }
}

async fn run_loop(
    source: DeviceSource,
    mut initial_paths: Vec<PathBuf>,
    updates: mpsc::UnboundedSender<GuiUpdate>,
    mut commands: mpsc::UnboundedReceiver<UiCommand>,
) {
    let _ = updates.send(GuiUpdate::Connecting);
    align_agent_source(source).await;

    let mut spawned_once = false;
    loop {
        match client::connect_as(ClientKind::Gui).await {
            Ok(client) => {
                if !initial_paths.is_empty() {
                    let paths = std::mem::take(&mut initial_paths);
                    let _ = client.enqueue_send_intent(context::current(), paths).await;
                }
                let disconnected_due_to_skew =
                    drive_connected(client, &updates, &mut commands).await;
                if disconnected_due_to_skew {
                    let _ = updates.send(GuiUpdate::OutdatedGui);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    let _ = updates.send(GuiUpdate::Reconnecting);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            Err(ConnectError::Skew(skew)) => {
                warn!(%skew, "IPC protocol skew");
                let _ = updates.send(GuiUpdate::OutdatedGui);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(err) => {
                if spawned_once {
                    let _ = updates.send(GuiUpdate::Unreachable);
                    tokio::select! {
                        cmd = commands.recv() => {
                            match cmd {
                                Some(UiCommand::RetryConnect) => {
                                    spawn_agent(source);
                                }
                                Some(_) => {}
                                None => return,
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(750)) => {}
                    }
                } else {
                    spawn_agent(source);
                    spawned_once = true;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let _ = err;
            }
        }
    }
}

async fn drive_connected(
    client: AgentClient,
    updates: &mpsc::UnboundedSender<GuiUpdate>,
    commands: &mut mpsc::UnboundedReceiver<UiCommand>,
) -> bool {
    let mut observer = Observer::state(client);
    loop {
        tokio::select! {
            obs = observer.next() => {
                match obs {
                    Ok(Some(observation)) => {
                        if updates.send(GuiUpdate::Snapshot(Box::new(observation.snapshot))).is_err() {
                            return false;
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(error = %err, "Agent IPC observe ended");
                        return false;
                    }
                }
            }
            cmd = commands.recv() => {
                let Some(cmd) = cmd else {
                    return false;
                };
                handle_command(observer.client(), cmd, updates).await;
            }
        }
    }
}

async fn handle_command(
    client: &AgentClient,
    cmd: UiCommand,
    updates: &mpsc::UnboundedSender<GuiUpdate>,
) {
    match cmd {
        UiCommand::SetScanning(enabled) => {
            let _ = client.set_scanning(context::current(), enabled).await;
        }
        UiCommand::ClearIntent => {
            let _ = client.clear_send_intent(context::current()).await;
        }
        UiCommand::SendFiles { peer_key, paths } => {
            match client.send_files(context::current(), peer_key, paths).await {
                Ok(Ok(_id)) => {}
                Ok(Err(err)) => {
                    let _ = updates.send(GuiUpdate::CommandError(err.to_string()));
                }
                Err(rpc_err) => {
                    let _ = updates.send(GuiUpdate::CommandError(rpc_err.to_string()));
                }
            }
        }
        UiCommand::CancelTransfer(id) => {
            if let Ok(Err(err)) = client.cancel_transfer(context::current(), id).await {
                let _ = updates.send(GuiUpdate::CommandError(err.to_string()));
            }
        }
        UiCommand::UpdateRememberedDevice {
            peer_key,
            alias,
            pinned,
        } => {
            match client
                .update_remembered_device(context::current(), peer_key, alias, pinned)
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    let _ = updates.send(GuiUpdate::CommandError(err.to_string()));
                }
                Err(rpc_err) => {
                    let _ = updates.send(GuiUpdate::CommandError(rpc_err.to_string()));
                }
            }
        }
        UiCommand::ForgetDevice(peer_key) => {
            match client.forget_device(context::current(), peer_key).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    let _ = updates.send(GuiUpdate::CommandError(err.to_string()));
                }
                Err(rpc_err) => {
                    let _ = updates.send(GuiUpdate::CommandError(rpc_err.to_string()));
                }
            }
        }
        UiCommand::ReloadConfig => match client.reload_config(context::current()).await {
            Ok(Ok(())) => {
                let _ = updates.send(GuiUpdate::InfoToast("配置已保存并应用".to_owned()));
            }
            Ok(Err(err)) => {
                let _ = updates.send(GuiUpdate::CommandError(err.to_string()));
            }
            Err(rpc_err) => {
                let _ = updates.send(GuiUpdate::CommandError(rpc_err.to_string()));
            }
        },
        UiCommand::RetryConnect => {}
    }
}

async fn align_agent_source(source: DeviceSource) {
    let Ok(status) = client::probe_status().await else {
        return;
    };
    if status.is_mock() == source.is_mock() {
        return;
    }
    info!(
        ?source,
        "Retiring running agent with opposite device source"
    );
    if client::request_shutdown().await.is_err() {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if client::probe_status().await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn spawn_agent(source: DeviceSource) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else { return };
    let agent_name = format!("zenshare-agent{}", std::env::consts::EXE_SUFFIX);
    let agent_path = dir.join(agent_name);
    if !agent_path.exists() {
        warn!(path = %agent_path.display(), "zenshare-agent binary not found next to GUI");
        return;
    }
    let mut cmd = std::process::Command::new(&agent_path);
    if source.is_mock() {
        cmd.arg("--mock");
    }
    match cmd.spawn() {
        Ok(_) => info!(path = %agent_path.display(), "Spawned zenshare-agent"),
        Err(err) => warn!(error = %err, "Failed spawning zenshare-agent"),
    }
}
