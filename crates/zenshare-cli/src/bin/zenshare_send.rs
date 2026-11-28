//! Windowless Explorer right-click / SendTo bridge (`zenshare-send.exe`).
//!
//! Invoked directly by Windows Explorer shell verbs or `IExplorerCommand::Invoke`.
//! Connects to `zenshare-agent` (spawning it headless if needed), enqueues the selected paths
//! into the agent's debounced `IntentBatcher`, and exits immediately with zero console flash.

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use tarpc::context;
use zenshare_core::device_source::DeviceSource;
use zenshare_ipc::ClientKind;
use zenshare_ipc::client;

fn main() -> ExitCode {
    zenshare_core::logging::init_stderr();

    let mut mock_flag = false;
    let mut paths: Vec<PathBuf> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        if arg == "--mock" {
            mock_flag = true;
        } else {
            let p = PathBuf::from(arg);
            if p.exists() {
                paths.push(std::fs::canonicalize(&p).unwrap_or(p));
            }
        }
    }

    if paths.is_empty() {
        return ExitCode::SUCCESS;
    }

    let source = DeviceSource::requested(mock_flag);
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };

    rt.block_on(async move {
        let client = if let Ok(c) = client::connect_as(ClientKind::ContextMenu).await {
            Some(c)
        } else {
            spawn_agent(source);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut connected = None;
            while Instant::now() < deadline {
                if let Ok(c) = client::connect_as(ClientKind::ContextMenu).await {
                    connected = Some(c);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            connected
        };

        if let Some(client) = client {
            let _ = client.enqueue_send_intent(context::current(), paths).await;
        }
    });

    ExitCode::SUCCESS
}

fn spawn_agent(source: DeviceSource) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else { return };
    let agent = dir.join(format!("zenshare-agent{}", std::env::consts::EXE_SUFFIX));
    if agent.exists() {
        let mut cmd = std::process::Command::new(agent);
        if source.is_mock() {
            cmd.arg("--mock");
        }
        let _ = cmd.spawn();
    }
}
