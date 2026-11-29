//! `zenshare` CLI: list devices, send files over MTA, manage Explorer context menus, or launch daemon.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use tarpc::context;
use zenshare_core::context_menu::{
    install_classic_and_sendto, install_win11_sparse, query_status, uninstall_classic_and_sendto,
    uninstall_win11_sparse,
};
use zenshare_core::device_source::DeviceSource;
use zenshare_ipc::client::{self, ConnectError, Observer};
use zenshare_ipc::{AgentClient, ClientKind, PeerPresence, TransferPhase};
use zenshare_ui::{format_bytes, phase_label};

#[derive(Parser)]
#[command(name = "zenshare", version, about = "ZenShare Windows MTA CLI")]
struct Cli {
    #[arg(long, global = true, help = "Use scripted --mock demo devices")]
    mock: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List nearby online and remembered devices
    List {
        #[arg(long, help = "Output JSON")]
        json: bool,
        #[arg(
            long,
            default_value_t = 3,
            help = "Seconds to wait for initial scan results"
        )]
        wait_secs: u64,
    },
    /// Send files or folders to a peer (or open GUI quick-send picker if --to is omitted)
    Send {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, help = "Target device key or display name")]
        to: Option<String>,
    },
    /// Install, uninstall, or inspect Windows Explorer right-click & SendTo integration
    ContextMenu {
        #[command(subcommand)]
        action: ContextMenuAction,
    },
    /// Run or stop the background agent
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
}

#[derive(Subcommand)]
enum ContextMenuAction {
    Install,
    Uninstall,
    InstallWin11,
    UninstallWin11,
    Status,
}

#[derive(Subcommand)]
enum DaemonAction {
    Start,
    Stop,
    Status,
}

#[tokio::main]
async fn main() -> ExitCode {
    zenshare_core::logging::init_stderr();
    zenshare_ui::set_locale(None);
    let cli = Cli::parse();
    let source = DeviceSource::requested(cli.mock);

    match run(cli.command, source).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Commands, source: DeviceSource) -> Result<()> {
    match command {
        Commands::ContextMenu { action } => match action {
            ContextMenuAction::Install => {
                let st = install_classic_and_sendto()?;
                println!(
                    "Classic context menu installed: {}",
                    st.classic_menu_installed
                );
                println!("SendTo shortcut installed:    {}", st.sendto_installed);
                println!(
                    "Win11 sparse package active:  {}",
                    st.win11_sparse_registered
                );
            }
            ContextMenuAction::Uninstall => {
                let st = uninstall_classic_and_sendto()?;
                println!(
                    "Classic context menu installed: {}",
                    st.classic_menu_installed
                );
                println!("SendTo shortcut installed:    {}", st.sendto_installed);
            }
            ContextMenuAction::InstallWin11 => {
                let st = install_win11_sparse(zenshare_ui::APP_ICON_PNG)?;
                println!(
                    "Win11 top-level menu active: {}",
                    st.win11_sparse_registered
                );
                if let Some(pkg) = st.win11_package_full_name {
                    println!("Win11 package:               {pkg}");
                }
            }
            ContextMenuAction::UninstallWin11 => {
                let st = uninstall_win11_sparse()?;
                println!(
                    "Win11 top-level menu active: {}",
                    st.win11_sparse_registered
                );
            }
            ContextMenuAction::Status => {
                let st = query_status();
                println!("Classic context menu:  {}", st.classic_menu_installed);
                println!("SendTo shortcut:       {}", st.sendto_installed);
                println!("Win11 top-level menu:  {}", st.win11_sparse_registered);
                if let Some(pkg) = st.win11_package_full_name {
                    println!("Win11 package:         {pkg}");
                }
                println!("Win11 developer mode:  {}", st.win11_env.developer_mode);
                println!(
                    "Shell ext DLL present: {}",
                    st.win11_env.shell_ext_dll_present
                );
                if let Some(p) = st.send_bridge_path {
                    println!("Bridge binary:         {}", p.display());
                }
            }
        },
        Commands::Daemon { action } => match action {
            DaemonAction::Start => {
                let _ = ensure_agent_connected(source, ClientKind::Cli).await?;
                println!("ZenShare agent is running.");
            }
            DaemonAction::Stop => {
                client::request_shutdown()
                    .await
                    .context("requesting agent shutdown")?;
                println!("Shutdown signal sent to ZenShare agent.");
            }
            DaemonAction::Status => match client::probe_status().await {
                Ok(st) => {
                    println!(
                        "Agent running: version={}, protocol=v{}, scan={:?}, bt={}, wfd={}",
                        st.agent_version,
                        st.protocol_version,
                        st.scan,
                        st.radio.bluetooth_available,
                        st.radio.wifi_direct_available
                    );
                }
                Err(err) => println!("Agent not reachable: {err}"),
            },
        },
        Commands::List { json, wait_secs } => handle_list(source, json, wait_secs).await?,
        Commands::Send { paths, to } => handle_send(source, paths, to).await?,
    }
    Ok(())
}

async fn handle_list(source: DeviceSource, json: bool, wait_secs: u64) -> Result<()> {
    let client = ensure_agent_connected(source, ClientKind::Cli).await?;
    client.set_scanning(context::current(), true).await?;

    let mut observer = Observer::state(client);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut latest = None;
    while Instant::now() < deadline {
        if let Ok(Some(obs)) =
            tokio::time::timeout(Duration::from_millis(600), observer.next()).await?
        {
            let has_online = obs
                .snapshot
                .peers
                .iter()
                .any(|p| p.presence == PeerPresence::Online);
            latest = Some(obs.snapshot);
            if has_online {
                break;
            }
        }
    }

    let snap = match latest {
        Some(s) => s,
        None => {
            observer
                .client()
                .observe(context::current(), 0)
                .await?
                .snapshot
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&snap.peers)?);
    } else if snap.peers.is_empty() {
        println!("No MTA devices discovered yet.");
    } else {
        for peer in &snap.peers {
            let status = if peer.presence == PeerPresence::Online {
                "ONLINE"
            } else {
                "OFFLINE"
            };
            let pin = if peer.pinned { " [PIN]" } else { "" };
            let band = if peer.supports_5ghz { "5GHz" } else { "2.4GHz" };
            println!(
                "[{status}] {:<24} ({:<8}) key={} {band}{pin}",
                peer.display_name(),
                peer.brand.display_name(),
                peer.key,
            );
        }
    }
    Ok(())
}

async fn handle_send(source: DeviceSource, paths: Vec<PathBuf>, to: Option<String>) -> Result<()> {
    let canonical: Vec<PathBuf> = paths
        .into_iter()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .collect();
    for p in &canonical {
        if !p.exists() {
            bail!("path does not exist: {}", p.display());
        }
    }

    let client = ensure_agent_connected(source, ClientKind::Cli).await?;
    let Some(target_query) = to else {
        let id = client
            .enqueue_send_intent(context::current(), canonical)
            .await?;
        println!("Queued send intent #{id} for GUI selection.");
        return Ok(());
    };

    client.set_scanning(context::current(), true).await?;
    let mut observer = Observer::state(client.clone());

    let find_deadline = Instant::now() + Duration::from_secs(8);
    let mut peer_key = None;
    while Instant::now() < find_deadline {
        if let Ok(Some(obs)) =
            tokio::time::timeout(Duration::from_millis(600), observer.next()).await?
            && let Some(found) = obs.snapshot.peers.iter().find(|p| {
                p.presence == PeerPresence::Online
                    && (p.key.eq_ignore_ascii_case(&target_query)
                        || p.display_name().eq_ignore_ascii_case(&target_query)
                        || p.name.eq_ignore_ascii_case(&target_query))
            })
        {
            peer_key = Some(found.key.clone());
            break;
        }
    }
    let Some(peer_key) = peer_key else {
        bail!("target peer '{target_query}' not found online");
    };

    let transfer_id = client
        .send_files(context::current(), peer_key, canonical)
        .await??;
    println!("Started transfer #{transfer_id}...");

    let mut last_phase = String::new();
    loop {
        if let Some(obs) = observer.next().await?
            && let Some(active) = obs.snapshot.active_transfer
            && active.id == transfer_id
        {
            let label = phase_label(&active.phase);
            if label != last_phase || active.phase == TransferPhase::Transferring {
                println!(
                    "[{}] {} / {}",
                    label,
                    format_bytes(active.bytes_sent),
                    format_bytes(active.total_bytes)
                );
                last_phase = label;
            }
            match active.phase {
                TransferPhase::Completed => return Ok(()),
                TransferPhase::Rejected => bail!("recipient declined the transfer"),
                TransferPhase::Cancelled => bail!("transfer cancelled"),
                TransferPhase::Failed { message } => bail!("transfer failed: {message}"),
                _ => {}
            }
        }
    }
}

async fn ensure_agent_connected(source: DeviceSource, kind: ClientKind) -> Result<AgentClient> {
    if let Ok(st) = client::probe_status().await
        && st.is_mock() != source.is_mock()
    {
        let _ = client::request_shutdown().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    match client::connect_as(kind).await {
        Ok(c) => return Ok(c),
        Err(ConnectError::Skew(skew)) => bail!(skew),
        Err(_) => {}
    }

    let exe = std::env::current_exe()?;
    let dir = exe.parent().context("missing exe dir")?;
    let agent_path = dir.join(format!("zenshare-agent{}", std::env::consts::EXE_SUFFIX));
    if !agent_path.exists() {
        bail!(
            "zenshare-agent binary not found at {}",
            agent_path.display()
        );
    }
    let mut cmd = std::process::Command::new(&agent_path);
    if source.is_mock() {
        cmd.arg("--mock");
    }
    cmd.spawn().context("spawning zenshare-agent")?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(c) = client::connect_as(kind).await {
            return Ok(c);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    bail!("timed out waiting for zenshare-agent IPC")
}
