//! Thin diagnostic, scan, quick-send, and context-menu CLI (`zenshare-cli`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use tokio::sync::mpsc;
use zenshare_core::config::{Config, ConfigFile, LogLevel};
use zenshare_core::context_menu::{
    FirewallRequestOutcome, check_firewall_public_allowed, install_classic_and_sendto,
    install_win11_sparse, query_firewall_allowed, query_status, request_firewall_allow,
    resolve_app_binary, uninstall_classic_and_sendto, uninstall_win11_sparse,
};
use zenshare_core::device_memory::RememberedDeviceStore;
use zenshare_core::device_source::DeviceSource;
use zenshare_core::history::TransferHistoryStore;
use zenshare_core::model::format_bytes;
use zenshare_core::observable::ObservableState;
use zenshare_core::orchestrator::Orchestrator;
use zenshare_core::paths;
use zenshare_core::wake_pipe::{self, WakeCommand};
use zenshare_mta::ble::format_ble_mac;
use zenshare_mta::{PeerPresence, ProtocolKind, ReceiveHealth, TransferPhase};
#[cfg(not(target_os = "windows"))]
use zenshare_transport::LanDirectAdapter;
use zenshare_transport::ProtocolAdapter;
use zenshare_transport::mock::MockMtaAdapter;

#[derive(Parser)]
#[command(
    name = "zenshare-cli",
    version,
    about = "ZenShare Windows MTA diagnostic & quick-send CLI"
)]
struct Cli {
    #[arg(long, global = true, help = "Use scripted --mock demo devices")]
    mock: bool,
    #[arg(
        short,
        long,
        global = true,
        action = clap::ArgAction::Count,
        help = "Increase log verbosity (-v = debug, -vv = trace)"
    )]
    verbose: u8,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect radio hardware, Wi-Fi Direct adapter, context menus, resident app status, and paths
    Diag {
        #[arg(long, help = "Output JSON")]
        json: bool,
    },
    /// Scan nearby MTA devices (or raw BLE advertisements with --raw)
    Scan {
        #[arg(long, help = "Dump raw BLE service-data advertisements on Windows")]
        raw: bool,
        #[arg(long, default_value_t = 10, help = "Seconds to scan")]
        secs: u64,
    },
    /// Send files via resident ZenShare.exe or directly in-process (--direct --to <peer>)
    Send {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, help = "Target device key, alias, or broadcast name")]
        to: Option<String>,
        #[arg(
            long,
            help = "Execute transfer directly in CLI without waking ZenShare.exe"
        )]
        direct: bool,
        #[arg(
            long,
            default_value_t = 5,
            help = "Seconds to wait for target discovery in --direct mode"
        )]
        wait_secs: u64,
        #[arg(
            long,
            default_value_t = 0,
            help = "Seconds to pre-warm target peer before starting --direct transfer"
        )]
        prewarm_secs: u64,
    },
    /// Listen as an MTA receiver (BLE GATT + Wi-Fi Direct STA + HTTPS/WSS download)
    Receive {
        #[arg(long, help = "Directory to save received files")]
        save_dir: Option<PathBuf>,
        #[arg(
            long,
            help = "Automatically accept incoming transfers without prompting"
        )]
        auto_accept: bool,
        #[arg(
            long,
            help = "Trigger one scripted incoming transfer when running with --mock"
        )]
        simulate_mock: bool,
    },
    /// Start a Wi-Fi Direct group owner and finish one-time WPS pairing in this console
    Pair {
        #[arg(
            long,
            default_value_t = 120,
            help = "Seconds to keep the group owner online for the phone to pair"
        )]
        secs: u64,
        #[arg(
            long,
            help = "Pre-fill the WPS PIN shown on the phone (otherwise read from stdin)"
        )]
        pin: Option<String>,
        #[arg(
            long,
            default_value_t = 8,
            help = "Seconds to wait for a PIN typed in the console"
        )]
        pin_timeout_secs: u64,
    },
    /// Install, uninstall, or inspect Windows Explorer right-click & SendTo integration
    ContextMenu {
        #[command(subcommand)]
        action: ContextMenuAction,
    },
    /// Inspect or request Windows Firewall inbound allow rules (Public + Private)
    Firewall {
        #[command(subcommand)]
        action: FirewallAction,
    },
}

#[derive(Clone, Copy, Subcommand)]
enum ContextMenuAction {
    Install,
    Uninstall,
    InstallWin11,
    UninstallWin11,
    Status,
}

#[derive(Clone, Copy, Subcommand)]
enum FirewallAction {
    /// Check whether Windows Firewall allows inbound connections on Public profile
    Status,
    /// Request UAC elevation to add/refresh Windows Firewall inbound allow rules
    Allow {
        #[arg(long, help = "Re-apply rules even if already allowed")]
        force: bool,
    },
}

#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "diagnostic JSON report summarizes flat host capability flags"
)]
struct DiagReport {
    app_running: bool,
    bluetooth_available: bool,
    bluetooth_detail: Option<String>,
    ble_peripheral_supported: bool,
    ble_peripheral_detail: Option<String>,
    wifi_direct_available: bool,
    wifi_direct_detail: Option<String>,
    p2p_mac: Option<String>,
    p2p_ipv4s: Vec<String>,
    wfd_conflict: Option<String>,
    classic_menu_installed: bool,
    sendto_installed: bool,
    win11_sparse_registered: bool,
    win11_package_full_name: Option<String>,
    win11_developer_mode: bool,
    shell_ext_dll_present: bool,
    firewall_public_allowed: bool,
    log_level: String,
    wifi_adapters: Vec<String>,
    lan_ipv4s: Vec<String>,
    lan_port: u16,
    app_exe_path: Option<String>,
    config_dir: Option<String>,
    state_dir: Option<String>,
    log_path: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let default_level = match cli.verbose {
        0 => LogLevel::Info,
        1 => LogLevel::Debug,
        _ => LogLevel::Trace,
    };
    let is_operational = matches!(
        cli.command,
        Commands::Send { direct: true, .. }
            | Commands::Receive { .. }
            | Commands::Scan { .. }
            | Commands::Pair { .. }
    );
    if is_operational {
        let cfg = ConfigFile::load_or_default().map_or_else(|_| Config::default(), |(c, _)| c);
        let log_dir = cfg.effective_log_dir();
        let _ = zenshare_core::logging::init_app_file_in(&log_dir, "zenshare.log", default_level);
    } else {
        zenshare_core::logging::init_stderr_with_level(default_level);
    }
    let source = DeviceSource::requested(cli.mock);

    match run(cli.command, source).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "zenshare-cli command failed");
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn build_adapter(source: DeviceSource) -> Arc<dyn ProtocolAdapter> {
    if source.is_mock() {
        return Arc::new(MockMtaAdapter::new());
    }
    #[cfg(target_os = "windows")]
    {
        zenshare_transport::build_default_windows_adapter_with_lan_identity(
            paths::lan_identity_path().ok(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        Arc::new(LanDirectAdapter::with_identity_path(
            paths::lan_identity_path().ok(),
        ))
    }
}

async fn run(command: Commands, source: DeviceSource) -> Result<()> {
    match command {
        Commands::Diag { json } => handle_diag(source, json).await?,
        Commands::Scan { raw, secs } => handle_scan(source, raw, secs).await?,
        Commands::Send {
            paths,
            to,
            direct,
            wait_secs,
            prewarm_secs,
        } => handle_send(source, paths, to, direct, wait_secs, prewarm_secs).await?,
        Commands::Receive {
            save_dir,
            auto_accept,
            simulate_mock,
        } => handle_receive(source, save_dir, auto_accept, simulate_mock).await?,
        Commands::Pair {
            secs,
            pin,
            pin_timeout_secs,
        } => handle_pair(secs, pin, pin_timeout_secs).await?,
        Commands::ContextMenu { action } => handle_context_menu(action)?,
        Commands::Firewall { action } => handle_firewall(action)?,
    }
    Ok(())
}

async fn handle_diag(source: DeviceSource, json: bool) -> Result<()> {
    let adapter = build_adapter(source);
    let radio = adapter.probe_radios().await;
    let cm = query_status();
    let running = wake_pipe::probe_running();
    let loaded_cfg = ConfigFile::load_or_default().ok().map(|(cfg, _)| cfg);
    let cfg_dir = paths::config_dir().ok();
    let st_dir = loaded_cfg
        .as_ref()
        .map(Config::effective_log_dir)
        .or_else(|| Some(paths::effective_log_dir(None)));
    let log_path = st_dir.as_ref().map(|d| d.join("zenshare.log"));

    #[cfg(target_os = "windows")]
    let (p2p_mac, p2p_ipv4s, wifi_adapters, lan_ipv4s, wfd_conflict) = {
        let info = zenshare_transport::windows_wfd::query_wifi_direct_adapter();
        let conflict = zenshare_transport::windows_wfd::detect_wfd_conflict().summary;
        let lan_ips = zenshare_transport::windows_wfd::list_lan_ipv4s()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>();
        let adapters = zenshare_transport::windows_wfd::list_wifi_adapters()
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
            .collect::<Vec<_>>();
        (
            info.p2p_mac,
            info.ipv4_addrs
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>(),
            adapters,
            lan_ips,
            conflict,
        )
    };
    #[cfg(not(target_os = "windows"))]
    let (p2p_mac, p2p_ipv4s, wifi_adapters, lan_ipv4s, wfd_conflict): (
        Option<String>,
        Vec<String>,
        Vec<String>,
        Vec<String>,
        Option<String>,
    ) = (None, Vec::new(), Vec::new(), Vec::new(), None);

    let firewall_public_allowed = check_firewall_public_allowed(cm.app_exe_path.as_deref());
    let config_log_level = loaded_cfg
        .as_ref()
        .map_or(LogLevel::Debug, |cfg| cfg.log_level)
        .as_str()
        .to_owned();

    let report = DiagReport {
        app_running: running,
        bluetooth_available: radio.bluetooth_available,
        bluetooth_detail: radio.bluetooth_detail,
        ble_peripheral_supported: radio.ble_peripheral_supported,
        ble_peripheral_detail: radio.ble_peripheral_detail,
        wifi_direct_available: radio.wifi_direct_available,
        wifi_direct_detail: radio.wifi_direct_detail,
        p2p_mac,
        p2p_ipv4s,
        wfd_conflict,
        classic_menu_installed: cm.classic_menu_installed,
        sendto_installed: cm.sendto_installed,
        win11_sparse_registered: cm.win11_sparse_registered,
        win11_package_full_name: cm.win11_package_full_name,
        win11_developer_mode: cm.win11_env.developer_mode,
        shell_ext_dll_present: cm.win11_env.shell_ext_dll_present,
        firewall_public_allowed,
        log_level: config_log_level,
        wifi_adapters,
        lan_ipv4s,
        lan_port: zenshare_transport::lan_protocol::LOCALSEND_DEFAULT_PORT,
        app_exe_path: cm.app_exe_path.map(|p| p.display().to_string()),
        config_dir: cfg_dir.map(|p| p.display().to_string()),
        state_dir: st_dir.map(|p| p.display().to_string()),
        log_path: log_path.map(|p| p.display().to_string()),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    print_diag_report(&report);
    Ok(())
}

fn print_diag_report(report: &DiagReport) {
    println!("ZenShare.exe running:  {}", report.app_running);
    println!(
        "Bluetooth BLE:         {} {}",
        report.bluetooth_available,
        report
            .bluetooth_detail
            .as_deref()
            .map_or(String::new(), |d| format!("({d})"))
    );
    println!(
        "BLE Peripheral Role:   {} {}",
        report.ble_peripheral_supported,
        report
            .ble_peripheral_detail
            .as_deref()
            .map_or(String::new(), |d| format!("({d})"))
    );
    println!(
        "Wi-Fi Direct:          {} {}",
        report.wifi_direct_available,
        report
            .wifi_direct_detail
            .as_deref()
            .map_or(String::new(), |d| format!("({d})"))
    );
    if let Some(mac) = &report.p2p_mac {
        println!("P2P adapter MAC:       {mac}");
    }
    if !report.p2p_ipv4s.is_empty() {
        println!("P2P adapter IPv4s:     {}", report.p2p_ipv4s.join(", "));
    }
    if let Some(conflict) = &report.wfd_conflict {
        println!("Wi-Fi Direct conflict: {conflict}");
    }
    if !report.wifi_adapters.is_empty() {
        println!("Wi-Fi adapters:");
        for adapter in &report.wifi_adapters {
            println!("  - {adapter}");
        }
    }
    println!(
        "LAN IPv4s:             {}",
        if report.lan_ipv4s.is_empty() {
            "-".to_owned()
        } else {
            report.lan_ipv4s.join(", ")
        }
    );
    println!("LAN transfer port:     {} (LocalSend v2)", report.lan_port);
    println!("Classic context menu:  {}", report.classic_menu_installed);
    println!("SendTo shortcut:       {}", report.sendto_installed);
    println!("Win11 top-level menu:  {}", report.win11_sparse_registered);
    if let Some(pkg) = &report.win11_package_full_name {
        println!("Win11 package:         {pkg}");
    }
    println!("Win11 developer mode:  {}", report.win11_developer_mode);
    println!("Shell ext DLL present: {}", report.shell_ext_dll_present);
    if report.firewall_public_allowed {
        println!("Firewall allow (Public): true");
    } else {
        println!(
            "Firewall allow (Public): false (hint: run 'zenshare-cli firewall allow' or click 申请放行防火墙 in ZenShare)"
        );
    }
    println!("Log level (config):    {}", report.log_level);
    if let Some(exe) = &report.app_exe_path {
        println!("App binary:            {exe}");
    }
    if let Some(cfg) = &report.config_dir {
        println!("Config dir:            {cfg}");
    }
    if let Some(log) = &report.log_path {
        println!("Log file:              {log}");
    }
}

fn print_discovered_peer(peer: &zenshare_transport::LivePeer) {
    if peer.protocol == ProtocolKind::LanDirect {
        println!(
            "[LAN] {:<24} ({:<8}) key={} addr={}",
            peer.name,
            peer.brand.display_name(),
            peer.key,
            peer.lan_address.as_deref().unwrap_or("-"),
        );
        return;
    }

    let proto_tag = match peer.protocol {
        ProtocolKind::XiaomiMiShare => "MiShare",
        ProtocolKind::OppoOShare => "OShare",
        ProtocolKind::HuaweiShare => "Huawei",
        ProtocolKind::LanDirect => "LAN",
        ProtocolKind::Mta => "MTA",
    };
    let band = if peer.supports_5ghz { "5GHz" } else { "2.4GHz" };
    let mishare_tag = peer
        .xiaomi_device_id
        .map_or(String::new(), |id| format!(" xiaomi_id=0x{id:04x}"));
    println!(
        "[{proto_tag}] {:<24} ({:<8}) key={} rssi={} {band}{mishare_tag}",
        peer.name,
        peer.brand.display_name(),
        peer.key,
        peer.rssi.unwrap_or(0),
    );
}

async fn handle_scan(source: DeviceSource, raw: bool, secs: u64) -> Result<()> {
    #[cfg(target_os = "windows")]
    if raw && !source.is_mock() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut handle = zenshare_transport::windows_ble::start_raw_ble_scan(tx)
            .map_err(|e| anyhow::anyhow!(e))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        println!("Scanning raw BLE advertisements for {secs}s...");
        loop {
            tokio::select! {
                pkt = rx.recv() => {
                    let Some(pkt) = pkt else { break };
                    let mac = format_ble_mac(pkt.ble_address);
                    let sections_hex: Vec<String> = pkt
                        .raw_sections
                        .iter()
                        .map(|s| format_hex(s))
                        .collect();
                    let mfg_hex = zenshare_transport::windows_ble::format_manufacturer_sections(
                        &pkt.manufacturer_sections,
                    );
                    if pkt.parsed_peer.is_some()
                        || !sections_hex.is_empty()
                        || !mfg_hex.is_empty()
                    {
                        println!(
                            "[BLE] addr={mac} rssi={} name={:?} sec=[{}] mfg=[{}]{}",
                            pkt.rssi,
                            pkt.local_name,
                            sections_hex.join(" | "),
                            mfg_hex.join(" | "),
                            pkt.parsed_peer.as_ref().map_or(String::new(), |p| {
                                let label = match p.protocol {
                                    ProtocolKind::XiaomiMiShare => "MiShare",
                                    ProtocolKind::OppoOShare => "OShare",
                                    ProtocolKind::HuaweiShare => "Huawei",
                                    ProtocolKind::LanDirect => "LAN",
                                    ProtocolKind::Mta => "MTA",
                                };
                                format!(
                                    " => {label} {} ({}{})",
                                    p.name,
                                    p.brand.display_name(),
                                    p.xiaomi_device_id.map_or(String::new(), |id| format!(" xiaomi_id=0x{id:04x}")),
                                )
                            }),
                        );
                    }
                }
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
        handle.stop();
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    let _ = raw;

    let adapter = build_adapter(source);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handle = adapter
        .start_discovery(tx)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    let mut seen = std::collections::BTreeMap::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    println!("Scanning MTA devices for {secs}s...");
    loop {
        tokio::select! {
            peer = rx.recv() => {
                let Some(peer) = peer else { break };
                let is_new = !seen.contains_key(&peer.key);
                seen.insert(peer.key.clone(), peer.clone());
                if is_new {
                    print_discovered_peer(&peer);
                }
            }
            () = tokio::time::sleep_until(deadline) => break,
        }
    }
    handle.stop();
    if seen.is_empty() {
        println!("No MTA devices discovered.");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn format_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

async fn handle_send(
    source: DeviceSource,
    paths: Vec<PathBuf>,
    to: Option<String>,
    direct: bool,
    wait_secs: u64,
    prewarm_secs: u64,
) -> Result<()> {
    let canonical: Vec<PathBuf> = paths
        .into_iter()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .collect();
    for p in &canonical {
        if !p.exists() {
            bail!("path does not exist: {}", p.display());
        }
    }

    if !direct {
        return handle_send_wake(source, canonical);
    }

    let Some(target_query) = to else {
        bail!("--direct mode requires --to <peer>");
    };
    handle_send_direct(source, canonical, &target_query, wait_secs, prewarm_secs).await
}

fn handle_send_wake(source: DeviceSource, canonical: Vec<PathBuf>) -> Result<()> {
    if wake_pipe::probe_running() {
        wake_pipe::send_command(
            &WakeCommand::Send { paths: canonical },
            Duration::from_secs(3),
        )
        .context("sending wake command to ZenShare.exe")?;
        println!("Delivered send request to running ZenShare.exe.");
        return Ok(());
    }

    let app_exe = zenshare_core::context_menu::resolve_app_binary()
        .context("could not locate sibling ZenShare.exe")?;
    if !app_exe.exists() {
        bail!("ZenShare.exe not found at {}", app_exe.display());
    }
    let mut cmd = std::process::Command::new(&app_exe);
    if source.is_mock() {
        cmd.arg("--mock");
    }
    cmd.arg("--quick-send");
    cmd.args(&canonical);
    cmd.spawn().context("spawning ZenShare.exe")?;
    println!("Launched ZenShare.exe quick-send window.");
    Ok(())
}

async fn find_online_peer_key(
    rx: &mut tokio::sync::watch::Receiver<zenshare_core::model::AppSnapshot>,
    target_query: &str,
    wait_secs: u64,
) -> Option<String> {
    let find_deadline = Instant::now() + Duration::from_secs(wait_secs);
    while Instant::now() < find_deadline {
        let found = {
            let snap = rx.borrow();
            snap.peers
                .iter()
                .find(|p| {
                    p.presence == PeerPresence::Online
                        && (p.key.eq_ignore_ascii_case(target_query)
                            || p.display_name().eq_ignore_ascii_case(target_query)
                            || p.name.eq_ignore_ascii_case(target_query))
                })
                .map(|p| p.key.clone())
        };
        if found.is_some() {
            return found;
        }
        let remaining = find_deadline.saturating_duration_since(Instant::now());
        if tokio::time::timeout(remaining, rx.changed()).await.is_err() {
            break;
        }
    }
    None
}

async fn handle_send_direct(
    source: DeviceSource,
    canonical: Vec<PathBuf>,
    target_query: &str,
    wait_secs: u64,
    prewarm_secs: u64,
) -> Result<()> {
    let adapter = build_adapter(source);
    let (cfg, cfg_file) = ConfigFile::load_or_default()?;
    let mem = RememberedDeviceStore::load_or_default()?;
    let hist = TransferHistoryStore::load_or_default()?;
    let version = if source.is_mock() {
        format!("{}-mock", env!("CARGO_PKG_VERSION"))
    } else {
        env!("CARGO_PKG_VERSION").to_owned()
    };
    let obs = Arc::new(ObservableState::new(
        version,
        cfg.clone(),
        hist.records().to_vec(),
    ));
    let orch = Orchestrator::new(adapter, Arc::clone(&obs), cfg, cfg_file, mem, hist, None);
    orch.start_background_tasks().await;
    orch.set_scanning(true).await;

    let mut rx = obs.subscribe();
    let Some(peer_key) = find_online_peer_key(&mut rx, target_query, wait_secs).await else {
        orch.stop_discovery().await;
        bail!("target peer '{target_query}' not found online");
    };

    if prewarm_secs > 0 {
        println!("[PREWARM] Pre-warming peer {peer_key} for {prewarm_secs}s...");
        orch.prewarm_peer(peer_key.clone()).await;
        tokio::time::sleep(Duration::from_secs(prewarm_secs)).await;
    }

    let send_peer_key = if prewarm_secs > 0 {
        // Re-resolve after pre-warming because an initial `ble:...` key can be promoted
        // to `mishare:...` / `oshare:...` by deduplication while the pre-warm runs.
        find_online_peer_key(&mut rx, target_query, 3)
            .await
            .unwrap_or(peer_key)
    } else {
        peer_key
    };

    let transfer_id = orch.send_files(send_peer_key, canonical).await?;
    println!("Started direct transfer #{transfer_id}...");

    let mut last_phase = String::new();
    let mut printed_hotspot = false;
    loop {
        let active = rx.borrow().active_transfer.clone();
        if let Some(active) = active
            && active.id == transfer_id
        {
            if !printed_hotspot && let Some(ref hs) = active.hotspot {
                println!("[Hotspot] ssid={} psk={}", hs.ssid, hs.psk);
                printed_hotspot = true;
            }
            let phase_name = format!("{:?}", active.phase);
            if phase_name != last_phase || active.phase == TransferPhase::Transferring {
                println!(
                    "[{}] {} / {}",
                    phase_name,
                    format_bytes(active.bytes_sent),
                    format_bytes(active.total_bytes)
                );
                last_phase = phase_name;
            }
            match active.phase {
                TransferPhase::Completed => {
                    orch.stop_discovery().await;
                    return Ok(());
                }
                TransferPhase::Rejected => {
                    orch.stop_discovery().await;
                    bail!("recipient declined the transfer");
                }
                TransferPhase::Cancelled => {
                    orch.stop_discovery().await;
                    bail!("transfer cancelled");
                }
                TransferPhase::Failed { message } => {
                    orch.stop_discovery().await;
                    bail!("transfer failed: {message}");
                }
                _ => {}
            }
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
    orch.stop_discovery().await;
    Ok(())
}

async fn prompt_cli_accept(
    sender_name: String,
    file_name: String,
    file_count: usize,
    total_bytes: u64,
    text_preview: Option<String>,
) -> bool {
    tokio::task::spawn_blocking(move || {
        use std::io::Write as _;
        if let Some(txt) = text_preview {
            println!("Incoming text from {sender_name}: {txt}");
        } else {
            println!(
                "Incoming transfer from {sender_name}: {file_name} ({file_count} files, {})",
                format_bytes(total_bytes)
            );
        }
        print!("Accept? [Y/n]: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return false;
        }
        let trimmed = line.trim().to_ascii_lowercase();
        trimmed.is_empty() || trimmed == "y" || trimmed == "yes"
    })
    .await
    .unwrap_or(false)
}

/// Normalize a WPS PIN typed by the user. Whitespace is ignored; WPS PINs are
/// 4–8 decimal digits, which also rejects accidental command-line leftovers.
fn normalize_wps_pin(raw: &str) -> Option<String> {
    let pin: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if (4..=8).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()) {
        Some(pin)
    } else {
        None
    }
}

/// Install the console PIN provider for the guided pairing helper.
#[cfg(target_os = "windows")]
fn install_pairing_pin_provider(pin: Option<&str>, pin_timeout_secs: u64) -> Result<()> {
    use zenshare_transport::windows_wfd::{PairingPrompt, set_pairing_pin_provider};

    let fixed_pin = match pin {
        Some(raw) => {
            Some(normalize_wps_pin(raw).with_context(|| "--pin 必须是 4–8 位数字（可含空格）")?)
        }
        None => None,
    };

    // Pre-read stdin so an early typed PIN is not lost while WPS negotiates.
    let (pin_tx, pin_rx) = std::sync::mpsc::channel::<String>();
    if fixed_pin.is_none() {
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            for line in std::io::stdin().lock().lines() {
                match line {
                    Ok(line) => {
                        if pin_tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }
    let pin_rx = Mutex::new(pin_rx);
    let wait_for_pin = move || -> Option<String> {
        let Ok(receiver) = pin_rx.lock() else {
            return None;
        };
        if let Ok(raw) = receiver.recv_timeout(Duration::from_secs(pin_timeout_secs)) {
            if let Some(p) = normalize_wps_pin(&raw) {
                Some(p)
            } else {
                eprintln!("PIN 无效，应为 4–8 位数字；可稍后重试。");
                None
            }
        } else {
            eprintln!("等待 PIN 超时（{pin_timeout_secs}s）。");
            None
        }
    };
    set_pairing_pin_provider(Arc::new(move |prompt: &PairingPrompt| {
        use std::io::Write as _;
        println!("{}", prompt.message);
        let _ = std::io::stdout().flush();
        if !prompt.needs_pin {
            return None;
        }
        if let Some(p) = fixed_pin.as_deref() {
            return Some(p.to_owned());
        }
        wait_for_pin()
    }));
    Ok(())
}

/// SSID/PSK of the temporary group used by `zenshare-cli pair`.
///
/// WinRT rejects an empty PSK (`Invalid password value`), so a real WPA2
/// passphrase is required. The group only lives for the one-time pairing round.
#[cfg(target_os = "windows")]
const PAIR_GROUP_SSID: &str = "ap_zenshare_pair";
#[cfg(target_os = "windows")]
const PAIR_GROUP_PSK: &str = "zenshare2026";

/// One-time Wi-Fi Direct pairing helper.
///
/// Starts an autonomous GO and collects the WPS PIN in this console instead of
/// relying on the UWP consent UI (classic desktop/console apps never get it).
/// A successful pairing leaves a persistent group on the phone, which later
/// unattended sends REINVOKE without switching the phone's main Wi-Fi.
#[cfg(target_os = "windows")]
async fn handle_pair(secs: u64, pin: Option<String>, pin_timeout_secs: u64) -> Result<()> {
    use zenshare_transport::windows_wfd::{
        WfdStartMode, WinRtWifiDirectAp, query_wifi_direct_adapter,
    };

    install_pairing_pin_provider(pin.as_deref(), pin_timeout_secs)?;

    println!("启动 Wi-Fi Direct 组主（配对助手模式，最长 {secs} 秒）…");
    // Mode is selectable because the two advertise differently:
    // - P2pMacAutoGo advertises as a true P2P device (no joinable SSID). Only this
    //   one shows up in the phone's *real* 「WLAN 直连」 page — verified 2026-12-13.
    // - LegacyCustom publishes a group SSID + PSK, but its beacon carries no P2P IE,
    //   so the phone's P2P scanner ignores it (only a normal WLAN scan sees it).
    // Default is P2pMacAutoGo: pairing is the only reason to run this helper.
    // `ZENSHARE_WFD_MODE=legacy-custom` falls back for peers that need a joinable AP.
    let mode = zenshare_transport::windows_wfd::wfd_start_mode_override_from_env()
        .unwrap_or(WfdStartMode::P2pMacAutoGo);
    let (ssid, psk) = match mode {
        WfdStartMode::LegacyCustom => (PAIR_GROUP_SSID, PAIR_GROUP_PSK),
        WfdStartMode::P2pMacAutoGo => ("", ""),
    };
    println!("组主模式：{mode:?}");
    let ap = match WinRtWifiDirectAp::start_with_mode(ssid, psk, mode).await {
        Ok(ap) => ap,
        Err(err) => {
            // A just-torn-down group leaves the virtual adapter busy for a few
            // seconds; WinRT then aborts the new advertisement. Same retry the
            // send path performs.
            println!("首次启动失败（{err}），等 4 秒重试一次…");
            tokio::time::sleep(Duration::from_secs(4)).await;
            WinRtWifiDirectAp::start_with_mode(ssid, psk, mode)
                .await
                .context("启动 Wi-Fi Direct 组主失败（重试后仍失败）")?
        }
    };

    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "本机".to_owned());
    let adapter = query_wifi_direct_adapter();
    let (group_ssid, group_psk) = ap.active_credentials();
    println!();
    println!("本机 Wi-Fi Direct 名称：{hostname}");
    if let Some(mac) = adapter.p2p_device_mac {
        println!("本机 P2P 设备 MAC：{mac}");
    }
    if mode == WfdStartMode::LegacyCustom {
        println!("直连组名（SSID）：{group_ssid}");
        println!("直连组密码：{group_psk}");
        println!();
        println!("请在手机上操作：");
        println!("  1. 设置 → WLAN → WLAN 直连（部分机型叫「Wi-Fi 直连」）");
        println!("  2. 找到「{group_ssid}」或「{hostname}」，点连接");
        println!("  3. 若提示输入密码，输入上面的「直连组密码」");
    } else {
        println!();
        println!("请在手机上操作（这一步不需要 PIN）：");
        println!("  1. 设置 → WLAN → WLAN 直连（部分机型叫「Wi-Fi 直连」）");
        println!("  2. 等列表出现「{hostname}」，点它");
        println!("  3. 状态会依次变成「可用 → 已邀请 → 已连接」，无需输入 PIN");
        println!();
        println!("注意：必须用「{hostname}」名字点连接，不要走「加入热点」邀请。");
    }
    println!();
    println!("本终端会打印配对事件；出现「Paired」即持久组已建立。");
    println!();

    let pair_status = ap.pair_status();
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last_publisher_status = String::new();
    while Instant::now() < deadline {
        let mut paired = false;
        for event in pair_status.drain() {
            println!("[配对] {event}");
            paired |= event.contains("Paired");
        }
        let (publisher_status, _) = ap.status_snapshot();
        if publisher_status != last_publisher_status {
            println!("[状态] 发布器 {publisher_status}");
            last_publisher_status = publisher_status.clone();
        }
        if paired {
            println!();
            println!("配对成功，持久组已建立。现在发送文件应走不切主网的直连方式。");
            return Ok(());
        }
        if publisher_status.contains("Aborted") {
            bail!("Wi-Fi Direct 发布器被中止；请关闭移动热点/投影后重试");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    bail!("配对助手超时：未收到 Paired 结果。可加长 --secs 后重试，并检查手机侧 WPS 弹窗。")
}

#[cfg(not(target_os = "windows"))]
async fn handle_pair(_secs: u64, _pin: Option<String>, _pin_timeout_secs: u64) -> Result<()> {
    bail!("pair helper 仅支持 Windows")
}

async fn handle_receive(
    source: DeviceSource,
    save_dir: Option<PathBuf>,
    auto_accept: bool,
    simulate_mock: bool,
) -> Result<()> {
    let adapter = build_adapter(source);
    let (mut cfg, cfg_file) = ConfigFile::load_or_default()?;
    cfg.auto_scan_on_open = false;
    cfg.receive_enabled = true;
    cfg.auto_accept = auto_accept;
    if let Some(dir) = save_dir {
        cfg.save_dir = Some(dir);
    }
    let effective_dir = cfg.effective_save_dir();

    let mem = RememberedDeviceStore::load_or_default()?;
    let hist = TransferHistoryStore::load_or_default()?;
    let version = if source.is_mock() {
        format!("{}-mock", env!("CARGO_PKG_VERSION"))
    } else {
        env!("CARGO_PKG_VERSION").to_owned()
    };
    let obs = Arc::new(ObservableState::new(
        version,
        cfg.clone(),
        hist.records().to_vec(),
    ));
    let orch = Orchestrator::new(adapter, Arc::clone(&obs), cfg, cfg_file, mem, hist, None);
    orch.set_receiving(true).await;

    if let ReceiveHealth::Unavailable { reason } = obs.snapshot().status.receive {
        bail!("receiver unavailable: {reason}");
    }

    println!(
        "Listening for incoming MTA transfers (save_dir={}, auto_accept={auto_accept}). Press Ctrl+C to stop.",
        effective_dir.display()
    );

    if simulate_mock {
        orch.trigger_mock_incoming()
            .map_err(|e| anyhow::anyhow!(e))?;
    }

    run_receive_loop(&orch, &obs, &effective_dir, auto_accept, simulate_mock).await
}

async fn run_receive_loop(
    orch: &Orchestrator,
    obs: &Arc<ObservableState>,
    effective_dir: &std::path::Path,
    auto_accept: bool,
    simulate_mock: bool,
) -> Result<()> {
    let mut rx = obs.subscribe();
    let mut handled_prompt_id: Option<u64> = None;
    let mut last_phase = String::new();

    loop {
        let snap = rx.borrow().clone();
        if let Some(prompt) = snap.incoming_prompt
            && handled_prompt_id != Some(prompt.id)
        {
            handled_prompt_id = Some(prompt.id);
            let accepted = if auto_accept {
                true
            } else {
                prompt_cli_accept(
                    prompt.sender_name,
                    prompt.file_name,
                    prompt.file_count,
                    prompt.total_bytes,
                    prompt.text_preview,
                )
                .await
            };
            orch.respond_incoming_transfer(prompt.id, accepted).await;
        }

        if let Some(active) = snap.active_transfer {
            let phase_name = format!("{:?}", active.phase);
            if phase_name != last_phase || active.phase == TransferPhase::Transferring {
                println!(
                    "[{}] {} · {} / {}",
                    phase_name,
                    active.peer_name,
                    format_bytes(active.bytes_sent),
                    format_bytes(active.total_bytes)
                );
                last_phase = phase_name;
            }
            if active.phase.is_terminal() {
                if let TransferPhase::Failed { message } = &active.phase {
                    println!("Receive finished with error: {message}");
                } else {
                    println!(
                        "Receive finished: {:?} (saved in {})",
                        active.phase,
                        effective_dir.display()
                    );
                }
                if simulate_mock {
                    orch.stop_receiver().await;
                    if let TransferPhase::Failed { message } = active.phase {
                        bail!("{message}");
                    }
                    return Ok(());
                }
            }
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nStopping receiver...");
                orch.stop_receiver().await;
                return Ok(());
            }
            res = rx.changed() => {
                if res.is_err() {
                    orch.stop_receiver().await;
                    return Ok(());
                }
            }
        }
    }
}

fn handle_context_menu(action: ContextMenuAction) -> Result<()> {
    match action {
        ContextMenuAction::Install => {
            let st = install_classic_and_sendto()?;
            println!(
                "Classic context menu installed: {}",
                st.classic_menu_installed
            );
            println!("SendTo shortcut installed:    {}", st.sendto_installed);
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
            let st = install_win11_sparse()?;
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
            if let Some(p) = st.app_exe_path {
                println!("App binary:            {}", p.display());
            }
        }
    }
    Ok(())
}

fn handle_firewall(action: FirewallAction) -> Result<()> {
    match action {
        FirewallAction::Status => {
            println!("Firewall allow (Public): {}", query_firewall_allowed());
            if let Some(p) = resolve_app_binary() {
                println!("App binary:              {}", p.display());
            }
        }
        FirewallAction::Allow { force } => match request_firewall_allow(force)? {
            FirewallRequestOutcome::AlreadyAllowed => {
                println!("Firewall rules are already configured for this ZenShare.exe path.");
            }
            FirewallRequestOutcome::Granted => {
                println!("Firewall inbound allow rules added (Private + Public).");
            }
            FirewallRequestOutcome::CancelledByUser => {
                bail!("Administrator authorization (UAC) was cancelled by user");
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::normalize_wps_pin;

    #[test]
    fn accepts_spaced_wps_pin_and_rejects_junk() {
        assert_eq!(normalize_wps_pin("1234 5678").as_deref(), Some("12345678"));
        assert_eq!(normalize_wps_pin(" 0000 ").as_deref(), Some("0000"));
        assert_eq!(normalize_wps_pin("123"), None);
        assert_eq!(normalize_wps_pin("123456789"), None);
        assert_eq!(normalize_wps_pin("12ab56"), None);
        assert_eq!(normalize_wps_pin(""), None);
    }
}
