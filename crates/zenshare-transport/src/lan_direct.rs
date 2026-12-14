//! Same-LAN LocalSend Protocol v2 bidirectional transport adapter (`UDP 224.0.0.167:53317` + HTTPS).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};
use uuid::Uuid;
use zenshare_mta::archive::{ExtractedFile, ZipInputFile, collect_zip_inputs};
use zenshare_mta::{OemBrand, ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck,
    ReceiverConfig, ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError,
    TransferEvent, TransferOutcomeInfo,
};
use crate::lan_protocol::{
    LOCALSEND_DEFAULT_PORT, LOCALSEND_MULTICAST_ADDR, LOCALSEND_PROTOCOL_VERSION, LanDeviceInfo,
    LanFileMeta, PrepareUploadRequest, PrepareUploadResponse, allocate_unique_dest_path,
    infer_brand_from_lan_info, parse_query_params, percent_encode_query_value,
    sanitize_lan_relative_path,
};
use crate::tls::{
    build_ephemeral_server_config_with_fingerprint, build_mta_client_config,
    load_or_create_persistent_server_config,
};

const MULTICAST_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(5);
const OFFER_DECISION_TIMEOUT: Duration = Duration::from_secs(60);
const PREPARE_HTTP_TIMEOUT: Duration = Duration::from_secs(65);
const REGISTER_HTTP_TIMEOUT: Duration = Duration::from_secs(4);
const UPLOAD_CHUNK_BYTES: usize = 256 * 1024;
const MAX_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|infallible| match infallible {})
        .boxed()
}

fn json_response<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<BoxBody> {
    let payload = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full_body(payload))
        .unwrap_or_else(|_| Response::new(full_body("{}")))
}

fn status_response(status: StatusCode, message: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(message.to_owned()))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

#[derive(Debug, Clone)]
struct LanPeerEndpoint {
    ip: IpAddr,
    port: u16,
    https: bool,
}

struct ExpectedFileSlot {
    rel_path: PathBuf,
    token: String,
    received: bool,
    bytes_written: u64,
}

struct IncomingLanSession {
    transfer_id: u64,
    sender_name: String,
    save_dir: PathBuf,
    total_bytes: u64,
    files: HashMap<String, ExpectedFileSlot>,
    saved_files: Vec<ExtractedFile>,
    temp_files: Vec<PathBuf>,
    bytes_received_total: u64,
    last_progress_emit: Instant,
    finished_emitted: bool,
    cancelled: bool,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<ReceiverEvent>,
}

impl IncomingLanSession {
    fn cleanup_temp_files(&mut self) {
        for tmp in self.temp_files.drain(..) {
            let _ = std::fs::remove_file(tmp);
        }
    }

    fn emit_terminal(&mut self, result: Result<(), TransferError>) {
        if self.finished_emitted {
            return;
        }
        self.finished_emitted = true;
        if result.is_err() {
            self.cleanup_temp_files();
        }
        let saved = if result.is_ok() {
            std::mem::take(&mut self.saved_files)
        } else {
            Vec::new()
        };
        let _ = self.events_tx.send(ReceiverEvent::TransferFinished {
            id: self.transfer_id,
            sender_name: self.sender_name.clone(),
            saved_files: saved,
            text_content: None,
            total_bytes: self.total_bytes,
            result,
        });
    }
}

struct LanShared {
    fingerprint: String,
    tls_server_config: Arc<ServerConfig>,
    local_alias: std::sync::Mutex<String>,
    bound_port: AtomicU16,
    peers: Mutex<HashMap<String, LanPeerEndpoint>>,
    discovery_tx: std::sync::Mutex<Option<mpsc::UnboundedSender<LivePeer>>>,
    next_rx_id: AtomicU64,
    active_sessions: Mutex<HashMap<String, Arc<Mutex<IncomingLanSession>>>>,
    receiver_config: Mutex<Option<ReceiverRuntime>>,
    announce_notify: Notify,
    bind_ip: IpAddr,
    preferred_port: Option<u16>,
    enable_multicast: bool,
}

#[derive(Clone)]
struct ReceiverRuntime {
    save_dir: PathBuf,
    auto_accept: bool,
    events_tx: mpsc::UnboundedSender<ReceiverEvent>,
}

impl LanShared {
    fn build_local_info(&self, announce: Option<bool>) -> LanDeviceInfo {
        let alias = self
            .local_alias
            .lock()
            .map_or_else(|_| "ZenShare PC".to_owned(), |g| g.clone());
        let port = self.bound_port.load(Ordering::Acquire);
        let advertised_port = if port > 0 {
            port
        } else {
            LOCALSEND_DEFAULT_PORT
        };
        LanDeviceInfo {
            alias,
            version: LOCALSEND_PROTOCOL_VERSION.to_owned(),
            device_model: Some(local_device_model().to_owned()),
            device_type: Some("desktop".to_owned()),
            fingerprint: self.fingerprint.clone(),
            port: advertised_port,
            protocol: "https".to_owned(),
            download: Some(false),
            announce,
        }
    }

    async fn record_peer(&self, peer_ip: IpAddr, info: LanDeviceInfo) -> Option<LivePeer> {
        if info.fingerprint.trim().is_empty() || info.fingerprint == self.fingerprint {
            return None;
        }
        let key = format!("lan:{}", info.fingerprint);
        let https = !info.protocol.eq_ignore_ascii_case("http");
        let brand = infer_brand_from_lan_info(info.device_model.as_deref(), &info.alias);
        let lan_address = format!("{peer_ip}:{}", info.port);
        let display_name = if info.alias.trim().is_empty() {
            info.device_model
                .clone()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| format!("LAN ({peer_ip})"))
        } else {
            info.alias.clone()
        };

        let endpoint = LanPeerEndpoint {
            ip: peer_ip,
            port: info.port,
            https,
        };
        let is_new = {
            let mut guard = self.peers.lock().await;
            let existed = guard.contains_key(&key);
            guard.insert(key.clone(), endpoint);
            !existed
        };
        if is_new {
            info!(%key, name = %display_name, addr = %lan_address, ?brand, "[LAN] Discovered LocalSend v2 peer");
        }

        let live = LivePeer {
            key,
            name: display_name,
            brand,
            brand_id: None,
            protocol: ProtocolKind::LanDirect,
            ble_address: None,
            lan_address: Some(lan_address),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: Instant::now(),
        };

        if let Ok(tx_guard) = self.discovery_tx.lock()
            && let Some(tx) = tx_guard.as_ref()
        {
            let _ = tx.send(live.clone());
        }
        Some(live)
    }
}

/// Same-LAN LocalSend Protocol v2 bidirectional transport adapter.
pub struct LanDirectAdapter {
    shared: Arc<LanShared>,
}

impl Default for LanDirectAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl LanDirectAdapter {
    /// Construct a production LAN adapter bound on `0.0.0.0` (preferred port `ZENSHARE_LAN_PORT` or `53317`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_identity_path(None)
    }

    /// Construct a production LAN adapter bound on `0.0.0.0` with an optional persisted TLS identity path.
    #[must_use]
    pub fn with_identity_path(identity_path: Option<PathBuf>) -> Self {
        let preferred_port = std::env::var("ZENSHARE_LAN_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(LOCALSEND_DEFAULT_PORT);
        Self::with_options(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Some(preferred_port),
            true,
            identity_path,
        )
    }

    /// Construct a LAN adapter with explicit bind IP, optional port, and multicast toggle (for tests).
    #[must_use]
    pub fn with_test_options(
        bind_ip: IpAddr,
        preferred_port: Option<u16>,
        enable_multicast: bool,
    ) -> Self {
        Self::with_options(bind_ip, preferred_port, enable_multicast, None)
    }

    fn with_options(
        bind_ip: IpAddr,
        preferred_port: Option<u16>,
        enable_multicast: bool,
        identity_path: Option<PathBuf>,
    ) -> Self {
        let local_ips: Vec<IpAddr> = list_host_lan_ipv4s().into_iter().map(IpAddr::V4).collect();
        let (tls_server_config, fingerprint) = match identity_path {
            Some(path) => match load_or_create_persistent_server_config(&path) {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "[LAN-TLS] Persistent identity unavailable; falling back to ephemeral certificate"
                    );
                    build_ephemeral_server_config_with_fingerprint(&local_ips).unwrap_or_else(|e| {
                        panic!("failed initializing LAN TLS certificate: {e}");
                    })
                }
            },
            None => {
                build_ephemeral_server_config_with_fingerprint(&local_ips).unwrap_or_else(|e| {
                    // Fallback without extra IPs cannot practically fail with ring installed.
                    panic!("failed initializing LAN TLS certificate: {e}");
                })
            }
        };

        Self {
            shared: Arc::new(LanShared {
                fingerprint,
                tls_server_config,
                local_alias: std::sync::Mutex::new(default_local_alias()),
                bound_port: AtomicU16::new(0),
                peers: Mutex::new(HashMap::new()),
                discovery_tx: std::sync::Mutex::new(None),
                next_rx_id: AtomicU64::new(1),
                active_sessions: Mutex::new(HashMap::new()),
                receiver_config: Mutex::new(None),
                announce_notify: Notify::new(),
                bind_ip,
                preferred_port,
                enable_multicast,
            }),
        }
    }

    /// SHA-256 certificate fingerprint advertised by this LAN adapter.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.shared.fingerprint
    }

    /// Currently bound HTTPS receiver TCP port (`0` when receiver is inactive).
    #[must_use]
    pub fn bound_port(&self) -> u16 {
        self.shared.bound_port.load(Ordering::Acquire)
    }

    /// Directly register a LAN peer endpoint (useful in loopback tests when multicast is disabled).
    pub async fn register_peer_for_test(
        &self,
        ip: IpAddr,
        port: u16,
        https: bool,
        alias: &str,
        fingerprint: &str,
    ) -> LivePeer {
        let info = LanDeviceInfo {
            alias: alias.to_owned(),
            version: LOCALSEND_PROTOCOL_VERSION.to_owned(),
            device_model: Some("TestPeer".to_owned()),
            device_type: Some("mobile".to_owned()),
            fingerprint: fingerprint.to_owned(),
            port,
            protocol: if https { "https" } else { "http" }.to_owned(),
            download: Some(false),
            announce: None,
        };
        self.shared
            .record_peer(ip, info)
            .await
            .unwrap_or_else(|| LivePeer {
                key: format!("lan:{fingerprint}"),
                name: alias.to_owned(),
                brand: OemBrand::GenericMta,
                brand_id: None,
                protocol: ProtocolKind::LanDirect,
                ble_address: None,
                lan_address: Some(format!("{ip}:{port}")),
                xiaomi_device_id: None,
                supports_5ghz: true,
                rssi: None,
                seen_at: Instant::now(),
            })
    }
}

fn default_local_alias() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "ZenShare".to_owned()
}

const fn local_device_model() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Windows"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        "Desktop"
    }
}

fn list_host_lan_ipv4s() -> Vec<Ipv4Addr> {
    #[cfg(target_os = "windows")]
    {
        crate::windows_wfd::list_lan_ipv4s()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

impl ProtocolAdapter for LanDirectAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::LanDirect
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(async move {
            let has_lan = !list_host_lan_ipv4s().is_empty();
            RadioCheck {
                bluetooth_available: false,
                wifi_direct_available: has_lan,
                ble_peripheral_supported: false,
                bluetooth_detail: None,
                wifi_direct_detail: None,
                ble_peripheral_detail: None,
            }
        })
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            if let Ok(mut guard) = shared.discovery_tx.lock() {
                *guard = Some(peer_tx);
            }
            let (stop_tx, stop_rx) = oneshot::channel();
            if shared.enable_multicast {
                let udp =
                    open_multicast_socket().map_err(|e| format!("LAN UDP init failed: {e}"))?;
                tokio::spawn(run_multicast_discovery_loop(shared, udp, stop_rx));
            } else {
                tokio::spawn(async move {
                    let _ = stop_rx.await;
                    if let Ok(mut guard) = shared.discovery_tx.lock() {
                        *guard = None;
                    }
                });
            }
            Ok(DiscoveryHandle::new(stop_tx))
        })
    }

    fn send_files(
        &self,
        local_device_name: String,
        peer: LivePeer,
        paths: Vec<PathBuf>,
        _prefer_5ghz: bool,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> BoxFuture<'_, Result<TransferOutcomeInfo, TransferError>> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            send_files_over_lan(shared, local_device_name, peer, paths, cancel, events_tx).await
        })
    }

    fn start_receiver(
        &self,
        config: ReceiverConfig,
        events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            if let Ok(mut alias) = shared.local_alias.lock() {
                alias.clone_from(&config.local_device_name);
            }
            *shared.receiver_config.lock().await = Some(ReceiverRuntime {
                save_dir: config.save_dir,
                auto_accept: config.auto_accept,
                events_tx,
            });

            let listener = bind_lan_listener(shared.bind_ip, shared.preferred_port).await?;
            let port = listener
                .local_addr()
                .map_err(|e| format!("LAN listener local_addr failed: {e}"))?
                .port();
            shared.bound_port.store(port, Ordering::Release);
            info!(ip = %shared.bind_ip, port, "[LAN-RX] LocalSend v2 HTTPS receiver listening");
            shared.announce_notify.notify_one();

            let (stop_tx, stop_rx) = oneshot::channel();
            tokio::spawn(run_lan_accept_loop(shared, listener, stop_rx));
            Ok(ReceiverHandle::new(stop_tx))
        })
    }
}

async fn bind_lan_listener(
    bind_ip: IpAddr,
    preferred_port: Option<u16>,
) -> Result<TcpListener, String> {
    if let Some(port) = preferred_port {
        match TcpListener::bind((bind_ip, port)).await {
            Ok(l) => return Ok(l),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                warn!(port, "[LAN-RX] Port in use; falling back to ephemeral port");
            }
            Err(err) => return Err(format!("绑定局域网接收端口 {port} 失败: {err}")),
        }
    }
    TcpListener::bind((bind_ip, 0))
        .await
        .map_err(|e| format!("绑定局域网接收端口失败: {e}"))
}

fn open_multicast_socket() -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;

    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LOCALSEND_DEFAULT_PORT);
    if let Err(err) = sock.bind(&bind_addr.into()) {
        warn!(port = LOCALSEND_DEFAULT_PORT, error = %err, "[LAN] Could not bind shared UDP 53317; falling back to ephemeral port");
        sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    }

    let mut joined = false;
    for ip in list_host_lan_ipv4s() {
        if let Err(err) = sock.join_multicast_v4(&LOCALSEND_MULTICAST_ADDR, &ip) {
            debug!(iface = %ip, error = %err, "[LAN] join_multicast_v4 failed on interface");
        } else {
            debug!(iface = %ip, "[LAN] Joined 224.0.0.167 multicast on interface");
            joined = true;
        }
    }
    if !joined
        && let Err(err) = sock.join_multicast_v4(&LOCALSEND_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED)
    {
        warn!(error = %err, "[LAN] join_multicast_v4 fallback on 0.0.0.0 failed");
    }

    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

async fn send_multicast_on_interface(
    iface_ip: Ipv4Addr,
    payload: &[u8],
    target: SocketAddrV4,
) -> std::io::Result<usize> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.set_multicast_if_v4(&iface_ip)?;
    sock.set_multicast_ttl_v4(4)?;
    sock.bind(&SocketAddrV4::new(iface_ip, 0).into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let async_udp = UdpSocket::from_std(std_udp)?;
    async_udp.send_to(payload, target).await
}

async fn send_multicast_announce(udp: &UdpSocket, shared: &Arc<LanShared>, log_ifaces: bool) {
    let info = shared.build_local_info(Some(true));
    let Ok(payload) = serde_json::to_vec(&info) else {
        return;
    };
    let target = SocketAddrV4::new(LOCALSEND_MULTICAST_ADDR, LOCALSEND_DEFAULT_PORT);
    let ifaces = list_host_lan_ipv4s();
    let mut sent_any = false;
    for iface_ip in ifaces {
        match send_multicast_on_interface(iface_ip, &payload, target).await {
            Ok(_) => {
                sent_any = true;
                if log_ifaces {
                    debug!(iface = %iface_ip, port = info.port, "[LAN] Sent multicast announce on interface");
                }
            }
            Err(err) => {
                debug!(iface = %iface_ip, error = %err, "[LAN] Interface multicast announce failed");
            }
        }
    }
    if !sent_any && let Err(err) = udp.send_to(&payload, target).await {
        debug!(error = %err, "[LAN] Fallback multicast announce send failed");
    }
}

async fn run_multicast_discovery_loop(
    shared: Arc<LanShared>,
    udp: UdpSocket,
    mut stop_rx: oneshot::Receiver<()>,
) {
    send_multicast_announce(&udp, &shared, true).await;
    let mut ticker = tokio::time::interval(MULTICAST_ANNOUNCE_INTERVAL);
    ticker.tick().await;
    let mut buf = vec![0u8; 8192];

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            _ = ticker.tick() => send_multicast_announce(&udp, &shared, false).await,
            () = shared.announce_notify.notified() => send_multicast_announce(&udp, &shared, true).await,
            recv = udp.recv_from(&mut buf) => {
                let Ok((len, from_addr)) = recv else { continue };
                let Ok(info) = serde_json::from_slice::<LanDeviceInfo>(&buf[..len]) else {
                    continue;
                };
                if info.fingerprint == shared.fingerprint {
                    continue;
                }
                let should_reply = info.announce == Some(true)
                    && shared.bound_port.load(Ordering::Acquire) > 0;
                let peer_port = info.port;
                let peer_https = !info.protocol.eq_ignore_ascii_case("http");
                if shared.record_peer(from_addr.ip(), info).await.is_some() && should_reply {
                    let shared_reply = Arc::clone(&shared);
                    tokio::spawn(async move {
                        register_back_with_peer(&shared_reply, from_addr.ip(), peer_port, peer_https).await;
                    });
                }
            }
        }
    }

    if let Ok(mut guard) = shared.discovery_tx.lock() {
        *guard = None;
    }
}

async fn register_back_with_peer(shared: &LanShared, ip: IpAddr, port: u16, https: bool) {
    let endpoint = LanPeerEndpoint { ip, port, https };
    let body_bytes = serde_json::to_vec(&shared.build_local_info(None)).unwrap_or_default();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/localsend/v2/register")
        .header(HOST, format!("{ip}:{port}"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, body_bytes.len().to_string())
        .body(full_body(body_bytes));
    let Ok(req) = req else {
        return;
    };
    let cancel = TransferCancelToken::new();
    match tokio::time::timeout(
        REGISTER_HTTP_TIMEOUT,
        execute_http_request(&endpoint, req, &cancel),
    )
    .await
    {
        Ok(Ok((StatusCode::OK, resp_bytes))) => {
            if let Ok(peer_info) = serde_json::from_slice::<LanDeviceInfo>(&resp_bytes) {
                let _ = shared.record_peer(ip, peer_info).await;
            }
        }
        Ok(Ok((status, _))) => debug!(%ip, port, %status, "[LAN] /register reply status"),
        Ok(Err(err)) => debug!(%ip, port, error = %err, "[LAN] /register request failed"),
        Err(_) => debug!(%ip, port, "[LAN] /register request timed out"),
    }
}

async fn run_lan_accept_loop(
    shared: Arc<LanShared>,
    listener: TcpListener,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let acceptor = TlsAcceptor::from(Arc::clone(&shared.tls_server_config));
    loop {
        let accepted = tokio::select! {
            _ = &mut stop_rx => break,
            res = listener.accept() => res,
        };
        let Ok((tcp, remote_addr)) = accepted else {
            continue;
        };
        let acceptor = acceptor.clone();
        let shared_conn = Arc::clone(&shared);
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let io = TokioIo::new(tls);
            let svc = service_fn(move |req| {
                handle_lan_http_request(Arc::clone(&shared_conn), remote_addr, req)
            });
            if let Err(err) = server_http1::Builder::new().serve_connection(io, svc).await {
                debug!(peer = %remote_addr, error = %err, "[LAN-RX] HTTP connection ended");
            }
        });
    }

    shared.bound_port.store(0, Ordering::Release);
    *shared.receiver_config.lock().await = None;
    let mut sessions = shared.active_sessions.lock().await;
    for (_, sess) in sessions.drain() {
        let mut s = sess.lock().await;
        s.emit_terminal(Err(TransferError::Cancelled));
    }
}

async fn read_limited_body(body: Incoming, limit: usize) -> Result<Vec<u8>, StatusCode> {
    let mut body = body;
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(out)
}

async fn handle_lan_http_request(
    shared: Arc<LanShared>,
    remote_addr: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<BoxBody>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    let resp = match (method, path.as_str()) {
        (Method::GET, "/api/localsend/v2/info") => {
            json_response(StatusCode::OK, &shared.build_local_info(None))
        }
        (Method::POST, "/api/localsend/v2/register") => {
            handle_register(&shared, remote_addr.ip(), req.into_body()).await
        }
        (Method::POST, "/api/localsend/v2/prepare-upload") => {
            handle_prepare_upload(&shared, req.into_body()).await
        }
        (Method::POST, "/api/localsend/v2/upload") => {
            handle_upload(&shared, query.as_deref(), req.into_body()).await
        }
        (Method::POST, "/api/localsend/v2/cancel") => {
            handle_cancel(&shared, query.as_deref()).await
        }
        _ => status_response(StatusCode::NOT_FOUND, "not found"),
    };
    Ok(resp)
}

async fn handle_register(shared: &LanShared, peer_ip: IpAddr, body: Incoming) -> Response<BoxBody> {
    let Ok(raw) = read_limited_body(body, 64 * 1024).await else {
        return status_response(StatusCode::BAD_REQUEST, "invalid register body");
    };
    let Ok(info) = serde_json::from_slice::<LanDeviceInfo>(&raw) else {
        return status_response(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let _ = shared.record_peer(peer_ip, info).await;
    json_response(StatusCode::OK, &shared.build_local_info(None))
}

fn extract_text_only_message(files: &HashMap<String, LanFileMeta>) -> Option<String> {
    if files.len() != 1 {
        return None;
    }
    let meta = files.values().next()?;
    let preview = meta.preview.as_deref()?;
    if meta.file_type.starts_with("text/plain")
        && meta.size == u64::try_from(preview.len()).unwrap_or(u64::MAX)
    {
        Some(preview.to_owned())
    } else {
        None
    }
}

struct OfferSummary {
    transfer_id: u64,
    sender_name: String,
    primary_file_name: String,
    file_count: usize,
    total_bytes: u64,
    text_content: Option<String>,
    cancel: TransferCancelToken,
}

async fn request_offer_decision(runtime: &ReceiverRuntime, offer: &OfferSummary) -> bool {
    if runtime.auto_accept {
        let _ = runtime.events_tx.send(ReceiverEvent::TransferStarted {
            id: offer.transfer_id,
            sender_name: offer.sender_name.clone(),
            file_name: offer.primary_file_name.clone(),
            file_count: offer.file_count,
            total_bytes: offer.total_bytes,
            cancel: offer.cancel.clone(),
        });
        return true;
    }

    let (decision_tx, decision_rx) = oneshot::channel();
    if runtime
        .events_tx
        .send(ReceiverEvent::Offer(IncomingTransferOffer {
            id: offer.transfer_id,
            sender_name: offer.sender_name.clone(),
            file_name: offer.primary_file_name.clone(),
            file_count: offer.file_count,
            total_bytes: offer.total_bytes,
            text_content: offer.text_content.clone(),
            pin_code: None,
            cancel: offer.cancel.clone(),
            decision_tx,
        }))
        .is_err()
    {
        return false;
    }

    let accepted = matches!(
        tokio::time::timeout(OFFER_DECISION_TIMEOUT, decision_rx).await,
        Ok(Ok(true))
    );
    if accepted {
        let _ = runtime.events_tx.send(ReceiverEvent::TransferStarted {
            id: offer.transfer_id,
            sender_name: offer.sender_name.clone(),
            file_name: offer.primary_file_name.clone(),
            file_count: offer.file_count,
            total_bytes: offer.total_bytes,
            cancel: offer.cancel.clone(),
        });
    }
    accepted
}

type PreparedSlots = (
    HashMap<String, ExpectedFileSlot>,
    HashMap<String, String>,
    String,
    u64,
);

fn build_prepare_slots(files: &HashMap<String, LanFileMeta>) -> Result<PreparedSlots, ()> {
    let mut slots = HashMap::with_capacity(files.len());
    let mut tokens = HashMap::with_capacity(files.len());
    let mut total_bytes = 0u64;
    let mut primary_name = String::new();
    for (file_id, meta) in files {
        let Ok(rel_path) = sanitize_lan_relative_path(&meta.file_name) else {
            return Err(());
        };
        if primary_name.is_empty() {
            primary_name.clone_from(&meta.file_name);
        }
        total_bytes = total_bytes.saturating_add(meta.size);
        let token = Uuid::new_v4().to_string();
        tokens.insert(file_id.clone(), token.clone());
        slots.insert(
            file_id.clone(),
            ExpectedFileSlot {
                rel_path,
                token,
                received: false,
                bytes_written: 0,
            },
        );
    }
    Ok((slots, tokens, primary_name, total_bytes))
}

async fn handle_prepare_upload(shared: &LanShared, body: Incoming) -> Response<BoxBody> {
    let Some(runtime) = shared.receiver_config.lock().await.clone() else {
        return status_response(StatusCode::SERVICE_UNAVAILABLE, "receiver stopped");
    };
    if !shared.active_sessions.lock().await.is_empty() {
        return status_response(StatusCode::CONFLICT, "another transfer is active");
    }

    let Ok(raw) = read_limited_body(body, MAX_JSON_BODY_BYTES).await else {
        return status_response(StatusCode::BAD_REQUEST, "invalid prepare-upload body");
    };
    let Ok(req) = serde_json::from_slice::<PrepareUploadRequest>(&raw) else {
        return status_response(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    if req.files.is_empty() {
        return status_response(StatusCode::BAD_REQUEST, "empty files map");
    }

    let Ok((slots, tokens, primary_name, total_bytes)) = build_prepare_slots(&req.files) else {
        return status_response(StatusCode::BAD_REQUEST, "invalid file path");
    };

    let transfer_id = shared.next_rx_id.fetch_add(1, Ordering::AcqRel);
    let cancel = TransferCancelToken::new();
    let text_only = extract_text_only_message(&req.files);
    let sender_name = if req.info.alias.trim().is_empty() {
        "LAN Peer".to_owned()
    } else {
        req.info.alias
    };
    let summary = OfferSummary {
        transfer_id,
        sender_name: sender_name.clone(),
        primary_file_name: primary_name,
        file_count: req.files.len(),
        total_bytes,
        text_content: text_only.clone(),
        cancel: cancel.clone(),
    };
    if !request_offer_decision(&runtime, &summary).await {
        return status_response(StatusCode::FORBIDDEN, "rejected by user");
    }

    if let Some(text) = text_only {
        let _ = runtime.events_tx.send(ReceiverEvent::TransferFinished {
            id: transfer_id,
            sender_name,
            saved_files: Vec::new(),
            text_content: Some(text),
            total_bytes,
            result: Ok(()),
        });
        return status_response(StatusCode::NO_CONTENT, "");
    }

    let session_id = Uuid::new_v4().to_string();
    let session = Arc::new(Mutex::new(IncomingLanSession {
        transfer_id,
        sender_name,
        save_dir: runtime.save_dir,
        total_bytes,
        files: slots,
        saved_files: Vec::new(),
        temp_files: Vec::new(),
        bytes_received_total: 0,
        last_progress_emit: Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now),
        finished_emitted: false,
        cancelled: false,
        cancel,
        events_tx: runtime.events_tx.clone(),
    }));
    shared
        .active_sessions
        .lock()
        .await
        .insert(session_id.clone(), session);
    let _ = runtime.events_tx.send(ReceiverEvent::Progress {
        id: transfer_id,
        phase: TransferPhase::Transferring,
        bytes_received: 0,
        total_bytes,
    });

    json_response(
        StatusCode::OK,
        &PrepareUploadResponse {
            session_id,
            files: tokens,
        },
    )
}

async fn handle_upload(
    shared: &LanShared,
    query: Option<&str>,
    body: Incoming,
) -> Response<BoxBody> {
    let params = parse_query_params(query);
    let Some(session_id) = params.get("sessionId").cloned() else {
        return status_response(StatusCode::BAD_REQUEST, "missing sessionId");
    };
    let Some(file_id) = params.get("fileId").cloned() else {
        return status_response(StatusCode::BAD_REQUEST, "missing fileId");
    };
    let Some(token) = params.get("token").cloned() else {
        return status_response(StatusCode::FORBIDDEN, "missing token");
    };

    let Some(session) = shared
        .active_sessions
        .lock()
        .await
        .get(&session_id)
        .cloned()
    else {
        return status_response(StatusCode::FORBIDDEN, "unknown session");
    };

    let (save_dir, rel_path, cancel) = {
        let mut guard = session.lock().await;
        if guard.cancelled || guard.cancel.is_cancelled() {
            return status_response(StatusCode::FORBIDDEN, "session cancelled");
        }
        let rel_path = {
            let Some(slot) = guard.files.get_mut(&file_id) else {
                return status_response(StatusCode::FORBIDDEN, "unknown fileId");
            };
            if slot.token != token {
                return status_response(StatusCode::FORBIDDEN, "invalid token");
            }
            if slot.received {
                return status_response(StatusCode::CONFLICT, "file already uploaded");
            }
            slot.received = true;
            slot.rel_path.clone()
        };
        (guard.save_dir.clone(), rel_path, guard.cancel.clone())
    };

    let dest_path = allocate_unique_dest_path(&save_dir, &rel_path);
    if let Some(parent) = dest_path.parent()
        && let Err(err) = tokio::fs::create_dir_all(parent).await
    {
        return fail_session_upload(
            shared,
            &session_id,
            &session,
            format!("create dir failed: {err}"),
        )
        .await;
    }

    let temp_path = save_dir.join(format!(".zenshare-part-{}", Uuid::new_v4()));
    if let Err(err) = tokio::fs::create_dir_all(&save_dir).await {
        return fail_session_upload(
            shared,
            &session_id,
            &session,
            format!("create save_dir failed: {err}"),
        )
        .await;
    }
    session.lock().await.temp_files.push(temp_path.clone());

    match stream_incoming_file_to_disk(body, &temp_path, &session, &cancel).await {
        Ok(written) => {
            finalize_uploaded_file(
                shared,
                &session_id,
                &session,
                &file_id,
                &temp_path,
                dest_path,
                rel_path,
                written,
            )
            .await
        }
        Err(err) => {
            let _ = tokio::fs::remove_file(&temp_path).await;
            let mut removed_all = shared.active_sessions.lock().await;
            removed_all.remove(&session_id);
            let mut guard = session.lock().await;
            guard.emit_terminal(Err(err));
            status_response(StatusCode::INTERNAL_SERVER_ERROR, "upload aborted")
        }
    }
}

async fn fail_session_upload(
    shared: &LanShared,
    session_id: &str,
    session: &Arc<Mutex<IncomingLanSession>>,
    message: String,
) -> Response<BoxBody> {
    shared.active_sessions.lock().await.remove(session_id);
    session
        .lock()
        .await
        .emit_terminal(Err(TransferError::Server(message.clone())));
    status_response(StatusCode::INTERNAL_SERVER_ERROR, &message)
}

async fn stream_incoming_file_to_disk(
    mut body: Incoming,
    temp_path: &Path,
    session: &Arc<Mutex<IncomingLanSession>>,
    cancel: &TransferCancelToken,
) -> Result<u64, TransferError> {
    let mut file = tokio::fs::File::create(temp_path)
        .await
        .map_err(|e| TransferError::Server(format!("create temp file failed: {e}")))?;
    let mut written: u64 = 0;

    while let Some(frame_res) = tokio::select! {
        () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
        next = body.frame() => next,
    } {
        if cancel.is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        let frame =
            frame_res.map_err(|e| TransferError::Server(format!("HTTP upload read error: {e}")))?;
        if let Ok(chunk) = frame.into_data() {
            file.write_all(&chunk)
                .await
                .map_err(|e| TransferError::Server(format!("write file failed: {e}")))?;
            let delta = u64::try_from(chunk.len()).unwrap_or(0);
            written = written.saturating_add(delta);
            let mut guard = session.lock().await;
            guard.bytes_received_total = guard.bytes_received_total.saturating_add(delta);
            if guard.last_progress_emit.elapsed() >= Duration::from_millis(80) {
                let total = guard.total_bytes.max(guard.bytes_received_total);
                let _ = guard.events_tx.send(ReceiverEvent::Progress {
                    id: guard.transfer_id,
                    phase: TransferPhase::Transferring,
                    bytes_received: guard.bytes_received_total.min(total),
                    total_bytes: total,
                });
                guard.last_progress_emit = Instant::now();
            }
        }
    }

    file.flush()
        .await
        .map_err(|e| TransferError::Server(format!("flush uploaded file failed: {e}")))?;
    Ok(written)
}

#[expect(
    clippy::too_many_arguments,
    reason = "finalizes a single uploaded file and checks overall session completion"
)]
async fn finalize_uploaded_file(
    shared: &LanShared,
    session_id: &str,
    session: &Arc<Mutex<IncomingLanSession>>,
    file_id: &str,
    temp_path: &Path,
    dest_path: PathBuf,
    rel_path: PathBuf,
    written: u64,
) -> Response<BoxBody> {
    if let Err(err) = tokio::fs::rename(temp_path, &dest_path).await {
        return fail_session_upload(
            shared,
            session_id,
            session,
            format!("rename to {} failed: {err}", dest_path.display()),
        )
        .await;
    }

    let all_done = {
        let mut guard = session.lock().await;
        if guard.cancelled || guard.cancel.is_cancelled() {
            let _ = std::fs::remove_file(&dest_path);
            return status_response(StatusCode::FORBIDDEN, "cancelled");
        }
        guard.temp_files.retain(|p| p != temp_path);
        if let Some(slot) = guard.files.get_mut(file_id) {
            slot.bytes_written = written;
        }
        guard.saved_files.push(ExtractedFile {
            path: dest_path,
            name: rel_path.to_string_lossy().replace('\\', "/"),
            size: written,
        });
        guard.saved_files.len() == guard.files.len()
    };

    if all_done {
        shared.active_sessions.lock().await.remove(session_id);
        let mut guard = session.lock().await;
        let total = guard.total_bytes.max(guard.bytes_received_total);
        let _ = guard.events_tx.send(ReceiverEvent::Progress {
            id: guard.transfer_id,
            phase: TransferPhase::Transferring,
            bytes_received: total,
            total_bytes: total,
        });
        guard.emit_terminal(Ok(()));
    }

    status_response(StatusCode::OK, "ok")
}

async fn handle_cancel(shared: &LanShared, query: Option<&str>) -> Response<BoxBody> {
    let params = parse_query_params(query);
    let Some(session_id) = params.get("sessionId") else {
        return status_response(StatusCode::BAD_REQUEST, "missing sessionId");
    };
    let sess_opt = shared.active_sessions.lock().await.remove(session_id);
    if let Some(sess) = sess_opt {
        let mut guard = sess.lock().await;
        guard.cancelled = true;
        guard.cancel.cancel();
        guard.emit_terminal(Err(TransferError::Cancelled));
    }
    status_response(StatusCode::OK, "cancelled")
}

async fn poll_cancelled(cancel: &TransferCancelToken) {
    while !cancel.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

async fn resolve_target_endpoint(
    shared: &LanShared,
    peer: &LivePeer,
) -> Result<LanPeerEndpoint, TransferError> {
    if let Some(ep) = shared.peers.lock().await.get(&peer.key).cloned() {
        return Ok(ep);
    }
    if let Some(addr_str) = &peer.lan_address
        && let Ok(sock) = addr_str.parse::<SocketAddr>()
    {
        return Ok(LanPeerEndpoint {
            ip: sock.ip(),
            port: sock.port(),
            https: true,
        });
    }
    Err(TransferError::Server("未找到局域网设备地址".to_owned()))
}

async fn execute_http_request<B>(
    endpoint: &LanPeerEndpoint,
    req: Request<B>,
    cancel: &TransferCancelToken,
) -> Result<(StatusCode, Vec<u8>), TransferError>
where
    B: Body<Data = Bytes, Error = std::io::Error> + Send + 'static,
{
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((endpoint.ip, endpoint.port)),
    )
    .await
    .map_err(|_| TransferError::Server(format!("连接 {}:{} 超时", endpoint.ip, endpoint.port)))?
    .map_err(|e| {
        TransferError::Server(format!("连接 {}:{} 失败: {e}", endpoint.ip, endpoint.port))
    })?;

    if endpoint.https {
        let connector = TlsConnector::from(build_mta_client_config());
        let sn = rustls::pki_types::ServerName::try_from(endpoint.ip.to_string())
            .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_owned()))
            .map_err(|e| TransferError::Server(format!("invalid TLS ServerName: {e}")))?;
        let tls = connector
            .connect(sn, tcp)
            .await
            .map_err(|e| TransferError::Server(format!("TLS 握手失败: {e}")))?;
        drive_http1(TokioIo::new(tls), req, cancel).await
    } else {
        drive_http1(TokioIo::new(tcp), req, cancel).await
    }
}

async fn drive_http1<IO, B>(
    io: IO,
    req: Request<B>,
    cancel: &TransferCancelToken,
) -> Result<(StatusCode, Vec<u8>), TransferError>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    B: Body<Data = Bytes, Error = std::io::Error> + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| TransferError::Server(format!("HTTP/1.1 handshake failed: {e}")))?;
    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            debug!(error = %err, "[LAN-TX] HTTP connection closed");
        }
    });

    let resp = tokio::select! {
        () = poll_cancelled(cancel) => {
            conn_task.abort();
            return Err(TransferError::Cancelled);
        }
        res = sender.send_request(req) => {
            res.map_err(|e| TransferError::Server(format!("HTTP request failed: {e}")))?
        }
    };

    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| TransferError::Server(format!("HTTP response read error: {e}")))?
        .to_bytes()
        .to_vec();
    conn_task.abort();
    Ok((status, collected))
}

struct PreparedUploadFiles {
    zip_files: Vec<ZipInputFile>,
    file_ids: Vec<String>,
    req: PrepareUploadRequest,
    total_bytes: u64,
}

fn prepare_upload_metadata(
    shared: &LanShared,
    local_device_name: &str,
    paths: &[PathBuf],
) -> Result<PreparedUploadFiles, TransferError> {
    let (zip_files, specs) =
        collect_zip_inputs(paths).map_err(|e| TransferError::InvalidFiles(e.to_string()))?;
    let mut files_map = HashMap::with_capacity(zip_files.len());
    let mut file_ids = Vec::with_capacity(zip_files.len());
    let mut total_bytes = 0u64;

    for (idx, (zf, spec)) in zip_files.iter().zip(specs.iter()).enumerate() {
        let id = format!("f{idx}");
        files_map.insert(
            id.clone(),
            LanFileMeta {
                id: id.clone(),
                file_name: zf.archive_name.clone(),
                size: spec.size,
                file_type: spec.mime_type.clone(),
                sha256: None,
                preview: None,
            },
        );
        file_ids.push(id);
        total_bytes = total_bytes.saturating_add(spec.size);
    }

    let mut info = shared.build_local_info(None);
    local_device_name.clone_into(&mut info.alias);
    Ok(PreparedUploadFiles {
        zip_files,
        file_ids,
        req: PrepareUploadRequest {
            info,
            files: files_map,
        },
        total_bytes,
    })
}

async fn send_files_over_lan(
    shared: Arc<LanShared>,
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let endpoint = resolve_target_endpoint(&shared, &peer).await?;
    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Preparing));
    let prepared = prepare_upload_metadata(&shared, &local_device_name, &paths)?;
    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerAccept));

    let prep_bytes = serde_json::to_vec(&prepared.req)
        .map_err(|e| TransferError::Server(format!("serialize prepare-upload failed: {e}")))?;
    let prep_req = Request::builder()
        .method(Method::POST)
        .uri("/api/localsend/v2/prepare-upload")
        .header(HOST, format!("{}:{}", endpoint.ip, endpoint.port))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, prep_bytes.len().to_string())
        .body(full_body(prep_bytes))
        .map_err(|e| TransferError::Server(format!("build prepare-upload failed: {e}")))?;

    let (prep_status, prep_body) = tokio::time::timeout(
        PREPARE_HTTP_TIMEOUT,
        execute_http_request(&endpoint, prep_req, &cancel),
    )
    .await
    .map_err(|_| TransferError::Timeout("等待对方确认接收超时".to_owned()))??;

    if prep_status == StatusCode::NO_CONTENT {
        return Ok(TransferOutcomeInfo {
            peer_p2p_mac: None,
            bytes_sent: 0,
        });
    }
    if prep_status == StatusCode::FORBIDDEN {
        return Err(TransferError::Rejected);
    }
    if prep_status == StatusCode::UNAUTHORIZED {
        return Err(TransferError::Server(
            "对端已启用 PIN 保护，请先在对方设备上关闭 PIN 验证".to_owned(),
        ));
    }
    if prep_status == StatusCode::CONFLICT {
        return Err(TransferError::Server(
            "对端正在进行其他传输，请稍后重试".to_owned(),
        ));
    }
    if prep_status != StatusCode::OK {
        return Err(TransferError::Server(format!(
            "prepare-upload 返回 HTTP {prep_status}"
        )));
    }

    let prep_resp: PrepareUploadResponse = serde_json::from_slice(&prep_body)
        .map_err(|e| TransferError::Server(format!("invalid prepare-upload JSON: {e}")))?;

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Transferring));
    let bytes_sent_shared = Arc::new(AtomicU64::new(0));
    let mut last_emit = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);

    for (zf, file_id) in prepared.zip_files.iter().zip(prepared.file_ids.iter()) {
        let Some(token) = prep_resp.files.get(file_id) else {
            continue;
        };
        let uri = format!(
            "/api/localsend/v2/upload?sessionId={}&fileId={}&token={}",
            percent_encode_query_value(&prep_resp.session_id),
            percent_encode_query_value(file_id),
            percent_encode_query_value(token),
        );
        let upload_res = upload_single_file(
            &endpoint,
            &uri,
            &zf.path,
            zf.size,
            prepared.total_bytes,
            &bytes_sent_shared,
            &mut last_emit,
            &cancel,
            &events_tx,
        )
        .await;
        if let Err(err) = upload_res {
            if matches!(err, TransferError::Cancelled) {
                fire_lan_cancel(&endpoint, &prep_resp.session_id).await;
            }
            return Err(err);
        }
    }

    let total_sent = bytes_sent_shared.load(Ordering::Acquire);
    let _ = events_tx.send(TransferEvent::Progress {
        bytes_sent: prepared.total_bytes.max(total_sent),
        total_bytes: prepared.total_bytes.max(total_sent),
    });

    Ok(TransferOutcomeInfo {
        peer_p2p_mac: None,
        bytes_sent: total_sent,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "streams a single approved LAN file with cooperative cancel and throttled progress"
)]
async fn upload_single_file(
    endpoint: &LanPeerEndpoint,
    uri: &str,
    path: &Path,
    file_size: u64,
    total_bytes: u64,
    bytes_sent_shared: &Arc<AtomicU64>,
    last_emit: &mut Instant,
    cancel: &TransferCancelToken,
    events_tx: &mpsc::UnboundedSender<TransferEvent>,
) -> Result<(), TransferError> {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(HOST, format!("{}:{}", endpoint.ip, endpoint.port))
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, file_size.to_string())
        .body(ChannelBody { rx })
        .map_err(|e| TransferError::Server(format!("build upload request failed: {e}")))?;

    let path_owned = path.to_path_buf();
    let cancel_reader = cancel.clone();
    let reader_task = tokio::spawn(async move {
        let mut file = tokio::fs::File::open(&path_owned).await?;
        let mut buf = vec![0u8; UPLOAD_CHUNK_BYTES];
        loop {
            if cancel_reader.is_cancelled() {
                return Err(std::io::Error::other("cancelled"));
            }
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if tx
                .send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..n]))))
                .await
                .is_err()
            {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    });

    let http_fut = execute_http_request(endpoint, req, cancel);
    tokio::pin!(http_fut);

    let progress_tick = tokio::time::interval(Duration::from_millis(80));
    tokio::pin!(progress_tick);
    let mut prev_reported = bytes_sent_shared.load(Ordering::Acquire);

    let (status, _) = loop {
        tokio::select! {
            res = &mut http_fut => break res?,
            _ = progress_tick.tick() => {
                if last_emit.elapsed() >= Duration::from_millis(80) && prev_reported < total_bytes {
                    let _ = events_tx.send(TransferEvent::Progress {
                        bytes_sent: prev_reported,
                        total_bytes,
                    });
                    *last_emit = Instant::now();
                }
            }
        }
    };

    if let Err(err) = reader_task.await {
        return Err(TransferError::Server(format!(
            "file reader task failed: {err}"
        )));
    }
    if cancel.is_cancelled() {
        return Err(TransferError::Cancelled);
    }
    if status != StatusCode::OK {
        return Err(TransferError::Server(format!("upload 返回 HTTP {status}")));
    }

    prev_reported = bytes_sent_shared
        .fetch_add(file_size, Ordering::AcqRel)
        .saturating_add(file_size);
    let _ = events_tx.send(TransferEvent::Progress {
        bytes_sent: prev_reported.min(total_bytes),
        total_bytes,
    });
    *last_emit = Instant::now();
    Ok(())
}

async fn fire_lan_cancel(endpoint: &LanPeerEndpoint, session_id: &str) {
    let uri = format!(
        "/api/localsend/v2/cancel?sessionId={}",
        percent_encode_query_value(session_id)
    );
    let Ok(req) = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header(HOST, format!("{}:{}", endpoint.ip, endpoint.port))
        .header(CONTENT_LENGTH, "0")
        .body(full_body(""))
    else {
        return;
    };
    let cancel = TransferCancelToken::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        execute_http_request(endpoint, req, &cancel),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lan_loopback_sends_and_receives_multiple_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        let sub_dir = src_dir.join("Album");
        let save_dir = dir.path().join("save");
        std::fs::create_dir_all(&sub_dir).expect("mkdir");
        std::fs::write(src_dir.join("hello.txt"), b"hello localsend v2").expect("write 1");
        std::fs::write(sub_dir.join("photo.bin"), vec![42u8; 320 * 1024]).expect("write 2");

        let rx_adapter =
            LanDirectAdapter::with_test_options(IpAddr::V4(Ipv4Addr::LOCALHOST), None, false);
        let (rx_ev_tx, mut rx_ev_rx) = mpsc::unbounded_channel();
        let rx_handle = rx_adapter
            .start_receiver(
                ReceiverConfig {
                    local_device_name: "RxPC".to_owned(),
                    prefer_5ghz: true,
                    save_dir: save_dir.clone(),
                    auto_accept: false,
                },
                rx_ev_tx,
            )
            .await
            .expect("start rx");
        let rx_port = rx_adapter.bound_port();
        assert!(rx_port > 0);

        let rx_driver = tokio::spawn(async move {
            while let Some(ev) = rx_ev_rx.recv().await {
                match ev {
                    ReceiverEvent::Offer(offer) => {
                        assert_eq!(offer.sender_name, "TxPhone");
                        assert_eq!(offer.file_count, 2);
                        let _ = offer.decision_tx.send(true);
                    }
                    ReceiverEvent::TransferFinished {
                        result,
                        saved_files,
                        ..
                    } => {
                        return result.map(|()| saved_files);
                    }
                    _ => {}
                }
            }
            Err(TransferError::Server("channel closed".to_owned()))
        });

        let tx_adapter =
            LanDirectAdapter::with_test_options(IpAddr::V4(Ipv4Addr::LOCALHOST), None, false);
        let peer = tx_adapter
            .register_peer_for_test(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                rx_port,
                true,
                "RxPC",
                "rx-fp",
            )
            .await;

        let (tx_ev_tx, _tx_ev_rx) = mpsc::unbounded_channel();
        let tx_res = tx_adapter
            .send_files(
                "TxPhone".to_owned(),
                peer,
                vec![src_dir.join("hello.txt"), sub_dir],
                true,
                TransferCancelToken::new(),
                tx_ev_tx,
            )
            .await;
        assert!(tx_res.is_ok(), "send err: {tx_res:?}");

        let saved_files = rx_driver.await.expect("rx join").expect("rx ok");
        assert_eq!(saved_files.len(), 2);
        assert_eq!(
            std::fs::read(save_dir.join("hello.txt")).expect("read 1"),
            b"hello localsend v2"
        );
        assert_eq!(
            std::fs::read(save_dir.join("Album").join("photo.bin"))
                .expect("read 2")
                .len(),
            320 * 1024
        );
        drop(rx_handle);
    }

    #[tokio::test]
    async fn lan_loopback_rejects_offer_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_file = dir.path().join("decline.txt");
        let save_dir = dir.path().join("save");
        std::fs::write(&src_file, b"nope").expect("write");

        let rx_adapter =
            LanDirectAdapter::with_test_options(IpAddr::V4(Ipv4Addr::LOCALHOST), None, false);
        let (rx_ev_tx, mut rx_ev_rx) = mpsc::unbounded_channel();
        let _rx_handle = rx_adapter
            .start_receiver(
                ReceiverConfig {
                    local_device_name: "RxPC".to_owned(),
                    prefer_5ghz: true,
                    save_dir: save_dir.clone(),
                    auto_accept: false,
                },
                rx_ev_tx,
            )
            .await
            .expect("start rx");

        let rx_driver = tokio::spawn(async move {
            if let Some(ReceiverEvent::Offer(offer)) = rx_ev_rx.recv().await {
                let _ = offer.decision_tx.send(false);
            }
        });

        let tx_adapter =
            LanDirectAdapter::with_test_options(IpAddr::V4(Ipv4Addr::LOCALHOST), None, false);
        let peer = tx_adapter
            .register_peer_for_test(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                rx_adapter.bound_port(),
                true,
                "RxPC",
                "rx-fp-rej",
            )
            .await;
        let (tx_ev_tx, _tx_ev_rx) = mpsc::unbounded_channel();
        let res = tx_adapter
            .send_files(
                "TxPhone".to_owned(),
                peer,
                vec![src_file],
                true,
                TransferCancelToken::new(),
                tx_ev_tx,
            )
            .await;
        let _ = rx_driver.await;
        assert!(matches!(res, Err(TransferError::Rejected)));
        assert!(!save_dir.exists());
    }

    #[tokio::test]
    async fn lan_loopback_cancels_active_upload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_file = dir.path().join("big.bin");
        let save_dir = dir.path().join("save");
        std::fs::write(&src_file, vec![7u8; 4 * 1024 * 1024]).expect("write");

        let rx_adapter =
            LanDirectAdapter::with_test_options(IpAddr::V4(Ipv4Addr::LOCALHOST), None, false);
        let (rx_ev_tx, mut rx_ev_rx) = mpsc::unbounded_channel();
        let _rx_handle = rx_adapter
            .start_receiver(
                ReceiverConfig {
                    local_device_name: "RxPC".to_owned(),
                    prefer_5ghz: true,
                    save_dir: save_dir.clone(),
                    auto_accept: true,
                },
                rx_ev_tx,
            )
            .await
            .expect("start rx");

        let cancel = TransferCancelToken::new();
        let cancel_rx_trigger = cancel.clone();
        let rx_driver = tokio::spawn(async move {
            while let Some(ev) = rx_ev_rx.recv().await {
                match ev {
                    ReceiverEvent::TransferStarted { .. } => {
                        cancel_rx_trigger.cancel();
                    }
                    ReceiverEvent::TransferFinished { result, .. } => return result,
                    _ => {}
                }
            }
            Ok(())
        });

        let tx_adapter =
            LanDirectAdapter::with_test_options(IpAddr::V4(Ipv4Addr::LOCALHOST), None, false);
        let peer = tx_adapter
            .register_peer_for_test(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                rx_adapter.bound_port(),
                true,
                "RxPC",
                "rx-fp-cancel",
            )
            .await;
        let (tx_ev_tx, _tx_ev_rx) = mpsc::unbounded_channel();
        let res = tx_adapter
            .send_files(
                "TxPhone".to_owned(),
                peer,
                vec![src_file],
                true,
                cancel,
                tx_ev_tx,
            )
            .await;
        let rx_res = rx_driver.await.expect("rx join");
        assert!(matches!(res, Err(TransferError::Cancelled)));
        assert!(matches!(rx_res, Err(TransferError::Cancelled)));
    }

    #[test]
    fn lan_adapter_persists_fingerprint_across_restarts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id_path = dir.path().join("lan-identity.json");

        let first = LanDirectAdapter::with_identity_path(Some(id_path.clone()));
        let second = LanDirectAdapter::with_identity_path(Some(id_path));
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.fingerprint().len(), 64);
    }
}
