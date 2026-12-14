//! Google Nearby Share / Quick Share over Wi-Fi LAN:
//! mDNS (`_FC9F5ED42C8A._tcp.local.`) discovery + advertisement, UKEY2 ECDH-P256 handshake,
//! AES-256-CBC + HMAC-SHA256 `SecureMessage` channel, and Protobuf file transfer.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use prost::Message as _;
use rand::Rng as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use zenshare_mta::archive::{ExtractedFile, collect_zip_inputs};
use zenshare_mta::nearby_share::{
    D2dSessionCipher, FILE_CHUNK_BYTES, MAX_FRAME_LEN, NEARBY_BLE_ADV_UUID16,
    NEARBY_FAST_INIT_UUID16, NEARBY_MDNS_SERVICE_TYPE, NearbyDeviceType, build_ukey2_client_init,
    decode_endpoint_info, decode_mdns_endpoint_id, decode_mdns_txt_n, encode_endpoint_info,
    encode_mdns_service_name, encode_mdns_txt_n, finish_ukey2_client_handshake,
    finish_ukey2_server_handshake, generate_ukey2_keypair, handle_ukey2_client_init,
    infer_mime_and_file_type, proto, wrap_sharing_frame_chunks,
};
use zenshare_mta::{ProtocolKind, TransferPhase};

use crate::adapter::{
    BoxFuture, DiscoveryHandle, IncomingTransferOffer, LivePeer, ProtocolAdapter, RadioCheck,
    ReceiverConfig, ReceiverEvent, ReceiverHandle, TransferCancelToken, TransferError,
    TransferEvent, TransferOutcomeInfo,
};
use crate::ble_bus::{BleAdvFrame, BleRadioBus, BleScanSubscription};
use crate::lan_protocol::{
    allocate_unique_dest_path, infer_brand_from_lan_info, sanitize_lan_relative_path,
};

const OFFER_DECISION_TIMEOUT: Duration = Duration::from_secs(90);
const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(60);
const DISCOVERY_TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const PEER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const PEER_REVERIFY_INTERVAL: Duration = Duration::from_secs(45);
const BLE_REANNOUNCE_MIN_INTERVAL: Duration = Duration::from_secs(15);
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(150);

static NEXT_RX_SESSION_ID: AtomicU64 = AtomicU64::new(40_000);

/// Bidirectional Wi-Fi LAN adapter implementing Google Nearby Share / Quick Share.
pub struct NearbyShareAdapter {
    endpoint_id: [u8; 4],
    active_fullname: Arc<StdMutex<Option<String>>>,
    ble_bus: Option<Arc<BleRadioBus>>,
}

impl Default for NearbyShareAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl NearbyShareAdapter {
    /// Create a Nearby Share adapter without BLE wake integration (used by loopback tests).
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoint_id: random_endpoint_id(),
            active_fullname: Arc::new(StdMutex::new(None)),
            ble_bus: None,
        }
    }

    /// Create a Nearby Share adapter sharing the host [`BleRadioBus`] for `0xFE2C` / `0xFEF3` wake.
    #[must_use]
    pub fn with_ble_bus(ble_bus: Arc<BleRadioBus>) -> Self {
        Self {
            endpoint_id: random_endpoint_id(),
            active_fullname: Arc::new(StdMutex::new(None)),
            ble_bus: Some(ble_bus),
        }
    }
}

fn random_endpoint_id() -> [u8; 4] {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    [
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
    ]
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

fn list_all_host_ipv4s() -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                ips.push(v4.ip);
            }
        }
    }
    for ip in list_host_lan_ipv4s() {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

fn select_remote_ipv4(advertised: &[Ipv4Addr], local_ips: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    if advertised.is_empty()
        || advertised
            .iter()
            .any(|ip| ip.is_loopback() || local_ips.contains(ip))
    {
        return None;
    }
    advertised
        .iter()
        .copied()
        .find(|ip| !ip.is_unspecified() && !ip.is_link_local())
        .or_else(|| advertised.iter().copied().find(|ip| !ip.is_unspecified()))
}

fn sanitize_mdns_hostname(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
        } else if ch.is_whitespace() || ch == '_' {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let label = if trimmed.is_empty() {
        "ZenShare"
    } else {
        trimmed
    };
    format!("{label}.local.")
}

fn hex_bytes_4(bytes: [u8; 4]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn fallback_endpoint_id_hex(fullname: &str) -> String {
    let mut hash: u32 = 0x811C_9DC5;
    for b in fullname.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

fn build_mdns_service_info(
    endpoint_id: [u8; 4],
    local_device_name: &str,
    port: u16,
) -> Result<ServiceInfo, String> {
    let svc_name = encode_mdns_service_name(endpoint_id);
    let host_fqdn = sanitize_mdns_hostname(local_device_name);
    let random16: [u8; 16] = rand::random();
    let txt_n = encode_mdns_txt_n(NearbyDeviceType::Laptop, local_device_name, random16);
    let props = [("n", txt_n)];
    let info = ServiceInfo::new(
        NEARBY_MDNS_SERVICE_TYPE,
        &svc_name,
        &host_fqdn,
        "",
        port,
        &props[..],
    )
    .map_err(|e| format!("failed to construct Nearby Share ServiceInfo: {e}"))?
    .enable_addr_auto();
    Ok(info)
}

impl ProtocolAdapter for NearbyShareAdapter {
    fn kind(&self) -> ProtocolKind {
        ProtocolKind::NearbyShare
    }

    fn supports_discovery(&self) -> bool {
        true
    }

    fn supports_receive(&self) -> bool {
        true
    }

    fn probe_radios(&self) -> BoxFuture<'_, RadioCheck> {
        Box::pin(async {
            let ips = list_host_lan_ipv4s();
            let detail = if ips.is_empty() {
                "No active LAN IPv4 interface detected for Nearby Share mDNS".to_owned()
            } else {
                let first = ips[0];
                format!("Nearby Share / Quick Share mDNS ready ({first})")
            };
            RadioCheck {
                bluetooth_available: false,
                wifi_direct_available: !ips.is_empty(),
                ble_peripheral_supported: false,
                bluetooth_detail: None,
                wifi_direct_detail: Some(detail),
                ble_peripheral_detail: None,
            }
        })
    }

    fn start_discovery(
        &self,
        peer_tx: mpsc::UnboundedSender<LivePeer>,
    ) -> BoxFuture<'_, Result<DiscoveryHandle, String>> {
        let active_fullname = Arc::clone(&self.active_fullname);
        Box::pin(async move {
            let daemon = ServiceDaemon::new()
                .map_err(|e| format!("Nearby Share mDNS daemon init failed: {e}"))?;
            let browse_rx = daemon
                .browse(NEARBY_MDNS_SERVICE_TYPE)
                .map_err(|e| format!("Nearby Share mDNS browse failed: {e}"))?;

            let (stop_tx, stop_rx) = oneshot::channel();
            tokio::spawn(run_mdns_discovery_loop(
                daemon,
                browse_rx,
                active_fullname,
                peer_tx,
                stop_rx,
            ));
            Ok(DiscoveryHandle::new(stop_tx))
        })
    }

    fn start_receiver(
        &self,
        config: ReceiverConfig,
        events_tx: mpsc::UnboundedSender<ReceiverEvent>,
    ) -> BoxFuture<'_, Result<ReceiverHandle, String>> {
        let endpoint_id = self.endpoint_id;
        let active_fullname = Arc::clone(&self.active_fullname);
        let ble_bus = self.ble_bus.clone();
        Box::pin(async move {
            let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
            let (bound_addr, tcp_handle) =
                start_tcp_receiver_on(bind_addr, config.clone(), events_tx).await?;

            let service_info =
                build_mdns_service_info(endpoint_id, &config.local_device_name, bound_addr.port())?;
            let fullname = service_info.get_fullname().to_owned();

            let daemon = ServiceDaemon::new()
                .map_err(|e| format!("Nearby Share mDNS advertiser init failed: {e}"))?;
            daemon
                .register(service_info.clone())
                .map_err(|e| format!("Nearby Share mDNS register failed: {e}"))?;

            if let Ok(mut guard) = active_fullname.lock() {
                *guard = Some(fullname.clone());
            }
            info!(%fullname, port = bound_addr.port(), "[NEARBY] mDNS service advertised");

            let ble_sub = ble_bus.and_then(|bus| match bus.subscribe() {
                Ok(sub) => Some(sub),
                Err(err) => {
                    warn!(%err, "[NEARBY-BLE] failed to subscribe for Quick Share wake scans");
                    None
                }
            });

            let (stop_tx, stop_rx) = oneshot::channel();
            tokio::spawn(run_nearby_receiver_lifecycle(
                daemon,
                service_info,
                fullname,
                active_fullname,
                tcp_handle,
                ble_sub,
                stop_rx,
            ));

            Ok(ReceiverHandle::new(stop_tx))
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
        let endpoint_id = self.endpoint_id;
        Box::pin(async move {
            send_files_impl(
                endpoint_id,
                local_device_name,
                peer,
                paths,
                cancel,
                events_tx,
            )
            .await
        })
    }
}

fn frame_mentions_nearby_ble(frame: &BleAdvFrame) -> Option<u16> {
    for (uuid16, _) in frame.parsed_service_data_16() {
        if matches!(uuid16, NEARBY_FAST_INIT_UUID16 | NEARBY_BLE_ADV_UUID16) {
            return Some(uuid16);
        }
    }
    for uuid in &frame.service_uuids {
        let raw = uuid.as_u128();
        if (raw & 0x0000_0000_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF)
            == 0x0000_0000_0000_1000_8000_0080_5F9B_34FB
        {
            let short = u16::try_from((raw >> 96) & 0xFFFF).ok()?;
            if matches!(short, NEARBY_FAST_INIT_UUID16 | NEARBY_BLE_ADV_UUID16) {
                return Some(short);
            }
        }
    }
    None
}

async fn run_nearby_receiver_lifecycle(
    daemon: ServiceDaemon,
    service_info: ServiceInfo,
    fullname: String,
    active_fullname: Arc<StdMutex<Option<String>>>,
    mut tcp_handle: ReceiverHandle,
    mut ble_sub: Option<BleScanSubscription>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let mut last_reannounce = Instant::now()
        .checked_sub(BLE_REANNOUNCE_MIN_INTERVAL)
        .unwrap_or_else(Instant::now);

    loop {
        if let Some(sub) = ble_sub.as_mut() {
            tokio::select! {
                _ = &mut stop_rx => break,
                frame_opt = sub.recv() => {
                    let Some(frame) = frame_opt else {
                        ble_sub = None;
                        continue;
                    };
                    if let Some(uuid16) = frame_mentions_nearby_ble(&frame)
                        && last_reannounce.elapsed() >= BLE_REANNOUNCE_MIN_INTERVAL
                    {
                        last_reannounce = Instant::now();
                        debug!(
                            uuid = format_args!("0x{uuid16:04X}"),
                            rssi = frame.rssi,
                            %fullname,
                            "[NEARBY-BLE] Detected nearby Quick Share BLE; refreshing mDNS advertisement"
                        );
                        if let Err(err) = daemon.register(service_info.clone()) {
                            warn!(%err, "[NEARBY] mDNS re-register failed");
                        }
                    }
                }
            }
        } else {
            let _ = (&mut stop_rx).await;
            break;
        }
    }

    tcp_handle.stop();
    if let Ok(mut guard) = active_fullname.lock()
        && guard.as_deref() == Some(fullname.as_str())
    {
        *guard = None;
    }
    if let Ok(unreg) = daemon.unregister(&fullname) {
        let _ = unreg.recv_async().await;
    }
    let _ = daemon.shutdown();
    info!("[NEARBY] mDNS service stopped");
}

struct CachedNearbyPeer {
    peer: LivePeer,
    addr: SocketAddr,
    last_verified: Instant,
}

fn tick_cached_peers(
    active_peers: &mut HashMap<String, CachedNearbyPeer>,
    peer_tx: &mpsc::UnboundedSender<LivePeer>,
    dead_tx: &mpsc::UnboundedSender<String>,
) {
    let now = Instant::now();
    for (fullname, entry) in active_peers.iter_mut() {
        entry.peer.seen_at = now;
        let _ = peer_tx.send(entry.peer.clone());
        if entry.last_verified.elapsed() >= PEER_REVERIFY_INTERVAL {
            entry.last_verified = now;
            let addr = entry.addr;
            let name_key = fullname.clone();
            let dead_tx = dead_tx.clone();
            tokio::spawn(async move {
                let reachable = matches!(
                    tokio::time::timeout(DISCOVERY_TCP_PROBE_TIMEOUT, TcpStream::connect(addr))
                        .await,
                    Ok(Ok(_))
                );
                if !reachable {
                    let _ = dead_tx.send(name_key);
                }
            });
        }
    }
}

async fn run_mdns_discovery_loop(
    daemon: ServiceDaemon,
    browse_rx: mdns_sd::Receiver<ServiceEvent>,
    active_fullname: Arc<StdMutex<Option<String>>>,
    peer_tx: mpsc::UnboundedSender<LivePeer>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    info!(
        service_type = NEARBY_MDNS_SERVICE_TYPE,
        "[NEARBY] mDNS discovery started"
    );

    #[cfg(target_os = "windows")]
    let _fast_init_guard = match crate::windows_ble_peripheral::start_nearby_fast_init_advertiser()
        .await
    {
        Ok(guard) => Some(guard),
        Err(err) => {
            warn!(
                %err,
                "[NEARBY-BLE] 0xFE2C Fast Initiation beacon unavailable; continuing mDNS-only scan"
            );
            None
        }
    };

    let (resolved_tx, mut resolved_rx) =
        mpsc::unbounded_channel::<(String, LivePeer, SocketAddr)>();
    let (dead_tx, mut dead_rx) = mpsc::unbounded_channel::<String>();
    let mut active_peers: HashMap<String, CachedNearbyPeer> = HashMap::new();
    let mut heartbeat = tokio::time::interval(PEER_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            ev = browse_rx.recv_async() => {
                let Ok(event) = ev else {
                    break;
                };
                match event {
                    ServiceEvent::ServiceFound(_, fullname) => {
                        debug!(%fullname, "[NEARBY] mDNS service found");
                    }
                    ServiceEvent::ServiceResolved(info) => {
                        handle_mdns_resolved(&info, &active_fullname, &resolved_tx);
                    }
                    ServiceEvent::ServiceRemoved(_, fullname)
                        if active_peers.remove(&fullname).is_some() =>
                    {
                        debug!(%fullname, "[NEARBY] mDNS service removed");
                    }
                    _ => {}
                }
            }
            Some((fullname, peer, addr)) = resolved_rx.recv() => {
                let _ = peer_tx.send(peer.clone());
                active_peers.insert(
                    fullname,
                    CachedNearbyPeer {
                        peer,
                        addr,
                        last_verified: Instant::now(),
                    },
                );
            }
            Some(dead_fullname) = dead_rx.recv() => {
                if active_peers.remove(&dead_fullname).is_some() {
                    info!(fullname = %dead_fullname, "[NEARBY] Dropped unreachable Quick Share peer");
                }
            }
            _ = heartbeat.tick() => {
                tick_cached_peers(&mut active_peers, &peer_tx, &dead_tx);
            }
        }
    }
    let _ = daemon.stop_browse(NEARBY_MDNS_SERVICE_TYPE);
    let _ = daemon.shutdown();
    info!("[NEARBY] mDNS discovery stopped");
}

fn handle_mdns_resolved(
    info: &ServiceInfo,
    active_fullname: &Arc<StdMutex<Option<String>>>,
    resolved_tx: &mpsc::UnboundedSender<(String, LivePeer, SocketAddr)>,
) {
    let fullname = info.get_fullname().to_owned();
    if let Ok(guard) = active_fullname.lock()
        && guard.as_deref() == Some(fullname.as_str())
    {
        debug!(%fullname, "[NEARBY] ignoring own advertised fullname");
        return;
    }

    let advertised: Vec<Ipv4Addr> = info.get_addresses_v4().into_iter().copied().collect();
    let local_ips = list_all_host_ipv4s();
    let Some(remote_ip) = select_remote_ipv4(&advertised, &local_ips) else {
        debug!(%fullname, ?advertised, "[NEARBY] ignoring self or empty IPv4 list");
        return;
    };

    let Some(n_txt) = info.get_property_val_str("n") else {
        debug!(%fullname, %remote_ip, "[NEARBY] ignoring mDNS service without TXT n=");
        return;
    };
    let Ok((_device_type, device_name)) = decode_mdns_txt_n(n_txt) else {
        debug!(%fullname, %remote_ip, "[NEARBY] failed to decode TXT n=");
        return;
    };

    let port = info.get_port();
    if port == 0 {
        debug!(%fullname, %remote_ip, "[NEARBY] ignoring mDNS service with port=0");
        return;
    }

    let id_hex = decode_mdns_endpoint_id(&fullname)
        .map_or_else(|| fallback_endpoint_id_hex(&fullname), hex_bytes_4);
    let key = format!("nearby:{id_hex}");
    let display_name = if device_name.trim().is_empty() {
        format!("Quick Share ({id_hex})")
    } else {
        device_name
    };
    let lan_address = format!("{remote_ip}:{port}");
    let resolved_tx = resolved_tx.clone();

    tokio::spawn(async move {
        let addr = SocketAddr::new(IpAddr::V4(remote_ip), port);
        if matches!(
            tokio::time::timeout(DISCOVERY_TCP_PROBE_TIMEOUT, TcpStream::connect(addr)).await,
            Ok(Ok(_))
        ) {
            info!(%key, name = %display_name, %lan_address, "[NEARBY] Discovered Quick Share peer");
            let brand = infer_brand_from_lan_info(None, &display_name);
            let peer = LivePeer {
                key,
                name: display_name,
                brand,
                brand_id: None,
                protocol: ProtocolKind::NearbyShare,
                ble_address: None,
                lan_address: Some(lan_address),
                xiaomi_device_id: None,
                supports_5ghz: true,
                rssi: None,
                seen_at: Instant::now(),
            };
            let _ = resolved_tx.send((fullname, peer, addr));
        } else {
            debug!(%fullname, %lan_address, "[NEARBY] mDNS resolved but TCP probe timed out/refused");
        }
    });
}

/// Bind only the Nearby Share TCP listener (used by production mDNS receiver and unit tests).
pub(crate) async fn start_tcp_receiver_on(
    bind_addr: SocketAddr,
    config: ReceiverConfig,
    events_tx: mpsc::UnboundedSender<ReceiverEvent>,
) -> Result<(SocketAddr, ReceiverHandle), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Nearby Share TCP bind {bind_addr} failed: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Nearby Share TCP local_addr failed: {e}"))?;

    let (stop_tx, mut stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote_addr)) = accepted else {
                        break;
                    };
                    let cfg = config.clone();
                    let ev_tx = events_tx.clone();
                    let id = NEXT_RX_SESSION_ID.fetch_add(1, Ordering::AcqRel);
                    tokio::spawn(async move {
                        run_inbound_session(id, stream, remote_addr, cfg, ev_tx).await;
                    });
                }
            }
        }
    });

    Ok((local_addr, ReceiverHandle::new(stop_tx)))
}

async fn read_len_frame(stream: &mut TcpStream) -> Result<Vec<u8>, TransferError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(FRAME_IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| TransferError::Timeout("reading Nearby Share frame length".to_owned()))?
        .map_err(|e| TransferError::Server(format!("Nearby Share read frame length: {e}")))?;

    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| TransferError::Server("frame length overflow".to_owned()))?;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(TransferError::Server(format!(
            "invalid Nearby Share frame length {len}"
        )));
    }

    let mut payload = vec![0u8; len];
    tokio::time::timeout(FRAME_IO_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| TransferError::Timeout("reading Nearby Share frame payload".to_owned()))?
        .map_err(|e| TransferError::Server(format!("Nearby Share read frame payload: {e}")))?;
    Ok(payload)
}

async fn write_len_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<(), TransferError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| TransferError::Server("frame exceeds u32 length".to_owned()))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    tokio::time::timeout(FRAME_IO_TIMEOUT, stream.write_all(&buf))
        .await
        .map_err(|_| TransferError::Timeout("writing Nearby Share frame".to_owned()))?
        .map_err(|e| TransferError::Server(format!("Nearby Share write frame: {e}")))?;
    Ok(())
}

async fn send_encrypted_offline(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
    frame: &proto::offline::OfflineFrame,
) -> Result<(), TransferError> {
    let iv: [u8; 16] = rand::random();
    let encoded = cipher
        .encrypt_offline_frame(frame, iv)
        .map_err(|e| TransferError::Server(format!("encrypt Nearby frame: {e}")))?;
    write_len_frame(stream, &encoded).await
}

async fn send_encrypted_sharing(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
    frame: &proto::sharing::Frame,
) -> Result<(), TransferError> {
    let payload_id: i64 = rand::random();
    let [data_frame, last_frame] = wrap_sharing_frame_chunks(frame, payload_id);
    send_encrypted_offline(stream, cipher, &data_frame).await?;
    send_encrypted_offline(stream, cipher, &last_frame).await
}

async fn send_keepalive_ack(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
) -> Result<(), TransferError> {
    let frame = proto::offline::OfflineFrame {
        version: Some(proto::offline::VERSION_V1),
        v1: Some(proto::offline::V1Frame {
            r#type: Some(proto::offline::FT_KEEP_ALIVE),
            connection_request: None,
            connection_response: None,
            payload_transfer: None,
            keep_alive: Some(proto::offline::KeepAliveFrame { ack: Some(true) }),
            disconnection: None,
        }),
    };
    send_encrypted_offline(stream, cipher, &frame).await
}

async fn send_disconnection(stream: &mut TcpStream, cipher: Option<&mut D2dSessionCipher>) {
    let frame = proto::offline::OfflineFrame {
        version: Some(proto::offline::VERSION_V1),
        v1: Some(proto::offline::V1Frame {
            r#type: Some(proto::offline::FT_DISCONNECTION),
            connection_request: None,
            connection_response: None,
            payload_transfer: None,
            keep_alive: None,
            disconnection: Some(proto::offline::DisconnectionFrame {
                request_safe_to_disconnect: None,
                ack_safe_to_disconnect: None,
            }),
        }),
    };
    if let Some(c) = cipher {
        let _ = send_encrypted_offline(stream, c, &frame).await;
    } else {
        let _ = write_len_frame(stream, &frame.encode_to_vec()).await;
    }
}

fn build_connection_response_frame(accept: bool) -> proto::offline::OfflineFrame {
    let response = if accept {
        proto::offline::RESPONSE_ACCEPT
    } else {
        proto::offline::RESPONSE_REJECT
    };
    proto::offline::OfflineFrame {
        version: Some(proto::offline::VERSION_V1),
        v1: Some(proto::offline::V1Frame {
            r#type: Some(proto::offline::FT_CONNECTION_RESPONSE),
            connection_request: None,
            connection_response: Some(proto::offline::ConnectionResponseFrame {
                status: None,
                handshake_data: None,
                response: Some(response),
                os_info: Some(proto::offline::OsInfo {
                    r#type: Some(proto::offline::OS_WINDOWS),
                }),
                multiplex_socket_bitmask: None,
                nearby_connections_version: None,
            }),
            payload_transfer: None,
            keep_alive: None,
            disconnection: None,
        }),
    }
}

fn build_paired_key_encryption_frame() -> proto::sharing::Frame {
    let mut rng = rand::thread_rng();
    let mut secret_id_hash = vec![0u8; 6];
    let mut signed_data = vec![0u8; 72];
    rng.fill(&mut secret_id_hash[..]);
    rng.fill(&mut signed_data[..]);
    proto::sharing::Frame {
        version: Some(proto::sharing::VERSION_V1),
        v1: Some(proto::sharing::V1Frame {
            r#type: Some(proto::sharing::FT_PAIRED_KEY_ENCRYPTION),
            introduction: None,
            connection_response: None,
            paired_key_encryption: Some(proto::sharing::PairedKeyEncryptionFrame {
                signed_data: Some(signed_data),
                secret_id_hash: Some(secret_id_hash),
                optional_signed_data: None,
            }),
            paired_key_result: None,
        }),
    }
}

fn build_paired_key_result_frame() -> proto::sharing::Frame {
    proto::sharing::Frame {
        version: Some(proto::sharing::VERSION_V1),
        v1: Some(proto::sharing::V1Frame {
            r#type: Some(proto::sharing::FT_PAIRED_KEY_RESULT),
            introduction: None,
            connection_response: None,
            paired_key_encryption: None,
            paired_key_result: Some(proto::sharing::PairedKeyResultFrame {
                status: Some(proto::sharing::PKR_UNABLE),
            }),
        }),
    }
}

fn build_sharing_response_frame(status: i32) -> proto::sharing::Frame {
    proto::sharing::Frame {
        version: Some(proto::sharing::VERSION_V1),
        v1: Some(proto::sharing::V1Frame {
            r#type: Some(proto::sharing::FT_RESPONSE),
            introduction: None,
            connection_response: Some(proto::sharing::ConnectionResponseFrame {
                status: Some(status),
            }),
            paired_key_encryption: None,
            paired_key_result: None,
        }),
    }
}

fn build_sharing_cancel_frame() -> proto::sharing::Frame {
    proto::sharing::Frame {
        version: Some(proto::sharing::VERSION_V1),
        v1: Some(proto::sharing::V1Frame {
            r#type: Some(proto::sharing::FT_CANCEL),
            introduction: None,
            connection_response: None,
            paired_key_encryption: None,
            paired_key_result: None,
        }),
    }
}

enum DecryptedPacket {
    SharingSetup(proto::sharing::Frame),
    FilePayload(proto::offline::PayloadTransferFrame),
    Disconnection,
}

#[derive(Default)]
struct EncryptedReader {
    byte_buffers: HashMap<i64, Vec<u8>>,
}

impl EncryptedReader {
    async fn next_packet(
        &mut self,
        stream: &mut TcpStream,
        cipher: &mut D2dSessionCipher,
    ) -> Result<DecryptedPacket, TransferError> {
        loop {
            let raw = read_len_frame(stream).await?;
            let frame = cipher
                .decrypt_secure_message(&raw)
                .map_err(|e| TransferError::Server(format!("decrypt Nearby frame: {e}")))?;
            let Some(v1) = frame.v1 else {
                continue;
            };
            match v1.r#type.unwrap_or_default() {
                proto::offline::FT_KEEP_ALIVE => {
                    let is_ack = v1.keep_alive.as_ref().and_then(|k| k.ack).unwrap_or(false);
                    if !is_ack {
                        send_keepalive_ack(stream, cipher).await?;
                    }
                }
                proto::offline::FT_DISCONNECTION => {
                    return Ok(DecryptedPacket::Disconnection);
                }
                proto::offline::FT_PAYLOAD_TRANSFER => {
                    let Some(pt) = v1.payload_transfer else {
                        continue;
                    };
                    let payload_type = pt
                        .payload_header
                        .as_ref()
                        .and_then(|h| h.r#type)
                        .unwrap_or_default();
                    if payload_type == proto::offline::PAYLOAD_FILE {
                        return Ok(DecryptedPacket::FilePayload(pt));
                    }
                    if payload_type == proto::offline::PAYLOAD_BYTES
                        && let Some(sharing) = self.push_bytes_chunk(&pt)?
                    {
                        return Ok(DecryptedPacket::SharingSetup(sharing));
                    }
                }
                _ => {}
            }
        }
    }

    fn push_bytes_chunk(
        &mut self,
        pt: &proto::offline::PayloadTransferFrame,
    ) -> Result<Option<proto::sharing::Frame>, TransferError> {
        let header = pt
            .payload_header
            .as_ref()
            .ok_or_else(|| TransferError::Server("PayloadTransfer missing header".to_owned()))?;
        let chunk = pt
            .payload_chunk
            .as_ref()
            .ok_or_else(|| TransferError::Server("PayloadTransfer missing chunk".to_owned()))?;
        let payload_id = header.id.unwrap_or_default();
        let total = usize::try_from(header.total_size.unwrap_or(0))
            .map_err(|_| TransferError::Server("negative BYTES total_size".to_owned()))?;
        if total > MAX_FRAME_LEN {
            self.byte_buffers.remove(&payload_id);
            return Err(TransferError::Server(format!(
                "Nearby BYTES payload exceeds max length: {total}"
            )));
        }

        let buf = self
            .byte_buffers
            .entry(payload_id)
            .or_insert_with(|| Vec::with_capacity(total));
        let expected_offset = i64::try_from(buf.len()).unwrap_or(i64::MAX);
        if chunk.offset.unwrap_or_default() != expected_offset {
            self.byte_buffers.remove(&payload_id);
            return Err(TransferError::Server(
                "unexpected Nearby BYTES chunk offset".to_owned(),
            ));
        }
        if let Some(body) = &chunk.body {
            if buf.len().saturating_add(body.len()) > MAX_FRAME_LEN {
                self.byte_buffers.remove(&payload_id);
                return Err(TransferError::Server(
                    "Nearby BYTES buffer exceeded max frame length".to_owned(),
                ));
            }
            buf.extend_from_slice(body);
        }

        let flags = chunk.flags.unwrap_or_default();
        if (flags & proto::offline::CHUNK_LAST) != 0 {
            let full = self.byte_buffers.remove(&payload_id).unwrap_or_default();
            let decoded = proto::sharing::Frame::decode(full.as_slice())
                .map_err(|e| TransferError::Server(format!("decode sharing::Frame: {e}")))?;
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }
}

async fn server_handshake(
    stream: &mut TcpStream,
) -> Result<(D2dSessionCipher, String), TransferError> {
    let conn_req_bytes = read_len_frame(stream).await?;
    let conn_req = proto::offline::OfflineFrame::decode(conn_req_bytes.as_slice())
        .map_err(|e| TransferError::Server(format!("decode ConnectionRequest: {e}")))?;
    let sender_name = extract_sender_name(&conn_req)?;

    let client_init_wire = read_len_frame(stream).await?;
    let (server_secret, server_pub) = generate_ukey2_keypair();
    let server_rand: [u8; 32] = rand::random();
    let (commitment, server_init_wire) =
        handle_ukey2_client_init(&client_init_wire, &server_pub, server_rand)
            .map_err(|e| TransferError::Server(format!("UKEY2 ClientInit failed: {e}")))?;
    write_len_frame(stream, &server_init_wire).await?;

    let client_finish_wire = read_len_frame(stream).await?;
    let mut cipher = finish_ukey2_server_handshake(
        &server_secret,
        &commitment,
        &client_init_wire,
        &server_init_wire,
        &client_finish_wire,
    )
    .map_err(|e| TransferError::Server(format!("UKEY2 ClientFinish failed: {e}")))?;

    let peer_resp_bytes = read_len_frame(stream).await?;
    let peer_resp = proto::offline::OfflineFrame::decode(peer_resp_bytes.as_slice())
        .map_err(|e| TransferError::Server(format!("decode ConnectionResponse: {e}")))?;
    validate_connection_response(&peer_resp)?;

    let local_resp = build_connection_response_frame(true);
    write_len_frame(stream, &local_resp.encode_to_vec()).await?;

    let paired_enc = build_paired_key_encryption_frame();
    send_encrypted_sharing(stream, &mut cipher, &paired_enc).await?;

    Ok((cipher, sender_name))
}

fn extract_sender_name(frame: &proto::offline::OfflineFrame) -> Result<String, TransferError> {
    let v1 = frame
        .v1
        .as_ref()
        .ok_or_else(|| TransferError::Server("ConnectionRequest missing v1".to_owned()))?;
    if v1.r#type != Some(proto::offline::FT_CONNECTION_REQUEST) {
        return Err(TransferError::Server(format!(
            "expected ConnectionRequest, got {:?}",
            v1.r#type
        )));
    }
    let req = v1
        .connection_request
        .as_ref()
        .ok_or_else(|| TransferError::Server("missing connection_request body".to_owned()))?;
    if let Some(info) = &req.endpoint_info
        && let Ok((_, name)) = decode_endpoint_info(info)
        && !name.trim().is_empty()
    {
        return Ok(name);
    }
    if let Some(raw_name) = &req.endpoint_name
        && let Ok(name) = std::str::from_utf8(raw_name)
        && !name.trim().is_empty()
    {
        return Ok(name.trim().to_owned());
    }
    Ok("Nearby Device".to_owned())
}

fn validate_connection_response(frame: &proto::offline::OfflineFrame) -> Result<(), TransferError> {
    let v1 = frame
        .v1
        .as_ref()
        .ok_or_else(|| TransferError::Server("ConnectionResponse missing v1".to_owned()))?;
    if v1.r#type != Some(proto::offline::FT_CONNECTION_RESPONSE) {
        return Err(TransferError::Server(format!(
            "expected ConnectionResponse, got {:?}",
            v1.r#type
        )));
    }
    let resp = v1
        .connection_response
        .as_ref()
        .ok_or_else(|| TransferError::Server("missing connection_response body".to_owned()))?;
    if resp.response != Some(proto::offline::RESPONSE_ACCEPT) {
        return Err(TransferError::Rejected);
    }
    Ok(())
}

async fn await_inbound_introduction(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
    reader: &mut EncryptedReader,
) -> Result<Vec<proto::sharing::FileMetadata>, TransferError> {
    let mut paired_result_sent = false;
    loop {
        let packet = reader.next_packet(stream, cipher).await?;
        let sharing = match packet {
            DecryptedPacket::SharingSetup(frame) => frame,
            DecryptedPacket::Disconnection => return Err(TransferError::Cancelled),
            DecryptedPacket::FilePayload(_) => {
                return Err(TransferError::Server(
                    "unexpected file payload before Introduction".to_owned(),
                ));
            }
        };
        let Some(v1) = sharing.v1 else {
            continue;
        };
        match v1.r#type.unwrap_or_default() {
            proto::sharing::FT_CANCEL => {
                send_disconnection(stream, Some(cipher)).await;
                return Err(TransferError::Cancelled);
            }
            proto::sharing::FT_PAIRED_KEY_ENCRYPTION => {
                if !paired_result_sent {
                    let res = build_paired_key_result_frame();
                    send_encrypted_sharing(stream, cipher, &res).await?;
                    paired_result_sent = true;
                }
            }
            proto::sharing::FT_PAIRED_KEY_RESULT => {}
            proto::sharing::FT_INTRODUCTION => {
                let intro = v1.introduction.ok_or_else(|| {
                    TransferError::Server("IntroductionFrame missing body".to_owned())
                })?;
                if intro.file_metadata.is_empty() {
                    let rej = build_sharing_response_frame(proto::sharing::RESP_UNSUPPORTED);
                    send_encrypted_sharing(stream, cipher, &rej).await?;
                    send_disconnection(stream, Some(cipher)).await;
                    return Err(TransferError::Rejected);
                }
                return Ok(intro.file_metadata);
            }
            other => debug!(
                frame_type = other,
                "[NEARBY] ignoring setup frame while awaiting intro"
            ),
        }
    }
}

struct PendingInboundFile {
    dest_path: PathBuf,
    display_name: String,
    expected_size: u64,
    bytes_written: u64,
    file: Option<tokio::fs::File>,
}

struct InboundSessionCtx<'a> {
    id: u64,
    sender_name: &'a str,
    pin_code: &'a str,
    config: &'a ReceiverConfig,
    cancel: &'a TransferCancelToken,
    events_tx: &'a mpsc::UnboundedSender<ReceiverEvent>,
    stream: TcpStream,
    cipher: D2dSessionCipher,
    reader: EncryptedReader,
}

async fn request_inbound_consent(
    ctx: &mut InboundSessionCtx<'_>,
    files: &[proto::sharing::FileMetadata],
) -> Result<(), TransferError> {
    let first_name = files
        .first()
        .and_then(|f| f.name.as_deref())
        .unwrap_or("file")
        .to_owned();
    let total_bytes: u64 = files
        .iter()
        .filter_map(|f| u64::try_from(f.size.unwrap_or(0)).ok())
        .sum();

    if ctx.config.auto_accept {
        let _ = ctx.events_tx.send(ReceiverEvent::TransferStarted {
            id: ctx.id,
            sender_name: ctx.sender_name.to_owned(),
            file_name: first_name,
            file_count: files.len(),
            total_bytes,
            cancel: ctx.cancel.clone(),
        });
        return Ok(());
    }

    let (decision_tx, mut decision_rx) = oneshot::channel();
    if ctx
        .events_tx
        .send(ReceiverEvent::Offer(IncomingTransferOffer {
            id: ctx.id,
            sender_name: ctx.sender_name.to_owned(),
            file_name: first_name.clone(),
            file_count: files.len(),
            total_bytes,
            text_content: None,
            pin_code: Some(ctx.pin_code.to_owned()),
            cancel: ctx.cancel.clone(),
            decision_tx,
        }))
        .is_err()
    {
        return Err(TransferError::Cancelled);
    }

    let deadline = tokio::time::sleep(OFFER_DECISION_TIMEOUT);
    tokio::pin!(deadline);

    let accepted = loop {
        tokio::select! {
            () = &mut deadline => break false,
            res = &mut decision_rx => break res.unwrap_or(false),
            pkt = ctx.reader.next_packet(&mut ctx.stream, &mut ctx.cipher) => {
                match pkt? {
                    DecryptedPacket::Disconnection => return Err(TransferError::Cancelled),
                    DecryptedPacket::SharingSetup(frame)
                        if frame.v1.as_ref().and_then(|v| v.r#type) == Some(proto::sharing::FT_CANCEL) =>
                    {
                        send_disconnection(&mut ctx.stream, Some(&mut ctx.cipher)).await;
                        return Err(TransferError::Cancelled);
                    }
                    _ => {}
                }
            }
        }
    };

    if !accepted || ctx.cancel.is_cancelled() {
        let rej = build_sharing_response_frame(proto::sharing::RESP_REJECT);
        let _ = send_encrypted_sharing(&mut ctx.stream, &mut ctx.cipher, &rej).await;
        send_disconnection(&mut ctx.stream, Some(&mut ctx.cipher)).await;
        return Err(TransferError::Rejected);
    }

    let _ = ctx.events_tx.send(ReceiverEvent::TransferStarted {
        id: ctx.id,
        sender_name: ctx.sender_name.to_owned(),
        file_name: first_name,
        file_count: files.len(),
        total_bytes,
        cancel: ctx.cancel.clone(),
    });
    Ok(())
}

async fn prepare_inbound_files(
    save_dir: &Path,
    metas: &[proto::sharing::FileMetadata],
) -> Result<(HashMap<i64, PendingInboundFile>, u64), TransferError> {
    tokio::fs::create_dir_all(save_dir)
        .await
        .map_err(|e| TransferError::Server(format!("create save_dir: {e}")))?;
    let mut map = HashMap::with_capacity(metas.len());
    let mut total_bytes = 0u64;

    for meta in metas {
        let payload_id = meta
            .payload_id
            .ok_or_else(|| TransferError::Server("FileMetadata missing payload_id".to_owned()))?;
        let raw_name = meta.name.as_deref().unwrap_or("file");
        let rel = sanitize_lan_relative_path(raw_name).map_err(TransferError::InvalidFiles)?;
        let dest_path = allocate_unique_dest_path(save_dir, &rel);
        if let Some(parent) = dest_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| TransferError::Server(format!("create dest parent: {e}")))?;
        }
        let expected_size = u64::try_from(meta.size.unwrap_or(0))
            .map_err(|_| TransferError::Server("negative file size in Introduction".to_owned()))?;
        let file = tokio::fs::File::create(&dest_path)
            .await
            .map_err(|e| TransferError::Server(format!("create target file: {e}")))?;

        total_bytes = total_bytes.saturating_add(expected_size);
        let display_name = dest_path
            .file_name()
            .map_or_else(|| raw_name.to_owned(), |n| n.to_string_lossy().into_owned());
        map.insert(
            payload_id,
            PendingInboundFile {
                dest_path,
                display_name,
                expected_size,
                bytes_written: 0,
                file: Some(file),
            },
        );
    }

    Ok((map, total_bytes))
}

async fn receive_file_payloads(
    ctx: &mut InboundSessionCtx<'_>,
    metas: &[proto::sharing::FileMetadata],
) -> Result<(Vec<ExtractedFile>, u64), TransferError> {
    let (mut pending, total_bytes) = prepare_inbound_files(&ctx.config.save_dir, metas).await?;
    let accept_frame = build_sharing_response_frame(proto::sharing::RESP_ACCEPT);
    send_encrypted_sharing(&mut ctx.stream, &mut ctx.cipher, &accept_frame).await?;

    let _ = ctx.events_tx.send(ReceiverEvent::Progress {
        id: ctx.id,
        phase: TransferPhase::Transferring,
        bytes_received: 0,
        total_bytes,
    });

    let mut total_received = 0u64;
    let mut saved = Vec::with_capacity(metas.len());

    while !pending.is_empty() {
        if ctx.cancel.is_cancelled() {
            let cancel_frame = build_sharing_cancel_frame();
            let _ = send_encrypted_sharing(&mut ctx.stream, &mut ctx.cipher, &cancel_frame).await;
            send_disconnection(&mut ctx.stream, Some(&mut ctx.cipher)).await;
            return Err(TransferError::Cancelled);
        }

        let packet = ctx
            .reader
            .next_packet(&mut ctx.stream, &mut ctx.cipher)
            .await?;
        let pt = match packet {
            DecryptedPacket::FilePayload(pt) => pt,
            DecryptedPacket::Disconnection => return Err(TransferError::Cancelled),
            DecryptedPacket::SharingSetup(frame)
                if frame.v1.as_ref().and_then(|v| v.r#type) == Some(proto::sharing::FT_CANCEL) =>
            {
                send_disconnection(&mut ctx.stream, Some(&mut ctx.cipher)).await;
                return Err(TransferError::Cancelled);
            }
            DecryptedPacket::SharingSetup(_) => continue,
        };

        let payload_id = pt
            .payload_header
            .as_ref()
            .and_then(|h| h.id)
            .ok_or_else(|| TransferError::Server("File PayloadTransfer missing id".to_owned()))?;
        let chunk = pt.payload_chunk.ok_or_else(|| {
            TransferError::Server("File PayloadTransfer missing chunk".to_owned())
        })?;
        let entry = pending.get_mut(&payload_id).ok_or_else(|| {
            TransferError::Server(format!("unknown file payload_id {payload_id}"))
        })?;

        let offset = u64::try_from(chunk.offset.unwrap_or(0))
            .map_err(|_| TransferError::Server("negative file chunk offset".to_owned()))?;
        if offset != entry.bytes_written {
            return Err(TransferError::Server(format!(
                "file chunk offset mismatch: got {offset}, expected {}",
                entry.bytes_written
            )));
        }

        if let Some(body) = chunk.body.as_deref()
            && !body.is_empty()
        {
            let next_written = entry
                .bytes_written
                .checked_add(u64::try_from(body.len()).unwrap_or(u64::MAX))
                .ok_or_else(|| TransferError::Server("file offset overflow".to_owned()))?;
            if next_written > entry.expected_size {
                return Err(TransferError::Server(
                    "received file exceeds declared Introduction size".to_owned(),
                ));
            }
            if let Some(file) = entry.file.as_mut() {
                file.write_all(body)
                    .await
                    .map_err(|e| TransferError::Server(format!("write file chunk: {e}")))?;
            }
            entry.bytes_written = next_written;
            total_received = total_received.saturating_add(u64::try_from(body.len()).unwrap_or(0));
            let _ = ctx.events_tx.send(ReceiverEvent::Progress {
                id: ctx.id,
                phase: TransferPhase::Transferring,
                bytes_received: total_received,
                total_bytes,
            });
        }

        let flags = chunk.flags.unwrap_or_default();
        if (flags & proto::offline::CHUNK_LAST) != 0
            && let Some(mut finished) = pending.remove(&payload_id)
        {
            if let Some(mut file) = finished.file.take() {
                file.flush()
                    .await
                    .map_err(|e| TransferError::Server(format!("flush received file: {e}")))?;
            }
            saved.push(ExtractedFile {
                path: finished.dest_path,
                name: finished.display_name,
                size: finished.bytes_written,
            });
        }
    }

    send_disconnection(&mut ctx.stream, Some(&mut ctx.cipher)).await;
    Ok((saved, total_received))
}

async fn run_inbound_session(
    id: u64,
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    config: ReceiverConfig,
    events_tx: mpsc::UnboundedSender<ReceiverEvent>,
) {
    let cancel = TransferCancelToken::new();
    let (mut cipher, sender_name) = match server_handshake(&mut stream).await {
        Ok(ok) => ok,
        Err(err) => {
            warn!(%remote_addr, %err, "[NEARBY] inbound handshake failed");
            return;
        }
    };
    let pin_code = cipher.pin_code().to_owned();
    info!(id, %remote_addr, %sender_name, %pin_code, "[NEARBY] UKEY2 session authenticated");

    let mut reader = EncryptedReader::default();
    let files = match await_inbound_introduction(&mut stream, &mut cipher, &mut reader).await {
        Ok(f) => f,
        Err(err) => {
            warn!(id, %sender_name, %err, "[NEARBY] failed before Introduction");
            return;
        }
    };

    let mut ctx = InboundSessionCtx {
        id,
        sender_name: &sender_name,
        pin_code: &pin_code,
        config: &config,
        cancel: &cancel,
        events_tx: &events_tx,
        stream,
        cipher,
        reader,
    };

    if let Err(err) = request_inbound_consent(&mut ctx, &files).await {
        let _ = events_tx.send(ReceiverEvent::TransferFinished {
            id,
            sender_name,
            saved_files: Vec::new(),
            text_content: None,
            total_bytes: 0,
            result: Err(err),
        });
        return;
    }

    match receive_file_payloads(&mut ctx, &files).await {
        Ok((saved_files, total_bytes)) => {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name,
                saved_files,
                text_content: None,
                total_bytes,
                result: Ok(()),
            });
        }
        Err(err) => {
            let _ = events_tx.send(ReceiverEvent::TransferFinished {
                id,
                sender_name,
                saved_files: Vec::new(),
                text_content: None,
                total_bytes: 0,
                result: Err(err),
            });
        }
    }
}

struct StagedOutboundFile {
    payload_id: i64,
    disk_path: PathBuf,
    size: u64,
    meta: proto::sharing::FileMetadata,
}

async fn stage_outbound_files(
    paths: &[PathBuf],
) -> Result<(Vec<StagedOutboundFile>, u64), TransferError> {
    let (inputs, _) =
        collect_zip_inputs(paths).map_err(|e| TransferError::InvalidFiles(e.to_string()))?;
    let mut staged = Vec::with_capacity(inputs.len());
    let mut total_bytes = 0u64;

    for input in inputs {
        let meta = tokio::fs::metadata(&input.path)
            .await
            .map_err(|e| TransferError::InvalidFiles(format!("{}: {e}", input.path.display())))?;
        let size = meta.len();
        let size_i64 = i64::try_from(size)
            .map_err(|_| TransferError::InvalidFiles("file size exceeds i64".to_owned()))?;
        let file_name = Path::new(&input.archive_name)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                input
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "file".to_owned());
        let (mime, file_type) = infer_mime_and_file_type(&input.path);
        let payload_id: i64 = rand::random();

        total_bytes = total_bytes.saturating_add(size);
        staged.push(StagedOutboundFile {
            payload_id,
            disk_path: input.path,
            size,
            meta: proto::sharing::FileMetadata {
                name: Some(file_name),
                r#type: Some(file_type),
                payload_id: Some(payload_id),
                size: Some(size_i64),
                mime_type: Some(mime.to_owned()),
                id: None,
            },
        });
    }

    Ok((staged, total_bytes))
}

async fn client_handshake(
    stream: &mut TcpStream,
    endpoint_id: [u8; 4],
    local_device_name: &str,
) -> Result<D2dSessionCipher, TransferError> {
    let random16: [u8; 16] = rand::random();
    let endpoint_info = encode_endpoint_info(NearbyDeviceType::Laptop, local_device_name, random16);
    let conn_req = proto::offline::OfflineFrame {
        version: Some(proto::offline::VERSION_V1),
        v1: Some(proto::offline::V1Frame {
            r#type: Some(proto::offline::FT_CONNECTION_REQUEST),
            connection_request: Some(proto::offline::ConnectionRequestFrame {
                endpoint_id: Some(String::from_utf8_lossy(&endpoint_id).into_owned()),
                endpoint_name: Some(local_device_name.as_bytes().to_vec()),
                handshake_data: None,
                nonce: None,
                mediums: vec![proto::offline::MEDIUM_WIFI_LAN],
                endpoint_info: Some(endpoint_info),
            }),
            connection_response: None,
            payload_transfer: None,
            keep_alive: None,
            disconnection: None,
        }),
    };
    write_len_frame(stream, &conn_req.encode_to_vec()).await?;

    let (client_secret, client_pub) = generate_ukey2_keypair();
    let client_rand: [u8; 32] = rand::random();
    let (client_init_wire, client_finish_wire) = build_ukey2_client_init(&client_pub, client_rand)
        .map_err(|e| TransferError::Server(format!("build UKEY2 ClientInit: {e}")))?;
    write_len_frame(stream, &client_init_wire).await?;

    let server_init_wire = read_len_frame(stream).await?;
    let mut cipher =
        finish_ukey2_client_handshake(&client_secret, &client_init_wire, &server_init_wire)
            .map_err(|e| TransferError::Server(format!("UKEY2 ServerInit failed: {e}")))?;

    write_len_frame(stream, &client_finish_wire).await?;
    let local_resp = build_connection_response_frame(true);
    write_len_frame(stream, &local_resp.encode_to_vec()).await?;

    let peer_resp_bytes = read_len_frame(stream).await?;
    let peer_resp = proto::offline::OfflineFrame::decode(peer_resp_bytes.as_slice())
        .map_err(|e| TransferError::Server(format!("decode ConnectionResponse: {e}")))?;
    validate_connection_response(&peer_resp)?;

    let paired_enc = build_paired_key_encryption_frame();
    send_encrypted_sharing(stream, &mut cipher, &paired_enc).await?;

    Ok(cipher)
}

async fn negotiate_outbound_introduction(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
    reader: &mut EncryptedReader,
    file_metadata: Vec<proto::sharing::FileMetadata>,
) -> Result<(), TransferError> {
    let mut got_paired_enc = false;
    let mut got_paired_res = false;

    while !(got_paired_enc && got_paired_res) {
        let packet = reader.next_packet(stream, cipher).await?;
        match packet {
            DecryptedPacket::Disconnection => return Err(TransferError::Cancelled),
            DecryptedPacket::FilePayload(_) => {
                return Err(TransferError::Server(
                    "unexpected file payload during handshake".to_owned(),
                ));
            }
            DecryptedPacket::SharingSetup(frame) => {
                let Some(v1) = frame.v1 else { continue };
                match v1.r#type.unwrap_or_default() {
                    proto::sharing::FT_CANCEL => {
                        send_disconnection(stream, Some(cipher)).await;
                        return Err(TransferError::Cancelled);
                    }
                    proto::sharing::FT_PAIRED_KEY_ENCRYPTION => {
                        if !got_paired_enc {
                            let res = build_paired_key_result_frame();
                            send_encrypted_sharing(stream, cipher, &res).await?;
                            got_paired_enc = true;
                        }
                    }
                    proto::sharing::FT_PAIRED_KEY_RESULT => {
                        got_paired_res = true;
                    }
                    _ => {}
                }
            }
        }
    }

    let introduction = proto::sharing::Frame {
        version: Some(proto::sharing::VERSION_V1),
        v1: Some(proto::sharing::V1Frame {
            r#type: Some(proto::sharing::FT_INTRODUCTION),
            introduction: Some(proto::sharing::IntroductionFrame {
                file_metadata,
                text_metadata: Vec::new(),
                required_package: None,
                wifi_credentials_metadata: Vec::new(),
            }),
            connection_response: None,
            paired_key_encryption: None,
            paired_key_result: None,
        }),
    };
    send_encrypted_sharing(stream, cipher, &introduction).await
}

async fn await_outbound_consent(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
    reader: &mut EncryptedReader,
    cancel: &TransferCancelToken,
) -> Result<(), TransferError> {
    loop {
        if cancel.is_cancelled() {
            let cancel_frame = build_sharing_cancel_frame();
            let _ = send_encrypted_sharing(stream, cipher, &cancel_frame).await;
            send_disconnection(stream, Some(cipher)).await;
            return Err(TransferError::Cancelled);
        }
        let packet = tokio::select! {
            () = tokio::time::sleep(CANCEL_POLL_INTERVAL) => continue,
            res = reader.next_packet(stream, cipher) => res?,
        };
        match packet {
            DecryptedPacket::Disconnection => return Err(TransferError::Rejected),
            DecryptedPacket::FilePayload(_) => {}
            DecryptedPacket::SharingSetup(frame) => {
                let Some(v1) = frame.v1 else { continue };
                match v1.r#type.unwrap_or_default() {
                    proto::sharing::FT_CANCEL => return Err(TransferError::Cancelled),
                    proto::sharing::FT_RESPONSE => {
                        let status = v1
                            .connection_response
                            .and_then(|r| r.status)
                            .unwrap_or(proto::sharing::RESP_REJECT);
                        return if status == proto::sharing::RESP_ACCEPT {
                            Ok(())
                        } else {
                            Err(TransferError::Rejected)
                        };
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn stream_outbound_files(
    stream: &mut TcpStream,
    cipher: &mut D2dSessionCipher,
    staged: &[StagedOutboundFile],
    total_bytes: u64,
    cancel: &TransferCancelToken,
    events_tx: &mpsc::UnboundedSender<TransferEvent>,
) -> Result<u64, TransferError> {
    let mut sent_total = 0u64;
    let mut buf = vec![0u8; FILE_CHUNK_BYTES];

    for item in staged {
        let mut file = tokio::fs::File::open(&item.disk_path)
            .await
            .map_err(|e| TransferError::InvalidFiles(format!("open file: {e}")))?;
        let header = proto::offline::PayloadHeader {
            id: Some(item.payload_id),
            r#type: Some(proto::offline::PAYLOAD_FILE),
            total_size: item.meta.size,
            is_sensitive: Some(false),
            file_name: item.meta.name.clone(),
            parent_folder: None,
        };

        let mut offset = 0u64;
        loop {
            if cancel.is_cancelled() {
                let cancel_frame = build_sharing_cancel_frame();
                let _ = send_encrypted_sharing(stream, cipher, &cancel_frame).await;
                send_disconnection(stream, Some(cipher)).await;
                return Err(TransferError::Cancelled);
            }
            let n = file
                .read(&mut buf)
                .await
                .map_err(|e| TransferError::Server(format!("read local file: {e}")))?;
            if n == 0 {
                break;
            }
            let chunk_frame = proto::offline::OfflineFrame {
                version: Some(proto::offline::VERSION_V1),
                v1: Some(proto::offline::V1Frame {
                    r#type: Some(proto::offline::FT_PAYLOAD_TRANSFER),
                    connection_request: None,
                    connection_response: None,
                    payload_transfer: Some(proto::offline::PayloadTransferFrame {
                        packet_type: Some(proto::offline::PACKET_DATA),
                        payload_header: Some(header.clone()),
                        payload_chunk: Some(proto::offline::PayloadChunk {
                            flags: Some(0),
                            offset: Some(i64::try_from(offset).unwrap_or(i64::MAX)),
                            body: Some(buf[..n].to_vec()),
                        }),
                    }),
                    keep_alive: None,
                    disconnection: None,
                }),
            };
            send_encrypted_offline(stream, cipher, &chunk_frame).await?;
            offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
            sent_total = sent_total.saturating_add(u64::try_from(n).unwrap_or(0));
            let _ = events_tx.send(TransferEvent::Progress {
                bytes_sent: sent_total,
                total_bytes,
            });
        }

        let last_frame = proto::offline::OfflineFrame {
            version: Some(proto::offline::VERSION_V1),
            v1: Some(proto::offline::V1Frame {
                r#type: Some(proto::offline::FT_PAYLOAD_TRANSFER),
                connection_request: None,
                connection_response: None,
                payload_transfer: Some(proto::offline::PayloadTransferFrame {
                    packet_type: Some(proto::offline::PACKET_DATA),
                    payload_header: Some(header),
                    payload_chunk: Some(proto::offline::PayloadChunk {
                        flags: Some(proto::offline::CHUNK_LAST),
                        offset: Some(i64::try_from(offset).unwrap_or(i64::MAX)),
                        body: Some(Vec::new()),
                    }),
                }),
                keep_alive: None,
                disconnection: None,
            }),
        };
        send_encrypted_offline(stream, cipher, &last_frame).await?;
        let _ = item.size;
    }

    send_disconnection(stream, Some(cipher)).await;
    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Completed));
    Ok(sent_total)
}

async fn send_files_impl(
    endpoint_id: [u8; 4],
    local_device_name: String,
    peer: LivePeer,
    paths: Vec<PathBuf>,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
) -> Result<TransferOutcomeInfo, TransferError> {
    let lan_addr = peer.lan_address.as_deref().ok_or_else(|| {
        TransferError::Server(format!(
            "Nearby Share peer {} missing LAN address",
            peer.key
        ))
    })?;
    let (staged, total_bytes) = stage_outbound_files(&paths).await?;

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::ConnectingWifi));
    let mut stream = tokio::time::timeout(FRAME_IO_TIMEOUT, TcpStream::connect(lan_addr))
        .await
        .map_err(|_| TransferError::Timeout(format!("connecting to Nearby Share {lan_addr}")))?
        .map_err(|e| TransferError::Server(format!("connect Nearby Share {lan_addr}: {e}")))?;

    let mut cipher = client_handshake(&mut stream, endpoint_id, &local_device_name).await?;
    let pin = cipher.pin_code().to_owned();
    info!(%lan_addr, peer = %peer.name, %pin, "[NEARBY] outbound UKEY2 authenticated");

    let mut reader = EncryptedReader::default();
    let metas: Vec<proto::sharing::FileMetadata> = staged.iter().map(|s| s.meta.clone()).collect();
    negotiate_outbound_introduction(&mut stream, &mut cipher, &mut reader, metas).await?;

    let _ = events_tx.send(TransferEvent::PinCode(pin));
    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerAccept));
    await_outbound_consent(&mut stream, &mut cipher, &mut reader, &cancel).await?;

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Transferring));
    let _ = events_tx.send(TransferEvent::Progress {
        bytes_sent: 0,
        total_bytes,
    });
    let bytes_sent = stream_outbound_files(
        &mut stream,
        &mut cipher,
        &staged,
        total_bytes,
        &cancel,
        &events_tx,
    )
    .await?;

    Ok(TransferOutcomeInfo {
        peer_p2p_mac: None,
        bytes_sent,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Instant;

    use tokio::sync::mpsc;
    use zenshare_mta::{OemBrand, ProtocolKind};

    use super::{NearbyShareAdapter, random_endpoint_id, start_tcp_receiver_on};
    use crate::adapter::{
        LivePeer, ProtocolAdapter as _, ReceiverConfig, ReceiverEvent, TransferCancelToken,
        TransferError, TransferEvent,
    };

    #[tokio::test]
    async fn nearby_share_loopback_sends_and_receives_multiple_files_with_matching_pin() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let save_dir = tmp.path().join("received");
        let src_a = tmp.path().join("photo_01.bin");
        let src_b = tmp.path().join("empty.txt");
        let big_payload = vec![0xA5u8; 700 * 1024];
        std::fs::write(&src_a, &big_payload).expect("write src_a");
        std::fs::write(&src_b, b"").expect("write src_b");

        let (rx_ev_tx, mut rx_ev_rx) = mpsc::unbounded_channel();
        let (addr, _rx_handle) = start_tcp_receiver_on(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ReceiverConfig {
                local_device_name: "Pixel-Receiver".to_owned(),
                prefer_5ghz: true,
                save_dir: save_dir.clone(),
                auto_accept: false,
            },
            rx_ev_tx,
        )
        .await
        .expect("start tcp receiver");

        let peer = LivePeer {
            key: "nearby:test1234".to_owned(),
            name: "Pixel-Receiver".to_owned(),
            brand: OemBrand::Google,
            brand_id: None,
            protocol: ProtocolKind::NearbyShare,
            ble_address: None,
            lan_address: Some(addr.to_string()),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: Instant::now(),
        };

        let adapter = NearbyShareAdapter::new();
        let (tx_ev_tx, mut tx_ev_rx) = mpsc::unbounded_channel();
        let send_task = tokio::spawn(async move {
            adapter
                .send_files(
                    "ZenShare-PC".to_owned(),
                    peer,
                    vec![src_a.clone(), src_b.clone()],
                    true,
                    TransferCancelToken::new(),
                    tx_ev_tx,
                )
                .await
        });

        let mut rx_pin = None;
        let finished_files = loop {
            match rx_ev_rx.recv().await.expect("receiver event") {
                ReceiverEvent::Offer(offer) => {
                    assert_eq!(offer.sender_name, "ZenShare-PC");
                    assert_eq!(offer.file_count, 2);
                    assert_eq!(offer.total_bytes, u64::try_from(big_payload.len()).unwrap());
                    rx_pin = offer.pin_code.clone();
                    assert!(rx_pin.as_ref().is_some_and(|p| p.len() == 4));
                    let _ = offer.decision_tx.send(true);
                }
                ReceiverEvent::TransferFinished {
                    saved_files,
                    result,
                    ..
                } => {
                    result.expect("receiver transfer succeeded");
                    break saved_files;
                }
                _ => {}
            }
        };

        let outcome = send_task
            .await
            .expect("send task join")
            .expect("send succeeded");
        assert_eq!(
            outcome.bytes_sent,
            u64::try_from(big_payload.len()).unwrap()
        );

        let mut tx_pin = None;
        while let Ok(ev) = tx_ev_rx.try_recv() {
            if let TransferEvent::PinCode(p) = ev {
                tx_pin = Some(p);
            }
        }
        assert_eq!(tx_pin, rx_pin);

        assert_eq!(finished_files.len(), 2);
        assert_eq!(
            std::fs::read(save_dir.join("photo_01.bin")).expect("read saved photo_01.bin"),
            big_payload
        );
        assert_eq!(
            std::fs::read(save_dir.join("empty.txt")).expect("read saved empty.txt"),
            b""
        );
    }

    #[tokio::test]
    async fn nearby_share_loopback_rejects_offer_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let save_dir = tmp.path().join("received");
        let src = tmp.path().join("secret.txt");
        std::fs::write(&src, b"do not save").expect("write src");

        let (rx_ev_tx, mut rx_ev_rx) = mpsc::unbounded_channel();
        let (addr, _rx_handle) = start_tcp_receiver_on(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ReceiverConfig {
                local_device_name: "Pixel-Receiver".to_owned(),
                prefer_5ghz: true,
                save_dir: save_dir.clone(),
                auto_accept: false,
            },
            rx_ev_tx,
        )
        .await
        .expect("start tcp receiver");

        let peer = LivePeer {
            key: "nearby:reject01".to_owned(),
            name: "Pixel-Receiver".to_owned(),
            brand: OemBrand::Google,
            brand_id: None,
            protocol: ProtocolKind::NearbyShare,
            ble_address: None,
            lan_address: Some(addr.to_string()),
            xiaomi_device_id: None,
            supports_5ghz: true,
            rssi: None,
            seen_at: Instant::now(),
        };

        let adapter = NearbyShareAdapter::new();
        let (tx_ev_tx, _tx_ev_rx) = mpsc::unbounded_channel();
        let send_task = tokio::spawn(async move {
            adapter
                .send_files(
                    "ZenShare-PC".to_owned(),
                    peer,
                    vec![src],
                    true,
                    TransferCancelToken::new(),
                    tx_ev_tx,
                )
                .await
        });

        loop {
            match rx_ev_rx.recv().await.expect("receiver event") {
                ReceiverEvent::Offer(offer) => {
                    let _ = offer.decision_tx.send(false);
                }
                ReceiverEvent::TransferFinished { result, .. } => {
                    assert!(matches!(result, Err(TransferError::Rejected)));
                    break;
                }
                _ => {}
            }
        }

        let err = send_task
            .await
            .expect("send task join")
            .expect_err("sender should see rejection");
        assert!(matches!(err, TransferError::Rejected));
        assert!(!save_dir.join("secret.txt").exists());
    }

    #[test]
    fn endpoint_id_is_valid_ascii() {
        let id = random_endpoint_id();
        assert!(std::str::from_utf8(&id).is_ok());
    }

    #[test]
    fn select_remote_ipv4_rejects_any_service_sharing_a_local_ip() {
        let local = vec![
            Ipv4Addr::new(192, 168, 10, 3),
            Ipv4Addr::new(172, 20, 176, 1),
        ];
        assert_eq!(
            super::select_remote_ipv4(
                &[
                    Ipv4Addr::new(192, 168, 10, 3),
                    Ipv4Addr::new(169, 254, 1, 2)
                ],
                &local,
            ),
            None
        );
        assert_eq!(
            super::select_remote_ipv4(&[Ipv4Addr::LOCALHOST], &local),
            None
        );
    }

    #[test]
    fn select_remote_ipv4_prefers_routable_lan_over_link_local() {
        let local = vec![Ipv4Addr::new(192, 168, 10, 3)];
        let remote = super::select_remote_ipv4(
            &[
                Ipv4Addr::new(169, 254, 20, 10),
                Ipv4Addr::new(192, 168, 10, 55),
            ],
            &local,
        );
        assert_eq!(remote, Some(Ipv4Addr::new(192, 168, 10, 55)));
    }
}
