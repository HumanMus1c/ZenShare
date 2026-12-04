//! Xiaomi native PC MiShare HTTPS `/api/1.0/*` file server (`https://192.168.137.1:9999`).

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read as _, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use zenshare_mta::TransferPhase;
use zenshare_mta::archive::collect_zip_inputs;
use zenshare_mta::xiaomi_mishare::{
    Md5, MiShareClientEnvelope, MiShareFileInfo, MiShareReasonData, MiShareResponse,
    MiShareTaskCompleteData,
};

use crate::adapter::{TransferCancelToken, TransferError, TransferEvent};
use crate::xiaomi_mishare_tls::build_mishare_server_config;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

const IO_CHUNK_BYTES: usize = 64 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 256 * 1024;

/// A single local file prepared for serving via `/api/1.0/fileinfo` and `/api/1.0/file`.
#[derive(Debug, Clone)]
pub struct MiShareFileItem {
    pub id: String,
    pub name: String,
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub size: u64,
    pub md5_hex: String,
    pub file_type: i32,
}

/// Walk `paths` (files/directories) and compute MD5 digests for Xiaomi `/api/1.0/*` delivery.
pub fn prepare_mishare_files(paths: &[PathBuf]) -> Result<Vec<MiShareFileItem>, TransferError> {
    let (inputs, _specs) =
        collect_zip_inputs(paths).map_err(|e| TransferError::InvalidFiles(e.to_string()))?;

    let mut items = Vec::with_capacity(inputs.len());
    let mut buf = vec![0u8; IO_CHUNK_BYTES];

    for (idx, input) in inputs.into_iter().enumerate() {
        let mut file = File::open(&input.path).map_err(|e| {
            TransferError::InvalidFiles(format!("无法读取 {}: {e}", input.path.display()))
        })?;
        let mut hasher = Md5::new();
        loop {
            let n = file.read(&mut buf).map_err(|e| {
                TransferError::InvalidFiles(format!("读取 {} 失败: {e}", input.path.display()))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let md5_hex = hasher.finalize_hex();

        let (rel_path, name, file_type) = match input.archive_name.rsplit_once('/') {
            Some((dir, file_name)) if !dir.is_empty() => (dir.to_owned(), file_name.to_owned(), 2),
            _ => (String::new(), input.archive_name, 0),
        };

        items.push(MiShareFileItem {
            id: (idx + 1).to_string(),
            name,
            rel_path,
            abs_path: input.path,
            size: input.size,
            md5_hex,
            file_type,
        });
    }

    Ok(items)
}

fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|infallible| match infallible {})
        .boxed()
}

fn json_response<T: Serialize>(status_code: StatusCode, value: &T) -> Response<BoxBody> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status_code)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, body.len())
        .body(full_body(body))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

struct ServerShared {
    expected_user: String,
    expected_task: String,
    items: Vec<MiShareFileItem>,
    items_by_id: HashMap<String, usize>,
    total_bytes: u64,
    bytes_sent: AtomicU64,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
    tcp_accepted: Arc<AtomicUsize>,
    client_connected: Arc<Notify>,
    outcome_tx: tokio::sync::Mutex<Option<oneshot::Sender<Result<u64, TransferError>>>>,
}

/// Running HTTPS `/api/1.0/*` file server for Xiaomi native PC MiShare (`192.168.137.1:9999`).
pub struct XiaomiMiShareServer {
    port: u16,
    shared: Arc<ServerShared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl Drop for XiaomiMiShareServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.accept_task.abort();
    }
}

impl XiaomiMiShareServer {
    /// Bind TLS server on `bind_ip:port` (`0.0.0.0:9999` in production; `127.0.0.1:0` in tests).
    pub fn bind(
        bind_ip: IpAddr,
        port: u16,
        expected_user: String,
        expected_task: String,
        items: Vec<MiShareFileItem>,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> Result<(Self, oneshot::Receiver<Result<u64, TransferError>>), TransferError> {
        let tls_cfg = build_mishare_server_config().map_err(TransferError::Server)?;
        let acceptor = TlsAcceptor::from(tls_cfg);

        let listener = bind_reusable_tcp(SocketAddr::new(bind_ip, port))?;
        let local_port = listener
            .local_addr()
            .map_err(|e| TransferError::Server(format!("local_addr failed: {e}")))?
            .port();

        let total_bytes = items.iter().map(|it| it.size).sum();
        let mut items_by_id = HashMap::with_capacity(items.len());
        for (idx, it) in items.iter().enumerate() {
            items_by_id.insert(it.id.clone(), idx);
        }

        info!(
            port = local_port,
            %expected_user,
            %expected_task,
            file_count = items.len(),
            total_bytes,
            "[MISHARE-HTTP] HTTPS /api/1.0/* server bound"
        );

        let (outcome_tx, outcome_rx) = oneshot::channel();
        let shared = Arc::new(ServerShared {
            expected_user,
            expected_task,
            items,
            items_by_id,
            total_bytes,
            bytes_sent: AtomicU64::new(0),
            cancel,
            events_tx,
            tcp_accepted: Arc::new(AtomicUsize::new(0)),
            client_connected: Arc::new(Notify::new()),
            outcome_tx: tokio::sync::Mutex::new(Some(outcome_tx)),
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let shared_loop = Arc::clone(&shared);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, remote)) = accepted else {
                            break;
                        };
                        shared_loop.tcp_accepted.fetch_add(1, Ordering::Relaxed);
                        shared_loop.client_connected.notify_waiters();
                        debug!(%remote, "[MISHARE-HTTP] TCP connection accepted");
                        let acceptor = acceptor.clone();
                        let shared_conn = Arc::clone(&shared_loop);
                        tokio::spawn(async move {
                            let tls_stream = match acceptor.accept(stream).await {
                                Ok(s) => s,
                                Err(err) => {
                                    warn!(%remote, error = %err, "[MISHARE-HTTP] TLS handshake failed");
                                    return;
                                }
                            };
                            let io = TokioIo::new(tls_stream);
                            let svc = service_fn(move |req| {
                                let st = Arc::clone(&shared_conn);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_request(req, st, remote).await,
                                    )
                                }
                            });
                            if let Err(err) = http1::Builder::new()
                                .serve_connection(io, svc)
                                .await
                            {
                                debug!(%remote, error = %err, "[MISHARE-HTTP] HTTP/1.1 connection ended");
                            }
                        });
                    }
                }
            }
        });

        Ok((
            Self {
                port: local_port,
                shared,
                shutdown_tx: Some(shutdown_tx),
                accept_task,
            },
            outcome_rx,
        ))
    }

    /// Bind on `0.0.0.0:{port}` for real-device SoftAP delivery.
    pub fn bind_any(
        port: u16,
        expected_user: String,
        expected_task: String,
        items: Vec<MiShareFileItem>,
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> Result<(Self, oneshot::Receiver<Result<u64, TransferError>>), TransferError> {
        Self::bind(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port,
            expected_user,
            expected_task,
            items,
            cancel,
            events_tx,
        )
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn tcp_accepted_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.shared.tcp_accepted)
    }

    #[must_use]
    pub fn tcp_accepted_count(&self) -> usize {
        self.shared.tcp_accepted.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn client_connected_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.shared.client_connected)
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.accept_task.abort();
    }
}

fn bind_reusable_tcp(addr: SocketAddr) -> Result<TcpListener, TransferError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| TransferError::Server(format!("创建 TCP 套接字失败: {e}")))?;
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)
        .map_err(|e| TransferError::Server(format!("设置非阻塞套接字失败: {e}")))?;
    sock.bind(&addr.into()).map_err(|e| {
        if e.kind() == ErrorKind::AddrInUse && addr.port() == 9999 {
            TransferError::Server(
                "端口 9999 已被占用（可能正在运行小米澎湃互联服务 micont_service.exe），请关闭冲突服务后重试"
                    .to_owned(),
            )
        } else {
            TransferError::Server(format!("绑定 {addr} 失败: {e}"))
        }
    })?;
    sock.listen(64)
        .map_err(|e| TransferError::Server(format!("监听 {addr} 失败: {e}")))?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
        .map_err(|e| TransferError::Server(format!("注册 Tokio TcpListener 失败: {e}")))
}

fn parse_query_params(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(k.to_owned(), v.to_owned());
    }
    map
}

fn parse_byte_range(header_val: &str, total_size: u64) -> Option<(u64, u64)> {
    let spec = header_val.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_str, end_str) = first.split_once('-')?;

    if total_size == 0 {
        return None;
    }

    if start_str.is_empty() {
        let suffix_len: u64 = end_str.trim().parse().ok()?;
        if suffix_len == 0 {
            return None;
        }
        let start = total_size.saturating_sub(suffix_len);
        return Some((start, total_size - 1));
    }

    let start: u64 = start_str.trim().parse().ok()?;
    if start >= total_size {
        return None;
    }
    let end = if end_str.trim().is_empty() {
        total_size - 1
    } else {
        end_str.trim().parse::<u64>().ok()?.min(total_size - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

async fn read_limited_body(body: Incoming) -> Result<Bytes, String> {
    let collected = body
        .collect()
        .await
        .map_err(|e| format!("read HTTP body failed: {e}"))?
        .to_bytes();
    if collected.len() > MAX_CONTROL_BODY_BYTES {
        return Err("HTTP body too large".to_owned());
    }
    Ok(collected)
}

async fn complete_outcome(shared: &Arc<ServerShared>, outcome: Result<u64, TransferError>) {
    let tx = {
        let mut guard = shared.outcome_tx.lock().await;
        guard.take()
    };
    if let Some(tx) = tx {
        let _ = tx.send(outcome);
    }
}

async fn handle_request(
    req: Request<Incoming>,
    shared: Arc<ServerShared>,
    remote: SocketAddr,
) -> Response<BoxBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = parse_query_params(req.uri().query());
    let req_user = query.get("user").map_or("", String::as_str);
    let req_task = query.get("task").map_or("", String::as_str);

    debug!(
        %remote,
        %method,
        %path,
        req_user,
        req_task,
        expected_user = %shared.expected_user,
        expected_task = %shared.expected_task,
        "[MISHARE-HTTP] Request received"
    );

    if !req_task.is_empty() && req_task != shared.expected_task {
        warn!(
            %remote,
            %path,
            req_task,
            expected_task = %shared.expected_task,
            "[MISHARE-HTTP] Task mismatch"
        );
        return json_response(
            StatusCode::OK,
            &MiShareResponse {
                status: 4,
                data: MiShareReasonData {
                    reason: "task not found".to_owned(),
                },
            },
        );
    }

    match (method, path.as_str()) {
        (Method::GET, "/api/1.0/fileinfo") => handle_fileinfo(&shared),
        (Method::GET, "/api/1.0/file") => handle_file(&req, &shared, &query, false),
        (Method::HEAD, "/api/1.0/file") => handle_file(&req, &shared, &query, true),
        (Method::POST, "/api/1.0/fileverify") => handle_fileverify(req, &shared, &query).await,
        (Method::POST, "/api/1.0/report") => handle_report(req).await,
        (Method::POST, "/api/1.0/taskcomplete") => handle_taskcomplete(req, &shared).await,
        _ => json_response(
            StatusCode::NOT_FOUND,
            &MiShareResponse {
                status: 4,
                data: MiShareReasonData {
                    reason: "not found".to_owned(),
                },
            },
        ),
    }
}

fn handle_fileinfo(shared: &Arc<ServerShared>) -> Response<BoxBody> {
    shared.client_connected.notify_waiters();
    let _ = shared
        .events_tx
        .send(TransferEvent::Phase(TransferPhase::Transferring));

    if shared.cancel.is_cancelled() {
        return json_response(
            StatusCode::OK,
            &MiShareResponse {
                status: 4,
                data: Vec::<MiShareFileInfo>::new(),
            },
        );
    }

    let list: Vec<MiShareFileInfo> = shared
        .items
        .iter()
        .map(|it| MiShareFileInfo {
            id: it.id.clone(),
            name: it.name.clone(),
            size: it.size,
            file_type: it.file_type,
            path: it.rel_path.clone(),
        })
        .collect();

    info!(
        file_count = list.len(),
        total_bytes = shared.total_bytes,
        "[MISHARE-HTTP] Serving /api/1.0/fileinfo"
    );
    json_response(
        StatusCode::OK,
        &MiShareResponse {
            status: 0,
            data: list,
        },
    )
}

fn spawn_file_range_stream(
    shared: Arc<ServerShared>,
    path: PathBuf,
    file_id: String,
    start: u64,
    len: u64,
    tx: mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
) {
    tokio::spawn(async move {
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(f) => f,
            Err(err) => {
                warn!(id = %file_id, path = %path.display(), error = %err, "[MISHARE-HTTP] Open file failed");
                let _ = tx.send(Err(err)).await;
                return;
            }
        };
        if start > 0
            && let Err(err) = file.seek(SeekFrom::Start(start)).await
        {
            let _ = tx.send(Err(err)).await;
            return;
        }

        let mut remaining = len;
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        while remaining > 0 {
            if shared.cancel.is_cancelled() {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        ErrorKind::Interrupted,
                        "transfer cancelled",
                    )))
                    .await;
                return;
            }
            let max_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            match file.read(&mut buf[..max_read]).await {
                Ok(0) => break,
                Ok(n) => {
                    remaining = remaining.saturating_sub(n as u64);
                    let total_sent = shared
                        .bytes_sent
                        .fetch_add(n as u64, Ordering::Relaxed)
                        .saturating_add(n as u64)
                        .min(shared.total_bytes);
                    let _ = shared.events_tx.send(TransferEvent::Progress {
                        bytes_sent: total_sent,
                        total_bytes: shared.total_bytes,
                    });
                    if tx
                        .send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..n]))))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            }
        }
    });
}

fn handle_file(
    req: &Request<Incoming>,
    shared: &Arc<ServerShared>,
    query: &HashMap<String, String>,
    head_only: bool,
) -> Response<BoxBody> {
    if shared.cancel.is_cancelled() {
        return json_response(
            StatusCode::GONE,
            &MiShareResponse {
                status: 4,
                data: MiShareReasonData {
                    reason: "cancelled".to_owned(),
                },
            },
        );
    }

    let Some(id) = query.get("id") else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &MiShareResponse {
                status: 4,
                data: MiShareReasonData {
                    reason: "file id is empty!".to_owned(),
                },
            },
        );
    };
    let Some(&idx) = shared.items_by_id.get(id) else {
        return json_response(
            StatusCode::NOT_FOUND,
            &MiShareResponse {
                status: 4,
                data: MiShareReasonData {
                    reason: "file id not found!".to_owned(),
                },
            },
        );
    };

    let item = &shared.items[idx];
    let range_header = req
        .headers()
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let (status_code, start, len, content_range) = if let Some(ref rh) = range_header {
        if let Some((s, e)) = parse_byte_range(rh, item.size) {
            (
                StatusCode::PARTIAL_CONTENT,
                s,
                e - s + 1,
                Some(format!("bytes {s}-{e}/{}", item.size)),
            )
        } else {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(CONTENT_RANGE, format!("bytes */{}", item.size))
                .header(CONTENT_LENGTH, 0)
                .body(full_body(Bytes::new()))
                .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
        }
    } else {
        (StatusCode::OK, 0, item.size, None)
    };

    let mut builder = Response::builder()
        .status(status_code)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(ACCEPT_RANGES, "bytes")
        .header(CONTENT_LENGTH, len);
    if let Some(cr) = content_range {
        builder = builder.header(CONTENT_RANGE, cr);
    }

    if head_only || len == 0 {
        return builder
            .body(full_body(Bytes::new()))
            .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
    }

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    spawn_file_range_stream(
        Arc::clone(shared),
        item.abs_path.clone(),
        item.id.clone(),
        start,
        len,
        tx,
    );

    let body = (ChannelBody { rx }).boxed();
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

async fn handle_fileverify(
    req: Request<Incoming>,
    shared: &Arc<ServerShared>,
    query: &HashMap<String, String>,
) -> Response<BoxBody> {
    let raw_body = match read_limited_body(req.into_body()).await {
        Ok(b) => b,
        Err(err) => {
            warn!(%err, "[MISHARE-HTTP] Invalid /api/1.0/fileverify body");
            return json_response(
                StatusCode::BAD_REQUEST,
                &MiShareResponse {
                    status: 9,
                    data: MiShareReasonData { reason: err },
                },
            );
        }
    };
    let envelope: MiShareClientEnvelope = serde_json::from_slice(&raw_body).unwrap_or_default();
    let data = envelope.data.unwrap_or_default();
    let file_id = data
        .id
        .as_deref()
        .or_else(|| query.get("id").map(String::as_str))
        .unwrap_or("");
    let client_md5 = data.md5.as_deref().unwrap_or("");

    let Some(&idx) = shared.items_by_id.get(file_id) else {
        return json_response(
            StatusCode::OK,
            &MiShareResponse {
                status: 9,
                data: MiShareReasonData {
                    reason: "file id not found!".to_owned(),
                },
            },
        );
    };

    let item = &shared.items[idx];
    if !client_md5.is_empty() && client_md5.eq_ignore_ascii_case(&item.md5_hex) {
        info!(id = %item.id, name = %item.name, "[MISHARE-HTTP] MD5 verified ok");
        json_response(
            StatusCode::OK,
            &MiShareResponse {
                status: 0,
                data: MiShareReasonData {
                    reason: "ok".to_owned(),
                },
            },
        )
    } else {
        warn!(
            id = %item.id,
            expected = %item.md5_hex,
            got = client_md5,
            "[MISHARE-HTTP] MD5 verify failed"
        );
        json_response(
            StatusCode::OK,
            &MiShareResponse {
                status: 9,
                data: MiShareReasonData {
                    reason: "md5 verify failed".to_owned(),
                },
            },
        )
    }
}

async fn handle_report(req: Request<Incoming>) -> Response<BoxBody> {
    let raw_body = read_limited_body(req.into_body()).await.unwrap_or_default();
    if let Ok(env) = serde_json::from_slice::<MiShareClientEnvelope>(&raw_body)
        && let Some(data) = env.data
    {
        debug!(
            code = ?data.code,
            cur = ?data.cur,
            total = ?data.total,
            reason = ?data.reason,
            "[MISHARE-HTTP] /api/1.0/report"
        );
    }
    json_response(
        StatusCode::OK,
        &MiShareResponse {
            status: 0,
            data: MiShareReasonData {
                reason: "ok".to_owned(),
            },
        },
    )
}

async fn handle_taskcomplete(
    req: Request<Incoming>,
    shared: &Arc<ServerShared>,
) -> Response<BoxBody> {
    let raw_body = read_limited_body(req.into_body()).await.unwrap_or_default();
    let env: MiShareClientEnvelope = serde_json::from_slice(&raw_body).unwrap_or_default();
    let status = env.status.unwrap_or(0);
    let reason = env
        .data
        .and_then(|d| d.reason)
        .unwrap_or_else(|| "success".to_owned());

    info!(
        status,
        %reason,
        total_bytes = shared.total_bytes,
        "[MISHARE-HTTP] /api/1.0/taskcomplete"
    );

    let outcome = if shared.cancel.is_cancelled() {
        Err(TransferError::Cancelled)
    } else if status == 0 {
        Ok(shared.total_bytes)
    } else {
        Err(TransferError::Server(format!(
            "小米互传接收端报告失败: {reason}"
        )))
    };

    let shared_done = Arc::clone(shared);
    tokio::spawn(async move {
        // Give HTTP/1.1 connection a brief moment to flush the JSON response before teardown.
        tokio::time::sleep(Duration::from_millis(120)).await;
        complete_outcome(&shared_done, outcome).await;
    });

    json_response(
        StatusCode::OK,
        &MiShareResponse {
            status: 0,
            data: MiShareTaskCompleteData {
                nexttaskid: String::new(),
                nexttaskfilecnt: 0,
            },
        },
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use http_body_util::Empty;
    use hyper::client::conn::http1 as client_http1;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use zenshare_mta::xiaomi_mishare::md5_hex;

    use crate::tls::build_mta_client_config;

    use super::*;

    #[test]
    fn parses_http_byte_ranges() {
        assert_eq!(parse_byte_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_byte_range("bytes=50-", 100), Some((50, 99)));
        assert_eq!(parse_byte_range("bytes=-20", 100), Some((80, 99)));
        assert_eq!(parse_byte_range("bytes=10-500", 100), Some((10, 99)));
        assert_eq!(parse_byte_range("bytes=100-", 100), None);
        assert_eq!(parse_byte_range("bytes=0-0", 0), None);
    }

    async fn post_json(
        sender: &mut client_http1::SendRequest<BoxBody>,
        uri: &str,
        body: &str,
    ) -> serde_json::Value {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("host", "192.168.137.1:9999")
            .header(CONTENT_TYPE, "application/json")
            .body(full_body(body.to_owned()))
            .expect("post req");
        let resp = sender.send_request(req).await.expect("post resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        serde_json::from_slice(&bytes).expect("json")
    }

    #[tokio::test]
    async fn mishare_https_server_serves_fileinfo_file_verify_report_and_taskcomplete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub_dir = dir.path().join("album");
        std::fs::create_dir_all(&sub_dir).expect("mkdir");
        let file1 = dir.path().join("hello.txt");
        let file2 = sub_dir.join("note.bin");
        let payload1 = b"Hello Xiaomi MiShare World!".to_vec();
        let payload2 = vec![0x5Au8; 90_000];
        std::fs::File::create(&file1)
            .expect("c1")
            .write_all(&payload1)
            .expect("w1");
        std::fs::File::create(&file2)
            .expect("c2")
            .write_all(&payload2)
            .expect("w2");

        let items = prepare_mishare_files(&[file1, sub_dir]).expect("prepare");
        assert_eq!(items.len(), 2);

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let (server, outcome_rx) = XiaomiMiShareServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            "55991".to_owned(),
            "1234".to_owned(),
            items.clone(),
            TransferCancelToken::new(),
            ev_tx,
        )
        .expect("bind");

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port());
        let tls = TlsConnector::from(build_mta_client_config())
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").expect("sni"),
                TcpStream::connect(addr).await.expect("connect"),
            )
            .await
            .expect("tls");
        let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls))
            .await
            .expect("http1");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let info_req = Request::builder()
            .method(Method::GET)
            .uri("/api/1.0/fileinfo?user=55991&task=1234")
            .header("host", "192.168.137.1:9999")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
            .expect("req");
        let info_resp = sender.send_request(info_req).await.expect("fileinfo");
        let info_bytes = info_resp.into_body().collect().await.expect("b").to_bytes();
        let info_json: serde_json::Value = serde_json::from_slice(&info_bytes).expect("json");
        assert_eq!(info_json["status"], 0);
        assert_eq!(info_json["data"].as_array().expect("arr").len(), 2);

        for (item, expected_payload) in items.iter().zip([&payload1, &payload2]) {
            let file_req = Request::builder()
                .method(Method::GET)
                .uri(format!("/api/1.0/file?id={}&user=55991&task=1234", item.id))
                .header("host", "192.168.137.1:9999")
                .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
                .expect("file req");
            let file_resp = sender.send_request(file_req).await.expect("file resp");
            let got_bytes = file_resp
                .into_body()
                .collect()
                .await
                .expect("fb")
                .to_bytes();
            assert_eq!(got_bytes.as_ref(), expected_payload.as_slice());

            let verify_body = serde_json::json!({
                "status": 0,
                "data": { "id": item.id, "md5": md5_hex(&got_bytes) }
            })
            .to_string();
            let vjson = post_json(
                &mut sender,
                "/api/1.0/fileverify?user=55991&task=1234",
                &verify_body,
            )
            .await;
            assert_eq!(vjson["status"], 0);
        }

        post_json(
            &mut sender,
            "/api/1.0/report?user=55991&task=1234",
            r#"{"status":0,"data":{"code":4}}"#,
        )
        .await;
        let cjson = post_json(
            &mut sender,
            "/api/1.0/taskcomplete?user=55991&task=1234",
            r#"{"status":0,"data":{"reason":"success"}}"#,
        )
        .await;
        assert_eq!(cjson["status"], 0);

        let total = outcome_rx.await.expect("outcome").expect("ok total");
        assert_eq!(total, (payload1.len() + payload2.len()) as u64);
        server.shutdown();
    }
}
