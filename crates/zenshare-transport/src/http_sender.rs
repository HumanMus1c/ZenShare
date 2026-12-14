//! Ephemeral TLS HTTP/1.1 + WebSocket (`/websocket` & `/download`) sender server.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt as _, StreamExt as _};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tracing::{debug, info, warn};
use zenshare_mta::TransferPhase;
use zenshare_mta::archive::{ZipInputFile, write_mta_zip_stream};
use zenshare_mta::models::FileSpec;
use zenshare_mta::sender::{SenderEvent, SenderProtocol};
use zenshare_mta::ws::WsMessage;

use crate::adapter::{TransferCancelToken, TransferError, TransferEvent};
use crate::tls::build_ephemeral_server_config;

pub(crate) const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(35);
const USER_ACCEPT_TIMEOUT: Duration = Duration::from_secs(45);
const FINAL_STATUS_GRACE: Duration = Duration::from_secs(5);

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    http_body_util::BodyExt::boxed(http_body_util::BodyExt::map_err(
        Full::new(bytes.into()),
        |infallible| match infallible {},
    ))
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

struct MpscZipWriter {
    tx: mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
    buf: Vec<u8>,
}

impl MpscZipWriter {
    fn new(tx: mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(256 * 1024),
        }
    }

    fn flush_chunk(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::take(&mut self.buf));
        self.buf.reserve(256 * 1024);
        self.tx
            .blocking_send(Ok(Frame::data(chunk)))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "receiver closed"))
    }
}

impl std::io::Write for MpscZipWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 256 * 1024 {
            self.flush_chunk()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_chunk()
    }
}

#[derive(Debug)]
pub enum WsOutcome {
    Completed,
    Rejected,
    Failed(String),
}

struct ServerShared {
    device_name: String,
    sender_id: String,
    task_id: String,
    specs: Vec<FileSpec>,
    zip_files: Vec<ZipInputFile>,
    total_size: u64,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
    tcp_accepted: Arc<AtomicUsize>,
    ws_connected: Notify,
    download_started: Notify,
    download_finished: Notify,
    conn_shutdown_tx: tokio::sync::watch::Sender<bool>,
    outcome_tx: tokio::sync::Mutex<Option<oneshot::Sender<WsOutcome>>>,
}

async fn await_conn_shutdown(mut rx: tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// Running ephemeral HTTPS/WSS server bound to `0.0.0.0:<port>`.
pub struct MtaSenderServer {
    port: u16,
    shared: Arc<ServerShared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl MtaSenderServer {
    pub async fn bind(
        device_name: String,
        sender_id: String,
        zip_files: Vec<ZipInputFile>,
        specs: Vec<FileSpec>,
        extra_ips: &[std::net::IpAddr],
        cancel: TransferCancelToken,
        events_tx: mpsc::UnboundedSender<TransferEvent>,
    ) -> Result<(Self, oneshot::Receiver<WsOutcome>), TransferError> {
        let tls_cfg = build_ephemeral_server_config(extra_ips).map_err(TransferError::Server)?;
        let acceptor = TlsAcceptor::from(tls_cfg);

        let listener = TcpListener::bind(("0.0.0.0", 0))
            .await
            .map_err(|e| TransferError::Server(format!("bind failed: {e}")))?;
        let local_addr: SocketAddr = listener
            .local_addr()
            .map_err(|e| TransferError::Server(format!("local_addr failed: {e}")))?;

        let total_size: u64 = specs.iter().map(|s| s.size).sum();
        let proto_preview =
            SenderProtocol::with_sender_id(device_name.clone(), sender_id.clone(), specs.clone());
        let task_id = proto_preview.task_id.clone();

        info!(
            port = local_addr.port(),
            ?extra_ips,
            %task_id,
            %sender_id,
            "[WS] MTA HTTPS/WSS sender server bound"
        );

        let (conn_shutdown_tx, _) = tokio::sync::watch::channel(false);
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let shared = Arc::new(ServerShared {
            device_name,
            sender_id,
            task_id,
            specs,
            zip_files,
            total_size,
            cancel,
            events_tx,
            tcp_accepted: Arc::new(AtomicUsize::new(0)),
            ws_connected: Notify::new(),
            download_started: Notify::new(),
            download_finished: Notify::new(),
            conn_shutdown_tx,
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
                        info!(%remote, "[WS] MTA TCP connection accepted");
                        let acceptor = acceptor.clone();
                        let shared_conn = Arc::clone(&shared_loop);
                        let shutdown_rx_conn = shared_loop.conn_shutdown_tx.subscribe();
                        tokio::spawn(async move {
                            let tls_stream = tokio::select! {
                                () = await_conn_shutdown(shutdown_rx_conn.clone()) => return,
                                res = acceptor.accept(stream) => match res {
                                    Ok(s) => {
                                        info!(%remote, "[WS] MTA TLS handshake succeeded");
                                        s
                                    }
                                    Err(err) => {
                                        warn!(%remote, error = %err, "[WS] MTA TLS handshake failed");
                                        return;
                                    }
                                }
                            };
                            let io = TokioIo::new(tls_stream);
                            let svc = service_fn(move |req| {
                                std::future::ready(Ok::<_, std::convert::Infallible>(
                                    handle_http_request(req, &Arc::clone(&shared_conn), remote),
                                ))
                            });
                            tokio::select! {
                                () = await_conn_shutdown(shutdown_rx_conn) => {}
                                res = http1::Builder::new()
                                    .serve_connection(io, svc)
                                    .with_upgrades() => {
                                    if let Err(err) = res {
                                        debug!(%remote, error = %err, "MTA HTTP/1.1 connection ended");
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok((
            Self {
                port: local_addr.port(),
                shared,
                shutdown_tx: Some(shutdown_tx),
                accept_task,
            },
            outcome_rx,
        ))
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn tcp_accepted_count(&self) -> usize {
        self.shared.tcp_accepted.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn tcp_accepted_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.shared.tcp_accepted)
    }

    #[must_use]
    pub fn task_id(&self) -> &str {
        &self.shared.task_id
    }

    /// Wait for the peer to connect over WSS, accept, download the ZIP stream, and report completion.
    pub async fn wait_for_completion(
        &self,
        outcome_rx: oneshot::Receiver<WsOutcome>,
    ) -> Result<u64, TransferError> {
        self.wait_for_completion_with_connect_timeout(outcome_rx, WS_CONNECT_TIMEOUT)
            .await
    }

    /// Wait for the peer to connect over WSS within `connect_timeout`, accept, download the ZIP stream, and report completion.
    pub async fn wait_for_completion_with_connect_timeout(
        &self,
        mut outcome_rx: oneshot::Receiver<WsOutcome>,
        connect_timeout: Duration,
    ) -> Result<u64, TransferError> {
        let cancel = &self.shared.cancel;

        tokio::select! {
            () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
            res = tokio::time::timeout(connect_timeout, self.shared.ws_connected.notified()) => {
                if res.is_err() {
                    return Err(TransferError::Timeout("peer did not connect to WebSocket".to_owned()));
                }
            }
        }

        let _ = self
            .shared
            .events_tx
            .send(TransferEvent::Phase(TransferPhase::WaitingPeerAccept));

        tokio::select! {
            () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
            res = &mut outcome_rx => {
                match res {
                    Ok(WsOutcome::Completed) => return Ok(self.shared.total_size),
                    Ok(WsOutcome::Rejected) => return Err(TransferError::Rejected),
                    Ok(WsOutcome::Failed(msg)) => return Err(TransferError::Server(msg)),
                    Err(_) => return Err(TransferError::Server("WebSocket session dropped".to_owned())),
                }
            }
            res = tokio::time::timeout(USER_ACCEPT_TIMEOUT, self.shared.download_started.notified()) => {
                if res.is_err() {
                    return Err(TransferError::Timeout("peer did not accept within 45s".to_owned()));
                }
            }
        }

        let _ = self
            .shared
            .events_tx
            .send(TransferEvent::Phase(TransferPhase::Transferring));

        tokio::select! {
            () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
            res = &mut outcome_rx => {
                match res {
                    Ok(WsOutcome::Completed) => return Ok(self.shared.total_size),
                    Ok(WsOutcome::Rejected) => return Err(TransferError::Rejected),
                    Ok(WsOutcome::Failed(msg)) => return Err(TransferError::Server(msg)),
                    Err(_) => return Err(TransferError::Server("WebSocket closed mid-transfer".to_owned())),
                }
            }
            () = self.shared.download_finished.notified() => {}
        }

        // Wait briefly for `action:99:status?{"type":1,"reason":"ok"}` after HTTP download completes.
        match tokio::time::timeout(FINAL_STATUS_GRACE, outcome_rx).await {
            Ok(Ok(WsOutcome::Rejected)) => Err(TransferError::Rejected),
            Ok(Ok(WsOutcome::Failed(msg))) => Err(TransferError::Server(msg)),
            Ok(Ok(WsOutcome::Completed) | Err(_)) | Err(_) => Ok(self.shared.total_size),
        }
    }

    pub fn shutdown(mut self) {
        let _ = self.shared.conn_shutdown_tx.send(true);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.accept_task.abort();
    }
}

impl Drop for MtaSenderServer {
    fn drop(&mut self) {
        let _ = self.shared.conn_shutdown_tx.send(true);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.accept_task.abort();
    }
}

async fn poll_cancelled(cancel: &TransferCancelToken) {
    while !cancel.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn handle_http_request(
    req: Request<Incoming>,
    shared: &Arc<ServerShared>,
    remote: SocketAddr,
) -> Response<BoxBody> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    info!(%remote, method = %req.method(), path = %path, "MTA HTTP request");

    if req.method() == Method::GET && path == "/websocket" {
        return handle_websocket_upgrade(req, Arc::clone(shared), remote);
    }

    if req.method() == Method::GET && path == "/download" {
        return handle_zip_download(&query, shared, remote);
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(full_body("Not found"))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

fn handle_websocket_upgrade(
    req: Request<Incoming>,
    shared: Arc<ServerShared>,
    remote: SocketAddr,
) -> Response<BoxBody> {
    let Some(ws_key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
    else {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(full_body("Missing Sec-WebSocket-Key"))
            .unwrap_or_else(|_| Response::new(full_body("")));
    };

    let accept = derive_accept_key(ws_key.as_bytes());
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let ws =
                    WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None)
                        .await;
                run_ws_session(ws, shared, remote).await;
            }
            Err(err) => warn!(%remote, error = %err, "WebSocket upgrade failed"),
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "Upgrade")
        .header("Sec-WebSocket-Accept", accept)
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

fn handle_zip_download(
    query: &str,
    shared: &Arc<ServerShared>,
    remote: SocketAddr,
) -> Response<BoxBody> {
    let params: HashMap<&str, &str> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    if params.get("taskId").copied() != Some(shared.task_id.as_str()) {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(full_body("Task ID not found"))
            .unwrap_or_else(|_| Response::new(full_body("")));
    }

    info!(%remote, task_id = %shared.task_id, "[HTTP] Peer started ZIP download");
    shared.download_started.notify_waiters();

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    let zip_files = shared.zip_files.clone();
    let cancel = shared.cancel.clone();
    let events_tx = shared.events_tx.clone();
    let total_bytes = shared.total_size;
    let shared_done = Arc::clone(shared);

    tokio::task::spawn_blocking(move || {
        let mut writer = MpscZipWriter::new(tx.clone());
        let mut last_emit = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let res = write_mta_zip_stream(
            &zip_files,
            &mut writer,
            |bytes_sent| {
                if last_emit.elapsed() >= Duration::from_millis(80) {
                    let _ = events_tx.send(TransferEvent::Progress {
                        bytes_sent: bytes_sent.min(total_bytes),
                        total_bytes,
                    });
                    last_emit = Instant::now();
                }
            },
            || cancel.is_cancelled(),
        );
        match res {
            Ok(_) => {
                let _ = writer.flush();
                let _ = events_tx.send(TransferEvent::Progress {
                    bytes_sent: total_bytes,
                    total_bytes,
                });
                info!(%remote, total_bytes, "[HTTP] ZIP stream finished");
                shared_done.download_finished.notify_waiters();
            }
            Err(err) => {
                warn!(%remote, error = %err, "[HTTP] ZIP stream failed");
                let _ = tx.blocking_send(Err(std::io::Error::other(err.to_string())));
            }
        }
    });

    let body = http_body_util::BodyExt::boxed(ChannelBody { rx });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/zip")
        .body(body)
        .unwrap_or_else(|_| Response::new(full_body("")))
}

async fn run_ws_session<S>(
    mut ws: WebSocketStream<S>,
    shared: Arc<ServerShared>,
    remote: SocketAddr,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    info!(%remote, "[WS] MTA WebSocket session connected");
    shared.ws_connected.notify_waiters();

    let mut protocol = SenderProtocol::with_sender_id(
        shared.device_name.clone(),
        shared.sender_id.clone(),
        shared.specs.clone(),
    );
    protocol.task_id = shared.task_id.clone();

    for msg in protocol.start_handshake() {
        let wire = msg.serialize();
        debug!(%remote, frame = %wire, "[WS -> peer]");
        if let Err(err) = ws.send(Message::Text(wire.into())).await {
            finish_outcome(&shared, WsOutcome::Failed(format!("WS send failed: {err}"))).await;
            return;
        }
    }

    while let Some(frame) = ws.next().await {
        match frame {
            Ok(Message::Text(text)) => {
                debug!(%remote, frame = %text, "[WS <- peer]");
                let Some(parsed) = WsMessage::parse(text.as_str()) else {
                    warn!(%remote, raw = %text, "[WS] Ignoring malformed WS frame");
                    continue;
                };
                let (event, reply) = protocol.on_ws_message(&parsed);
                if let Some(reply_msg) = reply {
                    let reply_wire = reply_msg.serialize();
                    debug!(%remote, frame = %reply_wire, "[WS -> peer]");
                    if let Err(err) = ws.send(Message::Text(reply_wire.into())).await {
                        finish_outcome(
                            &shared,
                            WsOutcome::Failed(format!("WS reply failed: {err}")),
                        )
                        .await;
                        return;
                    }
                }
                if let Some(ev) = event {
                    match ev {
                        SenderEvent::TransferCompleted { .. } => {
                            finish_outcome(&shared, WsOutcome::Completed).await;
                            return;
                        }
                        SenderEvent::TransferRejected { .. } => {
                            finish_outcome(&shared, WsOutcome::Rejected).await;
                            return;
                        }
                        SenderEvent::TransferStatusOther {
                            status_type,
                            reason,
                        } => {
                            finish_outcome(
                                &shared,
                                WsOutcome::Failed(format!("peer status {status_type}: {reason}")),
                            )
                            .await;
                            return;
                        }
                        SenderEvent::ProtocolError(msg) => {
                            finish_outcome(&shared, WsOutcome::Failed(msg)).await;
                            return;
                        }
                        SenderEvent::VersionAcked { .. }
                        | SenderEvent::RequestSent { .. }
                        | SenderEvent::TransferStarted { .. } => {}
                    }
                }
            }
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(err) => {
                finish_outcome(&shared, WsOutcome::Failed(format!("WS recv failed: {err}"))).await;
                return;
            }
        }
    }
}

async fn finish_outcome(shared: &Arc<ServerShared>, outcome: WsOutcome) {
    if let Some(tx) = shared.outcome_tx.lock().await.take() {
        let _ = tx.send(outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use zenshare_mta::archive::collect_zip_inputs;
    use zenshare_mta::receiver::{ReceiverEvent, ReceiverProtocol};
    use zip::ZipArchive;

    fn insecure_tls_connector() -> TlsConnector {
        TlsConnector::from(crate::tls::build_mta_client_config())
    }

    async fn download_and_verify_zip(
        connector: &TlsConnector,
        port: u16,
        task_id: &str,
        expected: &[u8],
    ) {
        let tcp_dl = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp dl");
        let server_name_dl = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("sn");
        let mut tls_dl = connector
            .connect(server_name_dl, tcp_dl)
            .await
            .expect("tls");
        let req = format!(
            "GET /download?taskId={task_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        tokio::io::AsyncWriteExt::write_all(&mut tls_dl, req.as_bytes())
            .await
            .expect("write req");
        let mut raw_resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut tls_dl, &mut raw_resp)
            .await
            .expect("read resp");

        let split = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http headers");
        let headers = std::str::from_utf8(&raw_resp[..split]).expect("utf8");
        assert!(headers.starts_with("HTTP/1.1 200 OK"));
        let mut body_part = &raw_resp[split + 4..];

        let zip_bytes = if headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            let mut out = Vec::new();
            while let Some(crlf) = body_part.windows(2).position(|w| w == b"\r\n") {
                let size_str = std::str::from_utf8(&body_part[..crlf]).expect("hex");
                let size = usize::from_str_radix(size_str.trim(), 16).expect("chunk size");
                body_part = &body_part[crlf + 2..];
                if size == 0 {
                    break;
                }
                out.extend_from_slice(&body_part[..size]);
                body_part = &body_part[size + 2..];
            }
            out
        } else {
            body_part.to_vec()
        };

        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).expect("zip");
        let mut entry = archive.by_name("0/demo.txt").expect("entry");
        let mut content = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut content).expect("read");
        assert_eq!(content, expected);
    }

    #[tokio::test]
    async fn full_tls_wss_and_zip_download_loopback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("demo.txt");
        let payload = b"ZenShare Windows MTA loopback payload!";
        std::fs::write(&file_path, payload).expect("write");

        let (zip_files, specs) = collect_zip_inputs(&[file_path]).expect("collect");
        let cancel = TransferCancelToken::new();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        let (server, outcome_rx) = MtaSenderServer::bind(
            "WinTestPC".to_owned(),
            "a1b2".to_owned(),
            zip_files,
            specs,
            &[],
            cancel,
            ev_tx,
        )
        .await
        .expect("bind");
        let port = server.port();

        let client_task = tokio::spawn(async move {
            let connector = insecure_tls_connector();
            let tcp = TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("tcp connect");
            let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("sn");
            let tls = connector.connect(server_name, tcp).await.expect("tls");

            let (mut ws, _) =
                tokio_tungstenite::client_async(format!("wss://127.0.0.1:{port}/websocket"), tls)
                    .await
                    .expect("ws");

            let mut receiver = ReceiverProtocol::new("127.0.0.1", port);
            let task_id;
            loop {
                let msg = ws.next().await.expect("ws msg").expect("ok");
                let Message::Text(txt) = msg else { continue };
                let parsed = WsMessage::parse(txt.as_str()).expect("parse");
                let (ev, ack) = receiver.on_ws_message(&parsed);
                if let Some(ack_msg) = ack {
                    ws.send(Message::Text(ack_msg.serialize().into()))
                        .await
                        .expect("send ack");
                }
                if let Some(ReceiverEvent::SendRequestReceived { request }) = ev {
                    task_id = request.task_id;
                    break;
                }
            }

            download_and_verify_zip(&connector, port, &task_id, payload).await;

            let ok_msg = receiver.send_ok();
            ws.send(Message::Text(ok_msg.serialize().into()))
                .await
                .expect("send ok");
        });

        let sent = server.wait_for_completion(outcome_rx).await.expect("wait");
        assert_eq!(sent, payload.len() as u64);
        client_task.await.expect("client");

        let mut phases = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            if let TransferEvent::Phase(p) = ev {
                phases.push(p);
            }
        }
        assert!(phases.contains(&TransferPhase::WaitingPeerAccept));
        assert!(phases.contains(&TransferPhase::Transferring));
    }

    #[tokio::test]
    async fn dropping_sender_server_closes_event_channel_promptly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("keepalive.txt");
        std::fs::write(&file_path, b"keepalive").expect("write");

        let (zip_files, specs) = collect_zip_inputs(&[file_path]).expect("collect");
        let cancel = TransferCancelToken::new();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        let (server, _outcome_rx) = MtaSenderServer::bind(
            "WinTestPC".to_owned(),
            "c3d4".to_owned(),
            zip_files,
            specs,
            &[],
            cancel,
            ev_tx,
        )
        .await
        .expect("bind");
        let port = server.port();

        let connector = insecure_tls_connector();
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("sn");
        let mut held_tls = connector.connect(server_name, tcp).await.expect("tls");
        let req = format!(
            "GET /unknown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n"
        );
        tokio::io::AsyncWriteExt::write_all(&mut held_tls, req.as_bytes())
            .await
            .expect("write");
        let mut buf = [0u8; 256];
        let _ = tokio::io::AsyncReadExt::read(&mut held_tls, &mut buf)
            .await
            .expect("read");

        drop(server);

        let closed = tokio::time::timeout(Duration::from_millis(500), ev_rx.recv())
            .await
            .expect("event channel should close promptly after server drop");
        assert!(closed.is_none());
        drop(held_tls);
    }
}
