//! Ephemeral TLS HTTPS/WSS MTA receiver client (`/websocket` & `/download`).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tracing::{debug, info, warn};
use zenshare_mta::TransferPhase;
use zenshare_mta::archive::{ArchiveError, ExtractedFile, extract_mta_zip_archive};
use zenshare_mta::constants::STATUS_USER_REFUSE;
use zenshare_mta::receiver::{ReceiverEvent as ProtoEvent, ReceiverProtocol};
use zenshare_mta::ws::WsMessage;

use crate::adapter::{TransferCancelToken, TransferError, TransferEvent};
use crate::tls::build_mta_client_config;

const TCP_CONNECT_ATTEMPTS: usize = 15;
const TCP_RETRY_INTERVAL: Duration = Duration::from_millis(800);

/// Incoming offer metadata surfaced to the user before downloading starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingFileOffer {
    pub sender_name: String,
    pub file_name: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub mime_type: String,
    pub text_content: Option<String>,
    pub task_id: String,
}

/// Result returned when an incoming transfer finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveSessionResult {
    pub saved_files: Vec<ExtractedFile>,
    pub text_content: Option<String>,
    pub total_bytes: u64,
    pub sender_name: String,
}

struct TempZipCleanup {
    path: Option<PathBuf>,
}

impl TempZipCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn remove_now(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for TempZipCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

async fn poll_cancelled(cancel: &TransferCancelToken) {
    while !cancel.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn server_name_for_host(
    host: &str,
) -> Result<rustls::pki_types::ServerName<'static>, TransferError> {
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|e| TransferError::Server(format!("invalid peer host '{host}': {e}")))
}

async fn connect_tls_with_retry(
    connector: &TlsConnector,
    host: &str,
    port: u16,
    cancel: &TransferCancelToken,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransferError> {
    let mut last_err = String::new();
    for attempt in 1..=TCP_CONNECT_ATTEMPTS {
        if cancel.is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect((host, port))).await {
            Ok(Ok(tcp)) => {
                let sn = server_name_for_host(host)?;
                match connector.connect(sn, tcp).await {
                    Ok(tls) => {
                        debug!(host, port, attempt, "[WS-RX] TLS connection established");
                        return Ok(tls);
                    }
                    Err(err) => {
                        last_err = format!("TLS handshake failed: {err}");
                        debug!(host, port, attempt, error = %err, "[WS-RX] TLS handshake retry");
                    }
                }
            }
            Ok(Err(err)) => {
                last_err = format!("TCP connect failed: {err}");
                debug!(host, port, attempt, error = %err, "[WS-RX] TCP connect retry");
            }
            Err(_) => {
                "TCP connect timed out".clone_into(&mut last_err);
                debug!(
                    host,
                    port, attempt, "[WS-RX] TCP connect timed out; retrying"
                );
            }
        }
        if attempt < TCP_CONNECT_ATTEMPTS {
            tokio::select! {
                () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
                () = tokio::time::sleep(TCP_RETRY_INTERVAL) => {}
            }
        }
    }
    Err(TransferError::Timeout(format!(
        "无法连接发送端 {host}:{port}: {last_err}"
    )))
}

async fn send_ws_text<S>(ws: &mut WebSocketStream<S>, msg: &WsMessage) -> Result<(), TransferError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let wire = msg.serialize();
    debug!(frame = %wire, "[WS-RX -> sender]");
    ws.send(Message::Text(wire.into()))
        .await
        .map_err(|e| TransferError::Server(format!("WS send failed: {e}")))
}

fn maybe_handle_oppo_bandwidth_message(msg: &WsMessage) -> Option<WsMessage> {
    if msg.msg_type == "action" && msg.name.eq_ignore_ascii_case("wlanbandwidth") {
        Some(msg.make_ack(Some(serde_json::json!({ "speed": "10.00" }))))
    } else {
        None
    }
}

async fn read_offer_over_ws<S>(
    ws: &mut WebSocketStream<S>,
    protocol: &mut ReceiverProtocol,
    cancel: &TransferCancelToken,
) -> Result<IncomingFileOffer, TransferError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        let frame = tokio::select! {
            () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
            next_msg = ws.next() => next_msg,
        };
        let Some(frame) = frame else {
            return Err(TransferError::Server(
                "WebSocket closed before receiving sendRequest".to_owned(),
            ));
        };
        match frame {
            Ok(Message::Text(text)) => {
                debug!(frame = %text, "[WS-RX <- sender]");
                let Some(parsed) = WsMessage::parse(text.as_str()) else {
                    warn!(raw = %text, "[WS-RX] Ignoring malformed WS frame");
                    continue;
                };
                if let Some(ack) = maybe_handle_oppo_bandwidth_message(&parsed) {
                    send_ws_text(ws, &ack).await?;
                    continue;
                }
                let (ev, reply) = protocol.on_ws_message(&parsed);
                if let Some(reply_msg) = reply {
                    send_ws_text(ws, &reply_msg).await?;
                }
                if let Some(event) = ev {
                    match event {
                        ProtoEvent::VersionNegotiated { .. } => {}
                        ProtoEvent::SendRequestReceived { request } => {
                            return Ok(IncomingFileOffer {
                                sender_name: request.sender_name,
                                file_name: request.file_name,
                                file_count: request.file_count,
                                total_bytes: request.total_size,
                                mime_type: request.mime_type,
                                text_content: None,
                                task_id: request.task_id,
                            });
                        }
                        ProtoEvent::TextReceived { text, task_id } => {
                            return Ok(IncomingFileOffer {
                                sender_name: "MTA Peer".to_owned(),
                                file_name: "sharedText.txt".to_owned(),
                                file_count: 1,
                                total_bytes: text.len() as u64,
                                mime_type: "text/plain".to_owned(),
                                text_content: Some(text),
                                task_id,
                            });
                        }
                        ProtoEvent::StatusReceived(st) => {
                            if st.status_type == STATUS_USER_REFUSE {
                                return Err(TransferError::Rejected);
                            }
                            return Err(TransferError::Cancelled);
                        }
                        ProtoEvent::ProtocolError(msg) => {
                            return Err(TransferError::Server(msg));
                        }
                    }
                }
            }
            Ok(Message::Close(_)) => {
                return Err(TransferError::Server(
                    "Sender closed WebSocket before offer".to_owned(),
                ));
            }
            Ok(_) => {}
            Err(err) => return Err(TransferError::Server(format!("WS recv failed: {err}"))),
        }
    }
}

async fn await_offer_decision<S, F, Fut>(
    ws: &mut WebSocketStream<S>,
    protocol: &mut ReceiverProtocol,
    cancel: &TransferCancelToken,
    auto_accept: bool,
    offer: IncomingFileOffer,
    on_offer: F,
) -> Result<bool, TransferError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce(IncomingFileOffer) -> Fut + Send,
    Fut: std::future::Future<Output = bool> + Send,
{
    if auto_accept {
        return Ok(true);
    }

    let decision_fut = on_offer(offer);
    tokio::pin!(decision_fut);

    loop {
        tokio::select! {
            () = poll_cancelled(cancel) => return Err(TransferError::Cancelled),
            accepted = &mut decision_fut => return Ok(accepted),
            msg = ws.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        debug!(frame = %text, "[WS-RX <- sender while awaiting decision]");
                        if let Some(parsed) = WsMessage::parse(text.as_str()) {
                            let (ev, reply) = protocol.on_ws_message(&parsed);
                            if let Some(reply_msg) = reply {
                                let _ = send_ws_text(ws, &reply_msg).await;
                            }
                            if let Some(ProtoEvent::StatusReceived(st)) = ev {
                                if st.status_type == STATUS_USER_REFUSE {
                                    return Err(TransferError::Rejected);
                                }
                                return Err(TransferError::Cancelled);
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Err(TransferError::Cancelled);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        return Err(TransferError::Server(format!("WS error waiting accept: {err}")));
                    }
                }
            }
        }
    }
}

fn sanitize_task_id(task_id: &str) -> String {
    let clean: String = task_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        "task".to_owned()
    } else {
        clean
    }
}

struct DownloadRequest<'a> {
    connector: &'a TlsConnector,
    host: &'a str,
    port: u16,
    path_and_query: &'a str,
    zip_dest: &'a Path,
    expected_total_bytes: u64,
}

async fn open_download_response(
    req_cfg: &DownloadRequest<'_>,
    cancel: &TransferCancelToken,
) -> Result<
    (
        hyper::Response<hyper::body::Incoming>,
        tokio::task::JoinHandle<()>,
    ),
    TransferError,
> {
    let tls = connect_tls_with_retry(req_cfg.connector, req_cfg.host, req_cfg.port, cancel).await?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| TransferError::Server(format!("HTTP/1.1 handshake failed: {e}")))?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            debug!(error = %err, "[HTTP-RX] HTTP client connection ended");
        }
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(req_cfg.path_and_query)
        .header(
            hyper::header::HOST,
            format!("{}:{}", req_cfg.host, req_cfg.port),
        )
        .body(Empty::<Bytes>::new())
        .map_err(|e| TransferError::Server(format!("build HTTP GET failed: {e}")))?;

    let resp = tokio::select! {
        () = poll_cancelled(cancel) => {
            conn_task.abort();
            return Err(TransferError::Cancelled);
        }
        res = sender.send_request(req) => {
            res.map_err(|e| TransferError::Server(format!("HTTP GET /download failed: {e}")))?
        }
    };

    if resp.status() != StatusCode::OK {
        conn_task.abort();
        return Err(TransferError::Server(format!(
            "sender returned HTTP {} for /download",
            resp.status()
        )));
    }
    Ok((resp, conn_task))
}

async fn download_zip_to_file<S>(
    req_cfg: &DownloadRequest<'_>,
    ws: &mut WebSocketStream<S>,
    cancel: &TransferCancelToken,
    events_tx: &mpsc::UnboundedSender<TransferEvent>,
) -> Result<(u64, tokio::task::JoinHandle<()>), TransferError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (resp, conn_task) = open_download_response(req_cfg, cancel).await?;
    let mut body = resp.into_body();
    let mut file = tokio::fs::File::create(req_cfg.zip_dest)
        .await
        .map_err(|e| {
            TransferError::Server(format!(
                "create temp zip {}: {e}",
                req_cfg.zip_dest.display()
            ))
        })?;

    let mut received: u64 = 0;
    let mut last_emit = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);

    loop {
        tokio::select! {
            () = poll_cancelled(cancel) => {
                conn_task.abort();
                return Err(TransferError::Cancelled);
            }
            ws_msg = ws.next() => {
                if let Some(Ok(Message::Text(txt))) = ws_msg
                    && let Some(parsed) = WsMessage::parse(txt.as_str())
                    && parsed.msg_type == "action"
                    && parsed.name.eq_ignore_ascii_case("status")
                {
                    let _ = send_ws_text(ws, &parsed.make_ack(None)).await;
                    conn_task.abort();
                    return Err(TransferError::Cancelled);
                }
            }
            frame_opt = body.frame() => {
                match frame_opt {
                    None => break,
                    Some(Err(err)) => {
                        conn_task.abort();
                        return Err(TransferError::Server(format!("HTTP body read error: {err}")));
                    }
                    Some(Ok(frame)) => {
                        if let Ok(chunk) = frame.into_data() {
                            file.write_all(&chunk)
                                .await
                                .map_err(|e| TransferError::Server(format!("write temp zip failed: {e}")))?;
                            received = received.saturating_add(chunk.len() as u64);
                            if last_emit.elapsed() >= Duration::from_millis(80) {
                                let total = req_cfg.expected_total_bytes.max(received);
                                let _ = events_tx.send(TransferEvent::Progress {
                                    bytes_sent: received.min(total),
                                    total_bytes: total,
                                });
                                last_emit = Instant::now();
                            }
                        }
                    }
                }
            }
        }
    }

    file.flush()
        .await
        .map_err(|e| TransferError::Server(format!("flush temp zip failed: {e}")))?;
    drop(file);
    // Keep the download socket alive until the caller finishes the WebSocket session:
    // MIUI treats an early body-side close as a remote cancel (error 127).
    Ok((received, conn_task))
}

async fn extract_zip_blocking(
    zip_path: PathBuf,
    save_dir: PathBuf,
    cancel: TransferCancelToken,
) -> Result<Vec<ExtractedFile>, TransferError> {
    tokio::task::spawn_blocking(move || {
        extract_mta_zip_archive(&zip_path, &save_dir, |_| {}, || cancel.is_cancelled())
    })
    .await
    .map_err(|e| TransferError::Server(format!("extract task join error: {e}")))?
    .map_err(|err| match err {
        ArchiveError::Cancelled => TransferError::Cancelled,
        other => TransferError::Server(format!("extract archive failed: {other}")),
    })
}

/// Drain the frames a MIUI sender emits after `status`, acknowledging any `action` frame, then
/// close politely. Unacknowledged post-transfer actions make MIUI report a remote cancel (127).
async fn close_session_after_status<S>(ws: &mut WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, ws.next()).await {
            Err(_) | Ok(None) => break,
            Ok(Some(Err(_) | Ok(Message::Close(_)))) => return,
            Ok(Some(Ok(Message::Text(text)))) => {
                debug!(frame = %text, "[WS-RX] frame after status");
                if let Some(msg) = WsMessage::parse(&text)
                    && msg.msg_type == "action"
                {
                    let ack = msg.make_ack(None);
                    let _ = send_ws_text(ws, &ack).await;
                }
            }
            Ok(Some(Ok(_))) => {}
        }
    }

    let _ = ws
        .close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "ok".into(),
        }))
        .await;
    let _ = tokio::time::timeout(Duration::from_millis(400), ws.next()).await;
}

/// Connect to an MTA sender over WSS + HTTPS, prompt/auto-accept the offer, stream `/download`,
/// safely extract the ZIP archive into `save_dir`, and send the terminal `ok` status frame.
pub async fn run_mta_receive_session<F, Fut>(
    host: &str,
    port: u16,
    save_dir: PathBuf,
    auto_accept: bool,
    cancel: TransferCancelToken,
    events_tx: mpsc::UnboundedSender<TransferEvent>,
    on_offer: F,
) -> Result<ReceiveSessionResult, TransferError>
where
    F: FnOnce(IncomingFileOffer) -> Fut + Send,
    Fut: std::future::Future<Output = bool> + Send,
{
    let connector = TlsConnector::from(build_mta_client_config());
    let tls_ws = connect_tls_with_retry(&connector, host, port, &cancel).await?;

    let ws_url = format!("wss://{host}:{port}/websocket");
    let (mut ws, _) = tokio_tungstenite::client_async(&ws_url, tls_ws)
        .await
        .map_err(|e| TransferError::Server(format!("WebSocket upgrade {ws_url} failed: {e}")))?;
    info!(%ws_url, "[WS-RX] Connected to sender WebSocket");

    let mut protocol = ReceiverProtocol::new(host, port);
    let offer = read_offer_over_ws(&mut ws, &mut protocol, &cancel).await?;
    info!(
        sender = %offer.sender_name,
        file = %offer.file_name,
        files = offer.file_count,
        bytes = offer.total_bytes,
        task_id = %offer.task_id,
        "[WS-RX] Received sendRequest offer"
    );

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::WaitingPeerAccept));
    let accepted = await_offer_decision(
        &mut ws,
        &mut protocol,
        &cancel,
        auto_accept,
        offer.clone(),
        on_offer,
    )
    .await?;

    if !accepted {
        let reject_msg = protocol.reject_transfer();
        let _ = send_ws_text(&mut ws, &reject_msg).await;
        let _ = tokio::time::timeout(Duration::from_millis(300), ws.next()).await;
        return Err(TransferError::Rejected);
    }

    if let Some(text) = offer.text_content {
        let ok_msg = protocol.send_ok();
        let _ = send_ws_text(&mut ws, &ok_msg).await;
        let _ = tokio::time::timeout(Duration::from_millis(300), ws.next()).await;
        return Ok(ReceiveSessionResult {
            saved_files: Vec::new(),
            text_content: Some(text),
            total_bytes: offer.total_bytes,
            sender_name: offer.sender_name,
        });
    }

    let _download_url = protocol
        .accept_transfer()
        .ok_or_else(|| TransferError::Server("missing sendRequest state".to_owned()))?;
    let download_pq = format!("/download?taskId={}", offer.task_id);

    tokio::fs::create_dir_all(&save_dir).await.map_err(|e| {
        TransferError::Server(format!("create save_dir {}: {e}", save_dir.display()))
    })?;

    let temp_zip = save_dir.join(format!(
        ".zenshare-incoming-{}.zip",
        sanitize_task_id(&offer.task_id)
    ));
    let mut temp_guard = TempZipCleanup::new(temp_zip.clone());

    let _ = events_tx.send(TransferEvent::Phase(TransferPhase::Transferring));
    let dl_req = DownloadRequest {
        connector: &connector,
        host,
        port,
        path_and_query: &download_pq,
        zip_dest: &temp_zip,
        expected_total_bytes: offer.total_bytes,
    };
    let (downloaded_zip_bytes, http_conn) =
        download_zip_to_file(&dl_req, &mut ws, &cancel, &events_tx).await?;

    // Report success before unpacking: MIUI cancels the task (~127) if `status` does not
    // arrive within ~100ms of its own `onFinish`, and extraction can easily exceed that.
    let ok_msg = protocol.send_ok();
    let _ = send_ws_text(&mut ws, &ok_msg).await;

    info!(downloaded_zip_bytes, temp_zip = %temp_zip.display(), "[HTTP-RX] Extracting ZIP");

    let saved_files = extract_zip_blocking(temp_zip, save_dir, cancel.clone()).await?;
    temp_guard.remove_now();

    let extracted_bytes: u64 = saved_files.iter().map(|f| f.size).sum();
    let final_total = offer.total_bytes.max(extracted_bytes);
    let _ = events_tx.send(TransferEvent::Progress {
        bytes_sent: final_total,
        total_bytes: final_total,
    });

    close_session_after_status(&mut ws).await;
    http_conn.abort();

    info!(
        files = saved_files.len(),
        extracted_bytes, "[WS-RX] Receive transfer completed"
    );

    Ok(ReceiveSessionResult {
        saved_files,
        text_content: None,
        total_bytes: final_total,
        sender_name: offer.sender_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_sender::MtaSenderServer;
    use zenshare_mta::archive::collect_zip_inputs;

    #[tokio::test]
    async fn loopback_receive_accepts_and_extracts_multiple_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        let sub_dir = src_dir.join("相册");
        let save_dir = dir.path().join("save");
        std::fs::create_dir_all(&sub_dir).expect("mkdir src");
        std::fs::write(src_dir.join("readme.txt"), b"hello receiver!").expect("write 1");
        std::fs::write(sub_dir.join("照片.png"), b"png-data-12345").expect("write 2");

        let (zip_files, specs) =
            collect_zip_inputs(&[src_dir.join("readme.txt"), sub_dir]).expect("collect");
        let cancel_srv = TransferCancelToken::new();
        let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

        let (server, outcome_rx) = MtaSenderServer::bind(
            "TestPhone".to_owned(),
            "ab12".to_owned(),
            zip_files,
            specs,
            &[],
            cancel_srv,
            srv_ev_tx,
        )
        .await
        .expect("bind sender");
        let port = server.port();

        let cancel_rx = TransferCancelToken::new();
        let (rx_ev_tx, _rx_ev_rx) = mpsc::unbounded_channel();
        let rx_save = save_dir.clone();
        let client_fut = async move {
            run_mta_receive_session(
                "127.0.0.1",
                port,
                rx_save,
                false,
                cancel_rx,
                rx_ev_tx,
                |offer| async move {
                    assert_eq!(offer.sender_name, "TestPhone");
                    assert_eq!(offer.file_count, 2);
                    true
                },
            )
            .await
        };

        let (srv_res, cli_res) = tokio::join!(server.wait_for_completion(outcome_rx), client_fut);
        assert!(srv_res.is_ok(), "server err: {srv_res:?}");
        let res = cli_res.expect("client ok");
        assert_eq!(res.saved_files.len(), 2);
        assert_eq!(
            std::fs::read(save_dir.join("readme.txt")).expect("read 1"),
            b"hello receiver!"
        );
        assert_eq!(
            std::fs::read(save_dir.join("相册").join("照片.png")).expect("read 2"),
            b"png-data-12345"
        );
    }

    #[tokio::test]
    async fn loopback_receive_rejects_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_file = dir.path().join("declined.txt");
        let save_dir = dir.path().join("save");
        std::fs::write(&src_file, b"do not download").expect("write");

        let (zip_files, specs) = collect_zip_inputs(&[src_file]).expect("collect");
        let cancel_srv = TransferCancelToken::new();
        let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

        let (server, outcome_rx) = MtaSenderServer::bind(
            "TestPhone".to_owned(),
            "cd34".to_owned(),
            zip_files,
            specs,
            &[],
            cancel_srv,
            srv_ev_tx,
        )
        .await
        .expect("bind sender");
        let port = server.port();

        let cancel_rx = TransferCancelToken::new();
        let (rx_ev_tx, _rx_ev_rx) = mpsc::unbounded_channel();
        let client_fut = run_mta_receive_session(
            "127.0.0.1",
            port,
            save_dir.clone(),
            false,
            cancel_rx,
            rx_ev_tx,
            |_| async { false },
        );

        let (srv_res, cli_res) = tokio::join!(server.wait_for_completion(outcome_rx), client_fut);
        assert!(matches!(cli_res, Err(TransferError::Rejected)));
        assert!(matches!(srv_res, Err(TransferError::Rejected)));
        assert!(!save_dir.exists());
    }
}
