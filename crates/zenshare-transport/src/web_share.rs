//! Zero-app LAN HTTP file-share server (QR code download + browser upload fallback).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{
    ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE,
};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use uuid::Uuid;
use zenshare_mta::archive::{ZipInputFile, collect_zip_inputs, write_mta_zip_stream};
use zenshare_mta::models::FileSpec;

use crate::adapter::TransferError;
use crate::lan_protocol::{
    allocate_unique_dest_path, parse_query_params, percent_encode_query_value,
    sanitize_lan_relative_path,
};

const CHUNK_SIZE: usize = 256 * 1024;
const ZIP_FILENAME: &str = "zenshare-files.zip";

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|infallible| match infallible {})
        .boxed()
}

fn text_response(status: StatusCode, message: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(message.to_owned()))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

fn json_response(status: StatusCode, body: String) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(full_body(body))
        .unwrap_or_else(|_| Response::new(full_body("{}")))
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

struct MpscZipWriter {
    tx: mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>,
    buf: Vec<u8>,
}

impl MpscZipWriter {
    fn new(tx: mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(CHUNK_SIZE),
        }
    }

    fn flush_chunk(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::take(&mut self.buf));
        self.buf.reserve(CHUNK_SIZE);
        self.tx
            .blocking_send(Ok(Frame::data(chunk)))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client closed"))
    }
}

impl std::io::Write for MpscZipWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= CHUNK_SIZE {
            self.flush_chunk()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_chunk()
    }
}

/// Live snapshot of an active zero-app LAN web-share session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebShareSnapshot {
    pub port: u16,
    pub token: String,
    pub candidate_ips: Vec<Ipv4Addr>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub primary_file_name: String,
    pub downloads_completed: u64,
    pub uploads_received: u64,
    pub bytes_served: u64,
}

impl WebShareSnapshot {
    /// Build share landing URL for the chosen host IPv4 address.
    #[must_use]
    pub fn share_url_for_ip(&self, ip: Ipv4Addr) -> String {
        format!("http://{ip}:{}/s/{}", self.port, self.token)
    }
}

struct SharedFileItem {
    zip_input: ZipInputFile,
    spec: FileSpec,
}

struct WebShareState {
    device_name: String,
    port: u16,
    token: String,
    candidate_ips: Vec<Ipv4Addr>,
    files: Vec<SharedFileItem>,
    total_bytes: u64,
    primary_file_name: String,
    save_dir: PathBuf,
    downloads_completed: AtomicU64,
    uploads_received: AtomicU64,
    bytes_served: AtomicU64,
}

/// In-process HTTP/1.1 LAN file server paired with QR codes for zero-app phone downloads and browser uploads.
pub struct WebShareServer {
    shared: Arc<WebShareState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl WebShareServer {
    /// Start serving `paths` on `0.0.0.0:0` and saving browser uploads into `save_dir`.
    pub async fn start(
        device_name: String,
        paths: Vec<PathBuf>,
        save_dir: PathBuf,
    ) -> Result<Self, TransferError> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        Self::start_on(addr, device_name, paths, save_dir).await
    }

    /// Start serving `paths` bound to an explicit socket address (primarily for tests).
    pub async fn start_on(
        bind_addr: SocketAddr,
        device_name: String,
        paths: Vec<PathBuf>,
        save_dir: PathBuf,
    ) -> Result<Self, TransferError> {
        let (zip_files, specs) =
            collect_zip_inputs(&paths).map_err(|e| TransferError::InvalidFiles(e.to_string()))?;
        let total_bytes: u64 = specs.iter().map(|s| s.size).sum();
        let primary_file_name = zip_files
            .first()
            .map_or_else(|| "files".to_owned(), |f| f.archive_name.clone());
        let files: Vec<SharedFileItem> = zip_files
            .into_iter()
            .zip(specs)
            .map(|(zip_input, spec)| SharedFileItem { zip_input, spec })
            .collect();

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| TransferError::Server(format!("绑定扫码快传端口失败: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| TransferError::Server(format!("获取扫码快传端口失败: {e}")))?
            .port();

        let token = generate_short_token();
        let candidate_ips = resolve_candidate_ips(bind_addr);
        info!(
            port,
            ?candidate_ips,
            file_count = files.len(),
            total_bytes,
            "[WEB-SHARE] HTTP QR share server listening"
        );

        let shared = Arc::new(WebShareState {
            device_name,
            port,
            token,
            candidate_ips,
            files,
            total_bytes,
            primary_file_name,
            save_dir,
            downloads_completed: AtomicU64::new(0),
            uploads_received: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let accept_task = tokio::spawn(run_accept_loop(Arc::clone(&shared), listener, shutdown_rx));

        Ok(Self {
            shared,
            shutdown_tx: Some(shutdown_tx),
            accept_task,
        })
    }

    /// Snapshot current share metadata, candidate LAN IPs, and transfer counters.
    #[must_use]
    pub fn snapshot(&self) -> WebShareSnapshot {
        WebShareSnapshot {
            port: self.shared.port,
            token: self.shared.token.clone(),
            candidate_ips: self.shared.candidate_ips.clone(),
            file_count: self.shared.files.len(),
            total_bytes: self.shared.total_bytes,
            primary_file_name: self.shared.primary_file_name.clone(),
            downloads_completed: self.shared.downloads_completed.load(Ordering::Acquire),
            uploads_received: self.shared.uploads_received.load(Ordering::Acquire),
            bytes_served: self.shared.bytes_served.load(Ordering::Acquire),
        }
    }

    /// Build the share URL for a specific host IPv4 address.
    #[must_use]
    pub fn share_url_for_ip(&self, ip: Ipv4Addr) -> String {
        format!("http://{ip}:{}/s/{}", self.shared.port, self.shared.token)
    }
}

impl Drop for WebShareServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.accept_task.abort();
        info!(
            port = self.shared.port,
            "[WEB-SHARE] HTTP QR share server stopped"
        );
    }
}

fn generate_short_token() -> String {
    let raw = Uuid::new_v4().simple().to_string();
    raw.chars().take(10).collect()
}

fn resolve_candidate_ips(bind_addr: SocketAddr) -> Vec<Ipv4Addr> {
    if let IpAddr::V4(v4) = bind_addr.ip()
        && !v4.is_unspecified()
    {
        return vec![v4];
    }
    #[cfg(target_os = "windows")]
    {
        let ips = crate::windows_wfd::list_lan_ipv4s();
        if !ips.is_empty() {
            return ips;
        }
    }
    vec![Ipv4Addr::LOCALHOST]
}

async fn run_accept_loop(
    shared: Arc<WebShareState>,
    listener: TcpListener,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    loop {
        let accepted = tokio::select! {
            _ = &mut shutdown_rx => break,
            res = listener.accept() => res,
        };
        let Ok((tcp, remote)) = accepted else {
            continue;
        };
        let shared_conn = Arc::clone(&shared);
        tokio::spawn(async move {
            let io = TokioIo::new(tcp);
            let svc =
                service_fn(move |req| handle_http_request(Arc::clone(&shared_conn), remote, req));
            if let Err(err) = server_http1::Builder::new().serve_connection(io, svc).await {
                debug!(peer = %remote, error = %err, "[WEB-SHARE] HTTP connection ended");
            }
        });
    }
}

async fn handle_http_request(
    shared: Arc<WebShareState>,
    remote: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<BoxBody>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let prefix = format!("/s/{}", shared.token);

    let Some(rest) = path.strip_prefix(&prefix) else {
        return Ok(text_response(StatusCode::NOT_FOUND, "not found"));
    };

    if method == Method::GET && (rest.is_empty() || rest == "/") {
        return Ok(render_html_page(&shared));
    }

    if method == Method::GET && rest == "/all.zip" {
        info!(peer = %remote, "[WEB-SHARE] Serving streaming all.zip");
        return Ok(serve_all_zip(&shared));
    }

    if method == Method::GET
        && let Some(idx_str) = rest.strip_prefix("/file/")
        && let Ok(idx) = idx_str.parse::<usize>()
        && idx < shared.files.len()
    {
        let range_hdr = req
            .headers()
            .get(RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        return Ok(serve_single_file(Arc::clone(&shared), idx, range_hdr.as_deref()).await);
    }

    if method == Method::POST && rest == "/upload" {
        return Ok(handle_browser_upload(&shared, query.as_deref(), req.into_body()).await);
    }

    Ok(text_response(StatusCode::NOT_FOUND, "not found"))
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn human_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    #[expect(
        clippy::cast_precision_loss,
        reason = "display byte size does not need >53-bit precision"
    )]
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn render_html_page(shared: &WebShareState) -> Response<BoxBody> {
    let device = html_escape(&shared.device_name);
    let mut items_html = String::new();
    for (idx, item) in shared.files.iter().enumerate() {
        let name = html_escape(&item.zip_input.archive_name);
        let size = human_size(item.spec.size);
        let href = format!("/s/{}/file/{idx}", shared.token);
        let _ = write!(
            items_html,
            r#"<div class="row"><div class="meta"><div class="fname">{name}</div><div class="fsize">{size}</div></div><a class="btn" href="{href}">下载</a></div>"#
        );
    }

    let zip_block = if shared.files.len() > 1 {
        format!(
            r#"<a class="btn zip" href="/s/{}/all.zip">打包下载全部 ({} 个文件 · {})</a>"#,
            shared.token,
            shared.files.len(),
            human_size(shared.total_bytes)
        )
    } else {
        String::new()
    };

    let token_esc = html_escape(&shared.token);
    let summary = format!(
        "{} 个文件 · 共 {}",
        shared.files.len(),
        human_size(shared.total_bytes)
    );
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZenShare · {device}</title>
<style>
:root{{color-scheme:light dark;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
body{{margin:0;padding:16px;background:#f4f6f9;color:#111}}
@media(prefers-color-scheme:dark){{body{{background:#121316;color:#f1f3f5}}.card{{background:#1c1e24;border-color:#2c303a}}.row{{border-color:#2c303a}}.fsize,.sub{{color:#9aa0aa}}}}
.wrap{{max-width:520px;margin:0 auto;display:flex;flex-direction:column;gap:14px}}
.card{{background:#fff;border:1px solid #e3e7ee;border-radius:14px;padding:16px;box-shadow:0 2px 10px rgba(0,0,0,.04)}}
h1{{margin:0 0 4px;font-size:18px}} .sub{{font-size:13px;color:#5f6775}}
.row{{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid #eef0f4}}
.row:last-child{{border-bottom:none}} .meta{{min-width:0;flex:1}}
.fname{{font-size:14px;font-weight:600;word-break:break-all}} .fsize{{font-size:12px;color:#6c7584;margin-top:2px}}
.btn{{display:inline-block;padding:8px 14px;border-radius:9px;background:#2563eb;color:#fff;text-decoration:none;font-size:13px;font-weight:600;white-space:nowrap;border:none;cursor:pointer}}
.btn.zip{{display:block;text-align:center;margin-top:12px;background:#0f766e}}
.up{{display:flex;flex-direction:column;gap:10px}} #st{{font-size:13px;color:#0f766e;min-height:18px}}
</style></head><body><div class="wrap">
<div class="card"><h1>{device}</h1><div class="sub">{summary} · 局域网免装直传</div>{zip_block}</div>
<div class="card">{items_html}</div>
<div class="card up"><strong>上传文件到电脑</strong><div class="sub">可选取手机文件直接传回 {device}</div>
<input id="f" type="file" multiple><button class="btn" onclick="up()">上传选中文件</button><div id="st"></div></div>
</div><script>
async function up(){{const i=document.getElementById('f'),s=document.getElementById('st');if(!i.files.length){{s.textContent='请先选择文件';return;}}
for(let k=0;k<i.files.length;k++){{const f=i.files[k];s.textContent='正在上传 ('+(k+1)+'/'+i.files.length+'): '+f.name;
const r=await fetch('/s/{token_esc}/upload?name='+encodeURIComponent(f.name),{{method:'POST',body:f}});
if(!r.ok){{s.textContent='上传失败: '+r.status;return;}}}}s.textContent='全部上传完成！';i.value='';}}
</script></body></html>"#
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(full_body(html))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

fn parse_byte_range(header: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    if start_str.is_empty() {
        let suffix = end_str.trim().parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start = start_str.trim().parse::<u64>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_str.trim().is_empty() {
        total - 1
    } else {
        end_str.trim().parse::<u64>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
}

fn content_disposition_value(file_name: &str) -> String {
    let basename = Path::new(file_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    let ascii_fallback: String = basename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded = percent_encode_query_value(basename);
    format!("attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}")
}

async fn serve_single_file(
    shared: Arc<WebShareState>,
    idx: usize,
    range_hdr: Option<&str>,
) -> Response<BoxBody> {
    let item = &shared.files[idx];
    let path = item.zip_input.path.clone();
    let mime = item.spec.mime_type.clone();
    let disp = content_disposition_value(&item.zip_input.archive_name);

    let Ok(mut file) = tokio::fs::File::open(&path).await else {
        return text_response(StatusCode::NOT_FOUND, "file missing");
    };
    let Ok(meta) = file.metadata().await else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "stat failed");
    };
    let total = meta.len();

    let (status, start, end) = match range_hdr {
        Some(raw) => {
            let Some((s, e)) = parse_byte_range(raw, total) else {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(CONTENT_RANGE, format!("bytes */{total}"))
                    .body(full_body(""))
                    .unwrap_or_else(|_| Response::new(full_body("")));
            };
            (StatusCode::PARTIAL_CONTENT, s, e)
        }
        None => (StatusCode::OK, 0, total.saturating_sub(1)),
    };

    let len = if total == 0 { 0 } else { end - start + 1 };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "seek failed");
    }

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    let shared_stream = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut remaining = len;
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut ok = true;
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(CHUNK_SIZE as u64)).unwrap_or(CHUNK_SIZE);
            match file.read(&mut buf[..to_read]).await {
                Ok(0) => break,
                Ok(n) => {
                    remaining = remaining.saturating_sub(u64::try_from(n).unwrap_or(0));
                    shared_stream
                        .bytes_served
                        .fetch_add(u64::try_from(n).unwrap_or(0), Ordering::AcqRel);
                    if tx
                        .send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..n]))))
                        .await
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                }
                Err(err) => {
                    ok = false;
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
        if ok && (status == StatusCode::OK || start == 0) {
            shared_stream
                .downloads_completed
                .fetch_add(1, Ordering::AcqRel);
        }
    });

    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, mime)
        .header(CONTENT_DISPOSITION, disp)
        .header(ACCEPT_RANGES, "bytes")
        .header(CONTENT_LENGTH, len.to_string());
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(CONTENT_RANGE, format!("bytes {start}-{end}/{total}"));
    }

    builder
        .body(BodyExt::boxed(ChannelBody { rx }))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

fn serve_all_zip(shared: &Arc<WebShareState>) -> Response<BoxBody> {
    let inputs: Vec<ZipInputFile> = shared.files.iter().map(|f| f.zip_input.clone()).collect();
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    let shared_zip = Arc::clone(shared);

    tokio::task::spawn_blocking(move || {
        let mut writer = MpscZipWriter::new(tx.clone());
        let res = write_mta_zip_stream(
            &inputs,
            &mut writer,
            |delta| {
                shared_zip.bytes_served.fetch_add(delta, Ordering::AcqRel);
            },
            || false,
        );
        if res.is_ok() && writer.flush_chunk().is_ok() {
            shared_zip
                .downloads_completed
                .fetch_add(1, Ordering::AcqRel);
        } else if let Err(err) = res {
            warn!(error = %err, "[WEB-SHARE] Streaming all.zip failed");
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/zip")
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{ZIP_FILENAME}\""),
        )
        .body(BodyExt::boxed(ChannelBody { rx }))
        .unwrap_or_else(|_| Response::new(full_body("")))
}

async fn handle_browser_upload(
    shared: &WebShareState,
    query: Option<&str>,
    mut body: Incoming,
) -> Response<BoxBody> {
    let params: HashMap<String, String> = parse_query_params(query);
    let Some(raw_name) = params.get("name") else {
        return text_response(StatusCode::BAD_REQUEST, "missing name query");
    };
    let Ok(rel_path) = sanitize_lan_relative_path(raw_name) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid file name");
    };

    if let Err(err) = tokio::fs::create_dir_all(&shared.save_dir).await {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("mkdir failed: {err}"),
        );
    }

    let dest_path = allocate_unique_dest_path(&shared.save_dir, &rel_path);
    if let Some(parent) = dest_path.parent()
        && let Err(err) = tokio::fs::create_dir_all(parent).await
    {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("mkdir failed: {err}"),
        );
    }

    let temp_path = shared
        .save_dir
        .join(format!(".zenshare-web-part-{}", Uuid::new_v4()));
    let Ok(mut out_file) = tokio::fs::File::create(&temp_path).await else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "create temp failed");
    };

    let mut written: u64 = 0;
    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return text_response(StatusCode::BAD_REQUEST, "body read error");
        };
        if let Ok(chunk) = frame.into_data() {
            if out_file.write_all(&chunk).await.is_err() {
                let _ = tokio::fs::remove_file(&temp_path).await;
                return text_response(StatusCode::INTERNAL_SERVER_ERROR, "write failed");
            }
            written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
        }
    }

    if out_file.flush().await.is_err() {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "flush failed");
    }
    drop(out_file);

    if tokio::fs::rename(&temp_path, &dest_path).await.is_err() {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "rename failed");
    }

    shared.uploads_received.fetch_add(1, Ordering::AcqRel);
    info!(dest = %dest_path.display(), bytes = written, "[WEB-SHARE] Browser upload saved");
    let saved_str = serde_json::to_string(&rel_path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "\"file\"".to_owned());
    json_response(
        StatusCode::OK,
        format!("{{\"saved\":{saved_str},\"bytes\":{written}}}"),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use hyper::client::conn::http1;
    use tokio::net::TcpStream;

    use super::*;

    async fn http_exchange(
        addr: SocketAddr,
        req: Request<BoxBody>,
    ) -> (StatusCode, hyper::HeaderMap, Vec<u8>) {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.expect("send");
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    #[tokio::test]
    async fn web_share_serves_html_single_range_multi_zip_and_safe_uploads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let save_dir = dir.path().join("rx");
        std::fs::create_dir_all(&src).expect("mkdir");
        std::fs::write(src.join("alpha.txt"), b"hello world!").expect("w1");
        std::fs::write(src.join("beta.bin"), vec![9u8; 64]).expect("w2");

        let srv = WebShareServer::start_on(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            "TestPC".to_owned(),
            vec![src.join("alpha.txt"), src.join("beta.bin")],
            save_dir.clone(),
        )
        .await
        .expect("start web share");
        let snap = srv.snapshot();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), snap.port);

        // Wrong token -> 404
        let bad_req = Request::builder()
            .method(Method::GET)
            .uri("/s/wrongtoken")
            .body(full_body(""))
            .expect("req");
        let (bad_st, _, _) = http_exchange(addr, bad_req).await;
        assert_eq!(bad_st, StatusCode::NOT_FOUND);

        // Index HTML contains file names and all.zip link
        let idx_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/s/{}", snap.token))
            .body(full_body(""))
            .expect("req");
        let (idx_st, _, idx_body) = http_exchange(addr, idx_req).await;
        assert_eq!(idx_st, StatusCode::OK);
        let html = String::from_utf8(idx_body).expect("utf8");
        assert!(html.contains("alpha.txt"));
        assert!(html.contains("/all.zip"));

        // Single file Range download -> 206 Partial Content
        let range_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/s/{}/file/0", snap.token))
            .header(RANGE, "bytes=0-4")
            .body(full_body(""))
            .expect("req");
        let (r_st, r_hdr, r_body) = http_exchange(addr, range_req).await;
        assert_eq!(r_st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r_hdr.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()),
            Some("bytes 0-4/12")
        );
        assert_eq!(r_body, b"hello");

        // Streaming all.zip contains both files intact
        let zip_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/s/{}/all.zip", snap.token))
            .body(full_body(""))
            .expect("req");
        let (z_st, _, z_body) = http_exchange(addr, zip_req).await;
        assert_eq!(z_st, StatusCode::OK);
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(z_body)).expect("zip");
        assert_eq!(archive.len(), 2);
        let mut f0 = archive.by_index(0).expect("entry 0");
        let mut extracted = String::new();
        f0.read_to_string(&mut extracted).expect("read");
        assert_eq!(extracted, "hello world!");

        // Browser upload saves valid file and rejects path traversal
        let bad_up = Request::builder()
            .method(Method::POST)
            .uri(format!("/s/{}/upload?name=../../evil.txt", snap.token))
            .body(full_body("bad"))
            .expect("req");
        let (bu_st, _, _) = http_exchange(addr, bad_up).await;
        assert_eq!(bu_st, StatusCode::BAD_REQUEST);

        let ok_up = Request::builder()
            .method(Method::POST)
            .uri(format!("/s/{}/upload?name=photo.jpg", snap.token))
            .body(full_body("jpgdata"))
            .expect("req");
        let (ou_st, _, _) = http_exchange(addr, ok_up).await;
        assert_eq!(ou_st, StatusCode::OK);
        assert_eq!(
            std::fs::read(save_dir.join("photo.jpg")).expect("saved"),
            b"jpgdata"
        );

        let final_snap = srv.snapshot();
        assert!(final_snap.downloads_completed >= 2);
        assert_eq!(final_snap.uploads_received, 1);
    }
}
