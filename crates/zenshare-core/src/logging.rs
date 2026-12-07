//! Shared tracing initialization with layered stderr + size-rotated, synced, hot-switchable file logging.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::{error, info, warn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Registry};

use crate::config::LogLevel;

/// Primary environment variable controlling log verbosity (`trace`, `debug`, `info`, or full `EnvFilter` directive).
pub const LOG_ENV: &str = "ZENSHARE_LOG";

/// Standard Rust fallback environment variable when [`LOG_ENV`] is unset.
pub const FALLBACK_LOG_ENV: &str = "RUST_LOG";

const DEFAULT_MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_MAX_ARCHIVES: usize = 5;
const DEFAULT_LOG_FILE: &str = "zenshare.log";

/// Active logging configuration summary returned by [`init_app_file`] / [`init_app_file_in`].
#[derive(Debug, Clone)]
pub struct LoggingInfo {
    pub log_path: Option<PathBuf>,
    pub effective_filter: String,
    pub env_overridden: bool,
}

struct LoggingState {
    file_name: String,
    info: LoggingInfo,
    writer: Arc<Mutex<Option<RotatingFileWriter>>>,
    active_path: Arc<Mutex<Option<PathBuf>>>,
    reload: Option<reload::Handle<EnvFilter, Registry>>,
}

static INIT: OnceLock<LoggingState> = OnceLock::new();

fn read_env_override() -> Option<String> {
    for key in [LOG_ENV, FALLBACK_LOG_ENV] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Resolve an `EnvFilter` from an optional env string and fallback [`LogLevel`].
///
/// Bare level names (`debug`, `trace`, etc.) expand to scoped crate directives so
/// third-party dependencies stay at `info` unless explicitly requested.
#[must_use]
pub fn resolve_env_filter(
    env_val: Option<&str>,
    default_level: LogLevel,
) -> (EnvFilter, String, bool) {
    if let Some(raw) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(level) = LogLevel::parse_name(raw) {
            let directive = level.filter_directive();
            if let Ok(filter) = EnvFilter::try_new(directive) {
                return (filter, directive.to_owned(), true);
            }
        }
        if let Ok(filter) = EnvFilter::try_new(raw) {
            return (filter, raw.to_owned(), true);
        }
    }

    let directive = default_level.filter_directive();
    let filter = EnvFilter::try_new(directive).unwrap_or_else(|_| EnvFilter::new("info"));
    (filter, directive.to_owned(), false)
}

/// Build an [`EnvFilter`] respecting [`LOG_ENV`] -> [`FALLBACK_LOG_ENV`] -> `default_level`.
#[must_use]
pub fn build_env_filter(default_level: LogLevel) -> (EnvFilter, String, bool) {
    let env_val = read_env_override();
    resolve_env_filter(env_val.as_deref(), default_level)
}

/// Size-bounded rotating log file writer (`zenshare.log`, `zenshare.log.1`..`zenshare.log.5`).
struct RotatingFileWriter {
    path: PathBuf,
    file: File,
    current_bytes: u64,
    max_bytes: u64,
    max_archives: usize,
}

impl RotatingFileWriter {
    fn open(path: PathBuf, max_bytes: u64, max_archives: usize) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let current_bytes = file.metadata().map_or(0, |m| m.len());
        let _ = file.sync_data();
        Ok(Self {
            path,
            file,
            current_bytes,
            max_bytes: max_bytes.max(1024),
            max_archives,
        })
    }

    fn ensure_path_exists(&mut self) -> io::Result<()> {
        if self.path.exists() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.current_bytes = 0;
        let _ = self.file.sync_data();
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if self.max_archives > 0 {
            for idx in (1..=self.max_archives).rev() {
                let dst = archive_path(&self.path, idx);
                if idx == self.max_archives {
                    let _ = std::fs::remove_file(&dst);
                }
                let src = if idx == 1 {
                    self.path.clone()
                } else {
                    archive_path(&self.path, idx - 1)
                };
                if src.exists() {
                    let _ = std::fs::rename(&src, &dst);
                }
            }
        } else {
            let _ = std::fs::remove_file(&self.path);
        }

        self.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        self.current_bytes = 0;
        let _ = self.file.sync_data();
        Ok(())
    }

    fn write_event(&mut self, buf: &[u8]) -> io::Result<()> {
        self.ensure_path_exists()?;
        if self.current_bytes >= self.max_bytes {
            let _ = self.rotate();
        }
        self.file.write_all(buf)?;
        self.current_bytes = self.current_bytes.saturating_add(buf.len() as u64);
        let _ = self.file.sync_data();
        Ok(())
    }
}

fn archive_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

impl io::Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_path_exists()?;
        if self.current_bytes >= self.max_bytes {
            let _ = self.rotate();
        }
        let n = self.file.write(buf)?;
        self.current_bytes = self.current_bytes.saturating_add(n as u64);
        let _ = self.file.sync_data();
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()?;
        self.file.sync_data()
    }
}

/// Thread-safe handle allowing the active log file to be replaced at runtime.
#[derive(Clone)]
struct SwitchableFileWriter {
    inner: Arc<Mutex<Option<RotatingFileWriter>>>,
}

impl SwitchableFileWriter {
    fn new(inner: Arc<Mutex<Option<RotatingFileWriter>>>) -> Self {
        Self { inner }
    }
}

struct BufferedEventWriter {
    inner: Arc<Mutex<Option<RotatingFileWriter>>>,
    buf: Vec<u8>,
}

impl io::Write for BufferedEventWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for BufferedEventWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if let Some(writer) = guard.as_mut() {
            let _ = writer.write_event(&self.buf);
        }
    }
}

impl<'a> MakeWriter<'a> for SwitchableFileWriter {
    type Writer = BufferedEventWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferedEventWriter {
            inner: Arc::clone(&self.inner),
            buf: Vec::with_capacity(256),
        }
    }
}

/// Initialize stderr tracing (used by `zenshare-cli`).
pub fn init_stderr() {
    init_stderr_with_level(LogLevel::Info);
}

/// Initialize stderr tracing with an explicit default [`LogLevel`] (overridden by `ZENSHARE_LOG`/`RUST_LOG`).
pub fn init_stderr_with_level(default_level: LogLevel) {
    INIT.get_or_init(|| {
        let (filter, effective_filter, env_overridden) = build_env_filter(default_level);
        let (reload_layer, reload_handle) = reload::Layer::new(filter);
        let subscriber = tracing_subscriber::registry()
            .with(reload_layer)
            .with(tracing_subscriber::fmt::layer().with_writer(io::stderr));
        let reload = if subscriber.try_init().is_ok() {
            Some(reload_handle)
        } else {
            None
        };
        LoggingState {
            file_name: DEFAULT_LOG_FILE.to_owned(),
            info: LoggingInfo {
                log_path: None,
                effective_filter,
                env_overridden,
            },
            writer: Arc::new(Mutex::new(None)),
            active_path: Arc::new(Mutex::new(None)),
            reload,
        }
    });
}

/// Initialize layered stderr + size-rotated file tracing in an explicit directory.
#[must_use]
pub fn init_app_file_in(dir: &Path, file_name: &str, default_level: LogLevel) -> LoggingInfo {
    let mut initialized_now = false;
    let state = INIT.get_or_init(|| {
        initialized_now = true;
        let (filter, effective_filter, env_overridden) = build_env_filter(default_level);
        let (reload_layer, reload_handle) = reload::Layer::new(filter);

        let initial_path = dir.join(file_name);
        let (initial_writer, log_path, file_err) = match RotatingFileWriter::open(
            initial_path.clone(),
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_ARCHIVES,
        ) {
            Ok(writer) => (Some(writer), Some(initial_path), None),
            Err(err) => (None, None, Some(err.to_string())),
        };

        let writer_slot = Arc::new(Mutex::new(initial_writer));
        let active_path_slot = Arc::new(Mutex::new(log_path.clone()));
        let file_writer = SwitchableFileWriter::new(Arc::clone(&writer_slot));

        let file_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(true)
            .with_thread_ids(true)
            .with_file(true)
            .with_line_number(true)
            .with_writer(file_writer);

        let subscriber = tracing_subscriber::registry()
            .with(reload_layer)
            .with(tracing_subscriber::fmt::layer().with_writer(io::stderr))
            .with(file_layer);

        let reload = if subscriber.try_init().is_ok() {
            install_panic_hook();
            Some(reload_handle)
        } else {
            None
        };

        if let Some(err) = file_err {
            warn!(error = %err, dir = %dir.display(), "log file unavailable — logging to stderr only");
        }

        LoggingState {
            file_name: file_name.to_owned(),
            info: LoggingInfo {
                log_path,
                effective_filter,
                env_overridden,
            },
            writer: writer_slot,
            active_path: active_path_slot,
            reload,
        }
    });

    if initialized_now && let Some(path) = state.info.log_path.as_ref() {
        info!(
            log_path = %path.display(),
            effective_filter = %state.info.effective_filter,
            "Log file initialized"
        );
    }

    let mut info_out = state.info.clone();
    if let Some(current) = active_log_path() {
        info_out.log_path = Some(current);
    }
    info_out
}

/// Initialize layered stderr + size-rotated file tracing using [`crate::paths::effective_log_dir`].
#[must_use]
pub fn init_app_file(file_name: &str, default_level: LogLevel) -> LoggingInfo {
    let dir = crate::paths::effective_log_dir(None);
    init_app_file_in(&dir, file_name, default_level)
}

/// Compatibility wrapper defaulting to [`LogLevel::Debug`].
pub fn init_agent_file(file_name: &str) {
    let _ = init_app_file(file_name, LogLevel::Debug);
}

/// Return the currently active log file path, if file logging is initialized.
#[must_use]
pub fn active_log_path() -> Option<PathBuf> {
    let state = INIT.get()?;
    state
        .active_path
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

/// Return the directory containing the currently active log file, if file logging is initialized.
#[must_use]
pub fn active_log_dir() -> Option<PathBuf> {
    active_log_path().and_then(|p| p.parent().map(Path::to_path_buf))
}

fn format_breakpoint_line(timestamp_ms: u128, event: &str, detail: &str) -> String {
    format!("{timestamp_ms} [BREAKPOINT] {event} | {detail}")
}

/// Append a synchronously flushed marker to the active log file.
///
/// Breakpoints bypass the tracing filter so a GUI debug action is always visible on disk, even
/// when the configured level is `info`. The timestamp is Unix milliseconds in UTC.
pub fn write_breakpoint(event: &str, detail: &str) -> io::Result<()> {
    let path = active_log_path().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "file logging is not initialized; cannot write a breakpoint",
        )
    })?;
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(
        file,
        "{}",
        format_breakpoint_line(timestamp_ms, event, detail)
    )?;
    file.sync_data()
}

/// Read the last `max_lines` lines of a log file for inline display in the debug console.
pub fn read_log_tail(path: &Path, max_lines: usize) -> io::Result<String> {
    if max_lines == 0 {
        return Ok(String::new());
    }
    let content = std::fs::read_to_string(path)?;
    let mut lines: Vec<&str> = content.lines().rev().take(max_lines).collect();
    lines.reverse();
    Ok(lines.join("\n"))
}

fn swap_log_writer(
    writer_slot: &Mutex<Option<RotatingFileWriter>>,
    path_slot: &Mutex<Option<PathBuf>>,
    new_path: PathBuf,
    max_bytes: u64,
    max_archives: usize,
) -> io::Result<Option<PathBuf>> {
    let new_writer = RotatingFileWriter::open(new_path.clone(), max_bytes, max_archives)?;
    let mut writer_guard = writer_slot
        .lock()
        .map_err(|_| io::Error::other("log writer lock poisoned"))?;
    let mut path_guard = path_slot
        .lock()
        .map_err(|_| io::Error::other("log path lock poisoned"))?;
    *writer_guard = Some(new_writer);
    Ok(path_guard.replace(new_path))
}

/// Hot-switch the active log file to `dir/<file_name>` and immediately write a switch marker event.
pub fn switch_log_dir(dir: &Path) -> io::Result<PathBuf> {
    let state = INIT.get().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "logging subscriber has not been initialized",
        )
    })?;
    let new_path = dir.join(&state.file_name);
    let prev_path = swap_log_writer(
        &state.writer,
        &state.active_path,
        new_path.clone(),
        DEFAULT_MAX_LOG_BYTES,
        DEFAULT_MAX_ARCHIVES,
    )?;
    info!(
        prev_log_path = ?prev_path,
        log_path = %new_path.display(),
        "Switched active log file"
    );
    Ok(new_path)
}

/// Dynamically reload the active tracing filter unless an environment override is in effect.
pub fn apply_level(level: LogLevel) {
    let Some(state) = INIT.get() else {
        return;
    };
    if state.info.env_overridden {
        info!(
            effective_filter = %state.info.effective_filter,
            requested = level.as_str(),
            "Skipping config log_level reload because ZENSHARE_LOG/RUST_LOG is set"
        );
        return;
    }
    let Some(handle) = &state.reload else {
        return;
    };
    let directive = level.filter_directive();
    if let Ok(new_filter) = EnvFilter::try_new(directive) {
        match handle.reload(new_filter) {
            Ok(()) => info!(
                level = level.as_str(),
                directive, "Updated active log filter"
            ),
            Err(err) => warn!(error = %err, "Failed reloading active log filter"),
        }
    }
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        error!(%info, "ZenShare panicked");
        default_hook(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_bare_levels_and_custom_directives() {
        let (_, dir_default, overridden_default) = resolve_env_filter(None, LogLevel::Debug);
        assert!(!overridden_default);
        assert!(dir_default.contains("zenshare_transport=debug"));

        let (_, dir_trace, overridden_trace) = resolve_env_filter(Some("trace"), LogLevel::Info);
        assert!(overridden_trace);
        assert!(dir_trace.contains("zenshare_transport=trace"));

        let (_, dir_custom, overridden_custom) =
            resolve_env_filter(Some("zenshare_mta=trace,warn"), LogLevel::Info);
        assert!(overridden_custom);
        assert_eq!(dir_custom, "zenshare_mta=trace,warn");
    }

    #[test]
    fn rotating_writer_rotates_and_bounds_archives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("zenshare.log");
        let mut writer = RotatingFileWriter::open(log_path.clone(), 1024, 2).expect("open");

        let chunk = vec![b'a'; 600];
        for _ in 0..8 {
            writer.write_all(&chunk).expect("write");
        }
        drop(writer);

        assert!(log_path.exists());
        assert!(archive_path(&log_path, 1).exists());
        assert!(archive_path(&log_path, 2).exists());
        assert!(!archive_path(&log_path, 3).exists());
    }

    #[test]
    fn rotating_writer_recreates_deleted_file_on_next_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("zenshare.log");
        let mut writer = RotatingFileWriter::open(log_path.clone(), 4096, 2).expect("open");

        writer.write_event(b"first-line\n").expect("write first");
        std::fs::remove_file(&log_path).expect("remove log");
        assert!(!log_path.exists());

        writer.write_event(b"second-line\n").expect("write second");
        assert!(log_path.exists());
        let content = std::fs::read_to_string(&log_path).expect("read");
        assert_eq!(content, "second-line\n");
    }

    #[test]
    fn switchable_writer_switches_directory_and_writes_immediately() {
        let dir_a = tempfile::tempdir().expect("tempdir A");
        let dir_b = tempfile::tempdir().expect("tempdir B");
        let log_a = dir_a.path().join("zenshare.log");
        let log_b = dir_b.path().join("zenshare.log");

        let writer_slot = Arc::new(Mutex::new(Some(
            RotatingFileWriter::open(log_a.clone(), 4096, 2).expect("open A"),
        )));
        let path_slot = Arc::new(Mutex::new(Some(log_a.clone())));
        let make = SwitchableFileWriter::new(Arc::clone(&writer_slot));

        {
            let mut w = make.make_writer();
            w.write_all(b"entry-in-a\n").expect("write A");
        }
        assert_eq!(
            std::fs::read_to_string(&log_a).expect("read A"),
            "entry-in-a\n"
        );

        let prev =
            swap_log_writer(&writer_slot, &path_slot, log_b.clone(), 4096, 2).expect("swap writer");
        assert_eq!(prev, Some(log_a.clone()));
        assert!(log_b.exists());

        {
            let mut w = make.make_writer();
            w.write_all(b"entry-in-b\n").expect("write B");
        }
        assert_eq!(
            std::fs::read_to_string(&log_b).expect("read B"),
            "entry-in-b\n"
        );
        assert_eq!(
            std::fs::read_to_string(&log_a).expect("re-read A"),
            "entry-in-a\n"
        );
    }

    #[test]
    fn breakpoint_line_is_stable_and_flagged() {
        let line = format_breakpoint_line(1234, "SCAN_START", "secs=8");
        assert_eq!(line, "1234 [BREAKPOINT] SCAN_START | secs=8");
    }

    #[test]
    fn reads_only_the_requested_log_tail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("zenshare.log");
        std::fs::write(&log_path, "one\ntwo\nthree\nfour\n").expect("write log");

        assert_eq!(read_log_tail(&log_path, 2).expect("tail"), "three\nfour");
        assert_eq!(read_log_tail(&log_path, 0).expect("empty tail"), "");
    }
}
