//! Shared tracing initialization with layered stderr + size-rotated file logging and live reload.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use tracing::{error, info, warn};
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

/// Active logging configuration summary returned by [`init_app_file`] / [`init_agent_file`].
#[derive(Debug, Clone)]
pub struct LoggingInfo {
    pub log_path: Option<PathBuf>,
    pub effective_filter: String,
    pub env_overridden: bool,
}

struct LoggingState {
    info: LoggingInfo,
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
        Ok(Self {
            path,
            file,
            current_bytes,
            max_bytes: max_bytes.max(1024),
            max_archives,
        })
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
        if self.current_bytes >= self.max_bytes {
            let _ = self.rotate();
        }
        let n = self.file.write(buf)?;
        self.current_bytes = self.current_bytes.saturating_add(n as u64);
        let _ = self.file.flush();
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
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
            info: LoggingInfo {
                log_path: None,
                effective_filter,
                env_overridden,
            },
            reload,
        }
    });
}

/// Initialize layered stderr + size-rotated file tracing and panic routing for the desktop app.
pub fn init_app_file(file_name: &str, default_level: LogLevel) -> LoggingInfo {
    INIT.get_or_init(|| {
        let (filter, effective_filter, env_overridden) = build_env_filter(default_level);
        let (reload_layer, reload_handle) = reload::Layer::new(filter);

        let mut log_path: Option<PathBuf> = None;
        let mut file_err: Option<String> = None;
        let file_layer = match crate::paths::state_dir()
            .map_err(io::Error::other)
            .and_then(|dir| {
                let path = dir.join(file_name);
                RotatingFileWriter::open(path.clone(), DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_ARCHIVES)
                    .map(|writer| (path, writer))
            }) {
            Ok((path, writer)) => {
                log_path = Some(path);
                Some(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(false)
                        .with_target(true)
                        .with_thread_ids(true)
                        .with_file(true)
                        .with_line_number(true)
                        .with_writer(Mutex::new(writer)),
                )
            }
            Err(err) => {
                file_err = Some(err.to_string());
                None
            }
        };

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
            warn!(error = %err, "log file unavailable — logging to stderr only");
        }

        LoggingState {
            info: LoggingInfo {
                log_path,
                effective_filter,
                env_overridden,
            },
            reload,
        }
    })
    .info
    .clone()
}

/// Compatibility wrapper defaulting to [`LogLevel::Debug`].
pub fn init_agent_file(file_name: &str) {
    let _ = init_app_file(file_name, LogLevel::Debug);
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
}
