//! Persistent TOML configuration (`config.toml`) with atomic saves.

use std::path::{Path, PathBuf};

use atomic_write_file::AtomicWriteFile;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::paths::{self, PathsError};

/// Runtime tracing verbosity preset persisted in `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    Info,
    #[default]
    Debug,
    Trace,
}

impl LogLevel {
    pub const ALL: [Self; 6] = [
        Self::Off,
        Self::Error,
        Self::Warn,
        Self::Info,
        Self::Debug,
        Self::Trace,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    #[must_use]
    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    #[must_use]
    pub const fn filter_directive(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => {
                "info,ZenShare=debug,zenshare_cli=debug,zenshare_core=debug,zenshare_desktop=debug,zenshare_mta=debug,zenshare_transport=debug"
            }
            Self::Trace => {
                "info,ZenShare=trace,zenshare_cli=trace,zenshare_core=trace,zenshare_desktop=trace,zenshare_mta=trace,zenshare_transport=trace,tokio_tungstenite=debug,rustls=debug"
            }
        }
    }
}

/// UI appearance preference. Variants are append-only (crosses IPC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

/// Persistent user preferences for ZenShare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Config is a flat TOML user-settings table"
)]
pub struct Config {
    pub device_name: String,
    pub appearance: Appearance,
    pub language: Option<String>,
    pub log_level: LogLevel,
    pub launch_at_login: bool,
    pub show_in_tray: bool,
    pub prefer_5ghz: bool,
    pub auto_scan_on_open: bool,
    pub receive_enabled: bool,
    pub auto_accept: bool,
    pub save_dir: Option<PathBuf>,
    pub log_dir: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            device_name: default_host_device_name(),
            appearance: Appearance::System,
            language: None,
            log_level: LogLevel::Debug,
            launch_at_login: true,
            show_in_tray: true,
            prefer_5ghz: true,
            auto_scan_on_open: true,
            receive_enabled: true,
            auto_accept: false,
            save_dir: None,
            log_dir: None,
        }
    }
}

impl Config {
    /// Resolve the effective directory for incoming files (`save_dir` → `~/Downloads/ZenShare` → `%TEMP%\ZenShare`).
    #[must_use]
    pub fn effective_save_dir(&self) -> PathBuf {
        self.save_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .or_else(|| paths::default_downloads_dir().ok())
            .unwrap_or_else(|| std::env::temp_dir().join("ZenShare"))
    }

    /// Resolve the effective directory for `zenshare.log` (`ZENSHARE_LOG_DIR` → `log_dir` → `state_dir()`).
    #[must_use]
    pub fn effective_log_dir(&self) -> PathBuf {
        paths::effective_log_dir(self.log_dir.as_deref())
    }
}

fn default_host_device_name() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return format!("{trimmed} (PC)");
            }
        }
    }
    "ZenShare PC".to_owned()
}

/// Errors loading or persisting `config.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not resolve config path")]
    Paths(#[from] PathsError),
    #[error("failed reading config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed parsing config TOML in {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("failed serializing config TOML: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("failed writing config file {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Handle to a config file on disk.
#[derive(Debug, Clone)]
pub struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    /// Load `config.toml` from the default XDG config directory, or return defaults if missing.
    pub fn load_or_default() -> Result<(Config, Self), ConfigError> {
        let path = paths::config_path()?;
        Self::load_or_default_at(path)
    }

    /// Load `config.toml` from an explicit path, or return defaults if missing.
    pub fn load_or_default_at(path: impl Into<PathBuf>) -> Result<(Config, Self), ConfigError> {
        let path = path.into();
        let file = Self { path: path.clone() };
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let cfg: Config = toml::from_str(&raw).map_err(|source| ConfigError::Parse {
                    path: path.clone(),
                    source: Box::new(source),
                })?;
                Ok((cfg, file))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok((Config::default(), file)),
            Err(source) => Err(ConfigError::Read { path, source }),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically persist `config` to disk.
    pub fn save(&self, config: &Config) -> Result<(), ConfigError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
                path: self.path.clone(),
                source,
            })?;
        }
        let body = toml::to_string_pretty(config)?;
        atomic_write_text(&self.path, &body).map_err(|source| ConfigError::Write {
            path: self.path.clone(),
            source,
        })
    }
}

/// Write UTF-8 text atomically using `atomic-write-file`.
pub(crate) fn atomic_write_text(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = AtomicWriteFile::options().open(path)?;
    f.write_all(text.as_bytes())?;
    f.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrips_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");

        let (mut cfg, handle) = ConfigFile::load_or_default_at(&path).expect("default");
        cfg.device_name = "ThinkPad X1".to_owned();
        cfg.appearance = Appearance::Dark;
        cfg.prefer_5ghz = false;
        cfg.log_dir = Some(dir.path().join("logs"));
        handle.save(&cfg).expect("save");

        let (loaded, _) = ConfigFile::load_or_default_at(&path).expect("reload");
        assert_eq!(loaded, cfg);
    }
}
