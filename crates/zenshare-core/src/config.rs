//! Persistent TOML configuration (`config.toml`) with atomic saves.

use std::path::{Path, PathBuf};

use atomic_write_file::AtomicWriteFile;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::paths::{self, PathsError};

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
    pub launch_at_login: bool,
    pub show_in_tray: bool,
    pub prefer_5ghz: bool,
    pub auto_scan_on_open: bool,
    pub save_dir: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            device_name: default_host_device_name(),
            appearance: Appearance::System,
            language: None,
            launch_at_login: true,
            show_in_tray: true,
            prefer_5ghz: true,
            auto_scan_on_open: true,
            save_dir: None,
        }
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
        handle.save(&cfg).expect("save");

        let (loaded, _) = ConfigFile::load_or_default_at(&path).expect("reload");
        assert_eq!(loaded, cfg);
    }
}
