//! Cross-platform XDG-aligned application directories for ZenShare.

use std::path::{Path, PathBuf};

use etcetera::{BaseStrategy as _, base_strategy::Xdg};
use thiserror::Error;

const APP_DIR: &str = "zenshare";
pub const CONFIG_FILE: &str = "config.toml";
pub const DEVICES_FILE: &str = "devices.toml";
pub const HISTORY_FILE: &str = "history.toml";
pub const LAN_IDENTITY_FILE: &str = "lan-identity.json";

/// Optional environment override used in tests and isolated invocations.
pub const CONFIG_DIR_ENV: &str = "ZENSHARE_CONFIG_DIR";

/// Optional environment override specifying the directory where `zenshare.log` is written.
pub const LOG_DIR_ENV: &str = "ZENSHARE_LOG_DIR";

/// Failure resolving user directories.
#[derive(Debug, Error)]
pub enum PathsError {
    #[error("could not resolve a home directory for the current user")]
    HomeNotFound,
}

fn normalize_path(path: &Path) -> PathBuf {
    path.components().collect()
}

fn xdg() -> Result<Xdg, PathsError> {
    Xdg::new().map_err(|_| PathsError::HomeNotFound)
}

/// Directory holding `config.toml`, `devices.toml`, `history.toml`, and lock files.
pub fn config_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(normalize_path(Path::new(override_dir.trim())));
    }
    Ok(normalize_path(&xdg()?.config_dir().join(APP_DIR)))
}

/// Directory holding application data (e.g., cached renders or staging data).
pub fn data_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(normalize_path(&Path::new(override_dir.trim()).join("data")));
    }
    Ok(normalize_path(&xdg()?.data_dir().join(APP_DIR)))
}

/// Directory holding logs and rebuildable runtime state.
pub fn state_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(normalize_path(
            &Path::new(override_dir.trim()).join("state"),
        ));
    }
    let strategy = xdg()?;
    Ok(normalize_path(&strategy.state_dir().map_or_else(
        || strategy.data_dir().join(APP_DIR),
        |dir| dir.join(APP_DIR),
    )))
}

/// Directory for Unix domain sockets (on Windows, IPC uses named pipes).
pub fn runtime_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(normalize_path(&Path::new(override_dir.trim()).join("run")));
    }
    let strategy = xdg()?;
    Ok(normalize_path(&strategy.runtime_dir().map_or_else(
        || strategy.config_dir().join(APP_DIR),
        |dir| dir.join(APP_DIR),
    )))
}

/// Resolve an optional `ZENSHARE_LOG_DIR` environment override.
#[must_use]
pub fn log_dir_env_override() -> Option<PathBuf> {
    std::env::var(LOG_DIR_ENV)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(|v| normalize_path(Path::new(&v)))
}

/// Default directory for `zenshare.log` (`state_dir()` with `%TEMP%\zenshare` fallback).
#[must_use]
pub fn default_log_dir() -> PathBuf {
    state_dir().unwrap_or_else(|_| normalize_path(&std::env::temp_dir().join(APP_DIR)))
}

/// Effective directory for `zenshare.log` (`ZENSHARE_LOG_DIR` → `config.log_dir` → `default_log_dir()`).
#[must_use]
pub fn effective_log_dir(config_log_dir: Option<&Path>) -> PathBuf {
    if let Some(env_dir) = log_dir_env_override() {
        return env_dir;
    }
    if let Some(cfg_dir) = config_log_dir
        && !cfg_dir.as_os_str().is_empty()
    {
        return normalize_path(cfg_dir);
    }
    default_log_dir()
}

/// Full path to `config.toml`.
pub fn config_path() -> Result<PathBuf, PathsError> {
    Ok(config_dir()?.join(CONFIG_FILE))
}

/// Full path to `devices.toml`.
pub fn devices_path() -> Result<PathBuf, PathsError> {
    Ok(config_dir()?.join(DEVICES_FILE))
}

/// Full path to `history.toml`.
pub fn history_path() -> Result<PathBuf, PathsError> {
    Ok(config_dir()?.join(HISTORY_FILE))
}

/// Full path to `lan-identity.json`.
pub fn lan_identity_path() -> Result<PathBuf, PathsError> {
    Ok(config_dir()?.join(LAN_IDENTITY_FILE))
}

/// Default directory for incoming transfers (`~/Downloads/ZenShare` fallback).
pub fn default_downloads_dir() -> Result<PathBuf, PathsError> {
    Ok(normalize_path(
        &xdg()?.home_dir().join("Downloads").join("ZenShare"),
    ))
}
