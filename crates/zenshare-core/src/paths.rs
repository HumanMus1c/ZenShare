//! Cross-platform XDG-aligned application directories for ZenShare.

use std::path::PathBuf;

use etcetera::{BaseStrategy as _, base_strategy::Xdg};
use thiserror::Error;

const APP_DIR: &str = "zenshare";
pub const CONFIG_FILE: &str = "config.toml";
pub const DEVICES_FILE: &str = "devices.toml";
pub const HISTORY_FILE: &str = "history.toml";

/// Optional environment override used in tests and isolated invocations.
pub const CONFIG_DIR_ENV: &str = "ZENSHARE_CONFIG_DIR";

/// Failure resolving user directories.
#[derive(Debug, Error)]
pub enum PathsError {
    #[error("could not resolve a home directory for the current user")]
    HomeNotFound,
}

fn xdg() -> Result<Xdg, PathsError> {
    Xdg::new().map_err(|_| PathsError::HomeNotFound)
}

/// Directory holding `config.toml`, `devices.toml`, `history.toml`, and lock files.
pub fn config_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }
    Ok(xdg()?.config_dir().join(APP_DIR))
}

/// Directory holding application data (e.g., cached renders or staging data).
pub fn data_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir).join("data"));
    }
    Ok(xdg()?.data_dir().join(APP_DIR))
}

/// Directory holding logs and rebuildable runtime state.
pub fn state_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir).join("state"));
    }
    let strategy = xdg()?;
    Ok(strategy.state_dir().map_or_else(
        || strategy.data_dir().join(APP_DIR),
        |dir| dir.join(APP_DIR),
    ))
}

/// Directory for Unix domain sockets (on Windows, IPC uses named pipes).
pub fn runtime_dir() -> Result<PathBuf, PathsError> {
    if let Ok(override_dir) = std::env::var(CONFIG_DIR_ENV)
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir).join("run"));
    }
    let strategy = xdg()?;
    Ok(strategy.runtime_dir().map_or_else(
        || strategy.config_dir().join(APP_DIR),
        |dir| dir.join(APP_DIR),
    ))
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

/// Default directory for incoming transfers (`~/Downloads/ZenShare` fallback).
pub fn default_downloads_dir() -> Result<PathBuf, PathsError> {
    Ok(xdg()?.home_dir().join("Downloads").join("ZenShare"))
}
