//! Shared tracing initialization for CLI, agent, and desktop processes.

use std::fs::OpenOptions;
use std::sync::OnceLock;

use tracing_subscriber::EnvFilter;

static INIT: OnceLock<()> = OnceLock::new();

/// Initialize stderr tracing (used by CLI and desktop).
pub fn init_stderr() {
    INIT.get_or_init(|| {
        let filter =
            EnvFilter::try_from_env("ZENSHARE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    });
}

/// Initialize file + stderr tracing for the background agent.
pub fn init_agent_file(file_name: &str) {
    INIT.get_or_init(|| {
        let filter =
            EnvFilter::try_from_env("ZENSHARE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
        if let Ok(dir) = crate::paths::state_dir()
            && std::fs::create_dir_all(&dir).is_ok()
            && let Ok(file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(file_name))
        {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(file))
                .try_init();
            return;
        }
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    });
}
