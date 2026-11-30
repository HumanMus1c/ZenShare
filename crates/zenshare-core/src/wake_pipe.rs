//! Thin one-way Named Pipe wake channel (`\\.\pipe\zenshare-wake`).
//!
//! Used by secondary `ZenShare.exe` single-instance launches, `zenshare-cli`, and
//! `zenshare_shell_ext.dll` to wake the resident instance or deliver right-click paths.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Default Named Pipe endpoint on Windows.
pub const WAKE_PIPE_NAME: &str = r"\\.\pipe\zenshare-wake";

/// One-way JSON-line wake command delivered to the resident `ZenShare.exe` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WakeCommand {
    Show,
    Send { paths: Vec<PathBuf> },
    Quit,
}

#[cfg(target_os = "windows")]
mod imp {
    use std::fs::File;
    use std::io::{self, Write as _};
    use std::os::windows::io::FromRawHandle as _;
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::net::windows::named_pipe::ServerOptions;
    use tokio::sync::mpsc;
    use tracing::{debug, warn};
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, GetLastError,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;
    use windows_core::{HSTRING, PCWSTR};

    use super::{WAKE_PIPE_NAME, WakeCommand};

    #[must_use]
    #[expect(
        unsafe_code,
        reason = "Win32 WaitNamedPipeW probes whether a resident pipe server exists"
    )]
    pub fn probe_running_at(pipe_name: &str) -> bool {
        let wide = HSTRING::from(pipe_name);
        // SAFETY: `wide` is NUL-terminated for the duration of `WaitNamedPipeW`.
        let ok = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), 50) };
        if ok.as_bool() {
            return true;
        }
        // SAFETY: reading thread-local Win32 last error immediately after `WaitNamedPipeW`.
        let err = unsafe { GetLastError() };
        err == ERROR_SEM_TIMEOUT || err == ERROR_PIPE_BUSY
    }

    #[expect(
        unsafe_code,
        reason = "Synchronous Win32 CreateFileW + WaitNamedPipeW client avoids spawning Tokio in CLI/fast-exit paths"
    )]
    pub fn send_command_to(
        pipe_name: &str,
        cmd: &WakeCommand,
        retry_timeout: Duration,
    ) -> io::Result<()> {
        let mut payload = serde_json::to_string(cmd).map_err(io::Error::other)?;
        payload.push('\n');
        let bytes = payload.as_bytes();

        let wide = HSTRING::from(pipe_name);
        let deadline = Instant::now() + retry_timeout;

        loop {
            // SAFETY: `wide` is NUL-terminated; handle ownership moves into `File` immediately on success.
            let handle_res = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    0x4000_0000, // GENERIC_WRITE
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            };

            match handle_res {
                Ok(handle) => {
                    // SAFETY: `handle` is a valid, freshly opened synchronous file/pipe handle owned here.
                    let mut file = unsafe { File::from_raw_handle(handle.0) };
                    file.write_all(bytes)?;
                    file.flush()?;
                    return Ok(());
                }
                Err(err) => {
                    // SAFETY: read last Win32 error immediately after failed `CreateFileW`.
                    let code = unsafe { GetLastError() };
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(io::Error::from_raw_os_error(
                            i32::try_from(code.0).unwrap_or(err.code().0),
                        ));
                    }
                    if code == ERROR_PIPE_BUSY {
                        // SAFETY: `wide` is valid NUL-terminated UTF-16 string.
                        unsafe {
                            let _ = WaitNamedPipeW(PCWSTR(wide.as_ptr()), 150);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    } else if code == ERROR_FILE_NOT_FOUND {
                        std::thread::sleep(Duration::from_millis(50));
                    } else {
                        return Err(io::Error::from_raw_os_error(
                            i32::try_from(code.0).unwrap_or(err.code().0),
                        ));
                    }
                }
            }
        }
    }

    pub async fn serve_at(
        pipe_name: &str,
        tx: mpsc::UnboundedSender<WakeCommand>,
    ) -> io::Result<()> {
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(pipe_name)?;

        loop {
            server.connect().await?;
            let connected = server;
            // Create the next listening instance BEFORE spawning the reader so concurrent
            // Explorer launches never observe ERROR_FILE_NOT_FOUND between accepts.
            server = ServerOptions::new().create(pipe_name)?;

            let tx_conn = tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(connected).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<WakeCommand>(trimmed) {
                        Ok(cmd) => {
                            if tx_conn.send(cmd).is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "Ignoring malformed wake pipe message");
                        }
                    }
                }
                debug!("Wake pipe client disconnected");
            });
        }
    }

    #[must_use]
    pub fn probe_running() -> bool {
        probe_running_at(WAKE_PIPE_NAME)
    }

    pub fn send_command(cmd: &WakeCommand, retry_timeout: Duration) -> io::Result<()> {
        send_command_to(WAKE_PIPE_NAME, cmd, retry_timeout)
    }

    pub async fn serve(tx: mpsc::UnboundedSender<WakeCommand>) -> io::Result<()> {
        serve_at(WAKE_PIPE_NAME, tx).await
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use std::io;
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::WakeCommand;

    #[must_use]
    pub fn probe_running_at(_pipe_name: &str) -> bool {
        false
    }

    pub fn send_command_to(
        _pipe_name: &str,
        _cmd: &WakeCommand,
        _retry_timeout: Duration,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "wake pipe is only implemented on Windows",
        ))
    }

    pub async fn serve_at(
        _pipe_name: &str,
        _tx: mpsc::UnboundedSender<WakeCommand>,
    ) -> io::Result<()> {
        std::future::pending::<()>().await;
        Ok(())
    }

    #[must_use]
    pub fn probe_running() -> bool {
        false
    }

    pub fn send_command(_cmd: &WakeCommand, _retry_timeout: Duration) -> io::Result<()> {
        send_command_to("", &WakeCommand::Show, Duration::ZERO)
    }

    pub async fn serve(_tx: mpsc::UnboundedSender<WakeCommand>) -> io::Result<()> {
        let (_tx, _rx) = mpsc::unbounded_channel::<WakeCommand>();
        serve_at("", _tx).await
    }
}

pub use imp::{probe_running, probe_running_at, send_command, send_command_to, serve, serve_at};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::*;

    #[test]
    fn wake_command_json_roundtrip() {
        let cmds = [
            WakeCommand::Show,
            WakeCommand::Quit,
            WakeCommand::Send {
                paths: vec![PathBuf::from(r"C:\Temp\demo file.txt")],
            },
        ];
        for cmd in cmds {
            let raw = serde_json::to_string(&cmd).expect("serialize");
            let parsed: WakeCommand = serde_json::from_str(&raw).expect("deserialize");
            assert_eq!(parsed, cmd);
        }
    }

    #[cfg(target_os = "windows")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wake_pipe_delivers_concurrent_send_commands() {
        let pipe_name = format!(r"\\.\pipe\zenshare-wake-test-{}", std::process::id());
        let (tx, mut rx) = mpsc::unbounded_channel();

        let server_pipe = pipe_name.clone();
        let server_task = tokio::spawn(async move {
            let _ = serve_at(&server_pipe, tx).await;
        });

        // Wait until pipe server accepts connections.
        for _ in 0..40 {
            if probe_running_at(&pipe_name) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(probe_running_at(&pipe_name));

        let mut handles = Vec::new();
        for idx in 0..8usize {
            let client_pipe = pipe_name.clone();
            handles.push(std::thread::spawn(move || {
                send_command_to(
                    &client_pipe,
                    &WakeCommand::Send {
                        paths: vec![PathBuf::from(format!(r"C:\Temp\item-{idx}.bin"))],
                    },
                    Duration::from_secs(3),
                )
            }));
        }

        for h in handles {
            h.join().expect("thread").expect("send_command_to");
        }

        let mut received = Vec::new();
        for _ in 0..8 {
            let cmd = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("timeout")
                .expect("command");
            received.push(cmd);
        }
        assert_eq!(received.len(), 8);

        server_task.abort();
    }
}
