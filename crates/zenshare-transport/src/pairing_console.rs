//! Visual WPS PIN prompt for the resident desktop app.
//!
//! The module keeps its historical name, but the prompt is now a real Windows
//! dialog (`Microsoft.VisualBasic.Interaction.InputBox`) spawned through Windows
//! PowerShell. WinRT custom pairing on a classic desktop process has no UWP
//! consent UI, so ZenShare must own the PIN UI itself.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime};

use tracing::{info, warn};

use crate::windows_wfd::{PairingPrompt, set_pairing_pin_display, set_pairing_pin_provider};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Head start given to the adb auto-capture helper before the dialog is shown.
/// Kept short: it only covers the moment the helper writes the file, and every
/// second here delays the visible prompt.
const PIN_FILE_WAIT: Duration = Duration::from_secs(2);
const PIN_FILE_MAX_AGE: Duration = Duration::from_secs(10);

/// Normalize a WPS PIN typed by the user. Whitespace is ignored; WPS PINs are
/// 4–8 decimal digits.
fn normalize_wps_pin(raw: &str) -> Option<String> {
    let pin: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if (4..=8).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()) {
        Some(pin)
    } else {
        None
    }
}

fn pin_file_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("ZenShare")
        .join("wfd-pin.txt")
}

/// Read a fresh PIN written by the adb auto-capture helper. Stale files are
/// deleted so a previous pairing can never be replayed.
fn try_read_injected_pin() -> Option<String> {
    let path = pin_file_path();
    let modified = fs::metadata(&path).ok()?.modified().ok()?;
    if SystemTime::now()
        .duration_since(modified)
        .unwrap_or(PIN_FILE_MAX_AGE)
        > PIN_FILE_MAX_AGE
    {
        let _ = fs::remove_file(&path);
        return None;
    }
    let content = fs::read_to_string(&path).ok()?;
    let pin = normalize_wps_pin(content.lines().next().unwrap_or(""))?;
    let _ = fs::remove_file(&path);
    Some(pin)
}

fn wait_for_injected_pin(timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(pin) = try_read_injected_pin() {
            info!("[PAIR] PIN injected from auto-capture file");
            return Some(pin);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

fn spawn_input_box(prompt: &str) -> std::io::Result<Child> {
    // Single quotes in PowerShell are escaped by doubling them.
    let escaped = prompt.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName Microsoft.VisualBasic; \
         [Microsoft.VisualBasic.Interaction]::InputBox('{escaped}', 'ZenShare 配对助手')"
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", &script])
        .stdout(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
}

/// Show a modal PIN input dialog and collect the answer, with a hard timeout.
///
/// While the dialog is open we keep polling the auto-capture file: the phone only
/// reveals its PIN once the prompt is on screen, so a helper writing the file
/// *after* the dialog appeared must still be able to deliver it. Without this the
/// user had to copy 8 digits by hand and a single typo cost the whole pairing.
fn collect_pin(prompt: &str, timeout: Duration) -> Option<String> {
    let mut child = match spawn_input_box(prompt) {
        Ok(child) => child,
        Err(err) => {
            warn!(error = %err, "[PAIR] Cannot spawn PIN dialog");
            return None;
        }
    };

    let (tx, rx) = mpsc::channel::<String>();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            if let Some(line) = BufReader::new(stdout).lines().map_while(Result::ok).next() {
                let _ = tx.send(line);
            }
        });
    }

    let deadline = Instant::now() + timeout;
    loop {
        if let Some(pin) = try_read_injected_pin() {
            info!("[PAIR] PIN auto-captured while the dialog was open");
            let _ = child.kill();
            let _ = child.wait();
            return Some(pin);
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let slice = (deadline - now).min(Duration::from_millis(200));
        match rx.recv_timeout(slice) {
            Ok(raw) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(pin) = normalize_wps_pin(&raw) {
                    info!("[PAIR] PIN collected from visual dialog");
                    return Some(pin);
                }
                // `InputBox` returns an empty string when the user presses Cancel.
                warn!("[PAIR] PIN dialog closed without a usable PIN (empty or not 4-8 digits)");
                return None;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // PowerShell exited without printing anything (e.g. VB assembly
                // missing). Do not sit here until the deadline for no reason.
                let _ = child.kill();
                let _ = child.wait();
                warn!("[PAIR] PIN dialog process exited without printing a PIN");
                return None;
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    warn!(
        "[PAIR] PIN dialog hit its {timeout:?} budget with no input; this is what triggers the V1 hotspot fallback"
    );
    None
}

/// Render a Windows-generated PIN the user must type on the phone.
///
/// Runs detached: `Accept()` has to return immediately so the peer can start
/// accepting the digits while the window is still on screen.
fn spawn_pin_display(pin: &str) {
    let message = format!("请在手机的配对弹窗里输入这个 PIN：{pin}");
    let escaped = message.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName Microsoft.VisualBasic; \
         [Microsoft.VisualBasic.Interaction]::MsgBox('{escaped}', 0, 'ZenShare 配对 PIN')"
    );
    if let Err(err) = Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", &script])
        .stdout(Stdio::null())
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        warn!(error = %err, "[PAIR] Cannot spawn PIN display window");
    }
}

/// Install the visual PIN dialog provider used by `ZenShare.exe`.
pub fn install_pairing_dialog_provider(timeout: Duration) {
    set_pairing_pin_display(Arc::new(|pin: &str| {
        info!("[PAIR] Windows-generated PIN to type on the phone: {pin}");
        spawn_pin_display(pin);
    }));
    set_pairing_pin_provider(Arc::new(move |prompt: &PairingPrompt| {
        info!("[PAIR] {}", prompt.message);
        if !prompt.needs_pin {
            return None;
        }
        // Give the adb auto-capture helper a short head start: a PIN delivered
        // within 5s fits the phone's ~10s WPS window; the visual dialog is the
        // fallback when no helper is running.
        if let Some(pin) = wait_for_injected_pin(PIN_FILE_WAIT) {
            return Some(pin);
        }
        collect_pin(&prompt.message, timeout.saturating_sub(PIN_FILE_WAIT))
    }));
}

#[cfg(test)]
mod tests {
    use super::normalize_wps_pin;

    #[test]
    fn accepts_spaced_pin_and_rejects_junk() {
        assert_eq!(normalize_wps_pin("1234 5678").as_deref(), Some("12345678"));
        assert_eq!(normalize_wps_pin(" 0000 ").as_deref(), Some("0000"));
        assert_eq!(normalize_wps_pin("123"), None);
        assert_eq!(normalize_wps_pin("123456789"), None);
        assert_eq!(normalize_wps_pin("12ab56"), None);
    }
}
