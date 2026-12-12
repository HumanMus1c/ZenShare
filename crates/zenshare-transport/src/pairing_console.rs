//! Visual WPS PIN prompt for the resident desktop app.
//!
//! The module keeps its historical name, but the prompt is now a real Windows
//! dialog (`Microsoft.VisualBasic.Interaction.InputBox`) spawned through Windows
//! PowerShell. WinRT custom pairing on a classic desktop process has no UWP
//! consent UI, so ZenShare must own the PIN UI itself.

use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use tracing::{info, warn};

use crate::windows_wfd::{PairingPrompt, set_pairing_pin_provider};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

    let answer = rx.recv_timeout(timeout).ok();
    let _ = child.kill();
    let _ = child.wait();

    if let Some(pin) = answer.and_then(|raw| normalize_wps_pin(&raw)) {
        info!("[PAIR] PIN collected from visual dialog");
        Some(pin)
    } else {
        info!("[PAIR] PIN dialog timed out or was cancelled");
        None
    }
}

/// Install the visual PIN dialog provider used by `ZenShare.exe`.
pub fn install_pairing_dialog_provider(timeout: Duration) {
    set_pairing_pin_provider(Arc::new(move |prompt: &PairingPrompt| {
        info!("[PAIR] {}", prompt.message);
        if !prompt.needs_pin {
            return None;
        }
        collect_pin(&prompt.message, timeout)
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
