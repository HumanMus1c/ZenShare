//! Guided WPS PIN entry for the resident desktop app.
//!
//! WinRT custom pairing on Windows cannot show the UWP consent UI from a classic
//! desktop process. When a phone requests `ProvidePin`, ZenShare now allocates a
//! console on demand and asks the user for the PIN shown on the phone, instead of
//! silently rejecting and falling back to the V1 hotspot.

#![expect(
    unsafe_code,
    reason = "Win32 AllocConsole creates a PIN entry console for GUI-initiated transfers"
)]

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use tracing::warn;
use windows::Win32::System::Console::AllocConsole;

use crate::windows_wfd::{PairingPrompt, set_pairing_pin_provider};

static PIN_RX: OnceLock<Mutex<mpsc::Receiver<String>>> = OnceLock::new();
static CONSOLE_OUT: OnceLock<Option<Mutex<File>>> = OnceLock::new();

fn ensure_console() {
    // SAFETY: AllocConsole only attaches a console to this process and fails
    // harmlessly when one already exists; no pointers or shared state are passed.
    unsafe {
        let _ = AllocConsole();
    }
}

fn pin_receiver() -> &'static Mutex<mpsc::Receiver<String>> {
    PIN_RX.get_or_init(|| {
        ensure_console();
        let (tx, rx) = mpsc::channel::<String>();
        match File::open("CONIN$") {
            Ok(conin) => {
                std::thread::spawn(move || {
                    for line in BufReader::new(conin).lines() {
                        match line {
                            Ok(line) => {
                                if tx.send(line).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
            Err(err) => warn!(error = %err, "[PAIR] Cannot open CONIN$ for PIN entry"),
        }
        Mutex::new(rx)
    })
}

fn console_out() -> Option<&'static Mutex<File>> {
    CONSOLE_OUT
        .get_or_init(|| {
            ensure_console();
            OpenOptions::new()
                .write(true)
                .open("CONOUT$")
                .ok()
                .map(Mutex::new)
        })
        .as_ref()
}

fn print_prompt(message: &str) {
    if let Some(out) = console_out()
        && let Ok(mut out) = out.lock()
    {
        let _ = writeln!(out, "{message}");
        let _ = out.flush();
    }
    tracing::info!("[PAIR] {message}");
}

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

/// Install the on-demand console PIN provider used by `ZenShare.exe`.
pub fn install_console_pin_provider(timeout: Duration) {
    set_pairing_pin_provider(Arc::new(move |prompt: &PairingPrompt| {
        print_prompt(&prompt.message);
        if !prompt.needs_pin {
            return None;
        }
        let Ok(receiver) = pin_receiver().lock() else {
            return None;
        };
        if let Ok(raw) = receiver.recv_timeout(timeout) {
            if let Some(pin) = normalize_wps_pin(&raw) {
                Some(pin)
            } else {
                print_prompt("PIN 无效，应为 4–8 位数字；请在手机上重试配对。");
                None
            }
        } else {
            print_prompt("等待 PIN 超时，本次回退热点；下次发送可重新开始配对。");
            None
        }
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
