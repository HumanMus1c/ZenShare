//! HKCU Run-key autostart reconciliation for `ZenShare.exe`.

use tracing::{debug, warn};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "ZenShare";
const LEGACY_RUN_VALUE: &str = "ZenShareAgent";

pub fn reconcile(enabled: bool) {
    if let Err(err) = apply(enabled) {
        warn!(error = %err, enabled, "autostart reconcile failed");
    }
}

fn apply(enabled: bool) -> std::io::Result<()> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let (run, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_SUBKEY)?;
    let _ = run.delete_value(LEGACY_RUN_VALUE);

    if enabled {
        let exe = std::env::current_exe()?;
        let mut quoted = std::ffi::OsString::from("\"");
        quoted.push(exe.as_os_str());
        quoted.push("\" --background");
        run.set_value(RUN_VALUE, &quoted)?;
        debug!(value = RUN_VALUE, "autostart enabled");
    } else {
        match run.delete_value(RUN_VALUE) {
            Ok(()) => debug!(value = RUN_VALUE, "autostart removed"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
