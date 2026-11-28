//! Single source of truth for Windows Explorer context-menu & SendTo integration.

use std::path::{Path, PathBuf};

/// Installed status across all supported Windows Explorer integration channels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextMenuStatus {
    pub classic_menu_installed: bool,
    pub sendto_installed: bool,
    pub win11_sparse_registered: bool,
    pub send_bridge_path: Option<PathBuf>,
}

/// Resolve the sibling `zenshare-send.exe` and `zenshare-desktop.exe` paths next to `current_exe`.
#[must_use]
pub fn resolve_sibling_binaries() -> Option<(PathBuf, PathBuf)> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let send = dir.join("zenshare-send.exe");
    let desktop = if dir.join("zenshare-desktop.exe").exists() {
        dir.join("zenshare-desktop.exe")
    } else {
        dir.join("ZenShare.exe")
    };
    Some((send, desktop))
}

#[cfg(target_os = "windows")]
#[expect(
    unsafe_code,
    reason = "Win32 COM IShellLinkW/IPersistFile creates the SendTo shortcut cleanly"
)]
mod imp {
    use super::{ContextMenuStatus, Path, PathBuf, resolve_sibling_binaries};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows_core::{HSTRING, Interface as _};
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\ZenShareSend";
    const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\ZenShareSend";
    const WIN11_PACKAGE_FAMILY_PREFIX: &str = "ZenShare.WindowsContextMenu";

    fn sendto_lnk_path() -> Option<PathBuf> {
        let appdata = std::env::var_os("APPDATA")?;
        Some(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("SendTo")
                .join("ZenShare.lnk"),
        )
    }

    pub fn query_status() -> ContextMenuStatus {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let classic_file = hkcu
            .open_subkey(format!(r"{FILE_SHELL_KEY}\command"))
            .is_ok();
        let classic_dir = hkcu
            .open_subkey(format!(r"{DIR_SHELL_KEY}\command"))
            .is_ok();
        let sendto_installed = sendto_lnk_path().is_some_and(|p| p.exists());
        let win11_sparse_registered = check_win11_sparse_registered(&hkcu);
        let send_bridge_path = resolve_sibling_binaries().map(|(s, _)| s);

        ContextMenuStatus {
            classic_menu_installed: classic_file && classic_dir,
            sendto_installed,
            win11_sparse_registered,
            send_bridge_path,
        }
    }

    fn check_win11_sparse_registered(hkcu: &RegKey) -> bool {
        let sub = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        let Ok(key) = hkcu.open_subkey(sub) else {
            return false;
        };
        key.enum_keys()
            .filter_map(Result::ok)
            .any(|name| name.starts_with(WIN11_PACKAGE_FAMILY_PREFIX))
    }

    pub fn install_classic_and_sendto() -> std::io::Result<ContextMenuStatus> {
        let (send_exe, desktop_exe) = resolve_sibling_binaries().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve current executable directory",
            )
        })?;
        if !send_exe.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("missing right-click bridge binary: {}", send_exe.display()),
            ));
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let icon_spec = if desktop_exe.exists() {
            format!("{},0", desktop_exe.display())
        } else {
            format!("{},0", send_exe.display())
        };
        let command_line = format!("\"{}\" \"%1\"", send_exe.display());

        for root_key in [FILE_SHELL_KEY, DIR_SHELL_KEY] {
            let (shell_key, _) = hkcu.create_subkey(root_key)?;
            shell_key.set_value("", &"使用 ZenShare 发送")?;
            shell_key.set_value("Icon", &icon_spec)?;
            shell_key.set_value("MultiSelectModel", &"Player")?;

            let (cmd_key, _) = hkcu.create_subkey(format!(r"{root_key}\command"))?;
            cmd_key.set_value("", &command_line)?;
        }

        if let Some(lnk_path) = sendto_lnk_path() {
            if let Some(parent) = lnk_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            create_shortcut(&lnk_path, &send_exe, &icon_spec)?;
        }

        Ok(query_status())
    }

    pub fn uninstall_classic_and_sendto() -> std::io::Result<ContextMenuStatus> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        for root_key in [FILE_SHELL_KEY, DIR_SHELL_KEY] {
            match hkcu.delete_subkey_all(root_key) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(lnk_path) = sendto_lnk_path()
            && lnk_path.exists()
        {
            std::fs::remove_file(lnk_path)?;
        }
        Ok(query_status())
    }

    fn create_shortcut(lnk_path: &Path, target: &Path, icon_spec: &str) -> std::io::Result<()> {
        let icon_exe = icon_spec.trim_end_matches(",0");
        // SAFETY: Standard STA COM initialization + IShellLinkW/IPersistFile shortcut creation.
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let should_uninit = hr.is_ok();
            let res: windows_core::Result<()> = (|| {
                let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
                link.SetPath(&HSTRING::from(target.as_os_str()))?;
                link.SetDescription(&HSTRING::from("使用 ZenShare 互传联盟发送文件"))?;
                link.SetIconLocation(&HSTRING::from(icon_exe), 0)?;
                let persist: IPersistFile = link.cast()?;
                persist.Save(&HSTRING::from(lnk_path.as_os_str()), true)?;
                Ok(())
            })();
            if should_uninit {
                CoUninitialize();
            }
            res.map_err(|e| std::io::Error::other(format!("IShellLinkW failed: {e}")))
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::ContextMenuStatus;

    pub fn query_status() -> ContextMenuStatus {
        ContextMenuStatus::default()
    }

    pub fn install_classic_and_sendto() -> std::io::Result<ContextMenuStatus> {
        Ok(ContextMenuStatus::default())
    }

    pub fn uninstall_classic_and_sendto() -> std::io::Result<ContextMenuStatus> {
        Ok(ContextMenuStatus::default())
    }
}

pub use imp::{install_classic_and_sendto, query_status, uninstall_classic_and_sendto};
