//! Single source of truth for Windows Explorer context-menu & SendTo integration.

use std::path::{Path, PathBuf};

/// Host prerequisites required for zero-admin Windows 11 Sparse MSIX registration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Win11Environment {
    pub developer_mode: bool,
    pub shell_ext_dll_present: bool,
}

/// Installed status across all supported Windows Explorer integration channels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextMenuStatus {
    pub classic_menu_installed: bool,
    pub sendto_installed: bool,
    pub win11_sparse_registered: bool,
    pub win11_package_full_name: Option<String>,
    pub win11_env: Win11Environment,
    pub send_bridge_path: Option<PathBuf>,
}

/// Resolve the sibling `zenshare-send.exe` and `zenshare-desktop.exe` paths next to `current_exe`.
#[must_use]
pub fn resolve_sibling_binaries() -> Option<(PathBuf, PathBuf)> {
    let dir = resolve_bin_dir()?;
    let send = dir.join("zenshare-send.exe");
    let desktop = if dir.join("zenshare-desktop.exe").exists() {
        dir.join("zenshare-desktop.exe")
    } else {
        dir.join("ZenShare.exe")
    };
    Some((send, desktop))
}

fn resolve_bin_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.to_path_buf())
}

#[cfg(target_os = "windows")]
#[expect(
    unsafe_code,
    reason = "Win32 COM IShellLinkW/IPersistFile creates the SendTo shortcut cleanly"
)]
mod imp {
    use std::os::windows::process::CommandExt as _;
    use std::process::Command;

    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows_core::{HSTRING, Interface as _};
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    use super::{
        ContextMenuStatus, Path, PathBuf, Win11Environment, resolve_bin_dir,
        resolve_sibling_binaries,
    };
    use crate::paths;

    const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\ZenShareSend";
    const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\ZenShareSend";
    const WIN11_PACKAGE_FAMILY_PREFIX: &str = "ZenShare.WindowsContextMenu";
    const WIN11_APPX_MANIFEST_XML: &str =
        include_str!("../../../packaging/windows/AppxManifest.xml");
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
        let win11_package_full_name = check_win11_sparse_registered(&hkcu);
        let win11_sparse_registered = win11_package_full_name.is_some();
        let win11_developer_mode = check_developer_mode();
        let shell_ext_dll_present =
            resolve_bin_dir().is_some_and(|d| d.join("zenshare_shell_ext.dll").exists());
        let send_bridge_path = resolve_sibling_binaries().map(|(s, _)| s);

        ContextMenuStatus {
            classic_menu_installed: classic_file && classic_dir,
            sendto_installed,
            win11_sparse_registered,
            win11_package_full_name,
            win11_env: Win11Environment {
                developer_mode: win11_developer_mode,
                shell_ext_dll_present,
            },
            send_bridge_path,
        }
    }

    fn check_win11_sparse_registered(hkcu: &RegKey) -> Option<String> {
        let sub = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        let key = hkcu.open_subkey(sub).ok()?;
        key.enum_keys()
            .filter_map(Result::ok)
            .find(|name| name.starts_with(WIN11_PACKAGE_FAMILY_PREFIX))
    }

    fn check_developer_mode() -> bool {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let Ok(unlock) =
            hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock")
        else {
            return false;
        };
        let value: Result<u32, _> = unlock.get_value("AllowDevelopmentWithoutDevLicense");
        matches!(value, Ok(1))
    }

    fn sparse_stage_dir() -> std::io::Result<PathBuf> {
        let data = paths::data_dir()
            .map_err(|err| std::io::Error::other(format!("无法定位本地数据目录: {err}")))?;
        Ok(data.join("win11-sparse-pkg"))
    }

    fn escape_ps_single_quoted(raw: &str) -> String {
        raw.replace('\'', "''")
    }

    fn run_hidden_powershell(script: &str) -> std::io::Result<String> {
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if output.status.success() {
            return Ok(stdout);
        }

        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("PowerShell exited with {}", output.status)
        };
        Err(std::io::Error::other(detail))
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

    pub fn install_win11_sparse(app_icon_png: &[u8]) -> std::io::Result<ContextMenuStatus> {
        let bin_dir = resolve_bin_dir().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "无法解析当前可执行文件所在目录",
            )
        })?;

        let missing: Vec<&str> = [
            "zenshare_shell_ext.dll",
            "zenshare-send.exe",
            "zenshare-desktop.exe",
        ]
        .into_iter()
        .filter(|name| !bin_dir.join(name).exists())
        .collect();
        if !missing.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "目录 {} 缺少组件: {}，请先完整编译工作区",
                    bin_dir.display(),
                    missing.join(", ")
                ),
            ));
        }

        if !check_developer_mode() {
            return Err(std::io::Error::other(
                "未开启 Windows 开发人员模式：请前往 Windows「设置 → 系统 → 开发者选项」开启「开发人员模式」，或使用管理员运行 packaging/windows/register-win11-menu.ps1 签名安装",
            ));
        }

        let stage = sparse_stage_dir()?;
        std::fs::create_dir_all(&stage)?;
        let manifest_path = stage.join("AppxManifest.xml");
        let icon_path = stage.join("app-icon.png");
        std::fs::write(&manifest_path, WIN11_APPX_MANIFEST_XML)?;
        std::fs::write(&icon_path, app_icon_png)?;

        let manifest_ps = escape_ps_single_quoted(&manifest_path.to_string_lossy());
        let bin_dir_ps = escape_ps_single_quoted(&bin_dir.to_string_lossy());
        let script = format!(
            "$ErrorActionPreference = 'Stop'\n\
             Get-AppxPackage -Name '{WIN11_PACKAGE_FAMILY_PREFIX}' -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue\n\
             Add-AppxPackage -Register '{manifest_ps}' -ExternalLocation '{bin_dir_ps}'"
        );
        run_hidden_powershell(&script)?;

        let status = query_status();
        if !status.win11_sparse_registered {
            return Err(std::io::Error::other(
                "已执行注册命令，但未在当前用户的 AppX 注册表中检测到 ZenShare.WindowsContextMenu",
            ));
        }
        Ok(status)
    }

    pub fn uninstall_win11_sparse() -> std::io::Result<ContextMenuStatus> {
        let script = format!(
            "$ErrorActionPreference = 'Stop'\n\
             Get-AppxPackage -Name '{WIN11_PACKAGE_FAMILY_PREFIX}' -ErrorAction SilentlyContinue | Remove-AppxPackage"
        );
        run_hidden_powershell(&script)?;

        if let Ok(stage) = sparse_stage_dir()
            && stage.exists()
        {
            let _ = std::fs::remove_dir_all(stage);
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

    pub fn install_win11_sparse(_app_icon_png: &[u8]) -> std::io::Result<ContextMenuStatus> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows 11 Sparse MSIX is only supported on Windows",
        ))
    }

    pub fn uninstall_win11_sparse() -> std::io::Result<ContextMenuStatus> {
        Ok(ContextMenuStatus::default())
    }
}

pub use imp::{
    install_classic_and_sendto, install_win11_sparse, query_status, uninstall_classic_and_sendto,
    uninstall_win11_sparse,
};
