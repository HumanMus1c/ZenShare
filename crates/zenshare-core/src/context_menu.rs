//! Single source of truth for Windows Explorer context-menu, SendTo, and firewall integration.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;

pub const FIREWALL_APP_RULE_NAME: &str = "ZenShare Inbound";
pub const FIREWALL_CLI_RULE_NAME: &str = "ZenShare CLI Inbound";

/// Outcome of an elevated Windows Firewall allow-rule request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallRequestOutcome {
    AlreadyAllowed,
    Granted,
    CancelledByUser,
}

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
    pub app_exe_path: Option<PathBuf>,
}

/// Resolve the sibling `ZenShare.exe` path next to `current_exe`.
#[must_use]
pub fn resolve_app_binary() -> Option<PathBuf> {
    let dir = resolve_bin_dir()?;
    Some(dir.join("ZenShare.exe"))
}

fn resolve_bin_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.to_path_buf())
}

/// Check whether the sibling `ZenShare.exe` (or current executable) has a Windows Firewall
/// inbound allow rule covering Public profile.
#[must_use]
pub fn query_firewall_allowed() -> bool {
    let target = resolve_app_binary()
        .filter(|p| p.exists())
        .or_else(|| std::env::current_exe().ok());
    check_firewall_public_allowed(target.as_deref())
}

fn normalize_win32_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned()
}

fn firewall_rule_entry_allows_public(raw: &str, expected_app_lower: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let expected_app = format!("app={expected_app_lower}");
    let tokens: Vec<&str> = lower.split('|').collect();
    let is_allow = tokens.contains(&"action=allow");
    let is_active = tokens.contains(&"active=true");
    let is_in = tokens.contains(&"dir=in");
    let matches_app = tokens.contains(&expected_app.as_str());
    let has_protocol = tokens.iter().any(|t| t.starts_with("protocol="));
    let matches_tcp = !has_protocol || tokens.contains(&"protocol=6");
    let has_profile = tokens.iter().any(|t| t.starts_with("profile="));
    let matches_public = !has_profile || tokens.contains(&"profile=public");
    is_allow && is_active && is_in && matches_app && matches_tcp && matches_public
}

fn escape_ps_single_quoted(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn build_firewall_netsh_script(app_exe: &Path, cli_exe: Option<&Path>) -> String {
    let app_str = escape_ps_single_quoted(&normalize_win32_path(app_exe));
    let mut script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         foreach ($oldName in @('{FIREWALL_APP_RULE_NAME}', '{FIREWALL_CLI_RULE_NAME}', 'ZenShare Portable', 'ZenShare Portable CLI')) {{\n\
           & netsh advfirewall firewall delete rule name=$oldName 2>$null | Out-Null\n\
         }}\n\
         $app = '{app_str}'\n\
         & netsh advfirewall firewall add rule name='{FIREWALL_APP_RULE_NAME}' dir=in action=allow \"program=$app\" enable=yes profile=any protocol=TCP | Out-Null\n\
         if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n\
         & netsh advfirewall firewall add rule name='{FIREWALL_APP_RULE_NAME}' dir=in action=allow \"program=$app\" enable=yes profile=any protocol=UDP | Out-Null\n\
         if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    );
    if let Some(cli) = cli_exe {
        let cli_str = escape_ps_single_quoted(&normalize_win32_path(cli));
        let _ = writeln!(
            script,
            "$cli = '{cli_str}'\n\
             & netsh advfirewall firewall add rule name='{FIREWALL_CLI_RULE_NAME}' dir=in action=allow \"program=$cli\" enable=yes profile=any protocol=TCP | Out-Null\n\
             & netsh advfirewall firewall add rule name='{FIREWALL_CLI_RULE_NAME}' dir=in action=allow \"program=$cli\" enable=yes profile=any protocol=UDP | Out-Null"
        );
    }
    script
}

fn encode_powershell_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(target_os = "windows")]
#[expect(
    unsafe_code,
    reason = "Win32 COM IShellLinkW/IPersistFile creates SendTo shortcuts and ShellExecuteExW elevates firewall rule registration via UAC"
)]
mod imp {
    use std::os::windows::process::CommandExt as _;
    use std::process::Command;

    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        IShellLinkW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
        ShellLink,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows_core::{HSTRING, Interface as _, PCWSTR};
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    use super::{
        ContextMenuStatus, FirewallRequestOutcome, Path, PathBuf, Win11Environment,
        build_firewall_netsh_script, encode_powershell_utf16le_base64, escape_ps_single_quoted,
        firewall_rule_entry_allows_public, normalize_win32_path, resolve_app_binary,
        resolve_bin_dir,
    };
    use crate::paths;

    const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\ZenShareSend";
    const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\ZenShareSend";
    const WIN11_PACKAGE_FAMILY_PREFIX: &str = "ZenShare.WindowsContextMenu";
    const WIN11_APPX_MANIFEST_XML: &str =
        include_str!("../../../packaging/windows/AppxManifest.xml");
    const APP_ICON_PNG: &[u8] = include_bytes!("../../../packaging/windows/app-icon.png");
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
        let app_exe_path = resolve_app_binary();

        ContextMenuStatus {
            classic_menu_installed: classic_file && classic_dir,
            sendto_installed,
            win11_sparse_registered,
            win11_package_full_name,
            win11_env: Win11Environment {
                developer_mode: win11_developer_mode,
                shell_ext_dll_present,
            },
            app_exe_path,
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
        let app_exe = resolve_app_binary().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve current executable directory",
            )
        })?;
        if !app_exe.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("missing application binary: {}", app_exe.display()),
            ));
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let icon_spec = format!("{},0", app_exe.display());
        let command_line = format!("\"{}\" --quick-send \"%1\"", app_exe.display());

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
            create_shortcut(&lnk_path, &app_exe, &icon_spec)?;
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

    pub fn install_win11_sparse() -> std::io::Result<ContextMenuStatus> {
        let bin_dir = resolve_bin_dir().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "无法解析当前可执行文件所在目录",
            )
        })?;

        let missing: Vec<&str> = ["zenshare_shell_ext.dll", "ZenShare.exe"]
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
        std::fs::write(&icon_path, APP_ICON_PNG)?;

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
                link.SetArguments(&HSTRING::from("--quick-send"))?;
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

    pub fn check_firewall_public_allowed(app_exe: Option<&Path>) -> bool {
        let Some(exe) = app_exe else {
            return false;
        };
        let exe_lower = normalize_win32_path(exe).to_ascii_lowercase();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let Ok(rules) = hklm.open_subkey(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        ) else {
            return false;
        };
        rules
            .enum_values()
            .filter_map(Result::ok)
            .any(|(_, val)| firewall_rule_entry_allows_public(&val.to_string(), &exe_lower))
    }

    pub fn request_firewall_allow(force_reapply: bool) -> std::io::Result<FirewallRequestOutcome> {
        let app_exe = resolve_app_binary()
            .filter(|p| p.exists())
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "无法解析当前可执行文件路径")
            })?;
        if !app_exe.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("未找到可执行文件: {}", app_exe.display()),
            ));
        }

        if !force_reapply && check_firewall_public_allowed(Some(&app_exe)) {
            return Ok(FirewallRequestOutcome::AlreadyAllowed);
        }

        let cli_exe = app_exe
            .parent()
            .map(|dir| dir.join("zenshare-cli.exe"))
            .filter(|p| p.exists());
        let script = build_firewall_netsh_script(&app_exe, cli_exe.as_deref());
        let encoded = encode_powershell_utf16le_base64(&script);

        let verb = HSTRING::from("runas");
        let file = HSTRING::from("powershell.exe");
        let params = HSTRING::from(format!(
            "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand {encoded}"
        ));

        let mut sei = SHELLEXECUTEINFOW {
            cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };

        // SAFETY: `verb`, `file`, and `params` remain alive for the entire `ShellExecuteExW` call;
        // `cbSize` matches `sizeof(SHELLEXECUTEINFOW)` and the returned process handle (if any) is waited on and closed.
        let exec_res = unsafe { ShellExecuteExW(&raw mut sei) };
        if let Err(err) = exec_res {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(FirewallRequestOutcome::CancelledByUser);
            }
            return Err(std::io::Error::other(format!("请求管理员权限失败: {err}")));
        }

        if !sei.hProcess.is_invalid() {
            let mut exit_code: u32 = 1;
            // SAFETY: `sei.hProcess` is a valid Win32 process handle returned by `ShellExecuteExW`.
            let wait_rc = unsafe { WaitForSingleObject(sei.hProcess, 30_000) };
            if wait_rc == WAIT_OBJECT_0 {
                // SAFETY: `sei.hProcess` has signaled and `exit_code` is a valid stack `u32`.
                let _ = unsafe { GetExitCodeProcess(sei.hProcess, &raw mut exit_code) };
            }
            // SAFETY: `sei.hProcess` is owned via `SEE_MASK_NOCLOSEPROCESS` and closed exactly once.
            let _ = unsafe { CloseHandle(sei.hProcess) };
            if wait_rc != WAIT_OBJECT_0 {
                return Err(std::io::Error::other("等待管理员防火墙配置进程超时"));
            }
            if exit_code != 0 {
                return Err(std::io::Error::other(format!(
                    "防火墙规则写入命令退出码异常 ({exit_code})"
                )));
            }
        }

        if check_firewall_public_allowed(Some(&app_exe)) {
            Ok(FirewallRequestOutcome::Granted)
        } else {
            Err(std::io::Error::other(
                "已执行防火墙放行命令，但未在 Windows 防火墙注册表中检测到当前路径的公用网络放行规则（若安装了第三方安全软件/火绒，请同时在其中放行 ZenShare.exe）",
            ))
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::{ContextMenuStatus, FirewallRequestOutcome, Path};

    pub fn query_status() -> ContextMenuStatus {
        ContextMenuStatus::default()
    }

    pub fn install_classic_and_sendto() -> std::io::Result<ContextMenuStatus> {
        Ok(ContextMenuStatus::default())
    }

    pub fn uninstall_classic_and_sendto() -> std::io::Result<ContextMenuStatus> {
        Ok(ContextMenuStatus::default())
    }

    pub fn install_win11_sparse() -> std::io::Result<ContextMenuStatus> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows 11 Sparse MSIX is only supported on Windows",
        ))
    }

    pub fn uninstall_win11_sparse() -> std::io::Result<ContextMenuStatus> {
        Ok(ContextMenuStatus::default())
    }

    pub fn check_firewall_public_allowed(_app_exe: Option<&Path>) -> bool {
        true
    }

    pub fn request_firewall_allow(_force_reapply: bool) -> std::io::Result<FirewallRequestOutcome> {
        Ok(FirewallRequestOutcome::AlreadyAllowed)
    }
}

pub use imp::{
    check_firewall_public_allowed, install_classic_and_sendto, install_win11_sparse, query_status,
    request_firewall_allow, uninstall_classic_and_sendto, uninstall_win11_sparse,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_rule_matcher_validates_public_inbound_tcp() {
        let app = r"e:\downloads\zen share\zenshare.exe";
        assert!(firewall_rule_entry_allows_public(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=E:\Downloads\Zen Share\ZenShare.exe|Name=ZenShare Inbound|",
            app
        ));
        // Any profile omits Profile= token
        assert!(firewall_rule_entry_allows_public(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=E:\Downloads\Zen Share\ZenShare.exe|Name=ZenShare Inbound|",
            app
        ));
        // Private-only must return false
        assert!(!firewall_rule_entry_allows_public(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App=E:\Downloads\Zen Share\ZenShare.exe|Name=ZenShare|",
            app
        ));
        // Block action must return false
        assert!(!firewall_rule_entry_allows_public(
            r"v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=E:\Downloads\Zen Share\ZenShare.exe|",
            app
        ));
        // Inactive rule must return false
        assert!(!firewall_rule_entry_allows_public(
            r"v2.31|Action=Allow|Active=FALSE|Dir=In|Protocol=6|Profile=Public|App=E:\Downloads\Zen Share\ZenShare.exe|",
            app
        ));
        // UDP-only rule must return false
        assert!(!firewall_rule_entry_allows_public(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Public|App=E:\Downloads\Zen Share\ZenShare.exe|",
            app
        ));
        // Different executable path must return false
        assert!(!firewall_rule_entry_allows_public(
            r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=D:\Other\ZenShare.exe|",
            app
        ));
    }

    #[test]
    fn firewall_netsh_script_handles_spaces_quotes_and_optional_cli() {
        let app = Path::new(r"E:\Downloads\Bob's 测试\ZenShare.exe");
        let cli = Path::new(r"E:\Downloads\Bob's 测试\zenshare-cli.exe");
        let script = build_firewall_netsh_script(app, Some(cli));
        assert!(script.contains("$app = 'E:\\Downloads\\Bob''s 测试\\ZenShare.exe'"));
        assert!(script.contains("$cli = 'E:\\Downloads\\Bob''s 测试\\zenshare-cli.exe'"));
        assert!(script.contains("name='ZenShare Inbound'"));
        assert!(script.contains("name='ZenShare CLI Inbound'"));
        assert!(script.contains("profile=any protocol=TCP"));
        assert!(script.contains("profile=any protocol=UDP"));

        let no_cli = build_firewall_netsh_script(app, None);
        assert!(!no_cli.contains("$cli ="));
    }

    #[test]
    fn powershell_utf16le_base64_roundtrips() {
        let encoded = encode_powershell_utf16le_base64("Write-Output '测试'");
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded);
        assert!(decoded.is_ok());
        if let Ok(bytes) = decoded {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            assert_eq!(
                String::from_utf16(&units).ok().as_deref(),
                Some("Write-Output '测试'")
            );
        }
    }
}
