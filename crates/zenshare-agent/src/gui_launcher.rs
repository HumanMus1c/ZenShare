//! Focuses the running `zenshare-desktop.exe` window or spawns it beside the agent.

#[cfg(target_os = "windows")]
#[expect(
    unsafe_code,
    reason = "Win32 EnumWindows/SetWindowPos/SetForegroundWindow raises an existing GUI window"
)]
mod imp {
    use sysinfo::{Pid, Process, ProcessesToUpdate, System};
    use tracing::{info, warn};
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, HWND_NOTOPMOST, HWND_TOPMOST, IsIconic,
        IsWindowVisible, SW_RESTORE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetForegroundWindow,
        SetWindowPos, ShowWindow,
    };

    pub fn open_or_raise_gui(demo: bool, quick_send: bool) {
        let pids = gui_pids();
        if let Some(hwnd) = find_first_visible_window(&pids) {
            // SAFETY: `hwnd` was just returned by `EnumWindows` for our own user's GUI PID.
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                }
                SetWindowPos(
                    hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
                SetWindowPos(
                    hwnd,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
                SetForegroundWindow(hwnd);
            }
            return;
        }
        if !pids.is_empty() {
            return;
        }
        spawn_gui(demo, quick_send);
    }

    fn gui_pids() -> Vec<u32> {
        let mut system = System::new();
        system.refresh_processes(ProcessesToUpdate::All, true);
        let own_user = system
            .process(Pid::from_u32(std::process::id()))
            .and_then(Process::user_id);
        system
            .processes()
            .values()
            .filter(|p| {
                let name = p.name().to_string_lossy();
                (name.eq_ignore_ascii_case("zenshare-desktop.exe")
                    || name.eq_ignore_ascii_case("ZenShare.exe"))
                    && (own_user.is_none() || p.user_id() == own_user)
            })
            .map(|p| p.pid().as_u32())
            .collect()
    }

    struct Search<'a> {
        pids: &'a [u32],
        found: Option<HWND>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
        // SAFETY: `lparam` points to `Search` on the caller stack.
        unsafe {
            let search = &mut *(lparam as *mut Search<'_>);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &raw mut pid);
            if search.pids.contains(&pid) && IsWindowVisible(hwnd) != 0 {
                search.found = Some(hwnd);
                return 0;
            }
            1
        }
    }

    fn find_first_visible_window(pids: &[u32]) -> Option<HWND> {
        if pids.is_empty() {
            return None;
        }
        let mut search = Search { pids, found: None };
        // SAFETY: `search` outlives `EnumWindows`.
        unsafe {
            EnumWindows(Some(enum_cb), std::ptr::addr_of_mut!(search) as LPARAM);
        }
        search.found
    }

    fn spawn_gui(demo: bool, quick_send: bool) {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let Some(dir) = exe.parent() else { return };
        let Some(gui_path) = ["zenshare-desktop.exe", "ZenShare.exe"]
            .into_iter()
            .map(|name| dir.join(name))
            .find(|p| p.exists())
        else {
            warn!(dir = %dir.display(), "could not locate zenshare-desktop.exe");
            return;
        };

        let mut cmd = std::process::Command::new(&gui_path);
        if demo {
            cmd.arg("--mock");
        }
        if quick_send {
            cmd.arg("--quick-send");
        }
        match cmd.spawn() {
            Ok(_) => info!(path = %gui_path.display(), demo, quick_send, "launched GUI"),
            Err(e) => warn!(error = %e, "failed spawning GUI"),
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    pub fn open_or_raise_gui(_demo: bool, _quick_send: bool) {}
}

pub use imp::open_or_raise_gui;
