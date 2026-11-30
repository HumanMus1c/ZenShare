//! Windows notification-area tray icon (`Shell_NotifyIconW`).

#![expect(
    unsafe_code,
    reason = "Win32 Shell_NotifyIconW and hidden window message pump"
)]

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use tokio::sync::mpsc;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::HBRUSH;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CW_USEDEFAULT, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, HICON,
    IDI_APPLICATION, LR_DEFAULTCOLOR, LoadIconW, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG,
    PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP,
    WM_CLOSE, WM_CONTEXTMENU, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_SETTINGCHANGE,
    WM_THEMECHANGED, WNDCLASSW, WS_OVERLAPPED,
};
use zenshare_core::observable::ObservableState;
use zenshare_mta::{PeerPresence, ScanHealth};

use crate::i18n::{TRAY_DARK_PNG, TRAY_LIGHT_PNG, translate, tray_tooltip_scanning};

#[derive(Debug, Clone, Copy)]
pub enum TrayAction {
    ShowGui,
    ToggleScan(bool),
    Quit,
}

const WM_TRAY: u32 = WM_APP + 1;
const WM_TRAY_UPDATE: u32 = WM_APP + 2;
const WM_TRAY_BALLOON: u32 = WM_APP + 3;

const ID_SHOW: usize = 1;
const ID_TOGGLE_SCAN: usize = 2;
const ID_QUIT: usize = 3;

static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static TRAY_HWND: AtomicUsize = AtomicUsize::new(0);
static MOCK_MODE: AtomicBool = AtomicBool::new(false);
static PENDING_BALLOON: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);

thread_local! {
    static ACTION_TX: RefCell<Option<mpsc::UnboundedSender<TrayAction>>> = const { RefCell::new(None) };
    static OBSERVABLE: RefCell<Option<Arc<ObservableState>>> = const { RefCell::new(None) };
    static CURRENT_ICON: RefCell<Option<(HICON, bool, bool)>> = const { RefCell::new(None) };
}

pub fn spawn(
    show_in_tray: bool,
    observable: Arc<ObservableState>,
    tokio_handle: tokio::runtime::Handle,
    action_tx: mpsc::UnboundedSender<TrayAction>,
    mock: bool,
) {
    MOCK_MODE.store(mock, Ordering::Relaxed);
    if !show_in_tray {
        info!("tray icon disabled by preference");
        return;
    }
    if let Err(e) = std::thread::Builder::new()
        .name("zenshare-tray".into())
        .spawn(move || run_loop(observable, &tokio_handle, action_tx))
    {
        warn!(error = %e, "could not spawn tray thread");
    }
}

pub fn shutdown() {
    let hwnd = TRAY_HWND.load(Ordering::Acquire) as HWND;
    if hwnd.is_null() {
        return;
    }
    // SAFETY: `PostMessageW` is thread-safe for our live tray window.
    unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
}

pub fn show_balloon(title: &str, body: &str) {
    let hwnd = TRAY_HWND.load(Ordering::Acquire) as HWND;
    if hwnd.is_null() {
        return;
    }
    if let Ok(mut guard) = PENDING_BALLOON.lock() {
        *guard = Some((title.to_owned(), body.to_owned()));
    }
    // SAFETY: `PostMessageW` is thread-safe for our live tray window.
    unsafe { PostMessageW(hwnd, WM_TRAY_BALLOON, 0, 0) };
}

fn run_loop(
    observable: Arc<ObservableState>,
    tokio_handle: &tokio::runtime::Handle,
    action_tx: mpsc::UnboundedSender<TrayAction>,
) {
    ACTION_TX.with_borrow_mut(|slot| *slot = Some(action_tx));
    OBSERVABLE.with_borrow_mut(|slot| *slot = Some(observable.clone()));
    set_per_monitor_dpi();

    let class_name = wide("ZenShareTrayWindow");
    // SAFETY: Win32 window registration and message loop on the dedicated tray thread.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut::<core::ffi::c_void>() as HBRUSH,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        if RegisterClassW(&raw const wc) == 0 {
            warn!("tray RegisterClassW failed");
            return;
        }
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            wide("ZenShare").as_ptr(),
            WS_OVERLAPPED,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            warn!("tray CreateWindowExW failed");
            return;
        }
        TRAY_HWND.store(hwnd as usize, Ordering::Release);
        TASKBAR_CREATED.store(
            RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            Ordering::Relaxed,
        );

        apply_tray(hwnd, true);
        let watcher = spawn_state_watcher(hwnd, observable, tokio_handle);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }

        watcher.abort();
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = notify_data_size();
        nid.hWnd = hwnd;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &raw const nid);
        destroy_current_icon();
        TRAY_HWND.store(0, Ordering::Release);
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "NOTIFYICONDATAW size fits comfortably in u32"
)]
const fn notify_data_size() -> u32 {
    size_of::<NOTIFYICONDATAW>() as u32
}

fn spawn_state_watcher(
    hwnd: HWND,
    observable: Arc<ObservableState>,
    tokio_handle: &tokio::runtime::Handle,
) -> tokio::task::JoinHandle<()> {
    let hwnd_raw = hwnd as usize;
    tokio_handle.spawn(async move {
        let mut rx = observable.subscribe();
        while rx.changed().await.is_ok() {
            // SAFETY: `PostMessageW` is thread-safe for our live tray window.
            unsafe { PostMessageW(hwnd_raw as HWND, WM_TRAY_UPDATE, 0, 0) };
        }
    })
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY => {
            #[expect(
                clippy::cast_sign_loss,
                clippy::cast_possible_truncation,
                reason = "low bits hold mouse message"
            )]
            match lparam as u32 {
                WM_LBUTTONUP => send_action(TrayAction::ShowGui),
                // SAFETY: `hwnd` is our own live tray window inside the tray message loop thread.
                WM_RBUTTONUP | WM_CONTEXTMENU => unsafe { show_menu(hwnd) },
                _ => {}
            }
            0
        }
        WM_TRAY_UPDATE | WM_SETTINGCHANGE | WM_THEMECHANGED => {
            apply_tray(hwnd, false);
            0
        }
        WM_TRAY_BALLOON => {
            if let Ok(mut guard) = PENDING_BALLOON.lock()
                && let Some((title, body)) = guard.take()
            {
                send_balloon(hwnd, &title, &body);
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: exiting the tray thread message loop on shutdown.
            unsafe { PostQuitMessage(0) };
            0
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            apply_tray(hwnd, true);
            0
        }
        // SAFETY: forwards unhandled messages to Win32 default window procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn send_action(action: TrayAction) {
    ACTION_TX.with_borrow(|slot| {
        if let Some(tx) = slot {
            let _ = tx.send(action);
        }
    });
}

fn apply_tray(hwnd: HWND, add: bool) {
    let light_taskbar = taskbar_is_light();
    let icon_handle = ensure_icon(light_taskbar);
    let tip = OBSERVABLE.with_borrow(|slot| {
        slot.as_ref().map_or_else(
            || translate("tray.tooltip_idle"),
            |obs| {
                obs.read(|snap| {
                    let online = snap
                        .peers
                        .iter()
                        .filter(|p| p.presence == PeerPresence::Online)
                        .count();
                    match &snap.status.scan {
                        ScanHealth::Scanning => tray_tooltip_scanning(online),
                        _ => translate("tray.tooltip_idle"),
                    }
                })
            },
        )
    });
    let wide_tip = wide_truncated(&tip, 127);

    // SAFETY: `NOTIFYICONDATAW` is zero-initialized and populated with bounded UTF-16 slice.
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = notify_data_size();
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_TIP | if add { NIF_MESSAGE } else { 0 };
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = icon_handle;
        nid.szTip[..wide_tip.len()].copy_from_slice(&wide_tip);
        Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &raw const nid);
    }
}

fn send_balloon(hwnd: HWND, title: &str, body: &str) {
    let w_title = wide_truncated(title, 63);
    let w_body = wide_truncated(body, 255);
    // SAFETY: `NOTIFYICONDATAW` zero-initialized with bounded info title/body.
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = notify_data_size();
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        nid.szInfoTitle[..w_title.len()].copy_from_slice(&w_title);
        nid.szInfo[..w_body.len()].copy_from_slice(&w_body);
        Shell_NotifyIconW(NIM_MODIFY, &raw const nid);
    }
}

unsafe fn show_menu(hwnd: HWND) {
    // SAFETY: Win32 popup menu APIs operate on our own live tray window inside the tray thread.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        AppendMenuW(
            menu,
            MF_STRING,
            ID_SHOW,
            wide(&translate("app.show_panel")).as_ptr(),
        );
        let (scanning, online_lines): (bool, Vec<String>) = OBSERVABLE.with_borrow(|slot| {
            slot.as_ref().map_or((false, Vec::new()), |obs| {
                obs.read(|snap| {
                    let is_scan = matches!(snap.status.scan, ScanHealth::Scanning);
                    let lines = snap
                        .peers
                        .iter()
                        .filter(|p| p.presence == PeerPresence::Online)
                        .take(5)
                        .map(|p| format!("{} · {}", p.display_name(), p.brand.display_name()))
                        .collect();
                    (is_scan, lines)
                })
            })
        });

        let scan_label = if scanning {
            translate("app.scan_stop")
        } else {
            translate("app.scan_start")
        };
        AppendMenuW(menu, MF_STRING, ID_TOGGLE_SCAN, wide(&scan_label).as_ptr());

        if !online_lines.is_empty() {
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            for line in online_lines {
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&line).as_ptr());
            }
        }

        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        if MOCK_MODE.load(Ordering::Relaxed) {
            AppendMenuW(
                menu,
                MF_STRING | MF_GRAYED,
                0,
                wide(&translate("app.mock_badge")).as_ptr(),
            );
        }
        AppendMenuW(
            menu,
            MF_STRING,
            ID_QUIT,
            wide(&translate("app.quit")).as_ptr(),
        );

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&raw mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);

        #[expect(clippy::cast_sign_loss, reason = "command ids are positive")]
        match cmd as usize {
            ID_SHOW => send_action(TrayAction::ShowGui),
            ID_TOGGLE_SCAN => send_action(TrayAction::ToggleScan(!scanning)),
            ID_QUIT => {
                send_action(TrayAction::Quit);
                PostQuitMessage(0);
            }
            _ => {}
        }
    }
}

fn ensure_icon(light_taskbar: bool) -> HICON {
    let existing = CURRENT_ICON.with_borrow(|slot| *slot);
    if let Some((icon, was_light, _)) = existing
        && was_light == light_taskbar
        && !icon.is_null()
    {
        return icon;
    }
    destroy_current_icon();
    let png = if light_taskbar {
        TRAY_DARK_PNG
    } else {
        TRAY_LIGHT_PNG
    };
    #[expect(clippy::cast_possible_truncation, reason = "embedded PNG is a few KB")]
    // SAFETY: `png` is a valid compile-time embedded PNG buffer.
    let icon = unsafe {
        CreateIconFromResourceEx(
            png.as_ptr(),
            png.len() as u32,
            1,
            0x0003_0000,
            0,
            0,
            LR_DEFAULTCOLOR,
        )
    };
    let (handle, owned) = if icon.is_null() {
        // SAFETY: stock application icon must not be destroyed.
        let stock = unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) };
        (stock, false)
    } else {
        (icon, true)
    };
    CURRENT_ICON.with_borrow_mut(|slot| *slot = Some((handle, light_taskbar, owned)));
    handle
}

fn destroy_current_icon() {
    if let Some((icon, _, owned)) = CURRENT_ICON.with_borrow_mut(Option::take)
        && owned
        && !icon.is_null()
    {
        // SAFETY: destroying icon created by `CreateIconFromResourceEx`.
        unsafe { DestroyIcon(icon) };
    }
}

fn taskbar_is_light() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|k| k.get_value::<u32, _>("SystemUsesLightTheme"))
        .is_ok_and(|v| v == 1)
}

fn set_per_monitor_dpi() {
    use windows_sys::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetThreadDpiAwarenessContext,
    };
    // SAFETY: sets per-monitor-v2 awareness on this thread only.
    unsafe {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_truncated(s: &str, max_units: usize) -> Vec<u16> {
    s.encode_utf16()
        .take(max_units)
        .chain(std::iter::once(0))
        .collect()
}
