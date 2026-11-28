//! Native Windows multi-file picker using COM `IFileOpenDialog`.

use std::path::PathBuf;

#[cfg(target_os = "windows")]
#[expect(
    unsafe_code,
    reason = "Win32 IFileOpenDialog provides native multi-file Explorer selection"
)]
pub fn pick_files() -> Vec<PathBuf> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        FOS_ALLOWMULTISELECT, FOS_FILEMUSTEXIST, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
    };

    // SAFETY: initializes apartment COM for `IFileOpenDialog`, reads shell paths, frees CoTaskMem, and uninitializes if initialized.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr.is_ok();
        let mut selected = Vec::new();

        if let Ok(dialog) =
            CoCreateInstance::<_, IFileOpenDialog>(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
        {
            if let Ok(opts) = dialog.GetOptions() {
                let _ = dialog.SetOptions(opts | FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST);
            }
            if dialog.Show(None).is_ok()
                && let Ok(items) = dialog.GetResults()
            {
                let count = items.GetCount().unwrap_or(0);
                for i in 0..count {
                    if let Ok(item) = items.GetItemAt(i)
                        && let Ok(pwstr) = item.GetDisplayName(SIGDN_FILESYSPATH)
                    {
                        if let Ok(path) = pwstr.to_string() {
                            selected.push(PathBuf::from(path));
                        }
                        CoTaskMemFree(Some(pwstr.0.cast()));
                    }
                }
            }
        }

        if should_uninit {
            CoUninitialize();
        }
        selected
    }
}

#[cfg(not(target_os = "windows"))]
pub fn pick_files() -> Vec<PathBuf> {
    Vec::new()
}
