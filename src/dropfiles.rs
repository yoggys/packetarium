//! Dropping files on the window while it runs as administrator.
//!
//! Windows blocks drag and drop from programs that aren't elevated (Explorer,
//! editors) into an elevated window. The classic `WM_DROPFILES` message can be
//! let through explicitly, so when the app is elevated the window accepts
//! drops that way instead of through the usual drag-and-drop interface.

/// True when the window has to take drops through `WM_DROPFILES`.
pub fn needed() -> bool {
    cfg!(windows) && crate::elevation::is_elevated()
}

#[cfg(windows)]
pub use imp::{install, take};

#[cfg(not(windows))]
pub fn install(_ctx: &eframe::egui::Context, _title: &str) -> bool {
    false
}

#[cfg(not(windows))]
pub fn take() -> Vec<std::path::PathBuf> {
    Vec::new()
}

#[cfg(windows)]
mod imp {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    use eframe::egui;

    type Hwnd = *mut c_void;

    #[link(name = "user32")]
    extern "system" {
        fn EnumThreadWindows(thread: u32, callback: unsafe extern "system" fn(Hwnd, isize) -> i32, param: isize) -> i32;
        fn GetWindowTextW(hwnd: Hwnd, text: *mut u16, max: i32) -> i32;
        fn ChangeWindowMessageFilterEx(hwnd: Hwnd, message: u32, action: u32, info: *mut c_void) -> i32;
        #[cfg_attr(target_pointer_width = "32", link_name = "SetWindowLongW")]
        fn SetWindowLongPtrW(hwnd: Hwnd, index: i32, value: isize) -> isize;
        fn CallWindowProcW(prev: isize, hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn DragAcceptFiles(hwnd: Hwnd, accept: i32);
        fn DragQueryFileW(drop: *mut c_void, index: u32, file: *mut u16, len: u32) -> u32;
        fn DragFinish(drop: *mut c_void);
    }

    const GWLP_WNDPROC: i32 = -4;
    const WM_DROPFILES: u32 = 0x0233;
    const WM_COPYDATA: u32 = 0x004A;
    const WM_COPYGLOBALDATA: u32 = 0x0049;
    const MSGFLT_ALLOW: u32 = 1;

    static PREVIOUS: AtomicIsize = AtomicIsize::new(0);
    static DROPPED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static CTX: OnceLock<egui::Context> = OnceLock::new();

    /// The window's original procedure, wrapped to catch `WM_DROPFILES`.
    unsafe extern "system" fn window_proc(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize {
        if message == WM_DROPFILES {
            let drop = wparam as *mut c_void;
            let mut paths = Vec::new();
            let count = DragQueryFileW(drop, u32::MAX, std::ptr::null_mut(), 0);
            for i in 0..count {
                let len = DragQueryFileW(drop, i, std::ptr::null_mut(), 0);
                let mut buf = vec![0u16; len as usize + 1];
                let got = DragQueryFileW(drop, i, buf.as_mut_ptr(), buf.len() as u32) as usize;
                if got > 0 {
                    paths.push(PathBuf::from(OsString::from_wide(&buf[..got.min(buf.len())])));
                }
            }
            DragFinish(drop);
            if let Ok(mut d) = DROPPED.lock() {
                d.extend(paths);
            }
            if let Some(ctx) = CTX.get() {
                ctx.request_repaint();
            }
            return 0;
        }
        CallWindowProcW(PREVIOUS.load(Ordering::Relaxed), hwnd, message, wparam, lparam)
    }

    /// The window of this thread whose title is `title` (the app's main window).
    fn find_window(title: &str) -> Option<Hwnd> {
        struct Search {
            title: Vec<u16>,
            found: Hwnd,
        }
        unsafe extern "system" fn each(hwnd: Hwnd, param: isize) -> i32 {
            let search = &mut *(param as *mut Search);
            let mut buf = [0u16; 256];
            let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
            if buf[..n] == search.title[..] {
                search.found = hwnd;
                return 0;
            }
            1
        }
        let mut search = Search { title: title.encode_utf16().collect(), found: std::ptr::null_mut() };
        // SAFETY: the callback only runs during this call, while `search` is alive.
        unsafe { EnumThreadWindows(GetCurrentThreadId(), each, &mut search as *mut Search as isize) };
        (!search.found.is_null()).then_some(search.found)
    }

    /// Let file drops from non-elevated programs reach the window. Must run on
    /// the thread that owns the window. Returns false if it couldn't be set up.
    pub fn install(ctx: &egui::Context, title: &str) -> bool {
        if PREVIOUS.load(Ordering::Relaxed) != 0 {
            return true;
        }
        let Some(hwnd) = find_window(title) else { return false };
        let _ = CTX.set(ctx.clone());
        // SAFETY: `hwnd` is this thread's live window; the new procedure forwards
        // everything except WM_DROPFILES to the original one.
        unsafe {
            for message in [WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA] {
                ChangeWindowMessageFilterEx(hwnd, message, MSGFLT_ALLOW, std::ptr::null_mut());
            }
            let prev = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, window_proc as *const () as isize);
            if prev == 0 {
                return false;
            }
            PREVIOUS.store(prev, Ordering::Relaxed);
            DragAcceptFiles(hwnd, 1);
        }
        true
    }

    /// Files dropped since the last call.
    pub fn take() -> Vec<PathBuf> {
        DROPPED.lock().map(|mut d| std::mem::take(&mut *d)).unwrap_or_default()
    }
}
