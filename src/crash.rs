//! Crash reports: when the app hits an internal error, the message, the place
//! in the code and a backtrace are written to crash.log in the settings folder,
//! so the problem can be attached to a bug report. If the error closes the app,
//! a message box says so right away and offers to open the report.
//!
//! On Windows, a crash outside Rust's own error handling (an access violation
//! in system code, say) also writes crash.dmp next to the log: a minidump with
//! the threads' stacks, which shows where it happened. The next start reports
//! it like any other crash.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Only one message box, even if showing it fails and panics again.
static SHOWN: AtomicBool = AtomicBool::new(false);

fn log_path() -> Option<PathBuf> {
    Some(crate::saved::config_base()?.join("Packetarium").join("crash.log"))
}

/// Record every panic (in any thread) before the default handling runs.
pub fn install() {
    #[cfg(windows)]
    native::install();
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(path) = log_path() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
            let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
            let fatal = thread == "main";
            let report = format!(
                "Packetarium {} on {} ({})\n{}\nthread: {thread}\n{info}\n\n{}\n\n",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                crate::clock::date_time(now),
                std::backtrace::Backtrace::force_capture()
            );
            let saved =
                std::fs::OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| f.write_all(report.as_bytes())).is_ok();
            // An error in a background task only stops that task; the window's thread
            // failing closes the app, so tell the user now.
            if fatal && !SHOWN.swap(true, Ordering::SeqCst) {
                tell_user(&info.to_string(), saved.then_some(path.as_path()));
            }
        }
        default(info);
    }));
}

/// Message box: what happened, and an offer to open the saved report.
fn tell_user(what: &str, report: Option<&Path>) {
    let what = what.lines().take(6).collect::<Vec<_>>().join("\n");
    let mut text = format!("Packetarium ran into an internal error and has to close.\n\n{what}");
    let buttons = match report {
        Some(p) => {
            text.push_str(&format!("\n\nA report was saved to\n{}\n\nPlease attach it to a bug report. Open it now?", p.display()));
            rfd::MessageButtons::YesNo
        }
        None => rfd::MessageButtons::Ok,
    };
    let answer = rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Packetarium has to close")
        .set_description(text)
        .set_buttons(buttons)
        .show();
    if let (Some(p), rfd::MessageDialogResult::Yes) = (report, answer) {
        open_file(p);
    }
}

fn open_file(p: &Path) {
    let program = if cfg!(windows) {
        "explorer.exe"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(program).arg(p).spawn();
}

/// A crash report left by an earlier run: moved aside (with its crash dump,
/// if there is one) so it's reported once. Returns where the log was moved to.
pub fn take_previous() -> Option<PathBuf> {
    let path = log_path()?;
    if !path.exists() {
        return None;
    }
    let kept = path.with_file_name("crash-previous.log");
    let _ = std::fs::remove_file(&kept);
    std::fs::rename(&path, &kept).ok()?;
    let dump = path.with_file_name("crash.dmp");
    let kept_dump = previous_dump(&kept);
    let _ = std::fs::remove_file(&kept_dump);
    if dump.exists() {
        let _ = std::fs::rename(&dump, &kept_dump);
    }
    Some(kept)
}

/// The crash dump that goes with a log returned by `take_previous`.
pub fn previous_dump(log: &Path) -> PathBuf {
    log.with_file_name("crash-previous.dmp")
}

/// Open the folder holding `p`, with the file selected where the system can.
pub fn show_in_folder(p: &Path) {
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new("explorer.exe");
        // Explorer wants exactly /select,"path" (the usual argument quoting breaks it).
        c.raw_arg(format!("/select,\"{}\"", p.display()));
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg("-R").arg(p);
        c
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(p.parent().unwrap_or(p));
        c
    };
    let _ = cmd.spawn();
}

/// Unhandled Windows exceptions: write a minidump and a line in crash.log.
#[cfg(windows)]
mod native {
    use std::ffi::c_void;
    use std::io::Write;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    #[repr(C)]
    struct ExceptionRecord {
        code: u32,
        flags: u32,
        next: *const ExceptionRecord,
        address: *const c_void,
    }

    #[repr(C)]
    struct ExceptionPointers {
        record: *const ExceptionRecord,
        context: *const c_void,
    }

    /// MINIDUMP_EXCEPTION_INFORMATION, which the system headers pack to 4 bytes.
    #[repr(C, packed(4))]
    struct DumpException {
        thread_id: u32,
        pointers: *const ExceptionPointers,
        client_pointers: i32,
    }

    type Filter = unsafe extern "system" fn(*const ExceptionPointers) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetUnhandledExceptionFilter(filter: Option<Filter>) -> Option<Filter>;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetCurrentProcessId() -> u32;
        fn GetCurrentThreadId() -> u32;
        fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut *mut c_void) -> i32;
        fn GetModuleFileNameW(module: *mut c_void, name: *mut u16, size: u32) -> u32;
    }

    #[link(name = "dbghelp")]
    extern "system" {
        fn MiniDumpWriteDump(
            process: *mut c_void,
            pid: u32,
            file: *mut c_void,
            dump_type: u32,
            exception: *const DumpException,
            user_streams: *const c_void,
            callback: *const c_void,
        ) -> i32;
    }

    /// Stacks plus the memory they point to: small, and enough to see where it crashed.
    const DUMP_TYPE: u32 = 0x40; // MiniDumpWithIndirectlyReferencedMemory
    const CONTINUE_SEARCH: i32 = 0;

    /// crash.log and crash.dmp, worked out up front: the filter runs in a broken process.
    static PATHS: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    static PREVIOUS: OnceLock<Option<Filter>> = OnceLock::new();
    static WRITING: AtomicBool = AtomicBool::new(false);

    pub fn install() {
        let Some(log) = super::log_path() else { return };
        let dump = log.with_file_name("crash.dmp");
        let _ = PATHS.set((log, dump));
        // SAFETY: `filter` matches the expected signature and stays valid for the process lifetime.
        let previous = unsafe { SetUnhandledExceptionFilter(Some(filter)) };
        let _ = PREVIOUS.set(previous);
        // Debug builds only: PACKETARIUM_TEST_CRASH=1 crashes on purpose, to try this out.
        if cfg!(debug_assertions) && std::env::var_os("PACKETARIUM_TEST_CRASH").is_some() {
            // SAFETY: not safe at all, on purpose: an access violation like the real ones.
            let bad = std::hint::black_box(8usize) as *mut u8;
            unsafe { bad.write_volatile(1) };
        }
    }

    unsafe extern "system" fn filter(pointers: *const ExceptionPointers) -> i32 {
        // Only the first crash: a second one while writing would recurse.
        if !WRITING.swap(true, Ordering::SeqCst) {
            if let Some((log, dump)) = PATHS.get() {
                write_reports(pointers, log, dump);
            }
        }
        // Let Windows (and any earlier filter) carry on as usual.
        match PREVIOUS.get().copied().flatten() {
            Some(previous) => previous(pointers),
            None => CONTINUE_SEARCH,
        }
    }

    unsafe fn write_reports(pointers: *const ExceptionPointers, log: &Path, dump: &Path) {
        if let Some(dir) = log.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let (code, address) = match pointers.as_ref().and_then(|p| p.record.as_ref()) {
            Some(r) => (r.code, r.address as usize),
            None => (0, 0),
        };
        let dumped = std::fs::File::create(dump).is_ok_and(|f| {
            let info = DumpException { thread_id: GetCurrentThreadId(), pointers, client_pointers: 0 };
            MiniDumpWriteDump(
                GetCurrentProcess(),
                GetCurrentProcessId(),
                f.as_raw_handle(),
                DUMP_TYPE,
                &info,
                std::ptr::null(),
                std::ptr::null(),
            ) != 0
        });
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
        let module = module_name(address);
        let mut report = format!(
            "Packetarium {} on {} ({})\n{}\nThe app closed after Windows error 0x{code:08x} at 0x{address:x}{module}.\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            crate::clock::date_time(now),
        );
        if dumped {
            report.push_str(&format!("A crash dump was saved to {}. Please attach it too.\n", dump.display()));
        }
        report.push('\n');
        let _ = std::fs::OpenOptions::new().create(true).append(true).open(log).and_then(|mut f| f.write_all(report.as_bytes()));
    }

    /// " in vertdll.dll+0xdc7e": which program file the crash address belongs to.
    unsafe fn module_name(address: usize) -> String {
        const FROM_ADDRESS: u32 = 0x4;
        const UNCHANGED_REFCOUNT: u32 = 0x2;
        let mut module = std::ptr::null_mut();
        if address == 0 || GetModuleHandleExW(FROM_ADDRESS | UNCHANGED_REFCOUNT, address as *const u16, &mut module) == 0 {
            return String::new();
        }
        let mut buf = [0u16; 260];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
        let path = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
        let name = path.rsplit('\\').next().unwrap_or("");
        format!(" in {name}+0x{:x}", address - module as usize)
    }
}
