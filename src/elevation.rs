//! Relaunching as Administrator on Windows (UAC prompt), so live capture works
//! without having to start the app elevated by hand.

/// Whether this process already has admin rights. On other platforms we can't
/// relaunch anyway, so report `true` to disable the feature.
#[cfg(windows)]
pub fn is_elevated() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    // SAFETY: no arguments; returns a BOOL.
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    true
}

/// Passed to the elevated copy started at launch, so it never asks again (and
/// users can pass it to skip the prompt).
pub const NO_PROMPT_ARG: &str = "--no-admin-prompt";

/// At launch on Windows: ask (Windows' own UAC prompt) to restart with admin
/// rights, unless already elevated, turned off in the settings, or skipped with
/// `--no-admin-prompt`. Returns true when an elevated copy took over, so this
/// process should exit; false to carry on normally (also when declined).
pub fn elevate_at_launch(args: &[String]) -> bool {
    if !cfg!(windows) || cfg!(debug_assertions) || is_elevated() || args.iter().any(|a| a == NO_PROMPT_ARG) {
        return false;
    }
    if crate::settings::load().admin_on_start == Some(false) {
        return false;
    }
    let mut child_args = args.to_vec();
    child_args.push(NO_PROMPT_ARG.to_string());
    relaunch_elevated(&child_args).is_ok()
}

/// Quote one argument for a Windows command line (CommandLineToArgvW rules).
#[cfg_attr(not(windows), allow(dead_code))]
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// Start a new elevated copy of this program with `args`. Returns once the
/// UAC prompt was accepted (the new process is starting); Err if it was
/// declined or failed.
#[cfg(windows)]
pub fn relaunch_elevated(args: &[String]) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> *mut c_void;
    }
    #[link(name = "user32")]
    extern "system" {
        fn AllowSetForegroundWindow(process_id: u32) -> i32;
    }
    const ASFW_ANY: u32 = u32::MAX;
    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let exe = std::env::current_exe().map_err(|e| format!("Cannot find own executable: {e}"))?;
    let params: String = args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ");
    let dir = std::env::current_dir().unwrap_or_default();
    let (op, file, par, dir) = (wide("runas".as_ref()), wide(exe.as_os_str()), wide(params.as_ref()), wide(dir.as_os_str()));
    // Let the elevated copy bring its window to the front; Windows otherwise
    // keeps it behind because it wasn't started by the foreground app.
    // SAFETY: plain call without pointers.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    // SAFETY: all pointers are valid NUL-terminated UTF-16 strings that outlive the call.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), file.as_ptr(), par.as_ptr(), dir.as_ptr(), 1) };
    let code = r as isize;
    if code > 32 {
        Ok(())
    } else if code == 5 {
        Err("Administrator rights were declined.".into())
    } else {
        Err(format!("Could not restart as Administrator (ShellExecute error {code})."))
    }
}

#[cfg(not(windows))]
pub fn relaunch_elevated(_args: &[String]) -> Result<(), String> {
    Err("Restarting with admin rights is only supported on Windows; run with sudo instead.".into())
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn quoting() {
        assert_eq!(quote(r"\Device\NPF_{1}"), r"\Device\NPF_{1}");
        assert_eq!(quote("tcp port 80"), "\"tcp port 80\"");
        assert_eq!(quote(r#"a "b""#), r#""a \"b\"""#);
        assert_eq!(quote(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote(""), "\"\"");
    }
}
