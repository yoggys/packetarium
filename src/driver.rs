//! The packet-capture driver. On Windows live capture (and reading capture
//! files) needs the Npcap driver; when it isn't installed the app offers to
//! download its installer (kept in a `redist` folder next to the app, so it is
//! only downloaded once) and run it. Other platforms use the system library.

#[cfg(not(windows))]
use std::sync::mpsc::{self, Receiver};

/// Where people can get the driver by hand.
pub const DOWNLOAD_PAGE: &str = "https://npcap.com/#download";
#[cfg_attr(not(windows), allow(dead_code))]
const DIST: &str = "https://npcap.com/dist/";
/// Used when the download listing can't be read.
#[cfg_attr(not(windows), allow(dead_code))]
const FALLBACK_INSTALLER: &str = "npcap-1.82.exe";

/// Shown when something tries to capture without the driver.
pub const MISSING: &str = "The packet-capture driver (Npcap) is not installed. Restart Packetarium to set it up.";

/// Messages from the background setup.
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Progress {
    /// What is happening now.
    Step(String),
    /// Finished: the driver is ready, or why not.
    Done(Result<(), String>),
}

/// The newest `npcap-<version>.exe` named in `text` (a download listing or a
/// list of file names). Pre-releases with suffixes and the SDK are ignored.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn newest_installer(text: &str) -> Option<String> {
    let mut best: Option<(Vec<u32>, String)> = None;
    let mut rest = text;
    while let Some(i) = rest.find("npcap-") {
        rest = &rest[i + "npcap-".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        let ver = digits.trim_end_matches('.');
        if ver.is_empty() || !rest[ver.len()..].starts_with(".exe") {
            continue;
        }
        let Some(nums) = ver.split('.').map(|p| p.parse::<u32>().ok()).collect::<Option<Vec<u32>>>() else { continue };
        if best.as_ref().map_or(true, |(b, _)| nums > *b) {
            best = Some((nums, format!("npcap-{ver}.exe")));
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(not(windows))]
pub fn available() -> bool {
    true
}

#[cfg(not(windows))]
pub fn use_driver_dlls() {}

#[cfg(not(windows))]
pub fn start_install() -> Receiver<Progress> {
    let (tx, rx) = mpsc::channel();
    let _ = tx.send(Progress::Done(Err("Only needed on Windows.".into())));
    rx
}

#[cfg(windows)]
pub use windows::{available, start_install, use_driver_dlls};

#[cfg(windows)]
mod windows {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{self, Receiver, Sender};

    use super::{newest_installer, Progress, DIST, FALLBACK_INSTALLER};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const ERROR_CANCELLED: i32 = 1223;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut c_void,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
        inst_app: *mut c_void,
        id_list: *mut c_void,
        class: *const u16,
        hkey_class: *mut c_void,
        hot_key: u32,
        icon_or_monitor: *mut c_void,
        process: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetDllDirectoryW(path: *const u16) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
        fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }

    #[link(name = "urlmon")]
    extern "system" {
        fn URLDownloadToFileW(caller: *mut c_void, url: *const u16, file: *const u16, reserved: u32, callback: *mut c_void) -> i32;
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn system_dir() -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Path::new(&root).join("System32")
    }

    fn exe_dir() -> Option<PathBuf> {
        Some(std::env::current_exe().ok()?.parent()?.to_path_buf())
    }

    /// Whether wpcap.dll can be found: the driver's own folder, the older
    /// compatible location in System32, or next to the app.
    pub fn available() -> bool {
        let sys = system_dir();
        sys.join("Npcap").join("wpcap.dll").is_file()
            || sys.join("wpcap.dll").is_file()
            || exe_dir().is_some_and(|d| d.join("wpcap.dll").is_file())
    }

    /// Let Windows find wpcap.dll / Packet.dll in System32\Npcap, which is not on
    /// the normal search path. wpcap.dll is delay-loaded (see build.rs), so this
    /// works as long as it runs before the first capture call, even right after
    /// the driver was installed.
    pub fn use_driver_dlls() {
        let dir = system_dir().join("Npcap");
        if dir.is_dir() {
            let w = wide(dir.as_os_str());
            // SAFETY: `w` is a valid NUL-terminated UTF-16 string that outlives the call.
            unsafe {
                SetDllDirectoryW(w.as_ptr());
            }
        }
    }

    /// Download and run the driver installer in the background.
    pub fn start_install() -> Receiver<Progress> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = install(&tx);
            let _ = tx.send(Progress::Done(result));
        });
        rx
    }

    /// `redist` next to the app if that folder is writable, otherwise in the
    /// user's local app data.
    fn redist_dir() -> Result<PathBuf, String> {
        let mut candidates = Vec::new();
        if let Some(d) = exe_dir() {
            candidates.push(d.join("redist"));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(Path::new(&local).join("Packetarium").join("redist"));
        }
        for dir in candidates {
            let probe = dir.join(".write-test");
            if std::fs::create_dir_all(&dir).is_ok() && std::fs::write(&probe, b"ok").is_ok() {
                let _ = std::fs::remove_file(probe);
                return Ok(dir);
            }
        }
        Err("No writable folder for the download (tried the app folder and local app data).".into())
    }

    /// An installer downloaded earlier.
    fn existing_installer(dir: &Path) -> Option<PathBuf> {
        let names: Vec<String> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        let name = newest_installer(&names.join("\n"))?;
        Some(dir.join(name))
    }

    fn download(url: &str, dest: &Path) -> Result<(), String> {
        let _ = std::fs::remove_file(dest);
        let (u, f) = (wide(OsStr::new(url)), wide(dest.as_os_str()));
        // SAFETY: valid NUL-terminated UTF-16 strings; no caller object or callback.
        let hr = unsafe { URLDownloadToFileW(std::ptr::null_mut(), u.as_ptr(), f.as_ptr(), 0, std::ptr::null_mut()) };
        if hr == 0 && dest.is_file() {
            return Ok(());
        }
        // Fall back to the curl that ships with Windows 10 and later.
        let status = std::process::Command::new("curl.exe")
            .args(["-fsSL", "--retry", "2", "-o"])
            .arg(dest)
            .arg(url)
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        match status {
            Ok(s) if s.success() && dest.is_file() => Ok(()),
            Ok(s) => Err(format!("Download failed ({url}): error 0x{:08X}, curl exit {}", hr as u32, s.code().unwrap_or(-1))),
            Err(e) => Err(format!("Download failed ({url}): error 0x{:08X}; curl: {e}", hr as u32)),
        }
    }

    /// Start `exe` with administrator rights (UAC prompt) and wait for it to exit.
    fn run_elevated_and_wait(exe: &Path) -> Result<u32, String> {
        let (verb, file) = (wide(OsStr::new("runas")), wide(exe.as_os_str()));
        let dir = exe.parent().map(|d| wide(d.as_os_str()));
        let mut info = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: std::ptr::null_mut(),
            verb: verb.as_ptr(),
            file: file.as_ptr(),
            parameters: std::ptr::null(),
            directory: dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            show: 1,
            inst_app: std::ptr::null_mut(),
            id_list: std::ptr::null_mut(),
            class: std::ptr::null(),
            hkey_class: std::ptr::null_mut(),
            hot_key: 0,
            icon_or_monitor: std::ptr::null_mut(),
            process: std::ptr::null_mut(),
        };
        // SAFETY: `info` is fully initialised, its size is set, and every string
        // it points to lives until the call returns.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(if err.raw_os_error() == Some(ERROR_CANCELLED) {
                "Administrator permission was declined, so the driver wasn't installed.".into()
            } else {
                format!("Could not start the installer: {err}")
            });
        }
        if info.process.is_null() {
            return Ok(0);
        }
        let mut code = 0u32;
        // SAFETY: `process` is a valid process handle we own (SEE_MASK_NOCLOSEPROCESS).
        unsafe {
            WaitForSingleObject(info.process, INFINITE);
            GetExitCodeProcess(info.process, &mut code);
            CloseHandle(info.process);
        }
        Ok(code)
    }

    fn looks_like_exe(path: &Path) -> bool {
        std::fs::read(path).is_ok_and(|b| b.len() > 200_000 && b.starts_with(b"MZ"))
    }

    fn install(tx: &Sender<Progress>) -> Result<(), String> {
        let step = |s: &str| {
            let _ = tx.send(Progress::Step(s.to_string()));
        };
        let dir = redist_dir()?;
        let installer = match existing_installer(&dir).filter(|p| looks_like_exe(p)) {
            Some(p) => p,
            None => {
                step("Looking up the latest version…");
                let listing = dir.join("listing.html");
                let name = download(DIST, &listing)
                    .ok()
                    .and_then(|()| std::fs::read_to_string(&listing).ok())
                    .and_then(|t| newest_installer(&t))
                    .unwrap_or_else(|| FALLBACK_INSTALLER.to_string());
                let _ = std::fs::remove_file(&listing);
                step(&format!("Downloading {name}…"));
                let part = dir.join(format!("{name}.part"));
                download(&format!("{DIST}{name}"), &part)?;
                if !looks_like_exe(&part) {
                    let _ = std::fs::remove_file(&part);
                    return Err(format!("The downloaded {name} doesn't look like an installer. Try again, or use the download page."));
                }
                let dest = dir.join(&name);
                let _ = std::fs::remove_file(&dest);
                std::fs::rename(&part, &dest).map_err(|e| format!("Could not save {}: {e}", dest.display()))?;
                dest
            }
        };
        step("Installing… approve the Windows prompt, then follow the installer (the default options are fine).");
        let code = run_elevated_and_wait(&installer)?;
        if available() {
            Ok(())
        } else if code != 0 {
            Err(format!("The installer was closed before finishing (exit code {code}). Try again when you're ready."))
        } else {
            Err("The installer finished, but the driver still wasn't found. Try again, or restart Windows and reopen Packetarium.".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::newest_installer;

    #[test]
    fn picks_newest_release() {
        let listing = r#"<a href="npcap-1.79.exe">npcap-1.79.exe</a>
            <a href="npcap-1.100.exe">x</a> <a href="npcap-sdk-1.15.zip">sdk</a>
            <a href="npcap-1.82.exe">npcap-1.82.exe</a> npcap-2.0-beta.exe npcap-1.80-oem.exe"#;
        assert_eq!(newest_installer(listing).as_deref(), Some("npcap-1.100.exe"));
        assert_eq!(newest_installer("npcap-1.82.exe\nnpcap-1.82.exe.part\nother.txt").as_deref(), Some("npcap-1.82.exe"));
        assert_eq!(newest_installer("nothing here"), None);
    }
}
