//! "Open .pcap files with Packetarium" (Windows): registers the app for capture
//! files under the current user, so double-click / Open with works.

#[cfg(windows)]
pub fn register_file_types() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().map_err(|e| format!("Cannot find the program file: {e}"))?;
    let exe = exe.display().to_string();
    let reg = |args: &[&str]| -> Result<bool, String> {
        let st = std::process::Command::new("reg.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("reg.exe: {e}"))?;
        Ok(st.success())
    };
    let base = r"HKCU\Software\Classes\Packetarium.Capture";
    let open = format!("\"{exe}\" \"%1\"");
    let icon = format!("\"{exe}\",0");
    let mut ok = true;
    ok &= reg(&["add", base, "/ve", "/d", "Packet capture", "/f"])?;
    ok &= reg(&["add", &format!(r"{base}\DefaultIcon"), "/ve", "/d", &icon, "/f"])?;
    ok &= reg(&["add", &format!(r"{base}\shell\open\command"), "/ve", "/d", &open, "/f"])?;
    let mut became_default = Vec::new();
    for ext in [".pcap", ".pcapng", ".cap"] {
        ok &= reg(&["add", &format!(r"HKCU\Software\Classes\{ext}\OpenWithProgids"), "/v", "Packetarium.Capture", "/d", "", "/f"])?;
        ok &= reg(&["add", r"HKCU\Software\Classes\Applications\packetarium.exe\SupportedTypes", "/v", ext, "/d", "", "/f"])?;
        // Only become the default when no program handles this type yet.
        if !reg(&["query", &format!(r"HKCR\{ext}"), "/ve"])? {
            ok &= reg(&["add", &format!(r"HKCU\Software\Classes\{ext}"), "/ve", "/d", "Packetarium.Capture", "/f"])?;
            became_default.push(ext);
        }
    }
    ok &= reg(&["add", r"HKCU\Software\Classes\Applications\packetarium.exe\shell\open\command", "/ve", "/d", &open, "/f"])?;
    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(event: i32, flags: u32, a: *const std::ffi::c_void, b: *const std::ffi::c_void);
    }
    // SAFETY: SHCNE_ASSOCCHANGED with no item pointers is the documented way to refresh file associations.
    unsafe { SHChangeNotify(0x0800_0000, 0, std::ptr::null(), std::ptr::null()) };
    if !ok {
        return Err("Some registry entries could not be written.".into());
    }
    Ok(if became_default.is_empty() {
        "Packetarium is now listed under \"Open with\" for .pcap / .pcapng / .cap files. To make it the default, right-click a capture \
         file → Open with → Choose another app → Packetarium, and tick \"Always\"."
            .into()
    } else {
        format!("Double-clicking {} files now opens Packetarium. It's also listed under \"Open with\".", became_default.join(" / "))
    })
}

#[cfg(not(windows))]
pub fn register_file_types() -> Result<String, String> {
    Err("Only available on Windows.".into())
}

/// Set a per-user environment variable (Windows `setx`); programs started
/// afterwards see it.
#[cfg(windows)]
pub fn set_user_env(name: &str, value: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let st = std::process::Command::new("setx.exe")
        .args([name, value])
        .creation_flags(0x0800_0000)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("setx: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("setx {name} failed"))
    }
}

#[cfg(not(windows))]
pub fn set_user_env(_name: &str, _value: &str) -> Result<(), String> {
    Err("Set SSLKEYLOGFILE in your shell profile instead.".into())
}
