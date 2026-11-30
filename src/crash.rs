//! Crash reports: when the app hits an internal error, the message, the place
//! in the code and a backtrace are written to crash.log in the settings folder,
//! so the problem can be attached to a bug report.

use std::io::Write;
use std::path::PathBuf;

fn log_path() -> Option<PathBuf> {
    Some(crate::saved::config_base()?.join("Packetarium").join("crash.log"))
}

/// Record every panic (in any thread) before the default handling runs.
pub fn install() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(path) = log_path() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
            let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
            let report = format!(
                "Packetarium {} on {} ({})\n{}\nthread: {thread}\n{info}\n\n{}\n\n",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                crate::clock::date_time(now),
                std::backtrace::Backtrace::force_capture()
            );
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                let _ = f.write_all(report.as_bytes());
            }
        }
        default(info);
    }));
}

/// A crash report left by an earlier run: moved aside so it's reported once.
/// Returns where it was moved to.
pub fn take_previous() -> Option<PathBuf> {
    let path = log_path()?;
    if !path.exists() {
        return None;
    }
    let kept = path.with_file_name("crash-previous.log");
    let _ = std::fs::remove_file(&kept);
    std::fs::rename(&path, &kept).ok()?;
    Some(kept)
}
