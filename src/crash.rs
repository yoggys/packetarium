//! Crash reports: when the app hits an internal error, the message, the place
//! in the code and a backtrace are written to crash.log in the settings folder,
//! so the problem can be attached to a bug report. If the error closes the app,
//! a message box says so right away and offers to open the report.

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
