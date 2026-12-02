//! Packetarium — capture network traffic, filter it, follow conversations and
//! read the data inside them.
//!
//! Usage:
//!   packetarium                  open the app
//!   packetarium capture.pcapng   open the app and load a capture file
//!   packetarium --capture DEV [--bpf FILTER] [--no-promisc]
//!                                start capturing on DEV right away
//!   packetarium --no-admin-prompt
//!                                don't ask for admin rights at launch (Windows)

// Release builds on Windows are GUI apps: no console window. (Debug builds keep
// the console so panics and logs stay visible.)
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod assoc;
mod capture;
mod clock;
mod convview;
mod crash;
mod crypto;
mod decode;
mod driver;
mod dropfiles;
mod elevation;
mod export;
mod filter;
mod hexview;
mod icon;
mod icons;
mod inflate;
mod jsonview;
mod memory;
mod overview;
mod packet;
mod procs;
mod saved;
mod search;
mod settings;
mod stream;
mod theme;
mod titlebar;

use eframe::egui;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub const APP_NAME: &str = "Packetarium";
pub const APP_ID: &str = "dev.packetarium.Packetarium";

fn main() -> Result<(), eframe::Error> {
    if std::env::args().skip(1).any(|a| a == "--version" || a == "-V") {
        println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    crash::install();
    driver::use_driver_dlls();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Live capture usually needs admin rights: ask Windows for them up front.
    // If the prompt is declined the app simply runs without them.
    if elevation::elevate_at_launch(&args) {
        return Ok(());
    }
    let startup = app::Startup::from_args(args.into_iter());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(APP_NAME)
            .with_app_id(APP_ID)
            .with_icon(icon::window_icon())
            // Our own title bar draws the window controls in the app's style.
            .with_decorations(false)
            .with_resizable(true)
            .with_inner_size([1380.0, 880.0])
            .with_maximized(true)
            .with_min_inner_size([900.0, 560.0])
            // Elevated windows take file drops through dropfiles.rs instead.
            .with_drag_and_drop(!dropfiles::needed()),
        ..Default::default()
    };
    eframe::run_native(APP_NAME, options, Box::new(move |cc| Ok(Box::new(app::PacketariumApp::new(cc, startup)))))
}
