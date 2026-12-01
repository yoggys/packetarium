//! Build steps for Windows: embed the app icon and version info into the
//! executable, and find the capture SDK so the linker can see `wpcap.lib`.
//! Other platforms use the system packet-capture library and need nothing here.

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=NPCAP_SDK");
    println!("cargo:rerun-if-env-changed=LIBPCAP_LIBDIR");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    embed_resources();
    // Npcap puts wpcap.dll in System32\Npcap, which is not on the DLL search path.
    // Delay-load it so main() can add that folder before the first pcap call.
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Link the Visual C++ runtime into the exe, so it starts on PCs that don't
        // have that runtime installed (the app sets up the capture driver itself).
        static_vcruntime::metabuild();
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:wpcap.dll");
        // Harmless if Packet.dll isn't imported directly (linker just notes it).
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:Packet.dll");
        println!("cargo:rustc-link-arg-bins=/IGNORE:4199");
        println!("cargo:rustc-link-lib=delayimp");
    }
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "",
        Ok("aarch64") => "ARM64",
        _ => "x64",
    };

    let mut roots: Vec<PathBuf> = Vec::new();
    for var in ["NPCAP_SDK", "LIBPCAP_LIBDIR"] {
        if let Ok(v) = env::var(var) {
            roots.push(PathBuf::from(v));
        }
    }
    roots.push(PathBuf::from(r"C:\npcap-sdk"));
    roots.push(PathBuf::from(r"C:\Program Files\Npcap SDK"));
    roots.push(PathBuf::from(r"C:\Program Files (x86)\Npcap SDK"));
    // Common "extracted it somewhere obvious" spots: the project dir and Downloads.
    if let Ok(dir) = env::var("CARGO_MANIFEST_DIR") {
        let dir = PathBuf::from(dir);
        add_sdk_dirs(&dir, &mut roots);
        if let Some(parent) = dir.parent() {
            add_sdk_dirs(parent, &mut roots);
        }
    }
    if let Ok(home) = env::var("USERPROFILE") {
        add_sdk_dirs(&Path::new(&home).join("Downloads"), &mut roots);
        add_sdk_dirs(Path::new(&home), &mut roots);
    }

    for root in &roots {
        // Accept the SDK root, its Lib folder, or the arch folder itself.
        let candidates = [root.join("Lib").join(arch), root.join(arch), root.clone()];
        for c in candidates {
            if c.join("wpcap.lib").is_file() {
                println!("cargo:rustc-link-search=native={}", c.display());
                // Look again if the SDK moves or is deleted (e.g. the project folder
                // was moved): otherwise cargo keeps linking against the old path.
                println!("cargo:rerun-if-changed={}", c.join("wpcap.lib").display());
                return;
            }
        }
    }

    println!(
        "cargo:warning=Capture SDK not found (wpcap.lib). Run scripts\\setup.bat, or extract the SDK to C:\\npcap-sdk \
         or set NPCAP_SDK to the folder you extracted it to."
    );
}

/// Icon + version info shown by Explorer and the taskbar.
fn embed_resources() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico")
        .set("ProductName", "Packetarium")
        .set("FileDescription", "Packetarium")
        .set("LegalCopyright", "MIT License");
    if let Err(e) = res.compile() {
        println!("cargo:warning=Could not embed the app icon ({e}); the build continues without it.");
    }
}

/// Add any `npcap-sdk*` folders inside `dir`.
fn add_sdk_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("npcap-sdk") && e.path().is_dir() {
                out.push(e.path());
            }
        }
    }
}
