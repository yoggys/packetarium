//! libpcap capture on a background thread. Packets are parsed there and sent to
//! the UI over a channel.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use crate::packet::{self, ParsedPacket};

#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub name: String,
    pub desc: String,
    pub addrs: Vec<String>,
}

impl DeviceInfo {
    /// Friendly label: the description when there is one (Windows device names
    /// are GUIDs), plus the first address.
    pub fn label(&self) -> String {
        let mut s = if self.desc.is_empty() { self.name.clone() } else { self.desc.clone() };
        if let Some(a) = self.addrs.first() {
            s.push_str(&format!(" ({a})"));
        }
        s
    }
}

pub fn list_devices() -> Result<Vec<DeviceInfo>, String> {
    if !crate::driver::available() {
        return Err(crate::driver::MISSING.into());
    }
    let devs = pcap::Device::list().map_err(|e| with_hint(e.to_string()))?;
    let mut out: Vec<DeviceInfo> = devs
        .into_iter()
        .map(|d| DeviceInfo {
            name: d.name,
            desc: d.desc.unwrap_or_default(),
            addrs: d.addresses.iter().map(|a| a.addr.to_string()).collect(),
        })
        .collect();
    // Interfaces with addresses first — those are usually the interesting ones.
    out.sort_by_key(|d| d.addrs.is_empty());
    Ok(out)
}

pub enum CaptureEvent {
    Packet(ParsedPacket),
    Error(String),
    Finished(String),
}

pub struct CaptureHandle {
    stop: Arc<AtomicBool>,
    pub rx: Receiver<CaptureEvent>,
    thread: Option<JoinHandle<()>>,
    pub source: String,
}

impl CaptureHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn with_hint(msg: String) -> String {
    let lower = msg.to_lowercase();
    if lower.contains("permission") || lower.contains("operation not permitted") || lower.contains("access") {
        let hint = if cfg!(target_os = "linux") {
            "Capturing needs extra privileges. Either run with sudo, or once: \
             sudo setcap cap_net_raw,cap_net_admin=eip target/release/packetarium"
        } else if cfg!(target_os = "macos") {
            "Capturing needs access to /dev/bpf*. Run with sudo, or give your user read access to /dev/bpf*."
        } else {
            "Make sure the capture driver is installed (Packetarium offers to install it at startup) and run as Administrator."
        };
        format!("{msg}\n{hint}")
    } else {
        msg
    }
}

/// Check a capture filter's syntax without opening an interface.
pub fn check_bpf(filter: &str) -> Result<(), String> {
    // Without the capture library there's nothing to check against.
    if filter.trim().is_empty() || !crate::driver::available() {
        return Ok(());
    }
    match pcap::Capture::dead(pcap::Linktype::ETHERNET) {
        Ok(cap) => cap.compile(filter, true).map(|_| ()).map_err(|e| e.to_string()),
        // libpcap unavailable: can't check here; starting the capture will report problems.
        Err(_) => Ok(()),
    }
}

/// Start capturing on a live interface.
pub fn start_live(device: &str, bpf: &str, promisc: bool) -> Result<CaptureHandle, String> {
    if !crate::driver::available() {
        return Err(crate::driver::MISSING.into());
    }
    let mut cap = pcap::Capture::from_device(device)
        .map_err(|e| with_hint(e.to_string()))?
        .promisc(promisc)
        .snaplen(262_144)
        .timeout(100)
        .immediate_mode(true)
        .buffer_size(32 * 1024 * 1024)
        .open()
        .map_err(|e| with_hint(e.to_string()))?;
    if !bpf.trim().is_empty() {
        cap.filter(bpf, true).map_err(|e| format!("Invalid capture filter: {e}"))?;
    }
    let linktype = cap.get_datalink().0;
    Ok(spawn(move |stop, tx| run(cap, linktype, stop, tx), device.to_string()))
}

/// Read packets from a .pcap / .pcapng file.
pub fn start_file(path: &str, bpf: &str) -> Result<CaptureHandle, String> {
    if !crate::driver::available() {
        return Err(crate::driver::MISSING.into());
    }
    let mut cap = pcap::Capture::from_file(path).map_err(|e| format!("Cannot open {path}: {e}"))?;
    if !bpf.trim().is_empty() {
        cap.filter(bpf, true).map_err(|e| format!("Invalid capture filter: {e}"))?;
    }
    let linktype = cap.get_datalink().0;
    Ok(spawn(move |stop, tx| run(cap, linktype, stop, tx), path.to_string()))
}

fn spawn<F>(f: F, source: String) -> CaptureHandle
where
    F: FnOnce(Arc<AtomicBool>, Sender<CaptureEvent>) + Send + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let stop2 = stop.clone();
    let thread = std::thread::Builder::new().name("capture".into()).spawn(move || f(stop2, tx)).expect("spawn capture thread");
    CaptureHandle { stop, rx, thread: Some(thread), source }
}

fn run<T: pcap::Activated + ?Sized>(mut cap: pcap::Capture<T>, linktype: i32, stop: Arc<AtomicBool>, tx: Sender<CaptureEvent>) {
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match cap.next_packet() {
            Ok(p) => {
                let ts = p.header.ts.tv_sec as f64 + p.header.ts.tv_usec as f64 / 1_000_000.0;
                let parsed = packet::parse_summary(linktype, ts, p.header.len, p.data.to_vec());
                if tx.send(CaptureEvent::Packet(parsed)).is_err() {
                    break;
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(pcap::Error::NoMorePackets) => {
                let _ = tx.send(CaptureEvent::Finished("Finished reading file".into()));
                break;
            }
            Err(e) => {
                let _ = tx.send(CaptureEvent::Error(e.to_string()));
                break;
            }
        }
    }
}
