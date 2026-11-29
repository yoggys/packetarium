//! Which program owns a connection. While a live capture runs, a background
//! thread polls the system's socket tables (TCP/UDP port → process id) and
//! process names; packets are matched by their local port.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// (IP protocol, local port) → program name.
type Table = HashMap<(u8, u16), Arc<str>>;

pub struct ProcessMap {
    table: Arc<RwLock<Table>>,
    stop: Arc<AtomicBool>,
}

impl ProcessMap {
    /// Start polling in the background.
    pub fn start() -> Self {
        let table: Arc<RwLock<Table>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (t, s) = (table.clone(), stop.clone());
        std::thread::Builder::new()
            .name("process-map".into())
            .spawn(move || {
                let mut names: HashMap<u32, Arc<str>> = HashMap::new();
                while !s.load(Ordering::Relaxed) {
                    let sockets = sockets();
                    let mut fresh: Vec<((u8, u16), Arc<str>)> = Vec::with_capacity(sockets.len());
                    for (proto, port, pid) in sockets {
                        let name = match names.get(&pid) {
                            Some(n) => n.clone(),
                            None => {
                                let n: Arc<str> = process_name(pid).unwrap_or_else(|| format!("pid {pid}")).into();
                                names.insert(pid, n.clone());
                                n
                            }
                        };
                        fresh.push(((proto, port), name));
                    }
                    if let Ok(mut map) = t.write() {
                        // Entries are kept after a socket closes, so late packets still match.
                        map.extend(fresh);
                    }
                    if names.len() > 20_000 {
                        names.clear();
                    }
                    std::thread::sleep(Duration::from_millis(if cfg!(windows) { 250 } else { 1000 }));
                }
            })
            .ok();
        ProcessMap { table, stop }
    }

    /// The program behind a packet: its source port, else its destination port.
    pub fn lookup(&self, proto: u8, src_port: Option<u16>, dst_port: Option<u16>) -> Option<Arc<str>> {
        let map = self.table.read().ok()?;
        [src_port, dst_port].into_iter().flatten().find_map(|p| map.get(&(proto, p)).cloned())
    }
}

impl Drop for ProcessMap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

// ───────────────────────────── Windows ─────────────────────────────

#[cfg(windows)]
fn sockets() -> Vec<(u8, u16, u32)> {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(table: *mut c_void, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32;
        fn GetExtendedUdpTable(table: *mut c_void, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32;
    }
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;

    // Calls the API with a growing buffer; returns the raw table bytes.
    fn fetch(tcp: bool, af: u32) -> Option<Vec<u8>> {
        let mut size: u32 = 64 * 1024;
        for _ in 0..4 {
            // u32-aligned buffer, as the tables require.
            let mut buf = vec![0u32; size as usize / 4 + 1];
            let mut sz = (buf.len() * 4) as u32;
            // SAFETY: `buf` is writable for `sz` bytes; the API writes at most that many.
            let r = unsafe {
                if tcp {
                    GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut sz, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
                } else {
                    GetExtendedUdpTable(buf.as_mut_ptr().cast(), &mut sz, 0, af, UDP_TABLE_OWNER_PID, 0)
                }
            };
            match r {
                0 => return Some(buf.iter().flat_map(|w| w.to_ne_bytes()).take(sz as usize).collect()),
                122 => size = sz + 4096, // ERROR_INSUFFICIENT_BUFFER
                _ => return None,
            }
        }
        None
    }

    let u32_at = |b: &[u8], o: usize| -> u32 { b.get(o..o + 4).map_or(0, |x| u32::from_ne_bytes([x[0], x[1], x[2], x[3]])) };
    // The port is stored in network byte order in the low 16 bits.
    let port = |v: u32| u16::from_be((v & 0xffff) as u16);
    let mut out = Vec::new();
    // (tcp, af, row size, local port offset, pid offset)
    for (tcp, af, row, port_off, pid_off) in
        [(true, AF_INET, 24, 8, 20), (true, AF_INET6, 56, 20, 52), (false, AF_INET, 12, 4, 8), (false, AF_INET6, 28, 20, 24)]
    {
        let Some(b) = fetch(tcp, af) else { continue };
        let n = u32_at(&b, 0) as usize;
        for i in 0..n {
            let base = 4 + i * row;
            if base + row > b.len() {
                break;
            }
            out.push((if tcp { 6 } else { 17 }, port(u32_at(&b, base + port_off)), u32_at(&b, base + pid_off)));
        }
    }
    out
}

#[cfg(windows)]
fn process_name(pid: u32) -> Option<String> {
    use std::ffi::c_void;
    match pid {
        0 => return Some("System Idle".into()),
        4 => return Some("System".into()),
        _ => {}
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(process: *mut c_void, flags: u32, name: *mut u16, size: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    // SAFETY: plain handle calls; the buffer is valid for `len` UTF-16 units and the handle is closed.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        Some(path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string())
    }
}

// ───────────────────────────── Linux ─────────────────────────────

/// Local ports and socket inodes from a /proc/net/{tcp,udp}[6] file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net(text: &str) -> Vec<(u16, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            let port = u16::from_str_radix(cols.get(1)?.rsplit(':').next()?, 16).ok()?;
            let inode = cols.get(9)?.parse().ok()?;
            Some((port, inode))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn sockets() -> Vec<(u8, u16, u32)> {
    let mut by_inode: HashMap<u64, (u8, u16)> = HashMap::new();
    for (file, proto) in [("tcp", 6u8), ("tcp6", 6), ("udp", 17), ("udp6", 17)] {
        if let Ok(t) = std::fs::read_to_string(format!("/proc/net/{file}")) {
            for (port, inode) in parse_proc_net(&t) {
                if inode != 0 {
                    by_inode.insert(inode, (proto, port));
                }
            }
        }
    }
    let mut out = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return out };
    for p in procs.flatten() {
        let Ok(pid) = p.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else { continue };
            let link = link.to_string_lossy();
            if let Some(inode) = link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok()) {
                if let Some(&(proto, port)) = by_inode.get(&inode) {
                    out.push((proto, port, pid));
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn process_name(pid: u32) -> Option<String> {
    Some(std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim().to_string())
}

// ───────────────────────────── elsewhere ─────────────────────────────

#[cfg(not(any(windows, target_os = "linux")))]
fn sockets() -> Vec<(u8, u16, u32)> {
    Vec::new()
}

#[cfg(not(any(windows, target_os = "linux")))]
fn process_name(_pid: u32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_lines() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23456 1 0000000000000000 100 0 0 10 0\n";
        assert_eq!(parse_proc_net(t), vec![(0x277, 23456)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finds_own_socket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mine = sockets().into_iter().find(|(p, prt, _)| *p == 6 && *prt == port);
        assert_eq!(mine.map(|m| m.2), Some(std::process::id()));
        assert!(process_name(std::process::id()).is_some());
    }
}
