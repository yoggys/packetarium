//! Local-network protocols: DHCP, NTP, SSDP (UPnP discovery), NetBIOS name
//! service, and extra ICMP details.

use std::net::Ipv4Addr;

/// A decoded protocol header for the packet details pane.
#[derive(Clone, Debug, Default)]
pub struct Decoded {
    /// Short protocol name for filters, e.g. "dhcp".
    pub proto: &'static str,
    pub layer: &'static str,
    pub info: String,
    pub fields: Vec<(String, String)>,
}

impl Decoded {
    fn add(&mut self, k: impl Into<String>, v: impl ToString) {
        self.fields.push((k.into(), v.to_string()));
    }

    pub fn describe(&self) -> String {
        let w = self.fields.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0);
        self.fields.iter().map(|(k, v)| format!("{k:<w$}  {v}")).collect::<Vec<_>>().join("\n")
    }
}

fn ip4(b: &[u8]) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::new(*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?))
}

fn mac(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(o)?, *b.get(o + 1)?]))
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

// ───────────────────────────── DHCP ─────────────────────────────

fn dhcp_type(t: u8) -> &'static str {
    match t {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        _ => "message",
    }
}

fn secs(v: u32) -> String {
    match v {
        0xffff_ffff => "infinite".into(),
        v if v >= 86_400 => format!("{v} s ({:.1} days)", v as f64 / 86_400.0),
        v if v >= 3600 => format!("{v} s ({:.1} h)", v as f64 / 3600.0),
        v => format!("{v} s"),
    }
}

/// DHCP / BOOTP (UDP 67/68).
pub fn dhcp(b: &[u8]) -> Option<Decoded> {
    if b.len() < 240 || b.get(236..240)? != [99, 130, 83, 99] || !matches!(b[0], 1 | 2) {
        return None;
    }
    let mut d = Decoded { proto: "dhcp", layer: "Dynamic Host Configuration Protocol", ..Default::default() };
    let hlen = (b[2] as usize).min(16);
    let client_mac = mac(&b[28..28 + hlen]);
    d.add("Transaction ID", format!("0x{:08x}", be32(b, 4)?));
    d.add("Client hardware address", &client_mac);
    for (name, off) in [("Client IP", 12), ("Your (offered) IP", 16), ("Server IP", 20), ("Relay agent IP", 24)] {
        let a = ip4(&b[off..])?;
        if !a.is_unspecified() {
            d.add(name, a);
        }
    }
    let mut msg_type = None;
    let mut host = None;
    let mut requested = None;
    let mut p = 240;
    while p < b.len() {
        let code = b[p];
        if code == 0 {
            p += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        let len = *b.get(p + 1)? as usize;
        let v = b.get(p + 2..p + 2 + len)?;
        let list = |v: &[u8]| v.chunks(4).filter_map(ip4).map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
        match code {
            53 if len == 1 => {
                msg_type = Some(v[0]);
                d.add("Message type", dhcp_type(v[0]));
            }
            1 => d.add("Subnet mask", list(v)),
            3 => d.add("Router", list(v)),
            6 => d.add("DNS servers", list(v)),
            12 => {
                let h = String::from_utf8_lossy(v).to_string();
                d.add("Host name", &h);
                host = Some(h);
            }
            15 => d.add("Domain name", String::from_utf8_lossy(v)),
            42 => d.add("NTP servers", list(v)),
            50 => {
                requested = ip4(v);
                d.add("Requested IP", list(v));
            }
            51 => d.add("Lease time", secs(be32(v, 0).unwrap_or(0))),
            54 => d.add("DHCP server", list(v)),
            55 => d.add("Parameters requested", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")),
            58 => d.add("Renewal time", secs(be32(v, 0).unwrap_or(0))),
            59 => d.add("Rebinding time", secs(be32(v, 0).unwrap_or(0))),
            60 => d.add("Vendor class", String::from_utf8_lossy(v)),
            61 if len >= 2 => d.add("Client identifier", mac(&v[1..])),
            81 if len >= 3 => d.add("Client FQDN", String::from_utf8_lossy(&v[3..])),
            _ => d.add(format!("Option {code}"), format!("{len} bytes")),
        }
        p += 2 + len;
    }
    let t = msg_type.map(dhcp_type).unwrap_or(if b[0] == 1 { "request" } else { "reply" });
    d.info = format!("DHCP {t}");
    let yiaddr = ip4(&b[16..]).filter(|a| !a.is_unspecified());
    if let Some(ip) = yiaddr.or(requested) {
        d.info.push_str(&format!(" {ip}"));
    }
    d.info.push_str(&format!(" for {client_mac}"));
    if let Some(h) = host {
        d.info.push_str(&format!(" ({h})"));
    }
    Some(d)
}

// ───────────────────────────── NTP ─────────────────────────────

fn ntp_time(b: &[u8], o: usize) -> Option<String> {
    let s = be32(b, o)? as u64;
    let f = be32(b, o + 4)? as u64;
    if s == 0 && f == 0 {
        return Some("0".into());
    }
    let unix = s as f64 - 2_208_988_800.0 + f as f64 / 4_294_967_296.0;
    Some(super::fmt_utc(unix))
}

/// NTP (UDP 123).
pub fn ntp(b: &[u8]) -> Option<Decoded> {
    if b.len() < 48 {
        return None;
    }
    let li = b[0] >> 6;
    let vn = (b[0] >> 3) & 7;
    let mode = b[0] & 7;
    if !(1..=4).contains(&vn) || mode == 0 {
        return None;
    }
    let mode_name = match mode {
        1 => "symmetric active",
        2 => "symmetric passive",
        3 => "client",
        4 => "server",
        5 => "broadcast",
        6 => "control",
        _ => "private",
    };
    let mut d = Decoded { proto: "ntp", layer: "Network Time Protocol", ..Default::default() };
    d.info = format!("NTPv{vn} {mode_name}");
    d.add("Version", vn);
    d.add("Mode", mode_name);
    d.add(
        "Leap indicator",
        match li {
            0 => "none",
            1 => "last minute has 61 s",
            2 => "last minute has 59 s",
            _ => "clock not synchronised",
        },
    );
    let stratum = b[1];
    d.add(
        "Stratum",
        match stratum {
            0 => "0 (unspecified)".to_string(),
            1 => "1 (primary reference)".to_string(),
            s => s.to_string(),
        },
    );
    if mode == 4 {
        d.info.push_str(&format!(", stratum {stratum}"));
    }
    d.add("Poll interval", format!("{} s", 1u64 << (b[2] as i8).clamp(0, 17)));
    d.add("Precision", format!("2^{} s", b[3] as i8));
    let rid = &b[12..16];
    d.add(
        "Reference ID",
        if stratum <= 1 && rid.iter().all(|c| c.is_ascii_graphic() || *c == 0) {
            String::from_utf8_lossy(rid).trim_end_matches('\0').to_string()
        } else {
            ip4(rid)?.to_string()
        },
    );
    for (name, off) in [("Reference time", 16), ("Origin time", 24), ("Receive time", 32), ("Transmit time", 40)] {
        d.add(name, ntp_time(b, off)?);
    }
    Some(d)
}

// ───────────────────────────── SSDP ─────────────────────────────

/// SSDP / UPnP discovery (UDP 1900): HTTP-like text messages.
pub fn ssdp(b: &[u8]) -> Option<Decoded> {
    let text = std::str::from_utf8(b).ok()?;
    let mut lines = text.lines();
    let first = lines.next()?.trim();
    let kind = if first.starts_with("M-SEARCH") {
        "search"
    } else if first.starts_with("NOTIFY") {
        "notify"
    } else if first.starts_with("HTTP/1.1 200") {
        "response"
    } else {
        return None;
    };
    let mut d = Decoded { proto: "ssdp", layer: "Simple Service Discovery Protocol", ..Default::default() };
    d.add("Start line", first);
    let mut target = String::new();
    let mut nts = String::new();
    let mut server = String::new();
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match k.to_ascii_uppercase().as_str() {
            "ST" | "NT" => target = v.to_string(),
            "NTS" => nts = v.to_string(),
            "SERVER" | "USER-AGENT" => server = v.to_string(),
            _ => {}
        }
        d.add(k, v);
    }
    d.info = match kind {
        "search" => format!("SSDP search for {target}"),
        "notify" => format!("SSDP {} {target}", nts.trim_start_matches("ssdp:")),
        _ => format!("SSDP response {target}"),
    };
    if !server.is_empty() {
        d.info.push_str(&format!(" ({server})"));
    }
    Some(d)
}

// ───────────────────────────── NetBIOS ─────────────────────────────

/// Decode a first-level-encoded NetBIOS name (32 letters A–P): (name, suffix).
pub fn netbios_name(enc: &[u8]) -> Option<(String, u8)> {
    if enc.len() != 32 || !enc.iter().all(|c| (b'A'..=b'P').contains(c)) {
        return None;
    }
    let raw: Vec<u8> = enc.chunks(2).map(|p| ((p[0] - b'A') << 4) | (p[1] - b'A')).collect();
    let name = String::from_utf8_lossy(&raw[..15]).trim_end().to_string();
    Some((name, raw[15]))
}

fn suffix_name(s: u8) -> &'static str {
    match s {
        0x00 => "workstation",
        0x03 => "messenger",
        0x1b => "domain master browser",
        0x1c => "domain controllers",
        0x1d => "master browser",
        0x1e => "browser election",
        0x20 => "file server",
        _ => "service",
    }
}

/// NetBIOS name service (UDP 137).
pub fn netbios_ns(b: &[u8]) -> Option<Decoded> {
    if b.len() < 12 + 34 {
        return None;
    }
    let flags = be16(b, 2)?;
    let (qd, an) = (be16(b, 4)?, be16(b, 6)?);
    if (qd == 0 && an == 0) || b[12] != 32 {
        return None;
    }
    let (name, suffix) = netbios_name(&b[13..45])?;
    let response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    let op = match opcode {
        0 => "query",
        5 => "registration",
        6 => "release",
        7 => "WACK",
        8 => "refresh",
        _ => "operation",
    };
    let mut d = Decoded { proto: "nbns", layer: "NetBIOS Name Service", ..Default::default() };
    d.add("Transaction ID", format!("0x{:04x}", be16(b, 0)?));
    d.add("Operation", format!("{op}{}", if response { " response" } else { "" }));
    d.add("Name", format!("{name}<{suffix:02x}> ({})", suffix_name(suffix)));
    d.info = format!("NBNS {op}{} {name}<{suffix:02x}>", if response { " response" } else { "" });
    // An answer's address: after name (34) + type/class (4) + ttl (4) + rdlength (2) + flags (2).
    if response && an > 0 {
        if let Some(addr) = b.get(12 + 34 + 12..12 + 34 + 16).and_then(ip4) {
            d.add("Address", addr);
            d.info.push_str(&format!(" = {addr}"));
        }
    }
    Some(d)
}

// ───────────────────────────── ICMP ─────────────────────────────

/// Extra ICMP / ICMPv6 details: echo id / sequence, the packet an error refers
/// to, neighbour discovery targets. Returns (info suffix, fields).
pub fn icmp_details(v6: bool, ty: u8, code: u8, msg: &[u8]) -> (String, Vec<(String, String)>) {
    let mut f: Vec<(String, String)> = Vec::new();
    let mut info = String::new();
    let echo = if v6 { matches!(ty, 128 | 129) } else { matches!(ty, 0 | 8) };
    if echo {
        if let (Some(id), Some(seq)) = (be16(msg, 4), be16(msg, 6)) {
            f.push(("Identifier".into(), format!("{id} (0x{id:04x})")));
            f.push(("Sequence".into(), seq.to_string()));
            f.push(("Data".into(), format!("{} bytes", msg.len().saturating_sub(8))));
            info = format!(" id={id} seq={seq}");
        }
        return (info, f);
    }
    let unreachable = if v6 { ty == 1 } else { ty == 3 };
    if unreachable {
        let reason = match (v6, code) {
            (false, 0) => "network unreachable",
            (false, 1) => "host unreachable",
            (false, 2) => "protocol unreachable",
            (false, 3) => "port unreachable",
            (false, 4) => "fragmentation needed",
            (false, 13) => "administratively prohibited",
            (true, 0) => "no route",
            (true, 1) => "administratively prohibited",
            (true, 3) => "address unreachable",
            (true, 4) => "port unreachable",
            _ => "unreachable",
        };
        f.push(("Reason".into(), reason.into()));
        info = format!(": {reason}");
        if !v6 && code == 4 {
            if let Some(mtu) = be16(msg, 6) {
                f.push(("Next-hop MTU".into(), mtu.to_string()));
            }
        }
    }
    if v6 && ty == 2 {
        if let Some(mtu) = be32(msg, 4) {
            f.push(("MTU".into(), mtu.to_string()));
            info = format!(", MTU {mtu}");
        }
    }
    // Errors quote the start of the packet that caused them.
    let is_error = if v6 { ty < 128 } else { matches!(ty, 3 | 4 | 5 | 11 | 12) };
    if is_error {
        let inner = &msg.get(8..).unwrap_or(&[]);
        let quoted = if !v6 && inner.len() >= 20 && inner[0] >> 4 == 4 {
            let ihl = (inner[0] & 0x0f) as usize * 4;
            let proto = inner[9];
            let (src, dst) = (ip4(&inner[12..]), ip4(&inner[16..]));
            let ports = (be16(inner, ihl), be16(inner, ihl + 2));
            match (src, dst, ports) {
                (Some(s), Some(d), (Some(sp), Some(dp))) if matches!(proto, 6 | 17) => {
                    Some(format!("{} {s}:{sp} → {d}:{dp}", if proto == 6 { "TCP" } else { "UDP" }))
                }
                (Some(s), Some(d), _) => Some(format!("protocol {proto} {s} → {d}")),
                _ => None,
            }
        } else if v6 && inner.len() >= 40 && inner[0] >> 4 == 6 {
            let addr = |o: usize| -> Option<std::net::Ipv6Addr> {
                Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(inner.get(o..o + 16)?).ok()?))
            };
            let next = inner[6];
            match (addr(8), addr(24), be16(inner, 40), be16(inner, 42)) {
                (Some(s), Some(d), Some(sp), Some(dp)) if matches!(next, 6 | 17) => {
                    Some(format!("{} [{s}]:{sp} → [{d}]:{dp}", if next == 6 { "TCP" } else { "UDP" }))
                }
                (Some(s), Some(d), _, _) => Some(format!("{s} → {d}")),
                _ => None,
            }
        } else {
            None
        };
        if let Some(q) = quoted {
            f.push(("About packet".into(), q.clone()));
            info.push_str(&format!(" (for {q})"));
        }
    }
    if v6 && matches!(ty, 135 | 136) {
        if let Some(t) = msg.get(8..24).and_then(|b| <[u8; 16]>::try_from(b).ok()) {
            let target = std::net::Ipv6Addr::from(t);
            f.push(("Target".into(), target.to_string()));
            info = format!(" {target}");
        }
    }
    (info, f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_offer() {
        let mut b = vec![0u8; 240];
        b[0] = 2;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        b[16..20].copy_from_slice(&[192, 168, 1, 50]);
        b[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22]);
        b[236..240].copy_from_slice(&[99, 130, 83, 99]);
        b.extend_from_slice(&[53, 1, 2, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 51, 4, 0, 1, 81, 128, 255]);
        let d = dhcp(&b).unwrap();
        assert_eq!(d.info, "DHCP Offer 192.168.1.50 for aa:bb:cc:00:11:22");
        assert!(d.describe().contains("Lease time"));
        assert!(d.describe().contains("1.0 days"));
    }

    #[test]
    fn ntp_server() {
        let mut b = vec![0u8; 48];
        b[0] = 0x24; // LI 0, v4, mode 4
        b[1] = 2;
        b[12..16].copy_from_slice(&[10, 0, 0, 1]);
        // 2026-01-01 00:00:00 UTC = 1767225600 + 2208988800
        b[40..44].copy_from_slice(&(3_976_214_400u32).to_be_bytes());
        let d = ntp(&b).unwrap();
        assert_eq!(d.info, "NTPv4 server, stratum 2");
        assert!(d.describe().contains("Transmit time   2026-01-01 00:00:00.000000 UTC"), "{}", d.describe());
    }

    #[test]
    fn ssdp_search() {
        let d = ssdp(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n").unwrap();
        assert_eq!(d.info, "SSDP search for urn:dial-multiscreen-org:service:dial:1");
    }

    #[test]
    fn netbios() {
        // "FRED" padded, suffix 0x20
        let mut name = b"FRED".to_vec();
        name.resize(15, b' ');
        name.push(0x20);
        let enc: Vec<u8> = name.iter().flat_map(|c| [b'A' + (c >> 4), b'A' + (c & 0xf)]).collect();
        assert_eq!(netbios_name(&enc), Some(("FRED".into(), 0x20)));
        let mut b = vec![0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0, 32];
        b.extend_from_slice(&enc);
        b.extend_from_slice(&[0, 0, 0x20, 0, 1]);
        assert_eq!(netbios_ns(&b).unwrap().info, "NBNS query FRED<20>");
        // Huge record counts (found by fuzzing) used to overflow.
        b[4..8].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        assert!(netbios_ns(&b).is_some());
    }

    #[test]
    fn icmp_unreachable() {
        // type 3 code 3 + quoted IPv4/UDP header
        let mut m = vec![3, 3, 0, 0, 0, 0, 0, 0];
        let mut ip = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        ip.extend_from_slice(&[0xc3, 0x50, 0, 53, 0, 8, 0, 0]);
        m.extend_from_slice(&ip);
        let (info, _) = icmp_details(false, 3, 3, &m);
        assert_eq!(info, ": port unreachable (for UDP 10.0.0.1:50000 → 10.0.0.2:53)");
        let (info, _) = icmp_details(false, 8, 0, &[8, 0, 0, 0, 0, 7, 0, 3, 1, 2]);
        assert_eq!(info, " id=7 seq=3");
    }
}
