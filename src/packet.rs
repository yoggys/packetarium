//! Packet parsing: link layer → network layer → transport layer → application hint.
//!
//! Everything here is pure (no I/O), so it can run on the capture thread and be
//! unit-tested without libpcap.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use crate::decode::{self, dns, http, lan, quic, tls};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Protocol names that count as "application layer" for a packet / stream.
pub const APP_PROTOS: &[&str] = &["http", "tls", "dns", "mdns", "llmnr", "quic", "dhcp", "ntp", "ssdp", "nbns"];

/// TCP analysis words for the display filter, and the note each one matches.
/// "retransmission" also matches fast and spurious retransmissions; "keep_alive"
/// marks a harmless keep-alive and isn't a problem.
pub const TCP_NOTES: &[(&str, &str)] = &[
    ("retransmission", "retransmission"),
    ("fast_retransmission", "fast retransmission"),
    ("spurious_retransmission", "spurious retransmission"),
    ("keep_alive", "keep-alive"),
    ("out_of_order", "out of order"),
    ("duplicate_ack", "duplicate ACK"),
    ("zero_window", "zero window"),
    ("reset", "reset"),
];

/// Every protocol name the display filter understands as a bare word.
pub const KNOWN_PROTOS: &[&str] = &[
    "eth", "vlan", "sll", "arp", "ip", "ipv4", "ipv6", "tcp", "udp", "icmp", "icmpv6", "dns", "mdns", "llmnr", "http", "tls", "quic",
    "dhcp", "ntp", "ssdp", "nbns",
];

/// Protocol stack of a packet, lowest first, e.g. eth, ip, ipv4, tcp, tls.
/// Stored as positions in `KNOWN_PROTOS`, so it takes 8 bytes and no allocation.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Protos {
    ids: [u8; 7],
    len: u8,
}

impl Protos {
    pub fn push(&mut self, name: &'static str) {
        let Some(id) = KNOWN_PROTOS.iter().position(|n| *n == name) else {
            debug_assert!(false, "{name} is missing from KNOWN_PROTOS");
            return;
        };
        if let Some(slot) = self.ids.get_mut(self.len as usize) {
            *slot = id as u8;
            self.len += 1;
        }
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &'static str> + '_ {
        self.ids[..self.len as usize].iter().map(|&i| KNOWN_PROTOS[i as usize])
    }

    pub fn last(&self) -> Option<&'static str> {
        self.iter().next_back()
    }
}

impl fmt::Debug for Protos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpInfo {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

impl TcpInfo {
    pub fn fin(&self) -> bool {
        self.flags & 0x01 != 0
    }
    pub fn syn(&self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn rst(&self) -> bool {
        self.flags & 0x04 != 0
    }
    pub fn ack_flag(&self) -> bool {
        self.flags & 0x10 != 0
    }
}

pub fn tcp_flags_str(flags: u8) -> String {
    const NAMES: [&str; 8] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
    let mut s = String::new();
    for (i, name) in NAMES.iter().enumerate() {
        if flags & (1 << i) != 0 {
            if !s.is_empty() {
                s.push_str(", ");
            }
            s.push_str(name);
        }
    }
    s
}

thread_local! {
    /// Set while `parse_with_layers` runs; otherwise layers aren't built at all.
    static COLLECTING: Cell<bool> = const { Cell::new(false) };
    /// Layers built by the running `parse_with_layers`.
    static LAYERS: RefCell<Vec<Layer>> = const { RefCell::new(Vec::new()) };
}

/// One decoded protocol layer, shown as a collapsible tree in the UI.
#[derive(Clone, Debug, Default)]
pub struct Layer {
    pub name: String,
    pub fields: Vec<(String, String)>,
    /// Bytes of the frame this layer's header (or payload) occupies.
    pub range: Option<Range<usize>>,
    /// Built outside `parse_with_layers`, so it's thrown away: skip its fields.
    skip: bool,
}

impl Layer {
    pub fn new(name: &str) -> Self {
        if !COLLECTING.get() {
            return Layer { skip: true, ..Default::default() };
        }
        Layer { name: name.to_string(), fields: Vec::new(), range: None, skip: false }
    }
    pub fn at(mut self, r: Range<usize>) -> Self {
        self.range = Some(r);
        self
    }
    pub fn add(&mut self, key: impl Into<String>, value: impl ToString) {
        if !self.skip {
            self.fields.push((key.into(), value.to_string()));
        }
    }
    /// False when the layer will be thrown away (see `field!`).
    pub fn keeps(&self) -> bool {
        !self.skip
    }
}

/// Adds a field to a layer, building the key and value only when the layer is
/// kept: a plain `parse` skips formatting the dozens of fields of every packet.
macro_rules! field {
    ($layer:ident, $key:expr, $value:expr $(,)?) => {
        if $layer.keeps() {
            $layer.add($key, $value);
        }
    };
}

#[derive(Clone, Debug, Default)]
pub struct ParsedPacket {
    /// Position in the capture (assigned by the UI when the packet is stored).
    pub index: usize,
    /// Unix timestamp, seconds.
    pub ts: f64,
    /// Length on the wire (may exceed `data.len()` when the snaplen truncated it).
    pub wire_len: u32,
    /// pcap link type of the capture this packet came from.
    pub linktype: i32,
    /// The captured bytes, starting at the link-layer header.
    pub data: Vec<u8>,
    /// Source and destination hardware addresses (Ethernet only), shown when
    /// the packet has no IP addresses.
    pub macs: Option<[[u8; 6]; 2]>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub ip_proto: Option<u8>,
    pub tcp: Option<TcpInfo>,
    /// Transport payload, as a range into `data`.
    pub payload: Range<usize>,
    pub protos: Protos,
    pub info: String,
    /// Hostname ↔ IP pairs learned from this packet (DNS answers, TLS SNI,
    /// HTTP Host). Boxed: most packets have none, and it's handed to the name
    /// table once the packet is stored.
    #[allow(clippy::box_collection, reason = "one pointer instead of an empty Vec keeps every packet smaller")]
    pub learned: Option<Box<Vec<(IpAddr, String)>>>,
    /// Conversation this packet belongs to (assigned by the stream table).
    pub stream_id: Option<usize>,
    /// Program that owns the connection (live capture only).
    pub process: Option<std::sync::Arc<str>>,
    /// TCP analysis note ("retransmission", "reset", …) from the stream table.
    pub tcp_note: Option<&'static str>,
}

impl ParsedPacket {
    fn push_layer(&mut self, layer: Layer) {
        if !layer.skip {
            LAYERS.with_borrow_mut(|v| v.push(layer));
        }
    }

    fn learn(&mut self, ip: IpAddr, name: String) {
        self.learned.get_or_insert_with(Default::default).push((ip, name));
    }

    #[cfg(test)]
    pub fn learned_names(&self) -> &[(IpAddr, String)] {
        self.learned.as_deref().map_or(&[], Vec::as_slice)
    }

    pub fn payload(&self) -> &[u8] {
        self.data.get(self.payload.clone()).unwrap_or(&[])
    }

    /// Highest-level protocol name, for the "Protocol" column.
    pub fn top_proto(&self) -> &'static str {
        self.protos.last().unwrap_or("?")
    }

    pub fn has_proto(&self, name: &str) -> bool {
        self.protos.iter().any(|p| p == name)
    }

    pub fn app_proto(&self) -> Option<&'static str> {
        self.protos.iter().rev().find(|p| APP_PROTOS.contains(p))
    }

    pub fn src_endpoint(&self) -> String {
        match self.src_ip {
            Some(_) => endpoint_label("", self.src_ip, self.src_port),
            None => self.macs.map(|m| mac(&m[0])).unwrap_or_default(),
        }
    }

    pub fn dst_endpoint(&self) -> String {
        match self.dst_ip {
            Some(_) => endpoint_label("", self.dst_ip, self.dst_port),
            None => self.macs.map(|m| mac(&m[1])).unwrap_or_default(),
        }
    }
}

pub fn endpoint_label(fallback: &str, ip: Option<IpAddr>, port: Option<u16>) -> String {
    match (ip, port) {
        (Some(IpAddr::V6(v6)), Some(p)) => format!("[{v6}]:{p}"),
        (Some(ip), Some(p)) => format!("{ip}:{p}"),
        (Some(ip), None) => ip.to_string(),
        _ => fallback.to_string(),
    }
}

pub fn fmt_endpoint(ip: IpAddr, port: u16) -> String {
    endpoint_label("", Some(ip), Some(port))
}

/// Parse one frame and also decode its layers, for the packet being looked at.
/// A plain `parse` skips them: building every field of every packet was most
/// of the time and memory of a big capture.
pub fn parse_with_layers(linktype: i32, ts: f64, wire_len: u32, data: Vec<u8>) -> (ParsedPacket, Vec<Layer>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            COLLECTING.set(false);
            LAYERS.with_borrow_mut(Vec::clear);
        }
    }
    let _reset = Reset;
    LAYERS.with_borrow_mut(Vec::clear);
    COLLECTING.set(true);
    let p = parse(linktype, ts, wire_len, data);
    let layers = LAYERS.take();
    (p, layers)
}

/// The decoded layers of a stored packet, plus what the capture worked out
/// about it (program, TCP analysis).
pub fn layers(p: &ParsedPacket) -> Vec<Layer> {
    let (_, mut layers) = parse_with_layers(p.linktype, p.ts, p.wire_len, p.data.clone());
    if p.process.is_some() || p.tcp_note.is_some() {
        let mut l = Layer { name: "Analysis".into(), ..Default::default() };
        if let Some(n) = &p.process {
            l.add("Program", n.to_string());
        }
        if let Some(n) = p.tcp_note {
            l.add("TCP", n);
        }
        layers.push(l);
    }
    layers
}

/// Parse one captured frame for the packet list (without its decoded layers;
/// see `parse_with_layers`). `linktype` is the pcap DLT value of the capture.
pub fn parse(linktype: i32, ts: f64, wire_len: u32, data: Vec<u8>) -> ParsedPacket {
    let mut p = ParsedPacket { ts, wire_len, linktype, payload: 0..0, ..Default::default() };

    let mut frame = Layer::new("Frame");
    field!(frame, "Arrival time", decode::fmt_utc(ts));
    field!(frame, "Wire length", format!("{wire_len} bytes"));
    field!(frame, "Captured length", format!("{} bytes", data.len()));
    field!(frame, "Link type", linktype_name(linktype));
    p.push_layer(frame);

    if parse_link(&mut p, linktype, &data).is_none() && p.info.is_empty() {
        p.info = "Truncated or malformed packet".into();
    }
    if p.payload.end > data.len() || p.payload.start > p.payload.end {
        p.payload = 0..0;
    }
    p.data = data;
    p
}

fn linktype_name(lt: i32) -> String {
    let name = match lt {
        0 => "NULL (BSD loopback)",
        1 => "Ethernet",
        12 | 14 | 101 => "Raw IP",
        108 => "OpenBSD loopback",
        113 => "Linux cooked (SLL)",
        228 => "Raw IPv4",
        229 => "Raw IPv6",
        276 => "Linux cooked v2 (SLL2)",
        _ => "unknown",
    };
    format!("{name} ({lt})")
}

fn be16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn be32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn mac(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 3);
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 0x0f) as usize] as char);
    }
    s
}

fn parse_link(p: &mut ParsedPacket, lt: i32, d: &[u8]) -> Option<()> {
    match lt {
        1 => ethernet(p, d),
        113 => {
            // Linux cooked capture v1: 16-byte header, protocol in the last two bytes.
            let et = be16(d, 14)?;
            let mut l = Layer::new("Linux cooked capture");
            field!(l, "Packet type", be16(d, 0)?);
            field!(l, "Protocol", ethertype_name(et));
            p.push_layer(l.at(0..16));
            p.protos.push("sll");
            network(p, et, d, 16)
        }
        276 => {
            // SLL2: 20-byte header, protocol first.
            let et = be16(d, 0)?;
            let mut l = Layer::new("Linux cooked capture v2");
            field!(l, "Protocol", ethertype_name(et));
            field!(l, "Interface index", be32(d, 4)?);
            p.push_layer(l.at(0..20));
            p.protos.push("sll");
            network(p, et, d, 20)
        }
        0 | 108 => {
            // 4-byte address family. NULL is host byte order, LOOP is network order.
            let b = d.get(0..4)?;
            let le = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let be = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            let fam = if le < 256 { le } else { be };
            let mut l = Layer::new("Loopback");
            field!(l, "Address family", fam);
            p.push_layer(l.at(0..4));
            match fam {
                2 => ipv4(p, d, 4),
                24 | 28 | 30 => ipv6(p, d, 4),
                _ => {
                    p.info = format!("Loopback family {fam}");
                    Some(())
                }
            }
        }
        12 | 14 | 101 => raw_ip(p, d, 0),
        228 => ipv4(p, d, 0),
        229 => ipv6(p, d, 0),
        _ => {
            p.info = format!("Unsupported link type {lt}");
            Some(())
        }
    }
}

fn ethertype_name(et: u16) -> String {
    let n = match et {
        0x0800 => "IPv4",
        0x86dd => "IPv6",
        0x0806 => "ARP",
        0x8100 => "802.1Q VLAN",
        0x88a8 => "802.1ad QinQ",
        0x88cc => "LLDP",
        0x888e => "EAPOL",
        _ => "",
    };
    if n.is_empty() {
        format!("0x{et:04x}")
    } else {
        format!("{n} (0x{et:04x})")
    }
}

fn ethernet(p: &mut ParsedPacket, d: &[u8]) -> Option<()> {
    let h = d.get(0..14)?;
    let mut l = Layer::new("Ethernet II");
    field!(l, "Destination", mac(&h[0..6]));
    field!(l, "Source", mac(&h[6..12]));
    let (mut src, mut dst) = ([0u8; 6], [0u8; 6]);
    src.copy_from_slice(&h[6..12]);
    dst.copy_from_slice(&h[0..6]);
    p.macs = Some([src, dst]);
    p.protos.push("eth");
    let mut et = be16(d, 12)?;
    let mut off = 14;
    while matches!(et, 0x8100 | 0x88a8 | 0x9100) {
        let tci = be16(d, off)?;
        field!(l, "VLAN ID", tci & 0x0fff);
        et = be16(d, off + 2)?;
        off += 4;
        if !p.has_proto("vlan") {
            p.protos.push("vlan");
        }
    }
    field!(l, "Type", ethertype_name(et));
    p.push_layer(l.at(0..off));
    network(p, et, d, off)
}

fn network(p: &mut ParsedPacket, et: u16, d: &[u8], off: usize) -> Option<()> {
    match et {
        0x0800 => ipv4(p, d, off),
        0x86dd => ipv6(p, d, off),
        0x0806 => arp(p, d, off),
        _ => {
            p.info = format!("Ethertype {}", ethertype_name(et));
            p.payload = off.min(d.len())..d.len();
            Some(())
        }
    }
}

fn raw_ip(p: &mut ParsedPacket, d: &[u8], off: usize) -> Option<()> {
    match d.get(off)? >> 4 {
        4 => ipv4(p, d, off),
        6 => ipv6(p, d, off),
        v => {
            p.info = format!("Unknown IP version {v}");
            Some(())
        }
    }
}

fn ipv4(p: &mut ParsedPacket, d: &[u8], off: usize) -> Option<()> {
    let h = d.get(off..off + 20)?;
    let ihl = (h[0] & 0x0f) as usize * 4;
    if h[0] >> 4 != 4 || ihl < 20 {
        return None;
    }
    let total = be16(d, off + 2)? as usize;
    let id = be16(d, off + 4)?;
    let ff = be16(d, off + 6)?;
    let frag_off = (ff & 0x1fff) as usize * 8;
    let more_frags = ff & 0x2000 != 0;
    let ttl = h[8];
    let proto = h[9];
    let src = Ipv4Addr::new(h[12], h[13], h[14], h[15]);
    let dst = Ipv4Addr::new(h[16], h[17], h[18], h[19]);
    // total == 0 happens with TCP segmentation offload; fall back to captured length.
    let end = if total >= ihl { (off + total).min(d.len()) } else { d.len() };

    let mut l = Layer::new("Internet Protocol Version 4");
    field!(l, "Source", src);
    field!(l, "Destination", dst);
    field!(l, "Total length", total);
    field!(l, "Identification", format!("0x{id:04x}"));
    field!(l, "Flags", format!("{}{}", if ff & 0x4000 != 0 { "DF " } else { "" }, if more_frags { "MF" } else { "" }).trim().to_string());
    field!(l, "Fragment offset", frag_off);
    field!(l, "TTL", ttl);
    field!(l, "Protocol", ip_proto_name(proto));
    field!(l, "Header length", format!("{ihl} bytes"));
    p.push_layer(l.at(off..(off + ihl).min(d.len())));

    p.protos.push("ip");
    p.protos.push("ipv4");
    set_ips(p, IpAddr::V4(src), IpAddr::V4(dst), proto);

    if frag_off != 0 {
        p.info = format!("Fragmented IPv4 packet (offset {frag_off}, id 0x{id:04x})");
        p.payload = (off + ihl).min(end)..end;
        return Some(());
    }
    transport(p, proto, d, off + ihl, end)
}

fn ipv6(p: &mut ParsedPacket, d: &[u8], off: usize) -> Option<()> {
    let h = d.get(off..off + 40)?;
    let plen = be16(d, off + 4)? as usize;
    let mut nh = h[6];
    let hop = h[7];
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&h[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&h[24..40]).ok()?);
    let end = if plen == 0 { d.len() } else { (off + 40 + plen).min(d.len()) };

    let mut l = Layer::new("Internet Protocol Version 6");
    field!(l, "Source", src);
    field!(l, "Destination", dst);
    field!(l, "Payload length", plen);
    field!(l, "Hop limit", hop);

    let mut cur = off + 40;
    loop {
        match nh {
            0 | 43 | 60 => {
                let next = *d.get(cur)?;
                let len = (*d.get(cur + 1)? as usize + 1) * 8;
                field!(l, "Extension header", nh);
                nh = next;
                cur += len;
            }
            44 => {
                let next = *d.get(cur)?;
                let fo = be16(d, cur + 2)? >> 3;
                nh = next;
                cur += 8;
                if fo != 0 {
                    field!(l, "Next header", ip_proto_name(nh));
                    p.push_layer(l.at(off..cur.min(d.len())));
                    p.protos.push("ip");
                    p.protos.push("ipv6");
                    set_ips(p, IpAddr::V6(src), IpAddr::V6(dst), nh);
                    p.info = format!("Fragmented IPv6 packet (offset {})", fo as usize * 8);
                    p.payload = cur.min(end)..end;
                    return Some(());
                }
            }
            51 => {
                let next = *d.get(cur)?;
                let len = (*d.get(cur + 1)? as usize + 2) * 4;
                nh = next;
                cur += len;
            }
            _ => break,
        }
    }
    field!(l, "Next header", ip_proto_name(nh));
    p.push_layer(l.at(off..cur.min(d.len())));
    p.protos.push("ip");
    p.protos.push("ipv6");
    set_ips(p, IpAddr::V6(src), IpAddr::V6(dst), nh);
    transport(p, nh, d, cur, end)
}

fn set_ips(p: &mut ParsedPacket, src: IpAddr, dst: IpAddr, proto: u8) {
    p.src_ip = Some(src);
    p.dst_ip = Some(dst);
    p.ip_proto = Some(proto);
}

fn arp(p: &mut ParsedPacket, d: &[u8], off: usize) -> Option<()> {
    p.protos.push("arp");
    let htype = be16(d, off)?;
    let ptype = be16(d, off + 2)?;
    let op = be16(d, off + 6)?;
    let mut l = Layer::new("Address Resolution Protocol");
    field!(
        l,
        "Operation",
        if op == 1 {
            "request (1)".to_string()
        } else if op == 2 {
            "reply (2)".to_string()
        } else {
            op.to_string()
        },
    );
    if htype == 1 && ptype == 0x0800 && d.get(off + 4) == Some(&6) && d.get(off + 5) == Some(&4) {
        let b = d.get(off + 8..off + 28)?;
        let sha = mac(&b[0..6]);
        let spa = Ipv4Addr::new(b[6], b[7], b[8], b[9]);
        let tha = mac(&b[10..16]);
        let tpa = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
        field!(l, "Sender MAC", &sha);
        field!(l, "Sender IP", spa);
        field!(l, "Target MAC", tha);
        field!(l, "Target IP", tpa);
        p.src_ip = Some(IpAddr::V4(spa));
        p.dst_ip = Some(IpAddr::V4(tpa));
        p.info = match op {
            1 => format!("Who has {tpa}? Tell {spa}"),
            2 => format!("{spa} is at {sha}"),
            _ => format!("ARP op {op}"),
        };
    } else {
        p.info = format!("ARP op {op}");
    }
    p.push_layer(l.at(off..(off + 28).min(d.len())));
    Some(())
}

pub fn ip_proto_name(proto: u8) -> String {
    let n = match proto {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6-in-IPv4",
        47 => "GRE",
        50 => "ESP",
        58 => "ICMPv6",
        132 => "SCTP",
        _ => "",
    };
    if n.is_empty() {
        proto.to_string()
    } else {
        format!("{n} ({proto})")
    }
}

fn transport(p: &mut ParsedPacket, proto: u8, d: &[u8], off: usize, end: usize) -> Option<()> {
    if off > end {
        return None;
    }
    match proto {
        IPPROTO_TCP => {
            let h = d.get(off..off + 20)?;
            let sport = be16(d, off)?;
            let dport = be16(d, off + 2)?;
            let seq = be32(d, off + 4)?;
            let ack = be32(d, off + 8)?;
            let doff = (h[12] >> 4) as usize * 4;
            let flags = h[13];
            let window = be16(d, off + 14)?;
            if doff < 20 {
                return None;
            }
            let start = (off + doff).min(end);
            p.payload = start..end;
            p.src_port = Some(sport);
            p.dst_port = Some(dport);
            let info = TcpInfo { seq, ack, flags, window };
            p.tcp = Some(info);
            p.protos.push("tcp");
            let mut l = Layer::new("Transmission Control Protocol");
            field!(l, "Source port", sport);
            field!(l, "Destination port", dport);
            field!(l, "Sequence number", seq);
            field!(l, "Acknowledgment number", ack);
            field!(l, "Flags", format!("0x{flags:02x} [{}]", tcp_flags_str(flags)));
            field!(l, "Window", window);
            field!(l, "Header length", format!("{doff} bytes"));
            field!(l, "Payload length", format!("{} bytes", end - start));
            p.push_layer(l.at(off..start));
            p.info = format!("{sport} → {dport} [{}] Seq={seq} Ack={ack} Win={window} Len={}", tcp_flags_str(flags), end - start);
        }
        IPPROTO_UDP => {
            d.get(off..off + 8)?;
            let sport = be16(d, off)?;
            let dport = be16(d, off + 2)?;
            let ulen = be16(d, off + 4)? as usize;
            let pend = if ulen >= 8 { (off + ulen).min(end) } else { end };
            p.payload = (off + 8).min(pend)..pend;
            p.src_port = Some(sport);
            p.dst_port = Some(dport);
            p.protos.push("udp");
            let mut l = Layer::new("User Datagram Protocol");
            field!(l, "Source port", sport);
            field!(l, "Destination port", dport);
            field!(l, "Length", ulen);
            p.push_layer(l.at(off..(off + 8).min(end)));
            p.info = format!("{sport} → {dport} Len={}", p.payload.len());
        }
        1 | 58 => {
            let ty = *d.get(off)?;
            let code = *d.get(off + 1)?;
            let v6 = proto == 58;
            p.protos.push(if v6 { "icmpv6" } else { "icmp" });
            let name = icmp_name(v6, ty);
            let mut l = Layer::new(if v6 { "ICMPv6" } else { "ICMP" });
            field!(l, "Type", format!("{ty} ({name})"));
            field!(l, "Code", code);
            let (extra, fields) = lan::icmp_details(v6, ty, code, d.get(off..end).unwrap_or(&[]));
            for (k, v) in fields {
                field!(l, k, v);
            }
            p.push_layer(l.at(off..(off + 8).min(end)));
            p.payload = (off + 8).min(end)..end;
            p.info = format!("{name}{extra} (type {ty}, code {code})");
            return Some(());
        }
        _ => {
            p.info = format!("IP protocol {}", ip_proto_name(proto));
            p.payload = off..end;
            return Some(());
        }
    }
    app_detect(p, d);
    Some(())
}

fn icmp_name(v6: bool, ty: u8) -> &'static str {
    match (v6, ty) {
        (false, 0) => "Echo reply",
        (false, 3) => "Destination unreachable",
        (false, 5) => "Redirect",
        (false, 8) => "Echo request",
        (false, 11) => "Time exceeded",
        (true, 1) => "Destination unreachable",
        (true, 2) => "Packet too big",
        (true, 3) => "Time exceeded",
        (true, 128) => "Echo request",
        (true, 129) => "Echo reply",
        (true, 133) => "Router solicitation",
        (true, 134) => "Router advertisement",
        (true, 135) => "Neighbor solicitation",
        (true, 136) => "Neighbor advertisement",
        _ => "Other",
    }
}

/// Recognise the application protocol from ports and payload content.
fn app_detect(p: &mut ParsedPacket, d: &[u8]) {
    let pl = match d.get(p.payload.clone()) {
        Some(pl) if !pl.is_empty() => pl,
        _ => return,
    };
    let sp = p.src_port.unwrap_or(0);
    let dp = p.dst_port.unwrap_or(0);
    let port = |x: u16| sp == x || dp == x;
    let is_tcp = p.ip_proto == Some(IPPROTO_TCP);
    let is_udp = p.ip_proto == Some(IPPROTO_UDP);

    if port(53) || port(5353) || port(5355) {
        let msg = if is_tcp { pl.get(2..).unwrap_or(&[]) } else { pl };
        if let Some(m) = dns::parse(msg) {
            p.protos.push(if port(5353) {
                "mdns"
            } else if port(5355) {
                "llmnr"
            } else {
                "dns"
            });
            p.info = m.summary();
            let mut l = Layer::new("Domain Name System");
            field!(l, "Transaction ID", format!("0x{:04x}", m.id));
            field!(l, "Type", if m.is_response() { "response" } else { "query" });
            for q in &m.questions {
                let qu = if port(5353) && q.qclass & 0x8000 != 0 { " (unicast response requested)" } else { "" };
                field!(l, "Question", format!("{} {}{qu}", q.name, dns::type_name(q.qtype)));
            }
            for a in &m.answers {
                field!(l, "Answer", a.describe());
            }
            p.push_layer(l.at(p.payload.clone()));
            if m.is_response() {
                for (ip, name) in m.address_names() {
                    p.learn(ip, name);
                }
            }
            return;
        }
    }

    if is_udp {
        let lan = if port(67) || port(68) {
            lan::dhcp(pl)
        } else if port(123) {
            lan::ntp(pl)
        } else if port(1900) {
            lan::ssdp(pl)
        } else if port(137) {
            lan::netbios_ns(pl)
        } else {
            None
        };
        if let Some(found) = lan {
            p.protos.push(found.proto);
            p.info = found.info.clone();
            let mut l = Layer::new(found.layer);
            for (k, v) in &found.fields {
                field!(l, k.clone(), v);
            }
            p.push_layer(l.at(p.payload.clone()));
            return;
        }
    }

    if is_tcp && http::looks_like_http(pl) {
        p.protos.push("http");
        let mut l = Layer::new("Hypertext Transfer Protocol");
        if let Some(head) = http::parse_head_lenient(pl) {
            p.info = head.first_line.clone();
            field!(l, "Start line", &head.first_line);
            for (k, v) in &head.headers {
                field!(l, k.clone(), v);
                if k.eq_ignore_ascii_case("host") && !head.first_line.starts_with("HTTP/") {
                    let host = strip_port(v);
                    if host.parse::<IpAddr>().is_err() && !host.is_empty() {
                        if let Some(ip) = p.dst_ip {
                            p.learn(ip, host.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
        p.push_layer(l.at(p.payload.clone()));
        return;
    }

    if is_tcp && tls::looks_like_tls(pl) {
        p.protos.push("tls");
        let records = tls::parse_records(pl);
        p.info = tls::summary(&records);
        let mut l = Layer::new("Transport Layer Security");
        for r in &records {
            field!(l, format!("Record ({})", tls::version_name(r.version)), &r.detail);
            if let Some(sni) = &r.sni {
                field!(l, "Server name (SNI)", sni);
                if let Some(ip) = p.dst_ip {
                    p.learn(ip, sni.to_ascii_lowercase());
                }
            }
            if !r.alpn.is_empty() {
                field!(l, "ALPN", r.alpn.join(", "));
            }
        }
        p.push_layer(l.at(p.payload.clone()));
        return;
    }

    let quic_long =
        pl.len() > 20 && pl[0] & 0xc0 == 0xc0 && matches!(u32::from_be_bytes([pl[1], pl[2], pl[3], pl[4]]), 1 | 0x6b33_43cf | 0xff00_001d);
    if is_udp && (port(443) || quic_long) {
        p.protos.push("quic");
        let mut l = Layer::new("QUIC");
        if pl[0] & 0x80 == 0 {
            p.info = format!("QUIC short header, {} bytes (encrypted)", pl.len());
            field!(l, "Header form", "short (1-RTT, encrypted)");
        } else {
            let pkts = quic::parse_datagram(pl, None);
            let mut kinds: Vec<&str> = pkts.iter().map(|k| k.kind).collect();
            kinds.dedup();
            let mut sni = None;
            let mut crypto = Vec::new();
            for k in &pkts {
                field!(l, format!("{} packet", k.kind), format!("{}, {} bytes", quic::version_name(k.version), k.len));
                field!(l, "DCID / SCID", format!("{} / {}", crate::crypto::hex(&k.dcid), crate::crypto::hex(&k.scid)));
                if let Some(i) = &k.decrypted {
                    field!(l, "Decrypted frames", i.frames.join(", "));
                    crypto.extend(i.crypto.iter().cloned());
                }
            }
            let hs = quic::assemble(&crypto);
            for (t, body, _) in tls::handshake_messages(&hs) {
                if t == 1 {
                    if let Some(ch) = tls::parse_client_hello(body) {
                        if !ch.alpn.is_empty() {
                            field!(l, "ALPN", ch.alpn.join(", "));
                        }
                        sni = ch.sni;
                    }
                }
            }
            p.info = format!("QUIC {}", if kinds.is_empty() { "long header".to_string() } else { kinds.join(" + ") });
            if let Some(name) = sni {
                field!(l, "Server name (SNI)", &name);
                p.info.push_str(&format!(" (SNI {name})"));
                if let Some(ip) = p.dst_ip {
                    p.learn(ip, name.to_ascii_lowercase());
                }
            }
        }
        p.push_layer(l.at(p.payload.clone()));
    }
}

fn strip_port(host: &str) -> &str {
    let h = host.trim();
    if h.starts_with('[') {
        // [v6]:port
        return h.trim_start_matches('[').split(']').next().unwrap_or(h);
    }
    match h.rsplit_once(':') {
        Some((a, b)) if b.chars().all(|c| c.is_ascii_digit()) && !a.contains(':') => a,
        _ => h,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Build an Ethernet + IPv4 + TCP frame.
    pub fn tcp_frame(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
        let total = 20 + 20 + payload.len();
        f.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, 6, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        f.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        f.extend_from_slice(payload);
        f
    }

    pub fn udp_frame(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
        let total = 20 + 8 + payload.len();
        f.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, 17, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        let ulen = (8 + payload.len()) as u16;
        f.extend_from_slice(&ulen.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn parses_http_over_tcp() {
        let f = tcp_frame([10, 0, 0, 2], 51000, [93, 184, 216, 34], 80, 1000, 0x18, b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let p = parse(1, 1.5, f.len() as u32, f);
        assert_eq!(p.src_ip, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(p.dst_port, Some(80));
        assert!(p.has_proto("http"));
        assert_eq!(p.info, "GET /x HTTP/1.1");
        assert_eq!(p.learned_names(), [("93.184.216.34".parse().unwrap(), "example.com".to_string())]);
        assert!(p.payload().starts_with(b"GET"));
    }

    #[test]
    fn summary_matches_full_parse() {
        let f = tcp_frame([10, 0, 0, 2], 51000, [93, 184, 216, 34], 80, 1000, 0x18, b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (full, full_layers) = parse_with_layers(1, 1.5, f.len() as u32, f.clone());
        let mut sum = parse(1, 1.5, f.len() as u32, f);
        assert_eq!((&sum.info, sum.protos, sum.macs), (&full.info, full.protos, full.macs));
        assert_eq!((sum.payload.clone(), sum.learned_names()), (full.payload.clone(), full.learned_names()));
        assert_eq!(sum.protos.iter().collect::<Vec<_>>(), ["eth", "ip", "ipv4", "tcp", "http"]);
        assert_eq!((sum.src_endpoint(), sum.dst_endpoint()), ("10.0.0.2:51000".to_string(), "93.184.216.34:80".to_string()));
        let names = |ls: &[Layer]| ls.iter().map(|l| (l.name.clone(), l.fields.clone(), l.range.clone())).collect::<Vec<_>>();
        assert!(full_layers.len() >= 4);
        assert_eq!(names(&layers(&sum)), names(&full_layers));
        // Collecting stops afterwards: a later plain parse builds no layers.
        parse(1, 1.5, sum.data.len() as u32, sum.data.clone());
        assert!(LAYERS.with_borrow(Vec::is_empty));
        sum.tcp_note = Some("retransmission");
        assert_eq!(layers(&sum).last().map(|l| l.name.as_str()), Some("Analysis"));
    }

    #[test]
    fn ethernet_padding_is_not_payload() {
        let mut f = tcp_frame([1, 1, 1, 1], 1, [2, 2, 2, 2], 2, 0, 0x10, b"");
        f.extend_from_slice(&[0u8; 6]); // ethernet padding
        let p = parse(1, 0.0, f.len() as u32, f);
        assert_eq!(p.payload().len(), 0);
    }

    #[test]
    fn sll2_and_raw() {
        let eth = tcp_frame([1, 1, 1, 1], 1234, [2, 2, 2, 2], 443, 7, 0x02, b"");
        let ip = eth[14..].to_vec();
        let p = parse(101, 0.0, ip.len() as u32, ip.clone());
        assert_eq!(p.tcp.unwrap().seq, 7);
        let mut sll2 = vec![0x08, 0x00, 0, 0, 0, 0, 0, 3, 0, 1, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0];
        sll2.extend_from_slice(&ip);
        let p = parse(276, 0.0, sll2.len() as u32, sll2);
        assert!(p.tcp.unwrap().syn());
    }

    #[test]
    fn quic_initial_sni() {
        let ch = crate::decode::tls::tests::client_hello_record("q.example");
        let pkt = crate::decode::quic::tests::client_initial(&[9; 8], &ch[5..], 0);
        let f = udp_frame([10, 0, 0, 1], 50000, [10, 0, 0, 2], 443, &pkt);
        let p = parse(1, 0.0, f.len() as u32, f);
        assert!(p.has_proto("quic"));
        assert_eq!(p.info, "QUIC Initial (SNI q.example)");
        assert_eq!(p.learned_names().len(), 1);
    }

    #[test]
    fn strip_port_works() {
        assert_eq!(strip_port("example.com:8080"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
        assert_eq!(strip_port("[::1]:80"), "::1");
    }
}
