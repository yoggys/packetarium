//! Display-filter language.
//!
//! ```text
//! host == 10.0.0.5 && port == 443
//! host == example.com            (names learned from DNS / TLS SNI / HTTP Host)
//! src == 192.168.1.0/24 || dst != 10.0.0.1
//! http                            (bare protocol name)
//! tcp.port == 8000-8080
//! payload contains "password"     (case-sensitive)   payload ~ "password" (case-insensitive)
//! payload contains 0x16030100     (hex bytes)
//! host contains cdn               (substring of address or learned name)
//! len > 1000 and not arp
//! stream == 12
//! host 10.0.0.5                   (operator may be omitted: means ==)
//! ```

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use crate::packet::{ParsedPacket, KNOWN_PROTOS, TCP_NOTES};

pub type NameMap = HashMap<IpAddr, BTreeSet<String>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Host,
    Src,
    Dst,
    Port,
    SrcPort,
    DstPort,
    Proto,
    Len,
    Payload,
    Info,
    Stream,
    /// Program owning the connection.
    Process,
    /// TCP analysis note (retransmission, reset, …); "tcp.problem" means any.
    Analysis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    IContains,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Ip(IpAddr),
    Cidr(IpAddr, u8),
    Name(String),
    Num(u64),
    Range(u64, u64),
    Str(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cmp(Field, Op, Value),
}

#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
    /// Hostnames used in host comparisons (the app resolves them in the background).
    pub hostnames: Vec<String>,
    /// Whether the result can change when new names are learned.
    pub uses_names: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Op(Op),
    Word(String),
    Str(String),
}

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '&' => {
                out.push(Tok::And);
                i += if next == Some('&') { 2 } else { 1 };
            }
            '|' => {
                out.push(Tok::Or);
                i += if next == Some('|') { 2 } else { 1 };
            }
            '!' => {
                if next == Some('=') {
                    out.push(Tok::Op(Op::Ne));
                    i += 2;
                } else {
                    out.push(Tok::Not);
                    i += 1;
                }
            }
            '=' => {
                out.push(Tok::Op(Op::Eq));
                i += if next == Some('=') { 2 } else { 1 };
            }
            '<' | '>' => {
                let eq = next == Some('=');
                out.push(Tok::Op(match (c, eq) {
                    ('<', false) => Op::Lt,
                    ('<', true) => Op::Le,
                    ('>', false) => Op::Gt,
                    _ => Op::Ge,
                }));
                i += if eq { 2 } else { 1 };
            }
            '~' => {
                out.push(Tok::Op(Op::IContains));
                i += 1;
            }
            '"' | '\'' => {
                let quote = c;
                let mut s = String::new();
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '\\' {
                        let e = chars.get(i + 1).copied().ok_or("unfinished escape in string")?;
                        s.push(match e {
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            other => other,
                        });
                        i += 2;
                    } else if ch == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        s.push(ch);
                        i += 1;
                    }
                }
                if !closed {
                    return Err("missing closing quote".into());
                }
                out.push(Tok::Str(s));
            }
            _ => {
                let start = i;
                while i < chars.len() && !chars[i].is_whitespace() && !"()!=<>&|~\"'".contains(chars[i]) {
                    i += 1;
                }
                let w: String = chars[start..i].iter().collect();
                out.push(match w.to_ascii_lowercase().as_str() {
                    "and" => Tok::And,
                    "or" => Tok::Or,
                    "not" => Tok::Not,
                    "contains" => Tok::Op(Op::Contains),
                    "icontains" | "matches" => Tok::Op(Op::IContains),
                    "eq" => Tok::Op(Op::Eq),
                    "ne" => Tok::Op(Op::Ne),
                    "gt" => Tok::Op(Op::Gt),
                    "lt" => Tok::Op(Op::Lt),
                    "ge" => Tok::Op(Op::Ge),
                    "le" => Tok::Op(Op::Le),
                    _ => Tok::Word(w),
                });
            }
        }
    }
    Ok(out)
}

/// Returns the field and, for `tcp.port` style names, a protocol to AND with.
fn field_of(w: &str) -> Option<(Field, Option<&'static str>)> {
    let f = match w.to_ascii_lowercase().as_str() {
        "host" | "ip" | "addr" | "ip.addr" | "ipv6.addr" => (Field::Host, None),
        "src" | "ip.src" | "src.host" | "ipv6.src" => (Field::Src, None),
        "dst" | "ip.dst" | "dst.host" | "ipv6.dst" => (Field::Dst, None),
        "port" => (Field::Port, None),
        "tcp.port" => (Field::Port, Some("tcp")),
        "udp.port" => (Field::Port, Some("udp")),
        "sport" | "srcport" | "src.port" => (Field::SrcPort, None),
        "tcp.srcport" => (Field::SrcPort, Some("tcp")),
        "udp.srcport" => (Field::SrcPort, Some("udp")),
        "dport" | "dstport" | "dst.port" => (Field::DstPort, None),
        "tcp.dstport" => (Field::DstPort, Some("tcp")),
        "udp.dstport" => (Field::DstPort, Some("udp")),
        "proto" | "protocol" => (Field::Proto, None),
        "len" | "length" | "frame.len" => (Field::Len, None),
        "payload" | "data" => (Field::Payload, None),
        "info" => (Field::Info, None),
        "stream" | "tcp.stream" | "udp.stream" => (Field::Stream, None),
        "process" | "program" | "app" => (Field::Process, None),
        _ => return None,
    };
    Some(f)
}

/// TCP notes that point at a problem (a keep-alive is normal).
pub fn is_problem(note: &str) -> bool {
    note != "keep-alive"
}

fn port_by_name(w: &str) -> Option<u64> {
    Some(match w.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        "dns" | "domain" => 53,
        "ssh" => 22,
        "ftp" => 21,
        "smtp" => 25,
        "imap" => 143,
        "imaps" => 993,
        "mdns" => 5353,
        "ntp" => 123,
        "ssdp" => 1900,
        _ => return None,
    })
}

fn parse_num(w: &str) -> Option<u64> {
    if let Some(h) = w.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        w.parse().ok()
    }
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    hostnames: Vec<String>,
    uses_names: bool,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut e = self.and()?;
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            let r = self.and()?;
            e = Expr::Or(Box::new(e), Box::new(r));
        }
        Ok(e)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut e = self.not()?;
        loop {
            match self.peek() {
                Some(Tok::And) => {
                    self.pos += 1;
                    let r = self.not()?;
                    e = Expr::And(Box::new(e), Box::new(r));
                }
                // Juxtaposition ("tcp port 80") is treated as AND, BPF-style.
                Some(Tok::Word(_)) | Some(Tok::Not) | Some(Tok::LParen) | Some(Tok::Str(_)) => {
                    let r = self.not()?;
                    e = Expr::And(Box::new(e), Box::new(r));
                }
                _ => break,
            }
        }
        Ok(e)
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.peek() == Some(&Tok::Not) {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::LParen) => {
                let e = self.or()?;
                match self.next() {
                    Some(Tok::RParen) => Ok(e),
                    _ => Err("missing ')'".into()),
                }
            }
            Some(Tok::Str(s)) => Ok(Expr::Cmp(Field::Payload, Op::Contains, Value::Bytes(s.into_bytes()))),
            Some(Tok::Word(w)) => {
                if let Some((field, implied)) = field_of(&w) {
                    let op = match self.peek() {
                        Some(Tok::Op(op)) => {
                            let op = *op;
                            self.pos += 1;
                            op
                        }
                        Some(Tok::Word(_)) | Some(Tok::Str(_)) => Op::Eq,
                        _ => return Err(format!("expected an operator and a value after '{w}'")),
                    };
                    let val = match self.next() {
                        Some(Tok::Word(v)) => (v, false),
                        Some(Tok::Str(v)) => (v, true),
                        _ => return Err(format!("expected a value after '{w}'")),
                    };
                    let cmp = self.comparison(field, op, val.0, val.1)?;
                    Ok(match implied {
                        Some(p) => Expr::And(Box::new(Expr::Cmp(Field::Proto, Op::Eq, Value::Str(p.into()))), Box::new(cmp)),
                        None => cmp,
                    })
                } else {
                    let lw = w.to_ascii_lowercase();
                    if lw == "tcp.problem" || TCP_NOTES.iter().any(|(k, _)| *k == lw) {
                        Ok(Expr::Cmp(Field::Analysis, Op::Eq, Value::Str(lw)))
                    } else if KNOWN_PROTOS.contains(&lw.as_str()) {
                        Ok(Expr::Cmp(Field::Proto, Op::Eq, Value::Str(lw)))
                    } else {
                        Err(format!(
                            "unknown field or protocol '{w}' (fields: host src dst port sport dport proto len payload info stream process)"
                        ))
                    }
                }
            }
            Some(Tok::Op(_)) => Err("expected a field before the operator".into()),
            Some(Tok::RParen) => Err("unexpected ')'".into()),
            Some(Tok::And) | Some(Tok::Or) => Err("expected an expression before and/or".into()),
            Some(Tok::Not) => unreachable!("handled in not()"),
            None => Err("unexpected end of filter".into()),
        }
    }

    fn comparison(&mut self, field: Field, op: Op, v: String, quoted: bool) -> Result<Expr, String> {
        let numeric_op = matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge);
        let text_op = matches!(op, Op::Contains | Op::IContains);
        let value = match field {
            Field::Host | Field::Src | Field::Dst => {
                if numeric_op {
                    return Err("addresses can't be compared with < or >".into());
                }
                if text_op {
                    self.uses_names = true;
                    Value::Str(v.to_ascii_lowercase())
                } else if let Ok(ip) = v.parse::<IpAddr>() {
                    Value::Ip(ip)
                } else if let Some((ip, len)) = v.split_once('/') {
                    let ip: IpAddr = ip.parse().map_err(|_| format!("bad network address '{v}'"))?;
                    let len: u8 = len.parse().map_err(|_| format!("bad prefix length in '{v}'"))?;
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    if len > max {
                        return Err(format!("prefix length /{len} is too long"));
                    }
                    Value::Cidr(ip, len)
                } else {
                    let name = v.trim_end_matches('.').to_ascii_lowercase();
                    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-._*".contains(c)) {
                        return Err(format!("'{v}' is not an IP address, network or hostname"));
                    }
                    let name = name.trim_start_matches("*.").to_string();
                    self.uses_names = true;
                    if name.contains('.') && !self.hostnames.contains(&name) {
                        self.hostnames.push(name.clone());
                    }
                    Value::Name(name)
                }
            }
            Field::Port | Field::SrcPort | Field::DstPort | Field::Len | Field::Stream => {
                if text_op {
                    return Err("'contains' only works on payload, info and host".into());
                }
                if let Some(n) = parse_num(&v) {
                    Value::Num(n)
                } else if let (Some((a, b)), false) = (v.split_once('-'), numeric_op) {
                    let a = parse_num(a).ok_or_else(|| format!("bad range '{v}'"))?;
                    let b = parse_num(b).ok_or_else(|| format!("bad range '{v}'"))?;
                    Value::Range(a.min(b), a.max(b))
                } else if let (Some(n), true) = (port_by_name(&v), matches!(field, Field::Port | Field::SrcPort | Field::DstPort)) {
                    Value::Num(n)
                } else {
                    return Err(format!("'{v}' is not a number"));
                }
            }
            Field::Proto => {
                if numeric_op || text_op {
                    return Err("proto only supports == and !=".into());
                }
                Value::Str(v.to_ascii_lowercase())
            }
            Field::Analysis => {
                return Err("use the words retransmission, fast_retransmission, spurious_retransmission, out_of_order, duplicate_ack, \
                     zero_window, reset, keep_alive or tcp.problem"
                    .into())
            }
            Field::Payload | Field::Info | Field::Process => {
                if numeric_op {
                    return Err("payload, info and process only support ==, != and contains".into());
                }
                match v.strip_prefix("0x") {
                    Some(hex) if !quoted && field == Field::Payload => {
                        if hex.len() % 2 != 0 {
                            return Err("hex bytes need an even number of digits".into());
                        }
                        let bytes: Result<Vec<u8>, _> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect();
                        Value::Bytes(bytes.map_err(|_| format!("bad hex '{v}'"))?)
                    }
                    _ => Value::Bytes(v.into_bytes()),
                }
            }
        };
        Ok(Expr::Cmp(field, op, value))
    }
}

impl Filter {
    /// Parse a filter. An empty string yields Ok(None) (= show everything).
    pub fn parse(s: &str) -> Result<Option<Filter>, String> {
        let toks = lex(s)?;
        if toks.is_empty() {
            return Ok(None);
        }
        let mut p = Parser { toks, pos: 0, hostnames: Vec::new(), uses_names: false };
        let expr = p.or()?;
        if p.pos < p.toks.len() {
            return Err(format!("unexpected {:?}", p.toks[p.pos]));
        }
        Ok(Some(Filter { expr, hostnames: p.hostnames, uses_names: p.uses_names }))
    }

    pub fn matches(&self, p: &ParsedPacket, names: &NameMap) -> bool {
        eval(&self.expr, p, names)
    }
}

/// Turn a filter typed in display-filter syntax into a kernel (BPF) capture
/// filter. Text that isn't display-filter syntax is passed through unchanged,
/// so raw BPF such as `net 10.0.0.0/8` keeps working.
pub fn capture_filter_to_bpf(text: &str) -> Result<String, String> {
    let t = text.trim();
    match Filter::parse(t) {
        Ok(Some(f)) => f.to_bpf(),
        Ok(None) => Ok(String::new()),
        Err(_) => Ok(t.to_string()),
    }
}

impl Filter {
    /// The equivalent BPF expression, or an explanation of what can't be
    /// filtered before capture (payload, info, app protocols, streams).
    pub fn to_bpf(&self) -> Result<String, String> {
        bpf(&self.expr)
    }
}

fn bpf_child(e: &Expr, parent_and: bool) -> Result<String, String> {
    let s = bpf(e)?;
    Ok(match e {
        Expr::Or(..) if parent_and => format!("({s})"),
        Expr::And(..) if !parent_and => format!("({s})"),
        _ => s,
    })
}

fn bpf(e: &Expr) -> Result<String, String> {
    match e {
        Expr::And(a, b) => Ok(format!("{} and {}", bpf_child(a, true)?, bpf_child(b, true)?)),
        Expr::Or(a, b) => Ok(format!("{} or {}", bpf_child(a, false)?, bpf_child(b, false)?)),
        Expr::Not(a) => {
            let inner = bpf(a)?;
            Ok(match **a {
                Expr::Cmp(..) => format!("not {inner}"),
                _ => format!("not ({inner})"),
            })
        }
        Expr::Cmp(f, op, v) => bpf_cmp(*f, *op, v),
    }
}

fn negate_if(op: Op, s: String) -> String {
    if op == Op::Ne {
        format!("not {s}")
    } else {
        s
    }
}

fn bpf_cmp(f: Field, op: Op, v: &Value) -> Result<String, String> {
    match f {
        Field::Host | Field::Src | Field::Dst => {
            let dir = match f {
                Field::Src => "src ",
                Field::Dst => "dst ",
                _ => "",
            };
            if !matches!(op, Op::Eq | Op::Ne) {
                return Err("'contains' on addresses only works as a display filter".into());
            }
            let s = match v {
                Value::Ip(ip) => format!("{dir}host {ip}"),
                Value::Cidr(ip, len) => format!("{dir}net {ip}/{len}"),
                Value::Name(n) => format!("{dir}host {n}"),
                _ => return Err("unsupported address value".into()),
            };
            Ok(negate_if(op, s))
        }
        Field::Port | Field::SrcPort | Field::DstPort => {
            let dir = match f {
                Field::SrcPort => "src ",
                Field::DstPort => "dst ",
                _ => "",
            };
            let range = |a: u64, b: u64| if a == b { format!("{dir}port {a}") } else { format!("{dir}portrange {a}-{b}") };
            let s = match (op, v) {
                (Op::Eq | Op::Ne, Value::Num(n)) => range(*n, *n),
                (Op::Eq | Op::Ne, Value::Range(a, b)) => range(*a, *b),
                (Op::Gt, Value::Num(n)) => range((*n + 1).min(65535), 65535),
                (Op::Ge, Value::Num(n)) => range(*n, 65535),
                (Op::Lt, Value::Num(n)) => range(0, n.saturating_sub(1)),
                (Op::Le, Value::Num(n)) => range(0, *n),
                _ => return Err("unsupported port comparison".into()),
            };
            Ok(negate_if(op, s))
        }
        Field::Len => {
            let Value::Num(n) = v else { return Err("length needs a number".into()) };
            Ok(match op {
                Op::Gt => format!("greater {}", n + 1),
                Op::Ge => format!("greater {n}"),
                Op::Lt => format!("less {}", n.saturating_sub(1)),
                Op::Le => format!("less {n}"),
                Op::Eq => format!("len == {n}"),
                Op::Ne => format!("len != {n}"),
                _ => return Err("unsupported length comparison".into()),
            })
        }
        Field::Proto => {
            let Value::Str(p) = v else { return Err("protocol needs a name".into()) };
            let s = match p.as_str() {
                "tcp" | "udp" | "icmp" | "arp" | "vlan" => p.clone(),
                "icmpv6" => "icmp6".into(),
                "ipv4" => "ip".into(),
                "ipv6" => "ip6".into(),
                "ip" => "(ip or ip6)".into(),
                "dns" => "port 53".into(),
                "mdns" => "port 5353".into(),
                "llmnr" => "port 5355".into(),
                "dhcp" => "(udp port 67 or udp port 68)".into(),
                "ntp" => "udp port 123".into(),
                "ssdp" => "udp port 1900".into(),
                "nbns" => "udp port 137".into(),
                "quic" => "udp port 443".into(),
                other => {
                    return Err(format!(
                        "'{other}' is recognised from the packet contents, after capture. \
                         In a capture filter use its port instead, e.g. tcp.port == 443"
                    ))
                }
            };
            Ok(negate_if(op, s))
        }
        Field::Payload | Field::Info => Err("payload / info can only be used in the display filter".into()),
        Field::Stream => Err("stream numbers only exist after capture; use the display filter".into()),
        Field::Process | Field::Analysis => Err("process names and TCP analysis only exist after capture; use the display filter".into()),
    }
}

fn eval(e: &Expr, p: &ParsedPacket, names: &NameMap) -> bool {
    match e {
        Expr::And(a, b) => eval(a, p, names) && eval(b, p, names),
        Expr::Or(a, b) => eval(a, p, names) || eval(b, p, names),
        Expr::Not(a) => !eval(a, p, names),
        Expr::Cmp(f, op, v) => cmp(*f, *op, v, p, names),
    }
}

fn in_cidr(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

fn name_matches(name: &str, wanted: &str) -> bool {
    name == wanted || (name.len() > wanted.len() && name.ends_with(wanted) && name.as_bytes()[name.len() - wanted.len() - 1] == b'.')
}

fn addr_hit(ip: Option<IpAddr>, v: &Value, names: &NameMap) -> bool {
    let Some(ip) = ip else { return false };
    match v {
        Value::Ip(x) => ip == *x,
        Value::Cidr(net, len) => in_cidr(ip, *net, *len),
        Value::Name(n) => names.get(&ip).map_or(false, |set| set.iter().any(|s| name_matches(s, n))),
        Value::Str(sub) => {
            ip.to_string().contains(sub.as_str()) || names.get(&ip).map_or(false, |set| set.iter().any(|s| s.contains(sub.as_str())))
        }
        _ => false,
    }
}

fn num_hit(x: Option<u64>, op: Op, v: &Value) -> bool {
    let Some(x) = x else { return false };
    match (op, v) {
        (Op::Eq | Op::Ne, Value::Range(a, b)) => (*a..=*b).contains(&x),
        (Op::Eq | Op::Ne, Value::Num(n)) => x == *n,
        (Op::Lt, Value::Num(n)) => x < *n,
        (Op::Le, Value::Num(n)) => x <= *n,
        (Op::Gt, Value::Num(n)) => x > *n,
        (Op::Ge, Value::Num(n)) => x >= *n,
        _ => false,
    }
}

fn find_bytes(hay: &[u8], needle: &[u8], ci: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    if ci {
        hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
    } else {
        hay.windows(needle.len()).any(|w| w == needle)
    }
}

fn cmp(f: Field, op: Op, v: &Value, p: &ParsedPacket, names: &NameMap) -> bool {
    // For != we evaluate == and negate, so "host != X" means "neither end is X".
    let negate = op == Op::Ne;
    let hit = match f {
        Field::Host => addr_hit(p.src_ip, v, names) || addr_hit(p.dst_ip, v, names),
        Field::Src => addr_hit(p.src_ip, v, names),
        Field::Dst => addr_hit(p.dst_ip, v, names),
        Field::Port => num_hit(p.src_port.map(u64::from), op, v) || num_hit(p.dst_port.map(u64::from), op, v),
        Field::SrcPort => num_hit(p.src_port.map(u64::from), op, v),
        Field::DstPort => num_hit(p.dst_port.map(u64::from), op, v),
        Field::Len => num_hit(Some(p.wire_len as u64), op, v),
        Field::Stream => num_hit(p.stream_id.map(|s| s as u64), op, v),
        Field::Proto => match v {
            Value::Str(s) => p.has_proto(s),
            _ => false,
        },
        Field::Payload => match v {
            Value::Bytes(b) => match op {
                Op::Contains => find_bytes(p.payload(), b, false),
                Op::IContains => find_bytes(p.payload(), b, true),
                _ => p.payload() == b.as_slice(),
            },
            _ => false,
        },
        Field::Process => match (v, &p.process) {
            (Value::Bytes(b), Some(name)) => {
                let needle = String::from_utf8_lossy(b).to_lowercase();
                let name = name.to_lowercase();
                match op {
                    Op::Contains | Op::IContains => name.contains(&needle),
                    _ => name == needle || name.strip_suffix(".exe") == Some(needle.as_str()),
                }
            }
            _ => false,
        },
        Field::Analysis => match (v, p.tcp_note) {
            (Value::Str(w), Some(note)) => match w.as_str() {
                "tcp.problem" => is_problem(note),
                "retransmission" => note.ends_with("retransmission"),
                _ => TCP_NOTES.iter().any(|(k, n)| k == w && *n == note),
            },
            _ => false,
        },
        Field::Info => match v {
            Value::Bytes(b) => {
                let needle = String::from_utf8_lossy(b);
                match op {
                    Op::Contains => p.info.contains(needle.as_ref()),
                    Op::IContains => p.info.to_lowercase().contains(&needle.to_lowercase()),
                    _ => p.info == needle,
                }
            }
            _ => false,
        },
    };
    hit != negate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{self, tests::tcp_frame};

    fn http_pkt() -> ParsedPacket {
        let f = tcp_frame(
            [10, 0, 0, 2],
            51000,
            [93, 184, 216, 34],
            80,
            1,
            0x18,
            b"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\npassword=Hunter2",
        );
        let mut p = packet::parse(1, 0.0, f.len() as u32, f);
        p.stream_id = Some(3);
        p
    }

    fn m(f: &str, p: &ParsedPacket, names: &NameMap) -> bool {
        Filter::parse(f).unwrap_or_else(|e| panic!("{f}: {e}")).unwrap().matches(p, names)
    }

    #[test]
    fn process_and_analysis() {
        let mut p = http_pkt();
        let n = NameMap::new();
        assert!(!m("process == chrome.exe", &p, &n));
        p.process = Some("Chrome.exe".into());
        p.tcp_note = Some("retransmission");
        assert!(m("process == chrome.exe", &p, &n));
        assert!(m("process == chrome", &p, &n));
        assert!(m("process contains chro", &p, &n));
        assert!(!m("process != chrome", &p, &n));
        assert!(m("retransmission", &p, &n));
        assert!(m("tcp.problem && !reset", &p, &n));
        p.tcp_note = Some("fast retransmission");
        assert!(m("retransmission && fast_retransmission && !spurious_retransmission", &p, &n));
        p.tcp_note = Some("keep-alive");
        assert!(m("keep_alive", &p, &n));
        assert!(!m("tcp.problem", &p, &n), "a keep-alive isn't a problem");
        assert!(!m("retransmission", &p, &n));
        assert!(Filter::parse("process > 3").is_err());
        assert!(capture_filter_to_bpf("process == x").is_err());
    }

    #[test]
    fn basics() {
        let p = http_pkt();
        let n = NameMap::new();
        assert!(m("host == 10.0.0.2", &p, &n));
        assert!(m("host 93.184.216.34 && port 80", &p, &n));
        assert!(m("src == 10.0.0.0/8 and dst != 10.0.0.0/8", &p, &n));
        assert!(!m("host != 10.0.0.2", &p, &n));
        assert!(m("http", &p, &n));
        assert!(m("tcp port 80", &p, &n));
        assert!(!m("udp.port == 80", &p, &n));
        assert!(m("tcp.port == 50000-52000", &p, &n));
        assert!(m("dport == http", &p, &n));
        assert!(m("payload contains \"password\"", &p, &n));
        assert!(!m("payload contains \"HUNTER2\"", &p, &n));
        assert!(m("payload ~ \"HUNTER2\"", &p, &n));
        assert!(m("payload contains 0x474554", &p, &n));
        assert!(m("\"/login\"", &p, &n));
        assert!(m("len > 60 && !(arp || dns)", &p, &n));
        assert!(m("stream == 3", &p, &n));
        assert!(m("info contains login", &p, &n));
    }

    #[test]
    fn hostnames() {
        let p = http_pkt();
        let mut n = NameMap::new();
        let f = Filter::parse("host == www.example.com").unwrap().unwrap();
        assert_eq!(f.hostnames, vec!["www.example.com".to_string()]);
        assert!(f.uses_names);
        assert!(!f.matches(&p, &n));
        n.entry("93.184.216.34".parse().unwrap()).or_default().insert("www.example.com".into());
        assert!(f.matches(&p, &n));
        assert!(m("host == example.com", &p, &n), "parent domain matches subdomains");
        assert!(!m("host == ample.com", &p, &n));
        assert!(m("host contains exam", &p, &n));
    }

    #[test]
    fn capture_translation() {
        let t = |s: &str| capture_filter_to_bpf(s).unwrap();
        assert_eq!(t("host == 10.0.0.5 && port == 443"), "host 10.0.0.5 and port 443");
        assert_eq!(t("host 10.0.0.5"), "host 10.0.0.5");
        assert_eq!(t("tcp port 80"), "tcp and port 80");
        assert_eq!(t("tcp.port == 8000-8080"), "tcp and portrange 8000-8080");
        assert_eq!(t("src == 192.168.0.0/16 && !(dport == 22)"), "src net 192.168.0.0/16 and not dst port 22");
        assert_eq!(t("dns || host != 1.2.3.4"), "port 53 or not host 1.2.3.4");
        assert_eq!(t("(tcp || udp) && len > 1000"), "(tcp or udp) and greater 1001");
        assert_eq!(t("port > 1023"), "portrange 1024-65535");
        assert_eq!(t("not port 22"), "not port 22");
        assert_eq!(t("host == example.com"), "host example.com");
        // Not display-filter syntax: passed through as raw BPF.
        assert_eq!(t("net 10.0.0.0/8"), "net 10.0.0.0/8");
        assert_eq!(t("dst host 8.8.8.8"), "dst host 8.8.8.8");
        assert_eq!(t(""), "");
        assert!(capture_filter_to_bpf("http").is_err());
        assert!(capture_filter_to_bpf("payload contains \"x\"").is_err());
    }

    #[test]
    fn errors() {
        assert!(Filter::parse("").unwrap().is_none());
        for bad in ["host ==", "foo", "(tcp", "port contains 1", "host == 1.2.3.4/40", "== 3", "\"abc"] {
            assert!(Filter::parse(bad).is_err(), "{bad} should fail");
        }
    }
}
