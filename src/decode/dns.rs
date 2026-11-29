//! DNS message parsing (RFC 1035), including name compression.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// CNAME, NS, PTR, DNAME
    Name(String),
    Mx(u16, String),
    Txt(Vec<String>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Soa {
        mname: String,
        rname: String,
        serial: u32,
    },
    Other(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

impl Record {
    pub fn describe(&self) -> String {
        let data = match &self.data {
            RData::A(a) => a.to_string(),
            RData::Aaaa(a) => a.to_string(),
            RData::Name(n) => n.clone(),
            RData::Mx(p, n) => format!("{p} {n}"),
            RData::Txt(t) => t.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(" "),
            RData::Srv { priority, weight, port, target } => format!("{priority} {weight} {port} {target}"),
            RData::Soa { mname, rname, serial } => format!("{mname} {rname} serial={serial}"),
            RData::Other(b) => format!("{} bytes", b.len()),
        };
        // mDNS uses the top class bit as "cache flush".
        let flush = self.rtype != 41 && self.class & 0x8000 != 0;
        let cls = if self.rtype == 41 { self.class } else { self.class & 0x7fff };
        let class = if cls == 1 || self.rtype == 41 { String::new() } else { format!(" class={cls}") };
        let flush = if flush { " (cache flush)" } else { "" };
        format!("{} {}{class} TTL={} {}{flush}", self.name, type_name(self.rtype), self.ttl, data)
    }
}

#[derive(Clone, Debug)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }
    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }

    pub fn summary(&self) -> String {
        let q = self.questions.first().map(|q| format!("{} {}", type_name(q.qtype), q.name)).unwrap_or_default();
        if self.is_response() {
            let ans: Vec<String> = self
                .answers
                .iter()
                .take(4)
                .map(|a| match &a.data {
                    RData::A(x) => x.to_string(),
                    RData::Aaaa(x) => x.to_string(),
                    RData::Name(n) => format!("{} {n}", type_name(a.rtype)),
                    _ => type_name(a.rtype),
                })
                .collect();
            let more = if self.answers.len() > 4 { " …" } else { "" };
            let rc = if self.rcode() != 0 { format!(" [{}]", rcode_name(self.rcode())) } else { String::new() };
            format!("Response 0x{:04x} {q}{rc} → {}{more}", self.id, ans.join(", "))
        } else {
            format!("Query 0x{:04x} {q}", self.id)
        }
    }

    pub fn describe(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "{} id=0x{:04x} flags=0x{:04x} rcode={}",
            if self.is_response() { "Response" } else { "Query" },
            self.id,
            self.flags,
            rcode_name(self.rcode())
        );
        if !self.questions.is_empty() {
            s.push_str("\nQuestions:\n");
            for q in &self.questions {
                let _ = writeln!(s, "  {} {} class={}", q.name, type_name(q.qtype), q.qclass);
            }
        }
        for (title, list) in [("Answers", &self.answers), ("Authority", &self.authority), ("Additional", &self.additional)] {
            if !list.is_empty() {
                let _ = writeln!(s, "\n{title}:");
                for r in list {
                    let _ = writeln!(s, "  {}", r.describe());
                }
            }
        }
        s
    }

    /// (address, name) pairs: each A/AAAA answer is linked to its own name and to
    /// the original question name (so CNAME chains map back to what was asked).
    pub fn address_names(&self) -> Vec<(IpAddr, String)> {
        let mut out = Vec::new();
        for a in &self.answers {
            let ip = match a.data {
                RData::A(x) => IpAddr::V4(x),
                RData::Aaaa(x) => IpAddr::V6(x),
                _ => continue,
            };
            out.push((ip, a.name.to_ascii_lowercase()));
            for q in &self.questions {
                if !q.name.eq_ignore_ascii_case(&a.name) {
                    out.push((ip, q.name.to_ascii_lowercase()));
                }
            }
        }
        out
    }
}

pub fn type_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        39 => "DNAME".into(),
        41 => "OPT".into(),
        13 => "HINFO".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        47 => "NSEC".into(),
        48 => "DNSKEY".into(),
        257 => "CAA".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        _ => format!("TYPE{t}"),
    }
}

fn rcode_name(r: u16) -> String {
    match r {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        _ => r.to_string(),
    }
}

fn be16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn be32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read a (possibly compressed) domain name. Returns the name and the offset just
/// after it in the original position.
fn read_name(b: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *b.get(off)? as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *b.get(off + 1)? as usize;
            if end.is_none() {
                end = Some(off + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            off = ptr;
            continue;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        let label = b.get(off + 1..off + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        off += 1 + len;
        if labels.len() > 127 {
            return None;
        }
    }
    let name = if labels.is_empty() { ".".to_string() } else { labels.join(".") };
    Some((name, end.unwrap_or(off)))
}

fn read_record(b: &[u8], off: usize) -> Option<(Record, usize)> {
    let (name, o) = read_name(b, off)?;
    let rtype = be16(b, o)?;
    let class = be16(b, o + 2)?;
    let ttl = be32(b, o + 4)?;
    let rdlen = be16(b, o + 8)? as usize;
    let rs = o + 10;
    let rd = b.get(rs..rs + rdlen)?;
    let data = match rtype {
        1 if rdlen == 4 => RData::A(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
        28 if rdlen == 16 => RData::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(rd).ok()?)),
        2 | 5 | 12 | 39 => RData::Name(read_name(b, rs)?.0),
        15 => RData::Mx(be16(b, rs)?, read_name(b, rs + 2)?.0),
        16 => {
            let mut v = Vec::new();
            let mut i = 0;
            while i < rd.len() {
                let l = rd[i] as usize;
                let s = rd.get(i + 1..i + 1 + l)?;
                v.push(String::from_utf8_lossy(s).into_owned());
                i += 1 + l;
            }
            RData::Txt(v)
        }
        33 => RData::Srv { priority: be16(b, rs)?, weight: be16(b, rs + 2)?, port: be16(b, rs + 4)?, target: read_name(b, rs + 6)?.0 },
        6 => {
            let (mname, o2) = read_name(b, rs)?;
            let (rname, o3) = read_name(b, o2)?;
            RData::Soa { mname, rname, serial: be32(b, o3)? }
        }
        _ => RData::Other(rd.to_vec()),
    };
    Some((Record { name, rtype, class, ttl, data }, rs + rdlen))
}

/// Parse a DNS message. Returns None if the header or questions are malformed;
/// resource records are parsed best-effort (a truncated packet keeps what parsed).
pub fn parse(b: &[u8]) -> Option<Message> {
    if b.len() < 12 {
        return None;
    }
    let id = be16(b, 0)?;
    let flags = be16(b, 2)?;
    let counts = [be16(b, 4)?, be16(b, 6)?, be16(b, 8)?, be16(b, 10)?];
    // Opcode must be a known value, and counts must be sane.
    if (flags >> 11) & 0xf > 6 || counts[0] > 64 || counts.iter().map(|&c| c as usize).sum::<usize>() > 1024 {
        return None;
    }
    let mut off = 12;
    let mut questions = Vec::new();
    for _ in 0..counts[0] {
        let (name, o) = read_name(b, off)?;
        questions.push(Question { name, qtype: be16(b, o)?, qclass: be16(b, o + 2)? });
        off = o + 4;
    }
    let mut sections: [Vec<Record>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    'outer: for (i, &count) in counts[1..].iter().enumerate() {
        for _ in 0..count {
            match read_record(b, off) {
                Some((r, o)) => {
                    sections[i].push(r);
                    off = o;
                }
                None => break 'outer,
            }
        }
    }
    let [answers, authority, additional] = sections;
    Some(Message { id, flags, questions, answers, authority, additional })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A response for example.com: CNAME www.example.com → example.com, A 93.184.216.34
    pub fn sample_response() -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        // question: www.example.com A IN  (offset 12)
        m.extend_from_slice(b"\x03www\x07example\x03com\x00");
        m.extend_from_slice(&[0, 1, 0, 1]);
        // answer 1: ptr to 12, CNAME, IN, ttl 60, rdata = ptr to "example.com" at offset 16
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16]);
        // answer 2: ptr to 16, A, IN, ttl 60, 4 bytes
        m.extend_from_slice(&[0xc0, 16, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        m
    }

    #[test]
    fn parses_compressed_response() {
        let m = parse(&sample_response()).unwrap();
        assert!(m.is_response());
        assert_eq!(m.questions[0].name, "www.example.com");
        assert_eq!(m.answers.len(), 2);
        assert!(matches!(&m.answers[0].data, RData::Name(n) if n == "example.com"));
        let names = m.address_names();
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(names.contains(&(ip, "example.com".into())));
        assert!(names.contains(&(ip, "www.example.com".into())));
        assert!(m.summary().contains("93.184.216.34"));
    }

    #[test]
    fn rejects_garbage_and_loops() {
        assert!(parse(b"hello").is_none());
        let mut m = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]); // name points to itself
        assert!(parse(&m).is_none());
    }
}
