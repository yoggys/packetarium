//! TLS record-layer parsing: record types, Client/Server Hello details (SNI, ALPN,
//! versions, cipher). Application data stays encrypted, of course.

use std::fmt::Write as _;

pub fn looks_like_tls(b: &[u8]) -> bool {
    b.len() >= 5 && (20..=24).contains(&b[0]) && b[1] == 3 && b[2] <= 4
}

#[derive(Clone, Debug, Default)]
pub struct Record {
    pub content_type: u8,
    pub version: u16,
    pub len: usize,
    pub complete: bool,
    /// Short name, e.g. "Client Hello".
    pub kind: String,
    /// Longer description.
    pub detail: String,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
}

pub fn version_name(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        _ => format!("0x{v:04x}"),
    }
}

fn cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256".into(),
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA".into(),
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA".into(),
        _ => format!("0x{c:04x}"),
    }
}

fn handshake_name(t: u8) -> Option<&'static str> {
    Some(match t {
        0 => "Hello Request",
        1 => "Client Hello",
        2 => "Server Hello",
        4 => "New Session Ticket",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        _ => return None,
    })
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a
}

fn be16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Parse consecutive TLS records. Stops at the first byte that is not a record header.
pub fn parse_records(b: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 5 <= b.len() && out.len() < 100_000 {
        let ct = b[pos];
        if !(20..=24).contains(&ct) || b[pos + 1] != 3 {
            break;
        }
        let version = u16::from_be_bytes([b[pos + 1], b[pos + 2]]);
        let len = u16::from_be_bytes([b[pos + 3], b[pos + 4]]) as usize;
        let end = (pos + 5 + len).min(b.len());
        let body = &b[pos + 5..end];
        let mut r = Record { content_type: ct, version, len, complete: pos + 5 + len <= b.len(), ..Default::default() };
        match ct {
            20 => r.kind = "Change Cipher Spec".into(),
            21 => {
                r.kind = "Alert".into();
                r.detail = if len == 2 && body.len() == 2 {
                    format!("Alert level={} description={}", body[0], body[1])
                } else {
                    format!("Encrypted alert ({len} bytes)")
                };
            }
            22 => handshake(body, &mut r),
            23 => {
                r.kind = "Application Data".into();
                r.detail = format!("Application Data, {len} bytes (encrypted)");
            }
            _ => r.kind = "Heartbeat".into(),
        }
        if r.detail.is_empty() {
            r.detail = r.kind.clone();
        }
        out.push(r);
        pos += 5 + len;
    }
    out
}

fn handshake(body: &[u8], r: &mut Record) {
    if body.len() < 4 {
        r.kind = "Handshake (fragment)".into();
        return;
    }
    let ht = body[0];
    let hl = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
    let msg = &body[4..(4 + hl).min(body.len())];
    match handshake_name(ht) {
        None => r.kind = "Encrypted Handshake Message".into(),
        Some(name) => {
            r.kind = name.into();
            match ht {
                1 => {
                    r.detail = "Client Hello (truncated)".into();
                    let _ = client_hello(msg, r);
                }
                2 => {
                    r.detail = "Server Hello (truncated)".into();
                    let _ = server_hello(msg, r);
                }
                _ => r.detail = format!("{name}, {hl} bytes"),
            }
        }
    }
}

fn client_hello(b: &[u8], r: &mut Record) -> Option<()> {
    let ch = parse_client_hello(b)?;
    r.sni = ch.sni.clone();
    r.alpn = ch.alpn.clone();
    r.detail = ch.describe();
    Some(())
}

fn server_hello(b: &[u8], r: &mut Record) -> Option<()> {
    let sh = parse_server_hello(b)?;
    r.alpn = sh.alpn.clone();
    r.detail = sh.describe();
    Some(())
}

/// Everything in a Client Hello that matters for display and fingerprints.
#[derive(Clone, Debug, Default)]
pub struct ClientHello {
    pub legacy_version: u16,
    /// In order, GREASE values included.
    pub ciphers: Vec<u16>,
    /// Extension types in order, GREASE included.
    pub extensions: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub versions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub sig_algs: Vec<u16>,
    /// False when the message was cut short (some extensions missing).
    pub complete: bool,
}

fn u16_list(b: &[u8]) -> Vec<u16> {
    b.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
}

/// Parse a Client Hello body (after the 4-byte handshake header). Tolerates a
/// truncated message: whatever was parsed is returned with `complete = false`.
pub fn parse_client_hello(b: &[u8]) -> Option<ClientHello> {
    let mut ch = ClientHello { legacy_version: be16(b, 0)?, ..Default::default() };
    let mut p = 2 + 32;
    let sid = *b.get(p)? as usize;
    p += 1 + sid;
    let cs_len = be16(b, p)? as usize;
    ch.ciphers = u16_list(b.get(p + 2..(p + 2 + cs_len).min(b.len()))?);
    p += 2 + cs_len;
    let comp = *b.get(p)? as usize;
    p += 1 + comp;
    let Some(ext_len) = be16(b, p) else {
        ch.complete = p >= b.len();
        return Some(ch);
    };
    p += 2;
    let declared_end = p + ext_len as usize;
    ch.complete = declared_end <= b.len();
    let end = declared_end.min(b.len());
    while p + 4 <= end {
        let et = be16(b, p)?;
        let el = be16(b, p + 2)? as usize;
        if p + 4 + el > end {
            ch.complete = false;
            break;
        }
        ch.extensions.push(et);
        let ed = &b[p + 4..p + 4 + el];
        match et {
            0 if ed.len() >= 5 => {
                let nl = be16(ed, 3)? as usize;
                if let Some(n) = ed.get(5..5 + nl) {
                    ch.sni = Some(String::from_utf8_lossy(n).into_owned());
                }
            }
            10 if ed.len() >= 2 => ch.groups = u16_list(&ed[2..]),
            11 if !ed.is_empty() => ch.point_formats = ed[1..].to_vec(),
            13 if ed.len() >= 2 => ch.sig_algs = u16_list(&ed[2..]),
            16 if ed.len() >= 2 => {
                let mut q = 2;
                while q < ed.len() {
                    let l = ed[q] as usize;
                    if let Some(x) = ed.get(q + 1..q + 1 + l) {
                        ch.alpn.push(String::from_utf8_lossy(x).into_owned());
                    }
                    q += 1 + l;
                }
            }
            43 if !ed.is_empty() => ch.versions = u16_list(&ed[1..]),
            _ => {}
        }
        p += 4 + el;
    }
    Some(ch)
}

fn dash<T: ToString>(v: impl Iterator<Item = T>) -> String {
    v.map(|x| x.to_string()).collect::<Vec<_>>().join("-")
}

fn first12(s: &str) -> String {
    crate::crypto::hex(&crate::crypto::sha256(&[s.as_bytes()]))[..12].to_string()
}

impl ClientHello {
    /// The JA3 input string: version, ciphers, extensions, groups, point formats.
    pub fn ja3_string(&self) -> String {
        format!(
            "{},{},{},{},{}",
            self.legacy_version,
            dash(self.ciphers.iter().filter(|c| !is_grease(**c))),
            dash(self.extensions.iter().filter(|c| !is_grease(**c))),
            dash(self.groups.iter().filter(|c| !is_grease(**c))),
            dash(self.point_formats.iter()),
        )
    }

    pub fn ja3(&self) -> String {
        crate::crypto::hex(&crate::crypto::md5(self.ja3_string().as_bytes()))
    }

    /// JA4 fingerprint (`quic` for Client Hellos carried in QUIC).
    pub fn ja4(&self, quic: bool) -> String {
        let version = self.versions.iter().copied().filter(|v| !is_grease(*v)).max().unwrap_or(self.legacy_version);
        let ver = match version {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            _ => "00",
        };
        let ciphers: Vec<u16> = self.ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
        let exts: Vec<u16> = self.extensions.iter().copied().filter(|c| !is_grease(*c)).collect();
        let alpn = match self.alpn.first().filter(|a| !a.is_empty()) {
            None => "00".to_string(),
            Some(a) => {
                let (f, l) = (a.chars().next().unwrap_or('0'), a.chars().last().unwrap_or('0'));
                if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
                    format!("{f}{l}")
                } else {
                    let h = crate::crypto::hex(a.as_bytes());
                    format!("{}{}", &h[..1], &h[h.len() - 1..])
                }
            }
        };
        let a = format!(
            "{}{ver}{}{:02}{:02}{alpn}",
            if quic { 'q' } else { 't' },
            if self.sni.is_some() { 'd' } else { 'i' },
            ciphers.len().min(99),
            exts.len().min(99)
        );
        let hexes = |v: &[u16]| v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(",");
        let mut sorted_c = ciphers.clone();
        sorted_c.sort_unstable();
        let b = if sorted_c.is_empty() { "000000000000".to_string() } else { first12(&hexes(&sorted_c)) };
        let mut sorted_e: Vec<u16> = exts.iter().copied().filter(|e| *e != 0 && *e != 16).collect();
        sorted_e.sort_unstable();
        let c = if sorted_e.is_empty() {
            "000000000000".to_string()
        } else {
            let mut input = hexes(&sorted_e);
            if !self.sig_algs.is_empty() {
                input.push('_');
                input.push_str(&hexes(&self.sig_algs));
            }
            first12(&input)
        };
        format!("{a}_{b}_{c}")
    }

    pub fn describe(&self) -> String {
        let mut d = format!("Client Hello (legacy version {})", version_name(self.legacy_version));
        if let Some(s) = &self.sni {
            let _ = write!(d, "\n  Server name: {s}");
        }
        if !self.alpn.is_empty() {
            let _ = write!(d, "\n  ALPN: {}", self.alpn.join(", "));
        }
        let versions: Vec<String> = self.versions.iter().filter(|v| !is_grease(**v)).map(|v| version_name(*v)).collect();
        if !versions.is_empty() {
            let _ = write!(d, "\n  Supported versions: {}", versions.join(", "));
        }
        let suites: Vec<String> = self.ciphers.iter().filter(|c| !is_grease(**c)).take(6).map(|c| cipher_name(*c)).collect();
        let n = self.ciphers.iter().filter(|c| !is_grease(**c)).count();
        let _ = write!(d, "\n  Cipher suites ({n}): {}{}", suites.join(", "), if n > 6 { ", …" } else { "" });
        let groups: Vec<String> = self.groups.iter().filter(|g| !is_grease(**g)).map(|g| group_name(*g)).collect();
        if !groups.is_empty() {
            let _ = write!(d, "\n  Key groups: {}", groups.join(", "));
        }
        if self.complete {
            let _ = write!(d, "\n  JA3: {}\n  JA4: {}", self.ja3(), self.ja4(false));
        }
        d
    }
}

pub fn group_name(g: u16) -> String {
    match g {
        0x0017 => "secp256r1".into(),
        0x0018 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        0x001d => "x25519".into(),
        0x001e => "x448".into(),
        0x11ec => "X25519MLKEM768".into(),
        0x6399 => "X25519Kyber768".into(),
        0x0100 => "ffdhe2048".into(),
        _ => format!("0x{g:04x}"),
    }
}

#[derive(Clone, Debug, Default)]
pub struct ServerHello {
    pub legacy_version: u16,
    /// Negotiated version (supported_versions extension, or the legacy field).
    pub version: u16,
    pub cipher: u16,
    pub extensions: Vec<u16>,
    pub alpn: Vec<String>,
}

pub fn parse_server_hello(b: &[u8]) -> Option<ServerHello> {
    let legacy = be16(b, 0)?;
    let mut sh = ServerHello { legacy_version: legacy, version: legacy, ..Default::default() };
    let mut p = 2 + 32;
    let sid = *b.get(p)? as usize;
    p += 1 + sid;
    sh.cipher = be16(b, p)?;
    p += 3;
    if let Some(ext_len) = be16(b, p) {
        p += 2;
        let end = (p + ext_len as usize).min(b.len());
        while p + 4 <= end {
            let et = be16(b, p)?;
            let el = be16(b, p + 2)? as usize;
            sh.extensions.push(et);
            if et == 43 && el == 2 {
                sh.version = be16(b, p + 4)?;
            }
            if et == 16 {
                if let Some(l) = b.get(p + 6) {
                    if let Some(x) = b.get(p + 7..p + 7 + *l as usize) {
                        sh.alpn.push(String::from_utf8_lossy(x).into_owned());
                    }
                }
            }
            p += 4 + el;
        }
    }
    Some(sh)
}

impl ServerHello {
    pub fn ja3s(&self) -> String {
        let s = format!("{},{},{}", self.legacy_version, self.cipher, dash(self.extensions.iter()));
        crate::crypto::hex(&crate::crypto::md5(s.as_bytes()))
    }

    pub fn describe(&self) -> String {
        let mut d = format!("Server Hello ({}, cipher {})", version_name(self.version), cipher_name(self.cipher));
        if !self.alpn.is_empty() {
            let _ = write!(d, "\n  ALPN: {}", self.alpn.join(", "));
        }
        let _ = write!(d, "\n  JA3S: {}", self.ja3s());
        d
    }
}

/// The plaintext handshake bytes of a record stream: handshake records up to
/// the first ChangeCipherSpec / application-data record (later handshake
/// messages are encrypted).
pub fn plaintext_handshake(stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 5 <= stream.len() {
        let ct = stream[pos];
        let len = u16::from_be_bytes([stream[pos + 3], stream[pos + 4]]) as usize;
        if ct != 22 || stream[pos + 1] != 3 {
            break;
        }
        let end = (pos + 5 + len).min(stream.len());
        out.extend_from_slice(&stream[pos + 5..end]);
        pos += 5 + len;
    }
    out
}

/// Split concatenated handshake messages: (type, body, complete).
pub fn handshake_messages(hs: &[u8]) -> Vec<(u8, &[u8], bool)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 4 <= hs.len() {
        let t = hs[p];
        let len = ((hs[p + 1] as usize) << 16) | ((hs[p + 2] as usize) << 8) | hs[p + 3] as usize;
        let end = p + 4 + len;
        out.push((t, &hs[p + 4..end.min(hs.len())], end <= hs.len()));
        p = end;
    }
    out
}

/// Certificates in a Certificate message (`tls13` adds the context byte and
/// per-entry extensions).
pub fn certificates(msg: &[u8], tls13: bool) -> Vec<super::x509::Certificate> {
    let mut out = Vec::new();
    let mut p = 0;
    if tls13 {
        p += 1 + *msg.first().unwrap_or(&0) as usize;
    }
    p += 3; // list length
    while p + 3 <= msg.len() {
        let len = ((msg[p] as usize) << 16) | ((msg[p + 1] as usize) << 8) | msg[p + 2] as usize;
        let Some(der) = msg.get(p + 3..p + 3 + len) else { break };
        if let Some(c) = super::x509::parse(der) {
            out.push(c);
        }
        p += 3 + len;
        if tls13 {
            let el = be16(msg, p).unwrap_or(0) as usize;
            p += 2 + el;
        }
    }
    out
}

/// Readable handshake summary for one or both directions of a connection.
pub fn handshake_details(client_hs: &[u8], server_hs: &[u8], quic: bool) -> String {
    let mut s = String::new();
    for (t, body, complete) in handshake_messages(client_hs) {
        if t == 1 {
            if let Some(ch) = parse_client_hello(body) {
                let mut d = ch.describe();
                if quic && ch.complete {
                    d = d.replace(&format!("JA4: {}", ch.ja4(false)), &format!("JA4: {}", ch.ja4(true)));
                }
                let _ = writeln!(s, "{d}{}\n", if complete { "" } else { "\n  (incomplete)" });
            }
        }
    }
    let mut tls13 = false;
    for (t, body, _) in handshake_messages(server_hs) {
        match t {
            2 => {
                if let Some(sh) = parse_server_hello(body) {
                    tls13 = sh.version == 0x0304;
                    let _ = writeln!(s, "{}\n", sh.describe());
                }
            }
            11 => {
                let certs = certificates(body, tls13);
                let _ = writeln!(s, "Certificate chain ({} certificates)", certs.len());
                for (i, c) in certs.iter().enumerate() {
                    let _ = writeln!(s, "── #{} ──\n{}\n", i + 1, c.describe());
                }
            }
            12 => {
                let _ = writeln!(s, "Server Key Exchange ({} bytes)", body.len());
            }
            _ => {}
        }
    }
    if tls13 && !s.contains("Certificate chain") {
        s.push_str("TLS 1.3 encrypts the certificate; it isn't visible without the session keys.\n");
    }
    s
}

/// One-line summary for the packet list, e.g. "Client Hello (SNI example.com)".
pub fn summary(records: &[Record]) -> String {
    let mut parts: Vec<(String, usize)> = Vec::new();
    for r in records {
        let mut k = r.kind.clone();
        if let Some(s) = &r.sni {
            k = format!("{k} (SNI {s})");
        }
        match parts.last_mut() {
            Some((last, n)) if *last == k => *n += 1,
            _ => parts.push((k, 1)),
        }
    }
    if parts.is_empty() {
        return "TLS continuation".into();
    }
    parts.into_iter().map(|(k, n)| if n > 1 { format!("{k} ×{n}") } else { k }).collect::<Vec<_>>().join(", ")
}

/// Multi-line description of a byte stream of TLS records.
pub fn describe(b: &[u8], max_lines: usize) -> String {
    let records = parse_records(b);
    let mut s = String::new();
    let mut app_bytes = 0usize;
    let mut app_count = 0usize;
    for (i, r) in records.iter().enumerate() {
        if r.content_type == 23 {
            app_bytes += r.len;
            app_count += 1;
        }
        if i < max_lines {
            let _ = writeln!(s, "[{}] {}{}", version_name(r.version), r.detail, if r.complete { "" } else { " (incomplete)" });
        }
    }
    if records.len() > max_lines {
        let _ = writeln!(s, "… {} more records", records.len() - max_lines);
    }
    if app_count > 0 {
        let _ = writeln!(s, "\nApplication data: {app_count} records, {app_bytes} bytes (encrypted)");
    }
    if records.is_empty() {
        s.push_str("No TLS record boundary at the start of this data (mid-stream capture?)\n");
    }
    s
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn client_hello_record(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        // SNI
        let name = sni.as_bytes();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_ext);
        // ALPN h2, http/1.1
        let alpn = b"\x02h2\x08http/1.1";
        ext.extend_from_slice(&[0, 16]);
        ext.extend_from_slice(&((alpn.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
        ext.extend_from_slice(alpn);
        // supported_versions: GREASE, 1.3, 1.2
        ext.extend_from_slice(&[0, 43, 0, 7, 6, 0x0a, 0x0a, 3, 4, 3, 3]);

        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0, 4, 0x13, 0x01, 0xc0, 0x2f]);
        hello.extend_from_slice(&[1, 0]);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);

        let mut hs = vec![1, 0, (hello.len() >> 8) as u8, hello.len() as u8];
        hs.extend_from_slice(&hello);
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn client_hello_sni_alpn() {
        let mut data = client_hello_record("example.org");
        data.extend_from_slice(&[23, 3, 3, 0, 3, 1, 2, 3]);
        assert!(looks_like_tls(&data));
        let recs = parse_records(&data);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].sni.as_deref(), Some("example.org"));
        assert_eq!(recs[0].alpn, vec!["h2", "http/1.1"]);
        assert!(recs[0].detail.contains("TLS 1.3, TLS 1.2"));
        assert_eq!(summary(&recs), "Client Hello (SNI example.org), Application Data");
    }
    /// Client Hello with the values of the JA4 reference example.
    fn hello_with(ciphers: &[u16], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (t, d) in exts {
            ext.extend_from_slice(&t.to_be_bytes());
            ext.extend_from_slice(&(d.len() as u16).to_be_bytes());
            ext.extend_from_slice(d);
        }
        let mut h = vec![3, 3];
        h.extend_from_slice(&[0u8; 32]);
        h.push(0);
        h.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            h.extend_from_slice(&c.to_be_bytes());
        }
        h.extend_from_slice(&[1, 0]);
        h.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        h.extend_from_slice(&ext);
        h
    }

    #[test]
    fn ja4_reference() {
        let ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let sig: Vec<u8> =
            [0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601].iter().flat_map(|v| v.to_be_bytes()).collect();
        let mut sig_ext = (sig.len() as u16).to_be_bytes().to_vec();
        sig_ext.extend_from_slice(&sig);
        let sni = b"\x00\x0e\x00\x00\x0bexample.com".to_vec();
        let alpn = b"\x00\x0c\x02h2\x08http/1.1".to_vec();
        let exts: Vec<(u16, Vec<u8>)> = vec![
            (0x1a1a, vec![]),
            (0x0000, sni),
            (0x0017, vec![]),
            (0xff01, vec![0]),
            (0x000a, vec![0, 2, 0, 0x1d]),
            (0x000b, vec![1, 0]),
            (0x0023, vec![]),
            (0x0010, alpn),
            (0x0005, vec![1, 0, 0, 0, 0]),
            (0x000d, sig_ext),
            (0x0012, vec![]),
            (0x0033, vec![0, 0]),
            (0x002d, vec![1, 1]),
            (0x002b, vec![4, 0x1a, 0x1a, 3, 4]),
            (0x001b, vec![2, 0, 2]),
            (0x4469, vec![]),
            (0x0015, vec![]),
        ];
        let ch = parse_client_hello(&hello_with(&ciphers, &exts)).unwrap();
        assert!(ch.complete);
        assert_eq!(ch.ja4(false), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert!(ch.ja3_string().starts_with("771,4865-4866-4867-49195-49199-"), "{}", ch.ja3_string());
    }

    #[test]
    fn ja3_real_client_hello() {
        let rec = crate::crypto::unhex("16030105fc010005f80303b06634aea8721382048c4bfeb29c5a37f638c527f9173dfc5346b11d67ba06f82019f8ed7c392d95510b246c0c623277792230f09aa6b95aaa503ee3e434a4e36e0022130213031301c02cc030c02bc02fcca9cca8c024c028c023c027009f009e006b00670100058dff0100010000000011000f00000c7265616c2e6578616d706c65000b000403000102000a0012001011ec001d0017001e0018001901000101002300000010000e000c02683208687474702f312e310016000000170000000d0036003409050906090404030503060308070808081a081b081c0809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003304ea04e811ec04c039bc1b1de1b234e30c8173c9f73304a10bc3c5b06ef659c42bac8054827d79a535725bc51818000900c49b992245ab182a5001843771b95b484846cd24f793af4aa9cb902c442592225c408c2aca6523b7151a0f6f72aa38b559d854ca1bb91fcfb08a8e823407e0168031c5745094c343bb64f905f4a76374e139224879fb92ce37553063c2260d36885031a2dfc74da6e3c7d0a27a08f80639e40a6eb1a85f519d87aa6ec5e579a1c741720c212a455399cc9890f66e76d2636068bdaf5b88b2570f2c6a4f89f08875e89e1d60a176537a1ba8b8a3526c4b0b764b1125be267a2fe38a93c6b86081bfac0893595443f8c8cfe14b5d4ed9adecf33ef04775a7f320609744ac340b95c581a2c827fb8a327b1b207b2cc60a862142424d80c41d636a2639308cda95317042bc32a93b63b1249e8c0b63927713a39b758ca15cbc4a9962a282907a4aec2cbb25cb08a9ad968b0012305fc68b52ce099abbe7305d9c11a19314764cbee237a31da04122d1322628813dea9c1c3960eb1b9dfde6c01e65ab3a447b8ba7aa3a0448038b41653467c3db6b3c0aa4f7825f99f854e115140aea2f10471c30db2f4fbc8318d7497639a0c4936405c7526ddac7797004659847f92673b3704d1dd977265cc5201c089a2852c333087a590f5b5bcb7931899d5999a12c5465f733132785a9a8a7f6d11a77b2b1af82cb055314891c6700c463548673e572a8a3678b99856c015716be315de9bc5e0c24250c62a3f8f307a139354a97621808c937182f1ff9506b79586f9ac99dfa4d59a64206ea5fbec203852c1643fb0877550523203173d7864dd7ce4e0b3fc5caa2c2f08493320f890a603b2256df091649202f0a581dabda8a4296b94813b04a43628b350e6140778ef796081757cdf49c5920c1913b9bce42ca987b864a1739619813f64c8daf6cc2f8c7b743c73475f0b11ac18c61300afdc417096a5a0936500c1923dde50cb4e2500ed04aaf13b95dab5d32a8abecc56b22254ae821b56c7137dcebb1bae94b302c3eb93a10d0d30f8ec10bcca7056d662e17667e709b57ae4554ca7c142d1260cefa6d8038c06bc2c5eac1c1fd196f2c021883c95094b9968397c897613285c881df584596c8cff5eb7a010b88ad325d1f38a6a5761d64714f524b53b59028e9b12dc6dc9800d624f3b537e4d87e7d55be72053a4d362e2af70d3d965ba9866891f53781b25c2cf98c984202d362aea650a7f8852b54b0bdc68b5e173563ae24418b6a24c2c57a6131769a9cb8c7779816c9bf5658b0363662412287616ccfc3c9439edcc8c0971efcd165377918628c5a21044f043c568ee035ed85878ff7a148a82e61a83d657603d77961eb3103ccab1f0f935db59711a3b105cfd16700e7645e477d7585a7b6359c2d53ab3d5536ae13b7a7e3164822a8a0f146737ca58dd41016808f88fc4c9d8868500509c7ac8cb1db53d220603174390c82c454251c959b8c57e010b5ea7030a22426991e55ea0dc6505b90c7bb41d33efcea64be87ca4972573b167ca42441e952633b962bf0e14dab815405e7ca96a68112648d7ed896a3e77d955b10f7d215d5b227ff1a867189aca60ca79c469b60642fd7fb1b5d44e0d10c5a97085194227a287ae4bb73f12ca2fdaeb086f12551e6eb9e91c1a0b414d6e3931fef757f8f4e524914c4f1c547fc26942089217ce0ca95980140001d0020a13164c6a4296da4970fea9b94961afb06ea2b75d61cf24228da047c2dfc1d43").unwrap();
        let hs = plaintext_handshake(&rec);
        let msgs = handshake_messages(&hs);
        let ch = parse_client_hello(msgs[0].1).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("real.example"));
        assert_eq!(ch.ja3(), "37f7d09ced1a845dc48872abc1a29d7b");
        assert!(handshake_details(&hs, &[], false).contains("JA4: t13d"));
    }
    #[test]
    fn tls12_server_certificate() {
        // A real TLS 1.2 server flight (Server Hello, Certificate, Key Exchange, Hello Done).
        let flight = crate::crypto::unhex(concat!(
            "16030300410200003d0303b39b1d20e433168f470df159403b9789bf6fdc206d1c31757afb5e974cb9a87900c02c000015ff",
            "01000100000b000403000102002300000017000016030301960b00019200018f00018c308201883082012da0030201020202",
            "1234300a06082a8648ce3d04030230323115301306035504030c0c636572742e6578616d706c6531193017060355040a0c10",
            "5061636b6574617269756d2054657374301e170d3236303130323033303430355a170d3237303130323033303430355a3032",
            "3115301306035504030c0c636572742e6578616d706c6531193017060355040a0c105061636b6574617269756d2054657374",
            "3059301306072a8648ce3d020106082a8648ce3d030107034200049498f23d2035a3ad673732f9f0805fdba762dd63d7ece3",
            "91db5fc9f234c7f344bf9855a5d6fb555be69d92878f85ef4e66d70455e3a53812b4071603a6d9af4ea3333031302f060355",
            "1d1104283026820c636572742e6578616d706c6582107777772e636572742e6578616d706c6587040a010203300a06082a86",
            "48ce3d0403020349003046022100c0e57c3f53d15b28b666716ea5a261a99d5a678b867ecf6f766cc0954d4cbcfe02210084",
            "97ced2836f5a961d10a94235d9dec2f14dc913af6d123fc27f765c061fa01d16030300730c00006f03001d20d7c6d40cddbb",
            "f36d6839cd54b91099062b0202d4e32219b55edbcf00f89b320e040300473045022100d788c337ccf1e1cdacf1e3b200c917",
            "92b51280fb62de73fa2ca905b4f4a0ed9302203f2834bd33ee1e1023387f2b1a9fe27f78e9dc29c288348b8aabf777a9c6d4",
            "8816030300040e000000"
        ))
        .unwrap();
        let hs = plaintext_handshake(&flight);
        let d = handshake_details(&[], &hs, false);
        assert!(d.contains("Server Hello (TLS 1.2"), "{d}");
        assert!(d.contains("Subject:   CN=cert.example, O=Packetarium Test"), "{d}");
        assert!(d.contains("Valid:     2026-01-02 03:04:05 UTC  →  2027-01-02 03:04:05 UTC"), "{d}");
        assert!(d.contains("Alt names: cert.example, www.cert.example, 10.1.2.3"), "{d}");
        assert!(d.contains("Key:       EC P-256"), "{d}");
        assert!(d.contains("Signature: ECDSA with SHA-256"), "{d}");
        assert!(d.contains("Serial:    1234"), "{d}");
        assert!(d.contains("SHA-256:   fe450aae09c0142df05200e4400312743f0fb0f020d90a665c25f6164d2895d7"), "{d}");
    }
}
