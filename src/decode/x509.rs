//! Just enough DER / X.509 to describe a certificate: subject, issuer,
//! validity, alternative names, key type and signature algorithm.

use std::fmt::Write as _;

/// One DER element: tag, contents, and the whole encoding.
#[derive(Clone, Copy)]
pub struct Der<'a> {
    pub tag: u8,
    pub body: &'a [u8],
}

/// Read one element from the front of `b`; returns it and the rest.
pub fn der(b: &[u8]) -> Option<(Der<'_>, &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let body = b.get(hdr..hdr + len)?;
    Some((Der { tag, body }, &b[hdr + len..]))
}

fn children(b: &[u8]) -> Vec<Der<'_>> {
    let mut out = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        match der(rest) {
            Some((d, r)) => {
                out.push(d);
                rest = r;
            }
            None => break,
        }
    }
    out
}

pub fn oid_string(b: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v = 0u64;
    for (i, &x) in b.iter().enumerate() {
        v = (v << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            if parts.is_empty() && i < b.len() {
                let (a, c) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                parts.push(a);
                parts.push(c);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

fn oid_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "1.2.840.113549.1.9.1" => "E",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512",
        _ => return None,
    })
}

fn text(d: &Der) -> String {
    match d.tag {
        // BMPString (UTF-16BE)
        0x1e => {
            let u: Vec<u16> = d.body.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&u)
        }
        _ => String::from_utf8_lossy(d.body).into_owned(),
    }
}

/// "CN=example.com, O=Example" from a Name.
fn name(d: &Der) -> String {
    let mut parts = Vec::new();
    for rdn in children(d.body) {
        for atv in children(rdn.body) {
            let kv = children(atv.body);
            if kv.len() == 2 && kv[0].tag == 0x06 {
                let oid = oid_string(kv[0].body);
                let key = oid_name(&oid).map(str::to_string).unwrap_or(oid);
                parts.push(format!("{key}={}", text(&kv[1])));
            }
        }
    }
    parts.join(", ")
}

fn time(d: &Der) -> String {
    let s = String::from_utf8_lossy(d.body);
    // Cut by byte position below, so anything that isn't plain ASCII (a broken
    // certificate) is shown as it is rather than split inside a character.
    if !s.is_ascii() {
        return s.into_owned();
    }
    // UTCTime YYMMDDHHMMSSZ, GeneralizedTime YYYYMMDDHHMMSSZ
    let (y, rest) = if d.tag == 0x17 && s.len() >= 12 {
        let yy: u32 = s[..2].parse().unwrap_or(0);
        ((if yy < 50 { 2000 + yy } else { 1900 + yy }).to_string(), &s[2..])
    } else if s.len() >= 14 {
        (s[..4].to_string(), &s[4..])
    } else {
        return s.into_owned();
    };
    if rest.len() < 10 {
        return s.into_owned();
    }
    format!("{y}-{}-{} {}:{}:{} UTC", &rest[0..2], &rest[2..4], &rest[4..6], &rest[6..8], &rest[8..10])
}

#[derive(Clone, Debug, Default)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub alt_names: Vec<String>,
    pub key: String,
    pub signature: String,
    pub serial: String,
    pub sha256: String,
}

impl Certificate {
    pub fn describe(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "Subject:   {}", self.subject);
        let _ = writeln!(s, "Issuer:    {}", self.issuer);
        let _ = writeln!(s, "Valid:     {}  →  {}", self.not_before, self.not_after);
        if !self.alt_names.is_empty() {
            let shown: Vec<&str> = self.alt_names.iter().take(12).map(String::as_str).collect();
            let more = if self.alt_names.len() > 12 { format!(" … (+{})", self.alt_names.len() - 12) } else { String::new() };
            let _ = writeln!(s, "Alt names: {}{more}", shown.join(", "));
        }
        let _ = writeln!(s, "Key:       {}", self.key);
        let _ = writeln!(s, "Signature: {}", self.signature);
        let _ = writeln!(s, "Serial:    {}", self.serial);
        let _ = write!(s, "SHA-256:   {}", self.sha256);
        s
    }
}

pub fn parse(cert_der: &[u8]) -> Option<Certificate> {
    let (cert, _) = der(cert_der)?;
    let top = children(cert.body);
    let tbs = children(top.first()?.body);
    let mut i = 0;
    if tbs.first()?.tag == 0xa0 {
        i += 1; // explicit version
    }
    let mut c = Certificate { sha256: crate::crypto::hex(&crate::crypto::sha256(&[cert_der])), ..Default::default() };
    c.serial = crate::crypto::hex(tbs.get(i)?.body);
    let sig_alg = children(tbs.get(i + 1)?.body);
    c.signature = sig_alg
        .first()
        .map(|o| {
            let oid = oid_string(o.body);
            oid_name(&oid).map(str::to_string).unwrap_or(oid)
        })
        .unwrap_or_default();
    c.issuer = name(tbs.get(i + 2)?);
    let validity = children(tbs.get(i + 3)?.body);
    if validity.len() == 2 {
        c.not_before = time(&validity[0]);
        c.not_after = time(&validity[1]);
    }
    c.subject = name(tbs.get(i + 4)?);
    if let Some(spki) = tbs.get(i + 5) {
        let parts = children(spki.body);
        let alg = parts.first().map(|a| children(a.body)).unwrap_or_default();
        let alg_oid = alg.first().map(|o| oid_string(o.body)).unwrap_or_default();
        let alg_name = oid_name(&alg_oid).map(str::to_string).unwrap_or(alg_oid.clone());
        c.key = match alg_name.as_str() {
            "EC" => {
                let curve = alg.get(1).filter(|p| p.tag == 0x06).map(|p| oid_string(p.body)).unwrap_or_default();
                format!("EC {}", oid_name(&curve).unwrap_or(&curve))
            }
            "RSA" => {
                // BIT STRING → SEQUENCE { modulus INTEGER, exponent }
                let bits = parts.get(1).and_then(|b| b.body.get(1..)).and_then(|b| der(b)).map(|(seq, _)| children(seq.body));
                let modulus = bits.as_ref().and_then(|v| v.first().map(|m| m.body));
                match modulus {
                    Some(m) => {
                        let m = if m.first() == Some(&0) { &m[1..] } else { m };
                        let lead = m.first().map_or(0, |b| 8 - b.leading_zeros() as usize);
                        format!("RSA {} bits", (m.len().saturating_sub(1)) * 8 + lead)
                    }
                    None => "RSA".into(),
                }
            }
            other => other.to_string(),
        };
    }
    // Extensions: [3] { SEQUENCE { SEQUENCE { OID, [critical], OCTET STRING } } }
    if let Some(ext) = tbs.iter().skip(i + 6).find(|d| d.tag == 0xa3) {
        if let Some((list, _)) = der(ext.body) {
            for e in children(list.body) {
                let parts = children(e.body);
                if parts.first().map(|o| oid_string(o.body)).as_deref() == Some("2.5.29.17") {
                    if let Some(oct) = parts.iter().rev().find(|p| p.tag == 0x04) {
                        if let Some((san, _)) = der(oct.body) {
                            for n in children(san.body) {
                                match n.tag {
                                    0x82 => c.alt_names.push(String::from_utf8_lossy(n.body).into_owned()),
                                    0x87 if n.body.len() == 4 => {
                                        c.alt_names.push(format!("{}.{}.{}.{}", n.body[0], n.body[1], n.body[2], n.body[3]))
                                    }
                                    0x87 if n.body.len() == 16 => {
                                        let a: [u8; 16] = n.body.try_into().unwrap_or([0; 16]);
                                        c.alt_names.push(std::net::Ipv6Addr::from(a).to_string());
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids() {
        assert_eq!(oid_string(&[0x55, 0x04, 0x03]), "2.5.4.3");
        assert_eq!(oid_string(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), "1.2.840.10045.2.1");
    }

    #[test]
    fn times() {
        assert_eq!(time(&Der { tag: 0x17, body: b"250131235959Z" }), "2025-01-31 23:59:59 UTC");
        assert_eq!(time(&Der { tag: 0x18, body: b"20250131235959Z" }), "2025-01-31 23:59:59 UTC");
        // Non-ASCII bytes are shown as they are, not cut inside a character.
        assert_eq!(time(&Der { tag: 0x17, body: b"\xd6\0\0\0\0\0\0\0\0\0\0\0" }), "\u{fffd}\0\0\0\0\0\0\0\0\0\0\0");
    }

    #[test]
    fn broken_time_found_by_fuzzing() {
        // fuzz/artifacts/formats/crash-2cf415281255faf9825ecbd6aa74eadc2812d687, without its selector byte.
        const CERT: &[u8] = &[
            10, 84, 82, 65, 67, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 36, 208, 13, 10, 214, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 6, 239, 239, 239, 239, 239, 239, 239, 239, 239, 234, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239,
            239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239,
            239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 239, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255,
            255, 255, 255, 224, 146, 246, 65, 246, 10, 255, 255, 255, 255, 255, 13, 10, 13, 0, 0,
        ];
        let _ = parse(CERT);
    }
}
