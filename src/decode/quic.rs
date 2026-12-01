//! QUIC long-header packets. Initial packets are encrypted with keys derived
//! from public values (RFC 9001 §5.2), so their contents (the TLS Client Hello
//! with the server name, and the Server Hello) can be read by anyone.

use std::fmt::Write as _;

use crate::crypto::{aes_gcm_open, hkdf_expand_label, hkdf_extract, Aes, Hash};

pub const V1: u32 = 0x0000_0001;
pub const V2: u32 = 0x6b33_43cf;

fn salt(version: u32) -> Option<&'static [u8]> {
    Some(match version {
        V1 => &[0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a],
        V2 => &[0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9],
        // draft-29
        0xff00_001d => {
            &[0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99]
        }
        _ => return None,
    })
}

pub fn version_name(v: u32) -> String {
    match v {
        0 => "version negotiation".into(),
        V1 => "QUIC v1".into(),
        V2 => "QUIC v2".into(),
        v if v >> 8 == 0xff0000 => format!("draft-{}", v & 0xff),
        v => format!("0x{v:08x}"),
    }
}

/// Read a QUIC variable-length integer.
pub fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
    let first = *b.get(*p)?;
    let len = 1usize << (first >> 6);
    let bytes = b.get(*p..*p + len)?;
    let mut v = (first & 0x3f) as u64;
    for &x in &bytes[1..] {
        v = (v << 8) | x as u64;
    }
    *p += len;
    Some(v)
}

struct Keys {
    aes: Aes,
    iv: [u8; 12],
    hp: Aes,
}

fn initial_keys(version: u32, odcid: &[u8], server: bool) -> Option<Keys> {
    let initial = hkdf_extract(Hash::Sha256, salt(version)?, odcid);
    let secret = hkdf_expand_label(Hash::Sha256, &initial, if server { "server in" } else { "client in" }, &[], 32);
    let (kl, il, hl) = if version == V2 { ("quicv2 key", "quicv2 iv", "quicv2 hp") } else { ("quic key", "quic iv", "quic hp") };
    Some(Keys {
        aes: Aes::new(&hkdf_expand_label(Hash::Sha256, &secret, kl, &[], 16))?,
        iv: hkdf_expand_label(Hash::Sha256, &secret, il, &[], 12).try_into().ok()?,
        hp: Aes::new(&hkdf_expand_label(Hash::Sha256, &secret, hl, &[], 16))?,
    })
}

/// One long-header packet from a datagram.
#[derive(Clone, Debug, Default)]
pub struct LongPacket {
    pub version: u32,
    /// "Initial", "0-RTT", "Handshake", "Retry" or "Version Negotiation".
    pub kind: &'static str,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub len: usize,
    /// Set when this Initial packet could be decrypted.
    pub decrypted: Option<Initial>,
}

#[derive(Clone, Debug, Default)]
pub struct Initial {
    pub packet_number: u64,
    /// CRYPTO frame pieces: (offset, data).
    pub crypto: Vec<(u64, Vec<u8>)>,
    /// Short names of the frames, e.g. ["CRYPTO", "PADDING", "PING"].
    pub frames: Vec<String>,
    pub from_server: bool,
}

pub fn packet_kind(version: u32, bits: u8) -> &'static str {
    let t = (bits >> 4) & 3;
    // QUIC v2 rotates the type numbers.
    let t = if version == V2 { (t + 3) % 4 } else { t };
    match t {
        0 => "Initial",
        1 => "0-RTT",
        2 => "Handshake",
        _ => "Retry",
    }
}

/// Parse the long-header packets in a UDP datagram. Initial packets are
/// decrypted with keys for `odcid` (the client's first Destination
/// Connection ID); when None, each packet's own DCID is tried as client keys.
pub fn parse_datagram(d: &[u8], odcid: Option<&[u8]>) -> Vec<LongPacket> {
    let mut out = Vec::new();
    let mut rest = d;
    while rest.len() > 7 && rest[0] & 0x80 != 0 && out.len() < 8 {
        let Some((pkt, used)) = long_packet(rest, odcid) else { break };
        out.push(pkt);
        rest = &rest[used.min(rest.len())..];
    }
    out
}

fn long_packet(b: &[u8], odcid: Option<&[u8]>) -> Option<(LongPacket, usize)> {
    let version = u32::from_be_bytes(b.get(1..5)?.try_into().ok()?);
    let mut p = 5;
    let dl = *b.get(p)? as usize;
    let dcid = b.get(p + 1..p + 1 + dl)?.to_vec();
    p += 1 + dl;
    let sl = *b.get(p)? as usize;
    let scid = b.get(p + 1..p + 1 + sl)?.to_vec();
    p += 1 + sl;
    if version == 0 {
        let pkt = LongPacket { version, kind: "Version Negotiation", dcid, scid, len: b.len(), decrypted: None };
        return Some((pkt, b.len()));
    }
    let kind = packet_kind(version, b[0]);
    if kind == "Retry" {
        let pkt = LongPacket { version, kind, dcid, scid, len: b.len(), decrypted: None };
        return Some((pkt, b.len()));
    }
    if kind == "Initial" {
        let tl = varint(b, &mut p)? as usize;
        p += tl;
    }
    let length = varint(b, &mut p)? as usize;
    let pn_offset = p;
    let total = pn_offset + length;
    let mut pkt = LongPacket { version, kind, dcid: dcid.clone(), scid, len: total.min(b.len()), decrypted: None };
    if kind == "Initial" && total <= b.len() {
        // Try as the client (keys from its own DCID or the given one), then as the server.
        let candidates: Vec<(Vec<u8>, bool)> = match odcid {
            Some(o) => vec![(o.to_vec(), false), (o.to_vec(), true)],
            None => vec![(dcid, false)],
        };
        for (cid, server) in candidates {
            if let Some(keys) = initial_keys(version, &cid, server) {
                if let Some(mut init) = decrypt(&b[..total], pn_offset, &keys) {
                    init.from_server = server;
                    pkt.decrypted = Some(init);
                    break;
                }
            }
        }
    }
    Some((pkt, total))
}

fn decrypt(pkt: &[u8], pn_offset: usize, k: &Keys) -> Option<Initial> {
    let sample: [u8; 16] = pkt.get(pn_offset + 4..pn_offset + 20)?.try_into().ok()?;
    let mut mask = sample;
    k.hp.encrypt_block(&mut mask);
    let mut header = pkt[..pn_offset + 4].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = (header[0] & 3) as usize + 1;
    header.truncate(pn_offset + pn_len);
    let mut pn = 0u64;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | header[pn_offset + i] as u64;
    }
    let mut nonce = k.iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let plain = aes_gcm_open(&k.aes, &nonce, &header, &pkt[pn_offset + pn_len..])?;
    let mut init = Initial { packet_number: pn, ..Default::default() };
    frames(&plain, &mut init);
    Some(init)
}

fn frames(b: &[u8], init: &mut Initial) {
    let mut p = 0;
    let note = |name: &str, init: &mut Initial| {
        if init.frames.last().map(String::as_str) != Some(name) {
            init.frames.push(name.to_string());
        }
    };
    while p < b.len() {
        let Some(t) = varint(b, &mut p) else { return };
        match t {
            0x00 => note("PADDING", init),
            0x01 => note("PING", init),
            0x02 | 0x03 => {
                note("ACK", init);
                let (Some(_), Some(_), Some(count), Some(_)) = (varint(b, &mut p), varint(b, &mut p), varint(b, &mut p), varint(b, &mut p))
                else {
                    return;
                };
                for _ in 0..count.min(1000) {
                    if varint(b, &mut p).is_none() || varint(b, &mut p).is_none() {
                        return;
                    }
                }
                if t == 0x03 {
                    for _ in 0..3 {
                        if varint(b, &mut p).is_none() {
                            return;
                        }
                    }
                }
            }
            0x06 => {
                note("CRYPTO", init);
                let (Some(off), Some(len)) = (varint(b, &mut p), varint(b, &mut p)) else { return };
                let Some(data) = b.get(p..p + len as usize) else { return };
                init.crypto.push((off, data.to_vec()));
                p += len as usize;
            }
            0x1c | 0x1d => {
                note("CONNECTION_CLOSE", init);
                return;
            }
            _ => {
                note(&format!("frame 0x{t:x}"), init);
                return;
            }
        }
    }
}

/// Join CRYPTO pieces into the contiguous data starting at offset 0.
pub fn assemble(pieces: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut sorted: Vec<&(u64, Vec<u8>)> = pieces.iter().collect();
    sorted.sort_by_key(|(o, _)| *o);
    let mut out: Vec<u8> = Vec::new();
    for (off, data) in sorted {
        let off = *off as usize;
        if off > out.len() {
            break;
        }
        let end = off + data.len();
        if end > out.len() {
            out.extend_from_slice(&data[out.len() - off..]);
        }
    }
    out
}

/// Short description of one datagram, plus the Client Hello server name when
/// this datagram alone carries it.
pub fn describe_datagram(d: &[u8]) -> (String, Option<String>) {
    let pkts = parse_datagram(d, None);
    let mut s = String::new();
    let mut crypto = Vec::new();
    for p in &pkts {
        let _ = write!(s, "{} {} packet, {} bytes", version_name(p.version), p.kind, p.len);
        let _ = write!(s, "\n  DCID {}  SCID {}", crate::crypto::hex(&p.dcid), crate::crypto::hex(&p.scid));
        match &p.decrypted {
            Some(i) => {
                let _ = write!(s, "\n  Packet number {}, frames: {}", i.packet_number, i.frames.join(", "));
                crypto.extend(i.crypto.iter().cloned());
            }
            None if p.kind == "Initial" => s.push_str("\n  (server Initial: needs the client's first packet to decrypt; see the stream)"),
            None => {}
        }
        s.push('\n');
    }
    let hs = assemble(&crypto);
    let mut sni = None;
    if !hs.is_empty() {
        for (t, body, _) in super::tls::handshake_messages(&hs) {
            if t == 1 {
                if let Some(ch) = super::tls::parse_client_hello(body) {
                    sni = ch.sni.clone();
                }
            }
        }
        let _ = write!(s, "\n{}", super::tls::handshake_details(&hs, &[], true));
    }
    (s, sni)
}

/// Handshake details for a whole QUIC connection (client datagrams in order,
/// server datagrams in order).
pub fn describe_connection(client: &[&[u8]], server: &[&[u8]]) -> Option<String> {
    let first = parse_datagram(client.first()?, None);
    let odcid = first.iter().find(|p| p.kind == "Initial")?.dcid.clone();
    let mut c_crypto = Vec::new();
    let mut s_crypto = Vec::new();
    let mut version = 0;
    let mut counts = (0usize, 0usize);
    for d in client.iter().take(50) {
        for p in parse_datagram(d, Some(&odcid)) {
            version = p.version;
            if let Some(i) = p.decrypted.filter(|i| !i.from_server) {
                counts.0 += 1;
                c_crypto.extend(i.crypto);
            }
        }
    }
    for d in server.iter().take(50) {
        for p in parse_datagram(d, Some(&odcid)) {
            if let Some(i) = p.decrypted.filter(|i| i.from_server) {
                counts.1 += 1;
                s_crypto.extend(i.crypto);
            }
        }
    }
    if counts.0 == 0 {
        return None;
    }
    let mut s = format!(
        "{} connection, original DCID {}\nDecrypted Initial packets: {} from the client, {} from the server\n\n",
        version_name(version),
        crate::crypto::hex(&odcid),
        counts.0,
        counts.1
    );
    s.push_str(&super::tls::handshake_details(&assemble(&c_crypto), &assemble(&s_crypto), true));
    s.push_str("\nEverything after the Initial packets is encrypted with keys only the two ends know.");
    Some(s)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::crypto::{aes_gcm_seal, unhex};

    /// Build a client Initial packet carrying `crypto` (tests and the sample).
    pub fn client_initial(dcid: &[u8], crypto: &[u8], pn: u32) -> Vec<u8> {
        let k = initial_keys(V1, dcid, false).unwrap();
        let mut payload = vec![0x06, 0x00];
        payload.extend_from_slice(&[0x40 | (crypto.len() >> 8) as u8, crypto.len() as u8]);
        payload.extend_from_slice(crypto);
        payload.resize(payload.len().max(1162), 0);
        let mut hdr = vec![0xc3];
        hdr.extend_from_slice(&V1.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0);
        hdr.push(0); // token length
        let length = 4 + payload.len() + 16;
        hdr.extend_from_slice(&[0x40 | (length >> 8) as u8, length as u8]);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn.to_be_bytes());
        let mut nonce = k.iv;
        for (i, b) in (pn as u64).to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let sealed = aes_gcm_seal(&k.aes, &nonce, &hdr, &payload);
        let mut pkt = hdr;
        pkt.extend_from_slice(&sealed);
        let mut mask: [u8; 16] = pkt[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        k.hp.encrypt_block(&mut mask);
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    #[test]
    fn rfc9001_client_initial_header_protection() {
        // RFC 9001 A.2: protected header bytes of the client Initial.
        let k = initial_keys(V1, &unhex("8394c8f03e515708").unwrap(), false).unwrap();
        let mut sample: [u8; 16] = unhex("d1b1c98dd7689fb8ec11d242b123dc9b").unwrap().try_into().unwrap();
        k.hp.encrypt_block(&mut sample);
        assert_eq!(crate::crypto::hex(&sample[..5]), "437b9aec36");
    }

    #[test]
    fn roundtrip_client_hello() {
        let ch = crate::decode::tls::tests::client_hello_record("quic.example");
        let hs = &ch[5..]; // handshake message without the record header
        let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let half = hs.len() / 2;
        let p1 = client_initial(&dcid, &hs[..half], 0);
        let (s, sni) = describe_datagram(&p1);
        assert!(s.contains("QUIC v1 Initial packet"), "{s}");
        assert!(s.contains("CRYPTO"), "{s}");
        // Only the first half: the server name may or may not be in it.
        let _ = sni;
        let full = client_initial(&dcid, hs, 1);
        let (s, sni) = describe_datagram(&full);
        assert_eq!(sni.as_deref(), Some("quic.example"), "{s}");
        assert!(s.contains("JA4: q13d"), "{s}");
        let conn = describe_connection(&[&full], &[]).unwrap();
        assert!(conn.contains("Server name: quic.example"), "{conn}");
    }

    #[test]
    fn crypto_assembly() {
        let pieces = vec![(5u64, b"fghij".to_vec()), (0, b"abcde".to_vec()), (3, b"defg".to_vec()), (20, b"zz".to_vec())];
        assert_eq!(assemble(&pieces), b"abcdefghij");
    }
}
