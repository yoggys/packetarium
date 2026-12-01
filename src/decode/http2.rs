//! HTTP/2 (RFC 9113) with HPACK header compression (RFC 7541): frames are
//! parsed per direction, header blocks decoded, and each stream's request and
//! response collected, so decrypted HTTPS traffic from browsers reads like HTTP/1.

use std::collections::{BTreeMap, VecDeque};

use super::hpack_tables::{HUFFMAN, STATIC};
use super::http::Message;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub fn looks_like_h2(client: &[u8]) -> bool {
    client.starts_with(PREFACE)
}

// ───────────────────────────── HPACK ─────────────────────────────

/// Huffman decoding tree: nodes of (child for 0, child for 1); leaves are 256 + symbol.
struct Huffman {
    nodes: Vec<[u16; 2]>,
}

const EMPTY: u16 = u16::MAX;

impl Huffman {
    fn build() -> Self {
        let mut nodes: Vec<[u16; 2]> = vec![[EMPTY, EMPTY]];
        for (sym, &(code, len)) in HUFFMAN.iter().enumerate() {
            let mut n = 0usize;
            for i in (0..len).rev() {
                let bit = ((code >> i) & 1) as usize;
                if i == 0 {
                    nodes[n][bit] = 0x8000 | sym as u16;
                } else {
                    if nodes[n][bit] == EMPTY {
                        nodes.push([EMPTY, EMPTY]);
                        nodes[n][bit] = (nodes.len() - 1) as u16;
                    }
                    n = nodes[n][bit] as usize;
                }
            }
        }
        Huffman { nodes }
    }

    fn decode(&self, data: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(data.len() * 8 / 5);
        let mut n = 0usize;
        for &byte in data {
            for i in (0..8).rev() {
                let next = self.nodes[n][((byte >> i) & 1) as usize];
                if next == EMPTY {
                    return None;
                }
                if next & 0x8000 != 0 {
                    out.push((next & 0xff) as u8);
                    n = 0;
                } else {
                    n = next as usize;
                }
            }
        }
        // Leftover bits must be the EOS prefix (all ones, < 8 bits); not checked strictly.
        Some(out)
    }
}

fn huffman() -> &'static Huffman {
    static H: std::sync::OnceLock<Huffman> = std::sync::OnceLock::new();
    H.get_or_init(Huffman::build)
}

/// Decode an HPACK / QPACK Huffman-coded string.
pub(super) fn huffman_decode(data: &[u8]) -> Option<Vec<u8>> {
    huffman().decode(data)
}

/// HPACK decoder state for one direction.
pub struct Hpack {
    dynamic: VecDeque<(String, String)>,
    size: usize,
    max_size: usize,
}

impl Default for Hpack {
    fn default() -> Self {
        Hpack { dynamic: VecDeque::new(), size: 0, max_size: 4096 }
    }
}

/// An integer with an N-bit prefix (RFC 7541 §5.1; QPACK uses the same form, with prefixes up to 8 bits).
pub(super) fn int(b: &[u8], p: &mut usize, prefix: u8) -> Option<usize> {
    let mask = ((1u16 << prefix) - 1) as u8;
    let first = (*b.get(*p)? & mask) as usize;
    *p += 1;
    if first < mask as usize {
        return Some(first);
    }
    let mut v = first;
    let mut shift = 0;
    loop {
        let x = *b.get(*p)?;
        *p += 1;
        v = v.checked_add(((x & 0x7f) as usize).checked_shl(shift)?)?;
        if x & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

fn string(b: &[u8], p: &mut usize) -> Option<String> {
    let huff = *b.get(*p)? & 0x80 != 0;
    let len = int(b, p, 7)?;
    let raw = b.get(*p..*p + len)?;
    *p += len;
    let bytes = if huff { huffman().decode(raw)? } else { raw.to_vec() };
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

impl Hpack {
    fn get(&self, idx: usize) -> Option<(String, String)> {
        if idx == 0 {
            return None;
        }
        if idx <= STATIC.len() {
            let (n, v) = STATIC[idx - 1];
            return Some((n.to_string(), v.to_string()));
        }
        self.dynamic.get(idx - STATIC.len() - 1).cloned()
    }

    fn insert(&mut self, name: String, value: String) {
        let sz = name.len() + value.len() + 32;
        self.dynamic.push_front((name, value));
        self.size += sz;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            match self.dynamic.pop_back() {
                Some((n, v)) => self.size -= n.len() + v.len() + 32,
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }

    /// Decode one header block.
    pub fn decode(&mut self, b: &[u8]) -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut p = 0;
        while p < b.len() {
            let x = b[p];
            if x & 0x80 != 0 {
                // Indexed field
                let idx = int(b, &mut p, 7)?;
                out.push(self.get(idx)?);
            } else if x & 0xc0 == 0x40 {
                // Literal with incremental indexing
                let idx = int(b, &mut p, 6)?;
                let name = if idx == 0 { string(b, &mut p)? } else { self.get(idx)?.0 };
                let value = string(b, &mut p)?;
                self.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if x & 0xe0 == 0x20 {
                // Dynamic table size update
                self.max_size = int(b, &mut p, 5)?;
                self.evict();
            } else {
                // Literal without indexing / never indexed
                let idx = int(b, &mut p, 4)?;
                let name = if idx == 0 { string(b, &mut p)? } else { self.get(idx)?.0 };
                let value = string(b, &mut p)?;
                out.push((name, value));
            }
        }
        Some(out)
    }
}

// ───────────────────────────── frames ─────────────────────────────

#[derive(Clone, Debug)]
pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
    /// Offset of the frame in the direction's data.
    pub offset: usize,
}

pub fn frame_name(t: u8) -> &'static str {
    match t {
        0 => "DATA",
        1 => "HEADERS",
        2 => "PRIORITY",
        3 => "RST_STREAM",
        4 => "SETTINGS",
        5 => "PUSH_PROMISE",
        6 => "PING",
        7 => "GOAWAY",
        8 => "WINDOW_UPDATE",
        9 => "CONTINUATION",
        _ => "unknown",
    }
}

/// Frames in one direction (the client's data starts with the preface).
pub fn frames(data: &[u8]) -> Vec<Frame> {
    let mut p = if data.starts_with(PREFACE) { PREFACE.len() } else { 0 };
    let mut out = Vec::new();
    while p + 9 <= data.len() {
        let len = ((data[p] as usize) << 16) | ((data[p + 1] as usize) << 8) | data[p + 2] as usize;
        let kind = data[p + 3];
        if kind > 9 && out.is_empty() {
            break;
        }
        let end = (p + 9 + len).min(data.len());
        out.push(Frame {
            kind,
            flags: data[p + 4],
            stream: u32::from_be_bytes([data[p + 5] & 0x7f, data[p + 6], data[p + 7], data[p + 8]]),
            payload: data[p + 9..end].to_vec(),
            offset: p,
        });
        p += 9 + len;
    }
    out
}

/// Strip padding / priority fields from a HEADERS, PUSH_PROMISE or DATA payload.
fn content(f: &Frame) -> &[u8] {
    let mut b = &f.payload[..];
    let mut pad = 0;
    if f.flags & 0x8 != 0 && f.kind != 4 {
        pad = *b.first().unwrap_or(&0) as usize;
        b = b.get(1..).unwrap_or(&[]);
    }
    if f.kind == 1 && f.flags & 0x20 != 0 {
        b = b.get(5..).unwrap_or(&[]);
    }
    if f.kind == 5 {
        b = b.get(4..).unwrap_or(&[]);
    }
    &b[..b.len().saturating_sub(pad)]
}

/// One request / response exchange on a stream.
#[derive(Clone, Debug, Default)]
pub struct Exchange {
    pub stream: u32,
    pub request: Option<Message>,
    pub response: Option<Message>,
    /// Offsets of the first frames (client data, server data), for timestamps.
    pub request_at: Option<usize>,
    pub response_at: Option<usize>,
    pub reset: bool,
}

fn to_message(headers: Vec<(String, String)>, is_request: bool) -> Message {
    let pseudo = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
    let first_line = if is_request {
        let path = pseudo(":path");
        format!("{} {} HTTP/2", pseudo(":method"), if path.is_empty() { "/".into() } else { path })
    } else {
        format!("HTTP/2 {}", pseudo(":status"))
    };
    let mut hs: Vec<(String, String)> = Vec::new();
    let authority = pseudo(":authority");
    if is_request && !authority.is_empty() {
        hs.push(("host".into(), authority));
    }
    hs.extend(headers.into_iter().filter(|(k, _)| !k.starts_with(':')));
    Message { first_line, headers: hs, body: Vec::new(), complete: false, is_request, chunked: false }
}

/// A header block being collected: (stream, fragment, end_stream, promised stream, offset).
type PendingBlock = (u32, Vec<u8>, bool, Option<u32>, usize);

/// Decode both directions into exchanges, ordered by stream id. Also returns a
/// short description of connection-level frames.
pub fn exchanges(client: &[u8], server: &[u8]) -> (Vec<Exchange>, String) {
    let mut by_stream: BTreeMap<u32, Exchange> = BTreeMap::new();
    let mut notes: Vec<String> = Vec::new();
    for (is_client, data) in [(true, client), (false, server)] {
        let mut hpack = Hpack::default();
        let mut block: Option<PendingBlock> = None;
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for f in frames(data) {
            *counts.entry(frame_name(f.kind)).or_default() += 1;
            match f.kind {
                1 | 5 => {
                    let promised = (f.kind == 5)
                        .then(|| {
                            f.payload
                                .get(usize::from(f.flags & 0x8 != 0)..)
                                .and_then(|b| b.get(..4))
                                .map(|b| u32::from_be_bytes([b[0] & 0x7f, b[1], b[2], b[3]]))
                        })
                        .flatten();
                    block = Some((f.stream, content(&f).to_vec(), f.flags & 0x1 != 0, promised, f.offset));
                    if f.flags & 0x4 == 0 {
                        continue;
                    }
                }
                9 => {
                    if let Some(b) = block.as_mut() {
                        b.1.extend_from_slice(&f.payload);
                    }
                    if f.flags & 0x4 == 0 {
                        continue;
                    }
                }
                0 => {
                    let ex = by_stream.entry(f.stream).or_insert_with(|| Exchange { stream: f.stream, ..Default::default() });
                    let msg = if is_client { ex.request.as_mut() } else { ex.response.as_mut() };
                    if let Some(m) = msg {
                        m.body.extend_from_slice(content(&f));
                        if f.flags & 0x1 != 0 {
                            m.complete = true;
                        }
                    }
                    continue;
                }
                3 => {
                    by_stream.entry(f.stream).or_insert_with(|| Exchange { stream: f.stream, ..Default::default() }).reset = true;
                    continue;
                }
                _ => continue,
            }
            // A complete header block.
            let Some((sid, frag, end_stream, promised, offset)) = block.take() else { continue };
            let Some(headers) = hpack.decode(&frag) else {
                notes.push(format!("Could not decode a header block on stream {sid} (capture started mid-connection?)"));
                break;
            };
            let target = promised.unwrap_or(sid);
            let ex = by_stream.entry(target).or_insert_with(|| Exchange { stream: target, ..Default::default() });
            if promised.is_some() {
                // Server push: the promised request comes from the server.
                let mut m = to_message(headers, true);
                m.complete = true;
                ex.request = Some(m);
                ex.request_at.get_or_insert(offset);
                continue;
            }
            let slot = if is_client { &mut ex.request } else { &mut ex.response };
            match slot {
                // Headers after a body are trailers.
                Some(m) => {
                    m.headers.extend(headers.into_iter().filter(|(k, _)| !k.starts_with(':')));
                    m.complete |= end_stream;
                }
                None => {
                    let informational = !is_client && headers.iter().any(|(k, v)| k == ":status" && v.starts_with('1'));
                    if !informational {
                        let mut m = to_message(headers, is_client);
                        m.complete = end_stream;
                        *slot = Some(m);
                        if is_client {
                            ex.request_at.get_or_insert(offset);
                        } else {
                            ex.response_at.get_or_insert(offset);
                        }
                    }
                }
            }
        }
        let summary: Vec<String> = counts.iter().map(|(k, n)| format!("{k} ×{n}")).collect();
        notes.push(format!("{} frames: {}", if is_client { "Client" } else { "Server" }, summary.join(", ")));
    }
    let list: Vec<Exchange> = by_stream.into_values().filter(|e| e.request.is_some() || e.response.is_some()).collect();
    (list, notes.join("\n"))
}

/// Content-decoded body (gzip / deflate), or the raw body.
pub fn decoded_body(m: &Message, infl: super::Inflater) -> Vec<u8> {
    match super::http::header(&m.headers, "content-encoding").map(|e| e.trim().to_ascii_lowercase()) {
        Some(enc) if enc != "identity" && !enc.is_empty() => infl(&enc, &m.body).unwrap_or_else(|| m.body.clone()),
        _ => m.body.clone(),
    }
}

pub fn is_grpc(m: &Message) -> bool {
    super::http::header(&m.headers, "content-type").is_some_and(|c| c.starts_with("application/grpc"))
}

/// Sections for the Decoded tab: each request and response, gRPC messages
/// decoded as Protobuf, and a frame summary.
pub fn sections(client: &[u8], server: &[u8], infl: super::Inflater) -> Vec<super::Section> {
    let (ex, notes) = exchanges(client, server);
    let mut out = Vec::new();
    for e in &ex {
        for (arrow, m) in [("→", &e.request), ("←", &e.response)] {
            let Some(m) = m else { continue };
            out.push(super::http_section(format!("{arrow} stream {}: {}", e.stream, m.first_line), m, infl));
            if is_grpc(m) {
                for (i, (compressed, msg)) in grpc_messages(&m.body).into_iter().enumerate() {
                    let title =
                        format!("{arrow} stream {} gRPC message {}{}", e.stream, i + 1, if compressed { " (compressed)" } else { "" });
                    let mut sec = super::Section::new(title, super::hexdump(msg, 4096));
                    if let Some(j) = super::formats::protobuf(msg) {
                        sec.body = j.pretty();
                        sec.json = Some(j);
                    }
                    out.push(sec);
                }
            }
        }
        if e.reset {
            out.push(super::Section::new(format!("stream {}", e.stream), "Reset (RST_STREAM)"));
        }
    }
    out.push(super::Section::new("HTTP/2 frames", notes));
    out
}

/// The Messages tab for HTTP/2: one message per request / response body (or
/// per gRPC message), labelled with the method, path and status.
pub fn message_list(
    client: &super::frames::DirBuf,
    server: &super::frames::DirBuf,
    infl: super::Inflater,
) -> Option<super::frames::MessageList> {
    use super::frames::{body_message, DirBuf, MessageList};
    if !looks_like_h2(&client.data) {
        return None;
    }
    let (ex, _) = exchanges(&client.data, &server.data);
    let mut bufs = [DirBuf::default(), DirBuf::default()];
    let mut messages = Vec::new();
    for e in &ex {
        for (is_req, m, at) in [(true, &e.request, e.request_at), (false, &e.response, e.response_at)] {
            let Some(m) = m else { continue };
            let raw = if is_req { client } else { server };
            let ts = raw.ts_at(at.unwrap_or(0));
            let label = if is_req {
                m.first_line.trim_end_matches(" HTTP/2").to_string()
            } else {
                let ct = super::http::header(&m.headers, "content-type").unwrap_or("");
                format!("{} {ct}", m.first_line.trim_start_matches("HTTP/2 "))
            };
            let body = decoded_body(m, infl);
            let parts: Vec<Vec<u8>> = if is_grpc(m) {
                grpc_messages(&body).into_iter().map(|(_, b)| b.to_vec()).collect()
            } else if body.is_empty() {
                // No body: show the headers instead.
                vec![m.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n").into_bytes()]
            } else {
                vec![body]
            };
            let buf = &mut bufs[usize::from(!is_req)];
            for part in parts {
                let start = buf.data.len();
                buf.chunk_starts.push((start, ts));
                buf.data.extend_from_slice(&part);
                let end = buf.data.len();
                messages.push(body_message(buf, is_req, start..end, ts, Some(e.stream), &label, !m.complete, infl));
            }
        }
    }
    messages.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    let [c, s] = bufs;
    Some(MessageList { client: c, server: s, framing: [None, None], messages, label: Some(format!("HTTP/2 · {} streams", ex.len())) })
}

/// gRPC bodies: 5-byte prefixed messages (compressed flag + length).
pub fn grpc_messages(body: &[u8]) -> Vec<(bool, &[u8])> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 5 <= body.len() {
        let len = u32::from_be_bytes([body[p + 1], body[p + 2], body[p + 3], body[p + 4]]) as usize;
        let end = (p + 5 + len).min(body.len());
        out.push((body[p] == 1, &body[p + 5..end]));
        p += 5 + len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        crate::crypto::unhex(&s.replace(' ', "")).unwrap()
    }

    #[test]
    fn rfc7541_c4_requests_with_huffman() {
        // RFC 7541 C.4: three requests sharing one dynamic table.
        let mut d = Hpack::default();
        let r1 = d.decode(&h("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")).unwrap();
        assert_eq!(
            r1,
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
            ]
        );
        let r2 = d.decode(&h("8286 84be 5886 a8eb 1064 9cbf")).unwrap();
        assert_eq!(r2.last().unwrap(), &("cache-control".to_string(), "no-cache".to_string()));
        assert_eq!(r2[3].1, "www.example.com");
        let r3 = d.decode(&h("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")).unwrap();
        assert_eq!(r3[1].1, "https");
        assert_eq!(r3[2].1, "/index.html");
        assert_eq!(r3.last().unwrap(), &("custom-key".to_string(), "custom-value".to_string()));
        assert_eq!(d.size, 164);
    }

    #[test]
    fn grpc_split() {
        let body = [0u8, 0, 0, 0, 2, 8, 1, 1, 0, 0, 0, 1, 7];
        let m = grpc_messages(&body);
        assert_eq!(m, vec![(false, &[8u8, 1][..]), (true, &[7u8][..])]);
    }
}
