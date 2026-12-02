//! HTTP/3 (RFC 9114) inside a decrypted QUIC connection, with QPACK header
//! compression (RFC 9204), so requests and responses read like HTTP/1 and HTTP/2.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::frames::{body_message, DirBuf, MessageList};
use super::http::Message;
use super::quic::varint;
use super::{http2, Inflater, Section};
use crate::stream::Stream;

/// QPACK static table (RFC 9204 appendix A).
const STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Most dynamic table entries kept per encoder.
const MAX_ENTRIES: usize = 100_000;

fn static_entry(i: usize) -> Option<(String, String)> {
    STATIC.get(i).map(|(n, v)| (n.to_string(), v.to_string()))
}

/// A string whose Huffman flag sits just above an N-bit length prefix.
fn string(b: &[u8], p: &mut usize, prefix: u8) -> Option<String> {
    let huffman = *b.get(*p)? & (1 << prefix) != 0;
    let len = http2::int(b, p, prefix)?;
    let raw = b.get(*p..p.checked_add(len)?)?;
    *p += len;
    let bytes = if huffman { http2::huffman_decode(raw)? } else { raw.to_vec() };
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// QPACK decoding for one side's header blocks: the dynamic table built from
/// that side's encoder stream, with every entry ever inserted kept by its
/// absolute index (so eviction never loses an entry a header block refers to).
#[derive(Default)]
pub struct Qpack {
    entries: Vec<(String, String)>,
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY sent by the other side (the decoder); 0 if unknown.
    pub max_capacity: u64,
}

impl Qpack {
    /// Read encoder stream instructions (RFC 9204 §4.3).
    pub fn encoder_stream(&mut self, b: &[u8]) {
        let mut p = 0;
        while p < b.len() && self.entries.len() < MAX_ENTRIES {
            if self.instruction(b, &mut p).is_none() {
                break;
            }
        }
    }

    fn instruction(&mut self, b: &[u8], p: &mut usize) -> Option<()> {
        let x = *b.get(*p)?;
        if x & 0x80 != 0 {
            // Insert with name reference (T: static table, else relative to the newest entry)
            let idx = http2::int(b, p, 6)?;
            let name = if x & 0x40 != 0 { static_entry(idx)?.0 } else { self.relative(idx)?.0 };
            let value = string(b, p, 7)?;
            self.entries.push((name, value));
        } else if x & 0x40 != 0 {
            // Insert with literal name
            let name = string(b, p, 5)?;
            let value = string(b, p, 7)?;
            self.entries.push((name, value));
        } else if x & 0x20 != 0 {
            // Set dynamic table capacity
            http2::int(b, p, 5)?;
        } else {
            // Duplicate
            let idx = http2::int(b, p, 5)?;
            let e = self.relative(idx)?;
            self.entries.push(e);
        }
        Some(())
    }

    fn relative(&self, idx: usize) -> Option<(String, String)> {
        self.entries.get(self.entries.len().checked_sub(1)?.checked_sub(idx)?).cloned()
    }

    fn absolute(&self, i: usize) -> (String, String) {
        self.entries.get(i).cloned().unwrap_or_else(|| (format!("[dynamic table entry {i} not captured]"), String::new()))
    }

    /// The Required Insert Count of a header block (RFC 9204 §4.5.1.1).
    fn required_insert_count(&self, encoded: usize) -> Option<usize> {
        if encoded == 0 {
            return Some(0);
        }
        let max_entries = usize::try_from(self.max_capacity / 32).ok()?;
        if max_entries == 0 {
            // The decoder's limit wasn't captured: assume the count never wrapped.
            return Some(encoded - 1);
        }
        let full_range = max_entries.checked_mul(2)?;
        if encoded > full_range {
            return None;
        }
        let max_value = self.entries.len().checked_add(max_entries)?;
        let max_wrapped = max_value / full_range * full_range;
        let mut count = (max_wrapped + encoded).checked_sub(1)?;
        if count > max_value {
            if count <= full_range {
                return None;
            }
            count -= full_range;
        }
        (count != 0).then_some(count)
    }

    /// Decode one field section (a HEADERS frame's payload).
    pub fn field_section(&self, b: &[u8]) -> Option<Vec<(String, String)>> {
        let mut p = 0;
        let required = self.required_insert_count(http2::int(b, &mut p, 8)?)?;
        let negative = *b.get(p)? & 0x80 != 0;
        let delta = http2::int(b, &mut p, 7)?;
        let base = if negative { required.checked_sub(delta)?.checked_sub(1)? } else { required.checked_add(delta)? };
        let mut out = Vec::new();
        while p < b.len() {
            let x = b[p];
            if x & 0x80 != 0 {
                // Indexed field line
                let idx = http2::int(b, &mut p, 6)?;
                out.push(if x & 0x40 != 0 { static_entry(idx)? } else { self.absolute(base.checked_sub(1)?.checked_sub(idx)?) });
            } else if x & 0x40 != 0 {
                // Literal field line with name reference
                let idx = http2::int(b, &mut p, 4)?;
                let name = if x & 0x10 != 0 { static_entry(idx)?.0 } else { self.absolute(base.checked_sub(1)?.checked_sub(idx)?).0 };
                out.push((name, string(b, &mut p, 7)?));
            } else if x & 0x20 != 0 {
                // Literal field line with literal name
                let name = string(b, &mut p, 3)?;
                out.push((name, string(b, &mut p, 7)?));
            } else if x & 0x10 != 0 {
                // Indexed field line with post-base index
                let idx = http2::int(b, &mut p, 4)?;
                out.push(self.absolute(base.checked_add(idx)?));
            } else {
                // Literal field line with post-base name reference
                let idx = http2::int(b, &mut p, 3)?;
                let name = self.absolute(base.checked_add(idx)?).0;
                out.push((name, string(b, &mut p, 7)?));
            }
        }
        Some(out)
    }
}

/// HTTP/3 frames: (type, payload). The flag is false when the data ends inside a frame.
pub fn frames(b: &[u8]) -> (Vec<(u64, &[u8])>, bool) {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let mut q = p;
        let (Some(t), Some(len)) = (varint(b, &mut q), varint(b, &mut q)) else { break };
        let Some(payload) = usize::try_from(len).ok().and_then(|l| b.get(q..q.checked_add(l)?)) else { break };
        out.push((t, payload));
        p = q + payload.len();
    }
    let whole = p == b.len();
    (out, whole)
}

/// One QUIC stream's data in each direction, and when each direction started.
#[derive(Default)]
struct QStream {
    data: [Vec<u8>; 2],
    ts: [Option<f64>; 2],
}

/// A request and its response on one bidirectional stream.
pub struct Exchange {
    pub stream: u64,
    pub request: Option<Message>,
    pub response: Option<Message>,
    pub ts: [f64; 2],
}

/// What HTTP/3 carried on a connection.
pub struct Connection {
    pub exchanges: Vec<Exchange>,
    /// SETTINGS per side (client, server).
    pub settings: [Vec<(u64, u64)>; 2],
    pub inserts: [usize; 2],
    pub notes: Vec<String>,
}

fn setting_name(id: u64) -> String {
    match id {
        0x01 => "QPACK_MAX_TABLE_CAPACITY".into(),
        0x06 => "MAX_FIELD_SECTION_SIZE".into(),
        0x07 => "QPACK_BLOCKED_STREAMS".into(),
        0x08 => "ENABLE_CONNECT_PROTOCOL".into(),
        0x33 => "H3_DATAGRAM".into(),
        id => format!("0x{id:x}"),
    }
}

/// Header fields to a message like HTTP/1's, as HTTP/2 does it.
fn to_message(fields: Vec<(String, String)>, is_request: bool, body: Vec<u8>, complete: bool) -> Message {
    let pseudo = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
    let first_line = if is_request {
        let path = pseudo(":path");
        format!("{} {} HTTP/3", pseudo(":method"), if path.is_empty() { "/".into() } else { path })
    } else {
        format!("HTTP/3 {}", pseudo(":status"))
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    let authority = pseudo(":authority");
    if is_request && !authority.is_empty() {
        headers.push(("host".into(), authority));
    }
    headers.extend(fields.into_iter().filter(|(k, _)| !k.starts_with(':')));
    Message { first_line, headers, body, complete, is_request, chunked: false }
}

/// A request or response from one direction of a bidirectional stream.
fn message(data: &[u8], is_request: bool, qpack: &Qpack) -> Option<Message> {
    let (frames, whole) = frames(data);
    let mut fields: Option<Vec<(String, String)>> = None;
    let mut body = Vec::new();
    for (t, payload) in frames {
        match t {
            0x01 => {
                let f = qpack
                    .field_section(payload)
                    .unwrap_or_else(|| vec![("[QPACK field section that can't be decoded]".into(), String::new())]);
                // Interim (1xx) responses come first; trailers come after the body.
                let interim = fields.as_ref().is_some_and(|h| h.iter().any(|(k, v)| k == ":status" && v.starts_with('1')));
                match &mut fields {
                    None => fields = Some(f),
                    Some(h) if interim && body.is_empty() => *h = f,
                    Some(h) => h.extend(f),
                }
            }
            0x00 => body.extend_from_slice(payload),
            _ => {}
        }
    }
    Some(to_message(fields?, is_request, body, whole))
}

/// Read HTTP/3 from QUIC stream data: (sent by the client, timestamp, stream id, bytes).
pub fn connection<'a>(pieces: impl IntoIterator<Item = (bool, f64, u64, &'a [u8])>) -> Connection {
    let mut streams: BTreeMap<u64, QStream> = BTreeMap::new();
    for (from_client, ts, id, data) in pieces {
        let q = streams.entry(id).or_default();
        let d = usize::from(!from_client);
        q.data[d].extend_from_slice(data);
        q.ts[d].get_or_insert(ts);
    }
    let mut conn = Connection { exchanges: Vec::new(), settings: [Vec::new(), Vec::new()], inserts: [0, 0], notes: Vec::new() };
    // Unidirectional streams: control (SETTINGS) and QPACK encoder streams, by the side that opened them.
    let mut qpack = [Qpack::default(), Qpack::default()];
    for (&id, q) in streams.iter().filter(|(id, _)| *id & 2 != 0) {
        let side = usize::from(id & 1 == 1);
        let data = &q.data[side];
        let mut p = 0;
        let Some(kind) = varint(data, &mut p) else { continue };
        let rest = &data[p..];
        match kind {
            0x00 => {
                for (t, payload) in frames(rest).0 {
                    if t == 0x04 {
                        let mut s = 0;
                        while let (Some(k), Some(v)) = (varint(payload, &mut s), varint(payload, &mut s)) {
                            conn.settings[side].push((k, v));
                        }
                    }
                }
            }
            0x02 => qpack[side].encoder_stream(rest),
            0x03 => {}
            0x01 => conn.notes.push(format!("stream {id}: server push (not decoded)")),
            k => conn.notes.push(format!("stream {id}: unidirectional stream of type 0x{k:x}")),
        }
    }
    // Each encoder is limited by the table capacity the other side allows.
    for (side, q) in qpack.iter_mut().enumerate() {
        conn.inserts[side] = q.entries.len();
        q.max_capacity = conn.settings[1 - side].iter().find(|(k, _)| *k == 0x01).map_or(0, |s| s.1);
    }
    for (&id, q) in streams.iter().filter(|(id, _)| *id & 3 == 0) {
        conn.exchanges.push(Exchange {
            stream: id,
            request: message(&q.data[0], true, &qpack[0]),
            response: message(&q.data[1], false, &qpack[1]),
            ts: [q.ts[0].unwrap_or(0.0), q.ts[1].or(q.ts[0]).unwrap_or(0.0)],
        });
    }
    conn
}

/// The HTTP/3 requests of a decrypted QUIC stream copy (for "Copy as curl").
pub fn requests(s: &Stream) -> Vec<Message> {
    exchanges(s).into_iter().filter_map(|e| e.request).collect()
}

/// The HTTP/3 requests and responses of a decrypted QUIC stream copy.
pub fn exchanges(s: &Stream) -> Vec<Exchange> {
    connection(pieces(s)).exchanges
}

/// The pieces of a decrypted QUIC stream copy: its chunks with their QUIC stream ids.
fn pieces(s: &Stream) -> impl Iterator<Item = (bool, f64, u64, &[u8])> {
    s.chunks.iter().zip(&s.quic_ids).map(|(c, &id)| (c.from_client, c.ts, id, c.data.as_slice()))
}

fn describe(conn: &Connection) -> String {
    let mut s = String::new();
    for (side, name) in [(0, "Client"), (1, "Server")] {
        let settings = &conn.settings[side];
        if settings.is_empty() {
            let _ = writeln!(s, "{name} SETTINGS: not seen");
        } else {
            let list: Vec<String> = settings.iter().map(|(k, v)| format!("{} = {v}", setting_name(*k))).collect();
            let _ = writeln!(s, "{name} SETTINGS: {}", list.join(", "));
        }
    }
    let _ = writeln!(s, "Requests: {}", conn.exchanges.len());
    let _ = writeln!(s, "QPACK dynamic table entries: {} from the client, {} from the server", conn.inserts[0], conn.inserts[1]);
    for n in &conn.notes {
        let _ = writeln!(s, "{n}");
    }
    s
}

/// Sections for the Decoded tab of a decrypted QUIC connection.
pub fn sections(s: &Stream, infl: Inflater) -> Vec<Section> {
    let mut out = Vec::new();
    if s.app != Some("h3") {
        let mut by_stream: BTreeMap<(u64, bool), Vec<u8>> = BTreeMap::new();
        for (from_client, _, id, data) in pieces(s) {
            by_stream.entry((id, from_client)).or_default().extend_from_slice(data);
        }
        for ((id, from_client), data) in by_stream {
            let arrow = if from_client { "client →" } else { "← server" };
            out.push(Section::new(format!("{arrow} stream {id}, {}", super::human_bytes(data.len() as u64)), super::text_view(&data)));
        }
        return out;
    }
    let conn = connection(pieces(s));
    for e in &conn.exchanges {
        for (arrow, m) in [("→", &e.request), ("←", &e.response)] {
            if let Some(m) = m {
                out.push(super::http_section(format!("{arrow} stream {}: {}", e.stream, m.first_line), m, infl));
            }
        }
    }
    out.push(Section::new("HTTP/3 connection", describe(&conn)));
    out
}

/// The Messages tab of a decrypted QUIC connection: one message per HTTP/3
/// request or response body (its headers when it has none), or per stream.
pub fn message_list(s: &Stream, infl: Inflater) -> MessageList {
    let mut bufs = [DirBuf::default(), DirBuf::default()];
    let mut messages = Vec::new();
    let mut push = |from_client: bool, ts: f64, id: u64, data: &[u8], label: &str, partial: bool, messages: &mut Vec<_>| {
        let buf = &mut bufs[usize::from(!from_client)];
        let start = buf.data.len();
        buf.chunk_starts.push((start, ts));
        buf.data.extend_from_slice(data);
        let end = buf.data.len();
        messages.push(body_message(buf, from_client, start..end, ts, u32::try_from(id).ok(), label, partial, infl));
    };
    let label = if s.app == Some("h3") {
        let conn = connection(pieces(s));
        for e in &conn.exchanges {
            for (is_req, m, ts) in [(true, &e.request, e.ts[0]), (false, &e.response, e.ts[1])] {
                let Some(m) = m else { continue };
                let label = if is_req {
                    m.first_line.trim_end_matches(" HTTP/3").to_string()
                } else {
                    let ct = super::http::header(&m.headers, "content-type").unwrap_or("");
                    format!("{} {ct}", m.first_line.trim_start_matches("HTTP/3 "))
                };
                let body = http2::decoded_body(m, infl);
                let data = if body.is_empty() {
                    m.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n").into_bytes()
                } else {
                    body
                };
                push(is_req, ts, e.stream, &data, &label, !m.complete, &mut messages);
            }
        }
        format!("HTTP/3 · {} requests", conn.exchanges.len())
    } else {
        for (from_client, ts, id, data) in pieces(s) {
            push(from_client, ts, id, data, &format!("stream {id}"), false, &mut messages);
        }
        "QUIC streams".to_string()
    };
    messages.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    let [client, server] = bufs;
    MessageList { client, server, framing: [None, None], messages, label: Some(label) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::unhex;

    fn h(s: &str) -> Vec<u8> {
        unhex(&s.replace(' ', "")).unwrap()
    }

    fn pairs(f: &[(String, String)]) -> Vec<(&str, &str)> {
        f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }

    #[test]
    fn rfc9204_static_and_literal() {
        // RFC 9204 B.1: literal field line with a static name reference.
        let q = Qpack::default();
        assert_eq!(pairs(&q.field_section(&h("0000 510b 2f69 6e64 6578 2e68 746d 6c")).unwrap()), [(":path", "/index.html")]);
        // An indexed static field, then a Huffman-coded value (RFC 7541 C.4.1's "www.example.com").
        let f = q.field_section(&h("0000 d1 50 8c f1e3 c2e5 f23a 6ba0 ab90 f4ff")).unwrap();
        assert_eq!(pairs(&f), [(":method", "GET"), (":authority", "www.example.com")]);
        // A literal name and value.
        assert_eq!(pairs(&q.field_section(&h("0000 2478 2d61 6203 6869 21")).unwrap()), [("x-ab", "hi!")]);
    }

    #[test]
    fn rfc9204_dynamic_table() {
        // RFC 9204 B.2: two inserts on the encoder stream, then a header block using post-base indices.
        let mut q = Qpack { max_capacity: 220, ..Default::default() };
        q.encoder_stream(&h("3fbd01 c00f7777772e6578616d706c652e636f6d c10c2f73616d706c652f70617468"));
        assert_eq!(q.entries.len(), 2);
        let f = q.field_section(&h("0381 10 11")).unwrap();
        assert_eq!(pairs(&f), [(":authority", "www.example.com"), (":path", "/sample/path")]);
        // The same entries by relative index from Base = 2: relative 1 is entry 0, relative 0 is entry 1.
        let f = q.field_section(&h("0300 81 80")).unwrap();
        assert_eq!(pairs(&f), [(":authority", "www.example.com"), (":path", "/sample/path")]);
        // Required Insert Count 4 with only 2 inserts captured: entry 3 is shown as missing, not dropped.
        let f = q.field_section(&h("0500 80")).unwrap();
        assert_eq!(pairs(&f), [("[dynamic table entry 3 not captured]", "")]);
    }

    #[test]
    fn request_and_response() {
        // Client control stream (type 0) with SETTINGS, a request on stream 0, its response.
        let control: &[u8] = &[0x00, 0x04, 0x02, 0x01, 0x00];
        let mut req = vec![0x01, 0x10, 0x00, 0x00, 0xd1, 0xd7, 0x50, 0x0a];
        req.extend_from_slice(b"h3.example");
        let mut resp = vec![0x01, 0x03, 0x00, 0x00, 0xd9]; // HEADERS :status 200
        resp.extend_from_slice(&[0x00, 0x05]);
        resp.extend_from_slice(b"hello"); // DATA
        let conn = connection([(true, 1.0, 2, control), (true, 1.1, 0, &req[..]), (false, 1.2, 0, &resp[..])]);
        assert_eq!(conn.settings[0], [(1, 0)]);
        let e = &conn.exchanges[0];
        let r = e.request.as_ref().unwrap();
        assert_eq!(r.first_line, "GET / HTTP/3");
        assert_eq!(super::super::http::header(&r.headers, "host"), Some("h3.example"));
        let s = e.response.as_ref().unwrap();
        assert_eq!((s.first_line.as_str(), s.body.as_slice(), s.complete), ("HTTP/3 200", &b"hello"[..], true));
        assert_eq!(e.ts, [1.1, 1.2]);
    }
}
