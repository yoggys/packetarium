//! WebSocket (RFC 6455): after an HTTP Upgrade, the connection carries frames.
//! Frames are unmasked, fragments are joined into messages, and compressed
//! messages (permessage-deflate) are decompressed, so the messages view shows
//! what the application actually sent.

use std::ops::Range;

use super::frames::{body_message, DirBuf, Message, MessageList};
use super::{Inflater, RawInflater, RawInflaterFactory};

/// Where the HTTP handshake ends in each direction, and the negotiated compression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upgrade {
    pub client_head: usize,
    pub server_head: usize,
    pub path: String,
    pub deflate: bool,
    pub client_no_context: bool,
    pub server_no_context: bool,
}

fn head_len(b: &[u8]) -> Option<usize> {
    let limit = b.len().min(64 * 1024);
    b[..limit].windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// An HTTP Upgrade to WebSocket accepted with `101 Switching Protocols`.
pub fn detect(client: &[u8], server: &[u8]) -> Option<Upgrade> {
    let (ch, sh) = (head_len(client)?, head_len(server)?);
    let req = String::from_utf8_lossy(&client[..ch]).to_ascii_lowercase();
    let resp = String::from_utf8_lossy(&server[..sh]).to_ascii_lowercase();
    if !req.starts_with("get ") || !resp.starts_with("http/1.") || !resp.get(9..12).is_some_and(|c| c == "101") {
        return None;
    }
    let header = |text: &str, name: &str| {
        text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == name).map(|(_, v)| v.trim().to_string()))
    };
    if !header(&req, "upgrade").is_some_and(|v| v.contains("websocket")) {
        return None;
    }
    let ext = header(&resp, "sec-websocket-extensions").unwrap_or_default();
    let path = String::from_utf8_lossy(&client[..ch]).split_whitespace().nth(1).unwrap_or("/").to_string();
    Some(Upgrade {
        client_head: ch,
        server_head: sh,
        path,
        deflate: ext.contains("permessage-deflate"),
        client_no_context: ext.contains("client_no_context_takeover"),
        server_no_context: ext.contains("server_no_context_takeover"),
    })
}

struct Frame {
    fin: bool,
    compressed: bool,
    opcode: u8,
    payload: Vec<u8>,
    /// Offset of the frame header in the direction's raw data.
    start: usize,
    complete: bool,
}

/// Frames from `p` on; stops at the first byte that isn't a valid frame header.
fn frames(d: &[u8], mut p: usize) -> (Vec<Frame>, usize) {
    let mut out = Vec::new();
    while p + 2 <= d.len() {
        let (b0, b1) = (d[p], d[p + 1]);
        let opcode = b0 & 0x0f;
        if !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) || b0 & 0x30 != 0 {
            break;
        }
        let mut h = 2;
        let mut len = (b1 & 0x7f) as u64;
        if len == 126 {
            let Some(x) = d.get(p + 2..p + 4) else { break };
            len = u16::from_be_bytes([x[0], x[1]]) as u64;
            h = 4;
        } else if len == 127 {
            let Some(x) = d.get(p + 2..p + 10) else { break };
            len = u64::from_be_bytes(x.try_into().unwrap_or([0; 8]));
            h = 10;
        }
        let mask = if b1 & 0x80 != 0 {
            let Some(m) = d.get(p + h..p + h + 4) else { break };
            h += 4;
            Some([m[0], m[1], m[2], m[3]])
        } else {
            None
        };
        let body_start = p + h;
        let Some(end) = usize::try_from(len).ok().and_then(|l| body_start.checked_add(l)) else { break };
        let avail = end.min(d.len());
        let mut payload = d.get(body_start..avail).unwrap_or(&[]).to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        out.push(Frame { fin: b0 & 0x80 != 0, compressed: b0 & 0x40 != 0, opcode, payload, start: p, complete: end <= d.len() });
        if end > d.len() {
            return (out, d.len());
        }
        p = end;
    }
    (out, p)
}

fn opcode_name(op: u8) -> &'static str {
    match op {
        1 => "text",
        2 => "binary",
        8 => "close",
        9 => "ping",
        10 => "pong",
        _ => "continuation",
    }
}

struct Out {
    buf: DirBuf,
    msgs: Vec<(Range<usize>, f64, u8, String, bool)>,
}

impl Out {
    fn push(&mut self, data: &[u8], ts: f64, op: u8, label: String, partial: bool) {
        let start = self.buf.data.len();
        self.buf.chunk_starts.push((start, ts));
        self.buf.data.extend_from_slice(data);
        self.msgs.push((start..self.buf.data.len(), ts, op, label, partial));
    }
}

fn direction(raw: &DirBuf, head: usize, deflate: bool, no_context: bool, factory: RawInflaterFactory) -> Out {
    let mut out = Out { buf: DirBuf::default(), msgs: Vec::new() };
    out.push(&raw.data[..head], raw.ts_at(0), 0, "HTTP upgrade".into(), false);
    let (frames, used) = frames(&raw.data, head);
    let mut inflater: Option<RawInflater> = None;
    // Data message being assembled: (opcode, compressed, payload, start offset)
    let mut cur: Option<(u8, bool, Vec<u8>, usize)> = None;
    let finish = |cur: (u8, bool, Vec<u8>, usize), partial: bool, out: &mut Out, inflater: &mut Option<RawInflater>| {
        let (op, compressed, payload, start) = cur;
        let ts = raw.ts_at(start);
        let mut label = opcode_name(op).to_string();
        let data = if compressed && deflate && !partial {
            if no_context || inflater.is_none() {
                *inflater = Some(factory());
            }
            match inflater.as_mut().and_then(|f| f(&payload)) {
                Some(d) => {
                    label.push_str(", deflated");
                    d
                }
                None => {
                    label.push_str(", compressed (couldn't decompress)");
                    payload
                }
            }
        } else {
            payload
        };
        out.push(&data, ts, op, label, partial);
    };
    for f in frames {
        if f.opcode >= 8 {
            let label = if f.opcode == 8 && f.payload.len() >= 2 {
                let code = u16::from_be_bytes([f.payload[0], f.payload[1]]);
                format!("close {code}")
            } else {
                opcode_name(f.opcode).to_string()
            };
            let ts = raw.ts_at(f.start);
            let body = if f.opcode == 8 && f.payload.len() >= 2 { &f.payload[2..] } else { &f.payload[..] };
            out.push(body, ts, f.opcode, label, !f.complete);
            continue;
        }
        match (&mut cur, f.opcode) {
            (Some(c), 0) => c.2.extend_from_slice(&f.payload),
            _ => {
                if let Some(c) = cur.take() {
                    finish(c, true, &mut out, &mut inflater);
                }
                cur = Some((f.opcode, f.compressed, f.payload, f.start));
            }
        }
        if f.fin || !f.complete {
            if let Some(c) = cur.take() {
                finish(c, !f.complete, &mut out, &mut inflater);
            }
        }
    }
    if let Some(c) = cur.take() {
        finish(c, true, &mut out, &mut inflater);
    }
    if used < raw.data.len() {
        out.push(&raw.data[used..], raw.ts_at(used), 0, "not WebSocket frames".into(), true);
    }
    out
}

/// Split a WebSocket connection into its messages, or None if it isn't one.
pub fn split(client: &DirBuf, server: &DirBuf, infl: Inflater, raw: RawInflaterFactory) -> Option<MessageList> {
    let up = detect(&client.data, &server.data)?;
    let c = direction(client, up.client_head, up.deflate, up.client_no_context, raw);
    let s = direction(server, up.server_head, up.deflate, up.server_no_context, raw);
    let mut messages: Vec<Message> = Vec::new();
    for (from_client, out) in [(true, &c), (false, &s)] {
        for (range, ts, op, label, partial) in &out.msgs {
            let type_id = (*op != 0 || label != "HTTP upgrade").then_some(*op as u32);
            messages.push(body_message(&out.buf, from_client, range.clone(), *ts, type_id, label, *partial, infl));
        }
    }
    messages.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    let mut label = format!("WebSocket {}", up.path);
    if up.deflate {
        label.push_str(" · compressed");
    }
    Some(MessageList { client: c.buf, server: s.buf, framing: [None, None], messages, label: Some(label) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_infl(_: &str, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn identity() -> RawInflater {
        Box::new(|d: &[u8]| Some(d.iter().rev().copied().collect()))
    }

    fn frame(fin: bool, rsv1: bool, op: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![(fin as u8) << 7 | (rsv1 as u8) << 6 | op];
        let m = if mask.is_some() { 0x80 } else { 0 };
        if payload.len() < 126 {
            f.push(m | payload.len() as u8);
        } else {
            f.push(m | 126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        match mask {
            Some(k) => {
                f.extend_from_slice(&k);
                f.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
            }
            None => f.extend_from_slice(payload),
        }
        f
    }

    fn buf(d: Vec<u8>) -> DirBuf {
        DirBuf { data: d, chunk_starts: vec![(0, 1.0)] }
    }

    #[test]
    fn split_websocket() {
        let mut c = b"GET /chat HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
        c.extend(frame(true, false, 1, Some([1, 2, 3, 4]), br#"{"op":"hello","id":7}"#));
        c.extend(frame(true, false, 9, Some([9, 9, 9, 9]), b"p"));
        let mut s = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\n\r\n".to_vec();
        // Fragmented text message, then a "compressed" one (identity-reversing test inflater), then close.
        s.extend(frame(false, false, 1, None, b"Hello, "));
        s.extend(frame(true, false, 0, None, b"world"));
        s.extend(frame(true, true, 2, None, b"olleh"));
        s.extend(frame(true, false, 8, None, b"\x03\xe8bye"));
        let ml = split(&buf(c), &buf(s), no_infl, identity).unwrap();
        assert_eq!(ml.label.as_deref(), Some("WebSocket /chat · compressed"));
        let previews: Vec<&str> = ml.messages.iter().map(|m| m.preview.as_str()).collect();
        assert_eq!(ml.messages.len(), 7, "{previews:?}");
        let client_json = ml.messages.iter().find(|m| m.from_client && m.type_id == Some(1)).unwrap();
        assert_eq!(client_json.json.len(), 1);
        assert_eq!(ml.bytes(client_json), br#"{"op":"hello","id":7}"#);
        let server: Vec<&Message> = ml.messages.iter().filter(|m| !m.from_client).collect();
        assert_eq!(ml.bytes(server[1]), b"Hello, world");
        assert!(server[2].preview.starts_with("[binary, deflated]"), "{}", server[2].preview);
        assert_eq!(ml.bytes(server[2]), b"hello");
        assert!(server[3].preview.starts_with("[close 1000] bye"), "{}", server[3].preview);
    }

    #[test]
    fn not_websocket() {
        assert!(detect(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n").is_none());
    }
}
