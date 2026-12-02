//! Splitting a reassembled stream into application messages.
//!
//! Many custom protocols (games, RPC, IoT) frame each message with a length
//! prefix. We try the common layouts (u32/u16, little/big endian, length with
//! or without the header) on each direction; if one walks the data cleanly, the
//! stream is cut into messages. Otherwise every TCP chunk / UDP datagram is one
//! message. Each message gets its embedded JSON documents and a preview.

use std::ops::Range;

use super::{formats, json, Inflater, RawInflaterFactory};
use crate::packet::IPPROTO_UDP;
use crate::stream::Stream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LenKind {
    U32Le,
    U32Be,
    U16Le,
    U16Be,
}

impl LenKind {
    fn size(self) -> usize {
        match self {
            LenKind::U32Le | LenKind::U32Be => 4,
            LenKind::U16Le | LenKind::U16Be => 2,
        }
    }
    fn read(self, b: &[u8], pos: usize) -> Option<usize> {
        let s = b.get(pos..pos + self.size())?;
        Some(match self {
            LenKind::U32Le => u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize,
            LenKind::U32Be => u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize,
            LenKind::U16Le => u16::from_le_bytes([s[0], s[1]]) as usize,
            LenKind::U16Be => u16::from_be_bytes([s[0], s[1]]) as usize,
        })
    }
    fn name(self) -> &'static str {
        match self {
            LenKind::U32Le => "u32 little-endian",
            LenKind::U32Be => "u32 big-endian",
            LenKind::U16Le => "u16 little-endian",
            LenKind::U16Be => "u16 big-endian",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Framing {
    pub kind: LenKind,
    /// Whether the length value counts the length field itself.
    pub includes_header: bool,
    /// Offset of the first frame (non-zero if the capture started mid-message).
    pub start: usize,
}

impl Framing {
    pub fn describe(&self) -> String {
        format!(
            "{} length prefix{}{}",
            self.kind.name(),
            if self.includes_header { " (includes itself)" } else { "" },
            if self.start > 0 { format!(", first frame at byte {}", self.start) } else { String::new() }
        )
    }
}

const MAX_FRAME: usize = 64 * 1024 * 1024;

/// Walk frames; returns (complete frames, clean?) where clean means the walk
/// reached the end of the data (a truncated last frame is fine).
fn walk(b: &[u8], f: Framing, max_frames: usize, mut on_frame: impl FnMut(Range<usize>, usize)) -> (usize, bool) {
    let hdr = f.kind.size();
    let mut pos = f.start;
    let mut n = 0;
    while n < max_frames {
        if pos == b.len() {
            return (n, true);
        }
        let Some(len) = f.kind.read(b, pos) else {
            return (n, n > 0); // a few trailing bytes of the next header
        };
        let body = if f.includes_header {
            match len.checked_sub(hdr) {
                Some(x) => x,
                None => return (n, false),
            }
        } else {
            len
        };
        if body == 0 || body > MAX_FRAME {
            return (n, false);
        }
        let end = pos + hdr + body;
        if end > b.len() {
            // Last frame not complete yet.
            on_frame(pos..b.len(), hdr);
            return (n, n > 0);
        }
        on_frame(pos..end, hdr);
        pos = end;
        n += 1;
    }
    (n, true)
}

/// Detect a length-prefix framing for one direction of a stream.
pub fn detect(b: &[u8]) -> Option<Framing> {
    if b.len() < 8 {
        return None;
    }
    let kinds = [LenKind::U32Le, LenKind::U32Be, LenKind::U16Le, LenKind::U16Be];
    let max_start = b.len().min(512);
    for start in 0..max_start {
        for &kind in &kinds {
            for includes_header in [false, true] {
                let f = Framing { kind, includes_header, start };
                let (n, clean) = walk(b, f, 400, |_, _| {});
                // A single frame spanning everything is only convincing with an exact fit.
                let need = if start == 0 { 2 } else { 5 };
                if clean
                    && (n >= need
                        || (n == 1
                            && start == 0
                            && f.kind.read(b, 0).is_some_and(|l| l + if includes_header { 0 } else { kind.size() } == b.len())))
                {
                    return Some(f);
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct Message {
    pub from_client: bool,
    pub ts: f64,
    /// Whole message (including the length header) within its direction buffer.
    pub range: Range<usize>,
    pub header_len: usize,
    /// The first field after the length, often a message type / opcode.
    pub type_id: Option<u32>,
    /// Embedded JSON documents, absolute ranges in the direction buffer.
    pub json: Vec<Range<usize>>,
    /// A binary encoding recognised in the body (Protobuf, MessagePack, …)
    /// when there is no JSON.
    pub format: Option<&'static str>,
    pub preview: String,
    pub partial: bool,
}

impl Message {
    pub fn len(&self) -> usize {
        self.range.len()
    }

    /// Where the body starts in the message, after its length and type fields.
    pub fn body_start(&self) -> usize {
        match (self.header_len, self.type_id) {
            (0, _) => 0,
            (4, Some(_)) => 8,
            (h, Some(_)) => h + 2,
            (h, None) => h,
        }
    }
}

impl MessageList {
    /// The JSON documents in a message: the JSON found in it, or else what a
    /// recognised binary encoding (Protobuf, MessagePack, …) decodes to.
    /// Each with where it starts in the message.
    pub fn documents(&self, m: &Message, infl: Inflater) -> Vec<(usize, json::Json)> {
        let buf = &self.buf(m.from_client).data;
        let mut docs: Vec<(usize, json::Json)> =
            m.json.iter().filter_map(|r| json::parse(&buf[r.clone()]).map(|j| (r.start - m.range.start, j))).collect();
        if docs.is_empty() && m.format.is_some() {
            let skip = m.body_start();
            if let Some((_, j)) = formats::detect(self.bytes(m).get(skip..).unwrap_or(&[]), infl) {
                docs.push((skip, j));
            }
        }
        docs
    }
}

#[derive(Clone, Debug, Default)]
pub struct DirBuf {
    pub data: Vec<u8>,
    /// (offset, timestamp) of each chunk start.
    pub chunk_starts: Vec<(usize, f64)>,
}

impl DirBuf {
    pub fn ts_at(&self, off: usize) -> f64 {
        let i = self.chunk_starts.partition_point(|(o, _)| *o <= off);
        self.chunk_starts.get(i.saturating_sub(1)).map_or(0.0, |c| c.1)
    }
}

#[derive(Clone, Debug, Default)]
pub struct MessageList {
    pub client: DirBuf,
    pub server: DirBuf,
    pub framing: [Option<Framing>; 2],
    pub messages: Vec<Message>,
    /// Set when a protocol was recognised, e.g. "WebSocket".
    pub label: Option<String>,
}

impl MessageList {
    pub fn buf(&self, from_client: bool) -> &DirBuf {
        if from_client {
            &self.client
        } else {
            &self.server
        }
    }
    pub fn bytes(&self, m: &Message) -> &[u8] {
        &self.buf(m.from_client).data[m.range.clone()]
    }
}

/// Printable text runs (UTF-8 aware), like the `strings` tool.
pub fn strings(b: &[u8], min_chars: usize, max: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_start = 0;
    let mut off = 0;
    let flush = |cur: &mut String, start: usize, out: &mut Vec<(usize, String)>| {
        if cur.chars().count() >= min_chars && cur.chars().any(|c| c.is_alphanumeric()) {
            out.push((start, std::mem::take(cur)));
        } else {
            cur.clear();
        }
    };
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control() && c != '\t' {
                flush(&mut cur, cur_start, &mut out);
            } else {
                if cur.is_empty() {
                    cur_start = off;
                }
                cur.push(c);
            }
            off += c.len_utf8();
        }
        if !chunk.invalid().is_empty() {
            flush(&mut cur, cur_start, &mut out);
            off += chunk.invalid().len();
        }
        if out.len() >= max {
            break;
        }
    }
    flush(&mut cur, cur_start, &mut out);
    out.truncate(max);
    out
}

fn preview_of(body: &[u8], json_spans: &[Range<usize>], base: usize) -> String {
    if let Some(r) = json_spans.first() {
        if let Some(v) = json::parse(&body[r.start - base..r.end - base]) {
            return v.preview(200);
        }
    }
    let s = strings(body, 4, 12);
    if !s.is_empty() {
        let mut p = s.into_iter().map(|(_, t)| t).collect::<Vec<_>>().join(" · ");
        if p.len() > 200 {
            let mut cut = 200;
            while !p.is_char_boundary(cut) {
                cut -= 1;
            }
            p.truncate(cut);
            p.push('…');
        }
        return p;
    }
    // Short readable text (shorter than `strings` picks up).
    if let Ok(t) = std::str::from_utf8(body) {
        if !t.is_empty() && t.len() <= 200 && t.chars().all(|c| !c.is_control()) {
            return t.to_string();
        }
    }
    body.iter().take(24).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

fn make_message(
    buf: &DirBuf,
    from_client: bool,
    range: Range<usize>,
    header_len: usize,
    kind: Option<LenKind>,
    partial: bool,
    infl: Inflater,
) -> Message {
    let data = &buf.data[range.clone()];
    let body_start = header_len.min(data.len());
    let body = &data[body_start..];
    let type_len = match kind {
        Some(LenKind::U32Le | LenKind::U32Be) => 4,
        Some(_) => 2,
        None => 0,
    };
    let type_id = match kind {
        Some(LenKind::U32Le) if body.len() >= 4 => Some(u32::from_le_bytes([body[0], body[1], body[2], body[3]])),
        Some(LenKind::U32Be) if body.len() >= 4 => Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]])),
        Some(LenKind::U16Le) if body.len() >= 2 => Some(u16::from_le_bytes([body[0], body[1]]) as u32),
        Some(LenKind::U16Be) if body.len() >= 2 => Some(u16::from_be_bytes([body[0], body[1]]) as u32),
        _ => None,
    };
    let base = range.start + body_start;
    let spans: Vec<Range<usize>> = json::find_embedded(body, 8, 64).into_iter().map(|r| r.start + base..r.end + base).collect();
    let mut preview = preview_of(body, &spans, base);
    let mut format = None;
    if spans.is_empty() {
        if let Some((name, j)) = formats::detect(body.get(type_len..).unwrap_or(&[]), infl) {
            format = Some(name);
            preview = format!("{name}: {}", j.preview(190));
        }
    }
    Message { from_client, ts: buf.ts_at(range.start), range, header_len, type_id, json: spans, format, preview, partial }
}

/// A message whose bytes are already isolated (e.g. a WebSocket payload);
/// `label` prefixes the preview.
#[allow(clippy::too_many_arguments, reason = "plain data passed through from the per-protocol splitters")]
pub fn body_message(
    buf: &DirBuf,
    from_client: bool,
    range: Range<usize>,
    ts: f64,
    type_id: Option<u32>,
    label: &str,
    partial: bool,
    infl: Inflater,
) -> Message {
    let mut m = make_message(buf, from_client, range, 0, None, partial, infl);
    m.ts = ts;
    m.type_id = type_id;
    if !label.is_empty() {
        m.preview = format!("[{label}] {}", m.preview);
    }
    m
}

fn split_dir(
    buf: &DirBuf,
    from_client: bool,
    framing: Option<Framing>,
    chunk_ranges: &[Range<usize>],
    out: &mut Vec<Message>,
    infl: Inflater,
) {
    match framing {
        Some(f) => {
            if f.start > 0 {
                out.push(make_message(buf, from_client, 0..f.start, 0, None, true, infl));
            }
            let mut frames = Vec::new();
            walk(&buf.data, f, usize::MAX, |r, hdr| frames.push((r, hdr)));
            let len = buf.data.len();
            let covered = frames.last().map_or(f.start, |(r, _)| r.end);
            for (r, hdr) in frames {
                let partial = {
                    let declared = f.kind.read(&buf.data, r.start).unwrap_or(0);
                    let total = if f.includes_header { declared } else { declared + hdr };
                    r.len() < total
                };
                out.push(make_message(buf, from_client, r, hdr, Some(f.kind), partial, infl));
            }
            if covered < len {
                // Framing broke down (e.g. a gap): the rest as one unframed message.
                out.push(make_message(buf, from_client, covered..len, 0, None, true, infl));
            }
        }
        None => {
            for r in chunk_ranges {
                out.push(make_message(buf, from_client, r.clone(), 0, None, false, infl));
            }
        }
    }
}

/// Split a stream into messages, merged chronologically across directions.
/// WebSocket connections are split into WebSocket messages (unmasked and
/// decompressed); `infl` / `raw` decompress gzip bodies and WebSocket data.
pub fn split_stream(s: &Stream, infl: Inflater, raw: RawInflaterFactory) -> MessageList {
    if !s.quic_ids.is_empty() {
        return super::h3::message_list(s, infl);
    }
    let mut ml = MessageList::default();
    let mut ranges: [Vec<Range<usize>>; 2] = [Vec::new(), Vec::new()];
    for c in &s.chunks {
        let (buf, r) = if c.from_client { (&mut ml.client, &mut ranges[0]) } else { (&mut ml.server, &mut ranges[1]) };
        let start = buf.data.len();
        buf.chunk_starts.push((start, c.ts));
        buf.data.extend_from_slice(&c.data);
        r.push(start..buf.data.len());
    }
    let is_udp = s.proto == IPPROTO_UDP;
    if !is_udp {
        if let Some(h2) = super::http2::message_list(&ml.client, &ml.server, infl) {
            return h2;
        }
        if let Some(ws) = super::websocket::split(&ml.client, &ml.server, infl, raw) {
            return ws;
        }
        ml.framing = [detect(&ml.client.data), detect(&ml.server.data)];
    }
    let mut msgs = Vec::new();
    split_dir(&ml.client, true, ml.framing[0], &ranges[0], &mut msgs, infl);
    split_dir(&ml.server, false, ml.framing[1], &ranges[1], &mut msgs, infl);
    // Stable sort keeps per-direction order for equal timestamps.
    msgs.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    ml.messages = msgs;
    ml
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_infl(_: &str, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn frame(op: u32, body: &[u8]) -> Vec<u8> {
        let mut f = ((4 + body.len()) as u32).to_le_bytes().to_vec();
        f.extend_from_slice(&op.to_le_bytes());
        f.extend_from_slice(body);
        f
    }

    #[test]
    fn detects_u32le_and_splits() {
        let json = br#"{"Village":1,"Attempt":"af27","Nodes":[{"Slot":0,"Locked":true}]}"#;
        let mut body = vec![0x29, 0x2d, 0, 0, 0x81, 1, 0, 0];
        body.extend_from_slice(&(json.len() as u32).to_le_bytes());
        body.extend_from_slice(json);
        let mut d = frame(373, b"\x07\x00\x00\x006.0.5.4");
        d.extend(frame(323, b"\x01\x00\x00\x00\x24\x00\x00\x0033eeb3c9-1b99-4ed0-9283-ea5eb251e04a"));
        d.extend(frame(21, &body));
        d.extend(&frame(5, b"partial frame")[..10]);
        let f = detect(&d).expect("framing");
        assert_eq!(f, Framing { kind: LenKind::U32Le, includes_header: false, start: 0 });

        let buf = DirBuf { data: d.clone(), chunk_starts: vec![(0, 1.0)] };
        let mut out = Vec::new();
        split_dir(&buf, false, Some(f), &[], &mut out, no_infl);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].type_id, Some(373));
        assert!(out[0].preview.contains("6.0.5.4"));
        assert_eq!(out[2].type_id, Some(21));
        assert_eq!(out[2].json.len(), 1);
        assert!(out[2].preview.starts_with("{Village: 1"), "{}", out[2].preview);
        assert!(out[3].partial);
    }

    #[test]
    fn real_sample_if_present() {
        let path = std::env::var("PACKETARIUM_SAMPLE").unwrap_or_default();
        let Ok(d) = std::fs::read(&path) else { return };
        let f = detect(&d).expect("framing on real data");
        assert_eq!(f.kind, LenKind::U32Le);
        let buf = DirBuf { data: d.clone(), chunk_starts: vec![(0, 0.0)] };
        let mut out = Vec::new();
        split_dir(&buf, false, Some(f), &[], &mut out, no_infl);
        for m in &out {
            println!("type={:?} len={} {}", m.type_id, m.len(), m.preview);
        }
        assert_eq!(out.len(), 7);
        assert_eq!(out[0].type_id, Some(373));
    }

    #[test]
    fn no_false_framing_on_text() {
        assert!(detect(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_none());
        assert!(detect(&[0u8; 64]).is_none());
    }

    #[test]
    fn strings_extraction() {
        let s = strings(b"\x00\x01Yoggie\x00ab\x00\xffGuild RedMoon\x03", 3, 10);
        assert_eq!(s.iter().map(|x| x.1.as_str()).collect::<Vec<_>>(), vec!["Yoggie", "Guild RedMoon"]);
        assert_eq!(s[0].0, 2);
    }
}
