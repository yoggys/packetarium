//! Turning bytes into something readable: hex dumps, text, and protocol decoders.

pub mod curl;
pub mod dns;
pub mod formats;
pub mod frames;
pub mod h3;
pub mod hpack_tables;
pub mod http;
pub mod http2;
pub mod jq;
pub mod json;
pub mod lan;
pub mod quic;
pub mod quicdec;
pub mod tls;
pub mod tlsdec;
pub mod websocket;
pub mod x509;

use std::fmt::Write as _;

use crate::packet::ParsedPacket;
use crate::stream::Stream;

/// Decompresses an HTTP body given its Content-Encoding. Provided by the app so
/// this module stays dependency-free.
pub type Inflater = fn(&str, &[u8]) -> Option<Vec<u8>>;

/// A raw-deflate decompressor that keeps its window between calls, for
/// WebSocket permessage-deflate (each call gets one message's payload).
pub type RawInflater = Box<dyn FnMut(&[u8]) -> Option<Vec<u8>>>;
pub type RawInflaterFactory = fn() -> RawInflater;

/// A titled block of decoded output. When `json` is set, the UI can show it as a
/// tree under `head` (e.g. HTTP headers) instead of the plain `body` text.
#[derive(Clone, Debug)]
pub struct Section {
    pub title: String,
    pub body: String,
    pub head: String,
    pub json: Option<json::Json>,
}

impl Section {
    pub fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        Section { title: title.into(), body: body.into(), head: String::new(), json: None }
    }
}

pub fn hexdump(data: &[u8], limit: usize) -> String {
    let n = data.len().min(limit);
    let mut s = String::with_capacity(n / 16 * 80 + 64);
    for (i, chunk) in data[..n].chunks(16).enumerate() {
        let _ = write!(s, "{:08x}  ", i * 16);
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => {
                    let _ = write!(s, "{b:02x} ");
                }
                None => s.push_str("   "),
            }
            if j == 7 {
                s.push(' ');
            }
        }
        s.push_str(" |");
        for &b in chunk {
            s.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
        }
        s.push_str("|\n");
    }
    if data.len() > n {
        let _ = writeln!(s, "… {} more bytes", data.len() - n);
    }
    s
}

/// Bytes as text: valid UTF-8 is kept, CR is dropped, other control bytes and
/// invalid sequences become '·'.
pub fn text_view(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len());
    for chunk in data.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\n' | '\t' => s.push(c),
                '\r' => {}
                c if c.is_control() => s.push('·'),
                c => s.push(c),
            }
        }
        for _ in chunk.invalid() {
            s.push('·');
        }
    }
    s
}

/// Like `text_view`, but runs of at least `min_run` non-text bytes become one
/// `(true, "‹N bytes›")` segment so readable text stands out.
pub fn text_segments(data: &[u8], min_run: usize) -> Vec<(bool, String)> {
    let mut out: Vec<(bool, String)> = Vec::new();
    let mut text = String::new();
    let mut run = 0usize;
    fn end_run(run: &mut usize, min_run: usize, text: &mut String, out: &mut Vec<(bool, String)>) {
        if *run == 0 {
            return;
        }
        if *run >= min_run {
            if !text.is_empty() {
                out.push((false, std::mem::take(text)));
            }
            out.push((true, format!("‹{} bytes›", *run)));
        } else {
            for _ in 0..*run {
                text.push('·');
            }
        }
        *run = 0;
    }
    for chunk in data.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\r' => {}
                '\n' | '\t' => {
                    end_run(&mut run, min_run, &mut text, &mut out);
                    text.push(c);
                }
                c if c.is_control() => run += 1,
                c => {
                    end_run(&mut run, min_run, &mut text, &mut out);
                    text.push(c);
                }
            }
        }
        run += chunk.invalid().len();
    }
    end_run(&mut run, min_run, &mut text, &mut out);
    if !text.is_empty() {
        out.push((false, text));
    }
    out
}

/// Re-indent JSON text. Not a validator: returns None only if it doesn't start
/// like JSON.
pub fn pretty_json(src: &str) -> Option<String> {
    let t = src.trim();
    if !(t.starts_with('{') || t.starts_with('[')) {
        return None;
    }
    fn newline(out: &mut String, n: usize) {
        out.push('\n');
        for _ in 0..n {
            out.push_str("  ");
        }
    }
    let mut out = String::with_capacity(t.len() * 2);
    let mut indent = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '{' | '[' => {
                let close = if c == '{' { '}' } else { ']' };
                while matches!(chars.peek(), Some(w) if w.is_whitespace()) {
                    chars.next();
                }
                out.push(c);
                if chars.peek() == Some(&close) {
                    chars.next();
                    out.push(close);
                } else {
                    indent += 1;
                    newline(&mut out, indent);
                }
            }
            '}' | ']' => {
                indent = indent.saturating_sub(1);
                newline(&mut out, indent);
                out.push(c);
            }
            ',' => {
                out.push(',');
                newline(&mut out, indent);
            }
            ':' => out.push_str(": "),
            w if w.is_whitespace() => {}
            _ => out.push(c),
        }
    }
    Some(out)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                Ok(v) => {
                    out.push(v);
                    i += 2;
                }
                Err(_) => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Format a unix timestamp as UTC date-time with microseconds.
pub fn fmt_utc(ts: f64) -> String {
    let secs = ts.floor() as i64;
    let micros = (((ts - ts.floor()) * 1e6).round() as i64).min(999_999);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{micros:06} UTC", sod / 3600, sod % 3600 / 60, sod % 60)
}

pub fn human_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

const BODY_DISPLAY_LIMIT: usize = 512 * 1024;

/// Render an HTTP body: decompress, pretty-print JSON, decode forms, or hexdump.
pub fn render_body(headers: &[(String, String)], body: &[u8], complete: bool, infl: Inflater) -> String {
    if body.is_empty() {
        return String::new();
    }
    let mut data = body.to_vec();
    let mut note = format!("{} bytes", body.len());
    let mut undecodable = false;
    if !complete {
        note.push_str(", incomplete");
    }
    if let Some(enc) = http::header(headers, "content-encoding") {
        let enc_l = enc.trim().to_ascii_lowercase();
        if enc_l != "identity" && !enc_l.is_empty() {
            match infl(&enc_l, &data) {
                Some(d) => {
                    let _ = write!(note, ", {enc_l} → {} bytes", d.len());
                    data = d;
                }
                None => {
                    let _ = write!(note, ", {enc_l} (cannot decode; showing raw bytes)");
                    undecodable = true;
                }
            }
        }
    }
    let ct = http::header(headers, "content-type").unwrap_or("").to_ascii_lowercase();
    if !ct.is_empty() {
        let _ = write!(note, ", {ct}");
    }
    let utf8_ok = std::str::from_utf8(&data).is_ok();
    let textual_ct = ct.starts_with("text/")
        || ["json", "xml", "javascript", "x-www-form-urlencoded", "html", "csv", "yaml", "graphql"].iter().any(|k| ct.contains(k));
    let looks_textual = utf8_ok && data.iter().take(4096).all(|&b| b >= 0x20 || b == b'\n' || b == b'\r' || b == b'\t');
    let truncated = data.len() > BODY_DISPLAY_LIMIT;
    let shown = &data[..data.len().min(BODY_DISPLAY_LIMIT)];

    let rendered = if !undecodable && (textual_ct || (ct.is_empty() && looks_textual)) {
        let s = String::from_utf8_lossy(shown);
        if ct.contains("json") || (ct.is_empty() && pretty_json(&s).is_some() && !truncated) {
            pretty_json(&s).unwrap_or_else(|| s.into_owned())
        } else if ct.contains("x-www-form-urlencoded") {
            s.split('&')
                .map(|kv| match kv.split_once('=') {
                    Some((k, v)) => format!("{} = {}", percent_decode(k), percent_decode(v)),
                    None => percent_decode(kv),
                })
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            text_view(shown)
        }
    } else {
        hexdump(shown, 16 * 1024)
    };
    let mut out = format!("── body: {note} ──\n{rendered}");
    if truncated {
        let _ = write!(out, "\n… display truncated at {}", human_bytes(BODY_DISPLAY_LIMIT as u64));
    }
    out
}

/// An HTTP message as a section; JSON bodies are also parsed for the tree view.
pub fn http_section(title: String, m: &http::Message, infl: Inflater) -> Section {
    let mut sec = Section::new(title, describe_http(m, infl));
    let ct = http::header(&m.headers, "content-type").unwrap_or("").to_ascii_lowercase();
    if !m.body.is_empty() && (ct.contains("json") || ct.is_empty()) {
        let mut body = m.body.clone();
        if let Some(enc) = http::header(&m.headers, "content-encoding") {
            let enc = enc.trim().to_ascii_lowercase();
            if enc != "identity" {
                body = infl(&enc, &body).unwrap_or_default();
            }
        }
        if let Some(v) = json::parse(&body) {
            let mut head = format!("{}\n", m.first_line);
            for (k, v) in &m.headers {
                let _ = writeln!(head, "{k}: {v}");
            }
            let _ = write!(head, "\n── JSON body: {} ──", human_bytes(body.len() as u64));
            sec.head = head;
            sec.json = Some(v);
        }
    }
    sec
}

pub fn describe_http(m: &http::Message, infl: Inflater) -> String {
    let mut s = String::new();
    s.push_str(&m.first_line);
    s.push('\n');
    for (k, v) in &m.headers {
        let _ = writeln!(s, "{k}: {v}");
    }
    s.push('\n');
    s.push_str(&render_body(&m.headers, &m.body, m.complete, infl));
    s
}

const ENCRYPTED_NOTE: &str = "The payload is encrypted. Only the handshake metadata above is visible \
without the session keys.";

/// Decode the payload of a single packet.
pub fn decode_packet(p: &ParsedPacket, infl: Inflater) -> Vec<Section> {
    let pl = p.payload();
    if pl.is_empty() {
        return Vec::new();
    }
    if p.has_proto("dns") || p.has_proto("mdns") {
        let msg = if p.has_proto("tcp") { pl.get(2..).unwrap_or(&[]) } else { pl };
        if let Some(m) = dns::parse(msg) {
            return vec![Section::new("DNS", m.describe())];
        }
    }
    type LanDecoder = (&'static str, fn(&[u8]) -> Option<lan::Decoded>);
    let lan_decoders: [LanDecoder; 4] = [("dhcp", lan::dhcp), ("ntp", lan::ntp), ("ssdp", lan::ssdp), ("nbns", lan::netbios_ns)];
    for (proto, f) in lan_decoders {
        if p.has_proto(proto) {
            if let Some(d) = f(pl) {
                return vec![Section::new(d.layer, d.describe())];
            }
        }
    }
    if p.has_proto("http") {
        let (msgs, _) = http::parse_stream(pl, &[]);
        let mut out: Vec<Section> = msgs.iter().map(|m| http_section(format!("HTTP: {}", m.first_line), m, infl)).collect();
        if msgs.iter().any(|m| !m.complete) {
            out.push(Section::new(
                "Note",
                "This packet carries only part of the HTTP message. Open its stream (\"Follow stream\") \
                 to see the fully reassembled request and response.",
            ));
        }
        return out;
    }
    if p.has_proto("tls") {
        return vec![Section::new("TLS", format!("{}\n{ENCRYPTED_NOTE}", tls::describe(pl, 200)))];
    }
    if p.has_proto("quic") {
        if pl.first().is_some_and(|b| b & 0x80 != 0) {
            let (text, _) = quic::describe_datagram(pl);
            return vec![Section::new("QUIC", text)];
        }
        return vec![Section::new("QUIC", "Short-header packet: encrypted with keys only the two ends know.")];
    }
    let out = json_sections(pl, "JSON in payload");
    if out.is_empty() {
        if let Some((name, j)) = formats::detect(pl, infl) {
            let mut sec = Section::new(format!("{name} payload"), j.pretty());
            sec.json = Some(j);
            return vec![sec];
        }
    }
    out
}

/// Sections for JSON documents embedded anywhere in `data`.
pub fn json_sections(data: &[u8], label: &str) -> Vec<Section> {
    json::find_embedded(data, 8, 32)
        .into_iter()
        .filter_map(|r| {
            let v = json::parse(&data[r.clone()])?;
            let mut sec = Section::new(format!("{label} (bytes {}–{}, {})", r.start, r.end, human_bytes(r.len() as u64)), v.pretty());
            sec.json = Some(v);
            Some(sec)
        })
        .collect()
}

/// Decode a reassembled conversation.
pub fn decode_stream(s: &Stream, infl: Inflater) -> Vec<Section> {
    if !s.quic_ids.is_empty() {
        return h3::sections(s, infl);
    }
    let client: Vec<u8> = s.chunks.iter().filter(|c| c.from_client).flat_map(|c| c.data.iter().copied()).collect();
    let server: Vec<u8> = s.chunks.iter().filter(|c| !c.from_client).flat_map(|c| c.data.iter().copied()).collect();
    let dns_port = [53u16, 5353, 5355].iter().any(|p| s.client.1 == *p || s.server.1 == *p);
    let mut out = Vec::new();

    if dns_port {
        if s.proto == crate::packet::IPPROTO_UDP {
            for (i, c) in s.chunks.iter().enumerate().take(500) {
                if let Some(m) = dns::parse(&c.data) {
                    out.push(Section::new(
                        format!("#{} {} {}", i + 1, if c.from_client { "client →" } else { "← server" }, m.summary()),
                        m.describe(),
                    ));
                }
            }
        } else {
            for (dir, data) in [("client →", &client), ("← server", &server)] {
                let mut pos = 0;
                while pos + 2 <= data.len() {
                    let len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                    let end = (pos + 2 + len).min(data.len());
                    if let Some(m) = dns::parse(&data[pos + 2..end]) {
                        out.push(Section::new(format!("{dir} {}", m.summary()), m.describe()));
                    }
                    pos += 2 + len;
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    if http2::looks_like_h2(&client) {
        return http2::sections(&client, &server, infl);
    }

    if http::looks_like_http(&client) || http::looks_like_http(&server) {
        let (reqs, req_used) = http::parse_stream(&client, &[]);
        let methods: Vec<String> = reqs.iter().map(|r| r.method()).collect();
        let (resps, resp_used) = http::parse_stream(&server, &methods);
        // Interim (1xx) responses don't pair with a request.
        let mut ri = 0;
        let mut finals: Vec<&http::Message> = Vec::new();
        let mut interim: Vec<&http::Message> = Vec::new();
        for r in &resps {
            if r.status().is_some_and(|c| (100..200).contains(&c) && c != 101) {
                interim.push(r);
            } else {
                finals.push(r);
            }
        }
        let n = reqs.len().max(finals.len());
        for i in 0..n {
            if let Some(r) = reqs.get(i) {
                out.push(http_section(format!("→ Request #{}: {}", i + 1, r.first_line), r, infl));
            }
            while ri < interim.len() && i == 0 {
                let r = interim[ri];
                out.push(http_section(format!("← Interim response: {}", r.first_line), r, infl));
                ri += 1;
            }
            if let Some(r) = finals.get(i) {
                out.push(http_section(format!("← Response #{}: {}", i + 1, r.first_line), r, infl));
            }
        }
        let leftover = (client.len() - req_used.min(client.len())) + (server.len() - resp_used.min(server.len()));
        if websocket::detect(&client, &server).is_some() {
            out.push(Section::new(
                "WebSocket",
                "This connection switched to WebSocket. The Messages tab lists every WebSocket message, \
                 unmasked, joined from fragments and decompressed.",
            ));
        } else if leftover > 0 {
            out.push(Section::new(
                "Non-HTTP data after the messages",
                format!(
                    "{} more bytes (e.g. after a protocol upgrade such as WebSocket, or data whose start was not captured). \
                     See the Conversation tab.",
                    leftover
                ),
            ));
        }
        return out;
    }

    if s.proto == crate::packet::IPPROTO_UDP {
        let c: Vec<&[u8]> = s.chunks.iter().filter(|c| c.from_client).map(|c| c.data.as_slice()).collect();
        let sv: Vec<&[u8]> = s.chunks.iter().filter(|c| !c.from_client).map(|c| c.data.as_slice()).collect();
        if c.first().is_some_and(|d| d.first().is_some_and(|b| b & 0xc0 == 0xc0)) {
            if let Some(text) = quic::describe_connection(&c, &sv) {
                out.push(Section::new("QUIC handshake", text));
                return out;
            }
        }
    }

    if tls::looks_like_tls(&client) || tls::looks_like_tls(&server) {
        let details = tls::handshake_details(&tls::plaintext_handshake(&client), &tls::plaintext_handshake(&server), false);
        if !details.trim().is_empty() {
            out.push(Section::new("TLS handshake", details));
        }
        out.push(Section::new("Client → server TLS records", tls::describe(&client, 300)));
        out.push(Section::new("Server → client TLS records", tls::describe(&server, 300)));
        out.push(Section::new("Note", ENCRYPTED_NOTE));
        return out;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_infl(_: &str, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(fmt_utc(0.0), "1970-01-01 00:00:00.000000 UTC");
        assert_eq!(fmt_utc(1_764_328_260.25), "2025-11-28 11:11:00.250000 UTC");
    }

    #[test]
    fn json_pretty() {
        let s = pretty_json(r#"{"a":[1,2],"b":{},"c":"x,{y}"}"#).unwrap();
        assert_eq!(s, "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": {},\n  \"c\": \"x,{y}\"\n}");
    }

    #[test]
    fn text_and_hex() {
        assert_eq!(text_view(b"a\r\nb\x00\xff"), "a\nb··");
        let h = hexdump(b"ABC", 100);
        assert!(h.starts_with("00000000  41 42 43"));
        assert!(h.trim_end().ends_with("|ABC|"));
    }

    #[test]
    fn form_body() {
        let headers = vec![("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string())];
        let r = render_body(&headers, b"user=jan+kowalski&pass=a%26b", true, no_infl);
        assert!(r.contains("user = jan kowalski"));
        assert!(r.contains("pass = a&b"));
    }
}
