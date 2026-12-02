//! Writing data out: packets as .pcap (readable by any packet tool), CSV or
//! JSON; conversations as CSV; a stream's messages as JSON; HTTP requests
//! and responses as a HAR file (for browser developer tools, Postman, …).

use std::io::{self, Write};
use std::net::IpAddr;

use crate::decode::frames::MessageList;
use crate::decode::http::{self, Message};
use crate::decode::json::{self, Json};
use crate::decode::{fmt_utc, formats, h3, http2, Inflater};
use crate::packet::ParsedPacket;
use crate::stream::Stream;

/// Write `packets` as a little-endian, microsecond-resolution pcap file.
/// Returns the number of packets written.
pub fn write_pcap<'a, W: Write>(mut w: W, linktype: i32, packets: impl Iterator<Item = &'a ParsedPacket>) -> io::Result<usize> {
    w.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?;
    w.write_all(&4u16.to_le_bytes())?;
    w.write_all(&0i32.to_le_bytes())?; // timezone
    w.write_all(&0u32.to_le_bytes())?; // sigfigs
    w.write_all(&262_144u32.to_le_bytes())?; // snaplen
    w.write_all(&(linktype as u32).to_le_bytes())?;
    let mut n = 0;
    for p in packets {
        let secs = p.ts.floor();
        let usec = ((p.ts - secs) * 1e6).round().min(999_999.0);
        w.write_all(&(secs as u32).to_le_bytes())?;
        w.write_all(&(usec as u32).to_le_bytes())?;
        w.write_all(&(p.data.len() as u32).to_le_bytes())?;
        w.write_all(&p.wire_len.max(p.data.len() as u32).to_le_bytes())?;
        w.write_all(&p.data)?;
        n += 1;
    }
    w.flush()?;
    Ok(n)
}

/// One CSV field, quoted when needed.
fn csv(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// A JSON string literal.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Strict JSON for a decoded value (shell-style values such as ISODate(…) become strings).
pub fn json_value(j: &Json) -> String {
    match j {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Num(n) => {
            if n.parse::<f64>().is_ok_and(|f| f.is_finite()) && !n.starts_with('+') && !n.starts_with('.') {
                n.clone()
            } else {
                json_str(n)
            }
        }
        Json::Str(s) | Json::Raw(s) => json_str(s),
        Json::Arr(a) => format!("[{}]", a.iter().map(json_value).collect::<Vec<_>>().join(",")),
        Json::Obj(o) => {
            format!("{{{}}}", o.iter().map(|(k, v)| format!("{}:{}", json_str(k), json_value(v))).collect::<Vec<_>>().join(","))
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Packets as CSV. `name` gives the learned host names of an address.
pub fn packets_csv<'a>(packets: impl Iterator<Item = &'a ParsedPacket>, first_ts: f64, name: &dyn Fn(Option<IpAddr>) -> String) -> String {
    let mut out = String::from(
        "number,time,timestamp_utc,source,destination,source_name,destination_name,protocol,length,program,tcp_note,stream,info\n",
    );
    for p in packets {
        let row = [
            (p.index + 1).to_string(),
            format!("{:.6}", p.ts - first_ts),
            fmt_utc(p.ts),
            p.src_endpoint(),
            p.dst_endpoint(),
            name(p.src_ip),
            name(p.dst_ip),
            p.top_proto().to_string(),
            p.wire_len.to_string(),
            p.process.as_deref().unwrap_or("").to_string(),
            p.tcp_note.unwrap_or("").to_string(),
            p.stream_id.map(|s| s.to_string()).unwrap_or_default(),
            p.info.clone(),
        ];
        out.push_str(&row.iter().map(|f| csv(f)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// Packets as a JSON array, with their decoded layers and payload bytes (hex).
pub fn packets_json<'a>(packets: impl Iterator<Item = &'a ParsedPacket>, first_ts: f64, name: &dyn Fn(Option<IpAddr>) -> String) -> String {
    let mut items = Vec::new();
    for p in packets {
        let layers: Vec<String> = crate::packet::layers(p)
            .iter()
            .map(|l| {
                let fields: Vec<String> = l.fields.iter().map(|(k, v)| format!("{}:{}", json_str(k), json_str(v))).collect();
                format!("{{\"name\":{},\"fields\":{{{}}}}}", json_str(&l.name), fields.join(","))
            })
            .collect();
        let opt = |s: Option<&str>| s.map_or("null".to_string(), json_str);
        let src_name = name(p.src_ip);
        let dst_name = name(p.dst_ip);
        items.push(format!(
            "{{\"number\":{},\"time\":{:.6},\"timestamp_utc\":{},\"source\":{},\"destination\":{},\"source_name\":{},\"destination_name\":{},\
             \"protocols\":[{}],\"length\":{},\"program\":{},\"tcp_note\":{},\"stream\":{},\"info\":{},\"layers\":[{}],\"payload_hex\":{}}}",
            p.index + 1,
            p.ts - first_ts,
            json_str(&fmt_utc(p.ts)),
            json_str(&p.src_endpoint()),
            json_str(&p.dst_endpoint()),
            opt(Some(src_name.as_str()).filter(|s| !s.is_empty())),
            opt(Some(dst_name.as_str()).filter(|s| !s.is_empty())),
            p.protos.iter().map(json_str).collect::<Vec<_>>().join(","),
            p.wire_len,
            opt(p.process.as_deref()),
            opt(p.tcp_note),
            p.stream_id.map_or("null".to_string(), |s| s.to_string()),
            json_str(&p.info),
            layers.join(","),
            json_str(&hex(p.payload())),
        ));
    }
    format!("[\n{}\n]\n", items.join(",\n"))
}

/// Conversations as CSV.
pub fn streams_csv<'a>(
    streams: impl Iterator<Item = (usize, &'a Stream)>,
    first_ts: f64,
    name: &dyn Fn(Option<IpAddr>) -> String,
) -> String {
    let mut out = String::from(
        "stream,protocol,app,client,server,server_name,program,packets,bytes_client_to_server,bytes_server_to_client,start,duration,state,retransmissions,resets,rtt_avg_ms\n",
    );
    for (sid, s) in streams {
        let row = [
            sid.to_string(),
            s.proto_name().to_string(),
            s.app.unwrap_or("").to_string(),
            s.client_label(),
            s.server_label(),
            name(Some(s.server.0)),
            s.process.as_deref().unwrap_or("").to_string(),
            s.packets.len().to_string(),
            s.bytes_client.to_string(),
            s.bytes_server.to_string(),
            format!("{:.6}", s.first_ts - first_ts),
            format!("{:.6}", s.duration()),
            s.state().to_string(),
            s.health.retransmissions.to_string(),
            s.health.resets.to_string(),
            s.health.rtt_avg().map(|v| format!("{:.3}", v * 1000.0)).unwrap_or_default(),
        ];
        out.push_str(&row.iter().map(|f| csv(f)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// A stream's messages as JSON, with embedded / decoded JSON documents as real JSON.
pub fn messages_json(list: &MessageList, first_ts: f64, infl: Inflater) -> String {
    let mut items = Vec::new();
    for (i, m) in list.messages.iter().enumerate() {
        let bytes = list.bytes(m);
        let buf = &list.buf(m.from_client).data;
        let mut docs: Vec<String> = m.json.iter().filter_map(|r| json::parse(&buf[r.clone()])).map(|j| json_value(&j)).collect();
        let mut format = "null".to_string();
        if docs.is_empty() && m.format.is_some() {
            let skip = m.body_start();
            if let Some((name, j)) = formats::detect(bytes.get(skip..).unwrap_or(&[]), infl) {
                format = json_str(name);
                docs.push(json_value(&j));
            }
        }
        let body = match std::str::from_utf8(bytes) {
            Ok(t) if !t.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) => format!("\"text\":{}", json_str(t)),
            _ => format!("\"hex\":{}", json_str(&hex(&bytes[..bytes.len().min(1 << 20)]))),
        };
        items.push(format!(
            "{{\"index\":{},\"direction\":{},\"time\":{:.6},\"length\":{},\"type\":{},\"partial\":{},\"preview\":{},\"format\":{format},\"json\":[{}],{body}}}",
            i + 1,
            json_str(if m.from_client { "client→server" } else { "server→client" }),
            m.ts - first_ts,
            m.len(),
            m.type_id.map_or("null".to_string(), |t| t.to_string()),
            m.partial,
            json_str(&m.preview),
            docs.join(","),
        ));
    }
    format!("[\n{}\n]\n", items.join(",\n"))
}

// ───────────────────────────── HAR ─────────────────────────────

/// One HTTP request and its response, for a HAR file.
pub struct HarEntry {
    pub request: Message,
    pub response: Option<Message>,
    /// When the request started, and when the response's first byte arrived.
    pub ts: (f64, Option<f64>),
    pub url: String,
    pub server_ip: String,
    /// Which conversation it came from.
    pub connection: String,
}

/// The HTTP requests and responses of a conversation: HTTP/1.x, HTTP/2 or
/// HTTP/3 (for HTTPS, give its decrypted copy). `id` names the conversation;
/// `https` sets the scheme of the URLs.
pub fn http_entries(s: &Stream, id: usize, https: bool) -> Vec<HarEntry> {
    let server_ip = s.server.0.to_string();
    let server = s.server_label();
    let mut out = Vec::new();
    let mut add = |request: Message, response: Option<Message>, ts: (f64, Option<f64>)| {
        let url = request_url(&request, https, &server);
        out.push(HarEntry { request, response, ts, url, server_ip: server_ip.clone(), connection: id.to_string() });
    };
    if !s.quic_ids.is_empty() {
        if s.app == Some("h3") {
            for e in h3::exchanges(s) {
                let Some(request) = e.request else { continue };
                let response_ts = e.response.is_some().then_some(e.ts[1]);
                add(request, e.response, (e.ts[0], response_ts));
            }
        }
        return out;
    }
    let (client, client_starts) = side_with_times(s, true);
    let (server_data, server_starts) = side_with_times(s, false);
    let ts_at = |starts: &[(usize, f64)], off: usize| {
        let i = starts.partition_point(|(o, _)| *o <= off);
        starts.get(i.saturating_sub(1)).map_or(s.first_ts, |x| x.1)
    };
    if http2::looks_like_h2(&client) {
        for e in http2::exchanges(&client, &server_data).0 {
            let Some(request) = e.request else { continue };
            // A pushed request (an even stream id) was sent by the server.
            let request_starts = if e.stream % 2 == 0 { &server_starts } else { &client_starts };
            let request_ts = ts_at(request_starts, e.request_at.unwrap_or(0));
            let response_ts = e.response.as_ref().and(e.response_at).map(|o| ts_at(&server_starts, o));
            add(request, e.response, (request_ts, response_ts));
        }
    } else if http::looks_like_http(&client) {
        let requests: Vec<(usize, Message)> = http::parse_stream_at(&client, &[]).0.into_iter().filter(|(_, m)| m.is_request).collect();
        let methods: Vec<String> = requests.iter().map(|(_, m)| m.method()).collect();
        // Interim (1xx) responses don't answer a request; 101 Switching Protocols does.
        let mut finals = http::parse_stream_at(&server_data, &methods)
            .0
            .into_iter()
            .filter(|(_, m)| !m.is_request && !m.status().is_some_and(|c| (100..200).contains(&c) && c != 101));
        for (at, request) in requests {
            let response = finals.next();
            let response_ts = response.as_ref().map(|(o, _)| ts_at(&server_starts, *o));
            add(request, response.map(|r| r.1), (ts_at(&client_starts, at), response_ts));
        }
    }
    out
}

/// One direction's data, and where each chunk starts in it with its time.
fn side_with_times(s: &Stream, from_client: bool) -> (Vec<u8>, Vec<(usize, f64)>) {
    let mut data = Vec::new();
    let mut starts = Vec::new();
    for c in s.chunks.iter().filter(|c| c.from_client == from_client) {
        starts.push((data.len(), c.ts));
        data.extend_from_slice(&c.data);
    }
    (data, starts)
}

/// The full URL of a request.
fn request_url(m: &Message, https: bool, server: &str) -> String {
    let mut parts = m.first_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if target.starts_with("http://") || target.starts_with("https://") {
        return target.to_string();
    }
    let scheme = if https { "https" } else { "http" };
    if method == "CONNECT" {
        return format!("{scheme}://{target}");
    }
    let host = http::header(&m.headers, "host").map(str::trim).filter(|h| !h.is_empty()).unwrap_or(server);
    let slash = if target.starts_with('/') { "" } else { "/" };
    format!("{scheme}://{host}{slash}{target}")
}

/// `%XX` escapes decoded (invalid UTF-8 replaced).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' {
            if let (Some(h), Some(l)) = (b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `name=value` pairs of a query string or form body.
fn pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn name_values(list: &[(String, String)]) -> String {
    let items: Vec<String> = list.iter().map(|(k, v)| format!("{{\"name\":{},\"value\":{}}}", json_str(k), json_str(v))).collect();
    format!("[{}]", items.join(","))
}

/// Cookies sent with a request (`Cookie:`) or set by a response (`Set-Cookie:`).
fn cookies(m: &Message) -> String {
    let mut items = Vec::new();
    for (k, v) in &m.headers {
        if m.is_request && k.eq_ignore_ascii_case("cookie") {
            for c in v.split(';').map(str::trim).filter(|c| !c.is_empty()) {
                let (name, value) = c.split_once('=').unwrap_or((c, ""));
                items.push(format!("{{\"name\":{},\"value\":{}}}", json_str(name), json_str(value)));
            }
        } else if !m.is_request && k.eq_ignore_ascii_case("set-cookie") {
            let mut attrs = v.split(';').map(str::trim);
            let first = attrs.next().unwrap_or("");
            let (name, value) = first.split_once('=').unwrap_or((first, ""));
            let mut item = format!("{{\"name\":{},\"value\":{}", json_str(name), json_str(value));
            for a in attrs {
                let (an, av) = a.split_once('=').unwrap_or((a, ""));
                match an.to_ascii_lowercase().as_str() {
                    "path" => item.push_str(&format!(",\"path\":{}", json_str(av))),
                    "domain" => item.push_str(&format!(",\"domain\":{}", json_str(av))),
                    "httponly" => item.push_str(",\"httpOnly\":true"),
                    "secure" => item.push_str(",\"secure\":true"),
                    _ => {}
                }
            }
            item.push('}');
            items.push(item);
        }
    }
    format!("[{}]", items.join(","))
}

/// Standard base64 with padding.
fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() { A[(n >> shift) as usize & 63] as char } else { '=' });
        }
    }
    out
}

/// A body as HAR text: UTF-8 as it is, anything else as base64. Returns the
/// `"text":…` field and, for base64, the `"encoding":"base64"` one.
fn body_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(t) => format!("\"text\":{}", json_str(t)),
        Err(_) => format!("\"text\":{},\"encoding\":\"base64\"", json_str(&base64(b))),
    }
}

/// "2026-12-02T10:54:01.123Z".
fn iso_time(ts: f64) -> String {
    let s = fmt_utc(ts);
    format!("{}T{}Z", s.get(..10).unwrap_or_default(), s.get(11..23).unwrap_or_default())
}

/// The protocol of a request ("HTTP/1.1", "HTTP/2", …): the end of its first line, or the start of a response's.
fn http_version(m: &Message) -> &str {
    if m.is_request {
        m.first_line.rsplit(' ').next().unwrap_or("")
    } else {
        m.first_line.split(' ').next().unwrap_or("")
    }
}

fn har_request(m: &Message, url: &str) -> String {
    let query = url.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(q)).map(pairs).unwrap_or_default();
    let mut post = String::new();
    if !m.body.is_empty() {
        let mime = http::header(&m.headers, "content-type").unwrap_or("");
        let params = if mime.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded") {
            std::str::from_utf8(&m.body).map(pairs).unwrap_or_default()
        } else {
            Vec::new()
        };
        post = format!(",\"postData\":{{\"mimeType\":{},\"params\":{},{}}}", json_str(mime), name_values(&params), body_text(&m.body));
    }
    format!(
        "{{\"method\":{},\"url\":{},\"httpVersion\":{},\"cookies\":{},\"headers\":{},\"queryString\":{}{post},\"headersSize\":-1,\"bodySize\":{}}}",
        json_str(&m.method()),
        json_str(url),
        json_str(http_version(m)),
        cookies(m),
        name_values(&m.headers),
        name_values(&query),
        m.body.len(),
    )
}

fn har_response(m: Option<&Message>, infl: Inflater) -> String {
    let Some(m) = m else {
        return "{\"status\":0,\"statusText\":\"\",\"httpVersion\":\"\",\"cookies\":[],\"headers\":[],\
                \"content\":{\"size\":0,\"mimeType\":\"x-unknown\"},\"redirectURL\":\"\",\"headersSize\":-1,\"bodySize\":-1}"
            .to_string();
    };
    let body = http2::decoded_body(m, infl);
    let mime = http::header(&m.headers, "content-type").unwrap_or("x-unknown");
    let mut content = format!("{{\"size\":{},\"mimeType\":{}", body.len(), json_str(mime));
    if !body.is_empty() {
        content.push(',');
        content.push_str(&body_text(&body));
    }
    content.push('}');
    format!(
        "{{\"status\":{},\"statusText\":{},\"httpVersion\":{},\"cookies\":{},\"headers\":{},\"content\":{content},\"redirectURL\":{},\"headersSize\":-1,\"bodySize\":{}}}",
        m.status().unwrap_or(0),
        json_str(m.first_line.splitn(3, ' ').nth(2).unwrap_or("")),
        json_str(http_version(m)),
        cookies(m),
        name_values(&m.headers),
        json_str(http::header(&m.headers, "location").unwrap_or("")),
        m.body.len(),
    )
}

/// HTTP requests and responses as a HAR 1.2 file, in the order they started.
/// `time` is how long the response took to start arriving.
pub fn har(mut entries: Vec<HarEntry>, infl: Inflater) -> String {
    entries.sort_by(|a, b| a.ts.0.partial_cmp(&b.ts.0).unwrap_or(std::cmp::Ordering::Equal));
    let items: Vec<String> = entries
        .iter()
        .map(|e| {
            let wait = e.ts.1.map_or(0.0, |r| ((r - e.ts.0) * 1000.0).max(0.0));
            let comment = match &e.response {
                None => ",\"comment\":\"No response was captured\"",
                Some(r) if !r.complete || !e.request.complete => ",\"comment\":\"Not all of it was captured\"",
                Some(_) => "",
            };
            format!(
                "{{\"startedDateTime\":{},\"time\":{wait:.3},\"request\":{},\"response\":{},\"cache\":{{}},\
                 \"timings\":{{\"blocked\":-1,\"dns\":-1,\"connect\":-1,\"ssl\":-1,\"send\":0,\"wait\":{wait:.3},\"receive\":0}},\
                 \"serverIPAddress\":{},\"connection\":{}{comment}}}",
                json_str(&iso_time(e.ts.0)),
                har_request(&e.request, &e.url),
                har_response(e.response.as_ref(), infl),
                json_str(&e.server_ip),
                json_str(&e.connection),
            )
        })
        .collect();
    format!(
        "{{\"log\":{{\"version\":\"1.2\",\"creator\":{{\"name\":\"Packetarium\",\"version\":{}}},\"entries\":[\n{}\n]}}}}\n",
        json_str(option_env!("CARGO_PKG_VERSION").unwrap_or_default()),
        items.join(",\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{self, tests::tcp_frame};

    #[test]
    fn csv_and_json() {
        let f = tcp_frame([10, 0, 0, 2], 5000, [10, 0, 0, 1], 80, 1, 0x18, b"GET /a,\"b HTTP/1.1\r\n\r\n");
        let mut p = packet::parse(1, 100.5, f.len() as u32, f);
        p.process = Some("app.exe".into());
        let names = |ip: Option<IpAddr>| {
            if ip.map(|i| i.to_string()).as_deref() == Some("10.0.0.1") {
                "srv.local".to_string()
            } else {
                String::new()
            }
        };
        let c = packets_csv(std::iter::once(&p), 100.0, &names);
        let line = c.lines().nth(1).unwrap();
        assert!(line.starts_with("1,0.500000,1970-01-01 00:01:40.500000 UTC,10.0.0.2:5000,10.0.0.1:80,,srv.local,http,"), "{line}");
        assert!(line.ends_with(",app.exe,,,\"GET /a,\"\"b HTTP/1.1\""), "{line}");
        let j = packets_json(std::iter::once(&p), 100.0, &names);
        assert!(j.contains("\"destination_name\":\"srv.local\""), "{j}");
        assert!(j.contains("\"info\":\"GET /a,\\\"b HTTP/1.1\""), "{j}");
        assert_eq!(
            json_value(&json::parse(br#"{"a":[1,true,null],"d":ISODate("x")}"#).unwrap()),
            r#"{"a":[1,true,null],"d":"ISODate(\"x\")"}"#
        );
        assert_eq!(json_str("a\u{1}\""), "\"a\\u0001\\\"\"");
    }

    #[test]
    fn har_from_http1() {
        use crate::decode::jq::Query;
        use crate::stream::StreamTable;
        let mut table = StreamTable::default();
        let (c, s) = ([10, 0, 0, 2], [10, 0, 0, 1]);
        let client = b"GET /a?x=1&y=%C3%A9 HTTP/1.1\r\nHost: example.com\r\nCookie: s=1; t=2\r\n\r\n\
                       HEAD /b HTTP/1.1\r\nHost: example.com\r\n\r\n\
                       POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nk=v&z=1";
        let server = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: id=9; Path=/; HttpOnly\r\nContent-Length: 8\r\n\r\n{\"ok\":1}\
                       HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n\
                       HTTP/1.1 100 Continue\r\n\r\n\
                       HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 3\r\n\r\n\x00\xff\x01";
        for (i, (from_client, seq, data, ts)) in
            [(true, 1000u32, &client[..], 10.0), (false, 5000, &server[..], 10.25)].into_iter().enumerate()
        {
            let (src, sp, dst, dp) = if from_client { (c, 5000, s, 80) } else { (s, 80, c, 5000) };
            let f = tcp_frame(src, sp, dst, dp, seq, 0x18, data);
            let mut p = packet::parse(1, 1_700_000_000.0 + ts, f.len() as u32, f);
            p.index = i;
            table.add(&p);
        }
        let entries = http_entries(&table.streams[0], 7, false);
        assert_eq!(entries.len(), 3);
        let doc = har(entries, |_, _| None);
        let j = json::parse(doc.as_bytes()).expect("the HAR file is JSON");
        let q = |query: &str| -> Vec<String> { Query::parse(query).unwrap().run(&j).iter().map(|v| json_value(v)).collect() };
        assert_eq!(q(".log.version"), ["\"1.2\""]);
        assert_eq!(
            q(".log.entries[].request.url"),
            ["\"http://example.com/a?x=1&y=%C3%A9\"", "\"http://example.com/b\"", "\"http://example.com/form\""]
        );
        assert_eq!(q(".log.entries[0].request.queryString[1].value"), ["\"é\""]);
        assert_eq!(q(".log.entries[0].request.cookies[].name"), ["\"s\"", "\"t\""]);
        assert_eq!(q(".log.entries[0].startedDateTime"), ["\"2023-11-14T22:13:30.000Z\""]);
        assert_eq!(q(".log.entries[0].time"), ["250.000"]);
        assert_eq!(q(".log.entries[0].response.content.text"), ["\"{\\\"ok\\\":1}\""]);
        assert_eq!(q(".log.entries[0].response.cookies[0]"), ["{\"name\":\"id\",\"value\":\"9\",\"path\":\"/\",\"httpOnly\":true}"]);
        // HEAD: no body taken from the next response.
        assert_eq!(q(".log.entries[1].response.bodySize"), ["0"]);
        // The 100 Continue doesn't answer the POST; the 302 does, with a binary body.
        assert_eq!(
            q(".log.entries[2].response | .status, .redirectURL, .content.encoding, .content.text"),
            ["302", "\"/next\"", "\"base64\"", "\"AP8B\""]
        );
        assert_eq!(q(".log.entries[2].request.postData.params[].name"), ["\"k\"", "\"z\""]);
        assert_eq!(
            q(".log.entries[] | .serverIPAddress, .connection"),
            ["\"10.0.0.1\"", "\"7\"", "\"10.0.0.1\"", "\"7\"", "\"10.0.0.1\"", "\"7\""]
        );
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn roundtrip() {
        let frames = [
            tcp_frame([10, 0, 0, 2], 5000, [10, 0, 0, 1], 80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n"),
            tcp_frame([10, 0, 0, 1], 80, [10, 0, 0, 2], 5000, 9, 0x18, b"HTTP/1.1 200 OK\r\n\r\n"),
        ];
        let pkts: Vec<ParsedPacket> =
            frames.iter().enumerate().map(|(i, f)| packet::parse(1, 1_700_000_000.25 + i as f64, f.len() as u32, f.clone())).collect();
        let mut out = Vec::new();
        assert_eq!(write_pcap(&mut out, 1, pkts.iter()).unwrap(), 2);
        assert_eq!(&out[0..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(u32::from_le_bytes(out[20..24].try_into().unwrap()), 1);
        // First record header follows the 24-byte global header.
        assert_eq!(u32::from_le_bytes(out[24..28].try_into().unwrap()), 1_700_000_000);
        assert_eq!(u32::from_le_bytes(out[28..32].try_into().unwrap()), 250_000);
        let len = u32::from_le_bytes(out[32..36].try_into().unwrap()) as usize;
        let back = packet::parse(1, 0.0, len as u32, out[40..40 + len].to_vec());
        assert_eq!(back.info, "GET / HTTP/1.1");
    }
}
