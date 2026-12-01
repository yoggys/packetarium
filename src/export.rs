//! Writing data out: packets as .pcap (readable by any packet tool), CSV or
//! JSON; conversations as CSV; a stream's messages as JSON.

use std::io::{self, Write};
use std::net::IpAddr;

use crate::decode::frames::MessageList;
use crate::decode::json::{self, Json};
use crate::decode::{fmt_utc, formats, Inflater};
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
            p.protos.iter().map(|x| json_str(x)).collect::<Vec<_>>().join(","),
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
            let skip = if m.header_len == 0 {
                0
            } else {
                m.header_len
                    + if m.type_id.is_some() {
                        if m.header_len == 4 {
                            4
                        } else {
                            2
                        }
                    } else {
                        0
                    }
            };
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
