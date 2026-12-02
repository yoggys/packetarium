//! Fuzz targets for the decoders. The app is a single program, so its pure
//! decoding modules are compiled in here straight from `../src`; nothing that
//! touches the screen, the network or the disk is included.

#![allow(dead_code)]

#[path = "../../src/crypto.rs"]
pub mod crypto;
#[path = "../../src/decode/mod.rs"]
pub mod decode;
#[path = "../../src/inflate.rs"]
pub mod inflate;
#[path = "../../src/packet.rs"]
pub mod packet;
#[path = "../../src/stream.rs"]
pub mod stream;

use decode::{curl, dns, formats, frames, h3, http, http2, jq, json, lan, quic, quicdec, tls, tlsdec, websocket, x509};
use inflate::{inflate, raw_inflater};

/// Link types the capture can hand over.
const LINKTYPES: [i32; 9] = [1, 0, 12, 101, 108, 113, 228, 229, 276];

/// One captured frame: parse it for the list, decode its layers and its
/// payload the way the packet view does.
pub fn packet(data: &[u8]) {
    let Some((&first, frame)) = data.split_first() else { return };
    let linktype = LINKTYPES[first as usize % LINKTYPES.len()];
    let p = packet::parse(linktype, 0.0, frame.len() as u32, frame.to_vec());
    let _ = (p.src_endpoint(), p.dst_endpoint(), p.top_proto(), p.app_proto());
    let _ = packet::layers(&p);
    let _ = decode::decode_packet(&p, inflate);
}

/// Reads input bytes as a conversation between two endpoints, one segment at
/// a time, so reassembly and the stream decoders (HTTP, HTTP/2, WebSocket,
/// TLS, framed messages) see broken, overlapping and out-of-order data.
pub fn stream(data: &[u8]) {
    let mut r = Reader(data);
    let Some(mode) = r.byte() else { return };
    const PORTS: [u16; 6] = [80, 443, 8080, 53, 5353, 1883];
    let server_port = PORTS[(mode >> 1) as usize % PORTS.len()];
    let udp = mode & 1 == 1;
    let mut table = stream::StreamTable::default();
    let mut next = [1000u32, 9000u32];
    let mut index = 0;
    while let Some(ctl) = r.byte() {
        let from_client = ctl & 1 == 0;
        let d = usize::from(!from_client);
        // A small jump forwards or backwards: retransmissions, gaps, overlaps.
        let jump = r.byte().unwrap_or(0) as i8 as i32;
        let len = r.byte().unwrap_or(0) as usize;
        let payload = r.take(len);
        let seq = next[d].wrapping_add_signed(jump);
        next[d] = seq.wrapping_add(payload.len() as u32);
        const FLAGS: [u8; 8] = [0x10, 0x18, 0x02, 0x12, 0x11, 0x04, 0x10, 0x18];
        let flags = FLAGS[(ctl >> 1) as usize % FLAGS.len()];
        let (src, sport, dst, dport) = if from_client {
            ([10, 0, 0, 2], 50000, [10, 0, 0, 1], server_port)
        } else {
            ([10, 0, 0, 1], server_port, [10, 0, 0, 2], 50000)
        };
        let frame = if udp { udp_frame(src, sport, dst, dport, payload) } else { tcp_frame(src, sport, dst, dport, seq, flags, payload) };
        let mut p = packet::parse(1, index as f64 * 0.001, frame.len() as u32, frame);
        p.index = index;
        p.stream_id = table.add(&p);
        index += 1;
    }
    decode_streams(&table);
    // Dropping the oldest half (the memory limit) keeps working on what's left.
    if index > 1 {
        let _ = table.drop_before(index / 2, (index / 2) as f64 * 0.001);
        decode_streams(&table);
    }
    table.flush_all();
    decode_streams(&table);
}

fn decode_streams(table: &stream::StreamTable) {
    for s in &table.streams {
        let _ = decode::decode_stream(s, inflate);
        let _ = frames::split_stream(s, inflate, raw_inflater);
    }
}

/// Message bodies and protocol records on their own. The first byte picks the
/// decoder, the rest is its input.
pub fn formats(data: &[u8]) {
    let Some((&which, d)) = data.split_first() else { return };
    let half = d.len() / 2;
    let (a, b) = d.split_at(half);
    match which % 21 {
        0 => sink(json::parse(d)),
        1 => sink(json::find_embedded(d, 2, 16)),
        2 => sink(formats::detect(d, inflate)),
        3 => sink((formats::protobuf(d), formats::base64(d))),
        4 => sink((formats::msgpack(d), formats::cbor(d), formats::bson(d))),
        5 => sink(x509::parse(d)),
        6 => sink(dns::parse(d).map(|m| m.summary())),
        7 => {
            let records = tls::parse_records(d);
            sink((tls::summary(&records), tls::describe(d, 64)));
        }
        8 => sink((tls::parse_client_hello(d), tls::parse_server_hello(d))),
        9 => {
            for (_, body, _) in tls::handshake_messages(d) {
                sink((tls::certificates(body, true), tls::certificates(body, false)));
            }
            sink(tls::handshake_details(a, b, d.first().is_some_and(|x| x & 1 == 1)));
        }
        10 => sink((quic::parse_datagram(d, None), quic::describe_datagram(d), quicdec::frames(d))),
        11 => sink((
            quic::describe_connection(&[a], &[b]),
            quicdec::Session::new(&[(true, 0.0, a), (false, 0.001, b)], &tlsdec::KeyLog::default()).is_ok(),
        )),
        12 => sink((http::parse_stream(d, &[]), http::dechunk(d), http::parse_head_lenient(d), curl::commands(a, b, true, "h"))),
        13 => {
            sink((http2::frames(d), http2::exchanges(a, b), http2::sections(a, b, inflate)));
            http3(a, b);
        }
        14 => sink((lan::dhcp(d), lan::ntp(d), lan::ssdp(d), lan::netbios_ns(d))),
        15 => sink((frames::detect(d), frames::strings(d, 4, 64))),
        16 => sink((inflate("gzip", d), inflate("deflate", d), inflate("br", d), raw_inflater()(d))),
        17 => sink(websocket::detect(a, b)),
        18 => sink((tls::plaintext_handshake(d), tlsdec::Session::new(a, b, &tlsdec::KeyLog::default()).is_ok())),
        // A query (the first half, as text) over a JSON document (the second half).
        19 => {
            if let (Ok(q), Some(j)) = (jq::Query::parse(&String::from_utf8_lossy(a)), json::parse(b)) {
                sink(q.run(&j).iter().filter(|v| jq::truthy(v)).count());
            }
        }
        _ => {
            let text = String::from_utf8_lossy(d);
            sink((decode::text_view(d), decode::hexdump(d, 4096), decode::pretty_json(&text), decode::json_sections(d, "body")));
        }
    }
}

/// Keeps a result alive until here, so nothing is optimised away.
/// QPACK and HTTP/3 framing: `a` as an encoder stream, `b` as a field section,
/// and both as the control, encoder and request streams of a connection.
fn http3(a: &[u8], b: &[u8]) {
    let mut q = h3::Qpack::default();
    q.max_capacity = 4096;
    q.encoder_stream(a);
    sink((q.field_section(b), h3::frames(b)));
    sink(h3::connection([(true, 0.0, 2, a), (false, 0.0, 3, b), (true, 0.0, 6, a), (true, 0.0, 0, b), (false, 0.0, 0, a)]));
}

fn sink<T>(value: T) {
    std::hint::black_box(value);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }
}

/// Ethernet + IPv4 + TCP frame.
fn tcp_frame(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
    let total = 20 + 20 + payload.len();
    f.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, 6, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&0u32.to_be_bytes());
    f.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

/// Ethernet + IPv4 + UDP frame.
fn udp_frame(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
    let total = 20 + 8 + payload.len();
    f.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, 17, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    f
}
