//! Conversations ("streams"): packets grouped by 5-tuple, with TCP reassembly
//! (sequence ordering, retransmission/overlap removal) into a chronological list
//! of client/server chunks, read top to bottom like a chat.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

use crate::packet::{fmt_endpoint, ParsedPacket, IPPROTO_TCP, IPPROTO_UDP};

pub type Endpoint = (IpAddr, u16);

/// Out-of-order segments kept per direction before we give up on a missing one.
/// Out-of-order segments kept while waiting for a hole to fill. Windows captures
/// can show segments several MB late, so this is generous.
const MAX_PENDING: usize = 8192;
/// Separate byte ranges remembered per direction to tell resent data from late data.
const MAX_SEEN_RANGES: usize = 2048;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct FlowKey {
    proto: u8,
    lo: Endpoint,
    hi: Endpoint,
}

impl FlowKey {
    fn new(proto: u8, a: Endpoint, b: Endpoint) -> Self {
        if a <= b {
            FlowKey { proto, lo: a, hi: b }
        } else {
            FlowKey { proto, lo: b, hi: a }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Chunk {
    pub from_client: bool,
    /// Timestamp of the first packet contributing to this chunk.
    pub ts: f64,
    pub data: Vec<u8>,
    /// Bytes known to be missing (not captured) right before this chunk.
    pub gap_before: u64,
    /// Where later packets' data starts inside `data`: (timestamp, byte offset),
    /// one per packet merged into this chunk. Lets `drop_before` keep the newer
    /// part of a long chunk.
    marks: Vec<(f64, usize)>,
}

impl Chunk {
    /// Cut the data that arrived before `ts`. Returns the bytes removed; the
    /// chunk is empty afterwards if all of it was older.
    fn drop_before(&mut self, ts: f64) -> usize {
        if self.ts >= ts {
            return 0;
        }
        let Some(k) = self.marks.iter().position(|m| m.0 >= ts) else {
            let n = self.data.len();
            self.data = Vec::new();
            self.marks = Vec::new();
            return n;
        };
        let (new_ts, cut) = self.marks[k];
        self.data.drain(..cut);
        self.data.shrink_to_fit();
        self.marks.drain(..=k);
        for m in &mut self.marks {
            m.1 -= cut;
        }
        self.ts = new_ts;
        cut
    }
}

/// (timestamp, packet index, bytes, gap before)
type Delivery = (f64, usize, Vec<u8>, u64);

#[derive(Clone, Debug, Default)]
struct DirState {
    /// Sequence number that maps to relative offset 0.
    base: Option<u32>,
    /// Next expected relative offset.
    next: u64,
    pending: BTreeMap<u64, (f64, usize, Vec<u8>)>,
    fin: bool,
    /// Highest relative end offset seen (to tell late arrivals from retransmissions).
    max_end: u64,
    /// Last pure ACK seen from this side: (ack, window), for duplicate-ACK detection.
    last_ack: Option<(u32, u16)>,
    /// Data sent and not yet acknowledged: (relative end offset, time sent).
    unacked: VecDeque<(u64, f64)>,
    /// Sequence analysis on absolute numbers: highest sequence number sent so far (plus length).
    next_seq: Option<u32>,
    /// Latest acknowledgement number this side sent.
    last_ack_no: Option<u32>,
    /// Duplicate ACKs in a row, and when the last one was seen.
    dup_acks: u32,
    last_dup_ack_time: f64,
    /// Relative byte ranges captured so far (start → end), merged when they touch.
    seen: BTreeMap<u64, u64>,
}

/// `a` comes before `b` in sequence space (wrapping).
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// TCP connection quality, as seen from the capture point.
#[derive(Clone, Debug, Default)]
pub struct TcpHealth {
    pub retransmissions: u32,
    pub retransmitted_bytes: u64,
    pub out_of_order: u32,
    /// Bytes that were never captured (holes skipped in reassembly).
    pub missing_bytes: u64,
    pub resets: u32,
    pub zero_windows: u32,
    pub duplicate_acks: u32,
    /// SYN → SYN/ACK time.
    pub connect_time: Option<f64>,
    syn_ts: Option<f64>,
    pub rtt_samples: u32,
    pub rtt_min: f64,
    pub rtt_max: f64,
    rtt_sum: f64,
}

impl TcpHealth {
    pub fn rtt_avg(&self) -> Option<f64> {
        (self.rtt_samples > 0).then(|| self.rtt_sum / self.rtt_samples as f64)
    }

    fn rtt(&mut self, v: f64) {
        if self.rtt_samples == 0 || v < self.rtt_min {
            self.rtt_min = v;
        }
        self.rtt_max = self.rtt_max.max(v);
        self.rtt_sum += v;
        self.rtt_samples += 1;
    }

    /// Problems worth flagging (retransmissions, resets, …).
    pub fn problems(&self) -> u32 {
        self.retransmissions + self.resets + self.zero_windows + u32::from(self.missing_bytes > 0)
    }
}

impl DirState {
    /// Whether any byte of start..end was captured before.
    fn seen_before(&self, start: u64, end: u64) -> bool {
        self.seen.range(..end).next_back().is_some_and(|(_, &e)| e > start)
    }

    fn mark_seen(&mut self, mut start: u64, mut end: u64) {
        // Merge with every range that touches start..end.
        let touching: Vec<u64> = self.seen.range(..=end).rev().take_while(|(_, &e)| e >= start).map(|(&s, _)| s).collect();
        for s in touching {
            if let Some(e) = self.seen.remove(&s) {
                start = start.min(s);
                end = end.max(e);
            }
        }
        self.seen.insert(start, end);
        while self.seen.len() > MAX_SEEN_RANGES {
            self.seen.pop_first();
        }
    }

    fn accept(&mut self, rel: u64, ts: f64, idx: usize, data: &[u8], out: &mut Vec<Delivery>) {
        let end = rel + data.len() as u64;
        if end <= self.next {
            return; // retransmission of data we already have
        }
        if rel <= self.next {
            let skip = (self.next - rel) as usize;
            out.push((ts, idx, data[skip..].to_vec(), 0));
            self.next = end;
            self.drain(out);
        } else {
            let e = self.pending.entry(rel).or_insert((ts, idx, Vec::new()));
            if data.len() > e.2.len() {
                *e = (ts, idx, data.to_vec());
            }
            if self.pending.len() > MAX_PENDING {
                self.skip_gap(out);
            }
        }
    }

    fn drain(&mut self, out: &mut Vec<Delivery>) {
        while let Some((&k, _)) = self.pending.iter().next() {
            if k > self.next {
                break;
            }
            let (ts, idx, data) = self.pending.remove(&k).expect("key exists");
            let end = k + data.len() as u64;
            if end > self.next {
                let skip = (self.next - k) as usize;
                out.push((ts, idx, data[skip..].to_vec(), 0));
                self.next = end;
            }
        }
    }

    /// Give up waiting for the missing bytes before the first pending segment.
    fn skip_gap(&mut self, out: &mut Vec<Delivery>) {
        if let Some((&k, _)) = self.pending.iter().next() {
            let gap = k.saturating_sub(self.next);
            self.next = k;
            let before = out.len();
            self.drain(out);
            if let Some(first) = out.get_mut(before) {
                first.3 = gap;
            }
        }
    }

    fn flush(&mut self, out: &mut Vec<Delivery>) {
        while !self.pending.is_empty() {
            self.skip_gap(out);
        }
    }
}

#[derive(Clone, Debug)]
pub struct Stream {
    pub proto: u8,
    pub client: Endpoint,
    pub server: Endpoint,
    pub first_ts: f64,
    pub last_ts: f64,
    /// Indices of all packets in this stream.
    pub packets: Vec<usize>,
    pub bytes_client: u64,
    pub bytes_server: u64,
    pub wire_bytes: u64,
    pub chunks: Vec<Chunk>,
    pub app: Option<&'static str>,
    pub closed: bool,
    /// Bumped whenever chunks change (UI cache key).
    pub version: u64,
    pub health: TcpHealth,
    /// Program that owns the connection (live capture only).
    pub process: Option<std::sync::Arc<str>>,
    /// In a decrypted QUIC copy, the QUIC stream id of each chunk; empty otherwise.
    pub quic_ids: Vec<u64>,
    /// Bumped whenever older data is cut from the start of the chunks.
    pub trimmed: u64,
    dirs: [DirState; 2],
}

impl Stream {
    pub fn proto_name(&self) -> &'static str {
        match self.proto {
            IPPROTO_TCP => "TCP",
            IPPROTO_UDP => "UDP",
            _ => "IP",
        }
    }

    pub fn client_label(&self) -> String {
        fmt_endpoint(self.client.0, self.client.1)
    }

    pub fn server_label(&self) -> String {
        fmt_endpoint(self.server.0, self.server.1)
    }

    pub fn duration(&self) -> f64 {
        (self.last_ts - self.first_ts).max(0.0)
    }

    pub fn state(&self) -> &'static str {
        if self.proto != IPPROTO_TCP {
            ""
        } else if self.closed {
            "closed"
        } else if self.dirs[0].fin || self.dirs[1].fin {
            "closing"
        } else {
            "open"
        }
    }

    /// An empty copy of this stream to hold its decrypted data, added with
    /// [`Stream::append_decrypted`] or [`Stream::append_quic`]. `salt` sets its
    /// version apart from the stream's and from other copies, so cached views rebuild.
    pub fn decrypted_base(&self, salt: u64) -> Stream {
        let mut out = Stream {
            proto: self.proto,
            client: self.client,
            server: self.server,
            first_ts: self.first_ts,
            last_ts: self.last_ts,
            packets: Vec::new(),
            bytes_client: 0,
            bytes_server: 0,
            wire_bytes: 0,
            chunks: Vec::new(),
            app: None,
            closed: false,
            version: self.version.wrapping_add(salt.wrapping_mul(1 << 40)),
            health: TcpHealth::default(),
            process: None,
            quic_ids: Vec::new(),
            trimmed: 0,
            dirs: [DirState::default(), DirState::default()],
        };
        out.sync_from(self);
        out
    }

    /// Bring a decrypted copy's packets, times and connection state up to date with the original.
    pub fn sync_from(&mut self, src: &Stream) {
        self.first_ts = src.first_ts;
        self.last_ts = src.last_ts;
        self.packets.clone_from(&src.packets);
        self.wire_bytes = src.wire_bytes;
        self.closed = src.closed;
        self.health.clone_from(&src.health);
        self.process.clone_from(&src.process);
        self.version = self.version.wrapping_add(1);
    }

    /// Up to `max` bytes of one direction's data, from `from` (an offset in
    /// that direction's data, all its chunks joined).
    pub fn side_bytes(&self, from_client: bool, from: usize, max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut off = 0usize;
        for c in self.chunks.iter().filter(|c| c.from_client == from_client) {
            let end = off + c.data.len();
            if end > from {
                let want = max - out.len();
                let start = from.saturating_sub(off);
                let take = (c.data.len() - start).min(want);
                out.extend_from_slice(&c.data[start..start + take]);
                if out.len() == max {
                    break;
                }
            }
            off = end;
        }
        out
    }

    /// Add decrypted TLS records to a copy made by [`Stream::decrypted_base`]:
    /// (from client, offset of the record in that direction's data in `src`,
    /// bytes). Each takes the time of the original chunk it starts in, and they
    /// are added in time order after what the copy already holds.
    pub fn append_decrypted(&mut self, src: &Stream, pieces: Vec<(bool, usize, Vec<u8>)>) {
        if pieces.is_empty() {
            return;
        }
        let mut starts: [Vec<(usize, f64)>; 2] = [Vec::new(), Vec::new()];
        let mut off = [0usize; 2];
        for c in &src.chunks {
            let d = usize::from(!c.from_client);
            starts[d].push((off[d], c.ts));
            off[d] += c.data.len();
        }
        let ts_at = |d: usize, o: usize| {
            let v = &starts[d];
            let i = v.partition_point(|(s, _)| *s <= o);
            v.get(i.saturating_sub(1)).map_or(src.first_ts, |x| x.1)
        };
        let mut items: Vec<(f64, bool, Vec<u8>)> = pieces.into_iter().map(|(fc, o, d)| (ts_at(usize::from(!fc), o), fc, d)).collect();
        items.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        for (ts, from_client, data) in items {
            self.push_data(from_client, vec![(ts, 0, data, 0)], true);
        }
        let client: Vec<u8> = self.chunks.iter().filter(|c| c.from_client).take(1).flat_map(|c| c.data.iter().take(64).copied()).collect();
        self.app = Some(if client.starts_with(b"PRI * HTTP/2") {
            "http2"
        } else if crate::decode::http::looks_like_http(&client) {
            "http"
        } else {
            "tls"
        });
    }

    /// Add decrypted QUIC stream data to a copy made by [`Stream::decrypted_base`]:
    /// one chunk per piece, its QUIC stream id in `quic_ids`. A piece that
    /// continues the last chunk's stream and direction is joined to it. `h3` marks HTTP/3.
    pub fn append_quic(&mut self, pieces: Vec<crate::decode::quicdec::Piece>, h3: bool) {
        for p in pieces.into_iter().filter(|p| !p.data.is_empty()) {
            let same = self.quic_ids.last() == Some(&p.stream);
            if let Some(last) = self.chunks.last_mut().filter(|c| same && c.from_client == p.from_client) {
                if p.from_client {
                    self.bytes_client += p.data.len() as u64;
                } else {
                    self.bytes_server += p.data.len() as u64;
                }
                last.data.extend_from_slice(&p.data);
                self.version = self.version.wrapping_add(1);
                continue;
            }
            self.push_data(p.from_client, vec![(p.ts, 0, p.data, 0)], false);
            self.quic_ids.push(p.stream);
        }
        self.app = Some(if h3 { "h3" } else { "quic" });
    }

    /// Remove data that arrived before `ts`; what's removed from each side is
    /// added to the gap before that side's next chunk.
    fn drop_chunks_before(&mut self, ts: f64) {
        let mut removed = [0u64; 2];
        for c in &mut self.chunks {
            let n = c.drop_before(ts) as u64;
            if n > 0 {
                removed[c.from_client as usize] += n + if c.data.is_empty() { c.gap_before } else { 0 };
            }
        }
        if removed == [0, 0] {
            return;
        }
        self.chunks.retain(|c| !c.data.is_empty());
        for client in [false, true] {
            if let Some(c) = self.chunks.iter_mut().find(|c| c.from_client == client) {
                c.gap_before += removed[client as usize];
            }
        }
        self.version += 1;
        self.trimmed += 1;
    }

    /// Bytes waiting for a missing segment (shown as a hint in the UI).
    pub fn pending_bytes(&self) -> usize {
        self.dirs.iter().flat_map(|d| d.pending.values()).map(|v| v.2.len()).sum()
    }

    fn push_data(&mut self, from_client: bool, deliveries: Vec<Delivery>, merge: bool) {
        for (ts, _idx, data, gap) in deliveries {
            if data.is_empty() {
                continue;
            }
            if from_client {
                self.bytes_client += data.len() as u64;
            } else {
                self.bytes_server += data.len() as u64;
            }
            self.version += 1;
            if merge && gap == 0 {
                if let Some(last) = self.chunks.last_mut() {
                    if last.from_client == from_client {
                        last.marks.push((ts, last.data.len()));
                        last.data.extend_from_slice(&data);
                        continue;
                    }
                }
            }
            self.health.missing_bytes += gap;
            self.chunks.push(Chunk { from_client, ts, data, gap_before: gap, marks: Vec::new() });
        }
    }

    /// Reassemble one TCP segment. Returns a note for the packet list when the
    /// segment is a retransmission, out of order, a reset, etc.
    fn tcp_segment(&mut self, from_client: bool, p: &ParsedPacket) -> Option<&'static str> {
        let t = p.tcp?;
        let d = if from_client { 0 } else { 1 };
        let payload = p.payload();
        let mut out = Vec::new();
        let mut note = None;
        let h = &mut self.health;
        if t.syn() && !t.ack_flag() {
            h.syn_ts = Some(p.ts);
        } else if t.syn() && t.ack_flag() && h.connect_time.is_none() {
            h.connect_time = h.syn_ts.map(|s| (p.ts - s).max(0.0));
        }
        // Classify the segment before reassembly changes anything.
        let seglen = payload.len() as u32 + u32::from(t.syn()) + u32::from(t.fin());
        if seglen > 0 {
            let [a, b] = &mut self.dirs;
            let (fwd, rev) = if d == 0 { (a, b) } else { (b, a) };
            // Offset of the payload from the start of this direction (as reassembly counts it).
            let start_seq = if t.syn() { t.seq.wrapping_add(1) } else { t.seq };
            let base = fwd.base.unwrap_or(start_seq);
            let rel = start_seq.wrapping_sub(base) as u64;
            if let Some(next) = fwd.next_seq {
                let end = t.seq.wrapping_add(seglen);
                if seglen <= 1 && !t.syn() && !t.fin() && !t.rst() && t.seq.wrapping_add(1) == next {
                    note = Some("keep-alive");
                } else if seq_lt(t.seq, next) {
                    // Behind the newest data: resent (seen before) or just late (never seen).
                    let already_acked = rev.last_ack_no.is_some_and(|ack| !seq_lt(ack, end));
                    let seen = payload.is_empty() || fwd.seen_before(rel, rel + payload.len() as u64);
                    // The receiver keeps asking for older data (duplicate ACKs) and this
                    // segment is at or after what it asked for.
                    let asked = rev.last_ack_no.is_some_and(|ack| !seq_lt(t.seq, ack));
                    note = Some(if rev.dup_acks >= 2 && asked && p.ts - rev.last_dup_ack_time < 0.02 {
                        "fast retransmission"
                    } else if !seen {
                        "out of order"
                    } else if already_acked {
                        "spurious retransmission"
                    } else {
                        "retransmission"
                    });
                }
            }
            if fwd.next_seq.is_none_or(|next| seq_lt(next, t.seq.wrapping_add(seglen))) {
                fwd.next_seq = Some(t.seq.wrapping_add(seglen));
            }
            if !payload.is_empty() && rel < (1u64 << 31) {
                fwd.mark_seen(rel, rel + payload.len() as u64);
            }
        }
        let h = &mut self.health;
        match note {
            Some("retransmission" | "fast retransmission" | "spurious retransmission") => {
                h.retransmissions += 1;
                h.retransmitted_bytes += payload.len() as u64;
            }
            Some("out of order") => h.out_of_order += 1,
            _ => {}
        }
        // RTT: this side acknowledges data the other side sent.
        if t.ack_flag() {
            let other = &mut self.dirs[1 - d];
            if let Some(base) = other.base {
                let ack_rel = t.ack.wrapping_sub(base) as u64;
                let mut newest = None;
                while let Some(&(end, ts)) = other.unacked.front() {
                    if end > ack_rel || ack_rel >= (1u64 << 31) {
                        break;
                    }
                    newest = Some(ts);
                    other.unacked.pop_front();
                }
                if let Some(sent) = newest {
                    h.rtt((p.ts - sent).max(0.0));
                }
            }
        }
        {
            let st = &mut self.dirs[d];
            if st.base.is_none() {
                st.base = Some(if t.syn() { t.seq.wrapping_add(1) } else { t.seq });
            }
            if !payload.is_empty() {
                let start_seq = if t.syn() { t.seq.wrapping_add(1) } else { t.seq };
                let rel = start_seq.wrapping_sub(st.base.unwrap_or(0)) as u64;
                // Anything "before" the base wraps to a huge offset; ignore it.
                if rel < (1u64 << 31) {
                    let end = rel + payload.len() as u64;
                    if note.is_some_and(|n| n.ends_with("retransmission")) {
                        // Karn's rule: no RTT samples from retransmitted data.
                        st.unacked.retain(|(e, _)| *e <= rel);
                    } else if note.is_none() && rel >= st.max_end && st.unacked.len() < 4096 {
                        st.unacked.push_back((end, p.ts));
                    }
                    st.max_end = st.max_end.max(end);
                    st.accept(rel, p.ts, p.index, payload, &mut out);
                }
            } else if t.ack_flag() && !t.syn() && !t.fin() && !t.rst() {
                if st.last_ack == Some((t.ack, t.window)) {
                    h.duplicate_acks += 1;
                    note = Some("duplicate ACK");
                    st.dup_acks += 1;
                    st.last_dup_ack_time = p.ts;
                } else {
                    st.dup_acks = 0;
                }
                st.last_ack = Some((t.ack, t.window));
            }
            if t.ack_flag() && st.last_ack_no.is_none_or(|a| !seq_lt(t.ack, a)) {
                st.last_ack_no = Some(t.ack);
            }
            if t.window == 0 && !t.rst() && !t.syn() {
                h.zero_windows += 1;
                note = Some("zero window");
            }
            if t.fin() || t.rst() {
                st.fin = true;
                st.flush(&mut out);
            }
        }
        if t.rst() {
            self.closed = true;
            self.health.resets += 1;
            note = Some("reset");
        }
        if self.dirs[0].fin && self.dirs[1].fin {
            self.closed = true;
        }
        self.push_data(from_client, out, true);
        note
    }

    fn flush(&mut self) {
        for d in 0..2 {
            let mut out = Vec::new();
            self.dirs[d].flush(&mut out);
            self.push_data(d == 0, out, true);
        }
    }
}

#[derive(Default)]
pub struct StreamTable {
    pub streams: Vec<Stream>,
    map: HashMap<FlowKey, usize>,
    /// Note about the last packet added ("retransmission", "reset", …).
    pub last_note: Option<&'static str>,
}

fn is_service_port(p: u16) -> bool {
    p < 1024 || matches!(p, 1883 | 3000 | 3306 | 5000 | 5432 | 5353 | 6379 | 8000 | 8008 | 8080 | 8443 | 8888 | 9000 | 9092 | 27017)
}

/// Decide who is the client when we did not see a SYN.
fn guess_roles(a: Endpoint, b: Endpoint) -> (Endpoint, Endpoint) {
    if is_service_port(a.1) && !is_service_port(b.1) {
        (b, a)
    } else {
        (a, b)
    }
}

impl StreamTable {
    /// Add a packet. Returns the id of the stream it belongs to (TCP/UDP only).
    pub fn add(&mut self, p: &ParsedPacket) -> Option<usize> {
        let proto = p.ip_proto?;
        if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
            return None;
        }
        let a = (p.src_ip?, p.src_port?);
        let b = (p.dst_ip?, p.dst_port?);
        let key = FlowKey::new(proto, a, b);
        let tcp = p.tcp;
        let starts_new = tcp.is_some_and(|t| t.syn() && !t.ack_flag());

        let existing = self.map.get(&key).copied().filter(|&id| {
            let s = &self.streams[id];
            // Port reuse: a fresh SYN after the old connection closed starts a new stream.
            !(starts_new && s.closed)
        });

        let id = match existing {
            Some(id) => id,
            None => {
                let (client, server) = match tcp {
                    Some(t) if t.syn() && t.ack_flag() => (b, a),
                    Some(t) if t.syn() => (a, b),
                    _ => guess_roles(a, b),
                };
                let id = self.streams.len();
                self.streams.push(Stream {
                    proto,
                    client,
                    server,
                    first_ts: p.ts,
                    last_ts: p.ts,
                    packets: Vec::new(),
                    bytes_client: 0,
                    bytes_server: 0,
                    wire_bytes: 0,
                    chunks: Vec::new(),
                    app: None,
                    closed: false,
                    version: 0,
                    health: TcpHealth::default(),
                    process: None,
                    quic_ids: Vec::new(),
                    trimmed: 0,
                    dirs: [DirState::default(), DirState::default()],
                });
                self.map.insert(key, id);
                id
            }
        };

        let s = &mut self.streams[id];
        let from_client = a == s.client;
        s.packets.push(p.index);
        s.last_ts = s.last_ts.max(p.ts);
        s.wire_bytes += p.wire_len as u64;
        if s.app.is_none() {
            s.app = p.app_proto();
        }
        self.last_note = None;
        if proto == IPPROTO_TCP {
            self.last_note = s.tcp_segment(from_client, p);
        } else {
            let data = p.payload().to_vec();
            s.push_data(from_client, vec![(p.ts, p.index, data, 0)], false);
        }
        Some(id)
    }

    /// Forget packets `0..cut` (the oldest, dropped by the memory limit) and
    /// renumber the rest so packet `cut` becomes 0. Conversations with no
    /// packets left are removed; the others keep going (TCP analysis and
    /// reassembly carry on) but lose the data that arrived before `cutoff_ts`,
    /// shown as a gap. Returns each old stream id's new id (None if removed),
    /// and the removed streams so the caller can free them elsewhere.
    pub fn drop_before(&mut self, cut: usize, cutoff_ts: f64) -> (Vec<Option<usize>>, Vec<Stream>) {
        let mut remap = Vec::with_capacity(self.streams.len());
        let mut kept = Vec::with_capacity(self.streams.len());
        let mut gone = Vec::new();
        for mut s in std::mem::take(&mut self.streams) {
            let first_new = s.packets.partition_point(|&i| i < cut);
            if first_new == s.packets.len() {
                remap.push(None);
                gone.push(s);
                continue;
            }
            s.packets.drain(..first_new);
            for i in &mut s.packets {
                *i -= cut;
            }
            for d in &mut s.dirs {
                for v in d.pending.values_mut() {
                    v.1 = v.1.saturating_sub(cut);
                }
            }
            if first_new > 0 {
                s.drop_chunks_before(cutoff_ts);
            }
            remap.push(Some(kept.len()));
            kept.push(s);
        }
        self.streams = kept;
        self.map.retain(|_, id| match remap[*id] {
            Some(n) => {
                *id = n;
                true
            }
            None => false,
        });
        (remap, gone)
    }

    /// Deliver all buffered out-of-order data (call when the capture stops).
    pub fn flush_all(&mut self) {
        for s in &mut self.streams {
            s.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        self,
        tests::{tcp_frame, udp_frame},
    };

    const C: [u8; 4] = [10, 0, 0, 2];
    const S: [u8; 4] = [10, 0, 0, 1];

    fn pkt(i: usize, frame: Vec<u8>) -> ParsedPacket {
        let mut p = packet::parse(1, i as f64, frame.len() as u32, frame);
        p.index = i;
        p
    }

    #[test]
    fn reassembles_out_of_order_and_retransmits() {
        let mut t = StreamTable::default();
        let frames = vec![
            tcp_frame(C, 5000, S, 80, 100, 0x02, b""),         // SYN
            tcp_frame(S, 80, C, 5000, 900, 0x12, b""),         // SYN-ACK
            tcp_frame(C, 5000, S, 80, 101, 0x18, b"GET / HT"), // 101..109
            tcp_frame(C, 5000, S, 80, 113, 0x18, b"\r\n\r\n"), // out of order 113..117
            tcp_frame(C, 5000, S, 80, 109, 0x18, b"TP/1"),     // fills gap
            tcp_frame(C, 5000, S, 80, 105, 0x18, b" HTTP/1"),  // overlapping retransmit
            tcp_frame(S, 80, C, 5000, 901, 0x18, b"HTTP/1.1 200 OK\r\n\r\n"),
            tcp_frame(C, 5000, S, 80, 117, 0x18, b"GET /2 HTTP/1.1\r\n\r\n"),
        ];
        for (i, f) in frames.into_iter().enumerate() {
            assert_eq!(t.add(&pkt(i, f)), Some(0));
        }
        let s = &t.streams[0];
        assert_eq!(s.client.1, 5000);
        assert_eq!(s.chunks.len(), 3);
        assert_eq!(s.chunks[0].data, b"GET / HTTP/1\r\n\r\n");
        assert!(!s.chunks[1].from_client);
        assert_eq!(s.chunks[2].data, b"GET /2 HTTP/1.1\r\n\r\n");
        assert_eq!(s.app, Some("http"));
    }

    #[test]
    fn gap_is_flushed_on_fin() {
        let mut t = StreamTable::default();
        t.add(&pkt(0, tcp_frame(C, 5000, S, 80, 0, 0x02, b"")));
        t.add(&pkt(1, tcp_frame(C, 5000, S, 80, 1, 0x18, b"aaaa")));
        t.add(&pkt(2, tcp_frame(C, 5000, S, 80, 9, 0x18, b"cccc"))); // 5..9 never captured
        assert_eq!(t.streams[0].chunks.len(), 1);
        t.add(&pkt(3, tcp_frame(C, 5000, S, 80, 13, 0x11, b""))); // FIN
        let s = &t.streams[0];
        assert_eq!(s.chunks.len(), 2);
        assert_eq!(s.chunks[1].gap_before, 4);
        assert_eq!(s.chunks[1].data, b"cccc");
    }

    #[test]
    fn mid_stream_roles_and_udp() {
        let mut t = StreamTable::default();
        // First packet seen is server → client (no SYN): port 443 should be the server.
        t.add(&pkt(0, tcp_frame(S, 443, C, 50000, 77, 0x18, b"x")));
        assert_eq!(t.streams[0].server.1, 443);
        assert!(!t.streams[0].chunks[0].from_client);

        t.add(&pkt(1, udp_frame(C, 40000, S, 53, b"q")));
        t.add(&pkt(2, udp_frame(S, 53, C, 40000, b"r")));
        t.add(&pkt(3, udp_frame(S, 53, C, 40000, b"r2")));
        let u = &t.streams[1];
        assert_eq!(u.chunks.len(), 3, "UDP datagrams are kept separate");
        assert_eq!(u.client.1, 40000);
    }

    /// A TCP frame with explicit ack number and window.
    #[allow(clippy::too_many_arguments, reason = "test helper mirroring the TCP header fields")]
    fn seg(src: [u8; 4], sp: u16, dst: [u8; 4], dp: u16, seq: u32, ack: u32, flags: u8, win: u16, data: &[u8]) -> Vec<u8> {
        let mut f = tcp_frame(src, sp, dst, dp, seq, flags, data);
        f[42..46].copy_from_slice(&ack.to_be_bytes());
        f[48..50].copy_from_slice(&win.to_be_bytes());
        f
    }

    #[test]
    fn health_counters() {
        let mut t = StreamTable::default();
        let mut add = |i: usize, f: Vec<u8>, ts: f64| {
            let mut p = pkt(i, f);
            p.ts = ts;
            t.add(&p);
            t.last_note
        };
        assert_eq!(add(0, seg(C, 5000, S, 80, 100, 0, 0x02, 1000, b""), 0.0), None);
        assert_eq!(add(1, seg(S, 80, C, 5000, 900, 101, 0x12, 1000, b""), 0.030), None);
        assert_eq!(add(2, seg(C, 5000, S, 80, 101, 901, 0x18, 1000, b"abcd"), 0.031), None);
        assert_eq!(add(3, seg(S, 80, C, 5000, 901, 105, 0x10, 1000, b""), 0.061), None); // acks 4 bytes after 30 ms
                                                                                         // Already acknowledged at 0.061, so resending it was unnecessary.
        assert_eq!(add(4, seg(C, 5000, S, 80, 101, 901, 0x18, 1000, b"abcd"), 0.2), Some("spurious retransmission"));
        assert_eq!(add(5, seg(S, 80, C, 5000, 901, 105, 0x10, 1000, b""), 0.21), Some("duplicate ACK"));
        assert_eq!(add(6, seg(C, 5000, S, 80, 109, 901, 0x18, 1000, b"ijkl"), 0.22), None); // 105..109 missing
        assert_eq!(add(7, seg(C, 5000, S, 80, 105, 901, 0x18, 1000, b"efgh"), 0.23), Some("out of order"));
        assert_eq!(add(8, seg(S, 80, C, 5000, 901, 113, 0x10, 0, b""), 0.24), Some("zero window"));
        assert_eq!(add(9, seg(S, 80, C, 5000, 901, 113, 0x04, 0, b""), 0.25), Some("reset"));
        let h = &t.streams[0].health;
        assert_eq!((h.retransmissions, h.duplicate_acks, h.out_of_order, h.zero_windows, h.resets), (1, 1, 1, 1, 1));
        assert!((h.connect_time.unwrap() - 0.030).abs() < 1e-9);
        // 30 ms for the first data, 20 ms for "ijkl" (acknowledged at 0.24).
        assert_eq!(h.rtt_samples, 2);
        assert!((h.rtt_min - 0.020).abs() < 1e-9 && (h.rtt_max - 0.030).abs() < 1e-9);
        assert_eq!(t.streams[0].chunks[0].data, b"abcdefghijkl");
    }

    #[test]
    fn drop_before_keeps_newer_data_and_renumbers() {
        let mut t = StreamTable::default();
        // Stream 0 only has old packets; stream 1 spans the cut.
        t.add(&pkt(0, udp_frame(C, 7000, S, 53, b"old")));
        t.add(&pkt(1, tcp_frame(C, 5000, S, 80, 100, 0x02, b"")));
        t.add(&pkt(2, tcp_frame(C, 5000, S, 80, 101, 0x18, b"aaaa")));
        t.add(&pkt(3, tcp_frame(C, 5000, S, 80, 105, 0x18, b"bbbb")));
        t.add(&pkt(4, tcp_frame(C, 5000, S, 80, 109, 0x18, b"cccc")));
        assert_eq!(t.streams[1].chunks.len(), 1, "consecutive data is merged into one chunk");

        let (remap, gone) = t.drop_before(3, 3.0);
        assert_eq!(remap, vec![None, Some(0)]);
        assert_eq!(gone.len(), 1);
        let s = &t.streams[0];
        assert_eq!(s.packets, vec![0, 1]);
        assert_eq!(s.chunks[0].data, b"bbbbcccc");
        assert_eq!(s.chunks[0].gap_before, 4);
        // The flow still maps to the kept stream, and reassembly carries on.
        assert_eq!(t.add(&pkt(2, tcp_frame(C, 5000, S, 80, 113, 0x18, b"dd"))), Some(0));
        assert_eq!(t.streams[0].chunks[0].data, b"bbbbccccdd");
        assert_eq!(t.last_note, None);
    }

    #[test]
    fn port_reuse_creates_new_stream() {
        let mut t = StreamTable::default();
        t.add(&pkt(0, tcp_frame(C, 5000, S, 80, 0, 0x02, b"")));
        t.add(&pkt(1, tcp_frame(C, 5000, S, 80, 1, 0x04, b""))); // RST
        assert_eq!(t.add(&pkt(2, tcp_frame(C, 5000, S, 80, 500, 0x02, b""))), Some(1));
    }
}
