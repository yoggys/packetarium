//! Statistics for the Overview tab: totals, protocol mix, top hosts, top
//! conversations and traffic over time — all over the packets the display
//! filter currently shows.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::packet::ParsedPacket;
use crate::stream::StreamTable;

pub const TIMELINE_BINS: usize = 72;
/// Bins in the small per-host traffic graphs.
pub const SPARK_BINS: usize = 36;

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub packets: usize,
    pub bytes: u64,
    pub first_ts: f64,
    pub last_ts: f64,
    /// (protocol, packets, bytes), biggest first.
    pub protos: Vec<(&'static str, usize, u64)>,
    /// (address, bytes, packets), biggest first (top 12).
    pub hosts: Vec<(IpAddr, u64, usize)>,
    /// Number of distinct addresses seen.
    pub host_count: usize,
    /// (stream id, payload bytes), biggest first.
    pub streams: Vec<(usize, u64)>,
    /// Bytes per time bin across the capture.
    pub timeline: Vec<u64>,
    pub bin_secs: f64,
    /// Bytes over time for each entry of `hosts` (SPARK_BINS bins).
    pub host_series: Vec<Vec<u64>>,
    /// (program, bytes, packets), biggest first (top 10; live capture only).
    pub programs: Vec<(Arc<str>, u64, usize)>,
    /// (TCP note, packets), most frequent first.
    pub problems: Vec<(&'static str, usize)>,
}

impl Stats {
    pub fn duration(&self) -> f64 {
        (self.last_ts - self.first_ts).max(0.0)
    }
}

pub fn compute(packets: &[ParsedPacket], visible: &[usize], streams: &StreamTable, visible_streams: &[usize]) -> Stats {
    let mut st = Stats::default();
    if visible.is_empty() {
        return st;
    }
    st.first_ts = packets[visible[0]].ts;
    st.last_ts = st.first_ts;
    let mut protos: HashMap<&'static str, (usize, u64)> = HashMap::new();
    let mut hosts: HashMap<IpAddr, (u64, usize)> = HashMap::new();
    let mut programs: HashMap<Arc<str>, (u64, usize)> = HashMap::new();
    let mut problems: HashMap<&'static str, usize> = HashMap::new();
    for &i in visible {
        let p = &packets[i];
        let len = p.wire_len as u64;
        if let Some(name) = &p.process {
            let e = programs.entry(name.clone()).or_default();
            e.0 += len;
            e.1 += 1;
        }
        if let Some(n) = p.tcp_note.filter(|n| crate::filter::is_problem(n)) {
            *problems.entry(n).or_default() += 1;
        }
        st.packets += 1;
        st.bytes += len;
        st.first_ts = st.first_ts.min(p.ts);
        st.last_ts = st.last_ts.max(p.ts);
        let e = protos.entry(p.top_proto()).or_default();
        e.0 += 1;
        e.1 += len;
        for ip in [p.src_ip, p.dst_ip].into_iter().flatten() {
            let h = hosts.entry(ip).or_default();
            h.0 += len;
            h.1 += 1;
        }
    }
    st.protos = protos.into_iter().map(|(k, (n, b))| (k, n, b)).collect();
    st.protos.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(b.0)));
    st.host_count = hosts.len();
    st.hosts = hosts.into_iter().map(|(ip, (b, n))| (ip, b, n)).collect();
    st.hosts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    st.hosts.truncate(12);
    st.programs = programs.into_iter().map(|(k, (b, n))| (k, b, n)).collect();
    st.programs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    st.programs.truncate(10);
    st.problems = problems.into_iter().collect();
    st.problems.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));

    st.streams = visible_streams
        .iter()
        .filter_map(|&sid| streams.streams.get(sid).map(|s| (sid, s.bytes_client + s.bytes_server)))
        .filter(|(_, b)| *b > 0)
        .collect();
    st.streams.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    st.streams.truncate(10);

    let span = st.duration().max(1e-6);
    st.bin_secs = span / TIMELINE_BINS as f64;
    st.timeline = vec![0; TIMELINE_BINS];
    let host_index: HashMap<IpAddr, usize> = st.hosts.iter().enumerate().map(|(i, h)| (h.0, i)).collect();
    st.host_series = vec![vec![0; SPARK_BINS]; st.hosts.len()];
    for &i in visible {
        let p = &packets[i];
        let frac = (p.ts - st.first_ts) / span;
        let bin = (frac * TIMELINE_BINS as f64) as usize;
        st.timeline[bin.min(TIMELINE_BINS - 1)] += p.wire_len as u64;
        let sbin = ((frac * SPARK_BINS as f64) as usize).min(SPARK_BINS - 1);
        for ip in [p.src_ip, p.dst_ip].into_iter().flatten() {
            if let Some(&h) = host_index.get(&ip) {
                st.host_series[h][sbin] += p.wire_len as u64;
            }
        }
    }
    st
}

/// Bytes over time for one conversation, per direction: (client→server, server→client).
pub fn stream_series(packets: &[ParsedPacket], s: &crate::stream::Stream, bins: usize) -> (Vec<u64>, Vec<u64>) {
    let mut c = vec![0u64; bins];
    let mut sv = vec![0u64; bins];
    let span = s.duration().max(1e-6);
    for &i in &s.packets {
        let Some(p) = packets.get(i) else { continue };
        let bin = (((p.ts - s.first_ts) / span * bins as f64) as usize).min(bins - 1);
        if (p.src_ip, p.src_port) == (Some(s.client.0), Some(s.client.1)) {
            c[bin] += p.wire_len as u64;
        } else {
            sv[bin] += p.wire_len as u64;
        }
    }
    (c, sv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        self,
        tests::{tcp_frame, udp_frame},
    };

    #[test]
    fn counts() {
        let mut table = StreamTable::default();
        let frames = vec![
            tcp_frame([10, 0, 0, 2], 5000, [10, 0, 0, 1], 80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n"),
            udp_frame([10, 0, 0, 2], 40000, [10, 0, 0, 9], 9999, b"x"),
            tcp_frame([10, 0, 0, 1], 80, [10, 0, 0, 2], 5000, 9, 0x10, b""),
        ];
        let mut pkts = Vec::new();
        for (i, f) in frames.into_iter().enumerate() {
            let mut p = packet::parse(1, i as f64, f.len() as u32, f);
            p.index = i;
            p.stream_id = table.add(&p);
            pkts.push(p);
        }
        let st = compute(&pkts, &[0, 1, 2], &table, &[0, 1]);
        assert_eq!(st.packets, 3);
        assert_eq!(st.host_count, 3);
        assert_eq!(st.hosts[0].0, "10.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(st.hosts[0].2, 3);
        assert!(st.protos.iter().any(|p| p.0 == "http"));
        assert_eq!(st.streams[0].0, 0);
        assert_eq!(st.timeline.iter().sum::<u64>(), st.bytes);
        assert!((st.duration() - 2.0).abs() < 1e-9);
    }
}
