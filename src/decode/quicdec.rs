//! Decrypting QUIC connections (and so HTTP/3) with keys from a TLS key log.
//! QUIC uses the TLS 1.3 key schedule, and browsers write its secrets to the
//! same SSLKEYLOGFILE, with the same labels, as for TLS. The client random that
//! finds them is in the Client Hello, which travels in the Initial packets
//! anyone can decrypt (see `quic`).
//!
//! Handshake and 1-RTT packets are decrypted (RFC 9001): header protection is
//! removed, packet numbers are rebuilt and key updates are followed. STREAM
//! frames are put back in order per stream. 0-RTT packets are only counted:
//! their key isn't in the usual key logs.

use std::collections::{BTreeMap, HashMap};

use super::quic::{self, varint};
use super::tls;
use super::tlsdec::KeyLog;
use crate::crypto::{chacha20_xor, hex, hkdf_expand_label, Aead, Aes, Hash};

/// Stream data that became contiguous in one packet.
#[derive(Clone, Debug)]
pub struct Piece {
    pub from_client: bool,
    pub ts: f64,
    pub stream: u64,
    pub data: Vec<u8>,
}

/// The result of decrypting one QUIC connection. (tests check [`Session`] against it).
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct Decrypted {
    pub version: u32,
    pub cipher: u16,
    /// The application protocol (ALPN), e.g. "h3".
    pub alpn: Option<String>,
    /// Stream data in arrival order; each stream and direction is in order from its start.
    pub pieces: Vec<Piece>,
    /// Decrypted TLS handshake per direction (client, server): Initial, then Handshake packets.
    pub handshake: [Vec<u8>; 2],
    /// Decrypted Handshake and 1-RTT packets.
    pub packets: usize,
    /// 0-RTT packets, which can't be decrypted.
    pub early: usize,
    /// Set when some packets didn't decrypt.
    pub problem: Option<String>,
}

#[cfg(test)]
impl Decrypted {
    pub fn summary(&self) -> String {
        let total: usize = self.pieces.iter().map(|p| p.data.len()).sum();
        summary(self.version, self.cipher, self.alpn.as_deref(), self.packets, total, self.early)
    }
}

fn summary(version: u32, cipher: u16, alpn: Option<&str>, packets: usize, total: usize, early: usize) -> String {
    let cipher = match cipher {
        0x1301 => "AES-128-GCM",
        0x1302 => "AES-256-GCM",
        _ => "ChaCha20-Poly1305",
    };
    let mut s = format!("{}, {cipher}", quic::version_name(version));
    if let Some(a) = alpn {
        s.push_str(&format!(", ALPN {a}"));
    }
    s.push_str(&format!(", {packets} packets, {} of stream data decrypted", super::human_bytes(total as u64)));
    if early > 0 {
        s.push_str(&format!("\n{early} 0-RTT packets can't be decrypted (their key isn't logged)"));
    }
    s
}

/// Header protection key.
#[derive(Clone)]
enum Hp {
    Aes(Aes),
    ChaCha([u8; 32]),
}

impl Hp {
    /// The 5-byte mask for a 16-byte sample of the ciphertext (RFC 9001 §5.4).
    fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        match self {
            Hp::Aes(a) => {
                let mut b = *sample;
                a.encrypt_block(&mut b);
                [b[0], b[1], b[2], b[3], b[4]]
            }
            Hp::ChaCha(k) => {
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sample[4..]);
                let mut m = [0u8; 5];
                chacha20_xor(k, counter, &nonce, &mut m);
                m
            }
        }
    }
}

/// Packet payload key and IV (they change on a key update; the header protection key doesn't).
#[derive(Clone)]
struct Protection {
    aead: Aead,
    iv: [u8; 12],
}

/// The cipher suite and QUIC version, for deriving keys from secrets.
struct Suite {
    /// AES key length, or None for ChaCha20-Poly1305.
    aes: Option<usize>,
    hash: Hash,
    v2: bool,
}

impl Suite {
    fn label(&self, l: &str) -> String {
        if self.v2 {
            format!("quicv2 {l}")
        } else {
            format!("quic {l}")
        }
    }
    fn key_len(&self) -> usize {
        self.aes.unwrap_or(32)
    }
    fn protection(&self, secret: &[u8]) -> Option<Protection> {
        let key = hkdf_expand_label(self.hash, secret, &self.label("key"), &[], self.key_len());
        let iv = hkdf_expand_label(self.hash, secret, &self.label("iv"), &[], 12).try_into().ok()?;
        let aead = if self.aes.is_some() { Aead::aes_gcm(&key)? } else { Aead::chacha(&key)? };
        Some(Protection { aead, iv })
    }
    fn hp(&self, secret: &[u8]) -> Option<Hp> {
        let key = hkdf_expand_label(self.hash, secret, &self.label("hp"), &[], self.key_len());
        Some(if self.aes.is_some() { Hp::Aes(Aes::new(&key)?) } else { Hp::ChaCha(key.try_into().ok()?) })
    }
    /// The secret after a key update (RFC 9001 §6.1).
    fn next_secret(&self, secret: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.hash, secret, &self.label("ku"), &[], self.hash.len())
    }
}

/// A packet header with its protection removed.
struct Header {
    /// The header up to and including the packet number (the AEAD's associated data).
    bytes: Vec<u8>,
    pn_len: usize,
    truncated_pn: u64,
}

/// Remove header protection. `pn_offset` is where the packet number starts.
fn unprotect(pkt: &[u8], pn_offset: usize, long: bool, hp: &Hp) -> Option<Header> {
    let sample: [u8; 16] = pkt.get(pn_offset.checked_add(4)?..pn_offset + 20)?.try_into().ok()?;
    let mask = hp.mask(&sample);
    let mut bytes = pkt[..pn_offset + 4].to_vec();
    bytes[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
    let pn_len = (bytes[0] & 3) as usize + 1;
    bytes.truncate(pn_offset + pn_len);
    let mut truncated_pn = 0u64;
    for i in 0..pn_len {
        bytes[pn_offset + i] ^= mask[1 + i];
        truncated_pn = (truncated_pn << 8) | bytes[pn_offset + i] as u64;
    }
    Some(Header { bytes, pn_len, truncated_pn })
}

/// The full packet number from its truncated form (RFC 9000 appendix A.3).
fn decode_pn(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win = 1u64 << (8 * pn_len);
    let (hwin, mask) = (win / 2, win - 1);
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1u64 << 62) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

fn open(p: &Protection, h: &Header, pn: u64, ciphertext: &[u8]) -> Option<Vec<u8>> {
    let mut nonce = p.iv;
    for (n, b) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *n ^= b;
    }
    p.aead.open(&nonce, &h.bytes, ciphertext)
}

/// 1-RTT keys for one direction, following key updates.
struct OneRtt {
    hp: Hp,
    secret: Vec<u8>,
    /// Keys per key phase generation (0, 1, 2, …).
    generations: Vec<Protection>,
    current: usize,
}

impl OneRtt {
    fn new(suite: &Suite, secret: &[u8]) -> Option<Self> {
        Some(OneRtt { hp: suite.hp(secret)?, secret: secret.to_vec(), generations: vec![suite.protection(secret)?], current: 0 })
    }

    fn generation(&mut self, suite: &Suite, g: usize) -> Option<&Protection> {
        while self.generations.len() <= g {
            if self.generations.len() >= 64 {
                return None;
            }
            self.secret = suite.next_secret(&self.secret);
            self.generations.push(suite.protection(&self.secret)?);
        }
        self.generations.get(g)
    }

    /// Decrypt with the keys of this packet's key phase: the current ones, or
    /// after a flip the next ones (a key update) or the previous ones (a late packet).
    fn open(&mut self, suite: &Suite, phase: bool, h: &Header, pn: u64, ct: &[u8]) -> Option<Vec<u8>> {
        let cur = self.current;
        let tries = if (cur % 2 == 1) == phase { [Some(cur), None] } else { [Some(cur + 1), cur.checked_sub(1)] };
        for g in tries.into_iter().flatten() {
            let Some(keys) = self.generation(suite, g) else { continue };
            if let Some(plain) = open(keys, h, pn, ct) {
                self.current = self.current.max(g);
                return Some(plain);
            }
        }
        None
    }
}

/// The frames of a decrypted packet that carry data.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Crypto(u64, &'a [u8]),
    Stream { id: u64, offset: u64, data: &'a [u8] },
}

/// The CRYPTO and STREAM frames of a packet payload. Parsing stops at a frame
/// type it doesn't know, keeping what came before.
pub fn frames(b: &[u8]) -> Vec<Frame<'_>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let Some(t) = varint(b, &mut p) else { break };
        if frame(t, b, &mut p, &mut out).is_none() {
            break;
        }
    }
    out
}

fn skip_varints(b: &[u8], p: &mut usize, n: usize) -> Option<()> {
    for _ in 0..n {
        varint(b, p)?;
    }
    Some(())
}

fn bytes<'a>(b: &'a [u8], p: &mut usize, len: u64) -> Option<&'a [u8]> {
    let end = p.checked_add(usize::try_from(len).ok()?)?;
    let data = b.get(*p..end)?;
    *p = end;
    Some(data)
}

/// Read one frame of type `t` (RFC 9000 §19, and DATAGRAM from RFC 9221).
fn frame<'a>(t: u64, b: &'a [u8], p: &mut usize, out: &mut Vec<Frame<'a>>) -> Option<()> {
    match t {
        // PADDING, PING, HANDSHAKE_DONE
        0x00 | 0x01 | 0x1e => {}
        // ACK: largest, delay, range count, first range, then (gap, length) per range, then ECN counts.
        0x02 | 0x03 => {
            skip_varints(b, p, 2)?;
            let ranges = varint(b, p)?;
            skip_varints(b, p, 1)?;
            for _ in 0..ranges {
                skip_varints(b, p, 2)?;
            }
            if t == 0x03 {
                skip_varints(b, p, 3)?;
            }
        }
        // RESET_STREAM
        0x04 => skip_varints(b, p, 3)?,
        // STOP_SENDING
        0x05 => skip_varints(b, p, 2)?,
        0x06 => {
            let offset = varint(b, p)?;
            let len = varint(b, p)?;
            out.push(Frame::Crypto(offset, bytes(b, p, len)?));
        }
        // NEW_TOKEN
        0x07 => {
            let len = varint(b, p)?;
            bytes(b, p, len)?;
        }
        0x08..=0x0f => {
            let id = varint(b, p)?;
            let offset = if t & 0x04 != 0 { varint(b, p)? } else { 0 };
            let len = if t & 0x02 != 0 { varint(b, p)? } else { (b.len() - *p) as u64 };
            out.push(Frame::Stream { id, offset, data: bytes(b, p, len)? });
        }
        // MAX_DATA, MAX_STREAMS, DATA_BLOCKED, STREAMS_BLOCKED, RETIRE_CONNECTION_ID
        0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => skip_varints(b, p, 1)?,
        // MAX_STREAM_DATA, STREAM_DATA_BLOCKED
        0x11 | 0x15 => skip_varints(b, p, 2)?,
        // NEW_CONNECTION_ID: sequence, retire prior to, length, id, 16-byte reset token
        0x18 => {
            skip_varints(b, p, 2)?;
            let len = *b.get(*p)? as u64;
            *p += 1;
            bytes(b, p, len + 16)?;
        }
        // PATH_CHALLENGE, PATH_RESPONSE
        0x1a | 0x1b => {
            bytes(b, p, 8)?;
        }
        // CONNECTION_CLOSE (transport, with the frame type; or application)
        0x1c | 0x1d => {
            skip_varints(b, p, if t == 0x1c { 2 } else { 1 })?;
            let len = varint(b, p)?;
            bytes(b, p, len)?;
        }
        // DATAGRAM, to the end of the packet or with a length
        0x30 => *p = b.len(),
        0x31 => {
            let len = varint(b, p)?;
            bytes(b, p, len)?;
        }
        _ => return None,
    }
    Some(())
}

/// Most out-of-order stream data kept waiting for a gap to fill, per stream:
/// bytes, and separate pieces.
const MAX_PENDING: usize = 16 * 1024 * 1024;
const MAX_PENDING_PIECES: usize = 10_000;

/// Puts one direction of one stream back in order.
#[derive(Default)]
struct Reassembly {
    next: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
}

impl Reassembly {
    /// Add data at `offset`; returns what became contiguous.
    fn add(&mut self, offset: u64, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.take(offset, data, &mut out);
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() > self.next {
                break;
            }
            let (off, d) = entry.remove_entry();
            self.pending_bytes -= d.len();
            self.take(off, &d, &mut out);
        }
        out
    }

    fn take(&mut self, offset: u64, data: &[u8], out: &mut Vec<u8>) {
        let end = offset.saturating_add(data.len() as u64);
        if end <= self.next {
            return;
        }
        if offset > self.next {
            let kept = self.pending.get(&offset).map_or(0, Vec::len);
            let room = kept > 0 || self.pending.len() < MAX_PENDING_PIECES;
            if room && data.len() > kept && self.pending_bytes - kept + data.len() <= MAX_PENDING {
                self.pending_bytes = self.pending_bytes - kept + data.len();
                self.pending.insert(offset, data.to_vec());
            }
            return;
        }
        out.extend_from_slice(&data[(self.next - offset) as usize..]);
        self.next = end;
    }
}

/// A long header: what kind of packet, where its packet number starts, where it ends.
struct Long {
    kind: &'static str,
    pn_offset: usize,
    end: usize,
}

fn long_header(b: &[u8]) -> Option<Long> {
    let version = u32::from_be_bytes(b.get(1..5)?.try_into().ok()?);
    if version == 0 {
        return Some(Long { kind: "Version Negotiation", pn_offset: 0, end: b.len() });
    }
    let mut p = 5;
    p += 1 + *b.get(p)? as usize;
    p += 1 + *b.get(p)? as usize;
    let kind = quic::packet_kind(version, b[0]);
    if kind == "Retry" {
        return Some(Long { kind, pn_offset: 0, end: b.len() });
    }
    if kind == "Initial" {
        let token = varint(b, &mut p)?;
        p = p.checked_add(usize::try_from(token).ok()?)?;
    }
    let length = varint(b, &mut p)?;
    let end = p.checked_add(usize::try_from(length).ok()?)?;
    (end <= b.len()).then_some(Long { kind, pn_offset: p, end })
}

/// The protocol the server picked, from its EncryptedExtensions (ALPN is extension 16).
fn selected_alpn(server_hs: &[u8]) -> Option<String> {
    let (_, ee, _) = tls::handshake_messages(server_hs).into_iter().find(|m| m.0 == 8)?;
    let mut p = 2;
    while p + 4 <= ee.len() {
        let t = u16::from_be_bytes([ee[p], ee[p + 1]]);
        let len = u16::from_be_bytes([ee[p + 2], ee[p + 3]]) as usize;
        let data = ee.get(p + 4..p + 4 + len)?;
        if t == 16 {
            let n = *data.get(2)? as usize;
            return Some(String::from_utf8_lossy(data.get(3..3 + n)?).into_owned());
        }
        p += 4 + len;
    }
    None
}

/// How many datagrams at the start of a connection are searched for its Initial packets.
const INITIAL_DATAGRAMS: usize = 200;

/// Decryption of one QUIC connection that keeps its keys, packet numbers and
/// stream reassembly, so datagrams that arrive later (during a live capture)
/// are decrypted without starting over.
pub struct Session {
    pub version: u32,
    pub cipher: u16,
    suite: Suite,
    /// Destination Connection IDs that key the Initial packets.
    odcids: Vec<Vec<u8>>,
    client_cid: Vec<u8>,
    server_cid: Vec<u8>,
    offered_alpn: Option<String>,
    initial_crypto: [Vec<(u64, Vec<u8>)>; 2],
    handshake_crypto: [Vec<(u64, Vec<u8>)>; 2],
    handshake_keys: [Option<(Hp, Protection)>; 2],
    one_rtt: [Option<OneRtt>; 2],
    /// Largest packet number seen, per [Handshake, 1-RTT] and direction.
    largest: [[Option<u64>; 2]; 2],
    streams: HashMap<(u64, bool), Reassembly>,
    /// Datagrams searched for Initial packets when the session was made.
    scanned: usize,
    /// Datagrams read so far.
    next: usize,
    /// Decrypted Handshake and 1-RTT packets.
    pub packets: usize,
    /// 0-RTT packets, which can't be decrypted.
    pub early: usize,
    failed: usize,
    no_keys: usize,
    /// Stream data bytes decrypted so far.
    pub total: usize,
}

/// What the Initial packets of one datagram add: the version, the server's
/// connection ID and the CRYPTO data, per direction.
fn scan_initial(
    odcids: &[Vec<u8>],
    from_client: bool,
    d: &[u8],
    version: &mut u32,
    server_cid: &mut Option<Vec<u8>>,
    crypto: &mut [Vec<(u64, Vec<u8>)>; 2],
) {
    if d.first().is_none_or(|b| b & 0x80 == 0) {
        return;
    }
    for (i, odcid) in odcids.iter().enumerate() {
        for p in quic::parse_datagram(d, Some(odcid)) {
            if i == 0 && *version == 0 {
                *version = p.version;
            }
            if !from_client && server_cid.is_none() && p.version != 0 {
                *server_cid = Some(p.scid.clone());
            }
            if let Some(init) = p.decrypted {
                crypto[usize::from(init.from_server)].extend(init.crypto);
            }
        }
    }
}

impl Session {
    /// Find the connection's keys from the Initial packets in `datagrams`, the
    /// start of the connection in capture order: (sent by the client,
    /// timestamp, bytes). [`Session::update`] then reads every datagram from the first.
    pub fn new(datagrams: &[(bool, f64, &[u8])], keys: &KeyLog) -> Result<Session, String> {
        // Initial packets: keyed by the Destination Connection ID of the client's
        // first Initial (or, after a Retry, of its next one).
        let mut odcids: Vec<Vec<u8>> = Vec::new();
        let mut client_cid: Option<Vec<u8>> = None;
        for &(_, _, d) in datagrams.iter().filter(|d| d.0).take(20) {
            for p in quic::parse_datagram(d, None).into_iter().filter(|p| p.kind == "Initial") {
                client_cid.get_or_insert(p.scid);
                if !odcids.contains(&p.dcid) {
                    odcids.push(p.dcid);
                }
            }
        }
        let mut version = 0;
        let mut server_cid: Option<Vec<u8>> = None;
        let mut initial_crypto: [Vec<(u64, Vec<u8>)>; 2] = Default::default();
        for &(from_client, _, d) in datagrams.iter().take(INITIAL_DATAGRAMS) {
            scan_initial(&odcids, from_client, d, &mut version, &mut server_cid, &mut initial_crypto);
        }
        let client_initial = quic::assemble(&initial_crypto[0]);
        let server_initial = quic::assemble(&initial_crypto[1]);
        let ch = tls::handshake_messages(&client_initial)
            .into_iter()
            .find(|m| m.0 == 1)
            .ok_or("no Client Hello at the start of the connection")?;
        let client_random = ch.1.get(2..34).ok_or("truncated Client Hello")?.to_vec();
        let sh = tls::handshake_messages(&server_initial).into_iter().find(|m| m.0 == 2).ok_or("no Server Hello")?;
        let cipher = tls::parse_server_hello(sh.1).ok_or("unreadable Server Hello")?.cipher;
        let offered_alpn = tls::parse_client_hello(ch.1).and_then(|c| c.alpn.into_iter().next());
        let secrets = keys
            .get(&client_random)
            .ok_or_else(|| format!("no key for this connection in the key log (client random {}…)", &hex(&client_random)[..16]))?;
        let (aes, hash) = match cipher {
            0x1301 => (Some(16), Hash::Sha256),
            0x1302 => (Some(32), Hash::Sha384),
            0x1303 => (None, Hash::Sha256),
            c => return Err(format!("cipher suite 0x{c:04x} can't be decrypted (only AES-GCM and ChaCha20-Poly1305)")),
        };
        let suite = Suite { aes, hash, v2: version == quic::V2 };
        let (Some(client_cid), Some(server_cid)) = (client_cid, server_cid) else {
            return Err("no Server Hello".into());
        };
        let handshake_keys =
            [&secrets.client_hs, &secrets.server_hs].map(|s| s.as_ref().and_then(|s| Some((suite.hp(s)?, suite.protection(s)?))));
        let one_rtt = [&secrets.client_app, &secrets.server_app].map(|s| s.as_ref().and_then(|s| OneRtt::new(&suite, s)));
        Ok(Session {
            version,
            cipher,
            suite,
            odcids,
            client_cid,
            server_cid,
            offered_alpn,
            initial_crypto,
            handshake_crypto: Default::default(),
            handshake_keys,
            one_rtt,
            largest: [[None; 2]; 2],
            streams: HashMap::new(),
            scanned: datagrams.len().min(INITIAL_DATAGRAMS),
            next: 0,
            packets: 0,
            early: 0,
            failed: 0,
            no_keys: 0,
            total: 0,
        })
    }

    /// How many datagrams have been read; the next [`Session::update`] continues from there.
    pub fn next(&self) -> usize {
        self.next
    }

    /// Decrypt `datagrams`, which continue the connection from [`Session::next`].
    /// Returns the stream data that became contiguous, in arrival order;
    /// consecutive data of one stream and direction is joined into one piece.
    pub fn update(&mut self, datagrams: &[(bool, f64, &[u8])]) -> Vec<Piece> {
        let mut out: Vec<Piece> = Vec::new();
        for &(from_client, ts, d) in datagrams {
            if (self.scanned..INITIAL_DATAGRAMS).contains(&self.next) {
                let mut server_cid = Some(Vec::new());
                scan_initial(&self.odcids, from_client, d, &mut self.version, &mut server_cid, &mut self.initial_crypto);
            }
            self.next += 1;
            self.datagram(from_client, ts, d, &mut out);
        }
        out
    }

    fn datagram(&mut self, from_client: bool, ts: f64, d: &[u8], out: &mut Vec<Piece>) {
        let dir = usize::from(!from_client);
        let mut rest = d;
        while let Some(&first) = rest.first() {
            let payload = if first & 0x80 != 0 {
                let Some(h) = long_header(rest) else { break };
                let pkt = &rest[..h.end];
                rest = &rest[h.end..];
                match h.kind {
                    "Handshake" => {
                        let Some((hp, keys)) = &self.handshake_keys[dir] else {
                            self.no_keys += 1;
                            continue;
                        };
                        let largest = &mut self.largest[0][dir];
                        unprotect(pkt, h.pn_offset, true, hp).and_then(|hd| {
                            let pn = decode_pn(*largest, hd.truncated_pn, hd.pn_len);
                            let plain = open(keys, &hd, pn, &pkt[h.pn_offset + hd.pn_len..])?;
                            *largest = Some(largest.map_or(pn, |l| l.max(pn)));
                            Some(plain)
                        })
                    }
                    "0-RTT" => {
                        self.early += 1;
                        continue;
                    }
                    "Initial" => continue,
                    _ => break,
                }
            } else {
                // A short header (1-RTT) runs to the end of the datagram. Its
                // Destination Connection ID is the receiver's.
                let pkt = rest;
                rest = &[];
                if first & 0x40 == 0 {
                    break;
                }
                let Some(keys) = self.one_rtt[dir].as_mut() else {
                    self.no_keys += 1;
                    break;
                };
                let pn_offset = 1 + if from_client { self.server_cid.len() } else { self.client_cid.len() };
                let (suite, largest) = (&self.suite, &mut self.largest[1][dir]);
                unprotect(pkt, pn_offset, false, &keys.hp).and_then(|hd| {
                    let pn = decode_pn(*largest, hd.truncated_pn, hd.pn_len);
                    let phase = hd.bytes[0] & 0x04 != 0;
                    let plain = keys.open(suite, phase, &hd, pn, &pkt[pn_offset + hd.pn_len..])?;
                    *largest = Some(largest.map_or(pn, |l| l.max(pn)));
                    Some(plain)
                })
            };
            let Some(plain) = payload else {
                self.failed += 1;
                continue;
            };
            self.packets += 1;
            for f in frames(&plain) {
                match f {
                    Frame::Crypto(offset, data) => self.handshake_crypto[dir].push((offset, data.to_vec())),
                    Frame::Stream { id, offset, data } => {
                        let now = self.streams.entry((id, from_client)).or_default().add(offset, data);
                        if now.is_empty() {
                            continue;
                        }
                        self.total += now.len();
                        match out.last_mut() {
                            Some(last) if last.stream == id && last.from_client == from_client => last.data.extend_from_slice(&now),
                            _ => out.push(Piece { from_client, ts, stream: id, data: now }),
                        }
                    }
                }
            }
        }
    }

    /// The decrypted TLS handshake per direction (client, server): Initial, then Handshake packets.
    pub fn handshake(&self) -> [Vec<u8>; 2] {
        [0, 1].map(|d| {
            let mut h = quic::assemble(&self.initial_crypto[d]);
            h.extend(quic::assemble(&self.handshake_crypto[d]));
            h
        })
    }

    /// The application protocol (ALPN) the server picked, or else the client's first offer.
    pub fn alpn(&self, server_handshake: &[u8]) -> Option<String> {
        selected_alpn(server_handshake).or_else(|| self.offered_alpn.clone())
    }

    /// Why nothing could be decrypted, or else what went wrong with some packets.
    pub fn status(&self) -> Result<Option<String>, String> {
        let packets = |n: usize| format!("{n} packet{}", if n == 1 { "" } else { "s" });
        if self.packets == 0 && self.failed > 0 {
            return Err(format!("{} didn't decrypt with the logged keys", packets(self.failed)));
        }
        Ok(if self.failed > 0 {
            Some(format!("{} didn't decrypt", packets(self.failed)))
        } else if self.no_keys > 0 {
            Some("the key log has only some of this connection's secrets".into())
        } else {
            None
        })
    }

    pub fn summary(&self, alpn: Option<&str>) -> String {
        summary(self.version, self.cipher, alpn, self.packets, self.total, self.early)
    }
}

/// Decrypt a QUIC connection from its UDP datagrams in capture order:
/// (sent by the client, timestamp, bytes).
#[cfg(test)]
pub fn decrypt(datagrams: &[(bool, f64, &[u8])], keys: &KeyLog) -> Result<Decrypted, String> {
    let mut session = Session::new(datagrams, keys)?;
    let pieces = session.update(datagrams);
    let handshake = session.handshake();
    let problem = session.status()?;
    Ok(Decrypted {
        version: session.version,
        cipher: session.cipher,
        alpn: session.alpn(&handshake[1]),
        pieces,
        handshake,
        packets: session.packets,
        early: session.early,
        problem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::unhex;

    /// Decrypting the datagrams as they arrive, one at a time and starting the
    /// session as soon as the handshake allows, gives what decrypting all of
    /// them at once does.
    fn check_incremental(dg: &[(bool, f64, &[u8])], keys: &KeyLog) {
        let full = decrypt(dg, keys).unwrap();
        let mut session: Option<Session> = None;
        let mut pieces: Vec<Piece> = Vec::new();
        for n in 1..=dg.len() {
            if session.is_none() {
                session = Session::new(&dg[..n], keys).ok();
            }
            let Some(s) = session.as_mut() else { continue };
            let start = s.next();
            for p in s.update(&dg[start..n]) {
                match pieces.last_mut() {
                    Some(l) if l.stream == p.stream && l.from_client == p.from_client => l.data.extend(p.data),
                    _ => pieces.push(p),
                }
            }
        }
        let s = session.unwrap();
        let flat = |v: &[Piece]| v.iter().map(|p| (p.from_client, p.ts, p.stream, p.data.clone())).collect::<Vec<_>>();
        assert_eq!(flat(&pieces), flat(&full.pieces));
        let handshake = s.handshake();
        assert_eq!(handshake, full.handshake);
        assert_eq!(s.alpn(&handshake[1]), full.alpn);
        assert_eq!(s.status(), Ok(full.problem.clone()));
        assert_eq!((s.packets, s.early), (full.packets, full.early));
        assert_eq!(s.summary(full.alpn.as_deref()), full.summary());
    }

    #[test]
    fn rfc9000_packet_number_decoding() {
        // RFC 9000 A.3
        assert_eq!(decode_pn(Some(0xa82f30ea), 0x9b32, 2), 0xa82f9b32);
        assert_eq!(decode_pn(None, 0, 1), 0);
        // Wraps forward past a 1-byte window and back for a late packet.
        assert_eq!(decode_pn(Some(0xff), 0x00, 1), 0x100);
        assert_eq!(decode_pn(Some(0x100), 0xff, 1), 0xff);
    }

    #[test]
    fn rfc9001_chacha20_short_header() {
        // RFC 9001 A.5: a server 1-RTT packet with an empty connection ID, carrying PING.
        let suite = Suite { aes: None, hash: Hash::Sha256, v2: false };
        let secret = unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b").unwrap();
        let mut keys = OneRtt::new(&suite, &secret).unwrap();
        let pkt = unhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb").unwrap();
        let h = unprotect(&pkt, 1, false, &keys.hp).unwrap();
        assert_eq!(hex(&h.bytes), "4200bff4");
        let pn = decode_pn(Some(654360563), h.truncated_pn, h.pn_len);
        assert_eq!(pn, 654360564);
        let plain = keys.open(&suite, false, &h, pn, &pkt[1 + h.pn_len..]).unwrap();
        assert_eq!(plain, [0x01]);
        // The next key phase is derived on demand ("quic ku") and doesn't open this packet.
        assert!(keys.open(&suite, true, &h, pn, &pkt[1 + h.pn_len..]).is_none());
    }

    #[test]
    fn frame_parsing() {
        let mut b = vec![0x00, 0x01]; // PADDING, PING
        b.extend([0x02, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00]); // ACK with one extra range
        b.extend([0x06, 0x00, 0x02, b'h', b'i']); // CRYPTO
        b.extend([0x0e, 0x04, 0x05, 0x03, b'a', b'b', b'c']); // STREAM 4, offset 5, length 3
        b.extend([0x18, 0x01, 0x00, 0x02, 0xaa, 0xbb]); // NEW_CONNECTION_ID
        b.extend([0u8; 16]);
        b.extend([0x09, 0x00, b'x', b'y']); // STREAM 0 to the end, with FIN
        let f = frames(&b);
        assert_eq!(
            f,
            vec![
                Frame::Crypto(0, b"hi"),
                Frame::Stream { id: 4, offset: 5, data: b"abc" },
                Frame::Stream { id: 0, offset: 0, data: b"xy" },
            ]
        );
        // An unknown frame type stops parsing; what came before is kept.
        assert_eq!(frames(&[0x06, 0x00, 0x01, b'z', 0x40, 0xff, 0x09]), vec![Frame::Crypto(0, b"z")]);
    }

    /// A QUIC v1 connection carrying HTTP/3, built with an independent QUIC
    /// implementation on Python's `cryptography` package: Initial, Handshake
    /// (coalesced) and 1-RTT packets, SETTINGS and QPACK encoder streams, a
    /// request split over two packets that arrive in reverse order, and a key
    /// update in the middle of the response.
    #[test]
    fn connection_with_http3_and_key_update() {
        let datagrams: Vec<(bool, f64, Vec<u8>)> = vec![
            (
                true,
                0.0,
                unhex(concat!(
                    "c80000000108e92d1318150f9441089b61d8f79f6d091100406d6705ac230193128bb2d371530091f80fdb574b837411",
                    "0677f38bc70b84d2c9a69512948788dafb4bdbf9db6666f0f6f9c477384af0794b38eb3ab95ce4cc5aa3fe1b559aef0e",
                    "d428f9f9b92a5c828c64a82d7e24928a17e7fee735b178ec9c08323a5a1d69bcbf0f47a5a0dd72",
                ))
                .unwrap(),
            ),
            (
                false,
                0.01,
                unhex(concat!(
                    "c300000001089b61d8f79f6d0911080e465486c2de999900404c8d74cd9f06289cbc2c1b2e8eda268fad8f89a9dd5d3a",
                    "b38230c9bfb1aee269e3fa440347de0295886542d08925eec01cd8576f57e60702ca949178f8db63fba14988b1b21097",
                    "d5b080bb7a95e300000001089b61d8f79f6d0911080e465486c2de99994048f93abc9e61ca9adb27eb644c188d8901c0",
                    "659a1ff8a2898600c5105fef65be669973bd0c3e8b7a455c6dec6b5af7491c46ca77101c9b4efcb268756b04ad37edad",
                    "75fb1d430d7b6d",
                ))
                .unwrap(),
            ),
            (false, 0.011, unhex("5a9b61d8f79f6d0911dfdf5901e2563669ab582b1b50d94bf3611de2d5f122294b99b41dd21a").unwrap()),
            (
                true,
                0.02,
                unhex(concat!(
                    "ef00000001080e465486c2de9999089b61d8f79f6d0911403e2a6e5f8c46aba1347c59107cde452d687b5732f77a6bfe",
                    "c05fabc6eda44e4052f852f05510dd2900152d0614182d6bcb71422575c6b6d74e9454b1930f74520e465486c2de9999",
                    "1d896ae5bf9fd52d4e74c478d09a9b7e7f1b33392a3d19f7bc4605466b8b9436c10af5e9924bffb801e8c980cee0e321",
                    "144502ebf68464cdadce82cffb",
                ))
                .unwrap(),
            ),
            (true, 0.021, unhex("4c0e465486c2de99993a64f143b5731887609e3cbd93ca02a50a51f149ac53409869cee9e445bf82c4f0eaa12da545").unwrap()),
            (
                true,
                0.022,
                unhex(concat!("460e465486c2de99994b5dee5d8122ed02dee5a79e09e12907f46823039dac8b556f72e7b99680f32bd3cb749f648d02", "f274",))
                    .unwrap(),
            ),
            (
                false,
                0.05,
                unhex(concat!("519b61d8f79f6d09110af8e94d6d0790cc17f379022c74249bd6195b523e9a74b0187023f0ce6c99c4ac054047dc449b", "3b",))
                    .unwrap(),
            ),
            (false, 0.051, unhex("489b61d8f79f6d091163457e8df0026b4095812d0c0916cb80a9b7deaca8211d22e2fcce1e0e84366c41f9eb0f").unwrap()),
        ];
        let keys = KeyLog::parse("CLIENT_HANDSHAKE_TRAFFIC_SECRET 5b08b3b6a50562dad6cd51faa225f70e35e5b3fb9c911425b5471cfd035f2171 243878c5c2a84e9de8ccb8028c4fea4f6c2c51eb8e14f61969a1f4033cebb5d1\nSERVER_HANDSHAKE_TRAFFIC_SECRET 5b08b3b6a50562dad6cd51faa225f70e35e5b3fb9c911425b5471cfd035f2171 5a601ba45d1da73c066138fa534f7aefdf185f775792981afc1fe6d517ba7d52\nCLIENT_TRAFFIC_SECRET_0 5b08b3b6a50562dad6cd51faa225f70e35e5b3fb9c911425b5471cfd035f2171 bd05487ad4fdca4e2b310937891af7e383cd058ef73f4174e98fadab2d5a38b5\nSERVER_TRAFFIC_SECRET_0 5b08b3b6a50562dad6cd51faa225f70e35e5b3fb9c911425b5471cfd035f2171 08c7942d78a08d71646a36583d12c0e4f4a95bcb93e772589a3d0a9970b3fb56\n");
        let dg: Vec<(bool, f64, &[u8])> = datagrams.iter().map(|(c, t, d)| (*c, *t, d.as_slice())).collect();
        let d = decrypt(&dg, &keys).unwrap();
        assert_eq!((d.version, d.cipher, d.alpn.as_deref()), (quic::V1, 0x1301, Some("h3")));
        assert!(d.problem.is_none(), "{:?}", d.problem);
        assert_eq!(d.packets, 8);
        // Server Hello from the Initial packet, then EncryptedExtensions and Finished from the Handshake packet.
        let types: Vec<u8> = tls::handshake_messages(&d.handshake[1]).iter().map(|m| m.0).collect();
        assert_eq!(types, [2, 8, 20]);

        let conn = super::super::h3::connection(d.pieces.iter().map(|p| (p.from_client, p.ts, p.stream, p.data.as_slice())));
        assert_eq!(conn.inserts, [2, 0]);
        assert_eq!(conn.settings[1], [(0x01, 4096), (0x07, 16)]);
        let e = &conn.exchanges[0];
        let s = |v: &[(&str, &str)]| v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
        let req = e.request.as_ref().unwrap();
        assert_eq!(req.first_line, "GET /h3?x=1 HTTP/3");
        assert_eq!(req.headers, s(&[("host", "www.example.com"), ("user-agent", "pkt-test/1.0"), ("x-trace", "abc")]));
        let resp = e.response.as_ref().unwrap();
        assert_eq!(resp.first_line, "HTTP/3 200");
        assert_eq!(resp.headers, s(&[("content-type", "application/json")]));
        assert_eq!((resp.body.as_slice(), resp.complete), (&br#"{"ok":true,"via":"h3"}"#[..], true));
        // The request became whole when its first half arrived (the second datagram of the pair).
        assert_eq!(e.ts, [0.022, 0.05]);
        check_incremental(&dg, &keys);

        assert!(decrypt(&dg, &KeyLog::default()).unwrap_err().starts_with("no key for this connection"));
        // A damaged packet is reported, and the data after it waits for the gap.
        let mut bad = datagrams.clone();
        let last = bad[6].2.len() - 1;
        bad[6].2[last] ^= 1;
        let dg: Vec<(bool, f64, &[u8])> = bad.iter().map(|(c, t, d)| (*c, *t, d.as_slice())).collect();
        let d = decrypt(&dg, &keys).unwrap();
        assert_eq!(d.problem.as_deref(), Some("1 packet didn't decrypt"));
        assert!(d.pieces.iter().all(|p| p.from_client || p.stream != 0));
        check_incremental(&dg, &keys);
    }

    #[test]
    fn reassembly() {
        let mut r = Reassembly::default();
        assert_eq!(r.add(5, b"fgh"), b"");
        assert_eq!(r.add(0, b"abc"), b"abc");
        assert_eq!(r.add(1, b"bcde"), b"defgh");
        assert_eq!(r.add(0, b"abcdefgh"), b"");
        assert_eq!(r.add(8, b"i"), b"i");
    }
}
