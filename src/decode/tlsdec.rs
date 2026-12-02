//! Decrypting TLS 1.2 / 1.3 with session keys from a key log file (the
//! SSLKEYLOGFILE format written by browsers and many TLS libraries). Supports
//! the AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) that modern TLS uses and,
//! for TLS 1.2, the older AES-CBC suites (with or without encrypt-then-MAC).

use std::collections::HashMap;
use std::fmt::Write as _;

use super::tls;
use crate::crypto::{aes_cbc_decrypt, hkdf_expand_label, hmac, tls12_prf, unhex, Aead, Aes, Hash};

/// Secrets for one connection, by label.
#[derive(Clone, Debug, Default)]
pub struct Secrets {
    pub master: Option<Vec<u8>>,
    pub client_hs: Option<Vec<u8>>,
    pub server_hs: Option<Vec<u8>>,
    pub client_app: Option<Vec<u8>>,
    pub server_app: Option<Vec<u8>>,
}

/// Parsed key log: client random → secrets.
#[derive(Clone, Debug, Default)]
pub struct KeyLog {
    by_random: HashMap<Vec<u8>, Secrets>,
}

impl KeyLog {
    pub fn parse(text: &str) -> KeyLog {
        let mut k = KeyLog::default();
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let (Some(label), Some(cr), Some(secret)) = (it.next(), it.next(), it.next()) else { continue };
            let (Some(cr), Some(secret)) = (unhex(cr), unhex(secret)) else { continue };
            if cr.len() != 32 {
                continue;
            }
            let e = k.by_random.entry(cr).or_default();
            match label {
                "CLIENT_RANDOM" => e.master = Some(secret),
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => e.client_hs = Some(secret),
                "SERVER_HANDSHAKE_TRAFFIC_SECRET" => e.server_hs = Some(secret),
                "CLIENT_TRAFFIC_SECRET_0" => e.client_app = Some(secret),
                "SERVER_TRAFFIC_SECRET_0" => e.server_app = Some(secret),
                _ => {}
            }
        }
        k
    }

    /// Number of connections with keys.
    pub fn len(&self) -> usize {
        self.by_random.len()
    }

    pub fn get(&self, client_random: &[u8]) -> Option<&Secrets> {
        self.by_random.get(client_random)
    }
}

/// The result of decrypting one connection. (tests check [`Session`] against it).
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct Decrypted {
    pub version: u16,
    pub cipher: u16,
    /// Application data: (from client, offset of its record in that direction's data, bytes).
    pub data: Vec<(bool, usize, Vec<u8>)>,
    /// Decrypted handshake bytes per direction (client, server).
    pub handshake: [Vec<u8>; 2],
    /// Set when decryption stopped early (e.g. a key or record was missing).
    pub problem: Option<String>,
}

#[cfg(test)]
impl Decrypted {
    pub fn summary(&self) -> String {
        summary(self.version, self.cipher, self.data.iter().map(|d| d.2.len()).sum())
    }
}

struct Record<'a> {
    offset: usize,
    kind: u8,
    version: u16,
    body: &'a [u8],
}

/// The complete records at the start of `b`, where the next one starts, and
/// whether reading stopped at something that isn't a TLS record.
fn records(b: &[u8]) -> (Vec<Record<'_>>, usize, bool) {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 5 <= b.len() {
        let kind = b[p];
        if !(20..=24).contains(&kind) || b[p + 1] != 3 {
            return (out, p, true);
        }
        let len = u16::from_be_bytes([b[p + 3], b[p + 4]]) as usize;
        if p + 5 + len > b.len() {
            break;
        }
        out.push(Record { offset: p, kind, version: u16::from_be_bytes([b[p + 1], b[p + 2]]), body: &b[p + 5..p + 5 + len] });
        p += 5 + len;
    }
    (out, p, false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha,
    Aes128Cbc,
    Aes256Cbc,
}

impl Cipher {
    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes128Cbc => 16,
            _ => 32,
        }
    }
    fn aead(self, key: &[u8]) -> Option<Aead> {
        match self {
            Cipher::ChaCha => Aead::chacha(key),
            Cipher::Aes128Gcm | Cipher::Aes256Gcm => Aead::aes_gcm(key),
            Cipher::Aes128Cbc | Cipher::Aes256Cbc => None,
        }
    }
}

/// The cipher and the PRF / HKDF hash of a cipher suite.
fn suite(c: u16) -> Option<(Cipher, Hash)> {
    Some(match c {
        0x1301 | 0xc02b | 0xc02f | 0x009c | 0x009e => (Cipher::Aes128Gcm, Hash::Sha256),
        0x1302 | 0xc02c | 0xc030 | 0x009d | 0x009f => (Cipher::Aes256Gcm, Hash::Sha384),
        0x1303 | 0xcca8 | 0xcca9 | 0xccaa => (Cipher::ChaCha, Hash::Sha256),
        0x002f | 0x0033 | 0x003c | 0x0067 | 0xc009 | 0xc013 | 0xc023 | 0xc027 => (Cipher::Aes128Cbc, Hash::Sha256),
        0x0035 | 0x0039 | 0x003d | 0x006b | 0xc00a | 0xc014 => (Cipher::Aes256Cbc, Hash::Sha256),
        0xc024 | 0xc028 => (Cipher::Aes256Cbc, Hash::Sha384),
        _ => return None,
    })
}

/// The record MAC hash of a TLS 1.2 CBC cipher suite.
fn cbc_mac(c: u16) -> Option<Hash> {
    Some(match c {
        0x002f | 0x0035 | 0x0033 | 0x0039 | 0xc009 | 0xc00a | 0xc013 | 0xc014 => Hash::Sha1,
        0x003c | 0x003d | 0x0067 | 0x006b | 0xc023 | 0xc027 => Hash::Sha256,
        0xc024 | 0xc028 => Hash::Sha384,
        _ => return None,
    })
}

fn suite_name(c: u16) -> &'static str {
    match (suite(c), cbc_mac(c)) {
        (Some((Cipher::Aes128Gcm, _)), _) => "AES-128-GCM",
        (Some((Cipher::Aes256Gcm, _)), _) => "AES-256-GCM",
        (Some((Cipher::ChaCha, _)), _) => "ChaCha20-Poly1305",
        (Some((Cipher::Aes128Cbc, _)), Some(Hash::Sha1)) => "AES-128-CBC with HMAC-SHA1",
        (Some((Cipher::Aes128Cbc, _)), _) => "AES-128-CBC with HMAC-SHA256",
        (Some((Cipher::Aes256Cbc, _)), Some(Hash::Sha1)) => "AES-256-CBC with HMAC-SHA1",
        (Some((Cipher::Aes256Cbc, _)), Some(Hash::Sha384)) => "AES-256-CBC with HMAC-SHA384",
        (Some((Cipher::Aes256Cbc, _)), _) => "AES-256-CBC with HMAC-SHA256",
        (None, _) => "unsupported cipher",
    }
}

/// Decrypt and check one TLS 1.2 CBC record: MAC-then-encrypt, or
/// encrypt-then-MAC (RFC 7366) when that extension was negotiated.
fn cbc_record(aes: &Aes, mac_hash: Hash, mac_key: &[u8], etm: bool, seq: u64, r: &Record) -> Option<Vec<u8>> {
    let ml = mac_hash.len();
    // seq_num + type + version + length, the start of every record MAC.
    let head = |len: usize| {
        let mut h = seq.to_be_bytes().to_vec();
        h.push(r.kind);
        h.extend_from_slice(&r.version.to_be_bytes());
        h.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
        Some(h)
    };
    let (iv, rest) = r.body.split_at_checked(16)?;
    let iv: [u8; 16] = iv.try_into().ok()?;
    if etm {
        let (ct, tag) = rest.split_at_checked(rest.len().checked_sub(ml)?)?;
        if hmac(mac_hash, mac_key, &[&head(16 + ct.len())?, &iv[..], ct]) != tag {
            return None;
        }
        let mut plain = aes_cbc_decrypt(aes, &iv, ct)?;
        unpad(&mut plain)?;
        Some(plain)
    } else {
        let mut plain = aes_cbc_decrypt(aes, &iv, rest)?;
        unpad(&mut plain)?;
        let tag = plain.split_off(plain.len().checked_sub(ml)?);
        (hmac(mac_hash, mac_key, &[&head(plain.len())?, &plain]) == tag).then_some(plain)
    }
}

/// Remove TLS CBC padding: the last byte is the count, and every padding byte has that value.
fn unpad(b: &mut Vec<u8>) -> Option<()> {
    let n = *b.last()? as usize;
    let start = b.len().checked_sub(n + 1)?;
    if b[start..].iter().any(|&x| x as usize != n) {
        return None;
    }
    b.truncate(start);
    Some(())
}

/// Keys for one direction of a TLS 1.3 connection.
struct Keys13 {
    aead: Aead,
    iv: [u8; 12],
}

fn keys13(cipher: Cipher, hash: Hash, secret: &[u8]) -> Option<Keys13> {
    let key = hkdf_expand_label(hash, secret, "key", &[], cipher.key_len());
    let iv = hkdf_expand_label(hash, secret, "iv", &[], 12);
    Some(Keys13 { aead: cipher.aead(&key)?, iv: iv.try_into().ok()? })
}

fn nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

struct Hellos {
    client_random: Vec<u8>,
    server_random: Vec<u8>,
    cipher: u16,
    version: u16,
    /// The server agreed to encrypt-then-MAC (only matters for CBC suites).
    etm: bool,
}

/// Find the Client Hello random, Server Hello random, cipher and version.
fn hellos(client: &[u8], server: &[u8]) -> Result<Hellos, String> {
    let chs = tls::plaintext_handshake(client);
    let ch = tls::handshake_messages(&chs).into_iter().find(|m| m.0 == 1).ok_or("no Client Hello at the start of the connection")?;
    let client_random = ch.1.get(2..34).ok_or("truncated Client Hello")?.to_vec();
    let shs = tls::plaintext_handshake(server);
    let sh_msg = tls::handshake_messages(&shs).into_iter().find(|m| m.0 == 2).ok_or("no Server Hello")?;
    let server_random = sh_msg.1.get(2..34).ok_or("truncated Server Hello")?.to_vec();
    let sh = tls::parse_server_hello(sh_msg.1).ok_or("unreadable Server Hello")?;
    Ok(Hellos { client_random, server_random, cipher: sh.cipher, version: sh.version, etm: sh.extensions.contains(&0x0016) })
}

/// A short label for an error from [`Session::new`], and what the user can do about it.
pub fn explain(err: &str) -> (&'static str, &'static str) {
    if err.starts_with("no key for this connection") {
        (
            "no key",
            "Only connections opened while keys were being logged can be decrypted. Restart the browser after turning key logging on, then reload the page.",
        )
    } else if err.starts_with("cipher suite") {
        ("unsupported cipher", "Only AES-GCM, AES-CBC and ChaCha20-Poly1305 cipher suites can be decrypted.")
    } else if err.contains("can't be decrypted, only TLS 1.2 and 1.3") {
        ("old TLS version", "Only TLS 1.2 and 1.3 connections can be decrypted.")
    } else if err.starts_with("no Client Hello") || err.starts_with("no Server Hello") || err.starts_with("truncated") {
        (
            "handshake missing",
            "The start of this connection wasn't captured (or hasn't finished), so it can't be matched to its keys. Start capturing before the connection opens.",
        )
    } else if err.starts_with("the key log has no") {
        (
            "keys incomplete",
            "The key log has only some of this connection's secrets. It may still be being written; it's re-read every few seconds.",
        )
    } else {
        ("failed", "")
    }
}

/// How one direction's records are opened.
enum Opener {
    /// TLS 1.3: handshake keys until this side's Finished, then application keys.
    Tls13 { keys: Keys13, app: Option<Vec<u8>>, in_handshake: bool, hs_buf: Vec<u8> },
    /// TLS 1.2 CBC, after ChangeCipherSpec.
    Cbc { aes: Aes, mac_hash: Hash, mac_key: Vec<u8>, etm: bool },
    /// TLS 1.2 AEAD, after ChangeCipherSpec. ChaCha20 has a 12-byte IV; AES-GCM
    /// a 4-byte salt and an explicit nonce in each record.
    Aead { aead: Aead, iv: Vec<u8>, chacha: bool },
}

/// One direction of a [`Session`].
struct Side {
    opener: Opener,
    seq: u64,
    /// TLS 1.2: ChangeCipherSpec seen, so records are encrypted from here on.
    encrypted: bool,
    /// Where the next unread record starts in this direction's data.
    pos: usize,
    /// Stopped for good (a record didn't decrypt, or the data isn't TLS).
    done: bool,
}

/// Decryption of one connection that keeps its keys and position, so data that
/// arrives later (during a live capture) is decrypted without starting over.
pub struct Session {
    pub version: u16,
    pub cipher: u16,
    suite: (Cipher, Hash),
    sides: [Side; 2],
    /// Decrypted handshake bytes per direction (client, server).
    pub handshake: [Vec<u8>; 2],
    /// Set when decryption stopped early (e.g. a key or record was missing).
    pub problem: Option<String>,
    /// Application data bytes decrypted so far.
    pub total: usize,
}

impl Session {
    /// Find the connection's keys. `client` and `server` are the start of each
    /// direction's data; only the hellos are read here, and [`Session::feed`]
    /// then reads every direction from its beginning.
    pub fn new(client: &[u8], server: &[u8], keys: &KeyLog) -> Result<Session, String> {
        let Hellos { client_random: cr, server_random: sr, cipher: cipher_id, version, etm } = hellos(client, server)?;
        if version < 0x0303 {
            return Err(format!("{} can't be decrypted, only TLS 1.2 and 1.3", tls::version_name(version)));
        }
        let secrets = keys
            .get(&cr)
            .ok_or_else(|| format!("no key for this connection in the key log (client random {}…)", &crate::crypto::hex(&cr)[..16]))?;
        let (cipher, hash) = suite(cipher_id)
            .ok_or_else(|| format!("cipher suite 0x{cipher_id:04x} can't be decrypted (only AES-GCM, AES-CBC and ChaCha20-Poly1305)"))?;
        let side = |opener: Opener| Side { opener, seq: 0, encrypted: false, pos: 0, done: false };
        let sides: [Side; 2] = if version == 0x0304 {
            let make = |hs: &Option<Vec<u8>>, app: &Option<Vec<u8>>| -> Result<Side, String> {
                let hs = hs.as_ref().ok_or("the key log has no handshake secret for this connection")?;
                let keys = keys13(cipher, hash, hs).ok_or("bad key")?;
                Ok(side(Opener::Tls13 { keys, app: app.clone(), in_handshake: true, hs_buf: Vec::new() }))
            };
            [make(&secrets.client_hs, &secrets.client_app)?, make(&secrets.server_hs, &secrets.server_app)?]
        } else if let Some(mac_hash) = cbc_mac(cipher_id) {
            let master = secrets.master.as_ref().ok_or("the key log has no master secret for this connection")?;
            let (ml, kl) = (mac_hash.len(), cipher.key_len());
            let mut seed = sr.clone();
            seed.extend_from_slice(&cr);
            // TLS 1.2 CBC: MAC keys then encryption keys; IVs travel in each record.
            let kb = tls12_prf(hash, master, b"key expansion", &seed, 2 * ml + 2 * kl);
            let make = |mac_key: &[u8], key: &[u8]| -> Result<Side, String> {
                let aes = Aes::new(key).ok_or("bad key")?;
                Ok(side(Opener::Cbc { aes, mac_hash, mac_key: mac_key.to_vec(), etm }))
            };
            [make(&kb[..ml], &kb[2 * ml..2 * ml + kl])?, make(&kb[ml..2 * ml], &kb[2 * ml + kl..2 * ml + 2 * kl])?]
        } else {
            let master = secrets.master.as_ref().ok_or("the key log has no master secret for this connection")?;
            let kl = cipher.key_len();
            let chacha = cipher == Cipher::ChaCha;
            let ivl = if chacha { 12 } else { 4 };
            let mut seed = sr.clone();
            seed.extend_from_slice(&cr);
            let kb = tls12_prf(hash, master, b"key expansion", &seed, 2 * kl + 2 * ivl);
            let make = |key: &[u8], iv: &[u8]| -> Result<Side, String> {
                let aead = cipher.aead(key).ok_or("bad key")?;
                Ok(side(Opener::Aead { aead, iv: iv.to_vec(), chacha }))
            };
            [make(&kb[..kl], &kb[2 * kl..2 * kl + ivl])?, make(&kb[kl..2 * kl], &kb[2 * kl + ivl..])?]
        };
        Ok(Session { version, cipher: cipher_id, suite: (cipher, hash), sides, handshake: Default::default(), problem: None, total: 0 })
    }

    /// Where the next unread record of a direction starts in that direction's
    /// data, or None once that direction has stopped.
    pub fn position(&self, from_client: bool) -> Option<usize> {
        let s = &self.sides[usize::from(!from_client)];
        (!s.done).then_some(s.pos)
    }

    /// Decrypt the complete records in `data`, which is a direction's data from
    /// [`Session::position`] on. Returns its application data: (offset of the
    /// record in that direction's data, bytes). A record cut off at the end is
    /// read on a later call, when more data has arrived.
    pub fn feed(&mut self, from_client: bool, data: &[u8]) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        let d = usize::from(!from_client);
        let (cipher, hash) = self.suite;
        let side = &mut self.sides[d];
        if side.done {
            return out;
        }
        let (recs, consumed, bad) = records(data);
        let base = side.pos;
        let failed = |seq: u64| Some(format!("a {} record didn't decrypt (sequence {seq})", if from_client { "client" } else { "server" }));
        for r in recs {
            let (kind, plain) = match &mut side.opener {
                Opener::Tls13 { keys, app, in_handshake, hs_buf } => {
                    if r.kind != 23 {
                        continue;
                    }
                    let mut aad = vec![23u8, (r.version >> 8) as u8, r.version as u8];
                    aad.extend_from_slice(&(r.body.len() as u16).to_be_bytes());
                    let Some(mut plain) = keys.aead.open(&nonce(&keys.iv, side.seq), &aad, r.body) else {
                        self.problem = failed(side.seq);
                        side.done = true;
                        break;
                    };
                    side.seq += 1;
                    while plain.last() == Some(&0) {
                        plain.pop();
                    }
                    let inner = plain.pop().unwrap_or(0);
                    if inner == 22 {
                        hs_buf.extend_from_slice(&plain);
                        // Switch to application keys after this side's Finished.
                        if *in_handshake && tls::handshake_messages(hs_buf).iter().any(|m| m.0 == 20 && m.2) {
                            *in_handshake = false;
                            match app.as_ref().and_then(|s| keys13(cipher, hash, s)) {
                                Some(k) => {
                                    *keys = k;
                                    side.seq = 0;
                                }
                                None => {
                                    self.handshake[d].extend_from_slice(&plain);
                                    self.problem = Some("the key log has no application secret for this connection".into());
                                    side.done = true;
                                    break;
                                }
                            }
                        }
                    }
                    (inner, plain)
                }
                Opener::Cbc { aes, mac_hash, mac_key, etm } => {
                    if r.kind == 20 {
                        side.encrypted = true;
                        continue;
                    }
                    if !side.encrypted {
                        continue;
                    }
                    let Some(plain) = cbc_record(aes, *mac_hash, mac_key, *etm, side.seq, &r) else {
                        self.problem = failed(side.seq);
                        side.done = true;
                        break;
                    };
                    side.seq += 1;
                    (r.kind, plain)
                }
                Opener::Aead { aead, iv, chacha } => {
                    if r.kind == 20 {
                        side.encrypted = true;
                        continue;
                    }
                    if !side.encrypted {
                        continue;
                    }
                    let (n, ct): ([u8; 12], &[u8]) = if *chacha {
                        let Ok(iv) = <&[u8; 12]>::try_from(iv.as_slice()) else {
                            side.done = true;
                            break;
                        };
                        (nonce(iv, side.seq), r.body)
                    } else {
                        let Some(explicit) = r.body.get(..8) else {
                            side.done = true;
                            break;
                        };
                        let mut n = [0u8; 12];
                        n[..4].copy_from_slice(iv);
                        n[4..].copy_from_slice(explicit);
                        (n, &r.body[8..])
                    };
                    let mut aad = side.seq.to_be_bytes().to_vec();
                    aad.push(r.kind);
                    aad.extend_from_slice(&r.version.to_be_bytes());
                    aad.extend_from_slice(&(ct.len().saturating_sub(16) as u16).to_be_bytes());
                    let Some(plain) = aead.open(&n, &aad, ct) else {
                        self.problem = failed(side.seq);
                        side.done = true;
                        break;
                    };
                    side.seq += 1;
                    (r.kind, plain)
                }
            };
            match kind {
                23 => {
                    self.total += plain.len();
                    out.push((base + r.offset, plain));
                }
                22 => self.handshake[d].extend_from_slice(&plain),
                _ => {}
            }
        }
        if !side.done {
            side.pos = base + consumed;
            side.done = bad;
        }
        out
    }

    pub fn summary(&self) -> String {
        summary(self.version, self.cipher, self.total)
    }
}

fn summary(version: u16, cipher: u16, total: usize) -> String {
    let mut s = format!("{}, {}", tls::version_name(version), suite_name(cipher));
    let _ = write!(s, ", {} decrypted", super::human_bytes(total as u64));
    s
}

/// Decrypt a connection given both directions' reassembled bytes.
#[cfg(test)]
pub fn decrypt(client: &[u8], server: &[u8], keys: &KeyLog) -> Result<Decrypted, String> {
    let mut session = Session::new(client, server, keys)?;
    let mut out = Decrypted { version: session.version, cipher: session.cipher, ..Default::default() };
    for (from_client, data) in [(true, client), (false, server)] {
        out.data.extend(session.feed(from_client, data).into_iter().map(|(o, d)| (from_client, o, d)));
    }
    out.handshake = session.handshake;
    out.problem = session.problem;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decrypting the data as it arrives, a few bytes at a time, gives what
    /// decrypting all of it at once does.
    fn check_incremental(client: &[u8], server: &[u8], keys: &KeyLog) {
        let full = decrypt(client, server, keys).unwrap();
        let side = |v: &[(bool, usize, Vec<u8>)], c: bool| v.iter().filter(|x| x.0 == c).map(|x| (x.1, x.2.clone())).collect::<Vec<_>>();
        for step in [1, 7, 100, 1000] {
            let mut s = Session::new(client, server, keys).unwrap();
            let mut data: Vec<(bool, usize, Vec<u8>)> = Vec::new();
            let mut have = [0usize; 2];
            while have[0] < client.len() || have[1] < server.len() {
                for (from_client, all) in [(true, client), (false, server)] {
                    let d = usize::from(!from_client);
                    have[d] = (have[d] + step).min(all.len());
                    if let Some(p) = s.position(from_client) {
                        data.extend(s.feed(from_client, &all[p..have[d]]).into_iter().map(|(o, b)| (from_client, o, b)));
                    }
                }
            }
            for c in [true, false] {
                assert_eq!(side(&data, c), side(&full.data, c), "step {step}");
            }
            assert_eq!(s.handshake, full.handshake, "step {step}");
            assert_eq!(s.problem, full.problem, "step {step}");
            assert_eq!(s.summary(), full.summary(), "step {step}");
        }
    }

    /// A real TLS 1.2 (ECDHE-RSA-AES128-GCM-SHA256) HTTP/1.1 exchange and its key log line.
    #[test]
    fn tls12_gcm_real_connection() {
        let client = unhex(concat!(
            "16030100970100009303034da743adbe7c2812821b48c86d85ac3ad2895ffdf0a873c94d9529cb1ae9567a000002c02f",
            "01000068ff010001000000000d000b000008746c732e74657374000b000403000102000a000c000a001d0017001e0018",
            "0019002300000016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601",
            "030303010302040205020602160303002510000021200553cd79aefb93e077c14748e972496d3c02089af3268a14dc97",
            "2c9110070067140303000101160303002800c7c0f4e34cdb4574104355cd4c1f924a207e1d74ab5dfa2928cabfe9d625",
            "7329a59acab73d42cb170303005d00c7c0f4e34cdb46b383e424b117e18263684ce4a37155efce602fc61d029d7e5ba4",
            "39709ce1e0f727d7579e4cf29f35cf38f761f2c7e9c589cb36a18baaa621895607c2c427c7ded42c4e61bbb35e2f87f7",
            "1fe7ea46251d7a6d22829c150303001a00c7c0f4e34cdb476bd2f4ef6be6e0862aacc92b86e59305efca"
        ))
        .unwrap();
        let server = unhex(concat!(
            "160303004502000041030383de6aa882dd9373d6985ce9b191dc5cbac8c8d388db2039444f574e4752440100c02f0000",
            "19ff0100010000000000000b0004030001020023000000170000160303032a0b0003260003230003203082031c308202",
            "04a00302010202144b171a3899c15da6bac5cc5713b39911925f7db0300d06092a864886f70d01010b05003013311130",
            "0f06035504030c08746c732e74657374301e170d3236313132393031343635335a170d3236313232393031343635335a",
            "30133111300f06035504030c08746c732e7465737430820122300d06092a864886f70d01010105000382010f00308201",
            "0a0282010100baba1ba7fed541d494c2883edf4652fbc7e65e6599faf1da89e3a97673f25bfff831acf017f351f2b7b6",
            "e48a7c38395298f8681e431d25439db8b372291b8cfe3bfa36cc67bde101730a2760c8d67eaa6f2e6187f3511f0bf266",
            "f7a4db8908618b33cf661a9d9861a4a2753d532b69def4fd2457bcca3d845de3abb23b741fb6867658adf4bf0cf4b61f",
            "7a6ff8a3b5531b04d6a130d2dbf026663d761954375ccdbce376e880ab86d412bebcc0a03d440637b51c7685dadb0449",
            "120e71f3152df1896a4f9e76ceba7a95ecf5c68f029427dd736ca2e03243fd7bdd5ad02b13124bcfab477c243f9b9dca",
            "ba29ed7f03d3f4dabc1d48c7502d5238d305e42717bd0203010001a3683066301d0603551d0e041604147e0f5d378c40",
            "3757563815da4bc0e52dc4192e8c301f0603551d230418301680147e0f5d378c403757563815da4bc0e52dc4192e8c30",
            "0f0603551d130101ff040530030101ff30130603551d11040c300a8208746c732e74657374300d06092a864886f70d01",
            "010b050003820101004fe6088be1178add063dea919a7fb56f4ac1d8f18de8a7959fd257141d49c06fd75769fa1d1c7b",
            "7bb19e454868a56dee5e00f686ed5a8bce6403aca8d7813c3307334db8dc3f45666f76d2910182355ab8a54a1d335133",
            "105579094fcf8e570e0671cdd78c2b1ba3532950bfe0ac52fbd54d2a109ea4d99884c0f42a61c54ab350e3e0a5afdd41",
            "29c46d7257ab85c3a4cf18f58db37297c3e96a9cd4910c30f737b858b8ec69114beffc200449e4435e641d5317b94dfe",
            "ab666c1dceacaf13aeb167e77a9adcfe428d646dac34b5ae531c22e376989feafd17259e3f92496bf79c09c7bb5c2b7c",
            "6b6f1c29f6d2b349f63f86ea34d569ba850d0591bc1142db03160303012c0c00012803001d20357086239543d919349d",
            "ef2ce7a5288e5d7e1114898e1fd615ddb44ec8700c55080401008e7e59955255fc769df256eb220e068200cee129ea4d",
            "0f24baf46a6c49988466fed6c513e282d85a9263630f84475d978ee6878860a9f531d26b2b15710061106a8685400575",
            "c6145fcf7091ef3e57c569e37ce397e75cc94c3a0afe4447ca78934c7551f3cacf711fd7e67c81c3508b3dd9d0769b6f",
            "ee14a70c69fcfc769625d6ec09b5dd3e141b361e4aa10790af1449fe92d97ca9a9e24c4385b065fcc86f47a19f812e0c",
            "50b77418dc9f8082af0c91d1f4d22ca85d95ab87a1a63319c98af63056fd068f3785e4139fd8811cc836855d0bfa8b34",
            "a17469d411d888893c5f46069a863b6bbfda1011d6d40b896dd2484f12bae9480b9793125e3e7db101da16030300040e",
            "00000016030300da040000d600001c2000d0ce07fd1a9a861ebea2da9a7a5b3096be7dac62ab3d1b59838e9b74145ef3",
            "1c6027ae353d5ea7d270180c416889a37d8a04b77527d6bb69f847654865139e3e5e9487370ef201a1f62e2ea554f372",
            "18f4b3ed948a147f4037d3685a7152ade6846f337c856a5be2a38002900baa2160592e7fe61454ea03f5b0c351543683",
            "63df0871b42a7baa18bd9d821f719a01ee341b45d51f47cb022ea767fe41a022d728299ae17b981f2bbe2f13cf2c84f2",
            "18a20ed0f59454ea72a0b8a6b39fc05648468414a82e8aec289ad65e273c9cbb96a7140303000101160303002828ab10",
            "ca44bd989838ff53f8551ab99e5b9447b7f60fa5247a263dae06ad7b2a5456c1425d1cb40f17030300bc28ab10ca44bd",
            "9899fa9a7d3e99b75e22b9436c8dabb4f1005f6775cb92df92f71d46078b9cb13f1887ce4a63e2896ea488ea7e79cecc",
            "ac0ccdc672e066342ad892429ebc6db20a6cc12f2c8dd8b78fa369496f722a4b97c2bf8193bced40e24ef98da2d5e67b",
            "43471ba76175a77884c53383fe2ad543bcb5aaf9dc9897d4b9ad7775b517cee235e1b92a70755f93f54e3b3a14952c2c",
            "756b055703b1eadae545e733d086881ecda88f5179b8d4e761c4989785999a8dd0aa8998fead150303001a28ab10ca44",
            "bd989a267362162daa905b795b9189f93a667f4cfb"
        ))
        .unwrap();
        let keys = KeyLog::parse("CLIENT_RANDOM 4da743adbe7c2812821b48c86d85ac3ad2895ffdf0a873c94d9529cb1ae9567a 2a4583221f0fc8f375f2c34b3c1c6cba27471762a284947453f90ae6954a73ed016d693936ea67ffc3cd4601b2411780\n");
        assert_eq!(keys.len(), 1);
        let d = decrypt(&client, &server, &keys).unwrap();
        assert_eq!((d.version, d.cipher), (0x0303, 0xc02f));
        assert!(d.problem.is_none());
        let req: Vec<u8> = d.data.iter().filter(|x| x.0).flat_map(|x| x.2.clone()).collect();
        let resp: Vec<u8> = d.data.iter().filter(|x| !x.0).flat_map(|x| x.2.clone()).collect();
        assert!(req.starts_with(b"GET /hello?x=1 HTTP/1.1"));
        assert!(String::from_utf8_lossy(&resp).ends_with(r#"{"hello":"world","path":"/hello?x=1"}"#));
        check_incremental(&client, &server, &keys);
        assert!(decrypt(&client, &server, &KeyLog::default()).is_err());
    }

    /// A real TLS 1.2 ECDHE-ECDSA-AES128-SHA (0xc009), encrypt-then-MAC negotiated: OpenSSL 3.5 on both ends, with its key log line.
    #[test]
    fn cbc_sha1_encrypt_then_mac() {
        let client = unhex(concat!(
            "16030100990100009503035c5967dd8151794e357d6fd9d2f67d313310cb8e1c341842f108ae9a7fe7f2f4000002c009",
            "0100006aff010001000000000d000b0000086362632e74657374000b000403000102000a000c000a001d0017001e0018",
            "00190016000000170000000d0030002e040305030603080708080809080a080b08040805080604010501060103030203",
            "030102010302020204020502060216030300251000002120d478661d0f41e0f75990ac7bb1ec43b8d1bb74189accee12",
            "e11b10594744b02d1403030001011603030044660abee841e95f862b27608967785dff46f359624d4172a86fc6a0c8d3",
            "69e94a78de7ddda83c7b4feae73eea743de3ea2edc239e5800fa41eb4121a3cd156bf7c7a4dea01703030054b2aab8d8",
            "75fb5e0f18b1af373089c91c5ffd1a2a63735d4de32e4fa9bf2d7dc69bc04c1a24f33e15dfbf0852c00c2451301fde69",
            "fba86be59d5ef4de843100c1f45ca0ec3de1b52e842bde87255290b9b283df88",
        ))
        .unwrap();
        let server = unhex(concat!(
            "16030300610200005d03033a0c1a7dbf00d7b192720c613058eb1f6088a96142b1f3b33753891e0f4adf8e2048605d03",
            "d4afc14296255a70c4b3c688ea472f2ceb3a44f481e62a0dbbc5e593c009000015ff01000100000b0004030001020016",
            "000000170000160303019d0b0001990001960001933082018f30820136a00302010202147fdd55f234445df7f93a339f",
            "e9652835735ef8b9300a06082a8648ce3d04030230133111300f06035504030c086362632e74657374301e170d323631",
            "3230313232313130345a170d3236313233313232313130345a30133111300f06035504030c086362632e746573743059",
            "301306072a8648ce3d020106082a8648ce3d03010703420004d94e60746254c95409af1ee0ed6822e6a888ae9ca69552",
            "fe5897fbb47d1d95b7d9c1c458b949aff446a3946fcc1c6377fb4803dce6236cf05389adc1e2bc3a10a3683066301d06",
            "03551d0e041604142343929274e62cc3fad91b5dd5d5fb792dfcfe7a301f0603551d230418301680142343929274e62c",
            "c3fad91b5dd5d5fb792dfcfe7a300f0603551d130101ff040530030101ff30130603551d11040c300a82086362632e74",
            "657374300a06082a8648ce3d0403020347003044022034609d9280ac27c843a306fec4b5eca0b7141df3f37c8eaf8bec",
            "1dd9b8b61da502205ec1cdf4a20f7bd4579a9b5dd3dffac01e8ee63dc3e0aedd2f5b338935e1a44a16030300730c0000",
            "6f03001d202ee01937fc52e1e4600613afb92f57089fcd2d3de918f89a45c805195afaa000040300473045022100b175",
            "b13047d0785450415d2318989eaadb4ea1f298dbedcbdd2a3acd420627cb0220624093a4364c06730457d75e10ccc5df",
            "2a657bc16aff784d5fda54bb1ede319716030300040e0000001403030001011603030044e5ab11e1114dfd01a7f22318",
            "7cb98c73313ad6d1ccaf30213b47950fc3efdf8ee64637c167c21d2ecd01c0a0730ae11ba9f8e561c2e76ecf7ef78fac",
            "15f69bdb4bfc15ea1703030064ee70e922e0072fb4501123b3cff5a502b27dac07d7a582f91847bf6d72aff44e7a1d69",
            "4482ffd5f5c56b13cb7c65976784cca62073b555dc8c2d6f34b1f7a30efbf8410a23f449780aac4318ccffd439d485ea",
            "7c4a0b6706f79719f3e186f53146c030dc",
        ))
        .unwrap();
        let keys = KeyLog::parse("CLIENT_RANDOM 5c5967dd8151794e357d6fd9d2f67d313310cb8e1c341842f108ae9a7fe7f2f4 65bab3d4bf042fc3ed8e58524e25849783668d83137f60441acb165313183a16caa5312a3cd937a545d2abd91f8d2e13\n");
        let hello = hellos(&client, &server).unwrap();
        assert_eq!((hello.version, hello.cipher, hello.etm), (0x0303, 0xc009, true));
        let d = decrypt(&client, &server, &keys).unwrap();
        assert!(d.problem.is_none(), "{:?}", d.problem);
        let req: Vec<u8> = d.data.iter().filter(|x| x.0).flat_map(|x| x.2.clone()).collect();
        let resp: Vec<u8> = d.data.iter().filter(|x| !x.0).flat_map(|x| x.2.clone()).collect();
        assert_eq!(req, b"GET /cbc HTTP/1.1\r\nHost: cbc.test\r\n\r\n");
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello via cbc");
        // The server's Finished was decrypted too (a handshake message of type 20).
        assert!(tls::handshake_messages(&d.handshake[1]).iter().any(|m| m.0 == 20));
        // One flipped bit in the response record fails its MAC: nothing is shown from it.
        let mut bad = server.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let d = decrypt(&client, &bad, &keys).unwrap();
        assert!(d.problem.as_deref().is_some_and(|p| p.starts_with("a server record didn't decrypt")), "{:?}", d.problem);
        assert!(d.data.iter().all(|x| x.0));
        check_incremental(&client, &server, &keys);
        check_incremental(&client, &bad, &keys);
    }

    /// A real TLS 1.2 ECDHE-ECDSA-AES256-SHA384 (0xc024), no encrypt-then-MAC: OpenSSL 3.5 on both ends, with its key log line.
    #[test]
    fn cbc_sha384_mac_then_encrypt() {
        let client = unhex(concat!(
            "16030100950100009103035a4582bdfa005f68e751f092e7d3210de4011c8e419bbdf3ff3202c12b75f446000002c024",
            "01000066ff010001000000000d000b0000086362632e74657374000b000403000102000a000c000a001d0017001e0018",
            "001900170000000d0030002e040305030603080708080809080a080b0804080508060401050106010303020303010201",
            "03020202040205020602160303002510000021200fb422ac8422f1b2a3ec57b02d87d0a4026b718eebc67803d5fa103c",
            "a80b9c2314030300010116030300609a602eb9d1b7d5b5377fe9895f9908202d449d83f7dab1560db04b5ee762da834c",
            "ca41aaec7c39eeb6a7d46014e4d3053a69497bda6630ad4ffe2e42939e663aea504677f8d6d6a59dc6fee04fc6f0cc73",
            "0508f1a3f1cdc43d0db64ce355ce1317030300709763551f4966d491954cc254deaa817bbf67fd65b0c997b714d85533",
            "d43aea94f8d64d2af6d4361fd4b3777528aaaefd0ee20e46f0b0ac97d30eb815159153b99a5253aba3bc6eaa8c0fab23",
            "b12e780be96865105774e58218e754d931725d38dc114389e3e6afffa4f119fa365e4079",
        ))
        .unwrap();
        let server = unhex(concat!(
            "160303005d020000590303b6dfffc780d8acd14cec28ff278ee21969ff74a4dd63348043a47060cb15b8452038f7611b",
            "f2ff0799ad27acd0c73b3607906d47c7a98a820dc422ad061d6492efc024000011ff01000100000b0004030001020017",
            "0000160303019d0b0001990001960001933082018f30820136a00302010202147fdd55f234445df7f93a339fe9652835",
            "735ef8b9300a06082a8648ce3d04030230133111300f06035504030c086362632e74657374301e170d32363132303132",
            "32313130345a170d3236313233313232313130345a30133111300f06035504030c086362632e74657374305930130607",
            "2a8648ce3d020106082a8648ce3d03010703420004d94e60746254c95409af1ee0ed6822e6a888ae9ca69552fe5897fb",
            "b47d1d95b7d9c1c458b949aff446a3946fcc1c6377fb4803dce6236cf05389adc1e2bc3a10a3683066301d0603551d0e",
            "041604142343929274e62cc3fad91b5dd5d5fb792dfcfe7a301f0603551d230418301680142343929274e62cc3fad91b",
            "5dd5d5fb792dfcfe7a300f0603551d130101ff040530030101ff30130603551d11040c300a82086362632e7465737430",
            "0a06082a8648ce3d0403020347003044022034609d9280ac27c843a306fec4b5eca0b7141df3f37c8eaf8bec1dd9b8b6",
            "1da502205ec1cdf4a20f7bd4579a9b5dd3dffac01e8ee63dc3e0aedd2f5b338935e1a44a16030300720c00006e03001d",
            "20e9e0fb5d985986d92967e4b81459da46c986eb32cd38532f5219dbde4bca7a0d04030046304402205743e14805d9f7",
            "dcd8e990779313204b4d4cce69f712ecba88f9471f78d02c9a02203026f51e40c549c23f9896e2e15294dfcc37695f47",
            "4390b34af210180e5e0d1316030300040e0000001403030001011603030060ca455ab8c60a613718724bda5a047c7608",
            "8c08aaa7c34646f1a043edf3a2d8ce2dbb5d24ea73f0c6de195dc5d953f613847e8d57ccccada6db0acda6e1cea761af",
            "2408e2e1b969eb200cf59f24b329d531e1d43186d6df8bb6fc08bcec73efe71703030080dc8e5f9020febdf33a93d357",
            "0078ae3de4a29a801d9047bb4788f2b543f355464d0f600bce64afa46da5fd22af9e6a27c288865ee85a60fa5275d7af",
            "9a4005fed7fb3ce243d438a70b29fb10c19e0508ab93654e5a7422144d198f396944e23ad81d5101f05b3c4b61bcb957",
            "a87312796948d68461922c26ee327bd4989ad701",
        ))
        .unwrap();
        let keys = KeyLog::parse("CLIENT_RANDOM 5a4582bdfa005f68e751f092e7d3210de4011c8e419bbdf3ff3202c12b75f446 22e2ee34b7cf91b125eaed1cc617066345031a2efe71ca8f6856babae13cb03c2aaddf152e9892aae1d2b0a6dfe48e18\n");
        let hello = hellos(&client, &server).unwrap();
        assert_eq!((hello.version, hello.cipher, hello.etm), (0x0303, 0xc024, false));
        let d = decrypt(&client, &server, &keys).unwrap();
        assert!(d.problem.is_none(), "{:?}", d.problem);
        let req: Vec<u8> = d.data.iter().filter(|x| x.0).flat_map(|x| x.2.clone()).collect();
        let resp: Vec<u8> = d.data.iter().filter(|x| !x.0).flat_map(|x| x.2.clone()).collect();
        assert_eq!(req, b"GET /cbc HTTP/1.1\r\nHost: cbc.test\r\n\r\n");
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello via cbc");
        // The server's Finished was decrypted too (a handshake message of type 20).
        assert!(tls::handshake_messages(&d.handshake[1]).iter().any(|m| m.0 == 20));
        // One flipped bit in the response record fails its MAC: nothing is shown from it.
        let mut bad = server.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let d = decrypt(&client, &bad, &keys).unwrap();
        assert!(d.problem.as_deref().is_some_and(|p| p.starts_with("a server record didn't decrypt")), "{:?}", d.problem);
        assert!(d.data.iter().all(|x| x.0));
        check_incremental(&client, &server, &keys);
        check_incremental(&client, &bad, &keys);
    }
}

#[cfg(test)]
mod explain_tests {
    use super::*;

    #[test]
    fn explains_decrypt_errors() {
        let e = decrypt(b"", b"", &KeyLog::default()).expect_err("no handshake");
        assert_eq!(explain(&e).0, "handshake missing");
        assert_eq!(explain("no key for this connection in the key log (client random 00…)").0, "no key");
        assert_eq!(explain("cipher suite 0x000a can't be decrypted (only AES-GCM, AES-CBC and ChaCha20-Poly1305)").0, "unsupported cipher");
        assert_eq!(explain("TLS 1.1 can't be decrypted, only TLS 1.2 and 1.3").0, "old TLS version");
        assert_eq!(explain("the key log has no master secret for this connection").0, "keys incomplete");
        assert_eq!(explain("something else").0, "failed");
    }
}
