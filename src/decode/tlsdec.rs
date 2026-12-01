//! Decrypting TLS 1.2 / 1.3 with session keys from a key log file (the
//! SSLKEYLOGFILE format written by browsers and many TLS libraries). Supports
//! the AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) that modern TLS uses.

use std::collections::HashMap;
use std::fmt::Write as _;

use super::tls;
use crate::crypto::{hkdf_expand_label, tls12_prf, unhex, Aead, Hash};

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

/// The result of decrypting one connection.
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

impl Decrypted {
    pub fn summary(&self) -> String {
        let mut s = format!("{}, {}", tls::version_name(self.version), suite_name(self.cipher));
        let total: usize = self.data.iter().map(|d| d.2.len()).sum();
        let _ = write!(s, ", {} decrypted", super::human_bytes(total as u64));
        s
    }
}

struct Record<'a> {
    offset: usize,
    kind: u8,
    version: u16,
    body: &'a [u8],
}

fn records(b: &[u8]) -> Vec<Record<'_>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 5 <= b.len() {
        let kind = b[p];
        if !(20..=24).contains(&kind) || b[p + 1] != 3 {
            break;
        }
        let len = u16::from_be_bytes([b[p + 3], b[p + 4]]) as usize;
        if p + 5 + len > b.len() {
            break;
        }
        out.push(Record { offset: p, kind, version: u16::from_be_bytes([b[p + 1], b[p + 2]]), body: &b[p + 5..p + 5 + len] });
        p += 5 + len;
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha,
}

impl Cipher {
    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn aead(self, key: &[u8]) -> Option<Aead> {
        match self {
            Cipher::ChaCha => Aead::chacha(key),
            _ => Aead::aes_gcm(key),
        }
    }
}

fn suite(c: u16) -> Option<(Cipher, Hash)> {
    Some(match c {
        0x1301 | 0xc02b | 0xc02f | 0x009c | 0x009e => (Cipher::Aes128Gcm, Hash::Sha256),
        0x1302 | 0xc02c | 0xc030 | 0x009d | 0x009f => (Cipher::Aes256Gcm, Hash::Sha384),
        0x1303 | 0xcca8 | 0xcca9 | 0xccaa => (Cipher::ChaCha, Hash::Sha256),
        _ => return None,
    })
}

fn suite_name(c: u16) -> &'static str {
    match suite(c) {
        Some((Cipher::Aes128Gcm, _)) => "AES-128-GCM",
        Some((Cipher::Aes256Gcm, _)) => "AES-256-GCM",
        Some((Cipher::ChaCha, _)) => "ChaCha20-Poly1305",
        None => "unsupported cipher",
    }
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

/// Find the Client Hello random, Server Hello random, cipher and version.
fn hellos(client: &[u8], server: &[u8]) -> Result<(Vec<u8>, Vec<u8>, u16, u16), String> {
    let chs = tls::plaintext_handshake(client);
    let ch = tls::handshake_messages(&chs).into_iter().find(|m| m.0 == 1).ok_or("no Client Hello at the start of the connection")?;
    let client_random = ch.1.get(2..34).ok_or("truncated Client Hello")?.to_vec();
    let shs = tls::plaintext_handshake(server);
    let sh_msg = tls::handshake_messages(&shs).into_iter().find(|m| m.0 == 2).ok_or("no Server Hello")?;
    let server_random = sh_msg.1.get(2..34).ok_or("truncated Server Hello")?.to_vec();
    let sh = tls::parse_server_hello(sh_msg.1).ok_or("unreadable Server Hello")?;
    Ok((client_random, server_random, sh.cipher, sh.version))
}

/// A short label for an error from [`decrypt`], and what the user can do about it.
pub fn explain(err: &str) -> (&'static str, &'static str) {
    if err.starts_with("no key for this connection") {
        (
            "no key",
            "Only connections opened while keys were being logged can be decrypted. Restart the browser after turning key logging on, then reload the page.",
        )
    } else if err.starts_with("cipher suite") {
        ("unsupported cipher", "Only AES-GCM and ChaCha20-Poly1305 cipher suites can be decrypted.")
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

/// Decrypt a connection given both directions' reassembled bytes.
pub fn decrypt(client: &[u8], server: &[u8], keys: &KeyLog) -> Result<Decrypted, String> {
    let (cr, sr, cipher_id, version) = hellos(client, server)?;
    let secrets = keys
        .get(&cr)
        .ok_or_else(|| format!("no key for this connection in the key log (client random {}…)", &crate::crypto::hex(&cr)[..16]))?;
    let (cipher, hash) = suite(cipher_id)
        .ok_or_else(|| format!("cipher suite 0x{cipher_id:04x} can't be decrypted (only AES-GCM and ChaCha20-Poly1305)"))?;
    let mut out = Decrypted { version, cipher: cipher_id, ..Default::default() };
    if version == 0x0304 {
        for (from_client, data) in [(true, client), (false, server)] {
            let (hs, app) = if from_client { (&secrets.client_hs, &secrets.client_app) } else { (&secrets.server_hs, &secrets.server_app) };
            let hs = hs.as_ref().ok_or("the key log has no handshake secret for this connection")?;
            let mut keys = keys13(cipher, hash, hs).ok_or("bad key")?;
            let mut seq = 0u64;
            let mut in_handshake = true;
            let mut hs_buf: Vec<u8> = Vec::new();
            for r in records(data) {
                if r.kind != 23 {
                    continue;
                }
                let mut aad = vec![23u8, (r.version >> 8) as u8, r.version as u8];
                aad.extend_from_slice(&(r.body.len() as u16).to_be_bytes());
                let Some(mut plain) = keys.aead.open(&nonce(&keys.iv, seq), &aad, r.body) else {
                    out.problem =
                        Some(format!("a {} record didn't decrypt (sequence {seq})", if from_client { "client" } else { "server" }));
                    break;
                };
                seq += 1;
                while plain.last() == Some(&0) {
                    plain.pop();
                }
                let inner = plain.pop().unwrap_or(0);
                match inner {
                    22 => {
                        hs_buf.extend_from_slice(&plain);
                        out.handshake[usize::from(!from_client)].extend_from_slice(&plain);
                        // Switch to application keys after this side's Finished.
                        if in_handshake && tls::handshake_messages(&hs_buf).iter().any(|m| m.0 == 20 && m.2) {
                            in_handshake = false;
                            match app.as_ref().and_then(|s| keys13(cipher, hash, s)) {
                                Some(k) => {
                                    keys = k;
                                    seq = 0;
                                }
                                None => {
                                    out.problem = Some("the key log has no application secret for this connection".into());
                                    break;
                                }
                            }
                        }
                    }
                    23 => out.data.push((from_client, r.offset, plain)),
                    _ => {}
                }
            }
        }
    } else {
        let master = secrets.master.as_ref().ok_or("the key log has no master secret for this connection")?;
        let kl = cipher.key_len();
        let ivl = if cipher == Cipher::ChaCha { 12 } else { 4 };
        let mut seed = sr.clone();
        seed.extend_from_slice(&cr);
        let kb = tls12_prf(hash, master, b"key expansion", &seed, 2 * kl + 2 * ivl);
        for (from_client, data) in [(true, client), (false, server)] {
            let (key, iv) = if from_client { (&kb[..kl], &kb[2 * kl..2 * kl + ivl]) } else { (&kb[kl..2 * kl], &kb[2 * kl + ivl..]) };
            let aead = cipher.aead(key).ok_or("bad key")?;
            let mut seq = 0u64;
            let mut encrypted = false;
            for r in records(data) {
                if r.kind == 20 {
                    encrypted = true;
                    continue;
                }
                if !encrypted {
                    continue;
                }
                let (n, ct): ([u8; 12], &[u8]) = if cipher == Cipher::ChaCha {
                    (nonce(iv.try_into().map_err(|_| "bad iv")?, seq), r.body)
                } else {
                    let Some(explicit) = r.body.get(..8) else { break };
                    let mut n = [0u8; 12];
                    n[..4].copy_from_slice(iv);
                    n[4..].copy_from_slice(explicit);
                    (n, &r.body[8..])
                };
                let mut aad = seq.to_be_bytes().to_vec();
                aad.push(r.kind);
                aad.extend_from_slice(&r.version.to_be_bytes());
                aad.extend_from_slice(&(ct.len().saturating_sub(16) as u16).to_be_bytes());
                let Some(plain) = aead.open(&n, &aad, ct) else {
                    out.problem =
                        Some(format!("a {} record didn't decrypt (sequence {seq})", if from_client { "client" } else { "server" }));
                    break;
                };
                seq += 1;
                match r.kind {
                    23 => out.data.push((from_client, r.offset, plain)),
                    22 => out.handshake[usize::from(!from_client)].extend_from_slice(&plain),
                    _ => {}
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(decrypt(&client, &server, &KeyLog::default()).is_err());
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
        assert_eq!(explain("cipher suite 0x002f can't be decrypted (only AES-GCM and ChaCha20-Poly1305)").0, "unsupported cipher");
        assert_eq!(explain("the key log has no master secret for this connection").0, "keys incomplete");
        assert_eq!(explain("something else").0, "failed");
    }
}
