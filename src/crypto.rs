//! Small, dependency-free crypto used to read protocols that are encrypted with
//! keys we can know: QUIC Initial packets (keys derive from public values) and
//! TLS sessions whose keys were logged by the client (SSLKEYLOGFILE).
//!
//! Hashes: MD5 (fingerprints only), SHA-1 (TLS CBC record MACs), SHA-256,
//! SHA-384, SHA-512. HMAC, HKDF and the TLS 1.2 PRF. Ciphers: AES-128/256,
//! AES-CBC, AES-GCM and ChaCha20-Poly1305. None of this is constant-time; it only ever decrypts
//! traffic for display.

// ───────────────────────────── hashes ─────────────────────────────

/// A hash function usable with HMAC / HKDF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }
    fn block(self) -> usize {
        match self {
            Hash::Sha1 | Hash::Sha256 => 64,
            Hash::Sha384 => 128,
        }
    }
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Hash::Sha1 => sha1(parts).to_vec(),
            Hash::Sha256 => sha256(parts).to_vec(),
            Hash::Sha384 => sha512_core(parts, &SHA384_IV)[..48].to_vec(),
        }
    }
}

/// Merkle–Damgård padding over several input parts, calling `block` per chunk.
fn md_blocks<const B: usize>(parts: &[&[u8]], len_bytes: usize, big_endian: bool, mut block: impl FnMut(&[u8; B])) {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut buf = [0u8; B];
    let mut n = 0;
    for p in parts {
        for &b in *p {
            buf[n] = b;
            n += 1;
            if n == B {
                block(&buf);
                n = 0;
            }
        }
    }
    buf[n] = 0x80;
    n += 1;
    if n > B - len_bytes {
        buf[n..].fill(0);
        block(&buf);
        n = 0;
    }
    buf[n..].fill(0);
    let bits = (total as u128) * 8;
    if big_endian {
        let be = bits.to_be_bytes();
        buf[B - len_bytes..].copy_from_slice(&be[16 - len_bytes..]);
    } else {
        let le = bits.to_le_bytes();
        buf[B - len_bytes..].copy_from_slice(&le[..len_bytes]);
    }
    block(&buf);
}

/// SHA-1: only for the record MACs of older TLS 1.2 CBC cipher suites.
pub fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    md_blocks::<64>(parts, 8, true, |blk| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[4 * i], blk[4 * i + 1], blk[4 * i + 2], blk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    });
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    md_blocks::<64>(parts, 8, true, |blk| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[4 * i], blk[4 * i + 1], blk[4 * i + 2], blk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    });
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
#[cfg(test)]
const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

fn sha512_core(parts: &[&[u8]], iv: &[u64; 8]) -> [u8; 64] {
    let mut h = *iv;
    md_blocks::<128>(parts, 16, true, |blk| {
        let mut w = [0u64; 80];
        for i in 0..16 {
            let mut v = [0u8; 8];
            v.copy_from_slice(&blk[8 * i..8 * i + 8]);
            w[i] = u64::from_be_bytes(v);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    });
    let mut out = [0u8; 64];
    for (i, v) in h.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    sha512_core(parts, &SHA512_IV)
}

/// MD5, only for fingerprints (JA3), never for security.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    md_blocks::<64>(&[data], 8, false, |blk| {
        let m: Vec<u32> = (0..16).map(|i| u32::from_le_bytes([blk[4 * i], blk[4 * i + 1], blk[4 * i + 2], blk[4 * i + 3]])).collect();
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    });
    let mut out = [0u8; 16];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

// ───────────────────────────── HMAC / HKDF / PRF ─────────────────────────────

pub fn hmac(h: Hash, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut k = if key.len() > h.block() { h.digest(&[key]) } else { key.to_vec() };
    k.resize(h.block(), 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner_parts: Vec<&[u8]> = vec![&ipad];
    inner_parts.extend_from_slice(parts);
    let inner = h.digest(&inner_parts);
    h.digest(&[&opad, &inner])
}

pub fn hkdf_extract(h: Hash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zero = vec![0u8; h.len()];
    hmac(h, if salt.is_empty() { &zero } else { salt }, &[ikm])
}

pub fn hkdf_expand(h: Hash, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        t = hmac(h, prk, &[&t, info, &[i]]);
        out.extend_from_slice(&t);
        i = i.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// TLS 1.3 / QUIC HKDF-Expand-Label.
pub fn hkdf_expand_label(h: Hash, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(h, secret, &info, len)
}

/// TLS 1.2 PRF (P_hash with the suite's hash).
pub fn tls12_prf(h: Hash, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut a = hmac(h, secret, &[label, seed]);
    while out.len() < len {
        out.extend_from_slice(&hmac(h, secret, &[&a, label, seed]));
        a = hmac(h, secret, &[&a]);
    }
    out.truncate(len);
    out
}

// ───────────────────────────── AES ─────────────────────────────

const SBOX: [u8; 256] = {
    // Generated at compile time from the multiplicative inverse in GF(2^8).
    let mut sbox = [0u8; 256];
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        // p *= 3
        p = p ^ (p << 1) ^ (if p & 0x80 != 0 { 0x1b } else { 0 });
        // q /= 3
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        sbox[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    sbox[0] = 0x63;
    sbox
};

const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

/// Multiplication in AES's GF(2^8).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// Encryption T-tables: SubBytes and MixColumns for one input byte, by row
/// (TE1..TE3 are TE0 rotated). Four lookups per column make a round.
const TE0: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        let s2 = xtime(s);
        t[i] = (s2 as u32) << 24 | (s as u32) << 16 | (s as u32) << 8 | (s2 ^ s) as u32;
        i += 1;
    }
    t
};
const TE1: [u32; 256] = rotated(&TE0, 8);
const TE2: [u32; 256] = rotated(&TE0, 16);
const TE3: [u32; 256] = rotated(&TE0, 24);

const fn rotated(t: &[u32; 256], by: u32) -> [u32; 256] {
    let mut out = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        out[i] = t[i].rotate_right(by);
        i += 1;
    }
    out
}

const fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

/// AES block cipher. CTR, GCM and QUIC header protection only encrypt; the
/// inverse is for TLS 1.2 CBC cipher suites.
#[derive(Clone)]
pub struct Aes {
    round_keys: Vec<[u8; 16]>,
    /// The same round keys as big-endian column words, for the table rounds.
    words: Vec<[u32; 4]>,
}

impl Aes {
    /// 16- or 32-byte key.
    pub fn new(key: &[u8]) -> Option<Self> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        let mut rcon = 1u8;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [SBOX[t[1] as usize] ^ rcon, SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = t.map(|b| SBOX[b as usize]);
            }
            let prev = w[i - nk];
            w.push([prev[0] ^ t[0], prev[1] ^ t[1], prev[2] ^ t[2], prev[3] ^ t[3]]);
        }
        let round_keys: Vec<[u8; 16]> = w
            .chunks(4)
            .map(|c| {
                let mut k = [0u8; 16];
                for (j, word) in c.iter().enumerate() {
                    k[4 * j..4 * j + 4].copy_from_slice(word);
                }
                k
            })
            .collect();
        let words = round_keys
            .iter()
            .map(|k| std::array::from_fn(|c| u32::from_be_bytes([k[4 * c], k[4 * c + 1], k[4 * c + 2], k[4 * c + 3]])))
            .collect();
        Some(Aes { round_keys, words })
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let k = &self.words;
        let n = k.len() - 1;
        let col = |c: usize| u32::from_be_bytes([block[4 * c], block[4 * c + 1], block[4 * c + 2], block[4 * c + 3]]);
        let (mut s0, mut s1, mut s2, mut s3) = (col(0) ^ k[0][0], col(1) ^ k[0][1], col(2) ^ k[0][2], col(3) ^ k[0][3]);
        // Each round: row r of output column c comes from column c + r (ShiftRows);
        // the tables do SubBytes and MixColumns.
        let r = |a: u32, b: u32, c: u32, d: u32, key: u32| {
            TE0[(a >> 24) as usize] ^ TE1[(b >> 16 & 0xff) as usize] ^ TE2[(c >> 8 & 0xff) as usize] ^ TE3[(d & 0xff) as usize] ^ key
        };
        for rk in &k[1..n] {
            let t0 = r(s0, s1, s2, s3, rk[0]);
            let t1 = r(s1, s2, s3, s0, rk[1]);
            let t2 = r(s2, s3, s0, s1, rk[2]);
            let t3 = r(s3, s0, s1, s2, rk[3]);
            (s0, s1, s2, s3) = (t0, t1, t2, t3);
        }
        // Last round: SubBytes and ShiftRows only.
        let last = |a: u32, b: u32, c: u32, d: u32, key: u32| {
            ((SBOX[(a >> 24) as usize] as u32) << 24
                | (SBOX[(b >> 16 & 0xff) as usize] as u32) << 16
                | (SBOX[(c >> 8 & 0xff) as usize] as u32) << 8
                | SBOX[(d & 0xff) as usize] as u32)
                ^ key
        };
        let out =
            [last(s0, s1, s2, s3, k[n][0]), last(s1, s2, s3, s0, k[n][1]), last(s2, s3, s0, s1, k[n][2]), last(s3, s0, s1, s2, k[n][3])];
        for (c, w) in out.iter().enumerate() {
            block[4 * c..4 * c + 4].copy_from_slice(&w.to_be_bytes());
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let n = self.round_keys.len() - 1;
        xor16(block, &self.round_keys[n]);
        for r in (0..n).rev() {
            // InvShiftRows + InvSubBytes
            let s = *block;
            for c in 0..4 {
                for row in 0..4 {
                    block[4 * ((c + row) % 4) + row] = INV_SBOX[s[4 * c + row] as usize];
                }
            }
            xor16(block, &self.round_keys[r]);
            if r != 0 {
                // InvMixColumns
                for c in 0..4 {
                    let a = [block[4 * c], block[4 * c + 1], block[4 * c + 2], block[4 * c + 3]];
                    for i in 0..4 {
                        block[4 * c + i] = gmul(a[i], 14) ^ gmul(a[(i + 1) % 4], 11) ^ gmul(a[(i + 2) % 4], 13) ^ gmul(a[(i + 3) % 4], 9);
                    }
                }
            }
        }
    }
}

/// AES-CBC decryption of whole blocks; padding is left for the caller.
pub fn aes_cbc_decrypt(aes: &Aes, iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    // Whole blocks only: the length was checked above.
    for c in data.as_chunks::<16>().0 {
        let mut b = *c;
        aes.decrypt_block(&mut b);
        xor16(&mut b, &prev);
        out.extend_from_slice(&b);
        prev = *c;
    }
    Some(out)
}

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

// ───────────────────────────── AEADs ─────────────────────────────

/// GF(2^128) multiply for GHASH (bitwise; fine for display-sized traffic).
fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 { (v >> 1) ^ (0xe1u128 << 120) } else { v >> 1 };
    }
    z
}

/// Multiplying by x^8 shifts 8 bits out of the low end; this is what they
/// add back after reduction (x^128 = x^7 + x^2 + x + 1), by their value.
const GHASH_REDUCE: [u128; 256] = {
    let mut t = [0u128; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u128;
        let mut k = 0;
        while k < 8 {
            v = if v & 1 == 1 { (v >> 1) ^ (0xe1u128 << 120) } else { v >> 1 };
            k += 1;
        }
        t[i] = v;
        i += 1;
    }
    t
};

/// GHASH for one key H with a table per byte position: y * H is the XOR of
/// 16 lookups, one per byte of y (no shifts or reductions per block). 64 KB a key.
#[derive(Clone)]
struct Ghash {
    /// `tables[k][b]` = (byte b at position k of y) * H.
    tables: Box<[[u128; 256]; 16]>,
}

impl Ghash {
    fn new(h: u128) -> Self {
        let mut tables = Box::new([[0u128; 256]; 16]);
        // Position 0 holds the first 8 coefficients; each next position is x^8 further.
        for (b, e) in tables[0].iter_mut().enumerate() {
            *e = gf_mul((b as u128) << 120, h);
        }
        for k in 1..16 {
            for b in 0..256 {
                let v = tables[k - 1][b];
                tables[k][b] = (v >> 8) ^ GHASH_REDUCE[(v & 0xff) as usize];
            }
        }
        Ghash { tables }
    }

    fn mul(&self, y: u128) -> u128 {
        let bytes = y.to_be_bytes();
        let mut z = 0u128;
        for (table, &b) in self.tables.iter().zip(&bytes) {
            z ^= table[b as usize];
        }
        z
    }

    fn hash(&self, aad: &[u8], ct: &[u8]) -> u128 {
        let mut y = 0u128;
        for data in [aad, ct] {
            let (blocks, rest) = data.as_chunks::<16>();
            for block in blocks {
                y = self.mul(y ^ u128::from_be_bytes(*block));
            }
            if !rest.is_empty() {
                let mut b = [0u8; 16];
                b[..rest.len()].copy_from_slice(rest);
                y = self.mul(y ^ u128::from_be_bytes(b));
            }
        }
        let lens = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
        self.mul(y ^ lens)
    }
}

/// An AES-GCM key with its GHASH table, built once.
#[derive(Clone)]
pub struct AesGcm {
    aes: Aes,
    ghash: Ghash,
}

impl AesGcm {
    pub fn new(key: &[u8]) -> Option<Self> {
        Some(Self::from_aes(Aes::new(key)?))
    }

    fn from_aes(aes: Aes) -> Self {
        let mut h = [0u8; 16];
        aes.encrypt_block(&mut h);
        AesGcm { ghash: Ghash::new(u128::from_be_bytes(h)), aes }
    }

    /// Decrypt `ct || tag`; None when the tag doesn't match (wrong key).
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]) -> Option<Vec<u8>> {
        let split = ct_tag.len().checked_sub(16)?;
        let (ct, tag) = ct_tag.split_at(split);
        let j0 = gcm_j0(nonce);
        if self.tag(j0, aad, ct) != tag {
            return None;
        }
        let mut out = ct.to_vec();
        gcm_ctr(&self.aes, j0, &mut out);
        Some(out)
    }

    /// Encrypt (tests); returns `ct || tag`.
    #[cfg(test)]
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let j0 = gcm_j0(nonce);
        let mut out = pt.to_vec();
        gcm_ctr(&self.aes, j0, &mut out);
        let tag = self.tag(j0, aad, &out);
        out.extend_from_slice(&tag);
        out
    }

    fn tag(&self, j0: [u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let s = self.ghash.hash(aad, ct);
        let mut ek = j0;
        self.aes.encrypt_block(&mut ek);
        (s ^ u128::from_be_bytes(ek)).to_be_bytes()
    }
}

fn gcm_ctr(aes: &Aes, j0: [u8; 16], data: &mut [u8]) {
    let mut ctr = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    for chunk in data.chunks_mut(16) {
        ctr = ctr.wrapping_add(1);
        let mut block = j0;
        block[12..].copy_from_slice(&ctr.to_be_bytes());
        aes.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(block) {
            *d ^= k;
        }
    }
}

fn gcm_j0(nonce: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    j0
}

/// AES-GCM decrypt `ct || tag` with a one-off key (QUIC Initial packets);
/// None when the tag doesn't match. Keys used for many records keep an [`AesGcm`].
pub fn aes_gcm_open(aes: &Aes, nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]) -> Option<Vec<u8>> {
    AesGcm::from_aes(aes.clone()).open(nonce, aad, ct_tag)
}

/// AES-GCM encrypt (tests); returns `ct || tag`.
#[cfg(test)]
pub fn aes_gcm_seal(aes: &Aes, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    AesGcm::from_aes(aes.clone()).seal(nonce, aad, pt)
}

fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]);
    }
    let mut x = s;
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(s[i]).to_le_bytes());
    }
    out
}

/// ChaCha20 keystream XOR starting at block `counter`.
pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha_block(key, counter.wrapping_add(i as u32), nonce);
        for (d, k) in chunk.iter_mut().zip(ks) {
            *d ^= k;
        }
    }
}

/// Poly1305 one-time MAC (26-bit limbs).
fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let r0 = le(&key[0..4]) & 0x3ffffff;
    let r1 = (le(&key[3..7]) >> 2) & 0x3ffff03;
    let r2 = (le(&key[6..10]) >> 4) & 0x3ffc0ff;
    let r3 = (le(&key[9..13]) >> 6) & 0x3f03fff;
    let r4 = (le(&key[12..16]) >> 8) & 0x00fffff;
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for chunk in msg.chunks(16) {
        let mut b = [0u8; 17];
        b[..chunk.len()].copy_from_slice(chunk);
        b[chunk.len()] = 1;
        h0 = h0.wrapping_add(le(&b[0..4]) & 0x3ffffff);
        h1 = h1.wrapping_add((le(&b[3..7]) >> 2) & 0x3ffffff);
        h2 = h2.wrapping_add((le(&b[6..10]) >> 4) & 0x3ffffff);
        h3 = h3.wrapping_add((le(&b[9..13]) >> 6) & 0x3ffffff);
        h4 = h4.wrapping_add((le(&b[12..16]) >> 8) | ((b[16] as u32) << 24));
        let m = |a: u32, b: u32| a as u64 * b as u64;
        let d0 = m(h0, r0) + m(h1, s4) + m(h2, s3) + m(h3, s2) + m(h4, s1);
        let mut d1 = m(h0, r1) + m(h1, r0) + m(h2, s4) + m(h3, s3) + m(h4, s2);
        let mut d2 = m(h0, r2) + m(h1, r1) + m(h2, r0) + m(h3, s4) + m(h4, s3);
        let mut d3 = m(h0, r3) + m(h1, r2) + m(h2, r1) + m(h3, r0) + m(h4, s4);
        let mut d4 = m(h0, r4) + m(h1, r3) + m(h2, r2) + m(h3, r1) + m(h4, r0);
        let mut c = (d0 >> 26) as u32;
        h0 = d0 as u32 & 0x3ffffff;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = d1 as u32 & 0x3ffffff;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = d2 as u32 & 0x3ffffff;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = d3 as u32 & 0x3ffffff;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = d4 as u32 & 0x3ffffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += c;
    }
    let mut c = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;
    // h - p
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
    let mask = (g4 >> 31).wrapping_sub(1);
    let (g0, g1, g2, g3, g4) = (g0 & mask, g1 & mask, g2 & mask, g3 & mask, g4 & mask);
    let nm = !mask;
    h0 = (h0 & nm) | g0;
    h1 = (h1 & nm) | g1;
    h2 = (h2 & nm) | g2;
    h3 = (h3 & nm) | g3;
    h4 = (h4 & nm) | g4;
    let h0 = h0 | (h1 << 26);
    let h1 = (h1 >> 6) | (h2 << 20);
    let h2 = (h2 >> 12) | (h3 << 14);
    let h3 = (h3 >> 18) | (h4 << 8);
    let mut f: u64 = h0 as u64 + le(&key[16..20]) as u64;
    let o0 = f as u32;
    f = h1 as u64 + le(&key[20..24]) as u64 + (f >> 32);
    let o1 = f as u32;
    f = h2 as u64 + le(&key[24..28]) as u64 + (f >> 32);
    let o2 = f as u32;
    f = h3 as u64 + le(&key[28..32]) as u64 + (f >> 32);
    let o3 = f as u32;
    let mut out = [0u8; 16];
    for (i, v) in [o0, o1, o2, o3].iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn chacha_poly_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let block0 = chacha_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let pad = |n: usize| vec![0u8; (16 - n % 16) % 16];
    let mut mac = Vec::with_capacity(aad.len() + ct.len() + 48);
    mac.extend_from_slice(aad);
    mac.extend_from_slice(&pad(aad.len()));
    mac.extend_from_slice(ct);
    mac.extend_from_slice(&pad(ct.len()));
    mac.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    poly1305(&otk, &mac)
}

/// ChaCha20-Poly1305 decrypt `ct || tag`; None when the tag doesn't match.
pub fn chacha20_poly1305_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]) -> Option<Vec<u8>> {
    let split = ct_tag.len().checked_sub(16)?;
    let (ct, tag) = ct_tag.split_at(split);
    if chacha_poly_tag(key, nonce, aad, ct) != tag {
        return None;
    }
    let mut out = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut out);
    Some(out)
}

#[cfg(test)]
pub fn chacha20_poly1305_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut out = pt.to_vec();
    chacha20_xor(key, 1, nonce, &mut out);
    let tag = chacha_poly_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// One AEAD key, the shape TLS and QUIC need.
#[derive(Clone)]
pub enum Aead {
    AesGcm(Box<AesGcm>),
    ChaCha(Box<[u8; 32]>),
}

impl Aead {
    pub fn aes_gcm(key: &[u8]) -> Option<Self> {
        Some(Aead::AesGcm(Box::new(AesGcm::new(key)?)))
    }
    pub fn chacha(key: &[u8]) -> Option<Self> {
        Some(Aead::ChaCha(Box::new(key.try_into().ok()?)))
    }
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]) -> Option<Vec<u8>> {
        match self {
            Aead::AesGcm(a) => a.open(nonce, aad, ct_tag),
            Aead::ChaCha(k) => chacha20_poly1305_open(k, nonce, aad, ct_tag),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        unhex(&s.replace([' ', '\n'], "")).expect("hex")
    }

    #[test]
    fn hashes() {
        assert_eq!(hex(&sha256(&[b"abc"])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(&[b""])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let long = vec![b'a'; 1000];
        assert_eq!(hex(&sha256(&[&long[..500], &long[500..]])), hex(&sha256(&[&long])));
        assert_eq!(
            hex(&Hash::Sha384.digest(&[b"abc"])),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(&sha512(&[b"abc"])),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&sha1(&[b"abc"])), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(&[b""])), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha1(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"])), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn hmac_hkdf() {
        assert_eq!(
            hex(&hmac(Hash::Sha256, b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 5869 test case 1
        let prk = hkdf_extract(Hash::Sha256, &h("000102030405060708090a0b0c"), &[0x0b; 22]);
        assert_eq!(hex(&prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let okm = hkdf_expand(Hash::Sha256, &prk, &h("f0f1f2f3f4f5f6f7f8f9"), 42);
        assert_eq!(hex(&okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        // RFC 2202 test case 2
        assert_eq!(hex(&hmac(Hash::Sha1, b"Jefe", &[b"what do ya want for nothing?"])), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn aes_blocks() {
        let mut b: [u8; 16] = h("00112233445566778899aabbccddeeff").try_into().unwrap();
        Aes::new(&h("000102030405060708090a0b0c0d0e0f")).unwrap().encrypt_block(&mut b);
        assert_eq!(hex(&b), "69c4e0d86a7b0430d8cdb78070b4c55a");
        let mut b: [u8; 16] = h("00112233445566778899aabbccddeeff").try_into().unwrap();
        Aes::new(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).unwrap().encrypt_block(&mut b);
        assert_eq!(hex(&b), "8ea2b7ca516745bfeafc49904b496089");
        // FIPS-197 C.1 / C.3, the inverse cipher
        let mut b: [u8; 16] = h("69c4e0d86a7b0430d8cdb78070b4c55a").try_into().unwrap();
        Aes::new(&h("000102030405060708090a0b0c0d0e0f")).unwrap().decrypt_block(&mut b);
        assert_eq!(hex(&b), "00112233445566778899aabbccddeeff");
        let mut b: [u8; 16] = h("8ea2b7ca516745bfeafc49904b496089").try_into().unwrap();
        Aes::new(&h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).unwrap().decrypt_block(&mut b);
        assert_eq!(hex(&b), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn ghash_table_matches_bitwise() {
        let mut x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..300 {
            let (h, y) = (next(), next());
            assert_eq!(Ghash::new(h).mul(y), gf_mul(y, h));
        }
        let g = Ghash::new(next());
        assert_eq!(g.mul(0), 0);
    }

    #[test]
    fn aes_and_gcm_match_openssl() {
        // Cross-checked with Python's `cryptography` (OpenSSL): (key, block, AES(block)).
        let blocks = [
            ("465d0c478f2943c9e9ddb591823e4d35", "11e1319d50ce81f3fcdd5b98aca530de", "152fb0f9a929c65eaf134bba514c7fb0"),
            ("a6f3d2dffa0852360c880e24840addf076c791838da89c1e", "3d7e851b031e23173b21f97b5d149d46", "efe54a383bb4988acbab9c35e44e2c02"),
            (
                "1d3cbf8ed384d7d7a0de8f23bb4ae472f0c87509ebaff7b0912463260d1a1462",
                "ea2622898bce0c10b8f21de6fa00d096",
                "3ce5f9c0961e41433c27858382da9bcc",
            ),
            ("3cfa387a17d784d3b3b35248b987366b", "cb6a2bcbaa8da6f4fbbc004136f8b673", "557c36780f443057aefb29da023cd89e"),
            (
                "131e9c4698b461db40dc8b4a28f2ab88e6e07e0b9e2bafd183cb0a426b6b7000",
                "59bb13c06dfefb3396473d5eb7827b71",
                "75ff955f8a4092823d69b35325e19b59",
            ),
        ];
        // (key, nonce, aad, plaintext, ciphertext || tag)
        let sealed = [
            ("1b95df989dcf1362d02652af71dc4b7d", "929a60a3fe1fca94a5c896d9", "68405aeea6af889286aaa3ce44", "", "55c68acfd3053154b7bdc5fe277816a4"),
            ("c98d720d0babb2fa26856f6010401b78", "a6e965088a76b160087431e2", "", "8b", "f5b79ebf1e55f38537f31e61f9dca78f54"),
            ("c457be35f266353adc496722526ba1bd", "4f058f2e1b93ad33188000d5", "081fc31119cbe978d1f70134a9", "96f77e6a189a3b9bc42c7459245af2d85f3a63ab756e64ef11a15032914bb7", "367501559c12ba9ff41038bdc5d929d6ab834a0e6a706c797c5d346c4611499bc20e9f0fa05984845fcbb95f04679f"),
            ("2c1b36138c296f90b1465049305291c04c81726087f89c46238d0ab3152798da", "d8030a24a7a9087467de176f", "2845239f1e", "2132bea14f178f4dee3ea318c366e6d2a77f7cca7041b88f2abd8185dacad6d4798b37afe47871480151e05850d55f40f8f9ec6dd391a48f831b5625f2219457", "2342ce654e077f9355ed9aaf88e96416f5c557e0ee0bddbae290811732c0145251bf012822f7bd5c0dcf13c1c5fba335237d93a02dde3778fe0374c48a00a2359a8d538f96262b57ca9895fcae0c345c"),
            ("9a0e0f474e903b6a0549b2de71e52b581eee0c889b57032e42745775f6b497b9", "2d0c8257fbc1edd54d391215", "cae56a298e017c43e1f0adc88e65367d9db6b3d367", "d46c12817688df7ec4e2633af0dc0f60d626c8e1ace5c9e8d7a45dd8b21b6ce716747c31f3a5203d5a10cf0b744b9313a448e575b0da8903e63724ebeff0c34cd46c12817688df7ec4e2633af0dc0f60d626c8e1ace5c9e8d7a45dd8b21b6ce716747c31", "08210d7567ab211173c6a13db5a5307fc03528aea669119fb6b89963db8f21a5196c67414c3b1734c95c7cc1c1ac4e3e129b2e90226755ed1277c85ad7b488d8b039980b940118934baca0bb59faa1038d4f30ae02e42b04ef3434a995a2bfb87a3945651251430157dbaeb3b77369328d73203c"),
            ("011df9ae3efdfa15473f767c9831b6ae", "7bf3fc1441299854b678d36a", "892d2b13d602791b30f0ab04e3307ff6", "a7cdfdb63d744a3143a39ddb47f729f3f13fde625b8a05e6c709dd3affc548d1136a0a70f5f7b844a55a540524216df628bd3a2ef42a51a8fbe1eb209343e965a7cdfdb63d744a3143a39ddb47f729f3f13fde625b8a05e6c709dd3affc548d1136a0a70f5f7b844a55a540524216df628bd3a2ef42a51a8fbe1eb209343e965a7cdfdb63d744a3143a39ddb47f729f3f13fde625b8a05e6c709dd3affc548d1136a0a70f5f7b844a55a540524216df628bd3a2ef42a51a8fbe1eb209343e965a7cdfdb63d744a3143a39ddb47f729f3f13fde625b8a05e6c709dd3affc548d1136a0a70f5f7b844a55a540524216df628bd3a2ef42a51a8fbe1eb209343e965a7", "8dcb17b619d5c62d3071f4b66625e4d0e2d88bf8dad4898888ca4758f63b4c8e1823690adc6a9859bb4e9e8815c9135ff8ed9cf41cd380e09229172e29fecdb5ae5f7a0a89dc2ef666d56e4f6ed6c5535e270f6ca8ddee64c18b59dcb5ad0c1a96d1fbbf980445070fe38e196491450b62bddb1a3c295bda57ca7a89ab257ab33f0106129875fd55cf9fce537f7af2cdf4cc2e9ca77e9aaa222af0f03465f6c86120e4bb42fe4d987e7f13a5fe38aedafd8073458ea6a8c8b838d4c6378e10d8635cd7e69b302f1c3c07ff2e5d57b55b4924f16bc6578727678aba0761a96d52e966609230c657e830a0507b94d366e520e8153d29bfc269be11de9ee1700e6cda065526ddea993043413dbfcae51640f6"),
        ];
        for (k, b, c) in blocks {
            let mut block: [u8; 16] = h(b).try_into().unwrap();
            let aes = Aes::new(&h(k)).unwrap();
            aes.encrypt_block(&mut block);
            assert_eq!(hex(&block), c);
            aes.decrypt_block(&mut block);
            assert_eq!(hex(&block), b);
        }
        for (k, n, a, pt, ct) in sealed {
            let key = AesGcm::new(&h(k)).unwrap();
            let nonce: [u8; 12] = h(n).try_into().unwrap();
            assert_eq!(hex(&key.seal(&nonce, &h(a), &h(pt))), ct);
            assert_eq!(hex(&key.open(&nonce, &h(a), &h(ct)).unwrap()), pt);
            let mut bad = h(ct);
            bad[0] ^= 1;
            assert!(key.open(&nonce, &h(a), &bad).is_none());
        }
    }

    #[test]
    fn cbc() {
        // NIST SP 800-38A F.2.2 (CBC-AES128.Decrypt), first two blocks
        let aes = Aes::new(&h("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
        let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt = aes_cbc_decrypt(&aes, &iv, &h("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")).unwrap();
        assert_eq!(hex(&pt), "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        assert!(aes_cbc_decrypt(&aes, &iv, &[0u8; 15]).is_none());
    }

    #[test]
    fn gcm() {
        // NIST GCM test case 2
        let aes = Aes::new(&[0u8; 16]).unwrap();
        let sealed = aes_gcm_seal(&aes, &[0u8; 12], &[], &[0u8; 16]);
        assert_eq!(hex(&sealed), "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf");
        assert_eq!(aes_gcm_open(&aes, &[0u8; 12], &[], &sealed).unwrap(), vec![0u8; 16]);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(aes_gcm_open(&aes, &[0u8; 12], &[], &bad).is_none());
    }

    #[test]
    fn chacha_poly() {
        // RFC 8439 2.5.2
        let key: [u8; 32] = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
        assert_eq!(hex(&poly1305(&key, b"Cryptographic Forum Research Group")), "a8061dc1305136c6c22b8baf0c0127a9");
        // RFC 8439 2.8.2
        let key: [u8; 32] = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
        let aad = h("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(hex(&sealed[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        assert_eq!(hex(&sealed[sealed.len() - 16..]), "1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap(), pt.to_vec());
    }

    #[test]
    fn quic_initial_keys() {
        // RFC 9001 appendix A.1
        let salt = h("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
        let initial = hkdf_extract(Hash::Sha256, &salt, &h("8394c8f03e515708"));
        let client = hkdf_expand_label(Hash::Sha256, &initial, "client in", &[], 32);
        assert_eq!(hex(&client), "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
        assert_eq!(hex(&hkdf_expand_label(Hash::Sha256, &client, "quic key", &[], 16)), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&hkdf_expand_label(Hash::Sha256, &client, "quic iv", &[], 12)), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&hkdf_expand_label(Hash::Sha256, &client, "quic hp", &[], 16)), "9f50449e04a0e810283a1e9933adedd2");
    }
}
