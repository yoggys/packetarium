//! Recognising common binary encodings inside payloads and turning them into a
//! JSON tree: Protobuf (schema-less), MessagePack, CBOR, BSON, gzip / zlib
//! compressed data, and base64. Detection is strict (the whole payload must
//! parse) so random binary data is rarely mistaken for one of these.

use super::json::Json;
use super::Inflater;

const MAX_DEPTH: usize = 24;
const MAX_ITEMS: usize = 100_000;

/// The encoding found in `body` and its contents as JSON.
pub fn detect(body: &[u8], infl: Inflater) -> Option<(&'static str, Json)> {
    detect_depth(body, infl, 0)
}

fn detect_depth(body: &[u8], infl: Inflater, depth: usize) -> Option<(&'static str, Json)> {
    if body.len() < 2 || depth > 2 {
        return None;
    }
    if body.len() >= 18 && body[0] == 0x1f && body[1] == 0x8b {
        let out = infl("gzip", body)?;
        return Some(("gzip", inner(&out, infl, depth)));
    }
    if body.len() >= 6 && body[0] & 0x0f == 8 && body[0] >> 4 <= 7 && (body[0] as u16 * 256 + body[1] as u16).is_multiple_of(31) {
        if let Some(out) = infl("deflate", body) {
            return Some(("zlib", inner(&out, infl, depth)));
        }
    }
    if let Some(j) = bson(body) {
        return Some(("BSON", j));
    }
    if let Some(j) = msgpack(body) {
        return Some(("MessagePack", j));
    }
    if let Some(j) = cbor(body) {
        return Some(("CBOR", j));
    }
    if let Some(j) = protobuf(body) {
        return Some(("Protobuf", j));
    }
    if body.len() >= 24 && body.len() <= 16 * 1024 * 1024 {
        if let Some(raw) = base64(body) {
            if let Some(j) = super::json::parse(&raw) {
                return Some(("base64", j));
            }
            if let Some((_, j)) = detect_depth(&raw, infl, depth + 1) {
                return Some(("base64", j));
            }
        }
    }
    None
}

/// Contents of decompressed / decoded data: JSON, another format, or text.
fn inner(data: &[u8], infl: Inflater, depth: usize) -> Json {
    if let Some(j) = super::json::parse(data) {
        return j;
    }
    if let Some((name, j)) = detect_depth(data, infl, depth + 1) {
        return Json::Obj(vec![(name.to_string(), j)]);
    }
    match std::str::from_utf8(data) {
        Ok(s) => Json::Str(s.to_string()),
        Err(_) => Json::Raw(format!("{} binary bytes", data.len())),
    }
}

fn printable(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t')
}

fn bytes_json(b: &[u8]) -> Json {
    match std::str::from_utf8(b) {
        Ok(s) if printable(s) => Json::Str(s.to_string()),
        _ => {
            let hex: String = b.iter().take(64).map(|x| format!("{x:02x}")).collect();
            let more = if b.len() > 64 { format!("… ({} bytes)", b.len()) } else { String::new() };
            Json::Raw(format!("0x{hex}{more}"))
        }
    }
}

/// Whether the decoded value contains a string (or key) of at least 2 characters:
/// a cheap plausibility check against random bytes that happen to parse.
fn has_text(j: &Json) -> bool {
    match j {
        Json::Str(s) => s.chars().count() >= 2,
        Json::Arr(a) => a.iter().any(has_text),
        Json::Obj(o) => o.iter().any(|(k, v)| (k.len() >= 2 && !k.chars().all(|c| c.is_ascii_digit())) || has_text(v)),
        _ => false,
    }
}

fn float_json(f: f64) -> Json {
    if f.is_finite() {
        Json::Num(format!("{f}"))
    } else {
        Json::Raw(format!("{f}"))
    }
}

// ───────────────────────────── Protobuf ─────────────────────────────

fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let x = *b.get(*p)?;
        *p += 1;
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn pb_fields(b: &[u8], depth: usize, items: &mut usize) -> Option<Vec<(String, Json)>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        *items += 1;
        if *items > MAX_ITEMS {
            return None;
        }
        let key = varint(b, &mut p)?;
        let field = key >> 3;
        if field == 0 || field > 65_535 {
            return None;
        }
        let v = match key & 7 {
            0 => Json::Num(varint(b, &mut p)?.to_string()),
            1 => {
                let x = b.get(p..p + 8)?;
                p += 8;
                Json::Num(u64::from_le_bytes(x.try_into().ok()?).to_string())
            }
            2 => {
                let len = varint(b, &mut p)? as usize;
                let x = b.get(p..p.checked_add(len)?)?;
                p += len;
                let nested = if depth < MAX_DEPTH && !x.is_empty() { pb_fields(x, depth + 1, items) } else { None };
                match nested {
                    // Text that happens to parse as a message is still more likely text.
                    Some(f) if !std::str::from_utf8(x).is_ok_and(printable) => Json::Obj(f),
                    _ => bytes_json(x),
                }
            }
            5 => {
                let x = b.get(p..p + 4)?;
                p += 4;
                Json::Num(u32::from_le_bytes(x.try_into().ok()?).to_string())
            }
            _ => return None,
        };
        out.push((field.to_string(), v));
    }
    Some(out)
}

/// Schema-less Protobuf: field numbers as keys, nested messages as objects.
pub fn protobuf(b: &[u8]) -> Option<Json> {
    if b.len() < 4 || std::str::from_utf8(b).is_ok_and(printable) {
        return None;
    }
    let fields = pb_fields(b, 0, &mut 0)?;
    let j = Json::Obj(fields);
    let Json::Obj(f) = &j else { return None };
    // A lone small number or two is too weak a signal.
    (f.len() >= 2 && has_text(&j) || f.len() >= 6 && b.len() >= 12).then_some(j)
}

// ───────────────────────────── MessagePack ─────────────────────────────

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn be(&mut self, n: usize) -> Option<u64> {
        Some(self.take(n)?.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
    }
    fn le(&mut self, n: usize) -> Option<u64> {
        Some(self.take(n)?.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64))
    }
    fn count(&mut self) -> Option<()> {
        self.items += 1;
        (self.items <= MAX_ITEMS).then_some(())
    }
    fn done(&self) -> bool {
        self.p == self.b.len()
    }
}

fn key_string(j: Json) -> String {
    match j {
        Json::Str(s) => s,
        other => other.preview(80),
    }
}

fn mp_value(r: &mut Reader, depth: usize) -> Option<Json> {
    r.count()?;
    if depth > MAX_DEPTH {
        return None;
    }
    let t = r.u8()?;
    let str_of = |r: &mut Reader, n: usize| -> Option<Json> { Some(Json::Str(std::str::from_utf8(r.take(n)?).ok()?.to_string())) };
    Some(match t {
        0x00..=0x7f => Json::Num(t.to_string()),
        0x80..=0x8f => mp_map(r, (t & 0x0f) as usize, depth)?,
        0x90..=0x9f => mp_array(r, (t & 0x0f) as usize, depth)?,
        0xa0..=0xbf => str_of(r, (t & 0x1f) as usize)?,
        0xc0 => Json::Null,
        0xc2 => Json::Bool(false),
        0xc3 => Json::Bool(true),
        0xc4..=0xc6 => {
            let n = r.be(1 << (t - 0xc4))? as usize;
            bytes_json(r.take(n)?)
        }
        0xc7..=0xc9 => {
            let n = r.be(1 << (t - 0xc7))? as usize;
            let ty = r.u8()? as i8;
            Json::Raw(format!("ext({ty}, {} bytes)", r.take(n)?.len()))
        }
        0xca => float_json(f32::from_bits(r.be(4)? as u32) as f64),
        0xcb => float_json(f64::from_bits(r.be(8)?)),
        0xcc..=0xcf => Json::Num(r.be(1 << (t - 0xcc))?.to_string()),
        0xd0 => Json::Num((r.be(1)? as u8 as i8).to_string()),
        0xd1 => Json::Num((r.be(2)? as u16 as i16).to_string()),
        0xd2 => Json::Num((r.be(4)? as u32 as i32).to_string()),
        0xd3 => Json::Num((r.be(8)? as i64).to_string()),
        0xd4..=0xd8 => {
            let ty = r.u8()? as i8;
            let n = 1usize << (t - 0xd4);
            Json::Raw(format!("ext({ty}, {} bytes)", r.take(n)?.len()))
        }
        0xd9..=0xdb => {
            let n = r.be(1 << (t - 0xd9))? as usize;
            str_of(r, n)?
        }
        0xdc | 0xdd => {
            let n = r.be(if t == 0xdc { 2 } else { 4 })? as usize;
            mp_array(r, n, depth)?
        }
        0xde | 0xdf => {
            let n = r.be(if t == 0xde { 2 } else { 4 })? as usize;
            mp_map(r, n, depth)?
        }
        0xe0..=0xff => Json::Num((t as i8).to_string()),
        0xc1 => return None,
    })
}

fn mp_array(r: &mut Reader, n: usize, depth: usize) -> Option<Json> {
    if n > r.b.len() - r.p {
        return None;
    }
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        v.push(mp_value(r, depth + 1)?);
    }
    Some(Json::Arr(v))
}

fn mp_map(r: &mut Reader, n: usize, depth: usize) -> Option<Json> {
    if n > r.b.len() - r.p {
        return None;
    }
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let k = key_string(mp_value(r, depth + 1)?);
        v.push((k, mp_value(r, depth + 1)?));
    }
    Some(Json::Obj(v))
}

/// MessagePack, when the payload is exactly one map or array.
pub fn msgpack(b: &[u8]) -> Option<Json> {
    if !matches!(b.first()?, 0x80..=0x9f | 0xdc..=0xdf) || b.len() < 3 {
        return None;
    }
    let mut r = Reader { b, p: 0, items: 0 };
    let j = mp_value(&mut r, 0)?;
    (r.done() && has_text(&j)).then_some(j)
}

// ───────────────────────────── CBOR ─────────────────────────────

fn half_to_f64(h: u16) -> f64 {
    let exp = (h >> 10) & 0x1f;
    let mant = (h & 0x3ff) as f64;
    let v = match exp {
        0 => mant * 2f64.powi(-24),
        31 => {
            if mant == 0.0 {
                f64::INFINITY
            } else {
                f64::NAN
            }
        }
        e => (1.0 + mant / 1024.0) * 2f64.powi(e as i32 - 15),
    };
    if h & 0x8000 != 0 {
        -v
    } else {
        v
    }
}

fn cbor_arg(r: &mut Reader, ai: u8) -> Option<Option<u64>> {
    Some(Some(match ai {
        0..=23 => ai as u64,
        24 => r.be(1)?,
        25 => r.be(2)?,
        26 => r.be(4)?,
        27 => r.be(8)?,
        31 => return Some(None),
        _ => return None,
    }))
}

fn cbor_value(r: &mut Reader, depth: usize) -> Option<Json> {
    r.count()?;
    if depth > MAX_DEPTH {
        return None;
    }
    let ib = r.u8()?;
    let (major, ai) = (ib >> 5, ib & 0x1f);
    if major == 7 {
        return Some(match ai {
            20 => Json::Bool(false),
            21 => Json::Bool(true),
            22 => Json::Null,
            23 => Json::Raw("undefined".into()),
            25 => float_json(half_to_f64(r.be(2)? as u16)),
            26 => float_json(f32::from_bits(r.be(4)? as u32) as f64),
            27 => float_json(f64::from_bits(r.be(8)?)),
            0..=19 => Json::Raw(format!("simple({ai})")),
            24 => Json::Raw(format!("simple({})", r.u8()?)),
            _ => return None,
        });
    }
    let arg = cbor_arg(r, ai)?;
    Some(match (major, arg) {
        (0, Some(n)) => Json::Num(n.to_string()),
        (1, Some(n)) => Json::Num((-1i128 - n as i128).to_string()),
        (2 | 3, Some(n)) => {
            let b = r.take(usize::try_from(n).ok()?)?;
            if major == 3 {
                Json::Str(std::str::from_utf8(b).ok()?.to_string())
            } else {
                bytes_json(b)
            }
        }
        (2 | 3, None) => {
            // Indefinite-length string: definite chunks until break.
            let mut all = Vec::new();
            loop {
                if r.b.get(r.p) == Some(&0xff) {
                    r.p += 1;
                    break;
                }
                let cb = r.u8()?;
                if cb >> 5 != major {
                    return None;
                }
                let n = cbor_arg(r, cb & 0x1f)??;
                all.extend_from_slice(r.take(usize::try_from(n).ok()?)?);
            }
            if major == 3 {
                Json::Str(String::from_utf8(all).ok()?)
            } else {
                bytes_json(&all)
            }
        }
        (4, n) => {
            let mut v = Vec::new();
            match n {
                Some(n) => {
                    if n as usize > r.b.len() - r.p {
                        return None;
                    }
                    for _ in 0..n {
                        v.push(cbor_value(r, depth + 1)?);
                    }
                }
                None => loop {
                    if r.b.get(r.p) == Some(&0xff) {
                        r.p += 1;
                        break;
                    }
                    v.push(cbor_value(r, depth + 1)?);
                },
            }
            Json::Arr(v)
        }
        (5, n) => {
            let mut v = Vec::new();
            match n {
                Some(n) => {
                    if n as usize > r.b.len() - r.p {
                        return None;
                    }
                    for _ in 0..n {
                        let k = key_string(cbor_value(r, depth + 1)?);
                        v.push((k, cbor_value(r, depth + 1)?));
                    }
                }
                None => loop {
                    if r.b.get(r.p) == Some(&0xff) {
                        r.p += 1;
                        break;
                    }
                    let k = key_string(cbor_value(r, depth + 1)?);
                    v.push((k, cbor_value(r, depth + 1)?));
                },
            }
            Json::Obj(v)
        }
        (6, Some(tag)) => {
            let inner = cbor_value(r, depth + 1)?;
            match (tag, &inner) {
                (0, Json::Str(s)) => Json::Raw(format!("datetime(\"{s}\")")),
                (1, Json::Num(n)) => Json::Raw(format!("epoch({n})")),
                _ => Json::Obj(vec![(format!("tag({tag})"), inner)]),
            }
        }
        _ => return None,
    })
}

/// CBOR, when the payload is exactly one map (or an array of maps).
pub fn cbor(b: &[u8]) -> Option<Json> {
    let first = *b.first()?;
    if !(matches!(first >> 5, 4 | 5) || first == 0xd9) || b.len() < 3 {
        return None;
    }
    let mut r = Reader { b, p: 0, items: 0 };
    let j = cbor_value(&mut r, 0)?;
    (r.done() && has_text(&j)).then_some(j)
}

// ───────────────────────────── BSON ─────────────────────────────

fn cstring<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
    let rest = r.b.get(r.p..)?;
    let n = rest.iter().position(|&x| x == 0)?;
    let s = std::str::from_utf8(&rest[..n]).ok()?;
    r.p += n + 1;
    Some(s)
}

fn iso_date(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (y, mo, d) = civil(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!("{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", sod / 3600, sod % 3600 / 60, sod % 60, ms.rem_euclid(1000))
}

/// Days since 1970-01-01 → (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

fn bson_doc(r: &mut Reader, depth: usize, array: bool) -> Option<Json> {
    if depth > MAX_DEPTH {
        return None;
    }
    let start = r.p;
    let len = r.le(4)? as usize;
    let end = start.checked_add(len)?;
    if len < 5 || end > r.b.len() || r.b[end - 1] != 0 {
        return None;
    }
    let mut items = Vec::new();
    while r.p < end - 1 {
        r.count()?;
        let t = r.u8()?;
        let name = cstring(r)?.to_string();
        let v = match t {
            0x01 => float_json(f64::from_bits(r.le(8)?)),
            0x02 | 0x0d | 0x0e => {
                let n = r.le(4)? as usize;
                let s = r.take(n)?;
                if n == 0 || s[n - 1] != 0 {
                    return None;
                }
                Json::Str(std::str::from_utf8(&s[..n - 1]).ok()?.to_string())
            }
            0x03 => bson_doc(r, depth + 1, false)?,
            0x04 => bson_doc(r, depth + 1, true)?,
            0x05 => {
                let n = r.le(4)? as usize;
                let sub = r.u8()?;
                let data = r.take(n)?;
                if sub == 4 && n == 16 {
                    Json::Raw(format!("UUID(\"{}\")", crate::crypto::hex(data)))
                } else {
                    bytes_json(data)
                }
            }
            0x06 => Json::Raw("undefined".into()),
            0x07 => Json::Raw(format!("ObjectId(\"{}\")", crate::crypto::hex(r.take(12)?))),
            0x08 => match r.u8()? {
                0 => Json::Bool(false),
                1 => Json::Bool(true),
                _ => return None,
            },
            0x09 => Json::Raw(format!("ISODate(\"{}\")", iso_date(r.le(8)? as i64))),
            0x0a => Json::Null,
            0x0b => {
                let pat = cstring(r)?.to_string();
                let opts = cstring(r)?;
                Json::Raw(format!("/{pat}/{opts}"))
            }
            0x10 => Json::Num((r.le(4)? as u32 as i32).to_string()),
            0x11 => {
                let v = r.le(8)?;
                Json::Raw(format!("Timestamp({}, {})", v >> 32, v & 0xffff_ffff))
            }
            0x12 => Json::Num((r.le(8)? as i64).to_string()),
            0x13 => Json::Raw(format!("NumberDecimal(0x{})", crate::crypto::hex(r.take(16)?))),
            0x7f => Json::Raw("MaxKey".into()),
            0xff => Json::Raw("MinKey".into()),
            _ => return None,
        };
        items.push((name, v));
    }
    if r.p != end - 1 {
        return None;
    }
    r.p = end;
    Some(if array { Json::Arr(items.into_iter().map(|(_, v)| v).collect()) } else { Json::Obj(items) })
}

/// BSON, when the payload is exactly one document.
pub fn bson(b: &[u8]) -> Option<Json> {
    if b.len() < 5 || u32::from_le_bytes(b[..4].try_into().ok()?) as usize != b.len() {
        return None;
    }
    let mut r = Reader { b, p: 0, items: 0 };
    let j = bson_doc(&mut r, 0, false)?;
    r.done().then_some(j)
}

// ───────────────────────────── base64 ─────────────────────────────

/// Standard or URL-safe base64 (whitespace ignored, padding optional).
pub fn base64(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    let mut padding = false;
    for &c in b {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => {
                padding = true;
                continue;
            }
            b'\r' | b'\n' | b' ' => continue,
            _ => return None,
        };
        if padding {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_infl(_: &str, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    #[test]
    fn protobuf_message() {
        // field 1: varint 150, field 2: "testing", field 3: nested { field 1: 42, field 2: "hi" }
        let b = [0x08, 0x96, 0x01, 0x12, 0x07, b't', b'e', b's', b't', b'i', b'n', b'g', 0x1a, 0x06, 0x08, 0x2a, 0x12, 0x02, b'h', b'i'];
        let (name, j) = detect(&b, no_infl).unwrap();
        assert_eq!(name, "Protobuf");
        assert_eq!(j.preview(200), r#"{1: 150, 2: "testing", 3: {1: 42, 2: "hi"}}"#);
        assert!(protobuf(b"plain text here").is_none());
        assert!(protobuf(&[0x08, 0x01]).is_none());
    }

    #[test]
    fn msgpack_map() {
        // {"compact": true, "schema": 0}
        let b = [0x82, 0xa7, b'c', b'o', b'm', b'p', b'a', b'c', b't', 0xc3, 0xa6, b's', b'c', b'h', b'e', b'm', b'a', 0x00];
        let (name, j) = detect(&b, no_infl).unwrap();
        assert_eq!(name, "MessagePack");
        assert_eq!(j.preview(200), r#"{compact: true, schema: 0}"#);
    }

    #[test]
    fn cbor_examples() {
        // RFC 8949 appendix A: {"a": 1, "b": [2, 3]}
        let b = [0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0x02, 0x03];
        assert!(cbor(&b).is_none(), "single-letter keys are too weak a signal");
        // {"name": "x", "vals": [1.5, -2, null]} with a half float and indefinite array
        let b = [0xa2, 0x64, b'n', b'a', b'm', b'e', 0x61, b'x', 0x64, b'v', b'a', b'l', b's', 0x9f, 0xf9, 0x3e, 0x00, 0x21, 0xf6, 0xff];
        let (name, j) = detect(&b, no_infl).unwrap();
        assert_eq!(name, "CBOR");
        assert_eq!(j.preview(200), r#"{name: "x", vals: [1.5, -2, null]}"#);
    }

    #[test]
    fn bson_document() {
        // {"hello": "world", "n": int32 5, "when": date 0}
        let mut doc = Vec::new();
        doc.push(0x02);
        doc.extend_from_slice(b"hello\0");
        doc.extend_from_slice(&6u32.to_le_bytes());
        doc.extend_from_slice(b"world\0");
        doc.push(0x10);
        doc.extend_from_slice(b"n\0");
        doc.extend_from_slice(&5u32.to_le_bytes());
        doc.push(0x09);
        doc.extend_from_slice(b"when\0");
        doc.extend_from_slice(&1_767_225_600_123i64.to_le_bytes());
        doc.push(0);
        let mut b = ((doc.len() + 4) as u32).to_le_bytes().to_vec();
        b.extend_from_slice(&doc);
        let (name, j) = detect(&b, no_infl).unwrap();
        assert_eq!(name, "BSON");
        assert_eq!(j.preview(200), r#"{hello: "world", n: 5, when: ISODate("2026-01-01T00:00:00.123Z")}"#);
    }

    #[test]
    fn base64_json() {
        let (name, j) = detect(b"eyJ1c2VyIjoiamFuIiwiaWQiOjQyfQ==", no_infl).unwrap();
        assert_eq!(name, "base64");
        assert_eq!(j.preview(100), r#"{user: "jan", id: 42}"#);
        assert!(detect(&[0u8, 1, 2, 3, 4, 5, 6, 7], no_infl).is_none());
    }
}
