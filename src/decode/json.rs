//! Minimal JSON parser plus a scanner that finds JSON documents embedded in
//! arbitrary (binary) data, e.g. game/app protocols that carry JSON strings.

use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// Kept as text so big integers / exact decimals survive.
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
    /// MongoDB shell-style constructor, e.g. `ISODate("2026-01-01T00:00:00Z")`.
    Raw(String),
}

impl Json {
    /// Short single-line rendering, at most ~`max` chars.
    pub fn preview(&self, max: usize) -> String {
        let mut s = String::new();
        self.preview_into(&mut s, max);
        if s.len() > max {
            let mut cut = max;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            s.truncate(cut);
            s.push('…');
        }
        s
    }

    fn preview_into(&self, s: &mut String, max: usize) {
        if s.len() > max {
            return;
        }
        match self {
            Json::Null => s.push_str("null"),
            Json::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) | Json::Raw(n) => s.push_str(n),
            Json::Str(v) => {
                s.push('"');
                // Only what can still be shown; strings can be megabytes long.
                let room = max.saturating_sub(s.len()) + 1;
                let mut cut = room.min(v.len());
                while !v.is_char_boundary(cut) {
                    cut -= 1;
                }
                s.push_str(&v[..cut]);
                s.push('"');
            }
            Json::Arr(a) => {
                s.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        s.push_str(", ");
                    }
                    if s.len() > max {
                        break;
                    }
                    v.preview_into(s, max);
                }
                s.push(']');
            }
            Json::Obj(o) => {
                s.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        s.push_str(", ");
                    }
                    if s.len() > max {
                        break;
                    }
                    let _ = write!(s, "{k}: ");
                    v.preview_into(s, max);
                }
                s.push('}');
            }
        }
    }

    /// Pretty-printed JSON text.
    pub fn pretty(&self) -> String {
        let mut s = String::new();
        self.pretty_into(&mut s, 0);
        s
    }

    fn pretty_into(&self, s: &mut String, ind: usize) {
        fn nl(s: &mut String, n: usize) {
            s.push('\n');
            for _ in 0..n {
                s.push_str("  ");
            }
        }
        match self {
            Json::Str(v) => write_str(s, v),
            Json::Arr(a) if a.is_empty() => s.push_str("[]"),
            Json::Obj(o) if o.is_empty() => s.push_str("{}"),
            Json::Arr(a) => {
                s.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    nl(s, ind + 1);
                    v.pretty_into(s, ind + 1);
                }
                nl(s, ind);
                s.push(']');
            }
            Json::Obj(o) => {
                s.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    nl(s, ind + 1);
                    write_str(s, k);
                    s.push_str(": ");
                    v.pretty_into(s, ind + 1);
                }
                nl(s, ind);
                s.push('}');
            }
            other => other.preview_into(s, usize::MAX),
        }
    }
}

fn write_str(s: &mut String, v: &str) {
    s.push('"');
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.ws();
        let c = *self.b.get(self.i)?;
        match c {
            b'{' => {
                self.depth += 1;
                if self.depth > 512 {
                    return None;
                }
                self.i += 1;
                let mut o = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    self.depth -= 1;
                    return Some(Json::Obj(o));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return None;
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let v = self.value()?;
                    o.push((k, v));
                    self.ws();
                    match self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            self.depth -= 1;
                            return Some(Json::Obj(o));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.depth += 1;
                if self.depth > 512 {
                    return None;
                }
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    self.depth -= 1;
                    return Some(Json::Arr(a));
                }
                loop {
                    a.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            self.depth -= 1;
                            return Some(Json::Arr(a));
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(Json::Str),
            b't' => self.lit(b"true", Json::Bool(true)),
            b'f' => self.lit(b"false", Json::Bool(false)),
            b'n' => self.lit(b"null", Json::Null),
            b'-' | b'0'..=b'9' => {
                let st = self.i;
                self.i += 1;
                while self.i < self.b.len() && matches!(self.b[self.i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.b[st..self.i]).ok()?;
                if t == "-" {
                    return None;
                }
                Some(Json::Num(t.to_string()))
            }
            // Extended JSON as printed by MongoDB tools: ISODate("..."), ObjectId("..."), NumberLong(5)
            b'A'..=b'Z' => {
                let st = self.i;
                while self.i < self.b.len() && self.b[self.i].is_ascii_alphanumeric() {
                    self.i += 1;
                }
                let name = std::str::from_utf8(&self.b[st..self.i]).ok()?.to_string();
                self.ws();
                if self.b.get(self.i) != Some(&b'(') {
                    return None;
                }
                self.i += 1;
                self.ws();
                let mut args = Vec::new();
                if self.b.get(self.i) != Some(&b')') {
                    loop {
                        args.push(self.value()?.preview(usize::MAX));
                        self.ws();
                        match self.b.get(self.i)? {
                            b',' => self.i += 1,
                            b')' => break,
                            _ => return None,
                        }
                    }
                }
                self.i += 1;
                Some(Json::Raw(format!("{name}({})", args.join(", "))))
            }
            _ => None,
        }
    }

    fn lit(&mut self, word: &[u8], v: Json) -> Option<Json> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Some(v)
        } else {
            None
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = self.b.get(self.i..self.i + 4)?;
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
    }

    fn string(&mut self) -> Option<String> {
        self.i += 1; // opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).ok().or_else(|| None),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xd800..0xdc00).contains(&cp) && self.b.get(self.i..self.i + 2) == Some(b"\\u") {
                                self.i += 2;
                                let lo = self.hex4()?;
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo.wrapping_sub(0xdc00) & 0x3ff);
                            }
                            let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    }
                }
                c if c < 0x20 => return None,
                c => out.push(c),
            }
        }
    }
}

/// Parse a complete JSON document (surrounding whitespace allowed).
pub fn parse(b: &[u8]) -> Option<Json> {
    let mut p = P { b, i: 0, depth: 0 };
    let v = p.value()?;
    p.ws();
    if p.i == b.len() {
        Some(v)
    } else {
        None
    }
}

/// Find the end of a balanced `{…}` / `[…]` starting at `b[0]` (string-aware,
/// no full validation). Returns the length.
fn balanced_len(b: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, &c) in b.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            } else if c < 0x20 && c != b'\t' {
                return None;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            b' ' | b'\n' | b'\r' | b'\t' | b',' | b':' | b'-' | b'+' | b'.' => {}
            c if c.is_ascii_alphanumeric() || c == b'(' || c == b')' => {}
            _ => return None,
        }
    }
    None
}

/// Locations of JSON objects/arrays embedded in `b` (outermost only, validated).
/// Tiny matches like `[1]` are skipped as likely noise.
pub fn find_embedded(b: &[u8], min_len: usize, max_docs: usize) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < max_docs {
        let c = b[i];
        if c == b'{' || c == b'[' {
            if let Some(n) = balanced_len(&b[i..]) {
                let doc = &b[i..i + n];
                let plausible = n >= min_len
                    && (c == b'['
                        || doc
                            .get(1..)
                            .map_or(false, |r| r.iter().find(|x| !x.is_ascii_whitespace()) == Some(&b'"') || r.first() == Some(&b'}')));
                if plausible && parse(doc).is_some() {
                    out.push(i..i + n);
                    i += n;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_pretty() {
        let v = parse(b" {\"a\":[1,2.5e3,-4],\"b\":{\"c\":null,\"d\":true},\"s\":\"x\\\"\\u00e9\\ud83d\\ude00\"} ").unwrap();
        match &v {
            Json::Obj(o) => {
                assert_eq!(o.len(), 3);
                assert_eq!(o[2].1, Json::Str("x\"é😀".into()));
            }
            _ => panic!(),
        }
        assert!(v.pretty().contains("\"d\": true"));
        assert!(parse(b"{\"a\":1,}").is_none());
        assert!(parse(b"[1 2]").is_none());
        assert_eq!(v.preview(12).chars().count(), 13);
    }

    #[test]
    fn mongo_style() {
        let v = parse(br#"{ "MatchWins" : 48, "Last" : ISODate("0001-01-01T00:00:00Z"), "Id" : ObjectId("5f1a") }"#).unwrap();
        assert_eq!(v.preview(200), "{MatchWins: 48, Last: ISODate(\"0001-01-01T00:00:00Z\"), Id: ObjectId(\"5f1a\")}");
    }

    #[test]
    fn embedded() {
        let mut d = vec![0u8, 1, 2, 0x21, 0x2d, b'{'];
        d.extend_from_slice(br#"{"Village":1,"Nodes":[{"Slot":0}],"Msg":"a{b}"}"#);
        d.extend_from_slice(&[0, 0, b'[', b'1', b']', 9]);
        d.extend_from_slice(br#"[{"x":1},{"y":"z"}]"#);
        let found = find_embedded(&d, 8, 100);
        assert_eq!(found.len(), 2, "{:?}", found);
        assert!(d[found[0].clone()].starts_with(b"{\"Village\""));
        assert!(d[found[1].clone()].starts_with(b"[{\"x\""));
    }
}
