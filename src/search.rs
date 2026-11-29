//! "Find" across captured data: text, hex bytes, or a regular expression
//! (supplied by the caller as a matcher function, so this module has no
//! dependencies).

use std::ops::Range;

use crate::packet::ParsedPacket;
use crate::stream::Stream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Text,
    Hex,
    Regex,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Text => "Text",
            Mode::Hex => "Hex bytes",
            Mode::Regex => "Regex",
        }
    }
}

/// A regex matcher: first match range in the haystack.
pub type RegexFn = Box<dyn Fn(&[u8]) -> Option<Range<usize>>>;

pub enum Pattern {
    Text { needle: Vec<u8>, case_sensitive: bool },
    Bytes(Vec<u8>),
    Regex(RegexFn),
}

impl Pattern {
    /// Text or hex pattern (regex patterns are built by the caller).
    pub fn new(mode: Mode, text: &str, case_sensitive: bool) -> Result<Pattern, String> {
        match mode {
            Mode::Text => {
                if text.is_empty() {
                    return Err("type something to find".into());
                }
                Ok(Pattern::Text { needle: text.as_bytes().to_vec(), case_sensitive })
            }
            Mode::Hex => {
                let clean: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != '-').collect();
                let clean = clean.strip_prefix("0x").unwrap_or(&clean);
                if clean.is_empty() || clean.len() % 2 != 0 {
                    return Err("hex needs pairs of digits, e.g. 16 03 01".into());
                }
                let bytes: Option<Vec<u8>> = (0..clean.len()).step_by(2).map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok()).collect();
                bytes.map(Pattern::Bytes).ok_or_else(|| format!("'{text}' isn't hex"))
            }
            Mode::Regex => Err("regex patterns are compiled by the app".into()),
        }
    }

    pub fn find(&self, hay: &[u8]) -> Option<Range<usize>> {
        match self {
            Pattern::Text { needle, case_sensitive } => find(hay, needle, !case_sensitive),
            Pattern::Bytes(b) => find(hay, b, false),
            Pattern::Regex(f) => f(hay),
        }
    }
}

fn find(hay: &[u8], needle: &[u8], ignore_case: bool) -> Option<Range<usize>> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let (a, b) = if ignore_case { (first.to_ascii_lowercase(), first.to_ascii_uppercase()) } else { (first, first) };
    let last_start = hay.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        // Jump to the next possible first byte.
        match hay[i..=last_start].iter().position(|&x| x == a || x == b) {
            Some(off) => i += off,
            None => return None,
        }
        let w = &hay[i..i + needle.len()];
        if if ignore_case { w.eq_ignore_ascii_case(needle) } else { w == needle } {
            return Some(i..i + needle.len());
        }
        i += 1;
    }
    None
}

/// Where a match was found in a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketHit {
    /// Byte range within the whole frame.
    Bytes(Range<usize>),
    /// In the Info column text.
    Info,
}

/// Search one packet: its bytes first, then its Info text and program name.
pub fn packet(p: &ParsedPacket, pat: &Pattern) -> Option<PacketHit> {
    if let Some(r) = pat.find(&p.data) {
        return Some(PacketHit::Bytes(r));
    }
    if pat.find(p.info.as_bytes()).is_some() || p.process.as_ref().is_some_and(|n| pat.find(n.as_bytes()).is_some()) {
        return Some(PacketHit::Info);
    }
    None
}

/// Search a conversation's reassembled data: (chunk index, range in the chunk).
pub fn stream(s: &Stream, pat: &Pattern) -> Option<(usize, Range<usize>)> {
    s.chunks.iter().enumerate().find_map(|(i, c)| pat.find(&c.data).map(|r| (i, r)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_hex() {
        let p = Pattern::new(Mode::Text, "LOGIN", false).unwrap();
        assert_eq!(p.find(b"POST /login HTTP"), Some(6..11));
        let p = Pattern::new(Mode::Text, "LOGIN", true).unwrap();
        assert_eq!(p.find(b"POST /login HTTP"), None);
        let p = Pattern::new(Mode::Hex, "16 03:01", false).unwrap();
        assert_eq!(p.find(&[0, 0x16, 0x03, 0x01, 9]), Some(1..4));
        assert!(Pattern::new(Mode::Hex, "abc", false).is_err());
        assert!(Pattern::new(Mode::Hex, "zz", false).is_err());
        let p = Pattern::Regex(Box::new(|h: &[u8]| h.iter().position(|b| b.is_ascii_digit()).map(|i| i..i + 1)));
        assert_eq!(p.find(b"ab7"), Some(2..3));
        assert_eq!(find(b"aaab", b"ab", false), Some(2..4));
        assert_eq!(find(b"xAb", b"ab", true), Some(1..3));
    }
}
