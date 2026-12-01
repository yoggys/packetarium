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
                if clean.is_empty() || !clean.len().is_multiple_of(2) {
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
        i += hay[i..=last_start].iter().position(|&x| x == a || x == b)?;
        let w = &hay[i..i + needle.len()];
        if if ignore_case { w.eq_ignore_ascii_case(needle) } else { w == needle } {
            return Some(i..i + needle.len());
        }
        i += 1;
    }
    None
}

/// Every match in `hay`, without overlaps, at most `limit`. Empty matches
/// (a regular expression can match nothing) are skipped.
pub fn all(hay: &[u8], pat: &Pattern, limit: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    while start <= hay.len() && out.len() < limit {
        let Some(r) = pat.find(&hay[start..]) else { break };
        let (s, e) = (start + r.start, start + r.end);
        if e > s {
            out.push(s..e);
            start = e;
        } else {
            start = s + 1;
        }
    }
    out
}

/// Split the first `len` bytes of chunk `chunk` into plain and matched pieces,
/// using `hits` (chunk index, range) in order, starting at `*next`; `*next`
/// moves past this chunk's hits. Each piece: (byte range, the hit it shows).
pub fn split_by_hits(len: usize, chunk: usize, hits: &[(usize, Range<usize>)], next: &mut usize) -> Vec<(Range<usize>, Option<usize>)> {
    while hits.get(*next).is_some_and(|h| h.0 < chunk) {
        *next += 1;
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < len {
        let (end, hit) = match hits.get(*next).filter(|h| h.0 == chunk && h.1.start < len) {
            Some((_, r)) if r.end <= pos => {
                *next += 1;
                continue;
            }
            Some((_, r)) if r.start > pos => (r.start, None),
            Some((_, r)) => {
                *next += 1;
                (r.end.min(len), Some(*next - 1))
            }
            None => (len, None),
        };
        out.push((pos..end, hit));
        pos = end;
    }
    // Matches past the shown part of this chunk.
    while hits.get(*next).is_some_and(|h| h.0 == chunk) {
        *next += 1;
    }
    out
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

/// Every match in a conversation, in order: (chunk index, range in the chunk), at most `limit`.
pub fn stream_hits(s: &Stream, pat: &Pattern, limit: usize) -> Vec<(usize, Range<usize>)> {
    let mut out = Vec::new();
    for (i, c) in s.chunks.iter().enumerate() {
        if out.len() >= limit {
            break;
        }
        let left = limit - out.len();
        out.extend(all(&c.data, pat, left).into_iter().map(|r| (i, r)));
    }
    out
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

    #[test]
    fn pieces_around_matches() {
        let hits = vec![(0, 2..4), (0, 6..8), (1, 0..1), (2, 5..9), (4, 0..2)];
        let mut next = 0;
        assert_eq!(
            split_by_hits(10, 0, &hits, &mut next),
            vec![(0..2, None), (2..4, Some(0)), (4..6, None), (6..8, Some(1)), (8..10, None)]
        );
        assert_eq!(next, 2);
        assert_eq!(split_by_hits(3, 1, &hits, &mut next), vec![(0..1, Some(2)), (1..3, None)]);
        // Only 7 bytes shown: the match is cut there.
        assert_eq!(split_by_hits(7, 2, &hits, &mut next), vec![(0..5, None), (5..7, Some(3))]);
        assert_eq!(next, 4);
        // A chunk without matches, and an empty one that skips its matches.
        assert_eq!(split_by_hits(4, 3, &hits, &mut next), vec![(0..4, None)]);
        assert!(split_by_hits(0, 4, &hits, &mut next).is_empty());
        assert_eq!(next, 5);
        // Starting late skips earlier chunks' matches.
        let mut next = 0;
        assert_eq!(split_by_hits(9, 2, &hits, &mut next), vec![(0..5, None), (5..9, Some(3))]);
        // A stray match that starts before the current position can't stall or panic.
        let odd = vec![(0, 0..3), (0, 1..2), (0, 4..5)];
        let mut next = 0;
        assert_eq!(split_by_hits(6, 0, &odd, &mut next), vec![(0..3, Some(0)), (3..4, None), (4..5, Some(2)), (5..6, None)]);
    }

    #[test]
    fn every_match() {
        let p = Pattern::new(Mode::Text, "aa", false).unwrap();
        // No overlaps: "aaaaa" holds two, not four.
        assert_eq!(all(b"aaaaa", &p, 100), vec![0..2, 2..4]);
        assert_eq!(all(b"xAAyaa", &p, 100), vec![1..3, 4..6]);
        assert_eq!(all(b"aaaaaa", &p, 2), vec![0..2, 2..4]);
        assert!(all(b"", &p, 100).is_empty());
        let p = Pattern::new(Mode::Hex, "00 ff", false).unwrap();
        assert_eq!(all(&[0, 0xff, 1, 0, 0xff], &p, 100), vec![0..2, 3..5]);
        // A pattern that can match nothing (like the regex x*) only reports real matches.
        let p = Pattern::Regex(Box::new(|h: &[u8]| {
            let s = h.iter().position(|&b| b == b'x').unwrap_or(0);
            let e = s + h[s..].iter().take_while(|&&b| b == b'x').count();
            Some(s..e)
        }));
        assert_eq!(all(b"axxbx", &p, 100), vec![1..3, 4..5]);
    }
}
