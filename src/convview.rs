//! The rows of a conversation's Conversation and Hex tabs, worked out without
//! drawing anything, so the views lay out only the rows on screen and a
//! conversation of any size scrolls smoothly. A Find match maps straight to
//! its row.
//!
//! Conversation: every chunk becomes a header row and its text, cut at line
//! breaks and wrapped at a fixed number of columns (the font is monospaced).
//! When the conversation grows, only the new data is read.
//!
//! Hex: a header row per chunk, then one row per 16 bytes, found by
//! arithmetic instead of being listed.

use std::ops::Range;

/// What a row shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// "[… N not captured …]" before a chunk.
    Gap,
    /// The chunk's header: direction, time and size.
    Header,
    /// Part of the chunk's data.
    Text,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub chunk: usize,
    pub kind: Kind,
    /// For text: the bytes of the chunk it shows (without the line break).
    pub range: Range<usize>,
}

/// The rows of one conversation for one width and display mode.
pub struct Rows {
    pub rows: Vec<Row>,
    cols: usize,
    compact: bool,
    /// Per chunk read so far: (length, has a gap before it).
    seen: Vec<(usize, bool)>,
    /// The last chunk's last line, which more data may extend: its first row
    /// and where it starts in the chunk.
    open: (usize, usize),
}

/// One character's worth of bytes as the text view shows it.
enum Unit {
    /// A character drawn as itself (or a tab).
    Text,
    /// A control character or a byte that isn't UTF-8: drawn as "·", or
    /// in compact mode, with its neighbours, as "‹N bytes›".
    Binary,
    /// A carriage return, which isn't drawn.
    Nothing,
}

/// The unit at the start of `b` (not a line break) and its length in bytes,
/// read the way `decode::text_view` and `decode::text_segments` read it.
fn unit(b: &[u8]) -> (Unit, usize) {
    let x = b[0];
    if x < 0x80 {
        return match x {
            b'\r' => (Unit::Nothing, 1),
            b'\t' => (Unit::Text, 1),
            0..=0x1f | 0x7f => (Unit::Binary, 1),
            _ => (Unit::Text, 1),
        };
    }
    let len = match x {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return (Unit::Binary, 1),
    };
    match b.get(..len).and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| s.chars().next()) {
        Some(c) if c.is_control() => (Unit::Binary, len),
        Some(_) => (Unit::Text, len),
        None => (Unit::Binary, 1),
    }
}

/// Columns a run of `n` binary units takes in compact mode (see `decode::text_segments`).
fn run_width(n: usize) -> usize {
    if n >= 4 {
        n.to_string().len() + 8
    } else {
        n
    }
}

impl Rows {
    /// Rows wrapped at `cols` columns; `compact` collapses runs of binary
    /// bytes the way the Conversation tab's compact mode draws them.
    pub fn new(cols: usize, compact: bool) -> Rows {
        Rows { rows: Vec::new(), cols: cols.max(1), compact, seen: Vec::new(), open: (0, 0) }
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn compact(&self) -> bool {
        self.compact
    }

    /// Bring the rows up to date with the conversation's `count` chunks;
    /// `chunk(i)` gives chunk `i`: (bytes missing before it, data). Chunks only
    /// ever grow at the end, so only the last one read before and the new ones
    /// are looked at (if that one shrank or changed its gap, the rows are
    /// worked out again from the start). Data cut from the start of a
    /// conversation needs new rows: the caller tells that apart.
    pub fn update<'a>(&mut self, count: usize, chunk: impl Fn(usize) -> (u64, &'a [u8])) {
        let n = self.seen.len();
        if let Some(last) = n.checked_sub(1) {
            let (len, gap) = self.seen[last];
            let (g, data) = if count > last { chunk(last) } else { (0, &[][..]) };
            if count < n || gap != (g > 0) || data.len() < len {
                *self = Rows::new(self.cols, self.compact);
                return self.update(count, chunk);
            }
            if data.len() != len {
                let (first_row, start) = self.open;
                self.rows.truncate(first_row);
                self.text(last, data, start);
                self.seen[last].0 = data.len();
            }
        }
        for i in n..count {
            let (gap, data) = chunk(i);
            if gap > 0 {
                self.rows.push(Row { chunk: i, kind: Kind::Gap, range: 0..0 });
            }
            self.rows.push(Row { chunk: i, kind: Kind::Header, range: 0..0 });
            self.text(i, data, 0);
            self.seen.push((data.len(), gap > 0));
        }
    }

    /// Rows for chunk `chunk`'s data from `from` (the start of a line) to its end.
    fn text(&mut self, chunk: usize, data: &[u8], from: usize) {
        let (cols, compact) = (self.cols, self.compact);
        let push = |rows: &mut Vec<Row>, range: Range<usize>| rows.push(Row { chunk, kind: Kind::Text, range });
        let mut line_start = (self.rows.len(), from);
        let (mut row_start, mut col) = (from, 0usize);
        // Compact mode: binary units waiting to be drawn as one "‹N bytes›", and where they start.
        let (mut run, mut run_start) = (0usize, from);
        let mut i = from;
        let printable = |b: &u8| (0x20..0x7f).contains(b);
        loop {
            // Plain ASCII text (most of it, usually): wrap a whole stretch at once.
            if run == 0 && data.get(i).is_some_and(printable) {
                let mut left = data[i..].iter().position(|b| !printable(b)).unwrap_or(data.len() - i);
                while left > 0 {
                    if col >= cols {
                        push(&mut self.rows, row_start..i);
                        (row_start, col) = (i, 0);
                    }
                    let take = (cols - col).min(left);
                    (col, i, left) = (col + take, i + take, left - take);
                }
                continue;
            }
            let at_end = i >= data.len();
            let newline = !at_end && data[i] == b'\n';
            let (kind, len) = if at_end || newline { (Unit::Text, 1) } else { unit(&data[i..]) };
            let ends_run = at_end || newline || matches!(kind, Unit::Text);
            if run > 0 && ends_run {
                let w = run_width(run);
                if col > 0 && col + w > cols {
                    push(&mut self.rows, row_start..run_start);
                    (row_start, col) = (run_start, 0);
                }
                col += w;
                run = 0;
            }
            if at_end {
                push(&mut self.rows, row_start..data.len());
                break;
            }
            if newline {
                push(&mut self.rows, row_start..i);
                i += 1;
                (row_start, col) = (i, 0);
                line_start = (self.rows.len(), i);
                continue;
            }
            match kind {
                Unit::Nothing => {}
                Unit::Binary if compact => {
                    if run == 0 {
                        run_start = i;
                    }
                    run += 1;
                }
                _ => {
                    if col + 1 > cols {
                        push(&mut self.rows, row_start..i);
                        (row_start, col) = (i, 0);
                    }
                    col += 1;
                }
            }
            i += len;
        }
        self.open = line_start;
    }

    /// The row that shows byte `at` of chunk `chunk`.
    pub fn row_of(&self, chunk: usize, at: usize) -> Option<usize> {
        let i = self.rows.partition_point(|r| (r.chunk, r.kind, r.range.start) <= (chunk, Kind::Text, at)).checked_sub(1)?;
        let r = &self.rows[i];
        (r.chunk == chunk && r.kind == Kind::Text).then_some(i)
    }
}

/// The Find matches (chunk, byte range, in order) that fall in `row`, cut to
/// it: (range within the chunk, index of the match).
pub fn row_hits(row: &Row, hits: &[(usize, Range<usize>)]) -> Vec<(Range<usize>, usize)> {
    let first = hits.partition_point(|(c, r)| (*c, r.end) <= (row.chunk, row.range.start));
    hits[first..]
        .iter()
        .enumerate()
        .take_while(|(_, (c, r))| *c == row.chunk && r.start < row.range.end)
        .map(|(k, (_, r))| (r.start.max(row.range.start)..r.end.min(row.range.end), first + k))
        .filter(|(r, _)| !r.is_empty())
        .collect()
}

/// One row of the Hex tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HexRow {
    Header {
        chunk: usize,
    },
    /// 16 bytes (fewer at a chunk's end) from `off` in the chunk.
    Bytes {
        chunk: usize,
        off: usize,
    },
}

/// Where each chunk's rows start in the Hex tab, and where its bytes are.
#[derive(Default)]
pub struct HexIndex {
    /// Per chunk: its header row.
    first_row: Vec<usize>,
    rows: usize,
    /// Per chunk: where its bytes start in the whole conversation, and within its direction.
    pub base: Vec<usize>,
    pub dir_off: Vec<usize>,
    /// Per chunk: (sent by the client, length) when last read.
    chunks: Vec<(bool, usize)>,
    /// Bytes in all chunks, and per direction (client, server).
    end: usize,
    dir_end: [usize; 2],
}

impl HexIndex {
    /// From each chunk's (sent by the client, length).
    #[cfg(test)]
    pub fn new(chunks: impl Iterator<Item = (bool, usize)>) -> HexIndex {
        let chunks: Vec<(bool, usize)> = chunks.collect();
        let mut ix = HexIndex::default();
        ix.update(chunks.len(), |i| chunks[i]);
        ix
    }

    /// Bring the index up to date with `count` chunks; `chunk(i)` gives chunk
    /// `i`: (sent by the client, length). Like the conversation's rows, only
    /// the last chunk can grow, so only it and the new ones are read.
    pub fn update(&mut self, count: usize, chunk: impl Fn(usize) -> (bool, usize)) {
        if count < self.chunks.len() {
            *self = HexIndex::default();
        }
        // The last chunk may have grown: take it off and add it again.
        if let Some((from_client, len)) = self.chunks.pop() {
            self.rows = self.first_row.pop().unwrap_or(0);
            self.base.pop();
            self.dir_off.pop();
            self.end -= len;
            self.dir_end[usize::from(!from_client)] -= len;
        }
        for i in self.chunks.len()..count {
            let (from_client, len) = chunk(i);
            let d = usize::from(!from_client);
            self.first_row.push(self.rows);
            self.rows += 1 + len.div_ceil(16);
            self.base.push(self.end);
            self.dir_off.push(self.dir_end[d]);
            self.end += len;
            self.dir_end[d] += len;
            self.chunks.push((from_client, len));
        }
    }

    /// How many rows there are.
    pub fn count(&self) -> usize {
        self.rows
    }

    /// What row `r` shows.
    pub fn row(&self, r: usize) -> HexRow {
        let chunk = self.first_row.partition_point(|&f| f <= r).saturating_sub(1);
        match r - self.first_row.get(chunk).copied().unwrap_or(0) {
            0 => HexRow::Header { chunk },
            k => HexRow::Bytes { chunk, off: (k - 1) * 16 },
        }
    }

    /// The row with byte `off` of chunk `chunk`.
    pub fn row_of(&self, chunk: usize, off: usize) -> Option<usize> {
        let first = *self.first_row.get(chunk)?;
        let row = first + 1 + off / 16;
        (row < self.first_row.get(chunk + 1).copied().unwrap_or(self.rows)).then_some(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode;

    /// The rows as text, the way the view draws them.
    fn draw(rows: &Rows, chunks: &[(u64, &[u8])]) -> Vec<String> {
        rows.rows
            .iter()
            .map(|r| match r.kind {
                Kind::Gap => "[gap]".to_string(),
                Kind::Header => format!("[chunk {}]", r.chunk),
                Kind::Text => {
                    let d = &chunks[r.chunk].1[r.range.clone()];
                    if rows.compact {
                        decode::text_segments(d, 4).into_iter().map(|s| s.1).collect()
                    } else {
                        decode::text_view(d)
                    }
                }
            })
            .collect()
    }

    fn build(cols: usize, compact: bool, chunks: &[(u64, &[u8])]) -> Rows {
        let mut r = Rows::new(cols, compact);
        update(&mut r, chunks);
        r
    }

    fn update(r: &mut Rows, chunks: &[(u64, &[u8])]) {
        r.update(chunks.len(), |i| chunks[i]);
    }

    #[test]
    fn lines_headers_and_wrapping() {
        let chunks: [(u64, &[u8]); 2] = [(0, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), (5, b"0123456789abcdef")];
        let r = build(10, false, &chunks);
        assert_eq!(draw(&r, &chunks), ["[chunk 0]", "GET / HTTP", "/1.1", "Host: a", "", "", "[gap]", "[chunk 1]", "0123456789", "abcdef"]);
        // Each row is at most 10 columns; the text is all there, in order.
        let all = build(1000, false, &chunks);
        assert_eq!(draw(&all, &chunks)[1..5], ["GET / HTTP/1.1", "Host: a", "", ""]);
    }

    #[test]
    fn utf8_control_and_compact_runs() {
        let data = "zażółć\u{1}\u{2}\u{3}\u{4}\u{5}ok\u{7}\u{7}".as_bytes();
        let mut bad = data.to_vec();
        bad.extend_from_slice(&[0xe2, 0x82, b'x', 0xff]);
        let chunks: [(u64, &[u8]); 1] = [(0, &bad)];
        // Plain: one column per character, "·" for each control or broken byte.
        let r = build(8, false, &chunks);
        assert_eq!(draw(&r, &chunks), ["[chunk 0]", "zażółć··", "···ok···", "·x·"]);
        // Compact: runs of 4+ are one "‹N bytes›" (9 columns here), kept whole on a row of their own when they don't fit.
        let r = build(8, true, &chunks);
        assert_eq!(draw(&r, &chunks), ["[chunk 0]", "zażółć", "‹5 bytes›", "ok", "‹4 bytes›", "x·"]);
    }

    #[test]
    fn growing_data_gives_the_same_rows() {
        let text: Vec<u8> = (0..4000u32)
            .flat_map(|i| match i % 37 {
                0 => b"\n".to_vec(),
                5 => vec![1, 2, 3, 4, 5, 6],
                9 => "é".as_bytes().to_vec(),
                13 => vec![0xe2, 0x82],
                17 => b"\r\n".to_vec(),
                _ => vec![b'a' + (i % 26) as u8],
            })
            .collect();
        for compact in [false, true] {
            for cols in [1, 7, 80] {
                let whole: [(u64, &[u8]); 3] = [(0, &text[..1500]), (0, &text[1500..3100]), (9, &text[3100..])];
                let expect = build(cols, compact, &whole);
                // The same data arriving a few bytes at a time, the last chunk growing.
                let mut r = Rows::new(cols, compact);
                let bounds = [0, 1500, 3100, text.len()];
                for end in (1..=text.len()).step_by(13).chain([text.len()]) {
                    let mut chunks: Vec<(u64, &[u8])> = Vec::new();
                    for k in 0..3 {
                        if end > bounds[k] {
                            chunks.push((if k == 2 { 9 } else { 0 }, &text[bounds[k]..end.min(bounds[k + 1])]));
                        }
                    }
                    update(&mut r, &chunks);
                }
                assert_eq!(r.rows, expect.rows, "cols {cols} compact {compact}");
                // Every byte is on exactly one row, except the line breaks between rows.
                for (k, &(_, d)) in whole.iter().enumerate() {
                    let mut at = 0;
                    for row in r.rows.iter().filter(|x| x.chunk == k && x.kind == Kind::Text) {
                        if row.range.start != at {
                            assert_eq!((row.range.start, d[at]), (at + 1, b'\n'));
                        }
                        at = row.range.end;
                    }
                    assert_eq!(at, d.len());
                }
            }
        }
    }

    #[test]
    fn hex_rows() {
        let ix = HexIndex::new([(true, 20), (false, 16), (true, 1)].into_iter());
        // [h0] 0 16 [h1] 0 [h2] 0
        assert_eq!(ix.count(), 7);
        let rows: Vec<HexRow> = (0..ix.count()).map(|r| ix.row(r)).collect();
        assert_eq!(
            rows,
            [
                HexRow::Header { chunk: 0 },
                HexRow::Bytes { chunk: 0, off: 0 },
                HexRow::Bytes { chunk: 0, off: 16 },
                HexRow::Header { chunk: 1 },
                HexRow::Bytes { chunk: 1, off: 0 },
                HexRow::Header { chunk: 2 },
                HexRow::Bytes { chunk: 2, off: 0 },
            ]
        );
        assert_eq!((ix.base.as_slice(), ix.dir_off.as_slice()), (&[0, 20, 36][..], &[0, 0, 20][..]));
        assert_eq!(ix.row_of(0, 17), Some(2));
        assert_eq!(ix.row_of(1, 15), Some(4));
        assert_eq!(ix.row_of(1, 16), None);
        assert_eq!(ix.row_of(2, 0), Some(6));
        assert_eq!(ix.row_of(3, 0), None);
        assert_eq!(HexIndex::new(std::iter::empty()).count(), 0);
        // Growing a byte at a time, a new chunk now and then, gives the same index.
        let sizes = [(true, 37), (false, 16), (false, 5), (true, 64)];
        let mut grown = HexIndex::default();
        let mut now: Vec<(bool, usize)> = Vec::new();
        for &(fc, len) in &sizes {
            now.push((fc, 0));
            for l in 1..=len {
                *now.last_mut().unwrap() = (fc, l);
                grown.update(now.len(), |i| now[i]);
            }
        }
        let whole = HexIndex::new(sizes.into_iter());
        assert_eq!((grown.count(), &grown.base, &grown.dir_off), (whole.count(), &whole.base, &whole.dir_off));
        assert!((0..whole.count()).all(|r| grown.row(r) == whole.row(r)));
    }

    #[test]
    fn rows_of_matches() {
        let chunks: [(u64, &[u8]); 2] = [(0, b"abc\ndefghij"), (0, b"xyz")];
        let r = build(4, false, &chunks);
        // [chunk 0] "abc" "defg" "hij" [chunk 1] "xyz"
        assert_eq!(r.row_of(0, 0), Some(1));
        assert_eq!(r.row_of(0, 3), Some(1));
        assert_eq!(r.row_of(0, 4), Some(2));
        assert_eq!(r.row_of(0, 8), Some(3));
        assert_eq!(r.row_of(1, 2), Some(5));
        assert_eq!(r.row_of(2, 0), None);
        let hits = vec![(0, 1..2), (0, 6..9), (1, 0..1)];
        assert_eq!(row_hits(&r.rows[1], &hits), [(1..2, 0)]);
        assert_eq!(row_hits(&r.rows[2], &hits), [(6..8, 1)]);
        assert_eq!(row_hits(&r.rows[3], &hits), [(8..9, 1)]);
        assert_eq!(row_hits(&r.rows[5], &hits), [(0..1, 2)]);
        assert!(row_hits(&r.rows[4], &hits).is_empty());
        // Fewer chunks, or a last chunk that shrank, starts over.
        let mut r = r;
        update(&mut r, &[(0, b"abc")]);
        assert_eq!(r.rows.len(), 2);
        update(&mut r, &[(0, b"ab")]);
        assert_eq!(r.rows, build(4, false, &[(0, b"ab")]).rows);
    }
}
