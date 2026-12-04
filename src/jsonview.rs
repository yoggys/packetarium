//! JSON tree and long-text views that stay fast on huge inputs.
//!
//! The JSON document is flattened once into a list of rows (pre-order, each
//! node knowing where its subtree ends), so expanding / collapsing is just
//! skipping ranges, and each frame only lays out the rows that are on screen.

use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use eframe::egui::{self, pos2, text::LayoutJob, vec2, Color32, CornerRadius, FontId, Rect, Sense, Shape, Stroke, TextFormat};

use crate::decode::json::Json;
use crate::search::{self, Pattern};
use crate::theme;

/// Text to highlight in a view: the search pattern, and a number that changes
/// whenever the search does (the view then brings the first match into view).
#[derive(Clone, Copy)]
pub struct Highlight<'a> {
    pub pattern: &'a Pattern,
    pub stamp: u64,
}

/// At most this many matches are highlighted on one line, and in one text.
const MARKS_PER_LINE: usize = 64;
const MARKS_PER_TEXT: usize = 10_000;

/// `text` added to `job`, with (at most `limit` of) the matches of `hl` on a highlight.
fn append_marked(job: &mut LayoutJob, text: &str, format: TextFormat, hl: Option<Highlight>, limit: usize) {
    let mut at = 0;
    if let Some(h) = hl {
        for r in search::all(text.as_bytes(), h.pattern, limit) {
            // A byte pattern can end inside a character: skip those.
            if r.start < at || !text.is_char_boundary(r.start) || !text.is_char_boundary(r.end) {
                continue;
            }
            job.append(&text[at..r.start], 0.0, format.clone());
            let mut marked = format.clone();
            marked.background = theme::WARN;
            marked.color = theme::BG;
            job.append(&text[r.clone()], 0.0, marked);
            at = r.end;
        }
    }
    job.append(&text[at..], 0.0, format);
}

/// Arrays longer than this are shown in groups of `GROUP` items.
const GROUP: usize = 100;
/// Longest value shown on a row (the full value is in the tooltip / Copy).
const LEAF_CHARS: usize = 300;
const PREVIEW_CHARS: usize = 90;
const INDENT: f32 = 16.0;
const NONE: u32 = u32::MAX;
/// How many flattened trees stay cached (the rest are rebuilt when reopened).
const KEEP_TREES: usize = 24;
/// Text longer than this is shown with the fast line view instead of a text box.
pub const BIG_TEXT: usize = 24 * 1024;
/// Long lines are cut into pieces of this many bytes in the line view.
const LINE_PIECE: usize = 2000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Obj(u32),
    Arr(u32),
    /// A run of array items `[first … last]`.
    Group(u32, u32),
    Leaf,
}

struct Node {
    depth: u16,
    /// The JSON container this node belongs to (groups are skipped), or NONE.
    parent: u32,
    /// Index among the parent's children.
    pos: u32,
    /// One past the last node of this subtree.
    end: u32,
    kind: Kind,
    key: Option<Box<str>>,
    /// Leaf value, or collapsed preview for containers.
    text: Box<str>,
    color: Color32,
    truncated: bool,
}

struct Tree {
    fingerprint: u64,
    nodes: Vec<Node>,
    open: Vec<bool>,
    visible: Vec<u32>,
    dirty: bool,
    /// The `Highlight::stamp` whose matches were last opened up, and the node to scroll to then.
    revealed: u64,
    scroll_to: Option<u32>,
}

#[derive(Clone, Copy)]
enum Action {
    CopyValue,
    CopyKey,
    ExpandAll,
    CollapseAll,
}

fn fingerprint(v: &Json) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (v as *const Json as usize).hash(&mut h);
    match v {
        Json::Obj(o) => (1u8, o.len()).hash(&mut h),
        Json::Arr(a) => (2u8, a.len()).hash(&mut h),
        other => (3u8, other.preview(40)).hash(&mut h),
    }
    h.finish()
}

/// Single-line, length-limited rendering of a string; true when shortened.
fn one_line(s: &str, max: usize) -> (String, bool) {
    let mut out = String::with_capacity(s.len().min(max + 8));
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            return (out, true);
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('·'),
            c => out.push(c),
        }
    }
    (out, false)
}

impl Tree {
    fn new(v: &Json, fingerprint: u64) -> Self {
        let mut t =
            Tree { fingerprint, nodes: Vec::new(), open: Vec::new(), visible: Vec::new(), dirty: true, revealed: 0, scroll_to: None };
        t.add(v, None, 0, NONE, 0);
        t
    }

    fn push(&mut self, node: Node, open: bool) -> u32 {
        self.nodes.push(node);
        self.open.push(open);
        (self.nodes.len() - 1) as u32
    }

    fn add(&mut self, v: &Json, key: Option<String>, depth: u16, parent: u32, pos: u32) {
        let key = key.map(String::into_boxed_str);
        let container = |kind, text: String| Node {
            depth,
            parent,
            pos,
            end: 0,
            kind,
            key: key.clone(),
            text: one_line(&text, PREVIEW_CHARS + 10).0.into_boxed_str(),
            color: theme::WEAK,
            truncated: false,
        };
        let idx = match v {
            Json::Obj(o) => {
                let open = depth == 0 || (depth < 3 && o.len() <= 8);
                let idx = self.push(container(Kind::Obj(o.len() as u32), v.preview(PREVIEW_CHARS)), open);
                for (i, (k, c)) in o.iter().enumerate() {
                    self.add(c, Some(k.clone()), depth + 1, idx, i as u32);
                }
                idx
            }
            Json::Arr(a) => {
                let open = depth == 0 || (depth < 2 && a.len() <= 8);
                let idx = self.push(container(Kind::Arr(a.len() as u32), v.preview(PREVIEW_CHARS)), open);
                if a.len() > GROUP {
                    for (gi, chunk) in a.chunks(GROUP).enumerate() {
                        let first = gi * GROUP;
                        let last = first + chunk.len() - 1;
                        let g = Node {
                            depth: depth + 1,
                            parent: idx,
                            pos: gi as u32,
                            end: 0,
                            kind: Kind::Group(first as u32, last as u32),
                            key: None,
                            text: "".into(),
                            color: theme::WEAK,
                            truncated: false,
                        };
                        let gidx = self.push(g, false);
                        for (j, c) in chunk.iter().enumerate() {
                            self.add(c, Some(format!("[{}]", first + j)), depth + 2, idx, (first + j) as u32);
                        }
                        self.nodes[gidx as usize].end = self.nodes.len() as u32;
                    }
                } else {
                    for (i, c) in a.iter().enumerate() {
                        self.add(c, Some(format!("[{i}]")), depth + 1, idx, i as u32);
                    }
                }
                idx
            }
            leaf => {
                let (text, color, truncated) = match leaf {
                    Json::Str(s) => {
                        let (t, cut) = one_line(s, LEAF_CHARS);
                        let more = if cut { format!("  … {} chars", s.chars().count()) } else { String::new() };
                        (format!("\"{t}\"{more}"), theme::JSON_STR, cut)
                    }
                    Json::Num(n) => (n.clone(), theme::JSON_NUM, false),
                    Json::Bool(b) => (b.to_string(), theme::JSON_LIT, false),
                    Json::Null => ("null".to_string(), theme::JSON_LIT, false),
                    Json::Raw(r) => {
                        let (t, cut) = one_line(r, LEAF_CHARS);
                        (t, theme::JSON_LIT, cut)
                    }
                    Json::Obj(_) | Json::Arr(_) => unreachable!("handled above"),
                };
                let node =
                    Node { depth, parent, pos, end: 0, kind: Kind::Leaf, key: key.clone(), text: text.into_boxed_str(), color, truncated };
                self.push(node, false)
            }
        };
        self.nodes[idx as usize].end = self.nodes.len() as u32;
    }

    /// True when both trees have the same nodes (keys, nesting and sizes), so
    /// one's expanded / collapsed state fits the other.
    fn same_shape(&self, other: &Tree) -> bool {
        self.nodes.len() == other.nodes.len()
            && self.nodes.iter().zip(&other.nodes).all(|(a, b)| a.depth == b.depth && a.kind == b.kind && a.key == b.key)
    }

    /// Whether node `i` shows a match: in its key, or in its value (leaves).
    fn matches(&self, i: usize, pattern: &Pattern) -> bool {
        let n = &self.nodes[i];
        n.key.as_deref().is_some_and(|k| pattern.find(k.as_bytes()).is_some())
            || (n.kind == Kind::Leaf && pattern.find(n.text.as_bytes()).is_some())
    }

    /// Open every container (and group) around a match, and remember the first match to scroll to.
    fn reveal(&mut self, pattern: &Pattern) {
        self.scroll_to = None;
        // Containers around the current node: (index, end of its subtree).
        let mut around: Vec<(usize, usize)> = Vec::new();
        for i in 0..self.nodes.len() {
            while around.last().is_some_and(|&(_, end)| end <= i) {
                around.pop();
            }
            if self.matches(i, pattern) {
                for &(j, _) in &around {
                    self.open[j] = true;
                }
                self.scroll_to.get_or_insert(i as u32);
            }
            if self.nodes[i].kind != Kind::Leaf {
                around.push((i, self.nodes[i].end as usize));
            }
        }
        self.dirty = true;
    }

    fn refresh(&mut self) {
        self.visible.clear();
        let mut i = 0;
        while i < self.nodes.len() {
            self.visible.push(i as u32);
            let n = &self.nodes[i];
            i = if n.kind != Kind::Leaf && !self.open[i] { n.end as usize } else { i + 1 };
        }
        self.dirty = false;
    }

    /// The JSON value behind node `idx` (not for groups).
    fn resolve<'a>(&self, root: &'a Json, idx: u32) -> Option<&'a Json> {
        let mut chain = Vec::new();
        let mut i = idx;
        while self.nodes[i as usize].parent != NONE {
            chain.push(self.nodes[i as usize].pos as usize);
            i = self.nodes[i as usize].parent;
        }
        let mut v = root;
        for &p in chain.iter().rev() {
            v = match v {
                Json::Obj(o) => &o.get(p)?.1,
                Json::Arr(a) => a.get(p)?,
                _ => return None,
            };
        }
        Some(v)
    }

    fn value_text(&self, root: &Json, idx: u32) -> Option<String> {
        let n = &self.nodes[idx as usize];
        if let Kind::Group(first, last) = n.kind {
            let Some(Json::Arr(a)) = self.resolve(root, n.parent) else { return None };
            return Some(Json::Arr(a.get(first as usize..=last as usize)?.to_vec()).pretty());
        }
        Some(match self.resolve(root, idx)? {
            Json::Str(s) => s.clone(),
            other => other.pretty(),
        })
    }

    fn row_job(&self, idx: usize, font: &FontId, hl: Option<Highlight>) -> LayoutJob {
        let n = &self.nodes[idx];
        let fmt = |c: Color32| TextFormat::simple(font.clone(), c);
        let mut job = LayoutJob::default();
        if let Some(k) = &n.key {
            append_marked(&mut job, k, fmt(theme::JSON_KEY), hl, MARKS_PER_LINE);
            job.append(": ", 0.0, fmt(theme::WEAK));
        }
        match n.kind {
            Kind::Obj(len) | Kind::Arr(len) => {
                let label = if matches!(n.kind, Kind::Obj(_)) { format!("{{{len}}}") } else { format!("[{len}]") };
                job.append(&label, 0.0, fmt(theme::ACCENT2));
                if !self.open[idx] && !n.text.is_empty() {
                    job.append(&format!("   {}", n.text), 0.0, fmt(theme::with_alpha(theme::WEAK, 170)));
                }
            }
            Kind::Group(first, last) => job.append(&format!("[{first} … {last}]"), 0.0, fmt(theme::WEAK)),
            Kind::Leaf => append_marked(&mut job, &n.text, fmt(n.color), hl, MARKS_PER_LINE),
        }
        job
    }
}

/// Collapsible JSON tree. Rows are only laid out when visible, so it works
/// inside any scroll area, for documents of any size. With `hl`, matches are
/// highlighted; a new search opens the nodes around them and scrolls to the first.
pub fn json_tree(ui: &mut egui::Ui, id: egui::Id, v: &Json, hl: Option<Highlight>) {
    let fp = fingerprint(v);
    let cached = ui.data_mut(|d| d.get_temp::<Arc<Mutex<Tree>>>(id));
    let state = match cached.clone().filter(|t| t.lock().map(|t| t.fingerprint == fp).unwrap_or(false)) {
        Some(t) => t,
        None => {
            let mut tree = Tree::new(v, fp);
            // The same document parsed again (e.g. the view was rebuilt while
            // capturing): keep what the user had expanded or collapsed.
            if let Some(old) = &cached {
                let old = old.lock().unwrap_or_else(|e| e.into_inner());
                if tree.same_shape(&old) {
                    tree.open.clone_from(&old.open);
                }
            }
            let t = Arc::new(Mutex::new(tree));
            ui.data_mut(|d| {
                d.insert_temp(id, t.clone());
                // Keep only the most recently opened trees in memory.
                let list = d.get_temp_mut_or_default::<Vec<egui::Id>>(egui::Id::unique("json_tree_recent"));
                list.retain(|x| *x != id);
                list.push(id);
                let old: Vec<egui::Id> = list.drain(..list.len().saturating_sub(KEEP_TREES)).collect();
                for x in old {
                    d.remove::<Arc<Mutex<Tree>>>(x);
                }
            });
            t
        }
    };
    let mut t = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(h) = hl.filter(|h| h.stamp != t.revealed) {
        t.revealed = h.stamp;
        t.reveal(h.pattern);
    }
    if t.dirty {
        t.refresh();
    }

    let font = FontId::monospace(13.0);
    let row_h = ui.ctx().fonts_mut(|f| f.row_height(&font)) + 4.0;
    let n = t.visible.len();
    let width = ui.available_width().max(240.0);
    let (rect, _) = ui.allocate_exact_size(vec2(width, row_h * n as f32), Sense::hover());
    if let Some(target) = t.scroll_to.take() {
        if let Some(vi) = t.visible.iter().position(|&x| x == target) {
            let row = Rect::from_min_size(pos2(rect.left(), rect.top() + vi as f32 * row_h), vec2(width, row_h));
            ui.scroll_to_rect(row, Some(egui::Align::Center));
        }
    }
    let clip = ui.clip_rect().intersect(rect);
    if !clip.is_positive() {
        return;
    }
    let first = ((clip.top() - rect.top()) / row_h).floor().max(0.0) as usize;
    let last = (((clip.bottom() - rect.top()) / row_h).ceil().max(0.0) as usize).min(n);
    let painter = ui.painter().with_clip_rect(clip);
    let mut toggle: Option<u32> = None;
    let mut action: Option<(Action, u32)> = None;

    for vi in first..last {
        let ni = t.visible[vi];
        let node = &t.nodes[ni as usize];
        let row = Rect::from_min_size(pos2(rect.left(), rect.top() + vi as f32 * row_h), vec2(width, row_h));
        let mut resp = ui.interact(row, id.with(("row", ni)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(row, CornerRadius::same(4), theme::rgba(150, 140, 255, 20));
        }
        let x = row.left() + node.depth as f32 * INDENT;
        let container = node.kind != Kind::Leaf;
        if container {
            let c = pos2(x + 6.0, row.center().y);
            let col = if resp.hovered() { theme::ACCENT2 } else { theme::WEAK };
            let pts = if t.open[ni as usize] {
                vec![c + vec2(-4.0, -2.5), c + vec2(4.0, -2.5), c + vec2(0.0, 3.0)]
            } else {
                vec![c + vec2(-2.5, -4.0), c + vec2(3.0, 0.0), c + vec2(-2.5, 4.0)]
            };
            painter.add(Shape::convex_polygon(pts, col, Stroke::NONE));
            if resp.clicked() {
                toggle = Some(ni);
            }
        }
        let galley = ui.ctx().fonts_mut(|f| f.layout_job(t.row_job(ni as usize, &font, hl)));
        painter.galley(pos2(x + 16.0, row.center().y - galley.size().y / 2.0), galley, theme::TEXT);

        if node.truncated {
            resp = resp.on_hover_ui(|ui| {
                ui.set_max_width(640.0);
                if let Some(full) = t.value_text(v, ni) {
                    let (shown, cut) = one_line(&full, 3000);
                    ui.label(egui::RichText::new(shown).monospace());
                    if cut {
                        ui.label(egui::RichText::new("… right-click → Copy value for the rest").small().color(theme::WEAK));
                    }
                }
            });
        }
        let has_key = node.key.is_some();
        resp.context_menu(|ui| {
            if ui.button("Copy value").clicked() {
                action = Some((Action::CopyValue, ni));
                ui.close();
            }
            if has_key && ui.button("Copy key").clicked() {
                action = Some((Action::CopyKey, ni));
                ui.close();
            }
            if container {
                ui.separator();
                if ui.button("Expand everything inside").clicked() {
                    action = Some((Action::ExpandAll, ni));
                    ui.close();
                }
                if ui.button("Collapse everything inside").clicked() {
                    action = Some((Action::CollapseAll, ni));
                    ui.close();
                }
            }
        });
    }

    if let Some(ni) = toggle {
        let i = ni as usize;
        t.open[i] = !t.open[i];
        t.dirty = true;
    }
    if let Some((a, ni)) = action {
        let (i, end) = (ni as usize, t.nodes[ni as usize].end as usize);
        match a {
            Action::CopyValue => {
                if let Some(text) = t.value_text(v, ni) {
                    ui.ctx().copy_text(text);
                }
            }
            Action::CopyKey => {
                if let Some(k) = &t.nodes[i].key {
                    let k = k.trim_start_matches('[').trim_end_matches(']').to_string();
                    ui.ctx().copy_text(k);
                }
            }
            Action::ExpandAll | Action::CollapseAll => {
                let open = matches!(a, Action::ExpandAll);
                for j in i..end {
                    if t.nodes[j].kind != Kind::Leaf {
                        t.open[j] = open;
                    }
                }
                t.dirty = true;
            }
        }
    }
    if t.dirty {
        ui.ctx().request_repaint();
    }
}

/// Byte ranges of the displayed lines (long lines split into pieces).
struct Lines {
    fingerprint: u64,
    ranges: Vec<(u32, u32)>,
    widest: usize,
}

fn text_fingerprint(text: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (text.as_ptr() as usize, text.len()).hash(&mut h);
    text.as_bytes()[..text.len().min(256)].hash(&mut h);
    text.as_bytes()[text.len().saturating_sub(256)..].hash(&mut h);
    h.finish()
}

fn split_lines(text: &str) -> (Vec<(u32, u32)>, usize) {
    let mut ranges = Vec::new();
    let mut widest = 0;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let mut a = start;
        let end = start + body.len();
        loop {
            let mut b = (a + LINE_PIECE).min(end);
            while !text.is_char_boundary(b) {
                b -= 1;
            }
            widest = widest.max(text[a..b].chars().count());
            ranges.push((a as u32, b as u32));
            if b >= end {
                break;
            }
            a = b;
        }
        start += line.len();
    }
    (ranges, widest)
}

/// Read-only monospace text with the matches of `hl` highlighted (for text
/// under [`BIG_TEXT`]); a new search scrolls to the first match.
pub fn text_marked(ui: &mut egui::Ui, text: &str, hl: Highlight) {
    let font = FontId::monospace(12.5);
    let mut job = LayoutJob::default();
    append_marked(&mut job, text, TextFormat::simple(font.clone(), theme::TEXT), Some(hl), MARKS_PER_TEXT);
    let first = hl.pattern.find(text.as_bytes()).map(|r| r.start);
    let frame =
        egui::Frame::new().fill(ui.visuals().extreme_bg_color).corner_radius(CornerRadius::same(6)).inner_margin(egui::Margin::same(6));
    frame.show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let resp = ui.add(egui::Label::new(job).selectable(true).extend());
        let seen = resp.id.with("scrolled");
        if let Some(at) = first.filter(|_| ui.data(|d| d.get_temp::<u64>(seen)) != Some(hl.stamp)) {
            ui.data_mut(|d| d.insert_temp(seen, hl.stamp));
            let row_h = ui.ctx().fonts_mut(|f| f.row_height(&font));
            let line = text.as_bytes()[..at].iter().filter(|&&b| b == b'\n').count();
            let y = resp.rect.top() + line as f32 * row_h;
            ui.scroll_to_rect(Rect::from_min_size(pos2(resp.rect.left(), y), vec2(1.0, row_h)), Some(egui::Align::Center));
        }
    });
}

/// Read-only monospace text that draws only the visible lines (for big text).
/// Right-click copies everything. With `hl`, matches are highlighted and a new
/// search scrolls to the first.
pub fn text_lines(ui: &mut egui::Ui, text: &str, hl: Option<Highlight>) {
    let id = ui.scope_id().with("big_text_lines");
    let fp = text_fingerprint(text);
    let cached = ui.data_mut(|d| d.get_temp::<Arc<Lines>>(id)).filter(|l| l.fingerprint == fp);
    let lines = match cached {
        Some(l) => l,
        None => {
            let (ranges, widest) = split_lines(text);
            let l = Arc::new(Lines { fingerprint: fp, ranges, widest });
            ui.data_mut(|d| d.insert_temp(id, l.clone()));
            l
        }
    };
    let font = FontId::monospace(12.5);
    let (row_h, char_w) = ui.ctx().fonts_mut(|f| (f.row_height(&font), f.glyph_width(&font, '0')));
    let n = lines.ranges.len();
    let width = ui.available_width().max(lines.widest as f32 * char_w + 16.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, row_h * n as f32 + 8.0), Sense::click());
    if let Some(h) = hl {
        let seen = id.with("scrolled");
        if ui.data(|d| d.get_temp::<u64>(seen)) != Some(h.stamp) {
            ui.data_mut(|d| d.insert_temp(seen, h.stamp));
            if let Some(r) = h.pattern.find(text.as_bytes()) {
                let line = lines.ranges.partition_point(|&(_, b)| (b as usize) <= r.start);
                let y = rect.top() + 4.0 + line as f32 * row_h;
                ui.scroll_to_rect(Rect::from_min_size(pos2(rect.left(), y), vec2(1.0, row_h)), Some(egui::Align::Center));
            }
        }
    }
    let painter = ui.painter().with_clip_rect(ui.clip_rect());
    painter.rect_filled(rect, CornerRadius::same(6), ui.visuals().extreme_bg_color);
    let clip = ui.clip_rect().intersect(rect);
    if clip.is_positive() {
        let top = rect.top() + 4.0;
        let first = ((clip.top() - top) / row_h).floor().max(0.0) as usize;
        let last = (((clip.bottom() - top) / row_h).ceil().max(0.0) as usize).min(n);
        for i in first..last {
            let (a, b) = lines.ranges[i];
            let mut job = LayoutJob::default();
            append_marked(&mut job, &text[a as usize..b as usize], TextFormat::simple(font.clone(), theme::TEXT), hl, MARKS_PER_LINE);
            let galley = ui.ctx().fonts_mut(|f| f.layout_job(job));
            painter.galley(pos2(rect.left() + 8.0, top + i as f32 * row_h), galley, theme::TEXT);
        }
    }
    resp.context_menu(|ui| {
        if ui.button("Copy all").clicked() {
            ui.ctx().copy_text(text.to_string());
            ui.close();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::json::parse;

    #[test]
    fn flatten_and_collapse() {
        let items: Vec<String> = (0..250).map(|i| i.to_string()).collect();
        let doc = format!(r#"{{"a": {{"b": "line1\nline2"}}, "big": [{}]}}"#, items.join(","));
        let v = parse(doc.as_bytes()).expect("valid json");
        let mut t = Tree::new(&v, 1);
        // root, a, a.b, big, 3 groups, 250 items
        assert_eq!(t.nodes.len(), 1 + 2 + 1 + 3 + 250);
        t.refresh();
        // root open, a open (small), b visible, big collapsed (250 > 8)
        assert_eq!(t.visible.len(), 4);
        assert_eq!(&*t.nodes[2].text, "\"line1\\nline2\"");
        // Open "big": its three groups appear, items stay hidden.
        t.open[3] = true;
        t.refresh();
        assert_eq!(t.visible.len(), 7);
        // Item 120 resolves through the group back to the array.
        let item = t.nodes.iter().position(|n| n.key.as_deref() == Some("[120]")).unwrap() as u32;
        assert_eq!(t.value_text(&v, item).as_deref(), Some("120"));
        let group = t.nodes.iter().position(|n| n.kind == Kind::Group(200, 249)).unwrap() as u32;
        assert!(t.value_text(&v, group).unwrap().contains("249"));
    }

    #[test]
    fn line_pieces() {
        let long = "x".repeat(LINE_PIECE * 2 + 5);
        let text = format!("ab\r\n\n{long}\nend");
        let (r, widest) = split_lines(&text);
        assert_eq!(r.len(), 2 + 3 + 1);
        assert_eq!(&text[r[0].0 as usize..r[0].1 as usize], "ab");
        assert_eq!(r[1].0, r[1].1);
        assert_eq!(widest, LINE_PIECE);
        assert_eq!(&text[r[5].0 as usize..r[5].1 as usize], "end");
    }
}
