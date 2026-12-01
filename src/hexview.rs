//! Hex inspector: offset | hex | ASCII columns with separators, bytes coloured by
//! field/layer, and linked hover (the byte lights up in both columns, its whole
//! field is tinted, and a tooltip shows numeric interpretations).
//! Rows are virtualised, so multi-megabyte buffers scroll smoothly.

use std::ops::Range;

use eframe::egui::{self, pos2, vec2, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke};

use crate::stream::Chunk;
use crate::theme::{self, rgba, with_alpha};

#[derive(Clone, Debug)]
pub struct Span {
    pub range: Range<usize>,
    pub color: Color32,
    pub label: String,
}

const FONT_SIZE: f32 = 13.0;

struct Geo {
    cw: f32,
    rh: f32,
    x_hex: f32,
    x_sep: f32,
    x_ascii: f32,
    width: f32,
}

fn font() -> FontId {
    FontId::monospace(FONT_SIZE)
}

fn geo(ui: &egui::Ui) -> Geo {
    let f = font();
    let cw = ui.ctx().fonts_mut(|fonts| fonts.glyph_width(&f, '0'));
    let rh = ui.ctx().fonts_mut(|fonts| fonts.row_height(&f)) + 4.0;
    let x_hex = cw * 10.5;
    let x_sep = x_hex + 16.0 * 3.0 * cw + cw * 0.5;
    let x_ascii = x_sep + cw * 1.5;
    Geo { cw, rh, x_hex, x_sep, x_ascii, width: x_ascii + 17.0 * cw }
}

fn hex_x(g: &Geo, j: usize) -> f32 {
    g.x_hex + j as f32 * 3.0 * g.cw + if j >= 8 { g.cw * 0.5 } else { 0.0 }
}

const SEP: Color32 = rgba(150, 130, 255, 50);

fn separators(p: &egui::Painter, g: &Geo, rect: Rect) {
    for x in [g.x_hex - g.cw * 0.75, g.x_sep] {
        p.line_segment([pos2(rect.left() + x, rect.top()), pos2(rect.left() + x, rect.bottom())], Stroke::new(1.0_f32, SEP));
    }
}

fn column_header(ui: &mut egui::Ui, g: &Geo) {
    let (rect, _) = ui.allocate_exact_size(vec2(g.width, g.rh), Sense::hover());
    let p = ui.painter();
    let f = font();
    p.text(rect.left_top() + vec2(0.0, 2.0), Align2::LEFT_TOP, "offset", f.clone(), theme::WEAK);
    for j in 0..16 {
        p.text(pos2(rect.left() + hex_x(g, j), rect.top() + 2.0), Align2::LEFT_TOP, format!("{j:02x}"), f.clone(), theme::WEAK);
        p.text(
            pos2(rect.left() + g.x_ascii + j as f32 * g.cw, rect.top() + 2.0),
            Align2::LEFT_TOP,
            format!("{:x}", j),
            f.clone(),
            theme::WEAK,
        );
    }
    separators(p, g, rect);
    p.line_segment([rect.left_bottom(), pos2(rect.left() + g.width, rect.bottom())], Stroke::new(1.0_f32, SEP));
}

/// Paint one row of up to 16 bytes. `abs` is the global index of `bytes[0]`
/// (used for hover / span lookups). Returns the hovered byte, if any.
#[allow(clippy::too_many_arguments)]
fn paint_row(
    ui: &egui::Ui,
    g: &Geo,
    rect: Rect,
    pointer: Option<Pos2>,
    offset_label: usize,
    bytes: &[u8],
    abs: usize,
    color_of: &dyn Fn(usize) -> Color32,
    hovered: Option<usize>,
    hl: Option<&Range<usize>>,
    mark: &dyn Fn(usize) -> Option<bool>,
) -> Option<usize> {
    let p = ui.painter();
    let f = font();
    let row_hovered = hovered.is_some_and(|h| h >= abs && h < abs + bytes.len());
    if row_hovered {
        p.rect_filled(rect, CornerRadius::same(3), rgba(150, 130, 255, 20));
    }
    p.text(
        rect.left_top() + vec2(0.0, 2.0),
        Align2::LEFT_TOP,
        format!("{offset_label:08x}"),
        f.clone(),
        if row_hovered { theme::ACCENT2 } else { theme::WEAK },
    );
    separators(p, g, rect);

    let mut hit = None;
    for (j, &b) in bytes.iter().enumerate() {
        let i = abs + j;
        let hx = rect.left() + hex_x(g, j);
        let ax = rect.left() + g.x_ascii + j as f32 * g.cw;
        let hex_cell = Rect::from_min_size(pos2(hx - g.cw * 0.5, rect.top() + 1.0), vec2(g.cw * 3.0, rect.height() - 2.0));
        let asc_cell = Rect::from_min_size(pos2(ax, rect.top() + 1.0), vec2(g.cw, rect.height() - 2.0));
        if let Some(pt) = pointer {
            if hex_cell.contains(pt) || asc_cell.contains(pt) {
                hit = Some(i);
            }
        }
        let base = color_of(i);
        // Find matches: the current one solid (with dark text below), others tinted.
        let marked = mark(i);
        if let Some(current) = marked {
            let fill = if current { theme::WARN } else { with_alpha(theme::WARN, 90) };
            p.rect_filled(hex_cell, CornerRadius::ZERO, fill);
            p.rect_filled(asc_cell, CornerRadius::ZERO, fill);
        }
        if hl.is_some_and(|r| r.contains(&i)) {
            p.rect_filled(hex_cell, CornerRadius::ZERO, with_alpha(base, 34));
            p.rect_filled(asc_cell, CornerRadius::ZERO, with_alpha(base, 34));
        }
        let is_hover = hovered == Some(i);
        if is_hover {
            p.rect_filled(hex_cell, CornerRadius::same(3), with_alpha(theme::ACCENT, 150));
            p.rect_filled(asc_cell, CornerRadius::same(2), with_alpha(theme::ACCENT, 150));
        }
        let col = if is_hover {
            Color32::WHITE
        } else if marked == Some(true) {
            theme::BG
        } else if b == 0 {
            base.gamma_multiply(0.4)
        } else {
            base
        };
        p.text(pos2(hx, rect.top() + 2.0), Align2::LEFT_TOP, format!("{b:02x}"), f.clone(), col);
        let printable = (0x20..0x7f).contains(&b);
        let ch = if printable { (b as char).to_string() } else { "·".to_string() };
        p.text(
            pos2(ax, rect.top() + 2.0),
            Align2::LEFT_TOP,
            ch,
            f.clone(),
            if is_hover {
                Color32::WHITE
            } else if marked == Some(true) {
                theme::BG
            } else if printable {
                base
            } else {
                base.gamma_multiply(0.35)
            },
        );
    }
    hit
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64)
}
fn be(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
}

/// Tooltip with the byte and multi-byte interpretations starting at it.
fn byte_tooltip(ui: &mut egui::Ui, data: &[u8], i: usize, offset_label: usize, span: Option<&str>) {
    let Some(&b) = data.get(i) else { return };
    let mono = |s: String| egui::RichText::new(s).monospace();
    ui.label(mono(format!("offset 0x{offset_label:x} ({offset_label})")).color(theme::ACCENT2));
    if let Some(s) = span {
        ui.label(egui::RichText::new(s).strong());
    }
    let ch = if (0x20..0x7f).contains(&b) { format!("'{}'", b as char) } else { "".into() };
    ui.label(mono(format!("byte  0x{b:02x}  {b}  {:+}  0b{b:08b} {ch}", b as i8)));
    egui::Grid::new("hex_tip").num_columns(3).spacing(vec2(12.0, 2.0)).show(ui, |ui| {
        ui.label(egui::RichText::new("").weak());
        ui.label(egui::RichText::new("little-endian").weak());
        ui.label(egui::RichText::new("big-endian").weak());
        ui.end_row();
        for n in [2usize, 4, 8] {
            if let Some(s) = data.get(i..i + n) {
                ui.label(mono(format!("u{}", n * 8)));
                let (l, bg) = (le(s), be(s));
                let signed = |v: u64| -> i64 { ((v << (64 - n * 8)) as i64) >> (64 - n * 8) };
                ui.label(mono(format!("{l}  ({})", signed(l))));
                ui.label(mono(format!("{bg}  ({})", signed(bg))));
                ui.end_row();
            }
        }
        if let Some(s) = data.get(i..i + 4) {
            ui.label(mono("f32".into()));
            ui.label(mono(format!("{}", f32::from_le_bytes([s[0], s[1], s[2], s[3]]))));
            ui.label(mono(format!("{}", f32::from_be_bytes([s[0], s[1], s[2], s[3]]))));
            ui.end_row();
        }
    });
}

fn legend(ui: &mut egui::Ui, spans: &[Span]) {
    let mut seen: Vec<(&str, Color32)> = Vec::new();
    for s in spans {
        if !seen.iter().any(|(l, _)| *l == s.label) {
            seen.push((&s.label, s.color));
        }
    }
    if seen.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        for (l, c) in seen.into_iter().take(16) {
            theme::chip(ui, l, c);
        }
        ui.label(egui::RichText::new("hover a byte for details").small().color(theme::WEAK));
    });
}

/// Hex view of one buffer with optional coloured spans (later spans win).
/// `scroll_to`: a byte offset to bring into view (once, e.g. a Find match).
pub fn hex_view(ui: &mut egui::Ui, id: egui::Id, data: &[u8], spans: &[Span], scroll_to: Option<usize>) {
    legend(ui, spans);
    let g = geo(ui);
    let hover_id = id.with("hover");
    let hovered: Option<usize> = ui.data(|d| d.get_temp::<Option<usize>>(hover_id)).flatten();
    let span_of = |i: usize| spans.iter().rev().find(|s| s.range.contains(&i));
    let color_of = |i: usize| span_of(i).map_or(theme::TEXT, |s| s.color);
    let hl = hovered.and_then(span_of).map(|s| s.range.clone());
    let mut new_hover = None;

    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        column_header(ui, &g);
        let rows = data.len().div_ceil(16);
        let mut area = egui::ScrollArea::both().id_salt(id).auto_shrink([false, false]);
        if let Some(off) = scroll_to {
            area = area.vertical_scroll_offset((off / 16).saturating_sub(4) as f32 * g.rh);
        }
        area.show_rows(ui, g.rh, rows, |ui, range| {
            for r in range {
                let (rect, resp) = ui.allocate_exact_size(vec2(g.width, g.rh), Sense::hover());
                let start = r * 16;
                let bytes = &data[start..(start + 16).min(data.len())];
                if let Some(h) = paint_row(ui, &g, rect, resp.hover_pos(), start, bytes, start, &color_of, hovered, hl.as_ref(), &|_| None)
                {
                    new_hover = Some(h);
                    let label = span_of(h).map(|s| s.label.clone());
                    resp.on_hover_ui_at_pointer(|ui| byte_tooltip(ui, data, h, h, label.as_deref()));
                }
            }
        });
    });
    if new_hover != hovered {
        ui.data_mut(|d| d.insert_temp(hover_id, new_hover));
    }
}

/// One display row of the stream hex view.
#[derive(Clone, Copy, Debug)]
pub enum StreamRow {
    Header { chunk: usize },
    Bytes { chunk: usize, off: usize },
}

/// Rows for a stream: a header per chunk, then 16-byte rows. Also returns each
/// chunk's global start index and its offset within its direction.
pub fn stream_rows(chunks: &[Chunk]) -> (Vec<StreamRow>, Vec<usize>, Vec<usize>) {
    let mut rows = Vec::new();
    let mut base = Vec::with_capacity(chunks.len());
    let mut dir_off = Vec::with_capacity(chunks.len());
    let (mut g, mut c_off, mut s_off) = (0usize, 0usize, 0usize);
    for (ci, c) in chunks.iter().enumerate() {
        base.push(g);
        dir_off.push(if c.from_client { c_off } else { s_off });
        rows.push(StreamRow::Header { chunk: ci });
        for off in (0..c.data.len()).step_by(16) {
            rows.push(StreamRow::Bytes { chunk: ci, off });
        }
        g += c.data.len();
        if c.from_client {
            c_off += c.data.len();
        } else {
            s_off += c.data.len();
        }
    }
    (rows, base, dir_off)
}

/// Hex view of a whole conversation, coloured by direction. `marks`: Find
/// matches as global byte ranges in order (true for the current one);
/// `scroll_to_row`: a row to bring into view once.
#[allow(clippy::too_many_arguments)]
pub fn stream_hex(
    ui: &mut egui::Ui,
    id: egui::Id,
    chunks: &[Chunk],
    rows: &[StreamRow],
    base: &[usize],
    dir_off: &[usize],
    header: &dyn Fn(usize) -> String,
    marks: &[(Range<usize>, bool)],
    scroll_to_row: Option<usize>,
) {
    let g = geo(ui);
    let hover_id = id.with("hover");
    let hovered: Option<usize> = ui.data(|d| d.get_temp::<Option<usize>>(hover_id)).flatten();
    let mut new_hover = None;
    let chunk_of = |abs: usize| base.partition_point(|&b| b <= abs).saturating_sub(1);
    let color_of = |abs: usize| {
        let c = chunk_of(abs);
        if chunks.get(c).is_none_or(|c| c.from_client) {
            theme::CLIENT
        } else {
            theme::SERVER
        }
    };
    let hl = hovered.map(|h| {
        let c = chunk_of(h);
        base[c]..base[c] + chunks[c].data.len()
    });
    let mark = |i: usize| {
        let k = marks.partition_point(|(r, _)| r.end <= i);
        marks.get(k).filter(|(r, _)| r.start <= i).map(|(_, current)| *current)
    };

    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        column_header(ui, &g);
        let mut area = egui::ScrollArea::both().id_salt(id).auto_shrink([false, false]);
        if let Some(row) = scroll_to_row {
            area = area.vertical_scroll_offset(row.saturating_sub(4) as f32 * g.rh);
        }
        area.show_rows(ui, g.rh, rows.len(), |ui, range| {
            for r in range {
                let (rect, resp) = ui.allocate_exact_size(vec2(g.width.max(ui.available_width()), g.rh), Sense::hover());
                match rows[r] {
                    StreamRow::Header { chunk } => {
                        let c = &chunks[chunk];
                        let col = if c.from_client { theme::CLIENT } else { theme::SERVER };
                        let p = ui.painter();
                        p.line_segment([rect.left_top(), rect.right_top()], Stroke::new(1.0_f32, with_alpha(col, 70)));
                        p.text(
                            rect.left_top() + vec2(0.0, 2.0),
                            Align2::LEFT_TOP,
                            header(chunk),
                            FontId::monospace(12.0),
                            with_alpha(col, 200),
                        );
                    }
                    StreamRow::Bytes { chunk, off } => {
                        let c = &chunks[chunk];
                        let bytes = &c.data[off..(off + 16).min(c.data.len())];
                        let abs = base[chunk] + off;
                        if let Some(h) = paint_row(
                            ui,
                            &g,
                            rect,
                            resp.hover_pos(),
                            dir_off[chunk] + off,
                            bytes,
                            abs,
                            &color_of,
                            hovered,
                            hl.as_ref(),
                            &mark,
                        ) {
                            new_hover = Some(h);
                            let local = h - base[chunk];
                            let label = if c.from_client { "client → server" } else { "server → client" };
                            resp.on_hover_ui_at_pointer(|ui| byte_tooltip(ui, &c.data, local, dir_off[chunk] + local, Some(label)));
                        }
                    }
                }
            }
        });
    });
    if new_hover != hovered {
        ui.data_mut(|d| d.insert_temp(hover_id, new_hover));
    }
}
