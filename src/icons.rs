//! Small vector icons drawn with the painter. Symbol characters from fallback
//! fonts sit at slightly different heights than the text around them; painted
//! icons are always centred on the text line.

use eframe::egui::{
    self, epaint::Mesh, pos2, vec2, Color32, CornerRadius, Pos2, Rect, Response, Sense, Shape, Stroke, StrokeKind, TextStyle, TextWrapMode,
    Ui, Widget, WidgetText,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    /// ▶ start
    Play,
    /// ■ stop
    Stop,
    /// Client → server direction (small right-pointing triangle).
    Right,
    /// Server → client direction (small left-pointing triangle).
    Left,
    /// Two opposite arrows (a conversation).
    Swap,
    /// Three lines (a list).
    List,
    /// Four-pointed star (overview).
    Spark,
    /// Arrow down into a tray.
    Import,
    /// Circular arrow.
    Refresh,
    /// ✕
    Close,
    /// Magnifying glass.
    Search,
    /// ✓ done
    Check,
    /// Triangle with "!" (a warning).
    Warning,
    /// Circle with "i" (information).
    Info,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
}

/// Paint `icon` inside the square `rect`.
pub fn paint(p: &egui::Painter, icon: Icon, rect: Rect, color: Color32) {
    let s = rect.width().min(rect.height());
    let c = rect.center();
    let at = |x: f32, y: f32| pos2(c.x + x * s, c.y + y * s);
    let stroke = Stroke::new((s * 0.12).clamp(1.2, 2.0), color);
    let tri = |pts: Vec<Pos2>| Shape::convex_polygon(pts, color, Stroke::NONE);
    match icon {
        Icon::Play => {
            p.add(tri(vec![at(-0.32, -0.42), at(0.44, 0.0), at(-0.32, 0.42)]));
        }
        Icon::Stop => {
            p.rect_filled(Rect::from_center_size(c, vec2(0.72 * s, 0.72 * s)), CornerRadius::same(2), color);
        }
        Icon::Right => {
            p.add(tri(vec![at(-0.26, -0.34), at(0.34, 0.0), at(-0.26, 0.34)]));
        }
        Icon::Left => {
            p.add(tri(vec![at(0.26, -0.34), at(-0.34, 0.0), at(0.26, 0.34)]));
        }
        Icon::Swap => {
            let (l, r, h) = (-0.46, 0.46, 0.2);
            p.line_segment([at(l, -0.2), at(r, -0.2)], stroke);
            p.line_segment([at(r - h, -0.2 - h * 0.9), at(r, -0.2)], stroke);
            p.line_segment([at(l, 0.2), at(r, 0.2)], stroke);
            p.line_segment([at(l + h, 0.2 + h * 0.9), at(l, 0.2)], stroke);
        }
        Icon::List => {
            for y in [-0.3, 0.0, 0.3] {
                p.line_segment([at(-0.42, y), at(0.42, y)], stroke);
            }
        }
        Icon::Spark => {
            let mut mesh = Mesh::default();
            mesh.colored_vertex(c, color);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4 - std::f32::consts::FRAC_PI_2;
                let r = if i % 2 == 0 { 0.5 } else { 0.16 };
                mesh.colored_vertex(at(a.cos() * r, a.sin() * r), color);
            }
            for i in 0..8u32 {
                mesh.add_triangle(0, 1 + i, 1 + (i + 1) % 8);
            }
            p.add(Shape::mesh(mesh));
        }
        Icon::Import => {
            let (l, r, b) = (-0.44, 0.44, 0.42);
            p.add(Shape::line(vec![at(l, 0.08), at(l, b), at(r, b), at(r, 0.08)], stroke));
            let (top, bottom) = (-0.46, 0.18);
            p.line_segment([at(0.0, top), at(0.0, bottom)], stroke);
            p.line_segment([at(-0.2, bottom - 0.2), at(0.0, bottom)], stroke);
            p.line_segment([at(0.2, bottom - 0.2), at(0.0, bottom)], stroke);
        }
        Icon::Refresh => {
            let r = 0.36 * s;
            let n = 20;
            let (a0, a1) = (-0.25_f32, 4.9_f32);
            let pts: Vec<Pos2> = (0..=n)
                .map(|i| {
                    let a = a0 + (a1 - a0) * i as f32 / n as f32;
                    pos2(c.x + a.cos() * r, c.y + a.sin() * r)
                })
                .collect();
            let end = *pts.last().expect("n > 0");
            p.add(Shape::line(pts, stroke));
            // Arrow head at the end of the arc, pointing along it.
            let tangent = vec2(-(a1.sin()), a1.cos());
            let normal = vec2(a1.cos(), a1.sin());
            let h = 0.2 * s;
            p.line_segment([end, end - tangent * h + normal * h * 0.8], stroke);
            p.line_segment([end, end - tangent * h - normal * h * 0.8], stroke);
        }
        Icon::Search => {
            p.circle_stroke(at(-0.1, -0.1), 0.3 * s, stroke);
            p.line_segment([at(0.12, 0.12), at(0.42, 0.42)], stroke);
        }
        Icon::Close => {
            p.line_segment([at(-0.3, -0.3), at(0.3, 0.3)], stroke);
            p.line_segment([at(-0.3, 0.3), at(0.3, -0.3)], stroke);
        }
        Icon::Check => {
            p.add(Shape::line(vec![at(-0.36, 0.02), at(-0.1, 0.28), at(0.38, -0.28)], stroke));
        }
        Icon::Warning => {
            p.add(Shape::closed_line(vec![at(0.0, -0.42), at(0.46, 0.38), at(-0.46, 0.38)], stroke));
            p.line_segment([at(0.0, -0.12), at(0.0, 0.12)], stroke);
            p.circle_filled(at(0.0, 0.25), stroke.width * 0.6, color);
        }
        Icon::Info => {
            p.circle_stroke(c, 0.42 * s, stroke);
            p.line_segment([at(0.0, -0.04), at(0.0, 0.24)], stroke);
            p.circle_filled(at(0.0, -0.2), stroke.width * 0.6, color);
        }
        Icon::Up | Icon::Down => {
            let d = if icon == Icon::Up { -1.0 } else { 1.0 };
            p.line_segment([at(0.0, -0.4 * d), at(0.0, 0.38 * d)], stroke);
            p.line_segment([at(-0.3, 0.1 * d), at(0.0, 0.4 * d)], stroke);
            p.line_segment([at(0.3, 0.1 * d), at(0.0, 0.4 * d)], stroke);
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Button(Option<Color32>),
    Selectable(bool),
    Label,
}

/// A button, selectable tab or label with a painted icon in front of the text.
pub struct IconButton {
    icon: Icon,
    text: WidgetText,
    kind: Kind,
    icon_color: Option<Color32>,
}

impl IconButton {
    pub fn new(icon: Icon, text: impl Into<WidgetText>) -> Self {
        IconButton { icon, text: text.into(), kind: Kind::Button(None), icon_color: None }
    }

    /// A tab-like toggle (like `selectable_label`).
    pub fn selectable(selected: bool, icon: Icon, text: impl Into<WidgetText>) -> Self {
        IconButton { kind: Kind::Selectable(selected), ..IconButton::new(icon, text) }
    }

    /// A plain label (no frame, not clickable).
    pub fn label(icon: Icon, text: impl Into<WidgetText>) -> Self {
        IconButton { kind: Kind::Label, ..IconButton::new(icon, text) }
    }

    /// Button background colour.
    pub fn fill(mut self, fill: Color32) -> Self {
        self.kind = Kind::Button(Some(fill));
        self
    }

    pub fn icon_color(mut self, color: Color32) -> Self {
        self.icon_color = Some(color);
        self
    }
}

impl Widget for IconButton {
    fn ui(self, ui: &mut Ui) -> Response {
        let has_text = !self.text.is_empty();
        let galley = self.text.into_galley(ui, Some(TextWrapMode::Extend), f32::INFINITY, TextStyle::Button);
        let text_h = if has_text { galley.size().y } else { ui.text_style_height(&TextStyle::Button) };
        let isz = (text_h * 0.62).round().max(9.0);
        let gap = if has_text { (isz * 0.55).round() } else { 0.0 };
        let pad = match self.kind {
            Kind::Label => vec2(0.0, 0.0),
            _ => ui.spacing().button_padding,
        };
        let text_w = if has_text { galley.size().x } else { 0.0 };
        let min_h = if matches!(self.kind, Kind::Label) { 0.0 } else { ui.spacing().interact_size.y };
        let size = vec2(pad.x * 2.0 + isz + gap + text_w, (text_h + pad.y * 2.0).max(min_h));
        let sense = if matches!(self.kind, Kind::Label) { Sense::hover() } else { Sense::click() };
        let (rect, resp) = ui.allocate_exact_size(size, sense);
        if ui.is_rect_visible(rect) {
            let vis = match self.kind {
                Kind::Selectable(sel) => ui.style().interact_selectable(&resp, sel),
                _ => *ui.style().interact(&resp),
            };
            let p = ui.painter();
            match self.kind {
                Kind::Button(fill) => {
                    let fill = match fill {
                        Some(f) if resp.hovered() => f.gamma_multiply(1.12),
                        Some(f) => f,
                        None => vis.weak_bg_fill,
                    };
                    p.rect(rect.expand(vis.expansion), vis.corner_radius, fill, vis.bg_stroke, StrokeKind::Inside);
                }
                Kind::Selectable(sel) => {
                    if sel || resp.hovered() || resp.highlighted() || resp.has_focus() {
                        p.rect(rect.expand(vis.expansion), vis.corner_radius, vis.weak_bg_fill, vis.bg_stroke, StrokeKind::Inside);
                    }
                }
                Kind::Label => {}
            }
            let text_color = match self.kind {
                Kind::Label => ui.visuals().text_color(),
                _ => vis.text_color(),
            };
            let icon_rect = Rect::from_center_size(pos2(rect.left() + pad.x + isz / 2.0, rect.center().y), vec2(isz, isz));
            // A coloured label's icon takes the text's own colour by default.
            let icon_color = self.icon_color.unwrap_or_else(|| galley_color(&galley).unwrap_or(text_color));
            paint(p, self.icon, icon_rect, icon_color);
            if has_text {
                let pos = pos2(icon_rect.right() + gap, rect.center().y - galley.size().y / 2.0);
                p.galley(pos, galley, text_color);
            }
        }
        resp
    }
}

/// The explicit colour of the first text section, if any.
fn galley_color(g: &egui::Galley) -> Option<Color32> {
    let c = g.job.sections.first()?.format.color;
    (c != Color32::PLACEHOLDER).then_some(c)
}
