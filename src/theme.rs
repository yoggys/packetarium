//! "Galaxy" look: deep-space background with nebulae and stars, translucent
//! panels, violet/cyan accents, and system fonts with good symbol coverage.

use eframe::egui::{
    self, epaint::Mesh, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Pos2, Rect, Shape, Stroke, TextStyle, Vec2,
    Visuals,
};

pub const BG: Color32 = Color32::from_rgb(6, 7, 18);
pub const ACCENT: Color32 = Color32::from_rgb(157, 128, 255); // violet
pub const ACCENT2: Color32 = Color32::from_rgb(84, 214, 255); // cyan
pub const TEXT: Color32 = Color32::from_rgb(222, 226, 248);
pub const WEAK: Color32 = Color32::from_rgb(132, 140, 182);
pub const GOOD: Color32 = Color32::from_rgb(92, 232, 172);
pub const BAD: Color32 = Color32::from_rgb(255, 98, 122);
pub const WARN: Color32 = Color32::from_rgb(255, 192, 92);
/// Conversation sides.
pub const CLIENT: Color32 = Color32::from_rgb(255, 146, 178);
pub const SERVER: Color32 = Color32::from_rgb(116, 196, 255);
/// JSON tree.
pub const JSON_KEY: Color32 = Color32::from_rgb(180, 160, 255);
pub const JSON_STR: Color32 = Color32::from_rgb(140, 230, 170);
pub const JSON_NUM: Color32 = Color32::from_rgb(255, 196, 120);
pub const JSON_LIT: Color32 = Color32::from_rgb(255, 130, 200);

/// Unmultiplied RGBA as a const (premultiplied by hand).
pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    const fn m(c: u8, a: u8) -> u8 {
        ((c as u16 * a as u16 + 127) / 255) as u8
    }
    Color32::from_rgba_premultiplied(m(r, a), m(g, a), m(b, a), a)
}

/// `color` with a different alpha.
pub fn with_alpha(color: Color32, a: u8) -> Color32 {
    rgba(color.r(), color.g(), color.b(), a)
}

/// Translucent fill for cards/frames drawn on top of panels.
pub const CARD: Color32 = rgba(22, 24, 54, 170);

pub fn proto_color(p: &str) -> Color32 {
    match p {
        "http" => Color32::from_rgb(130, 230, 140),
        "tls" | "quic" => ACCENT,
        "dns" | "mdns" => ACCENT2,
        "tcp" => Color32::from_rgb(196, 202, 232),
        "udp" => WARN,
        "arp" | "icmp" | "icmpv6" => Color32::from_rgb(255, 150, 120),
        _ => WEAK,
    }
}

/// Distinct colours for byte ranges in the hex view.
pub const LAYER_COLORS: [Color32; 6] = [
    Color32::from_rgb(255, 170, 120),
    Color32::from_rgb(120, 200, 255),
    Color32::from_rgb(190, 160, 255),
    Color32::from_rgb(140, 235, 170),
    Color32::from_rgb(255, 140, 200),
    Color32::from_rgb(250, 220, 120),
];

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);

    let mut v = Visuals::dark();
    v.panel_fill = rgba(10, 11, 28, 205);
    v.window_fill = rgba(16, 17, 40, 245);
    v.extreme_bg_color = rgba(4, 5, 14, 225);
    v.faint_bg_color = rgba(150, 140, 255, 9);
    v.code_bg_color = rgba(24, 24, 56, 255);
    v.hyperlink_color = ACCENT2;
    v.selection.bg_fill = rgba(130, 100, 255, 95);
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT2);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    v.window_stroke = Stroke::new(1.0_f32, rgba(150, 130, 255, 70));
    v.warn_fg_color = WARN;
    v.error_fg_color = BAD;

    let r = CornerRadius::same(7);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = rgba(18, 19, 44, 190);
    w.noninteractive.weak_bg_fill = rgba(18, 19, 44, 190);
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, rgba(130, 120, 230, 45));
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.noninteractive.corner_radius = r;

    w.inactive.bg_fill = rgba(34, 34, 78, 215);
    w.inactive.weak_bg_fill = rgba(30, 30, 70, 190);
    w.inactive.bg_stroke = Stroke::new(1.0_f32, rgba(150, 130, 255, 55));
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.corner_radius = r;

    w.hovered.bg_fill = rgba(58, 52, 124, 240);
    w.hovered.weak_bg_fill = rgba(54, 48, 116, 230);
    w.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    w.hovered.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);
    w.hovered.corner_radius = r;
    w.hovered.expansion = 1.0;

    w.active.bg_fill = rgba(100, 76, 200, 255);
    w.active.weak_bg_fill = rgba(100, 76, 200, 255);
    w.active.bg_stroke = Stroke::new(1.0_f32, ACCENT2);
    w.active.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);
    w.active.corner_radius = r;

    w.open = w.hovered;
    // The look is dark by design: stay dark when the system uses light mode
    // (egui would otherwise switch to its own light colours).
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v);

    ctx.style_mut_of(egui::Theme::Dark, |s| {
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(10.0, 4.0);
        s.spacing.interact_size.y = 24.0;
        // Scroll bars always show (thin, wider on hover), and the edges of a list
        // with more above or below fade out, so it's clear there's more to scroll to.
        let mut scroll = egui::style::ScrollStyle::thin();
        scroll.foreground_color = true;
        scroll.fade.strength = 0.85;
        scroll.fade.size = 28.0;
        s.spacing.scroll = scroll;
        // Drop-down lists tall enough to show the filter builder's fields without scrolling.
        s.spacing.combo_height = 440.0;
        s.text_styles.insert(TextStyle::Body, FontId::proportional(14.0));
        s.text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
        s.text_styles.insert(TextStyle::Small, FontId::proportional(11.5));
        s.text_styles.insert(TextStyle::Heading, FontId::proportional(20.0));
        s.text_styles.insert(TextStyle::Monospace, FontId::monospace(13.0));
    });
}

fn first_existing(paths: &[&str]) -> Option<Vec<u8>> {
    paths.iter().find_map(|p| std::fs::read(p).ok())
}

/// Use the OS UI / monospace fonts and add symbol fonts as fallbacks, so arrows,
/// ▶ ■ ⇄ and similar never render as empty boxes.
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let (ui, mono, symbols): (&[&str], &[&str], &[&str]) = if cfg!(windows) {
        (
            &[r"C:\Windows\Fonts\segoeui.ttf"],
            &[r"C:\Windows\Fonts\CascadiaMono.ttf", r"C:\Windows\Fonts\consola.ttf"],
            &[r"C:\Windows\Fonts\seguisym.ttf", r"C:\Windows\Fonts\seguiemj.ttf"],
        )
    } else if cfg!(target_os = "macos") {
        (&[], &["/System/Library/Fonts/Menlo.ttc"], &["/System/Library/Fonts/Apple Symbols.ttf"])
    } else {
        (
            &[
                "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
                "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            ],
            &[
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
                "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
            ],
            &[
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/TTF/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf",
            ],
        )
    };

    if let Some(b) = first_existing(ui) {
        fonts.font_data.insert("os-ui".into(), FontData::from_owned(b).into());
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "os-ui".into());
    }
    if let Some(b) = first_existing(mono) {
        fonts.font_data.insert("os-mono".into(), FontData::from_owned(b).into());
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "os-mono".into());
    }
    for (i, path) in symbols.iter().enumerate() {
        if let Ok(b) = std::fs::read(path) {
            let name = format!("os-symbols-{i}");
            fonts.font_data.insert(name.clone(), FontData::from_owned(b).into());
            for fam in [FontFamily::Proportional, FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().push(name.clone());
            }
        }
    }
    ctx.set_fonts(fonts);
}

/// Cheap deterministic PRNG so the starfield is stable between frames.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 40) as f32 / (1u64 << 24) as f32
    }
}

fn nebula(painter: &egui::Painter, center: Pos2, radius: f32, color: Color32) {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    let n = 56u32;
    for i in 0..=n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + Vec2::new(a.cos(), a.sin() * 0.72) * radius, Color32::TRANSPARENT);
    }
    for i in 1..=n {
        mesh.add_triangle(0, i, i + 1);
    }
    painter.add(Shape::mesh(mesh));
}

/// Paint the space background behind all (translucent) panels.
pub fn paint_background(ctx: &egui::Context) {
    let rect: Rect = ctx.content_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    painter.rect_filled(rect, CornerRadius::ZERO, BG);
    let (w, h) = (rect.width(), rect.height());
    let at = |fx: f32, fy: f32| rect.min + Vec2::new(w * fx, h * fy);

    nebula(&painter, at(0.18, 0.22), w.max(h) * 0.55, rgba(112, 56, 210, 60));
    nebula(&painter, at(0.86, 0.78), w.max(h) * 0.50, rgba(24, 132, 210, 52));
    nebula(&painter, at(0.62, 0.08), w.max(h) * 0.32, rgba(210, 70, 170, 34));
    nebula(&painter, at(0.35, 0.95), w.max(h) * 0.30, rgba(60, 200, 190, 22));

    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..340 {
        let p = at(rng.next(), rng.next());
        let size = 0.35 + rng.next().powi(4) * 1.6;
        let alpha = (50.0 + rng.next() * 180.0) as u8;
        let tint = rng.next();
        let c = if tint < 0.15 {
            rgba(190, 170, 255, alpha)
        } else if tint < 0.3 {
            rgba(170, 225, 255, alpha)
        } else {
            rgba(235, 238, 255, alpha)
        };
        painter.circle_filled(p, size, c);
    }
    // A few brighter stars with a soft glow.
    for _ in 0..14 {
        let p = at(rng.next(), rng.next());
        painter.circle_filled(p, 5.0, rgba(170, 160, 255, 14));
        painter.circle_filled(p, 2.4, rgba(200, 210, 255, 40));
        painter.circle_filled(p, 1.2, rgba(255, 255, 255, 230));
    }
}

/// A small coloured "pill" label.
pub fn chip(ui: &mut egui::Ui, text: impl Into<String>, color: Color32) -> egui::Response {
    let text = text.into();
    // One line, cut with "…" when wider than the space for it (a long URL, say), so a
    // chip never pushes its panel wider than the window. Hovering shows all of it.
    let max_width = (ui.max_rect().width() - 14.0).clamp(40.0, 560.0);
    let mut job = egui::text::LayoutJob::single_section(text.clone(), egui::TextFormat::simple(FontId::proportional(12.0), color));
    job.wrap = egui::text::TextWrapping { max_width, max_rows: 1, break_anywhere: true, overflow_character: Some('…') };
    let galley = ui.ctx().fonts_mut(|f| f.layout_job(job));
    let cut = galley.elided;
    let size = galley.size() + Vec2::new(14.0, 6.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let fill = with_alpha(color, if resp.hovered() { 60 } else { 32 });
    ui.painter().rect_filled(rect, CornerRadius::same(255), fill);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
    if cut {
        resp.on_hover_text(text)
    } else {
        resp
    }
}
