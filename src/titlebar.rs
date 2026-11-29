//! Custom window chrome: a themed title bar with minimize / maximize-restore /
//! close buttons, drag-to-move, double-click to maximize, and resizable edges
//! (the native frame is turned off so everything matches the app's style).

use eframe::egui::{
    self, pos2, vec2, viewport::ResizeDirection, Align, CursorIcon, Id, Layout, PointerButton, Rect, RichText, Sense, Stroke,
    ViewportCommand,
};

use crate::theme::{self, chip, rgba};

pub const HEIGHT: f32 = 38.0;
const EDGE: f32 = 6.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Btn {
    Help,
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn is_maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

fn square(p: &egui::Painter, r: Rect, s: Stroke) {
    p.line_segment([r.left_top(), r.right_top()], s);
    p.line_segment([r.right_top(), r.right_bottom()], s);
    p.line_segment([r.right_bottom(), r.left_bottom()], s);
    p.line_segment([r.left_bottom(), r.left_top()], s);
}

fn window_button(ui: &mut egui::Ui, kind: Btn, tip: &str, active: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(46.0, HEIGHT), Sense::click());
    let p = ui.painter();
    let hovered = resp.hovered();
    if active && !hovered {
        p.rect_filled(rect, egui::CornerRadius::ZERO, rgba(150, 130, 255, 40));
    }
    if hovered {
        let fill = if kind == Btn::Close { egui::Color32::from_rgb(214, 52, 76) } else { rgba(255, 255, 255, 22) };
        p.rect_filled(rect, egui::CornerRadius::ZERO, fill);
    }
    let c = rect.center();
    let s = Stroke::new(1.2_f32, if hovered { egui::Color32::WHITE } else { theme::TEXT });
    let r = 5.0;
    match kind {
        Btn::Help => {
            let g = ui.ctx().fonts_mut(|f| f.layout_no_wrap("?".into(), egui::FontId::proportional(15.0), s.color));
            p.galley(c - g.size() / 2.0, g, s.color);
        }
        Btn::Minimize => {
            p.line_segment([c + vec2(-r, 0.0), c + vec2(r, 0.0)], s);
        }
        Btn::Maximize => square(p, Rect::from_center_size(c, vec2(2.0 * r, 2.0 * r)), s),
        Btn::Restore => {
            square(p, Rect::from_center_size(c + vec2(-1.5, 1.5), vec2(8.0, 8.0)), s);
            let back = Rect::from_center_size(c + vec2(1.5, -1.5), vec2(8.0, 8.0));
            p.line_segment([back.left_top() + vec2(0.0, 3.0), back.left_top()], s);
            p.line_segment([back.left_top(), back.right_top()], s);
            p.line_segment([back.right_top(), back.right_bottom()], s);
            p.line_segment([back.right_bottom(), back.right_bottom() - vec2(3.0, 0.0)], s);
        }
        Btn::Close => {
            p.line_segment([c + vec2(-r, -r), c + vec2(r, r)], s);
            p.line_segment([c + vec2(-r, r), c + vec2(r, -r)], s);
        }
    }
    resp.on_hover_text(tip)
}

/// Draw the title bar. `subtitle` is shown next to the name; `live` adds a pulse
/// marker; `help_open` is toggled by the "?" button.
pub fn show(root: &mut egui::Ui, logo: Option<&egui::TextureHandle>, subtitle: &str, live: bool, help_open: &mut bool) {
    // No right margin: the window buttons sit flush against the window edge.
    let margin = egui::Margin { left: 10, right: 0, top: 0, bottom: 0 };
    let frame = egui::Frame::default().fill(rgba(6, 7, 19, 238)).inner_margin(margin);
    let ctx = &root.ctx().clone();
    egui::Panel::top("title_bar").exact_size(HEIGHT).frame(frame).show_separator_line(false).show(root, |ui| {
        let maximized = is_maximized(ctx);
        let bar = ui.max_rect();
        // The whole bar is a drag handle; buttons added later take precedence.
        let drag = ui.interact(bar, Id::unique("title_drag"), Sense::click_and_drag());
        if drag.double_clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
        } else if drag.drag_started_by(PointerButton::Primary) {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        ui.horizontal_centered(|ui| {
            if let Some(tex) = logo {
                ui.add(egui::Image::new((tex.id(), vec2(20.0, 20.0))));
            }
            ui.label(RichText::new(crate::APP_NAME).strong().size(15.0).color(theme::TEXT));
            if live {
                chip(ui, "● LIVE", theme::GOOD);
            }
            if !subtitle.is_empty() {
                ui.label(RichText::new(subtitle).small().color(theme::WEAK));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                if window_button(ui, Btn::Close, "Close", false).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                let (kind, tip) = if maximized { (Btn::Restore, "Restore") } else { (Btn::Maximize, "Maximize") };
                if window_button(ui, kind, tip, false).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
                }
                if window_button(ui, Btn::Minimize, "Minimize", false).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                }
                if window_button(ui, Btn::Help, "Help & keyboard shortcuts (F1)", *help_open).clicked() {
                    *help_open = !*help_open;
                }
            });
        });
    });
}

/// Resize cursors and resizing from the window edges; call after all panels so
/// it wins over widget cursors. Also draws a thin border around the window.
pub fn edges(ctx: &egui::Context) {
    if is_maximized(ctx) {
        return;
    }
    let r = ctx.content_rect();
    let border = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, Id::unique("window_border")));
    let s = Stroke::new(1.0_f32, rgba(150, 130, 255, 70));
    square(&border, Rect::from_min_max(r.min, pos2(r.max.x - 1.0, r.max.y - 1.0)), s);

    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
    // Over the window buttons only a thin strip resizes, so clicks reach the buttons.
    let edge = if pos.y - r.top() < HEIGHT && r.right() - pos.x < 46.0 * 4.0 { 2.0 } else { EDGE };
    let (l, rt, t, b) = (pos.x - r.left() < edge, r.right() - pos.x < edge, pos.y - r.top() < edge, r.bottom() - pos.y < edge);
    let (dir, icon) = match (l, rt, t, b) {
        (true, _, true, _) => (ResizeDirection::NorthWest, CursorIcon::ResizeNorthWest),
        (_, true, true, _) => (ResizeDirection::NorthEast, CursorIcon::ResizeNorthEast),
        (true, _, _, true) => (ResizeDirection::SouthWest, CursorIcon::ResizeSouthWest),
        (_, true, _, true) => (ResizeDirection::SouthEast, CursorIcon::ResizeSouthEast),
        (true, _, _, _) => (ResizeDirection::West, CursorIcon::ResizeWest),
        (_, true, _, _) => (ResizeDirection::East, CursorIcon::ResizeEast),
        (_, _, true, _) => (ResizeDirection::North, CursorIcon::ResizeNorth),
        (_, _, _, true) => (ResizeDirection::South, CursorIcon::ResizeSouth),
        _ => return,
    };
    ctx.set_cursor_icon(icon);
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
    }
}
