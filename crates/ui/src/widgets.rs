//! The building blocks of the pages.

use crate::model::Severity;
use crate::theme::{self, Tokens, icon};
use eframe::egui::{
    self, Align, Align2, Button, Color32, CornerRadius, CursorIcon, Frame, Label, Layout, Margin, Rect, Response,
    RichText, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

/// A box with a border that groups what belongs together.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let t = theme::of(ui);
    Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(18, 16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// The heading of a card.
pub fn heading(ui: &mut Ui, text: &str) {
    let t = theme::of(ui);
    ui.label(RichText::new(text).font(theme::strong(16.0)).color(t.text));
}

/// Normal text in a quieter color.
pub fn text2(ui: &mut Ui, text: impl Into<String>) -> Response {
    let t = theme::of(ui);
    ui.add(Label::new(RichText::new(text).color(t.text2)).wrap())
}

/// Small print.
pub fn small(ui: &mut Ui, text: impl Into<String>) -> Response {
    let t = theme::of(ui);
    ui.add(Label::new(RichText::new(text).size(12.5).color(t.text3)).wrap())
}

/// A picture from the icon font.
pub fn glyph(ui: &mut Ui, which: &str, size: f32, color: Color32) -> Response {
    ui.add(Label::new(RichText::new(which).font(theme::icons(size)).color(color)).selectable(false))
}

/// A picture and a word, for buttons.
fn labelled(ui: &Ui, glyph: &str, text: &str, color: Color32) -> egui::text::LayoutJob {
    use egui::text::{LayoutJob, TextFormat};
    let _ = ui;
    let mut job = LayoutJob::default();
    if !glyph.is_empty() {
        let f = TextFormat { valign: Align::Center, ..TextFormat::simple(theme::icons(14.0), color) };
        job.append(glyph, 0.0, f);
    }
    let f = TextFormat { valign: Align::Center, ..TextFormat::simple(theme::body(14.0), color) };
    job.append(text, if glyph.is_empty() { 0.0 } else { 8.0 }, f);
    job
}

/// The one main action of a page.
pub fn primary(ui: &mut Ui, glyph: &str, text: &str, enabled: bool) -> Response {
    let t = theme::of(ui);
    let job = labelled(ui, glyph, text, t.on_accent);
    let b = Button::new(job).fill(t.accent).stroke(Stroke::NONE).min_size(vec2(0.0, 34.0));
    ui.add_enabled(enabled, b).on_hover_cursor(CursorIcon::PointingHand)
}

pub fn button(ui: &mut Ui, glyph: &str, text: &str, enabled: bool) -> Response {
    let t = theme::of(ui);
    let job = labelled(ui, glyph, text, t.text);
    let b = Button::new(job).fill(t.raised).stroke(Stroke::new(1.0, t.border)).min_size(vec2(0.0, 34.0));
    ui.add_enabled(enabled, b).on_hover_cursor(CursorIcon::PointingHand)
}

/// For what can't be taken back.
pub fn danger(ui: &mut Ui, glyph: &str, text: &str, enabled: bool) -> Response {
    let t = theme::of(ui);
    let job = labelled(ui, glyph, text, Color32::WHITE);
    let b = Button::new(job).fill(t.critical).stroke(Stroke::NONE).min_size(vec2(0.0, 34.0));
    ui.add_enabled(enabled, b).on_hover_cursor(CursorIcon::PointingHand)
}

/// A small button without a frame, such as "Copy".
pub fn quiet(ui: &mut Ui, glyph: &str, text: &str) -> Response {
    let t = theme::of(ui);
    let job = labelled(ui, glyph, text, t.accent);
    ui.add(Button::new(job).frame_when_inactive(false)).on_hover_cursor(CursorIcon::PointingHand)
}

/// A button that puts the text on the clipboard, and then says for a moment whether that worked.
/// Returns the outcome when it was pressed.
pub fn copy(ui: &mut Ui, main: bool, enabled: bool, text: &str) -> Option<bool> {
    const SHOWN: f64 = 2.5;
    type Last = (f64, u64, bool);
    let id = ui.scope_id().with("copy");
    let now = ui.input(|i| i.time);
    // For this text only: after choosing another row, the button is ready again.
    let mark = || egui::util::hash(text);
    let last = ui.data(|d| d.get_temp::<Last>(id)).filter(|l| now - l.0 < SHOWN && l.1 == mark());
    let (glyph, word) = match last {
        Some((_, _, true)) => (icon::CHECK, "Copied"),
        Some((_, _, false)) => (icon::WARNING, "Could not copy"),
        None => (icon::COPY, "Copy"),
    };
    let pressed = if main { primary(ui, glyph, word, enabled) } else { quiet(ui, glyph, word) }.clicked();
    if let Some(l) = last {
        ui.ctx().request_repaint_after_secs((SHOWN - (now - l.0)) as f32);
    }
    pressed.then(|| {
        // Another program can hold the clipboard, so this can fail.
        let done = arboard::Clipboard::new().and_then(|mut c| c.set_text(text)).is_ok();
        ui.data_mut(|d| d.insert_temp::<Last>(id, (now, mark(), done)));
        ui.ctx().request_repaint();
        done
    })
}

/// A button that is only a picture. Its name is a hint, and what a screen reader says.
pub fn icon_button(ui: &mut Ui, glyph: &str, name: &str) -> Response {
    let r = quiet(ui, glyph, "").on_hover_text(name);
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, name));
    r
}

pub fn severity_color(t: &Tokens, s: Severity) -> Color32 {
    match s {
        Severity::Critical => t.critical,
        Severity::High => t.serious,
        Severity::Medium => t.warning,
        Severity::Low => t.text3,
    }
}

/// Shape and color, so that the color is never the only sign.
pub fn severity_mark(p: &egui::Painter, at: egui::Pos2, s: Severity, t: &Tokens, r: f32) {
    let color = severity_color(t, s);
    match s {
        Severity::Critical => {
            let d = r * 1.15;
            let points = vec![at + vec2(0.0, -d), at + vec2(d, 0.0), at + vec2(0.0, d), at + vec2(-d, 0.0)];
            p.add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
        }
        Severity::High => {
            let points = vec![at + vec2(0.0, -r * 1.05), at + vec2(r * 1.1, r * 0.9), at + vec2(-r * 1.1, r * 0.9)];
            p.add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
        }
        Severity::Medium => {
            p.circle_filled(at, r * 0.9, color);
        }
        Severity::Low => {
            p.circle_stroke(at, r * 0.75, Stroke::new(1.5, color));
        }
    }
}

pub fn severity_badge(ui: &mut Ui, s: Severity) {
    let t = theme::of(ui);
    let galley = ui.painter().layout_no_wrap(s.name().to_owned(), theme::strong(12.5), t.text);
    let (rect, _) = ui.allocate_exact_size(vec2(galley.size().x + 18.0, 20.0), Sense::hover());
    severity_mark(ui.painter(), pos2(rect.left() + 6.0, rect.center().y), s, t, 5.0);
    ui.painter().galley(pos2(rect.left() + 18.0, rect.center().y - galley.size().y / 2.0), galley, t.text);
}

/// What a color stands for.
#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    Plain,
    Good,
    Warn,
    Bad,
    Accent,
}

/// The color of a tone.
pub fn tone_color(t: &Tokens, tone: Tone) -> Color32 {
    match tone {
        Tone::Plain => t.text3,
        Tone::Good => t.good,
        Tone::Warn => t.warning,
        Tone::Bad => t.critical,
        Tone::Accent => t.accent,
    }
}

/// A state: a dot with a word.
pub fn status(ui: &mut Ui, text: &str, tone: Tone) {
    let t = theme::of(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 7.0;
        let (rect, _) = ui.allocate_exact_size(vec2(9.0, 20.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 4.0, tone_color(t, tone));
        ui.add(Label::new(RichText::new(text).font(theme::strong(13.5)).color(t.text)).wrap());
    });
}

pub fn notice(ui: &mut Ui, tone: Tone, text: &str) {
    let t = theme::of(ui);
    let mark = match tone {
        Tone::Good => icon::CHECK,
        Tone::Warn | Tone::Bad => icon::WARNING,
        _ => icon::INFO,
    };
    let color = if tone == Tone::Plain { t.text2 } else { tone_color(t, tone) };
    let color = if tone == Tone::Warn && !t.dark { Color32::from_rgb(0x9A, 0x67, 0x00) } else { color };
    Frame::new()
        .fill(t.raised)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                glyph(ui, mark, 15.0, color);
                ui.add_space(2.0);
                ui.vertical(|ui| ui.add(Label::new(RichText::new(text).color(t.text)).wrap()));
            });
        });
}

/// One choice out of a few.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let t = theme::of(ui);
    let mut changed = false;
    Frame::new()
        .fill(if t.dark { t.page } else { t.hover })
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                // In a row that is filled from the right, the last one is placed first.
                let turned = ui.layout().prefer_right_to_left();
                for i in 0..options.len() {
                    let i = if turned { options.len() - 1 - i } else { i };
                    let Some((v, name)) = options.get(i) else { continue };
                    let on = value == v;
                    let color = if on { t.text } else { t.text2 };
                    let font = if on { theme::strong(13.5) } else { theme::body(13.5) };
                    let fill = if on { t.surface } else { Color32::TRANSPARENT };
                    let line = if on { Stroke::new(1.0, t.border) } else { Stroke::NONE };
                    let b = Button::new(RichText::new(*name).font(font).color(color))
                        .fill(fill)
                        .stroke(line)
                        .min_size(vec2(0.0, 28.0));
                    if ui.add(b).on_hover_cursor(CursorIcon::PointingHand).clicked() && !on {
                        *value = *v;
                        changed = true;
                    }
                }
            });
        });
    changed
}

pub fn search(ui: &mut Ui, text: &mut String, hint: &str, width: f32) {
    let t = theme::of(ui);
    let edit = egui::TextEdit::singleline(text)
        .hint_text(RichText::new(hint).color(t.text3))
        .prefix(RichText::new(icon::SEARCH).font(theme::icons(13.0)).color(t.text3))
        .margin(Margin::symmetric(10, 7))
        .desired_width(width);
    ui.add(edit);
}

/// Label and value, one above the other. The value can be selected and copied.
pub fn fact(ui: &mut Ui, label: &str, value: &str, code: bool) {
    let t = theme::of(ui);
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.label(RichText::new(label).size(12.5).color(t.text3));
    let mut text = RichText::new(value).color(t.text);
    if code {
        text = text.font(theme::mono(13.0));
    }
    ui.add(Label::new(text).wrap());
    ui.add_space(8.0);
}

/// A page without content says what to do next.
pub fn empty(ui: &mut Ui, mark: &str, title: &str, text: &str) {
    let t = theme::of(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(44.0);
        glyph(ui, mark, 30.0, t.text3);
        ui.add_space(8.0);
        ui.label(RichText::new(title).font(theme::strong(16.0)).color(t.text));
        ui.add_space(2.0);
        ui.scope(|ui| {
            ui.set_max_width(460.0);
            ui.add(Label::new(RichText::new(text).color(t.text2)).wrap());
        });
        ui.add_space(14.0);
    });
}

/// An entry of the navigation on the left.
pub fn nav_item(ui: &mut Ui, mark: &str, text: &str, active: bool, count: Option<(usize, Severity)>) -> bool {
    let t = theme::of(ui);
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::click());
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::ListBoxOption, true, active, text));
    let fill = if active { t.surface } else { t.hover };
    let shown = ui.ctx().animate_bool(r.id, active || r.hovered());
    if shown > 0.0 {
        ui.painter().rect_filled(rect, 7.0, fill.gamma_multiply(shown));
    }
    if active {
        let bar = Rect::from_min_size(rect.min + vec2(0.0, 9.0), vec2(3.0, 16.0));
        ui.painter().rect_filled(bar, 1.5, t.accent);
    }
    focus_ring(ui, &r, rect);
    let color = if active { t.text } else { t.text2 };
    let mid = rect.center().y;
    let icon_color = if active { t.accent } else { t.text2 };
    ui.painter().text(pos2(rect.left() + 22.0, mid), Align2::CENTER_CENTER, mark, theme::icons(15.0), icon_color);
    let font = if active { theme::strong(14.0) } else { theme::body(14.0) };
    ui.painter().text(pos2(rect.left() + 40.0, mid), Align2::LEFT_CENTER, text, font, color);
    if let Some((n, worst)) = count {
        let at = pos2(rect.right() - 12.0, mid);
        let size = ui.painter().text(at, Align2::RIGHT_CENTER, n.to_string(), theme::strong(12.5), t.text2);
        severity_mark(ui.painter(), pos2(size.left() - 10.0, mid), worst, t, 4.5);
    }
    r.clicked()
}

pub fn focus_ring(ui: &Ui, r: &Response, rect: Rect) {
    if r.has_focus() {
        let t = theme::of(ui);
        ui.painter().rect_stroke(rect, 7.0, Stroke::new(2.0, t.accent), StrokeKind::Inside);
    }
}

/// `n` parts of equal width next to each other, or below each other in a narrow window.
pub fn columns(ui: &mut Ui, n: usize, min: f32, gap: f32, mut add: impl FnMut(&mut Ui, usize)) {
    let width = ui.available_width();
    let mut per_row = n.max(1);
    while per_row > 1 && (width - gap * (per_row - 1) as f32) / (per_row as f32) < min {
        per_row -= 1;
    }
    // Four in three columns looks broken.
    if n == 4 && per_row == 3 {
        per_row = 2;
    }
    let each = (width - gap * (per_row - 1) as f32) / per_row as f32;
    let mut i = 0;
    while i < n {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for _ in 0..per_row.min(n - i) {
                ui.allocate_ui_with_layout(Vec2::new(each, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(each);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    add(ui, i);
                });
                i += 1;
            }
        });
        if i < n {
            ui.add_space(gap - 6.0);
        }
    }
}

pub fn bytes(n: u64) -> String {
    let v = n as f64;
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.0} KB", v / 1024.0),
        1_048_576..=1_073_741_823 => format!("{:.0} MB", v / 1_048_576.0),
        _ => format!("{:.1} GB", v / 1_073_741_824.0),
    }
}

/// `1 finding`, `3 findings`.
pub fn plural(n: usize, one: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") }
}

pub fn duration(secs: i64) -> String {
    match secs.max(0) {
        s @ 0..=119 => format!("{s} s"),
        s @ 120..=7199 => format!("{} min", s / 60),
        s @ 7200..=172_799 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}
