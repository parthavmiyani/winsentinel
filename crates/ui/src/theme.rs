//! Colors, type and spacing. Everything on screen takes its look from here.

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Shadow, Stroke, TextStyle,
    Theme, Visuals,
};
use std::sync::Arc;

/// The colors of one look. The pages use these names and never a color of their own.
pub struct Tokens {
    pub dark: bool,
    pub page: Color32,
    pub nav: Color32,
    pub surface: Color32,
    pub raised: Color32,
    pub hover: Color32,
    pub border: Color32,
    pub grid: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub text3: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub on_accent: Color32,
    pub series: Color32,
    pub good: Color32,
    pub warning: Color32,
    pub serious: Color32,
    pub critical: Color32,
}

const fn c(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

static LIGHT: Tokens = Tokens {
    dark: false,
    page: c(0xF3F6F4),
    nav: c(0xE8EDEA),
    surface: c(0xFFFFFF),
    raised: c(0xF7F9F8),
    hover: c(0xEDF2EF),
    border: c(0xDAE1DD),
    grid: c(0xE6EBE8),
    text: c(0x14201C),
    text2: c(0x4F5F59),
    text3: c(0x66756F),
    accent: c(0x0E7C66),
    accent_soft: c(0xD9EEE7),
    on_accent: c(0xFFFFFF),
    series: c(0x257DE0),
    good: c(0x0AAC23),
    warning: c(0xFBB315),
    serious: c(0xF18A59),
    critical: c(0xDC3C3D),
};

static DARK: Tokens = Tokens {
    dark: true,
    page: c(0x101614),
    nav: c(0x0B100E),
    surface: c(0x18201D),
    raised: c(0x1E2824),
    hover: c(0x24302B),
    border: c(0x2A3631),
    grid: c(0x26312D),
    text: c(0xE7EDEA),
    text2: c(0xAAB7B1),
    text3: c(0x8B9993),
    accent: c(0x4FC3A1),
    accent_soft: c(0x1A3A31),
    on_accent: c(0x06231B),
    series: c(0x338CED),
    good: c(0x0AAC23),
    warning: c(0xFBB315),
    serious: c(0xF18A59),
    critical: c(0xDC3C3D),
};

/// The colors of the look in use.
pub fn of(ui: &egui::Ui) -> &'static Tokens {
    if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}

/// Glyphs of the icon font that comes with Windows.
pub mod icon {
    pub const HOME: &str = "\u{E80F}";
    pub const WARNING: &str = "\u{E7BA}";
    pub const SHIELD: &str = "\u{EA18}";
    pub const SPEED: &str = "\u{EC4A}";
    pub const GLOBE: &str = "\u{E774}";
    pub const HISTORY: &str = "\u{E81C}";
    pub const SEARCH: &str = "\u{E721}";
    pub const DOCUMENT: &str = "\u{E8A5}";
    pub const SAVE: &str = "\u{E74E}";
    pub const COPY: &str = "\u{E8C8}";
    pub const REFRESH: &str = "\u{E72C}";
    pub const PLAY: &str = "\u{E768}";
    pub const STOP: &str = "\u{E71A}";
    pub const DELETE: &str = "\u{E74D}";
    pub const ADD: &str = "\u{E710}";
    pub const RIGHT: &str = "\u{E76C}";
    pub const UP: &str = "\u{E70E}";
    pub const DOWN: &str = "\u{E70D}";
    pub const CHECK: &str = "\u{E73E}";
    pub const CLOSE: &str = "\u{E711}";
    pub const INFO: &str = "\u{E946}";
    pub const SUN: &str = "\u{E706}";
    pub const MOON: &str = "\u{E708}";
    pub const FOLDER: &str = "\u{E8B7}";
    pub const RECORD: &str = "\u{E7C8}";
    pub const TRUST: &str = "\u{EB95}";
    pub const HEALTH: &str = "\u{E95E}";
    pub const SCAN: &str = "\u{E9D9}";
}

pub fn icons(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("icons".into()))
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}

pub fn body(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

/// Uses the fonts of Windows. If one is missing, the built-in one takes its place.
fn fonts() -> FontDefinitions {
    let root = std::env::var_os("SystemRoot").map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
    let mut defs = FontDefinitions::default();
    let mut load = |name: &str, files: &[&str]| -> bool {
        for f in files {
            if let Ok(bytes) = std::fs::read(root.join("Fonts").join(f)) {
                defs.font_data.insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
                return true;
            }
        }
        false
    };
    let found = [
        ("segoe", load("segoe", &["segoeui.ttf"])),
        ("semibold", load("semibold", &["seguisb.ttf", "segoeuib.ttf"])),
        ("consolas", load("consolas", &["consola.ttf"])),
        ("fluent", load("fluent", &["SegoeIcons.ttf", "segmdl2.ttf"])),
        // Names of programs can have any script.
        ("symbols", load("symbols", &["seguisym.ttf"])),
    ];
    let has = |n: &str| found.iter().any(|(name, ok)| *name == n && *ok);
    let fallback = |f: &FontFamily| defs.families.get(f).cloned().unwrap_or_default();
    let family = |first: &[&str], rest: Vec<String>| {
        first.iter().filter(|n| has(n)).map(|n| (*n).to_owned()).chain(rest).collect::<Vec<_>>()
    };
    let (text, code) = (fallback(&FontFamily::Proportional), fallback(&FontFamily::Monospace));
    let families = [
        (FontFamily::Proportional, family(&["segoe", "symbols"], text.clone())),
        (FontFamily::Name("strong".into()), family(&["semibold", "segoe", "symbols"], text.clone())),
        (FontFamily::Monospace, family(&["consolas", "symbols"], code)),
        (FontFamily::Name("icons".into()), family(&["fluent", "symbols"], text)),
    ];
    defs.families.extend(families);
    defs
}

fn visuals(t: &Tokens) -> Visuals {
    let mut v = if t.dark { Visuals::dark() } else { Visuals::light() };
    let radius = CornerRadius::same(6);
    v.panel_fill = t.page;
    v.window_fill = t.surface;
    v.window_stroke = Stroke::new(1.0, t.border);
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.window_shadow = Shadow { offset: [0, 10], blur: 32, spread: 0, color: Color32::from_black_alpha(60) };
    v.popup_shadow = Shadow { offset: [0, 4], blur: 14, spread: 0, color: Color32::from_black_alpha(36) };
    v.extreme_bg_color = if t.dark { t.page } else { t.surface };
    v.faint_bg_color = t.raised;
    v.hyperlink_color = t.accent;
    v.selection.bg_fill = t.accent_soft;
    v.selection.stroke = Stroke::new(1.0, t.accent);
    v.override_text_color = None;
    let states = [
        (&mut v.widgets.noninteractive, t.surface, t.border, t.text),
        (&mut v.widgets.inactive, t.raised, t.border, t.text),
        (&mut v.widgets.hovered, t.hover, t.text3, t.text),
        (&mut v.widgets.active, t.hover, t.accent, t.text),
        (&mut v.widgets.open, t.hover, t.border, t.text),
    ];
    for (w, fill, line, text) in states {
        w.bg_fill = fill;
        w.weak_bg_fill = fill;
        w.bg_stroke = Stroke::new(1.0, line);
        w.fg_stroke = Stroke::new(1.0, text);
        w.corner_radius = radius;
        w.expansion = 0.0;
    }
    v
}

/// Sets fonts, colors and spacing for the whole window.
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    for (theme, t) in [(Theme::Light, &LIGHT), (Theme::Dark, &DARK)] {
        ctx.set_visuals_of(theme, visuals(t));
        ctx.style_mut_of(theme, |s| {
            s.text_styles = [
                (TextStyle::Heading, strong(22.0)),
                (TextStyle::Body, body(14.0)),
                (TextStyle::Button, body(14.0)),
                (TextStyle::Small, body(12.5)),
                (TextStyle::Monospace, mono(13.0)),
            ]
            .into();
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(12.0, 6.0);
            s.spacing.interact_size = egui::vec2(40.0, 30.0);
            s.spacing.menu_margin = Margin::same(6);
            s.spacing.scroll.floating = true;
            s.spacing.scroll.bar_width = 8.0;
            s.interaction.tooltip_delay = 0.35;
            s.interaction.selectable_labels = true;
            s.animation_time = 0.12;
        });
    }
}
