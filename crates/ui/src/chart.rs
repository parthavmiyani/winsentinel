//! Charts: a line over time, a small line without axes, and the strip that shows when the PC was
//! watched.

use crate::model::Severity;
use crate::theme::{self, Tokens};
use crate::widgets;
use eframe::egui::{self, Align2, Color32, Mesh, Pos2, Rect, Sense, Shape, Stroke, Ui, pos2, vec2};
use winsentinel_core::clock;

/// `26 Dec, 14:05` for seconds in local time.
pub fn when(local: i64) -> String {
    format!("{}, {}", day(local), time(local))
}

fn time(local: i64) -> String {
    clock::format_utc(local).get(11..16).unwrap_or("").to_owned()
}

fn day(local: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let s = clock::format_utc(local);
    let part = |r: std::ops::Range<usize>| s.get(r).and_then(|p| p.parse::<usize>().ok()).unwrap_or(1);
    format!("{} {}", part(8..10), MONTHS.get(part(5..7).saturating_sub(1)).unwrap_or(&""))
}

/// Seconds of a local time written as `2026-12-26 14:05`.
pub fn parse_local(s: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from the civil calendar, by Howard Hinnant.
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60)
}

/// Times for the axis: round ones, at most `most`.
fn ticks(from: i64, to: i64, most: i64) -> Vec<(i64, String)> {
    const STEPS: [i64; 13] =
        [300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, 86_400, 172_800, 432_000, 864_000];
    let step = STEPS.iter().copied().find(|s| (to - from) / s <= most.max(1)).unwrap_or(864_000);
    let mut t = from.div_euclid(step) * step + step;
    let mut out = Vec::new();
    while t < to {
        let midnight = t.rem_euclid(86_400) == 0;
        out.push((t, if step >= 86_400 || midnight { day(t) } else { time(t) }));
        t += step;
    }
    out
}

/// The next round number at or above `v`.
fn round_up(v: f64) -> f64 {
    if v <= 0.0 {
        return 1.0;
    }
    let p = 10f64.powf(v.log10().floor());
    [1.0, 2.0, 4.0, 5.0, 10.0].iter().map(|m| m * p).find(|x| *x >= v * 0.999).unwrap_or(10.0 * p)
}

/// What the numbers of a chart are.
#[derive(Clone, Copy)]
pub enum Unit {
    Percent,
    Millis,
    PerMinute,
}

impl Unit {
    /// A value with its unit.
    pub fn show(self, v: f64) -> String {
        match self {
            Self::Percent if v < 1.0 => format!("{v:.2}%"),
            Self::Percent if v < 10.0 => format!("{v:.1}%"),
            Self::Percent => format!("{v:.0}%"),
            Self::Millis => format!("{v:.1} ms"),
            Self::PerMinute => format!("{v:.0} per min"),
        }
    }
    /// A shorter form for the axis.
    fn axis(self, v: f64) -> String {
        let digits = if v == 0.0 || v >= 5.0 {
            0
        } else if v >= 1.0 {
            1
        } else {
            2
        };
        match self {
            Self::Percent => format!("{v:.digits$}%"),
            Self::Millis => format!("{v:.digits$} ms"),
            Self::PerMinute => format!("{v:.digits$}"),
        }
    }
}

/// A line chart over time. Missing values and gaps are left open, never drawn as zero.
pub struct Line<'a> {
    pub title: &'a str,
    pub unit: Unit,
    /// Local seconds and value, in order.
    pub points: Vec<(i64, Option<f64>)>,
    /// Top of the scale; else it follows the data.
    pub top: Option<f64>,
    pub from: i64,
    pub to: i64,
    /// Seconds that one point covers. A larger distance is a gap.
    pub step: i64,
}

impl Line<'_> {
    /// Pieces of the line without gaps.
    fn runs(&self) -> Vec<Vec<(i64, f64)>> {
        let mut out: Vec<Vec<(i64, f64)>> = Vec::new();
        let mut last: Option<i64> = None;
        for (t, v) in &self.points {
            let Some(v) = v else {
                last = None;
                continue;
            };
            let joined = last.is_some_and(|l| t - l <= (self.step * 5 / 2).max(90));
            match out.last_mut().filter(|_| joined) {
                Some(run) => run.push((*t, *v)),
                None => out.push(vec![(*t, *v)]),
            }
            last = Some(*t);
        }
        out
    }

    /// `at` is the time under the pointer. Charts below each other share it.
    pub fn show(&self, ui: &mut Ui, height: f32, at: &mut Option<i64>) {
        let t = theme::of(ui);
        let known = || self.points.iter().filter_map(|p| p.1);
        let (n, sum) = known().fold((0u32, 0.0), |(n, s), v| (n + 1, s + v));
        let high = known().fold(0.0, f64::max);
        ui.horizontal(|ui| {
            widgets::heading(ui, self.title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if n > 0 {
                    let text =
                        format!("average {}, highest {}", self.unit.show(sum / f64::from(n)), self.unit.show(high));
                    ui.label(egui::RichText::new(text).size(12.5).color(t.text3));
                }
            });
        });
        let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
        r.widget_info(|| {
            let text = if n == 0 {
                "no data".into()
            } else {
                format!("average {}, highest {}", self.unit.show(sum / f64::from(n)), self.unit.show(high))
            };
            egui::WidgetInfo::labeled(egui::Role::Figure, true, format!("Chart, {}: {text}", self.title))
        });
        let plot = Rect::from_min_max(rect.min + vec2(46.0, 8.0), rect.max - vec2(10.0, 22.0));
        let p = ui.painter();
        let top = self.top.unwrap_or_else(|| round_up(high));
        let y = |v: f64| plot.bottom() - (v / top).clamp(0.0, 1.0) as f32 * plot.height();
        let span = (self.to - self.from).max(1) as f64;
        let x = |s: i64| plot.left() + (((s - self.from) as f64 / span).clamp(0.0, 1.0) as f32) * plot.width();
        for part in [0.0, 0.5, 1.0] {
            let v = top * part;
            p.hline(plot.x_range(), p.round_to_pixel_center(y(v)), Stroke::new(1.0, t.grid));
            p.text(pos2(plot.left() - 8.0, y(v)), Align2::RIGHT_CENTER, self.unit.axis(v), theme::body(11.5), t.text3);
        }
        for (s, label) in ticks(self.from, self.to, (plot.width() / 80.0) as i64) {
            if x(s) > plot.left() + 14.0 && x(s) < plot.right() - 14.0 {
                p.text(pos2(x(s), plot.bottom() + 13.0), Align2::CENTER_CENTER, label, theme::body(11.5), t.text3);
            }
        }
        if n == 0 {
            p.text(plot.center(), Align2::CENTER_CENTER, "Not measured in this period", theme::body(13.0), t.text3);
            return;
        }
        let runs = self.runs();
        for run in &runs {
            let line: Vec<Pos2> = run.iter().map(|(s, v)| pos2(x(*s), y(*v))).collect();
            draw(p, &line, plot.bottom(), t.series, 2.0);
        }
        if let Some((s, v)) = runs.last().and_then(|r| r.last()) {
            let end = pos2(x(*s), y(*v));
            p.circle_filled(end, 6.0, t.surface);
            p.circle_filled(end, 4.0, t.series);
        }
        if let Some(h) = r.hover_pos().filter(|h| h.x >= plot.left() - 4.0) {
            let part = f64::from((h.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
            *at = Some(self.from + (part * span) as i64);
            ui.ctx().request_repaint();
        }
        let near = at.and_then(|at| self.points.iter().filter(|p| p.1.is_some()).min_by_key(|p| (p.0 - at).abs()));
        if let (Some((s, Some(v))), Some(at)) = (near, *at)
            && (s - at).abs() <= (span as i64 / 30).max(self.step * 2)
        {
            let here = pos2(x(*s), y(*v));
            p.vline(p.round_to_pixel_center(here.x), plot.y_range(), Stroke::new(1.0, t.text3));
            p.circle_filled(here, 6.0, t.surface);
            p.circle_filled(here, 4.0, t.series);
            let text = format!("{}   {}", when(*s), self.unit.show(*v));
            bubble(p, here, plot, &text, t);
        }
    }
}

/// The value next to the pointer.
fn bubble(p: &egui::Painter, at: Pos2, area: Rect, text: &str, t: &Tokens) {
    let g = p.layout_no_wrap(text.to_owned(), theme::strong(12.5), t.text);
    let size = g.size() + vec2(18.0, 10.0);
    let left = if at.x + 12.0 + size.x > area.right() { at.x - 12.0 - size.x } else { at.x + 12.0 };
    let top = (at.y - size.y - 6.0).clamp(area.top(), (area.bottom() - size.y).max(area.top()));
    let rect = Rect::from_min_size(pos2(left, top), size);
    p.rect(rect, 6.0, t.surface, Stroke::new(1.0, t.border), egui::StrokeKind::Inside);
    p.galley(rect.min + vec2(9.0, 5.0), g, t.text);
}

/// A line with a light area below it.
fn draw(p: &egui::Painter, line: &[Pos2], base: f32, color: Color32, width: f32) {
    let [first, rest @ ..] = line else { return };
    if rest.is_empty() {
        p.circle_filled(*first, width, color);
        return;
    }
    let mut mesh = Mesh::default();
    for (i, at) in line.iter().enumerate() {
        mesh.colored_vertex(*at, color.gamma_multiply(0.12));
        mesh.colored_vertex(pos2(at.x, base), color.gamma_multiply(0.12));
        if i > 0 {
            let n = (i * 2) as u32;
            mesh.add_triangle(n - 2, n - 1, n);
            mesh.add_triangle(n - 1, n, n + 1);
        }
    }
    p.add(Shape::mesh(mesh));
    p.add(Shape::line(line.to_vec(), Stroke::new(width, color)));
}

/// A small line without axes.
pub fn spark(ui: &mut Ui, values: &[Option<f64>], top: f64, height: f32) {
    let t = theme::of(ui);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let n = values.len().max(2) - 1;
    let high = values.iter().flatten().copied().fold(0.0, f64::max);
    // A quiet value would be a flat line at the bottom, so the scale follows it down to a tenth.
    let top = top.min((high * 1.15).max(top / 10.0));
    let mut run: Vec<Pos2> = Vec::new();
    for (i, v) in values.iter().chain([&None]).enumerate() {
        match v {
            Some(v) => {
                let y = rect.bottom() - 1.0 - (v / top).clamp(0.0, 1.0) as f32 * (rect.height() - 4.0);
                run.push(pos2(rect.left() + rect.width() * i as f32 / n as f32, y));
            }
            None => draw(ui.painter(), &std::mem::take(&mut run), rect.bottom(), t.series, 1.5),
        }
    }
}

/// Puts marks together that would cover each other: the worst of them, its place, and how many.
fn groups(found: &[(i64, Severity, String)], x: impl Fn(i64) -> f32) -> Vec<(usize, f32, usize)> {
    const APART: f32 = 26.0;
    let mut order: Vec<(f32, usize)> = found.iter().enumerate().map(|(i, f)| (x(f.0), i)).collect();
    order.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
    let severity = |i: usize| found.get(i).map(|f| f.1);
    let mut out: Vec<(usize, f32, usize)> = Vec::new();
    for (at, i) in order {
        match out.last_mut().filter(|g| at - g.1 < APART) {
            Some(g) => {
                g.2 += 1;
                if severity(i) > severity(g.0) {
                    g.0 = i;
                }
            }
            None => out.push((i, at, 1)),
        }
    }
    out
}

/// When the PC was watched, and when something was found for the first time.
pub fn strip(
    ui: &mut Ui,
    from: i64,
    to: i64,
    step: i64,
    watched: &[i64],
    found: &[(i64, Severity, String)],
) -> Option<usize> {
    let t = theme::of(ui);
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 62.0), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Figure, true, "When this PC was watched"));
    let bar = Rect::from_min_max(pos2(rect.left(), rect.top() + 24.0), pos2(rect.right(), rect.top() + 38.0));
    let p = ui.painter();
    let span = (to - from).max(1) as f64;
    let x = |s: i64| bar.left() + ((s - from) as f64 / span).clamp(0.0, 1.0) as f32 * bar.width();
    p.rect_filled(bar, 4.0, t.grid);
    let mut run: Option<(i64, i64)> = None;
    let paint = |run: (i64, i64)| {
        let part = Rect::from_x_y_ranges(x(run.0)..=x(run.1).max(x(run.0) + 1.5), bar.y_range());
        p.rect_filled(part, 3.0, t.accent.gamma_multiply(if t.dark { 0.75 } else { 0.85 }));
    };
    for s in watched {
        run = match run {
            Some((a, b)) if s - b <= (step * 3 / 2).max(90) => Some((a, s + step)),
            other => {
                other.map(paint);
                Some((*s, s + step))
            }
        };
    }
    run.map(paint);
    for (s, label) in ticks(from, to, (bar.width() / 90.0) as i64) {
        if x(s) > bar.left() + 16.0 && x(s) < bar.right() - 16.0 {
            p.text(pos2(x(s), bar.bottom() + 13.0), Align2::CENTER_CENTER, label, theme::body(11.5), t.text3);
        }
    }
    let hover = r.hover_pos();
    let mut hit = None;
    for (i, at, n) in groups(found, |s| x(s).clamp(bar.left() + 6.0, bar.right() - 24.0)) {
        let Some(f) = found.get(i) else { continue };
        let at = pos2(at, bar.top() - 11.0);
        widgets::severity_mark(p, at, f.1, t, 5.0);
        if n > 1 {
            p.text(at + vec2(9.0, 0.0), Align2::LEFT_CENTER, n.to_string(), theme::strong(11.5), t.text2);
        }
        if hover.is_some_and(|h| h.x > at.x - 9.0 && h.x < at.x + 22.0 && h.y < bar.bottom()) {
            hit = Some((i, f, n));
        }
    }
    let clicked = hit.as_ref().filter(|_| r.clicked()).map(|h| h.0);
    if let Some(h) = hover {
        let text = match hit {
            Some((_, (s, severity, title), n)) => {
                let more = if n > 1 { format!(", and {} more", n - 1) } else { String::new() };
                format!("{}: {title} ({}){more}", when(*s), severity.name().to_lowercase())
            }
            None => {
                let s = from + (f64::from((h.x - bar.left()) / bar.width()).clamp(0.0, 1.0) * span) as i64;
                let seen = watched.iter().any(|w| s >= *w - step && s <= *w + step * 2);
                format!("{}: {}", when(s), if seen { "watched" } else { "not watched" })
            }
        };
        r.on_hover_text_at_pointer(text);
    }
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_times_go_both_ways() {
        let s = parse_local("2026-12-26 14:05").unwrap();
        assert_eq!(s, 1_798_293_900);
        assert_eq!(when(s), "26 Dec, 14:05");
        assert_eq!(parse_local("2024-02-29 00:00").map(when).as_deref(), Some("29 Feb, 00:00"));
        assert_eq!(parse_local("2026-13-01 00:00"), None);
        assert_eq!(parse_local("soon"), None);
    }

    #[test]
    fn axis_times_are_round_and_few() {
        let from = parse_local("2026-12-25 14:07").unwrap();
        let t = ticks(from, from + 86_400, 6);
        assert_eq!(t.iter().map(|x| x.1.as_str()).collect::<Vec<_>>(), ["18:00", "26 Dec", "06:00", "12:00"]);
        assert!(ticks(from, from + 30 * 86_400, 8).len() <= 8);
    }

    #[test]
    fn marks_that_would_overlap_become_one() {
        let f = |s, v| (s, v, String::new());
        let found = [f(100, Severity::Medium), f(110, Severity::High), f(300, Severity::Medium)];
        let got = groups(&found, |s| s as f32);
        assert_eq!(got, [(1, 100.0, 2), (2, 300.0, 1)]);
    }

    #[test]
    fn a_gap_breaks_the_line() {
        let line = |points| Line { title: "", unit: Unit::Percent, points, top: None, from: 0, to: 1000, step: 30 };
        let runs = line(vec![(0, Some(1.0)), (30, Some(2.0)), (60, None), (90, Some(3.0)), (600, Some(4.0))]).runs();
        assert_eq!(runs.iter().map(Vec::len).collect::<Vec<_>>(), [2, 1, 1]);
    }

    #[test]
    fn scales_end_at_round_numbers() {
        for (v, want) in [(0.0, 1.0), (0.13, 0.2), (3.1, 4.0), (47.0, 50.0), (51.0, 100.0), (100.0, 100.0)] {
            assert!((round_up(v) - want).abs() < 1e-9, "{v}");
        }
    }
}
