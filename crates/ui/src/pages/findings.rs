//! Findings: the list on the left, everything about one of them on the right.

use super::with_data;
use crate::app::{App, FindingsView};
use crate::model::{Area, Finding, Severity};
use crate::theme::{self, icon};
use crate::widgets;
use eframe::egui::{
    self, Align, Button, CursorIcon, Frame, Label, Layout, RichText, ScrollArea, Sense, Stroke, Ui, pos2, vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    with_data(app, ui, |app, ui, d| {
        let height = ui.available_height();
        list(ui, &d.findings, &mut app.findings, height, true);
    });
}

pub fn list(ui: &mut Ui, all: &[Finding], v: &mut FindingsView, height: f32, history: bool) {
    let top = ui.cursor().top();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        widgets::search(ui, &mut v.search, "Search findings", 200.0);
        let areas = [
            (None, "All"),
            (Some(Area::Security), "Security"),
            (Some(Area::Speed), "Speed"),
            (Some(Area::Programs), "Programs"),
        ];
        widgets::segmented(ui, &mut v.area, &areas);
        for s in Severity::ALL {
            let n = all.iter().filter(|f| f.severity == s).count();
            if n > 0 {
                chip(ui, s, n, &mut v.hidden);
            }
        }
        if history {
            ui.checkbox(&mut v.new_only, "New in this period");
        }
    });
    ui.add_space(8.0);
    let words = v.search.to_lowercase();
    let hit = |f: &Finding| {
        let find = format!("{} {} {} {}", f.title, f.subject, f.reason, f.mitre.join(" ")).to_lowercase();
        words.split_whitespace().all(|w| find.contains(w))
    };
    let shown: Vec<&Finding> = all
        .iter()
        .filter(|f| {
            !v.hidden.contains(&f.severity) && v.area.is_none_or(|a| a == f.area) && (!v.new_only || !history || f.new)
        })
        .filter(|f| hit(f))
        .collect();
    let height = (height - (ui.cursor().top() - top)).max(200.0);
    if shown.is_empty() {
        let text =
            if all.is_empty() { "Nothing was found in this period." } else { "No finding matches these filters." };
        widgets::card(ui, |ui| widgets::empty(ui, icon::CHECK, "Nothing to show", text));
        return;
    }
    let chosen = v.chosen.as_ref().and_then(|c| shown.iter().find(|f| f.id == *c)).or(shown.first()).copied();
    let width = ui.available_width();
    let left = (width * 0.42).clamp(300.0, 470.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 16.0;
        ui.allocate_ui_with_layout(vec2(left, height), Layout::top_down(Align::Min), |ui| {
            ui.set_width(left);
            ScrollArea::vertical().id_salt("list").auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                let is_chosen = |f: &Finding| chosen.is_some_and(|c| std::ptr::eq(c, f));
                for g in groups(&shown) {
                    let Some(first) = g.first() else { continue };
                    let mut open = true;
                    if g.len() > 1 {
                        let key = (first.severity, first.title.clone());
                        if v.reveal && g.iter().any(|f| is_chosen(f)) {
                            v.open.insert(key.clone());
                        }
                        open = v.open.contains(&key);
                        if group(ui, first, g.len(), open) {
                            open = !open;
                            if open {
                                v.open.insert(key)
                            } else {
                                v.open.remove(&key)
                            };
                        }
                    }
                    for f in g.iter().filter(|_| open) {
                        let r = entry(ui, f, is_chosen(f), g.len() > 1);
                        if v.reveal && is_chosen(f) {
                            r.scroll_to_me(Some(Align::Center));
                        }
                        if r.clicked() {
                            v.chosen = Some(f.id.clone());
                        }
                    }
                }
                v.reveal = false;
            });
        });
        let right = width - left - 16.0;
        ui.allocate_ui_with_layout(vec2(right, height), Layout::top_down(Align::Min), |ui| {
            ui.set_width(right);
            if let Some(f) = chosen {
                ScrollArea::vertical().id_salt(("detail", &f.id)).auto_shrink([false, false]).show(ui, |ui| {
                    widgets::card(ui, |ui| detail(ui, f));
                });
            }
        });
    });
}

/// Puts findings that say the same about many programs together, so that the others stay visible.
fn groups<'a>(shown: &[&'a Finding]) -> Vec<Vec<&'a Finding>> {
    const FEW: usize = 2;
    let same = |a: &Finding, b: &Finding| a.severity == b.severity && a.title == b.title;
    let mut out: Vec<Vec<&Finding>> = Vec::new();
    for f in shown {
        let alike = shown.iter().filter(|g| same(g, f)).count();
        match out.iter_mut().find(|g| alike > FEW && g.first().is_some_and(|x| same(x, f))) {
            Some(g) => g.push(f),
            None => out.push(vec![f]),
        }
    }
    out
}

/// The head of a group. A click folds or unfolds it.
fn group(ui: &mut Ui, f: &Finding, n: usize, open: bool) -> bool {
    let t = theme::of(ui);
    let width = ui.available_width() - 4.0;
    let title = ui.painter().layout(f.title.clone(), theme::strong(14.0), t.text, width - 80.0);
    let about = ui.painter().layout_no_wrap(format!("{n} times"), theme::body(12.5), t.text2);
    let (rect, r) = ui.allocate_exact_size(vec2(width, title.size().y + about.size().y + 24.0), Sense::click());
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    r.widget_info(|| {
        let text = format!("{}: {}, {n} times", f.severity.name(), f.title);
        egui::WidgetInfo::selected(egui::Role::Button, true, open, text)
    });
    let fill = if r.hovered() { t.hover } else { t.surface };
    ui.painter().rect(rect, 8.0, fill, Stroke::new(1.0, t.border), egui::StrokeKind::Inside);
    widgets::focus_ring(ui, &r, rect);
    widgets::severity_mark(ui.painter(), pos2(rect.left() + 20.0, rect.top() + 20.0), f.severity, t, 5.5);
    let y = rect.top() + 11.0;
    let below = y + title.size().y + 2.0;
    ui.painter().galley(pos2(rect.left() + 38.0, y), title, t.text);
    ui.painter().galley(pos2(rect.left() + 38.0, below), about, t.text2);
    let mark = if open { icon::UP } else { icon::DOWN };
    let at = pos2(rect.right() - 22.0, rect.center().y);
    ui.painter().text(at, egui::Align2::CENTER_CENTER, mark, theme::icons(11.0), t.text3);
    r.clicked()
}

/// Shows or hides one severity.
fn chip(ui: &mut Ui, s: Severity, n: usize, hidden: &mut Vec<Severity>) {
    let t = theme::of(ui);
    let on = !hidden.contains(&s);
    let color = if on { t.text } else { t.text3 };
    let text = RichText::new(format!("     {} {n}", s.name())).size(13.0).color(color);
    let fill = if on { t.surface } else { egui::Color32::TRANSPARENT };
    let b =
        Button::new(text).fill(fill).stroke(Stroke::new(1.0, t.border)).corner_radius(15.0).min_size(vec2(0.0, 30.0));
    let r = ui.add(b).on_hover_cursor(CursorIcon::PointingHand);
    let p = if on { ui.painter().clone() } else { ui.painter().clone().with_clip_rect(r.rect) };
    widgets::severity_mark(&p, pos2(r.rect.left() + 17.0, r.rect.center().y), s, t, 4.5);
    if r.on_hover_text(if on { "Click to hide these" } else { "Click to show these" }).clicked() {
        if on { hidden.push(s) } else { hidden.retain(|h| *h != s) }
    }
}

/// One finding. In a group, the head has the title already.
fn entry(ui: &mut Ui, f: &Finding, chosen: bool, inside: bool) -> egui::Response {
    let t = theme::of(ui);
    let indent = if inside { 18.0 } else { 0.0 };
    let width = ui.available_width() - 4.0 - indent;
    let head = if inside { short(&f.subject) } else { f.title.clone() };
    let title = ui.painter().layout(head, theme::strong(if inside { 13.0 } else { 14.0 }), t.text, width - 52.0);
    let mut job = egui::text::LayoutJob::simple_singleline(f.subject.clone(), theme::body(12.5), t.text2);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width - 52.0);
    let about = ui.painter().layout_job(job);
    let lines = if f.subject.is_empty() { 0.0 } else { about.size().y + 2.0 };
    let (mut rect, r) = ui.allocate_exact_size(vec2(width + indent, title.size().y + lines + 22.0), Sense::click());
    rect.min.x += indent;
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    r.widget_info(|| {
        let text = format!("{}: {}, {}", f.severity.name(), f.title, f.subject);
        egui::WidgetInfo::selected(egui::Role::ListBoxOption, true, chosen, text)
    });
    let (fill, line) = if chosen {
        (t.surface, t.accent)
    } else if r.hovered() {
        (t.hover, t.border)
    } else {
        (t.surface, t.border)
    };
    ui.painter().rect(rect, 8.0, fill, Stroke::new(if chosen { 1.5 } else { 1.0 }, line), egui::StrokeKind::Inside);
    widgets::severity_mark(ui.painter(), pos2(rect.left() + 20.0, rect.top() + 11.0 + 9.0), f.severity, t, 5.5);
    let y = rect.top() + 11.0;
    let below = y + title.size().y + 2.0;
    ui.painter().galley(pos2(rect.left() + 38.0, y), title, t.text);
    ui.painter().galley(pos2(rect.left() + 38.0, below), about, t.text2);
    widgets::focus_ring(ui, &r, rect);
    r
}

/// The last part of a path, which tells like findings apart.
fn short(subject: &str) -> String {
    subject.rsplit('\\').find(|p| !p.is_empty()).unwrap_or(subject).to_owned()
}

fn detail(ui: &mut Ui, f: &Finding) {
    let t = theme::of(ui);
    ui.horizontal(|ui| {
        widgets::severity_badge(ui, f.severity);
        widgets::small(ui, format!("{}  ·  score {} of 100", f.area.name(), f.score));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::copy(ui, false, true, &f.as_text());
        });
    });
    ui.add_space(2.0);
    ui.add(Label::new(RichText::new(&f.title).font(theme::strong(20.0)).color(t.text)).wrap());
    if !f.subject.is_empty() {
        ui.add(Label::new(RichText::new(&f.subject).font(theme::mono(13.0)).color(t.text2)).wrap());
    }
    ui.add_space(10.0);
    for (label, text) in [("Why it was reported", &f.reason), ("Harmless if", &f.innocent)] {
        part(ui, label, text);
    }
    if !f.next_step.is_empty() {
        Frame::new().fill(t.accent_soft).corner_radius(8.0).inner_margin(14.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("What to do next").font(theme::strong(13.0)).color(t.text));
            ui.add(Label::new(RichText::new(&f.next_step).color(t.text)).wrap());
        });
        ui.add_space(12.0);
    }
    if !f.evidence.is_empty() {
        ui.label(RichText::new("Evidence").font(theme::strong(13.0)).color(t.text));
        ui.add_space(2.0);
        let width = ui.available_width();
        for (label, value) in &f.evidence {
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(vec2(150.0, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(150.0);
                    ui.add(Label::new(RichText::new(crate::model::sentence(label)).size(13.0).color(t.text3)).wrap());
                });
                ui.allocate_ui_with_layout(vec2(width - 160.0, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(width - 170.0);
                    ui.add(Label::new(RichText::new(value).font(theme::mono(13.0)).color(t.text)).wrap());
                });
            });
        }
        ui.add_space(10.0);
    }
    if let Some((first, last)) = &f.seen {
        widgets::small(ui, format!("First seen {first}, last seen {last}"));
    }
    if !f.mitre.is_empty() {
        widgets::small(ui, format!("Attack technique (MITRE ATT&CK): {}", f.mitre.join(", ")));
    }
}

fn part(ui: &mut Ui, label: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    let t = theme::of(ui);
    ui.label(RichText::new(label).font(theme::strong(13.0)).color(t.text));
    ui.add(Label::new(RichText::new(text).color(t.text2)).wrap());
    ui.add_space(10.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, severity: Severity, title: &str) -> Finding {
        Finding {
            id: id.into(),
            severity,
            score: 30,
            area: Area::Security,
            setting: false,
            title: title.into(),
            subject: String::new(),
            reason: String::new(),
            innocent: String::new(),
            next_step: String::new(),
            mitre: Vec::new(),
            evidence: Vec::new(),
            seen: None,
            new: false,
        }
    }

    #[test]
    fn many_like_findings_become_one_group() {
        let all = [
            finding("1", Severity::Medium, "A"),
            finding("2", Severity::Low, "A"),
            finding("3", Severity::Low, "B"),
            finding("4", Severity::Low, "A"),
            finding("5", Severity::Low, "B"),
            finding("6", Severity::Low, "A"),
        ];
        let shown: Vec<&Finding> = all.iter().collect();
        let ids: Vec<Vec<&str>> = groups(&shown).iter().map(|g| g.iter().map(|f| f.id.as_str()).collect()).collect();
        assert_eq!(ids, [vec!["1"], vec!["2", "4", "6"], vec!["3"], vec!["5"]]);
    }

    #[test]
    fn paths_are_shortened_to_the_file() {
        assert_eq!(short(r"C:\a\b.exe"), "b.exe");
        assert_eq!(short(r"C:\a\"), "a");
        assert_eq!(short("plain"), "plain");
    }
}
