//! Look at the PC once, and read the result or an earlier one.

use super::findings;
use super::{rest, table};
use crate::app::{App, Page};
use crate::jobs::{Kind, Scan};
use crate::model::Report;
use crate::theme::{self, icon};
use crate::widgets::{self, Tone};
use eframe::egui::{self, Align, Layout, RichText, ScrollArea, Ui};
use std::path::Path;

pub fn show(app: &mut App, ui: &mut Ui) {
    controls(app, ui);
    ui.add_space(12.0);
    match app.report.take() {
        None => widgets::card(ui, |ui| {
            let text = "A scan takes about 20 seconds. It only reads, and it changes nothing on your PC.";
            widgets::empty(ui, icon::SCAN, "No scan yet", text);
        }),
        Some(Err(e)) => {
            widgets::notice(ui, Tone::Bad, &e);
            app.report = Some(Err(e));
        }
        Some(Ok(r)) => {
            result(app, ui, &r);
            app.report.get_or_insert(Ok(r));
        }
    }
}

/// `scan-20261226T101527Z.json` as `2026-12-26 10:15 UTC`.
fn title(file: &Path) -> String {
    let name = file.file_stem().unwrap_or_default().to_string_lossy();
    let s = name.strip_prefix("scan-").unwrap_or(&name);
    match (s.get(0..4), s.get(4..6), s.get(6..8), s.get(9..11), s.get(11..13)) {
        (Some(y), Some(m), Some(d), Some(h), Some(min)) => format!("{y}-{m}-{d} {h}:{min} UTC"),
        _ => name.into_owned(),
    }
}

fn controls(app: &mut App, ui: &mut Ui) {
    widgets::card(ui, |ui| {
        if let Some(r) = app.running.get(&Kind::Scan) {
            let secs = r.since.elapsed().as_secs_f32();
            let all = app.scan_seconds as f32 + 12.0;
            ui.horizontal(|ui| {
                let text = if r.admin { "Scanning in its own window…" } else { "Scanning…" };
                ui.label(RichText::new(text).font(theme::strong(15.0)));
                widgets::small(ui, format!("{secs:.0} of about {all:.0} s"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !r.admin && widgets::button(ui, icon::STOP, "Stop", !r.stopping()).clicked() {
                        r.stop();
                    }
                });
            });
            let t = theme::of(ui);
            ui.add(egui::ProgressBar::new((secs / all).min(0.97)).desired_height(8.0).fill(t.accent));
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
            return;
        }
        let wide = ui.available_width() > 860.0;
        ui.horizontal(|ui| {
            let mut admin = None;
            if widgets::primary(ui, icon::SCAN, "Scan now", true).clicked() {
                admin = Some(false);
            }
            let hint =
                "Sees more: programs of other accounts, protected settings and the event log. Windows asks you first.";
            if widgets::button(ui, icon::SHIELD, "Scan as administrator", true).on_hover_text(hint).clicked() {
                admin = Some(true);
            }
            if let Some(admin) = admin {
                let scan = Scan { seconds: app.scan_seconds, admin, trusted: app.trusted_list(app.scan_trusted) };
                let r = app.out.scan(scan);
                app.start(Kind::Scan, r);
            }
            ui.add_space(10.0);
            ui.label("Measure for");
            ui.add(egui::DragValue::new(&mut app.scan_seconds).range(1..=300).suffix(" s")).on_hover_text(
                "Longer measuring makes the speed values steadier. Drag, or click and type: 1 to 300 seconds.",
            );
            if app.trusted.as_ref().is_ok_and(|l| !l.is_empty()) {
                ui.add_space(6.0);
                ui.checkbox(&mut app.scan_trusted, "Use my trusted programs");
            }
            if wide {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| earlier(app, ui));
            }
        });
        if !wide {
            ui.add_space(4.0);
            ui.horizontal(|ui| earlier(app, ui));
        }
    });
}

/// Choose an earlier report.
fn earlier(app: &mut App, ui: &mut Ui) {
    if widgets::icon_button(ui, icon::FOLDER, "Open the folder with the reports").clicked()
        && let Ok(home) = crate::jobs::home()
    {
        app.out.show_folder(home.join("reports"));
    }
    let now = match &app.report {
        Some(Ok(r)) => title(&r.file),
        _ => "Earlier scans".into(),
    };
    egui::ComboBox::from_id_salt("reports").selected_text(now).width(190.0).show_ui(ui, |ui| {
        for f in app.reports.iter().take(40) {
            if ui.selectable_label(false, title(f)).clicked() {
                app.out.open_report(f.clone());
            }
        }
        if ui.selectable_label(false, "Another file…").clicked() {
            app.out.choose_report();
        }
    });
}

fn result(app: &mut App, ui: &mut Ui, r: &Report) {
    let tab = app.tabs.entry(Page::Scan).or_default();
    let named = |n: &str, g: &crate::grid::Grid| format!("{n} {}", g.rows.len());
    let names = [
        format!("Findings {}", r.findings.len()),
        "Speed".to_owned(),
        named("Processes", &r.processes),
        named("Startup", &r.startup),
        named("Settings", &r.settings),
        named("Programs", &r.apps),
        named("Connections", &r.connections),
        named("Ports", &r.listening),
        named("Checks", &r.checks),
    ];
    let options: Vec<(usize, &str)> = names.iter().enumerate().map(|(i, n)| (i, n.as_str())).collect();
    ScrollArea::horizontal().id_salt("tabs").show(ui, |ui| {
        widgets::segmented(ui, tab, &options);
    });
    let tab = *tab;
    let rights =
        if r.elevated { "as administrator" } else { "without administrator rights, so some checks are incomplete" };
    widgets::small(ui, format!("Scan of {} UTC, {rights}", r.started));
    ui.add_space(4.0);
    let (id, grid, text) = match tab {
        0 => {
            let height = ui.available_height();
            findings::list(ui, &r.findings, &mut app.scan_findings, height, false);
            return;
        }
        1 => {
            speed(ui, r);
            return;
        }
        2 => (
            "processes",
            &r.processes,
            "What ran during the scan. Choose a program to see its path, command line and signature, or to trust it.",
        ),
        3 => (
            "startup",
            &r.startup,
            "Everything that Windows starts by itself: run keys, startup folders, services, drivers, tasks and hidden places.",
        ),
        4 => ("settings", &r.settings, "Settings that protect your PC. WinSentinel only reads them."),
        5 => ("apps", &r.apps, "Installed programs, with a suggestion for each. WinSentinel removes nothing."),
        6 => ("connections", &r.connections, "Connections that were open during the scan."),
        7 => ("listening", &r.listening, "Programs that wait for connections."),
        _ => ("checks", &r.checks, "What was checked, and what could not be."),
    };
    widgets::card(ui, |ui| {
        widgets::small(ui, text);
        ui.add_space(4.0);
        let height = rest(ui);
        table(app, ui, id, grid, height);
    });
}

fn speed(ui: &mut Ui, r: &Report) {
    ScrollArea::vertical().id_salt("speed").auto_shrink([false, false]).show(ui, |ui| {
        widgets::card(ui, |ui| {
            let t = theme::of(ui);
            egui::Grid::new("facts").num_columns(2).min_col_width(230.0).spacing([24.0, 10.0]).show(ui, |ui| {
                for (l, v) in &r.facts {
                    ui.vertical(|ui| ui.label(RichText::new(l).color(t.text2)));
                    ui.vertical(|ui| {
                        for line in v.lines() {
                            ui.label(RichText::new(line).color(t.text));
                        }
                    });
                    ui.end_row();
                }
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_names_become_dates() {
        assert_eq!(title(Path::new(r"C:\r\scan-20261226T101527Z.json")), "2026-12-26 10:15 UTC");
        assert_eq!(title(Path::new("other.json")), "other");
        assert_eq!(title(Path::new("scan-\u{e9}\u{e9}\u{e9}.json")), "scan-\u{e9}\u{e9}\u{e9}");
    }
}
