//! How busy the PC was, and with what.

use super::{table, with_data};
use crate::app::{App, Page};
use crate::chart::{Line, Unit};
use crate::model::{Area, Data, Severity};
use crate::widgets::{self};
use eframe::egui::Ui;
use winsentinel_core::history::Point;

type Pick = fn(&Point) -> Option<f64>;

const MAIN: [(&str, Unit, Pick, Option<f64>); 4] = [
    ("CPU", Unit::Percent, |p| p.cpu, Some(100.0)),
    ("Memory", Unit::Percent, |p| p.ram, Some(100.0)),
    ("Busiest disk", Unit::Percent, |p| p.disk_busy, Some(100.0)),
    ("GPU", Unit::Percent, |p| p.gpu, Some(100.0)),
];
const MORE: [(&str, Unit, Pick, Option<f64>); 4] = [
    ("Reserved memory", Unit::Percent, |p| p.commit, Some(100.0)),
    ("Disk answer time", Unit::Millis, |p| p.disk_latency_ms, None),
    ("Programs started", Unit::PerMinute, |p| p.started, None),
    ("WinSentinel's own CPU use", Unit::Percent, |p| p.self_cpu, None),
];

pub fn show(app: &mut App, ui: &mut Ui) {
    with_data(app, ui, |app, ui, d| {
        causes(app, ui, d);
        let tab = app.tabs.entry(Page::Performance).or_default();
        widgets::segmented(ui, tab, &[(0, "Main"), (1, "More measurements"), (2, "As a table")]);
        let tab = *tab;
        ui.add_space(8.0);
        let mut at = app.at.take();
        match tab {
            2 => as_table(ui, d),
            n => charts(ui, d, if n == 0 { &MAIN } else { &MORE }, &mut at),
        }
        let inside = ui.input(|i| i.pointer.has_pointer());
        app.at = at.filter(|_| inside);
        ui.add_space(14.0);
        widgets::card(ui, |ui| {
            widgets::heading(ui, "Programs that used the most");
            widgets::small(
                ui,
                "CPU and disk are averages over the whole period; memory counts only while a program ran. Processes with the same name are added up.",
            );
            ui.add_space(6.0);
            table(app, ui, "apps-top", &d.apps, 460.0);
        });
    });
}

fn causes(app: &mut App, ui: &mut Ui, d: &Data) {
    let list: Vec<_> = d.findings.iter().filter(|f| f.area == Area::Speed && f.severity >= Severity::Medium).collect();
    if list.is_empty() {
        return;
    }
    let mut go = None;
    widgets::card(ui, |ui| {
        widgets::heading(ui, "What slows it down");
        ui.add_space(4.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        for f in list {
            if crate::app::link_row(ui, &f.title, &f.reason, Some(f.severity)) {
                go = Some(f.id.clone());
            }
        }
    });
    ui.add_space(14.0);
    if let Some(id) = go {
        app.findings.jump(id);
        app.page = Page::Findings;
    }
}

fn charts(ui: &mut Ui, d: &Data, list: &[(&str, Unit, Pick, Option<f64>); 4], at: &mut Option<i64>) {
    // The charts share the time under the pointer; without a pointer on one of them there is none.
    let before = at.take();
    let mut now = None;
    widgets::columns(ui, 4, 420.0, 14.0, |ui, i| {
        let Some((title, unit, pick, top)) = list.get(i) else { return };
        widgets::card(ui, |ui| {
            let points = d.points.iter().map(|p| (p.local, pick(p))).collect();
            let mut mine = before;
            let line = Line { title, unit: *unit, points, top: *top, from: d.from, to: d.to, step: d.step };
            let hovered = ui.ctx().pointer_hover_pos();
            line.show(ui, 170.0, &mut mine);
            if mine != before || hovered.is_some_and(|h| ui.min_rect().contains(h)) {
                now = mine;
            }
        });
    });
    *at = now;
}

fn as_table(ui: &mut Ui, d: &Data) {
    let show = |v: Option<f64>| v.map_or("–".into(), |v| format!("{v:.1}%"));
    widgets::card(ui, |ui| {
        eframe::egui::Grid::new("trend").num_columns(7).min_col_width(92.0).spacing([24.0, 8.0]).striped(false).show(
            ui,
            |ui| {
                for h in ["From", "CPU", "CPU peak", "Memory", "Disk", "GPU", "Started"] {
                    widgets::small(ui, h);
                }
                ui.end_row();
                for r in &d.history.trend {
                    ui.label(&r.label);
                    for v in [r.cpu_avg, r.cpu_max, r.ram_avg, r.disk_avg, r.gpu_avg] {
                        ui.label(show(v));
                    }
                    ui.label(r.started.to_string());
                    ui.end_row();
                }
            },
        );
    });
}
