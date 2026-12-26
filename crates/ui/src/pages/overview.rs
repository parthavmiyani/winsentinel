//! The start page. It answers five questions: why is the PC slow, what is suspicious, what starts
//! by itself, who talks to the network, and what could be removed or set up better.

use super::with_data;
use crate::app::{App, DAY, Page, link_row};
use crate::chart;
use crate::model::{Area, Data, Finding, Severity};
use crate::theme::{self, icon};
use crate::widgets::{self, Tone, bytes, duration, plural};
use eframe::egui::{Label, RichText, Ui};
use winsentinel_core::history::Point;
use winsentinel_core::inventory::What;

pub fn show(app: &mut App, ui: &mut Ui) {
    with_data(app, ui, |app, ui, d| {
        verdict(app, ui, d);
        ui.add_space(14.0);
        numbers(ui, d);
        ui.add_space(14.0);
        answers(app, ui, d);
        ui.add_space(14.0);
        trouble(app, ui, d);
        widgets::small(
            ui,
            "WinSentinel supplements Defender and does not replace it. It works like a normal program, so it can miss malware that hides in the Windows kernel.",
        );
    });
}

fn count(d: &Data, s: Severity) -> usize {
    d.findings.iter().filter(|f| f.severity == s).count()
}

fn verdict(app: &mut App, ui: &mut Ui, d: &Data) {
    let t = theme::of(ui);
    let urgent = count(d, Severity::Critical) + count(d, Severity::High);
    let later = count(d, Severity::Medium);
    let worst = d.findings.iter().map(|f| f.severity).max();
    let title = match (urgent, later) {
        (0, 0) => "Nothing important was found".to_owned(),
        (0, 1) => "Nothing urgent, 1 finding for later".to_owned(),
        (0, n) => format!("Nothing urgent, {n} findings for later"),
        (1, _) => "1 finding needs your attention".to_owned(),
        (n, _) => format!("{n} findings need your attention"),
    };
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            match worst.filter(|w| *w >= Severity::Medium) {
                Some(w) => {
                    let (rect, _) = ui.allocate_exact_size([26.0, 30.0].into(), eframe::egui::Sense::hover());
                    widgets::severity_mark(ui.painter(), rect.center(), w, t, 9.0);
                }
                None => drop(widgets::glyph(ui, icon::CHECK, 22.0, t.good)),
            }
            ui.add(Label::new(RichText::new(title).font(theme::strong(22.0)).color(t.text)).wrap());
        });
        let share = if d.history.span_secs > 0 { d.history.covered_secs * 100 / d.history.span_secs } else { 0 };
        let mut about = format!("Watched for {} of this period ({share}%).", duration(d.history.covered_secs));
        if let Some(at) = d.began.as_deref().and_then(chart::parse_local) {
            about += &format!(" The recording began on {}.", chart::when(at));
        }
        if let Some(days) = d.learning {
            about += &format!(
                " WinSentinel is still learning what is normal here: day {} of 7. Serious findings are reported all the same.",
                days + 1
            );
        }
        widgets::text2(ui, about);
        ui.add_space(6.0);
        let watched: Vec<i64> = d.points.iter().map(|p| p.local).collect();
        let shown: Vec<&Finding> = d.findings.iter().filter(|f| f.severity >= Severity::Medium).collect();
        let marks: Vec<(i64, Severity, String)> = shown
            .iter()
            .map(|f| {
                let at = f.seen.as_ref().and_then(|s| chart::parse_local(&s.0)).unwrap_or(d.from);
                (at.max(d.from), f.severity, f.title.clone())
            })
            .collect();
        if let Some(hit) = chart::strip(ui, d.from, d.to, d.step, &watched, &marks) {
            if let Some(f) = shown.get(hit) {
                app.findings.jump(f.id.clone());
            }
            app.page = Page::Findings;
        }
    });
}

fn numbers(ui: &mut Ui, d: &Data) {
    let t = theme::of(ui);
    let last = d.points.last();
    type Pick = fn(&Point) -> Option<f64>;
    let tiles: [(&str, Pick, f64); 4] = [
        ("CPU", |p| p.cpu, 100.0),
        ("Memory", |p| p.ram, 100.0),
        ("Busiest disk", |p| p.disk_busy, 100.0),
        ("GPU", |p| p.gpu, 100.0),
    ];
    widgets::columns(ui, 4, 200.0, 14.0, |ui, i| {
        let Some((name, pick, top)) = tiles.get(i) else { return };
        widgets::card(ui, |ui| {
            let all: Vec<Option<f64>> = d.points.iter().map(pick).collect();
            let known: Vec<f64> = all.iter().flatten().copied().collect();
            ui.label(RichText::new(*name).size(13.0).color(t.text2));
            let now = last.and_then(pick).map_or("–".to_owned(), |v| chart::Unit::Percent.show(v));
            ui.label(RichText::new(now).font(theme::strong(26.0)).color(t.text));
            let avg = known.iter().sum::<f64>() / known.len().max(1) as f64;
            let text = if known.is_empty() {
                "Not measured".into()
            } else {
                format!("{} on average", chart::Unit::Percent.show(avg))
            };
            widgets::small(ui, text);
            chart::spark(ui, &all, *top, 34.0);
        });
    });
}

fn names<'a>(list: impl Iterator<Item = &'a str>, most: usize) -> String {
    let mut out: Vec<&str> = Vec::new();
    for n in list {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    let more = out.len().saturating_sub(most);
    out.truncate(most);
    let text = out.join(", ");
    if more > 0 { format!("{text} and {more} more") } else { text }
}

/// Findings of one area that matter, and their worst severity.
fn matter(d: &Data, area: Area) -> (Vec<&Finding>, Option<Severity>) {
    let list: Vec<&Finding> = d.findings.iter().filter(|f| f.area == area && f.severity >= Severity::Medium).collect();
    let worst = list.iter().map(|f| f.severity).max();
    (list, worst)
}

fn answers(app: &mut App, ui: &mut Ui, d: &Data) {
    let mut go = None;
    widgets::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let (speed, speed_worst) = matter(d, Area::Speed);
        let first = d.apps.rows.first().map(|r| r.cells.iter().take(2).map(|c| c.text.as_str()).collect::<Vec<_>>());
        let top = first.map(|c| {
            format!("{} uses the most CPU ({} on average).", c.first().unwrap_or(&""), c.last().unwrap_or(&""))
        });
        let slow = if speed.is_empty() {
            format!("Nothing slowed it down much. {}", top.unwrap_or_default())
        } else {
            format!(
                "{}: {}. {}",
                plural(speed.len(), "cause"),
                names(speed.iter().map(|f| f.title.as_str()), 3),
                top.unwrap_or_default()
            )
        };
        if link_row(ui, "Why is my PC slow?", &slow, speed_worst) {
            go = Some(Page::Performance);
        }

        let (odd, odd_worst) = matter(d, Area::Security);
        let odd_text = if odd.is_empty() {
            "Nothing that stands out.".to_owned()
        } else {
            format!("{}: {}.", plural(odd.len(), "finding"), names(odd.iter().map(|f| f.title.as_str()), 3))
        };
        if link_row(ui, "Is anything suspicious?", &odd_text, odd_worst) {
            app.findings.jump(odd.first().map(|f| f.id.clone()).unwrap_or_default());
            app.findings.area = Some(Area::Security);
            go = Some(Page::Findings);
        }

        let c = &d.history.changes;
        let replaced = c.iter().filter(|x| x.1.what == What::Replaced).count();
        let changed = if c.is_empty() {
            "Nothing changed in startup, services, settings or programs.".to_owned()
        } else {
            let mut s =
                format!("{} recorded: {}", plural(c.len(), "change"), names(c.iter().map(|x| x.1.name.as_str()), 3));
            s += ".";
            if replaced > 0 {
                s += &format!(" {} replaced by another maker's.", plural(replaced, "file"));
            }
            s
        };
        if link_row(ui, "What changed?", &changed, (replaced > 0).then_some(Severity::High)) {
            go = Some(Page::Changes);
        }

        let net = &d.programs.rows;
        let busiest = names(net.iter().filter_map(|r| r.cells.first()).map(|c| c.text.as_str()), 3);
        let open = plural(d.ports.rows.len(), "program");
        let net_text = if net.is_empty() {
            "No connections were recorded.".to_owned()
        } else {
            format!("Mostly {busiest}. {open} can be reached from other devices, unless the firewall blocks it.")
        };
        if link_row(ui, "Who uses the network?", &net_text, None) {
            go = Some(Page::Network);
        }

        let minor: Vec<&Finding> = d
            .findings
            .iter()
            .filter(|f| f.area == Area::Programs || f.setting && f.severity == Severity::Low)
            .collect();
        let weak = if minor.is_empty() {
            "Nothing was found.".to_owned()
        } else {
            format!("{}: {}.", plural(minor.len(), "minor point"), names(minor.iter().map(|f| f.title.as_str()), 3))
        };
        if link_row(ui, "Bloatware or weak settings?", &weak, minor.iter().map(|f| f.severity).max()) {
            app.findings.jump(minor.first().map(|f| f.id.clone()).unwrap_or_default());
            go = Some(Page::Findings);
        }
    });
    if let Some(p) = go {
        app.page = p;
    }
}

/// Problems with the monitoring itself. These must not be overlooked.
fn trouble(app: &App, ui: &mut Ui, d: &Data) {
    let log = &d.history.log;
    if !log.problems.is_empty() || log.stray_lines > 0 {
        let text = format!(
            "The log files don't match the database. Someone or something may have changed them. {}",
            log.problems.join(" ")
        );
        widgets::notice(ui, Tone::Bad, text.trim());
        ui.add_space(8.0);
    }
    if let Some(Ok(s)) = &app.service {
        for p in &s.problems {
            widgets::notice(ui, Tone::Bad, &format!("The service is not protected: {p}"));
            ui.add_space(8.0);
        }
    }
    let skipped: Vec<_> = d.history.not_checked.iter().flatten().filter(|n| n.skipped).collect();
    if !skipped.is_empty() {
        let list = names(skipped.iter().map(|n| n.what.as_str()), 4);
        widgets::notice(
            ui,
            Tone::Plain,
            &format!("Not checked at the last hourly check: {list}. The full report says why."),
        );
        ui.add_space(8.0);
    }
    if d.history.span_secs <= DAY
        && let Some(cpu) = d.history.self_cpu_avg
    {
        let cost = format!(
            "WinSentinel itself used {cpu:.2}% CPU and at most {} of memory.",
            bytes(d.history.self_private_max)
        );
        widgets::small(ui, cost);
    }
}
