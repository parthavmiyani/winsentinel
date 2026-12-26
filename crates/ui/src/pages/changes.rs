//! What changed in the setup of the PC.

use super::{rest, table, with_data};
use crate::app::{App, Page};
use crate::jobs::Kind;
use crate::theme::icon;
use crate::widgets::{self, Tone, plural};
use eframe::egui::{Align, Layout, Ui};

pub fn show(app: &mut App, ui: &mut Ui) {
    with_data(app, ui, |app, ui, d| {
        let tab = app.tabs.entry(Page::Changes).or_default();
        let recorded = format!("Recorded {}", d.changes.rows.len());
        let programs = format!("New unsigned programs {}", d.new_programs.rows.len());
        ui.horizontal(|ui| {
            widgets::segmented(ui, tab, &[(0, recorded.as_str()), (1, "Compare now"), (2, programs.as_str())]);
        });
        let tab = *tab;
        ui.add_space(8.0);
        match tab {
            0 => widgets::card(ui, |ui| {
                widgets::small(
                    ui,
                    "Startup entries, services, drivers, tasks, settings and programs that were added, changed or removed.",
                );
                ui.add_space(4.0);
                let height = rest(ui);
                table(app, ui, "changes", &d.changes, height);
            }),
            1 => compare(app, ui),
            _ => widgets::card(ui, |ui| {
                widgets::small(
                    ui,
                    "Programs without a valid signature that ran for the first time. Many good tools are not signed, so this alone is no reason to worry.",
                );
                ui.add_space(4.0);
                let height = rest(ui);
                table(app, ui, "new-programs", &d.new_programs, height);
            }),
        }
    });
}

fn compare(app: &mut App, ui: &mut Ui) {
    widgets::card(ui, |ui| {
        let running = app.running.get(&Kind::Diff).map(|r| (r.admin, r.since.elapsed().as_secs()));
        ui.horizontal(|ui| {
            if let Some((admin, secs)) = running {
                ui.spinner();
                let text = if admin {
                    "Comparing in its own window…".to_owned()
                } else {
                    format!("Looking at the PC, {secs} s. This takes about 15 seconds…")
                };
                widgets::text2(ui, text);
                if !admin
                    && widgets::button(ui, icon::STOP, "Stop", true).clicked()
                    && let Some(r) = app.running.get(&Kind::Diff)
                {
                    r.stop();
                }
                return;
            }
            let mut admin = None;
            if widgets::primary(ui, icon::REFRESH, "Compare now", true).clicked() {
                admin = Some(false);
            }
            if widgets::button(ui, icon::SHIELD, "Compare as administrator", true).clicked() {
                admin = Some(true);
            }
            if let (Some(admin), Some(dir)) = (admin, app.dir()) {
                let r = app.out.diff(dir, app.span, admin);
                app.start(Kind::Diff, r);
            }
            if let Some(Ok(d)) = &app.diff {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::quiet(ui, icon::SAVE, "Save")
                        .on_hover_text("Save the whole comparison as Markdown")
                        .clicked()
                    {
                        app.out.save("winsentinel-changes.md".into(), d.markdown.clone());
                    }
                });
            }
        });
        ui.add_space(6.0);
        match app.diff.take() {
            None => {
                let text = "Compares the PC as it is now with the last hourly check. As administrator, it also covers what only administrators can read.";
                widgets::text2(ui, text);
            }
            Some(Err(e)) => {
                widgets::notice(ui, Tone::Bad, &e);
                app.diff = Some(Err(e));
            }
            Some(Ok(d)) => {
                let rights = if d.elevated { ", as administrator" } else { "" };
                let text = if d.now.rows.is_empty() {
                    format!("Nothing changed since the last check at {}{rights}.", d.last_check)
                } else {
                    format!("{} since the last check at {}{rights}.", plural(d.now.rows.len(), "change"), d.last_check)
                };
                widgets::text2(ui, text);
                if !d.not_compared.is_empty() {
                    ui.collapsing(format!("{} could not be compared", plural(d.not_compared.len(), "kind")), |ui| {
                        for n in &d.not_compared {
                            widgets::small(ui, n);
                        }
                    });
                }
                ui.add_space(4.0);
                if !d.now.rows.is_empty() {
                    let height = rest(ui);
                    table(app, ui, "diff", &d.now, height);
                }
                app.diff.get_or_insert(Ok(d));
            }
        }
    });
}
