//! Who watches the PC: the Windows service, or this window.

use crate::app::{App, Source};
use crate::jobs::Kind;
use crate::theme::{self, icon};
use crate::widgets::{self, Tone, duration};
use eframe::egui::{self, RichText, ScrollArea, Ui};

pub fn show(app: &mut App, ui: &mut Ui) {
    service(app, ui);
    ui.add_space(14.0);
    own(app, ui);
}

fn service(app: &mut App, ui: &mut Ui) {
    widgets::card(ui, |ui| {
        widgets::heading(ui, "Windows service");
        widgets::text2(
            ui,
            "Watches all the time, also before you sign in. It sees everything an administrator can see, and only administrators can change its files.",
        );
        ui.add_space(8.0);
        let busy = app.running.contains_key(&Kind::Install) || app.running.contains_key(&Kind::Uninstall);
        let s = match app.service.take() {
            Some(Ok(s)) => s,
            other => {
                match &other {
                    Some(Err(e)) => widgets::notice(ui, Tone::Bad, e),
                    _ => drop(ui.spinner()),
                }
                app.service = other;
                return;
            }
        };
        match &s.installed {
            None => widgets::status(ui, "Not installed", Tone::Plain),
            Some(i) => {
                let (text, tone) =
                    if i.running { ("Running", Tone::Good) } else { ("Installed, but not running", Tone::Bad) };
                widgets::status(ui, text, tone);
                ui.add_space(6.0);
                let start = if i.automatic { "With Windows" } else { "Not by itself" };
                let rights = if i.privileges.is_empty() {
                    "All of them. They were not reduced".into()
                } else {
                    format!("Only {}", i.privileges.join(", "))
                };
                let facts = [
                    ("Starts", start.to_owned(), false),
                    ("Account", i.account.clone(), false),
                    ("Rights", rights, false),
                    ("Process", if i.running { i.pid.to_string() } else { "–".into() }, false),
                    ("Program", s.places.program.display().to_string(), true),
                    ("History", s.places.data.display().to_string(), true),
                ];
                widgets::columns(ui, facts.len(), 240.0, 18.0, |ui, n| {
                    if let Some((l, v, code)) = facts.get(n) {
                        widgets::fact(ui, l, v, *code);
                    }
                });
                if s.problems.is_empty() {
                    widgets::notice(
                        ui,
                        Tone::Good,
                        "Protected: only administrators can change its program and its history.",
                    );
                }
                for p in &s.problems {
                    widgets::notice(ui, Tone::Bad, p);
                }
                if s.outdated {
                    ui.add_space(4.0);
                    widgets::notice(
                        ui,
                        Tone::Plain,
                        "The installed program differs from the one next to this window. Update the service to use the same version.",
                    );
                }
            }
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if busy {
                ui.spinner();
                widgets::text2(ui, "Working in its own window…");
                return;
            }
            match &s.installed {
                None => {
                    if widgets::primary(ui, icon::SHIELD, "Install…", true).clicked() {
                        app.ask_service(Kind::Install);
                    }
                }
                Some(_) => {
                    let label = if s.outdated { "Update…" } else { "Install again…" };
                    let clicked = if s.outdated {
                        widgets::primary(ui, icon::REFRESH, label, true).clicked()
                    } else {
                        widgets::button(ui, icon::REFRESH, label, true).clicked()
                    };
                    if clicked {
                        app.ask_service(Kind::Install);
                    }
                    if widgets::button(ui, icon::DELETE, "Remove…", true).clicked() {
                        app.ask_service(Kind::Uninstall);
                    }
                }
            }
            if s.places.data.is_dir() && widgets::quiet(ui, icon::FOLDER, "Open its folder").clicked() {
                app.out.show_folder(s.places.data.clone());
            }
        });
        if app.service.is_none() {
            app.service = Some(Ok(s));
        }
    });
}

fn own(app: &mut App, ui: &mut Ui) {
    let covered = matches!(&app.service, Some(Ok(s)) if s.installed.as_ref().is_some_and(|i| i.running));
    widgets::card(ui, |ui| {
        widgets::heading(ui, "Record with this window");
        widgets::text2(
            ui,
            "Watches while this window is open, with your own rights, and keeps its own history. No installation needed.",
        );
        if covered {
            widgets::small(ui, "The service is recording already and sees more, so you don't need this.");
        }
        ui.add_space(8.0);
        if let Some(r) = app.running.get(&Kind::Watch) {
            widgets::status(ui, &format!("Recording for {}", duration(r.since.elapsed().as_secs() as i64)), Tone::Good);
            ui.add_space(6.0);
            log(ui, &r.lines);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if r.stopping() {
                    ui.spinner();
                    widgets::text2(ui, "Saving and stopping…");
                } else if widgets::button(ui, icon::STOP, "Stop recording", true).clicked() {
                    r.stop();
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            ui.label("Take a sample every");
            ui.add(egui::DragValue::new(&mut app.watch_interval).range(10..=300).suffix(" s"));
        });
        if app.trusted.as_ref().is_ok_and(|l| !l.is_empty()) {
            ui.checkbox(&mut app.watch_trusted, "Use my trusted programs");
        }
        ui.checkbox(&mut app.watch_domains, "Keep every full domain name, also for browsers");
        if app.watch_domains {
            widgets::notice(
                ui,
                Tone::Warn,
                "This records which websites you visit. Anyone who can read your files can read that too.",
            );
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let Ok(home) = crate::jobs::home() else { return };
            let dir = home.join("data");
            if widgets::button(ui, icon::PLAY, "Start recording", true).clicked() {
                let r = app.out.watch(
                    app.watch_interval,
                    app.watch_domains,
                    dir.clone(),
                    app.trusted_list(app.watch_trusted),
                );
                app.start(Kind::Watch, r);
            }
            if dir.is_dir() && widgets::quiet(ui, icon::HISTORY, "Show your own history").clicked() {
                app.source = Some(Source::Own);
                app.data = None;
                app.page = crate::app::Page::Overview;
                app.reload();
            }
        });
    });
}

/// What a running command writes.
pub fn log(ui: &mut Ui, lines: &[String]) {
    let t = theme::of(ui);
    egui::Frame::new().fill(t.raised).corner_radius(8.0).inner_margin(12.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ScrollArea::vertical().max_height(180.0).stick_to_bottom(true).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if lines.is_empty() {
                widgets::small(ui, "Starting…");
            }
            for l in lines {
                ui.add(egui::Label::new(RichText::new(l).font(theme::mono(12.5)).color(t.text2)).wrap());
            }
        });
    });
}
