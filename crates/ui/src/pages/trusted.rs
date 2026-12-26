//! The programs you trust.

use crate::app::{App, Dialog, trusted_file};
use crate::theme::{self, icon};
use crate::trusted::Entry;
use crate::widgets::{self, Tone};
use eframe::egui::{Align, Label, Layout, RichText, Stroke, Ui};

pub fn show(app: &mut App, ui: &mut Ui) {
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            widgets::heading(ui, "Your list");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let usable = app.trusted.is_ok();
                if widgets::primary(ui, icon::ADD, "Add a program", usable).clicked() {
                    app.dialog = Some(Dialog::Trust { at: None, entry: Entry::default(), error: None });
                }
            });
        });
        widgets::text2(
            ui,
            "Weak signals about these programs don't count, so your own tools cause fewer findings. Strong signals, such as a file that was changed after signing, are still reported.",
        );
        ui.add_space(8.0);
        match &app.trusted {
            Err(e) => {
                let text = format!("The list can't be read, so nothing is trusted. {e}");
                widgets::notice(ui, Tone::Bad, &text);
            }
            Ok(list) if list.is_empty() => {
                widgets::empty(
                    ui,
                    icon::TRUST,
                    "No trusted programs yet",
                    "Add one here, or choose a process in a scan and press “Trust this program”.",
                );
            }
            Ok(list) => {
                let mut ask = None;
                for (i, e) in list.iter().enumerate() {
                    if let Some(d) = entry(ui, i, e) {
                        ask = Some(d);
                    }
                }
                app.dialog = ask.or(app.dialog.take());
            }
        }
    });
    ui.add_space(14.0);
    widgets::card(ui, |ui| {
        widgets::heading(ui, "Where it counts");
        widgets::text2(
            ui,
            "Scans and recordings from this window use your list. The Windows service does not: every program of yours could change this list, and the service must not depend on that.",
        );
        ui.add_space(4.0);
        if let Some(Ok(s)) = &app.service {
            let file = s.places.data.join("allowlist.json");
            widgets::text2(
                ui,
                "To use it for the service too, copy the file there as administrator, then restart the service or the PC:",
            );
            ui.add(Label::new(RichText::new(file.display().to_string()).font(theme::mono(13.0))).wrap());
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if let Some(dir) = trusted_file().and_then(|f| f.parent().map(|p| p.to_owned()))
                && widgets::quiet(ui, icon::FOLDER, "Open the folder with your list").clicked()
            {
                app.out.show_folder(dir);
            }
            if let Some(Ok(s)) = &app.service
                && s.places.data.is_dir()
                && widgets::quiet(ui, icon::FOLDER, "Open the folder of the service").clicked()
            {
                app.out.show_folder(s.places.data.clone());
            }
        });
    });
}

fn entry(ui: &mut Ui, i: usize, e: &Entry) -> Option<Dialog> {
    let t = theme::of(ui);
    let mut ask = None;
    ui.push_id(i, |ui| {
        let r = ui.horizontal(|ui| {
            ui.set_min_height(48.0);
            ui.vertical(|ui| {
                ui.set_max_width(ui.available_width() - 180.0);
                ui.add_space(4.0);
                ui.add(Label::new(RichText::new(&e.path).font(theme::mono(13.5)).color(t.text)).wrap());
                let by = match (&e.signer, &e.sha256) {
                    (Some(s), Some(_)) => format!("Signed by {s}, and exactly this file"),
                    (Some(s), None) => format!("Signed by {s}"),
                    (None, Some(h)) => format!("Exactly this file: {}…", h.get(..16).unwrap_or(h)),
                    (None, None) => String::new(),
                };
                let note = e.note.as_ref().map(|n| format!("  ·  {n}")).unwrap_or_default();
                widgets::small(ui, format!("{by}{note}"));
                ui.add_space(4.0);
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::quiet(ui, icon::DELETE, "Remove").clicked() {
                    ask = Some(Dialog::Untrust(i));
                }
                if widgets::quiet(ui, "", "Change").clicked() {
                    ask = Some(Dialog::Trust { at: Some(i), entry: e.clone(), error: None });
                }
            });
        });
        ui.painter().hline(ui.max_rect().x_range(), r.response.rect.bottom() + 3.0, Stroke::new(1.0, t.grid));
    });
    ask
}
