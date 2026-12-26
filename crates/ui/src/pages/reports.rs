//! Text to read, copy or save: the summary for Claude and the full report.

use super::with_data;
use crate::app::{App, DAY, HOUR};
use crate::jobs::Paper;
use crate::theme::{self, icon};
use crate::widgets::{self, Tone};
use eframe::egui::{Align, Frame, Label, Layout, RichText, ScrollArea, Ui};

pub fn show(app: &mut App, ui: &mut Ui) {
    with_data(app, ui, |app, ui, _| {
        let claude = app.paper == Paper::Claude;
        let mut missing = false;
        // The empty text holds the place, so that it is asked for only once.
        app.papers.entry(claude).or_insert_with(|| {
            missing = true;
            Ok(String::new())
        });
        if let (true, Some(dir)) = (missing, app.dir()) {
            app.out.paper(app.paper, dir, app.span);
        }
        let text = app.papers.get(&claude).cloned();
        ui.horizontal(|ui| {
            widgets::segmented(
                ui,
                &mut app.paper,
                &[(Paper::Claude, "Summary for Claude"), (Paper::Full, "Full report")],
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let Some(Ok(text)) = &text else { return };
                let ready = !text.is_empty();
                match widgets::copy(ui, true, ready, text) {
                    Some(true) => app.note(Tone::Good, "Copied. You can paste it into a chat."),
                    Some(false) => app.note(Tone::Bad, "Could not copy. Another program is using the clipboard."),
                    None => {}
                }
                if widgets::button(ui, icon::SAVE, "Save…", ready).clicked() {
                    let span = match app.span {
                        HOUR => "1h",
                        DAY => "24h",
                        s if s == 7 * DAY => "7d",
                        _ => "30d",
                    };
                    let name = if claude { "claude" } else { "report" };
                    app.out.save(format!("winsentinel-{name}-{span}.md"), text.clone());
                }
            });
        });
        ui.add_space(4.0);
        widgets::small(
            ui,
            if claude {
                "Short, with your name and the name of your PC taken out. Paths, program names and destinations stay in, so read it before you share it."
            } else {
                "Everything that was recorded in this period. It holds your names, so keep it to yourself."
            },
        );
        ui.add_space(6.0);
        match text {
            Some(Err(e)) => widgets::notice(ui, Tone::Bad, &e),
            Some(Ok(t)) if !t.is_empty() => paper(ui, &t, claude),
            _ => drop(ui.spinner()),
        }
    });
}

/// The text as it is. Only the headings are a little larger, so nothing in it can pretend to be
/// part of the window.
fn paper(ui: &mut Ui, text: &str, claude: bool) {
    let t = theme::of(ui);
    let lines: Vec<&str> = text.lines().collect();
    Frame::new()
        .fill(t.surface)
        .stroke(eframe::egui::Stroke::new(1.0, t.border))
        .corner_radius(10.0)
        .inner_margin(18.0)
        .show(ui, |ui| {
            ScrollArea::vertical().id_salt(("paper", claude)).auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for line in lines {
                    let (font, color) = if line.starts_with('#') {
                        (theme::strong(15.0), t.text)
                    } else {
                        (theme::mono(13.0), t.text2)
                    };
                    if line.is_empty() {
                        ui.add_space(7.0);
                    } else {
                        ui.add(Label::new(RichText::new(line).font(font).color(color)).wrap());
                    }
                }
            });
        });
}
