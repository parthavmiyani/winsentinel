//! Checks that the recording works on this PC.

use super::recording::log;
use crate::app::App;
use crate::jobs::Kind;
use crate::theme::{self, icon};
use crate::widgets::{self, Tone, duration};
use eframe::egui::{self, Align, Label, Layout, RichText, Stroke, Ui, vec2};

/// The lines of `selftest.txt`: a verdict, a check and what was measured.
struct Line {
    tone: Tone,
    verdict: &'static str,
    text: String,
}

fn parse(text: &str) -> (Vec<Line>, Vec<String>) {
    let (mut rows, mut rest) = (Vec::new(), Vec::new());
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let known = [
            ("PASS", Tone::Good, "Passed"),
            ("FAIL", Tone::Bad, "Failed"),
            ("not checked", Tone::Plain, "Not checked"),
        ];
        match known.iter().find_map(|k| Some((k, l.strip_prefix(k.0)?))) {
            Some((k, text)) => rows.push(Line { tone: k.1, verdict: k.2, text: text.trim().to_owned() }),
            None => rest.push(l.to_owned()),
        }
    }
    (rows, rest)
}

pub fn show(app: &mut App, ui: &mut Ui) {
    widgets::card(ui, |ui| {
        widgets::heading(ui, "Does the recording work here?");
        widgets::text2(
            ui,
            "Records for some minutes into a new folder, starts a harmless command every 2 seconds, and checks that all of them were seen. You can go on working. It ends by itself.",
        );
        ui.add_space(8.0);
        if let Some(r) = app.running.get(&Kind::SelfTest) {
            let (secs, all) = (r.since.elapsed().as_secs(), u64::from(app.test_minutes) * 60);
            ui.horizontal(|ui| {
                let text = if r.admin { "Testing in its own window…" } else { "Testing…" };
                ui.label(RichText::new(text).font(theme::strong(15.0)));
                widgets::small(ui, format!("{} of {}", duration(secs as i64), duration(all as i64)));
                if !r.admin && widgets::button(ui, icon::STOP, "Stop", !r.stopping()).clicked() {
                    r.stop();
                }
            });
            let t = theme::of(ui);
            ui.add(egui::ProgressBar::new((secs as f32 / all as f32).min(0.99)).desired_height(8.0).fill(t.accent));
            if !r.admin {
                ui.add_space(6.0);
                log(ui, &r.lines);
            }
            return;
        }
        ui.horizontal(|ui| {
            let mut admin = None;
            if widgets::primary(ui, icon::SHIELD, "Test as administrator", true).clicked() {
                admin = Some(true);
            }
            if widgets::button(ui, icon::PLAY, "Test without", true)
                .on_hover_text("Skips the checks that need administrator rights")
                .clicked()
            {
                admin = Some(false);
            }
            ui.add_space(8.0);
            ui.label("Duration");
            ui.add(egui::DragValue::new(&mut app.test_minutes).range(6..=60).suffix(" min"));
            if let Some(admin) = admin {
                let r = app.out.self_test(app.test_minutes, admin);
                app.start(Kind::SelfTest, r);
            }
        });
    });
    let Some(text) = &app.self_test else { return };
    ui.add_space(14.0);
    widgets::card(ui, |ui| {
        let t = theme::of(ui);
        let (rows, rest) = parse(text);
        ui.horizontal(|ui| {
            widgets::heading(ui, "Result");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::copy(ui, false, true, text);
            });
        });
        ui.add_space(4.0);
        for r in &rows {
            let line = ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(vec2(116.0, 20.0), Layout::left_to_right(Align::Center), |ui| {
                    ui.set_width(116.0);
                    widgets::status(ui, r.verdict, r.tone);
                });
                ui.add(Label::new(RichText::new(&r.text).color(t.text)).wrap());
            });
            ui.painter().hline(ui.max_rect().x_range(), line.response.rect.bottom() + 3.0, Stroke::new(1.0, t.grid));
        }
        ui.add_space(6.0);
        for r in rest {
            widgets::small(ui, r);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_are_told_from_other_lines() {
        let (rows, rest) = parse("Self-test\n\nPASS  A sample: 14\nFAIL  Hourly: 1\nnot checked Names\n");
        assert_eq!(rows.iter().map(|r| r.verdict).collect::<Vec<_>>(), ["Passed", "Failed", "Not checked"]);
        assert_eq!((rows.first().map(|r| r.text.as_str()), rest.len()), (Some("A sample: 14"), 1));
    }
}
