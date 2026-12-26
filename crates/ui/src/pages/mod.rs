//! The pages.

mod changes;
mod findings;
mod network;
mod overview;
mod performance;
mod recording;
mod reports;
mod scan;
mod selftest;
mod trusted;

use crate::app::{App, Page, Source};
use crate::grid::Grid;
use crate::model::Data;
use crate::theme::icon;
use crate::widgets;
use eframe::egui::Ui;

pub fn show(app: &mut App, ui: &mut Ui) {
    match app.page {
        Page::Overview => overview::show(app, ui),
        Page::Findings => findings::show(app, ui),
        Page::Performance => performance::show(app, ui),
        Page::Network => network::show(app, ui),
        Page::Changes => changes::show(app, ui),
        Page::Scan => scan::show(app, ui),
        Page::Reports => reports::show(app, ui),
        Page::Recording => recording::show(app, ui),
        Page::Trusted => trusted::show(app, ui),
        Page::SelfTest => selftest::show(app, ui),
    }
}

/// Runs `f` with the history, or says why there is none. The history is taken out meanwhile, so the
/// page can change the rest of the app.
fn with_data(app: &mut App, ui: &mut Ui, f: impl FnOnce(&mut App, &mut Ui, &Data)) {
    match app.data.take() {
        Some(Ok(d)) => {
            f(app, ui, &d);
            // Another history could have been asked for in the meantime.
            if app.data.is_none() && app.dir().is_none_or(|now| now == d.dir) {
                app.data = Some(Ok(d));
            }
        }
        Some(Err(e)) => {
            missing(app, ui, &e);
            app.data = Some(Err(e));
        }
        None => {
            ui.add_space(60.0);
            ui.vertical_centered(|ui| {
                ui.spinner();
                widgets::small(ui, "Reading the history…");
            });
        }
    }
}

fn missing(app: &mut App, ui: &mut Ui, why: &str) {
    let service = matches!(app.source, Some(Source::Service));
    widgets::card(ui, |ui| {
        widgets::empty(ui, icon::RECORD, "No history to show", why);
        ui.vertical_centered(|ui| {
            let text = if service { "Set up the service" } else { "Start recording" };
            if widgets::primary(ui, icon::RECORD, text, true).clicked() {
                app.page = Page::Recording;
            }
            ui.add_space(8.0);
            if widgets::button(ui, icon::SCAN, "Scan once instead", true).clicked() {
                app.page = Page::Scan;
            }
            ui.add_space(40.0);
        });
    });
}

/// A table that asks before it adds a program to the trusted ones.
fn table(app: &mut App, ui: &mut Ui, id: &'static str, grid: &Grid, height: f32) {
    let state = app.grids.entry(id).or_default();
    if let Some(t) = grid.show(ui, id, state, height) {
        app.ask_trust(t);
    }
}

/// What is left of the window for a list, inside a card.
fn rest(ui: &Ui) -> f32 {
    (ui.available_height() - 48.0).max(160.0)
}
