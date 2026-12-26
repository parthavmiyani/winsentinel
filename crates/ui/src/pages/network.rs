//! Which programs talked to whom, and which ones can be reached.

use super::{rest, table, with_data};
use crate::app::{App, Page};
use crate::widgets::{self, Tone};
use eframe::egui::Ui;

pub fn show(app: &mut App, ui: &mut Ui) {
    with_data(app, ui, |app, ui, d| {
        if d.history.all_connections == Some(false) {
            widgets::notice(
                ui,
                Tone::Plain,
                "This history was recorded without administrator rights, so names, amounts and short connections are missing. The service sees all of them.",
            );
            ui.add_space(8.0);
        }
        let tab = app.tabs.entry(Page::Network).or_default();
        let programs = format!("Programs {}", d.history.net.len());
        let destinations = format!("Destinations {}", d.destinations.rows.len());
        let ports = format!("Open ports {}", d.ports.rows.len());
        widgets::segmented(ui, tab, &[(0, programs.as_str()), (1, destinations.as_str()), (2, ports.as_str())]);
        let tab = *tab;
        ui.add_space(8.0);
        widgets::card(ui, |ui| {
            let (id, grid, text) = match tab {
                0 => (
                    "net-programs",
                    &d.programs,
                    "Only who talked to whom, how often and how much. WinSentinel never looks into the traffic.",
                ),
                1 => ("net-destinations", &d.destinations, "For browsers, websites are only counted, not named."),
                _ => (
                    "net-ports",
                    &d.ports,
                    "Programs that accept connections from other devices, unless the firewall blocks them.",
                ),
            };
            widgets::small(ui, text);
            ui.add_space(4.0);
            let height = rest(ui);
            table(app, ui, id, grid, height);
        });
    });
}
