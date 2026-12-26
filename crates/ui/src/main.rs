//! The window of WinSentinel.
//!
//! It shows the history and the reports, and starts the command line for everything that takes a
//! look at the PC or changes the service. It has no network access and opens no port.
#![forbid(unsafe_code)]
#![windows_subsystem = "windows"]

mod app;
mod chart;
mod grid;
mod jobs;
mod model;
mod pages;
#[cfg(feature = "shots")]
mod shots;
mod theme;
mod trusted;
mod widgets;

use eframe::egui;

/// A shield in the accent color, drawn here so that no picture file is needed.
fn window_icon() -> egui::IconData {
    const N: u32 = 64;
    let mut rgba = Vec::with_capacity((N * N * 4) as usize);
    for i in 0..N * N {
        let (x, y) = ((i % N) as f32 / N as f32 * 2.0 - 1.0, (i / N) as f32 / N as f32);
        // Straight sides at the top, which come together in a point at the bottom.
        let half = if y < 0.45 { 0.78 } else { 0.78 * (1.0 - ((y - 0.45) / 0.5).powi(2)).max(0.0).sqrt() };
        let inside = (0.06..0.95).contains(&y) && x.abs() < half;
        let eye = (x * x + ((y - 0.42) * 2.0).powi(2)).sqrt();
        let light = inside && (0.30..0.46).contains(&eye) || inside && eye < 0.14;
        rgba.extend(if light {
            [0xEA, 0xF7, 0xF2, 255]
        } else if inside {
            [0x0E, 0x7C, 0x66, 255]
        } else {
            [0; 4]
        });
    }
    egui::IconData { rgba, width: N, height: N }
}

fn main() -> eframe::Result {
    // Without this protection the app works as well, so a failure is no reason to stop.
    drop(winsentinel_collectors::harden());
    let viewport = egui::ViewportBuilder::default()
        .with_title("WinSentinel")
        .with_app_id("WinSentinel")
        .with_icon(window_icon())
        .with_inner_size([1280.0, 840.0])
        .with_min_inner_size([980.0, 660.0]);
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    eframe::run_native("WinSentinel", options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))))
}
