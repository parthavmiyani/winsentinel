//! Draws the pages into picture files, to check how they look. Not part of the normal program.
//! `winsentinel-ui --shots <folder> [light|dark] [small] [--data <folder with a history>]`

use crate::app::{App, Page};
use crate::jobs::Kind;
use eframe::egui::{self, ThemePreference, ViewportCommand};
use std::path::PathBuf;

/// Which picture is next, and where the pictures go.
pub struct Shots {
    dir: PathBuf,
    theme: ThemePreference,
    next: usize,
    wait: u32,
    small: bool,
}

impl Shots {
    /// `None` unless the program was started with `--shots`.
    pub fn from_args() -> Option<Self> {
        let args: Vec<String> = std::env::args().collect();
        let at = args.iter().position(|a| a == "--shots")?;
        let dark = args.get(at + 2).is_some_and(|t| t == "dark");
        let theme = if dark { ThemePreference::Dark } else { ThemePreference::Light };
        Some(Self { dir: args.get(at + 1)?.into(), theme, next: 0, wait: 0, small: args.iter().any(|a| a == "small") })
    }
}

/// The history to show, if not that of this PC. The `demo_history` example of `storage` makes one.
pub fn folder() -> Option<PathBuf> {
    std::env::args_os().skip_while(|a| a != "--data").nth(1).map(Into::into)
}

/// File name, page, tab, and what else to set up.
type Shot = (&'static str, Page, usize, fn(&mut App));

fn list() -> Vec<Shot> {
    fn none(_: &mut App) {}
    fn row(id: &'static str) -> impl Fn(&mut App) {
        move |a| a.grids.entry(id).or_default().chosen = Some(3)
    }
    vec![
        ("01-overview", Page::Overview, 0, none),
        ("02-findings", Page::Findings, 0, |a| {
            let first = a.data.as_ref().and_then(|d| d.as_ref().ok()).and_then(|d| d.findings.first());
            let id = first.map(|f| f.id.clone()).unwrap_or_default();
            a.findings.jump(id);
        }),
        ("02-findings-last", Page::Findings, 0, |a| {
            let last =
                a.data.as_ref().and_then(|d| d.as_ref().ok()).and_then(|d| d.findings.last()).map(|f| f.id.clone());
            a.findings.jump(last.unwrap_or_default());
        }),
        ("03-performance", Page::Performance, 0, |a| a.at = None),
        ("04-performance-more", Page::Performance, 1, none),
        ("05-performance-table", Page::Performance, 2, none),
        ("06-network", Page::Network, 0, |a| row("net-programs")(a)),
        ("07-destinations", Page::Network, 1, none),
        ("08-ports", Page::Network, 2, none),
        ("09-changes", Page::Changes, 0, none),
        ("10-compare", Page::Changes, 1, none),
        ("11-new-programs", Page::Changes, 2, none),
        ("12-scan", Page::Scan, 0, none),
        ("13-scan-speed", Page::Scan, 1, none),
        ("14-scan-processes", Page::Scan, 2, |a| row("processes")(a)),
        ("15-scan-startup", Page::Scan, 3, none),
        ("16-scan-settings", Page::Scan, 4, none),
        ("17-scan-programs", Page::Scan, 5, none),
        ("18-scan-checks", Page::Scan, 8, none),
        ("19-reports", Page::Reports, 0, none),
        ("20-recording", Page::Recording, 0, none),
        ("21-trusted", Page::Trusted, 0, none),
        ("22-selftest", Page::SelfTest, 0, |a| {
            a.self_test = Some("PASS  A sample every 30 seconds: 14 samples\nnot checked Names of destinations: needs administrator rights\nFAIL  Hourly checks: ran 1 times\nOwn cost: 0.3% CPU".into());
        }),
        ("23-install", Page::Recording, 0, |a| a.ask_service(Kind::Install)),
        ("24-trust", Page::Trusted, 0, |a| {
            a.dialog = Some(crate::app::Dialog::Trust {
                at: None,
                entry: crate::trusted::Entry::default(),
                error: Some("path must be absolute and at least two levels deep".into()),
            });
        }),
    ]
}

pub fn step(app: &mut App, ctx: &egui::Context) {
    let Some(mut s) = app.shots.take() else { return };
    ctx.set_theme(s.theme);
    if s.small && s.wait == 5 {
        ctx.send_viewport_cmd(ViewportCommand::InnerSize([980.0, 660.0].into()));
    }
    ctx.request_repaint();
    let ready = app.data.is_some() && !app.loading && (app.report.is_some() || app.reports.is_empty());
    s.wait += 1;
    if (!ready && s.wait < 2000) || s.wait < 30 {
        app.shots = Some(s);
        return;
    }
    let all = list();
    // First set up the page, then give it time, then take the picture.
    match all.get(s.next) {
        Some((_, page, tab, set)) if s.wait < 10_000 => {
            app.dialog = None;
            app.page = *page;
            app.tabs.insert(*page, *tab);
            set(app);
            s.wait = 10_000;
        }
        Some((name, ..)) if s.wait == 10_040 => {
            let file = s.dir.join(format!("{name}.ppm"));
            ctx.request_screenshot(move |image| {
                let mut out = format!("P6\n{} {}\n255\n", image.resolution()[0], image.resolution()[1]).into_bytes();
                out.extend(image.pixels().iter().flat_map(|p| [p.r(), p.g(), p.b()]));
                drop(std::fs::write(file, out));
            });
        }
        Some(_) if s.wait == 10_044 => {
            s.next += 1;
            s.wait = 30;
        }
        Some(_) => {}
        None => {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
    }
    app.shots = Some(s);
}
