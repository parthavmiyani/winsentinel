//! The state of the window, the frame around the pages, and the questions it asks.

use crate::grid::{self, Trust};
use crate::jobs::{self, End, Event, Kind, Out, Paper, Running, Service};
use crate::model::{Data, Diff, Report, Severity};
use crate::pages;
use crate::theme::{self, icon};
use crate::trusted::{self, Entry};
use crate::widgets::{self, Tone};
use eframe::egui::{
    self, Align, CentralPanel, CursorIcon, Frame, Label, Layout, Margin, Modal, Panel, RichText, ScrollArea, Stroke,
    ThemePreference, Ui, ViewportCommand,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

/// The pages, in the order of the navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Page {
    Overview,
    Findings,
    Performance,
    Network,
    Changes,
    Scan,
    Reports,
    Recording,
    Trusted,
    SelfTest,
}

impl Page {
    pub const ALL: [Self; 10] = [
        Self::Overview,
        Self::Findings,
        Self::Performance,
        Self::Network,
        Self::Changes,
        Self::Scan,
        Self::Reports,
        Self::Recording,
        Self::Trusted,
        Self::SelfTest,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Findings => "Findings",
            Self::Performance => "Performance",
            Self::Network => "Network",
            Self::Changes => "Changes",
            Self::Scan => "Scan",
            Self::Reports => "Reports",
            Self::Recording => "Recording",
            Self::Trusted => "Trusted programs",
            Self::SelfTest => "Self-test",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Overview => icon::HOME,
            Self::Findings => icon::WARNING,
            Self::Performance => icon::SPEED,
            Self::Network => icon::GLOBE,
            Self::Changes => icon::HISTORY,
            Self::Scan => icon::SCAN,
            Self::Reports => icon::DOCUMENT,
            Self::Recording => icon::RECORD,
            Self::Trusted => icon::TRUST,
            Self::SelfTest => icon::HEALTH,
        }
    }

    /// Whether the page shows the history of a period.
    fn has_period(self) -> bool {
        matches!(
            self,
            Self::Overview | Self::Findings | Self::Performance | Self::Network | Self::Changes | Self::Reports
        )
    }
}

/// Where the history comes from.
#[derive(Clone, PartialEq)]
pub enum Source {
    Service,
    Own,
    Folder(PathBuf),
}

/// The question that is open in front of the page.
pub enum Dialog {
    /// Install, update or remove the service. The steps come from the same code that does it.
    Service {
        kind: Kind,
        steps: Option<Result<Vec<String>, String>>,
        delete_history: bool,
    },
    /// Add or change an entry; the index is that of the entry to replace.
    Trust {
        at: Option<usize>,
        entry: Entry,
        error: Option<String>,
    },
    Untrust(usize),
    /// Closing the window would end the recording.
    Close,
}

pub const HOUR: i64 = 3600;
/// Room for the scroll bar next to the content.
const BAR: f32 = 14.0;
pub const DAY: i64 = 86_400;
/// Seconds between two looks at the history while the window is in use.
const REFRESH: Duration = Duration::from_secs(60);
const SERVICE_REFRESH: Duration = Duration::from_secs(5);

/// What is chosen, searched and hidden in a list of findings.
#[derive(Default)]
pub struct FindingsView {
    pub search: String,
    pub hidden: Vec<Severity>,
    pub area: Option<crate::model::Area>,
    pub new_only: bool,
    pub chosen: Option<String>,
    /// Another page chose the finding, so the list has to show it.
    pub reveal: bool,
    /// Groups of like findings that are unfolded.
    pub open: std::collections::HashSet<(Severity, String)>,
}

impl FindingsView {
    /// Shows one finding, whatever was filtered before.
    pub fn jump(&mut self, id: String) {
        *self = Self { chosen: Some(id), reveal: true, open: std::mem::take(&mut self.open), ..Self::default() };
    }
}

/// The whole state of the window. Slow work runs in `jobs` and comes back as events.
pub struct App {
    pub out: Out,
    events: Receiver<Event>,
    pub page: Page,
    pub span: i64,
    pub source: Option<Source>,
    turn: u64,
    pub loading: bool,
    loaded: Option<Instant>,
    pub data: Option<Result<Box<Data>, String>>,
    pub service: Option<Result<Box<Service>, String>>,
    service_asked: Option<Instant>,
    pub grids: HashMap<&'static str, grid::State>,
    pub findings: FindingsView,
    pub scan_findings: FindingsView,
    pub reports: Vec<PathBuf>,
    pub report: Option<Result<Box<Report>, String>>,
    pub diff: Option<Result<Box<Diff>, String>>,
    pub papers: HashMap<bool, Result<String, String>>,
    pub paper: Paper,
    pub self_test: Option<String>,
    pub running: HashMap<Kind, Running>,
    pub ended: HashMap<Kind, End>,
    pub dialog: Option<Dialog>,
    pub trusted: Result<Vec<Entry>, String>,
    note: Option<(Instant, Tone, String)>,
    pub tabs: HashMap<Page, usize>,
    /// The time under the pointer, for all charts.
    pub at: Option<i64>,
    pub scan_seconds: u32,
    pub scan_trusted: bool,
    pub watch_interval: u32,
    pub watch_domains: bool,
    pub watch_trusted: bool,
    pub test_minutes: u32,
    closing: bool,
    #[cfg(feature = "shots")]
    pub shots: Option<crate::shots::Shots>,
}

/// `%LOCALAPPDATA%\WinSentinel\allowlist.json`.
pub fn trusted_file() -> Option<PathBuf> {
    jobs::home().ok().map(|h| h.join("allowlist.json"))
}

fn read_trusted() -> Result<Vec<Entry>, String> {
    let file = trusted_file().ok_or("LOCALAPPDATA is not set")?;
    trusted::read(&file).map_err(|e| format!("{e:#}"))
}

/// Remembers light or dark.
fn theme_file() -> Option<PathBuf> {
    jobs::home().ok().map(|h| h.join("window.json"))
}

fn read_theme() -> ThemePreference {
    let text = theme_file().and_then(|f| std::fs::read_to_string(f).ok()).unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    match v.get("theme").and_then(|t| t.as_str()) {
        Some("light") => ThemePreference::Light,
        Some("dark") => ThemePreference::Dark,
        _ => ThemePreference::System,
    }
}

fn save_theme(p: ThemePreference) {
    let name = match p {
        ThemePreference::Light => "light",
        ThemePreference::Dark => "dark",
        ThemePreference::System => "system",
    };
    // Not worth an error: the app starts with the look of Windows then.
    if let Some(f) = theme_file().filter(|f| f.parent().is_some_and(|p| p.is_dir())) {
        drop(std::fs::write(f, serde_json::json!({ "theme": name }).to_string()));
    }
}

impl App {
    /// Sets up the look and asks for the first data.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        cc.egui_ctx.set_theme(read_theme());
        let (tx, events) = std::sync::mpsc::channel();
        let out = Out { tx, ctx: cc.egui_ctx.clone() };
        out.service();
        out.list_reports();
        Self {
            out,
            events,
            page: Page::Overview,
            span: DAY,
            #[cfg(not(feature = "shots"))]
            source: None,
            #[cfg(feature = "shots")]
            source: crate::shots::folder().map(Source::Folder),
            turn: 0,
            loading: true,
            loaded: None,
            data: None,
            service: None,
            service_asked: Some(Instant::now()),
            grids: HashMap::new(),
            findings: FindingsView::default(),
            scan_findings: FindingsView::default(),
            reports: Vec::new(),
            report: None,
            diff: None,
            papers: HashMap::new(),
            paper: Paper::Claude,
            self_test: None,
            running: HashMap::new(),
            ended: HashMap::new(),
            dialog: None,
            trusted: read_trusted(),
            note: None,
            tabs: HashMap::new(),
            at: None,
            scan_seconds: 5,
            scan_trusted: true,
            watch_interval: 30,
            watch_domains: false,
            watch_trusted: true,
            test_minutes: 7,
            closing: false,
            #[cfg(feature = "shots")]
            shots: crate::shots::Shots::from_args(),
        }
    }

    /// Shows a short message at the bottom for some seconds.
    pub fn note(&mut self, tone: Tone, text: impl Into<String>) {
        self.note = Some((Instant::now(), tone, text.into()));
    }

    /// The folder of the chosen history.
    pub fn dir(&self) -> Option<PathBuf> {
        match self.source.as_ref()? {
            Source::Folder(f) => Some(f.clone()),
            Source::Own => jobs::home().ok().map(|h| h.join("data")),
            Source::Service => match &self.service {
                Some(Ok(s)) => Some(s.places.data.clone()),
                _ => None,
            },
        }
    }

    /// Reads the history again.
    pub fn reload(&mut self) {
        self.loaded = Some(Instant::now());
        self.papers.clear();
        if let Some(dir) = self.dir() {
            self.turn += 1;
            self.loading = true;
            self.out.load(self.turn, dir, self.span);
        }
    }

    /// The list to pass on, if there is a usable one.
    pub fn trusted_list(&self, wanted: bool) -> Option<PathBuf> {
        let used = wanted && self.trusted.as_ref().is_ok_and(|l| !l.is_empty());
        trusted_file().filter(|_| used)
    }

    /// Keeps a command that has just been started.
    pub fn start(&mut self, kind: Kind, r: Running) {
        self.ended.remove(&kind);
        self.running.insert(kind, r);
    }

    /// Opens the question before the service is installed, updated or removed.
    pub fn ask_service(&mut self, kind: Kind) {
        self.dialog = Some(Dialog::Service { kind, steps: None, delete_history: false });
        self.out.plan(kind, false);
    }

    /// Opens the question before a program is added to the trusted ones.
    pub fn ask_trust(&mut self, t: Trust) {
        self.dialog = Some(Dialog::Trust { at: None, entry: t.into(), error: None });
    }

    fn save_trusted(&mut self, list: Vec<Entry>, done: &str) {
        let saved = trusted_file()
            .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())
            .and_then(|f| trusted::write(&f, &list).map_err(|e| format!("{e:#}")));
        match saved {
            Ok(()) => {
                self.trusted = Ok(list);
                self.note(Tone::Good, done);
            }
            Err(e) => self.note(Tone::Bad, e),
        }
    }

    fn handle(&mut self, e: Event) {
        match e {
            Event::Data(turn, r) if turn == self.turn => {
                self.loading = false;
                self.data = Some(r);
            }
            Event::Data(..) => {}
            Event::Service(r) => {
                if self.source.is_none() {
                    let has = r.as_ref().is_ok_and(|s| s.has_history);
                    self.source = Some(if has { Source::Service } else { Source::Own });
                    self.service = Some(r);
                    self.reload();
                } else {
                    self.service = Some(r);
                    #[cfg(feature = "shots")]
                    if self.data.is_none() {
                        self.reload();
                    }
                }
            }
            Event::Reports(list) => {
                let first = self.report.is_none();
                self.reports = list;
                if let Some(newest) = self.reports.first().filter(|_| first) {
                    self.out.open_report(newest.clone());
                }
            }
            Event::Report(r) => {
                for id in ["processes", "startup", "settings", "apps", "connections", "listening", "checks"] {
                    self.grids.entry(id).or_default().chosen = None;
                }
                self.scan_findings.chosen = None;
                self.report = Some(r);
            }
            Event::Diff(r) => {
                self.grids.entry("diff").or_default().chosen = None;
                self.diff = Some(r);
            }
            Event::SelfTest(t) => self.self_test = Some(t),
            Event::Paper(kind, r) => {
                self.papers.insert(kind == Paper::Claude, r);
            }
            Event::Plan(kind, r) => {
                if let Some(Dialog::Service { kind: k, steps, .. }) = &mut self.dialog
                    && *k == kind
                {
                    *steps = Some(r);
                }
            }
            Event::Line(kind, line) => {
                if let Some(r) = self.running.get_mut(&kind) {
                    r.add(line);
                }
            }
            Event::End(kind, end) => {
                self.running.remove(&kind);
                let name = match kind {
                    Kind::Scan => "The scan",
                    Kind::Diff => "The comparison",
                    Kind::SelfTest => "The self-test",
                    Kind::Watch => "The recording",
                    Kind::Install => "The installation",
                    Kind::Uninstall => "The removal",
                };
                match &end {
                    End::Done => self.note(Tone::Good, format!("{name} is finished.")),
                    End::Cancelled => self.note(Tone::Plain, format!("{name} was stopped.")),
                    End::Refused => self.note(Tone::Plain, format!("{name} did not start, because you said no.")),
                    End::Failed(e) => self.note(Tone::Bad, format!("{name} failed. {e}")),
                }
                if matches!(kind, Kind::Watch | Kind::Install | Kind::Uninstall) {
                    self.reload();
                }
                self.ended.insert(kind, end);
            }
            Event::Folder(f) => {
                self.source = Some(Source::Folder(f));
                self.data = None;
                self.reload();
            }
            Event::Note(Ok(t)) => self.note(Tone::Good, t),
            Event::Note(Err(t)) => self.note(Tone::Bad, t),
        }
    }

    fn tick(&mut self, ctx: &egui::Context) {
        while let Ok(e) = self.events.try_recv() {
            self.handle(e);
        }
        let (focused, close) = ctx.input(|i| (i.focused, i.viewport().close_requested()));
        if close && self.running.contains_key(&Kind::Watch) && !self.closing {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.dialog = Some(Dialog::Close);
        }
        if self.closing && !self.running.contains_key(&Kind::Watch) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        // Only the page about the service has to follow it closely.
        let often = if self.page == Page::Recording { SERVICE_REFRESH } else { REFRESH };
        if focused && self.service_asked.is_none_or(|t| t.elapsed() > often) {
            self.service_asked = Some(Instant::now());
            self.out.service();
        }
        if focused && !self.loading && self.dialog.is_none() && self.loaded.is_some_and(|t| t.elapsed() > REFRESH) {
            let papers = std::mem::take(&mut self.papers);
            self.reload();
            self.papers = papers;
        }
        let wait = if self.running.is_empty() && !self.closing { SERVICE_REFRESH } else { Duration::from_millis(500) };
        if focused || !self.running.is_empty() || self.closing {
            ctx.request_repaint_after(wait);
        }
    }

    fn nav(&mut self, ui: &mut Ui) {
        let t = theme::of(ui);
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            widgets::glyph(ui, icon::SHIELD, 22.0, t.accent);
            ui.label(RichText::new("WinSentinel").font(theme::strong(16.0)).color(t.text));
        });
        ui.add_space(14.0);
        let count = self.data.as_ref().and_then(|d| d.as_ref().ok()).and_then(|d| {
            let worst = d.findings.iter().map(|f| f.severity).max()?;
            Some((d.findings.iter().filter(|f| f.severity >= Severity::Medium).count(), worst)).filter(|c| c.0 > 0)
        });
        for page in Page::ALL {
            let title = match page {
                Page::Overview => Some("What happened"),
                Page::Scan => Some("Do now"),
                Page::Recording => Some("Set up"),
                _ => None,
            };
            if let Some(title) = title {
                if page != Page::Overview {
                    ui.add_space(12.0);
                }
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    ui.label(RichText::new(title).size(12.0).color(t.text3));
                });
                ui.add_space(2.0);
            }
            let badge = count.filter(|_| page == Page::Findings);
            if widgets::nav_item(ui, page.icon(), page.name(), self.page == page, badge) {
                self.page = page;
            }
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(2.0);
            let (mark, text, next) = match ui.ctx().options(|o| o.theme_preference) {
                ThemePreference::System => (icon::SUN, "Look: as Windows", ThemePreference::Light),
                ThemePreference::Light => (icon::SUN, "Look: light", ThemePreference::Dark),
                ThemePreference::Dark => (icon::MOON, "Look: dark", ThemePreference::System),
            };
            if widgets::nav_item(ui, mark, text, false, None) {
                ui.ctx().set_theme(next);
                save_theme(next);
            }
            ui.add_space(6.0);
            self.watch_state(ui);
        });
    }

    /// Who is recording right now.
    fn watch_state(&mut self, ui: &mut Ui) {
        let (tone, text) = if self.running.contains_key(&Kind::Watch) {
            (Tone::Good, "This window is recording")
        } else {
            match &self.service {
                Some(Ok(s)) => match &s.installed {
                    Some(i) if i.running => (Tone::Good, "The service is recording"),
                    Some(_) => (Tone::Bad, "The service is stopped"),
                    None => (Tone::Plain, "Nothing is recording"),
                },
                Some(Err(_)) => (Tone::Warn, "Service state unknown"),
                None => (Tone::Plain, "Looking…"),
            }
        };
        ui.horizontal(|ui| {
            ui.add_space(14.0);
            widgets::status(ui, text, tone);
        });
    }

    fn header(&mut self, ui: &mut Ui) {
        let t = theme::of(ui);
        ui.horizontal(|ui| {
            ui.set_min_height(38.0);
            ui.label(RichText::new(self.page.name()).font(theme::strong(24.0)).color(t.text));
            if !self.page.has_period() {
                return;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.loading {
                    ui.add_sized([30.0, 30.0], egui::Spinner::new().size(16.0).color(t.accent));
                } else if widgets::icon_button(ui, icon::REFRESH, "Read the history again").clicked() {
                    self.reload();
                }
                let mut span = self.span;
                let options = [(HOUR, "1 hour"), (DAY, "24 hours"), (7 * DAY, "7 days"), (30 * DAY, "30 days")];
                if widgets::segmented(ui, &mut span, &options) {
                    self.span = span;
                    self.reload();
                }
                self.choose_source(ui);
            });
        });
        ui.add_space(8.0);
    }

    fn choose_source(&mut self, ui: &mut Ui) {
        let name = |s: &Source| match s {
            Source::Service => "History of the service".to_owned(),
            Source::Own => "Your own history".to_owned(),
            Source::Folder(f) => f.file_name().unwrap_or(f.as_os_str()).to_string_lossy().into_owned(),
        };
        let Some(now) = self.source.clone() else { return };
        let mut next = None;
        egui::ComboBox::from_id_salt("source").selected_text(name(&now)).width(190.0).truncate().show_ui(ui, |ui| {
            for s in [Source::Service, Source::Own] {
                if ui.selectable_label(now == s, name(&s)).clicked() {
                    next = Some(s);
                }
            }
            if ui.selectable_label(matches!(now, Source::Folder(_)), "Another folder…").clicked() {
                self.out.choose_history();
            }
        });
        if let Some(s) = next.filter(|s| *s != now) {
            self.source = Some(s);
            self.data = None;
            self.reload();
        }
    }

    fn page(&mut self, ui: &mut Ui) {
        // Pages with long lists fill the window; the others scroll as a whole.
        let fills = match self.page {
            Page::Findings | Page::Reports => true,
            Page::Network | Page::Changes => self.data.as_ref().is_some_and(|d| d.is_ok()),
            Page::Scan => self.report.is_some(),
            _ => false,
        };
        if fills {
            ui.scope(|ui| {
                ui.set_max_width(ui.available_width() - BAR);
                pages::show(self, ui);
            });
            return;
        }
        ScrollArea::vertical().id_salt(self.page).auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width((ui.available_width() - BAR).min(1240.0));
            pages::show(self, ui);
            ui.add_space(24.0);
        });
    }

    fn message(&mut self, ctx: &egui::Context) {
        let Some((since, tone, text)) = &self.note else { return };
        let long = if *tone == Tone::Bad { 12.0 } else { 4.5 };
        let age = since.elapsed().as_secs_f32();
        if age > long {
            self.note = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_secs_f32((long - age).max(0.05)));
        let mut close = false;
        egui::Area::new(egui::Id::unique("note")).anchor(egui::Align2::RIGHT_BOTTOM, [-24.0, -20.0]).show(ctx, |ui| {
            let t = theme::of(ui);
            Frame::window(ui.style()).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                ui.set_max_width(440.0);
                ui.horizontal(|ui| {
                    let mark = if *tone == Tone::Bad { icon::WARNING } else { icon::CHECK };
                    widgets::glyph(ui, mark, 15.0, widgets::tone_color(t, *tone));
                    ui.add(Label::new(RichText::new(text).color(t.text)).wrap());
                    close = widgets::icon_button(ui, icon::CLOSE, "Close").clicked();
                });
            });
        });
        if close {
            self.note = None;
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.dialog.take() else { return };
        let mut keep = true;
        let frame = Frame::window(&ctx.global_style()).inner_margin(Margin::same(24));
        let r = Modal::new(egui::Id::unique("dialog")).frame(frame).show(ctx, |ui| {
            ui.set_width(600.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            match &mut dialog {
                Dialog::Service { kind, steps, delete_history } => {
                    keep = self.service_dialog(ui, *kind, steps, delete_history);
                }
                Dialog::Trust { at, entry, error } => keep = self.trust_dialog(ui, *at, entry, error),
                Dialog::Untrust(at) => {
                    let list = self.trusted.clone().unwrap_or_default();
                    let path = list.get(*at).map(|e| e.path.clone()).unwrap_or_default();
                    widgets::heading(ui, "Stop trusting this program?");
                    ui.add(Label::new(RichText::new(path).font(theme::mono(13.0))).wrap());
                    widgets::text2(ui, "Weak signals about it count again from the next scan or recording on.");
                    buttons(ui, |ui| {
                        if widgets::danger(ui, icon::DELETE, "Remove from the list", true).clicked() {
                            let at = *at;
                            let left = list.into_iter().enumerate().filter(|(i, _)| *i != at).map(|(_, e)| e);
                            self.save_trusted(left.collect(), "Removed from the list.");
                            keep = false;
                        }
                        if widgets::button(ui, "", "Keep it", true).clicked() {
                            keep = false;
                        }
                    });
                }
                Dialog::Close => {
                    widgets::heading(ui, "Stop recording and close?");
                    widgets::text2(ui, "This window records the history of your PC. Closing it ends the recording. What was recorded so far stays.");
                    buttons(ui, |ui| {
                        if widgets::primary(ui, icon::STOP, "Stop and close", true).clicked() {
                            if let Some(r) = self.running.get(&Kind::Watch) {
                                r.stop();
                            }
                            self.closing = true;
                            keep = false;
                        }
                        if widgets::button(ui, "", "Go on recording", true).clicked() {
                            keep = false;
                        }
                    });
                }
            }
        });
        if keep && !r.should_close() && self.dialog.is_none() {
            self.dialog = Some(dialog);
        }
    }

    fn service_dialog(
        &mut self,
        ui: &mut Ui,
        kind: Kind,
        steps: &mut Option<Result<Vec<String>, String>>,
        delete: &mut bool,
    ) -> bool {
        let t = theme::of(ui);
        let mut keep = true;
        let install = kind == Kind::Install;
        let title = if install { "Install or update the service" } else { "Remove the service" };
        widgets::heading(ui, title);
        widgets::text2(
            ui,
            "This is what will change. Windows then asks for administrator rights, and a second window shows the progress.",
        );
        if !install && ui.checkbox(delete, "Also delete everything the service recorded").changed() {
            *steps = None;
            self.out.plan(kind, *delete);
        }
        let ready = matches!(steps, Some(Ok(_)));
        match steps {
            None => {
                ui.add(egui::Spinner::new().color(t.accent));
            }
            Some(Err(e)) => widgets::notice(ui, Tone::Bad, e),
            Some(Ok(steps)) => {
                Frame::new().fill(t.raised).corner_radius(8.0).inner_margin(14.0).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                        let mut n = 0;
                        for s in steps.iter() {
                            // The option of the command line has a check box here.
                            let s = s.split(". To delete it too").next().unwrap_or(s);
                            ui.horizontal_top(|ui| {
                                if let Some(sub) = s.strip_prefix("  ") {
                                    ui.add_space(30.0);
                                    ui.add(
                                        Label::new(RichText::new(sub).font(theme::mono(12.5)).color(t.text2)).wrap(),
                                    );
                                } else {
                                    n += 1;
                                    ui.add_sized(
                                        [22.0, 18.0],
                                        Label::new(
                                            RichText::new(n.to_string()).font(theme::strong(13.0)).color(t.accent),
                                        ),
                                    );
                                    ui.add(Label::new(RichText::new(s).color(t.text)).wrap());
                                }
                            });
                        }
                    });
                });
            }
        }
        if *delete {
            widgets::notice(ui, Tone::Warn, "The recorded history will be deleted for good. It can't be restored.");
        }
        buttons(ui, |ui| {
            let go = if install {
                widgets::primary(ui, icon::SHIELD, "Install as administrator", ready).clicked()
            } else {
                widgets::danger(ui, icon::DELETE, "Remove as administrator", ready).clicked()
            };
            if go {
                let r = self.out.change_service(kind, *delete);
                self.start(kind, r);
                keep = false;
            }
            if widgets::button(ui, "", "Cancel", true).clicked() {
                keep = false;
            }
        });
        keep
    }

    fn trust_dialog(&mut self, ui: &mut Ui, at: Option<usize>, e: &mut Entry, error: &mut Option<String>) -> bool {
        let mut keep = true;
        widgets::heading(ui, if at.is_some() { "Change this entry" } else { "Trust a program" });
        widgets::text2(
            ui,
            "Weak signals about a trusted program no longer count. A path alone is not enough, because another program could take its place: name the signer or the SHA-256 of the file too.",
        );
        let mut field = |ui: &mut Ui, label: &str, hint: &str, value: &mut String| {
            let t = theme::of(ui);
            let l = ui.label(RichText::new(label).size(12.5).color(t.text2));
            let edit = egui::TextEdit::singleline(value).desired_width(f32::INFINITY).margin(Margin::symmetric(10, 7));
            let edit = edit.hint_text(RichText::new(hint).color(t.text3)).font(theme::mono(13.0));
            if ui.add(edit).labelled_by(l.id).changed() {
                *error = None;
            }
        };
        field(ui, "File, or folder that ends in \\", "C:\\Program Files\\nodejs\\", &mut e.path);
        let (mut signer, mut hash, mut note) = (
            e.signer.clone().unwrap_or_default(),
            e.sha256.clone().unwrap_or_default(),
            e.note.clone().unwrap_or_default(),
        );
        field(ui, "Signer", "OpenJS Foundation", &mut signer);
        field(ui, "SHA-256, for a file without a signature", "", &mut hash);
        field(ui, "Note for yourself (optional)", "", &mut note);
        (e.signer, e.sha256, e.note) = (Some(signer), Some(hash), Some(note));
        if let Some(error) = error {
            widgets::notice(ui, Tone::Bad, &crate::model::sentence(error));
        }
        buttons(ui, |ui| {
            if widgets::primary(ui, icon::CHECK, "Save", true).clicked() {
                match (trusted::valid(e), &self.trusted) {
                    (Ok(new), Ok(list)) => {
                        let mut list = list.clone();
                        if let Some(old) = at.and_then(|i| list.get_mut(i)) {
                            *old = new;
                        } else if !list.contains(&new) {
                            list.push(new);
                        }
                        self.save_trusted(list, "Saved. It counts from the next scan or recording on.");
                        keep = false;
                    }
                    (Err(why), _) => *error = Some(why.to_string()),
                    (_, Err(why)) => *error = Some(why.clone()),
                }
            }
            if widgets::button(ui, "", "Cancel", true).clicked() {
                keep = false;
            }
        });
        keep
    }
}

/// The buttons of a dialog, the main one on the right.
fn buttons(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.add_space(8.0);
    ui.allocate_ui_with_layout([ui.available_width(), 36.0].into(), Layout::right_to_left(Align::Center), add);
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let t = theme::of(ui);
        #[cfg(feature = "shots")]
        crate::shots::step(self, ui.ctx());
        Panel::left("nav")
            .exact_size(218.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::new().fill(t.nav).inner_margin(Margin::symmetric(10, 14)))
            .show(ui, |ui| self.nav(ui));
        CentralPanel::default()
            .frame(Frame::new().fill(t.page).inner_margin(Margin {
                left: 26,
                right: 26 - BAR as i8,
                top: 18,
                bottom: 16,
            }))
            .show(ui, |ui| {
                ui.scope(|ui| {
                    ui.set_max_width(ui.available_width() - BAR);
                    self.header(ui);
                });
                self.page(ui);
            });
        let ctx = ui.ctx().clone();
        self.dialogs(&ctx);
        self.message(&ctx);
    }

    fn clear_color(&self, v: &egui::Visuals) -> [f32; 4] {
        v.panel_fill.to_normalized_gamma_f32()
    }
}

/// A row that leads to another page.
pub fn link_row(ui: &mut Ui, question: &str, answer: &str, mark: Option<Severity>) -> bool {
    let t = theme::of(ui);
    let width = ui.available_width();
    let q = ui.painter().layout(question.to_owned(), theme::strong(14.0), t.text, 220.0);
    let left = 262.0;
    let a = ui.painter().layout(answer.to_owned(), theme::body(14.0), t.text2, (width - left - 44.0).max(120.0));
    let height = q.size().y.max(a.size().y) + 24.0;
    let (rect, r) = ui.allocate_exact_size([width, height].into(), egui::Sense::click());
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Link, true, format!("{question} {answer}")));
    if rect.top() > ui.min_rect().top() + 1.0 {
        ui.painter().hline(rect.x_range(), rect.top(), Stroke::new(1.0, t.grid));
    }
    if r.hovered() {
        ui.painter().rect_filled(rect, 7.0, t.hover);
    }
    widgets::focus_ring(ui, &r, rect);
    let at = |x: f32, g: &egui::Galley| egui::pos2(rect.left() + x, rect.center().y - g.size().y / 2.0);
    let mid = egui::pos2(rect.left() + 16.0, rect.center().y);
    match mark {
        Some(s) => widgets::severity_mark(ui.painter(), mid, s, t, 5.0),
        None => {
            ui.painter().text(mid, egui::Align2::CENTER_CENTER, icon::CHECK, theme::icons(12.0), t.good);
        }
    }
    let (qa, aa) = (at(34.0, &q), at(left, &a));
    ui.painter().galley(qa, q, t.text);
    ui.painter().galley(aa, a, t.text2);
    let color = if r.hovered() { t.accent } else { t.text3 };
    let end = egui::pos2(rect.right() - 16.0, rect.center().y);
    ui.painter().text(end, egui::Align2::CENTER_CENTER, icon::RIGHT, theme::icons(11.0), color);
    r.clicked()
}
