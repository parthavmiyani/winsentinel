//! Everything that takes time runs here, away from the window: reading the history, dialogs, and
//! the WinSentinel command line, which does the actual work.
//!
//! This app never runs as administrator itself. When something needs those rights, it starts the
//! command line with them, and Windows asks you first.

use crate::model::{self, Data, Diff, Report};
use anyhow::{Context as _, Result, bail};
use eframe::egui;
use std::io::{BufRead as _, BufReader, Read};
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use winsentinel_core::mask::Mask;
use winsentinel_core::{clock, render};
use winsentinel_service::{Install, Installed, Places, Uninstall, check, query, run_as_admin};
use winsentinel_storage::Reader;

/// The commands that the window can start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Scan,
    Diff,
    SelfTest,
    Watch,
    Install,
    Uninstall,
}

/// How a command ended.
pub enum End {
    Done,
    /// You said no when Windows asked.
    Refused,
    Cancelled,
    Failed(String),
}

/// The texts on the Reports page: the short one for Claude, or the full one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Paper {
    Claude,
    Full,
}

/// A result on its way to the window.
pub enum Event {
    Data(u64, Result<Box<Data>, String>),
    Service(Result<Box<Service>, String>),
    Reports(Vec<PathBuf>),
    Report(Result<Box<Report>, String>),
    Diff(Result<Box<Diff>, String>),
    SelfTest(String),
    Paper(Paper, Result<String, String>),
    Plan(Kind, Result<Vec<String>, String>),
    Line(Kind, String),
    End(Kind, End),
    /// A folder with a history that you chose.
    Folder(PathBuf),
    Note(Result<String, String>),
}

/// What is known about the Windows service.
pub struct Service {
    pub installed: Option<Installed>,
    pub places: Places,
    /// Why its folders can't be trusted, if so.
    pub problems: Vec<String>,
    /// Whether the program next to this app is another one than the installed one.
    pub outdated: bool,
    pub has_history: bool,
}

/// Sends results to the window and wakes it.
#[derive(Clone)]
pub struct Out {
    pub tx: Sender<Event>,
    pub ctx: egui::Context,
}

impl Out {
    fn send(&self, e: Event) {
        // Fails only when the window has gone.
        drop(self.tx.send(e));
        self.ctx.request_repaint();
    }

    /// Runs `f` on a thread of its own, so that the window never freezes.
    fn work(&self, f: impl FnOnce(&Self) + Send + 'static) {
        let out = self.clone();
        std::thread::spawn(move || f(&out));
    }
}

/// An error as one line of text with all its causes.
fn plain<T>(r: Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("{e:#}"))
}

/// `%LOCALAPPDATA%\WinSentinel`.
pub fn home() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    Ok(PathBuf::from(base).join("WinSentinel"))
}

/// The command line next to this app.
pub fn cli() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("cannot find this program")?;
    let cli = exe.with_file_name("winsentinel.exe");
    if !cli.is_file() {
        bail!("winsentinel.exe is missing. It belongs in the same folder as this app: {}", cli.display());
    }
    Ok(cli)
}

fn same_file(a: &Path, b: &Path) -> bool {
    let len = |p: &Path| std::fs::metadata(p).ok().map(|m| m.len());
    len(a).is_some() && len(a) == len(b) && std::fs::read(a).ok() == std::fs::read(b).ok()
}

/// The same for the screen only: reads the files again only when one of them seems to have changed.
/// What runs as administrator is decided with `same_file`, because dates can be faked.
fn looks_same(a: &Path, b: &Path) -> bool {
    type Stamp = Option<(u64, std::time::SystemTime)>;
    static LAST: Mutex<Option<([Stamp; 2], bool)>> = Mutex::new(None);
    let stamp = |p: &Path| std::fs::metadata(p).ok().and_then(|m| Some((m.len(), m.modified().ok()?)));
    let now = [stamp(a), stamp(b)];
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    match *last {
        Some((then, same)) if then == now => same,
        _ => {
            let same = same_file(a, b);
            *last = Some((now, same));
            same
        }
    }
}

/// What to start as administrator. The installed program is better than the one in your own folder,
/// because only administrators can change it.
fn cli_for_admin() -> Result<PathBuf> {
    let own = cli()?;
    let places = Places::known()?;
    let installed = places.program.join("winsentinel.exe");
    if check(&places.program).is_ok() && check(&installed).is_ok() && same_file(&installed, &own) {
        return Ok(installed);
    }
    Ok(own)
}

fn service() -> Result<Service> {
    let places = Places::known()?;
    let installed = query()?;
    let mut problems = Vec::new();
    if installed.is_some() {
        problems
            .extend([&places.program, &places.data].iter().filter_map(|f| check(f).err()).map(|e| format!("{e:#}")));
    }
    let program = places.program.join("winsentinel.exe");
    let outdated = installed.is_some() && cli().is_ok_and(|own| !looks_same(&own, &program));
    let has_history = places.data.join(winsentinel_storage::DB_FILE).is_file() && check(&places.data).is_ok();
    Ok(Service { installed, places, problems, outdated, has_history })
}

fn reports() -> Vec<PathBuf> {
    let Ok(dir) = home().map(|h| h.join("reports")) else { return Vec::new() };
    let Ok(all) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<PathBuf> = all
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("scan-")))
        .collect();
    out.sort();
    out.reverse();
    out
}

fn paper(kind: Paper, dir: &Path, span: i64) -> Result<String> {
    let r = Reader::open(dir)?;
    let to = clock::unix_now();
    let h = r.history(to - span, to)?;
    Ok(match kind {
        Paper::Full => render::history_markdown(&h),
        Paper::Claude => render::export_markdown(&h, &r.new_programs(to - span, to)?, &Mask::of_this_user()),
    })
}

/// A running command. Dropping it stops the command.
pub struct Running {
    pub since: Instant,
    pub admin: bool,
    pub lines: Vec<String>,
    stop: Arc<AtomicBool>,
}

impl Running {
    /// Asks the command to stop. It may need a moment to save.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
    /// Whether it was asked to stop.
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
    /// Keeps a line of output. Old ones make room for new ones.
    pub fn add(&mut self, line: String) {
        const MOST: usize = 300;
        if self.lines.len() >= MOST {
            self.lines.remove(0);
        }
        self.lines.push(line);
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the command line without a console window.
fn start(args: &[String]) -> Result<Child> {
    const NO_WINDOW: u32 = 0x0800_0000;
    Command::new(cli()?)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(NO_WINDOW)
        .spawn()
        .context("cannot start winsentinel.exe")
}

/// Passes on the output, waits for the end, and stops the command when asked to.
fn follow(kind: Kind, mut child: Child, stop: &AtomicBool, out: &Out) -> Result<End> {
    let read = |from: Option<Box<dyn Read + Send>>| {
        let out = out.clone();
        from.map(|from| {
            std::thread::spawn(move || {
                let mut last = String::new();
                for line in BufReader::new(from).lines().map_while(Result::ok).filter(|l| !l.trim().is_empty()) {
                    last.clone_from(&line);
                    out.send(Event::Line(kind, line));
                }
                last
            })
        })
    };
    let normal = read(child.stdout.take().map(|s| Box::new(s) as _));
    let errors = read(child.stderr.take().map(|s| Box::new(s) as _));
    // `watch` and `selftest` save everything and end when their input ends. The others only read.
    let gentle = matches!(kind, Kind::Watch | Kind::SelfTest);
    let mut stopped: Option<Instant> = None;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if stopped.is_none() && stop.load(Ordering::Relaxed) {
            stopped = Some(Instant::now());
            drop(child.stdin.take());
            if !gentle {
                child.kill()?;
            }
        }
        std::thread::sleep(Duration::from_millis(80));
    };
    let last = |h: Option<std::thread::JoinHandle<String>>| h.and_then(|h| h.join().ok()).unwrap_or_default();
    let (_, error) = (last(normal), last(errors));
    Ok(match (status.success(), stopped.is_some()) {
        (true, false) => End::Done,
        (true, true) | (false, true) => End::Cancelled,
        (false, false) => End::Failed(error.trim_start_matches("error: ").to_owned()),
    })
}

fn as_admin(args: &[String]) -> Result<End> {
    let mut args = args.to_vec();
    args.push("--keep-open".into());
    Ok(match run_as_admin(&cli_for_admin()?, &args)? {
        None => End::Refused,
        Some(0) => End::Done,
        Some(_) => End::Failed("It ended with an error, which its window showed.".into()),
    })
}

fn arg(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// How to scan.
pub struct Scan {
    pub seconds: u32,
    pub admin: bool,
    pub trusted: Option<PathBuf>,
}

impl Out {
    /// Reads the history of the last `span` seconds. `turn` tells an outdated answer from the
    /// current one.
    pub fn load(&self, turn: u64, dir: PathBuf, span: i64) {
        self.work(move |o| o.send(Event::Data(turn, plain(model::load(&dir, span)).map(Box::new))));
    }

    /// Looks at the Windows service.
    pub fn service(&self) {
        self.work(|o| o.send(Event::Service(plain(service()).map(Box::new))));
    }

    /// Lists the reports of earlier scans.
    pub fn list_reports(&self) {
        self.work(|o| o.send(Event::Reports(reports())));
    }

    /// Reads the report of an earlier scan.
    pub fn open_report(&self, file: PathBuf) {
        self.work(move |o| o.send(Event::Report(plain(model::read_report(&file)).map(Box::new))));
    }

    /// Writes one of the texts for the Reports page.
    pub fn paper(&self, kind: Paper, dir: PathBuf, span: i64) {
        self.work(move |o| o.send(Event::Paper(kind, plain(paper(kind, &dir, span)))));
    }

    /// Asks what installing or removing the service would do. Changes nothing.
    pub fn plan(&self, kind: Kind, delete_history: bool) {
        self.work(move |o| {
            let steps = if kind == Kind::Install {
                cli().and_then(|c| Install::plan(&c)).map(|p| p.steps())
            } else {
                Uninstall::plan(delete_history).map(|p| p.steps())
            };
            o.send(Event::Plan(kind, plain(steps)));
        });
    }

    /// Starts a command in the background and reports its end.
    fn job(
        &self,
        kind: Kind,
        admin: bool,
        f: impl FnOnce(&Self, &AtomicBool) -> Result<End> + Send + 'static,
    ) -> Running {
        let stop = Arc::new(AtomicBool::new(false));
        let theirs = stop.clone();
        self.work(move |o| {
            let end = f(o, &theirs).unwrap_or_else(|e| End::Failed(format!("{e:#}")));
            o.send(Event::End(kind, end));
        });
        Running { since: Instant::now(), admin, lines: Vec::new(), stop }
    }

    /// Runs `scan` and opens the new report.
    pub fn scan(&self, s: Scan) -> Running {
        self.job(Kind::Scan, s.admin, move |o, stop| {
            let dir = home()?.join("reports");
            let mut args: Vec<String> =
                ["scan", "--seconds", &s.seconds.to_string(), "--out", &arg(&dir)].map(str::to_owned).into();
            if let Some(t) = &s.trusted {
                args.extend(["--allowlist".into(), arg(t)]);
            }
            let before = reports();
            let end = if s.admin { as_admin(&args)? } else { follow(Kind::Scan, start(&args)?, stop, o)? };
            let after = reports();
            if let (End::Done, Some(new)) = (&end, after.iter().find(|f| !before.contains(f))) {
                o.send(Event::Report(plain(model::read_report(new)).map(Box::new)));
            }
            o.send(Event::Reports(after));
            Ok(end)
        })
    }

    /// Runs `diff` against the history in `dir`.
    pub fn diff(&self, dir: PathBuf, span: i64, admin: bool) -> Running {
        self.job(Kind::Diff, admin, move |o, stop| {
            let folder = home()?.join("reports");
            std::fs::create_dir_all(&folder)?;
            let file = folder.join(format!("compare-{}-{}.json", std::process::id(), clock::unix_now()));
            let last = format!("{}m", (span / 60).max(1));
            let args =
                ["diff", "--json", "--last", &last, "--data", &arg(&dir), "--out", &arg(&file)].map(str::to_owned);
            let end = if admin { as_admin(&args)? } else { follow(Kind::Diff, start(&args)?, stop, o)? };
            if matches!(end, End::Done) {
                o.send(Event::Diff(plain(model::read_diff(&file)).map(Box::new)));
            }
            // Only a way to hand over the result; the name is new each time.
            drop(std::fs::remove_file(&file));
            Ok(end)
        })
    }

    pub fn self_test(&self, minutes: u32, admin: bool) -> Running {
        self.job(Kind::SelfTest, admin, move |o, stop| {
            let stamp = clock::format_utc(clock::unix_now()).replace([':', '-'], "");
            let dir = home()?.join(format!("selftest-{stamp}"));
            let mut args: Vec<String> =
                ["selftest", "--minutes", &minutes.to_string(), "--data", &arg(&dir)].map(str::to_owned).into();
            let end = if admin {
                as_admin(&args)?
            } else {
                args.push("--stop-on-eof".into());
                follow(Kind::SelfTest, start(&args)?, stop, o)?
            };
            let text = std::fs::read_to_string(dir.join("selftest.txt"));
            let failed = matches!(end, End::Failed(_));
            Ok(match text {
                Ok(text) => {
                    o.send(Event::SelfTest(text));
                    // A failed check is a result, not a failure to run.
                    if failed { End::Done } else { end }
                }
                Err(_) => end,
            })
        })
    }

    pub fn watch(&self, interval: u32, full_domains: bool, dir: PathBuf, trusted: Option<PathBuf>) -> Running {
        self.job(Kind::Watch, false, move |o, stop| {
            let mut args: Vec<String> =
                ["watch", "--stop-on-eof", "--interval", &interval.to_string(), "--data", &arg(&dir)]
                    .map(str::to_owned)
                    .into();
            if full_domains {
                args.push("--full-domains".into());
            }
            if let Some(t) = &trusted {
                args.extend(["--allowlist".into(), arg(t)]);
            }
            follow(Kind::Watch, start(&args)?, stop, o)
        })
    }

    /// The plan was shown and accepted in this app before, hence `--yes`.
    pub fn change_service(&self, kind: Kind, delete_history: bool) -> Running {
        self.job(kind, true, move |o, _| {
            let mut args = vec!["service".to_owned()];
            args.push(if kind == Kind::Install { "install" } else { "uninstall" }.into());
            args.push("--yes".into());
            if delete_history {
                args.push("--delete-history".into());
            }
            // To install, the program next to this app must run, because it copies itself.
            let end = if kind == Kind::Install {
                args.push("--keep-open".into());
                match run_as_admin(&cli()?, &args)? {
                    None => End::Refused,
                    Some(0) => End::Done,
                    Some(_) => End::Failed("It ended with an error, which its window showed.".into()),
                }
            } else {
                as_admin(&args)?
            };
            o.send(Event::Service(plain(service()).map(Box::new)));
            Ok(end)
        })
    }

    /// Asks for a file name and saves the text there.
    pub fn save(&self, name: String, text: String) {
        self.work(move |o| {
            let Some(file) = rfd::FileDialog::new().set_file_name(name).add_filter("Markdown", &["md"]).save_file()
            else {
                return;
            };
            let r = std::fs::write(&file, text).with_context(|| format!("cannot write {}", file.display()));
            o.send(Event::Note(plain(r).map(|()| format!("Saved to {}", file.display()))));
        });
    }

    /// Asks for a report file and opens it.
    pub fn choose_report(&self) {
        self.work(|o| {
            let start = home().map(|h| h.join("reports")).unwrap_or_default();
            if let Some(f) =
                rfd::FileDialog::new().set_directory(start).add_filter("WinSentinel report", &["json"]).pick_file()
            {
                o.send(Event::Report(plain(model::read_report(&f)).map(Box::new)));
            }
        });
    }

    /// Asks for a folder with a history.
    pub fn choose_history(&self) {
        self.work(|o| {
            if let Some(f) = rfd::FileDialog::new().set_title("Folder with a WinSentinel history").pick_folder() {
                o.send(Event::Folder(f));
            }
        });
    }

    /// Opens a folder in Explorer.
    pub fn show_folder(&self, dir: PathBuf) {
        self.work(move |o| {
            let explorer =
                std::env::var_os("SystemRoot").map_or_else(|| "C:\\Windows".into(), PathBuf::from).join("explorer.exe");
            if !dir.is_dir() {
                o.send(Event::Note(Err(format!("{} does not exist yet", dir.display()))));
            } else if let Err(e) = Command::new(explorer).arg(&dir).spawn() {
                o.send(Event::Note(Err(format!("cannot open {}: {e}", dir.display()))));
            }
        });
    }
}
