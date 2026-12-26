//! WinSentinel command line.
#![forbid(unsafe_code)]

mod network;
mod selftest;
mod service;
mod watch;

use anyhow::{Context as _, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use network::Network;
use std::collections::{BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;
use winsentinel_core::allow::AllowList;
use winsentinel_core::inventory::{self, Inventory};
use winsentinel_core::mask::Mask;
use winsentinel_core::model::{
    Category, CoverageStatus, NOTICE, Report, SCHEMA_VERSION, ScanInfo, Severity, Suppressed, Tool,
};
use winsentinel_core::net::listen_rows;
use winsentinel_core::render::Diff;
use winsentinel_core::rules::performance::Period;
use winsentinel_core::rules::{self, Context};
use winsentinel_core::{clock, render, score};
use winsentinel_storage::{RETENTION_DAYS, Reader};

const MAX_ALLOWLIST_BYTES: u64 = 1024 * 1024;

#[derive(Parser)]
#[command(name = "winsentinel", version, about = "Read-only performance and security check for this PC")]
struct Cli {
    /// Wait for a key when something goes wrong, so that a window that closes by itself can be read
    #[arg(long, global = true, hide = true)]
    keep_open: bool,
    /// Stop as with Ctrl+C when the input ends. The window app stops `watch` this way
    #[arg(long, global = true, hide = true)]
    stop_on_eof: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Look at the PC once and write a JSON and a Markdown report
    Scan(ScanArgs),
    /// Keep watching until you press Ctrl+C, and record the history
    Watch(WatchArgs),
    /// Show what `watch` recorded
    Report(ReportArgs),
    /// Compare the PC with what `watch` saw last, and list the changes
    Diff(DiffArgs),
    /// Write a short summary of the history for an AI assistant. Your name is taken out
    Export(ExportArgs),
    /// Install, remove or check the Windows service, which runs `watch` all the time
    Service {
        #[command(subcommand)]
        action: service::Action,
    },
    /// Run `watch` for some minutes, check that it works, and stop. Best as administrator
    Selftest(SelftestArgs),
}

#[derive(Args)]
struct WatchArgs {
    /// Seconds between samples
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(10..=300))]
    interval: u32,
    /// Folder for the history [default: %LOCALAPPDATA%\WinSentinel\data]
    #[arg(long)]
    data: Option<PathBuf>,
    /// JSON file with programs you trust (see README)
    #[arg(long)]
    allowlist: Option<PathBuf>,
    /// Keep every full domain name, also for browsers. This records which sites you visit
    #[arg(long)]
    full_domains: bool,
}

#[derive(Args)]
struct ReportArgs {
    /// How far to look back, such as 90m, 24h or 7d (at most 30d)
    #[arg(long, default_value = "24h", value_parser = parse_span)]
    last: i64,
    /// Folder with the history [default: that of the service, if installed, else your own]
    #[arg(long)]
    data: Option<PathBuf>,
    /// Write to a new file instead of the screen
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct DiffArgs {
    #[command(flatten)]
    report: ReportArgs,
    /// Write JSON, which also holds the usual text
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ExportArgs {
    /// The format. There is only this one so far
    #[arg(long, required = true)]
    for_claude: bool,
    #[command(flatten)]
    report: ReportArgs,
}

#[derive(Args)]
struct SelftestArgs {
    /// How long to test
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(6..=60))]
    minutes: u32,
    /// New folder for the test data [default: one below %LOCALAPPDATA%\WinSentinel]
    #[arg(long)]
    data: Option<PathBuf>,
}

/// Seconds in a time span such as `24h`.
fn parse_span(s: &str) -> Result<i64, String> {
    let help = || "use a number and m, h or d, such as 24h".to_owned();
    let (number, unit) = s.char_indices().last().map(|(i, _)| s.split_at(i)).ok_or_else(help)?;
    let unit = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(help()),
    };
    let secs = number.parse::<u32>().map(|n| i64::from(n) * unit).map_err(|_| help())?;
    if (60..=RETENTION_DAYS * 86_400).contains(&secs) {
        Ok(secs)
    } else {
        Err(format!("the history holds 1 minute to {RETENTION_DAYS} days"))
    }
}

#[derive(Args)]
struct ScanArgs {
    /// Folder for the reports [default: %LOCALAPPDATA%\WinSentinel\reports]
    #[arg(long)]
    out: Option<PathBuf>,
    /// How long to measure performance, in seconds
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(1..=300))]
    seconds: u32,
    /// JSON file with programs you trust (see README)
    #[arg(long)]
    allowlist: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Both)]
    format: Format,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Json,
    Md,
    Both,
}

fn main() -> ExitCode {
    // Parse first: --help and argument errors need no hardening.
    let cli = Cli::parse();
    let keep_open = cli.keep_open;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            if keep_open {
                eprintln!("\nPress Enter to close this window.");
                drop(std::io::stdin().read_line(&mut String::new()));
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    winsentinel_collectors::harden().context("could not restrict DLL loading")?;
    if cli.stop_on_eof {
        std::thread::spawn(|| {
            drop(std::io::copy(&mut std::io::stdin(), &mut std::io::sink()));
            winsentinel_collectors::stop::request();
        });
    }
    match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Watch(args) => {
            let allow = load_allowlist(args.allowlist.as_deref())?;
            let (interval, full_domains) = (args.interval, args.full_domains);
            watch::run(&folder(args.data, "data")?, watch::Options { interval, allow, full_domains, service: false })
        }
        Command::Export(args) => export(args.report),
        Command::Service { action } => service::run(action),
        Command::Report(args) => report(args),
        Command::Diff(args) => diff(args),
        Command::Selftest(args) => {
            let name = format!("selftest-{}", clock::format_utc(clock::unix_now()).replace([':', '-'], ""));
            selftest::run(&folder(args.data, &name)?, args.minutes)
        }
    }
}

/// The given folder, or one below `%LOCALAPPDATA%\WinSentinel`.
fn folder(given: Option<PathBuf>, name: &str) -> Result<PathBuf> {
    if let Some(p) = given {
        return Ok(p);
    }
    let base = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set; name a folder instead")?;
    Ok(PathBuf::from(base).join("WinSentinel").join(name))
}

/// Opens the history to show: the given one, else that of the service, else your own.
fn open_history(given: Option<PathBuf>) -> Result<Reader> {
    let dir = match given {
        Some(d) => d,
        None => match winsentinel_service::history()
            .context("the history of the service can't be used. To read your own, name its folder with --data")?
        {
            Some(d) => {
                eprintln!("Reading the history of the service in {}.", d.display());
                d
            }
            None => folder(None, "data")?,
        },
    };
    Reader::open(&dir).with_context(|| format!("cannot read the history in {}", dir.display()))
}

fn report(args: ReportArgs) -> Result<()> {
    let now = clock::unix_now();
    let history = open_history(args.data)?.history(now - args.last, now)?;
    show(&render::history_markdown(&history), args.out)
}

fn export(args: ReportArgs) -> Result<()> {
    let now = clock::unix_now();
    let reader = open_history(args.data)?;
    let history = reader.history(now - args.last, now)?;
    let programs = reader.new_programs(now - args.last, now)?;
    let text = render::export_markdown(&history, &programs, &Mask::of_this_user());
    show(&text, args.out)
}

/// The state of the PC now against the last check, and the recorded changes.
fn diff(args: DiffArgs) -> Result<()> {
    let (args, json) = (args.report, args.json);
    let reader = open_history(args.data)?;
    eprintln!("Looking at the PC. This takes about 15 seconds...");
    let c = winsentinel_collectors::collect(1).context("could not list processes")?;
    let now = clock::unix_now();
    let Some(known) = reader.known(c.elevated)? else {
        bail!("there is nothing to compare with yet; let `winsentinel watch` run until its first sample is saved");
    };
    let at = clock::format_utc(now);
    let allow = AllowList::default();
    let ctx = Context { sys: &c.paths, allow: &allow, now: &at };
    let settings = rules::security::settings(&c.posture);
    let apps = rules::bloat::records(&c.apps, &c.processes, &c.startup, |p| p.cpu_percent, &ctx);
    let startup = rules::startup::records(&c.startup, &c.processes);
    let unread = rules::security::unread(&c.posture);
    let inv = Inventory::build(&startup, &settings, &apps, &c.coverage, &unread);

    let mut not_compared: BTreeSet<String> = BTreeSet::new();
    for k in inventory::kinds() {
        if inv.unread.contains(k) {
            not_compared.insert(format!("{}: could not be read now.", inventory::check_of(k)));
        } else if !known.kinds.contains_key(k) {
            let why = if c.elevated {
                "not recorded as administrator yet."
            } else {
                "recorded with administrator rights only. Start `diff` as administrator to compare it now."
            };
            not_compared.insert(format!("{}: {why}", inventory::kind_label(k)));
        }
    }
    let from = now - args.last;
    let history = reader.history(from, now)?;
    let since = known.kinds.values().map(|k| k.0).min().unwrap_or(now);
    let d = Diff {
        from: history.from,
        to: history.to,
        last_check: reader.local_time(known.last().unwrap_or(now))?,
        now: known.compare(&inv),
        recorded: reader.changes(from, now)?,
        programs: reader.new_programs(from, now)?,
        ports: reader.new_ports(from, now)?,
        not_compared: not_compared.into_iter().collect(),
        learning_days: (now - since < inventory::LEARNING).then_some((now - since) / 86_400),
    };
    let text = render::diff_markdown(&d);
    if json {
        let all = serde_json::json!({ "notice": NOTICE, "elevated": c.elevated, "diff": d, "markdown": text });
        return show(&serde_json::to_string_pretty(&all)?, args.out);
    }
    show(&text, args.out)
}

/// Prints the text, or writes it to a new file.
fn show(text: &str, out: Option<PathBuf>) -> Result<()> {
    match out {
        Some(path) => {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .with_context(|| format!("cannot create {}", path.display()))?;
            f.write_all(text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
            println!("Wrote {}", path.display());
        }
        // Fails when the reader of a pipe has gone, for example `report | more`. Not worth an error.
        None => drop(std::io::stdout().write_all(text.as_bytes())),
    }
    Ok(())
}

fn load_allowlist(path: Option<&Path>) -> Result<AllowList> {
    let Some(path) = path else { return Ok(AllowList::default()) };
    let size = std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?.len();
    if size > MAX_ALLOWLIST_BYTES {
        bail!("{} is too large for an allowlist", path.display());
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(AllowList::parse(text.trim_start_matches('\u{FEFF}'))?)
}

fn scan(args: &ScanArgs) -> Result<()> {
    // Check inputs before spending time on the scan.
    let allow = load_allowlist(args.allowlist.as_deref())?;
    let out = folder(args.out.clone(), "reports")?;
    std::fs::create_dir_all(&out).with_context(|| format!("cannot create {}", out.display()))?;

    eprintln!("Scanning. This takes about {} seconds...", args.seconds + 15);
    let report = build_report(args.seconds, &allow)?;

    let stem = format!("scan-{}", report.scan.started_utc.replace([':', '-'], ""));
    let mut written = Vec::new();
    if args.format != Format::Md {
        written.push(save(&out, &stem, "json", &serde_json::to_string_pretty(&report)?)?);
    }
    if args.format != Format::Json {
        written.push(save(&out, &stem, "md", &render::markdown(&report))?);
    }
    print_summary(&report, &written);
    Ok(())
}

fn build_report(seconds: u32, allow: &AllowList) -> Result<Report> {
    let started = clock::format_utc(clock::unix_now());
    let timer = Instant::now();
    let c = winsentinel_collectors::collect(seconds).context("could not list processes")?;
    let ctx = Context { sys: &c.paths, allow, now: &started };
    let mut suppressed = Suppressed::default();
    let mut findings = rules::process::evaluate(&c.processes, &ctx, &mut suppressed);
    findings.extend(rules::startup::evaluate(&c.startup, &HashMap::new(), &ctx, &mut suppressed));
    findings.extend(rules::performance::evaluate(&c.performance, Period::Scan, &started));
    let mut net = Network::default();
    net.tracker.observe(clock::unix_now() * 1000, c.processes.iter(), c.network);
    let cpu = network::cpu_by_program(c.processes.iter().map(|p| (p, p.cpu_percent)));
    findings.extend(net.judge(&cpu, &HashMap::new(), &ctx, &mut suppressed));
    findings.extend(score::together(&suppressed.traces, &started));
    let connections = net.rows(&ctx);
    let listening = listen_rows(net.tracker.listeners());
    findings.extend(rules::security::evaluate(&c.posture, &ctx));
    let apps = rules::bloat::records(&c.apps, &c.processes, &c.startup, |p| p.cpu_percent, &ctx);
    findings.extend(rules::bloat::evaluate(&c.apps, &apps, &c.startup, &c.processes, clock::unix_now(), &ctx));
    findings.sort_by(|a, b| b.score.cmp(&a.score).then(a.id.cmp(&b.id)));

    Ok(Report {
        schema_version: SCHEMA_VERSION,
        tool: Tool { name: "WinSentinel", version: env!("CARGO_PKG_VERSION") },
        notice: NOTICE,
        scan: ScanInfo {
            started_utc: started,
            duration_ms: u64::try_from(timer.elapsed().as_millis()).unwrap_or(u64::MAX),
            sample_seconds: seconds,
            elevated: c.elevated,
            os_build: c.os_build,
            allowlist_entries: allow.len(),
        },
        coverage: c.coverage,
        performance: c.performance,
        findings,
        suppressed,
        processes: rules::process::records(&c.processes),
        startup: rules::startup::records(&c.startup, &c.processes),
        connections,
        listening,
        settings: rules::security::settings(&c.posture),
        apps,
    })
}

/// Writes a new file. It never replaces one, so a planted file or link can't redirect the report.
fn save(dir: &Path, stem: &str, ext: &str, text: &str) -> Result<PathBuf> {
    for n in 0..100 {
        let name = if n == 0 { format!("{stem}.{ext}") } else { format!("{stem}-{n}.{ext}") };
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("cannot create {}", path.display())),
        }
    }
    bail!("too many reports with the same time in {}", dir.display())
}

fn print_summary(r: &Report, written: &[PathBuf]) {
    let count = |s: Severity| r.findings.iter().filter(|f| f.severity == s).count();
    println!(
        "Findings: {} critical, {} high, {} medium, {} low",
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low)
    );
    for f in r.findings.iter().take(10) {
        // Escaped text can't send control codes to the terminal.
        let what = f.subject.as_ref().map(|s| format!(": {}", s.as_str())).unwrap_or_default();
        let area = match f.category {
            Category::Performance => "speed",
            Category::Bloat => "programs",
            _ => "security",
        };
        println!("  {:8} {area:8} {}{what}", f.severity.label(), f.title);
    }
    let gaps = r.coverage.iter().filter(|c| c.status != CoverageStatus::Ok).count();
    println!("{gaps} checks were partial or skipped; the report lists them.");
    for p in written {
        println!("Wrote {}", p.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_spans() {
        assert_eq!(parse_span("24h"), Ok(86_400));
        assert_eq!(parse_span("90m"), Ok(5400));
        assert_eq!(parse_span("30d"), Ok(30 * 86_400));
        for bad in ["", "h", "24", "24x", "-1h", "0m", "31d", "99999999999h", "1\u{e9}"] {
            assert!(parse_span(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn arguments_are_consistent() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }
}
