//! `watch`: samples until stopped, and keeps the history.

use crate::network::{self, Network};
use anyhow::{Context as _, Result};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use winsentinel_collectors::{Sampler, clocks, stop};
use winsentinel_core::allow::AllowList;
use winsentinel_core::clock::{format_utc, unix_now};
use winsentinel_core::history::{
    AppHour, Gap, GapReason, HOUR, HourBuilder, SysSample, SystemHour, executables, gap_at_start, gap_between, hour_of,
};
use winsentinel_core::inventory::{Change, Inventory, LEARNING, What};
use winsentinel_core::model::{Coverage, Finding, NOTICE, Performance, Suppressed};
use winsentinel_core::net::{ListenRow, NetRow, Scope, listen_rows};
use winsentinel_core::paths;
use winsentinel_core::raw::RawProcess;
use winsentinel_core::render;
use winsentinel_core::rules::performance::Period;
use winsentinel_core::rules::{self, Context};
use winsentinel_core::score::{self, Trace};
use winsentinel_storage::{Known, LastRun, Opened, Reader, StorageError, Store};

/// Averages over less than this say little about an hour.
const MIN_JUDGED_SECS: i64 = 600;
const GROWTH_WINDOW: i64 = 3 * 86_400;
const TOP_APPS: usize = 6;
const TOP_DESTINATIONS: usize = 12;
/// How often to look at the connections when no events report them.
const POLL: Duration = Duration::from_secs(5);
/// Regular contacts build up slowly, so judging them more often finds nothing earlier.
const NET_CHECK: i64 = 300;
/// Averages over less than this are noise, so the last sample is skipped then.
const MIN_LAST_SECS: i64 = 2;

#[derive(Serialize)]
struct StartRecord<'a> {
    notice: &'a str,
    version: &'a str,
    interval_secs: u32,
    elevated: bool,
    os_build: &'a str,
    allowlist_entries: usize,
    as_service: bool,
}

#[derive(Serialize)]
struct HourRecord<'a> {
    notice: &'a str,
    hour_utc: String,
    samples: u32,
    covered_secs: i64,
    system: &'a SystemHour,
    top_apps: Vec<&'a AppHour>,
    network: NetworkRecord<'a>,
    /// Full details of new findings are in `finding` entries.
    findings: Vec<FindingRef>,
    coverage: &'a [Coverage],
}

#[derive(Serialize)]
struct NetworkRecord<'a> {
    /// Whether events reported every connection.
    all_connections: bool,
    destinations: usize,
    top: &'a [NetRow],
    /// Ports that other devices can reach.
    listening: Vec<&'a ListenRow>,
    /// Contacts whose program could not be found.
    unknown_program: u64,
    /// Left out because of the limits.
    skipped: u64,
}

#[derive(Serialize)]
struct FindingRef {
    id: String,
    score: u8,
}

struct Watcher {
    store: Store,
    sampler: Sampler,
    allow: AllowList,
    interval: i64,
    dir: PathBuf,
    hour: HourBuilder,
    net: Network,
    net_checked: i64,
    /// Results of the last hourly checks.
    slow: Performance,
    coverage: Vec<Coverage>,
    checked_day: i64,
    /// Since when writing has failed.
    failing: Option<i64>,
    /// Whether the last sample failed.
    failed_sample: bool,
    service: bool,
    /// What each area saw of a program since the last hourly checks.
    traces: Vec<Trace>,
    /// Only in the self-test.
    probe: Option<Probe>,
}

/// What the self-test wants to know about a run.
#[derive(Clone, Default)]
pub struct Probe {
    /// When to run the hourly checks early.
    pub hourly_at: Option<Instant>,
    pub began: i64,
    pub ended: i64,
    /// Seconds that each sample covers.
    pub ticks: Vec<f64>,
    pub net_checks: Vec<i64>,
    /// Seconds that the hourly checks took.
    pub hourly: Vec<f64>,
    /// Numbers of the test programs whose full command line was seen.
    pub marked: BTreeSet<u32>,
    pub cpu: Vec<f64>,
    pub memory: u64,
    pub problems: Vec<String>,
    pub coverage: Vec<Coverage>,
    pub elevated: bool,
    pub events: bool,
}

/// Names the event sessions. The same folder can only be used once, so its name keeps them apart.
pub fn tag(dir: &Path) -> String {
    score::short_hash(&[&dir.to_string_lossy().to_lowercase()], 8)
}

/// How `watch` should run.
pub struct Options {
    /// Seconds between samples.
    pub interval: u32,
    pub allow: AllowList,
    pub full_domains: bool,
    /// Started by Windows: there is no console, and the folder must exist already.
    pub service: bool,
}

/// Watches until it is told to stop. First gives up the right to start other programs.
pub fn run(dir: &Path, options: Options) -> Result<()> {
    winsentinel_collectors::never_start_programs().context("could not give up the right to start programs")?;
    let service = options.service;
    start(dir, options, None).map(|_| ())?;
    if service {
        return Ok(());
    }
    println!("Stopped. See the result with: winsentinel report --last 24h");
    Ok(())
}

/// Like `run`, and fills in what it saw.
pub fn run_probed(dir: &Path, options: Options, probe: &mut Probe) -> Result<()> {
    if let Some(p) = start(dir, options, Some(probe.clone()))? {
        *probe = p;
    }
    Ok(())
}

fn start(dir: &Path, options: Options, probe: Option<Probe>) -> Result<Option<Probe>> {
    let Options { interval, allow, full_domains, service } = options;
    let created = !service
        && winsentinel_collectors::create_private_dir(dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
    let now = unix_now();
    let Opened { store, last_run, log } =
        Store::open(dir, now).with_context(|| format!("cannot open the history in {}", dir.display()))?;
    if !service {
        // In a service this would take the signing out of any user for a stop request.
        stop::install().context("could not prepare for Ctrl+C")?;
    }
    winsentinel_collectors::lower_own_priority();

    let mut w = Watcher {
        store,
        sampler: Sampler::new(&tag(dir)).context("could not list processes")?,
        allow,
        interval: i64::from(interval),
        dir: dir.to_owned(),
        hour: HourBuilder::new(hour_of(now)),
        net: Network::new(full_domains),
        net_checked: now,
        slow: Performance::default(),
        coverage: Vec::new(),
        checked_day: 0,
        failing: None,
        failed_sample: false,
        service,
        traces: Vec::new(),
        probe,
    };
    if let Some(p) = &mut w.probe {
        (p.began, p.elevated, p.events) = (now, w.sampler.elevated, w.sampler.has_events());
    }
    println!("Watching every {interval} seconds, starting in {interval} seconds. Press Ctrl+C to stop.");
    println!("History: {}", dir.display());
    if !created {
        println!("The folder already existed, so its access rights were left as they are.");
    }
    if !w.sampler.elevated {
        println!("Not running as administrator, so names, amounts and short connections are missing.");
    } else if w.sampler.has_events() {
        println!("Windows events are on: every process start, DNS answer and connection is seen.");
    }
    w.begin(now, last_run, &log.problems)?;
    w.sample_until_stopped();
    let end = w.finish(unix_now());
    let coverage = std::mem::take(&mut w.coverage);
    let probe = w.probe.take().map(|p| Probe { ended: unix_now(), coverage, ..p });
    // Closes the event sessions. When the window is closed, Windows ends the process right after
    // `finished`, and sessions that are still open then would stay behind.
    drop(w);
    stop::finished();
    end?;
    Ok(probe)
}

impl Watcher {
    fn begin(&mut self, now: i64, last_run: Option<LastRun>, problems: &[String]) -> Result<()> {
        // Failing here means that nothing would ever be recorded, so it ends the program.
        self.store.log(
            now,
            "start",
            &StartRecord {
                notice: NOTICE,
                version: env!("CARGO_PKG_VERSION"),
                interval_secs: u32::try_from(self.interval).unwrap_or(u32::MAX),
                elevated: self.sampler.elevated,
                os_build: &self.sampler.os_build,
                allowlist_entries: self.allow.len(),
                as_service: self.service,
            },
        )?;
        self.store.prune(now)?;
        if self.sampler.has_events() {
            self.store.set_events()?;
        }
        let boot = now - clocks().0;
        if let Some(l) = last_run
            && let Some(gap) = gap_at_start(l.last_sample, l.ended_cleanly, boot, now, self.interval)
        {
            self.add_gap(now, gap);
        }
        let found = self.judge(now, |ctx| rules::monitor::chain(problems, ctx).into_iter().collect());
        self.save_findings(now, &found);
        Ok(())
    }

    fn sample_until_stopped(&mut self) {
        let interval = Duration::from_secs(u64::try_from(self.interval).unwrap_or(30));
        let mut last = (unix_now(), clocks());
        let mut next = Instant::now() + interval;
        loop {
            let stop = self.wait(next);
            // After sleep or a delay, don't rush through the ticks that were missed.
            next = (next + interval).max(Instant::now() + interval / 2);
            let now = unix_now();
            let clock = clocks();
            let (elapsed, asleep) = (clock.0 - last.1.0, clock.1 - last.1.1);
            // With seconds left, saving what is already there comes first.
            let hurry = stop::urgent() && !self.hour.is_empty();
            if stop && (hurry || elapsed < MIN_LAST_SECS) {
                return;
            }
            let gap = gap_between(last.0, now, elapsed, asleep, self.interval);
            if let Some(g) = gap {
                self.add_gap(now, g);
            }
            if !stop && hour_of(now) != self.hour.start() {
                self.close_hour(now);
            }
            match self.tick(now, gap, stop) {
                Ok(()) => (last, self.failed_sample) = ((now, clock), false),
                Err(e) => {
                    // Once is enough: the same problem would come back every 30 seconds.
                    if !std::mem::replace(&mut self.failed_sample, true) {
                        self.warn(now, &format!("this sample failed: {e:#}"));
                    }
                }
            }
            if stop {
                return;
            }
            if self.checked_day != 0 && self.sampler.user_arrived() {
                // Only the checks: closing the hour early would split it, and the parts share a key.
                let counters = self.counter_coverage();
                self.hourly_checks(now, &counters);
            }
            if self.probe.as_ref().and_then(|p| p.hourly_at).is_some_and(|t| Instant::now() >= t) {
                if let Some(p) = &mut self.probe {
                    p.hourly_at = None;
                }
                self.close_hour(now);
            }
        }
    }

    /// Waits for the next sample. Returns whether to stop.
    fn wait(&mut self, next: Instant) -> bool {
        loop {
            let left = next.saturating_duration_since(Instant::now());
            // Not right before a sample, which looks at the connections itself.
            if self.sampler.has_events() || left < POLL + POLL / 2 {
                return stop::wait(left);
            }
            if stop::wait(POLL) {
                return true;
            }
            self.sampler.poll();
        }
    }

    /// Takes a sample. The `last` one leaves out the slow checks, so that stopping stays quick.
    fn tick(&mut self, now: i64, gap: Option<Gap>, last: bool) -> Result<()> {
        let mut t = if last { self.sampler.last_tick() } else { self.sampler.tick() }?;
        if let Some(why) = t.events_problem {
            println!("{}: {why}", format_utc(now));
            if let Some(p) = &mut self.probe {
                p.problems.push(why.to_owned());
            }
            let found = self.judge(now, |ctx| rules::monitor::events_lost(why, ctx).into_iter().collect());
            self.save_findings(now, &found);
        }
        if let Some(p) = &mut self.probe {
            let commands = t.ended.iter().chain(self.sampler.processes()).filter_map(|p| p.cmdline.as_deref());
            p.marked.extend(commands.filter_map(crate::selftest::marked));
        }
        let seen = std::mem::take(&mut t.net);
        self.net.tracker.observe(now * 1000, t.ended.iter().chain(self.sampler.processes()), seen);
        // Averages across sleep or a long delay would be diluted, so only the gap is recorded.
        if !gap.is_some_and(|g| matches!(g.reason, GapReason::Suspended | GapReason::Delayed)) {
            let procs = self.sampler.processes();
            let s = SysSample::new(now, t.secs, &t.perf, procs, t.started, std::process::id());
            self.hour.add(&s, &t.perf, procs);
            if let Some(p) = &mut self.probe {
                p.ticks.push(t.secs);
                p.cpu.push(s.self_cpu);
                p.memory = p.memory.max(s.self_private);
            }
            let r = self.store.add_sample(&s);
            self.check(now, r);
        }
        let first = self.checked_day == 0;
        if first && !last {
            self.hourly_checks(now, &t.coverage);
            println!("{}: first sample saved, {} processes", format_utc(now), self.sampler.processes().len());
        }
        if first && last {
            let r = self.store.add_executables(now, &executables(self.sampler.processes()));
            self.check(now, r);
        }
        if t.news || (first && last) {
            // Judge new programs at once instead of at the end of the hour. Ended ones come first,
            // so that a running process wins if both had the same ID.
            let r = self.store.add_executables(now, &executables(&t.ended));
            self.check(now, r);
            let all: Vec<RawProcess> = t.ended.iter().chain(self.sampler.processes()).cloned().collect();
            let mut weak = Suppressed::default();
            let found = self.judge(now, |ctx| rules::process::evaluate(&all, ctx, &mut weak));
            score::remember(&mut self.traces, weak.traces);
            self.save_findings(now, &found);
        }
        if self.net.tracker.take_changed() || now - self.net_checked >= NET_CHECK {
            self.judge_network(now, &HashMap::new());
        }
        self.update_coverage(t.coverage);
        Ok(())
    }

    fn update_coverage(&mut self, new: Vec<Coverage>) {
        self.coverage.retain(|c| new.iter().all(|n| n.collector != c.collector));
        self.coverage.extend(new);
    }

    fn judge_network(&mut self, now: i64, usual: &HashMap<String, u64>) -> Vec<Finding> {
        self.net_checked = now;
        if let Some(p) = &mut self.probe {
            p.net_checks.push(now);
        }
        let procs = self.sampler.processes();
        let cpu = network::cpu_by_program(procs.iter().map(|p| (p, self.hour.cpu_of(p.pid, p.created))));
        let at = format_utc(now);
        let ctx = Context { sys: &self.sampler.paths, allow: &self.allow, now: &at };
        let mut weak = Suppressed::default();
        let found = self.net.judge(&cpu, usual, &ctx, &mut weak);
        score::remember(&mut self.traces, weak.traces);
        self.save_findings(now, &found);
        found
    }

    /// Judges and stores the network use of the hour that `self.hour` holds.
    fn close_network(&mut self, now: i64) -> (Vec<Finding>, Vec<NetRow>, Vec<ListenRow>) {
        let hour = self.hour.start();
        let at = format_utc(now);
        let mut usual = HashMap::new();
        match self.store.since() {
            Ok(Some(since)) if now - since >= LEARNING => {
                match self.store.usual_sent(hour) {
                    Ok(list) => usual = list.into_iter().map(|(p, n)| (paths::normalize(&p), n)).collect(),
                    Err(e) => self.check(now, Err(e)),
                }
                match self.store.destinations() {
                    Ok(known) => {
                        let ctx = Context { sys: &self.sampler.paths, allow: &self.allow, now: &at };
                        let new: HashSet<_> = self
                            .net
                            .tracker
                            .flows()
                            .into_iter()
                            .filter(|f| !known.contains(&self.net.stored_key(f, &ctx)))
                            .map(|f| f.key.clone())
                            .collect();
                        self.net.tracker.mark_new(|f| new.contains(&f.key));
                    }
                    Err(e) => self.check(now, Err(e)),
                }
            }
            Ok(_) => {}
            Err(e) => self.check(now, Err(e)),
        }
        let found = self.judge_network(now, &usual);
        let rows = self.net.rows(&Context { sys: &self.sampler.paths, allow: &self.allow, now: &at });
        let ports = listen_rows(self.net.tracker.listeners());
        let r = self.store.add_network(now, hour, &rows, &ports);
        self.check(now, r);
        (found, rows, ports)
    }

    fn judge(&self, now: i64, f: impl FnOnce(&Context<'_>) -> Vec<Finding>) -> Vec<Finding> {
        f(&Context { sys: &self.sampler.paths, allow: &self.allow, now: &format_utc(now) })
    }

    /// Compares the setup of the PC with the last check and stores it.
    fn compare(&mut self, now: i64, inv: &Inventory) -> (Known, Vec<Change>) {
        let elevated = self.sampler.elevated;
        let known = match self.store.known(elevated) {
            Ok(k) => k,
            Err(e) => {
                self.check(now, Err(e));
                return Default::default();
            }
        };
        let changes = known.compare(inv);
        let r = self.store.save_inventory(now, elevated, &known, inv, &changes);
        self.check(now, r);
        let since = known.kinds.values().map(|k| k.0).min();
        self.coverage.push(match since {
            None => Coverage::partial("baseline", format!("Started now with {} items.", inv.items.len()), None),
            Some(s) if now - s < LEARNING => Coverage::partial(
                "baseline",
                format!("{} of 7 days learned. Until then, only serious changes are reported.", (now - s) / 86_400),
                None,
            ),
            Some(_) => Coverage::ok("baseline", format!("{} items.", inv.items.len())),
        });
        if !changes.is_empty() {
            println!("{}: {} changes since the last check; see `winsentinel diff`", format_utc(now), changes.len());
        }
        (known, changes)
    }

    /// Startup items, settings, programs, disk health, events. Returns what they found.
    fn hourly_checks(&mut self, now: i64, counters: &[Coverage]) -> Vec<Finding> {
        let timer = Instant::now();
        let day = now.div_euclid(86_400);
        let new_day = day != self.checked_day;
        let checks = self.sampler.hourly(new_day && self.checked_day != 0);
        self.checked_day = day;
        self.slow = checks.perf;
        self.coverage = checks.coverage;
        self.coverage.extend_from_slice(counters);

        let r = self.store.add_executables(now, &executables(self.sampler.processes()));
        self.check(now, r);
        let items = rules::startup::records(&checks.startup, self.sampler.processes());
        let settings = rules::security::settings(&checks.posture);
        let at = format_utc(now);
        let ctx = Context { sys: &self.sampler.paths, allow: &self.allow, now: &at };
        let procs = self.sampler.processes();
        let apps = rules::bloat::records(&checks.apps, procs, &checks.startup, |p| p.cpu_percent, &ctx);
        let unread = rules::security::unread(&checks.posture);
        let inv = Inventory::build(&items, &settings, &apps, &self.coverage, &unread);
        let (known, changes) = self.compare(now, &inv);
        let (learned, early): (Vec<Change>, Vec<Change>) =
            changes.into_iter().partition(|c| known.learned(c.kind, now));
        // While learning, only a file that lost its signature or changed its maker counts.
        let news: HashMap<String, What> = learned
            .iter()
            .chain(early.iter().filter(|c| c.what == What::Replaced))
            .map(|c| (c.key.clone(), c.what))
            .collect();

        let mut quiet = Suppressed::default();
        let mut found = self.judge(now, |ctx| {
            let procs = self.sampler.processes();
            let mut extra = rules::security::evaluate(&checks.posture, ctx);
            extra.extend(rules::security::changes(&learned, true, ctx));
            extra.extend(rules::security::changes(&early, false, ctx));
            extra.extend(rules::bloat::evaluate(&checks.apps, &apps, &checks.startup, procs, now, ctx));
            let mut f = rules::process::evaluate(self.sampler.processes(), ctx, &mut quiet);
            f.extend(rules::startup::evaluate(&checks.startup, &news, ctx, &mut quiet));
            f.extend(extra);
            // Free space, disk health and crashes are facts, not averages, so they need no full hour.
            f.extend(rules::performance::evaluate(&self.slow, Period::Hour, ctx.now));
            f
        });
        score::remember(&mut self.traces, quiet.traces);
        found.extend(score::together(&std::mem::take(&mut self.traces), &at));
        found.sort_by_key(|f| std::cmp::Reverse(f.score));
        self.save_findings(now, &found);
        if new_day {
            let r = self.store.prune(now).map(|_| ());
            self.check(now, r);
        }
        if let Some(p) = &mut self.probe {
            p.hourly.push(timer.elapsed().as_secs_f64());
        }
        found
    }

    /// Parts of the coverage that come from samples, not from the hourly checks.
    fn counter_coverage(&self) -> Vec<Coverage> {
        let counters = |c: &&Coverage| matches!(c.collector, "performance counters" | "memory");
        self.coverage.iter().filter(counters).cloned().collect()
    }

    fn close_hour(&mut self, now: i64) {
        let (net_found, rows, ports) = self.close_network(now);
        let done = std::mem::replace(&mut self.hour, HourBuilder::new(hour_of(now)));
        let counters = self.counter_coverage();
        let mut found = self.hourly_checks(now, &counters);
        found.extend(self.save_hour(now, &done));
        found.extend(net_found);
        self.log_hour(now, &done, &found, &rows, &ports);
        self.net.tracker.next_hour(now * 1000);
        self.write_summary(now);
    }

    /// Stores the hour and judges its averages.
    fn save_hour(&mut self, now: i64, done: &HourBuilder) -> Vec<Finding> {
        if done.is_empty() {
            return Vec::new();
        }
        let hour = done.finish();
        let r = self.store.add_hour(&hour);
        self.check(now, r);
        let at = format_utc(now);
        let mut found = Vec::new();
        if hour.covered_secs >= MIN_JUDGED_SECS {
            let perf = done.as_performance(&self.slow, &hour);
            found.extend(rules::performance::evaluate(&perf, Period::Hour, &at));
            // The same process rules, now with the average load of the hour.
            let mut procs = self.sampler.processes().to_vec();
            for p in &mut procs {
                p.cpu_percent = done.cpu_of(p.pid, p.created);
            }
            found.extend(self.judge(now, |ctx| rules::process::evaluate(&procs, ctx, &mut Suppressed::default())));
            let alive: Vec<(u32, i64)> = hour.procs.iter().map(|p| (p.pid, p.created)).collect();
            match self.store.growth(now - GROWTH_WINDOW, &alive) {
                Ok(series) => found.extend(rules::performance::memory_growth(&series, perf.ram_total, &at)),
                Err(e) => self.check(now, Err(e)),
            }
        }
        self.save_findings(now, &found);
        found
    }

    fn log_hour(&mut self, now: i64, done: &HourBuilder, found: &[Finding], rows: &[NetRow], ports: &[ListenRow]) {
        if done.is_empty() {
            return;
        }
        let hour = done.finish();
        let mut findings: Vec<FindingRef> =
            found.iter().map(|f| FindingRef { id: f.id.clone(), score: f.score }).collect();
        findings.sort_by(|a, b| b.score.cmp(&a.score).then(a.id.cmp(&b.id)));
        findings.dedup_by(|a, b| a.id == b.id);
        let record = HourRecord {
            notice: NOTICE,
            hour_utc: format_utc(hour.start),
            samples: hour.samples,
            covered_secs: hour.covered_secs,
            system: &hour.system,
            top_apps: hour.top(TOP_APPS),
            network: NetworkRecord {
                all_connections: self.sampler.has_events(),
                destinations: rows.len(),
                top: rows.get(..TOP_DESTINATIONS).unwrap_or(rows),
                listening: ports.iter().filter(|p| p.scope != Scope::Loopback).collect(),
                unknown_program: self.net.tracker.unknown,
                skipped: self.net.tracker.skipped,
            },
            findings,
            coverage: &self.coverage,
        };
        let r = self.store.log(now, "hour", &record);
        self.check(now, r);
        let cpu = hour.system.cpu_percent.map_or_else(|| "not measured".into(), |s| format!("{:.0}%", s.avg));
        println!("{}: hour saved, {} samples, CPU {cpu} on average", format_utc(now), hour.samples);
    }

    /// Replaces the summary in one step, so a reader never sees half of it.
    fn write_summary(&self, now: i64) {
        let write = || -> Result<()> {
            let text = render::history_markdown(&Reader::open(&self.dir)?.history(now - 24 * HOUR, now)?);
            let tmp = self.dir.join("summary.tmp");
            std::fs::write(&tmp, text)?;
            std::fs::rename(&tmp, self.dir.join("summary.md"))?;
            Ok(())
        };
        if let Err(e) = write() {
            self.warn(now, &format!("could not write the summary: {e:#}"));
        }
    }

    /// Problems of WinSentinel itself. A service has no window, so Windows' own log gets them.
    fn warn(&self, now: i64, text: &str) {
        eprintln!("{}: {text}", format_utc(now));
        if self.service {
            winsentinel_service::write_event(winsentinel_service::Level::Warning, text);
        }
    }

    fn save_findings(&mut self, now: i64, found: &[Finding]) {
        for f in found {
            match self.store.add_finding(now, f) {
                Ok(true) => {
                    // Escaped text can't send control codes to the terminal.
                    let what = f.subject.as_ref().map(|s| format!(": {}", s.as_str())).unwrap_or_default();
                    println!("{}: {:8} {}{what}", format_utc(now), f.severity.label(), f.title);
                }
                Ok(false) => {}
                Err(e) => self.check(now, Err(e)),
            }
        }
    }

    fn add_gap(&mut self, now: i64, gap: Gap) {
        println!("{}: gap of {} s: {}", format_utc(now), gap.to - gap.from, gap.reason.label());
        let r = self.store.add_gap(now, &gap);
        self.check(now, r);
        let found = self.judge(now, |ctx| rules::monitor::gap(&gap, ctx).into_iter().collect());
        self.save_findings(now, &found);
    }

    /// A failed write must not stop the monitoring, but it must not go unnoticed either.
    fn check(&mut self, now: i64, r: Result<(), StorageError>) {
        match (r, self.failing) {
            (Ok(()), None) => {}
            (Ok(()), Some(since)) => {
                self.failing = None;
                self.add_gap(now, Gap { from: since, to: now, reason: GapReason::StorageError });
            }
            (Err(e), since) => {
                if since.is_none() {
                    self.warn(now, &format!("could not save: {e}. Monitoring goes on."));
                }
                self.failing = Some(since.unwrap_or(now));
            }
        }
    }

    /// Saves the unfinished hour. Skips the slow checks, because Windows may be shutting down.
    fn finish(&mut self, now: i64) -> Result<()> {
        // Events lost since the last hourly checks must not go unnoticed.
        self.update_coverage(self.sampler.network_coverage());
        if self.checked_day == 0 {
            let why = "Stopped before the first check of startup items, settings, programs, disks and crashes.";
            println!("{why}");
            self.coverage.push(Coverage::skipped("hourly checks", why, None));
        }
        let (net_found, rows, ports) = self.close_network(now);
        let done = std::mem::replace(&mut self.hour, HourBuilder::new(hour_of(now)));
        let mut found = self.save_hour(now, &done);
        found.extend(net_found);
        self.log_hour(now, &done, &found, &rows, &ports);
        self.store.end_run(now).context("could not record the stop")?;
        self.write_summary(now);
        Ok(())
    }
}
