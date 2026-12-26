//! What the sampler keeps over time: one row per sample, one summary per hour, and gaps.

use crate::clock;
use crate::model::{AppUse, DiskLoad, Performance};
use crate::raw::{RawProcess, SigState};
use crate::text::UntrustedText;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

pub const HOUR: i64 = 3600;
/// Programs beyond this number in one hour are added up as one entry, so a flood of random names
/// can't fill the memory or the log.
const MAX_APPS: usize = 1000;
const MAX_PROCESSES: usize = 5000;
/// Smaller processes are not tracked for memory growth.
const GROWTH_MIN_BYTES: u64 = 50 << 20;

/// Start of the hour that contains `unix`.
pub fn hour_of(unix: i64) -> i64 {
    unix.div_euclid(HOUR) * HOUR
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn percent(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then_some(part as f64 / whole as f64 * 100.0)
}

/// One measurement of the whole PC. `None` means "not measured".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SysSample {
    pub ts: i64,
    /// Time that this sample covers.
    pub secs: f64,
    pub cpu: Option<f64>,
    pub cpu_limit: Option<f64>,
    /// DPC plus interrupt time.
    pub driver_time: Option<f64>,
    pub ram_percent: Option<f64>,
    pub commit_percent: Option<f64>,
    pub hard_fault_pages: Option<f64>,
    pub gpu: Option<f64>,
    /// The busiest disk.
    pub disk_busy: Option<f64>,
    pub disk_latency_ms: Option<f64>,
    pub processes: u32,
    pub started: u32,
    /// Cost of WinSentinel itself.
    pub self_cpu: f64,
    pub self_private: u64,
}

impl SysSample {
    pub fn new(ts: i64, secs: f64, p: &Performance, procs: &[RawProcess], started: usize, own_pid: u32) -> Self {
        let disk = p.disks.iter().max_by(|a, b| a.busy_percent.total_cmp(&b.busy_percent));
        let own = procs.iter().find(|x| x.pid == own_pid);
        Self {
            ts,
            secs,
            cpu: p.cpu_percent,
            cpu_limit: p.cpu_performance_limit_percent,
            driver_time: p.dpc_percent.zip(p.interrupt_percent).map(|(a, b)| a + b),
            ram_percent: percent(p.ram_total.saturating_sub(p.ram_available), p.ram_total),
            commit_percent: percent(p.commit_used, p.commit_limit),
            hard_fault_pages: p.hard_fault_pages_per_sec,
            gpu: p.gpu_percent,
            disk_busy: disk.map(|d| d.busy_percent),
            disk_latency_ms: disk.map(|d| d.avg_latency_ms),
            processes: u32::try_from(procs.len()).unwrap_or(u32::MAX),
            started: u32::try_from(started).unwrap_or(u32::MAX),
            self_cpu: own.map_or(0.0, |o| o.cpu_percent),
            self_private: own.map_or(0, |o| o.private_bytes),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Acc {
    sum: f64,
    n: u32,
    max: f64,
}

impl Acc {
    fn add(&mut self, v: Option<f64>) {
        if let Some(v) = v {
            self.sum += v;
            self.max = if self.n == 0 { v } else { self.max.max(v) };
            self.n += 1;
        }
    }
    fn avg(&self) -> Option<f64> {
        (self.n > 0).then(|| self.sum / f64::from(self.n))
    }
    fn stat(&self) -> Option<Stat> {
        self.avg().map(|a| Stat { avg: round1(a), max: round1(self.max) })
    }
}

/// Average and highest value of a measurement during one hour.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Stat {
    pub avg: f64,
    pub max: f64,
}

/// `null` means "not measured" in every field.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SystemHour {
    pub cpu_percent: Option<Stat>,
    pub cpu_performance_limit_percent: Option<Stat>,
    pub driver_time_percent: Option<Stat>,
    pub ram_used_percent: Option<Stat>,
    pub commit_percent: Option<Stat>,
    pub hard_fault_pages_per_sec: Option<Stat>,
    pub gpu_percent: Option<Stat>,
    pub disk_busy_percent: Option<Stat>,
    pub disk_latency_ms: Option<Stat>,
    pub winsentinel_cpu_percent: Option<Stat>,
    pub winsentinel_private_bytes_max: u64,
    pub processes_started: u32,
}

/// One program, grouped by name, during one hour.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AppHour {
    pub name: UntrustedText,
    pub processes_max: u32,
    /// Averages count the whole hour; memory counts only the time the program ran.
    pub cpu_avg: f64,
    pub cpu_max: f64,
    pub private_avg: u64,
    pub private_max: u64,
    pub io_per_sec_avg: u64,
}

/// Memory of one long-running process during one hour.
#[derive(Clone, Debug, PartialEq)]
pub struct ProcHour {
    pub pid: u32,
    pub created: i64,
    pub name: UntrustedText,
    pub private_avg: u64,
}

#[derive(Default)]
struct AppAcc {
    name: String,
    processes_max: u32,
    cpu: Acc,
    private: Acc,
    io: f64,
}

#[derive(Default)]
struct ProcAcc {
    name: String,
    cpu: f64,
    private: f64,
    n: u32,
}

#[derive(Default)]
struct DiskAcc {
    latency: f64,
    queue: f64,
    busy: f64,
}

/// Collects the samples of one hour.
pub struct HourBuilder {
    start: i64,
    samples: u32,
    secs: f64,
    cpu: Acc,
    cpu_limit: Acc,
    driver: Acc,
    dpc: Acc,
    interrupt: Acc,
    ram: Acc,
    commit: Acc,
    faults: Acc,
    gpu: Acc,
    disk_busy: Acc,
    disk_latency: Acc,
    own_cpu: Acc,
    own_private: u64,
    started: u32,
    disks: BTreeMap<UntrustedText, DiskAcc>,
    apps: HashMap<String, AppAcc>,
    procs: HashMap<(u32, i64), ProcAcc>,
    last: Performance,
}

impl HourBuilder {
    pub fn new(start: i64) -> Self {
        Self {
            start,
            samples: 0,
            secs: 0.0,
            cpu: Acc::default(),
            cpu_limit: Acc::default(),
            driver: Acc::default(),
            dpc: Acc::default(),
            interrupt: Acc::default(),
            ram: Acc::default(),
            commit: Acc::default(),
            faults: Acc::default(),
            gpu: Acc::default(),
            disk_busy: Acc::default(),
            disk_latency: Acc::default(),
            own_cpu: Acc::default(),
            own_private: 0,
            started: 0,
            disks: BTreeMap::new(),
            apps: HashMap::new(),
            procs: HashMap::new(),
            last: Performance::default(),
        }
    }

    /// When this hour began, in Unix seconds.
    pub fn start(&self) -> i64 {
        self.start
    }

    /// Whether there is no sample yet.
    pub fn is_empty(&self) -> bool {
        self.samples == 0
    }

    /// Adds one sample of the PC and of its processes.
    pub fn add(&mut self, s: &SysSample, perf: &Performance, procs: &[RawProcess]) {
        self.samples += 1;
        self.secs += s.secs;
        self.cpu.add(s.cpu);
        self.cpu_limit.add(s.cpu_limit);
        self.driver.add(s.driver_time);
        self.dpc.add(perf.dpc_percent);
        self.interrupt.add(perf.interrupt_percent);
        self.ram.add(s.ram_percent);
        self.commit.add(s.commit_percent);
        self.faults.add(s.hard_fault_pages);
        self.gpu.add(s.gpu);
        self.disk_busy.add(s.disk_busy);
        self.disk_latency.add(s.disk_latency_ms);
        self.own_cpu.add(Some(s.self_cpu));
        self.own_private = self.own_private.max(s.self_private);
        self.started = self.started.saturating_add(s.started);
        for d in &perf.disks {
            let a = self.disks.entry(d.name.clone()).or_default();
            a.latency += d.avg_latency_ms;
            a.queue += d.avg_queue;
            a.busy += d.busy_percent;
        }
        self.add_programs(procs);
        self.last = perf.clone();
    }

    /// Adds up the processes by program name, and keeps each larger process for the growth check.
    fn add_programs(&mut self, procs: &[RawProcess]) {
        let mut now: HashMap<String, (&str, u32, f64, u64, u64)> = HashMap::new();
        for p in procs.iter().filter(|p| p.pid != 0) {
            let e = now.entry(p.name.to_lowercase()).or_insert((&p.name, 0, 0.0, 0, 0));
            e.1 += 1;
            e.2 += p.cpu_percent;
            e.3 += p.private_bytes;
            e.4 += p.read_per_sec + p.write_per_sec;

            let id = (p.pid, p.created);
            if self.procs.len() < MAX_PROCESSES || self.procs.contains_key(&id) {
                let a = self.procs.entry(id).or_insert_with(|| ProcAcc { name: p.name.clone(), ..Default::default() });
                a.cpu += p.cpu_percent;
                a.private += p.private_bytes as f64;
                a.n += 1;
            }
        }
        for (key, (name, count, cpu, private, io)) in now {
            let (key, name) = if self.apps.len() < MAX_APPS || self.apps.contains_key(&key) {
                (key, name)
            } else {
                (String::new(), "(other programs)")
            };
            let a = self.apps.entry(key).or_insert_with(|| AppAcc { name: name.to_owned(), ..Default::default() });
            a.processes_max = a.processes_max.max(count);
            a.cpu.add(Some(cpu));
            a.private.add(Some(private as f64));
            a.io += io as f64;
        }
    }

    /// Average CPU share of a process over the samples of this hour, counting absence as zero.
    pub fn cpu_of(&self, pid: u32, created: i64) -> f64 {
        self.procs.get(&(pid, created)).map_or(0.0, |a| a.cpu / f64::from(self.samples.max(1)))
    }

    /// The summary of the samples so far. The builder stays usable.
    pub fn finish(&self) -> Hour {
        let n = f64::from(self.samples.max(1));
        let mut apps: Vec<AppHour> = self
            .apps
            .values()
            .map(|a| AppHour {
                name: UntrustedText::path(&a.name),
                processes_max: a.processes_max,
                cpu_avg: (a.cpu.sum / n * 100.0).round() / 100.0,
                cpu_max: round1(a.cpu.max),
                private_avg: a.private.avg().unwrap_or(0.0) as u64,
                private_max: a.private.max as u64,
                io_per_sec_avg: (a.io / n) as u64,
            })
            .collect();
        apps.sort_by(|a, b| b.cpu_avg.total_cmp(&a.cpu_avg).then(b.private_avg.cmp(&a.private_avg)));

        // A process that ran only briefly this hour says nothing about growth.
        let mut procs: Vec<ProcHour> = self
            .procs
            .iter()
            .filter(|(_, a)| a.n * 3 >= self.samples * 2)
            .map(|(&(pid, created), a)| ProcHour {
                pid,
                created,
                name: UntrustedText::path(&a.name),
                private_avg: (a.private / f64::from(a.n.max(1))) as u64,
            })
            .filter(|p| p.private_avg >= GROWTH_MIN_BYTES)
            .collect();
        procs.sort_by_key(|p| (p.pid, p.created));

        Hour {
            start: self.start,
            samples: self.samples,
            covered_secs: self.secs.round() as i64,
            system: SystemHour {
                cpu_percent: self.cpu.stat(),
                cpu_performance_limit_percent: self.cpu_limit.stat(),
                driver_time_percent: self.driver.stat(),
                ram_used_percent: self.ram.stat(),
                commit_percent: self.commit.stat(),
                hard_fault_pages_per_sec: self.faults.stat(),
                gpu_percent: self.gpu.stat(),
                disk_busy_percent: self.disk_busy.stat(),
                disk_latency_ms: self.disk_latency.stat(),
                winsentinel_cpu_percent: self.own_cpu.avg().map(|a| Stat {
                    avg: (a * 1000.0).round() / 1000.0,
                    max: (self.own_cpu.max * 1000.0).round() / 1000.0,
                }),
                winsentinel_private_bytes_max: self.own_private,
                processes_started: self.started,
            },
            apps,
            procs,
        }
    }

    /// The hour's averages in the shape that the performance rules expect. Values that are not
    /// averaged, such as free space, come from `slow`.
    pub fn as_performance(&self, slow: &Performance, hour: &Hour) -> Performance {
        let n = f64::from(self.samples.max(1));
        let mut top_apps: Vec<AppUse> = hour
            .apps
            .iter()
            .map(|a| AppUse {
                name: a.name.clone(),
                processes: a.processes_max,
                cpu_percent: a.cpu_avg,
                private_bytes: a.private_avg,
                io_per_sec: a.io_per_sec_avg,
            })
            .collect();
        top_apps.sort_by(|a, b| a.name.cmp(&b.name));
        let total = self.last.ram_total;
        let used = |acc: &Acc, whole: u64| (acc.avg().unwrap_or(0.0) / 100.0 * whole as f64) as u64;
        Performance {
            logical_cpus: self.last.logical_cpus,
            cpu_percent: self.cpu.avg(),
            cpu_performance_limit_percent: self.cpu_limit.avg(),
            dpc_percent: self.dpc.avg(),
            interrupt_percent: self.interrupt.avg(),
            thermal_throttle_reasons: self.last.thermal_throttle_reasons,
            ram_total: total,
            ram_available: total.saturating_sub(used(&self.ram, total)),
            commit_used: used(&self.commit, self.last.commit_limit),
            commit_limit: self.last.commit_limit,
            hard_fault_pages_per_sec: self.faults.avg(),
            disks: self
                .disks
                .iter()
                .map(|(name, a)| DiskLoad {
                    name: name.clone(),
                    avg_latency_ms: a.latency / n,
                    avg_queue: a.queue / n,
                    busy_percent: a.busy / n,
                })
                .collect(),
            gpu_percent: self.gpu.avg(),
            gpu_top: self.last.gpu_top.clone(),
            top_apps,
            ..slow.clone()
        }
    }
}

#[derive(Clone, Debug)]
pub struct Hour {
    pub start: i64,
    pub samples: u32,
    pub covered_secs: i64,
    pub system: SystemHour,
    /// Highest CPU use first.
    pub apps: Vec<AppHour>,
    pub procs: Vec<ProcHour>,
}

impl Hour {
    /// The programs that matter most: the top ones by CPU, by memory and by I/O.
    pub fn top(&self, each: usize) -> Vec<&AppHour> {
        let mut keep: Vec<usize> = Vec::new();
        let mut by = |key: fn(&AppHour) -> f64| {
            let mut order: Vec<usize> = (0..self.apps.len()).collect();
            order.sort_by(|&a, &b| match (self.apps.get(a), self.apps.get(b)) {
                (Some(a), Some(b)) => key(b).total_cmp(&key(a)),
                _ => std::cmp::Ordering::Equal,
            });
            keep.extend(order.into_iter().take(each));
        };
        by(|a| a.cpu_avg);
        by(|a| a.private_avg as f64);
        by(|a| a.io_per_sec_avg as f64);
        keep.sort_unstable();
        keep.dedup();
        keep.into_iter().filter_map(|i| self.apps.get(i)).collect()
    }
}

/// Why there is a stretch of time without samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    /// Stopped properly, for example with Ctrl+C.
    NotRunning,
    /// Ended without a goodbye while the PC stayed on: a crash, or something killed it.
    EndedUnexpectedly,
    PcOff,
    Suspended,
    ClockChanged,
    /// The sampler ran late, for example because the PC was overloaded or the process was frozen.
    Delayed,
    StorageError,
}

impl GapReason {
    pub const ALL: [Self; 7] = [
        Self::NotRunning,
        Self::EndedUnexpectedly,
        Self::PcOff,
        Self::Suspended,
        Self::ClockChanged,
        Self::Delayed,
        Self::StorageError,
    ];

    /// The word stored in the database and the log.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotRunning => "not_running",
            Self::EndedUnexpectedly => "ended_unexpectedly",
            Self::PcOff => "pc_off",
            Self::Suspended => "suspended",
            Self::ClockChanged => "clock_changed",
            Self::Delayed => "delayed",
            Self::StorageError => "storage_error",
        }
    }

    /// The reverse of `code`. `None` for an unknown word.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }

    /// The reason in words, for reports.
    pub fn label(self) -> &'static str {
        match self {
            Self::NotRunning => "not running (stopped normally)",
            Self::EndedUnexpectedly => "ended unexpectedly while the PC was on",
            Self::PcOff => "PC was off or restarted",
            Self::Suspended => "PC was asleep",
            Self::ClockChanged => "the clock was changed",
            Self::Delayed => "sampling was delayed",
            Self::StorageError => "the log could not be written",
        }
    }
}

/// A stretch of time without samples, in Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Gap {
    #[serde(serialize_with = "as_utc")]
    pub from: i64,
    #[serde(serialize_with = "as_utc")]
    pub to: i64,
    pub reason: GapReason,
}

fn as_utc<S: serde::Serializer>(t: &i64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&clock::format_utc(*t))
}

/// Longest time between two samples that is still normal.
fn tolerance(interval: i64) -> i64 {
    interval * 5 / 2 + 5
}

/// The gap between the last sample of the previous run and now.
pub fn gap_at_start(last_sample: i64, ended_cleanly: bool, boot: i64, now: i64, interval: i64) -> Option<Gap> {
    if now >= last_sample && now - last_sample <= tolerance(interval) && ended_cleanly {
        return None;
    }
    let reason = if now < last_sample {
        GapReason::ClockChanged
    } else if ended_cleanly {
        GapReason::NotRunning
    } else if boot > last_sample {
        GapReason::PcOff
    } else {
        GapReason::EndedUnexpectedly
    };
    Some(Gap { from: last_sample.min(now), to: now, reason })
}

/// The gap between two samples of the same run. `elapsed` and `asleep` come from clocks that a
/// change of the system time does not affect.
pub fn gap_between(prev: i64, now: i64, elapsed: i64, asleep: i64, interval: i64) -> Option<Gap> {
    let reason = if (now - prev - elapsed).abs() > 60 {
        GapReason::ClockChanged
    } else if elapsed <= tolerance(interval) {
        return None;
    } else if asleep * 2 >= elapsed {
        GapReason::Suspended
    } else {
        GapReason::Delayed
    };
    Some(Gap { from: prev.min(now), to: now, reason })
}

/// A program file seen running.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Executable {
    pub path: UntrustedText,
    pub sha256: Option<String>,
    pub signature: &'static str,
    pub signer: Option<UntrustedText>,
}

/// The distinct program files behind these processes.
pub fn executables(procs: &[RawProcess]) -> Vec<Executable> {
    let mut out: Vec<Executable> = procs
        .iter()
        .filter_map(|p| {
            let f = p.file.as_deref();
            Some(Executable {
                path: UntrustedText::path(p.path.as_deref()?),
                sha256: f.and_then(|f| f.sha256.clone()),
                signature: f.map_or(SigState::NotChecked, |f| f.sig).label(),
                signer: f.and_then(|f| f.signer.as_deref()).map(UntrustedText::path),
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Everything `report` shows. It is read back from the database, which other programs running as
/// the same user can edit, so all of its text is untrusted.
#[derive(Clone, Debug, Default)]
pub struct History {
    pub from: String,
    pub to: String,
    pub span_secs: i64,
    pub covered_secs: i64,
    pub samples: u64,
    pub gaps: Vec<(String, i64, GapReason)>,
    pub trend: Vec<TrendRow>,
    pub apps: Vec<AppHour>,
    pub findings: Vec<StoredFinding>,
    pub net: Vec<NetUse>,
    pub listening: Vec<Listening>,
    /// What changed in the setup of the PC, with local times.
    pub changes: Vec<(String, crate::inventory::Change)>,
    /// Whether every run in this period saw all connections. `None` when nothing was recorded.
    pub all_connections: Option<bool>,
    pub self_cpu_avg: Option<f64>,
    pub self_private_max: u64,
    pub log: LogCheck,
    /// `None` when no hour was logged in this period.
    pub not_checked: Option<Vec<NotChecked>>,
}

/// What one program did on the network.
#[derive(Clone, Debug, PartialEq)]
pub struct NetUse {
    pub program: UntrustedText,
    pub contacts: u64,
    pub sent_bytes: Option<u64>,
    pub destinations: usize,
    /// The busiest destinations, with ports.
    pub top: Vec<UntrustedText>,
}

/// A port that other devices can reach, unless the firewall blocks it.
#[derive(Clone, Debug, PartialEq)]
pub struct Listening {
    pub program: UntrustedText,
    /// For example `tcp 80, tcp 443`.
    pub ports: UntrustedText,
    pub first_seen: String,
}

/// One line of the table of trends: the averages of an hour or a day.
#[derive(Clone, Debug)]
pub struct TrendRow {
    pub label: String,
    pub cpu_avg: Option<f64>,
    pub cpu_max: Option<f64>,
    pub ram_avg: Option<f64>,
    pub disk_avg: Option<f64>,
    pub gpu_avg: Option<f64>,
    pub started: u64,
}

/// A finding as it is kept in the history, with the times when it was first and last seen.
#[derive(Clone, Debug, Default)]
pub struct StoredFinding {
    pub id: String,
    pub category: String,
    pub severity: &'static str,
    pub score: u8,
    pub title: UntrustedText,
    pub subject: Option<UntrustedText>,
    pub reason: UntrustedText,
    pub first_seen: String,
    pub last_seen: String,
    pub new: bool,
    pub innocent: Option<UntrustedText>,
    pub next_step: Option<UntrustedText>,
    pub mitre: Vec<UntrustedText>,
    /// Label and value.
    pub evidence: Vec<(UntrustedText, UntrustedText)>,
}

/// A point on a chart: the averages of one stretch of time.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Point {
    /// Start of the stretch in seconds, already in the time zone of the PC.
    pub local: i64,
    pub cpu: Option<f64>,
    pub cpu_max: Option<f64>,
    pub ram: Option<f64>,
    pub commit: Option<f64>,
    pub gpu: Option<f64>,
    pub disk_busy: Option<f64>,
    pub disk_latency_ms: Option<f64>,
    /// Programs started per minute.
    pub started: Option<f64>,
    pub self_cpu: Option<f64>,
    pub self_private: Option<f64>,
}

/// One destination of one program.
#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    pub program: UntrustedText,
    pub destination: UntrustedText,
    pub protocol: UntrustedText,
    pub port: u64,
    pub contacts: u64,
    pub sent_bytes: Option<u64>,
}

/// A check that was left out or incomplete at the last hourly check.
#[derive(Clone, Debug, PartialEq)]
pub struct NotChecked {
    pub what: UntrustedText,
    pub skipped: bool,
    pub detail: UntrustedText,
}

/// Result of checking the hash chain of the log files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogCheck {
    pub entries: u64,
    pub last_hash: String,
    /// Empty when the log is intact.
    pub problems: Vec<String>,
    /// Lines cut off by a crash or power loss. They were never part of the chain.
    pub stray_lines: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, name: &str, cpu: f64, private: u64) -> RawProcess {
        RawProcess {
            pid,
            created: 1,
            name: name.into(),
            cpu_percent: cpu,
            private_bytes: private,
            ..Default::default()
        }
    }

    fn perf(cpu: f64) -> Performance {
        Performance { cpu_percent: Some(cpu), ram_total: 100, ram_available: 40, ..Default::default() }
    }

    fn sample(ts: i64, cpu: f64, procs: &[RawProcess]) -> (SysSample, Performance) {
        let p = perf(cpu);
        (SysSample::new(ts, 30.0, &p, procs, 1, 9), p)
    }

    #[test]
    fn hour_averages_and_peaks() {
        let mut b = HourBuilder::new(hour_of(7230));
        assert_eq!(b.start(), 7200);
        let first = [proc(1, "App.exe", 10.0, 100 << 20), proc(2, "app.exe", 10.0, 100 << 20)];
        let second = [proc(1, "App.exe", 60.0, 300 << 20)];
        for (ts, cpu, procs) in [(7230, 20.0, &first[..]), (7260, 80.0, &second[..])] {
            let (s, p) = sample(ts, cpu, procs);
            b.add(&s, &p, procs);
        }
        let h = b.finish();
        assert_eq!((h.samples, h.covered_secs), (2, 60));
        assert_eq!(h.system.cpu_percent, Some(Stat { avg: 50.0, max: 80.0 }));
        assert_eq!(h.system.ram_used_percent, Some(Stat { avg: 60.0, max: 60.0 }));
        // Never measured is not zero.
        assert_eq!(h.system.gpu_percent, None);
        let a = &h.apps[0];
        assert_eq!((h.apps.len(), a.processes_max, a.cpu_avg, a.cpu_max), (1, 2, 40.0, 60.0));
        assert_eq!((a.private_avg, a.private_max), (250 << 20, 300 << 20));
        assert_eq!(b.cpu_of(2, 1), 5.0);
        // Process 2 ran for half the samples only, so it is not tracked for growth.
        assert_eq!(h.procs.iter().map(|p| p.pid).collect::<Vec<_>>(), [1]);
        let p = b.as_performance(&Performance { uptime_hours: 5, ..Default::default() }, &h);
        assert_eq!((p.cpu_percent, p.ram_available, p.uptime_hours), (Some(50.0), 40, 5));
    }

    #[test]
    fn a_flood_of_names_is_capped() {
        let mut b = HourBuilder::new(0);
        let procs: Vec<RawProcess> = (1..8000).map(|i| proc(i, &format!("p{i}.exe"), 0.001, 1)).collect();
        let (s, p) = sample(1, 5.0, &procs);
        b.add(&s, &p, &procs);
        assert!(b.apps.len() <= MAX_APPS + 1 && b.procs.len() <= MAX_PROCESSES);
        // Nothing is lost from the total.
        let total: f64 = b.apps.values().map(|a| a.cpu.sum).sum();
        assert!((total - 7.999).abs() < 1e-6);
    }

    #[test]
    fn top_picks_each_dimension() {
        let app = |n: &str, cpu, mem, io| AppHour {
            name: UntrustedText::path(n),
            processes_max: 1,
            cpu_avg: cpu,
            cpu_max: cpu,
            private_avg: mem,
            private_max: mem,
            io_per_sec_avg: io,
        };
        let h = Hour {
            start: 0,
            samples: 1,
            covered_secs: 30,
            system: SystemHour::default(),
            apps: vec![app("cpu", 9.0, 1, 1), app("mem", 1.0, 9, 1), app("io", 1.0, 1, 9), app("none", 0.0, 0, 0)],
            procs: vec![],
        };
        let names: Vec<&str> = h.top(1).iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["cpu", "mem", "io"]);
    }

    #[test]
    fn gaps_at_start() {
        let why = |clean, boot, now| gap_at_start(1000, clean, boot, now, 30).map(|g| g.reason);
        assert_eq!(why(true, 0, 1050), None);
        assert_eq!(why(true, 0, 5000), Some(GapReason::NotRunning));
        assert_eq!(why(false, 3000, 5000), Some(GapReason::PcOff));
        assert_eq!(why(false, 0, 5000), Some(GapReason::EndedUnexpectedly));
        // Killed and restarted at once: still worth recording.
        assert_eq!(why(false, 0, 1010), Some(GapReason::EndedUnexpectedly));
        assert_eq!(why(true, 0, 500), Some(GapReason::ClockChanged));
    }

    #[test]
    fn gaps_while_running() {
        let why = |now, elapsed, asleep| gap_between(1000, now, elapsed, asleep, 30).map(|g| g.reason);
        assert_eq!(why(1030, 30, 0), None);
        assert_eq!(why(1060, 60, 0), None);
        assert_eq!(why(9000, 8000, 7900), Some(GapReason::Suspended));
        assert_eq!(why(1400, 400, 0), Some(GapReason::Delayed));
        assert_eq!(why(90_000, 30, 0), Some(GapReason::ClockChanged));
        assert_eq!(why(500, 30, 0), Some(GapReason::ClockChanged));
    }

    #[test]
    fn gap_codes_round_trip() {
        for r in GapReason::ALL {
            assert_eq!(GapReason::from_code(r.code()), Some(r));
            assert_eq!(serde_json::to_string(&r).unwrap(), format!("\"{}\"", r.code()));
        }
    }
}
