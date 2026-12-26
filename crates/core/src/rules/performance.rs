//! Performance rules: "why is my PC slow?". They judge a short scan or the averages of an hour.

use crate::model::{
    AppUse, Category, Confidence, EventKind, Evidence, Finding, Performance, Severity, SignalRef, Workload,
};
use crate::paths;
use crate::raw::RawProcess;
use crate::score::short_hash;
use crate::text::UntrustedText;
use std::collections::HashMap;

pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

pub const IDS: &[&str] = &[
    "PERF-CPU",
    "PERF-CPU-APP",
    "PERF-RAM",
    "PERF-RAM-APP",
    "PERF-COMMIT",
    "PERF-PAGING",
    "PERF-DISK",
    "PERF-DISK-HEALTH",
    "PERF-DISK-ERRORS",
    "PERF-SPACE",
    "PERF-HDD-SYSTEM",
    "PERF-DPC",
    "PERF-THERMAL",
    "PERF-POWER",
    "PERF-GPU",
    "PERF-UPTIME",
    "PERF-CRASHES",
    "PERF-HANGS",
    "PERF-STABILITY",
    "PERF-BOOT",
    "PERF-LEAK",
];

struct Perf<'a> {
    id: &'static str,
    severity: Severity,
    confidence: Confidence,
    title: &'static str,
    reason: String,
    innocent: &'static str,
    next: &'static str,
    subject: Option<&'a UntrustedText>,
    evidence: Vec<Evidence>,
}

fn emit(p: Perf<'_>, now: &str) -> Finding {
    // Performance findings use the middle of their severity band so lists sort sensibly.
    let score = match p.severity {
        Severity::Low => 35,
        Severity::Medium => 57,
        Severity::High => 80,
        Severity::Critical => 95,
    };
    let key = p.subject.map_or("", UntrustedText::as_str);
    Finding {
        id: format!("{}-{}", p.id, short_hash(&[p.id, key], 8)),
        time_utc: now.to_owned(),
        category: Category::Performance,
        severity: p.severity,
        confidence: p.confidence,
        score,
        title: p.title,
        subject: p.subject.cloned(),
        pids: Vec::new(),
        reason: p.reason,
        innocent_explanation: p.innocent,
        next_step: p.next,
        mitre: Vec::new(),
        signals: vec![SignalRef { rule: p.id, weight: score }],
        evidence: p.evidence,
    }
}

/// Severity from a value and three rising limits.
fn band(v: f64, low: f64, medium: f64, high: f64) -> Option<Severity> {
    if v >= high {
        Some(Severity::High)
    } else if v >= medium {
        Some(Severity::Medium)
    } else if v >= low {
        Some(Severity::Low)
    } else {
        None
    }
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 { 0.0 } else { part as f64 / whole as f64 * 100.0 }
}

/// What the measurements cover. It only changes the wording and the confidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Period {
    Scan,
    Hour,
}

pub fn evaluate(p: &Performance, period: Period, now: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |f: Perf<'_>| out.push(emit(f, now));
    let (when, snapshot, sure) = match period {
        Period::Scan => (
            "during the scan",
            "This is a short sample. A brief spike looks the same as a lasting problem.",
            Confidence::Medium,
        ),
        Period::Hour => (
            "over the last hour of monitoring",
            "Long builds, games, updates and virus scans can keep it busy for an hour.",
            Confidence::High,
        ),
    };

    if let Some(cpu) = p.cpu_percent
        && let Some(severity) = band(cpu, 60.0, 80.0, 95.0)
    {
        add(Perf {
            id: "PERF-CPU",
            severity,
            confidence: sure,
            title: "CPU is busy",
            reason: format!("The CPU averaged {cpu:.0}% {when}."),
            innocent: snapshot,
            next: "See which program uses the most CPU in the table below.",
            subject: None,
            evidence: vec![Evidence::fact("cpu_percent", format!("{cpu:.0}"))],
        });
    }
    if let Some(app) = p.top_apps.iter().max_by(|a, b| a.cpu_percent.total_cmp(&b.cpu_percent))
        && let Some(severity) = band(app.cpu_percent, 20.0, 40.0, 70.0)
    {
        add(Perf {
            id: "PERF-CPU-APP",
            severity,
            confidence: sure,
            title: "One program uses much of the CPU",
            reason: format!(
                "It used {:.0}% of the whole CPU across {} processes {when}.",
                app.cpu_percent, app.processes
            ),
            innocent: "Builds, tests, games and video calls do this normally.",
            next: "If you don't expect the load, close or restart the program and scan again.",
            subject: Some(&app.name),
            evidence: Vec::new(),
        });
    }
    memory(p, &mut add);
    disks(p, &mut add);

    if let (Some(dpc), Some(int)) = (p.dpc_percent, p.interrupt_percent)
        && let Some(severity) = band(dpc + int, 5.0, 10.0, 20.0)
    {
        add(Perf {
            id: "PERF-DPC",
            severity,
            confidence: Confidence::Medium,
            title: "Drivers are using CPU time",
            reason: format!(
                "Hardware interrupts and driver work took {:.1}% of the CPU. Under 3% is normal.",
                dpc + int
            ),
            innocent: "Heavy network or disk traffic raises this for a while.",
            next: "Update network, audio, storage and graphics drivers. Windows Performance Recorder can name the driver.",
            subject: None,
            evidence: Vec::new(),
        });
    }
    let limit = p.cpu_performance_limit_percent.filter(|l| *l > 0.0 && *l < 95.0);
    if let Some(l) = limit {
        add(Perf {
            id: "PERF-THERMAL",
            severity: if l < 70.0 { Severity::High } else { Severity::Medium },
            confidence: Confidence::Medium,
            title: "CPU speed is being limited",
            reason: format!("Windows or the firmware capped the CPU at {l:.0}% of its normal speed."),
            innocent: "Laptops do this on battery or in a quiet power mode.",
            next: "Clean the fans, check airflow and the charger, and check the power mode.",
            subject: None,
            evidence: Vec::new(),
        });
    } else if p.thermal_throttle_reasons.is_some_and(|r| r > 0.0) {
        // Some boards set this flag all the time, so without a measured cap it is only a hint.
        add(Perf {
            id: "PERF-THERMAL",
            severity: Severity::Low,
            confidence: Confidence::Low,
            title: "A temperature sensor asks for cooling",
            reason: format!("A sensor reports a throttle reason, but no CPU speed cap was measured {when}."),
            innocent: "Some mainboards always set this flag.",
            next: "Check CPU temperatures with the PC under load.",
            subject: None,
            evidence: Vec::new(),
        });
    }
    // The built-in "Power saver" plan is matched by GUID in the collector and named here.
    if p.on_ac_power != Some(false)
        && let Some(plan) = &p.power_plan
        && plan.as_str().to_lowercase().contains("power saver")
    {
        add(Perf {
            id: "PERF-POWER",
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Power saver plan is active on mains power",
            reason: "This plan keeps the CPU slow to save energy.".to_owned(),
            innocent: "You may have chosen it for quiet or battery life.",
            next: "Choose Balanced in Settings > System > Power.",
            subject: Some(plan),
            evidence: Vec::new(),
        });
    }
    if let Some(gpu) = p.gpu_percent
        && let Some(severity) = band(gpu, 70.0, 90.0, 101.0)
    {
        add(Perf {
            id: "PERF-GPU",
            severity,
            confidence: Confidence::Medium,
            title: "Graphics card is busy",
            reason: format!("The busiest GPU engine averaged {gpu:.0}%."),
            innocent: "Games, video work and local AI models do this normally.",
            next: "If you run none of those, check which process uses the GPU: miners look like this.",
            subject: p.gpu_top.first().map(|g| &g.name),
            evidence: Vec::new(),
        });
    }
    if p.uptime_hours >= 14 * 24 {
        add(Perf {
            id: "PERF-UPTIME",
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Windows has not restarted for a long time",
            reason: format!(
                "It has been running for {} days. Leaks build up and updates wait for a restart.",
                p.uptime_hours / 24
            ),
            innocent: "With Fast Startup, shutting down does not reset this; only Restart does.",
            next: "Restart the PC (use Restart, not Shut down).",
            subject: None,
            evidence: Vec::new(),
        });
    }
    if let Some(ms) = p.last_boot_ms
        && let Some(severity) = band(ms as f64, 60_000.0, 120_000.0, 300_000.0)
    {
        add(Perf {
            id: "PERF-BOOT",
            severity,
            confidence: Confidence::High,
            title: "Slow boot",
            reason: format!("The last measured boot took {} seconds.", ms / 1000),
            innocent: "A boot that installs updates is slower.",
            next: "Review the startup items in this report.",
            subject: None,
            evidence: Vec::new(),
        });
    }
    events(p, &mut add);
    out
}

fn memory<'a>(p: &'a Performance, add: &mut impl FnMut(Perf<'a>)) {
    let used = 100.0 - percent(p.ram_available, p.ram_total);
    if p.ram_total > 0
        && let Some(severity) = band(used, 80.0, 88.0, 95.0)
    {
        add(Perf {
            id: "PERF-RAM",
            severity,
            confidence: Confidence::High,
            title: "Memory is nearly full",
            reason: format!("{used:.0}% of memory is in use; {:.1} GB is available.", p.ram_available as f64 / GIB),
            innocent: "Many open apps, browser tabs or virtual machines are enough to cause this.",
            next: "Close the largest programs listed below, or limit WSL and Docker memory in .wslconfig.",
            subject: None,
            evidence: Vec::new(),
        });
    }
    if let Some(app) = p.top_apps.iter().max_by_key(|a| a.private_bytes)
        && let Some(severity) = band(percent(app.private_bytes, p.ram_total), 20.0, 35.0, 55.0)
    {
        add(Perf {
            id: "PERF-RAM-APP",
            severity,
            confidence: Confidence::High,
            title: "One program uses much of the memory",
            reason: format!(
                "It holds {:.1} GB across {} processes, {:.0}% of what is installed.",
                app.private_bytes as f64 / GIB,
                app.processes,
                percent(app.private_bytes, p.ram_total)
            ),
            innocent: "Browsers, IDEs and virtual machines normally use a lot.",
            next: "Restart it if it seems too much. `winsentinel watch` finds programs that keep growing.",
            subject: Some(&app.name),
            evidence: Vec::new(),
        });
    }
    let commit = percent(p.commit_used, p.commit_limit);
    if let Some(severity) = band(commit, 80.0, 90.0, 97.0) {
        add(Perf {
            id: "PERF-COMMIT",
            severity,
            confidence: Confidence::High,
            title: "Windows is close to its memory limit",
            reason: format!("Programs have reserved {commit:.0}% of memory plus page file. At 100%, programs fail."),
            innocent: "Virtual machines and local AI models reserve a lot at once.",
            next: "Close large programs, and let Windows manage the page file size.",
            subject: None,
            evidence: Vec::new(),
        });
    }
    if let Some(rate) = p.hard_fault_pages_per_sec
        && let Some(severity) = band(rate, 1000.0, 5000.0, 20000.0)
        && used >= 70.0
    {
        add(Perf {
            id: "PERF-PAGING",
            severity,
            confidence: Confidence::Medium,
            title: "Windows is swapping memory to disk",
            reason: format!("It read {rate:.0} memory pages per second from disk while memory was {used:.0}% full."),
            innocent: "Starting a large program also reads many pages once.",
            next: "Free memory first. This is a symptom of too little of it.",
            subject: None,
            evidence: Vec::new(),
        });
    }
}

fn disks<'a>(p: &'a Performance, add: &mut impl FnMut(Perf<'a>)) {
    for d in &p.disks {
        // Latency on an idle disk is noise, so some load is required.
        let latency = band(d.avg_latency_ms, 25.0, 50.0, 200.0).filter(|_| d.busy_percent >= 10.0);
        let busy = band(d.busy_percent, 70.0, 90.0, 101.0);
        if let Some(severity) = latency.max(busy) {
            add(Perf {
                id: "PERF-DISK",
                severity,
                confidence: Confidence::Medium,
                title: "Disk is slow or overloaded",
                reason: format!(
                    "It was busy {:.0}% of the time, each request took {:.0} ms and {:.1} requests were waiting on average.",
                    d.busy_percent, d.avg_latency_ms, d.avg_queue
                ),
                innocent: "Updates, virus scans, indexing and builds load the disk for a while.",
                next: "See which programs have the highest disk use below. If it is always slow, check disk health.",
                subject: Some(&d.name),
                evidence: Vec::new(),
            });
        }
    }
    for d in p.disk_health.iter().filter(|d| matches!(d.health, "warning" | "unhealthy")) {
        add(Perf {
            id: "PERF-DISK-HEALTH",
            severity: if d.health == "unhealthy" { Severity::Critical } else { Severity::High },
            confidence: Confidence::High,
            title: "Disk reports a health problem",
            reason: format!("Windows reports this disk as: {}.", d.health),
            innocent: "None. Treat it as real until the vendor's tool says otherwise.",
            next: "Back up your data now, then run the disk vendor's diagnostic tool.",
            subject: Some(&d.name),
            evidence: Vec::new(),
        });
    }
    for d in p.disk_health.iter().filter(|d| d.media == "hdd" && d.system == Some(true)) {
        add(Perf {
            id: "PERF-HDD-SYSTEM",
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Windows runs from a hard disk",
            reason: "Windows is on a spinning disk, which is many times slower than an SSD.".to_owned(),
            innocent: "None needed. This is a hardware limit, not a fault.",
            next: "Moving Windows to an SSD is the biggest speed-up available.",
            subject: Some(&d.name),
            evidence: Vec::new(),
        });
    }
    for v in &p.volumes {
        let free = percent(v.free, v.total);
        let severity = match (v.system, free) {
            (true, f) if f < 5.0 => Severity::High,
            (true, f) if f < 10.0 => Severity::Medium,
            (true, f) if f < 15.0 => Severity::Low,
            (false, f) if f < 5.0 => Severity::Low,
            _ => continue,
        };
        add(Perf {
            id: "PERF-SPACE",
            severity,
            confidence: Confidence::High,
            title: if v.system { "System drive is nearly full" } else { "A drive is nearly full" },
            reason: format!("Drive {} has {:.1} GB free ({free:.0}%).", v.root, v.free as f64 / GIB),
            innocent: "None needed. SSDs, updates and the page file slow down or fail without free space.",
            next: "Open Settings > System > Storage. Build caches, Docker images and WSL disks are often the largest items.",
            subject: None,
            evidence: vec![Evidence::fact("drive", v.root.clone())],
        });
    }
}

fn events<'a>(p: &'a Performance, add: &mut impl FnMut(Perf<'a>)) {
    for e in &p.events_7d {
        let n = f64::from(e.count);
        let top = e.top.first();
        let named = |what: &str| match top {
            Some((_, c)) => format!("{} {what} in 7 days; the program shown caused {c}.", e.count),
            None => format!("{} {what} in 7 days.", e.count),
        };
        let (id, title, severity, reason, next) = match e.kind {
            EventKind::AppCrash => (
                "PERF-CRASHES",
                "Programs keep crashing",
                band(n, 5.0, 20.0, 100.0),
                named("crashes"),
                "Update or reinstall the program that crashes most.",
            ),
            EventKind::AppHang => (
                "PERF-HANGS",
                "Programs stop responding",
                band(n, 3.0, 10.0, 50.0),
                named("hangs"),
                "Hangs often follow disk or memory trouble, so check those findings first.",
            ),
            EventKind::DiskError => (
                "PERF-DISK-ERRORS",
                "Windows logged disk errors",
                band(n, 1.0, 5.0, 20.0),
                format!("{} disk or file system errors in 7 days.", e.count),
                "Back up your data, check the cable, and run the disk vendor's diagnostic tool.",
            ),
            EventKind::HardwareError => (
                "PERF-STABILITY",
                "Windows logged hardware errors",
                band(n, 1.0, 3.0, 10.0),
                format!("{} hardware errors in 7 days.", e.count),
                "Undo any overclock, update the BIOS and test the memory.",
            ),
            EventKind::BlueScreen => (
                "PERF-STABILITY",
                "Windows crashed",
                band(n, 0.0, 1.0, 3.0),
                format!("{} blue screens in 7 days.", e.count),
                "Update drivers and test the memory. The minidump names the driver.",
            ),
            EventKind::UnexpectedShutdown => (
                "PERF-STABILITY",
                "PC turned off without shutting down",
                band(n, 1.0, 3.0, 8.0),
                format!("{} unexpected shutdowns in 7 days.", e.count),
                "Check power, temperature and recent driver changes.",
            ),
        };
        let Some(severity) = severity.filter(|_| e.count > 0) else { continue };
        // Kinds that share an ID are told apart by the evidence label.
        let mut f = Perf {
            id,
            severity,
            confidence: Confidence::High,
            title,
            reason,
            innocent: "A single update or power cut can cause several of these at once.",
            next,
            subject: top.map(|(n, _)| n),
            evidence: Vec::new(),
        };
        f.evidence.extend(e.top.iter().map(|(n, c)| Evidence {
            label: "program_and_count",
            value: crate::model::Value::Untrusted(UntrustedText::path(&format!("{} x{c}", n.as_str()))),
        }));
        add(f);
    }
}

/// Memory of one process, one point per hour: (hour start, average private bytes).
#[derive(Clone, Debug)]
pub struct GrowthSeries {
    pub name: UntrustedText,
    pub pid: u32,
    pub points: Vec<(i64, u64)>,
}

const LEAK_MIN_POINTS: usize = 6;
const LEAK_MIN_GROWTH: f64 = 200.0 * 1024.0 * 1024.0;

/// Finds processes whose memory grows steadily for hours and never comes back down.
pub fn memory_growth(series: &[GrowthSeries], ram_total: u64, now: &str) -> Vec<Finding> {
    // Programs grow while they load, so the first hour says nothing.
    let mut worst: HashMap<&UntrustedText, (f64, f64, &GrowthSeries)> = HashMap::new();
    for s in series {
        let Some((_, points)) = s.points.split_first().filter(|(_, rest)| rest.len() >= LEAK_MIN_POINTS) else {
            continue;
        };
        let Some((growth, hours)) = steady_growth(points) else { continue };
        let e = worst.entry(&s.name).or_insert((growth, hours, s));
        if growth > e.0 {
            *e = (growth, hours, s);
        }
    }
    let mut found: Vec<_> = worst.into_values().collect();
    found.sort_by(|a, b| b.0.total_cmp(&a.0));
    found
        .into_iter()
        .map(|(growth, hours, s)| {
            let severity = if growth >= 4.0 * GIB && growth >= ram_total as f64 * 0.25 {
                Severity::High
            } else if growth >= GIB {
                Severity::Medium
            } else {
                Severity::Low
            };
            let mut f = emit(
                Perf {
                    id: "PERF-LEAK",
                    severity,
                    confidence: Confidence::Medium,
                    title: "A program's memory keeps growing",
                    reason: format!(
                        "One process grew by {:.1} GB in {hours:.0} hours, about {:.0} MB per hour, without shrinking.",
                        growth / GIB,
                        growth / hours / (1024.0 * 1024.0)
                    ),
                    innocent: "Caches, open tabs and large projects grow too, and stop at some point.",
                    next: "Restart the program. If it grows again at the same pace, look for an update.",
                    subject: Some(&s.name),
                    evidence: Vec::new(),
                },
                now,
            );
            f.pids.push(s.pid);
            f
        })
        .collect()
}

/// Growth in bytes and hours along the best straight line, if the points follow one upwards.
fn steady_growth(points: &[(i64, u64)]) -> Option<(f64, f64)> {
    let n = points.len() as f64;
    let first = points.first()?;
    let xy: Vec<(f64, f64)> = points.iter().map(|(t, b)| ((t - first.0) as f64 / 3600.0, *b as f64)).collect();
    let mean_x = xy.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = xy.iter().map(|p| p.1).sum::<f64>() / n;
    let sxx: f64 = xy.iter().map(|p| (p.0 - mean_x).powi(2)).sum();
    let syy: f64 = xy.iter().map(|p| (p.1 - mean_y).powi(2)).sum();
    let sxy: f64 = xy.iter().map(|p| (p.0 - mean_x) * (p.1 - mean_y)).sum();
    if sxx <= 0.0 || syy <= 0.0 {
        return None;
    }
    let hours = xy.last()?.0;
    let growth = sxy / sxx * hours;
    let fit = sxy * sxy / (sxx * syy);
    let peak = xy.iter().map(|p| p.1).fold(0.0, f64::max);
    let steady = fit >= 0.8 && xy.last()?.1 >= peak * 0.95;
    // Steps up followed by a flat line are a program that has settled.
    let middle = xy.get(xy.len() / 2)?.1;
    let still_growing = xy.last()?.1 - middle >= growth * 0.25;
    (steady && still_growing && growth >= LEAK_MIN_GROWTH && growth >= first.1 as f64 * 0.3).then_some((growth, hours))
}

/// Labels only. A name match here grants no trust and hides nothing.
const WORKLOADS: &[(&str, &[&str])] = &[
    ("Virus scan (Defender)", &["msmpeng", "mpdefendercoreservice", "nissrv", "mpcmdrun"]),
    ("Search indexing", &["searchindexer", "searchprotocolhost", "searchfilterhost"]),
    ("Windows Update", &["tiworker", "trustedinstaller", "mousocoreworker", "usoclient", "wuauclt"]),
    (
        "WSL and virtual machines",
        &["vmmem", "vmmemwsl", "vmmemcmzygote", "vmwp", "wslservice", "wslhost", "wsl", "vmcompute"],
    ),
    ("Docker", &["com.docker.backend", "com.docker.build", "docker desktop", "docker", "dockerd"]),
    ("Browsers", &["chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "msedgewebview2"]),
    (
        "Developer tools",
        &[
            "code",
            "cursor",
            "devenv",
            "idea64",
            "webstorm64",
            "pycharm64",
            "rust-analyzer",
            "node",
            "java",
            "python",
            "cargo",
            "rustc",
            "gopls",
        ],
    ),
    ("AI agents and local models", &["claude", "ollama", "ollama_llama_server", "lm studio", "codex"]),
];

pub fn workloads(procs: &[RawProcess]) -> Vec<Workload> {
    WORKLOADS
        .iter()
        .filter_map(|(label, names)| {
            let mut w = Workload { label, processes: 0, cpu_percent: 0.0, private_bytes: 0, io_per_sec: 0 };
            for p in procs.iter().filter(|p| names.contains(&paths::stem(&p.name).as_str())) {
                w.processes += 1;
                w.cpu_percent += p.cpu_percent;
                // A VM's memory shows up in the working set, not in private bytes.
                w.private_bytes += p.private_bytes.max(if p.name.starts_with("vmmem") { p.working_set } else { 0 });
                w.io_per_sec += p.read_per_sec + p.write_per_sec;
            }
            (w.processes > 0).then_some(w)
        })
        .collect()
}

/// Programs grouped by name: the top ones by CPU, memory and disk use.
pub fn top_apps(procs: &[RawProcess], each: usize) -> Vec<AppUse> {
    let mut map: HashMap<String, AppUse> = HashMap::new();
    for p in procs.iter().filter(|p| p.pid != 0) {
        let a = map.entry(p.name.to_lowercase()).or_insert_with(|| AppUse {
            name: UntrustedText::path(&p.name),
            processes: 0,
            cpu_percent: 0.0,
            private_bytes: 0,
            io_per_sec: 0,
        });
        a.processes += 1;
        a.cpu_percent += p.cpu_percent;
        a.private_bytes += p.private_bytes;
        a.io_per_sec += p.read_per_sec + p.write_per_sec;
    }
    let mut apps: Vec<AppUse> = map.into_values().collect();
    let mut keep: Vec<UntrustedText> = Vec::new();
    let mut take = |apps: &mut Vec<AppUse>, by: fn(&AppUse) -> f64| {
        apps.sort_by(|a, b| by(b).total_cmp(&by(a)).then(a.name.cmp(&b.name)));
        keep.extend(apps.iter().take(each).map(|a| a.name.clone()));
    };
    take(&mut apps, |a| a.cpu_percent);
    take(&mut apps, |a| a.io_per_sec as f64);
    take(&mut apps, |a| a.private_bytes as f64);
    apps.retain(|a| keep.contains(&a.name));
    apps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DiskHealth, DiskLoad, EventCount, Volume};

    fn healthy() -> Performance {
        Performance {
            logical_cpus: 8,
            cpu_percent: Some(10.0),
            cpu_performance_limit_percent: Some(100.0),
            dpc_percent: Some(0.5),
            interrupt_percent: Some(0.5),
            thermal_throttle_reasons: Some(0.0),
            ram_total: 16 << 30,
            ram_available: 8 << 30,
            commit_used: 10 << 30,
            commit_limit: 20 << 30,
            hard_fault_pages_per_sec: Some(10.0),
            volumes: vec![Volume { root: "C:".into(), total: 100 << 30, free: 50 << 30, system: true }],
            power_plan: Some(UntrustedText::path("Balanced")),
            on_ac_power: Some(true),
            uptime_hours: 5,
            ..Default::default()
        }
    }

    fn ids(p: &Performance) -> Vec<String> {
        evaluate(p, Period::Scan, "t").iter().map(|f| f.signals[0].rule.to_owned()).collect()
    }

    #[test]
    fn healthy_pc_is_quiet() {
        assert!(ids(&healthy()).is_empty());
        // Nothing measured must not look like a problem either.
        assert!(ids(&Performance::default()).is_empty());
    }

    fn leak(mb: &[u64]) -> Vec<Finding> {
        let points = mb.iter().enumerate().map(|(i, m)| (i as i64 * 3600, m << 20)).collect();
        memory_growth(&[GrowthSeries { name: UntrustedText::path("a.exe"), pid: 7, points }], 16 << 30, "t")
    }

    #[test]
    fn steady_growth_is_reported() {
        let f = leak(&[50, 300, 420, 530, 660, 770, 880, 1010]);
        assert_eq!((f.len(), f[0].severity, f[0].pids[0]), (1, Severity::Low, 7));
        let f = leak(&[50, 1000, 2100, 2900, 4100, 5000, 6100, 7000]);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn normal_memory_use_is_quiet() {
        for mb in [
            &[50, 900, 910, 905, 912, 900, 908, 903][..],    // stable
            &[50, 300, 900, 1500, 1500, 1500, 1500, 1500],   // loaded, then settled
            &[50, 300, 900, 1500, 300, 900, 1500, 310],      // grows and cleans up
            &[50, 300, 420, 530, 660],                       // too short to say
            &[50, 1000, 1010, 1020, 1030, 1040, 1050, 1060], // steady but small
        ] {
            assert!(leak(mb).is_empty(), "{mb:?}");
        }
    }

    #[test]
    fn hour_findings_say_so() {
        let f = evaluate(&Performance { cpu_percent: Some(97.0), ..healthy() }, Period::Hour, "t");
        assert!(f[0].reason.contains("hour") && f[0].confidence == Confidence::High);
    }

    #[test]
    fn each_problem_is_reported() {
        let name = || UntrustedText::path("x");
        let app = |cpu, gib: u64| AppUse {
            name: name(),
            processes: 1,
            cpu_percent: cpu,
            private_bytes: gib << 30,
            io_per_sec: 0,
        };
        let event = |kind, count| vec![EventCount { kind, count, top: vec![(name(), count)] }];
        let disk = |ms, busy| vec![DiskLoad { name: name(), avg_latency_ms: ms, avg_queue: 1.0, busy_percent: busy }];
        let h = healthy;
        let cases: Vec<(&str, Performance)> = vec![
            ("PERF-CPU", Performance { cpu_percent: Some(97.0), ..h() }),
            ("PERF-CPU-APP", Performance { top_apps: vec![app(50.0, 0)], ..h() }),
            ("PERF-RAM", Performance { ram_available: 1 << 30, ..h() }),
            ("PERF-RAM-APP", Performance { top_apps: vec![app(0.0, 6)], ..h() }),
            ("PERF-COMMIT", Performance { commit_used: 19 << 30, ..h() }),
            ("PERF-PAGING", Performance { ram_available: 4 << 30, hard_fault_pages_per_sec: Some(6000.0), ..h() }),
            ("PERF-DISK", Performance { disks: disk(80.0, 50.0), ..h() }),
            (
                "PERF-DISK-HEALTH",
                Performance {
                    disk_health: vec![DiskHealth { name: name(), health: "warning", media: "ssd", system: None }],
                    ..h()
                },
            ),
            ("PERF-DISK-ERRORS", Performance { events_7d: event(EventKind::DiskError, 2), ..h() }),
            (
                "PERF-SPACE",
                Performance {
                    volumes: vec![Volume { root: "C:".into(), total: 100 << 30, free: 4 << 30, system: true }],
                    ..h()
                },
            ),
            (
                "PERF-HDD-SYSTEM",
                Performance {
                    disk_health: vec![DiskHealth { name: name(), health: "healthy", media: "hdd", system: Some(true) }],
                    ..h()
                },
            ),
            ("PERF-DPC", Performance { dpc_percent: Some(12.0), ..h() }),
            ("PERF-THERMAL", Performance { cpu_performance_limit_percent: Some(60.0), ..h() }),
            ("PERF-THERMAL", Performance { thermal_throttle_reasons: Some(1.0), ..h() }),
            ("PERF-POWER", Performance { power_plan: Some(UntrustedText::path("Power saver")), ..h() }),
            ("PERF-GPU", Performance { gpu_percent: Some(95.0), ..h() }),
            ("PERF-UPTIME", Performance { uptime_hours: 500, ..h() }),
            ("PERF-CRASHES", Performance { events_7d: event(EventKind::AppCrash, 30), ..h() }),
            ("PERF-HANGS", Performance { events_7d: event(EventKind::AppHang, 12), ..h() }),
            ("PERF-STABILITY", Performance { events_7d: event(EventKind::BlueScreen, 1), ..h() }),
            ("PERF-BOOT", Performance { last_boot_ms: Some(130_000), ..h() }),
        ];
        for (want, p) in cases {
            assert_eq!(ids(&p), [want]);
        }
    }

    #[test]
    fn idle_disk_latency_is_ignored() {
        let d = DiskLoad { name: UntrustedText::path("0 C:"), avg_latency_ms: 90.0, avg_queue: 0.0, busy_percent: 1.0 };
        assert!(ids(&Performance { disks: vec![d], ..healthy() }).is_empty());
    }

    #[test]
    fn apps_are_grouped() {
        let p = |name: &str, mb: u64, cpu| RawProcess {
            pid: 5,
            name: name.into(),
            private_bytes: mb << 20,
            cpu_percent: cpu,
            ..Default::default()
        };
        let a = top_apps(&[p("Chrome.exe", 100, 1.0), p("chrome.exe", 50, 2.0), p("a.exe", 10, 0.0)], 1);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].processes, a[0].private_bytes), (2, 150 << 20));
    }
}
