//! Writes two days of made-up history into a new folder, to try the reports and the window without
//! recording a real PC. The findings come from the real rules, fed with invented programs.
//!
//!     cargo run -p winsentinel-storage --example demo_history -- <new folder>

use std::error::Error;
use std::f64::consts::TAU;
use std::path::PathBuf;
use std::sync::Arc;
use winsentinel_core::allow::AllowList;
use winsentinel_core::clock::{format_utc, unix_now};
use winsentinel_core::history::{Gap, GapReason, HOUR, HourBuilder, SysSample, executables, hour_of};
use winsentinel_core::inventory::{Inventory, Item};
use winsentinel_core::model::{DiskLoad, Performance, Suppressed};
use winsentinel_core::net::{ListenRow, NetRow, Proto, Scope};
use winsentinel_core::paths::SystemPaths;
use winsentinel_core::raw::{Defender, FileFacts, RawPosture, RawProcess, SigState};
use winsentinel_core::rules::performance::Period;
use winsentinel_core::rules::{Context, performance, process, security};
use winsentinel_core::text::UntrustedText;
use winsentinel_storage::{Opened, Store};

const STEP: i64 = 60;
const HOURS: i64 = 48;
const GB: u64 = 1 << 30;

/// Name, path, signer, CPU share, memory in MB.
const PROGRAMS: &[(&str, &str, Option<&str>, f64, u64)] = &[
    ("browser.exe", r"C:\Program Files\Example Browser\browser.exe", Some("Example Browser Ltd"), 6.0, 2900),
    ("editor.exe", r"C:\Users\me\AppData\Local\Programs\Editor\editor.exe", Some("Example Tools Ltd"), 4.0, 1400),
    ("node.exe", r"C:\Program Files\nodejs\node.exe", Some("OpenJS Foundation"), 3.0, 620),
    ("chat.exe", r"C:\Program Files\Example Chat\chat.exe", Some("Example Chat Inc."), 1.5, 480),
    ("backup.exe", r"C:\Program Files\Example Backup\backup.exe", Some("Example Backup GmbH"), 1.0, 210),
    ("updater.exe", r"C:\Users\me\AppData\Roaming\Toolbar\updater.exe", None, 0.6, 45),
    ("dllhost.exe", r"C:\Users\me\AppData\Roaming\Helper\dllhost.exe", None, 31.0, 380),
];

fn programs(busy: f64, helper: bool) -> Vec<RawProcess> {
    let list = PROGRAMS.iter().zip(1u32..).filter(|(p, _)| helper || p.0 != "dllhost.exe");
    list.map(|(&(name, path, signer, cpu, mb), i)| RawProcess {
        pid: 1000 + i * 4,
        ppid: 900,
        created: i64::from(i),
        name: name.into(),
        path: Some(path.into()),
        cmdline: Some(format!("\"{path}\"")),
        file: Some(Arc::new(FileFacts {
            sha256: Some(format!("{i:064x}")),
            sig: if signer.is_some() { SigState::Valid } else { SigState::Unsigned },
            signer: signer.map(Into::into),
            ..Default::default()
        })),
        cpu_percent: cpu * busy,
        private_bytes: mb << 20,
        read_per_sec: mb << 8,
        ..Default::default()
    })
    .collect()
}

/// Calm at night, busy during the day, and a little restless all the time.
fn load(at: i64) -> f64 {
    let day = (at % 86_400) as f64 / 86_400.0;
    let small = (at / STEP) as f64;
    0.9 - 0.6 * (day * TAU).cos() + 0.2 * (small * 0.037).sin() * (small * 0.011).cos() + 0.1 * (small * 1.7).sin()
}

fn item(kind: &'static str, place: &str, name: &str, value: &str, signer: Option<&str>) -> Item {
    Item {
        key: format!("{kind}-{name}"),
        kind,
        place: UntrustedText::path(place),
        name: UntrustedText::path(name),
        value: UntrustedText::new(value),
        sha256: None,
        signature: if signer.is_some() { "valid" } else { "unsigned" }.into(),
        signer: signer.map(UntrustedText::path),
        enabled: Some(true),
    }
}

/// What starts by itself, before and after a program was added.
fn setup(after: bool) -> Inventory {
    let run = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let mut items = vec![
        item(
            "run_key",
            run,
            "Example Chat",
            r"C:\Program Files\Example Chat\chat.exe --hidden",
            Some("Example Chat Inc."),
        ),
        item("app", "desktop", "Example Editor", if after { "3.2.0" } else { "3.1.4" }, Some("Example Tools Ltd")),
        item("setting", "Defender", "Real-time protection", "on", None),
    ];
    if after {
        items.push(item("run_key", run, "Helper", r"C:\Users\me\AppData\Roaming\Helper\dllhost.exe", None));
    }
    Inventory { items, ..Default::default() }
}

fn row(program: usize, to: &str, port: u16, contacts: u32, sent: u64) -> Option<NetRow> {
    Some(NetRow {
        program: UntrustedText::path(PROGRAMS.get(program)?.1),
        destination: UntrustedText::path(to),
        protocol: Proto::Tcp,
        port,
        scope: Scope::Internet,
        contacts,
        open_max: contacts.min(6),
        sent_bytes: Some(sent),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(std::env::args_os().nth(1).ok_or("name a new folder for the history")?);
    std::fs::create_dir(&dir)?;
    let end = unix_now();
    let first = hour_of(end) - HOURS * HOUR;
    let Opened { mut store, .. } = Store::open(&dir, first)?;
    store.set_events()?;
    let (sys, allow) = (SystemPaths::default(), AllowList::default());

    // The invented helper arrives on the second day.
    let arrival = first + 38 * HOUR;
    // The PC sleeps for a few hours in between.
    let asleep = (first + 27 * HOUR, first + 33 * HOUR);
    for start in (first..end).step_by(HOUR as usize) {
        let mut hour = HourBuilder::new(start);
        for at in (start..(start + HOUR).min(end)).step_by(STEP as usize).filter(|t| !(asleep.0..asleep.1).contains(t))
        {
            let (busy, helper) = (load(at), at >= arrival);
            let procs = programs(busy, helper);
            let cpu = (4.0 + procs.iter().map(|p| p.cpu_percent).sum::<f64>()).min(100.0);
            let perf = Performance {
                logical_cpus: 16,
                cpu_percent: Some(cpu),
                cpu_performance_limit_percent: Some(100.0),
                ram_total: 16 * GB,
                ram_available: ((8.5 - 3.0 * busy) * GB as f64) as u64,
                commit_used: 14 * GB,
                commit_limit: 24 * GB,
                hard_fault_pages_per_sec: Some(40.0 * busy),
                gpu_percent: Some(8.0 * busy),
                disks: vec![DiskLoad {
                    name: UntrustedText::path("0 C:"),
                    avg_latency_ms: 0.6 + busy,
                    avg_queue: 0.1,
                    busy_percent: 9.0 * busy,
                }],
                ..Default::default()
            };
            let mut s = SysSample::new(at, STEP as f64, &perf, &procs, (6.0 * busy) as usize, 0);
            (s.self_cpu, s.self_private) = (0.2, 24 << 20);
            store.add_sample(&s)?;
            hour.add(&s, &perf, &procs);
        }
        if hour.is_empty() {
            continue;
        }
        store.add_hour(&hour.finish())?;
        let net = [
            row(0, "(web browsing)", 443, 210, 9 << 20),
            row(1, "example.com", 443, 14, 2 << 20),
            row(2, "registry.example.org", 443, 32, 700 << 10),
            row(4, "backup.example.net", 443, 6, 160 << 20),
            row(6, "203.0.113.45", 4444, 60, 90 << 10).filter(|_| start >= arrival),
        ];
        let port = PROGRAMS.get(2).map(|p| ListenRow {
            program: UntrustedText::path(p.1),
            protocol: Proto::Tcp,
            port: 3000,
            scope: Scope::Unspecified,
        });
        let now = (start + HOUR).min(end);
        store.add_network(
            now,
            start,
            &net.into_iter().flatten().collect::<Vec<_>>(),
            &port.into_iter().collect::<Vec<_>>(),
        )?;

        let known = store.known(false)?;
        let inventory = setup(start >= arrival);
        store.save_inventory(now, false, &known, &inventory, &known.compare(&inventory))?;

        let (time, procs) = (format_utc(now), programs(1.0, start >= arrival));
        store.add_executables(now, &executables(&procs))?;
        let ctx = Context { sys: &sys, allow: &allow, now: &time };
        let mut found = process::evaluate(&procs, &ctx, &mut Suppressed::default());
        let defender = Defender { running: true, real_time: true, tamper: Some(false), ..Default::default() };
        let posture = RawPosture { defender: Some(defender), smb1: Some(true), ..Default::default() };
        found.extend(security::evaluate(&posture, &ctx));
        found.extend(performance::evaluate(
            &hour.as_performance(&Performance::default(), &hour.finish()),
            Period::Hour,
            &time,
        ));
        for f in &found {
            store.add_finding(now, f)?;
        }
    }
    store.add_gap(asleep.1, &Gap { from: asleep.0, to: asleep.1, reason: GapReason::Suspended })?;
    println!("Made-up history written to {}", dir.display());
    println!("See it with: winsentinel report --last 7d --data \"{}\"", dir.display());
    Ok(())
}
