//! `selftest`: runs the real `watch` for some minutes, checks that it does what it promises, and
//! ends by itself.
//!
//! The only programs it starts are `cmd.exe` with a comment as its command. They do nothing.

use crate::watch::{self, Probe};
use anyhow::{Context as _, Result, bail};
use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use winsentinel_collectors::{event_sessions_open, stop, windows_dir};
use winsentinel_core::allow::AllowList;
use winsentinel_core::clock::{format_utc, unix_now};
use winsentinel_core::model::{Coverage, CoverageStatus};
use winsentinel_storage::Reader;

const INTERVAL: u32 = 30;
/// Connections must be judged at least every 5 minutes. The rest is for the next sample.
const NET_LIMIT: i64 = 300 + INTERVAL as i64 + 5;
/// The hourly checks run this long before the end, so that normal samples follow them.
const HOURLY_BEFORE_END: Duration = Duration::from_secs(75);
const PAUSE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    Pass,
    Fail,
    /// Needs administrator rights.
    NotChecked,
}

struct Row {
    name: &'static str,
    verdict: Verdict,
    detail: String,
}

fn row(name: &'static str, ok: bool, detail: String) -> Row {
    Row { name, verdict: if ok { Verdict::Pass } else { Verdict::Fail }, detail }
}

/// The command line of the harmless test program with this number. It is long, to show that nothing
/// is cut off.
pub fn marker(n: u32) -> String {
    format!("rem winsentinel-check-{n} {}end-{n}", "abcdefghi ".repeat(30))
}

/// The number, if this is the whole command line of a test program.
pub fn marked(command: &str) -> Option<u32> {
    let (_, rest) = command.split_once("winsentinel-check-")?;
    let n = rest.split(' ').next()?.parse().ok()?;
    command.trim_end_matches(['"', ' ']).ends_with(&marker(n)).then_some(n)
}

/// Starts test programs until the end is near. Each one lives for some milliseconds.
fn launch(until: Instant, started: &AtomicU32) {
    let Some(windows) = windows_dir() else { return };
    let shell = format!(r"{windows}\System32\cmd.exe");
    // The first ones would run before the first look at the process list.
    let mut stopped = stop::wait(PAUSE);
    while !stopped && Instant::now() < until {
        let n = started.load(Ordering::Relaxed);
        let command = marker(n);
        let mut c = Command::new(&shell);
        c.args(["/d", "/c"]).args(command.split(' ')).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if c.status().is_ok() {
            started.store(n + 1, Ordering::Relaxed);
        }
        stopped = stop::wait(PAUSE);
    }
}

/// Runs the test, prints a line for each check, and fails if one of them failed.
pub fn run(dir: &Path, minutes: u32) -> Result<()> {
    if dir.exists() {
        bail!("{} already exists; the test needs a new folder", dir.display());
    }
    let begin = Instant::now();
    let end = begin + Duration::from_secs(u64::from(minutes) * 60);
    println!("Self-test: this takes {minutes} minutes and ends by itself. You can go on working.");
    println!("It starts a harmless command every 2 seconds and changes nothing outside its folder.\n");

    let started = AtomicU32::new(0);
    let mut probe = Probe { hourly_at: Some(end - HOURLY_BEFORE_END), ..Probe::default() };
    let outcome = std::thread::scope(|s| {
        s.spawn(|| {
            // The last ones must have ended before the last sample.
            launch(end - Duration::from_secs(5), &started);
            let early = stop::wait(end.saturating_duration_since(Instant::now()));
            if !early {
                stop::request();
            }
        });
        let options =
            watch::Options { interval: INTERVAL, allow: AllowList::default(), full_domains: false, service: false };
        let r = watch::run_probed(dir, options, &mut probe);
        // Ends the helper too if `watch` could not start.
        stop::request();
        r
    });
    outcome?;

    let seconds = begin.elapsed().as_secs();
    let rows = judge(dir, &probe, started.load(Ordering::Relaxed), seconds, u64::from(minutes) * 60)?;
    let text = render(&rows, &probe, seconds);
    println!("\n{text}");
    let file = dir.join("selftest.txt");
    std::fs::write(&file, &text).with_context(|| format!("cannot write {}", file.display()))?;
    println!("Saved to {}", file.display());
    let failed = rows.iter().filter(|r| r.verdict == Verdict::Fail).count();
    if failed > 0 {
        bail!("{failed} checks failed");
    }
    Ok(())
}

fn judge(dir: &Path, p: &Probe, started: u32, seconds: u64, planned: u64) -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    rows.push(row("Ran to the end", seconds + 5 >= planned, format!("{seconds} of {planned} seconds")));

    let expected = seconds / u64::from(INTERVAL);
    let longest = p.ticks.iter().copied().fold(0.0, f64::max);
    let enough = p.ticks.len() as u64 + 1 >= expected;
    rows.push(row(
        "A sample every 30 seconds",
        enough && longest <= f64::from(INTERVAL) * 1.5,
        format!("{} samples, about {expected} expected; longest pause {longest:.0} s", p.ticks.len()),
    ));

    let times: Vec<i64> = std::iter::once(p.began).chain(p.net_checks.iter().copied()).chain([p.ended]).collect();
    let pause = times.windows(2).filter_map(|w| Some(w.get(1)? - w.first()?)).max().unwrap_or(i64::MAX);
    rows.push(row(
        "Connections judged at least every 5 minutes",
        !p.net_checks.is_empty() && pause <= NET_LIMIT,
        format!("{} checks, longest pause {pause} s", p.net_checks.len()),
    ));

    let slowest = p.hourly.iter().copied().fold(0.0, f64::max);
    rows.push(row(
        "Hourly checks",
        p.hourly.len() >= 2,
        format!("ran {} times, once early for this test; the slowest took {slowest:.1} s", p.hourly.len()),
    ));

    let name = "Short programs, with their full command line";
    let seen = p.marked.iter().filter(|n| **n < started).count() as u64;
    rows.push(if p.events {
        row(name, started > 0 && seen == u64::from(started), format!("{seen} of {started} seen"))
    } else if p.elevated {
        row(name, false, "Windows did not allow the event session".into())
    } else {
        Row { name, verdict: Verdict::NotChecked, detail: format!("{seen} of {started} seen by chance") }
    });
    rows.push(if p.elevated {
        let lost: Vec<&str> = p.problems.iter().map(String::as_str).collect();
        row(
            "Events stayed on",
            p.events && lost.is_empty(),
            if lost.is_empty() { "no interruption".into() } else { lost.join("; ") },
        )
    } else {
        Row { name: "Events stayed on", verdict: Verdict::NotChecked, detail: "needs administrator rights".into() }
    });
    let left = event_sessions_open(&watch::tag(dir));
    rows.push(row("Event sessions closed afterwards", left == 0, format!("{left} left open")));

    let mut cpu = p.cpu.clone();
    cpu.sort_by(f64::total_cmp);
    let median = cpu.get(cpu.len() / 2).copied().unwrap_or(100.0);
    let average = cpu.iter().sum::<f64>() / cpu.len().max(1) as f64;
    rows.push(row(
        "Own CPU below 1% between hourly checks",
        median < 1.0,
        format!("typically {median:.2}%; {average:.2}% on average with 2 hourly checks in {} minutes", seconds / 60),
    ));
    let mb = p.memory >> 20;
    rows.push(row("Own memory below 100 MB", mb < 100, format!("{mb} MB at most")));

    let now = unix_now();
    let h = Reader::open(dir)?.history(now - i64::try_from(seconds).unwrap_or(3600) - 60, now + 60)?;
    rows.push(row(
        "History is complete and its log unchanged",
        h.log.problems.is_empty() && h.samples as usize == p.ticks.len() && h.gaps.is_empty(),
        format!("{} log entries, {} samples, {} gaps", h.log.entries, h.samples, h.gaps.len()),
    ));
    let known = Reader::open(dir)?.known(p.elevated)?;
    let items = known.map_or(0, |k| k.items.len());
    rows.push(row(
        "Baseline for `diff`",
        items > 0,
        format!("{items} items; {} changes during the test", h.changes.len()),
    ));

    // What only administrators can read, by the names in the coverage list.
    for name in ["Defender exclusions", "security events", "scheduled tasks", "background downloads (BITS)"] {
        let c = p.coverage.iter().find(|c| c.collector == name);
        rows.push(match c {
            Some(c) if p.elevated => row(name, c.status != CoverageStatus::Skipped, c.detail.clone()),
            Some(c) => Row { name, verdict: Verdict::NotChecked, detail: c.detail.clone() },
            None => row(name, false, "was not checked at all".into()),
        });
    }
    Ok(rows)
}

fn render(rows: &[Row], p: &Probe, seconds: u64) -> String {
    let mut o = String::new();
    // Writing to a String cannot fail, so results are ignored on purpose.
    let _ = writeln!(
        o,
        "WinSentinel self-test, {}, {} minutes, {}\n",
        format_utc(unix_now()),
        seconds / 60,
        if p.elevated { "administrator" } else { "standard user" }
    );
    for r in rows {
        let v = match r.verdict {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::NotChecked => "not checked",
        };
        let _ = writeln!(o, "{v:12}{}: {}", r.name, r.detail);
    }
    let gaps: Vec<&Coverage> = p.coverage.iter().filter(|c| c.status != CoverageStatus::Ok).collect();
    let _ = writeln!(o, "\nChecks that were partial or skipped:");
    for c in gaps {
        let status = if c.status == CoverageStatus::Skipped { "skipped" } else { "partial" };
        let _ = writeln!(o, "  {} ({status}): {}", c.collector, c.detail);
    }
    if !p.elevated {
        let _ = writeln!(o, "\nRun it as administrator to check the rest.");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_command_line_counts() {
        let full = format!(r"C:\Windows\System32\cmd.exe /d /c {}", marker(17));
        assert_eq!(marked(&full), Some(17));
        assert_eq!(marked(full.trim_end_matches('7')), None, "cut off");
        assert_eq!(marked("cmd.exe /c rem winsentinel-check-17"), None);
        assert_eq!(marked("cmd.exe"), None);
    }
}
