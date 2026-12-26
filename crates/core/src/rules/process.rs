//! Process rules.

use super::{Context, command_signals, effective_stem, identity_signals, replaceable};
use crate::clock;
use crate::cmdline;
use crate::model::{Category, Evidence, Finding, ProcessRecord, Suppressed};
use crate::paths;
use crate::raw::{Integrity, RawProcess, SigState, Starter};
use crate::score::{self, Signal, Subject};
use crate::text::{UntrustedText, is_deceptive};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const SYS: &[&str] = &["system32"];
const SYS_BOTH: &[&str] = &["system32", "syswow64"];

/// System programs and the folders, relative to the Windows folder, where they belong.
const SYSTEM_HOMES: &[(&str, &[&str])] = &[
    ("svchost", SYS_BOTH),
    ("lsass", SYS),
    ("lsaiso", SYS),
    ("csrss", SYS),
    ("smss", SYS),
    ("wininit", SYS),
    ("winlogon", SYS),
    ("services", SYS),
    ("spoolsv", SYS),
    ("taskhostw", SYS),
    ("sihost", SYS),
    ("ctfmon", SYS_BOTH),
    ("fontdrvhost", SYS_BOTH),
    ("dwm", SYS),
    ("conhost", SYS),
    ("dllhost", SYS_BOTH),
    ("runtimebroker", SYS),
    ("dashost", SYS),
    ("userinit", SYS_BOTH),
    ("rundll32", SYS_BOTH),
    ("regsvr32", SYS_BOTH),
    ("mshta", SYS_BOTH),
    ("cmd", SYS_BOTH),
    ("explorer", &["", "syswow64"]),
    ("powershell", &["system32\\windowspowershell\\v1.0", "syswow64\\windowspowershell\\v1.0"]),
];

const DOCUMENT_APPS: &[&str] = &[
    "winword",
    "excel",
    "powerpnt",
    "outlook",
    "msaccess",
    "mspub",
    "onenote",
    "visio",
    "eqnedt32",
    "acrord32",
    "acrobat",
    "foxitpdfreader",
    "wordpad",
];
pub(crate) const BROWSERS: &[&str] = &["chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "iexplore"];
const DOCUMENT_EXTENSIONS: &[&str] =
    &[".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip", ".mp4"];

fn system_home(stem: &str) -> Option<&'static [&'static str]> {
    SYSTEM_HOMES.iter().find(|(n, _)| *n == stem).map(|(_, d)| *d)
}

fn in_home(path: &str, homes: &[&str], windows: &str) -> bool {
    let dir = path.rsplit_once('\\').map_or("", |(d, _)| d);
    homes.iter().any(|h| if h.is_empty() { dir == windows } else { dir == format!("{windows}\\{h}") })
}

/// Edit distance of exactly one: insert, delete, replace, or swap of neighbours.
fn one_edit_apart(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (s, l) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    if a == b || l.len() - s.len() > 1 {
        return false;
    }
    let i = s.iter().zip(l.iter()).take_while(|(x, y)| x == y).count();
    if s.len() != l.len() {
        return s[i..] == l[i + 1..];
    }
    let swapped = i + 1 < s.len() && s[i] == l[i + 1] && s[i + 1] == l[i] && s[i + 2..] == l[i + 2..];
    s[i + 1..] == l[i + 1..] || swapped
}

/// Maps characters that look the same in common fonts onto one letter, so `dlIhost` (capital I)
/// and `svch0st` compare equal to the real names.
fn skeleton(name: &str) -> String {
    let folded: String = name
        .chars()
        .map(|c| match c {
            'I' | '1' | '|' | '\u{406}' | '\u{4C0}' => 'l',
            '0' | '\u{43E}' | '\u{41E}' => 'o',
            '\u{430}' | '\u{410}' => 'a',
            '\u{435}' | '\u{415}' => 'e',
            '\u{440}' | '\u{420}' => 'p',
            '\u{441}' | '\u{421}' => 'c',
            '\u{445}' | '\u{425}' => 'x',
            '\u{455}' | '\u{405}' => 's',
            '\u{456}' => 'i',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    folded.replace("rn", "m").replace("vv", "w")
}

/// Whether a file name is built to pass for a Windows system program.
pub(crate) fn imitates_system_name(name: &str) -> bool {
    let shape = skeleton(name);
    let shape = shape.strip_suffix(".exe").unwrap_or(&shape);
    system_home(&paths::stem(name)).is_none() && SYSTEM_HOMES.iter().any(|(sys, _)| shape == skeleton(sys))
}

/// Windows reuses PIDs, so one PID can stand for several processes of the last sample.
type ByPid<'a> = HashMap<u32, Vec<&'a RawProcess>>;

fn by_pid<'a>(procs: impl IntoIterator<Item = &'a RawProcess>) -> ByPid<'a> {
    let mut map: ByPid<'a> = HashMap::new();
    for p in procs {
        map.entry(p.pid).or_default().push(p);
    }
    map
}

/// Who had this PID when `p` started: the youngest one that isn't younger than `p`.
fn at_start<'a>(pid: u32, p: &RawProcess, by_pid: &ByPid<'a>) -> Option<&'a RawProcess> {
    let had = by_pid.get(&pid)?.iter().copied();
    had.filter(|c| pid != 0 && pid != p.pid && c.created != 0 && c.created <= p.created).max_by_key(|c| c.created)
}

fn parent<'a>(p: &RawProcess, by_pid: &ByPid<'a>) -> Option<&'a RawProcess> {
    at_start(p.ppid, p, by_pid)
}

/// The kernel knows who really started a process; the parent ID is only what the creator claimed.
/// 0 and 4 are the kernel itself.
fn other_creator(p: &RawProcess) -> Option<u32> {
    p.creator.filter(|c| *c != p.ppid && *c != p.pid && *c > 4)
}

/// Finds the real starters of processes that claim another parent. `seen` must hold everything
/// that ran since the sample before the last one: a starter often ends right away.
pub fn starters<'a>(
    procs: impl IntoIterator<Item = &'a RawProcess>,
    seen: impl IntoIterator<Item = &'a RawProcess>,
) -> HashMap<(u32, i64), Arc<Starter>> {
    let mut new = procs.into_iter().filter(|p| p.starter.is_none() && other_creator(p).is_some()).peekable();
    if new.peek().is_none() {
        return HashMap::new();
    }
    let map = by_pid(seen);
    new.filter_map(|p| {
        let c = at_start(other_creator(p)?, p, &map)?;
        let program = |x: &RawProcess| x.path.as_deref().map(paths::normalize);
        let same_program = program(c).is_some() && parent(p, &map).and_then(program) == program(c);
        let starter = Starter { name: c.name.clone(), path: c.path.clone(), file: c.file.clone(), same_program };
        Some(((p.pid, p.created), Arc::new(starter)))
    })
    .collect()
}

/// Browsers start helper apps through `cmd /d /c host.bat chrome-extension://... < \\.\pipe\...`.
fn is_native_messaging(cmd: Option<&str>) -> bool {
    cmd.is_some_and(|c| {
        let c = c.to_lowercase();
        c.contains(r"\\.\pipe\") && c.contains("nativemessaging")
    })
}

fn name_signals(p: &RawProcess, stem: &str, verified: bool, out: &mut Vec<Signal>) {
    if system_home(stem).is_none() {
        let twin = imitates_system_name(&p.name);
        let near = SYSTEM_HOMES.iter().any(|(sys, _)| sys.len() >= 5 && one_edit_apart(stem, sys));
        if twin {
            out.push(
                Signal::new(
                    "PROC-MASQ-NAME",
                    75,
                    "Its name uses look-alike letters to pass for a Windows system program.",
                )
                .mitre("T1036.005"),
            );
        } else if near && !verified {
            out.push(
                Signal::new("PROC-MASQ-NAME", 50, "Its name differs from a Windows system program by one character.")
                    .mitre("T1036.005"),
            );
        }
    }
    let lower = p.name.to_lowercase();
    let base = lower.strip_suffix(".exe").or_else(|| lower.strip_suffix(".scr"));
    if p.name.chars().any(is_deceptive) {
        out.push(
            Signal::new("PROC-MASQ-TEXT", 80, "Its name contains invisible or text-reversing characters.")
                .mitre("T1036.002"),
        );
    } else if base.is_some_and(|b| DOCUMENT_EXTENSIONS.iter().any(|e| b.trim_end().ends_with(e))) {
        out.push(
            Signal::new("PROC-MASQ-TEXT", 70, "Its name has two extensions, so it looks like a document.")
                .mitre("T1036.007"),
        );
    }
}

fn parent_signals(p: &RawProcess, stem: &str, effective: &str, par: &RawProcess, out: &mut Vec<Signal>) {
    let pname = paths::stem(&par.name);
    if stem == "svchost" && pname != "services" {
        out.push(Signal::new("PROC-PARENT-SYS", 65, "svchost should only be started by services.exe.").mitre("T1036"));
    }
    if !cmdline::is_shell_or_script_host(effective) {
        return;
    }
    let s = if DOCUMENT_APPS.contains(&pname.as_str()) {
        Signal::new("PROC-PARENT-DOC", 70, "An Office or PDF program started a command shell or script host.")
            .mitre("T1204.002")
    } else if BROWSERS.contains(&pname.as_str()) && !is_native_messaging(p.cmdline.as_deref()) {
        Signal::new("PROC-PARENT-DOC", 40, "A web browser started a command shell or script host.").mitre("T1204.001")
    } else if pname == "wmiprvse" {
        Signal::new("PROC-PARENT-DOC", 45, "The WMI service started a command shell, which hides who asked for it.")
            .mitre("T1047")
    } else {
        return;
    };
    out.push(s);
}

fn spoof_signal(p: &RawProcess, ctx: &Context<'_>) -> Option<Signal> {
    let creator = other_creator(p)?;
    let Some(c) = p.starter.as_deref() else {
        let s = Signal::new(
            "PROC-PARENT-FAKE",
            30,
            "It was started by another process than its parent, and no trace of that process was found.",
        );
        let who = format!("process {creator}, not the claimed parent {}", p.ppid);
        return Some(s.mitre("T1134.004").with(Evidence::fact("really_started_by", who)));
    };
    // One copy of a program puts another copy in its place, as Git's shell does.
    if c.same_program {
        return None;
    }
    // Windows does this itself: for "Run as administrator", crash reports and some services.
    let stem = effective_stem(&c.name, c.file.as_deref());
    let system = c.path.as_deref().is_some_and(|x| in_home(&paths::normalize(x), SYS, &ctx.sys.windows));
    if system && !cmdline::LOLBINS.contains(&stem.as_str()) {
        return None;
    }
    let s = Signal::new("PROC-PARENT-FAKE", 50, "The parent it claims is not the program that really started it.");
    Some(s.mitre("T1134.004").with(Evidence::path("really_started_by", c.path.as_deref().unwrap_or(&c.name))))
}

fn signals(p: &RawProcess, by_pid: &ByPid<'_>, ctx: &Context<'_>, suppressed: &mut Suppressed) -> Vec<Signal> {
    let mut out = Vec::new();
    let stem = paths::stem(&p.name);
    let file = p.file.as_deref();
    let effective = effective_stem(&p.name, file);
    let sig = file.map_or(SigState::NotChecked, |f| f.sig);
    let verified = sig == SigState::Valid;

    if let Some(path) = p.path.as_deref().map(paths::normalize) {
        let (identity, silenced) = identity_signals(&path, file, ctx);
        suppressed.allowlisted_signals += silenced;
        out.extend(identity);
        if system_home(&stem).is_some_and(|homes| !in_home(&path, homes, &ctx.sys.windows)) {
            out.push(
                Signal::new(
                    "PROC-MASQ-PATH",
                    75,
                    "It uses the name of a Windows system program but is not in that program's folder.",
                )
                .mitre("T1036.005"),
            );
        }
        if path.split('\\').any(|part| part.len() > 1 && part.ends_with([' ', '.'])) {
            out.push(
                Signal::new(
                    "PROC-MASQ-TEXT",
                    70,
                    "A folder name in its path ends with a space or dot, a trick to imitate a trusted folder.",
                )
                .mitre("T1036.005"),
            );
        }
        let writable = replaceable(&path, file, ctx);
        if writable && p.denied {
            out.push(
                Signal::new("PROC-PRIV-PATH", 30, "It runs from a folder that normal programs can change, but Windows would not show its account, so it has more rights than this scan.")
                    .mitre("T1574.010"),
            );
        } else if writable && p.integrity.is_some_and(|i| i >= Integrity::High) {
            let weight = if verified { 25 } else { 45 };
            out.push(
                Signal::new(
                    "PROC-PRIV-PATH",
                    weight,
                    "It runs with administrator or system rights from a folder that normal programs can change.",
                )
                .mitre("T1574.010"),
            );
        }
    }
    name_signals(p, &stem, verified, &mut out);
    if effective != stem {
        out.push(
            Signal::new(
                "PROC-RENAMED",
                60,
                "Its version data says it is a Windows command tool, but it runs under another name.",
            )
            .mitre("T1036.003")
            .with(Evidence::text("original_name", &effective)),
        );
    }
    let original = file
        .and_then(|f| f.original_filename.as_deref())
        .map(|o| paths::stem(o.to_lowercase().trim_end_matches(".mui")));
    if matches!(sig, SigState::Unsigned | SigState::Untrusted) && original.is_some_and(|o| system_home(&o).is_some()) {
        out.push(
            Signal::new(
                "PROC-FAKE-SYS",
                75,
                "Its version data claims to be a Windows system program, but Microsoft did not sign it.",
            )
            .mitre("T1036.005"),
        );
    }
    if !verified && file.is_some_and(|f| f.beside_winring0) {
        out.push(
            Signal::new(
                "PROC-MINER-KIT",
                35,
                "The WinRing0 driver is in the same folder. Miners bundle it to speed up the CPU.",
            )
            .mitre("T1496"),
        );
    }
    if let Some(par) = parent(p, by_pid) {
        parent_signals(p, &stem, &effective, par, &mut out);
    }
    out.extend(spoof_signal(p, ctx));
    if let Some(cmd) = &p.cmdline {
        out.extend(command_signals(&effective, cmd, ctx));
    }
    if p.on_disk == Some(false) {
        out.push(
            Signal::new("PROC-NOIMAGE", 25, "Its program file no longer exists at the recorded path.")
                .mitre("T1070.004"),
        );
    }
    if p.cpu_percent >= 25.0 && matches!(sig, SigState::Unsigned | SigState::Untrusted) {
        out.push(
            Signal::new("PROC-CPU", 15, "It used a quarter or more of the whole CPU during the scan.")
                .mitre("T1496")
                .with(Evidence::fact("cpu_percent", format!("{:.0}", p.cpu_percent))),
        );
    }
    out
}

fn context_evidence(first: &RawProcess, members: &[&RawProcess], by_pid: &ByPid<'_>) -> Vec<Evidence> {
    let mut ev = Vec::new();
    if let Some(c) = &first.cmdline {
        ev.push(Evidence::text("command_line", c));
    }
    if let Some(par) = parent(first, by_pid) {
        ev.push(Evidence::path("parent", &par.name));
    }
    if let Some(f) = first.file.as_deref() {
        ev.push(Evidence::fact("signature", f.sig.label()));
        if let Some(s) = &f.signer {
            ev.push(Evidence::path("signer", s));
        }
        if let Some(h) = &f.sha256 {
            ev.push(Evidence::fact("sha256", h.clone()));
        }
    }
    if members.iter().any(|p| p.pid == std::process::id()) {
        ev.push(Evidence::fact("note", "This is WinSentinel itself."));
    }
    ev
}

pub fn evaluate(procs: &[RawProcess], ctx: &Context<'_>, suppressed: &mut Suppressed) -> Vec<Finding> {
    let by_pid = by_pid(procs);
    // Ten copies of one program with the same signals are one finding.
    let mut groups: BTreeMap<String, (Vec<&RawProcess>, Vec<Signal>)> = BTreeMap::new();
    for p in procs {
        let sig = signals(p, &by_pid, ctx, suppressed);
        if sig.is_empty() {
            continue;
        }
        let image = p.path.as_deref().map_or_else(|| p.name.to_lowercase(), paths::normalize);
        let mut rules: Vec<&str> = sig.iter().map(|s| s.rule).filter(|r| *r != "PROC-CPU").collect();
        rules.sort_unstable();
        let mut key = format!("{image}|{}", rules.join(","));
        // Two different encoded commands are two findings.
        for e in sig.iter().flat_map(|s| &s.evidence).filter(|e| e.label == "decoded_command") {
            key.push_str(&format!("|{:?}", e.value));
        }
        let entry = groups.entry(key).or_insert_with(|| (Vec::new(), sig.clone()));
        entry.0.push(p);
        if score::combine(&sig) > score::combine(&entry.1) {
            entry.1 = sig;
        }
    }
    let mut out = Vec::new();
    for (key, (members, sig)) in groups {
        let Some(first) = members.first() else { continue };
        suppressed.trace(Category::Process, first.path.as_deref(), first.file.as_deref(), &sig, ctx);
        let subject = Subject {
            category: Category::Process,
            key: &key,
            shown: UntrustedText::path(first.path.as_deref().unwrap_or(&first.name)),
            pids: members.iter().map(|p| p.pid).collect(),
        };
        match score::finding(subject, sig, context_evidence(first, &members, &by_pid), ctx.now) {
            Some(f) => out.push(f),
            None => suppressed.weak_signal_subjects += 1,
        }
    }
    out
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn records(procs: &[RawProcess]) -> Vec<ProcessRecord> {
    let by_pid = by_pid(procs);
    procs
        .iter()
        .map(|p| {
            let f = p.file.as_deref();
            ProcessRecord {
                pid: p.pid,
                ppid: p.ppid,
                parent: parent(p, &by_pid).map(|x| UntrustedText::path(&x.name)),
                started_utc: (p.created > 0).then(|| clock::format_utc(clock::filetime_to_unix(p.created))),
                name: UntrustedText::path(&p.name),
                path: p.path.as_deref().map(UntrustedText::path),
                command_line: p.cmdline.as_deref().map(UntrustedText::new),
                user: p.user.as_deref().map(UntrustedText::path),
                integrity: p.integrity.map(Integrity::label),
                sha256: f.and_then(|f| f.sha256.clone()),
                signature: f.map_or(SigState::NotChecked, |f| f.sig).label(),
                signer: f.and_then(|f| f.signer.as_deref()).map(UntrustedText::path),
                microsoft_root: f.is_some_and(|f| f.microsoft_root),
                cpu_percent: round1(p.cpu_percent),
                working_set: p.working_set,
                private_bytes: p.private_bytes,
                read_per_sec: p.read_per_sec,
                write_per_sec: p.write_per_sec,
                hard_faults_per_sec: round1(p.hard_faults_per_sec),
                handles: p.handles,
                threads: p.threads,
            }
        })
        .collect()
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
