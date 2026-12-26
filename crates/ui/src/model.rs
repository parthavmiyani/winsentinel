//! What the pages show, made from the history and from the files that `scan` and `diff` write.
//!
//! These files could have been edited, and names in them come from other programs. So every text is
//! cleaned again, and anything unexpected is left out instead of failing.

use crate::grid::{Cell, Grid, Row, Trust, col, num};
use crate::widgets::{Tone, bytes};
use anyhow::{Context as _, Result, bail};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use winsentinel_core::history::{History, Point, StoredFinding};
use winsentinel_core::inventory::{Change, What, kind_label};
use winsentinel_core::text::UntrustedText;
use winsentinel_storage::Reader;

/// How serious a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    /// Unknown words count as low, so that an edited file can't break the page.
    fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// The three groups of findings in the window. They join the categories of the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Area {
    Security,
    Speed,
    Programs,
}

impl Area {
    fn parse(category: &str) -> Self {
        match category {
            "performance" => Self::Speed,
            "bloat" => Self::Programs,
            _ => Self::Security,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Security => "Security",
            Self::Speed => "Speed",
            Self::Programs => "Programs",
        }
    }
}

/// A finding, from the history or from a report.
#[derive(Clone)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub score: u64,
    pub area: Area,
    /// About a setting, or an event that Windows recorded.
    pub setting: bool,
    pub title: String,
    pub subject: String,
    pub reason: String,
    pub innocent: String,
    pub next_step: String,
    pub mitre: Vec<String>,
    pub evidence: Vec<(String, String)>,
    /// First and last time, if it comes from the history.
    pub seen: Option<(String, String)>,
    pub new: bool,
}

impl Finding {
    /// For pasting somewhere else.
    pub fn as_text(&self) -> String {
        let mut o = format!("{}: {}\n", self.severity.name(), self.title);
        for (label, v) in [
            ("About", &self.subject),
            ("Why", &self.reason),
            ("Harmless if", &self.innocent),
            ("Next step", &self.next_step),
        ] {
            if !v.is_empty() {
                o += &format!("{label}: {v}\n");
            }
        }
        for (l, v) in &self.evidence {
            o += &format!("{l}: {v}\n");
        }
        o
    }
}

fn own(t: &UntrustedText) -> String {
    t.as_str().to_owned()
}

fn maybe(t: &Option<UntrustedText>) -> String {
    t.as_ref().map(own).unwrap_or_default()
}

fn stored(f: &StoredFinding) -> Finding {
    Finding {
        id: f.id.clone(),
        severity: Severity::parse(f.severity),
        score: f.score.into(),
        area: Area::parse(&f.category),
        setting: f.category == "security",
        title: own(&f.title),
        subject: maybe(&f.subject),
        reason: own(&f.reason),
        innocent: maybe(&f.innocent),
        next_step: maybe(&f.next_step),
        mitre: f.mitre.iter().map(own).collect(),
        evidence: f.evidence.iter().map(|(a, b)| (own(a), own(b))).collect(),
        seen: Some((f.first_seen.clone(), f.last_seen.clone())),
        new: f.new,
    }
}

/// The history of one period.
pub struct Data {
    pub history: History,
    pub points: Vec<Point>,
    pub step: i64,
    /// When the recording began, if that was in this period.
    pub began: Option<String>,
    /// What the charts show, in local seconds.
    pub from: i64,
    pub to: i64,
    pub findings: Vec<Finding>,
    pub apps: Grid,
    pub programs: Grid,
    pub destinations: Grid,
    pub ports: Grid,
    pub changes: Grid,
    pub new_programs: Grid,
    /// Full days of history, until there are 7.
    pub learning: Option<i64>,
    pub dir: PathBuf,
}

/// Points on a chart. More would not be visible.
const POINTS: i64 = 480;
const LEARNING_DAYS: i64 = 7;

fn pair(l: &str, v: impl Into<String>) -> (String, String) {
    (l.to_owned(), v.into())
}

/// The file name for a column. The full path is in the details.
fn short(path: &str) -> String {
    path.rsplit('\\').next().filter(|n| !n.is_empty()).unwrap_or(path).to_owned()
}

fn percent(v: f64) -> String {
    if v < 0.05 {
        "0%".into()
    } else if v < 10.0 {
        format!("{v:.1}%")
    } else {
        format!("{v:.0}%")
    }
}

fn sent(b: Option<u64>) -> Cell {
    b.map_or(Cell::num("–", -1.0), |b| Cell::num(bytes(b), b as f64))
}

fn what_tone(w: What) -> Tone {
    match w {
        What::Replaced => Tone::Bad,
        What::Added | What::Changed => Tone::Warn,
        What::Removed | What::Updated => Tone::Plain,
    }
}

fn change_row(at: Option<&str>, c: &Change) -> Row {
    let signed = match (c.signature.as_str(), &c.signer) {
        ("", _) => String::new(),
        ("valid", Some(s)) => format!("signed by {}", s.as_str()),
        (s, _) => sentence(s),
    };
    let mut cells = vec![
        Cell::new(sentence(c.what.label())).tone(what_tone(c.what)),
        Cell::new(own(&c.name)),
        Cell::new(sentence(kind_label(c.kind))),
        Cell::new(signed.clone()),
    ];
    let mut details = vec![pair("Name", own(&c.name)), pair("Kind", sentence(kind_label(c.kind)))];
    let more =
        [("Place", own(&c.place)), ("Before", maybe(&c.before)), ("After", maybe(&c.after)), ("Signature", signed)];
    details.extend(more.into_iter().filter(|m| !m.1.is_empty()).map(|(l, v)| pair(l, v)));
    if let Some(at) = at {
        cells.insert(0, Cell::new(at));
        details.insert(0, pair("Seen", at));
    }
    Row::new(cells, details)
}

/// Reads everything about the last `span` seconds from the history in `dir`.
pub fn load(dir: &Path, span: i64) -> Result<Data> {
    let r = Reader::open(dir)?;
    let to = winsentinel_core::clock::unix_now();
    let from = to - span;
    let history = r.history(from, to)?;
    // A young history would be squeezed into the corner of a chart, so the charts begin with it.
    let began = r.begins()?.filter(|b| *b > from);
    let start = began.map_or(from, |b| (b - (to - b) / 50).min(to - 600).max(from));
    let (step, points) = r.points(start, to, POINTS)?;
    let local = |s: &str| crate::chart::parse_local(s).unwrap_or(0);
    let since = r.known(true)?.and_then(|k| k.kinds.values().map(|k| k.0).min());

    let apps = history
        .apps
        .iter()
        .map(|a| {
            Row::new(
                vec![
                    Cell::new(own(&a.name)),
                    Cell::num(percent(a.cpu_avg), a.cpu_avg),
                    Cell::num(percent(a.cpu_max), a.cpu_max),
                    Cell::num(bytes(a.private_avg), a.private_avg as f64),
                    Cell::num(format!("{}/s", bytes(a.io_per_sec_avg)), a.io_per_sec_avg as f64),
                    Cell::num(a.processes_max.to_string(), a.processes_max.into()),
                ],
                vec![
                    pair("Name", own(&a.name)),
                    pair("CPU on average", percent(a.cpu_avg)),
                    pair("Highest CPU", percent(a.cpu_max)),
                    pair("Memory on average", bytes(a.private_avg)),
                    pair("Highest memory", bytes(a.private_max)),
                    pair("Reads and writes", format!("{} per second", bytes(a.io_per_sec_avg))),
                    pair("Processes at the same time", a.processes_max.to_string()),
                ],
            )
        })
        .collect();
    let programs = history
        .net
        .iter()
        .map(|n| {
            let path = own(&n.program);
            Row::new(
                vec![
                    Cell::new(short(&path)),
                    Cell::num(n.contacts.to_string(), n.contacts as f64),
                    sent(n.sent_bytes),
                    Cell::num(n.destinations.to_string(), n.destinations as f64),
                    Cell::new(n.top.iter().map(|t| t.as_str()).collect::<Vec<_>>().join(", ")),
                ],
                vec![
                    pair("Program", path),
                    pair("Contacts", n.contacts.to_string()),
                    pair("Sent", sent(n.sent_bytes).text),
                    pair("Busiest destinations", n.top.iter().map(|t| t.as_str()).collect::<Vec<_>>().join("\n")),
                ],
            )
        })
        .collect();
    let destinations = r
        .contacts(from, to)?
        .iter()
        .map(|c| {
            let (path, dest) = (own(&c.program), own(&c.destination));
            Row::new(
                vec![
                    Cell::new(dest.clone()),
                    Cell::num(format!("{} {}", c.port, c.protocol.as_str()), c.port as f64),
                    Cell::new(short(&path)),
                    Cell::num(c.contacts.to_string(), c.contacts as f64),
                    sent(c.sent_bytes),
                ],
                vec![
                    pair("Destination", dest),
                    pair("Port", format!("{} {}", c.protocol.as_str(), c.port)),
                    pair("Program", path),
                    pair("Contacts", c.contacts.to_string()),
                    pair("Sent", sent(c.sent_bytes).text),
                ],
            )
        })
        .collect();
    let new_ports: Vec<_> = r.new_ports(from, to)?.into_iter().map(|p| (own(&p.0), own(&p.1))).collect();
    let ports = history
        .listening
        .iter()
        .map(|l| {
            let path = own(&l.program);
            let new = new_ports.iter().any(|p| p.0 == path);
            Row::new(
                vec![
                    Cell::new(short(&path)),
                    Cell::new(own(&l.ports)),
                    if new {
                        Cell::new(format!("{} (new)", l.first_seen)).tone(Tone::Warn)
                    } else {
                        Cell::new(l.first_seen.clone())
                    },
                ],
                vec![pair("Program", path), pair("Ports", own(&l.ports)), pair("First seen", l.first_seen.clone())],
            )
        })
        .collect();
    let new_programs = r
        .new_programs(from, to)?
        .into_iter()
        .map(|(at, path, state)| {
            let path = own(&path);
            let cells = vec![
                Cell::new(at.clone()),
                Cell::new(short(&path)),
                Cell::new(sentence(&state)).tone(sign_tone(&state)),
            ];
            Row::new(cells, vec![pair("Path", path), pair("First seen", at), pair("Signature", sentence(&state))])
        })
        .collect();
    let changes = history.changes.iter().map(|(at, c)| change_row(Some(at), c)).collect();
    Ok(Data {
        from: local(&r.local_time(start)?),
        began: began.map(|b| r.local_time(b)).transpose()?,
        to: local(&history.to),
        findings: history.findings.iter().map(stored).collect(),
        points,
        step,
        apps: Grid {
            cols: const {
                &[
                    col("Program", 2.2),
                    num("CPU", 0.9),
                    num("Peak", 0.9),
                    num("Memory", 1.0),
                    num("Disk", 1.0),
                    num("Processes", 1.0),
                ]
            },
            rows: apps,
        },
        programs: Grid {
            cols: const {
                &[
                    col("Program", 1.6),
                    num("Contacts", 0.8),
                    num("Sent", 1.0),
                    num("Destinations", 1.0),
                    col("Busiest", 3.0),
                ]
            },
            rows: programs,
        },
        destinations: Grid {
            cols: const {
                &[
                    col("Destination", 2.6),
                    num("Port", 0.6),
                    col("Program", 1.5),
                    num("Contacts", 0.8),
                    num("Sent", 1.0),
                ]
            },
            rows: destinations,
        },
        ports: Grid { cols: const { &[col("Program", 1.6), col("Ports", 2.6), col("First seen", 1.6)] }, rows: ports },
        changes: Grid { cols: CHANGES_AT, rows: changes },
        new_programs: Grid {
            cols: const { &[col("First seen", 1.1), col("Program", 2.0), col("Signature", 1.6)] },
            rows: new_programs,
        },
        learning: since.map(|s| (to - s) / 86_400).filter(|d| *d < LEARNING_DAYS),
        history,
        dir: dir.to_owned(),
    })
}

const CHANGES_AT: &[crate::grid::Col] =
    &[col("Seen", 1.1), col("Change", 0.8), col("Name", 2.2), col("Kind", 1.2), col("Signature", 1.8)];
const CHANGES: &[crate::grid::Col] = &[col("Change", 0.8), col("Name", 2.2), col("Kind", 1.2), col("Signature", 1.8)];

/// `not_checked` as `Not checked`.
pub fn sentence(s: &str) -> String {
    let s = s.replace('_', " ");
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

fn sign_tone(signature: &str) -> Tone {
    let s = signature.to_ascii_lowercase();
    if s.starts_with("valid") || s.starts_with("signed") {
        Tone::Good
    } else if s.starts_with("not") || s.is_empty() || s == "unknown" {
        Tone::Plain
    } else {
        Tone::Warn
    }
}

/// Text from JSON, cleaned. Collected text is stored as `{"untrusted": "..."}`.
fn text(v: Option<&Value>) -> String {
    let s = v.and_then(|v| v.as_str().or_else(|| v.get("untrusted")?.as_str())).unwrap_or_default();
    own(&UntrustedText::path(s))
}

fn list<'a>(v: &'a Value, name: &str) -> &'a [Value] {
    const MOST: usize = 20_000;
    let all = v.get(name).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    all.get(..MOST).unwrap_or(all)
}

fn number(v: &Value, name: &str) -> Option<f64> {
    v.get(name)?.as_f64()
}

fn yes(v: &Value, name: &str) -> bool {
    v.get(name).and_then(Value::as_bool) == Some(true)
}

fn size(v: Option<f64>) -> Cell {
    v.map_or(Cell::num("", -1.0), |b| Cell::num(bytes(b.max(0.0) as u64), b))
}

fn cpu(v: Option<f64>) -> Cell {
    v.map_or(Cell::num("", -1.0), |p| Cell::num(percent(p), p))
}

fn signature(v: &Value) -> Cell {
    let (state, signer) = (text(v.get("signature")), text(v.get("signer")));
    let shown = if state == "valid" && !signer.is_empty() { signer } else { sentence(&state) };
    Cell::new(shown).tone(sign_tone(&state))
}

/// Everything known, without what is empty.
fn details(list: Vec<(&str, String)>) -> Vec<(String, String)> {
    list.into_iter().filter(|x| !x.1.is_empty()).map(|(l, v)| pair(l, v)).collect()
}

fn trust(v: &Value, path: &str) -> Option<Trust> {
    let full = path.as_bytes().get(1) == Some(&b':');
    let signer = (text(v.get("signature")) == "valid").then(|| text(v.get("signer"))).filter(|s| !s.is_empty());
    let sha256 = Some(text(v.get("sha256"))).filter(|h| h.len() == 64);
    (full && (signer.is_some() || sha256.is_some())).then(|| Trust { path: path.to_owned(), signer, sha256 })
}

/// A report that `scan` wrote.
pub struct Report {
    pub file: PathBuf,
    pub started: String,
    pub elevated: bool,
    pub findings: Vec<Finding>,
    pub facts: Vec<(String, String)>,
    pub processes: Grid,
    pub startup: Grid,
    pub settings: Grid,
    pub apps: Grid,
    pub connections: Grid,
    pub listening: Grid,
    pub checks: Grid,
}

fn finding(v: &Value) -> Finding {
    let t = |n: &str| text(v.get(n));
    let evidence = list(v, "evidence").iter().map(|e| (text(e.get("label")), text(e.get("value")))).collect();
    Finding {
        id: t("id"),
        severity: Severity::parse(&t("severity")),
        score: v.get("score").and_then(Value::as_u64).unwrap_or(0),
        area: Area::parse(&t("category")),
        setting: t("category") == "security",
        title: t("title"),
        subject: t("subject"),
        reason: t("reason"),
        innocent: t("innocent_explanation"),
        next_step: t("next_step"),
        mitre: list(v, "mitre").iter().map(|m| text(Some(m))).collect(),
        evidence,
        seen: None,
        new: false,
    }
}

fn process(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let path = t("path");
    let whole = |n: &str| number(v, n).map(|x| format!("{x:.0}")).unwrap_or_default();
    let mem = size(number(v, "private_bytes"));
    let mut row = Row::new(
        vec![
            Cell::new(t("name")),
            Cell::num(whole("pid"), number(v, "pid").unwrap_or(0.0)),
            cpu(number(v, "cpu_percent")),
            mem.clone(),
            signature(v),
        ],
        details(vec![
            ("Name", t("name")),
            ("Path", path.clone()),
            ("Command line", t("command_line")),
            ("User", t("user")),
            ("Rights", sentence(&t("integrity"))),
            ("Process and parent", format!("{}, started by {} {}", whole("pid"), whole("ppid"), t("parent"))),
            ("Started (UTC)", t("started_utc")),
            ("Signature", signature(v).text),
            ("SHA-256", t("sha256")),
            ("Memory", mem.text),
            (
                "Reads and writes",
                format!(
                    "{}/s read, {}/s written",
                    size(number(v, "read_per_sec")).text,
                    size(number(v, "write_per_sec")).text
                ),
            ),
            ("Handles and threads", format!("{}, {}", whole("handles"), whole("threads"))),
        ]),
    );
    row.trust = trust(v, &path);
    row
}

fn startup(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let target = t("target");
    let on = match v.get("enabled").and_then(Value::as_bool) {
        Some(true) => Cell::new("On"),
        Some(false) => Cell::new("Off"),
        None => Cell::new(""),
    };
    let kind = sentence(kind_label(&t("kind")));
    let missing = v.get("target_exists").and_then(Value::as_bool) == Some(false);
    let mut row = Row::new(
        vec![
            Cell::new(t("name")),
            Cell::new(kind.clone()),
            on.clone(),
            signature(v),
            size(number(v, "running_private_bytes")),
        ],
        details(vec![
            ("Name", t("name")),
            ("Kind", kind),
            ("State", on.text),
            ("Place", t("location")),
            ("Command", t("command")),
            ("Target", if missing { format!("{target} (does not exist)") } else { target.clone() }),
            ("Signature", signature(v).text),
            ("SHA-256", t("sha256")),
            ("Runs as", t("runs_as")),
            ("More", t("detail")),
        ]),
    );
    row.trust = trust(v, &target);
    row
}

fn setting(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let weak = yes(v, "weak");
    let state = if weak { Cell::new("Could be stronger").tone(Tone::Warn) } else { Cell::new("") };
    let cells = vec![Cell::new(t("name")), Cell::new(sentence(&t("value"))), state.clone()];
    Row::new(cells, details(vec![("Setting", t("name")), ("Value", t("value")), ("Verdict", state.text)]))
}

fn app(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let advice = t("advice");
    let tone = match advice.as_str() {
        "safe_to_remove" => Tone::Warn,
        "optional" => Tone::Accent,
        "keep" => Tone::Good,
        _ => Tone::Plain,
    };
    let running = number(v, "running_private_bytes").filter(|b| *b > 0.0);
    Row::new(
        vec![
            Cell::new(t("name")),
            Cell::new(sentence(&advice)).tone(tone),
            Cell::new(t("publisher")),
            size(number(v, "size_bytes")),
            size(running),
        ],
        details(vec![
            ("Name", t("name")),
            ("Advice", sentence(&advice)),
            ("Why", t("why")),
            ("Publisher", t("publisher")),
            ("Version", t("version")),
            ("From", sentence(&t("source"))),
            ("Size on disk", size(number(v, "size_bytes")).text),
            ("Memory in use", size(running).text),
            ("CPU", cpu(number(v, "cpu_percent")).text),
            (
                "Starts with Windows",
                number(v, "starts").filter(|n| *n > 0.0).map(|n| format!("{n:.0} entries")).unwrap_or_default(),
            ),
        ]),
    )
}

fn connection(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let whole =
        |n: &str| Cell::num(number(v, n).map(|x| format!("{x:.0}")).unwrap_or_default(), number(v, n).unwrap_or(0.0));
    let (path, port) = (t("program"), whole("port"));
    let out = sent(v.get("sent_bytes").and_then(Value::as_u64));
    Row::new(
        vec![
            Cell::new(short(&path)),
            Cell::new(t("destination")),
            port.clone(),
            Cell::new(sentence(&t("scope"))),
            whole("open_max"),
            out.clone(),
        ],
        details(vec![
            ("Program", path),
            ("Destination", t("destination")),
            ("Port", format!("{} {}", t("protocol"), port.text)),
            ("Reach", sentence(&t("scope"))),
            ("Open at the same time", whole("open_max").text),
            ("Sent", out.text),
        ]),
    )
}

fn listener(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let (path, port, scope) = (t("program"), number(v, "port").unwrap_or(0.0), t("scope"));
    let reach =
        if scope == "loopback" { Cell::new("This PC only") } else { Cell::new("Other devices").tone(Tone::Warn) };
    let cells =
        vec![Cell::new(short(&path)), Cell::num(format!("{port:.0}"), port), Cell::new(t("protocol")), reach.clone()];
    Row::new(
        cells,
        details(vec![
            ("Program", path),
            ("Port", format!("{} {port:.0}", t("protocol"))),
            ("Can be reached by", reach.text),
        ]),
    )
}

fn check(v: &Value) -> Row {
    let t = |n: &str| text(v.get(n));
    let status = t("status");
    let tone = if status == "ok" { Tone::Good } else { Tone::Warn };
    let cells = vec![
        Cell::new(sentence(&t("collector"))),
        Cell::new(if status == "ok" { "Complete".into() } else { sentence(&status) }).tone(tone),
        Cell::new(t("detail")),
    ];
    Row::new(
        cells,
        details(vec![("Check", sentence(&t("collector"))), ("Result", sentence(&status)), ("Detail", t("detail"))]),
    )
}

fn facts(p: &Value) -> Vec<(String, String)> {
    let n = |name: &str| number(p, name);
    let pct = |name: &str| n(name).map(percent).unwrap_or_default();
    let gb = |name: &str| n(name).map(|b| bytes(b as u64)).unwrap_or_default();
    let used = n("ram_total")
        .zip(n("ram_available"))
        .map(|(t, a)| format!("{} of {}", bytes((t - a).max(0.0) as u64), bytes(t as u64)));
    let volumes: Vec<String> = list(p, "volumes")
        .iter()
        .filter_map(|v| {
            Some(format!(
                "{} {} free of {}",
                text(v.get("root")),
                bytes(number(v, "free")? as u64),
                bytes(number(v, "total")? as u64)
            ))
        })
        .collect();
    let disks: Vec<String> = list(p, "disks")
        .iter()
        .filter_map(|d| {
            Some(format!(
                "{}: {} busy, {:.1} ms",
                text(d.get("name")).trim_end_matches(':'),
                percent(number(d, "busy_percent")?),
                number(d, "avg_latency_ms")?
            ))
        })
        .collect();
    let health: Vec<String> =
        list(p, "disk_health").iter().map(|d| format!("{}: {}", text(d.get("name")), text(d.get("health")))).collect();
    details(vec![
        ("CPU", pct("cpu_percent")),
        ("Memory", used.unwrap_or_default()),
        ("Reserved memory", format!("{} of {}", gb("commit_used"), gb("commit_limit"))),
        ("GPU", pct("gpu_percent")),
        ("CPU speed allowed", pct("cpu_performance_limit_percent")),
        (
            "Drivers (DPC and interrupts)",
            n("dpc_percent").zip(n("interrupt_percent")).map(|(a, b)| percent(a + b)).unwrap_or_default(),
        ),
        (
            "Pages read from disk",
            n("hard_fault_pages_per_sec").map(|v| format!("{v:.0} per second")).unwrap_or_default(),
        ),
        ("Power plan", text(p.get("power_plan"))),
        ("Disks", disks.join("\n")),
        ("Disk health", health.join("\n")),
        ("Free space", volumes.join("\n")),
    ])
}

fn read_json(file: &Path) -> Result<Value> {
    const MOST: u64 = 64 << 20;
    let len = std::fs::metadata(file).with_context(|| format!("cannot open {}", file.display()))?.len();
    if len > MOST {
        bail!("{} is too large for a report", file.display());
    }
    let bytes = read_capped(file, 64 << 20)?;
    serde_json::from_slice(&bytes).with_context(|| format!("{} is not a report", file.display()))
}

/// A huge or endless file must not fill the memory.
pub fn read_capped(file: &Path, most: u64) -> Result<Vec<u8>> {
    let from = std::fs::File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
    let mut bytes = Vec::new();
    from.take(most + 1).read_to_end(&mut bytes).with_context(|| format!("cannot read {}", file.display()))?;
    if bytes.len() as u64 > most {
        bail!("{} is too large", file.display());
    }
    Ok(bytes)
}

/// Reads a report of `scan`.
pub fn read_report(file: &Path) -> Result<Report> {
    report(&read_json(file)?, file)
}

fn report(v: &Value, file: &Path) -> Result<Report> {
    let Some(scan) = v.get("scan").filter(|_| v.get("schema_version").is_some()) else {
        bail!("{} is not a WinSentinel report", file.display());
    };
    let rows = |name: &str, f: fn(&Value) -> Row| list(v, name).iter().map(f).collect::<Vec<_>>();
    Ok(Report {
        file: file.to_owned(),
        started: text(scan.get("started_utc")).replace('T', " ").trim_end_matches('Z').to_owned(),
        elevated: yes(scan, "elevated"),
        findings: list(v, "findings").iter().map(finding).collect(),
        facts: v.get("performance").map(facts).unwrap_or_default(),
        processes: Grid {
            cols: const { &[col("Name", 2.0), num("ID", 0.7), num("CPU", 0.7), num("Memory", 0.9), col("Signed by", 1.9)] },
            rows: rows("processes", process),
        },
        startup: Grid {
            cols: const {
                &[col("Name", 2.2), col("Kind", 1.2), col("State", 0.6), col("Signed by", 1.8), num("Memory", 0.8)]
            },
            rows: rows("startup", startup),
        },
        settings: Grid {
            cols: const { &[col("Setting", 2.2), col("Value", 2.2), col("Verdict", 1.2)] },
            rows: rows("settings", setting),
        },
        apps: Grid {
            cols: const {
                &[col("Program", 2.2), col("Advice", 1.1), col("Publisher", 1.6), num("Size", 0.8), num("Memory", 0.8)]
            },
            rows: rows("apps", app),
        },
        connections: Grid {
            cols: const {
                &[
                    col("Program", 1.5),
                    col("Destination", 2.2),
                    num("Port", 0.6),
                    col("Reach", 0.9),
                    num("Open", 0.6),
                    num("Sent", 1.0),
                ]
            },
            rows: rows("connections", connection),
        },
        listening: Grid {
            cols: const { &[col("Program", 2.0), num("Port", 0.7), col("Protocol", 0.8), col("Can be reached by", 1.4)] },
            rows: rows("listening", listener),
        },
        checks: Grid {
            cols: const { &[col("Check", 1.5), col("Result", 0.8), col("Detail", 3.5)] },
            rows: rows("coverage", check),
        },
    })
}

/// What `diff` found.
pub struct Diff {
    pub elevated: bool,
    pub last_check: String,
    pub now: Grid,
    pub not_compared: Vec<String>,
    pub markdown: String,
}

/// Reads a comparison of `diff`.
pub fn read_diff(file: &Path) -> Result<Diff> {
    diff(&read_json(file)?)
}

fn diff(v: &Value) -> Result<Diff> {
    let Some(d) = v.get("diff") else { bail!("this is not a comparison") };
    let row = |c: &Value| {
        let t = |n: &str| text(c.get(n));
        let what = What::ALL.iter().copied().find(|w| w.label() == t("what"));
        let kind = sentence(kind_label(&t("kind")));
        let signed = signature(c).text;
        let mut change = Cell::new(sentence(&t("what")));
        change.tone = what.map(what_tone);
        Row::new(
            vec![change, Cell::new(t("name")), Cell::new(kind.clone()), Cell::new(signed.clone())],
            details(vec![
                ("Name", t("name")),
                ("Kind", kind),
                ("Place", t("place")),
                ("Before", t("before")),
                ("After", t("after")),
                ("Signature", signed),
            ]),
        )
    };
    Ok(Diff {
        elevated: yes(v, "elevated"),
        last_check: text(d.get("last_check")),
        now: Grid { cols: CHANGES, rows: list(d, "now").iter().map(row).collect() },
        not_compared: list(d, "not_compared").iter().map(|n| text(Some(n))).collect(),
        // Made by WinSentinel from cleaned text. Only shown as plain text and saved.
        markdown: v.get("markdown").and_then(Value::as_str).unwrap_or_default().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "schema_version": 1,
            "scan": { "started_utc": "2026-12-26T10:15:27Z", "elevated": true },
            "performance": { "cpu_percent": 6.3, "ram_total": 1000, "ram_available": 400 },
            "findings": [{ "id": "A-1", "severity": "high", "score": 75, "category": "security", "title": "T",
                "subject": { "untrusted": "x\u{202E}y" }, "reason": "R", "evidence": [{ "label": "path", "value": { "untrusted": "C:\\a" } }] }],
            "processes": [
                { "pid": 4, "name": { "untrusted": "app.exe" }, "path": { "untrusted": "C:\\Apps\\app.exe" }, "signature": "valid",
                  "signer": { "untrusted": "Maker" }, "cpu_percent": 1.0, "private_bytes": 2_097_152 },
                { "pid": 5, "name": { "untrusted": "odd.exe" }, "path": { "untrusted": "C:\\odd.exe" }, "signature": "unsigned" },
            ],
        })
    }

    #[test]
    fn a_report_is_read_and_cleaned() {
        let r = report(&sample(), Path::new("r.json")).unwrap();
        assert_eq!((r.findings.len(), r.elevated, r.started.as_str()), (1, true, "2026-12-26 10:15:27"));
        let f = r.findings.first().unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(!f.subject.contains('\u{202E}'), "text that reorders itself must not reach the screen");
        assert!(r.facts.contains(&("Memory".into(), "600 B of 1000 B".into())));
    }

    #[test]
    fn only_a_signer_or_a_hash_can_be_trusted() {
        let r = report(&sample(), Path::new("r.json")).unwrap();
        let trust: Vec<_> = r.processes.rows.iter().map(|p| p.trust.clone()).collect();
        assert_eq!(
            trust,
            [Some(Trust { path: r"C:\Apps\app.exe".into(), signer: Some("Maker".into()), sha256: None }), None]
        );
    }

    #[test]
    fn huge_files_are_refused() {
        let file = std::env::temp_dir().join(format!("winsentinel-ui-{}.json", std::process::id()));
        std::fs::write(&file, b"12345").unwrap();
        let (fits, over) = (read_capped(&file, 5), read_capped(&file, 4));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(fits.unwrap(), b"12345");
        assert!(over.unwrap_err().to_string().contains("too large"));
    }

    #[test]
    fn odd_files_are_refused_or_read_without_a_crash() {
        assert!(report(&json!([1, 2]), Path::new("x")).is_err());
        assert!(report(&json!({ "scan": {} }), Path::new("x")).is_err());
        let odd = json!({ "schema_version": "?", "scan": 5, "findings": [1, null, {}], "processes": { "a": 1 }, "startup": [[]], "performance": [] });
        assert_eq!(report(&odd, Path::new("x")).unwrap().findings.len(), 3);
        assert!(diff(&json!({})).is_err());
        assert_eq!(diff(&json!({ "diff": { "now": [{ "what": "added" }, 7] } })).unwrap().now.rows.len(), 2);
    }

    #[test]
    fn words_for_the_screen() {
        assert_eq!(sentence("not_checked"), "Not checked");
        assert_eq!(sentence(""), "");
        assert_eq!(short(r"C:\a\b.exe"), "b.exe");
        assert_eq!(short("System"), "System");
    }
}
