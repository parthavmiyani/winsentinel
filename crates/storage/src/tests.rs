//! Tests for the history: writing, reading, upgrades, tampering and clean-up.

use super::*;
use winsentinel_core::history::{GapReason, HourBuilder};
use winsentinel_core::model::{Category, Confidence, Performance, Severity};
use winsentinel_core::net::{ListenRow, NetRow, Proto, Scope};
use winsentinel_core::raw::{FileFacts, RawProcess, SigState};

/// A folder that is removed again when the test ends.
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("winsentinel-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const T: i64 = 1_800_000_000 / 3600 * 3600;

fn finding(id: &str, score: u8) -> Finding {
    Finding {
        id: id.into(),
        time_utc: "t".into(),
        category: Category::Process,
        severity: Severity::Low,
        confidence: Confidence::Low,
        score,
        title: "Unsigned program",
        subject: Some(UntrustedText::path(r"C:\x\a.exe")),
        pids: vec![],
        reason: "r".into(),
        innocent_explanation: "i",
        next_step: "n",
        mitre: vec![],
        signals: vec![],
        evidence: vec![],
    }
}

fn hour(start: i64, name: &str, cpu: f64, mb: u64) -> Hour {
    let procs = [RawProcess {
        pid: 7,
        created: 5,
        name: name.into(),
        cpu_percent: cpu,
        private_bytes: mb << 20,
        ..Default::default()
    }];
    let perf = Performance { cpu_percent: Some(cpu), ..Default::default() };
    let mut b = HourBuilder::new(start);
    b.add(&SysSample::new(start + 30, 30.0, &perf, &procs, 0, 0), &perf, &procs);
    b.finish()
}

fn sample(ts: i64, cpu: Option<f64>) -> SysSample {
    SysSample { ts, secs: 30.0, cpu, started: 1, ..Default::default() }
}

#[test]
fn a_run_is_written_and_read_back() {
    let t = Temp::new("roundtrip");
    let Opened { mut store, last_run, log } = Store::open(&t.0, T).unwrap();
    assert_eq!((last_run, log.entries), (None, 0));
    store.add_sample(&sample(T + 30, Some(10.0))).unwrap();
    store.add_sample(&sample(T + 60, Some(30.0))).unwrap();
    // Not measured must not pull the average down.
    store.add_sample(&sample(T + 90, None)).unwrap();
    store.add_hour(&hour(T, "app.exe", 20.0, 100)).unwrap();
    store.add_gap(T + 90, &Gap { from: T + 60, to: T + 90, reason: GapReason::Suspended }).unwrap();
    assert!(store.add_finding(T + 90, &finding("A-1", 30)).unwrap());
    assert!(!store.add_finding(T + 95, &finding("A-1", 31)).unwrap(), "a known finding is not news");
    assert!(store.add_finding(T + 96, &finding("A-1", 80)).unwrap(), "a much worse one is");
    store.end_run(T + 100).unwrap();

    let h = Reader::open(&t.0).unwrap().history(T, T + 86_400).unwrap();
    assert_eq!((h.samples, h.covered_secs), (3, 90));
    assert_eq!((h.trend.len(), h.trend[0].cpu_avg, h.trend[0].cpu_max), (1, Some(20.0), Some(30.0)));
    assert_eq!((h.trend[0].gpu_avg, h.trend[0].started), (None, 3));
    assert_eq!((h.apps.len(), h.apps[0].cpu_avg, h.apps[0].private_max), (1, 20.0, 100 << 20));
    assert_eq!((h.findings.len(), h.findings[0].severity, h.findings[0].new), (1, "HIGH", true));
    assert_eq!(h.gaps.iter().map(|g| (g.1, g.2)).collect::<Vec<_>>(), [(30, GapReason::Suspended)]);
    // gap, two finding entries, stop
    assert_eq!((h.log.entries, h.log.problems.len()), (4, 0));
    // A period without data is empty, not an error.
    let none = Reader::open(&t.0).unwrap().history(T - 7200, T - 3600).unwrap();
    assert_eq!((none.samples, none.trend.len(), none.self_cpu_avg), (0, 0, None));
}

#[test]
fn averages_count_hours_without_the_program() {
    let t = Temp::new("weights");
    let mut s = Store::open(&t.0, T).unwrap().store;
    s.add_hour(&hour(T, "a.exe", 40.0, 100)).unwrap();
    s.add_hour(&hour(T + 3600, "b.exe", 10.0, 200)).unwrap();
    let h = Reader::open(&t.0).unwrap().history(T, T + 7200).unwrap();
    let got: Vec<_> = h.apps.iter().map(|a| (a.name.as_str(), a.cpu_avg, a.private_avg >> 20)).collect();
    assert_eq!(got, [("a.exe", 20.0, 100), ("b.exe", 5.0, 200)]);
}

#[test]
fn chart_points_are_averages_of_equal_stretches() {
    let t = Temp::new("points");
    let s = Store::open(&t.0, T).unwrap().store;
    for (after, cpu) in [(30, Some(10.0)), (60, Some(30.0)), (90, None), (7000, Some(50.0))] {
        s.add_sample(&sample(T + after, cpu)).unwrap();
    }
    let r = Reader::open(&t.0).unwrap();
    let (step, fine) = r.points(T, T + 7200, 1000).unwrap();
    assert_eq!((step, fine.len(), r.begins().unwrap()), (30, 4, Some(T + 30)));
    assert_eq!(fine[2].cpu, None, "not measured is not zero");
    let (step, coarse) = r.points(T, T + 7200, 2).unwrap();
    assert_eq!(step, 3601);
    assert_eq!(coarse.iter().filter_map(|p| p.cpu).fold(0.0, f64::max), 50.0);
    assert!(coarse.len() <= 3 && coarse.windows(2).all(|w| w[0].local < w[1].local));
    assert!(r.contacts(T, T + 7200).unwrap().is_empty());
}

#[test]
fn a_kill_is_told_from_a_stop() {
    let t = Temp::new("ended");
    let s = Store::open(&t.0, T).unwrap().store;
    s.add_sample(&sample(T + 30, None)).unwrap();
    drop(s); // No goodbye.
    let Opened { store: mut s, last_run, .. } = Store::open(&t.0, T + 500).unwrap();
    assert_eq!(last_run, Some(LastRun { last_sample: T + 30, ended_cleanly: false }));
    s.end_run(T + 600).unwrap();
    drop(s);
    let last = Store::open(&t.0, T + 900).unwrap().last_run;
    assert_eq!(last, Some(LastRun { last_sample: T + 600, ended_cleanly: true }));
}

#[test]
fn only_one_writer() {
    let t = Temp::new("lock");
    let first = Store::open(&t.0, T).unwrap();
    assert!(matches!(Store::open(&t.0, T), Err(StorageError::Busy)));
    // Reading is fine meanwhile.
    assert!(Reader::open(&t.0).is_ok());
    drop(first);
    assert!(Store::open(&t.0, T).is_ok());
}

#[test]
fn old_data_goes_and_the_log_still_passes() {
    let t = Temp::new("prune");
    let mut s = Store::open(&t.0, T).unwrap().store;
    for d in 0..40 {
        let now = T + d * DAY;
        s.add_sample(&sample(now, Some(1.0))).unwrap();
        s.add_hour(&hour(now, "a.exe", 1.0, 60)).unwrap();
        s.add_finding(now, &finding(&format!("F-{d}"), 30)).unwrap();
        s.add_gap(now, &Gap { from: now - 60, to: now, reason: GapReason::Delayed }).unwrap();
    }
    let now = T + 40 * DAY;
    assert_eq!(s.prune(now).unwrap(), 10);
    assert_eq!(s.prune(now).unwrap(), 0);
    let count =
        |table: &str| -> i64 { s.conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap() };
    for table in ["samples", "app_hours", "process_hours", "findings", "gaps"] {
        assert_eq!(count(table), 30, "{table}");
    }
    let log = |s: &Store| chain::verify(&s.logs, &s.head).unwrap().0;
    assert_eq!(log(&s).problems, Vec::<String>::new());

    // Deleting one more day by hand is not covered by the prune record.
    let first = chain::files(&s.logs).unwrap().remove(0).1;
    std::fs::remove_file(first).unwrap();
    assert_eq!(log(&s).problems.len(), 1);
}

#[test]
fn memory_history_is_per_process() {
    let t = Temp::new("growth");
    let mut s = Store::open(&t.0, T).unwrap().store;
    for i in 0..3 {
        s.add_hour(&hour(T + i * 3600, "a.exe", 1.0, 100 + i as u64)).unwrap();
    }
    let g = s.growth(T, &[(7, 5), (7, 6), (8, 5)]).unwrap();
    assert_eq!(g.len(), 1, "a reused PID is another process");
    assert_eq!(g[0].points, [(T, 100 << 20), (T + 3600, 101 << 20), (T + 7200, 102 << 20)]);
}

#[test]
fn no_secret_reaches_the_disk() {
    let t = Temp::new("secrets");
    let secret = "hunter2hunter2";
    let mut s = Store::open(&t.0, T).unwrap().store;
    let file = FileFacts { sig: SigState::Unsigned, ..Default::default() };
    let p = RawProcess {
        pid: 7,
        name: format!("a --password {secret}"),
        path: Some(format!(r"C:\x\password={secret}")),
        file: Some(file.into()),
        ..Default::default()
    };
    s.add_executables(T, &winsentinel_core::history::executables(&[p])).unwrap();
    s.add_hour(&hour(T, &format!("a --password {secret}"), 1.0, 100)).unwrap();
    let evidence = winsentinel_core::model::Evidence::text("command_line", &format!("a --password {secret}"));
    s.add_finding(T, &Finding { evidence: vec![evidence], ..finding("S-1", 50) }).unwrap();
    s.end_run(T).unwrap();
    drop(s);
    let mut files = vec![t.0.join(DB_FILE)];
    files.extend(chain::files(&t.0.join(LOG_DIR)).unwrap().into_iter().map(|f| f.1));
    assert_eq!(files.len(), 2);
    for f in files {
        let bytes = std::fs::read(&f).unwrap();
        assert!(bytes.windows(8).any(|w| w == b"REDACTED"), "{f:?} holds no test data");
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()), "{f:?} leaks");
    }
}

#[test]
fn a_newer_or_missing_database_is_refused() {
    let t = Temp::new("version");
    assert!(matches!(Reader::open(&t.0), Err(StorageError::NoHistory(_))));
    drop(Store::open(&t.0, T).unwrap());
    let c = Connection::open(t.0.join(DB_FILE)).unwrap();
    c.pragma_update(None, "user_version", 99).unwrap();
    drop(c);
    assert!(matches!(Store::open(&t.0, T), Err(StorageError::TooNew)));
    assert!(matches!(Reader::open(&t.0), Err(StorageError::TooNew)));
}

fn net_row(program: &str, to: &str, contacts: u32, sent: Option<u64>) -> NetRow {
    NetRow {
        program: UntrustedText::path(program),
        destination: UntrustedText::path(to),
        protocol: Proto::Tcp,
        port: 443,
        scope: Scope::Internet,
        contacts,
        open_max: 1,
        sent_bytes: sent,
    }
}

fn listen_row(port: u16, scope: Scope) -> ListenRow {
    ListenRow { program: UntrustedText::path(r"C:\x\db.exe"), protocol: Proto::Tcp, port, scope }
}

#[test]
fn network_history() {
    let t = Temp::new("net");
    let mut s = Store::open(&t.0, T).unwrap().store;
    let (a, b) = (r"C:\x\a.exe", r"C:\x\b.exe");
    let first = [
        net_row(a, "one.example", 3, Some(100)),
        net_row(a, "two.example", 1, None),
        net_row(b, "2606:4700::1", 2, None),
    ];
    let ports =
        [listen_row(3306, Scope::Unspecified), listen_row(80, Scope::Unspecified), listen_row(9, Scope::Loopback)];
    s.add_network(T + 10, T, &first, &ports).unwrap();
    s.add_network(T + 3610, T + 3600, &[net_row(a, "one.example", 4, Some(900))], &ports).unwrap();

    assert!(s.destinations().unwrap().contains(&(a.into(), "two.example".into(), 443)));
    let usual = s.usual_sent(T + 7200).unwrap();
    assert!(usual.contains(&(a.into(), 900)) && usual.contains(&(b.into(), 0)));
    assert_eq!(s.usual_sent(T + 3600).unwrap().iter().find(|u| u.0 == a), Some(&(a.to_owned(), 100)));
    assert_eq!(s.since().unwrap(), Some(T));

    let h = Reader::open(&t.0).unwrap().history(T - 10, T + 7200).unwrap();
    assert_eq!(h.all_connections, Some(false));
    assert_eq!((h.net[0].program.as_str(), h.net[0].contacts, h.net[0].sent_bytes), (a, 8, Some(1000)));
    assert_eq!((h.net[0].destinations, h.net[0].top[0].as_str()), (2, "one.example:443"));
    assert_eq!(h.net[1].sent_bytes, None, "not measured is not zero");
    assert_eq!(h.net[1].top[0].as_str(), "[2606:4700::1]:443");
    assert_eq!(h.listening.len(), 1);
    assert_eq!(h.listening[0].ports.as_str(), "tcp 80, tcp 3306");
    s.set_events().unwrap();
    assert_eq!(Reader::open(&t.0).unwrap().history(T - 10, T + 7200).unwrap().all_connections, Some(true));

    s.prune(T + 40 * DAY).unwrap();
    assert!(s.destinations().unwrap().is_empty());
}

fn inventory(items: &[(&'static str, &str, &str, Option<&str>)]) -> winsentinel_core::inventory::Inventory {
    winsentinel_core::inventory::Inventory {
        items: items
            .iter()
            .map(|(kind, name, value, sha)| winsentinel_core::inventory::Item {
                key: format!("{kind}-{name}"),
                kind,
                place: UntrustedText::path("p"),
                name: UntrustedText::path(name),
                value: UntrustedText::new(value),
                sha256: sha.map(Into::into),
                signature: if sha.is_some() { "unsigned" } else { "not_checked" }.into(),
                signer: None,
                enabled: Some(true),
            })
            .collect(),
        ..Default::default()
    }
}

/// One hourly check, as `watch` does it.
fn check(s: &mut Store, now: i64, elevated: bool, inv: &winsentinel_core::inventory::Inventory) -> Vec<String> {
    let known = s.known(elevated).unwrap();
    let changes = known.compare(inv);
    s.save_inventory(now, elevated, &known, inv, &changes).unwrap();
    changes.iter().map(|c| format!("{} {}", c.what.label(), c.name.as_str())).collect()
}

#[test]
fn changes_are_found_and_kept() {
    let t = Temp::new("inventory");
    let mut s = Store::open(&t.0, T).unwrap().store;
    let long = "x ".repeat(2000);
    let first = [("run_key", "a", long.as_str(), Some("1")), ("scheduled_task", "t", "t.exe", Some("1"))];
    assert!(check(&mut s, T, false, &inventory(&first)).is_empty(), "the first check is the baseline");
    assert!(check(&mut s, T + 10, false, &inventory(&first)).is_empty());

    // As administrator more tasks are visible. That is a baseline of its own, not a change.
    let more = [first[0], first[1], ("scheduled_task", "system", "s.exe", Some("1"))];
    assert!(check(&mut s, T + 20, true, &inventory(&more)).is_empty());
    assert!(check(&mut s, T + 30, false, &inventory(&first)).is_empty());

    let added = [first[0], first[1], ("run_key", "new", "n.exe --password hunter2hunter2", Some("2"))];
    assert_eq!(check(&mut s, T + 40, false, &inventory(&added)), ["added new"]);
    assert!(check(&mut s, T + 50, false, &inventory(&added)).is_empty(), "reported once");
    assert_eq!(check(&mut s, T + 60, false, &inventory(&first)), ["removed new"]);

    // A file that can't be read for a while and comes back different was replaced.
    let hidden = [("run_key", "a", long.as_str(), None), first[1]];
    let other = [("run_key", "a", long.as_str(), Some("9")), first[1]];
    assert!(check(&mut s, T + 70, false, &inventory(&hidden)).is_empty());
    assert_eq!(check(&mut s, T + 80, false, &inventory(&other)), ["updated a"]);

    let known = s.known(false).unwrap();
    assert!(!known.learned("run_key", T + 86_400) && known.learned("run_key", T + 7 * 86_400));
    s.end_run(T + 90).unwrap();
    let r = Reader::open(&t.0).unwrap();
    let seen: Vec<_> = r.changes(T, T + 100).unwrap().iter().map(|c| c.1.what.label()).collect();
    assert_eq!(seen, ["updated", "removed", "added"]);
    let h = r.history(T, T + 100).unwrap();
    assert_eq!((h.changes.len(), h.log.problems.len()), (3, 0));
    // Two baselines, three changes, stop.
    assert_eq!(h.log.entries, 6);
    drop(r);
    let log = std::fs::read_to_string(chain::files(&t.0.join(LOG_DIR)).unwrap()[0].1.clone()).unwrap();
    assert!(log.contains("REDACTED") && !log.contains("hunter2"));
}

#[test]
fn a_kind_that_could_not_be_read_is_no_change() {
    let t = Temp::new("unread");
    let mut s = Store::open(&t.0, T).unwrap().store;
    let full = inventory(&[("run_key", "a", "a.exe", Some("1")), ("share", "s", "x", None)]);
    check(&mut s, T, false, &full);
    let mut partial = inventory(&[("run_key", "a", "a.exe", Some("1"))]);
    partial.unread.insert("share");
    assert!(check(&mut s, T + 10, false, &partial).is_empty());
    assert!(check(&mut s, T + 20, false, &full).is_empty(), "still known afterwards");
}

#[test]
fn a_database_from_phase_3_is_upgraded() {
    let t = Temp::new("upgrade3");
    {
        let c = Connection::open(t.0.join(DB_FILE)).unwrap();
        c.execute_batch(CREATE).unwrap();
        c.execute_batch(UPGRADE_2).unwrap();
        c.pragma_update(None, "user_version", 2).unwrap();
    }
    std::fs::create_dir_all(t.0.join(LOG_DIR)).unwrap();
    assert!(Reader::open(&t.0).unwrap().known(false).unwrap().is_none());
    let mut s = Store::open(&t.0, T).unwrap().store;
    assert!(check(&mut s, T, false, &inventory(&[("run_key", "a", "a.exe", None)])).is_empty());
    assert!(Reader::open(&t.0).unwrap().known(false).unwrap().is_some());
}

#[test]
fn a_database_from_phase_2_is_upgraded() {
    let t = Temp::new("upgrade");
    {
        let c = Connection::open(t.0.join(DB_FILE)).unwrap();
        c.execute_batch(CREATE).unwrap();
        c.execute("INSERT INTO runs(started, ended) VALUES(?1, ?1)", [T]).unwrap();
        c.pragma_update(None, "user_version", 1).unwrap();
    }
    std::fs::create_dir_all(t.0.join(LOG_DIR)).unwrap();
    // Readable before the upgrade, too.
    assert_eq!(Reader::open(&t.0).unwrap().history(T - 10, T + 10).unwrap().all_connections, None);
    let mut o = Store::open(&t.0, T + 60).unwrap();
    assert!(o.last_run.is_some_and(|l| l.ended_cleanly));
    o.store.add_network(T + 60, T, &[net_row("a", "b", 1, None)], &[]).unwrap();
    drop(o);
    assert_eq!(Reader::open(&t.0).unwrap().history(T - 10, T + 100).unwrap().net.len(), 1);
}

#[test]
fn details_and_open_checks_are_read_back() {
    let t = Temp::new("details");
    let mut s = Store::open(&t.0, T).unwrap().store;
    let mut f = finding("a", 80);
    f.mitre = vec!["T1036"];
    f.evidence = vec![
        winsentinel_core::model::Evidence::fact("signature", "unsigned"),
        winsentinel_core::model::Evidence::path("signer", "x\u{202E}`y"),
    ];
    s.add_finding(T, &f).unwrap();
    s.add_sample(&sample(T, Some(1.0))).unwrap();
    let coverage = serde_json::json!([
        { "collector": "proxy", "status": "ok", "detail": "fine" },
        { "collector": "memory", "status": "partial", "detail": "half" },
        { "collector": "processes", "status": "skipped", "detail": "no rights" },
    ]);
    s.log(T, "hour", &serde_json::json!({ "coverage": coverage })).unwrap();
    s.log(T, "stop", &()).unwrap();
    let h = Reader::open(&t.0).unwrap().history(T - 10, T + 10).unwrap();
    let f = &h.findings[0];
    assert_eq!((f.innocent.as_ref().unwrap().as_str(), f.mitre[0].as_str()), ("i", "T1036"));
    assert_eq!((f.evidence[0].0.as_str(), f.evidence[0].1.as_str()), ("signature", "unsigned"));
    assert!(!f.evidence[1].1.as_str().contains('\u{202E}'));
    let open: Vec<(&str, bool)> =
        h.not_checked.as_ref().unwrap().iter().map(|n| (n.what.as_str(), n.skipped)).collect();
    assert_eq!(open, [("processes", true), ("memory", false)]);

    // Someone edited the record: it must not break the report.
    s.conn.execute("UPDATE findings SET json = '[1, {\"evidence\": 5}]'", []).unwrap();
    assert!(Reader::open(&t.0).unwrap().history(T - 10, T + 10).unwrap().findings[0].evidence.is_empty());
}

/// The history of the service can be read by its user, but not written.
#[test]
fn a_folder_without_write_access_can_be_read() {
    let t = Temp::new("readonly");
    let icacls = |args: &[&str]| {
        let root = std::env::var("SystemRoot").unwrap();
        let mut c = std::process::Command::new(format!(r"{root}\System32\icacls.exe"));
        assert!(c.arg(&t.0).args(args).output().unwrap().status.success());
    };
    let user = format!(r"{}\{}", std::env::var("USERDOMAIN").unwrap(), std::env::var("USERNAME").unwrap());
    // Administrators and Windows go too, or an administrator who runs this test could still write.
    let read_only = || {
        icacls(&["/inheritance:r", "/grant:r", &format!("{user}:(OI)(CI)RX"), "/q"]);
        icacls(&["/remove:g", "*S-1-5-32-544", "*S-1-5-18", "/q"]);
    };
    let normal = || icacls(&["/grant:r", &format!("{user}:(OI)(CI)F"), "/q"]);
    let read = || Reader::open(&t.0).and_then(|r| r.history(T - 10, T + 10)).map(|h| h.findings.len());

    let mut s = Store::open(&t.0, T).unwrap().store;
    s.add_finding(T, &finding("a", 80)).unwrap();
    read_only();
    let (blocked, while_running) = (std::fs::write(t.0.join("x"), b"x").is_err(), read());
    normal();
    s.end_run(T + 1).unwrap();
    drop(s);
    read_only();
    let stopped = read();
    normal();
    assert!(blocked, "the test must really take the right to write");
    assert_eq!(while_running.unwrap(), 1);
    assert_eq!(stopped.unwrap(), 1);
}
