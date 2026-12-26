//! Tests for the network rules. All programs and destinations are made up.

use super::*;
use crate::allow::AllowList;
use crate::model::Severity;
use crate::net::{Contact, Endpoint, Lookup, Seen, State, Tracker};
use crate::paths::SystemPaths;
use crate::raw::{FileFacts, RawProcess};
use std::sync::Arc;

const NOW: i64 = 1_800_000_000_000;

struct Case {
    tracker: Tracker,
    procs: Vec<RawProcess>,
    cpu: HashMap<String, f64>,
    usual: HashMap<String, u64>,
    allow: AllowList,
    now: i64,
    port: u16,
}

impl Case {
    fn new(path: &str, sig: SigState) -> Self {
        let file = FileFacts { sig, signer: Some("Acme".into()), sha256: Some("a".repeat(64)), ..Default::default() };
        let p = RawProcess {
            pid: 5,
            name: paths::file_name(path).into(),
            path: Some(path.into()),
            created: (NOW - 1000 + 11_644_473_600_000) * 10_000,
            file: Some(Arc::new(file)),
            ..Default::default()
        };
        Self {
            tracker: Tracker::default(),
            procs: vec![p],
            cpu: HashMap::new(),
            usual: HashMap::new(),
            allow: AllowList::default(),
            now: NOW,
            port: 1000,
        }
    }
    fn see(mut self, seen: Seen) -> Self {
        self.tracker.observe(self.now, self.procs.iter(), seen);
        self
    }
    fn lookup(self, name: &str, ip: &str) -> Self {
        let l = Lookup::new(self.now, 5, name, ip).unwrap();
        self.see(Seen { lookups: vec![l], dns_since: Some(NOW - 5000), ..Default::default() })
    }
    fn connect(mut self, remote: &str) -> Self {
        self.port += 1;
        let c = Contact {
            time: self.now,
            pid: 5,
            proto: Proto::Tcp,
            local_port: self.port,
            remote: remote.parse().unwrap(),
        };
        self.see(Seen { contacts: vec![c], dns_since: Some(NOW - 5000), ..Default::default() })
    }
    fn every_minute(mut self, remote: &str) -> Self {
        for _ in 0..20 {
            self.now += 60_000;
            self = self.connect(remote);
        }
        self
    }
    fn listen(self, local: &str) -> Self {
        let e = Endpoint {
            proto: Proto::Tcp,
            state: State::Listening,
            local: local.parse().unwrap(),
            remote: None,
            pid: 5,
            created: 0,
        };
        self.see(Seen { endpoints: Some(vec![e]), ..Default::default() })
    }
    fn send(self, remote: &str, mb: u64) -> Self {
        let sent = vec![(5, Proto::Tcp, remote.parse().unwrap(), mb << 20)];
        self.see(Seen { sent: Some(sent), ..Default::default() })
    }
    fn cpu(mut self, share: f64) -> Self {
        self.cpu.insert(paths::normalize(self.procs[0].path.as_deref().unwrap()), share);
        self
    }
    fn found(&self) -> Vec<Finding> {
        let view = View {
            flows: self.tracker.flows(),
            listeners: self.tracker.listeners().collect(),
            names: self.tracker.names(),
            cpu: &self.cpu,
            usual_sent: &self.usual,
        };
        evaluate(
            &view,
            &Context { sys: &SystemPaths::default(), allow: &self.allow, now: "t" },
            &mut Suppressed::default(),
        )
    }
    fn has(&self, rule: &str) -> Option<Severity> {
        self.found().iter().find(|f| f.signals.iter().any(|s| s.rule == rule)).map(|f| f.severity)
    }
}

const NODE: &str = r"C:\Program Files\nodejs\node.exe";
const BRAVE: &str = r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const TEMP: &str = r"C:\Users\me\AppData\Local\Temp\upd.exe";
const MINE: &str = r"C:\dev\app\target\debug\app.exe";

#[test]
fn everyday_programs_are_quiet() {
    let quiet = [
        (
            "browser",
            Case::new(BRAVE, SigState::Valid)
                .every_minute("1.2.3.4:443")
                .connect("9.9.9.9:443")
                .send("1.2.3.4:443", 900),
        ),
        (
            "chat app heartbeat",
            Case::new(r"C:\Program Files\Chat\chat.exe", SigState::Valid).every_minute("1.2.3.4:443"),
        ),
        ("dev server", Case::new(NODE, SigState::Valid).listen("0.0.0.0:3000").connect("1.2.3.4:443")),
        ("server polling a local database", Case::new(NODE, SigState::Valid).every_minute("172.18.0.2:5432")),
        (
            "own build on this PC only",
            Case::new(MINE, SigState::Unsigned).listen("127.0.0.1:8080").connect("1.2.3.4:443"),
        ),
        ("own build polling the home network", Case::new(MINE, SigState::Unsigned).every_minute("192.168.1.5:80")),
        (
            "script calling an API",
            Case::new(POWERSHELL, SigState::Valid).lookup("api.example.com", "1.2.3.4").connect("1.2.3.4:443"),
        ),
        ("cloud sync", Case::new(r"C:\Program Files\Sync\sync.exe", SigState::Valid).send("1.2.3.4:443", 5000)),
    ];
    for (name, c) in quiet {
        assert!(c.found().is_empty(), "{name}: {:?}", c.found());
    }
}

#[test]
fn beacons() {
    let bad = Case::new(TEMP, SigState::Unsigned).lookup("cdn.evil.example", "1.2.3.4").every_minute("1.2.3.4:443");
    let f = bad.found();
    assert_eq!(f.len(), 1);
    assert!(f[0].severity >= Severity::Medium && f[0].id.starts_with("NET-BEACON"));
    assert!(f[0].reason.contains("about every 60 seconds, 20 times in 19 minutes"), "{}", f[0].reason);
    // Inside the home network it weighs less than the folder, but must still give the title.
    let lan = Case::new(TEMP, SigState::Unsigned).every_minute("192.168.1.5:135").found();
    assert!(lan[0].id.starts_with("NET-BEACON") && lan[0].reason.starts_with("It contacted"), "{:?}", lan[0]);
    // Signed by Microsoft, yet used by attackers.
    let ps = Case::new(POWERSHELL, SigState::Valid).lookup("a.example", "1.2.3.4").every_minute("1.2.3.4:443");
    assert!(ps.has("NET-BEACON") >= Some(Severity::Medium));
}

#[test]
fn an_allowlisted_program_counts_as_verified_but_may_not_mine() {
    let hash = "a".repeat(64);
    let allow = || AllowList::parse(&format!(r#"[{{"path":"C:\\dev\\app\\","sha256":"{hash}"}}]"#)).unwrap();
    let mut c = Case::new(MINE, SigState::Unsigned).every_minute("1.2.3.4:443");
    assert!(c.has("NET-BEACON").is_some());
    c.allow = allow();
    assert!(c.found().is_empty());
    let mut m = Case::new(MINE, SigState::Unsigned).lookup("xmr.nanopool.org", "1.2.3.4").connect("1.2.3.4:443");
    m.allow = allow();
    assert_eq!(m.has("NET-MINER"), Some(Severity::High));
}

#[test]
fn miners() {
    // On port 443 and with a valid signature: the name gives it away.
    let pool = Case::new(NODE, SigState::Valid).lookup("pool.supportxmr.com", "1.2.3.4").connect("1.2.3.4:443");
    assert_eq!(pool.has("NET-MINER"), Some(Severity::High));
    let slow = Case::new(TEMP, SigState::Unsigned).connect("1.2.3.4:3333").cpu(10.0);
    assert!(slow.has("NET-MINER") >= Some(Severity::Medium));
    // Reading the pool's website is not mining, and look-alike domains are not pools.
    let site = Case::new(BRAVE, SigState::Valid).lookup("supportxmr.com", "1.2.3.4").connect("1.2.3.4:443");
    assert!(site.found().is_empty());
    assert!(!is_pool("notsupportxmr.com") && !is_pool("supportxmr.com.example.org"));
    let game = Case::new(MINE, SigState::Unsigned).lookup("play.example", "1.2.3.4").connect("1.2.3.4:7777");
    assert!(game.found().is_empty());
}

#[test]
fn windows_tools_on_the_internet() {
    let mshta = Case::new(r"C:\Windows\System32\mshta.exe", SigState::Valid).connect("1.2.3.4:443");
    assert!(mshta.has("NET-TOOL") >= Some(Severity::Medium));
    let shell = Case::new(POWERSHELL, SigState::Valid).listen("0.0.0.0:4444");
    assert_eq!(shell.has("NET-LISTEN"), Some(Severity::Medium));
    let lan = Case::new(r"C:\Windows\System32\certutil.exe", SigState::Valid).connect("192.168.1.10:80");
    assert!(lan.found().is_empty());
}

#[test]
fn listening_and_direct_addresses() {
    assert_eq!(Case::new(MINE, SigState::Unsigned).listen("0.0.0.0:9000").has("NET-LISTEN"), Some(Severity::Low));
    let direct = Case::new(TEMP, SigState::Unsigned).connect("1.2.3.4:443");
    assert!(direct.has("NET-DIRECT-IP").is_some());
    // The signature could not be checked: that is not the same as unsigned.
    assert!(Case::new(MINE, SigState::NotChecked).listen("0.0.0.0:9000").found().is_empty());
}

#[test]
fn uploads() {
    assert!(Case::new(TEMP, SigState::Unsigned).send("1.2.3.4:443", 60).has("NET-UPLOAD").is_some());
    assert!(Case::new(TEMP, SigState::Unsigned).send("192.168.1.2:445", 600).has("NET-UPLOAD").is_none());
    let mut c = Case::new(NODE, SigState::Valid).send("1.2.3.4:443", 1000);
    c.usual.insert(paths::normalize(NODE), 10 << 20);
    assert_eq!(c.has("NET-UPLOAD"), Some(Severity::Low));
    c.usual.insert(paths::normalize(NODE), 500 << 20);
    assert!(c.found().is_empty());
}

#[test]
fn dns_tunnels() {
    let mut c = Case::new(TEMP, SigState::Unsigned);
    for i in 0..150 {
        c = c.lookup(&format!("{i:040x}.t.evil.example"), "");
    }
    assert!(c.has("NET-DNS-TUNNEL") >= Some(Severity::Medium));
    let mut cdn = Case::new(NODE, SigState::Valid);
    for i in 0..150 {
        cdn = cdn.lookup(&format!("shard-{i}.cdn.example"), "");
    }
    assert!(cdn.found().is_empty());
}

#[test]
fn new_destinations_only_add_weight() {
    let mut c = Case::new(MINE, SigState::Unsigned).lookup("a.example", "1.2.3.4").connect("1.2.3.4:443");
    c.tracker.mark_new(|_| true);
    assert!(c.found().is_empty(), "weak on its own");
}

#[test]
fn privacy_levels() {
    let ctx = Context { sys: &SystemPaths::default(), allow: &AllowList::default(), now: "t" };
    let level = |path: &str, sig| detail(&Program::of(&Case::new(path, sig).procs[0]), &ctx);
    assert_eq!(level(BRAVE, SigState::Valid), Detail::Count);
    assert_eq!(level(NODE, SigState::Valid), Detail::Domain);
    assert_eq!(level(POWERSHELL, SigState::Valid), Detail::Full);
    // Calling yourself a browser hides nothing.
    assert_eq!(level(r"C:\Users\me\chrome.exe", SigState::Unsigned), Detail::Full);
}
