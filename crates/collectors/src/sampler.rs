//! Repeated, cheap measurements for `watch`.
//!
//! One system call lists all processes. Details and signatures are read once per process and file.

use crate::etw::Events;
use crate::process::{Describer, Sample};
use crate::util::CollectError;
use crate::{Setup, events, file, name_gpu_users, net, perf, process, setup, util};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use winsentinel_core::clock::filetime_to_ms;
use winsentinel_core::etw::Start;
use winsentinel_core::model::{Coverage, Performance};
use winsentinel_core::net::{Endpoint, Proto, Seen, State};
use winsentinel_core::paths::{self, SystemPaths};
use winsentinel_core::raw::{RawApps, RawPosture, RawProcess, RawStartup, Updates};
use winsentinel_core::rules::process::starters;

const SECOND: i64 = 10_000_000; // FILETIME ticks.
/// The two halves of a process start come through different sessions, a second apart at most.
const EVENT_DELAY: i64 = 3 * SECOND;
/// Windows hands over its events once a second.
const FLUSH: Duration = Duration::from_millis(1200);
/// A process this old must have shown up in the events.
const EVENT_LIMIT: i64 = 5 * SECOND;

type ConnectionId = (u32, Proto, SocketAddr, Option<SocketAddr>, i64);

/// The event sessions, and a check that they still tell the truth.
struct Live {
    events: Events,
    /// FILETIME.
    since: i64,
    /// Starts reported lately.
    reported: Vec<(u32, i64)>,
    /// Processes that must show up in the events.
    expected: Vec<(u32, i64)>,
    missing: u32,
}

/// The same process: creation times from two sources can differ a little.
fn same(a: (u32, i64), b: (u32, i64)) -> bool {
    a.0 == b.0 && (a.1 - b.1).abs() < SECOND
}

/// Finds the process that each start event belongs to, by its place in `starts`. One to one and the
/// closest first: Windows can give the same ID to two processes within a second.
fn pair(starts: &[Start], ids: &HashSet<(u32, i64)>) -> HashMap<usize, (u32, i64)> {
    let mut by_pid: HashMap<u32, Vec<i64>> = HashMap::new();
    for id in ids {
        by_pid.entry(id.0).or_default().push(id.1);
    }
    let mut near: Vec<(i64, usize, (u32, i64))> = Vec::new();
    for (i, s) in starts.iter().enumerate() {
        let times = by_pid.get(&s.pid).into_iter().flatten();
        near.extend(times.filter(|t| same((s.pid, **t), (s.pid, s.created))).map(|t| {
            let id = (s.pid, *t);
            ((t - s.created).abs(), i, id)
        }));
    }
    near.sort_unstable();
    let (mut out, mut taken) = (HashMap::new(), HashSet::new());
    for (_, i, id) in near {
        if !out.contains_key(&i) && taken.insert(id) {
            out.insert(i, id);
        }
    }
    out
}

fn filetime_now() -> i64 {
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() / 100);
    i64::try_from(unix).unwrap_or(0).saturating_add(116_444_736_000_000_000)
}

impl Live {
    fn start(tag: &str) -> Result<Self, CollectError> {
        let events = Events::start(tag)?;
        let since = filetime_now();
        Ok(Self { events, since, reported: Vec::new(), expected: Vec::new(), missing: 0 })
    }

    /// Someone who hides from the events leaves processes that only the process list shows.
    fn verify(
        &mut self,
        now: i64,
        starts: &[Start],
        complete: bool,
        fresh: impl Iterator<Item = (u32, i64)>,
    ) -> Option<&'static str> {
        if !self.events.running() {
            return Some("the event session was closed.");
        }
        self.reported.retain(|r| r.1 > now - 600 * SECOND);
        self.reported.extend(starts.iter().map(|s| (s.pid, s.created)));
        if !complete {
            // A flood that didn't fit in the buffer proves nothing.
            self.expected.clear();
            return None;
        }
        self.expected.extend(fresh.filter(|p| p.1 > self.since + SECOND));
        let (due, wait): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.expected).into_iter().partition(|p| p.1 < now - EVENT_LIMIT);
        self.expected = wait;
        for p in due {
            if self.reported.iter().any(|r| same(*r, p)) {
                self.missing = 0;
            } else {
                self.missing += 1;
            }
        }
        (self.missing >= 5).then_some("new processes no longer show up in the events.")
    }
}

/// Measures again and again, and remembers what it needs to compare with the last time.
pub struct Sampler {
    tag: String,
    live: Option<Live>,
    /// Why there are no events.
    live_error: Option<String>,
    /// Connections seen between two ticks.
    polled: HashMap<ConnectionId, Endpoint>,
    /// Processes seen between two ticks, in case they end before the next one.
    strangers: Vec<RawProcess>,
    /// Processes that ended in the window before the last tick.
    gone: Vec<RawProcess>,
    connections: Result<usize, String>,
    events_received: u64,
    events_dropped: u64,
    counters: Result<perf::Live, CollectError>,
    describer: Describer,
    files: file::Cache,
    before: Vec<Sample>,
    at: Instant,
    list: Vec<RawProcess>,
    disks: Vec<winsentinel_core::model::DiskLoad>,
    /// Asking Windows Update takes long, so once a day is enough.
    updates: Option<Updates>,
    pub paths: SystemPaths,
    pub elevated: bool,
    pub os_build: String,
}

/// What happened since the previous tick.
pub struct Tick {
    pub secs: f64,
    pub perf: Performance,
    pub coverage: Vec<Coverage>,
    /// Processes that appeared since the previous tick. Those that ended again are only counted
    /// if events or a connection showed them.
    pub started: usize,
    /// Processes that ended before this tick and were never in the list.
    pub ended: Vec<RawProcess>,
    /// Whether there are new facts about processes.
    pub news: bool,
    pub net: Seen,
    /// Set once when the events can no longer be trusted.
    pub events_problem: Option<&'static str>,
}

/// Slow checks, meant for once an hour.
pub struct Hourly {
    pub perf: Performance,
    pub startup: Vec<RawStartup>,
    pub posture: RawPosture,
    pub apps: RawApps,
    pub coverage: Vec<Coverage>,
}

impl Sampler {
    /// Sets the baseline. The first tick measures from here on. `tag` names the event sessions.
    pub fn new(tag: &str) -> Result<Self, CollectError> {
        let elevated = process::is_elevated();
        let mut describer = Describer::new();
        let (live, live_error) = if elevated {
            match Live::start(tag) {
                Ok(l) => (Some(l), None),
                Err(e) => (None, Some(e.to_string())),
            }
        } else {
            (None, None)
        };
        let before = process::snapshot()?;
        // Some of these start other programs and end before the first tick, which could not say then
        // who it was.
        let gone = if live.is_some() { before.iter().map(|s| describer.describe(s)).collect() } else { Vec::new() };
        Ok(Self {
            tag: tag.to_owned(),
            live,
            live_error,
            polled: HashMap::new(),
            strangers: Vec::new(),
            gone,
            connections: Ok(0),
            events_received: 0,
            events_dropped: 0,
            counters: perf::Live::open(),
            describer,
            files: file::Cache::default(),
            before,
            at: Instant::now(),
            list: Vec::new(),
            disks: Vec::new(),
            updates: None,
            paths: util::system_paths(),
            elevated,
            os_build: crate::os_build(),
        })
    }

    /// The processes at the last tick.
    pub fn processes(&self) -> &[RawProcess] {
        &self.list
    }

    /// Whether the user of a service has signed in since the hourly checks last looked for them.
    pub fn user_arrived(&self) -> bool {
        crate::account::arrived()
    }

    /// Whether every connection and DNS answer is reported by events.
    pub fn has_events(&self) -> bool {
        self.live.is_some()
    }

    /// A quick look between two ticks. Without events, short connections would be missed.
    pub fn poll(&mut self) {
        let Ok(list) = net::endpoints() else { return }; // The next tick reports the problem.
        let known: HashSet<u32> =
            self.before.iter().map(|s| s.pid).chain(self.strangers.iter().map(|p| p.pid)).collect();
        if list.iter().any(|e| e.pid != 0 && !known.contains(&e.pid))
            && let Ok(now) = process::snapshot()
        {
            let owners: HashSet<u32> = list.iter().map(|e| e.pid).collect();
            for s in now.iter().filter(|s| owners.contains(&s.pid) && !known.contains(&s.pid)) {
                self.strangers.push(self.describer.describe(s));
            }
        }
        for e in list.into_iter().filter(|e| e.state == State::Connected && e.pid != 0) {
            self.polled.insert((e.pid, e.proto, e.local, e.remote, e.created), e);
        }
    }

    /// Everything about the network since the last tick.
    fn network(&mut self, batch: Option<winsentinel_core::etw::Batch>) -> Seen {
        let mut seen = Seen { dns_since: self.live.as_ref().map(|l| filetime_to_ms(l.since)), ..Default::default() };
        if let Some(b) = batch {
            self.events_received += b.received;
            self.events_dropped += b.dropped;
            (seen.contacts, seen.lookups, seen.sent) = (b.contacts, b.lookups, Some(b.sent));
        }
        match net::endpoints() {
            Ok(mut list) => {
                self.connections = Ok(list.len());
                for e in &list {
                    self.polled.remove(&(e.pid, e.proto, e.local, e.remote, e.created));
                }
                list.extend(std::mem::take(&mut self.polled).into_values());
                seen.endpoints = Some(list);
            }
            Err(e) => self.connections = Err(e.to_string()),
        }
        seen
    }

    /// Describes processes that had ended before this tick, from their start events. `owners` says
    /// which events belong to a process that was seen in some other way.
    fn ended(
        &mut self,
        starts: &[Start],
        owners: &HashMap<usize, (u32, i64)>,
        listed: &HashSet<(u32, i64)>,
    ) -> Vec<RawProcess> {
        let strangers = std::mem::take(&mut self.strangers);
        let mut out: Vec<RawProcess> =
            strangers.into_iter().filter(|p| !listed.contains(&(p.pid, p.created))).collect();
        for (i, s) in starts.iter().enumerate() {
            if let Some(id) = owners.get(&i) {
                if let Some(p) = out.iter_mut().find(|p| (p.pid, p.created) == *id) {
                    p.creator = Some(s.creator);
                }
                continue;
            }
            let path = self.describer.to_dos(&s.image);
            out.push(RawProcess {
                pid: s.pid,
                ppid: s.ppid,
                creator: Some(s.creator),
                created: s.created,
                name: paths::file_name(path.as_deref().unwrap_or(&s.image)).to_owned(),
                path,
                cmdline: s.cmdline.clone(),
                integrity: s.integrity,
                ..Default::default()
            });
        }
        // Temporary programs are often deleted after use, so a missing file means little here.
        for p in &mut out {
            p.on_disk = p.path.as_deref().and_then(util::exists).filter(|e| *e);
        }
        self.files.refresh(out.iter().filter(|p| p.on_disk.is_some()).filter_map(|p| p.path.as_deref()));
        for p in &mut out {
            p.file = p.path.as_deref().and_then(|x| self.files.get(x));
        }
        out
    }

    /// Measures everything since the last call. Meant for every 30 to 60 seconds.
    pub fn tick(&mut self) -> Result<Tick, CollectError> {
        let now = filetime_now();
        self.tick_until(now, now - EVENT_DELAY)
    }

    /// Like `tick`, but holds nothing back for a next one.
    pub fn last_tick(&mut self) -> Result<Tick, CollectError> {
        let now = filetime_now();
        if self.live.is_some() {
            std::thread::sleep(FLUSH);
        }
        self.tick_until(now, now)
    }

    fn tick_until(&mut self, now: i64, events_before: i64) -> Result<Tick, CollectError> {
        // Events first: whatever they report must be in the list below, or has ended.
        let batch = self.live.as_ref().map(|l| l.events.take(events_before));
        let after = process::snapshot()?;
        let secs = self.at.elapsed().as_secs_f64();
        self.at = Instant::now();
        let measured = match &self.counters {
            Ok(c) => c.measure(),
            Err(e) => perf::Measured {
                perf: Performance { logical_cpus: perf::cpu_count(), ..Default::default() },
                coverage: vec![Coverage::skipped(
                    "performance counters",
                    e.to_string(),
                    Some("Rebuild the counters with: lodctr /R"),
                )],
            },
        };
        let (mut perf, coverage) = (measured.perf, measured.coverage);

        let old = process::by_identity(&self.before);
        let mut known: HashMap<(u32, i64), RawProcess> =
            std::mem::take(&mut self.list).into_iter().map(|p| ((p.pid, p.created), p)).collect();
        let mut started = 0;
        let mut fresh = HashSet::new();
        for s in after.iter().filter(|s| s.pid != 0) {
            let id = (s.pid, s.created);
            let prev = old.get(&id).copied();
            started += usize::from(prev.is_none());
            let mut p = known.remove(&id).unwrap_or_else(|| {
                fresh.insert(id);
                self.describer.describe(s)
            });
            process::measure(&mut p, s, prev, secs, perf.logical_cpus);
            self.list.push(p);
        }
        let starts: Vec<Start> = batch.as_ref().map(|b| b.starts.clone()).unwrap_or_default();
        let complete = batch.as_ref().is_some_and(|b| b.dropped == 0);
        let listed: HashSet<(u32, i64)> = after.iter().chain(&self.before).map(|s| (s.pid, s.created)).collect();
        // The events of younger processes come with the next tick.
        let seen = listed.iter().copied().chain(self.strangers.iter().map(|p| (p.pid, p.created)));
        let owners = pair(&starts, &seen.filter(|id| id.1 < events_before).collect());
        let mut ended = self.ended(&starts, &owners, &listed);
        for (i, s) in starts.iter().enumerate() {
            let Some(id) = owners.get(&i) else { continue };
            if let Some(p) = self.list.iter_mut().find(|p| (p.pid, p.created) == *id) {
                p.creator = Some(s.creator);
                // The kernel's copy: a process can rewrite its own.
                p.cmdline = s.cmdline.clone().or(p.cmdline.take());
            }
        }
        let events_problem = self.live.as_mut().and_then(|l| l.verify(now, &starts, complete, fresh.iter().copied()));
        if let Some(why) = events_problem {
            self.live = None;
            self.live_error = Some(why.to_owned());
        }
        let is_new = |p: &RawProcess| fresh.contains(&(p.pid, p.created));
        let new_files = |p: &RawProcess| is_new(p) && p.on_disk != Some(false);
        self.files.refresh(self.list.iter().filter(|p| new_files(p)).filter_map(|p| p.path.as_deref()));
        for p in self.list.iter_mut().filter(|p| fresh.contains(&(p.pid, p.created))) {
            p.file = p.path.as_deref().and_then(|x| self.files.get(x));
        }
        // Events are held back for a moment, so a starter may have ended in the window before this one.
        let gone: Vec<RawProcess> = known.into_values().chain(ended.iter().cloned()).collect();
        let earlier = std::mem::replace(&mut self.gone, gone);
        let found = {
            let current = || self.list.iter().chain(&ended);
            starters(current(), earlier.iter().chain(&self.gone).chain(&self.list))
        };
        for p in self.list.iter_mut().chain(&mut ended) {
            if let Some(s) = found.get(&(p.pid, p.created)) {
                p.starter = Some(s.clone());
            }
        }
        name_gpu_users(&mut perf, &self.list);
        self.disks.clone_from(&perf.disks);
        self.before = after;
        let net = self.network(batch);
        let news = started + starts.len() + ended.len() > 0;
        Ok(Tick { secs, perf, coverage, started: started + ended.len(), ended, news, net, events_problem })
    }

    /// How complete the network data is so far.
    pub fn network_coverage(&self) -> Vec<Coverage> {
        let admin = Some("Run as administrator.");
        let events = match &self.live {
            Some(l) => {
                let lost = l.events.lost() + self.events_dropped;
                let mut detail = format!("{} events used.", self.events_received);
                if lost > 0 {
                    detail.push_str(&format!(" {lost} were lost, because there were too many at once."));
                }
                if let Some(e) = &l.events.system_error {
                    detail.push_str(&format!(" Command lines of short processes are missing: {e}."));
                }
                if lost > 0 || l.events.system_error.is_some() {
                    Coverage::partial("process, DNS and network events", detail, None)
                } else {
                    Coverage::ok("process, DNS and network events", detail)
                }
            }
            None => match &self.live_error {
                Some(e) => Coverage::skipped("process, DNS and network events", format!("Not available: {e}"), None),
                None => {
                    Coverage::skipped("process, DNS and network events", "Only administrators can read them.", admin)
                }
            },
        };
        let table = match &self.connections {
            Ok(n) if self.live.is_some() => Coverage::ok("connections", format!("{n} open connections and ports.")),
            Ok(n) => Coverage::partial(
                "connections",
                format!(
                    "{n} open connections and ports. Read every 5 seconds, so shorter ones can be missed. Names and amounts are unknown."
                ),
                admin,
            ),
            Err(e) => Coverage::skipped("connections", e.clone(), None),
        };
        vec![table, events]
    }

    /// Reads what `tick` leaves out. With `fresh`, every file is hashed and checked again.
    pub fn hourly(&mut self, fresh: bool) -> Hourly {
        let mut coverage = Vec::new();
        let mut perf = Performance { disks: self.disks.clone(), ..Default::default() };
        perf::slow(&mut perf, &mut coverage);
        perf.disks.clear(); // Only needed above, to tell which disk holds Windows.
        events::collect(&mut perf, &mut coverage);
        if fresh {
            self.updates = None;
        }
        let Setup { mut startup, posture, apps, coverage: more } = setup(self.elevated, self.updates.take());
        self.updates.clone_from(&posture.updates);
        coverage.extend(more);
        if self.live.is_none() && self.live_error.is_some() {
            // Closed by someone, or out of resources: try again.
            match Live::start(&self.tag) {
                Ok(l) => (self.live, self.live_error) = (Some(l), None),
                Err(e) => self.live_error = Some(e.to_string()),
            }
        }
        coverage.extend(self.network_coverage());

        if fresh {
            self.files.clear();
            self.describer.reload();
        }
        for p in &mut self.list {
            p.on_disk = p.path.as_deref().and_then(util::exists);
        }
        let running = self.list.iter().filter(|p| p.on_disk != Some(false)).filter_map(|p| p.path.as_deref());
        let targets = startup.iter().filter(|s| s.target_exists == Some(true)).filter_map(|s| s.target.as_deref());
        let in_use: HashSet<&str> = running.chain(targets).collect();
        self.files.refresh(in_use.iter().copied());
        self.files.retain(|p| in_use.contains(p));
        for p in &mut self.list {
            // Keep the facts from the start of a process whose file is gone now.
            if let Some(f) = p.path.as_deref().and_then(|x| self.files.get(x)) {
                p.file = Some(f);
            }
        }
        for s in &mut startup {
            s.file = s.target.as_deref().and_then(|x| self.files.get(x));
        }
        let (total, denied) = (self.list.len(), self.list.iter().filter(|p| p.denied).count());
        coverage.push(if denied == 0 {
            Coverage::ok("processes", format!("{total} processes."))
        } else {
            Coverage::partial(
                "processes",
                format!("{total} processes. User, rights or command line could not be read for {denied} of them."),
                Some("Run as administrator. A few protected processes stay closed even then."),
            )
        });
        let (files, unreadable) = (self.files.len(), self.files.unreadable());
        coverage.push(if unreadable == 0 {
            Coverage::ok("signatures and hashes", format!("{files} files in use."))
        } else {
            Coverage::partial(
                "signatures and hashes",
                format!("{files} files in use; {unreadable} could not be opened."),
                Some("Run as administrator."),
            )
        });
        Hourly { perf, startup, posture, apps, coverage }
    }
}

/// Seconds since Windows started, and how many of them the PC was asleep. Neither follows changes
/// of the system clock.
pub fn clocks() -> (i64, i64) {
    let secs = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    (secs(perf::uptime_secs()), secs(perf::asleep_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_follow_processes() {
        let mut s = Sampler::new("test sampler").unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        let t = s.tick().unwrap();
        assert!(t.secs > 1.0 && t.perf.cpu_percent.is_some());
        let me = std::process::id();
        let mine = |s: &Sampler| s.processes().iter().find(|p| p.pid == me).cloned().unwrap();
        assert!(mine(&s).file.is_some_and(|f| f.sha256.is_some()));

        // A new process is described on the next tick, and gone after it ends.
        let ping = format!(r"{}\System32\ping.exe", util::windows_dir().unwrap());
        let mut child = std::process::Command::new(ping)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let find = |s: &Sampler| s.processes().iter().find(|p| p.pid == child.id()).cloned();
        std::thread::sleep(Duration::from_millis(300));
        let t = s.tick().unwrap();
        let seen = find(&s);
        s.tick().unwrap();
        let still = find(&s);
        let id = child.id();
        child.kill().unwrap();
        child.wait().unwrap();
        s.tick().unwrap();
        let p = seen.unwrap();
        assert!(t.started >= 1 && p.cmdline.is_some_and(|c| c.contains("-n 60")) && p.file.is_some());
        assert!(still.unwrap().file.is_some(), "details are kept");
        assert!(!s.processes().iter().any(|p| p.pid == id));
    }

    /// Windows gives a free process ID to the next process at once, so in a script with many short
    /// commands two of them can have the same one within a second.
    #[test]
    fn a_reused_id_is_another_process() {
        let mut s = Sampler::new("test reuse").unwrap();
        let at = filetime_now() - 20 * SECOND;
        let ms = SECOND / 1000;
        let start = |pid, ppid, creator, after: i64| Start {
            pid,
            ppid,
            creator,
            created: at + after * ms,
            image: r"\Device\Nowhere\bash.exe".into(),
            integrity: None,
            cmdline: None,
        };
        // 1002 is used twice: 1003 was started by the second one.
        let starts = [start(1_000_002, 11, 11, 0), start(1_000_002, 22, 22, 700), start(1_000_003, 22, 1_000_002, 720)];
        let none = HashSet::new();
        let ended = s.ended(&starts, &pair(&starts, &none), &none);
        let who: Vec<_> = ended.iter().map(|p| (p.pid, p.creator, p.created - at)).collect();
        let expected =
            [(1_000_002, Some(11), 0), (1_000_002, Some(22), 700 * ms), (1_000_003, Some(1_000_002), 720 * ms)];
        assert_eq!(who, expected);
        assert!(starters(&ended, &ended).contains_key(&(1_000_003, at + 720 * ms)));

        // The second one still runs. Its time may differ a little, but the first is not taken for it.
        let running = HashSet::from([(1_000_002, at + 701 * ms)]);
        let owners = pair(&starts, &running);
        assert_eq!(owners, HashMap::from([(1, (1_000_002, at + 701 * ms))]));
        let ended = s.ended(&starts, &owners, &running);
        assert_eq!(ended.iter().map(|p| p.creator).collect::<Vec<_>>(), [Some(11), Some(1_000_002)]);
    }

    #[test]
    fn a_connection_between_two_ticks_is_kept() {
        let mut s = Sampler::new("test poll").unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        // A program that connects, stays for a moment and is gone before the tick.
        let shell = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", util::windows_dir().unwrap());
        let script = format!("$c=New-Object Net.Sockets.TcpClient('127.0.0.1',{}); [void][Console]::Read()", at.port());
        let mut child = std::process::Command::new(shell)
            .args(["-NoProfile", "-Command", &script])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (client, _) = server.accept().unwrap();
        s.poll();
        child.kill().unwrap();
        child.wait().unwrap();
        drop(client);
        let id = child.id();
        // As administrator, `tick` would leave a process this young to the next one.
        let t = s.last_tick().unwrap();
        assert!(t.net.endpoints.unwrap().iter().any(|e| e.pid == id && e.remote == Some(at)));
        let p = t.ended.iter().find(|p| p.pid == id).unwrap();
        assert!(p.cmdline.as_ref().is_some_and(|c| c.contains("TcpClient")) && p.file.is_some());
        assert!(t.news && t.started >= 1);
    }
}
