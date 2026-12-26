//! Who talks to whom: joins connections, DNS answers and processes, and looks for regular contacts.
//!
//! Metadata only. Packet contents are never seen here.

use crate::clock;
use crate::paths;
use crate::raw::{FileFacts, RawProcess, SigState};
use crate::text::UntrustedText;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

const MAX_FLOWS: usize = 5_000;
const MAX_NAMES: usize = 20_000;
const MAX_OPEN: usize = 50_000;
const MAX_LISTENERS: usize = 2_000;
const MAX_TUNNELS: usize = 1_000;
const MAX_UNIQUE_NAMES: usize = 5_000;
const MAX_TIMES: usize = 64;
const MAX_PIDS: usize = 16;
const HOUR_MS: i64 = 3_600_000;
/// Times of contacts are kept this long, so that slow beacons can still show a pattern.
const KEEP_FLOW_MS: i64 = 48 * HOUR_MS;
const KEEP_NAME_MS: i64 = 24 * HOUR_MS;
/// The same connection seen by two sources differs by less than this.
const SAME_CONTACT_MS: i64 = 3_000;
/// Windows hands out these ports to clients. A UDP socket there is not a service.
const FIRST_CLIENT_PORT: u16 = 49_152;

/// The protocol of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// How far away an address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Loopback,
    /// `0.0.0.0` or `::`. For a listening port: every network.
    Unspecified,
    /// Home network, VPN, WSL and Docker networks, multicast.
    Local,
    Internet,
}

impl Scope {
    /// The scope of an address.
    pub fn of(ip: IpAddr) -> Self {
        let ip = canonical(ip);
        if ip.is_loopback() {
            return Self::Loopback;
        }
        if ip.is_unspecified() {
            return Self::Unspecified;
        }
        let local = match ip {
            IpAddr::V4(v) => {
                let [a, b, ..] = v.octets();
                // 100.64/10 is used by providers and VPNs; 224 and up is multicast and reserved.
                v.is_private() || v.is_link_local() || a == 0 || a >= 224 || (a == 100 && (64..128).contains(&b))
            }
            IpAddr::V6(v) => {
                let first = v.segments()[0];
                v.is_multicast() || first & 0xFE00 == 0xFC00 || first & 0xFFC0 == 0xFE80
            }
        };
        if local { Self::Local } else { Self::Internet }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Loopback => "this PC only",
            Self::Unspecified => "all networks",
            Self::Local => "local network",
            Self::Internet => "internet",
        }
    }
}

/// Writes an IPv4 address inside an IPv6 one as plain IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// What a row of the connection table stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Listening,
    /// Open, opening or closing.
    Connected,
}

/// A row of the Windows connection table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub proto: Proto,
    pub state: State,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    /// 0 when the owner has closed it.
    pub pid: u32,
    /// Unix milliseconds; 0 when unknown.
    pub created: i64,
}

/// A program on this PC started to talk to someone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contact {
    /// Unix milliseconds.
    pub time: i64,
    pub pid: u32,
    pub proto: Proto,
    pub local_port: u16,
    pub remote: SocketAddr,
}

/// An answered DNS question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub time: i64,
    pub pid: u32,
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

impl Lookup {
    /// `results` is the text Windows writes: addresses and other records, separated by `;`.
    pub fn new(time: i64, pid: u32, name: &str, results: &str) -> Option<Self> {
        let name = name.trim_end_matches('.').to_lowercase();
        if name.is_empty() || name.len() > 255 {
            return None;
        }
        let mut addresses: Vec<IpAddr> =
            results.split(';').take(64).filter_map(|r| r.trim().parse().ok()).map(canonical).collect();
        addresses.dedup();
        Some(Self { time, pid, name, addresses })
    }
}

/// The part of a domain that someone registered: `example.co.uk` for `a.b.example.co.uk`.
/// An estimate without the public suffix list.
pub fn base_domain(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.').map(|(i, _)| i);
    let (Some(last), Some(second)) = (dots.next(), dots.next()) else { return name };
    let (tld, sld) = (name.len() - last - 1, last - second - 1);
    let cut = if tld == 2 && sld <= 3 { dots.next() } else { Some(second) };
    cut.map_or(name, |i| name.get(i + 1..).unwrap_or(name))
}

/// The program behind a process. All processes of one program file share its flows.
#[derive(Clone, Debug)]
pub struct Program {
    /// Normalized path, or the lower-case name when the path is unknown.
    pub key: String,
    pub name: String,
    pub path: Option<String>,
    pub file: Option<Arc<FileFacts>>,
}

impl Program {
    /// The program that this process runs.
    pub fn of(p: &RawProcess) -> Self {
        Self {
            key: p.path.as_deref().map_or_else(|| p.name.to_lowercase(), paths::normalize),
            name: p.name.clone(),
            path: p.path.clone(),
            file: p.file.clone(),
        }
    }

    /// State of the signature of the program file.
    pub fn signature(&self) -> SigState {
        self.file.as_ref().map_or(SigState::NotChecked, |f| f.sig)
    }

    /// Path or name, cleaned for output.
    pub fn shown(&self) -> UntrustedText {
        UntrustedText::path(self.path.as_deref().unwrap_or(&self.name))
    }
}

/// The other side of a connection: its name if a DNS answer explains the address, else the address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dest {
    Name(String),
    Ip(IpAddr),
}

impl std::fmt::Display for Dest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name(n) => f.write_str(n),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Tells flows apart: who, to whom, and how.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub program: String,
    pub dest: Dest,
    pub proto: Proto,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub key: FlowKey,
    pub program: Arc<Program>,
    pub ip: IpAddr,
    pub scope: Scope,
    pub pids: BTreeSet<u32>,
    /// In this hour.
    pub contacts: u32,
    /// Most connections open at once in this hour.
    pub open: u32,
    /// Bytes in this hour; `None` when not measured.
    pub sent: Option<u64>,
    /// No DNS answer explains this address, although one would have been seen.
    pub no_lookup: bool,
    /// Never seen before, and the history is long enough for that to mean something.
    pub new: bool,
    times: VecDeque<i64>,
    last: i64,
}

impl Flow {
    /// Whether anything happened in this hour.
    pub fn active(&self) -> bool {
        self.contacts > 0 || self.open > 0 || self.sent.is_some()
    }

    /// The rhythm of the contacts, if there is one.
    pub fn beacon(&self) -> Option<Beacon> {
        beacon(&self.times.iter().copied().collect::<Vec<_>>())
    }
}

/// A port on which a program accepts connections.
#[derive(Clone, Debug)]
pub struct Listener {
    pub program: Arc<Program>,
    pub proto: Proto,
    pub port: u16,
    pub scope: Scope,
    pub pids: BTreeSet<u32>,
    last: i64,
}

/// Many different names below one domain: data can be smuggled out in DNS questions.
#[derive(Clone, Debug)]
pub struct Names {
    pub program: Arc<Program>,
    pub domain: String,
    pub unique: usize,
    pub avg_length: usize,
}

/// A steady rhythm of contacts, as programs that wait for orders have.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Beacon {
    pub interval_secs: f64,
    /// Typical deviation from the interval.
    pub jitter_percent: f64,
    pub contacts: usize,
    pub span_secs: i64,
}

fn median(sorted: &[f64]) -> f64 {
    let mid = sorted.len() / 2;
    match (sorted.get(mid), mid.checked_sub(1).and_then(|m| sorted.get(m))) {
        (Some(a), Some(b)) if sorted.len().is_multiple_of(2) => f64::midpoint(*a, *b),
        (Some(a), _) => *a,
        _ => 0.0,
    }
}

/// Looks for a steady rhythm in contact times (milliseconds, any order).
///
/// Uses medians, so a few odd contacts don't hide the rhythm. Few contacts can look regular by
/// chance, so they must be steadier. In a simulation with random pauses, these limits gave false
/// alarms for 0.3% of the series or less. A beacon that varies its pause by a fifth is always
/// found, and one that varies it by half after 30 contacts.
pub fn beacon(times: &[i64]) -> Option<Beacon> {
    const BURST_MS: i64 = 5_000;
    const MIN_CONTACTS: usize = 10;
    const MIN_SPAN_MS: i64 = 600_000;
    let mut t = times.to_vec();
    t.sort_unstable();
    // Several connections at once are one contact.
    let mut merged: Vec<i64> = Vec::with_capacity(t.len());
    let mut last = i64::MIN;
    for x in t {
        if x.saturating_sub(last) > BURST_MS {
            merged.push(x);
        }
        last = x;
    }
    let span = merged.last()? - merged.first()?;
    if merged.len() < MIN_CONTACTS || span < MIN_SPAN_MS {
        return None;
    }
    let raw: Vec<f64> = merged.windows(2).filter_map(|w| Some((w.get(1)? - w.first()?) as f64)).collect();
    let sorted = |mut v: Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v
    };
    let first_guess = median(&sorted(raw.clone()));
    if !(10_000.0..=6.0 * HOUR_MS as f64).contains(&first_guess) {
        return None;
    }
    // One or two contacts in a row can be missed, which gives twice or three times the interval.
    let steps = sorted(
        raw.iter()
            .map(|&x| match (x / first_guess).round() {
                k if (2.0..=3.0).contains(&k) => x / k,
                _ => x,
            })
            .collect(),
    );
    let middle = median(&steps);
    let off = sorted(steps.iter().map(|x| (x - middle).abs()).collect());
    let jitter = median(&off) / middle;
    let near = off.iter().filter(|d| **d <= middle * 0.4).count() as f64 / off.len() as f64;
    let (max_jitter, min_near) = match merged.len() {
        ..20 => (0.12, 0.9),
        20..30 => (0.18, 0.85),
        _ => (0.25, 0.8),
    };
    (jitter <= max_jitter && near >= min_near).then_some(Beacon {
        interval_secs: middle / 1000.0,
        jitter_percent: jitter * 100.0,
        contacts: merged.len(),
        span_secs: span / 1000,
    })
}

/// What the collectors saw since the last tick.
#[derive(Debug, Default)]
pub struct Seen {
    /// `None` when the connection table could not be read.
    pub endpoints: Option<Vec<Endpoint>>,
    pub contacts: Vec<Contact>,
    pub lookups: Vec<Lookup>,
    /// `None` when traffic is not measured.
    pub sent: Option<Vec<(u32, Proto, SocketAddr, u64)>>,
    /// Since when every DNS answer is seen (Unix milliseconds). `None` when they are not.
    pub dns_since: Option<i64>,
}

struct Owner {
    created: i64,
    seen: i64,
    program: Arc<Program>,
}

#[derive(Default)]
struct Tunnel {
    names: HashSet<String>,
    letters: usize,
}

/// Remembers contacts, names and listening ports over time, and joins them with the programs behind
/// them.
#[derive(Default)]
pub struct Tracker {
    owners: HashMap<u32, Vec<Owner>>,
    open: HashMap<(u32, Proto, u16, SocketAddr), (i64, i64)>,
    names: HashMap<IpAddr, (String, i64)>,
    own_names: HashMap<(u32, IpAddr), (String, i64)>,
    flows: HashMap<FlowKey, Flow>,
    listeners: BTreeMap<(String, Proto, u16, Scope), Listener>,
    tunnels: HashMap<(String, String), (Arc<Program>, Tunnel)>,
    dns_since: Option<i64>,
    changed: bool,
    /// Contacts whose program had already ended.
    pub unknown: u64,
    /// Contacts left out because of the limits.
    pub skipped: u64,
}

impl Tracker {
    /// `procs` must hold running processes and those that ended since the last call.
    pub fn observe<'a>(&mut self, now: i64, procs: impl Iterator<Item = &'a RawProcess>, seen: Seen) {
        self.dns_since = seen.dns_since;
        self.update_owners(now, procs);
        for l in seen.lookups {
            self.add_lookup(l);
        }
        for c in seen.contacts {
            self.add_contact(now, &c);
        }
        if let Some(list) = seen.endpoints {
            self.add_endpoints(now, &list);
        }
        for (pid, proto, remote, bytes) in seen.sent.into_iter().flatten() {
            if let Some(f) = self.flow(now, now, pid, proto, remote) {
                f.sent = Some(f.sent.unwrap_or(0).saturating_add(bytes));
            }
        }
        self.forget(now);
    }

    fn update_owners<'a>(&mut self, now: i64, procs: impl Iterator<Item = &'a RawProcess>) {
        for p in procs {
            let created = if p.created > 0 { clock::filetime_to_ms(p.created) } else { 0 };
            let list = self.owners.entry(p.pid).or_default();
            match list.iter_mut().find(|o| o.created == created) {
                Some(o) => {
                    o.seen = now;
                    if o.program.signature() != p.file.as_ref().map_or(SigState::NotChecked, |f| f.sig) {
                        o.program = Arc::new(Program::of(p));
                    }
                }
                None => list.push(Owner { created, seen: now, program: Arc::new(Program::of(p)) }),
            }
        }
    }

    /// The process that had this PID at that time. PIDs are reused.
    fn owner(&self, pid: u32, time: i64) -> Option<&Owner> {
        self.owners.get(&pid)?.iter().filter(|o| o.created <= time + SAME_CONTACT_MS).max_by_key(|o| o.created)
    }

    fn add_lookup(&mut self, l: Lookup) {
        if let Some(program) = self.owner(l.pid, l.time).map(|o| o.program.clone()) {
            let domain = base_domain(&l.name).to_owned();
            let below = l.name.len().saturating_sub(domain.len() + 1);
            let key = (program.key.clone(), domain);
            if below > 0 && (self.tunnels.len() < MAX_TUNNELS || self.tunnels.contains_key(&key)) {
                let (_, t) = self.tunnels.entry(key).or_insert_with(|| (program, Tunnel::default()));
                if t.names.len() < MAX_UNIQUE_NAMES && t.names.insert(l.name.clone()) {
                    t.letters += below;
                }
            }
        }
        for ip in l.addresses {
            if self.names.len() < MAX_NAMES || self.names.contains_key(&ip) {
                self.names.insert(ip, (l.name.clone(), l.time));
            }
            if self.own_names.len() < MAX_NAMES || self.own_names.contains_key(&(l.pid, ip)) {
                self.own_names.insert((l.pid, ip), (l.name.clone(), l.time));
            }
        }
    }

    /// The flow of the process that had this PID at the time `at`.
    fn flow(&mut self, now: i64, at: i64, pid: u32, proto: Proto, remote: SocketAddr) -> Option<&mut Flow> {
        let ip = canonical(remote.ip());
        let scope = Scope::of(ip);
        if matches!(scope, Scope::Loopback | Scope::Unspecified) || pid == 0 {
            return None;
        }
        let Some((program, created)) = self.owner(pid, at).map(|o| (o.program.clone(), o.created)) else {
            self.unknown += 1;
            return None;
        };
        // A name that this process asked for itself says more than one asked for by another.
        let name = self.own_names.get(&(pid, ip)).or_else(|| self.names.get(&ip)).map(|(n, _)| n.clone());
        let no_lookup = name.is_none() && self.dns_since.is_some_and(|since| created > since);
        let key = FlowKey {
            program: program.key.clone(),
            dest: name.map_or(Dest::Ip(ip), Dest::Name),
            proto,
            port: remote.port(),
        };
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&key) {
            self.skipped += 1;
            return None;
        }
        let changed = &mut self.changed;
        let f = self.flows.entry(key.clone()).or_insert_with(|| {
            *changed = true;
            Flow {
                key,
                program: program.clone(),
                ip,
                scope,
                pids: BTreeSet::new(),
                contacts: 0,
                open: 0,
                sent: None,
                no_lookup,
                new: false,
                times: VecDeque::new(),
                last: now,
            }
        });
        f.program = program;
        f.ip = ip;
        f.last = now;
        if f.pids.len() < MAX_PIDS {
            f.pids.insert(pid);
        }
        Some(f)
    }

    fn add_contact(&mut self, now: i64, c: &Contact) {
        let id = (c.pid, c.proto, c.local_port, c.remote);
        if let Some((time, seen)) = self.open.get_mut(&id) {
            *seen = now;
            if (*time - c.time).abs() < SAME_CONTACT_MS {
                return;
            }
        }
        if self.open.len() < MAX_OPEN || self.open.contains_key(&id) {
            self.open.insert(id, (c.time, now));
        }
        if let Some(f) = self.flow(now, c.time, c.pid, c.proto, c.remote) {
            f.contacts = f.contacts.saturating_add(1);
            f.times.push_back(c.time);
            if f.times.len() > MAX_TIMES {
                f.times.pop_front();
            }
        }
    }

    fn add_endpoints(&mut self, now: i64, list: &[Endpoint]) {
        let listening: HashSet<(Proto, u16)> =
            list.iter().filter(|e| e.state == State::Listening).map(|e| (e.proto, e.local.port())).collect();
        let mut open: HashMap<(u32, Proto, SocketAddr), u32> = HashMap::new();
        for e in list.iter().filter(|e| e.pid != 0) {
            match (e.state, e.remote) {
                (State::Listening, _) => self.add_listener(now, e),
                // A connection to a listening port was opened by the other side.
                (State::Connected, Some(remote)) if !listening.contains(&(e.proto, e.local.port())) => {
                    let id = (e.pid, e.proto, e.local.port(), remote);
                    let known = self.open.get(&id).map(|(t, _)| *t);
                    let time = if e.created > 0 { e.created } else { known.unwrap_or(now) };
                    let c = Contact { time, pid: e.pid, proto: e.proto, local_port: e.local.port(), remote };
                    self.add_contact(now, &c);
                    *open.entry((e.pid, e.proto, remote)).or_default() += 1;
                }
                _ => {}
            }
        }
        for ((pid, proto, remote), n) in open {
            if let Some(f) = self.flow(now, now, pid, proto, remote) {
                f.open = f.open.max(n);
            }
        }
    }

    fn add_listener(&mut self, now: i64, e: &Endpoint) {
        if e.proto == Proto::Udp && e.local.port() >= FIRST_CLIENT_PORT {
            return;
        }
        let Some(program) = self.owner(e.pid, now).map(|o| o.program.clone()) else { return };
        let scope = Scope::of(e.local.ip());
        let key = (program.key.clone(), e.proto, e.local.port(), scope);
        if self.listeners.len() >= MAX_LISTENERS && !self.listeners.contains_key(&key) {
            self.skipped += 1;
            return;
        }
        let changed = &mut self.changed;
        let l = self.listeners.entry(key).or_insert_with(|| {
            *changed = true;
            Listener {
                program: program.clone(),
                proto: e.proto,
                port: e.local.port(),
                scope,
                pids: BTreeSet::new(),
                last: now,
            }
        });
        l.program = program;
        l.last = now;
        if l.pids.len() < MAX_PIDS {
            l.pids.insert(e.pid);
        }
    }

    fn forget(&mut self, now: i64) {
        // Two hours, so that a process that ended still explains contacts that are reported late.
        self.owners.retain(|_, list| {
            list.retain(|o| o.seen > now - 2 * HOUR_MS);
            !list.is_empty()
        });
        self.open.retain(|_, (_, seen)| *seen > now - HOUR_MS);
        self.names.retain(|_, (_, t)| *t > now - KEEP_NAME_MS);
        self.own_names.retain(|_, (_, t)| *t > now - KEEP_NAME_MS);
        self.flows.retain(|_, f| f.last > now - KEEP_FLOW_MS);
    }

    /// Whether a new destination or listening port appeared since the last call.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// All flows, also those that were quiet in this hour. Ordered, so output is stable.
    pub fn flows(&self) -> Vec<&Flow> {
        let mut v: Vec<&Flow> = self.flows.values().collect();
        v.sort_by(|a, b| a.key.cmp(&b.key));
        v
    }

    /// All listening ports seen in the last hour.
    pub fn listeners(&self) -> impl Iterator<Item = &Listener> {
        self.listeners.values()
    }

    /// How many names each program asked for below each domain in this hour.
    pub fn names(&self) -> Vec<Names> {
        self.tunnels
            .iter()
            .filter(|(_, (_, t))| !t.names.is_empty())
            .map(|((_, domain), (program, t))| Names {
                program: program.clone(),
                domain: domain.clone(),
                unique: t.names.len(),
                avg_length: t.letters / t.names.len().max(1),
            })
            .collect()
    }

    /// Marks the flows for which `is_new` returns true.
    pub fn mark_new(&mut self, is_new: impl Fn(&Flow) -> bool) {
        for f in self.flows.values_mut() {
            f.new = is_new(f);
        }
    }

    /// Starts a new hour. Contact times stay, because a rhythm can span hours.
    pub fn next_hour(&mut self, now: i64) {
        for f in self.flows.values_mut() {
            (f.contacts, f.open, f.sent, f.new) = (0, 0, None, false);
        }
        self.listeners.retain(|_, l| l.last > now - HOUR_MS);
        self.tunnels.clear();
        self.unknown = 0;
        self.skipped = 0;
    }
}

/// One line of the history: what a program did with one destination during an hour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetRow {
    pub program: UntrustedText,
    pub destination: UntrustedText,
    pub protocol: Proto,
    pub port: u16,
    pub scope: Scope,
    pub contacts: u32,
    pub open_max: u32,
    pub sent_bytes: Option<u64>,
}

/// A listening port, ready to be written.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ListenRow {
    pub program: UntrustedText,
    pub protocol: Proto,
    pub port: u16,
    pub scope: Scope,
}

/// How much of a destination may reach the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    Full,
    /// Only the registered domain, without what stands before it.
    Domain,
    /// Nothing about where, only how much.
    Count,
}

/// Written in place of the destination when only the amount is kept.
pub const HIDDEN: &str = "(web browsing)";

/// Destination as written to disk.
pub fn shown_destination(dest: &Dest, detail: Detail) -> UntrustedText {
    match (detail, dest) {
        (Detail::Count, _) => UntrustedText::path(HIDDEN),
        (Detail::Domain, Dest::Name(n)) => UntrustedText::path(base_domain(n)),
        _ => UntrustedText::path(&dest.to_string()),
    }
}

/// Rows for the history. Destinations that look the same after shortening are added up.
pub fn net_rows(flows: &[&Flow], detail: impl Fn(&Program) -> Detail) -> Vec<NetRow> {
    let mut rows: BTreeMap<(UntrustedText, UntrustedText, Proto, u16, Scope), NetRow> = BTreeMap::new();
    for f in flows.iter().filter(|f| f.active()) {
        let program = f.program.shown();
        let destination = shown_destination(&f.key.dest, detail(&f.program));
        let key = (program.clone(), destination.clone(), f.key.proto, f.key.port, f.scope);
        let r = rows.entry(key).or_insert_with(|| NetRow {
            program,
            destination,
            protocol: f.key.proto,
            port: f.key.port,
            scope: f.scope,
            contacts: 0,
            open_max: 0,
            sent_bytes: None,
        });
        r.contacts = r.contacts.saturating_add(f.contacts);
        r.open_max = r.open_max.saturating_add(f.open);
        if let Some(s) = f.sent {
            r.sent_bytes = Some(r.sent_bytes.unwrap_or(0).saturating_add(s));
        }
    }
    let mut out: Vec<NetRow> = rows.into_values().collect();
    out.sort_by_key(|r| std::cmp::Reverse((r.sent_bytes, r.contacts)));
    out
}

/// Rows for the report. Ports of several processes of one program are listed once.
pub fn listen_rows<'a>(listeners: impl Iterator<Item = &'a Listener>) -> Vec<ListenRow> {
    let set: BTreeSet<ListenRow> = listeners
        .map(|l| ListenRow { program: l.program.shown(), protocol: l.proto, port: l.port, scope: l.scope })
        .collect();
    set.into_iter().collect()
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
