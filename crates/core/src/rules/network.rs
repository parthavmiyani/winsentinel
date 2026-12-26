//! Network rules. One finding per program, from everything it did on the network.
//!
//! A verified signature lowers the weight of behaviour that many good programs share. It never
//! hides mining, and Windows' own command tools get no such credit, because attackers use them.

use super::process::BROWSERS;
use super::{Context, effective_stem, identity_signals};
use crate::cmdline;
use crate::model::{Category, Evidence, Finding, Suppressed};
use crate::net::{Detail, Flow, Listener, Names, Program, Proto, Scope};
use crate::paths;
use crate::raw::SigState;
use crate::score::{self, Signal, Subject};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Domains of well-known pools and of services that hide a pool behind them.
const POOLS: &[&str] = &[
    "2miners.com",
    "antpool.com",
    "braiins.com",
    "c3pool.com",
    "c3pool.org",
    "ethermine.org",
    "f2pool.com",
    "flexpool.io",
    "gntl.co.uk",
    "hashcity.org",
    "hashvault.pro",
    "herominers.com",
    "hiveon.net",
    "kryptex.network",
    "luckypool.io",
    "minexmr.com",
    "minergate.com",
    "mining-dutch.nl",
    "miningocean.org",
    "miningpoolhub.com",
    "miningrigrentals.com",
    "moneroocean.stream",
    "monerohash.com",
    "nanopool.org",
    "nicehash.com",
    "poolbinance.com",
    "prohashing.com",
    "rplant.xyz",
    "slushpool.com",
    "supportxmr.com",
    "unmineable.com",
    "unminable.com",
    "viabtc.com",
    "viabtc.top",
    "woolypooly.com",
    "xmrpool.eu",
    "zergpool.com",
    "zpool.ca",
];
/// Ports that pools commonly use. Other software uses some of them too.
const POOL_PORTS: &[u16] = &[
    3333, 3334, 4444, 5555, 6666, 7777, 9999, 10_032, 10_128, 10_343, 13_333, 14_433, 14_444, 17_777, 20_128, 20_580,
    45_560, 45_700,
];
/// Tools that developers use on the network every day.
const COMMON_TOOLS: &[&str] = &["cmd", "msbuild", "powershell", "pwsh"];
const MIB: u64 = 1 << 20;

pub struct View<'a> {
    pub flows: Vec<&'a Flow>,
    pub listeners: Vec<&'a Listener>,
    pub names: Vec<Names>,
    /// CPU share by program key.
    pub cpu: &'a HashMap<String, f64>,
    /// Most bytes that a program sent in one earlier hour, by program key. Empty until the history
    /// is long enough.
    pub usual_sent: &'a HashMap<String, u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    /// A command tool of Windows: signed, but attackers use it.
    Tool,
    CommonTool,
    /// Not signed, or not validly.
    Unverified,
    /// The signature could not be checked.
    Unknown,
    Verified,
    Browser,
}

fn trust(p: &Program, ctx: &Context<'_>) -> Trust {
    let tool = effective_stem(&p.name, p.file.as_deref());
    if COMMON_TOOLS.contains(&tool.as_str()) {
        return Trust::CommonTool;
    }
    if cmdline::LOLBINS.contains(&tool.as_str()) {
        return Trust::Tool;
    }
    let allowed = p.file.as_deref().is_some_and(|f| ctx.allow.matches(&p.key, f));
    match p.signature() {
        SigState::Valid if BROWSERS.contains(&paths::stem(&p.name).as_str()) => Trust::Browser,
        SigState::Valid => Trust::Verified,
        _ if allowed => Trust::Verified,
        SigState::NotChecked => Trust::Unknown,
        _ => Trust::Unverified,
    }
}

/// What may be written about the destinations of a program without a finding.
pub fn detail(p: &Program, ctx: &Context<'_>) -> Detail {
    match trust(p, ctx) {
        Trust::Browser => Detail::Count,
        Trust::Verified => Detail::Domain,
        _ => Detail::Full,
    }
}

fn is_pool(name: &str) -> bool {
    POOLS.iter().any(|p| name.strip_suffix(p).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
}

fn address(f: &Flow) -> String {
    let dest = f.key.dest.to_string();
    // An IPv6 address needs brackets before a port.
    if dest.contains(':') { format!("[{dest}]:{}", f.key.port) } else { format!("{dest}:{}", f.key.port) }
}

/// Weights for (tool, common tool, unverified, unknown, verified). Browsers are not judged.
fn weight(t: Trust, w: [u8; 5]) -> u8 {
    let [tool, common, unverified, unknown, verified] = w;
    match t {
        Trust::Tool => tool,
        Trust::CommonTool => common,
        Trust::Unverified => unverified,
        Trust::Unknown => unknown,
        Trust::Verified => verified,
        Trust::Browser => 0,
    }
}

fn duration(secs: f64) -> String {
    if secs < 120.0 { format!("{secs:.0} seconds") } else { format!("{:.0} minutes", secs / 60.0) }
}

fn miner(t: Trust, flows: &[&Flow], cpu: f64) -> Option<Signal> {
    let pool = flows.iter().find(|f| f.active() && is_pool(&f.key.dest.to_string()));
    if let Some(f) = pool {
        let w = if t == Trust::Browser { 10 } else { 80 };
        let s = Signal::new("NET-MINER", w, "It talks to a known cryptocurrency mining pool.");
        return Some(s.mitre("T1496").with(Evidence::path("mining_pool", &address(f))));
    }
    if !matches!(t, Trust::Unverified | Trust::Unknown) {
        return None;
    }
    let f = flows.iter().find(|f| {
        f.active() && f.scope == Scope::Internet && f.key.proto == Proto::Tcp && POOL_PORTS.contains(&f.key.port)
    })?;
    let s = if cpu >= 8.0 {
        Signal::new("NET-MINER", 50, "It uses the CPU steadily and is connected to a port that mining pools use.")
            .with(Evidence::fact("cpu_percent", format!("{cpu:.0}")))
    } else {
        Signal::new("NET-MINER", 12, "It is connected to a port that mining pools use.")
    };
    Some(s.mitre("T1496").with(Evidence::path("possible_pool", &address(f))))
}

fn beacon(t: Trust, flows: &[&Flow]) -> Option<Signal> {
    flows
        .iter()
        .filter_map(|f| {
            let w = match f.scope {
                Scope::Internet => weight(t, [45, 40, 30, 15, 8]),
                _ => weight(t, [25, 15, 12, 5, 0]),
            };
            (w > 0).then(|| f.beacon().map(|b| (w, *f, b)))?
        })
        .max_by(|a, b| a.0.cmp(&b.0).then(a.2.contacts.cmp(&b.2.contacts)))
        .map(|(w, f, b)| {
            Signal::new(
                "NET-BEACON",
                w,
                format!(
                    "It contacted the same address about every {}, {} times in {}.",
                    duration(b.interval_secs),
                    b.contacts,
                    duration(b.span_secs as f64)
                ),
            )
            .mitre("T1071")
            .with(Evidence::path("regular_contact", &address(f)))
            .with(Evidence::fact("variation_percent", format!("{:.0}", b.jitter_percent)))
        })
}

fn upload(t: Trust, key: &str, flows: &[&Flow], usual: &HashMap<String, u64>) -> Option<Signal> {
    let sent = flows
        .iter()
        .filter(|f| f.scope == Scope::Internet)
        .filter_map(|f| f.sent)
        .fold(0u64, |a, b| a.saturating_add(b));
    let (w, why) = match t {
        Trust::Tool | Trust::CommonTool if sent >= 10 * MIB => {
            (40, "A Windows tool sent an unusual amount of data to the internet.")
        }
        Trust::Unverified if sent >= 50 * MIB => (30, "An unverified program sent much data to the internet."),
        // Programs that upload a lot every day are left alone.
        Trust::Verified | Trust::Unknown
            if sent >= 200 * MIB && usual.get(key).is_some_and(|u| sent / 5 >= (*u).max(MIB)) =>
        {
            (25, "It sent at least five times as much data in an hour as ever before.")
        }
        _ => return None,
    };
    let top = flows.iter().filter(|f| f.scope == Scope::Internet).max_by_key(|f| f.sent)?;
    Some(
        Signal::new("NET-UPLOAD", w, why)
            .mitre("T1041")
            .with(Evidence::fact("sent_mb_this_hour", (sent / MIB).to_string()))
            .with(Evidence::path("mostly_to", &address(top))),
    )
}

fn signals(p: &Program, flows: &[&Flow], view: &View<'_>, ctx: &Context<'_>) -> Vec<Signal> {
    let t = trust(p, ctx);
    let mut out = Vec::new();
    out.extend(miner(t, flows, view.cpu.get(&p.key).copied().unwrap_or(0.0)));
    out.extend(beacon(t, flows));
    out.extend(upload(t, &p.key, flows, view.usual_sent));

    let internet = |f: &&&Flow| f.active() && f.scope == Scope::Internet;
    let w = weight(t, [45, 12, 0, 0, 0]);
    if w > 0
        && let Some(f) = flows.iter().find(internet)
    {
        let s =
            Signal::new("NET-TOOL", w, "A Windows command tool that attackers often use connected to the internet.");
        out.push(s.mitre("T1105").with(Evidence::path("connected_to", &address(f))));
    }
    let w = weight(t, [25, 20, 12, 5, 0]);
    if w > 0
        && let Some(f) = flows.iter().filter(internet).find(|f| f.no_lookup)
    {
        let s = Signal::new("NET-DIRECT-IP", w, "It connected to an internet address without looking up a name.");
        out.push(s.mitre("T1071").with(Evidence::path("direct_address", &address(f))));
    }
    let w = weight(t, [15, 10, 10, 5, 0]);
    if w > 0
        && let Some(f) = flows.iter().filter(internet).find(|f| f.new)
    {
        let s = Signal::new("NET-RARE", w, "It contacted a destination that this program never used before.");
        out.push(s.with(Evidence::path("new_destination", &address(f))));
    }
    let open: Vec<&&Listener> =
        view.listeners.iter().filter(|l| l.program.key == p.key && l.scope != Scope::Loopback).collect();
    let w = weight(t, [55, 45, 20, 0, 0]);
    if w > 0 && !open.is_empty() {
        let ports: BTreeSet<String> = open.iter().map(|l| format!("{} {}", l.proto.label(), l.port)).collect();
        let shown: Vec<String> = ports.into_iter().take(10).collect();
        let s =
            Signal::new("NET-LISTEN", w, "It accepts connections from other devices, unless the firewall blocks them.");
        out.push(s.mitre("T1571").with(Evidence::fact("listening_ports", shown.join(", "))));
    }
    let w = weight(t, [55, 50, 50, 30, 20]);
    let tunnel = view.names.iter().filter(|n| n.program.key == p.key && n.unique >= 100 && n.avg_length >= 25);
    if w > 0
        && let Some(n) = tunnel.max_by_key(|n| n.unique)
    {
        out.push(
            Signal::new(
                "NET-DNS-TUNNEL",
                w,
                "It looked up many long, unique names below one domain, which can carry data out.",
            )
            .mitre("T1071.004")
            .with(Evidence::path("domain", &n.domain))
            .with(Evidence::fact("unique_names_this_hour", n.unique.to_string())),
        );
    }
    out
}

pub fn evaluate(view: &View<'_>, ctx: &Context<'_>, suppressed: &mut Suppressed) -> Vec<Finding> {
    let mut programs: BTreeMap<&str, (&Program, Vec<&Flow>, BTreeSet<u32>)> = BTreeMap::new();
    for f in &view.flows {
        let e = programs.entry(&f.program.key).or_insert_with(|| (&f.program, Vec::new(), BTreeSet::new()));
        e.1.push(f);
        e.2.extend(&f.pids);
    }
    for l in &view.listeners {
        let e = programs.entry(&l.program.key).or_insert_with(|| (&l.program, Vec::new(), BTreeSet::new()));
        e.2.extend(&l.pids);
    }
    for n in &view.names {
        programs.entry(&n.program.key).or_insert_with(|| (&n.program, Vec::new(), BTreeSet::new()));
    }
    let mut out = Vec::new();
    for (key, (program, flows, pids)) in programs {
        let mut found = signals(program, &flows, view, ctx);
        if found.is_empty() {
            continue;
        }
        if program.path.is_some() {
            found.extend(identity_signals(&program.key, program.file.as_deref(), ctx).0);
        }
        suppressed.trace(Category::Network, program.path.as_deref(), program.file.as_deref(), &found, ctx);
        let mut context = vec![Evidence::fact("signature", program.signature().label())];
        if let Some(s) = program.file.as_ref().and_then(|f| f.signer.as_deref()) {
            context.push(Evidence::path("signer", s));
        }
        if let Some(h) = program.file.as_ref().and_then(|f| f.sha256.clone()) {
            context.push(Evidence::fact("sha256", h));
        }
        // The key is the program alone, so a new destination doesn't make a new finding.
        let subject = Subject {
            category: Category::Network,
            key: &format!("net|{key}"),
            shown: program.shown(),
            pids: pids.into_iter().collect(),
        };
        match score::finding(subject, found, context, ctx.now) {
            Some(f) => out.push(f),
            None => suppressed.weak_signal_subjects += 1,
        }
    }
    out
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
