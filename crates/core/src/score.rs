//! Combines signals about one subject into a finding.

use crate::model::{Category, Confidence, Evidence, Finding, Severity, SignalRef, Suppressed};
use crate::paths::{self, Location};
use crate::raw::{FileFacts, SigState};
use crate::rules::{Context, MULTI, catalog};
use crate::text::UntrustedText;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// One suspicious trait. `weight` is how likely it is, from 0 to 100, that it means trouble by
/// itself.
#[derive(Clone, Debug)]
pub struct Signal {
    pub rule: &'static str,
    pub weight: u8,
    pub mitre: Option<&'static str>,
    /// Written by WinSentinel. Collected text belongs in `evidence`.
    pub reason: String,
    pub evidence: Vec<Evidence>,
}

impl Signal {
    pub fn new(rule: &'static str, weight: u8, reason: impl Into<String>) -> Self {
        Self { rule, weight, mitre: None, reason: reason.into(), evidence: Vec::new() }
    }
    /// Adds the MITRE ATT&CK technique.
    pub fn mitre(mut self, id: &'static str) -> Self {
        self.mitre = Some(id);
        self
    }
    /// Adds evidence.
    pub fn with(mut self, e: Evidence) -> Self {
        self.evidence.push(e);
        self
    }
}

/// Adds up signals like independent chances: 30 and 40 give 58, not 70. Many weak signals can
/// become serious, but never pass 100.
pub fn combine(signals: &[Signal]) -> u8 {
    let miss = signals.iter().fold(1.0_f64, |acc, s| acc * (1.0 - f64::from(s.weight.min(100)) / 100.0));
    // In range 0..=100 by construction.
    (100.0 * (1.0 - miss)).round() as u8
}

/// The severity for a score. `None` means too weak to report.
pub fn severity(score: u8) -> Option<Severity> {
    match score {
        90.. => Some(Severity::Critical),
        70..=89 => Some(Severity::High),
        45..=69 => Some(Severity::Medium),
        25..=44 => Some(Severity::Low),
        _ => None,
    }
}

/// One strong signal or several agreeing ones give more confidence.
fn confidence(signals: &[Signal]) -> Confidence {
    let top = signals.iter().map(|s| s.weight).max().unwrap_or(0);
    match (top, signals.len()) {
        (75.., _) | (45.., 3..) => Confidence::High,
        (45.., _) | (_, 3..) => Confidence::Medium,
        _ => Confidence::Low,
    }
}

/// First `n` hex digits of a SHA-256 over the parts, with lengths so parts can't run together.
pub fn short_hash(parts: &[&str], n: usize) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    let mut hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    hex.truncate(n);
    hex
}

/// What a finding is about.
pub struct Subject<'a> {
    pub category: Category,
    /// Raw key for the stable ID. It is hashed, never written.
    pub key: &'a str,
    pub shown: UntrustedText,
    pub pids: Vec<u32>,
}

/// Returns `None` when the combined signals are too weak to report.
pub fn finding(subject: Subject<'_>, mut signals: Vec<Signal>, context: Vec<Evidence>, now: &str) -> Option<Finding> {
    // The first signal gives the title. What a network finding is about must not hide behind an
    // odd folder that weighs more.
    let behind = |s: &Signal| subject.category == Category::Network && !s.rule.starts_with("NET-");
    signals.sort_by(|a, b| behind(a).cmp(&behind(b)).then(b.weight.cmp(&a.weight)).then(a.rule.cmp(b.rule)));
    let score = combine(&signals);
    let severity = severity(score)?;
    let top = signals.first()?;
    let rule = catalog(top.rule);
    let mut mitre: Vec<&'static str> = signals.iter().filter_map(|s| s.mitre).collect();
    mitre.sort_unstable();
    mitre.dedup();
    let mut evidence = context;
    evidence.extend(signals.iter().flat_map(|s| s.evidence.iter().cloned()));
    Some(Finding {
        id: format!("{}-{}", top.rule, short_hash(&[top.rule, subject.key], 8)),
        time_utc: now.to_owned(),
        category: subject.category,
        severity,
        confidence: confidence(&signals),
        score,
        title: rule.title,
        subject: Some(subject.shown),
        pids: subject.pids,
        reason: signals.iter().map(|s| s.reason.as_str()).collect::<Vec<_>>().join(" "),
        innocent_explanation: rule.innocent,
        next_step: rule.next,
        mitre,
        signals: signals.iter().map(|s| SignalRef { rule: s.rule, weight: s.weight }).collect(),
        evidence,
    })
}

/// What one area (processes, startup, network) saw of a program, even if it was too weak to report.
#[derive(Clone, Debug)]
pub struct Trace {
    pub category: Category,
    /// Normalized path. It is hashed or escaped before it is written.
    file: String,
    signals: Vec<Signal>,
}

impl Suppressed {
    /// Remembers signals about a program, so that weak ones from several areas can add up.
    pub(crate) fn trace(
        &mut self,
        category: Category,
        path: Option<&str>,
        file: Option<&FileFacts>,
        signals: &[Signal],
        ctx: &Context<'_>,
    ) {
        let Some(path) = path.map(paths::normalize) else { return };
        // Script hosts and signed runtimes do many unrelated things, so theirs must not be mixed.
        let shared = file.is_some_and(|f| f.sig == SigState::Valid)
            || paths::classify(&path, ctx.sys) == Location::Windows
            || !path.contains('\\');
        if !shared {
            self.traces.push(Trace { category, file: path, signals: signals.to_vec() });
        }
    }
}

/// Signs of what a file is, which every area sees again.
fn is_identity(rule: &str) -> bool {
    rule.starts_with("SIG-") || rule.starts_with("LOC-")
}

fn area(c: Category) -> &'static str {
    match c {
        Category::Startup => "at startup",
        Category::Network => "on the network",
        _ => "as a running program",
    }
}

/// Keeps the strongest trace per program and area.
pub fn remember(known: &mut Vec<Trace>, new: Vec<Trace>) {
    for t in new {
        match known.iter_mut().find(|k| k.category == t.category && k.file == t.file) {
            Some(k) if combine(&t.signals) > combine(&k.signals) => *k = t,
            Some(_) => {}
            None => known.push(t),
        }
    }
}

/// Finds programs that several areas have doubts about. Only reports one when all signs together are
/// more serious than what each area reports by itself.
pub fn together(traces: &[Trace], now: &str) -> Vec<Finding> {
    let mut files: BTreeMap<&str, BTreeMap<&'static str, &Trace>> = BTreeMap::new();
    for t in traces {
        let areas = files.entry(&t.file).or_default();
        let old = areas.entry(area(t.category)).or_insert(t);
        if combine(&t.signals) > combine(&old.signals) {
            *old = t;
        }
    }
    let mut out = Vec::new();
    for (file, areas) in files {
        let own = areas.values().filter(|t| t.signals.iter().any(|s| !is_identity(s.rule))).count();
        let starts = areas.values().any(|t| t.category == Category::Startup);
        if own == 0 || areas.len() < 2 || (own < 2 && !starts) {
            continue;
        }
        // The same sign seen twice counts once.
        let mut rules: BTreeMap<&str, Signal> = BTreeMap::new();
        for s in areas.values().flat_map(|t| &t.signals) {
            let known = rules.entry(s.rule).or_insert_with(|| s.clone());
            if s.weight > known.weight {
                *known = s.clone();
            }
        }
        let mut signals: Vec<Signal> = rules.into_values().collect();
        if starts {
            signals.push(Signal::new(MULTI, 15, "It starts automatically.").mitre("T1547"));
        }
        let score = combine(&signals);
        let best = areas.values().map(|t| combine(&t.signals)).max().unwrap_or(0);
        if score < 45 || severity(score) == severity(best) {
            continue;
        }
        let list = areas.iter().map(|(a, t)| format!("{a} ({})", combine(&t.signals))).collect::<Vec<_>>().join(", ");
        let subject =
            Subject { category: Category::Process, key: file, shown: UntrustedText::path(file), pids: Vec::new() };
        let context = vec![Evidence::fact("score_by_area", list)];
        let rule = catalog(MULTI);
        out.extend(finding(subject, signals, context, now).map(|f| Finding {
            id: format!("{MULTI}-{}", short_hash(&[MULTI, file], 8)),
            title: rule.title,
            innocent_explanation: rule.innocent,
            next_step: rule.next,
            ..f
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allow::AllowList;
    use crate::paths::SystemPaths;

    /// Feeds signs as (area, rule, weight) about one file and returns the scores of the findings.
    fn add_up(path: &str, sig: SigState, signs: &[(Category, &'static str, u8)]) -> Vec<u8> {
        let (sys, allow) = (SystemPaths::default(), AllowList::default());
        let ctx = Context { sys: &sys, allow: &allow, now: "t" };
        let file = FileFacts { sig, ..Default::default() };
        let mut all = Suppressed::default();
        for c in [Category::Process, Category::Startup, Category::Network] {
            let of: Vec<Signal> = signs.iter().filter(|s| s.0 == c).map(|s| Signal::new(s.1, s.2, "x")).collect();
            if !of.is_empty() {
                all.trace(c, Some(path), Some(&file), &of, &ctx);
            }
        }
        together(&all.traces, "t").iter().map(|f| f.score).collect()
    }

    #[test]
    fn weak_signs_from_several_areas_add_up() {
        use Category::{Network, Process, Startup};
        let own = r"C:\Users\x\AppData\Roaming\a\a.exe";
        let id = |c| [(c, "SIG-UNSIGNED", 12), (c, "LOC-WRITABLE", 8)];
        let signs =
            |more: &[(Category, &'static str, u8)]| [&id(Process)[..], &id(Startup), &id(Network), more].concat();
        // Unsigned, starts with Windows, and talks to a bare address it never used before.
        let quiet = signs(&[(Network, "NET-DIRECT-IP", 12), (Network, "NET-RARE", 10)]);
        assert_eq!(add_up(own, SigState::Unsigned, &quiet), [45]);
        // Being unsigned is still not a reason, no matter how many areas say so.
        assert!(add_up(own, SigState::Unsigned, &signs(&[])).is_empty());
        // One area alone has already reported all there is to say.
        assert!(add_up(own, SigState::Unsigned, &[(Network, "NET-LISTEN", 20), (Network, "NET-MINER", 60)]).is_empty());
        // Signed runtimes and tools of Windows do many unrelated things.
        assert!(add_up(own, SigState::Valid, &quiet).is_empty());
        assert!(add_up(r"C:\Windows\System32\cmd.exe", SigState::Unsigned, &quiet).is_empty());
    }

    #[test]
    fn a_serious_area_is_not_reported_twice() {
        use Category::{Network, Process};
        let own = r"C:\Users\x\AppData\Roaming\a\a.exe";
        let signs = [(Process, "PROC-MASQ-PATH", 75), (Network, "NET-RARE", 10)];
        assert!(add_up(own, SigState::Unsigned, &signs).is_empty());
        let signs = [(Process, "PROC-CPU", 40), (Network, "NET-LISTEN", 40)];
        assert_eq!(add_up(own, SigState::Unsigned, &signs), [64]);
    }

    fn s(w: u8) -> Signal {
        Signal::new("SIG-UNSIGNED", w, "x")
    }

    #[test]
    fn unsigned_alone_is_never_reported() {
        assert_eq!(severity(combine(&[s(12)])), None);
    }

    #[test]
    fn weak_signals_add_up() {
        assert_eq!(combine(&[s(12), s(22)]), 31);
        assert_eq!(severity(31), Some(Severity::Low));
        assert_eq!(combine(&[s(100), s(50)]), 100);
        assert_eq!(combine(&[]), 0);
    }

    #[test]
    fn hash_separates_parts() {
        assert_ne!(short_hash(&["ab", "c"], 16), short_hash(&["a", "bc"], 16));
    }
}
