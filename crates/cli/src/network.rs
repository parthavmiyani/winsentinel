//! Network tracking as `scan` and `watch` use it.

use std::collections::{HashMap, HashSet};
use winsentinel_core::model::{Finding, Suppressed};
use winsentinel_core::net::{Detail, Flow, NetRow, Program, Tracker, net_rows};
use winsentinel_core::raw::RawProcess;
use winsentinel_core::rules::{Context, network};
use winsentinel_core::text::UntrustedText;

/// The tracker, and how much of the destinations may be written down.
#[derive(Default)]
pub struct Network {
    pub tracker: Tracker,
    /// Programs with a finding. Their destinations are kept in full, as evidence.
    flagged: HashSet<UntrustedText>,
    full_domains: bool,
}

/// Adds up CPU shares of all processes of a program.
pub fn cpu_by_program<'a>(procs: impl Iterator<Item = (&'a RawProcess, f64)>) -> HashMap<String, f64> {
    let mut out = HashMap::new();
    for (p, cpu) in procs {
        *out.entry(Program::of(p).key).or_insert(0.0) += cpu;
    }
    out
}

impl Network {
    /// With `full_domains`, all destinations are kept in full, also those of browsers.
    pub fn new(full_domains: bool) -> Self {
        Self { full_domains, ..Default::default() }
    }

    /// Runs the network rules and remembers which programs have a finding.
    pub fn judge(
        &mut self,
        cpu: &HashMap<String, f64>,
        usual: &HashMap<String, u64>,
        ctx: &Context<'_>,
        suppressed: &mut Suppressed,
    ) -> Vec<Finding> {
        let view = network::View {
            flows: self.tracker.flows(),
            listeners: self.tracker.listeners().collect(),
            names: self.tracker.names(),
            cpu,
            usual_sent: usual,
        };
        let found = network::evaluate(&view, ctx, suppressed);
        self.flagged.extend(found.iter().filter_map(|f| f.subject.clone()));
        found
    }

    /// How much of the destinations of this program may be written down.
    fn detail(&self, p: &Program, ctx: &Context<'_>) -> Detail {
        if self.full_domains || self.flagged.contains(&p.shown()) { Detail::Full } else { network::detail(p, ctx) }
    }

    /// The network use of this hour, shortened to what may be written down.
    pub fn rows(&self, ctx: &Context<'_>) -> Vec<NetRow> {
        net_rows(&self.tracker.flows(), |p| self.detail(p, ctx))
    }

    /// The program and destination of a flow as they are stored.
    pub fn stored_key(&self, f: &Flow, ctx: &Context<'_>) -> (String, String, u16) {
        let to = winsentinel_core::net::shown_destination(&f.key.dest, self.detail(&f.program, ctx));
        (f.program.shown().as_str().to_owned(), to.as_str().to_owned(), f.key.port)
    }
}
