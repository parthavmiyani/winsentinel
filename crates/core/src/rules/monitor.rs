//! Rules about the monitoring itself. Malware that notices a monitor stops it or edits its log.

use super::Context;
use crate::history::{Gap, GapReason};
use crate::model::{Category, Evidence, Finding};
use crate::score::{self, Signal, Subject};
use crate::text::UntrustedText;

fn finding(signal: Signal, evidence: Vec<Evidence>, ctx: &Context<'_>) -> Option<Finding> {
    let subject = Subject {
        category: Category::Monitoring,
        key: signal.rule,
        shown: UntrustedText::path("WinSentinel"),
        pids: Vec::new(),
    };
    score::finding(subject, vec![signal], evidence, ctx.now)
}

pub fn gap(g: &Gap, ctx: &Context<'_>) -> Option<Finding> {
    let reason = match g.reason {
        GapReason::EndedUnexpectedly => {
            "Monitoring stopped without a proper end while the PC stayed on, so nothing was recorded for a time."
        }
        GapReason::ClockChanged => "The system clock jumped, so times in the log may be wrong around this point.",
        GapReason::StorageError => "The log could not be written for a time, so records are missing.",
        GapReason::NotRunning | GapReason::PcOff | GapReason::Suspended | GapReason::Delayed => return None,
    };
    let s = Signal::new("LOG-GAP", 30, reason).mitre("T1562.001");
    finding(s, vec![Evidence::fact("seconds_missing", (g.to - g.from).to_string())], ctx)
}

/// `problems` are written by WinSentinel and hold no collected text.
pub fn chain(problems: &[String], ctx: &Context<'_>) -> Option<Finding> {
    let first = problems.first()?;
    let s = Signal::new("LOG-CHAIN", 80, format!("The log files fail their integrity check: {first}"))
        .mitre("T1070")
        .with(Evidence::fact("problems", problems.len().to_string()));
    finding(s, Vec::new(), ctx)
}

/// `why` is written by WinSentinel.
pub fn events_lost(why: &str, ctx: &Context<'_>) -> Option<Finding> {
    let s = Signal::new("LOG-EVENTS", 45, format!("Windows events stopped reaching WinSentinel: {why}"));
    finding(s.mitre("T1562.006"), Vec::new(), ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allow::AllowList;
    use crate::model::Severity;
    use crate::paths::SystemPaths;

    #[test]
    fn only_unexplained_gaps_are_reported() {
        let (sys, allow) = (SystemPaths::default(), AllowList::default());
        let ctx = Context { sys: &sys, allow: &allow, now: "t" };
        for r in GapReason::ALL {
            let f = gap(&Gap { from: 0, to: 60, reason: r }, &ctx);
            let expected =
                matches!(r, GapReason::EndedUnexpectedly | GapReason::ClockChanged | GapReason::StorageError);
            assert_eq!(f.is_some(), expected, "{r:?}");
        }
    }

    #[test]
    fn a_broken_log_is_serious() {
        let (sys, allow) = (SystemPaths::default(), AllowList::default());
        let ctx = Context { sys: &sys, allow: &allow, now: "t" };
        assert!(chain(&[], &ctx).is_none());
        assert_eq!(chain(&["entry 5 was changed".into()], &ctx).map(|f| f.severity), Some(Severity::High));
    }
}
