//! Programs you may not need, with what they really cost.
//!
//! The advice goes by name, which is fine for "do I need this", but says nothing about trust.

use super::Context;
use crate::model::{Advice, AppRecord, Category, Evidence, Finding};
use crate::paths;
use crate::raw::{RawApp, RawApps, RawProcess, RawStartup, StartupKind};
use crate::score::{self, Signal, Subject};
use crate::text::UntrustedText;
use std::collections::{BTreeMap, BTreeSet};

const MAX_LISTED: usize = 8;
const UNUSED: i64 = 60 * 86_400;
const MANY_UPDATERS: usize = 4;

use Advice::{Keep, Optional, SafeToRemove};

type Row = (&'static str, Advice, &'static str);

/// Store apps by the start of their package name, in lower case.
const STORE: &[Row] = &[
    ("microsoft.bing", SafeToRemove, "News, weather and search tiles"),
    ("microsoft.microsoftsolitairecollection", SafeToRemove, "Game with advertising"),
    ("microsoft.microsoft3dviewer", SafeToRemove, "Discontinued"),
    ("microsoft.3dbuilder", SafeToRemove, "Discontinued"),
    ("microsoft.print3d", SafeToRemove, "Discontinued"),
    ("microsoft.mixedreality.portal", SafeToRemove, "Discontinued; for headsets only"),
    ("microsoft.people", SafeToRemove, "Discontinued"),
    ("microsoft.gethelp", SafeToRemove, "Support app"),
    ("microsoft.getstarted", SafeToRemove, "Tips app"),
    ("microsoft.windowsfeedbackhub", SafeToRemove, "Feedback app"),
    ("microsoft.microsoftofficehub", SafeToRemove, "Advertises Office"),
    ("microsoft.skypeapp", SafeToRemove, "Discontinued"),
    ("microsoft.windowsmaps", SafeToRemove, "Discontinued"),
    ("microsoft.messaging", SafeToRemove, "Discontinued"),
    ("microsoft.oneconnect", SafeToRemove, "Discontinued"),
    ("microsoft.549981c3f5f10", SafeToRemove, "Cortana, discontinued"),
    ("microsoft.windows.devhome", SafeToRemove, "Discontinued"),
    ("microsoft.advertising", SafeToRemove, "Advertising component"),
    ("microsoft.zunevideo", SafeToRemove, "Films app"),
    ("microsoftcorporationii.microsoftfamily", SafeToRemove, "Parental controls"),
    ("clipchamp.", Optional, "Video editor"),
    ("king.com", SafeToRemove, "Preinstalled game"),
    ("facebook.", Optional, "Social media app"),
    ("microsoft.linkedin", SafeToRemove, "Preinstalled advertising"),
    ("7ee7776c.linkedin", SafeToRemove, "Preinstalled advertising"),
    ("spotifyab.", Optional, "Music app"),
    ("microsoft.todos", Optional, "Task list"),
    ("microsoft.powerautomatedesktop", Optional, "Automation tool"),
    ("microsoft.outlookforwindows", Optional, "Mail app"),
    ("microsoft.windowscommunicationsapps", Optional, "Old mail and calendar app"),
    ("microsoft.zunemusic", Optional, "Media player"),
    ("microsoft.yourphone", Optional, "Link to your phone"),
    ("microsoft.copilot", Optional, "AI assistant"),
    ("microsoftwindows.client.webexperience", Optional, "Widgets"),
    ("microsoft.xbox", Optional, "Needed for Game Bar and Xbox games"),
    ("microsoft.gamingapp", Optional, "Xbox app"),
    ("msteams", Optional, "Chat and meetings"),
    ("microsoft.windowsalarms", Optional, "Clock"),
    ("microsoft.windowssoundrecorder", Optional, "Recorder"),
    ("microsoft.windowscamera", Optional, "Camera"),
    ("microsoft.microsoftstickynotes", Optional, "Notes"),
    ("microsoft.windowsstore", Keep, "Needed to update apps"),
    ("microsoft.desktopappinstaller", Keep, "winget"),
    ("microsoft.storepurchaseapp", Keep, "Part of the Store"),
    ("microsoft.sechealthui", Keep, "Windows Security"),
    ("microsoft.windowsterminal", Keep, "Terminal"),
    ("microsoft.windowsnotepad", Keep, "Notepad"),
    ("microsoft.windowscalculator", Keep, "Calculator"),
    ("microsoft.windows.photos", Keep, "Opens pictures"),
    ("microsoft.paint", Keep, "Paint"),
    ("microsoft.screensketch", Keep, "Snipping Tool"),
];

/// Desktop programs by a part of their name, in lower case. The first match counts.
const DESKTOP: &[Row] = &[
    ("installation assistant", SafeToRemove, "Leftover of a Windows upgrade"),
    ("pc health check", SafeToRemove, "One-time check"),
    ("update health tools", SafeToRemove, "Leftover of Windows Update"),
    ("silverlight", SafeToRemove, "No security updates any more"),
    ("flash player", SafeToRemove, "No security updates any more"),
    ("quicktime", SafeToRemove, "No security updates any more"),
    ("mcafee", SafeToRemove, "Often preinstalled as a trial; Defender takes over"),
    ("webadvisor", SafeToRemove, "Often preinstalled"),
    ("norton", Optional, "Often preinstalled as a trial; Defender takes over"),
    ("wildtangent", SafeToRemove, "Preinstalled games"),
    ("driver booster", SafeToRemove, "Windows Update brings drivers"),
    ("driver easy", SafeToRemove, "Windows Update brings drivers"),
    ("driverpack", SafeToRemove, "Windows Update brings drivers"),
    ("advanced systemcare", SafeToRemove, "Tuning tools rarely help"),
    ("web companion", SafeToRemove, "Often bundled without asking"),
    ("toolbar", SafeToRemove, "Often bundled without asking"),
    ("bonjour", Optional, "Finds Apple devices"),
    ("ccleaner", Optional, "Windows cleans up by itself"),
    ("supportassist", Optional, "Maker's support tool"),
    ("dell update", Optional, "Maker's update tool"),
    ("hp support", Optional, "Maker's support tool"),
    ("lenovo vantage", Optional, "Maker's support tool"),
    ("myasus", Optional, "Maker's support tool"),
    ("armoury crate", Optional, "Maker's tool for lights and fans"),
    ("geforce experience", Optional, "Not needed for the graphics driver"),
    ("time doctor", Optional, "Records what you do for an employer"),
    ("mouse jiggler", Optional, "Keeps the PC awake"),
    ("mousejiggler", Optional, "Keeps the PC awake"),
    ("touch vpn", Optional, "Free VPN; its operator can see your traffic"),
    ("touchvpn", Optional, "Free VPN; its operator can see your traffic"),
    ("teamviewer", Optional, "Remote control; remove it if you don't use it"),
    ("anydesk", Optional, "Remote control; remove it if you don't use it"),
    ("vanguard", Optional, "Anti-cheat driver that starts with Windows"),
    ("visual c++", Keep, "Other programs need it"),
    (".net", Keep, "Other programs need it"),
    ("windows sdk", Keep, "Developer tool"),
    ("windows software development kit", Keep, "Developer tool"),
    ("webview2", Keep, "Other programs need it"),
    ("graphics driver", Keep, "Driver"),
    ("chipset", Keep, "Driver"),
    ("realtek", Keep, "Driver"),
    ("physx", Keep, "Games need it"),
];

/// Words that sellers of cracked software put in the name themselves.
const CRACKED: &[&str] = &["crack", "keygen", "repack", "kmspico", "kmsauto", "activator", "pre-activated"];

fn advice(a: &RawApp) -> (Advice, &'static str) {
    if a.system {
        return (Keep, "Part of Windows, or needed by other apps");
    }
    let (list, text) =
        if a.source == "store" { (STORE, a.id.to_lowercase()) } else { (DESKTOP, a.name.to_lowercase()) };
    let hit = list.iter().find(|(p, ..)| if a.source == "store" { text.starts_with(p) } else { text.contains(p) });
    hit.map_or((Advice::Unknown, ""), |(_, advice, why)| (*advice, *why))
}

/// A folder that belongs to this program alone. `C:\Program Files` would claim everything.
fn own_folder(a: &RawApp, ctx: &Context<'_>) -> Option<String> {
    let f = paths::normalize(a.folder.as_deref()?);
    let depth = f.split('\\').filter(|s| !s.is_empty()).count();
    let shared = depth < 2
        || f == ctx.sys.windows
        || f.starts_with(&format!(r"{}\", ctx.sys.windows))
        || f == ctx.sys.program_data
        || ctx.sys.program_files.contains(&f)
        || f.ends_with(r"\appdata\local")
        || f.ends_with(r"\appdata\roaming")
        || f.ends_with(r"\appdata\local\programs")
        || (f.starts_with(&format!(r"{}\", ctx.sys.users)) && depth <= 3);
    (!shared).then(|| format!(r"{f}\"))
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// `cpu` is the share of the whole CPU by process.
pub fn records(
    apps: &RawApps,
    procs: &[RawProcess],
    startup: &[RawStartup],
    cpu: impl Fn(&RawProcess) -> f64,
    ctx: &Context<'_>,
) -> Vec<AppRecord> {
    let running: Vec<(String, &RawProcess)> =
        procs.iter().filter_map(|p| Some((paths::normalize(p.path.as_deref()?), p))).collect();
    let starting: Vec<String> = startup
        .iter()
        .filter(|s| s.enabled != Some(false) && !matches!(s.kind, StartupKind::Driver | StartupKind::ComClass))
        .filter_map(|s| s.target.as_deref().map(paths::normalize))
        .collect();
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut out: Vec<AppRecord> = apps
        .list
        .iter()
        .map(|a| {
            let (advice, why) = advice(a);
            let folder = own_folder(a, ctx);
            let own: Option<Vec<&RawProcess>> =
                folder.as_ref().map(|f| running.iter().filter(|(p, _)| p.starts_with(f)).map(|(_, p)| *p).collect());
            let key = format!("{}|{}", a.source, a.id.to_lowercase());
            let n = seen.entry(key.clone()).and_modify(|n| *n += 1).or_default();
            AppRecord {
                key: score::short_hash(&["app", &key, &n.to_string()], 16),
                name: UntrustedText::path(&a.name),
                publisher: UntrustedText::path(&a.publisher),
                version: UntrustedText::path(&a.version),
                source: a.source,
                advice,
                why,
                size_bytes: a.size_bytes,
                processes: own.as_ref().map(|o| u32::try_from(o.len()).unwrap_or(u32::MAX)),
                running_private_bytes: own.as_ref().map(|o| o.iter().map(|p| p.private_bytes).sum()),
                cpu_percent: own.as_ref().map(|o| round1(o.iter().map(|p| cpu(p)).sum())),
                starts: folder
                    .map(|f| u32::try_from(starting.iter().filter(|s| s.starts_with(&f)).count()).unwrap_or(u32::MAX)),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        (a.advice, std::cmp::Reverse(a.running_private_bytes), a.name.as_str()).cmp(&(
            b.advice,
            std::cmp::Reverse(b.running_private_bytes),
            b.name.as_str(),
        ))
    });
    out
}

fn finding(key: &str, shown: &str, s: Signal, ctx: &Context<'_>) -> Option<Finding> {
    let subject = Subject { category: Category::Bloat, key, shown: UntrustedText::path(shown), pids: Vec::new() };
    score::finding(subject, vec![s], Vec::new(), ctx.now)
}

fn mb(bytes: u64) -> u64 {
    bytes >> 20
}

pub fn evaluate(
    apps: &RawApps,
    records: &[AppRecord],
    startup: &[RawStartup],
    procs: &[RawProcess],
    now: i64,
    ctx: &Context<'_>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let memory = |target: &str| -> u64 {
        procs
            .iter()
            .filter(|p| p.path.as_deref().is_some_and(|x| paths::normalize(x) == target))
            .map(|p| p.private_bytes)
            .sum()
    };

    let extra: Vec<&AppRecord> = records
        .iter()
        .filter(|a| a.advice == SafeToRemove && (a.starts.unwrap_or(0) > 0 || a.processes.unwrap_or(0) > 0))
        .collect();
    if !extra.is_empty() {
        let used: u64 = extra.iter().filter_map(|a| a.running_private_bytes).sum();
        let mut s = Signal::new(
            "BLOAT-APPS",
            27,
            format!(
                "{} programs that most people don't need start or run by themselves and use {} MB.",
                extra.len(),
                mb(used)
            ),
        );
        for a in extra.iter().take(MAX_LISTED) {
            s = s.with(Evidence::text("program", a.name.as_str()));
        }
        out.extend(finding("apps", "Programs you may not need", s, ctx));
    }

    if let Some(opened) = &apps.opened {
        let unused: Vec<(&RawStartup, Option<i64>)> = startup
            .iter()
            .filter(|s| matches!(s.kind, StartupKind::RunKey | StartupKind::StartupFolder))
            .filter(|s| s.enabled != Some(false) && s.target_exists == Some(true))
            .filter_map(|s| {
                let t = paths::normalize(s.target.as_deref()?);
                // Tray icons of Windows and of drivers are never opened by hand.
                if paths::classify(&t, ctx.sys) == paths::Location::Windows {
                    return None;
                }
                let last = opened.get(&t).copied();
                last.is_none_or(|l| now - l > UNUSED).then_some((s, last))
            })
            .collect();
        if !unused.is_empty() {
            let used: u64 =
                unused.iter().filter_map(|u| u.0.target.as_deref()).map(|t| memory(&paths::normalize(t))).sum();
            let mut s = Signal::new(
                "BLOAT-STARTUP",
                26,
                format!(
                    "{} programs start with Windows although you haven't opened them in 60 days. They use {} MB now.",
                    unused.len(),
                    mb(used)
                ),
            );
            for (u, last) in unused.iter().take(MAX_LISTED) {
                let when =
                    last.map_or_else(|| "never opened".into(), |l| format!("opened {} days ago", (now - l) / 86_400));
                s = s.with(Evidence::path("starts", &format!("{} ({when})", u.name)));
            }
            out.extend(finding("startup", "Startup programs", s, ctx));
        }
    }

    // One maker often installs a service, a task or two and a startup entry for the same updater.
    let mut updaters: BTreeMap<String, usize> = BTreeMap::new();
    let mut files = BTreeSet::new();
    for s in startup.iter().filter(|s| s.enabled != Some(false) && s.target_exists == Some(true)) {
        let Some(t) = s.target.as_deref().map(paths::normalize) else { continue };
        let named = paths::stem(&t).contains("updat") || s.name.to_lowercase().contains("updat");
        if !named || paths::classify(&t, ctx.sys) == paths::Location::Windows || s.kind == StartupKind::Driver {
            continue;
        }
        let maker = s.file.as_deref().and_then(|f| f.signer.clone()).unwrap_or_else(|| paths::stem(&t));
        *updaters.entry(maker).or_default() += 1;
        files.insert(t);
    }
    if updaters.len() >= MANY_UPDATERS {
        let used: u64 = files.iter().map(|f| memory(f)).sum();
        let total: usize = updaters.values().sum();
        let mut s = Signal::new(
            "BLOAT-UPDATERS",
            25,
            format!(
                "{} makers have {total} entries that start their own updaters. They use {} MB now.",
                updaters.len(),
                mb(used)
            ),
        );
        let mut list: Vec<_> = updaters.into_iter().collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (maker, n) in list.iter().take(MAX_LISTED) {
            s = s.with(Evidence::path("updater", &format!("{maker}: {n}")));
        }
        out.extend(finding("updaters", "Updaters", s, ctx));
    }

    let cracked: Vec<&RawApp> = apps
        .list
        .iter()
        .filter(|a| {
            let text = format!("{} {}", a.name, a.publisher).to_lowercase();
            CRACKED.iter().any(|c| text.contains(c))
        })
        .collect();
    if !cracked.is_empty() {
        let mut s = Signal::new(
            "APP-CRACK",
            35,
            format!("{} installed programs call themselves cracked or repacked. Their files were changed by strangers, and malware often comes this way.", cracked.len()),
        )
        .mitre("T1195.002");
        for a in cracked.iter().take(MAX_LISTED) {
            s = s.with(Evidence::text("program", &format!("{} ({})", a.name, a.publisher)));
        }
        out.extend(finding("cracked", "Cracked software", s, ctx));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allow::AllowList;
    use crate::paths::SystemPaths;
    use std::collections::HashMap;

    fn app(name: &str, folder: Option<&str>) -> RawApp {
        RawApp {
            id: name.into(),
            name: name.into(),
            source: "desktop",
            folder: folder.map(Into::into),
            ..Default::default()
        }
    }

    fn start(name: &str, target: &str) -> RawStartup {
        RawStartup {
            kind: StartupKind::RunKey,
            location: "l".into(),
            name: name.into(),
            command: target.into(),
            target: Some(target.into()),
            target_exists: Some(true),
            file: None,
            enabled: Some(true),
            runs_as: None,
            detail: None,
        }
    }

    fn check(apps: &RawApps, startup: &[RawStartup], procs: &[RawProcess]) -> (Vec<AppRecord>, Vec<&'static str>) {
        let (sys, allow) = (SystemPaths::default(), AllowList::default());
        let ctx = Context { sys: &sys, allow: &allow, now: "t" };
        let r = records(apps, procs, startup, |p| p.cpu_percent, &ctx);
        let f = evaluate(apps, &r, startup, procs, 100 * 86_400, &ctx).iter().map(|f| f.signals[0].rule).collect();
        (r, f)
    }

    #[test]
    fn cost_is_measured_by_folder() {
        let apps = RawApps {
            list: vec![app("PC Health Check", Some(r"C:\Program Files\Health")), app("Odd", Some(r"C:\Program Files"))],
            opened: None,
        };
        let p = RawProcess {
            path: Some(r"C:\Program Files\Health\a.exe".into()),
            private_bytes: 50 << 20,
            cpu_percent: 2.0,
            ..Default::default()
        };
        let (r, f) = check(&apps, &[start("h", r"C:\Program Files\Health\a.exe")], &[p]);
        assert_eq!((r[0].advice, r[0].processes, r[0].starts), (SafeToRemove, Some(1), Some(1)));
        assert_eq!((r[0].running_private_bytes, r[0].cpu_percent), (Some(50 << 20), Some(2.0)));
        // A shared folder must not claim the cost of everything in it.
        assert_eq!((r[1].advice, r[1].running_private_bytes), (Advice::Unknown, None));
        assert_eq!(f, ["BLOAT-APPS"]);
    }

    #[test]
    fn ordinary_programs_are_not_reported() {
        let list = vec![app("Editor", None), app("Microsoft Visual C++ 2022", None), app("PC Health Check", None)];
        let path = r"C:\Program Files\Editor\e.exe";
        let opened = Some(HashMap::from([(paths::normalize(path), 99 * 86_400)]));
        let (_, f) = check(&RawApps { list, opened }, &[start("e", path)], &[]);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn unused_updaters_and_cracks() {
        let path = r"C:\Program Files\Old\old.exe";
        let apps = RawApps { list: vec![app("Tool Crack 1.2", None)], opened: Some(HashMap::new()) };
        assert_eq!(check(&apps, &[start("old", path)], &[]).1, ["BLOAT-STARTUP", "APP-CRACK"]);
        let many: Vec<RawStartup> =
            (0..4).map(|i| start("u", &format!(r"C:\Program Files\M{i}\updater{i}.exe"))).collect();
        assert_eq!(check(&RawApps::default(), &many, &[]).1, ["BLOAT-UPDATERS"]);
    }
}
