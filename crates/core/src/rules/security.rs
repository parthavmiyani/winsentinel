//! Rules about security settings, and about security events that Windows recorded.

use super::{Context, command_signals};
use crate::cmdline;
use crate::inventory::{Change, What};
use crate::model::{Category, Evidence, Finding, SettingRecord};
use crate::net::Scope;
use crate::paths::{self, Location, SystemPaths};
use crate::raw::{Defender, Exclusion, RawPosture, SecEvent, SecKind};
use crate::score::{self, Signal, Subject};
use crate::text::UntrustedText;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

const MAX_LISTED: usize = 6;
const OLD_SIGNATURES: u32 = 7;
/// Windows normally looks for updates every day.
const OLD_CHECK: u32 = 21;
/// So many failed logons in a week are more than mistyped passwords.
const MANY_LOGONS: usize = 20;

/// Names that malware redirects to stop updates and virus scanners.
const PROTECTED_NAMES: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftncsi.com",
    "virustotal.com",
    "malwarebytes.com",
    "kaspersky.com",
    "bitdefender.com",
    "eset.com",
    "avast.com",
    "avg.com",
    "norton.com",
    "symantec.com",
    "mcafee.com",
    "sophos.com",
    "trendmicro.com",
    "f-secure.com",
    "bleepingcomputer.com",
];

/// Well-known public DNS services.
const KNOWN_DNS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
];

fn finding(key: &str, shown: &str, signal: Signal, ctx: &Context<'_>) -> Option<Finding> {
    let subject = Subject { category: Category::Security, key, shown: UntrustedText::path(shown), pids: Vec::new() };
    score::finding(subject, vec![signal], Vec::new(), ctx.now)
}

fn times(n: usize) -> String {
    if n == 1 { "once".into() } else { format!("{n} times") }
}

fn on(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn defender_on(d: &Defender) -> bool {
    d.running && d.real_time
}

/// Every setting that was read, also the good ones.
pub fn settings(p: &RawPosture) -> Vec<SettingRecord> {
    let mut out = Vec::new();
    let mut add = |kind: &'static str, name: &str, value: &str, weak: Option<bool>| {
        // Lists such as root certificates can hold the same name twice.
        let id = if kind == "setting" || kind == "proxy" || kind == "dns_server" {
            name.to_lowercase()
        } else {
            format!("{name}\n{value}").to_lowercase()
        };
        out.push(SettingRecord {
            key: score::short_hash(&[kind, &id], 16),
            kind,
            name: UntrustedText::path(name),
            // A certificate's hash is public, but it looks like a secret.
            value: if kind == "root_certificate" { UntrustedText::path(value) } else { UntrustedText::new(value) },
            weak,
        });
    };
    if let Some(d) = &p.defender {
        let weak = !defender_on(d) && p.other_antivirus.is_empty();
        add("setting", "Defender real-time protection", on(defender_on(d)), Some(weak));
    }
    let mut switch = |name: &str, state: Option<bool>, good: bool| {
        if let Some(s) = state {
            add("setting", name, on(s), Some(s != good));
        }
    };
    if let Some(d) = &p.defender {
        switch("Defender behaviour monitoring", d.behaviour, true);
        switch("Defender tamper protection", d.tamper, true);
        switch("Defender blocks unwanted programs", d.pua.map(|v| v == 1), true);
    }
    for (net, state) in &p.firewall {
        switch(&format!("Firewall, {net} networks"), Some(*state), true);
    }
    switch("User Account Control", p.uac, true);
    switch("Windows asks before giving administrator rights", p.uac_asks, true);
    switch("Secure Boot", p.secure_boot, true);
    switch("Memory integrity", p.memory_integrity, true);
    switch("LSA protection", p.lsa_protection, true);
    switch("Logon password kept readable in memory", p.plain_passwords, false);
    for (drive, _, state) in &p.encryption {
        switch(&format!("Encryption of {drive}"), Some(*state), true);
    }
    switch("Remote Desktop", p.remote_desktop, false);
    if p.remote_desktop == Some(true) {
        switch("Remote Desktop checks the user first", p.remote_desktop_nla, true);
    }
    switch("SMB version 1", p.smb1, false);

    for a in &p.other_antivirus {
        add("setting", &format!("Other antivirus: {a}"), "on", None);
    }
    for e in p.exclusions.iter().flatten() {
        add("exclusion", &e.value, e.kind, Some(true));
    }
    for s in p.shares.iter().flatten() {
        add("share", &s.name, &s.path, None);
    }
    for a in p.admins.iter().flatten() {
        add("admin", a, "member of Administrators", None);
    }
    for (address, name) in p.hosts.iter().flatten() {
        add("hosts_entry", name, address, None);
    }
    for (place, value) in p.proxies.iter().flatten() {
        add("proxy", place, value, None);
    }
    for (adapter, servers) in p.dns.iter().flatten() {
        add("dns_server", adapter, servers, None);
    }
    for r in p.roots.iter().flatten() {
        let key = if r.private_key { ", private key on this PC" } else { "" };
        let who = if r.user_only { "for you only" } else { "for this PC" };
        add("root_certificate", &r.name, &format!("{who}{key}, SHA-1 {}", r.thumbprint), None);
    }
    let mut seen = BTreeSet::new();
    out.retain(|s| seen.insert(s.key.clone()));
    out
}

/// Lists that could not be read, so that their members don't look removed.
pub fn unread(p: &RawPosture) -> Vec<&'static str> {
    [
        ("exclusion", p.exclusions.is_none()),
        ("share", p.shares.is_none()),
        ("admin", p.admins.is_none()),
        ("hosts_entry", p.hosts.is_none()),
        ("proxy", p.proxies.is_none()),
        ("dns_server", p.dns.is_none()),
        ("root_certificate", p.roots.is_none()),
    ]
    .into_iter()
    .filter_map(|(kind, missing)| missing.then_some(kind))
    .collect()
}

pub fn evaluate(p: &RawPosture, ctx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    protection(p, ctx, &mut out);
    system(p, ctx, &mut out);
    access(p, ctx, &mut out);
    names(p, ctx, &mut out);
    events(&p.events, ctx, &mut out);
    out
}

fn protection(p: &RawPosture, ctx: &Context<'_>, out: &mut Vec<Finding>) {
    let mut add = |key: &str, shown: &str, s: Signal| out.extend(finding(key, shown, s, ctx));
    if let Some(d) = &p.defender {
        // Defender steps back when another antivirus is on.
        if !defender_on(d) && p.other_antivirus.is_empty() {
            let s = Signal::new("SEC-DEFENDER", 75, "Real-time protection is off and no other antivirus is on.");
            add("defender", "Microsoft Defender", s.mitre("T1562.001"));
        }
        if defender_on(d) && d.tamper == Some(false) {
            let s = Signal::new(
                "SEC-TAMPER",
                45,
                "Tamper protection is off, so any program with administrator rights can switch Defender off.",
            );
            add("tamper", "Microsoft Defender", s.mitre("T1562.001"));
        }
        if let Some(days) = d.signature_age_days.filter(|n| defender_on(d) && *n >= OLD_SIGNATURES) {
            let s = Signal::new("SEC-SIGNATURES", 40, format!("Defender's virus definitions are {days} days old."));
            add("signatures", "Microsoft Defender", s);
        }
    }
    for e in p.exclusions.iter().flatten() {
        let (weight, why) = exclusion_risk(e, ctx.sys);
        let source = if p.exclusions_from_log { "Defender's log" } else { "Defender's settings" };
        let s = Signal::new("SEC-EXCLUSION", weight, format!("Defender does not check this {}. {why}", e.kind))
            .mitre("T1562.001")
            .with(Evidence::fact("read_from", source));
        add(&format!("{}|{}", e.kind, e.value.to_lowercase()), &e.value, s);
    }
}

fn exclusion_risk(e: &Exclusion, sys: &SystemPaths) -> (u8, &'static str) {
    match e.kind {
        "extension" => {
            let ext = e.value.trim_start_matches(['*', '.']).to_lowercase();
            let runs = ["exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "hta", "msi"];
            if runs.contains(&ext.as_str()) {
                (75, "That lets every program of this type through.")
            } else {
                (30, "Malware can hide in files of this type.")
            }
        }
        "process" => {
            let name = paths::file_name(&e.value);
            let stem = paths::stem(&name.to_lowercase());
            if super::process::imitates_system_name(name) {
                (80, "Its name imitates a Windows system program.")
            } else if cmdline::LOLBINS.contains(&stem.as_str()) || stem == "explorer" || stem == "svchost" {
                (65, "Attackers use this Windows program to open and run their files.")
            } else {
                (30, "Files that it opens are not checked, whatever they contain.")
            }
        }
        _ => {
            // As a folder, so that `C:\Users\me\AppData` itself counts as AppData.
            let p = paths::normalize(&e.value);
            let depth = p.split('\\').filter(|s| !s.is_empty()).count();
            let profile = p.starts_with(&format!(r"{}\", sys.users)) && depth <= 3;
            if depth <= 1 || p == sys.windows || p == sys.users || profile || p.contains('*') && depth <= 2 {
                return (75, "That is a very large part of this PC.");
            }
            match paths::classify(&format!(r"{p}\x"), sys) {
                Location::Temp | Location::Downloads | Location::Public | Location::AppData | Location::ProgramData => {
                    (50, "Malware is usually stored in this kind of folder.")
                }
                Location::Windows => (60, "It is part of Windows."),
                _ => (28, "Nothing in it will be found."),
            }
        }
    }
}

fn system(p: &RawPosture, ctx: &Context<'_>, out: &mut Vec<Finding>) {
    let mut add = |key: &str, shown: &str, s: Signal| out.extend(finding(key, shown, s, ctx));
    let off: Vec<&str> = p.firewall.iter().filter(|f| !f.1).map(|f| f.0).collect();
    if !off.is_empty() {
        let weight = if off.contains(&"public") { 60 } else { 45 };
        let s =
            Signal::new("SEC-FIREWALL", weight, format!("The firewall is off for these networks: {}.", off.join(", ")));
        add("firewall", "Windows Firewall", s.mitre("T1562.004"));
    }
    if p.uac == Some(false) {
        let s = Signal::new(
            "SEC-UAC",
            60,
            "User Account Control is off, so every program of yours has administrator rights.",
        );
        add("uac", "User Account Control", s.mitre("T1548.002"));
    } else if p.uac_asks == Some(false) {
        let s = Signal::new("SEC-UAC", 50, "Windows gives administrator rights without asking you.");
        add("uac", "User Account Control", s.mitre("T1548.002"));
    }
    if p.secure_boot == Some(false) {
        let s = Signal::new("SEC-BOOT", 30, "Secure Boot is off, so malware could start before Windows does.");
        add("secureboot", "Secure Boot", s.mitre("T1542"));
    }
    if p.memory_integrity == Some(false) {
        let s = Signal::new(
            "SEC-MEMORY",
            27,
            "Memory integrity is off, so attackers can load their own code into the kernel more easily.",
        );
        add("hvci", "Memory integrity", s.mitre("T1068"));
    }
    if p.lsa_protection == Some(false) {
        let s = Signal::new(
            "SEC-LSA",
            27,
            "LSA protection is off, so programs with administrator rights can read logon data.",
        );
        add("lsa", "LSA protection", s.mitre("T1003.001"));
    }
    if p.plain_passwords == Some(true) {
        let s = Signal::new("SEC-PASSWORDS", 65, "Windows is set to keep your logon password readable in memory.");
        add("wdigest", "WDigest", s.mitre("T1003.001"));
    }
    for (drive, ..) in p.encryption.iter().filter(|e| e.1 && !e.2) {
        let s = Signal::new(
            "SEC-ENCRYPTION",
            28,
            "The Windows drive is not encrypted, so anyone who takes the PC can read it.",
        );
        add("encryption", drive, s);
    }
    if let Some(u) = p.updates.as_ref().filter(|u| !u.missing.is_empty()) {
        let serious = u.missing.iter().filter(|m| matches!(m.1.as_str(), "Critical" | "Important")).count();
        let weight = if serious > 0 { 45 } else { 27 };
        let mut s = Signal::new(
            "SEC-UPDATES",
            weight,
            format!("{} updates are missing, {serious} of them rated critical or important.", u.missing.len()),
        );
        for (title, _) in u.missing.iter().take(MAX_LISTED) {
            s = s.with(Evidence::path("update", title));
        }
        add("updates", "Windows Update", s);
    } else if let Some(days) = p.updates.as_ref().and_then(|u| u.checked_days_ago).filter(|d| *d >= OLD_CHECK) {
        let s = Signal::new("SEC-UPDATES", 40, format!("Windows has not looked for updates for {days} days."));
        add("updates", "Windows Update", s.mitre("T1562"));
    }
}

fn access(p: &RawPosture, ctx: &Context<'_>, out: &mut Vec<Finding>) {
    let mut add = |key: &str, shown: &str, s: Signal| out.extend(finding(key, shown, s, ctx));
    if p.remote_desktop == Some(true) {
        let unchecked = p.remote_desktop_nla == Some(false);
        let (weight, why) = if unchecked {
            (50, "Remote Desktop is on and shows its logon screen to anyone who connects.")
        } else {
            (30, "Remote Desktop is on, so this PC can be controlled from the network with a password.")
        };
        add("rdp", "Remote Desktop", Signal::new("SEC-RDP", weight, why).mitre("T1021.001"));
    }
    if p.smb1 == Some(true) {
        let s = Signal::new("SEC-SMB1", 50, "SMB version 1 is on. It is outdated, and worms have used its flaws.");
        add("smb1", "SMB version 1", s.mitre("T1210"));
    }
    for s in p.shares.iter().flatten() {
        let path = paths::normalize(&s.path);
        let depth = path.split('\\').filter(|x| !x.is_empty()).count();
        let wide = depth <= 1 || path == ctx.sys.users || path.starts_with(&ctx.sys.windows);
        let (weight, why) = if wide {
            (50, "Other devices can open a very large part of this PC over the network.")
        } else {
            (26, "Other devices can open this folder over the network, if the firewall and its permissions allow it.")
        };
        let signal = Signal::new("SEC-SHARE", weight, why).mitre("T1021.002").with(Evidence::path("folder", &s.path));
        add(&format!("share|{}", s.name.to_lowercase()), &s.name, signal);
    }
    if let Some(roots) = p.roots.as_ref().filter(|r| !r.is_empty()) {
        let keys = roots.iter().filter(|r| r.private_key).count();
        let (weight, why) = if keys > 0 {
            (
                45,
                format!(
                    "{} root certificates were added to this PC, and {keys} of them have their private key here. A program that gets such a key can imitate any website or signed program.",
                    roots.len()
                ),
            )
        } else {
            (
                28,
                format!(
                    "{} root certificates were added to this PC. Their owners can imitate any website or signed program.",
                    roots.len()
                ),
            )
        };
        let mut s = Signal::new("SEC-ROOT", weight, why).mitre("T1553.004");
        for r in roots.iter().take(MAX_LISTED) {
            let label = if r.private_key { "with_private_key" } else { "certificate" };
            s = s.with(Evidence::path(label, &format!("{} (SHA-1 {})", r.name, r.thumbprint)));
        }
        add("roots", "Root certificates", s);
    }
}

/// Whether malware would gain from redirecting this name.
pub fn is_protected(name: &str) -> bool {
    let n = name.to_lowercase();
    PROTECTED_NAMES.iter().any(|p| n == *p || n.strip_suffix(p).is_some_and(|rest| rest.ends_with('.')))
}

fn names(p: &RawPosture, ctx: &Context<'_>, out: &mut Vec<Finding>) {
    let hosts = p.hosts.as_deref().unwrap_or_default();
    let blocked: Vec<&(String, String)> = hosts.iter().filter(|h| is_protected(&h.1)).collect();
    if !blocked.is_empty() {
        let mut s = Signal::new(
            "SEC-HOSTS",
            70,
            "The hosts file redirects names of Microsoft or antivirus makers. Malware does this to stop updates and scans.",
        )
        .mitre("T1565.001");
        for (address, name) in blocked.iter().take(MAX_LISTED) {
            s = s.with(Evidence::text("entry", &format!("{address} {name}")));
        }
        out.extend(finding("hosts|protected", "hosts file", s, ctx));
    }
    let mut elsewhere: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (address, name) in hosts {
        let internet = address.parse::<IpAddr>().is_ok_and(|ip| Scope::of(ip) == Scope::Internet);
        if internet && !is_protected(name) {
            elsewhere.entry(address).or_default().push(name);
        }
    }
    if !elsewhere.is_empty() {
        let n: usize = elsewhere.values().map(Vec::len).sum();
        let mut s = Signal::new(
            "SEC-HOSTS",
            28,
            format!(
                "The hosts file sends names to fixed internet addresses. Names: {n}, addresses: {}.",
                elsewhere.len()
            ),
        )
        .mitre("T1565.001");
        for (address, list) in elsewhere.iter().take(MAX_LISTED) {
            let some = list.iter().take(3).copied().collect::<Vec<_>>().join(", ");
            s = s.with(Evidence::text("entry", &format!("{address}: {} names, such as {some}", list.len())));
        }
        out.extend(finding("hosts|internet", "hosts file", s, ctx));
    }

    for (place, value) in p.proxies.iter().flatten() {
        let s = Signal::new("SEC-PROXY", 35, "Web traffic goes through a proxy, which can see or redirect it.")
            .mitre("T1090")
            .with(Evidence::text("proxy", value));
        out.extend(finding(&format!("proxy|{place}|{value}"), place, s, ctx));
    }
    for (adapter, servers) in p.dns.iter().flatten() {
        let unknown: Vec<&str> = servers
            .split([',', ' '])
            .filter(|s| !s.is_empty() && !KNOWN_DNS.contains(s))
            .filter(|s| s.parse::<IpAddr>().map_or(true, |ip| Scope::of(ip) == Scope::Internet))
            .collect();
        if !unknown.is_empty() {
            let s = Signal::new(
                "SEC-DNS",
                32,
                "DNS was set by hand to a server that is not a well-known one. It decides where names lead.",
            )
            .mitre("T1557")
            .with(Evidence::text("servers", &unknown.join(", ")));
            out.extend(finding(&format!("dns|{adapter}|{servers}"), adapter, s, ctx));
        }
    }
}

fn events(list: &[SecEvent], ctx: &Context<'_>, out: &mut Vec<Finding>) {
    let of = |k: SecKind| list.iter().filter(move |e| e.kind == k);
    let mut threats: BTreeMap<&str, Vec<&SecEvent>> = BTreeMap::new();
    for e in of(SecKind::Detection) {
        threats.entry(&e.what).or_default().push(e);
    }
    for (name, group) in threats {
        let open = group.iter().filter(|e| !e.handled).count();
        let severe = group.iter().any(|e| e.severe);
        let weight = match (severe, open > 0) {
            (true, true) => 65,
            (true, false) => 45,
            (false, true) => 40,
            (false, false) => 28,
        };
        let done = if open > 0 {
            format!("For {open} of them the log shows no action.")
        } else {
            "It was dealt with.".to_owned()
        };
        let mut s = Signal::new(
            "EVT-DEFENDER",
            weight,
            format!("Defender found this {} in 7 days. {done}", times(group.len())),
        )
        .mitre("T1204");
        if let Some(last) = group.first() {
            s = s.with(Evidence::fact("last_time", last.time.clone())).with(Evidence::text("where", &last.detail));
        }
        out.extend(finding(&format!("threat|{name}"), name, s, ctx));
    }

    if let Some(e) = of(SecKind::ProtectionOff).next() {
        let n = of(SecKind::ProtectionOff).count();
        let s = Signal::new("EVT-OFF", 55, format!("Real-time protection was switched off {} in 7 days.", times(n)))
            .mitre("T1562.001")
            .with(Evidence::fact("last_time", e.time.clone()));
        out.extend(finding("protection-off", "Microsoft Defender", s, ctx));
    }
    let mut logs: BTreeMap<&str, Vec<&SecEvent>> = BTreeMap::new();
    for e in of(SecKind::LogCleared) {
        logs.entry(&e.what).or_default().push(e);
    }
    for (log, group) in logs {
        let mut s =
            Signal::new("EVT-CLEARED", 50, "This event log was cleared, which removes traces.").mitre("T1070.001");
        if let Some(e) = group.first() {
            s = s.with(Evidence::fact("last_time", e.time.clone())).with(Evidence::path("by", &e.detail));
        }
        out.extend(finding(&format!("cleared|{log}"), log, s, ctx));
    }

    for e in of(SecKind::NewService) {
        out.extend(new_service(e, ctx));
    }

    let failed = of(SecKind::FailedLogon).count();
    if failed >= MANY_LOGONS {
        let accounts: BTreeSet<&str> = of(SecKind::FailedLogon).map(|e| e.what.as_str()).collect();
        let weight = if failed >= 10 * MANY_LOGONS { 60 } else { 35 };
        let mut s = Signal::new(
            "EVT-LOGON",
            weight,
            format!(
                "{failed} logons failed in 7 days, for {} account names. Someone may be guessing passwords.",
                accounts.len()
            ),
        )
        .mitre("T1110");
        for e in of(SecKind::FailedLogon).take(3) {
            s = s.with(Evidence::text("logon", &format!("{} from {}", e.what, e.detail)));
        }
        out.extend(finding("logons", "Failed logons", s, ctx));
    }
    scripts(&of(SecKind::Script).collect::<Vec<_>>(), ctx, out);
}

/// The path at the start of a service command, without quotes and arguments.
fn service_file(command: &str) -> String {
    let c = command.trim();
    if let Some(rest) = c.strip_prefix('"') {
        return paths::normalize(rest.split('"').next().unwrap_or(rest));
    }
    let lower = c.to_lowercase();
    let end = [".exe", ".sys"].iter().filter_map(|e| lower.find(e).map(|i| i + 4)).min().unwrap_or(lower.len());
    paths::normalize(lower.get(..end).unwrap_or(&lower))
}

fn new_service(e: &SecEvent, ctx: &Context<'_>) -> Option<Finding> {
    let file = service_file(&e.detail);
    let driver = file.ends_with(".sys");
    let mut signals = command_signals(&paths::stem(&file), &e.detail, ctx);
    if paths::classify(&file, ctx.sys).user_writable() {
        let (weight, why) = if driver {
            (
                75,
                "A driver was installed from a folder that normal programs can change. Drivers have full control over the PC.",
            )
        } else {
            (50, "A service was installed from a folder that normal programs can change.")
        };
        signals.push(Signal::new("EVT-SERVICE", weight, why).mitre("T1543.003"));
    } else if !signals.is_empty() {
        signals.push(
            Signal::new("EVT-SERVICE", 30, "A service was installed that starts an unusual command.")
                .mitre("T1543.003"),
        );
    }
    if signals.is_empty() {
        return None;
    }
    let evidence = vec![Evidence::fact("installed", e.time.clone()), Evidence::text("command", &e.detail)];
    let subject = Subject {
        category: Category::Security,
        key: &format!("service|{}|{file}", e.what.to_lowercase()),
        shown: UntrustedText::path(&e.what),
        pids: Vec::new(),
    };
    score::finding(subject, signals, evidence, ctx.now)
}

fn scripts(list: &[&SecEvent], ctx: &Context<'_>, out: &mut Vec<Finding>) {
    let mut bad: Vec<(u8, &SecEvent)> = list
        .iter()
        .filter_map(|e| {
            let mut hits = command_signals("powershell", &format!("powershell -Command {}", e.what), ctx);
            // Windows generates the code of its Defender commands, which names every setting. Real
            // changes are seen in Defender's settings and log.
            if e.what.contains("__cmdletization_") {
                hits.retain(|h| h.rule != "CMD-TAMPER");
            }
            let score = score::combine(&hits);
            (score >= 45).then_some((score, *e))
        })
        .collect();
    bad.sort_by_key(|b| std::cmp::Reverse(b.0));
    let Some(top) = bad.first() else { return };
    let weight = if top.0 >= 75 { 45 } else { 30 };
    let mut s = Signal::new(
        "EVT-SCRIPT",
        weight,
        format!(
            "PowerShell ran {} pieces of code in 7 days that download, unpack or switch off protection.",
            bad.len()
        ),
    )
    .mitre("T1059.001");
    let mut shown = BTreeSet::new();
    for (_, e) in &bad {
        if shown.len() < 3 && shown.insert(e.what.as_str()) {
            s = s.with(Evidence::fact("time", e.time.clone())).with(Evidence::text("code", &e.what));
        }
    }
    out.extend(finding("scripts", "PowerShell", s, ctx));
}

/// Judges changes since the last check. In the first 7 days, only the serious ones.
pub fn changes(list: &[Change], learned: bool, ctx: &Context<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in list {
        let (weight, why) = match (c.kind, c.what) {
            ("root_certificate", What::Added) => {
                (60, "A root certificate was added. Its owner can imitate any website or signed program.")
            }
            ("exclusion", What::Added) => (60, "Something was excluded from Defender's checks."),
            ("admin", What::Added) => (60, "An account got administrator rights."),
            ("proxy", What::Added | What::Changed) => (50, "Web traffic is now sent through another proxy."),
            ("share", What::Added | What::Changed) => (35, "A folder was opened to the network."),
            ("hosts_entry", What::Added) => (30, "A name was redirected in the hosts file."),
            ("dns_server", What::Added | What::Changed) => (30, "The DNS servers of a network adapter were changed."),
            // `settings` calls good values "on" or "off" by what is safe, so look at the direction.
            ("setting", What::Changed) if got_weaker(c) => (60, "A protection of Windows was weakened."),
            _ => continue,
        };
        if !learned && weight < 45 {
            continue;
        }
        let mut s = Signal::new("SEC-CHANGED", weight, format!("{why} It was different at the last check."));
        if let Some(b) = &c.before {
            s.evidence.push(Evidence { label: "before", value: crate::model::Value::Untrusted(b.clone()) });
        }
        if let Some(a) = &c.after {
            s.evidence.push(Evidence { label: "now", value: crate::model::Value::Untrusted(a.clone()) });
        }
        let subject = Subject {
            category: Category::Security,
            key: &format!("changed|{}", c.key),
            shown: c.name.clone(),
            pids: Vec::new(),
        };
        out.extend(score::finding(subject, vec![s.mitre("T1562")], Vec::new(), ctx.now));
    }
    out
}

/// These settings are better off; all others are better on.
const BETTER_OFF: &[&str] = &["Remote Desktop", "SMB version 1", "Logon password kept readable in memory"];

fn got_weaker(c: &Change) -> bool {
    let now = c.after.as_ref().map(UntrustedText::as_str);
    let bad = if BETTER_OFF.contains(&c.name.as_str()) { "on" } else { "off" };
    now == Some(bad)
}

#[cfg(test)]
#[path = "security_tests.rs"]
mod tests;
