//! What is set up on this PC, in a form that two points in time can be compared.
//!
//! Every startup item, security setting and installed program becomes one `Item`. All text in it is
//! already cleaned, because items are stored.

use crate::model::{AppRecord, Coverage, CoverageStatus, SettingRecord, StartupRecord};
use crate::text::UntrustedText;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Changes are only judged fully once this much history exists.
pub const LEARNING: i64 = 7 * 86_400;

/// Kinds of items, the check that reads them, and whether administrators see more of them.
const KINDS: &[(&str, &str, bool)] = &[
    ("run_key", "Run keys", false),
    ("runonce_key", "Run keys", false),
    ("policy_run", "Run keys", false),
    ("startup_folder", "Startup folders", false),
    ("service", "services and drivers", false),
    // Windows keeps a few of these from standard users.
    ("service_dll", "services and drivers", true),
    ("driver", "services and drivers", false),
    ("scheduled_task", "scheduled tasks", true),
    ("hidden_task", "scheduled tasks", true),
    ("wmi_subscription", "WMI subscriptions", true),
    ("image_hijack", "rare startup places", false),
    ("winlogon", "rare startup places", false),
    ("app_init", "rare startup places", false),
    ("lsa_package", "rare startup places", true),
    ("active_setup", "rare startup places", false),
    ("boot_execute", "rare startup places", false),
    ("com_class", "per-user COM classes", false),
    ("com_hijack", "per-user COM classes", false),
    ("bits_job", "background downloads (BITS)", true),
    ("browser_extension", "browser extensions", false),
    ("setting", "security settings", true),
    ("exclusion", "Defender exclusions", true),
    ("share", "network shares", false),
    ("admin", "administrators", false),
    ("hosts_entry", "hosts file", false),
    ("proxy", "proxy", false),
    ("dns_server", "DNS servers", false),
    ("root_certificate", "root certificates", false),
    ("app", "installed programs", false),
];

/// The entry in the coverage list for a service that finds nobody signed in.
pub const ACCOUNT: &str = "settings of your account";

/// Kinds that are at least partly kept per user.
const PER_USER: &[&str] = &[
    "run_key",
    "runonce_key",
    "policy_run",
    "startup_folder",
    "com_class",
    "com_hijack",
    "browser_extension",
    "proxy",
    "root_certificate",
    "app",
];

/// All kinds of items, by the name used in the database.
pub fn kinds() -> impl Iterator<Item = &'static str> {
    KINDS.iter().map(|k| k.0)
}

/// The check that reads this kind, as named in the coverage list.
pub fn check_of(kind: &str) -> &'static str {
    KINDS.iter().find(|k| k.0 == kind).map_or("", |k| k.1)
}

/// The kind in words.
pub fn kind_label(kind: &str) -> &'static str {
    match kind {
        "run_key" => "Run key",
        "runonce_key" => "RunOnce key",
        "policy_run" => "Run key by policy",
        "startup_folder" => "Startup folder entry",
        "service" => "service",
        "service_dll" => "service DLL",
        "driver" => "driver",
        "scheduled_task" => "scheduled task",
        "hidden_task" => "hidden task",
        "wmi_subscription" => "WMI subscription",
        "image_hijack" => "debugger entry",
        "winlogon" => "logon entry",
        "app_init" => "DLL loaded into programs",
        "lsa_package" => "logon package",
        "active_setup" => "Active Setup entry",
        "boot_execute" => "boot command",
        "com_class" => "COM class",
        "com_hijack" => "replaced COM class",
        "bits_job" => "background download",
        "browser_extension" => "browser extension",
        "setting" => "setting",
        "exclusion" => "Defender exclusion",
        "share" => "network share",
        "admin" => "administrator",
        "hosts_entry" => "hosts file entry",
        "proxy" => "proxy",
        "dns_server" => "DNS server",
        "root_certificate" => "root certificate",
        "app" => "program",
        _ => "item",
    }
}

/// The known kind with this name. Text from the database never becomes a kind of its own.
pub fn kind(name: &str) -> Option<&'static str> {
    KINDS.iter().find(|k| k.0 == name).map(|k| k.0)
}

/// Items that depend on the rights of the reader are compared only with what the same rights saw.
/// Otherwise the first run as administrator would report half of Windows as new.
pub fn view(kind: &str, elevated: bool) -> &'static str {
    match KINDS.iter().find(|k| k.0 == kind) {
        Some((_, _, true)) if elevated => "administrator",
        Some((_, _, true)) => "standard",
        _ => "all",
    }
}

/// One startup item, security setting or installed program.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Item {
    pub key: String,
    pub kind: &'static str,
    pub place: UntrustedText,
    pub name: UntrustedText,
    /// Command, setting or version.
    pub value: UntrustedText,
    pub sha256: Option<String>,
    /// Empty for items without a file.
    pub signature: String,
    pub signer: Option<UntrustedText>,
    pub enabled: Option<bool>,
}

/// What happened to an item between two checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    Added,
    Removed,
    /// Its command, value or state is different.
    Changed,
    /// The same signer, or still none, but another file or version. This is what updates do.
    Updated,
    /// The file lost its signature or now has another signer.
    Replaced,
}

/// Whether a stored text and a new one are the same. Reading from the database cleans the text once
/// more, which shortens a long one again.
fn same(stored: &UntrustedText, new: &UntrustedText) -> bool {
    stored == new || *stored == UntrustedText::path(new.as_str())
}

/// Whether both items have the same signer, or both have none.
fn same_signer(stored: &Item, new: &Item) -> bool {
    match (&stored.signer, &new.signer) {
        (Some(a), Some(b)) => same(a, b),
        (a, b) => a == b,
    }
}

impl Item {
    /// Whether the stored item needs no update.
    pub fn same_as(&self, new: &Self) -> bool {
        self.kind == new.kind
            && self.enabled == new.enabled
            && self.sha256 == new.sha256
            && self.signature == new.signature
            && same_signer(self, new)
            && same(&self.value, &new.value)
            && same(&self.name, &new.name)
            && same(&self.place, &new.place)
    }
}

impl What {
    pub const ALL: [Self; 5] = [Self::Added, Self::Removed, Self::Changed, Self::Updated, Self::Replaced];

    /// The word for reports and for the database.
    pub fn label(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
            Self::Updated => "updated",
            Self::Replaced => "replaced",
        }
    }
}

/// One difference between two checks.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Change {
    pub what: What,
    pub key: String,
    pub kind: &'static str,
    pub place: UntrustedText,
    pub name: UntrustedText,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<UntrustedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<UntrustedText>,
    /// Signature and signer after the change, or before a removal.
    pub signature: String,
    pub signer: Option<UntrustedText>,
}

/// Everything that was set up on the PC at one moment.
#[derive(Clone, Debug, Default)]
pub struct Inventory {
    pub items: Vec<Item>,
    /// Kinds that could not be read this time. Missing items of these kinds mean nothing.
    pub unread: HashSet<&'static str>,
}

/// An item counts as on unless Windows says that it is off.
fn on(enabled: Option<bool>) -> bool {
    enabled != Some(false)
}

/// The value as shown, with the state when that is part of the difference.
fn shown(i: &Item, with_state: bool) -> UntrustedText {
    match (with_state, on(i.enabled)) {
        (false, _) => i.value.clone(),
        (true, true) => UntrustedText::path(&format!("on: {}", i.value.as_str())),
        (true, false) => UntrustedText::path(&format!("off: {}", i.value.as_str())),
    }
}

impl Inventory {
    /// Puts the results of the collectors into one list. `coverage` and `unread` tell which kinds
    /// are incomplete.
    pub fn build(
        startup: &[StartupRecord],
        settings: &[SettingRecord],
        apps: &[AppRecord],
        coverage: &[Coverage],
        unread: &[&'static str],
    ) -> Self {
        let mut items = Vec::with_capacity(startup.len() + settings.len() + apps.len());
        for s in startup {
            // Downloads that start nothing come and go all day.
            if s.kind == "bits_job" && s.target.is_none() {
                continue;
            }
            items.push(Item {
                key: s.key.clone(),
                kind: s.kind,
                place: s.location.clone(),
                name: s.name.clone(),
                value: s.command.clone(),
                sha256: s.sha256.clone(),
                signature: if s.target.is_some() { s.signature.to_owned() } else { String::new() },
                signer: s.signer.clone(),
                enabled: s.enabled,
            });
        }
        let plain = |key: &str, kind, place: &str, name: &UntrustedText, value: &UntrustedText| Item {
            key: key.to_owned(),
            kind,
            place: UntrustedText::path(place),
            name: name.clone(),
            value: value.clone(),
            sha256: None,
            signature: String::new(),
            signer: None,
            enabled: None,
        };
        items.extend(settings.iter().map(|s| plain(&s.key, s.kind, "", &s.name, &s.value)));
        items.extend(apps.iter().map(|a| plain(&a.key, "app", a.source, &a.name, &a.version)));

        let skipped: HashSet<&str> =
            coverage.iter().filter(|c| c.status == CoverageStatus::Skipped).map(|c| c.collector).collect();
        let mut out: HashSet<&'static str> = KINDS.iter().filter(|k| skipped.contains(k.1)).map(|k| k.0).collect();
        out.extend(unread.iter().filter_map(|k| kind(k)));
        if skipped.contains(ACCOUNT) {
            out.extend(PER_USER.iter().filter_map(|k| kind(k)));
        }
        // A single setting that can't be read is left out of the list, so its absence means nothing.
        Self { items, unread: out }
    }

    /// What changed since `before`, which holds the items of the same views by key.
    pub fn changes(&self, before: &HashMap<String, Item>) -> Vec<Change> {
        let mut out = Vec::new();
        let mut present = HashSet::new();
        for i in &self.items {
            present.insert(i.key.as_str());
            let Some(old) = before.get(&i.key) else {
                if i.kind == "setting" {
                    continue; // It could not be read before.
                }
                out.push(change(What::Added, i, None, Some(i.value.clone())));
                continue;
            };
            let state = on(old.enabled) != on(i.enabled);
            // The hash is unknown when a file can't be read; that is not a change.
            let file = matches!((&old.sha256, &i.sha256), (Some(a), Some(b)) if a != b);
            let weaker = old.signature == "valid" && !matches!(i.signature.as_str(), "valid" | "not_checked");
            let other_signer = old.signature == "valid" && i.signature == "valid" && !same_signer(old, i);
            let what = if file && (weaker || other_signer) {
                What::Replaced
            } else if !same(&old.value, &i.value) || state {
                // Programs with the version in their path change their command with every update.
                let same_maker = i.signature == "valid" && old.signature == "valid" && same_signer(old, i);
                if i.kind == "app" || (same_maker && !state && same_apart_from_numbers(&old.value, &i.value)) {
                    What::Updated
                } else {
                    What::Changed
                }
            } else if file {
                What::Updated
            } else {
                continue;
            };
            out.push(change(what, i, Some(shown(old, state)), Some(shown(i, state))));
        }
        for old in before.values() {
            if present.contains(old.key.as_str()) || self.unread.contains(old.kind) || old.kind == "setting" {
                continue;
            }
            out.push(change(What::Removed, old, Some(old.value.clone()), None));
        }
        out.sort_by(|a, b| (a.kind, a.name.as_str(), &a.key).cmp(&(b.kind, b.name.as_str(), &b.key)));
        out
    }

    /// Number of items and one hash over all of them, for the log.
    pub fn summary(&self) -> (usize, String) {
        let mut lines: Vec<String> = self
            .items
            .iter()
            .map(|i| format!("{}\t{}\t{}", i.key, i.value.as_str(), i.sha256.as_deref().unwrap_or("")))
            .collect();
        lines.sort_unstable();
        let hash = Sha256::digest(lines.join("\n").as_bytes());
        (lines.len(), hash.iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// `app-1.2.3\x.exe` and `app-1.2.4\x.exe` differ only in their numbers.
fn same_apart_from_numbers(a: &UntrustedText, b: &UntrustedText) -> bool {
    let strip = |t: &UntrustedText| -> String {
        let mut out = String::new();
        for c in t.as_str().chars() {
            match c {
                '0'..='9' if out.ends_with('#') => {}
                '0'..='9' => out.push('#'),
                c => out.push(c),
            }
        }
        out
    };
    strip(a) == strip(b)
}

fn change(what: What, i: &Item, before: Option<UntrustedText>, after: Option<UntrustedText>) -> Change {
    Change {
        what,
        key: i.key.clone(),
        kind: i.kind,
        place: i.place.clone(),
        name: i.name.clone(),
        before,
        after,
        signature: i.signature.clone(),
        signer: i.signer.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(key: &str, value: &str, sha: &str, signer: Option<&str>) -> Item {
        Item {
            key: key.into(),
            kind: "run_key",
            place: UntrustedText::path("p"),
            name: UntrustedText::path(key),
            value: UntrustedText::new(value),
            sha256: Some(sha.into()),
            signature: if signer.is_some() { "valid" } else { "unsigned" }.into(),
            signer: signer.map(UntrustedText::path),
            enabled: None,
        }
    }

    fn compare(before: &[Item], now: &[Item]) -> Vec<(What, String)> {
        let old = before.iter().map(|i| (i.key.clone(), i.clone())).collect();
        let inv = Inventory { items: now.to_vec(), ..Default::default() };
        inv.changes(&old).into_iter().map(|c| (c.what, c.key)).collect()
    }

    #[test]
    fn nothing_changed_means_no_changes() {
        let a = [item("a", "x.exe", "1", Some("Acme")), item("b", "y.exe", "2", None)];
        assert!(compare(&a, &a).is_empty());
        // A file that can't be read this time is no change either.
        let mut b = a.clone();
        b[0].sha256 = None;
        b[0].signature = "not_checked".into();
        assert!(compare(&a, &b).is_empty());
    }

    #[test]
    fn a_new_entry_and_a_removed_one_are_found() {
        let (a, b) = (item("a", "x.exe", "1", None), item("b", "y.exe", "2", None));
        assert_eq!(
            compare(std::slice::from_ref(&a), std::slice::from_ref(&b)),
            [(What::Removed, "a".into()), (What::Added, "b".into())]
        );
        // Not when the check that reads this kind failed.
        let old = HashMap::from([("a".to_owned(), a)]);
        let inv = Inventory { items: vec![], unread: HashSet::from(["run_key"]) };
        assert!(inv.changes(&old).is_empty());
    }

    #[test]
    fn updates_are_told_from_replacements() {
        let old = [item("a", r"C:\app-1.2\x.exe", "1", Some("Acme"))];
        let one = |i: Item| compare(&old, &[i]).first().map(|c| c.0);
        assert_eq!(one(item("a", r"C:\app-1.3\x.exe", "2", Some("Acme"))), Some(What::Updated));
        assert_eq!(one(item("a", r"C:\app-1.2\x.exe", "2", Some("Acme"))), Some(What::Updated));
        assert_eq!(one(item("a", r"C:\app-1.2\x.exe", "2", None)), Some(What::Replaced));
        assert_eq!(one(item("a", r"C:\app-1.2\x.exe", "2", Some("Other"))), Some(What::Replaced));
        assert_eq!(one(item("a", r"C:\other\x.exe", "1", Some("Acme"))), Some(What::Changed));
        let mut off = old[0].clone();
        off.enabled = Some(false);
        assert_eq!(one(off), Some(What::Changed));
    }

    #[test]
    fn long_values_survive_storage() {
        let long = "x ".repeat(2000);
        let old = item("a", &long, "1", None);
        // What reading from the database does.
        let stored = Item { value: UntrustedText::path(old.value.as_str()), ..old.clone() };
        assert!(stored.same_as(&old) && compare(std::slice::from_ref(&stored), &[old]).is_empty());
        // A change behind the cut still shows.
        assert_eq!(compare(&[stored], &[item("a", &format!("{long}y"), "1", None)]).len(), 1);
    }

    #[test]
    fn every_kind_has_words() {
        assert!(kinds().all(|k| kind_label(k) != "item"));
        for k in crate::raw::StartupKind::ALL {
            assert!(kind(k.label()).is_some(), "{k:?} would never be compared");
        }
    }

    #[test]
    fn rights_separate_only_what_depends_on_them() {
        assert_eq!((view("run_key", true), view("run_key", false)), ("all", "all"));
        assert_ne!(view("scheduled_task", true), view("scheduled_task", false));
        assert_eq!(kind("<script>"), None);
    }
}
