//! Browser extensions: name, permissions and where they came from.
//!
//! Only the list of extensions is taken from the browsers' settings files. Everything else in them
//! is skipped while reading and never kept. Passwords, cookies and history are in other files,
//! which are not opened.

use crate::account::folder;
use crate::startup::bare;
use serde::Deserialize;
use serde::de::IgnoredAny;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData};
use winsentinel_core::model::Coverage;
use winsentinel_core::raw::{RawStartup, StartupKind};

const CHROMIUM: [(&str, &str); 6] = [
    ("Chrome", r"Google\Chrome\User Data"),
    ("Edge", r"Microsoft\Edge\User Data"),
    ("Brave", r"BraveSoftware\Brave-Browser\User Data"),
    ("Vivaldi", r"Vivaldi\User Data"),
    ("Chromium", r"Chromium\User Data"),
    ("Opera", r"Opera Software\Opera Stable"),
];
const MAX_FILE: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct Preferences {
    extensions: Option<Extensions>,
}

#[derive(Deserialize)]
struct Extensions {
    settings: Option<HashMap<String, Extension>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Extension {
    location: Option<i64>,
    state: Option<i64>,
    /// Newer versions list the reasons why an extension is off instead of a state.
    disable_reasons: Option<Reasons>,
    from_webstore: Option<bool>,
    path: Option<String>,
    manifest: Option<Manifest>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Reasons {
    Number(i64),
    List(Vec<IgnoredAny>),
    Other(IgnoredAny),
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Manifest {
    name: Option<String>,
    default_locale: Option<String>,
    update_url: Option<String>,
    /// Usually texts, but some entries are objects.
    permissions: Vec<Permission>,
    host_permissions: Vec<Permission>,
    content_scripts: Vec<ContentScript>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Permission {
    Text(String),
    Other(IgnoredAny),
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ContentScript {
    matches: Vec<String>,
}

fn read<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    if std::fs::metadata(path).ok()?.len() > MAX_FILE {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(text.trim_start_matches('\u{FEFF}')).ok()
}

/// Where an extension came from, from the browser's own numbering.
fn source(location: Option<i64>, from_store: Option<bool>) -> Option<&'static str> {
    Some(match location {
        Some(1) if from_store == Some(false) => "installed from outside the store",
        Some(1) => "store",
        Some(2 | 3 | 6) => "added by another program",
        Some(4 | 8) => "loaded from a folder",
        Some(7 | 9) => "forced by policy",
        Some(5 | 10) => return None, // Part of the browser.
        _ => "unknown source",
    })
}

/// Extensions name themselves through a translation file.
fn display_name(dir: Option<&Path>, m: &Manifest) -> Option<String> {
    #[derive(Deserialize)]
    struct Message {
        message: String,
    }
    let name = m.name.clone()?;
    let Some(key) = name.strip_prefix("__MSG_").and_then(|n| n.strip_suffix("__")) else { return Some(name) };
    let locale = m.default_locale.as_deref().unwrap_or("en");
    if locale.contains(['\\', '/', '.', ':']) {
        return Some(name);
    }
    let file = dir?.join("_locales").join(locale).join("messages.json");
    let messages: HashMap<String, Message> = read(&file)?;
    messages.into_iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, m)| m.message)
}

fn texts(list: Vec<Permission>) -> Vec<String> {
    list.into_iter().filter_map(|p| if let Permission::Text(t) = p { Some(t) } else { None }).collect()
}

fn is_site(p: &str) -> bool {
    p.contains("://") || p == "<all_urls>"
}

/// The permissions without site patterns, then how many sites it can read.
fn access(mut permissions: Vec<String>, sites: Vec<String>) -> String {
    let mut all: Vec<String> = permissions.iter().filter(|p| is_site(p)).cloned().chain(sites).collect();
    permissions.retain(|p| !is_site(p));
    permissions.sort();
    permissions.dedup();
    all.sort();
    all.dedup();
    let every = |s: &String| matches!(s.as_str(), "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*");
    let reach = match all.len() {
        _ if all.iter().any(every) => "all websites".to_owned(),
        0 => "no websites".to_owned(),
        n => format!("{n} website patterns"),
    };
    if permissions.is_empty() { reach } else { format!("{reach}; {}", permissions.join(", ")) }
}

fn chromium_profile(browser: &str, dir: &Path, out: &mut Vec<RawStartup>) -> bool {
    let mut found: HashMap<String, Extension> = HashMap::new();
    let mut readable = false;
    for file in ["Preferences", "Secure Preferences"] {
        if let Some(p) = read::<Preferences>(&dir.join(file)) {
            readable = true;
            for (id, e) in p.extensions.and_then(|e| e.settings).unwrap_or_default() {
                // The same extension can be in both files, complete in only one of them.
                if e.location.is_some() || !found.contains_key(&id) {
                    found.insert(id, e);
                }
            }
        }
    }
    let profile = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    for (id, e) in found {
        let Some(source) = source(e.location, e.from_webstore) else { continue };
        let folder = e.path.as_deref().map(|p| {
            let p = PathBuf::from(p);
            if p.is_absolute() { p } else { dir.join("Extensions").join(p) }
        });
        let on_disk = folder.as_deref().and_then(|f| read::<Manifest>(&f.join("manifest.json")));
        // The file on disk is what runs; the settings may hold an old copy or none.
        let Some(m) = on_disk.or(e.manifest) else { continue };
        let name = display_name(folder.as_deref(), &m).unwrap_or_else(|| id.clone());
        let enabled = match (&e.disable_reasons, e.state) {
            (Some(Reasons::Number(n)), _) => *n == 0,
            (Some(Reasons::List(l)), _) => l.is_empty(),
            (_, Some(s)) => s == 1,
            _ => true,
        };
        let store = m.update_url.as_deref().is_some_and(|u| {
            ["https://clients2.google.com/", "https://edge.microsoft.com/"].iter().any(|s| u.starts_with(s))
        });
        let source = if source == "store" && !store { "updates from outside the store" } else { source };
        let mut sites = texts(m.host_permissions);
        sites.extend(m.content_scripts.into_iter().flat_map(|c| c.matches));
        out.push(RawStartup {
            enabled: Some(enabled),
            detail: Some(access(texts(m.permissions), sites)),
            ..bare(
                StartupKind::BrowserExtension,
                format!("{browser}, profile {profile}, {id}"),
                name,
                source.to_owned(),
            )
        });
    }
    readable
}

#[derive(Deserialize)]
struct Addons {
    addons: Vec<Addon>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Addon {
    id: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    location: Option<String>,
    active: Option<bool>,
    signed_state: Option<i64>,
    default_locale: Option<Locale>,
    user_permissions: Option<Granted>,
}

#[derive(Deserialize)]
struct Locale {
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Granted {
    permissions: Vec<String>,
    origins: Vec<String>,
}

fn firefox_profile(dir: &Path, out: &mut Vec<RawStartup>) -> bool {
    let Some(list) = read::<Addons>(&dir.join("extensions.json")) else { return false };
    let profile = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    for a in list.addons {
        let place = a.location.as_deref().unwrap_or_default();
        if a.kind.as_deref() != Some("extension") || place.starts_with("app-builtin") || place.starts_with("app-system")
        {
            continue;
        }
        let source = match (place, a.signed_state) {
            ("app-temporary", _) => "loaded from a folder",
            ("app-profile", Some(s)) if s > 0 => "store",
            ("app-profile", _) => "not signed by Mozilla",
            _ => "added by another program",
        };
        let g = a.user_permissions.unwrap_or_default();
        out.push(RawStartup {
            enabled: a.active,
            detail: Some(access(g.permissions, g.origins)),
            ..bare(
                StartupKind::BrowserExtension,
                format!("Firefox, profile {profile}, {}", a.id),
                a.default_locale.and_then(|l| l.name).unwrap_or(a.id),
                source.to_owned(),
            )
        });
    }
    true
}

fn folders(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()
}

pub fn collect(out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    let before = out.len();
    let (mut profiles, mut unreadable) = (0, 0);
    let mut count = |ok: bool| if ok { profiles += 1 } else { unreadable += 1 };
    let (local, roaming) = (folder(&FOLDERID_LocalAppData), folder(&FOLDERID_RoamingAppData));
    for (browser, sub) in CHROMIUM {
        let Some(base) = (if browser == "Opera" { &roaming } else { &local }) else { continue };
        let base = Path::new(base).join(sub);
        // Opera keeps its only profile in the main folder.
        for dir in folders(&base).into_iter().chain([base.clone()]).filter(|d| d.join("Preferences").is_file()) {
            count(chromium_profile(browser, &dir, out));
        }
    }
    if let Some(r) = &roaming {
        for dir in folders(&Path::new(r).join(r"Mozilla\Firefox\Profiles")) {
            if dir.join("extensions.json").is_file() {
                count(firefox_profile(&dir, out));
            }
        }
    }
    let detail = format!("{} in {profiles} profiles of your account.", out.len() - before);
    coverage.push(if unreadable == 0 {
        Coverage::ok("browser extensions", detail)
    } else {
        Coverage::partial(
            "browser extensions",
            format!("{detail} {unreadable} profiles could not be read."),
            Some("Close the browser and try again."),
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_chromium_profile() {
        let dir = std::env::temp_dir().join(format!("winsentinel-ext-{}", std::process::id()));
        let ext = dir.join(r"Extensions\aaa\1.0");
        std::fs::create_dir_all(ext.join(r"_locales\en")).unwrap();
        std::fs::write(
            ext.join("manifest.json"),
            r#"{"name":"__MSG_n__","default_locale":"en","update_url":"https://clients2.google.com/service/update2/crx",
                "permissions":["tabs","cookies",{"usb":[]}],"host_permissions":["<all_urls>"]}"#,
        )
        .unwrap();
        std::fs::write(ext.join(r"_locales\en\messages.json"), r#"{"N":{"message":"Good"}}"#).unwrap();
        // The rest of the file is skipped, whatever it holds.
        std::fs::write(
            dir.join("Secure Preferences"),
            r#"{"account":{"token":"SECRET"},"extensions":{"settings":{
                "aaa":{"location":1,"state":1,"path":"aaa\\1.0"},
                "bbb":{"location":4,"disable_reasons":[1],"path":"C:\\no such","manifest":{"name":"Dev","permissions":["debugger"]}},
                "ccc":{"location":5,"manifest":{"name":"Built in"}}}}}"#,
        )
        .unwrap();
        let mut out = Vec::new();
        assert!(chromium_profile("Chrome", &dir, &mut out));
        std::fs::remove_dir_all(&dir).unwrap();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        let got: Vec<_> =
            out.iter().map(|i| (i.name.as_str(), i.command.as_str(), i.enabled, i.detail.as_deref())).collect();
        assert_eq!(
            got,
            [
                ("Dev", "loaded from a folder", Some(false), Some("no websites; debugger")),
                ("Good", "store", Some(true), Some("all websites; cookies, tabs")),
            ]
        );
    }
}
