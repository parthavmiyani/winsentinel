//! Installed programs: Store packages and the list that Settings shows.

use crate::reg::{Open, RegValue, find, open, subkeys, values};
use crate::util::{expand_env, init_com, known_folder};
use std::collections::HashMap;
use windows::ApplicationModel::PackageSignatureKind;
use windows::Management::Deployment::PackageManager;
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_System, FOLDERID_SystemX86, FOLDERID_Windows,
};
use windows::core::HSTRING;
use winsentinel_core::clock::filetime_to_unix;
use winsentinel_core::model::Coverage;
use winsentinel_core::paths;
use winsentinel_core::raw::{RawApp, RawApps};

/// Reads all installed programs. What could not be read goes to `coverage`.
pub fn collect(coverage: &mut Vec<Coverage>) -> RawApps {
    init_com();
    let mut list = Vec::new();
    let denied = desktop(&mut list);
    let desktop = list.len();
    let store = packages(&mut list);
    coverage.push(match store {
        Ok(()) if denied == 0 => Coverage::ok(
            "installed programs",
            format!("{desktop} desktop programs and {} Store apps.", list.len() - desktop),
        ),
        // Skipped as a whole, or missing apps would look removed.
        Ok(()) => Coverage::skipped("installed programs", format!("{denied} lists could not be opened."), None),
        Err(e) => Coverage::skipped("installed programs", format!("Store apps: {:#010x}", e.code().0), None),
    });
    let opened = opened();
    coverage.push(match &opened {
        Some(o) => Coverage::ok(
            "last use of programs",
            format!("{} programs that you opened from Explorer or the Start menu.", o.len()),
        ),
        None => Coverage::skipped("last use of programs", "Windows keeps no list for this account.", None),
    });
    RawApps { list, opened }
}

fn desktop(out: &mut Vec<RawApp>) -> usize {
    let mut denied = 0;
    for (root, path) in [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ] {
        let key = match open(root, path) {
            Open::Key(k) => k,
            Open::Missing => continue,
            Open::Denied => {
                denied += 1;
                continue;
            }
        };
        for id in subkeys(&key) {
            let Open::Key(k) = open(root, &format!(r"{path}\{id}")) else { continue };
            let vals = values(&k);
            let text = |n: &str| find(&vals, n).and_then(RegValue::text).filter(|t| !t.trim().is_empty());
            let number = |n: &str| find(&vals, n).and_then(RegValue::dword);
            // Settings leaves out the same ones: updates and hidden parts of other programs.
            let Some(name) = text("DisplayName") else { continue };
            if number("SystemComponent") == Some(1) || text("ParentKeyName").is_some() {
                continue;
            }
            // Many installers name the folder only through their icon.
            let icon = || {
                let icon = text("DisplayIcon")?;
                let file = icon.rsplit_once(',').map_or(icon.as_str(), |(f, _)| f).trim().trim_matches('"').to_owned();
                let (folder, name) = file.rsplit_once('\\')?;
                name.to_lowercase().ends_with(".exe").then(|| folder.to_owned())
            };
            out.push(RawApp {
                name,
                publisher: text("Publisher").unwrap_or_default(),
                version: text("DisplayVersion").unwrap_or_default(),
                source: "desktop",
                system: false,
                folder: text("InstallLocation")
                    .map(|f| f.trim_matches('"').to_owned())
                    .or_else(icon)
                    .map(|f| expand_env(&f)),
                size_bytes: number("EstimatedSize").filter(|n| *n > 0).map(|kb| u64::from(kb) * 1024),
                id,
            });
        }
    }
    denied
}

fn packages(out: &mut Vec<RawApp>) -> windows::core::Result<()> {
    let sid = crate::account::reader().map(|s| HSTRING::from(&s)).unwrap_or_default();
    for p in PackageManager::new()?.FindPackagesByUserSecurityId(&sid)? {
        if p.IsFramework().unwrap_or(false) || p.IsResourcePackage().unwrap_or(false) {
            continue;
        }
        let Ok(id) = p.Id() else { continue };
        let name = id.Name()?.to_string();
        let v = id.Version()?;
        let shown = p.DisplayName().map(|n| n.to_string()).ok().filter(|n| !n.trim().is_empty());
        out.push(RawApp {
            name: shown.unwrap_or_else(|| name.clone()),
            id: name,
            publisher: p.PublisherDisplayName().map(|n| n.to_string()).unwrap_or_default(),
            version: format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision),
            source: "store",
            system: p.SignatureKind().is_ok_and(|k| k == PackageSignatureKind::System),
            folder: p.InstalledPath().map(|f| f.to_string()).ok().filter(|f| !f.is_empty()),
            size_bytes: None,
        });
    }
    Ok(())
}

/// Explorer stores names in this simple code.
fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
            'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
            c => c,
        })
        .collect()
}

/// When you last opened each program yourself. Only the newest time is kept, and only in memory.
fn opened() -> Option<HashMap<String, i64>> {
    const ASSIST: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";
    // Known folders are written as IDs.
    let folders: Vec<(String, String)> =
        [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_System, FOLDERID_SystemX86, FOLDERID_Windows]
            .iter()
            .filter_map(|id| Some((format!("{{{id:?}}}"), known_folder(id)?)))
            .collect();
    let Open::Key(k) = open(HKEY_CURRENT_USER, ASSIST) else { return None };
    let mut out: HashMap<String, i64> = HashMap::new();
    for set in subkeys(&k) {
        let Open::Key(k) = open(HKEY_CURRENT_USER, &format!(r"{ASSIST}\{set}\Count")) else { continue };
        for v in values(&k) {
            let Some(time) = v.data.get(60..68).and_then(|b| b.first_chunk::<8>()).map(|b| i64::from_le_bytes(*b))
            else {
                continue;
            };
            let mut name = rot13(&v.name);
            if let Some((_, folder)) = folders.iter().find(|(id, _)| name.starts_with(id.as_str())) {
                name = format!("{folder}{}", name.split_once('}').map_or("", |(_, rest)| rest));
            }
            if time <= 0 {
                continue;
            }
            // The Start menu opens shortcuts, so those are followed to their program.
            let path =
                if name.to_lowercase().ends_with(".lnk") { crate::startup::shortcut_target(&name) } else { Some(name) };
            if let Some(p) = path.map(|p| paths::normalize(&p)).filter(|p| p.contains('\\')) {
                let unix = filetime_to_unix(time);
                out.entry(p).and_modify(|t| *t = unix.max(*t)).or_insert(unix);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_names() {
        assert_eq!(rot13(r"P:\Cebtenz Svyrf\k.rkr"), r"C:\Program Files\x.exe");
    }

    #[test]
    fn lists_programs() {
        let mut c = Vec::new();
        let a = collect(&mut c);
        assert_eq!(c.len(), 2);
        assert!(a.list.iter().any(|a| a.source == "store" && a.system), "{c:?}");
    }
}
