//! Whose settings are read: Run keys, browser extensions, COM classes and more belong to a user.
//!
//! Started by hand, that is the user who runs WinSentinel. A service runs as Windows itself and has
//! no settings of interest, so it reads those of the user who installed it. Windows only loads them
//! while that user is signed in. Other users of the PC are not covered.

use crate::reg::{self, Open, RegValue};
use crate::util::{CollectError, exists, known_folder};
use std::ffi::OsString;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_USERS};
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData, FOLDERID_Startup};
use windows::core::GUID;
use winsentinel_core::inventory::ACCOUNT;
use winsentinel_core::model::Coverage;

/// Signing in is the busiest time of the PC, so the checks wait until it is over.
const SETTLE: Duration = Duration::from_secs(300);

/// Set once, by the service.
static SID: OnceLock<String> = OnceLock::new();

#[derive(Default)]
struct User {
    signed_in: bool,
    /// Variables such as `%APPDATA%`, by lowercase name.
    vars: Vec<(String, String)>,
}

static USER: Mutex<Option<User>> = Mutex::new(None);

/// Reads per-user settings from this account instead of the own one. For the service only.
pub fn read_settings_of(sid: &str) -> Result<(), CollectError> {
    // It becomes part of a registry path.
    if !is_user_sid(sid) || SID.set(sid.to_owned()).is_err() {
        return Err(CollectError::Code(87)); // Invalid parameter.
    }
    refresh();
    Ok(())
}

fn is_user_sid(sid: &str) -> bool {
    // S-1-5-21 are local and domain accounts, S-1-12-1 are Microsoft Entra accounts.
    ["S-1-5-21-", "S-1-12-1-"].iter().any(|p| {
        sid.strip_prefix(p).is_some_and(|rest| {
            rest.split('-').count() == 4 && rest.split('-').all(|n| !n.is_empty() && n.parse::<u32>().is_ok())
        })
    })
}

/// The account of the service's user. `None` when started by hand.
pub(crate) fn sid() -> Option<String> {
    SID.get().cloned()
}

/// The account whose settings are read.
pub(crate) fn reader() -> Option<String> {
    sid().or_else(|| crate::process::own_sid().ok())
}

fn loaded() -> bool {
    match SID.get() {
        None => true,
        Some(sid) => matches!(reg::open(HKEY_USERS, &format!(r"{sid}\Software")), Open::Key(_)),
    }
}

/// Looks again who is signed in. Called before the hourly checks.
pub(crate) fn refresh() {
    if SID.get().is_none() {
        return;
    }
    let signed_in = loaded();
    let user = User { signed_in, vars: if signed_in { variables() } else { Vec::new() } };
    *USER.lock().unwrap_or_else(PoisonError::into_inner) = Some(user);
}

fn with<T>(f: impl FnOnce(&User) -> T) -> Option<T> {
    USER.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(f)
}

pub(crate) fn signed_in() -> bool {
    with(|u| u.signed_in).unwrap_or(true)
}

/// Whether the user has been there for a while, but was not when the checks ran.
pub(crate) fn arrived() -> bool {
    static SINCE: Mutex<Option<Instant>> = Mutex::new(None);
    let mut since = SINCE.lock().unwrap_or_else(PoisonError::into_inner);
    if signed_in() || !loaded() {
        *since = None;
        return false;
    }
    since.get_or_insert_with(Instant::now).elapsed() >= SETTLE
}

/// Says once for all checks when the settings could not be read.
pub(crate) fn coverage() -> Option<Coverage> {
    SID.get()?;
    // Signing out halfway makes everything look deleted, so this asks a second time.
    Some(if signed_in() && loaded() {
        Coverage::partial(ACCOUNT, "Of the user who installed the service. Other users are not covered.", None)
    } else {
        Coverage::skipped(
            ACCOUNT,
            "The user who installed the service was not signed in, so startup entries, browser extensions, programs, proxy and certificates of that user were not read.",
            None,
        )
    })
}

fn variables() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    // Windows writes the first one at sign-in. The second holds what the user has set.
    for key in ["Volatile Environment", "Environment"] {
        let Open::Key(k) = reg::open(HKEY_CURRENT_USER, key) else { continue };
        for v in reg::values(&k) {
            if let Some(text) = v.text() {
                out.push((v.name.to_lowercase(), text));
            }
        }
    }
    out
}

/// Variables that differ between users. For others, the value of the system wins, so that a user
/// can't redefine a name such as `%SystemRoot%` for the service.
const OWN: &[&str] =
    &["appdata", "homedrive", "homepath", "localappdata", "temp", "tmp", "userdomain", "username", "userprofile"];

/// Puts in the variables of the service's user. Windows does the rest.
pub(crate) fn expand(s: &str) -> String {
    let known = |name: &str| OWN.contains(&name) || std::env::var_os(name).is_none();
    with(|u| replace(s, |name| known(name).then(|| u.vars.iter().find(|(n, _)| n == name).map(|v| v.1.clone()))?))
        .unwrap_or_else(|| s.to_owned())
}

/// Replaces `%name%`, also inside values, but not without end.
fn replace(s: &str, find: impl Fn(&str) -> Option<String>) -> String {
    let mut text = s.to_owned();
    for _ in 0..3 {
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        let mut changed = false;
        while let Some((before, after)) = rest.split_once('%') {
            out.push_str(before);
            if let Some((name, tail)) = after.split_once('%')
                && let Some(value) = find(&name.to_lowercase())
            {
                out.push_str(&value);
                rest = tail;
                changed = true;
            } else {
                out.push('%');
                rest = after;
            }
        }
        out.push_str(rest);
        text = out;
        if !changed || text.len() > 32_000 {
            break;
        }
    }
    text
}

/// A folder of the user. Folders of the PC are the same for everyone.
pub(crate) fn folder(id: &GUID) -> Option<String> {
    let own =
        [(FOLDERID_LocalAppData, "Local AppData"), (FOLDERID_RoamingAppData, "AppData"), (FOLDERID_Startup, "Startup")];
    let Some((_, name)) = own.iter().find(|(o, _)| SID.get().is_some() && o == id) else { return known_folder(id) };
    const PLACES: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    let text = reg::value(HKEY_CURRENT_USER, PLACES, name).as_ref().and_then(RegValue::text)?;
    let path = crate::util::expand_env(&text);
    (exists(&path) == Some(true)).then_some(path)
}

/// Where Windows looks for programs that are named without a folder.
pub(crate) fn search_path() -> OsString {
    let mut path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(Some(own)) = with(|u| u.vars.iter().find(|(n, _)| n == "path").map(|v| v.1.clone())) {
        path.push(";");
        path.push(crate::util::expand_env(&own));
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accounts_of_people_are_accepted() {
        assert!(is_user_sid("S-1-5-21-1-2-3-1001"));
        assert!(is_user_sid("S-1-12-1-1-2-3-4"));
        for bad in ["", "S-1-5-18", "S-1-5-21-1-2-3", r"S-1-5-21-1-2-3-1\x", "S-1-5-21-1-2-3-", "S-1-5-21-1-2-3-4-5"] {
            assert!(!is_user_sid(bad), "{bad}");
        }
    }

    #[test]
    fn variables_are_replaced_but_never_endlessly() {
        let vars = |n: &str| match n {
            "temp" => Some(r"%USERPROFILE%\Temp".to_owned()),
            "userprofile" => Some(r"C:\Users\x".to_owned()),
            "loop" => Some("%loop%%loop%".to_owned()),
            _ => None,
        };
        assert_eq!(replace(r"%Temp%\a", vars), r"C:\Users\x\Temp\a");
        assert_eq!(replace("100% %other% %TEMP", vars), "100% %other% %TEMP");
        assert!(replace("%loop%", vars).len() < 100);
    }

    /// The registry holds the same folders that Windows names, which the service relies on.
    #[test]
    fn folders_from_the_registry_are_right() {
        let sid = crate::process::own_sid().unwrap();
        let vars = variables();
        let find = |n: &str| vars.iter().find(|v| v.0 == n).map(|v| v.1.clone());
        for (id, name) in [(FOLDERID_LocalAppData, "Local AppData"), (FOLDERID_Startup, "Startup")] {
            let key = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
            let text = reg::value(HKEY_USERS, &key, name).as_ref().and_then(RegValue::text).unwrap();
            assert_eq!(replace(&text, find).to_lowercase(), known_folder(&id).unwrap().to_lowercase());
        }
    }
}
