//! Security settings: Defender, firewall, encryption, remote access, names and certificates.
//!
//! Everything is read from the registry, WMI and documented functions. Nothing is changed.

use crate::reg::{Open, RegValue, find, open, subkeys, value, values};
use crate::util::{expand_env, init_com, wide, windows_dir};
use crate::{events, util};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::ptr::null_mut;
use windows::Win32::Foundation::PROPERTYKEY;
use windows::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupGetMembers,
};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID, CERT_NAME_FRIENDLY_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
    CERT_QUERY_ENCODING_TYPE, CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_REGISTRY_W,
    CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE,
    CERT_SYSTEM_STORE_USERS_ID, CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty,
    CertGetNameStringW, CertOpenStore,
};
use windows::Win32::Storage::FileSystem::GetDriveTypeW;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::System::UpdateAgent::{AutomaticUpdates, IAutomaticUpdates2, IUpdateSession, UpdateSession};
use windows::Win32::System::Variant::VT_DATE;
use windows::Win32::UI::Shell::PropertiesSystem::PSGetPropertyKeyFromName;
use windows::Win32::UI::Shell::{IShellItem2, SHCreateItemFromParsingName};
use windows::core::{BSTR, Error, PCWSTR, w};
use winsentinel_core::clock::unix_now;
use winsentinel_core::model::Coverage;
use winsentinel_core::raw::{Defender, Exclusion, RawPosture, Root, Share, Updates};
use winsentinel_core::rules::security::is_protected;

const ADMIN: Option<&str> = Some("Run as administrator.");
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const DRIVE_FIXED: u32 = 3;
/// The certificate stores of all users who are signed in, by account ID.
const USERS: u32 = CERT_SYSTEM_STORE_USERS_ID << 16;
const MAX_HOSTS_BYTES: u64 = 8 * 1024 * 1024;
/// Longer hosts files are block lists. Then only the entries that lead somewhere are kept.
const MANY_HOSTS: usize = 300;
const MAX_EXCLUSION_EVENTS: usize = 3000;

/// Reads everything. `updates` can bring a result from earlier today, because that check is slow.
pub fn collect(elevated: bool, updates: Option<Updates>, coverage: &mut Vec<Coverage>) -> RawPosture {
    init_com();
    let mut p = RawPosture::default();
    defender(&mut p, coverage);
    p.other_antivirus = other_antivirus();
    let unread = switches(&mut p);
    p.encryption = encryption();
    let mut missing = unread;
    if p.encryption.is_empty() {
        missing.push("drive encryption");
    }
    coverage.push(if missing.is_empty() {
        Coverage::ok(
            "security settings",
            "Firewall, user control, boot, memory, logon data, encryption, remote access.",
        )
    } else {
        Coverage::partial("security settings", format!("Could not be read: {}.", missing.join(", ")), ADMIN)
    });
    p.shares = shares(coverage);
    p.admins = admins(coverage);
    p.updates = missing_updates(updates, coverage);
    p.hosts = hosts(coverage);
    p.proxies = proxies(coverage);
    p.dns = dns_servers(coverage);
    p.roots = roots(coverage);
    p.events = crate::secevents::collect(elevated, coverage);
    p
}

fn dword(root: HKEY, path: &str, name: &str) -> Option<u32> {
    value(root, path, name)?.dword()
}

fn machine(path: &str, name: &str) -> Option<u32> {
    dword(HKEY_LOCAL_MACHINE, path, name)
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_MpComputerStatus")]
struct MpStatus {
    #[serde(rename = "AMServiceEnabled")]
    service: Option<bool>,
    #[serde(rename = "RealTimeProtectionEnabled")]
    real_time: Option<bool>,
    #[serde(rename = "BehaviorMonitorEnabled")]
    behaviour: Option<bool>,
    #[serde(rename = "IsTamperProtected")]
    tamper: Option<bool>,
    #[serde(rename = "AntivirusSignatureAge")]
    age: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_MpPreference")]
struct MpPreference {
    #[serde(rename = "ExclusionPath")]
    paths: Option<Vec<String>>,
    #[serde(rename = "ExclusionProcess")]
    processes: Option<Vec<String>>,
    #[serde(rename = "ExclusionExtension")]
    extensions: Option<Vec<String>>,
    #[serde(rename = "PUAProtection")]
    pua: Option<u8>,
}

fn wmi_one<T: serde::de::DeserializeOwned>(namespace: &str) -> Result<Option<T>, wmi::WMIError> {
    Ok(wmi::WMIConnection::with_namespace_path(namespace)?.query::<T>()?.into_iter().next())
}

fn defender(p: &mut RawPosture, coverage: &mut Vec<Coverage>) {
    const SPACE: &str = r"ROOT\Microsoft\Windows\Defender";
    let status = wmi_one::<MpStatus>(SPACE);
    let preference = wmi_one::<MpPreference>(SPACE).ok().flatten();
    coverage.push(match status {
        Ok(Some(s)) => {
            p.defender = Some(Defender {
                running: s.service.unwrap_or(false),
                real_time: s.real_time.unwrap_or(false),
                behaviour: s.behaviour,
                tamper: s.tamper,
                signature_age_days: s.age,
                pua: preference.as_ref().and_then(|m| m.pua),
            });
            Coverage::ok("Defender status", "Protection, tamper protection and age of the definitions.")
        }
        // Removed or broken: the Windows service list still tells whether it is there.
        Ok(None) => Coverage::skipped("Defender status", "Defender gave no answer.", None),
        Err(e) => Coverage::skipped("Defender status", format!("WMI error: {e}"), None),
    });

    let mut list = Vec::new();
    // Without administrator rights, the list holds only a note that says so.
    let mut hidden = preference.is_none();
    if let Some(m) = preference {
        for (kind, items) in [("path", m.paths), ("process", m.processes), ("extension", m.extensions)] {
            for value in items.unwrap_or_default() {
                if value.starts_with("N/A:") {
                    hidden = true;
                } else {
                    list.push(Exclusion { kind, value });
                }
            }
        }
    }
    if !hidden {
        coverage.push(Coverage::ok("Defender exclusions", format!("{} exclusions.", list.len())));
        p.exclusions = Some(list);
        return;
    }
    match exclusions_from_log() {
        Ok(list) => {
            coverage.push(Coverage::partial(
                "Defender exclusions",
                format!(
                    "Windows shows them only to administrators. Defender's log mentions {} that were added and not removed; older ones are unknown.",
                    list.len()
                ),
                ADMIN,
            ));
            p.exclusions = Some(list);
            p.exclusions_from_log = true;
        }
        Err(e) => coverage.push(Coverage::skipped(
            "Defender exclusions",
            format!("Neither the settings nor the log could be read: {:#010x}.", e.code().0),
            ADMIN,
        )),
    }
}

/// The exclusion in a value such as `HKLM\...\Exclusions\Paths\C:\x = 0x0`.
fn parse_exclusion(text: &str) -> Option<Exclusion> {
    let (_, rest) = text.split_once(r"\Exclusions\")?;
    let (kind, rest) = rest.split_once('\\')?;
    let kind = match kind {
        "Paths" => "path",
        "Processes" => "process",
        "Extensions" => "extension",
        _ => return None,
    };
    let value = rest.rsplit_once(" = ").map_or(rest, |(v, _)| v).trim();
    (!value.is_empty()).then(|| Exclusion { kind, value: value.to_owned() })
}

/// Replays Defender's record of its own settings, newest first: the last word on each entry counts.
fn exclusions_from_log() -> Result<Vec<Exclusion>, Error> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    events::each(events::DEFENDER, "*[System[EventID=5007]]", MAX_EXCLUSION_EVENTS, true, |xml| {
        for (field, added) in [("New Value", true), ("Old Value", false)] {
            let Some(e) = events::data(xml, Some(field)).and_then(|v| parse_exclusion(&events::unescape(v))) else {
                continue;
            };
            if seen.insert((e.kind, e.value.to_lowercase())) && added {
                out.push(e);
            }
        }
    })?;
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename = "AntiVirusProduct")]
struct Antivirus {
    #[serde(rename = "displayName")]
    name: Option<String>,
    #[serde(rename = "productState")]
    state: Option<u32>,
}

fn other_antivirus() -> Vec<String> {
    let Ok(conn) = wmi::WMIConnection::with_namespace_path(r"ROOT\SecurityCenter2") else { return Vec::new() };
    let list: Vec<Antivirus> = conn.query().unwrap_or_default();
    list.into_iter()
        // The second byte says whether it is on.
        .filter(|a| a.state.is_some_and(|s| (s >> 12) & 0xF == 1))
        .filter_map(|a| a.name)
        .filter(|n| !n.to_lowercase().contains("defender"))
        .collect()
}

#[derive(Deserialize)]
#[serde(rename = "Win32_DeviceGuard")]
struct DeviceGuard {
    #[serde(rename = "SecurityServicesRunning")]
    running: Option<Vec<u32>>,
}

/// Simple on/off settings. Returns the names of those that could not be read.
fn switches(p: &mut RawPosture) -> Vec<&'static str> {
    const RULES: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    // With its service switched off, the settings below mean nothing.
    let service = machine(&format!(r"{SERVICES}\mpssvc"), "Start").is_none_or(|s| s != 4);
    for (shown, key) in [("domain", "DomainProfile"), ("private", "StandardProfile"), ("public", "PublicProfile")] {
        let state = machine(&format!(r"{POLICY}\{key}"), "EnableFirewall")
            .or_else(|| machine(&format!(r"{RULES}\{key}"), "EnableFirewall"));
        if let Some(s) = state {
            p.firewall.push((shown, service && s != 0));
        }
    }

    const UAC: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    if let Open::Key(k) = open(HKEY_LOCAL_MACHINE, UAC) {
        let v = values(&k);
        let get = |n: &str| find(&v, n).and_then(RegValue::dword);
        // Both are on when the value is missing.
        p.uac = Some(get("EnableLUA") != Some(0));
        p.uac_asks = Some(get("ConsentPromptBehaviorAdmin") != Some(0));
    }
    p.secure_boot =
        machine(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled").map(|v| v == 1);
    p.memory_integrity = wmi_one::<DeviceGuard>(r"ROOT\Microsoft\Windows\DeviceGuard")
        .ok()
        .flatten()
        .and_then(|d| d.running)
        .map(|r| r.contains(&2));
    if let Open::Key(k) = open(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Lsa") {
        let state = find(&values(&k), "RunAsPPL").and_then(RegValue::dword);
        p.lsa_protection = Some(matches!(state, Some(1 | 2)));
    }
    const DIGEST: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    p.plain_passwords = Some(machine(DIGEST, "UseLogonCredential") == Some(1));

    const REMOTE: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    const REMOTE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    let denied = machine(REMOTE_POLICY, "fDenyTSConnections").or_else(|| machine(REMOTE, "fDenyTSConnections"));
    p.remote_desktop = denied.map(|d| d == 0);
    p.remote_desktop_nla = machine(REMOTE_POLICY, "UserAuthentication")
        .or_else(|| machine(&format!(r"{REMOTE}\WinStations\RDP-Tcp"), "UserAuthentication"))
        .map(|v| v != 0);

    p.smb1 = match machine(&format!(r"{SERVICES}\LanmanServer\Parameters"), "SMB1") {
        Some(v) => Some(v != 0),
        // The client driver is only there when the Windows feature is installed.
        None => Some(machine(&format!(r"{SERVICES}\mrxsmb10"), "Start").is_some_and(|s| s != 4)),
    };
    [
        ("firewall", p.firewall.len() < 3),
        ("user control", p.uac.is_none()),
        ("Secure Boot", p.secure_boot.is_none()),
        ("memory integrity", p.memory_integrity.is_none()),
        ("LSA protection", p.lsa_protection.is_none()),
        ("Remote Desktop", p.remote_desktop.is_none()),
    ]
    .into_iter()
    .filter_map(|(name, unread)| unread.then_some(name))
    .collect()
}

/// Asks the same source that puts the lock icon on drives in Explorer, which needs no rights.
fn encryption() -> Vec<(String, bool, bool)> {
    let mut key = PROPERTYKEY::default();
    // SAFETY: a constant, NUL-terminated name and a valid out pointer.
    if unsafe { PSGetPropertyKeyFromName(w!("System.Volume.BitLockerProtection"), &mut key) }.is_err() {
        return Vec::new();
    }
    let system = windows_dir().and_then(|w| w.chars().next()).unwrap_or('C').to_ascii_uppercase();
    ('A'..='Z')
        .filter_map(|letter| {
            let root = wide(&format!(r"{letter}:\"));
            // SAFETY: `root` is NUL-terminated and lives through both calls; COM is ready. The
            // smart pointer releases the item.
            let state = unsafe {
                if GetDriveTypeW(PCWSTR(root.as_ptr())) != DRIVE_FIXED {
                    return None;
                }
                let item: IShellItem2 = SHCreateItemFromParsingName(PCWSTR(root.as_ptr()), None).ok()?;
                item.GetInt32(&key).ok()?
            };
            let encrypted = match state {
                1 | 3 | 6 => true,  // On, being encrypted, locked.
                2 | 4 | 5 => false, // Off, being decrypted, suspended.
                _ => return None,
            };
            Some((format!("{letter}:"), letter == system, encrypted))
        })
        .collect()
}

fn shares(coverage: &mut Vec<Coverage>) -> Option<Vec<Share>> {
    match open(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\LanmanServer\Shares")) {
        Open::Key(k) => {
            let list: Vec<Share> = values(&k)
                .into_iter()
                .filter_map(|v| {
                    let fields = v.list();
                    let get = |n: &str| fields.iter().find_map(|f| f.strip_prefix(n)?.strip_prefix('='));
                    // Type 0 is a folder; printers have others.
                    let folder = get("Type").and_then(|t| t.trim().parse::<u32>().ok()).unwrap_or(0) & 0xF == 0;
                    folder.then(|| Share { name: v.name.clone(), path: get("Path").unwrap_or_default().to_owned() })
                })
                .collect();
            coverage.push(Coverage::ok(
                "network shares",
                format!("{} folders. The built-in ones, such as C$, are left out.", list.len()),
            ));
            Some(list)
        }
        Open::Missing => {
            coverage.push(Coverage::ok("network shares", "None."));
            Some(Vec::new())
        }
        Open::Denied => {
            coverage.push(Coverage::skipped("network shares", "The list could not be opened.", ADMIN));
            None
        }
    }
}

fn admins(coverage: &mut Vec<Coverage>) -> Option<Vec<String>> {
    // The group has another name in each language.
    let group = util::account_name("S-1-5-32-544").and_then(|n| n.rsplit('\\').next().map(wide));
    let Some(group) = group else {
        coverage.push(Coverage::skipped("administrators", "The group was not found.", None));
        return None;
    };
    let mut buffer: *mut u8 = null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    // SAFETY: `group` is NUL-terminated and all out pointers are valid. On success the buffer holds
    // `read` entries whose texts live inside it; it is freed once, after copying them.
    let (code, list) = unsafe {
        let code = NetLocalGroupGetMembers(
            PCWSTR::null(),
            PCWSTR(group.as_ptr()),
            2,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            None,
        );
        let mut list = Vec::new();
        if code == 0 && !buffer.is_null() {
            let entries = std::slice::from_raw_parts(buffer.cast::<LOCALGROUP_MEMBERS_INFO_2>(), read as usize);
            for e in entries {
                if let Some(name) = (!e.lgrmi2_domainandname.is_null()).then(|| e.lgrmi2_domainandname.to_string().ok())
                {
                    // Deleted accounts leave an empty name behind.
                    list.push(name.filter(|n| !n.trim_matches('\\').is_empty()).unwrap_or_else(|| "(unknown)".into()));
                }
            }
        }
        if !buffer.is_null() {
            NetApiBufferFree(Some(buffer.cast::<c_void>().cast_const()));
        }
        (code, list)
    };
    if code != 0 {
        coverage.push(Coverage::skipped("administrators", format!("Windows error {code}"), ADMIN));
        return None;
    }
    coverage.push(Coverage::ok("administrators", format!("{} accounts.", list.len())));
    Some(list)
}

fn missing_updates(earlier: Option<Updates>, coverage: &mut Vec<Coverage>) -> Option<Updates> {
    let result = earlier.map_or_else(search_updates, Ok);
    match result {
        Ok(u) => {
            let when = u.checked_days_ago.map_or_else(|| "unknown".into(), |d| format!("{d} days ago"));
            coverage.push(Coverage::ok(
                "missing updates",
                format!(
                    "{} missing. Taken from what Windows Update found itself, last {when}; WinSentinel does not go online.",
                    u.missing.len()
                ),
            ));
            Some(u)
        }
        Err(e) => {
            let detail = format!("Windows Update did not answer: {:#010x}.", e.code().0);
            coverage.push(Coverage::skipped("missing updates", detail, None));
            None
        }
    }
}

/// Asks Windows Update for what it already knows. This takes some seconds.
fn search_updates() -> Result<Updates, Error> {
    // SAFETY: COM is ready on this thread. All calls only read, `SetOnline(false)` keeps the search
    // off the network, and smart pointers release the objects.
    unsafe {
        let session: IUpdateSession = CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER)?;
        let searcher = session.CreateUpdateSearcher()?;
        searcher.SetOnline(false.into())?;
        let found = searcher.Search(&BSTR::from("IsInstalled=0 and IsHidden=0 and Type='Software'"))?.Updates()?;
        let mut missing = Vec::new();
        for i in 0..found.Count()? {
            let u = found.get_Item(i)?;
            missing.push((u.Title()?.to_string(), u.MsrcSeverity().map(|s| s.to_string()).unwrap_or_default()));
        }
        Ok(Updates { missing, checked_days_ago: last_update_check() })
    }
}

/// How long ago Windows Update last looked for updates. Without this, "none missing" could just
/// mean that nobody looked.
fn last_update_check() -> Option<u32> {
    // SAFETY: as above. The union field is read only after checking which one is set.
    let date = unsafe {
        let auto: IAutomaticUpdates2 = CoCreateInstance(&AutomaticUpdates, None, CLSCTX_INPROC_SERVER).ok()?;
        let v = auto.Results().ok()?.LastSearchSuccessDate().ok()?;
        let inner = &v.Anonymous.Anonymous;
        (inner.vt == VT_DATE).then(|| inner.Anonymous.date)?
    };
    // Days since 1899-12-30.
    let unix = ((date - 25_569.0) * 86_400.0) as i64;
    u32::try_from((unix_now() - unix).max(0) / 86_400).ok()
}

fn parse_hosts(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or(l))
        .flat_map(|l| {
            let mut words = l.split_whitespace();
            let address = words.next().unwrap_or_default().to_owned();
            words.map(move |name| (address.clone(), name.to_owned())).collect::<Vec<_>>()
        })
        .collect()
}

fn hosts(coverage: &mut Vec<Coverage>) -> Option<Vec<(String, String)>> {
    // The folder can be changed in the registry, which would hide the real file.
    let folder = value(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\Tcpip\Parameters"), "DataBasePath")
        .and_then(|v| v.text())
        .map_or_else(|| expand_env(r"%SystemRoot%\System32\drivers\etc"), |t| expand_env(&t));
    let path = format!(r"{}\hosts", folder.trim_end_matches('\\'));
    let size = std::fs::metadata(&path).map(|m| m.len());
    if util::exists(&path) == Some(false) {
        coverage.push(Coverage::ok("hosts file", "There is none."));
        return Some(Vec::new());
    }
    let text = match size {
        Ok(n) if n <= MAX_HOSTS_BYTES => std::fs::read(&path).ok(),
        _ => None,
    };
    let Some(text) = text else {
        coverage.push(Coverage::skipped("hosts file", "It could not be read or is too large.", ADMIN));
        return None;
    };
    let mut list = parse_hosts(&String::from_utf8_lossy(&text));
    let total = list.len();
    if total > MANY_HOSTS {
        let blocked = |a: &str| matches!(a, "0.0.0.0" | "127.0.0.1" | "::" | "::1");
        list.retain(|(address, name)| !blocked(address) || is_protected(name));
        let detail = format!("{total} entries. It is a block list, so blocked names are not listed one by one.");
        coverage.push(Coverage::partial("hosts file", detail, None));
    } else {
        coverage.push(Coverage::ok("hosts file", format!("{total} entries.")));
    }
    Some(list)
}

/// The proxy in the setting that `netsh winhttp` writes: flags, length and text.
fn winhttp_proxy(data: &[u8]) -> Option<String> {
    let number = |at: usize| data.get(at..at + 4)?.first_chunk::<4>().map(|b| u32::from_le_bytes(*b));
    if number(8)? & 2 == 0 {
        return None;
    }
    let len = number(12)? as usize;
    let text = data.get(16..16usize.checked_add(len)?)?;
    Some(String::from_utf8_lossy(text).into_owned()).filter(|t| !t.is_empty())
}

fn proxies(coverage: &mut Vec<Coverage>) -> Option<Vec<(String, String)>> {
    const INTERNET: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut out = Vec::new();
    let mut denied = 0;
    for (root, path, who) in [
        (HKEY_CURRENT_USER, INTERNET, "Your proxy"),
        (HKEY_LOCAL_MACHINE, INTERNET, "Proxy of this PC"),
        (HKEY_CURRENT_USER, POLICY, "Proxy by policy for you"),
        (HKEY_LOCAL_MACHINE, POLICY, "Proxy by policy"),
    ] {
        let vals = match open(root, path) {
            Open::Key(k) => values(&k),
            Open::Missing => continue,
            Open::Denied => {
                denied += 1;
                continue;
            }
        };
        let text = |n: &str| find(&vals, n).and_then(RegValue::text).filter(|t| !t.trim().is_empty());
        if find(&vals, "ProxyEnable").and_then(RegValue::dword) == Some(1)
            && let Some(server) = text("ProxyServer")
        {
            out.push((who.to_owned(), server));
        }
        if let Some(script) = text("AutoConfigURL") {
            out.push((format!("{who} (script)"), script));
        }
    }
    if let Some(p) = value(HKEY_LOCAL_MACHINE, &format!(r"{INTERNET}\Connections"), "WinHttpSettings")
        .and_then(|v| winhttp_proxy(&v.data))
    {
        out.push(("Proxy of Windows services".into(), p));
    }
    let detail = format!("{} set.", out.len());
    if denied > 0 {
        coverage.push(Coverage::skipped("proxy", format!("{denied} settings could not be opened."), ADMIN));
        return None;
    }
    coverage.push(Coverage::ok("proxy", detail));
    Some(out)
}

/// DNS servers that were set by hand or by a program. The ones from the router are not listed.
fn dns_servers(coverage: &mut Vec<Coverage>) -> Option<Vec<(String, String)>> {
    const NAMES: &str = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    let mut out = Vec::new();
    for (service, tail) in [("Tcpip", ""), ("Tcpip6", " (IPv6)")] {
        let path = format!(r"{SERVICES}\{service}\Parameters\Interfaces");
        let Open::Key(k) = open(HKEY_LOCAL_MACHINE, &path) else {
            coverage.push(Coverage::skipped("DNS servers", "The adapter settings could not be opened.", ADMIN));
            return None;
        };
        for id in subkeys(&k) {
            let servers = value(HKEY_LOCAL_MACHINE, &format!(r"{path}\{id}"), "NameServer").and_then(|v| v.text());
            let Some(servers) = servers.filter(|s| !s.trim().is_empty()) else { continue };
            let name = value(HKEY_LOCAL_MACHINE, &format!(r"{NAMES}\{id}\Connection"), "Name").and_then(|v| v.text());
            out.push((format!("{}{tail}", name.unwrap_or(id)), servers));
        }
        // One setting can apply to all adapters.
        let all = value(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\{service}\Parameters"), "NameServer");
        if let Some(s) = all.and_then(|v| v.text()).filter(|s| !s.trim().is_empty()) {
            out.push((format!("All adapters{tail}"), s));
        }
    }
    coverage.push(Coverage::ok("DNS servers", format!("{} adapters with servers that were set by hand.", out.len())));
    Some(out)
}

/// SHA-1 thumbprints of the root certificates that Windows itself installs.
const WINDOWS_ROOTS: &[&str] = &[
    "0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8",
    "06F1AA330B927B753A40E68CDF22E34BCBEF3352",
    "18F7C1FCC3090203FD5BAA2F861A754976C8DD25",
    "245C97DF7514E7CF2DF8BE72AE957B9E04741E85",
    "31F9FC8BA3805986B721EA7295C65B3A44534274",
    "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
    "7F88CD7223F3C813818C994614A89C99FA3B5247",
    "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
    "92B46C76E13054E104F230517E6E504D43AB10B5",
    "A43489159A520F0D93D032CCAF37E7FE20A8B419",
    "BE36A4562FB2EE05DBB3D32323ADF445084ED656",
    "CDD4EEAE6000AC7F40C3802C171E30148030C072",
];

fn property(cert: *const CERT_CONTEXT, id: u32) -> Option<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: `cert` is a live certificate from the store. The first call asks for the size, the
    // second fills a buffer of exactly that size.
    unsafe {
        CertGetCertificateContextProperty(cert, id, None, &mut len).ok()?;
        let mut buf = vec![0u8; len as usize];
        CertGetCertificateContextProperty(cert, id, Some(buf.as_mut_ptr().cast()), &mut len).ok()?;
        buf.truncate(len as usize);
        Some(buf)
    }
}

/// All certificates in one physical store. Empty if there is no such store.
fn store(place: u32, name: &str) -> Vec<Root> {
    let wname = wide(name);
    let flags = CERT_OPEN_STORE_FLAGS(place) | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
    let mut out = Vec::new();
    // SAFETY: `wname` is NUL-terminated and lives through the call. The loop hands each certificate
    // back to the next call, which frees it, and ends when there are no more. The store is closed
    // once, after the last use.
    unsafe {
        let Ok(s) = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_REGISTRY_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            flags,
            Some(wname.as_ptr().cast()),
        ) else {
            return out; // Most of these stores don't exist on a normal PC.
        };
        let mut cert = CertEnumCertificatesInStore(s, None);
        while !cert.is_null() {
            let mut text = [0u16; 256];
            CertGetNameStringW(cert, CERT_NAME_FRIENDLY_DISPLAY_TYPE, 0, None, Some(&mut text));
            let hash = property(cert, CERT_SHA1_HASH_PROP_ID).unwrap_or_default();
            out.push(Root {
                thumbprint: hash.iter().map(|b| format!("{b:02X}")).collect(),
                name: util::from_wide(&text),
                private_key: property(cert, CERT_KEY_PROV_INFO_PROP_ID).is_some(),
                user_only: matches!(place, CERT_SYSTEM_STORE_CURRENT_USER | USERS),
            });
            cert = CertEnumCertificatesInStore(s, Some(cert.cast_const()));
        }
        let _ = CertCloseStore(Some(s), 0);
    }
    out
}

fn roots(coverage: &mut Vec<Coverage>) -> Option<Vec<Root>> {
    /// Places that company policies use.
    const MACHINE_POLICY: u32 = 8 << 16;
    const ENTERPRISE: u32 = 9 << 16;
    let mut all = store(CERT_SYSTEM_STORE_LOCAL_MACHINE, "Root");
    // These are always there. If not, the store was not really read.
    if !all.iter().any(|r| WINDOWS_ROOTS.contains(&r.thumbprint.as_str())) {
        coverage.push(Coverage::skipped("root certificates", "The certificate store could not be read.", ADMIN));
        return None;
    }
    for place in [MACHINE_POLICY, ENTERPRISE] {
        all.extend(store(place, "Root"));
    }
    all.extend(match crate::account::sid() {
        Some(sid) => store(USERS, &format!(r"{sid}\Root")),
        None => store(CERT_SYSTEM_STORE_CURRENT_USER, "Root"),
    });
    // Windows fills this one with public authorities by itself. None of those has its key here.
    all.extend(store(CERT_SYSTEM_STORE_LOCAL_MACHINE, "AuthRoot").into_iter().filter(|r| r.private_key));
    let total = all.len();
    let mut seen = BTreeSet::new();
    all.retain(|r| !WINDOWS_ROOTS.contains(&r.thumbprint.as_str()) && seen.insert(r.thumbprint.clone()));
    coverage.push(Coverage::ok(
        "root certificates",
        format!(
            "{} of {total} did not come with Windows. The public authorities that Windows downloads are left out.",
            all.len()
        ),
    ));
    Some(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_exclusions_from_events() {
        let e = parse_exclusion(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\a = b\c = 0x0").unwrap();
        assert_eq!((e.kind, e.value.as_str()), ("path", r"C:\a = b\c"));
        let e = parse_exclusion(r"HKLM\x\Exclusions\Processes\x.exe = 0x0").unwrap();
        assert_eq!((e.kind, e.value.as_str()), ("process", "x.exe"));
        assert_eq!(parse_exclusion(r"HKLM\x\Real-Time Protection\DisableRealtimeMonitoring = 0x0"), None);
    }

    #[test]
    fn reads_hosts_files() {
        let text = "# x\r\n127.0.0.1 localhost # y\n\t10.0.0.1  a.test b.test\n\n0.0.0.0\n";
        let list = parse_hosts(text);
        assert_eq!(list.len(), 3);
        assert_eq!(list[2], ("10.0.0.1".into(), "b.test".into()));
    }

    #[test]
    fn reads_the_service_proxy() {
        let blob = |flags: u32, text: &str| {
            let mut b = vec![0u8; 8];
            b.extend(flags.to_le_bytes());
            b.extend((text.len() as u32).to_le_bytes());
            b.extend(text.as_bytes());
            b
        };
        assert_eq!(winhttp_proxy(&blob(3, "10.0.0.1:80")).as_deref(), Some("10.0.0.1:80"));
        assert_eq!(winhttp_proxy(&blob(1, "")), None);
        let mut broken = blob(3, "abc");
        broken[12] = 255;
        assert_eq!(winhttp_proxy(&broken), None);
        assert_eq!(winhttp_proxy(&[1, 2]), None);
    }

    #[test]
    fn this_pc_gives_answers_or_reasons() {
        // The search for updates is slow, so an earlier result is given.
        let mut c = Vec::new();
        let p = collect(false, Some(Updates::default()), &mut c);
        assert!(p.uac.is_some() && p.firewall.len() == 3 && p.smb1.is_some(), "{p:?}");
        assert!(p.encryption.iter().any(|e| e.1), "the system drive is always there");
        assert!(p.admins.as_ref().is_some_and(|a| !a.is_empty()));
        assert!(c.iter().any(|c| c.collector == "root certificates") && c.len() >= 12, "{c:?}");
        for e in &p.events {
            assert_eq!((e.time.len(), e.time.ends_with('Z')), (20, true), "{}", e.time);
        }
    }
}
