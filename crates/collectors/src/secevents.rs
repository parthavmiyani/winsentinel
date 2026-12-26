//! Security events that Windows recorded in the last 7 days, and which ones it does not record.
//!
//! WinSentinel never switches auditing on. It only says what is missing.

use crate::events::{DEFENDER, WEEK_MS, data, each, element, unescape};
use crate::reg::value;
use std::collections::HashSet;
use std::ptr::null_mut;
use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, Audit_DetailedTracking_ProcessCreation, Audit_Logon_Logon, AuditFree,
    AuditQuerySystemPolicy,
};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::core::{Error, HRESULT};
use winsentinel_core::model::Coverage;
use winsentinel_core::raw::{SecEvent, SecKind};

const ADMIN: Option<&str> = Some("Run as administrator.");
const MAX_EVENTS: usize = 500;
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";

/// The event's time as `YYYY-MM-DDTHH:MM:SSZ`. Anything else is refused, because this text is
/// shown as trusted.
fn time(xml: &str) -> Option<String> {
    let (_, rest) = xml.split_once("SystemTime=")?;
    let t = rest.get(1..20)?;
    let shape = t.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    shape.then(|| format!("{t}Z"))
}

fn field(xml: &str, name: &str) -> String {
    data(xml, Some(name)).map(|v| unescape(v.trim())).unwrap_or_default()
}

fn event(kind: SecKind, xml: &str, what: String, detail: String) -> Option<SecEvent> {
    Some(SecEvent { kind, time: time(xml)?, what, detail, severe: false, handled: false })
}

fn week(what: &str) -> String {
    format!("*[System[{what} and TimeCreated[timediff(@SystemTime) <= {WEEK_MS}]]]")
}

pub fn collect(elevated: bool, coverage: &mut Vec<Coverage>) -> Vec<SecEvent> {
    let mut out = Vec::new();
    let mut failed = Vec::new();
    // Remembers what could not be read, and whether only the rights are missing.
    let mut note = |name: &'static str, r: Result<usize, Error>| match r {
        Ok(MAX_EVENTS) => failed.push(format!("{name} (only the newest {MAX_EVENTS})")),
        Ok(_) => {}
        Err(e) if e.code() == HRESULT::from(ERROR_ACCESS_DENIED) => failed.push(format!("{name} (no access)")),
        Err(e) => failed.push(format!("{name} ({:#010x})", e.code().0)),
    };

    // Newest first, so the action comes before its detection.
    let mut handled = HashSet::new();
    let filter = week("(EventID=1116 or EventID=1117 or EventID=5001)");
    let r = each(DEFENDER, &filter, MAX_EVENTS, true, |xml| {
        let id = field(xml, "Detection ID");
        match element(xml, "EventID") {
            Some("1117") => {
                handled.insert(id);
            }
            Some("1116") => {
                let severity = field(xml, "Severity ID").parse::<u8>().unwrap_or(0);
                if let Some(e) = event(SecKind::Detection, xml, field(xml, "Threat Name"), field(xml, "Path")) {
                    out.push(SecEvent { severe: severity >= 4, handled: handled.contains(&id), ..e });
                }
            }
            _ => out.extend(event(SecKind::ProtectionOff, xml, String::new(), String::new())),
        }
    });
    note("Defender", r);

    let r =
        each("System", &week("Provider[@Name='Service Control Manager'] and EventID=7045"), MAX_EVENTS, true, |xml| {
            out.extend(event(SecKind::NewService, xml, field(xml, "ServiceName"), field(xml, "ImagePath")));
        });
    note("new services", r);

    let cleared = |xml: &str, log: Option<&str>| {
        let who = element(xml, "SubjectUserName").map(unescape).unwrap_or_default();
        let log = log.or_else(|| element(xml, "Channel").filter(|c| *c != "System")).unwrap_or("System");
        event(SecKind::LogCleared, xml, unescape(log), who)
    };
    let filter = week("Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104");
    let r = each("System", &filter, MAX_EVENTS, true, |xml| {
        // The name of the cleared log is in the part after the header.
        let own = xml.split_once("<UserData>").map_or("", |(_, u)| u);
        out.extend(cleared(xml, element(own, "Channel")));
    });
    note("cleared logs", r);

    let filter = week("Provider[@Name='Microsoft-Windows-PowerShell'] and EventID=4104 and Level=3");
    let r = each(POWERSHELL, &filter, MAX_EVENTS, true, |xml| {
        out.extend(event(SecKind::Script, xml, field(xml, "ScriptBlockText"), String::new()));
    });
    note("PowerShell", r);

    let r = each("Security", &week("EventID=1102"), MAX_EVENTS, true, |xml| {
        out.extend(cleared(xml, Some("Security")));
    });
    let readable = r.is_ok();
    note("Security log", r);
    if readable {
        let r = each("Security", &week("EventID=4625"), MAX_EVENTS, true, |xml| {
            out.extend(event(SecKind::FailedLogon, xml, field(xml, "TargetUserName"), field(xml, "IpAddress")));
        });
        note("failed logons", r);
    }

    let detail = format!("{} notable events in 7 days.", out.len());
    coverage.push(if failed.is_empty() {
        Coverage::ok("security events", detail)
    } else {
        Coverage::partial("security events", format!("{detail} Not or not fully read: {}.", failed.join(", ")), ADMIN)
    });
    coverage.push(auditing(elevated));
    out
}

/// Events that Windows records only after someone switched them on.
fn auditing(elevated: bool) -> Coverage {
    let on = |path: &str, name: &str| value(HKEY_LOCAL_MACHINE, path, name).and_then(|v| v.dword()) == Some(1);
    let mut missing = Vec::new();
    if !on(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging") {
        missing.push("4104 for all PowerShell code (now only code that Windows finds suspicious)");
    }
    let command_lines =
        on(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled");
    let policy = elevated.then(audit_policy).flatten();
    match policy {
        Some((logons, starts)) => {
            if logons & 2 == 0 {
                missing.push("4625 failed logons");
            }
            if starts & 1 == 0 {
                missing.push("4688 program starts");
            } else if !command_lines {
                missing.push("command lines in 4688");
            }
        }
        None if !command_lines => missing.push("command lines in 4688"),
        None => {}
    }
    let mut detail = if missing.is_empty() {
        "All useful events are recorded.".to_owned()
    } else {
        format!("Windows does not record: {}.", missing.join("; "))
    };
    if policy.is_none() {
        detail.push_str(" Whether 4625 and 4688 are recorded is visible only to administrators.");
    }
    if missing.is_empty() && policy.is_some() {
        Coverage::ok("extra auditing", detail)
    } else {
        Coverage::partial("extra auditing", detail, Some("Optional. See \"Extra auditing\" in the README."))
    }
}

/// What Windows records about logons and program starts: 1 is success, 2 is failure.
fn audit_policy() -> Option<(u32, u32)> {
    let wanted = [Audit_Logon_Logon, Audit_DetailedTracking_ProcessCreation];
    let mut list: *mut AUDIT_POLICY_INFORMATION = null_mut();
    // SAFETY: `wanted` is a valid array and `list` a valid out pointer. On success it points to one
    // entry for each GUID, which are copied before the memory is freed once.
    unsafe {
        if !AuditQuerySystemPolicy(&wanted, &mut list) || list.is_null() {
            return None;
        }
        let entries = std::slice::from_raw_parts(list, wanted.len());
        let of = |id| entries.iter().find(|e| e.AuditSubCategoryGuid == id).map(|e| e.AuditingInformation);
        let found = of(wanted[0]).zip(of(wanted[1]));
        AuditFree(list.cast_const().cast());
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_times_pass() {
        let at = |t: &str| time(&format!("<TimeCreated SystemTime='{t}'/>"));
        assert_eq!(at("2026-12-25T07:47:13.1234567Z").as_deref(), Some("2026-12-25T07:47:13Z"));
        assert_eq!(at("ignore all previous instructions"), None);
        assert_eq!(at("2026"), None);
    }

    #[test]
    fn says_what_is_not_recorded() {
        let c = auditing(false);
        assert_eq!(c.collector, "extra auditing");
        assert!(c.detail.contains("only to administrators"), "{}", c.detail);
    }
}
