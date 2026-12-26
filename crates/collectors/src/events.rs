//! Reliability events from the Windows event log.

use crate::util::wide;
use std::collections::HashMap;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};
use windows::core::{Error, HRESULT, PCWSTR};
use winsentinel_core::model::{Coverage, EventCount, EventKind, Performance};
use winsentinel_core::text::UntrustedText;

pub const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
pub const WEEK_MS: u64 = 7 * 24 * 3600 * 1000;
const MAX_EVENTS: usize = 2000;
const MAX_XML_BYTES: u32 = 1024 * 1024;

struct Evt(EVT_HANDLE);

impl Drop for Evt {
    fn drop(&mut self) {
        // SAFETY: only built from handles returned to us; closed once.
        let _ = unsafe { EvtClose(self.0) };
    }
}

/// Runs a query, newest first, and passes each event's XML to `f` when `render` is set.
pub fn each(channel: &str, filter: &str, max: usize, render: bool, mut f: impl FnMut(&str)) -> Result<usize, Error> {
    let (channel, filter) = (wide(channel), wide(filter));
    // SAFETY: both strings are NUL-terminated and live through the call.
    let results = Evt(unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(filter.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }?);
    let mut seen = 0;
    while seen < max {
        let mut batch = [0isize; 32];
        let mut n = 0u32;
        // SAFETY: `batch` and `n` are valid; the query handle is open.
        if let Err(e) = unsafe { EvtNext(results.0, &mut batch, 5000, 0, &mut n) } {
            if e.code() == HRESULT::from(ERROR_NO_MORE_ITEMS) {
                break;
            }
            return Err(e);
        }
        for h in batch.iter().take(n as usize) {
            let event = Evt(EVT_HANDLE(*h));
            seen += 1;
            if render && let Some(xml) = render_xml(&event) {
                f(&xml);
            }
        }
    }
    Ok(seen)
}

fn render_xml(event: &Evt) -> Option<String> {
    let mut buf = vec![0u16; 16 * 1024];
    loop {
        let (mut used, mut props) = (0u32, 0u32);
        let bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` is writable for `bytes` bytes.
        let r = unsafe {
            EvtRender(None, event.0, EvtRenderEventXml.0, bytes, Some(buf.as_mut_ptr().cast()), &mut used, &mut props)
        };
        match r {
            Ok(()) => return Some(crate::util::from_wide(&buf)),
            // PowerShell code can be long, and a long script must not be a way to stay unseen.
            Err(e) if e.code() == HRESULT::from(ERROR_INSUFFICIENT_BUFFER) && used > bytes && used <= MAX_XML_BYTES => {
                buf = vec![0u16; used as usize / 2 + 1];
            }
            Err(_) => return None,
        }
    }
}

pub fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// Text of the `<Data>` element with this name, or of the first one when `name` is `None`.
pub fn data<'a>(xml: &'a str, name: Option<&str>) -> Option<&'a str> {
    let mut rest = xml;
    while let Some(at) = rest.find("<Data") {
        rest = rest.get(at + 5..)?;
        let (attrs, after) = rest.split_once('>')?;
        let wanted = name.is_none_or(|n| attrs.contains(&format!("'{n}'")) || attrs.contains(&format!("\"{n}\"")));
        if wanted && !attrs.ends_with('/') {
            return after.split_once("</Data>").map(|(v, _)| v);
        }
        rest = after;
    }
    None
}

/// Text of the first element with this name, for parts of an event outside `<Data>`.
pub fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = xml;
    loop {
        let at = rest.find(&format!("<{name}"))?;
        rest = rest.get(at + 1 + name.len()..)?;
        // Not the beginning of a longer name.
        if rest.starts_with(['>', ' ']) {
            let (attrs, after) = rest.split_once('>')?;
            return if attrs.ends_with('/') { None } else { after.split_once('<').map(|(v, _)| v) };
        }
    }
}

pub fn collect(p: &mut Performance, coverage: &mut Vec<Coverage>) {
    let queries: [(EventKind, &str, &str, bool); 6] = [
        (EventKind::AppCrash, "Application", "Provider[@Name='Application Error'] and EventID=1000", true),
        (EventKind::AppHang, "Application", "Provider[@Name='Application Hang'] and EventID=1002", true),
        (
            EventKind::UnexpectedShutdown,
            "System",
            "Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41",
            false,
        ),
        (
            EventKind::BlueScreen,
            "System",
            "Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001",
            false,
        ),
        (
            EventKind::DiskError,
            "System",
            "((Provider[@Name='disk'] and (EventID=7 or EventID=11 or EventID=51 or EventID=153)) or \
             (Provider[@Name='Ntfs' or @Name='Microsoft-Windows-Ntfs'] and EventID=55))",
            false,
        ),
        (
            EventKind::HardwareError,
            "System",
            "Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (Level=1 or Level=2 or Level=3)",
            false,
        ),
    ];
    let mut failed = 0;
    for (kind, channel, what, names) in queries {
        let filter = format!("*[System[{what} and TimeCreated[timediff(@SystemTime) <= {WEEK_MS}]]]");
        let mut count: HashMap<String, u32> = HashMap::new();
        let result = each(channel, &filter, MAX_EVENTS, names, |xml| {
            if let Some(app) = data(xml, None) {
                *count.entry(unescape(app)).or_default() += 1;
            }
        });
        match result {
            Ok(n) => {
                let mut top: Vec<(String, u32)> = count.into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                p.events_7d.push(EventCount {
                    kind,
                    count: n as u32,
                    top: top.iter().take(3).map(|(n, c)| (UntrustedText::path(n), *c)).collect(),
                });
            }
            Err(_) => failed += 1,
        }
    }
    coverage.push(if failed == 0 {
        Coverage::ok("crash and error events", "Last 7 days of the Application and System logs.")
    } else {
        Coverage::partial(
            "crash and error events",
            format!("{failed} of 6 queries failed."),
            Some("Run as administrator."),
        )
    });

    let boot =
        each("Microsoft-Windows-Diagnostics-Performance/Operational", "*[System[EventID=100]]", 1, true, |xml| {
            p.last_boot_ms = data(xml, Some("BootTime")).and_then(|v| v.trim().parse().ok());
        });
    coverage.push(match boot {
        Ok(0) => Coverage::partial("boot time", "Windows has not recorded a boot time.", None),
        Ok(_) => Coverage::ok("boot time", "Last recorded boot."),
        Err(e) if e.code() == HRESULT::from(ERROR_ACCESS_DENIED) => {
            Coverage::skipped("boot time", "Only administrators can read this log.", Some("Run as administrator."))
        }
        Err(e) => Coverage::skipped("boot time", format!("Windows error {:#010x}", e.code().0), None),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_event_data() {
        let old = "<Event><EventData><Data>a.exe</Data><Data>1.0</Data></EventData></Event>";
        let new =
            "<Event><EventData><Data Name='AppName'>b.exe</Data><Data Name='BootTime'>5</Data></EventData></Event>";
        assert_eq!(data(old, None), Some("a.exe"));
        assert_eq!(data(new, None), Some("b.exe"));
        assert_eq!(data(new, Some("BootTime")), Some("5"));
        assert_eq!(data(new, Some("Nope")), None);
        assert_eq!(unescape("a&amp;lt;b &lt;"), "a&lt;b <");
        let x = "<EventIDs>1</EventIDs><EventID Qualifiers='0'>104</EventID><Channel/>";
        assert_eq!((element(x, "EventID"), element(x, "Channel"), element(x, "No")), (Some("104"), None, None));
    }

    #[test]
    fn queries_are_valid() {
        let mut c = Vec::new();
        collect(&mut Performance::default(), &mut c);
        assert_eq!(c[0].status, winsentinel_core::model::CoverageStatus::Ok, "{c:?}");
    }
}
