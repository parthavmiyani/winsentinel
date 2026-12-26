//! Live events from Windows (ETW): process starts, DNS answers and connections.
//!
//! This is the one place where WinSentinel adds something to Windows while it runs: two named event
//! sessions, which exist only in memory. They need administrator rights. If the program is killed,
//! Windows keeps them open until the next start of `watch` closes them, or until a restart.

use crate::util::{CollectError, OwnedHandle, wide};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, LUID, WIN32_ERROR,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SYSTEM_PROFILE_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID, EVENT_RECORD,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG, EVENT_TRACE_FLAG_PROCESS,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE,
    EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{GUID, PCWSTR, PWSTR};
use winsentinel_core::etw::{Batch, Buffer, DNS_IDS, Header, NETWORK_IDS, PROCESS_IDS, Provider};

const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// Class of the older kernel process events.
const SYSTEM_PROCESS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const INVALID_TRACE: u64 = u64::MAX;
const TEXT: usize = 260;

/// Names of the two sessions, before the tag.
const SESSIONS: [&str; 2] = ["WinSentinel events", "WinSentinel processes"];

/// Settings of a session. Windows wants room for the two names right behind the fixed part.
#[repr(C)]
struct Properties {
    fixed: EVENT_TRACE_PROPERTIES,
    name: [u16; TEXT],
    file: [u16; TEXT],
}

impl Properties {
    fn new() -> Self {
        let mut p = Self { fixed: EVENT_TRACE_PROPERTIES::default(), name: [0; TEXT], file: [0; TEXT] };
        p.fixed.Wnode.BufferSize = size_of::<Self>() as u32;
        p.fixed.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.fixed.Wnode.ClientContext = 1; // Precise clock. Windows converts the times to FILETIME.
        p.fixed.LoggerNameOffset = offset_of!(Self, name) as u32;
        p
    }
}

fn result(code: WIN32_ERROR) -> Result<(), CollectError> {
    if code == ERROR_SUCCESS { Ok(()) } else { Err(CollectError::Code(code.0)) }
}

/// Names the session `name` as found by Windows. Stopping one that doesn't exist does nothing.
fn stop_by_name(name: &[u16]) {
    let mut p = Properties::new();
    // SAFETY: `name` ends with a NUL and `p` describes its own size. An error means that there is
    // nothing to stop.
    let _ = unsafe {
        ControlTraceW(CONTROLTRACE_HANDLE::default(), PCWSTR(name.as_ptr()), &raw mut p.fixed, EVENT_TRACE_CONTROL_STOP)
    };
}

/// How many of our sessions with this tag exist in Windows. None may be left after `watch`.
pub fn event_sessions_open(tag: &str) -> usize {
    SESSIONS
        .iter()
        .filter(|prefix| {
            let name = wide(&format!("{prefix} {tag}"));
            let mut p = Properties::new();
            // SAFETY: `name` ends with a NUL and `p` describes its own size. This only asks.
            let r = unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    PCWSTR(name.as_ptr()),
                    &raw mut p.fixed,
                    EVENT_TRACE_CONTROL_QUERY,
                )
            };
            // Without the right to ask, the session exists as well.
            r == ERROR_SUCCESS || r == ERROR_ACCESS_DENIED
        })
        .count()
}

/// A running event session. Dropping it closes the session.
struct Session {
    name: Vec<u16>,
    handle: CONTROLTRACE_HANDLE,
}

impl Session {
    fn start(name: &str, mode: u32, flags: EVENT_TRACE_FLAG) -> Result<Self, CollectError> {
        let name = wide(name);
        let mut last = ERROR_ALREADY_EXISTS;
        for _ in 0..2 {
            let mut p = Properties::new();
            p.fixed.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | mode;
            p.fixed.EnableFlags = flags;
            p.fixed.BufferSize = 64; // KB
            p.fixed.MinimumBuffers = 8;
            p.fixed.MaximumBuffers = 32;
            p.fixed.FlushTimer = 1; // Second.
            let mut handle = CONTROLTRACE_HANDLE::default();
            // SAFETY: `name` ends with a NUL; `p` describes its own size and leaves room for the
            // name, which Windows copies behind the fixed part.
            last = unsafe { StartTraceW(&mut handle, PCWSTR(name.as_ptr()), &raw mut p.fixed) };
            if last == ERROR_SUCCESS {
                return Ok(Self { name, handle });
            }
            if last != ERROR_ALREADY_EXISTS {
                break;
            }
            // Left over from a run that was killed. The name is ours alone.
            stop_by_name(&name);
        }
        Err(CollectError::Code(last.0))
    }

    fn enable(&self, provider: &GUID, keywords: u64, ids: &[u16]) -> Result<(), CollectError> {
        // Only the events we use, so that Windows doesn't even write the others.
        let mut filter = vec![1u16, ids.len() as u16];
        filter.extend(ids);
        let mut descriptor = EVENT_FILTER_DESCRIPTOR {
            Ptr: filter.as_ptr() as u64,
            Size: (filter.len() * 2) as u32,
            Type: EVENT_FILTER_TYPE_EVENT_ID,
        };
        let parameters = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableFilterDesc: &raw mut descriptor,
            FilterDescCount: 1,
            ..Default::default()
        };
        let enable = |p: Option<*const ENABLE_TRACE_PARAMETERS>| {
            // SAFETY: the session is open, and the filter and its descriptor outlive the call.
            unsafe {
                let on = EVENT_CONTROL_CODE_ENABLE_PROVIDER.0;
                EnableTraceEx2(self.handle, provider, on, 5, keywords, 0, 0, p)
            }
        };
        // Without the filter it costs more but works the same: the buffer skips other events.
        result(enable(Some(&raw const parameters))).or_else(|_| result(enable(None)))
    }

    /// Events that Windows had to throw away.
    fn lost(&self) -> u64 {
        let mut p = Properties::new();
        // SAFETY: as in `stop_by_name`; asking changes nothing.
        let r = unsafe {
            ControlTraceW(self.handle, PCWSTR(self.name.as_ptr()), &raw mut p.fixed, EVENT_TRACE_CONTROL_QUERY)
        };
        let known = r == ERROR_SUCCESS || r == ERROR_MORE_DATA;
        if known { u64::from(p.fixed.EventsLost) + u64::from(p.fixed.RealTimeBuffersLost) } else { 0 }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        stop_by_name(&self.name);
    }
}

fn provider(id: &GUID) -> Option<Provider> {
    match *id {
        KERNEL_NETWORK => Some(Provider::Network),
        DNS_CLIENT => Some(Provider::Dns),
        KERNEL_PROCESS => Some(Provider::Process),
        SYSTEM_PROCESS => Some(Provider::SystemProcess),
        _ => None,
    }
}

/// Windows calls this for every event, on the thread that runs `ProcessTrace`.
unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: Windows passes a valid record, or null at most.
    let Some(r) = (unsafe { record.as_ref() }) else { return };
    let h = &r.EventHeader;
    let Some(provider) = provider(&h.ProviderId) else { return };
    // SAFETY: the context is the buffer given to `OpenTraceW`. `Reader` keeps it alive until
    // `ProcessTrace` has returned.
    let Some(buffer) = (unsafe { r.UserContext.cast::<Mutex<Buffer>>().as_ref() }) else { return };
    let data = if r.UserData.is_null() {
        &[][..]
    } else {
        // SAFETY: Windows vouches for `UserDataLength` readable bytes during this call.
        unsafe { std::slice::from_raw_parts(r.UserData.cast::<u8>(), usize::from(r.UserDataLength)) }
    };
    let d = &h.EventDescriptor;
    let header =
        Header { provider, id: d.Id, opcode: d.Opcode, version: d.Version, pid: h.ProcessId, time: h.TimeStamp };
    buffer.lock().unwrap_or_else(PoisonError::into_inner).push(&header, data);
}

/// Reads the events of a session on a thread of its own.
struct Reader {
    trace: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    /// Used by the thread through a raw pointer.
    buffer: Arc<Mutex<Buffer>>,
}

impl Reader {
    fn open(source: &mut Vec<u16>, live: bool, buffer: Arc<Mutex<Buffer>>) -> Result<Self, CollectError> {
        let mut log = EVENT_TRACE_LOGFILEW::default();
        let name = PWSTR(source.as_mut_ptr());
        if live {
            log.LoggerName = name;
        } else {
            log.LogFileName = name;
        }
        log.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_EVENT_RECORD | if live { PROCESS_TRACE_MODE_REAL_TIME } else { 0 };
        log.Anonymous2.EventRecordCallback = Some(on_event);
        log.Context = Arc::as_ptr(&buffer).cast_mut().cast::<c_void>();
        // SAFETY: `source` ends with a NUL, and the callback has the required signature. The
        // context stays valid because `Reader` holds the buffer until the thread has ended.
        let trace = unsafe { OpenTraceW(&mut log) };
        if trace.Value == INVALID_TRACE {
            return Err(windows::core::Error::from_thread().into());
        }
        let handle = trace.Value;
        let thread = std::thread::Builder::new()
            .name("events".into())
            .spawn(move || {
                // SAFETY: the handle is open. This returns when the session ends or is closed.
                let _ = unsafe { ProcessTrace(&[PROCESSTRACE_HANDLE { Value: handle }], None, None) };
            })
            .map_err(windows::core::Error::from)?;
        Ok(Self { trace, thread: Some(thread), buffer })
    }

    fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: the handle came from `OpenTraceW` and is closed once.
        let _ = unsafe { CloseTrace(self.trace) };
        let Some(thread) = self.thread.take() else { return };
        let limit = Instant::now() + Duration::from_secs(3);
        while !thread.is_finished() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(10));
        }
        if thread.is_finished() {
            let _ = thread.join();
        } else {
            // The thread may still use the buffer, so it is never freed. This beats hanging.
            std::mem::forget(self.buffer.clone());
        }
    }
}

/// System sessions need this right. Administrators have it, but it is off by default.
fn allow_system_events() -> Result<(), CollectError> {
    let mut token = HANDLE::default();
    let mut id = LUID::default();
    // SAFETY: the pseudo-handle is always valid and all pointers refer to locals. This changes the
    // rights of this process only.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token)?;
        let token = OwnedHandle(token);
        LookupPrivilegeValueW(PCWSTR::null(), SE_SYSTEM_PROFILE_NAME, &mut id)?;
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: id, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        AdjustTokenPrivileges(token.0, false, Some(&raw const wanted), 0, None, None)?;
    }
    Ok(())
}

/// Fields are dropped in order: sessions first, which lets the readers finish.
pub struct Events {
    main: Session,
    system: Option<Session>,
    readers: Vec<Reader>,
    buffer: Arc<Mutex<Buffer>>,
    /// Why command lines are missing, if they are.
    pub system_error: Option<String>,
}

impl Events {
    /// `tag` keeps two programs with different data folders apart.
    pub fn start(tag: &str) -> Result<Self, CollectError> {
        let buffer = Arc::new(Mutex::new(Buffer::default()));
        let mut main = Session::start(&format!("{} {tag}", SESSIONS[0]), 0, EVENT_TRACE_FLAG(0))?;
        main.enable(&KERNEL_PROCESS, 0x10, PROCESS_IDS)?;
        main.enable(&KERNEL_NETWORK, 0x30, NETWORK_IDS)?;
        main.enable(&DNS_CLIENT, u64::MAX, DNS_IDS)?;
        let mut readers = vec![Reader::open(&mut main.name, true, buffer.clone())?];

        let system = allow_system_events().and_then(|()| {
            let name = format!("{} {tag}", SESSIONS[1]);
            let mut s = Session::start(&name, EVENT_TRACE_SYSTEM_LOGGER_MODE, EVENT_TRACE_FLAG_PROCESS)?;
            readers.push(Reader::open(&mut s.name, true, buffer.clone())?);
            Ok(s)
        });
        let (system, system_error) = match system {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Ok(Self { main, system, readers, buffer, system_error })
    }

    /// False when someone closed a session.
    pub fn running(&self) -> bool {
        self.readers.iter().all(Reader::running)
    }

    pub fn take(&self, before: i64) -> Batch {
        self.buffer.lock().unwrap_or_else(PoisonError::into_inner).take(before)
    }

    /// Events lost since the start.
    pub fn lost(&self) -> u64 {
        self.main.lost() + self.system.as_ref().map_or(0, Session::lost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::Dns::{DNS_QUERY_STANDARD, DNS_TYPE_A, DnsQuery_W};
    use windows::Win32::System::Diagnostics::Etw::{
        EVENT_TRACE_FILE_MODE_SEQUENTIAL, EVENT_TRACE_PRIVATE_IN_PROC, EVENT_TRACE_PRIVATE_LOGGER_MODE,
    };

    /// Live sessions need administrator rights. A private one sees only this process and writes to
    /// a file, but it uses the same callback and the same decoder, with a real event.
    #[test]
    fn reads_a_real_dns_event() {
        let dir = std::env::temp_dir().join(format!("winsentinel-etw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut file = wide(&dir.join("t.etl").to_string_lossy());
        let name = wide("WinSentinel test");
        let mut p = Properties::new();
        p.fixed.Wnode.Guid = GUID::from_u128(0x6b0a3c52_6e0f_4f7e_9a53_0d3f5f1c7a11);
        p.fixed.LogFileMode =
            EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC | EVENT_TRACE_FILE_MODE_SEQUENTIAL;
        p.fixed.MaximumFileSize = 4;
        p.fixed.LogFileNameOffset = offset_of!(Properties, file) as u32;
        p.file[..file.len()].copy_from_slice(&file);
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: as in `Session::start`; the file name lies inside `p` too.
        let started = unsafe { StartTraceW(&mut handle, PCWSTR(name.as_ptr()), &raw mut p.fixed) };
        result(started).unwrap();
        let session = Session { name, handle };
        session.enable(&DNS_CLIENT, u64::MAX, DNS_IDS).unwrap();
        // "localhost" is answered on this PC, so nothing goes to the network.
        let host = wide("localhost");
        let mut records = std::ptr::null_mut();
        // SAFETY: `host` ends with a NUL. The few bytes of the answer are not freed, which is fine
        // in a test.
        let _ = unsafe { DnsQuery_W(PCWSTR(host.as_ptr()), DNS_TYPE_A, DNS_QUERY_STANDARD, None, &mut records, None) };
        // SAFETY: the handle is open.
        unsafe {
            let mut p = Properties::new();
            let _ = ControlTraceW(handle, PCWSTR::null(), &raw mut p.fixed, EVENT_TRACE_CONTROL_STOP);
        }
        drop(session);

        let buffer = Arc::new(Mutex::new(Buffer::default()));
        let reader = Reader::open(&mut file, false, buffer.clone()).unwrap();
        while reader.running() {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(reader);
        let got = buffer.lock().unwrap().take(i64::MAX);
        std::fs::remove_dir_all(&dir).unwrap();
        let mine = got.lookups.iter().find(|l| l.name == "localhost").expect("no DNS event");
        assert_eq!(mine.pid, std::process::id());
        let now = winsentinel_core::clock::unix_now() * 1000;
        assert!((now - mine.time).abs() < 60_000, "{} {now}", mine.time);
    }

    #[test]
    fn a_live_session_works_or_says_why_not() {
        match Events::start("test") {
            // As administrator: a new process must show up with its command line.
            Ok(e) => {
                let ping = format!(r"{}\System32\ping.exe", crate::util::windows_dir().unwrap());
                std::thread::sleep(Duration::from_millis(500));
                std::process::Command::new(ping).args(["-n", "1", "127.0.0.1"]).output().unwrap();
                std::thread::sleep(Duration::from_secs(3));
                let b = e.take(i64::MAX);
                assert!(e.running());
                let p = b.starts.iter().find(|s| s.image.to_lowercase().ends_with("ping.exe")).unwrap();
                assert_eq!((p.ppid, p.creator), (std::process::id(), std::process::id()));
                assert!(p.cmdline.as_ref().is_some_and(|c| c.contains("-n 1")), "{p:?} {:?}", e.system_error);
            }
            Err(CollectError::Code(5)) => assert!(!crate::process::is_elevated()),
            Err(e) => panic!("{e}"),
        }
    }
}
