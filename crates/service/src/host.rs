//! The conversation with Windows while the service runs.

use crate::{NAME, wide};
use anyhow::{Context as _, Result};
use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, PoisonError};
use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::core::{PCWSTR, PWSTR};
use winsentinel_collectors::stop;

/// How long the last hour may take to save, before Windows gives up on us.
const STOP_HINT_MS: u32 = 60_000;
/// Reading certificates and events needs more than the 1 MB that Windows gives a service.
const STACK: usize = 8 * 1024 * 1024;

type Body = Box<dyn FnOnce() -> Result<()> + Send>;

static BODY: Mutex<Option<Body>> = Mutex::new(None);
static HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Runs `body` as the service. Returns once it is over. Fails when a person starts it, because then
/// Windows does not expect a service.
pub fn run(body: Body) -> Result<()> {
    *BODY.lock().unwrap_or_else(PoisonError::into_inner) = Some(body);
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry, and it and `name` live until the call returns,
    // which is after the service has stopped.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.context("only Windows can start this")
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, failed: bool) {
    let running = state == SERVICE_RUNNING;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if running { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN } else { 0 },
        dwWin32ExitCode: if failed { ERROR_SERVICE_SPECIFIC_ERROR.0 } else { NO_ERROR.0 },
        dwServiceSpecificExitCode: u32::from(failed),
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_STOP_PENDING { STOP_HINT_MS } else { 0 },
    };
    let handle = SERVICE_STATUS_HANDLE(HANDLE.load(Ordering::Acquire));
    // SAFETY: the handle came from Windows for this service, which needs no closing. `status` is a
    // complete structure. If this fails there is nobody left to tell.
    let _ = unsafe { SetServiceStatus(handle, &status) };
}

/// Windows calls this on a thread of its own.
unsafe extern "system" fn on_control(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN => {
            report(SERVICE_STOP_PENDING, false);
            stop::request_from_service(control == SERVICE_CONTROL_PRESHUTDOWN);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

/// Windows calls this once, on a thread of its own.
unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let name = wide(NAME);
    // SAFETY: `name` ends with a NUL, and `on_control` has the required form and lives as long as
    // the process.
    let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(on_control), None) }) else {
        return; // Windows reports that the service did not answer.
    };
    HANDLE.store(handle.0, Ordering::Release);
    report(SERVICE_RUNNING, false);
    let body = BODY.lock().unwrap_or_else(PoisonError::into_inner).take();
    let work = move || body.map_or(Ok(()), |b| b());
    let result = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(work)
        .map_err(anyhow::Error::from)
        .and_then(|t| t.join().unwrap_or_else(|_| Err(anyhow::anyhow!("it stopped because of an internal error"))));
    if let Err(e) = &result {
        write_event(Level::Error, &format!("The service ended: {e:#}"));
    }
    report(SERVICE_STOPPED, result.is_err());
}

/// How serious a message in the event log is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// Writes to the Application log of Windows. Only for messages about WinSentinel itself.
pub fn write_event(level: Level, text: &str) {
    let kind = match level {
        Level::Info => EVENTLOG_INFORMATION_TYPE,
        Level::Warning => EVENTLOG_WARNING_TYPE,
        Level::Error => EVENTLOG_ERROR_TYPE,
    };
    let (name, text) = (wide(NAME), wide(text));
    // SAFETY: both texts end with a NUL and outlive the calls. The handle is closed once. A failure
    // only means that the message is missing, so it is ignored.
    unsafe {
        let Ok(log) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(name.as_ptr())) else { return };
        let _ = ReportEventW(log, kind, 0, 1, None, 0, Some(&[PCWSTR(text.as_ptr())]), None);
        let _ = DeregisterEventSource(log);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_person_cannot_start_the_service_part() {
        let e = run(Box::new(|| panic!("must not run"))).unwrap_err();
        assert!(format!("{e:#}").contains("only Windows"), "{e:#}");
    }
}
