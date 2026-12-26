//! The service entry in Windows.

use crate::{NAME, wide};
use anyhow::{Context as _, Result, bail};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, HANDLE,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceStatusEx, SC_ACTION, SC_ACTION_NONE, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_PRESHUTDOWN_INFO, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_PRESHUTDOWN_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED,
    SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
    StartServiceW,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
use windows::core::{PCWSTR, PWSTR};

const DESCRIPTION: &str = "Watches performance and security of this PC. Reads only, and never uses the network.";
/// All that is left of the rights of Windows itself: walking through folders, and reading process,
/// disk and network events.
pub const PRIVILEGES: &[&str] = &["SeChangeNotifyPrivilege", "SeSystemProfilePrivilege"];
const PRESHUTDOWN_MS: u32 = 30_000;
const DAY: u32 = 86_400;

/// A handle of the service manager.
pub struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: only built from handles that we opened; closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// The service as Windows knows it.
#[derive(Clone, Debug, Default)]
pub struct Installed {
    pub command: String,
    pub account: String,
    pub automatic: bool,
    pub running: bool,
    pub pid: u32,
    pub privileges: Vec<String>,
}

fn manager(access: u32) -> Result<Sc> {
    // SAFETY: no names means this PC and its normal database.
    let h = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) };
    Ok(Sc(h.context("cannot reach the service manager")?))
}

/// `None` if there is no such service.
fn open(access: u32) -> Result<Option<Sc>> {
    let m = manager(SC_MANAGER_CONNECT)?;
    let name = wide(NAME);
    // SAFETY: the manager handle is open and `name` ends with a NUL.
    match unsafe { OpenServiceW(m.0, PCWSTR(name.as_ptr()), access) } {
        Ok(h) => Ok(Some(Sc(h))),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(None),
        Err(e) => Err(e).context("cannot open the service"),
    }
}

/// Opens the service with the rights to change it. `None` if there is none.
pub fn open_to_change() -> Result<Option<Sc>> {
    open(SERVICE_ALL_ACCESS)
}

/// Asks for the needed size, then for the data. The buffer is aligned for the structures in it.
fn sized(get: impl Fn(Option<&mut [u8]>, &mut u32) -> windows::core::Result<()>) -> Result<Vec<u64>> {
    let mut need = 0;
    match get(None, &mut need) {
        Err(e) if e.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() => return Err(e.into()),
        _ => {}
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8).max(1)];
    let len = buf.len() * 8;
    // SAFETY: the same memory seen as bytes, which have no invalid values, for as long as `buf` is
    // not used otherwise.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), len) };
    get(Some(bytes), &mut need)?;
    Ok(buf)
}

fn status(s: &Sc) -> Result<SERVICE_STATUS_PROCESS> {
    let mut st = SERVICE_STATUS_PROCESS::default();
    let mut need = 0;
    // SAFETY: a plain structure of numbers seen as bytes, writable for its size.
    let bytes =
        unsafe { std::slice::from_raw_parts_mut((&raw mut st).cast::<u8>(), size_of::<SERVICE_STATUS_PROCESS>()) };
    // SAFETY: the handle is open and the buffer is valid for its length.
    unsafe { QueryServiceStatusEx(s.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut need) }?;
    Ok(st)
}

/// Splits a list of texts that each end with a NUL, up to the empty one.
fn texts(mut units: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(end) = units.iter().position(|&u| u == 0).filter(|&n| n > 0) {
        out.push(String::from_utf16_lossy(units.get(..end).unwrap_or_default()));
        units = units.get(end + 1..).unwrap_or_default();
    }
    out
}

fn privileges(s: &Sc) -> Result<Vec<String>> {
    let level = SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO;
    // SAFETY: the handle is open and the buffer is valid for its length.
    let buf = sized(|b, n| unsafe { QueryServiceConfig2W(s.0, level, b, n) })?;
    // The structure is one pointer, and the texts follow it in the same buffer.
    // SAFETY: the same memory seen as UTF-16 units, which have no invalid values.
    let units = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u16>(), buf.len() * 4) };
    let start = buf.first().copied().unwrap_or(0) as usize;
    let offset = start.checked_sub(buf.as_ptr() as usize).map(|b| b / 2);
    Ok(offset.and_then(|o| units.get(o..)).map(texts).unwrap_or_default())
}

/// The service, if it is installed. Needs no administrator rights.
pub fn query() -> Result<Option<Installed>> {
    let Some(s) = open(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)? else { return Ok(None) };
    let buf = sized(|b, n| {
        let (at, len) = b.map_or((None, 0), |b| (Some(b.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()), b.len()));
        // SAFETY: the handle is open and the buffer is valid for the length given with it.
        unsafe { QueryServiceConfigW(s.0, at, u32::try_from(len).unwrap_or(0), n) }
    })?;
    // SAFETY: the call succeeded, so the buffer starts with this structure. Its texts are in the
    // same buffer, which stays alive in this function.
    let (command, account, start) = unsafe {
        let c = &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let text = |p: PWSTR| if p.is_null() { String::new() } else { p.to_string().unwrap_or_default() };
        (text(c.lpBinaryPathName), text(c.lpServiceStartName), c.dwStartType)
    };
    let st = status(&s)?;
    Ok(Some(Installed {
        command,
        account,
        automatic: start == SERVICE_AUTO_START,
        running: st.dwCurrentState == SERVICE_RUNNING,
        pid: st.dwProcessId,
        privileges: privileges(&s)?,
    }))
}

fn set<T>(s: &Sc, level: SERVICE_CONFIG, info: &T) -> Result<()> {
    // SAFETY: every caller below passes the structure that belongs to `level`, and whatever it
    // points to lives until the call returns.
    unsafe { ChangeServiceConfig2W(s.0, level, Some(std::ptr::from_ref(info).cast())) }?;
    Ok(())
}

/// Everything beyond the basic entry: fewer rights, and what to do after a crash.
fn configure(s: &Sc) -> Result<()> {
    let mut text = wide(DESCRIPTION);
    set(s, SERVICE_CONFIG_DESCRIPTION, &SERVICE_DESCRIPTIONW { lpDescription: PWSTR(text.as_mut_ptr()) })?;
    let mut list: Vec<u16> = PRIVILEGES.iter().flat_map(|p| wide(p)).chain([0]).collect();
    let rights = SERVICE_REQUIRED_PRIVILEGES_INFOW { pmszRequiredPrivileges: PWSTR(list.as_mut_ptr()) };
    set(s, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &rights)?;
    // Gives the service a name of its own in access rights and logs.
    let sid = SERVICE_SID_INFO { dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED };
    set(s, SERVICE_CONFIG_SERVICE_SID_INFO, &sid)?;
    // Twice, then not again that day, so that a lasting problem can't keep the PC busy.
    let step = |kind, minutes: u32| SC_ACTION { Type: kind, Delay: minutes * 60_000 };
    let mut steps = [step(SC_ACTION_RESTART, 1), step(SC_ACTION_RESTART, 10), step(SC_ACTION_NONE, 0)];
    let actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: DAY,
        cActions: 3,
        lpsaActions: steps.as_mut_ptr(),
        ..Default::default()
    };
    set(s, SERVICE_CONFIG_FAILURE_ACTIONS, &actions)?;
    let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: true.into() };
    set(s, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)?;
    set(s, SERVICE_CONFIG_PRESHUTDOWN_INFO, &SERVICE_PRESHUTDOWN_INFO { dwPreshutdownTimeout: PRESHUTDOWN_MS })
}

/// Creates the service. If a later step fails, the caller deletes it again.
pub fn create(command: &str) -> Result<Sc> {
    let m = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let (name, command) = (wide(NAME), wide(command));
    // SAFETY: all texts end with a NUL and outlive the call. No account means Windows itself.
    let h = unsafe {
        CreateServiceW(
            m.0,
            PCWSTR(name.as_ptr()),
            PCWSTR(name.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(command.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };
    let s = Sc(h.context("cannot create the service")?);
    match configure(&s) {
        Ok(()) => Ok(s),
        Err(e) => {
            delete(&s)?;
            Err(e).context("cannot set up the service")
        }
    }
}

/// Changes the command of the service and renews its settings.
pub fn change(s: &Sc, command: &str) -> Result<()> {
    let command = wide(command);
    // SAFETY: the handle is open and `command` ends with a NUL. The rest stays as it is.
    unsafe {
        ChangeServiceConfigW(
            s.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(SERVICE_NO_CHANGE),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR(command.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .context("cannot change the service")?;
    configure(s)
}

/// Starts the service and checks that it stays up.
pub fn start(s: &Sc) -> Result<()> {
    // SAFETY: the handle is open; there are no arguments.
    unsafe { StartServiceW(s.0, None) }.context("cannot start the service")?;
    let begin = Instant::now();
    let mut up = None;
    while begin.elapsed() < Duration::from_secs(40) {
        let state = status(s)?.dwCurrentState;
        if state == SERVICE_STOPPED {
            bail!("the service ended right after its start; the Application log of Windows says why");
        }
        if state == SERVICE_RUNNING && up.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(5) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    bail!("the service did not start in time")
}

/// Stops the service and waits until its process is gone.
pub fn stop(s: &Sc) -> Result<()> {
    let pid = status(s)?.dwProcessId;
    // SAFETY: plain values. This only allows waiting for the end of the process.
    let process = (pid != 0).then(|| unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }.ok()).flatten();
    let mut st = SERVICE_STATUS::default();
    // SAFETY: the handle is open and `st` is writable.
    match unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) } {
        Err(e) if e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult() => {
            return Err(e).context("cannot stop the service");
        }
        _ => {}
    }
    let begin = Instant::now();
    while status(s)?.dwCurrentState != SERVICE_STOPPED {
        if begin.elapsed() > Duration::from_secs(90) {
            bail!("the service did not stop in time");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if let Some(p) = process {
        wait_and_close(p);
    }
    Ok(())
}

fn wait_and_close(process: HANDLE) {
    // SAFETY: the handle is open and ours, and it is closed once after its last use.
    unsafe {
        WaitForSingleObject(process, 15_000);
        let _ = windows::Win32::Foundation::CloseHandle(process);
    }
}

pub fn delete(s: &Sc) -> Result<()> {
    // SAFETY: the handle is open and allows this.
    unsafe { DeleteService(s.0) }.context("cannot delete the service")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_lists() {
        let list: Vec<u16> = wide("a").into_iter().chain(wide("bc")).chain([0, 65]).collect();
        assert_eq!(texts(&list), ["a", "bc"]);
        assert!(texts(&[0]).is_empty() && texts(&[]).is_empty() && texts(&[65]).is_empty());
    }

    /// The rights are read from a service that every Windows has.
    #[test]
    fn reads_the_rights_of_a_service() {
        let m = manager(SC_MANAGER_CONNECT).unwrap();
        let name = wide("Dnscache");
        // SAFETY: the manager handle is open and `name` ends with a NUL.
        let s =
            Sc(unsafe { OpenServiceW(m.0, PCWSTR(name.as_ptr()), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS) }
                .unwrap());
        let list = privileges(&s).unwrap();
        assert!(list.iter().any(|p| p == "SeChangeNotifyPrivilege"), "{list:?}");
        assert!(status(&s).unwrap().dwCurrentState.0 > 0);
    }
}
