//! Process list and per-process details.

use crate::util::{CollectError, OwnedHandle, from_wide, wide};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_DUPLICATE,
    TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation,
    TokenIntegrityLevel, TokenUser,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::{PCWSTR, PWSTR};
use winsentinel_core::raw::{Integrity, RawProcess};

const SYSTEM_PROCESS_INFORMATION: u32 = 5;
const SYSTEM_PROCESS_ID_INFORMATION: u32 = 88;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// Documented start of SYSTEM_PROCESS_INFORMATION plus the long-stable remainder (x64 layout).
#[repr(C)]
#[derive(Clone, Copy)]
struct SystemProcess {
    next_entry_offset: u32,
    thread_count: u32,
    working_set_private: i64,
    hard_fault_count: u32,
    threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    pid: usize,
    ppid: usize,
    handle_count: u32,
    session_id: u32,
    unique_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set: usize,
    working_set: usize,
    quota: [usize; 4],
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_pages: usize,
    read_ops: i64,
    write_ops: i64,
    other_ops: i64,
    read_bytes: i64,
    write_bytes: i64,
    other_bytes: i64,
}

// Every process is followed by its threads, so a wrong layout would show up as nonsense.
const _: () = assert!(size_of::<SystemProcess>() == 256);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, returned: *mut u32) -> i32;
    fn NtQueryInformationProcess(h: HANDLE, class: u32, info: *mut c_void, len: u32, returned: *mut u32) -> i32;
}

/// One process at one moment, with counters that only grow. Two samples give the rates.
#[derive(Clone, Debug)]
pub struct Sample {
    pub pid: u32,
    pub ppid: u32,
    pub created: i64,
    pub name: String,
    pub cpu_time: i64,
    pub working_set: u64,
    pub private_bytes: u64,
    pub hard_faults: u32,
    pub read_bytes: i64,
    pub write_bytes: i64,
    pub handles: u32,
    pub threads: u32,
}

/// Lists all processes in one call. This needs no rights on the processes themselves.
pub fn snapshot() -> Result<Vec<Sample>, CollectError> {
    let mut len = 1024 * 1024_usize;
    let buf: Vec<u64> = loop {
        // u64 elements give the 8-byte alignment that the entries need.
        let mut buf = vec![0u64; len / 8];
        let mut needed = 0u32;
        // SAFETY: the buffer is writable for `len` bytes and outlives the call.
        let status = unsafe {
            NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, buf.as_mut_ptr().cast(), len as u32, &mut needed)
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && len < MAX_LIST_BYTES {
            len = (len * 2).max(needed as usize + 65_536).next_multiple_of(8);
            continue;
        }
        if status < 0 {
            return Err(CollectError::Nt(status));
        }
        break buf;
    };

    let base = buf.as_ptr().cast::<u8>();
    let total = buf.len() * 8;
    let mut out = Vec::with_capacity(400);
    let mut offset = 0usize;
    while offset + size_of::<SystemProcess>() <= total {
        // SAFETY: the loop condition keeps the whole entry inside `buf`; `read_unaligned` needs no
        // alignment, and every bit pattern is valid for these integer and raw-pointer fields.
        let e: SystemProcess = unsafe { base.add(offset).cast::<SystemProcess>().read_unaligned() };
        let name = if e.pid == 0 {
            "System Idle Process".to_owned()
        } else {
            string_inside(&buf, &e.image_name).unwrap_or_default()
        };
        out.push(Sample {
            pid: e.pid as u32,
            ppid: e.ppid as u32,
            created: e.create_time,
            name,
            cpu_time: e.user_time.saturating_add(e.kernel_time),
            working_set: e.working_set as u64,
            private_bytes: e.pagefile_usage as u64,
            hard_faults: e.hard_fault_count,
            read_bytes: e.read_bytes,
            write_bytes: e.write_bytes,
            handles: e.handle_count,
            threads: e.thread_count,
        });
        if e.next_entry_offset == 0 {
            break;
        }
        offset += e.next_entry_offset as usize;
    }
    Ok(out)
}

/// Reads a UNICODE_STRING whose text lies inside `buf`; anything pointing elsewhere is rejected.
fn string_inside(buf: &[u64], s: &UnicodeString) -> Option<String> {
    let start = (s.buffer as usize).checked_sub(buf.as_ptr() as usize)?;
    let len = usize::from(s.length);
    if len == 0 || !start.is_multiple_of(2) || start.checked_add(len)? > buf.len() * 8 {
        return None;
    }
    // SAFETY: the range was just checked to lie inside `buf` and to be 2-byte aligned.
    let text = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>().add(start).cast::<u16>(), len / 2) };
    Some(String::from_utf16_lossy(text))
}

/// Maps `\Device\HarddiskVolume3` to `C:`.
pub struct DeviceMap(Vec<(String, String)>);

impl DeviceMap {
    pub fn load() -> Self {
        let mut map = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", char::from(letter));
            let name = wide(&drive);
            let mut buf = [0u16; 1024];
            // SAFETY: `name` is NUL-terminated and lives through the call; `buf` is a valid slice.
            let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) };
            if n > 0 {
                map.push((from_wide(&buf), drive));
            }
        }
        Self(map)
    }

    fn to_dos(&self, nt: &str) -> Option<String> {
        if let Some(rest) = nt.strip_prefix(r"\Device\Mup\") {
            return Some(format!(r"\\{rest}"));
        }
        for (device, drive) in &self.0 {
            if let Some(rest) = nt.strip_prefix(device.as_str())
                && rest.starts_with('\\')
            {
                return Some(format!("{drive}{rest}"));
            }
        }
        // A volume without a drive letter: keep the device path instead of dropping it.
        nt.starts_with(r"\Device\").then(|| nt.to_owned())
    }
}

/// Asks the kernel for the image path by PID. Works for protected processes, without a handle.
fn image_path(pid: u32, devices: &DeviceMap) -> Option<String> {
    #[repr(C)]
    struct Query {
        pid: usize,
        name: UnicodeString,
    }
    let mut buf = vec![0u16; 32_767];
    let mut q = Query {
        pid: pid as usize,
        name: UnicodeString { length: 0, maximum_length: 65_534, buffer: buf.as_mut_ptr() },
    };
    // SAFETY: `q` has the layout this class expects, and `q.name` describes `buf`, which is
    // writable for `maximum_length` bytes and outlives the call.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            (&raw mut q).cast(),
            size_of::<Query>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return None;
    }
    let text = String::from_utf16_lossy(buf.get(..usize::from(q.name.length) / 2)?);
    devices.to_dos(&text)
}

fn command_line(process: &OwnedHandle) -> Option<String> {
    let mut len = 0u32;
    // SAFETY: a null buffer with length 0 only asks for the size.
    unsafe {
        NtQueryInformationProcess(process.0, PROCESS_COMMAND_LINE_INFORMATION, std::ptr::null_mut(), 0, &mut len)
    };
    if len == 0 || len > 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8) + 8];
    let bytes = (buf.len() * 8) as u32;
    // SAFETY: the buffer is writable for `bytes` bytes and the handle is open.
    let status = unsafe {
        NtQueryInformationProcess(process.0, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr().cast(), bytes, &mut len)
    };
    if status < 0 {
        return None;
    }
    // SAFETY: the buffer holds at least one UNICODE_STRING (16 bytes) and is 8-byte aligned.
    let s = unsafe { buf.as_ptr().cast::<UnicodeString>().read() };
    string_inside(&buf, &s)
}

fn token_info(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: with no buffer this only reports the size needed.
    let _ = unsafe { GetTokenInformation(token.0, class, None, 0, &mut len) };
    if len == 0 || len > 65_536 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: the buffer is writable for at least `len` bytes and is 8-byte aligned.
    unsafe { GetTokenInformation(token.0, class, Some(buf.as_mut_ptr().cast()), len, &mut len) }.ok()?;
    Some(buf)
}

pub(crate) fn open_token(process: HANDLE) -> Option<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: `process` is an open handle and `token` is a valid out pointer.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
    Some(OwnedHandle(token))
}

fn integrity(token: &OwnedHandle) -> Option<Integrity> {
    let buf = token_info(token, TokenIntegrityLevel)?;
    // SAFETY: the call succeeded, so the buffer starts with a TOKEN_MANDATORY_LABEL whose SID
    // points into the same buffer, which stays alive in this function.
    let rid = unsafe {
        let label = &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
        let count = *GetSidSubAuthorityCount(label.Label.Sid);
        *GetSidSubAuthority(label.Label.Sid, u32::from(count.checked_sub(1)?))
    };
    Some(Integrity::from_rid(rid))
}

fn user(token: &OwnedHandle, cache: &mut HashMap<Vec<u64>, Option<String>>) -> Option<String> {
    let buf = token_info(token, TokenUser)?;
    // The first 16 bytes are a pointer and flags; the SID after them identifies the user.
    let key = buf.get(2..)?.to_vec();
    cache
        .entry(key)
        .or_insert_with(|| {
            let mut name = [0u16; 256];
            let mut domain = [0u16; 256];
            let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
            let mut kind = SID_NAME_USE::default();
            // SAFETY: the buffer starts with a TOKEN_USER whose SID points into it; the output
            // buffers are valid for the lengths given.
            unsafe {
                let tu = &*buf.as_ptr().cast::<TOKEN_USER>();
                LookupAccountSidW(
                    PCWSTR::null(),
                    tu.User.Sid,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut n,
                    Some(PWSTR(domain.as_mut_ptr())),
                    &mut d,
                    &mut kind,
                )
            }
            .ok()?;
            Some(format!("{}\\{}", from_wide(&domain), from_wide(&name)))
        })
        .clone()
}

/// The current user as text, for example `S-1-5-21-...`.
pub fn own_sid() -> Result<String, CollectError> {
    // SAFETY: returns a constant pseudo-handle that needs no cleanup.
    let me = unsafe { GetCurrentProcess() };
    let token = open_token(me).ok_or_else(|| CollectError::Win(ERROR_ACCESS_DENIED.into()))?;
    token_sid(&token)
}

/// The token of a normal program of this user, without administrator rights. The oldest one is
/// taken: Windows starts its own programs first, and a later one could have been given odd rights.
pub(crate) fn plain_token_of(sid: &str) -> Option<OwnedHandle> {
    let mut all = snapshot().ok()?;
    all.retain(|s| s.pid != 0);
    all.sort_by_key(|s| s.created);
    all.iter().find_map(|s| {
        // SAFETY: plain values. The handle is closed when it is dropped.
        let h = OwnedHandle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, s.pid) }.ok()?);
        let mut token = HANDLE::default();
        // SAFETY: `h` is an open handle and `token` is a valid out pointer.
        unsafe { OpenProcessToken(h.0, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) }.ok()?;
        let token = OwnedHandle(token);
        let fits = token_sid(&token).is_ok_and(|t| t == sid) && integrity(&token) == Some(Integrity::Medium);
        fits.then_some(token)
    })
}

fn token_sid(token: &OwnedHandle) -> Result<String, CollectError> {
    let missing = || CollectError::Win(ERROR_ACCESS_DENIED.into());
    let buf = token_info(token, TokenUser).ok_or_else(missing)?;
    let mut text = PWSTR::null();
    // SAFETY: the buffer starts with a TOKEN_USER whose SID points into it. Windows allocates the
    // text, which is copied and then freed once.
    unsafe {
        ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text)?;
        let s = text.to_string().ok();
        LocalFree(Some(HLOCAL(text.0.cast())));
        s.ok_or_else(missing)
    }
}

pub fn is_elevated() -> bool {
    // SAFETY: returns a constant pseudo-handle that needs no cleanup.
    let me = unsafe { GetCurrentProcess() };
    open_token(me).and_then(|t| token_info(&t, TokenElevation)).is_some_and(|buf| {
        // SAFETY: the call succeeded, so the buffer holds a TOKEN_ELEVATION.
        unsafe { (*buf.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated != 0 }
    })
}

/// The processes of a scan, and how many of them could not be read in full.
pub struct Processes {
    pub list: Vec<RawProcess>,
    /// Processes whose command line, user and integrity level could not be read.
    pub denied: usize,
    pub no_path: usize,
    /// Seen only in the first or only in the second snapshot.
    pub short_lived: usize,
}

/// Reads the facts about a process that don't change while it runs. Keeps what they share.
pub struct Describer {
    devices: DeviceMap,
    users: HashMap<Vec<u64>, Option<String>>,
}

impl Describer {
    pub fn new() -> Self {
        Self { devices: DeviceMap::load(), users: HashMap::new() }
    }

    /// Drives can get new letters, so refresh this from time to time.
    pub fn reload(&mut self) {
        *self = Self::new();
    }

    /// Turns a kernel path into a normal one.
    pub fn to_dos(&self, nt: &str) -> Option<String> {
        self.devices.to_dos(nt)
    }

    /// Path, command line, user and integrity level of a process.
    pub fn describe(&mut self, s: &Sample) -> RawProcess {
        let mut p =
            RawProcess { pid: s.pid, ppid: s.ppid, created: s.created, name: s.name.clone(), ..Default::default() };
        p.path = image_path(s.pid, &self.devices);
        p.on_disk = p.path.as_deref().and_then(crate::util::exists);
        // SAFETY: no pointers are passed; the returned handle is closed by OwnedHandle.
        match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, s.pid) } {
            Ok(h) => {
                let h = OwnedHandle(h);
                p.cmdline = command_line(&h);
                if let Some(token) = open_token(h.0) {
                    p.integrity = integrity(&token);
                    p.user = user(&token, &mut self.users);
                } else {
                    p.denied = true;
                }
            }
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => p.denied = true,
            Err(_) => {} // It exited after the snapshot.
        }
        p
    }
}

/// Fills in the numbers. Rates need an earlier sample of the same process.
pub fn measure(p: &mut RawProcess, s: &Sample, prev: Option<&Sample>, elapsed_secs: f64, cpus: u32) {
    let secs = elapsed_secs.max(0.001);
    let per_sec = |new: i64, old: i64| (new.saturating_sub(old).max(0) as f64 / secs) as u64;
    p.working_set = s.working_set;
    p.private_bytes = s.private_bytes;
    p.handles = s.handles;
    p.threads = s.threads;
    if let Some(prev) = prev {
        let ticks = (elapsed_secs * 10_000_000.0 * f64::from(cpus.max(1))).max(1.0);
        p.cpu_percent = (s.cpu_time - prev.cpu_time).max(0) as f64 / ticks * 100.0;
        p.read_per_sec = per_sec(s.read_bytes, prev.read_bytes);
        p.write_per_sec = per_sec(s.write_bytes, prev.write_bytes);
        p.hard_faults_per_sec = f64::from(s.hard_faults.saturating_sub(prev.hard_faults)) / secs;
    }
}

/// Samples by process ID and start time. The ID alone is not enough, because Windows uses it again.
pub fn by_identity(samples: &[Sample]) -> HashMap<(u32, i64), &Sample> {
    samples.iter().map(|s| ((s.pid, s.created), s)).collect()
}

/// Joins two snapshots into rates and adds the details of each process.
pub fn build(before: &[Sample], after: &[Sample], elapsed_secs: f64, cpus: u32) -> Processes {
    let old = by_identity(before);
    let still: usize = after.iter().filter(|s| old.contains_key(&(s.pid, s.created))).count();
    let short_lived = (before.len() - still) + (after.len() - still);
    let mut describer = Describer::new();
    let list: Vec<RawProcess> = after
        .iter()
        .filter(|s| s.pid != 0)
        .map(|s| {
            let mut p = describer.describe(s);
            measure(&mut p, s, old.get(&(s.pid, s.created)).copied(), elapsed_secs, cpus);
            p
        })
        .collect();
    let denied = list.iter().filter(|p| p.denied).count();
    let no_path = list.iter().filter(|p| p.path.is_none()).count();
    Processes { list, denied, no_path, short_lived }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_itself() {
        let me = std::process::id();
        let snap = snapshot().unwrap();
        let mine = snap.iter().find(|s| s.pid == me).unwrap();
        assert!(mine.private_bytes > 0 && mine.threads > 0 && mine.created > 0);
        let built = build(&snap, &snapshot().unwrap(), 1.0, 1);
        let p = built.list.iter().find(|p| p.pid == me).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert!(p.path.as_deref().unwrap().eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert!(p.cmdline.is_some() && p.user.is_some() && p.integrity.is_some());
        assert_eq!(p.on_disk, Some(true));
    }

    #[test]
    fn maps_device_paths() {
        let m = DeviceMap(vec![(r"\Device\HarddiskVolume1".into(), "C:".into())]);
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume1\a.exe").as_deref(), Some(r"C:\a.exe"));
        // Volume 10 must not match the prefix of volume 1.
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume10\a.exe").as_deref(), Some(r"\Device\HarddiskVolume10\a.exe"));
        assert_eq!(m.to_dos(r"\Device\Mup\srv\share\a.exe").as_deref(), Some(r"\\srv\share\a.exe"));
        assert_eq!(m.to_dos("Registry"), None);
    }
}
