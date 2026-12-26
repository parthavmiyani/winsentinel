//! Small helpers shared by the collectors.

use std::io::ErrorKind;
use std::os::windows::ffi::OsStrExt;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows::Win32::Security::{LookupAccountSidW, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SID_NAME_USE};
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::Win32::System::Com::{CoIncrementMTAUsage, CoTaskMemFree};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::System::Threading::{BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, SetPriorityClass};
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Public, FOLDERID_UserProfiles,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{GUID, PCWSTR, PWSTR};
use winsentinel_core::paths::{SystemPaths, normalize};

/// An error code from Windows. The kind tells which list the code is from.
#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    #[error("Windows error {:#010x}", .0.code().0)]
    Win(#[from] windows::core::Error),
    #[error("NT status {:#010x}", .0)]
    Nt(i32),
    #[error("performance counter error {:#010x}", .0)]
    Pdh(u32),
    #[error("Windows error {0}")]
    Code(u32),
}

/// Makes COM usable on every thread for the life of the process.
///
/// `CoInitializeEx` is avoided on purpose. A thread that ends without undoing it makes Windows tear
/// COM down under the loader lock, which deadlocks with COM calls on other threads.
pub fn init_com() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: no arguments to get wrong. The cookie is dropped because COM stays on until exit.
        // If this fails, the COM calls that follow fail too, and those are reported as skipped.
        let _ = unsafe { CoIncrementMTAUsage() };
    });
}

/// Text as Windows functions want it: UTF-16 with a NUL at the end.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads up to the first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// A Windows handle that is closed when it is dropped.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this type is only built from handles that we opened and own. Nothing useful can
        // be done if closing fails.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// `None` when it can't be determined, for example because access is denied.
pub fn exists(path: &str) -> Option<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Some(true),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Some(false),
        Err(_) => None,
    }
}

pub fn known_folder(id: &GUID) -> Option<String> {
    // SAFETY: `id` is valid. On success the function returns a NUL-terminated string that we must
    // free exactly once, which happens right after copying it.
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.as_ptr().cast_const().cast()));
        s
    }
}

pub fn windows_dir() -> Option<String> {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is a valid, writable slice. This API ignores the SystemRoot variable.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) };
    (n > 0 && (n as usize) < buf.len()).then(|| from_wide(&buf))
}

/// System folders from Windows itself, so a spoofed environment can't redefine "trusted".
pub fn system_paths() -> SystemPaths {
    let mut s = SystemPaths::default();
    let get = |id: &GUID| known_folder(id).map(|p| normalize(&p));
    if let Some(w) = windows_dir() {
        s.windows = normalize(&w);
    }
    let pf: Vec<String> = [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86].iter().filter_map(get).collect();
    if !pf.is_empty() {
        s.program_files = pf;
    }
    s.program_data = get(&FOLDERID_ProgramData).unwrap_or(s.program_data);
    s.public = get(&FOLDERID_Public).unwrap_or(s.public);
    s.users = get(&FOLDERID_UserProfiles).unwrap_or(s.users);
    s
}

/// The name of an account or group, as `domain\name`.
pub fn account_name(sid: &str) -> Option<String> {
    let text = wide(sid);
    let mut id = PSID::default();
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: `text` is NUL-terminated, the buffers are valid for the lengths given, and the SID is
    // freed once after its only use.
    let found = unsafe {
        ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut id).ok()?;
        let r = LookupAccountSidW(
            PCWSTR::null(),
            id,
            Some(PWSTR(name.as_mut_ptr())),
            &mut n,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut d,
            &mut kind,
        );
        LocalFree(Some(HLOCAL(id.0)));
        r
    };
    found.ok()?;
    Some(format!("{}\\{}", from_wide(&domain), from_wide(&name)))
}

pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let s = &crate::account::expand(s);
    let src = wide(s);
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `src` is NUL-terminated and `buf` is a valid, writable slice.
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(src.as_ptr()), Some(&mut buf)) };
    if n == 0 || n as usize > buf.len() { s.to_owned() } else { from_wide(&buf) }
}

/// Makes this process give way to everything else.
pub fn lower_own_priority() {
    // SAFETY: the pseudo-handle for this process is always valid. Failing only means that the
    // normal priority stays.
    let _ = unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
}

/// Creates a folder that only the current user, administrators and SYSTEM can open. Missing
/// parents are created with normal rights. An existing folder keeps the rights it has; returns
/// whether the folder is new.
pub fn create_private_dir(path: &std::path::Path) -> Result<bool, CollectError> {
    if path.is_dir() {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(windows::core::Error::from)?;
    }
    let sid = crate::process::own_sid()?;
    // Protected (no inherited rights), full control for three accounts, inherited by all content.
    create_dir_with(path, &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"))?;
    Ok(true)
}

/// Creates a folder with these rights, given in the text form of Windows. Fails if it exists.
pub fn create_dir_with(path: &std::path::Path, sddl: &str) -> Result<(), CollectError> {
    let sddl = wide(sddl);
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` and `name` are NUL-terminated. The descriptor is allocated by the first call,
    // used by the second and freed once, on both paths.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut sd, None)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let made = CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes));
        LocalFree(Some(HLOCAL(sd.0)));
        made?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_folder_is_private_and_usable() {
        let base = std::env::temp_dir().join(format!("winsentinel-acl-{}", std::process::id()));
        let dir = base.join("data");
        assert!(create_private_dir(&dir).unwrap());
        assert!(!create_private_dir(&dir).unwrap(), "an existing folder is left alone");
        std::fs::write(dir.join("a"), b"x").unwrap();
        let icacls = format!(r"{}\System32\icacls.exe", windows_dir().unwrap());
        let out = |p: &std::path::Path| {
            String::from_utf8_lossy(&std::process::Command::new(&icacls).arg(p).output().unwrap().stdout).into_owned()
        };
        let (folder, file) = (out(&dir), out(&dir.join("a")));
        std::fs::remove_dir_all(&base).unwrap();
        // One ":(" per entry in the first group of flags: exactly three accounts.
        assert_eq!(folder.matches(":(OI)(CI)(F)").count(), 3, "{folder}");
        // Not every version of Windows marks the rights of the file as inherited.
        assert_eq!(file.replace("(I)", "").matches(":(F)").count(), 3, "{file}");
    }

    #[test]
    fn finds_system_folders() {
        let s = system_paths();
        assert!(s.windows.ends_with(r"\windows"));
        assert!(s.program_files.iter().any(|p| p.ends_with("program files")));
        assert_eq!(exists(&format!(r"{}\system32\ntdll.dll", s.windows)), Some(true));
        assert_eq!(exists(r"C:\no-such-folder-here\x.exe"), Some(false));
    }
}
