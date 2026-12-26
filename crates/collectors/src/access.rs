//! Answers "could a program without administrator rights replace this file?" from real permissions.
//!
//! Windows itself does the check, for the user's token without administrator rights. Nothing is
//! opened for writing.

use crate::process::open_token;
use crate::util::{OwnedHandle, wide};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, DuplicateTokenEx, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, PSECURITY_DESCRIPTOR, SecurityIdentification,
    TOKEN_LINKED_TOKEN, TOKEN_QUERY, TokenImpersonation, TokenLinkedToken,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::core::{BOOL, PCWSTR};

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// The user's rights without elevation, in the form that `AccessCheck` needs.
struct Token(OwnedHandle);

// SAFETY: a token handle can be used from every thread, and it is only read after creation.
unsafe impl Send for Token {}
// SAFETY: as above.
unsafe impl Sync for Token {}

fn plain_token() -> Option<Token> {
    // SAFETY: returns a constant pseudo-handle that needs no cleanup.
    let me = unsafe { GetCurrentProcess() };
    let source = if let Some(sid) = crate::account::sid() {
        // As a service there is no twin, so a running program of the user lends its token.
        crate::process::plain_token_of(&sid)?
    } else if crate::process::is_elevated() {
        // The twin without administrator rights that Windows made at logon.
        let own = open_token(me)?;
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut len = 0u32;
        let size = size_of::<TOKEN_LINKED_TOKEN>() as u32;
        // SAFETY: `linked` is writable for `size` bytes. The returned handle is ours to close.
        unsafe { GetTokenInformation(own.0, TokenLinkedToken, Some((&raw mut linked).cast()), size, &mut len) }.ok()?;
        OwnedHandle(linked.LinkedToken)
    } else {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle is valid and `token` is a valid out pointer. The right to
        // duplicate is needed for the copy below, which stays inside this process.
        unsafe {
            windows::Win32::System::Threading::OpenProcessToken(
                me,
                TOKEN_QUERY | windows::Win32::Security::TOKEN_DUPLICATE,
                &mut token,
            )
        }
        .ok()?;
        OwnedHandle(token)
    };
    to_checkable(source)
}

fn to_checkable(source: OwnedHandle) -> Option<Token> {
    let mut copy = HANDLE::default();
    // SAFETY: `source` is open and `copy` is a valid out pointer. The level only allows asking
    // questions about the user, not acting as them.
    let made =
        unsafe { DuplicateTokenEx(source.0, TOKEN_QUERY, None, SecurityIdentification, TokenImpersonation, &mut copy) };
    match made {
        Ok(()) => Some(Token(OwnedHandle(copy))),
        // The twin already has the right form when Windows hands it out to a normal administrator.
        Err(_) => Some(Token(source)),
    }
}

/// The rights that the plain user has on a file or folder.
fn rights(token: &Token, path: &str) -> Option<u32> {
    let wpath = wide(path);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let parts = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: `wpath` ends with a NUL. On success Windows allocates `sd`, which is freed below.
    let r = unsafe {
        GetNamedSecurityInfoW(PCWSTR(wpath.as_ptr()), SE_FILE_OBJECT, parts, None, None, None, None, &mut sd)
    };
    if r != ERROR_SUCCESS {
        return None;
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ.0,
        GenericWrite: FILE_GENERIC_WRITE.0,
        GenericExecute: FILE_GENERIC_EXECUTE.0,
        GenericAll: FILE_ALL_ACCESS.0,
    };
    let mut privileges = PRIVILEGE_SET::default();
    let mut len = size_of::<PRIVILEGE_SET>() as u32;
    let (mut granted, mut status) = (0u32, BOOL::default());
    // SAFETY: `sd` is a valid descriptor, the token is an impersonation token, and all pointers
    // refer to locals of the right size. The descriptor is freed once, after its last use.
    let checked = unsafe {
        let ok = AccessCheck(
            sd,
            token.0.0,
            MAXIMUM_ALLOWED,
            &mapping,
            Some(&mut privileges),
            &mut len,
            &mut granted,
            &mut status,
        );
        LocalFree(Some(HLOCAL(sd.0)));
        ok
    };
    checked.ok()?;
    // Refused outright means no rights at all.
    Some(if status.as_bool() { granted } else { 0 })
}

/// `None` if the permissions can't be read.
pub fn replaceable(path: &str) -> Option<bool> {
    if crate::account::sid().is_none() {
        static TOKEN: OnceLock<Option<Token>> = OnceLock::new();
        return judge(TOKEN.get_or_init(plain_token).as_ref()?, path);
    }
    // The user of a service comes and goes, so the token is renewed now and then.
    static CURRENT: Mutex<Option<(Instant, Option<Token>)>> = Mutex::new(None);
    let mut current = CURRENT.lock().unwrap_or_else(PoisonError::into_inner);
    let old = current.as_ref().is_none_or(|(at, token)| {
        at.elapsed() > if token.is_some() { Duration::from_secs(3600) } else { Duration::from_secs(60) }
    });
    if old {
        *current = Some((Instant::now(), plain_token()));
    }
    judge(current.as_ref()?.1.as_ref()?, path)
}

fn judge(token: &Token, path: &str) -> Option<bool> {
    let file = rights(token, path)?;
    if file & (FILE_WRITE_DATA.0 | DELETE.0 | WRITE_DAC.0 | WRITE_OWNER.0) != 0 {
        return Some(true);
    }
    // Whoever may delete files in the folder can also put another one in their place.
    let folder = std::path::Path::new(path).parent()?.to_string_lossy();
    Some(rights(token, &folder)? & (FILE_DELETE_CHILD.0 | WRITE_DAC.0 | WRITE_OWNER.0) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_protected_files_from_own_ones() {
        let windows = crate::util::windows_dir().unwrap();
        if crate::process::is_elevated() && plain_token().is_none() {
            // With UAC switched off, as on build servers, nobody has a token without these rights.
            assert_eq!(replaceable(&format!(r"{windows}\System32\ntdll.dll")), None, "unknown, not a guess");
            return;
        }
        assert_eq!(replaceable(&format!(r"{windows}\System32\ntdll.dll")), Some(false));
        let own = std::env::temp_dir().join(format!("winsentinel-access-{}", std::process::id()));
        std::fs::write(&own, b"x").unwrap();
        let answer = replaceable(&own.to_string_lossy());
        std::fs::remove_file(&own).unwrap();
        assert_eq!(answer, Some(true));
        // The way a service does it gives the same answers.
        let sid = crate::process::own_sid().unwrap();
        let lent = to_checkable(crate::process::plain_token_of(&sid).unwrap()).unwrap();
        assert_eq!(judge(&lent, &format!(r"{windows}\System32\ntdll.dll")), Some(false));
        assert_eq!(judge(&lent, &windows), Some(false));
        assert!(judge(&lent, &std::env::temp_dir().to_string_lossy()).unwrap());
        assert_eq!(replaceable(r"C:\no such file"), None);
    }
}
