//! Reads the registry. Keys are only ever opened for reading.

use crate::util::{from_wide, wide};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
};
use windows::core::{PCWSTR, PWSTR};

const MAX_VALUE_BYTES: usize = 64 * 1024;

/// An open key, for reading only.
pub(crate) struct Key(HKEY);

impl Key {
    pub fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: only built from keys that we opened; closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// Result of opening a key. "Missing" is normal; "denied" must be reported.
pub(crate) enum Open {
    Key(Key),
    Missing,
    Denied,
}

/// One value of a key, as raw bytes.
pub(crate) struct RegValue {
    pub name: String,
    kind: u32,
    pub data: Vec<u8>,
}

impl RegValue {
    /// The text of the value, if it is one.
    pub fn text(&self) -> Option<String> {
        (self.kind == REG_SZ.0 || self.kind == REG_EXPAND_SZ.0).then(|| {
            let units: Vec<u16> = self.data.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
            from_wide(&units)
        })
    }

    /// The texts of a list value.
    pub fn list(&self) -> Vec<String> {
        if self.kind != REG_MULTI_SZ.0 {
            return self.text().into_iter().filter(|t| !t.trim().is_empty()).collect();
        }
        let units: Vec<u16> = self.data.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        units
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .filter(|t| !t.trim().is_empty() && t.trim() != "\"\"")
            .collect()
    }

    /// The number in the value, if it is one.
    pub fn dword(&self) -> Option<u32> {
        (self.kind == REG_DWORD.0).then(|| self.data.first_chunk::<4>().map(|b| u32::from_le_bytes(*b))).flatten()
    }
}

/// The value with this name, without regard to case.
pub(crate) fn find<'a>(values: &'a [RegValue], name: &str) -> Option<&'a RegValue> {
    values.iter().find(|v| v.name.eq_ignore_ascii_case(name))
}

/// One value of a key; `None` if either is missing or can't be read.
pub(crate) fn value(root: HKEY, path: &str, name: &str) -> Option<RegValue> {
    match open(root, path) {
        Open::Key(k) => values(&k).into_iter().find(|v| v.name.eq_ignore_ascii_case(name)),
        _ => None,
    }
}

pub(crate) fn open(root: HKEY, path: &str) -> Open {
    // As a service, "the current user" would be Windows itself.
    let (root, path) = match crate::account::sid() {
        Some(sid) if root == HKEY_CURRENT_USER => (HKEY_USERS, format!(r"{sid}\{path}")),
        _ => (root, path.to_owned()),
    };
    let w = wide(&path);
    let mut key = HKEY::default();
    // SAFETY: `root` is a predefined or open key, `w` is NUL-terminated, `key` is a valid out pointer.
    // Access is read-only.
    let r = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), None, KEY_READ | KEY_WOW64_64KEY, &mut key) };
    match r {
        ERROR_SUCCESS => Open::Key(Key(key)),
        ERROR_FILE_NOT_FOUND => Open::Missing,
        _ => Open::Denied,
    }
}

/// All values of a key.
pub(crate) fn values(key: &Key) -> Vec<RegValue> {
    let mut out = Vec::new();
    let mut data = vec![0u8; MAX_VALUE_BYTES];
    for index in 0.. {
        let mut name = [0u16; 16_384];
        let mut name_len = name.len() as u32;
        let mut len = data.len() as u32;
        let mut kind = 0u32;
        // SAFETY: the key is open and every buffer is valid for the length passed with it.
        let r = unsafe {
            RegEnumValueW(
                key.0,
                index,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut len),
            )
        };
        match r {
            ERROR_SUCCESS => {}
            ERROR_NO_MORE_ITEMS => break,
            _ if index > 10_000 => break,
            _ => continue, // One oversized value must not hide the rest.
        }
        out.push(RegValue {
            name: from_wide(&name),
            kind,
            data: data.get(..len as usize).unwrap_or_default().to_vec(),
        });
    }
    out
}

/// The names of all keys below this one.
pub(crate) fn subkeys(key: &Key) -> Vec<String> {
    let mut out = Vec::new();
    for index in 0.. {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: the key is open and `name` is valid for `len` characters.
        let r =
            unsafe { RegEnumKeyExW(key.0, index, Some(PWSTR(name.as_mut_ptr())), &mut len, None, None, None, None) };
        if r != ERROR_SUCCESS {
            break;
        }
        out.push(from_wide(&name));
    }
    out
}
