//! Facts about a program file: SHA-256, Authenticode signature and original file name.
//!
//! No network: revocation is off and only cached certificates are used.

use crate::util::{from_wide, wide};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_POLICY_FLAGS, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW, CertVerifyCertificateChainPolicy,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::core::PCWSTR;
use winsentinel_core::raw::{FileFacts, SigState};

/// Larger files are not hashed, to keep the scan short.
const MAX_HASH_BYTES: u64 = 1024 * 1024 * 1024;
const WORKERS: usize = 4;

/// Policy flag: also accept Microsoft's application root (used for Store and driver signing).
const CHECK_APPLICATION_ROOT: u32 = 0x0002_0000;

/// Result of examining a list of files.
pub struct Examined {
    pub facts: HashMap<String, Arc<FileFacts>>,
    pub unreadable: usize,
    pub too_large: usize,
}

/// Remembers results, so a file is read again only when it changed.
#[derive(Default)]
pub struct Cache {
    known: HashMap<String, (Stamp, Option<Arc<FileFacts>>)>,
}

/// Size and last change. A program can fake both, so the cache is also emptied once a day.
type Stamp = Option<(u64, std::time::SystemTime)>;

/// The stamp of a file, or `None` if it can't be read.
fn stamp(path: &str) -> Stamp {
    let m = std::fs::metadata(path).ok()?;
    Some((m.len(), m.modified().ok()?))
}

impl Cache {
    /// Examines the files that are new or changed since the last call.
    pub fn refresh<'a>(&mut self, paths: impl IntoIterator<Item = &'a str>) {
        let mut todo: Vec<(String, Stamp)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for p in paths.into_iter().filter(|p| seen.insert(*p)) {
            let now = stamp(p);
            if self.known.get(p).is_none_or(|(old, _)| *old != now) {
                todo.push((p.to_owned(), now));
            }
        }
        if todo.is_empty() {
            return;
        }
        let list: Vec<String> = todo.iter().map(|(p, _)| p.clone()).collect();
        let mut done = examine_all(&list);
        for (path, stamp) in todo {
            let facts = done.facts.remove(&path);
            self.known.insert(path, (stamp, facts));
        }
    }

    /// What is known about a file, if it could be read.
    pub fn get(&self, path: &str) -> Option<Arc<FileFacts>> {
        self.known.get(path)?.1.clone()
    }

    /// Forgets everything, so that all files are checked again.
    pub fn clear(&mut self) {
        self.known.clear();
    }

    /// Forgets files that are no longer in use, so the cache can't grow forever.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.known.retain(|p, _| keep(p));
    }

    /// Number of files in the cache.
    pub fn len(&self) -> usize {
        self.known.len()
    }

    /// Number of files that could not be read.
    pub fn unreadable(&self) -> usize {
        self.known.values().filter(|(_, f)| f.is_none()).count()
    }
}

enum Outcome {
    Done(FileFacts),
    TooLarge(FileFacts),
    Unreadable,
}

/// Examines each distinct file once, on a few threads.
pub fn examine_all(paths: &[String]) -> Examined {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Outcome)>> = Mutex::new(Vec::with_capacity(paths.len()));
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| {
                while let Some((i, path)) = {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    paths.get(i).map(|p| (i, p))
                } {
                    let r = examine(path);
                    results.lock().unwrap_or_else(PoisonError::into_inner).push((i, r));
                }
            });
        }
    });
    let mut out = Examined { facts: HashMap::new(), unreadable: 0, too_large: 0 };
    for (i, r) in results.into_inner().unwrap_or_else(PoisonError::into_inner) {
        let facts = match r {
            Outcome::Done(f) => f,
            Outcome::TooLarge(f) => {
                out.too_large += 1;
                f
            }
            Outcome::Unreadable => {
                out.unreadable += 1;
                continue;
            }
        };
        if let Some(p) = paths.get(i) {
            out.facts.insert(p.clone(), Arc::new(facts));
        }
    }
    out
}

fn examine(path: &str) -> Outcome {
    // The file stays open for all checks, so they all see the same file even if it is replaced.
    let Ok(mut file) = File::open(path) else { return Outcome::Unreadable };
    let mut facts = signature(path, &file);
    facts.original_filename = original_filename(path);
    facts.beside_winring0 = std::path::Path::new(path)
        .parent()
        .is_some_and(|d| d.join("WinRing0x64.sys").exists() || d.join("WinRing0.sys").exists());
    facts.replaceable = crate::access::replaceable(path);
    if file.metadata().is_ok_and(|m| m.len() > MAX_HASH_BYTES) {
        return Outcome::TooLarge(facts);
    }
    facts.sha256 = hash(&mut file);
    Outcome::Done(facts)
}

fn hash(file: &mut File) -> Option<String> {
    use std::io::Seek;
    // Signature checks move the shared file position.
    file.rewind().ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf).ok()? {
            0 => break,
            n => h.update(buf.get(..n)?),
        }
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn signature(path: &str, file: &File) -> FileFacts {
    let wpath = wide(path);
    let handle = HANDLE(file.as_raw_handle());
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wpath.as_ptr()),
        hFile: handle,
        ..Default::default()
    };
    let mut data = trust_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 { pFile: &mut info };
    // `info`, `wpath` and `file` outlive this call, which is what `verify` requires.
    let embedded = verify(&mut data);
    match embedded.sig {
        SigState::Unsigned => catalog_signature(&wpath, handle).unwrap_or(embedded),
        _ => embedded,
    }
}

fn trust_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    }
}

/// Runs the check described by `data`. The caller keeps everything that `data` points to alive.
fn verify(data: &mut WINTRUST_DATA) -> FileFacts {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let window = HWND(std::ptr::null_mut());
    // SAFETY: `data` is fully initialised, its pointers are valid for this call, and UI is off.
    let status = unsafe { WinVerifyTrust(window, &mut action, (&raw mut *data).cast()) };
    let mut facts = FileFacts { sig: state_from(status as u32), ..Default::default() };
    if matches!(facts.sig, SigState::Valid | SigState::Untrusted | SigState::HashMismatch) {
        (facts.signer, facts.microsoft_root) = signer(data.hWVTStateData);
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: same structure as above; this frees the state that VERIFY allocated.
    unsafe { WinVerifyTrust(window, &mut action, (&raw mut *data).cast()) };
    facts
}

fn state_from(status: u32) -> SigState {
    match status {
        0 => SigState::Valid,
        // NOSIGNATURE, SUBJECT_FORM_UNKNOWN, PROVIDER_UNKNOWN: nothing that could be a signature.
        0x800B_0100 | 0x800B_0003 | 0x800B_0001 => SigState::Unsigned,
        // BAD_DIGEST
        0x8009_6010 => SigState::HashMismatch,
        // CERT_E_* and TRUST_E_*: a signature exists but is not accepted.
        0x800B_0000..=0x800B_FFFF | 0x8009_6000..=0x8009_6FFF => SigState::Untrusted,
        _ => SigState::NotChecked,
    }
}

/// Name of the signer, and whether its chain ends in a genuine Microsoft root key.
fn signer(state: HANDLE) -> (Option<String>, bool) {
    if state.is_invalid() {
        return (None, false);
    }
    // SAFETY: `state` comes from a successful VERIFY and is not closed yet, so the provider data
    // it leads to is alive. Every pointer is checked for null before use.
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return (None, false);
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if sgnr.is_null() {
            return (None, false);
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        let mut name = [0u16; 256];
        let named = !cert.is_null()
            && !(*cert).pCert.is_null()
            && CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name)) > 1;
        let chain = (*sgnr).pChainContext;
        let microsoft = !chain.is_null()
            && [0, CHECK_APPLICATION_ROOT].into_iter().any(|flags| {
                let para = CERT_CHAIN_POLICY_PARA {
                    cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
                    dwFlags: CERT_CHAIN_POLICY_FLAGS(flags),
                    ..Default::default()
                };
                let mut result = CERT_CHAIN_POLICY_STATUS {
                    cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
                    ..Default::default()
                };
                CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, chain, &para, &mut result).as_bool()
                    && result.dwError == 0
            });
        (named.then(|| from_wide(&name)), microsoft)
    }
}

/// Most Windows files carry no signature themselves; their hash is listed in a signed catalog.
fn catalog_signature(wpath: &[u16], file: HANDLE) -> Option<FileFacts> {
    ["SHA256", "SHA1"].into_iter().find_map(|alg| catalog_with(wpath, file, alg))
}

fn catalog_with(wpath: &[u16], file: HANDLE, algorithm: &str) -> Option<FileFacts> {
    struct Admin(isize);
    impl Drop for Admin {
        fn drop(&mut self) {
            // SAFETY: the context was acquired below and is released once.
            let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
        }
    }
    let alg = wide(algorithm);
    let mut raw = 0isize;
    // SAFETY: `raw` is a valid out pointer and `alg` is NUL-terminated.
    unsafe { CryptCATAdminAcquireContext2(&mut raw, None, PCWSTR(alg.as_ptr()), None, None) }.ok()?;
    let admin = Admin(raw);

    let mut hash = [0u8; 64];
    let mut len = hash.len() as u32;
    // SAFETY: `file` is open and `hash` is writable for `len` bytes.
    unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, Some(hash.as_mut_ptr()), None) }.ok()?;
    let hash = hash.get_mut(..len as usize)?;

    // SAFETY: the context is valid and `hash` is a valid slice.
    let cat = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None) };
    if cat == 0 {
        return None;
    }
    let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
    // SAFETY: `cat` is a valid catalog context and `info` has its size set.
    let found = unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) };
    let facts = found.ok().map(|()| {
        let tag = wide(&hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
        let mut wci = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
            pcwszMemberTag: PCWSTR(tag.as_ptr()),
            pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
            hMemberFile: file,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            hCatAdmin: admin.0,
            ..Default::default()
        };
        let mut data = trust_data();
        data.dwUnionChoice = WTD_CHOICE_CATALOG;
        data.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut wci };
        // `wci`, `info`, `tag`, `hash` and `wpath` all outlive this call.
        verify(&mut data)
    });
    // SAFETY: `cat` came from the enumeration above and is released once.
    let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin.0, cat, 0) };
    facts
}

/// `OriginalFilename` from the version resource. Attackers rename files but rarely edit this.
fn original_filename(path: &str) -> Option<String> {
    let wpath = wide(path);
    let name = PCWSTR(wpath.as_ptr());
    // SAFETY: `name` is NUL-terminated.
    let len = unsafe { GetFileVersionInfoSizeW(name, None) };
    if len == 0 || len > 4 * 1024 * 1024 {
        return None;
    }
    let mut block = vec![0u32; (len as usize).div_ceil(4)];
    // SAFETY: `block` is writable for at least `len` bytes.
    unsafe { GetFileVersionInfoW(name, None, len, block.as_mut_ptr().cast()) }.ok()?;

    let lang = query(&block, r"\VarFileInfo\Translation").and_then(|v| Some((*v.first()?, *v.get(1)?)));
    // Fall back to US English, Unicode, when the table is missing.
    [lang, Some((0x0409, 0x04B0))].into_iter().flatten().find_map(|(l, c)| {
        let v = query(&block, &format!(r"\StringFileInfo\{l:04x}{c:04x}\OriginalFilename"))?;
        Some(from_wide(v)).filter(|s| !s.trim().is_empty())
    })
}

/// Returns a value from a version block as 16-bit units.
fn query<'a>(block: &'a [u32], key: &str) -> Option<&'a [u16]> {
    let wkey = wide(key);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: `block` was filled by GetFileVersionInfoW and `wkey` is NUL-terminated.
    let ok = unsafe { VerQueryValueW(block.as_ptr().cast(), PCWSTR(wkey.as_ptr()), &mut ptr, &mut len) };
    if !ok.as_bool() || ptr.is_null() || len == 0 {
        return None;
    }
    // The file is untrusted, so check that the result really lies inside the block. `len` counts
    // characters for strings and bytes for the translation table.
    let units = if key.ends_with("Translation") { len as usize / 2 } else { len as usize };
    let start = (ptr as usize).checked_sub(block.as_ptr() as usize)?;
    if !start.is_multiple_of(2) || start.checked_add(units.checked_mul(2)?)? > size_of_val(block) {
        return None;
    }
    // SAFETY: the range was just checked to lie inside `block` and to be aligned for u16.
    Some(unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), units) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys(name: &str) -> String {
        format!(r"{}\System32\{name}", crate::util::windows_dir().unwrap())
    }

    fn done(path: &str) -> FileFacts {
        match examine(path) {
            Outcome::Done(f) => f,
            _ => panic!("could not read {path}"),
        }
    }

    #[test]
    fn windows_files_are_microsoft_signed() {
        // cmd.exe is catalog-signed.
        let f = done(&sys("cmd.exe"));
        assert_eq!(f.sig, SigState::Valid);
        assert_eq!(f.signer.as_deref(), Some("Microsoft Windows"));
        assert!(f.microsoft_root);
        assert!(f.original_filename.unwrap().to_lowercase().starts_with("cmd.exe"));
        assert_eq!(f.sha256.unwrap().len(), 64);
    }

    #[test]
    fn unsigned_and_changed_files() {
        // This test program is unsigned.
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let f = done(&me);
        assert_eq!((f.sig, f.microsoft_root), (SigState::Unsigned, false));

        // A changed copy of a catalog-signed file no longer matches any catalog.
        let dir = std::env::temp_dir().join(format!("winsentinel-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("changed.bin");
        let mut bytes = std::fs::read(sys("cmd.exe")).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        std::fs::write(&copy, bytes).unwrap();
        let sig = done(&copy.to_string_lossy()).sig;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_ne!(sig, SigState::Valid);
    }

    #[test]
    fn cache_notices_a_changed_file() {
        let dir = std::env::temp_dir().join(format!("winsentinel-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.bin");
        let path = file.to_string_lossy().into_owned();
        let mut c = Cache::default();
        let hash = |c: &Cache| c.get(&path).and_then(|f| f.sha256.clone());
        std::fs::write(&file, b"one").unwrap();
        c.refresh([path.as_str(), path.as_str()]);
        let first = hash(&c);
        std::fs::write(&file, b"three").unwrap();
        c.refresh([path.as_str()]);
        let second = hash(&c);
        std::fs::remove_dir_all(&dir).unwrap();
        c.refresh([path.as_str()]);
        assert!(first.is_some() && second.is_some() && first != second);
        assert_eq!((hash(&c), c.len(), c.unreadable()), (None, 1, 1));
        c.retain(|_| false);
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn missing_file_is_unreadable() {
        assert!(matches!(examine(r"C:\no-such-folder-here\x.exe"), Outcome::Unreadable));
    }

    #[test]
    fn hash_is_correct() {
        let dir = std::env::temp_dir().join(format!("winsentinel-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), b"abc").unwrap();
        let h = hash(&mut File::open(dir.join("a")).unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
