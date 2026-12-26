//! Checks that only administrators and Windows itself can change a folder.
//!
//! The service runs with the highest rights. If anyone else could change its program or its
//! history, they could take over the PC or hide what they did.

use crate::wide;
use anyhow::{Context as _, Result, bail};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::core::{PCWSTR, PWSTR};

/// Windows itself, administrators, and the Windows installer.
const TRUSTED: &[&str] = &["SY", "BA", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
/// Rights that change nothing: read, run, and look at attributes and permissions.
const HARMLESS: &[&str] = &["FR", "FX", "GR", "GX", "RC", "CC", "SW", "WP", "LO"];
/// The same as bits: everything except these can change something.
const HARMLESS_BITS: u32 = 0x0012_00A9 | 0x8000_0000 | 0x2000_0000;
const LINK: u32 = 0x400;

/// Fails unless the file or folder is a real one, not a link, and only administrators and Windows
/// can change it.
pub fn check(path: &Path) -> Result<()> {
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("cannot look at {shown}"))?;
    if meta.file_attributes() & LINK != 0 {
        bail!("{shown} is a link to another place");
    }
    let rights = describe(path).with_context(|| format!("cannot read the access rights of {shown}"))?;
    match problem(&rights) {
        None => Ok(()),
        Some(p) => bail!("{shown} is not safe to use: {p}"),
    }
}

/// Owner and access rights in the text form of Windows (SDDL).
fn describe(path: &Path) -> Result<String> {
    let name = wide(&path.to_string_lossy());
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut text = PWSTR::null();
    // SAFETY: `name` ends with a NUL. Windows allocates the descriptor and the text; the text is
    // copied, and both are freed once.
    unsafe {
        let r = GetNamedSecurityInfoW(PCWSTR(name.as_ptr()), SE_FILE_OBJECT, what, None, None, None, None, &mut sd);
        if r != ERROR_SUCCESS {
            return Err(windows::core::Error::from(r).into());
        }
        let made = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, what, &mut text, None);
        LocalFree(Some(HLOCAL(sd.0)));
        made?;
        let s = text.to_string();
        LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(s?)
    }
}

/// What is wrong with these access rights. Anything unknown counts as wrong.
fn problem(sddl: &str) -> Option<String> {
    let Some((owner, list)) = sddl.split_once("D:") else { return Some("everyone has full access".into()) };
    let owner = owner.strip_prefix("O:").unwrap_or("");
    if !TRUSTED.contains(&owner) {
        return Some(format!("it belongs to the account {owner}"));
    }
    if list.contains("NO_ACCESS_CONTROL") {
        return Some("everyone has full access".into());
    }
    for entry in list.split('(').skip(1) {
        let parts: Vec<&str> = entry.trim_end_matches(')').split(';').collect();
        let [kind, flags, rights, _, _, who] = parts[..] else { return Some("its rights have an unknown form".into()) };
        // "Creator owner" only says that whoever may create a file here owns it.
        let creator = who == "CO" && flags.contains("IO");
        match kind {
            "D" => {}
            "A" if TRUSTED.contains(&who) || creator || is_harmless(rights) => {}
            "A" => return Some(format!("the account {who} can change it")),
            _ => return Some("its rights have an unknown form".into()),
        }
    }
    None
}

fn is_harmless(rights: &str) -> bool {
    if let Some(hex) = rights.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).is_ok_and(|r| r & !HARMLESS_BITS == 0);
    }
    let (pairs, rest) = rights.as_bytes().as_chunks::<2>();
    rest.is_empty() && pairs.iter().all(|p| HARMLESS.iter().any(|h| h.as_bytes() == p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_rights_are_found() {
        let of = |list: &str| problem(&format!("O:BAD:{list}"));
        assert_eq!(of("P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001)"), None);
        assert_eq!(of("AI(A;OICIIOID;GA;;;CO)(A;ID;FRFX;;;BU)(A;OICIIOID;GXGR;;;AC)(D;;FA;;;WD)"), None);
        for weak in [
            "(A;;FA;;;WD)",
            "(A;;0x1201bf;;;BU)",
            "(A;;0x1200ab;;;BU)",
            "(A;;FRFW;;;AU)",
            "(A;;GA;;;CO)",
            "(A;;SD;;;IU)",
            "(A;;WD;;;IU)",
            "(A;;DC;;;BU)",
            "(A;;F;;;BU)",
            "(XA;;FR;;;BU;(x))",
            "(A;;FR)",
            "NO_ACCESS_CONTROL",
        ] {
            assert!(of(weak).is_some(), "{weak}");
        }
        assert!(problem("O:S-1-5-21-1-2-3-1001D:(A;;FA;;;SY)").is_some(), "an owner can change the rights");
        assert!(problem("O:BA").is_some() && problem("").is_some());
    }

    #[test]
    fn real_folders() {
        let root = std::env::var("SystemRoot").unwrap();
        check(Path::new(&std::env::var("ProgramFiles").unwrap())).unwrap();
        check(&Path::new(&root).join("System32")).unwrap();
        let own = std::env::temp_dir().join(format!("winsentinel-check-{}", std::process::id()));
        std::fs::create_dir(&own).unwrap();
        let answer = check(&own);
        std::fs::remove_dir(&own).unwrap();
        assert!(answer.is_err());
        assert!(check(&own).is_err(), "a missing folder is not safe either");
        // A link that every Windows has.
        let link = format!(r"{}\Documents and Settings", std::env::var("SystemDrive").unwrap());
        assert!(check(Path::new(&link)).unwrap_err().to_string().contains("link"));
    }
}
