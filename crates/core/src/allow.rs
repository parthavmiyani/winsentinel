//! Allowlist. Every entry needs a path plus a signer or a hash; a name alone cannot be expressed.

use crate::paths;
use crate::raw::{FileFacts, SigState};
use serde::Deserialize;

/// Why a list of trusted programs was refused.
#[derive(Debug, thiserror::Error)]
pub enum AllowError {
    #[error("allowlist is not valid: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("allowlist entry {0}: {1}")]
    Entry(usize, &'static str),
}

/// One trusted program or folder, as written in the JSON file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// Folder (ending in `\`) or full file path.
    path: String,
    signer: Option<String>,
    sha256: Option<String>,
    /// For the person who maintains the file.
    #[serde(rename = "note")]
    _note: Option<String>,
}

/// The programs you trust. It is read from `allowlist.json`; the README shows the format.
#[derive(Debug, Default)]
pub struct AllowList(Vec<Entry>);

impl AllowList {
    /// Reads the list and refuses it as a whole if one entry is too broad or incomplete. A list
    /// that is only half in force would be a surprise.
    pub fn parse(json: &str) -> Result<Self, AllowError> {
        let mut entries: Vec<Entry> = serde_json::from_str(json)?;
        for (i, e) in entries.iter_mut().enumerate() {
            let is_dir = e.path.ends_with(['\\', '/']);
            let path = paths::normalize(&e.path);
            let depth = path.split('\\').filter(|p| !p.is_empty()).count();
            if path.as_bytes().get(1) != Some(&b':') || depth < 3 {
                return Err(AllowError::Entry(i, "path must be absolute and at least two levels deep"));
            }
            if e.signer.is_none() && e.sha256.is_none() {
                return Err(AllowError::Entry(i, "needs a signer or a sha256; a path alone is not enough"));
            }
            if e.sha256.as_ref().is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
                return Err(AllowError::Entry(i, "sha256 must be 64 hex characters"));
            }
            e.path = if is_dir { path + "\\" } else { path };
        }
        Ok(Self(entries))
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `path` must be normalized.
    pub fn matches(&self, path: &str, file: &FileFacts) -> bool {
        self.0.iter().any(|e| {
            let path_ok = if e.path.ends_with('\\') { path.starts_with(&e.path) } else { path == e.path };
            let signer_ok =
                e.signer.as_ref().is_none_or(|s| file.sig == SigState::Valid && file.signer.as_ref() == Some(s));
            let hash_ok =
                e.sha256.as_ref().is_none_or(|h| file.sha256.as_ref().is_some_and(|f| f.eq_ignore_ascii_case(h)));
            path_ok && signer_ok && hash_ok
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_weak_entries() {
        for bad in [
            r#"[{"path":"node.exe","signer":"X"}]"#,
            r#"[{"path":"C:\\dev\\app\\"}]"#,
            r#"[{"path":"C:\\","signer":"X"}]"#,
            r#"[{"name":"node.exe"}]"#,
            r#"[{"path":"C:\\dev\\app\\","sha256":"abc"}]"#,
        ] {
            assert!(AllowList::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn needs_a_valid_signature_not_just_a_name() -> Result<(), AllowError> {
        let list = AllowList::parse(r#"[{"path":"C:\\dev\\app\\","signer":"Acme"}]"#)?;
        let mut f = FileFacts { signer: Some("Acme".into()), sig: SigState::Valid, ..Default::default() };
        assert!(list.matches(r"c:\dev\app\a.exe", &f));
        assert!(!list.matches(r"c:\dev\app2\a.exe", &f));
        f.sig = SigState::Untrusted;
        assert!(!list.matches(r"c:\dev\app\a.exe", &f));
        Ok(())
    }
}
