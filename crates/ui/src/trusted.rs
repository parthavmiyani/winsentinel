//! The list of trusted programs: `allowlist.json`.

use crate::grid::Trust;
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;
use winsentinel_core::allow::AllowList;

const MAX_BYTES: u64 = 1024 * 1024;

/// One trusted program. The format is that of `winsentinel_core::allow`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl From<Trust> for Entry {
    /// The signer is enough and survives updates. Without one, the exact file counts.
    fn from(t: Trust) -> Self {
        let sha256 = if t.signer.is_some() { None } else { t.sha256 };
        Self { path: t.path, signer: t.signer, sha256, note: None }
    }
}

/// An empty field means "not given".
fn tidy(e: &Entry) -> Entry {
    let some = |v: &Option<String>| v.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned);
    Entry { path: e.path.trim().to_owned(), signer: some(&e.signer), sha256: some(&e.sha256), note: some(&e.note) }
}

/// Fails if WinSentinel would refuse this entry.
pub fn valid(e: &Entry) -> Result<Entry> {
    let e = tidy(e);
    let text = serde_json::to_string(&[&e])?;
    match AllowList::parse(&text) {
        Ok(_) => Ok(e),
        Err(why) => {
            let why = why.to_string();
            bail!("{}", why.strip_prefix("allowlist entry 0: ").unwrap_or(&why))
        }
    }
}

/// Reads the list. A missing file is an empty list.
pub fn read(file: &Path) -> Result<Vec<Entry>> {
    let len = match std::fs::metadata(file) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", file.display())),
    };
    if len > MAX_BYTES {
        bail!("{} is too large for a list of trusted programs", file.display());
    }
    let bytes = crate::model::read_capped(file, 4 << 20)?;
    let text = String::from_utf8(bytes).context("the list is not plain text")?;
    let text = text.trim_start_matches('\u{FEFF}');
    AllowList::parse(text)?;
    Ok(serde_json::from_str(text)?)
}

/// Writes a new file first and then swaps it in, so a crash can't leave half a list.
pub fn write(file: &Path, list: &[Entry]) -> Result<()> {
    let text = serde_json::to_string_pretty(list)?;
    AllowList::parse(&text)?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let new = file.with_extension("json.new");
    std::fs::write(&new, text).with_context(|| format!("cannot write {}", new.display()))?;
    std::fs::rename(&new, file).with_context(|| format!("cannot replace {}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, signer: &str) -> Entry {
        Entry { path: path.into(), signer: Some(signer.into()), ..Entry::default() }
    }

    #[test]
    fn a_list_is_written_and_read_back() {
        let dir = std::env::temp_dir().join(format!("winsentinel-trusted-{}", std::process::id()));
        let file = dir.join("allowlist.json");
        assert!(read(&file).unwrap().is_empty(), "no file is an empty list");
        let list = vec![entry(r"C:\Tools\Node\", "OpenJS Foundation"), entry(r"C:\Apps\x\y.exe", "Maker")];
        write(&file, &list).unwrap();
        assert_eq!(read(&file).unwrap(), list);
        // A list that WinSentinel would refuse must not replace a good one.
        assert!(write(&file, &[entry("node.exe", "OpenJS Foundation")]).is_err());
        assert_eq!(read(&file).unwrap(), list);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_path_alone_is_refused() {
        assert!(valid(&entry(r"C:\Tools\Node\", "  ")).is_err());
        assert!(valid(&entry("C:\\", "Maker")).is_err());
        assert_eq!(valid(&entry(" C:\\Tools\\Node\\ ", "Maker")).unwrap().path, r"C:\Tools\Node\");
    }

    #[test]
    fn a_signer_is_preferred_to_a_hash() {
        let t = Trust { path: "p".into(), signer: Some("Maker".into()), sha256: Some("ab".into()) };
        assert_eq!(Entry::from(t.clone()).sha256, None);
        assert_eq!(Entry::from(Trust { signer: None, ..t }).sha256.as_deref(), Some("ab"));
    }
}
