//! Append-only log files, one per day, where each entry carries the hash of the one before it.
//!
//! A line is `{"hash":"<64 hex>","entry":{...}}`. The hash covers the exact bytes of the entry, so
//! checking needs no JSON re-formatting. This makes edits visible. It can't stop someone who
//! rewrites every later entry too, which is why reports print the latest hash to keep elsewhere.

use crate::StorageError;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use winsentinel_core::history::LogCheck;

/// Stands in for the hash of the entry before the first one.
pub const START: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const PREFIX: &str = "{\"hash\":\"";
const MIDDLE: &str = "\",\"entry\":";
/// Far above a real day. A larger file is reported instead of being read into memory.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Number and hash of the newest entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub hash: String,
}

impl Default for Head {
    fn default() -> Self {
        Self { seq: 0, hash: START.to_owned() }
    }
}

#[derive(Serialize)]
struct Entry<'a, T: Serialize> {
    seq: u64,
    time_utc: &'a str,
    kind: &'a str,
    prev: &'a str,
    data: &'a T,
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Appends one entry to the file of its day and returns the new head.
pub fn append<T: Serialize>(
    dir: &Path,
    head: &Head,
    time_utc: &str,
    kind: &str,
    data: &T,
) -> Result<Head, StorageError> {
    let seq = head.seq + 1;
    let body = serde_json::to_string(&Entry { seq, time_utc, kind, prev: &head.hash, data })?;
    let hash = digest(body.as_bytes());
    let day = time_utc.get(..10).unwrap_or("unknown");
    let path = dir.join(format!("{day}.jsonl"));
    let mut file = OpenOptions::new().read(true).append(true).create(true).open(&path)?;
    let mut line = String::with_capacity(body.len() + 100);
    // A crash can leave half a line behind. Start on a fresh line so it can't swallow this entry.
    if file.metadata()?.len() > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        if last != *b"\n" {
            line.push('\n');
        }
    }
    line.push_str(PREFIX);
    line.push_str(&hash);
    line.push_str(MIDDLE);
    line.push_str(&body);
    line.push_str("}\n");
    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(Head { seq, hash })
}

struct Parsed {
    seq: u64,
    prev: String,
    hash: String,
    intact: bool,
    /// For `prune` entries: the last entry that was deleted.
    pruned: Option<Head>,
}

fn parse(line: &str) -> Option<Parsed> {
    let rest = line.strip_prefix(PREFIX)?;
    let hash = rest.get(..64)?;
    let body = rest.get(64..)?.strip_prefix(MIDDLE)?.strip_suffix('}')?;
    let v: Value = serde_json::from_str(body).ok()?;
    let pruned = (v.get("kind")?.as_str()? == "prune")
        .then(|| v.get("data"))
        .flatten()
        .and_then(|d| Some(Head { seq: d.get("last_seq")?.as_u64()?, hash: d.get("last_hash")?.as_str()?.to_owned() }));
    Some(Parsed {
        seq: v.get("seq")?.as_u64()?,
        prev: v.get("prev")?.as_str()?.to_owned(),
        intact: digest(body.as_bytes()) == hash,
        hash: hash.to_owned(),
        pruned,
    })
}

/// Log files, oldest day first. Other files in the folder are ignored.
pub fn files(dir: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let path = e?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if let Some(day) = name.strip_suffix(".jsonl")
            && day.len() == 10
            && day.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() })
        {
            out.push((day.to_owned(), path));
        }
    }
    out.sort();
    Ok(out)
}

/// Reads all entries, in order of their number, and counts lines that are not entries.
fn load(dir: &Path, problems: &mut Vec<String>) -> std::io::Result<(Vec<Parsed>, u64)> {
    let mut entries = Vec::new();
    let mut stray = 0;
    for (day, path) in files(dir)? {
        let mut file = File::open(&path)?;
        if file.metadata()?.len() > MAX_FILE_BYTES {
            problems.push(format!("the file for {day} is far too large to be genuine"));
            continue;
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        // Damaged bytes must not stop the check of the other lines.
        for line in String::from_utf8_lossy(&bytes).lines().filter(|l| !l.is_empty()) {
            match parse(line) {
                Some(p) => entries.push(p),
                None => stray += 1,
            }
        }
    }
    entries.sort_by_key(|e| e.seq);
    Ok((entries, stray))
}

/// The data of the newest intact entry of this kind.
pub fn newest(dir: &Path, kind: &str) -> std::io::Result<Option<Value>> {
    // The last two days are enough: whatever is older is not "the last check".
    for (_, path) in files(dir)?.into_iter().rev().take(2) {
        if std::fs::metadata(&path)?.len() > MAX_FILE_BYTES {
            continue;
        }
        let text = String::from_utf8_lossy(&std::fs::read(&path)?).into_owned();
        let found = text.lines().rev().filter(|l| parse(l).is_some_and(|p| p.intact)).find_map(|line| {
            let mut v: Value = serde_json::from_str(line).ok()?;
            let entry = v.get_mut("entry")?;
            (entry.get("kind")?.as_str()? == kind).then(|| entry.get_mut("data").map(Value::take))?
        });
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// The last deleted entry, for the record that a prune writes.
pub fn last_entry(path: &Path) -> std::io::Result<Option<Head>> {
    let text = String::from_utf8_lossy(&std::fs::read(path)?).into_owned();
    Ok(text.lines().filter_map(parse).max_by_key(|p| p.seq).map(|p| Head { seq: p.seq, hash: p.hash }))
}

/// Checks the whole chain. `expected` is the head recorded in the database.
pub fn verify(dir: &Path, expected: &Head) -> Result<(LogCheck, Head), StorageError> {
    let mut problems = Vec::new();
    let (entries, stray) = load(dir, &mut problems)?;
    let mut before = Head::default();
    let anchors: Vec<Head> = entries.iter().filter(|e| e.intact).filter_map(|e| e.pruned.clone()).collect();
    for (i, e) in entries.iter().enumerate() {
        let start = Head { seq: e.seq.saturating_sub(1), hash: e.prev.clone() };
        // Old files that were pruned on schedule are vouched for by a later entry.
        let linked = start == before || (i == 0 && anchors.contains(&start));
        if !e.intact {
            problems.push(format!("entry {} was changed", e.seq));
        } else if !linked && e.seq > before.seq + 1 {
            problems.push(format!("entries {} to {} are missing", before.seq + 1, e.seq - 1));
        } else if !linked {
            problems.push(format!("entry {} does not follow the one before it", e.seq));
        }
        before = Head { seq: e.seq, hash: e.hash.clone() };
    }
    // The database is updated after the file, so the file may be ahead after a crash, never behind.
    if before.seq < expected.seq {
        problems.push(format!("entries {} to {} are missing at the end", before.seq + 1, expected.seq));
    } else if let Some(same) = entries.iter().find(|e| e.seq == expected.seq)
        && same.hash != expected.hash
    {
        problems.push(format!("entry {} is not the one that was written", expected.seq));
    }
    let head = if before.seq < expected.seq { expected.clone() } else { before.clone() };
    let check = LogCheck {
        entries: entries.len() as u64,
        last_hash: if entries.is_empty() { String::new() } else { before.hash },
        problems,
        stray_lines: stray,
    };
    Ok((check, head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Temp;

    fn write(dir: &Path, n: u64) -> Head {
        (1..=n).fold(Head::default(), |h, i| {
            let time = format!("2026-01-{:02}T00:00:00Z", 1 + i / 3);
            append(dir, &h, &time, "hour", &serde_json::json!({ "n": i, "text": "a\"b}" })).unwrap()
        })
    }

    fn problems(dir: &Path, h: &Head) -> Vec<String> {
        verify(dir, h).unwrap().0.problems
    }

    fn edit(dir: &Path, day: &str, f: impl Fn(String) -> String) {
        let p = dir.join(format!("{day}.jsonl"));
        std::fs::write(&p, f(std::fs::read_to_string(&p).unwrap())).unwrap();
    }

    #[test]
    fn intact_log_passes() {
        let t = Temp::new("chain-ok");
        assert_eq!(verify(&t.0, &Head::default()).unwrap(), (LogCheck::default(), Head::default()));
        let h = write(&t.0, 8);
        let (check, head) = verify(&t.0, &h).unwrap();
        assert_eq!((check.entries, check.problems.len(), check.last_hash.as_str()), (8, 0, h.hash.as_str()));
        assert_eq!(head, h);
        // A crash between writing the file and the database leaves the file one entry ahead.
        let old = h;
        let new = append(&t.0, &old, "2026-01-04T00:00:00Z", "x", &1).unwrap();
        assert_eq!(
            verify(&t.0, &old).unwrap(),
            (LogCheck { entries: 9, last_hash: new.hash.clone(), ..Default::default() }, new)
        );
    }

    #[test]
    fn edits_are_found() {
        let t = Temp::new("chain-edit");
        let h = write(&t.0, 8);
        edit(&t.0, "2026-01-02", |s| s.replacen("\"n\":4", "\"n\":9", 1));
        assert_eq!(problems(&t.0, &h), ["entry 4 was changed"]);
    }

    #[test]
    fn an_edit_with_a_fixed_hash_breaks_the_next_link() {
        let t = Temp::new("chain-rehash");
        let h = write(&t.0, 8);
        edit(&t.0, "2026-01-02", |s| {
            let line = s.lines().next().unwrap();
            let body = &line[PREFIX.len() + 64 + MIDDLE.len()..line.len() - 1];
            let changed = body.replacen("\"n\":3", "\"n\":9", 1);
            let fixed = format!("{PREFIX}{}{MIDDLE}{changed}}}", digest(changed.as_bytes()));
            s.replacen(line, &fixed, 1)
        });
        assert_eq!(problems(&t.0, &h), ["entry 4 does not follow the one before it"]);
    }

    #[test]
    fn removals_are_found() {
        let t = Temp::new("chain-remove");
        let h = write(&t.0, 8);
        let (first, last) = (t.0.join("2026-01-01.jsonl"), t.0.join("2026-01-03.jsonl"));
        let (a, b) = (std::fs::read(&first).unwrap(), std::fs::read(&last).unwrap());
        std::fs::remove_file(&first).unwrap();
        assert_eq!(problems(&t.0, &h), ["entries 1 to 2 are missing"]);
        std::fs::write(&first, a).unwrap();
        std::fs::remove_file(&last).unwrap();
        assert_eq!(problems(&t.0, &h), ["entries 6 to 8 are missing at the end"]);
        // The next entry goes on from the recorded head, so the hole stays visible for good.
        let h2 = append(&t.0, &verify(&t.0, &h).unwrap().1, "2026-01-05T00:00:00Z", "x", &1).unwrap();
        assert_eq!(problems(&t.0, &h2), ["entries 6 to 8 are missing"]);
        std::fs::write(&last, b).unwrap();
        assert!(problems(&t.0, &h2).is_empty());
    }

    #[test]
    fn a_line_cut_off_by_a_crash_is_not_tampering() {
        let t = Temp::new("chain-crash");
        let h = write(&t.0, 2);
        edit(&t.0, "2026-01-01", |s| s + "{\"hash\":\"12");
        let h = append(&t.0, &h, "2026-01-01T09:00:00Z", "x", &1).unwrap();
        let (check, _) = verify(&t.0, &h).unwrap();
        assert_eq!((check.entries, check.stray_lines, check.problems.len()), (3, 1, 0));
    }

    #[test]
    fn a_forged_rewrite_is_caught_by_the_database() {
        let t = Temp::new("chain-forge");
        let h = write(&t.0, 3);
        for (_, p) in files(&t.0).unwrap() {
            std::fs::remove_file(p).unwrap();
        }
        let mut f = Head::default();
        for _ in 0..3 {
            f = append(&t.0, &f, "2026-01-01T00:00:00Z", "hour", &0).unwrap();
        }
        assert_eq!(problems(&t.0, &h), ["entry 3 is not the one that was written"]);
    }
}
