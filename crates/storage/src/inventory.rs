//! Remembers what is set up on this PC, so that changes can be found later.

use crate::{Reader, StorageError, Store, text};
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use winsentinel_core::inventory::{Change, Inventory, Item, LEARNING, What, kind, kinds, view};
use winsentinel_core::net::Scope;
use winsentinel_core::text::UntrustedText;

/// A flood of changes must not fill the disk. What is left out is counted in the log.
const MAX_CHANGES: usize = 500;

/// Added with the baseline. The old table only held first and last times and is not needed any more.
pub(crate) const UPGRADE_3: &str = "
DROP TABLE startup_items;
CREATE TABLE baselines(
    view TEXT NOT NULL, kind TEXT NOT NULL, since INTEGER NOT NULL, last INTEGER NOT NULL,
    PRIMARY KEY(view, kind)) WITHOUT ROWID;
CREATE TABLE items(
    view TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL, place TEXT NOT NULL, name TEXT NOT NULL,
    value TEXT NOT NULL, sha256 TEXT, signature TEXT NOT NULL, signer TEXT, enabled INTEGER,
    PRIMARY KEY(view, key)) WITHOUT ROWID;
CREATE TABLE changes(
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, what TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL,
    place TEXT NOT NULL, name TEXT NOT NULL, before TEXT, after TEXT, signature TEXT NOT NULL, signer TEXT);
CREATE INDEX changes_ts ON changes(ts);
";

/// The last known state, as far as someone with these rights can compare it.
#[derive(Clone, Debug, Default)]
pub struct Known {
    pub items: HashMap<String, Item>,
    /// When each kind was first and last read.
    pub kinds: HashMap<&'static str, (i64, i64)>,
}

impl Known {
    /// Changes in `now`, without kinds that were never read before.
    pub fn compare(&self, now: &Inventory) -> Vec<Change> {
        let mut all = now.changes(&self.items);
        all.retain(|c| self.kinds.contains_key(c.kind));
        all
    }

    /// Whether this kind was watched long enough to know what is normal.
    pub fn learned(&self, kind: &str, now: i64) -> bool {
        self.kinds.get(kind).is_some_and(|(since, _)| now - since >= LEARNING)
    }

    /// The latest check.
    pub fn last(&self) -> Option<i64> {
        self.kinds.values().map(|k| k.1).max()
    }
}

fn optional(r: &Row<'_>, i: usize) -> rusqlite::Result<Option<UntrustedText>> {
    Ok(r.get::<_, Option<String>>(i)?.map(|s| UntrustedText::path(&s)))
}

/// Only words of ours pass. Anything else means that the file was edited.
fn signature(s: &str) -> String {
    if s.len() <= 20 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') { s.to_owned() } else { String::new() }
}

pub(crate) fn known(conn: &Connection, elevated: bool) -> Result<Known, StorageError> {
    let mut k = Known::default();
    let mut q = conn.prepare("SELECT view, kind, since, last FROM baselines")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        if let Some(kind) = kind(&r.get::<_, String>(1)?)
            && view(kind, elevated) == r.get::<_, String>(0)?
        {
            k.kinds.insert(kind, (r.get(2)?, r.get(3)?));
        }
    }
    let mut q =
        conn.prepare("SELECT view, key, kind, place, name, value, sha256, signature, signer, enabled FROM items")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let Some(kind) = kind(&r.get::<_, String>(2)?) else { continue };
        if view(kind, elevated) != r.get::<_, String>(0)? {
            continue;
        }
        let key: String = r.get(1)?;
        let item = Item {
            key: key.clone(),
            kind,
            place: text(r, 3)?,
            name: text(r, 4)?,
            value: text(r, 5)?,
            sha256: r.get(6)?,
            signature: signature(&r.get::<_, String>(7)?),
            signer: optional(r, 8)?,
            enabled: r.get(9)?,
        };
        k.items.insert(key, item);
    }
    Ok(k)
}

#[derive(Serialize)]
struct Baseline {
    kinds: Vec<&'static str>,
    items: usize,
    sha256: String,
}

#[derive(Serialize)]
struct Omitted {
    changes_not_listed: usize,
}

impl Store {
    pub fn known(&self, elevated: bool) -> Result<Known, StorageError> {
        known(&self.conn, elevated)
    }

    /// Stores the new state. Changes go to the database and to the log.
    pub fn save_inventory(
        &mut self,
        now: i64,
        elevated: bool,
        before: &Known,
        inv: &Inventory,
        changes: &[Change],
    ) -> Result<(), StorageError> {
        let read: Vec<&'static str> = kinds().filter(|k| !inv.unread.contains(k)).collect();
        let first: Vec<&'static str> = read.iter().copied().filter(|k| !before.kinds.contains_key(k)).collect();
        let present: HashSet<&str> = inv.items.iter().map(|i| i.key.as_str()).collect();

        let tx = self.conn.transaction()?;
        {
            let mut add = tx.prepare("INSERT OR REPLACE INTO items VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?;
            for i in inv.items.iter().filter(|i| !inv.unread.contains(i.kind)) {
                let old = before.items.get(&i.key);
                if old.is_some_and(|o| o.same_as(i)) {
                    continue;
                }
                // A file that can't be read now keeps what is known about it. Otherwise blocking it for
                // a while would be a way to replace it unnoticed.
                let file = if i.sha256.is_none() { old.filter(|o| o.sha256.is_some()).unwrap_or(i) } else { i };
                add.execute(params![
                    view(i.kind, elevated),
                    i.key,
                    i.kind,
                    i.place.as_str(),
                    i.name.as_str(),
                    i.value.as_str(),
                    file.sha256,
                    file.signature,
                    file.signer.as_ref().map(UntrustedText::as_str),
                    i.enabled
                ])?;
            }
            let mut remove = tx.prepare("DELETE FROM items WHERE view = ?1 AND key = ?2")?;
            for old in before.items.values() {
                if !present.contains(old.key.as_str()) && !inv.unread.contains(old.kind) && old.kind != "setting" {
                    remove.execute(params![view(old.kind, elevated), old.key])?;
                }
            }
            let mut note = tx.prepare(
                "INSERT INTO changes(ts, what, key, kind, place, name, before, after, signature, signer)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            )?;
            for c in changes.iter().take(MAX_CHANGES) {
                note.execute(params![
                    now,
                    c.what.label(),
                    c.key,
                    c.kind,
                    c.place.as_str(),
                    c.name.as_str(),
                    c.before.as_ref().map(UntrustedText::as_str),
                    c.after.as_ref().map(UntrustedText::as_str),
                    c.signature,
                    c.signer.as_ref().map(UntrustedText::as_str)
                ])?;
            }
            let mut seen =
                tx.prepare("INSERT INTO baselines VALUES(?1,?2,?3,?3) ON CONFLICT DO UPDATE SET last = ?3")?;
            for k in &read {
                seen.execute(params![view(k, elevated), k, now])?;
            }
        }
        tx.commit()?;

        if !first.is_empty() {
            let (items, sha256) = inv.summary();
            self.log(now, "baseline", &Baseline { kinds: first, items, sha256 })?;
        }
        for c in changes.iter().take(MAX_CHANGES) {
            self.log(now, "change", c)?;
        }
        if changes.len() > MAX_CHANGES {
            self.log(now, "change", &Omitted { changes_not_listed: changes.len() - MAX_CHANGES })?;
        }
        Ok(())
    }
}

/// A change with its local time.
pub type Dated = (String, Change);

impl Reader {
    /// The last known state. `None` if the history is from before there was one.
    pub fn known(&self, elevated: bool) -> Result<Option<Known>, StorageError> {
        if self.version < 3 {
            return Ok(None);
        }
        Ok(Some(known(&self.conn, elevated)?).filter(|k| !k.kinds.is_empty()))
    }

    /// Changes that `watch` recorded, newest first.
    pub fn changes(&self, from: i64, to: i64) -> Result<Vec<Dated>, StorageError> {
        if self.version < 3 {
            return Ok(Vec::new());
        }
        let rows = self.list(
            &format!(
                "SELECT {}, what, key, kind, place, name, before, after, signature, signer FROM changes
                 WHERE ts > ?1 AND ts <= ?2 ORDER BY ts DESC, id",
                crate::read::local("ts")
            ),
            [from, to],
            |r| {
                let what: String = r.get(1)?;
                let (Some(what), Some(kind)) =
                    (What::ALL.into_iter().find(|w| w.label() == what), kind(&r.get::<_, String>(3)?))
                else {
                    return Ok(None); // Edited by someone else.
                };
                let change = Change {
                    what,
                    key: r.get(2)?,
                    kind,
                    place: text(r, 4)?,
                    name: text(r, 5)?,
                    before: optional(r, 6)?,
                    after: optional(r, 7)?,
                    signature: signature(&r.get::<_, String>(8)?),
                    signer: optional(r, 9)?,
                };
                Ok(Some((r.get::<_, String>(0)?, change)))
            },
        )?;
        Ok(rows.into_iter().flatten().collect())
    }

    /// The local time of the last check, for people.
    pub fn local_time(&self, unix: i64) -> Result<String, StorageError> {
        let sql = format!("SELECT {}", crate::read::local("?1"));
        Ok(self.conn.query_row(&sql, [unix], |r| r.get(0)).optional()?.unwrap_or_default())
    }

    /// Ports that other devices can reach and that were opened in this period.
    pub fn new_ports(&self, from: i64, to: i64) -> Result<Vec<(UntrustedText, UntrustedText, String)>, StorageError> {
        if self.version < 2 {
            return Ok(Vec::new());
        }
        self.list(
            &format!(
                "SELECT program, protocol || ' ' || port, {} FROM listeners l
                 WHERE first_seen > ?1 AND first_seen <= ?2 AND scope <> ?3
                 AND first_seen > (SELECT min(first_seen) FROM listeners)
                 GROUP BY program, protocol, port ORDER BY first_seen DESC, program, port",
                crate::read::local("min(first_seen)")
            ),
            params![from, to, Scope::Loopback.label()],
            |r| Ok((text(r, 0)?, text(r, 1)?, r.get(2)?)),
        )
    }

    /// Programs without a valid signature that first ran in this period.
    pub fn new_programs(&self, from: i64, to: i64) -> Result<Vec<(String, UntrustedText, String)>, StorageError> {
        self.list(
            &format!(
                "SELECT {}, path, signature FROM executables WHERE first_seen > ?1 AND first_seen <= ?2
                 AND signature NOT IN ('valid', 'not_checked')
                 AND first_seen > (SELECT min(first_seen) FROM executables)
                 AND path NOT IN (SELECT path FROM executables WHERE first_seen <= ?1)
                 ORDER BY first_seen DESC, path",
                crate::read::local("first_seen")
            ),
            [from, to],
            |r| Ok((r.get(0)?, text(r, 1)?, signature(&r.get::<_, String>(2)?))),
        )
    }
}
