//! Keeps the history: a SQLite database for queries and hash-chained JSONL files as the record.
//!
//! Only `UntrustedText`, numbers and WinSentinel's own words can get in here, because the types
//! accepted below hold nothing else. Raw command lines and paths can't reach the disk.
#![forbid(unsafe_code)]

mod chain;
mod inventory;
mod read;

pub use inventory::Known;
pub use read::Reader;

use chain::Head;
use inventory::UPGRADE_3;
use read::text;
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use winsentinel_core::clock::format_utc;
use winsentinel_core::history::{Executable, Gap, Hour, LogCheck, SysSample};
use winsentinel_core::model::Finding;
use winsentinel_core::net::{ListenRow, NetRow, Scope};
use winsentinel_core::rules::performance::GrowthSeries;
use winsentinel_core::text::UntrustedText;

/// Everything older than this is deleted.
pub const RETENTION_DAYS: i64 = 30;
const DAY: i64 = 86_400;
/// Version of the database. A new version needs an upgrade step in `Store::open`.
const SCHEMA: i64 = 3;
/// Name of the database in the history folder.
pub const DB_FILE: &str = "history.db";
const LOG_DIR: &str = "logs";
/// Upper bounds per write, so a flood of new names can't fill the disk.
const MAX_APPS_PER_HOUR: usize = 200;
const MAX_EXECUTABLES: usize = 1000;
const MAX_NET_ROWS: usize = 500;

/// Why the history could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("file: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("another `winsentinel watch` is already using this folder")]
    Busy,
    #[error("the database was written by a newer version of WinSentinel")]
    TooNew,
    #[error("there is no history in {0} yet; start `winsentinel watch` first")]
    NoHistory(PathBuf),
}

/// How the previous run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastRun {
    pub last_sample: i64,
    pub ended_cleanly: bool,
}

/// An open history, and in which state the last run left it.
pub struct Opened {
    pub store: Store,
    pub last_run: Option<LastRun>,
    pub log: LogCheck,
}

/// The history, open for writing. Only one program at a time can have it.
pub struct Store {
    conn: Connection,
    logs: PathBuf,
    head: Head,
    run: i64,
    /// Held open without sharing: a second `watch` can't open it, and Windows frees it on exit.
    _lock: File,
}

const CREATE: &str = "
CREATE TABLE runs(id INTEGER PRIMARY KEY, started INTEGER NOT NULL, ended INTEGER);
CREATE TABLE samples(
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, secs REAL NOT NULL, cpu REAL, cpu_limit REAL, driver_time REAL,
    ram_percent REAL, commit_percent REAL, hard_fault_pages REAL, gpu REAL, disk_busy REAL, disk_latency_ms REAL,
    processes INTEGER NOT NULL, started INTEGER NOT NULL, self_cpu REAL NOT NULL, self_private INTEGER NOT NULL);
CREATE INDEX samples_ts ON samples(ts);
CREATE TABLE app_hours(
    hour INTEGER NOT NULL, run INTEGER NOT NULL, name TEXT NOT NULL, samples INTEGER NOT NULL,
    processes_max INTEGER NOT NULL, cpu_avg REAL NOT NULL, cpu_max REAL NOT NULL, private_avg INTEGER NOT NULL,
    private_max INTEGER NOT NULL, io_avg INTEGER NOT NULL,
    PRIMARY KEY(hour, run, name)) WITHOUT ROWID;
CREATE TABLE process_hours(
    hour INTEGER NOT NULL, run INTEGER NOT NULL, pid INTEGER NOT NULL, created INTEGER NOT NULL, name TEXT NOT NULL,
    private_avg INTEGER NOT NULL,
    PRIMARY KEY(pid, created, hour, run)) WITHOUT ROWID;
CREATE INDEX process_hours_hour ON process_hours(hour);
CREATE TABLE executables(
    path TEXT NOT NULL, sha256 TEXT NOT NULL, signature TEXT NOT NULL, signer TEXT, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, PRIMARY KEY(path, sha256)) WITHOUT ROWID;
CREATE TABLE startup_items(
    key TEXT NOT NULL, command TEXT NOT NULL, sha256 TEXT NOT NULL, kind TEXT NOT NULL, location TEXT NOT NULL,
    name TEXT NOT NULL, target TEXT, signature TEXT NOT NULL, enabled INTEGER, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, PRIMARY KEY(key, command, sha256)) WITHOUT ROWID;
CREATE TABLE findings(
    id TEXT PRIMARY KEY, score INTEGER NOT NULL, title TEXT NOT NULL, subject TEXT, reason TEXT NOT NULL,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE gaps(id INTEGER PRIMARY KEY, start INTEGER NOT NULL, end INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE TABLE chain(one INTEGER PRIMARY KEY CHECK(one = 1), seq INTEGER NOT NULL, hash TEXT NOT NULL);
INSERT INTO chain VALUES(1, 0, '0000000000000000000000000000000000000000000000000000000000000000');
";

/// Added with network monitoring.
const UPGRADE_2: &str = "
ALTER TABLE runs ADD COLUMN events INTEGER NOT NULL DEFAULT 0;
CREATE TABLE net_hours(
    hour INTEGER NOT NULL, run INTEGER NOT NULL, program TEXT NOT NULL, destination TEXT NOT NULL,
    protocol TEXT NOT NULL, port INTEGER NOT NULL, scope TEXT NOT NULL, contacts INTEGER NOT NULL,
    open_max INTEGER NOT NULL, sent_bytes INTEGER,
    PRIMARY KEY(hour, run, program, destination, protocol, port, scope)) WITHOUT ROWID;
CREATE TABLE destinations(
    program TEXT NOT NULL, destination TEXT NOT NULL, port INTEGER NOT NULL, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, PRIMARY KEY(program, destination, port)) WITHOUT ROWID;
CREATE TABLE listeners(
    program TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL, scope TEXT NOT NULL,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    PRIMARY KEY(program, protocol, port, scope)) WITHOUT ROWID;
";

fn configure(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    // The file could have been edited: don't let its schema call functions with side effects.
    conn.pragma_update(None, "trusted_schema", false)?;
    conn.pragma_update(None, "cache_size", -2000)
}

fn int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn head(conn: &Connection) -> Result<Head, StorageError> {
    let row = conn.query_row("SELECT seq, hash FROM chain", [], |r| Ok((r.get::<_, i64>(0)?, r.get(1)?))).optional()?;
    Ok(row.map_or_else(Head::default, |(seq, hash)| Head { seq: u64::try_from(seq).unwrap_or(0), hash }))
}

impl Store {
    /// Opens or creates the history in `dir`, which must exist.
    pub fn open(dir: &Path, now: i64) -> Result<Opened, StorageError> {
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(dir.join("watch.lock"))
            .map_err(|e| if e.raw_os_error() == Some(32) { StorageError::Busy } else { e.into() })?;
        let logs = dir.join(LOG_DIR);
        std::fs::create_dir_all(&logs)?;

        let mut conn = Connection::open(dir.join(DB_FILE))?;
        configure(&conn)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA {
            return Err(StorageError::TooNew);
        }
        if version == 0 {
            // Must come before the first table, or deleted rows never shrink the file.
            conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            let tx = conn.transaction()?;
            tx.execute_batch(CREATE)?;
            tx.pragma_update(None, "user_version", 1)?;
            tx.commit()?;
        }
        if version < SCHEMA {
            // All steps or none, so a crash can't leave a half-changed database.
            let tx = conn.transaction()?;
            for (to, step) in [(2, UPGRADE_2), (3, UPGRADE_3)] {
                if version < to {
                    tx.execute_batch(step)?;
                }
            }
            tx.pragma_update(None, "user_version", SCHEMA)?;
            tx.commit()?;
        }
        // Readers don't block the writer, and one small write per sample needs no disk flush.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;

        let last_run = Self::last_run(&conn)?;
        let (log, head) = chain::verify(&logs, &head(&conn)?)?;
        conn.execute("INSERT INTO runs(started) VALUES(?1)", [now])?;
        let run = conn.last_insert_rowid();
        Ok(Opened { store: Self { conn, logs, head, run, _lock: lock }, last_run, log })
    }

    fn last_run(conn: &Connection) -> Result<Option<LastRun>, StorageError> {
        let run: Option<(i64, Option<i64>)> = conn
            .query_row("SELECT started, ended FROM runs ORDER BY id DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((started, ended)) = run else { return Ok(None) };
        let sample: Option<i64> =
            conn.query_row("SELECT ts FROM samples ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).optional()?;
        let last_sample = ended.unwrap_or_else(|| sample.map_or(started, |s| s.max(started)));
        Ok(Some(LastRun { last_sample, ended_cleanly: ended.is_some() }))
    }

    /// Writes a log entry. The file comes first, so the database can never claim more than exists.
    pub fn log(&mut self, now: i64, kind: &str, data: &impl Serialize) -> Result<(), StorageError> {
        let head = chain::append(&self.logs, &self.head, &format_utc(now), kind, data)?;
        self.head = head;
        self.conn.execute("UPDATE chain SET seq = ?1, hash = ?2", params![int(self.head.seq), self.head.hash])?;
        Ok(())
    }

    /// Stores one measurement.
    pub fn add_sample(&self, s: &SysSample) -> Result<(), StorageError> {
        self.conn
            .prepare(
                "INSERT INTO samples(ts, secs, cpu, cpu_limit, driver_time, ram_percent, commit_percent, hard_fault_pages,
                 gpu, disk_busy, disk_latency_ms, processes, started, self_cpu, self_private)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            )?
            .execute(params![
                s.ts,
                s.secs,
                s.cpu,
                s.cpu_limit,
                s.driver_time,
                s.ram_percent,
                s.commit_percent,
                s.hard_fault_pages,
                s.gpu,
                s.disk_busy,
                s.disk_latency_ms,
                s.processes,
                s.started,
                s.self_cpu,
                int(s.self_private)
            ])?;
        Ok(())
    }

    /// Stores a stretch without samples, in the database and in the log.
    pub fn add_gap(&mut self, now: i64, g: &Gap) -> Result<(), StorageError> {
        self.conn
            .execute("INSERT INTO gaps(start, end, reason) VALUES(?1,?2,?3)", params![g.from, g.to, g.reason.code()])?;
        self.log(now, "gap", g)
    }

    /// Stores the programs and processes of an hour. Saving the same hour again replaces it.
    pub fn add_hour(&mut self, h: &Hour) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        {
            let mut app = tx.prepare("INSERT OR REPLACE INTO app_hours VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?;
            for a in h.top(MAX_APPS_PER_HOUR / 3) {
                app.execute(params![
                    h.start,
                    self.run,
                    a.name.as_str(),
                    h.samples,
                    a.processes_max,
                    a.cpu_avg,
                    a.cpu_max,
                    int(a.private_avg),
                    int(a.private_max),
                    int(a.io_per_sec_avg)
                ])?;
            }
            let mut proc = tx.prepare("INSERT OR REPLACE INTO process_hours VALUES(?1,?2,?3,?4,?5,?6)")?;
            for p in &h.procs {
                proc.execute(params![h.start, self.run, p.pid, p.created, p.name.as_str(), int(p.private_avg)])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Notes that this run sees every connection, not only those open at a sample.
    pub fn set_events(&self) -> Result<(), StorageError> {
        self.conn.execute("UPDATE runs SET events = 1 WHERE id = ?1", [self.run])?;
        Ok(())
    }

    /// Stores what the programs did on the network in an hour, and the open ports.
    pub fn add_network(
        &mut self,
        now: i64,
        hour: i64,
        rows: &[NetRow],
        listening: &[ListenRow],
    ) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        {
            let mut add = tx.prepare("INSERT OR REPLACE INTO net_hours VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?;
            let mut dest =
                tx.prepare("INSERT INTO destinations VALUES(?1,?2,?3,?4,?4) ON CONFLICT DO UPDATE SET last_seen = ?4")?;
            for r in rows.iter().take(MAX_NET_ROWS) {
                let (program, to) = (r.program.as_str(), r.destination.as_str());
                add.execute(params![
                    hour,
                    self.run,
                    program,
                    to,
                    r.protocol.label(),
                    r.port,
                    r.scope.label(),
                    r.contacts,
                    r.open_max,
                    r.sent_bytes.map(int)
                ])?;
                dest.execute(params![program, to, r.port, now])?;
            }
            let mut port =
                tx.prepare("INSERT INTO listeners VALUES(?1,?2,?3,?4,?5,?5) ON CONFLICT DO UPDATE SET last_seen = ?5")?;
            for l in listening.iter().take(MAX_NET_ROWS) {
                port.execute(params![l.program.as_str(), l.protocol.label(), l.port, l.scope.label(), now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// When the first run began that is still in the history.
    pub fn since(&self) -> Result<Option<i64>, StorageError> {
        Ok(self.conn.query_row("SELECT min(started) FROM runs", [], |r| r.get(0))?)
    }

    /// Every program, destination and port seen so far.
    pub fn destinations(&self) -> Result<HashSet<(String, String, u16)>, StorageError> {
        let mut q = self.conn.prepare("SELECT program, destination, port FROM destinations")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The most that each program sent to the internet in one hour before `hour`.
    pub fn usual_sent(&self, hour: i64) -> Result<Vec<(String, u64)>, StorageError> {
        let mut q = self.conn.prepare(
            "SELECT program, max(s) FROM (SELECT program, sum(coalesce(sent_bytes, 0)) AS s FROM net_hours
             WHERE scope = ?1 AND hour < ?2 GROUP BY program, hour) GROUP BY program",
        )?;
        let rows = q.query_map(params![Scope::Internet.label(), hour], |r| {
            Ok((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0)))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Remembers program files, with the times when they were first and last seen.
    pub fn add_executables(&mut self, now: i64, list: &[Executable]) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        {
            let mut q = tx.prepare(
                "INSERT INTO executables VALUES(?1,?2,?3,?4,?5,?5)
                 ON CONFLICT DO UPDATE SET last_seen = ?5, signature = ?3, signer = ?4",
            )?;
            for e in list.iter().take(MAX_EXECUTABLES) {
                q.execute(params![
                    e.path.as_str(),
                    e.sha256.as_deref().unwrap_or(""),
                    e.signature,
                    e.signer.as_ref().map(UntrustedText::as_str),
                    now
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Records a finding. New ones, and ones that got clearly worse, also go to the log.
    /// Returns whether it was logged.
    pub fn add_finding(&mut self, now: i64, f: &Finding) -> Result<bool, StorageError> {
        let old: Option<u8> =
            self.conn.query_row("SELECT score FROM findings WHERE id = ?1", [&f.id], |r| r.get(0)).optional()?;
        self.conn
            .prepare(
                "INSERT INTO findings VALUES(?1,?2,?3,?4,?5,?6,?6,?7)
                 ON CONFLICT DO UPDATE SET score = ?2, title = ?3, subject = ?4, reason = ?5, last_seen = ?6, json = ?7",
            )?
            .execute(params![
                f.id,
                f.score,
                f.title,
                f.subject.as_ref().map(UntrustedText::as_str),
                f.reason,
                now,
                serde_json::to_string(f)?
            ])?;
        let news = old.is_none_or(|o| f.score >= o.saturating_add(15));
        if news {
            self.log(now, "finding", f)?;
        }
        Ok(news)
    }

    /// Hourly memory of the given processes since `from`, for the growth rule.
    pub fn growth(&self, from: i64, alive: &[(u32, i64)]) -> Result<Vec<GrowthSeries>, StorageError> {
        let mut q = self.conn.prepare(
            "SELECT name, hour, avg(private_avg) FROM process_hours
             WHERE pid = ?1 AND created = ?2 AND hour >= ?3 GROUP BY hour ORDER BY hour",
        )?;
        let mut out = Vec::new();
        for &(pid, created) in alive {
            let mut name = String::new();
            let mut points = Vec::new();
            let mut rows = q.query(params![pid, created, from])?;
            while let Some(r) = rows.next()? {
                name = r.get(0)?;
                points.push((r.get(1)?, r.get::<_, f64>(2)? as u64));
            }
            if !points.is_empty() {
                out.push(GrowthSeries { name: UntrustedText::path(&name), pid, points });
            }
        }
        Ok(out)
    }

    /// Deletes everything older than the retention time. Returns the number of log files removed.
    pub fn prune(&mut self, now: i64) -> Result<usize, StorageError> {
        #[derive(Serialize)]
        struct Prune<'a> {
            days: Vec<&'a str>,
            last_seq: u64,
            last_hash: String,
        }
        let cutoff = now - RETENTION_DAYS * DAY;
        let tx = self.conn.transaction()?;
        for sql in [
            "DELETE FROM samples WHERE ts < ?1",
            "DELETE FROM app_hours WHERE hour < ?1",
            "DELETE FROM process_hours WHERE hour < ?1",
            "DELETE FROM net_hours WHERE hour < ?1",
            "DELETE FROM destinations WHERE last_seen < ?1",
            "DELETE FROM listeners WHERE last_seen < ?1",
            "DELETE FROM executables WHERE last_seen < ?1",
            "DELETE FROM changes WHERE ts < ?1",
            "DELETE FROM findings WHERE last_seen < ?1",
            "DELETE FROM gaps WHERE end < ?1",
            "DELETE FROM runs WHERE coalesce(ended, started) < ?1 AND id < (SELECT max(id) FROM runs)",
        ] {
            tx.execute(sql, [cutoff])?;
        }
        tx.commit()?;
        // Returns rows, so `execute` would refuse it.
        self.conn.prepare("PRAGMA incremental_vacuum")?.query([])?.next()?;

        let first_kept = format_utc(cutoff);
        let first_kept = first_kept.get(..10).unwrap_or_default();
        let old: Vec<_> = chain::files(&self.logs)?.into_iter().filter(|(day, _)| day.as_str() < first_kept).collect();
        let mut last: Option<Head> = None;
        for (_, path) in &old {
            if let Some(h) = chain::last_entry(path)?
                && last.as_ref().is_none_or(|l| h.seq > l.seq)
            {
                last = Some(h);
            }
        }
        if let Some(l) = last {
            // Written before deleting, so a crash in between can't look like tampering.
            let days = old.iter().map(|(d, _)| d.as_str()).collect();
            self.log(now, "prune", &Prune { days, last_seq: l.seq, last_hash: l.hash })?;
        }
        for (_, path) in &old {
            std::fs::remove_file(path)?;
        }
        Ok(old.len())
    }

    /// Marks a proper end, so the next start can tell a stop from a crash.
    pub fn end_run(&mut self, now: i64) -> Result<(), StorageError> {
        #[derive(Serialize)]
        struct Stop {}
        self.log(now, "stop", &Stop {})?;
        self.conn.execute("UPDATE runs SET ended = ?1 WHERE id = ?2", [now, self.run])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
