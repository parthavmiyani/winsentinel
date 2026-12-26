//! Reads the history for `report`. Opens the database read-only.

use crate::{DB_FILE, LOG_DIR, SCHEMA, StorageError, chain, configure, head};
use rusqlite::{Connection, OpenFlags, Row, params};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use winsentinel_core::history::{
    AppHour, Contact, GapReason, HOUR, History, Listening, NetUse, NotChecked, Point, StoredFinding, TrendRow,
};
use winsentinel_core::net::Scope;
use winsentinel_core::score;
use winsentinel_core::text::UntrustedText;

const MAX_APPS: usize = 12;
const MAX_TREND_ROWS: i64 = 24;
const MAX_NET_PROGRAMS: usize = 15;
const TOP_DESTINATIONS: usize = 4;

/// The history, open for reading only. Works while `watch` is writing.
pub struct Reader {
    pub(crate) conn: Connection,
    pub(crate) version: i64,
    logs: PathBuf,
}

/// `YYYY-MM-DD HH:MM` in the PC's time zone. SQLite knows it, so no date crate is needed.
const LOCAL: &str = "strftime('%Y-%m-%d %H:%M', {}, 'unixepoch', 'localtime')";

/// SQL that turns a column with Unix seconds into local time.
pub(crate) fn local(column: &str) -> String {
    LOCAL.replace("{}", column)
}

/// Stored text goes through the same cleaning again: the file could have been edited.
pub(crate) fn text(r: &Row<'_>, i: usize) -> rusqlite::Result<UntrustedText> {
    Ok(UntrustedText::path(&r.get::<_, String>(i)?))
}

fn unsigned(r: &Row<'_>, i: usize) -> rusqlite::Result<u64> {
    Ok(u64::try_from(r.get::<_, i64>(i)?).unwrap_or(0))
}

/// Text from stored JSON: either plain, or as collected text is written.
fn json_text(v: &Value) -> Option<UntrustedText> {
    v.as_str().or_else(|| v.get("untrusted")?.as_str()).map(UntrustedText::path)
}

/// Adds what only the full record of a finding holds. The file could have been edited, so anything
/// unexpected is left out.
fn details(json: &str, f: &mut StoredFinding) {
    const MAX_FACTS: usize = 40;
    let Ok(v) = serde_json::from_str::<Value>(json) else { return };
    let of = |name: &str| v.get(name).and_then(json_text);
    let plain = |name: &str| {
        let s = v.get(name).and_then(Value::as_str).unwrap_or_default();
        s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c)).take(64).collect::<String>()
    };
    (f.id, f.category) = (plain("id"), plain("category"));
    (f.innocent, f.next_step) = (of("innocent_explanation"), of("next_step"));
    let list = |name: &str| v.get(name).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    f.mitre = list("mitre").iter().take(10).filter_map(json_text).collect();
    let fact = |e: &Value| Some((json_text(e.get("label")?)?, json_text(e.get("value")?)?));
    f.evidence = list("evidence").iter().take(MAX_FACTS).filter_map(fact).collect();
}

/// A closed database in a folder that may only be read, such as that of the service, can't be
/// opened in the normal way: SQLite wants to create a file next to it. Without unsaved changes
/// (the `-wal` file) nothing can be missed by reading the file as it is.
fn open_read_only(db: &Path) -> Result<Connection, StorageError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let works = |c: Connection| -> rusqlite::Result<Connection> {
        configure(&c)?;
        c.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get::<_, i64>(0))?;
        Ok(c)
    };
    let first = Connection::open_with_flags(db, flags).and_then(works);
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    match first {
        Err(_) if !Path::new(&wal).exists() => {
            let path = db.to_string_lossy().replace('\\', "/");
            let path = path.replace('%', "%25").replace('?', "%3f").replace('#', "%23");
            let uri = format!("file:///{}?immutable=1", path.trim_start_matches('/'));
            Ok(Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI).and_then(works)?)
        }
        other => Ok(other?),
    }
}

impl Reader {
    /// Opens the history in `dir`. Fails if there is none or if a newer version wrote it.
    pub fn open(dir: &Path) -> Result<Self, StorageError> {
        let db = dir.join(DB_FILE);
        if !db.is_file() {
            return Err(StorageError::NoHistory(dir.to_owned()));
        }
        let conn = open_read_only(&db)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => Err(StorageError::NoHistory(dir.to_owned())),
            v if v > SCHEMA => Err(StorageError::TooNew),
            version => Ok(Self { conn, version, logs: dir.join(LOG_DIR) }),
        }
    }

    pub(crate) fn list<T>(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
        f: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, StorageError> {
        let mut q = self.conn.prepare(sql)?;
        let rows = q.query_map(args, f)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn network(&self, from: i64, to: i64, h: &mut History) -> Result<(), StorageError> {
        let (runs, with_events): (i64, i64) = self.conn.query_row(
            "SELECT count(*), coalesce(sum(events), 0) FROM runs WHERE coalesce(ended, ?1) >= ?1 AND started <= ?2",
            [from, to],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        h.all_connections = (runs > 0).then_some(runs == with_events);

        let rows = self.list(
            "SELECT program, destination, port, sum(contacts), sum(sent_bytes) FROM net_hours
             WHERE hour + 3600 > ?1 AND hour <= ?2 GROUP BY program, destination, port
             ORDER BY sum(contacts) DESC, sum(sent_bytes) DESC",
            [from, to],
            |r| {
                let sent: Option<i64> = r.get(4)?;
                let (host, port) = (r.get::<_, String>(1)?, r.get::<_, i64>(2)?);
                let to = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
                Ok((text(r, 0)?, to, unsigned(r, 3)?, sent.map(|s| u64::try_from(s).unwrap_or(0))))
            },
        )?;
        let mut programs: BTreeMap<UntrustedText, NetUse> = BTreeMap::new();
        for (program, to, contacts, sent) in rows {
            let u = programs.entry(program.clone()).or_insert_with(|| NetUse {
                program,
                contacts: 0,
                sent_bytes: None,
                destinations: 0,
                top: Vec::new(),
            });
            u.contacts = u.contacts.saturating_add(contacts);
            u.sent_bytes = sent.map(|s| u.sent_bytes.unwrap_or(0).saturating_add(s)).or(u.sent_bytes);
            u.destinations += 1;
            if u.top.len() < TOP_DESTINATIONS {
                u.top.push(UntrustedText::path(&to));
            }
        }
        h.net = programs.into_values().collect();
        h.net.sort_by_key(|u| std::cmp::Reverse((u.contacts, u.sent_bytes)));
        h.net.truncate(MAX_NET_PROGRAMS);

        h.listening = self.list(
            &format!(
                "SELECT program, group_concat(p, ', '), {} FROM (
                     SELECT DISTINCT program, protocol || ' ' || port AS p, min(first_seen) AS f FROM listeners
                     WHERE last_seen > ?1 AND first_seen <= ?2 AND scope <> ?3
                     GROUP BY program, protocol, port ORDER BY program, protocol, port)
                 GROUP BY program ORDER BY min(f) DESC, program",
                local("min(f)")
            ),
            params![from, to, Scope::Loopback.label()],
            |r| Ok(Listening { program: text(r, 0)?, ports: text(r, 1)?, first_seen: r.get(2)? }),
        )?;
        Ok(())
    }

    /// Everything about the period from `from` to `to` (Unix seconds).
    pub fn history(&self, from: i64, to: i64) -> Result<History, StorageError> {
        // The head is read before the files: a running `watch` may add entries in between, and
        // files that are ahead of the database are normal.
        let (log, _) = chain::verify(&self.logs, &head(&self.conn)?)?;
        let label = |t: i64| self.conn.query_row(&format!("SELECT {}", local("?1")), [t], |r| r.get::<_, String>(0));
        let mut h = History { from: label(from)?, to: label(to)?, span_secs: to - from, log, ..Default::default() };

        (h.covered_secs, h.samples, h.self_cpu_avg, h.self_private_max) = self.conn.query_row(
            "SELECT coalesce(sum(secs), 0), count(*), sum(self_cpu * secs) / sum(secs), coalesce(max(self_private), 0)
             FROM samples WHERE ts > ?1 AND ts <= ?2",
            [from, to],
            |r| Ok((r.get::<_, f64>(0)?.round() as i64, unsigned(r, 1)?, r.get(2)?, unsigned(r, 3)?)),
        )?;

        let step = ((to - from).max(1).div_euclid(MAX_TREND_ROWS * HOUR)
            + i64::from((to - from) % (MAX_TREND_ROWS * HOUR) != 0))
        .max(1)
            * HOUR;
        h.trend = self.list(
            &format!(
                "SELECT {}, sum(cpu * secs) / sum(iif(cpu IS NULL, 0, secs)), max(cpu), avg(ram_percent), avg(disk_busy),
                 avg(gpu), sum(started) FROM samples WHERE ts > ?1 AND ts <= ?2 GROUP BY ts / ?3 ORDER BY ts / ?3",
                local("ts / ?3 * ?3")
            ),
            params![from, to, step],
            |r| {
                Ok(TrendRow {
                    label: r.get(0)?,
                    cpu_avg: r.get(1)?,
                    cpu_max: r.get(2)?,
                    ram_avg: r.get(3)?,
                    disk_avg: r.get(4)?,
                    gpu_avg: r.get(5)?,
                    started: unsigned(r, 6)?,
                })
            },
        )?;

        // CPU and I/O count hours in which the program did not run as zero; memory does not.
        let mut apps = self.list(
            "WITH h AS (SELECT * FROM app_hours WHERE hour + 3600 > ?1 AND hour <= ?2),
                  total AS (SELECT max(1, sum(samples)) AS n FROM (SELECT DISTINCT hour, run, samples FROM h))
             SELECT name, max(processes_max), sum(cpu_avg * samples) / (SELECT n FROM total), max(cpu_max),
                    cast(sum(private_avg * samples) / sum(samples) AS INTEGER), max(private_max),
                    cast(sum(io_avg * samples) / (SELECT n FROM total) AS INTEGER)
             FROM h GROUP BY name",
            [from, to],
            |r| {
                Ok(AppHour {
                    name: text(r, 0)?,
                    processes_max: r.get(1)?,
                    cpu_avg: r.get(2)?,
                    cpu_max: r.get(3)?,
                    private_avg: unsigned(r, 4)?,
                    private_max: unsigned(r, 5)?,
                    io_per_sec_avg: unsigned(r, 6)?,
                })
            },
        )?;
        apps.sort_by(|a, b| b.cpu_avg.total_cmp(&a.cpu_avg).then(b.private_max.cmp(&a.private_max)));
        let mut by_memory: Vec<u64> = apps.iter().map(|a| a.private_max).collect();
        by_memory.sort_unstable_by(|a, b| b.cmp(a));
        let big = by_memory.get(MAX_APPS / 2 - 1).copied().unwrap_or(0);
        let mut n = 0;
        apps.retain(|a| {
            n += 1;
            n <= MAX_APPS / 2 || a.private_max >= big
        });
        h.apps = apps;

        h.findings = self.list(
            &format!(
                "SELECT score, title, subject, reason, {}, {}, first_seen > ?1, json FROM findings
                 WHERE last_seen > ?1 AND first_seen <= ?2 ORDER BY score DESC, last_seen DESC, id",
                local("first_seen"),
                local("last_seen")
            ),
            [from, to],
            |r| {
                let score: u8 = r.get(0)?;
                let mut f = StoredFinding {
                    severity: score::severity(score).map_or("-", |s| s.label()),
                    score,
                    title: text(r, 1)?,
                    subject: r.get::<_, Option<String>>(2)?.map(|s| UntrustedText::path(&s)),
                    reason: text(r, 3)?,
                    first_seen: r.get(4)?,
                    last_seen: r.get(5)?,
                    new: r.get(6)?,
                    ..Default::default()
                };
                details(&r.get::<_, String>(7)?, &mut f);
                Ok(f)
            },
        )?;
        h.gaps = self
            .list(
                &format!(
                    "SELECT {}, end - start, reason FROM gaps WHERE end > ?1 AND start <= ?2 ORDER BY id DESC",
                    local("start")
                ),
                [from, to],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)),
            )?
            .into_iter()
            .filter_map(|(at, secs, code)| Some((at, secs, GapReason::from_code(&code)?)))
            .collect();
        if self.version >= 2 {
            self.network(from, to, &mut h)?;
        }
        h.changes = self.changes(from, to)?;
        h.not_checked = self.not_checked()?.filter(|_| h.samples > 0);
        Ok(h)
    }

    /// Measurements for charts, with at most about `most` points. Stretches without data are left out.
    pub fn points(&self, from: i64, to: i64, most: i64) -> Result<(i64, Vec<Point>), StorageError> {
        let step = ((to - from) / most.max(1) + 1).max(30);
        let avg = |c: &str| format!("sum({c} * secs) / sum(iif({c} IS NULL, 0, secs))");
        let sql = format!(
            "SELECT CAST(strftime('%s', ts / ?3 * ?3, 'unixepoch', 'localtime') AS INTEGER), {}, max(cpu), {}, {}, {}, {}, {},
                    sum(started) * 60.0 / sum(secs), {}, max(self_private)
             FROM samples WHERE ts > ?1 AND ts <= ?2 GROUP BY ts / ?3 ORDER BY ts / ?3",
            avg("cpu"),
            avg("ram_percent"),
            avg("commit_percent"),
            avg("gpu"),
            avg("disk_busy"),
            avg("disk_latency_ms"),
            avg("self_cpu"),
        );
        let points = self.list(&sql, [from, to, step], |r| {
            Ok(Point {
                local: r.get(0)?,
                cpu: r.get(1)?,
                cpu_max: r.get(2)?,
                ram: r.get(3)?,
                commit: r.get(4)?,
                gpu: r.get(5)?,
                disk_busy: r.get(6)?,
                disk_latency_ms: r.get(7)?,
                started: r.get(8)?,
                self_cpu: r.get(9)?,
                self_private: r.get::<_, Option<i64>>(10)?.map(|b| b as f64),
            })
        })?;
        Ok((step, points))
    }

    /// When the history begins.
    pub fn begins(&self) -> Result<Option<i64>, StorageError> {
        Ok(self.conn.query_row("SELECT min(ts) FROM samples", [], |r| r.get(0))?)
    }

    /// The busiest destinations of all programs.
    pub fn contacts(&self, from: i64, to: i64) -> Result<Vec<Contact>, StorageError> {
        const MOST: i64 = 1000;
        if self.version < 2 {
            return Ok(Vec::new());
        }
        self.list(
            "SELECT program, destination, protocol, port, sum(contacts), sum(sent_bytes) FROM net_hours
             WHERE hour + 3600 > ?1 AND hour <= ?2 GROUP BY program, destination, protocol, port
             ORDER BY sum(contacts) DESC, sum(sent_bytes) DESC LIMIT ?3",
            [from, to, MOST],
            |r| {
                Ok(Contact {
                    program: text(r, 0)?,
                    destination: text(r, 1)?,
                    protocol: text(r, 2)?,
                    port: unsigned(r, 3)?,
                    contacts: unsigned(r, 4)?,
                    sent_bytes: r.get::<_, Option<i64>>(5)?.map(|s| u64::try_from(s).unwrap_or(0)),
                })
            },
        )
    }

    /// Checks that were skipped or incomplete, from the last hour in the log.
    fn not_checked(&self) -> Result<Option<Vec<NotChecked>>, StorageError> {
        const MAX_CHECKS: usize = 60;
        let Some(hour) = chain::newest(&self.logs, "hour")? else { return Ok(None) };
        let list = hour.get("coverage").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        let mut out: Vec<NotChecked> = list
            .iter()
            .take(MAX_CHECKS)
            .filter_map(|c| {
                let status = c.get("status")?.as_str()?;
                (status != "ok").then_some(())?;
                let (what, detail) = (json_text(c.get("collector")?)?, json_text(c.get("detail")?)?);
                Some(NotChecked { what, skipped: status == "skipped", detail })
            })
            .collect();
        out.sort_by_key(|n| !n.skipped);
        Ok(Some(out))
    }
}
