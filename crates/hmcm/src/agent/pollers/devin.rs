//! Devin fallback poller (spec §26.4, bead help_me_clean_my_mac-8im).
//!
//! Sources:
//! 1. `~/Library/Application Support/devin/cli/sessions.db` — SQLite WAL,
//!    opened READ-ONLY. Schema is VOLATILE (20 migrations observed); the
//!    adapter (`adapters/agents/devin.toml`) pins ONLY the stable
//!    columns `working_directory`, `last_activity_at`, `hidden` (+ `id`
//!    for session identity). [`SqliteSessionsDb`] introspects
//!    `PRAGMA table_info` and selects only columns that actually exist —
//!    drift degrades fields to `None`, never crashes.
//! 2. `session_locks/<slug>.lock` — PID liveness. A lock whose PID is
//!    dead signals a CRASHED session, not an active one (§26.4); the
//!    mere presence of the lock file is never trusted.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmcm_core::clock::Timestamp;
use hmcm_core::lease::{AgentSession, RegistryKind};
use rusqlite::{types::Value as SqlValue, Connection, OpenFlags};

use super::{PidLiveness, PidProbe, PollError, PollReport, SessionPoller};

/// Default sessions.db path (`{home}/Library/Application Support/devin/cli/`).
pub const DEFAULT_DEVIN_CLI_DIR: &str = "Library/Application Support/devin/cli";

/// One `sessions` table row — every field optional because the schema
/// is volatile; the query pins only the documented stable columns and
/// degrades on drift.
#[derive(Clone, Debug, Default)]
pub struct DevinSessionRow {
    pub id: Option<String>,
    pub working_directory: Option<String>,
    /// `last_activity_at` normalized to unix millis (heuristic —
    /// see [`activity_to_unix_ms`]).
    pub last_activity_ms: Option<i64>,
    pub hidden: Option<bool>,
}

/// sessions.db read seam. Implementations must be schema-drift
/// tolerant: `Err` only when the DB itself cannot be read; missing
/// columns degrade to `None` fields inside returned rows.
pub trait SessionsDb: Send + Sync {
    fn rows(&self) -> Result<Vec<DevinSessionRow>, PollError>;
}

/// One `session_locks/<slug>.lock` observation.
#[derive(Clone, Debug)]
pub struct SessionLock {
    /// Lock file stem — correlates to the session `id` when it matches.
    pub slug: String,
    /// PID parsed from the lock file contents, if parseable.
    pub pid: Option<u32>,
}

/// Lock-dir read seam (real impl scans the dir; tests fake it).
pub trait LockSource: Send + Sync {
    fn locks(&self) -> Result<Vec<SessionLock>, PollError>;
}

// ---------------------------------------------------------------------------
// Real implementations
// ---------------------------------------------------------------------------

/// Read-only rusqlite access to Devin's `sessions.db` (WAL).
///
/// Open strategy: `mode=ro` URI first (sees live WAL state); if the
/// kernel denies shm access, fall back to `immutable=1` (consistent
/// snapshot, may lag the WAL tail by a checkpoint). Both are strictly
/// read-only — hmcm must never write to an agent's database.
pub struct SqliteSessionsDb {
    pub path: PathBuf,
    /// Table name — pinned `sessions` per devin.toml `[[session_registry]]`.
    pub table: String,
}

impl SqliteSessionsDb {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        SqliteSessionsDb {
            path: path.into(),
            table: "sessions".into(),
        }
    }

    fn open(&self) -> Result<Connection, PollError> {
        let path_str = self.path.to_string_lossy().into_owned();
        // Attempt 1: plain read-only (WAL-aware).
        let uri = format!("file:{}?mode=ro", path_str);
        if let Ok(c) = Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        ) {
            return Ok(c);
        }
        // Attempt 2: immutable snapshot (no shm needed).
        let uri = format!("file:{}?mode=ro&immutable=1", path_str);
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|e| PollError::new(format!("sessions.db open failed: {e}")))
    }
}

/// Columns we are allowed to read — pinned by adapters/agents/devin.toml
/// (`cols = { id, dir, activity, hidden }`). Anything else is schema
/// drift we deliberately do NOT touch.
const PINNED_COLS: &[(&str, &str)] = &[
    ("id", "id"),
    ("working_directory", "working_directory"),
    ("last_activity_at", "last_activity_at"),
    ("hidden", "hidden"),
];

impl SessionsDb for SqliteSessionsDb {
    fn rows(&self) -> Result<Vec<DevinSessionRow>, PollError> {
        let conn = self.open()?;

        // Table existence (name is config-pinned but verify anyway).
        let table_exists: bool = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                rusqlite::params![self.table],
                |r| r.get(0),
            )
            .map_err(|e| PollError::new(format!("sessions.db schema probe: {e}")))?;
        if !table_exists {
            return Err(PollError::new(format!(
                "sessions.db has no table '{}'",
                self.table
            )));
        }

        // Schema drift tolerance: introspect and select ONLY pinned
        // columns that actually exist.
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({})", self.table))
            .map_err(|e| PollError::new(format!("PRAGMA table_info: {e}")))?;
        let present: std::collections::HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| PollError::new(format!("PRAGMA table_info rows: {e}")))?
            .filter_map(|r| r.ok())
            .collect();

        let mut exprs: Vec<String> = Vec::new();
        for (alias, col) in PINNED_COLS {
            if present.contains(*col) {
                exprs.push(format!("\"{col}\" AS \"{alias}\""));
            }
        }
        if exprs.is_empty() {
            // No pinned column survived drift — degrade to empty, not error.
            return Ok(Vec::new());
        }
        // `working_directory` is the only column we cannot synthesize;
        // without it every row is unusable for leasing → empty result.
        if !present.contains("working_directory") {
            return Ok(Vec::new());
        }

        let sql = format!("SELECT {} FROM \"{}\"", exprs.join(", "), self.table);
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| PollError::new(format!("sessions SELECT: {e}")))?;
        let col_count = stmt.column_count();
        // Resolve output column names up front — `query_map` holds a
        // mutable borrow of `stmt`, so the closure cannot re-query it.
        let col_names: Vec<String> = (0..col_count)
            .map(|i| stmt.column_name(i).unwrap_or("").to_string())
            .collect();

        let rows = stmt
            .query_map([], |row| {
                let mut out = DevinSessionRow::default();
                for i in 0..col_count {
                    let name = col_names[i].as_str();
                    let v: SqlValue = row.get(i)?;
                    match name {
                        "id" => out.id = sql_text(&v),
                        "working_directory" => out.working_directory = sql_text(&v),
                        "last_activity_at" => out.last_activity_ms = activity_to_unix_ms(&v),
                        "hidden" => out.hidden = sql_bool(&v),
                        _ => {}
                    }
                }
                Ok(out)
            })
            .map_err(|e| PollError::new(format!("sessions query: {e}")))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| PollError::new(format!("sessions row decode: {e}")))?);
        }
        Ok(out)
    }
}

fn sql_text(v: &SqlValue) -> Option<String> {
    match v {
        SqlValue::Text(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        SqlValue::Integer(i) => Some(i.to_string()),
        SqlValue::Real(f) => Some(f.to_string()),
        _ => None,
    }
}

fn sql_bool(v: &SqlValue) -> Option<bool> {
    match v {
        SqlValue::Integer(i) => Some(*i != 0),
        SqlValue::Real(f) => Some(*f != 0.0),
        SqlValue::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" | "" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `last_activity_at` is schema-volatile in type too: accept INTEGER
/// (epoch secs or millis — disambiguated by magnitude), REAL, or
/// numeric TEXT. ISO-8601 text degrades to `None` (still emits the
/// session; recency is then unknown, not wrong).
fn activity_to_unix_ms(v: &SqlValue) -> Option<i64> {
    let raw: f64 = match v {
        SqlValue::Integer(i) => *i as f64,
        SqlValue::Real(f) => *f,
        SqlValue::Text(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if raw <= 0.0 {
        return None;
    }
    // Heuristic: unix seconds are ~1.7e9; millis ~1.7e12. Anything below
    // 1e11 is treated as seconds (covers dates back to ~year 5138 in
    // seconds, and all realistic millis values are far above it).
    let ms = if raw < 100_000_000_000.0 {
        raw * 1000.0
    } else {
        raw
    };
    Some(ms as i64)
}

/// Filesystem lock-dir scan: `session_locks/*.lock` → slug + PID.
pub struct FsLockSource {
    pub dir: PathBuf,
}

impl FsLockSource {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FsLockSource { dir: dir.into() }
    }
}

impl LockSource for FsLockSource {
    fn locks(&self) -> Result<Vec<SessionLock>, PollError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(e) => e,
            // Missing lock dir = no locks, not an error.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(PollError::new(format!(
                    "session_locks read_dir {}: {e}",
                    self.dir.display()
                )))
            }
        };
        let mut out = Vec::new();
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("lock") {
                continue;
            }
            let slug = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if slug.is_empty() {
                continue;
            }
            // Lock contents are agent-private; parse tolerantly — a
            // bare PID, or JSON carrying a "pid" field. Anything else
            // yields pid=None (liveness Unknown, never Dead-by-default).
            let pid = std::fs::read_to_string(&path)
                .ok()
                .and_then(|c| parse_lock_pid(&c));
            out.push(SessionLock { slug, pid });
        }
        Ok(out)
    }
}

/// Tolerant lock-content parse: `"12345"` or `{"pid":12345,...}`.
fn parse_lock_pid(content: &str) -> Option<u32> {
    let t = content.trim();
    if let Ok(p) = t.parse::<u32>() {
        return Some(p);
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
        return v
            .get("pid")
            .and_then(|p| p.as_u64())
            .and_then(|p| u32::try_from(p).ok());
    }
    None
}

// ---------------------------------------------------------------------------
// Poller
// ---------------------------------------------------------------------------

/// Devin session poller: sessions.db rows (non-hidden) + lock-file PID
/// liveness. Emits `AgentSession` records; `state` encodes liveness:
/// - `"active"`    — lock PID alive.
/// - `"crashed"`   — lock file exists but its PID is dead (§26.4).
/// - `"unknown"`   — PID present but liveness undecidable.
/// - `"db_only"`   — registry row with no lock correlation.
pub struct DevinPoller {
    pub db: Arc<dyn SessionsDb>,
    pub locks: Arc<dyn LockSource>,
    pub pid_probe: Arc<dyn PidProbe>,
}

impl DevinPoller {
    pub fn new(
        db: Arc<dyn SessionsDb>,
        locks: Arc<dyn LockSource>,
        pid_probe: Arc<dyn PidProbe>,
    ) -> Self {
        DevinPoller { db, locks, pid_probe }
    }

    /// Production constructor for the default CLI location.
    pub fn for_home(home: &Path) -> Self {
        let cli = home.join(DEFAULT_DEVIN_CLI_DIR);
        DevinPoller::new(
            Arc::new(SqliteSessionsDb::new(cli.join("sessions.db"))),
            Arc::new(FsLockSource::new(cli.join("session_locks"))),
            Arc::new(super::ProcPidProbe),
        )
    }
}

impl SessionPoller for DevinPoller {
    fn name(&self) -> &'static str {
        "devin"
    }

    fn poll(&self) -> PollReport {
        let mut report = PollReport::default();

        let rows = match self.db.rows() {
            Ok(r) => r,
            Err(e) => {
                report
                    .warnings
                    .push(format!("sessions.db unreadable: {e}"));
                Vec::new()
            }
        };

        // Lock map keyed by slug; correlate slug → session id.
        let lock_map: HashMap<String, SessionLock> = match self.locks.locks() {
            Ok(ls) => ls.into_iter().map(|l| (l.slug.clone(), l)).collect(),
            Err(e) => {
                report
                    .warnings
                    .push(format!("session_locks unreadable: {e}"));
                HashMap::new()
            }
        };

        let mut matched_slugs: Vec<&str> = Vec::new();
        for row in &rows {
            // `hidden` truthy → session hidden from listings; skip.
            if row.hidden == Some(true) {
                continue;
            }
            let Some(dir) = row
                .working_directory
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
            else {
                report.warnings.push(
                    "sessions.db row without working_directory skipped".into(),
                );
                continue;
            };

            let session_id = row.id.clone().unwrap_or_default();
            // Correlate lock by slug == session id (documented pairing).
            let lock = if session_id.is_empty() {
                None
            } else {
                lock_map.get(&session_id)
            };
            if let Some(l) = lock {
                matched_slugs.push(l.slug.as_str());
            }

            let (pid, state) = match lock.and_then(|l| l.pid) {
                Some(p) => {
                    let st = match self.pid_probe.liveness_for(p, "devin") {
                        PidLiveness::Alive => "active",
                        PidLiveness::Dead => "crashed",
                        PidLiveness::Unknown => "unknown",
                    };
                    (Some(p), st)
                }
                None => (None, "db_only"),
            };

            report.sessions.push(AgentSession {
                agent: "devin".into(),
                session_id: session_id.clone(),
                state: state.into(),
                worktree: None,
                cwd: Some(PathBuf::from(dir)),
                registry: RegistryKind::DevinSessionsDb,
                pid,
                last_activity: Timestamp::from_millis(row.last_activity_ms.unwrap_or(0)),
            });
        }

        // Locks whose PID is alive but which match NO db row: the session
        // may predate the db row or live outside it — we cannot lease a
        // path we don't know, so record the gap for observability.
        let unmatched_alive = lock_map
            .values()
            .filter(|l| {
                !matched_slugs.contains(&l.slug.as_str())
                    && l.pid
                        .map(|p| {
                            self.pid_probe.liveness_for(p, "devin") == PidLiveness::Alive
                        })
                        .unwrap_or(false)
            })
            .count();
        if unmatched_alive > 0 {
            report.warnings.push(format!(
                "{unmatched_alive} live session_locks/*.lock unmatched to sessions.db rows (no cwd known)"
            ));
        }

        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::pollers::{PollReport, PidLiveness};
    use std::sync::Mutex;

    // ----- fakes -----

    struct FakeDb(Mutex<Result<Vec<DevinSessionRow>, PollError>>);
    impl SessionsDb for FakeDb {
        fn rows(&self) -> Result<Vec<DevinSessionRow>, PollError> {
            let guard = self.0.lock().unwrap();
            match &*guard {
                Ok(rows) => Ok(rows.clone()),
                Err(e) => Err(PollError::new(e.to_string())),
            }
        }
    }

    struct FakeLocks(Mutex<Vec<SessionLock>>);
    impl LockSource for FakeLocks {
        fn locks(&self) -> Result<Vec<SessionLock>, PollError> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    struct FakePids(HashMap<u32, PidLiveness>);
    impl PidProbe for FakePids {
        fn liveness(&self, pid: u32) -> PidLiveness {
            self.0.get(&pid).copied().unwrap_or(PidLiveness::Unknown)
        }
    }

    fn row(id: &str, dir: &str) -> DevinSessionRow {
        DevinSessionRow {
            id: Some(id.into()),
            working_directory: Some(dir.into()),
            last_activity_ms: Some(1_700_000_000_000),
            hidden: Some(false),
        }
    }

    fn poller(
        rows: Vec<DevinSessionRow>,
        locks: Vec<SessionLock>,
        pids: &[(u32, PidLiveness)],
    ) -> DevinPoller {
        DevinPoller::new(
            Arc::new(FakeDb(Mutex::new(Ok(rows)))),
            Arc::new(FakeLocks(Mutex::new(locks))),
            Arc::new(FakePids(pids.iter().copied().collect())),
        )
    }

    #[test]
    fn emits_nonhidden_sessions_with_dead_lock_as_crashed() {
        let p = poller(
            vec![
                row("s-live", "/repo/a"),
                row("s-dead", "/repo/b"),
                DevinSessionRow {
                    hidden: Some(true),
                    ..row("s-hidden", "/repo/c")
                },
            ],
            vec![
                SessionLock {
                    slug: "s-live".into(),
                    pid: Some(100),
                },
                SessionLock {
                    slug: "s-dead".into(),
                    pid: Some(200),
                },
            ],
            &[(100, PidLiveness::Alive), (200, PidLiveness::Dead)],
        );
        let r: PollReport = p.poll();
        assert_eq!(r.sessions.len(), 2, "hidden row must be skipped");
        let live = r
            .sessions
            .iter()
            .find(|s| s.session_id == "s-live")
            .unwrap();
        assert_eq!(live.state, "active");
        assert_eq!(live.pid, Some(100));
        assert_eq!(live.registry, RegistryKind::DevinSessionsDb);
        assert_eq!(live.cwd.as_deref(), Some(Path::new("/repo/a")));
        let dead = r
            .sessions
            .iter()
            .find(|s| s.session_id == "s-dead")
            .unwrap();
        assert_eq!(dead.state, "crashed");
        assert_eq!(dead.pid, Some(200));
    }

    #[test]
    fn db_error_degrades_to_warning_not_panic() {
        let p = DevinPoller::new(
            Arc::new(FakeDb(Mutex::new(Err(PollError::new("no such table"))))),
            Arc::new(FakeLocks(Mutex::new(vec![]))),
            Arc::new(FakePids(HashMap::new())),
        );
        let r = p.poll();
        assert!(r.sessions.is_empty());
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("sessions.db"));
    }

    #[test]
    fn row_without_working_directory_is_skipped_with_warning() {
        let mut bad = row("s-nodir", "");
        bad.working_directory = None;
        let p = poller(vec![bad], vec![], &[]);
        let r = p.poll();
        assert!(r.sessions.is_empty());
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn parse_lock_pid_tolerant() {
        assert_eq!(parse_lock_pid("12345\n"), Some(12345));
        assert_eq!(parse_lock_pid(r#"{"pid":777,"slug":"x"}"#), Some(777));
        assert_eq!(parse_lock_pid("not a pid"), None);
        assert_eq!(parse_lock_pid(""), None);
    }

    // ----- real rusqlite fixture -----

    /// Build a real sessions.db in a tempdir — proves the SQL path,
    /// read-only open, and schema-drift tolerance end to end.
    #[test]
    fn sqlite_db_real_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sessions.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "CREATE TABLE sessions (id TEXT, working_directory TEXT,
                 last_activity_at INTEGER, hidden INTEGER, extra_col TEXT)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sessions VALUES ('s1','/repo/x',1700000000,0,'ignored')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sessions VALUES ('s2','/repo/y',1700000000000,1,NULL)",
                [],
            )
            .unwrap();
        }
        let db = SqliteSessionsDb::new(&db_path);
        let rows = db.rows().unwrap();
        assert_eq!(rows.len(), 2);
        let s1 = rows.iter().find(|r| r.id.as_deref() == Some("s1")).unwrap();
        assert_eq!(s1.working_directory.as_deref(), Some("/repo/x"));
        // 1700000000 is epoch SECONDS → normalized to millis.
        assert_eq!(s1.last_activity_ms, Some(1_700_000_000_000));
        assert_eq!(s1.hidden, Some(false));
        let s2 = rows.iter().find(|r| r.id.as_deref() == Some("s2")).unwrap();
        // already millis → unchanged.
        assert_eq!(s2.last_activity_ms, Some(1_700_000_000_000));
        assert_eq!(s2.hidden, Some(true));
    }

    #[test]
    fn sqlite_db_missing_table_errors_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("empty.db");
        Connection::open(&db_path).unwrap(); // creates empty db file
        let db = SqliteSessionsDb::new(&db_path);
        let err = db.rows().unwrap_err();
        assert!(err.to_string().contains("sessions"));
    }

    #[test]
    fn sqlite_db_missing_pinned_columns_degrades() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("drift.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            // Schema drifted: none of the pinned columns exist except dir.
            conn.execute(
                "CREATE TABLE sessions (working_directory TEXT, renamed_col TEXT)",
                [],
            )
            .unwrap();
            conn.execute("INSERT INTO sessions VALUES ('/only/dir','x')", [])
                .unwrap();
        }
        let db = SqliteSessionsDb::new(&db_path);
        let rows = db.rows().unwrap();
        // Row survives with all volatile fields None — degrade, not crash.
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].working_directory.as_deref(), Some("/only/dir"));
        assert!(rows[0].id.is_none());
        assert!(rows[0].last_activity_ms.is_none());
        assert!(rows[0].hidden.is_none());
    }

    #[test]
    fn fs_lock_source_reads_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("abc.lock"), "4321").unwrap();
        std::fs::write(dir.path().join("def.lock"), "{\"pid\":88}").unwrap();
        std::fs::write(dir.path().join("notalock.txt"), "1").unwrap();
        let src = FsLockSource::new(dir.path());
        let locks = src.locks().unwrap();
        assert_eq!(locks.len(), 2);
        let abc = locks.iter().find(|l| l.slug == "abc").unwrap();
        assert_eq!(abc.pid, Some(4321));
        let def = locks.iter().find(|l| l.slug == "def").unwrap();
        assert_eq!(def.pid, Some(88));
    }

    #[test]
    fn fs_lock_source_missing_dir_is_empty_not_error() {
        let src = FsLockSource::new("/nonexistent/hmcm-test-xyz");
        assert!(src.locks().unwrap().is_empty());
    }
}
