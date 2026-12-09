//! SQLite index — rebuildable only (spec §22.2/§12.2).
//! `quick_check` on open; corruption ⇒ rebuild signal to caller.

use hmcm_core::error::HmcmError;
use rusqlite::Connection;

/// Map a storage-engine error into the core error at this boundary,
/// preserving its message (hmcm-core stays storage-agnostic).
fn sqlite_err(e: rusqlite::Error) -> HmcmError {
    HmcmError::Storage(e.to_string())
}
use std::path::Path;

pub struct Db {
    conn: Connection,
}

impl Db {
    /// Open (creating dirs/file as needed) and apply schema.
    /// Returns (db, rebuilt) — rebuilt=true when quick_check failed and
    /// tables were dropped for JSONL rebuild.
    pub fn open(path: &Path) -> Result<(Self, bool), HmcmError> {
        Self::open_inner(path, true)
    }

    /// Open WITHOUT `PRAGMA quick_check` — pragmas + schema only.
    /// For boot-time probe opens where an O(db-size) scan would stall
    /// startup under disk pressure (index is rebuildable; the store
    /// worker runs the full checked open asynchronously — u58).
    pub fn open_fast(path: &Path) -> Result<(Self, bool), HmcmError> {
        Self::open_inner(path, false)
    }

    /// Open an existing DB read-only with a bounded busy timeout
    /// (bead 8o68; same pattern as hmcm-quarantine
    /// `open_readonly_index`). Never creates the file, writes, or
    /// quick-checks: cheap capability/schema reads only, failing
    /// fast instead of stalling behind a writer on multi-GB indexes.
    pub fn open_readonly(path: &Path, busy_timeout_ms: i64) -> Result<Connection, HmcmError> {
        let uri = format!("file:{}?mode=ro", path.display());
        let conn = Connection::open_with_flags(
            &uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(sqlite_err)?;
        conn.pragma_update(None, "busy_timeout", busy_timeout_ms)
            .map_err(sqlite_err)?;
        Ok(conn)
    }

    fn open_inner(path: &Path, quick_check: bool) -> Result<(Self, bool), HmcmError> {
        if let Some(parent) = path.parent() {
            crate::journal::ensure_private_dir(parent)?;
        }
        let conn = Connection::open(path).map_err(sqlite_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "wal_autocheckpoint", 1000)
            .map_err(sqlite_err)?;
        // Bound WAL growth when no reader pins it: autocheckpoint
        // truncates at ~256MiB instead of growing until the daemon's
        // 30-min TRUNCATE tick (or forever under a pinned reader).
        conn.pragma_update(None, "journal_size_limit", 256 * 1024 * 1024)
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "fullfsync", "ON")
            .map_err(sqlite_err)?;

        // quick_check — index is rebuildable; failure ⇒ drop+recreate
        let mut rebuilt = false;
        if quick_check {
            let qc: String = conn
                .query_row("PRAGMA quick_check", [], |r| r.get(0))
                .map_err(sqlite_err)?;
            if qc != "ok" {
                // drop all user tables; JSONL remains authority
                for t in [
                    "decisions",
                    "review_verdicts",
                    "review_requests",
                    "quarantine_entries",
                    "leases",
                    "agent_sessions",
                    "clean_ops",
                    "regret_events",
                    "category_stats",
                    "plans",
                    "candidates",
                    "meta",
                    "sweep_index",
                    "lease_records",
                ] {
                    let _ = conn.execute(&format!("DROP TABLE IF EXISTS {t}"), []);
                }
                rebuilt = true;
            }
        }
        conn.execute_batch(include_str!("schema.sql"))
            .map_err(sqlite_err)?;
        Self::migrate_review_columns(&conn)?;
        Ok((Db { conn }, rebuilt))
    }

    /// Bead 54y step 2: additive review-binding columns for pre-existing
    /// indexes (the live ~1.9G index predates them; `CREATE TABLE IF NOT
    /// EXISTS` never adds columns to an existing table). Same pattern as
    /// hmcm-quarantine `ensure_v2_columns`: ADD COLUMN, duplicate-column
    /// error ⇒ already present. Metadata-only on SQLite — no row rewrite,
    /// bounded by schema size, safe to run on every open.
    fn migrate_review_columns(conn: &Connection) -> Result<(), HmcmError> {
        for (table, col, ty) in [
            ("review_requests", "policy_version", "TEXT"),
            ("review_requests", "prompt_sha256", "TEXT"),
            ("review_requests", "binding", "TEXT"),
            ("review_requests", "reviewers_json", "TEXT"),
            ("review_requests", "approved_at", "INTEGER"),
            (
                "review_requests",
                "assurance",
                "TEXT NOT NULL DEFAULT 'same_host'",
            ),
            ("review_verdicts", "binding", "TEXT"),
        ] {
            let sql = format!("ALTER TABLE {table} ADD COLUMN {col} {ty}");
            if let Err(e) = conn.execute(&sql, []) {
                let msg = e.to_string();
                if !(msg.contains("duplicate column") || msg.contains("already exists")) {
                    return Err(HmcmError::Storage(e.to_string()));
                }
            }
        }
        Ok(())
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }
    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}
