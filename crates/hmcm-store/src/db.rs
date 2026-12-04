//! SQLite index — rebuildable only (spec §22.2/§12.2).
//! `quick_check` on open; corruption ⇒ rebuild signal to caller.

use hmcm_core::error::HmcmError;
use rusqlite::Connection;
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

    fn open_inner(path: &Path, quick_check: bool) -> Result<(Self, bool), HmcmError> {
        if let Some(parent) = path.parent() {
            crate::journal::ensure_private_dir(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "wal_autocheckpoint", 1000)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "fullfsync", "ON")?;

        // quick_check — index is rebuildable; failure ⇒ drop+recreate
        let mut rebuilt = false;
        if quick_check {
            let qc: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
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
        conn.execute_batch(include_str!("schema.sql"))?;
        Ok((Db { conn }, rebuilt))
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }
    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}
