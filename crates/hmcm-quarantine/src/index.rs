//! SQLite `quarantine_entries` index helpers.
//!
//! The SQLite DB is a REBUILDABLE INDEX — JSONL journal/ledger remain
//! authoritative (spec §12.2/§22.2). All multi-write operations run inside
//! a single `rusqlite` transaction so the index never observes a torn
//! state.
//!
//! GAP (schema v2): `hmcm-store/schema.sql` `quarantine_entries` lacks
//! columns for the §8.2 v2 fields (`fs_fsid`, `src_parent_dev`,
//! `src_parent_ino`, `volume_id`) and has no full-entry JSON column.
//! We therefore (a) `ALTER TABLE … ADD COLUMN` the missing columns
//! idempotently at open, and (b) store the complete serialized
//! [`QuarantineEntry`] in `entry_json` so reads round-trip losslessly.
//! The index is rebuildable, so extending it here is safe; a future
//! schema.sql revision should absorb these columns.

use hmcm_core::error::HmcmError;
use hmcm_core::quarantine::{QState, QuarantineEntry};
use hmcm_store::db::Db;
use rusqlite::params;

/// Map a storage-engine error into the core error at this boundary,
/// preserving its message (hmcm-core stays storage-agnostic).
fn sqlite_err(e: rusqlite::Error) -> HmcmError {
    HmcmError::Storage(e.to_string())
}

/// Ensure the v2 columns exist (idempotent — index is rebuildable).
pub fn ensure_v2_columns(conn: &mut rusqlite::Connection) -> Result<(), HmcmError> {
    for (col, ty) in [
        ("fs_fsid", "INTEGER"),
        ("src_parent_dev", "INTEGER"),
        ("src_parent_ino", "INTEGER"),
        ("volume_id", "TEXT"),
        ("entry_json", "TEXT"),
    ] {
        let sql = format!("ALTER TABLE quarantine_entries ADD COLUMN {col} {ty}");
        // duplicate-column error ⇒ already present; anything else is real.
        if let Err(e) = conn.execute(&sql, []) {
            let msg = e.to_string();
            if !(msg.contains("duplicate column") || msg.contains("already exists")) {
                return Err(HmcmError::Storage(e.to_string()));
            }
        }
    }
    Ok(())
}

/// Open the index DB and apply v2 columns. Returns the Db handle.
pub fn open_index(db_path: &std::path::Path) -> Result<Db, HmcmError> {
    let (mut db, _rebuilt) = Db::open(db_path)?;
    ensure_v2_columns(db.conn_mut())?;
    Ok(db)
}

/// Bounded wait for a WAL read snapshot on IPC read paths; past this the
/// caller gets a busy error rather than an unbounded stall (bead 2xk0).
pub const READ_BUSY_TIMEOUT_MS: i64 = 250;

/// Read-only open for IPC list/stats reads (bead 2xk0). The checked
/// `Db::open` in [`open_index`] runs `PRAGMA quick_check` plus schema
/// writes on every call, so each read could stall behind scan-persist
/// write transactions for tens of seconds. This connection uses
/// `mode=ro`, never writes or quick-checks, and fails bounded with a
/// busy error instead of blocking behind a writer.
pub fn open_readonly_index(db_path: &std::path::Path) -> Result<rusqlite::Connection, HmcmError> {
    let uri = format!("file:{}?mode=ro", db_path.display());
    let conn = rusqlite::Connection::open_with_flags(
        &uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(sqlite_err)?;
    conn.pragma_update(None, "busy_timeout", READ_BUSY_TIMEOUT_MS)
        .map_err(sqlite_err)?;
    Ok(conn)
}

/// True for SQLite busy/locked failures carried as storage text. Core no
/// longer exposes typed rusqlite errors (bead 602), so match the stable
/// SQLite extended-result text at this quarantine boundary.
pub fn is_busy(e: &HmcmError) -> bool {
    matches!(e, HmcmError::Storage(msg) if msg.contains("database is locked") || msg.contains("database table is locked") || msg.contains("busy"))
}

/// List quarantine entries (newest first) on a read-only connection,
/// optionally filtered to `state`. Malformed JSON rows are skipped for
/// list compatibility; malformed SQLite rows are errors.
pub fn list_entries_readonly(
    conn: &rusqlite::Connection,
    state: Option<&str>,
) -> Result<Vec<serde_json::Value>, HmcmError> {
    fn collect(
        stmt: &mut rusqlite::Statement<'_>,
        params: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<String>, HmcmError> {
        let mapped = stmt
            .query_map(params, |r| r.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for v in mapped {
            out.push(v.map_err(sqlite_err)?);
        }
        Ok(out)
    }
    let rows: Vec<String> = if let Some(st) = state {
        let mut stmt = conn
            .prepare(
                "SELECT entry_json FROM quarantine_entries WHERE state=?1 ORDER BY quarantined_at DESC",
            )
            .map_err(sqlite_err)?;
        collect(&mut stmt, &[&st])?
    } else {
        let mut stmt = conn
            .prepare("SELECT entry_json FROM quarantine_entries ORDER BY quarantined_at DESC")
            .map_err(sqlite_err)?;
        collect(&mut stmt, &[])?
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        if let Ok(e) = serde_json::from_str::<serde_json::Value>(&r) {
            out.push(e);
        }
    }
    Ok(out)
}

fn entry_json(e: &QuarantineEntry) -> Result<String, HmcmError> {
    Ok(serde_json::to_string(e)?)
}

/// Insert or replace a quarantine entry row. `journal_seqs`/`manifest`/
/// `volume` are stored both as typed JSON columns (schema shape) and the
/// full entry is kept in `entry_json`.
pub fn upsert_entry(conn: &mut rusqlite::Connection, e: &QuarantineEntry) -> Result<(), HmcmError> {
    ensure_v2_columns(conn)?;
    let manifest_json = serde_json::to_string(&e.manifest)?;
    let journal_seqs = serde_json::to_string(&e.journal_seqs)?;
    let volume_json = serde_json::to_string(&e.volume)?;
    let ej = entry_json(e)?;
    let volume_id = volume_json.clone(); // volume_id column = serialized VolumeKey (GAP: no separate id)

    conn.execute(
        "INSERT INTO quarantine_entries
           (id, plan_id, seq, original_path, quarantine_path, volume_key,
            bytes, reason, tier_at_scan, evidence_hash, manifest_json,
            state, journal_seqs, quarantined_at, expires_at, restored_at,
            purged_at, fs_fsid, src_parent_dev, src_parent_ino, volume_id,
            entry_json)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,
                 ?18,?19,?20,?21,?22)
         ON CONFLICT(id) DO UPDATE SET
            plan_id=excluded.plan_id, seq=excluded.seq,
            original_path=excluded.original_path,
            quarantine_path=excluded.quarantine_path,
            volume_key=excluded.volume_key, bytes=excluded.bytes,
            reason=excluded.reason, tier_at_scan=excluded.tier_at_scan,
            evidence_hash=excluded.evidence_hash,
            manifest_json=excluded.manifest_json, state=excluded.state,
            journal_seqs=excluded.journal_seqs,
            quarantined_at=excluded.quarantined_at,
            expires_at=excluded.expires_at,
            restored_at=excluded.restored_at, purged_at=excluded.purged_at,
            fs_fsid=excluded.fs_fsid, src_parent_dev=excluded.src_parent_dev,
            src_parent_ino=excluded.src_parent_ino,
            volume_id=excluded.volume_id, entry_json=excluded.entry_json",
        params![
            e.id,
            e.plan_id,
            e.seq as i64,
            e.original_path.to_string_lossy().to_string(),
            e.quarantine_path.to_string_lossy().to_string(),
            volume_json,
            e.bytes as i64,
            e.reason,
            e.tier_at_scan.as_str(),
            e.evidence_hash,
            manifest_json,
            e.state.as_str(),
            journal_seqs,
            e.quarantined_at.as_millis(),
            e.expires_at.as_millis(),
            e.restored_at.map(|t| t.as_millis()),
            e.purged_at.map(|t| t.as_millis()),
            e.fs_fsid as i64,
            e.src_parent_dev as i64,
            e.src_parent_ino as i64,
            volume_id,
            ej,
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Fetch a full entry by id (from `entry_json`; falls back to reconstructing
/// from typed columns is NOT attempted — entry_json is always written).
pub fn get_entry(
    conn: &rusqlite::Connection,
    id: &str,
) -> Result<Option<QuarantineEntry>, HmcmError> {
    let mut stmt = conn
        .prepare("SELECT entry_json FROM quarantine_entries WHERE id = ?1")
        .map_err(sqlite_err)?;
    let mut rows = stmt.query(params![id]).map_err(sqlite_err)?;
    match rows.next().map_err(sqlite_err)? {
        Some(r) => {
            let j: String = r.get(0).map_err(sqlite_err)?;
            Ok(Some(serde_json::from_str(&j)?))
        }
        None => Ok(None),
    }
}

/// Current indexed state string for an entry (e.g. "quarantined").
pub fn get_state(conn: &rusqlite::Connection, id: &str) -> Result<Option<String>, HmcmError> {
    let mut stmt = conn
        .prepare("SELECT state FROM quarantine_entries WHERE id = ?1")
        .map_err(sqlite_err)?;
    let mut rows = stmt.query(params![id]).map_err(sqlite_err)?;
    match rows.next().map_err(sqlite_err)? {
        Some(r) => Ok(Some(r.get(0).map_err(sqlite_err)?)),
        None => Ok(None),
    }
}

/// Update lifecycle state (+ optional timestamps) without touching other
/// fields. Uses entry_json as the source of truth when present.
pub fn set_state(
    conn: &mut rusqlite::Connection,
    id: &str,
    state: QState,
    restored_at: Option<hmcm_core::clock::Timestamp>,
    purged_at: Option<hmcm_core::clock::Timestamp>,
) -> Result<(), HmcmError> {
    ensure_v2_columns(conn)?;
    // Prefer updating the full entry_json so all fields stay consistent.
    if let Some(mut e) = get_entry(conn, id)? {
        e.state = state;
        if let Some(t) = restored_at {
            e.restored_at = Some(t);
        }
        if let Some(t) = purged_at {
            e.purged_at = Some(t);
        }
        return upsert_entry(conn, &e);
    }
    // No entry_json (legacy row) — update the state column only.
    conn.execute(
        "UPDATE quarantine_entries SET state = ?1 WHERE id = ?2",
        params![state.as_str(), id],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Sum of `bytes` for entries in `states` on `volume_key` — the capacity
/// gate input (spec §8.3 rule 0). `volume_key` is the serialized
/// VolumeKey JSON (as stored in `volume_key` column).
pub fn volume_bytes(
    conn: &rusqlite::Connection,
    volume_key_json: &str,
    states: &[&str],
) -> Result<u64, HmcmError> {
    let placeholders = states.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT COALESCE(SUM(bytes),0) FROM quarantine_entries
         WHERE volume_key = ?1 AND state IN ({placeholders})"
    );
    let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
    let mut v: Vec<&str> = Vec::with_capacity(states.len() + 1);
    v.push(volume_key_json);
    v.extend_from_slice(states);
    let total: i64 = stmt
        .query_row(rusqlite::params_from_iter(v), |r| r.get(0))
        .map_err(sqlite_err)?;
    Ok(total.max(0) as u64)
}

/// Count of live entries on a volume (for metadata-overhead accounting).
pub fn volume_entry_count(
    conn: &rusqlite::Connection,
    volume_key_json: &str,
) -> Result<u64, HmcmError> {
    let v: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM quarantine_entries
             WHERE volume_key = ?1 AND state IN ('quarantined','move_in_progress','intent')",
            params![volume_key_json],
            |r| r.get(0),
        )
        .map_err(sqlite_err)?;
    Ok(v.max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::fingerprint::PathFingerprint;
    use hmcm_core::quarantine::{EntryManifest, QState, QuarantineEntry};
    use hmcm_core::verdict::Tier;
    use hmcm_core::volume::VolumeKey;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    fn fixture_entry(id: &str) -> QuarantineEntry {
        QuarantineEntry {
            id: id.to_string(),
            plan_id: "plan-1".to_string(),
            seq: 1,
            original_path: PathBuf::from("/tmp/src/file.bin"),
            quarantine_path: PathBuf::from("/tmp/q/file.bin"),
            volume: VolumeKey {
                fstypename: "apfs".to_string(),
                mount_uuid: None,
                container_id: None,
                mount_point_display: None,
            },
            fs_fsid: 1,
            src_parent_dev: 2,
            src_parent_ino: 3,
            bytes: 42,
            reason: "test".to_string(),
            tier_at_scan: Tier::Safe,
            evidence_hash: "abc".to_string(),
            manifest: EntryManifest {
                file_count: 1,
                dir_count: 0,
                allocated_bytes: 42,
                private_bytes_est: None,
                newest_mtime_ns: 0,
                oldest_mtime_ns: 0,
                root_fingerprint: PathFingerprint {
                    canonical_path: PathBuf::from("/tmp/src/file.bin"),
                    identity: None,
                    size_bytes: 42,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    link_id: None,
                    computed_at: hmcm_core::clock::Timestamp(0),
                },
                entries_merkle: None,
                sampled: false,
            },
            state: QState::Quarantined,
            journal_seqs: vec![1],
            quarantined_at: hmcm_core::clock::Timestamp(1_000),
            expires_at: hmcm_core::clock::Timestamp(2_000),
            restored_at: None,
            purged_at: None,
        }
    }

    // Bead 2xk0 regression: the read-only list must not take the
    // writer's EXCLUSIVE lock (i.e. the checked `Db::open` path with
    // quick_check + schema writes). `open_readonly_index` uses a
    // `mode=ro` connection, so WAL readers proceed concurrently and
    // never queue behind the store worker's write transactions.
    #[test]
    fn readonly_list_not_blocked_by_writer_lock() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.sqlite");
        let (mut db, _) = Db::open(&db_path).unwrap();
        ensure_v2_columns(db.conn_mut()).unwrap();
        upsert_entry(db.conn_mut(), &fixture_entry("q-busy-1")).unwrap();
        drop(db);

        // Hold an EXCLUSIVE write transaction from a second connection.
        let writer = rusqlite::Connection::open(&db_path).unwrap();
        writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
        writer
            .execute(
                "INSERT INTO meta (key, value) VALUES ('probe', '1') \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [],
            )
            .unwrap();

        let started = Instant::now();
        let conn = open_readonly_index(&db_path).unwrap();
        let rows = list_entries_readonly(&conn, None).unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "read-only list stalled behind the writer lock for {elapsed:?}"
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "q-busy-1");

        writer.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn readonly_open_rejects_missing_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("missing.sqlite");
        let r = open_readonly_index(&db_path);
        assert!(r.is_err(), "mode=ro open must not create a missing index");
    }
}
