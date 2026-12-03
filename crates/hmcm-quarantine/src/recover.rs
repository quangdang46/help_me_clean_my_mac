//! Crash-recovery reconciliation glue for the quarantine txn (spec §8.1
//! matrix; store's `recover::reconcile_journal` does the pure
//! classification — this module APPLIES the quarantine-specific actions).
//!
//! Exact matrix (intent without commit):
//! | fs state                | resolution                                  |
//! |-------------------------|---------------------------------------------|
//! | src exists, dst absent  | ABORTED — mark failed                       |
//! | src absent, dst exists  | moved → write missing qcommit + index it    |
//! | both exist              | AMBIGUOUS → state=unknown, alert, NEITHER   |
//! | neither exists          | CRITICAL → manual review, alert             |
//!
//! With commit already recorded → consistent (no action).

use std::path::{Path, PathBuf};

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::quarantine::{QState, QuarantineEntry};
use hmcm_core::traits::NotifyOps;
use hmcm_store::journal::{self, JournalRecord};
use hmcm_store::recover::{self, FsProbe};
use serde_json::{Map, Value};

use crate::audit::QAudit;
use crate::index;

/// The §8.1 decision for one (src_exists, dst_exists, journal) triple.
/// Pure — unit-tested exhaustively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatrixResolution {
    /// src exists, dst absent, no commit → not-started → mark ABORTED
    Aborted,
    /// src absent, dst exists, no commit → moved → write commit + index
    MovedUncommitted,
    /// both exist → AMBIGUOUS → state=unknown, alert, touch NEITHER
    Ambiguous,
    /// neither exists → CRITICAL → manual review required
    NeitherExists,
    /// commit already recorded → consistent
    Committed,
    /// abort already recorded → consistent (already aborted)
    AbortedRecorded,
}

/// Apply the §8.1 matrix. `has_commit`/`has_abort` refer to records for
/// THIS entry_id only.
pub fn matrix_resolution(
    src_exists: bool,
    dst_exists: bool,
    has_commit: bool,
    has_abort: bool,
) -> MatrixResolution {
    if has_commit {
        MatrixResolution::Committed
    } else if has_abort {
        MatrixResolution::AbortedRecorded
    } else {
        match (src_exists, dst_exists) {
            (true, false) => MatrixResolution::Aborted,
            (false, true) => MatrixResolution::MovedUncommitted,
            (true, true) => MatrixResolution::Ambiguous,
            (false, false) => MatrixResolution::NeitherExists,
        }
    }
}

/// FsProbe over the real filesystem (lstat existence, canonicalize).
pub struct SysFsProbe;

impl FsProbe for SysFsProbe {
    fn exists(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }
    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(path).ok()
    }
}

/// One reconciliation action report (for daemon_started.recovery_report
/// and tests).
#[derive(Clone, Debug)]
pub struct QRecoveryAction {
    pub entry_id: String,
    pub resolution: MatrixResolution,
    pub intent_seq: u64,
    pub commit_seq: Option<u64>,
}

/// Reconcile quarantine journal records against fs state and APPLY the
/// resolutions (write missing commits, update index states, alert).
///
/// `notify` is optional — Ambiguous/NeitherExists ALWAYS alert when a
/// NotifyOps is wired.
pub fn reconcile_quarantine(
    journal_path: &Path,
    probe: &dyn FsProbe,
    audit: &mut dyn QAudit,
    db: &mut rusqlite::Connection,
    clock: &dyn Clock,
    notify: Option<&dyn NotifyOps>,
) -> Result<Vec<QRecoveryAction>, HmcmError> {
    // 1. file-level classification (torn tail already truncated by
    //    Journal::open at store boot; read_all stops at first bad line)
    let records = journal::read_all(journal_path).unwrap_or_default();

    // 2. group qintent/qcommit/qabort records by entry_id
    let mut by_entry: std::collections::BTreeMap<String, Vec<&JournalRecord>> =
        std::collections::BTreeMap::new();
    for r in &records {
        if !matches!(r.kind.as_str(), "qintent" | "qcommit" | "qabort") {
            continue;
        }
        if let Some(id) = r.payload.get("entry_id").and_then(|v| v.as_str()) {
            by_entry.entry(id.to_string()).or_default().push(r);
        }
    }

    let mut actions = Vec::new();
    for (entry_id, recs) in by_entry {
        let intent = match recs.iter().find(|r| r.kind == "qintent") {
            Some(i) => *i,
            None => continue,
        };
        let has_commit = recs.iter().any(|r| r.kind == "qcommit");
        let has_abort = recs.iter().any(|r| r.kind == "qabort");
        if has_commit || has_abort {
            continue; // consistent — nothing to reconcile
        }

        let original = intent
            .payload
            .get("original")
            .and_then(|v| v.as_str())
            .map(PathBuf::from);
        let quarantine_path = intent
            .payload
            .get("quarantine_path")
            .and_then(|v| v.as_str())
            .map(PathBuf::from);

        let src_exists = original.as_ref().map(|p| probe.exists(p)).unwrap_or(false);
        let dst_exists = quarantine_path
            .as_ref()
            .map(|p| probe.exists(p))
            .unwrap_or(false);

        let resolution = matrix_resolution(src_exists, dst_exists, false, false);
        let mut commit_seq = None;

        match resolution {
            MatrixResolution::Aborted => {
                // not-started → mark aborted (index state=failed)
                index::set_state(db, &entry_id, QState::Failed, None, None)?;
                let mut p = Map::new();
                p.insert("entry_id".into(), Value::String(entry_id.clone()));
                p.insert("seq_ref".into(), Value::from(intent.seq));
                p.insert("result".into(), Value::String("aborted".into()));
                p.insert(
                    "reason".into(),
                    Value::String("recovery: src intact, dst absent".into()),
                );
                let _ = audit.journal_authoritative("qabort", p);
            }
            MatrixResolution::MovedUncommitted => {
                // moved but commit lost → write the missing commit + index
                let mut p = Map::new();
                p.insert("entry_id".into(), Value::String(entry_id.clone()));
                p.insert("seq_ref".into(), Value::from(intent.seq));
                p.insert("result".into(), Value::String("moved".into()));
                p.insert("moved_at".into(), Value::from(clock.wall().as_millis()));
                p.insert("recovered".into(), Value::Bool(true));
                commit_seq = audit.journal_authoritative("qcommit", p).ok();
                // reconstruct + index the entry (intent payload carries
                // the full seed fields — see txn::intent_payload)
                if let Some(e) = entry_from_intent(intent, commit_seq.unwrap_or(0)) {
                    let mut e = e;
                    e.state = QState::Quarantined;
                    e.journal_seqs = vec![intent.seq];
                    if let Some(cs) = commit_seq {
                        e.journal_seqs.push(cs);
                    }
                    index::upsert_entry(db, &e)?;
                }
            }
            MatrixResolution::Ambiguous => {
                // both exist → state=unknown, alert, touch NEITHER
                index::set_state(db, &entry_id, QState::Unknown, None, None)?;
                if let Some(n) = notify {
                    let _ = n.notify(
                        "hmcm quarantine",
                        &format!(
                            "AMBIGUOUS quarantine state for {entry_id}: src and dst both exist — manual review required"
                        ),
                    );
                }
            }
            MatrixResolution::NeitherExists => {
                // CRITICAL → manual review, alert
                index::set_state(db, &entry_id, QState::Unknown, None, None)?;
                if let Some(n) = notify {
                    let _ = n.notify(
                        "hmcm quarantine",
                        &format!(
                            "CRITICAL: quarantine entry {entry_id} vanished from both src and dst — manual review required"
                        ),
                    );
                }
            }
            MatrixResolution::Committed | MatrixResolution::AbortedRecorded => {}
        }

        actions.push(QRecoveryAction {
            entry_id,
            resolution,
            intent_seq: intent.seq,
            commit_seq,
        });
    }
    Ok(actions)
}

/// Reconstruct a QuarantineEntry from a qintent payload (fields written
/// by txn::intent_payload). Returns None when mandatory fields absent.
fn entry_from_intent(intent: &JournalRecord, commit_seq: u64) -> Option<QuarantineEntry> {
    let p = &intent.payload;
    let get_s = |k: &str| p.get(k).and_then(|v| v.as_str()).map(String::from);
    let get_u64 = |k: &str| p.get(k).and_then(|v| v.as_u64());

    let original_path = PathBuf::from(get_s("original")?);
    let quarantine_path = PathBuf::from(get_s("quarantine_path")?);
    let volume: hmcm_core::volume::VolumeKey =
        serde_json::from_value(p.get("volume").cloned().unwrap_or(Value::Null)).ok()?;
    let manifest: hmcm_core::quarantine::EntryManifest =
        serde_json::from_value(p.get("manifest").cloned().unwrap_or(Value::Null)).ok()?;
    let tier_at_scan = get_s("tier_at_scan")
        .and_then(|s| serde_json::from_value::<hmcm_core::verdict::Tier>(Value::String(s)).ok())
        .unwrap_or(hmcm_core::verdict::Tier::Uncertain);

    Some(QuarantineEntry {
        id: get_s("entry_id")?,
        plan_id: get_s("plan_id").unwrap_or_default(),
        seq: p.get("seq").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        original_path,
        quarantine_path,
        volume,
        fs_fsid: get_u64("fs_fsid").unwrap_or(0),
        src_parent_dev: get_u64("src_parent_dev").unwrap_or(0),
        src_parent_ino: get_u64("src_parent_ino").unwrap_or(0),
        bytes: get_u64("bytes").unwrap_or(0),
        reason: get_s("reason").unwrap_or_default(),
        tier_at_scan,
        evidence_hash: get_s("evidence_hash").unwrap_or_default(),
        manifest,
        state: QState::Quarantined,
        journal_seqs: vec![intent.seq, commit_seq],
        quarantined_at: hmcm_core::clock::Timestamp(get_u64("quarantined_at").unwrap_or(0) as i64),
        expires_at: hmcm_core::clock::Timestamp(get_u64("expires_at").unwrap_or(0) as i64),
        restored_at: None,
        purged_at: None,
    })
}

/// Convenience: wrap store's FsProbe requirements — returns true when any
/// unresolved intent is blocking (delegates to store's classifier).
pub fn blocking(recovery: &recover::JournalRecovery) -> bool {
    recover::has_blocking_recovery(recovery)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_all_cells() {
        // committed/aborted short-circuit
        assert_eq!(
            matrix_resolution(true, true, true, false),
            MatrixResolution::Committed
        );
        assert_eq!(
            matrix_resolution(false, false, true, false),
            MatrixResolution::Committed
        );
        assert_eq!(
            matrix_resolution(true, false, false, true),
            MatrixResolution::AbortedRecorded
        );
        // the four live cells
        assert_eq!(
            matrix_resolution(true, false, false, false),
            MatrixResolution::Aborted
        );
        assert_eq!(
            matrix_resolution(false, true, false, false),
            MatrixResolution::MovedUncommitted
        );
        assert_eq!(
            matrix_resolution(true, true, false, false),
            MatrixResolution::Ambiguous
        );
        assert_eq!(
            matrix_resolution(false, false, false, false),
            MatrixResolution::NeitherExists
        );
    }

    #[test]
    fn sys_probe_exists() {
        let p = SysFsProbe;
        assert!(p.exists(Path::new("/")));
        assert!(!p.exists(Path::new("/definitely/not/here-xyz")));
        assert!(p.canonical(Path::new("/")).is_some());
    }
}
