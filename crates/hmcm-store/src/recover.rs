//! Crash recovery / reconciliation on open (spec §12.4, bead 8mq).
//!
//! Store performs the FILE-level parts: torn-tail truncation, journal
//! replay classification, quick_check. Filesystem-state reconciliation
//! (does src exist? does dst exist?) is injected by the caller via
//! `FsProbe` — quarantine/exec owns the real fs checks.

use hmcm_core::error::HmcmError;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::journal::{self, JournalRecord};

/// Fs-state probe injected by caller (quarantine/exec implements against
/// real PAL; tests implement against FakeFs).
pub trait FsProbe: Send + Sync {
    /// Does this path exist right now (lstat, no-follow)?
    fn exists(&self, path: &Path) -> bool;
    /// canonicalize if possible
    fn canonical(&self, path: &Path) -> Option<PathBuf>;
}

/// One journal intent awaiting reconciliation.
#[derive(Clone, Debug, Serialize)]
pub struct RecoveredIntent {
    pub entry_id: String,
    pub op_id: Option<String>,
    pub kind: String,
    pub original: Option<PathBuf>,
    pub quarantine_path: Option<PathBuf>,
    pub intent_seq: u64,
    pub last_record_kind: String,
    /// fs/journal reconciliation outcome per spec §8.1 matrix
    pub resolution: IntentResolution,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum IntentResolution {
    /// src exists, dst absent, no commit → mark aborted
    Aborted,
    /// src absent, dst exists, no commit → write commit on reconcile
    MovedUncommitted,
    /// both exist → ambiguous `unknown`, alert, touch neither
    Unknown,
    /// neither exists → critical → manual review
    NeitherExists,
    /// commit already recorded → consistent
    Committed,
    /// intent only, nothing to do
    NotStarted,
}

/// Full recovery report emitted as `daemon_started.recovery_report`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct JournalRecovery {
    pub journal_path: PathBuf,
    pub torn_bytes_truncated: u64,
    pub records_read: u64,
    pub intents_found: u64,
    pub unresolved: Vec<RecoveredIntent>,
    pub sqlite_rebuilt: bool,
}

/// Reconcile journal records against fs state (spec §8.1 matrix + §12.4).
/// Pure classification — does NOT write commit records; caller decides.
pub fn reconcile_journal(
    journal_path: &Path,
    probe: &dyn FsProbe,
) -> Result<JournalRecovery, HmcmError> {
    let mut rep = JournalRecovery {
        journal_path: journal_path.to_path_buf(),
        ..Default::default()
    };

    // 1. read records (torn tail already handled by Journal::open at store
    //    boot; read_all stops at first bad line)
    let records = journal::read_all(journal_path).unwrap_or_default();
    rep.records_read = records.len() as u64;

    // 2. group intent-ish records by entry/op id
    //    intent kinds: qintent, intent (fd-delete), plus their commit/abort
    let mut groups: BTreeMap<String, Vec<&JournalRecord>> = BTreeMap::new();
    for r in &records {
        let id = r
            .payload
            .get("entry_id")
            .or_else(|| r.payload.get("op_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        groups.entry(id).or_default().push(r);
    }

    for (id, recs) in groups {
        let has_commit = recs
            .iter()
            .any(|r| matches!(r.kind.as_str(), "qcommit" | "commit"));
        let has_abort = recs
            .iter()
            .any(|r| matches!(r.kind.as_str(), "qabort" | "abort"));
        let intent = recs
            .iter()
            .find(|r| matches!(r.kind.as_str(), "qintent" | "intent"));
        let Some(intent) = intent else { continue };
        rep.intents_found += 1;

        let original = intent
            .payload
            .get("original")
            .or_else(|| intent.payload.get("path"))
            .and_then(|v| v.as_str())
            .map(PathBuf::from);
        let quarantine_path = intent
            .payload
            .get("quarantine_path")
            .or_else(|| intent.payload.get("dst"))
            .and_then(|v| v.as_str())
            .map(PathBuf::from);

        let resolution = if has_commit {
            IntentResolution::Committed
        } else if has_abort {
            IntentResolution::Aborted
        } else {
            // fs state decides (spec §8.1)
            let src_exists = original.as_ref().map(|p| probe.exists(p)).unwrap_or(false);
            let dst_exists = quarantine_path
                .as_ref()
                .map(|p| probe.exists(p))
                .unwrap_or(false);
            match (src_exists, dst_exists, &original, &quarantine_path) {
                (true, false, _, _) => IntentResolution::Aborted, // not-started → aborted
                (false, true, _, _) => IntentResolution::MovedUncommitted,
                (true, true, _, _) => IntentResolution::Unknown,
                (false, false, _, _) => IntentResolution::NeitherExists,
            }
        };

        rep.unresolved.push(RecoveredIntent {
            entry_id: id,
            op_id: intent
                .payload
                .get("op_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            kind: intent.kind.clone(),
            original,
            quarantine_path,
            intent_seq: intent.seq,
            last_record_kind: recs.last().map(|r| r.kind.clone()).unwrap_or_default(),
            resolution,
        });
    }
    Ok(rep)
}

/// Post-reconciliation: any `unrecorded`/`unknown` ops HALT new destructive
/// ops on that volume until reconciled (spec §9.4/§52.1).
impl IntentResolution {
    pub fn name(&self) -> &'static str {
        match self {
            IntentResolution::Aborted => "aborted",
            IntentResolution::MovedUncommitted => "moved_uncommitted",
            IntentResolution::Unknown => "unknown",
            IntentResolution::NeitherExists => "neither_exists",
            IntentResolution::Committed => "committed",
            IntentResolution::NotStarted => "not_started",
        }
    }
}

pub fn has_blocking_recovery(rep: &JournalRecovery) -> bool {
    rep.unresolved.iter().any(|u| {
        matches!(
            u.resolution,
            IntentResolution::Unknown
                | IntentResolution::NeitherExists
                | IntentResolution::MovedUncommitted
        )
    })
}

/// Ledger segment listing for retention sweeps.
pub fn ledger_segments(dir: &Path) -> Result<Vec<PathBuf>, HmcmError> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with("ledger.") && (n.ends_with(".jsonl") || n.ends_with(".jsonl.gz")) {
            out.push(e.path());
        }
    }
    out.sort();
    Ok(out)
}
