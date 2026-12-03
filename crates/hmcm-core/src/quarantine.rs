use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::clock::Timestamp;
use crate::fingerprint::PathFingerprint;
use crate::verdict::Tier;
use crate::volume::VolumeKey;

/// Quarantine entry lifecycle (spec §21.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QState {
    /// journal INTENT written, move not yet confirmed
    Intent,
    MoveInProgress,
    Quarantined,
    Restored,
    Purged,
    Failed,
    /// ambiguous fs/journal state — alert, touch neither (§8.1)
    Unknown,
}

impl QState {
    pub fn as_str(&self) -> &'static str {
        match self {
            QState::Intent => "intent",
            QState::MoveInProgress => "move_in_progress",
            QState::Quarantined => "quarantined",
            QState::Restored => "restored",
            QState::Purged => "purged",
            QState::Failed => "failed",
            QState::Unknown => "unknown",
        }
    }
}

/// Per-entry manifest — strengthened v2.1: per-entry digest so quarantine
/// drift is detectable, not just aggregate counts. If entries >
/// manifest_cap (default 200k) store aggregate + sampled digest and mark
/// `sampled` (spec §21.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EntryManifest {
    pub file_count: u64,
    pub dir_count: u64,
    pub allocated_bytes: u64,
    pub private_bytes_est: Option<u64>,
    pub newest_mtime_ns: i64,
    pub oldest_mtime_ns: i64,
    pub root_fingerprint: PathFingerprint,
    /// sha256 over sorted per-entry (ino,size,mtime_ns) hashes
    pub entries_merkle: Option<String>,
    /// true ⇒ drift check is best-effort only
    pub sampled: bool,
}

/// A quarantined item (spec §8.2/§21.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    /// `YYYYMMDD-<rand6>` plan dir under qroot
    pub plan_id: String,
    pub seq: u32,
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub volume: VolumeKey,
    pub fs_fsid: u64,
    /// source parent dir identity — for restore verification
    pub src_parent_dev: u64,
    pub src_parent_ino: u64,
    pub bytes: u64,
    pub reason: String,
    pub tier_at_scan: Tier,
    pub evidence_hash: String,
    pub manifest: EntryManifest,
    pub state: QState,
    pub journal_seqs: Vec<u64>,
    pub quarantined_at: Timestamp,
    pub expires_at: Timestamp,
    pub restored_at: Option<Timestamp>,
    pub purged_at: Option<Timestamp>,
}

impl QuarantineEntry {
    /// Purge-eligible window opened (TTL expired). NOTE: TTL expiry ALONE
    /// never purges — the 7-point revalidation chain must also pass (§8.3).
    pub fn ttl_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at && self.state == QState::Quarantined
    }
}

/// Quarantine root resolution result — per-volume, probe-verified (§8.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineRoot {
    pub volume: VolumeKey,
    pub path: PathBuf,
    /// verification evidence captured at resolve time
    pub verified_owner_uid: u32,
    pub verified_mode: u32,
    pub verified_at: Timestamp,
}

/// Journal record kinds for the quarantine transaction protocol (§8.1/§23.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalKind {
    QIntent,
    QCommit,
    QAbort,
    /// fd-pinned delete journal records
    Intent,
    Move,
    Fsync,
    Commit,
    Abort,
    Revert,
    Note,
}

impl JournalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            JournalKind::QIntent => "qintent",
            JournalKind::QCommit => "qcommit",
            JournalKind::QAbort => "qabort",
            JournalKind::Intent => "intent",
            JournalKind::Move => "move",
            JournalKind::Fsync => "fsync",
            JournalKind::Commit => "commit",
            JournalKind::Abort => "abort",
            JournalKind::Revert => "revert",
            JournalKind::Note => "note",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "qintent" => JournalKind::QIntent,
            "qcommit" => JournalKind::QCommit,
            "qabort" => JournalKind::QAbort,
            "intent" => JournalKind::Intent,
            "move" => JournalKind::Move,
            "fsync" => JournalKind::Fsync,
            "commit" => JournalKind::Commit,
            "abort" => JournalKind::Abort,
            "revert" => JournalKind::Revert,
            "note" => JournalKind::Note,
            _ => return None,
        })
    }
}

/// Generate a plan-id: `YYYYMMDD-<rand6>` (spec §8.2).
/// `rand6` = 6 chars from [a-z0-9] derived from a caller-supplied random u64
/// (core has no rng — caller injects entropy).
pub fn make_plan_id(date_yyyymmdd: &str, rand: u64) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut r = rand;
    let mut s = String::with_capacity(6);
    for _ in 0..6 {
        s.push(ALPHABET[(r % 36) as usize] as char);
        r /= 36;
    }
    format!("{}-{}", date_yyyymmdd, s)
}

/// Sanitize a basename for quarantine layout: keep [A-Za-z0-9._-],
/// replace others with '_'; >100 bytes → hash-suffix handled by caller.
pub fn sanitize_basename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
