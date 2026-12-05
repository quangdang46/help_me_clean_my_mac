//! Row types for the SQLite index + JSON payloads for ledger/journal.
//! Core domain types (Verdict, CleanOp, QuarantineEntry…) serialize INTO
//! these rows — the index stores JSON blobs for complex fields.

use hmcm_core::clock::Timestamp;
use hmcm_core::quarantine::{QState, QuarantineEntry};
use hmcm_core::verdict::{Certainty, Tier, Verdict};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// candidates table row.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CandidateRow {
    pub id: String,
    pub path: PathBuf,
    pub canonical: PathBuf,
    pub fingerprint: String,
    pub category: String,
    pub tier: Tier,
    pub certainty: Certainty,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    pub reclaimable_est: u64,
    pub verdict: Verdict,
    pub evidence_hash: String,
    pub coverage_json: String,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub cycle_id: u64,
}

/// decisions table row.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionRow {
    pub ts: Timestamp,
    pub cycle_id: u64,
    pub candidate_id: String,
    pub tier: Tier,
    pub action: String,
    pub op_kind: Option<String>,
    pub policy_version: String,
    pub mode: String,
    pub reason_codes: Vec<String>,
}

/// clean_ops index row (full op JSON lives in ledger clean_op records).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanOpRecord {
    pub id: String,
    pub ts: Timestamp,
    pub cycle_id: u64,
    pub op_kind: String,
    pub target: String,
    /// executed|failed|skipped|no_effect|partial|unrecorded
    pub status: String,
    /// SIGNED statfs delta, may be <=0 (SI-11 honest accounting)
    pub bytes_freed_measured: Option<i64>,
    pub quarantined_bytes: Option<u64>,
    pub duration_ms: Option<u64>,
    pub detail_json: String,
}

/// review_requests row. `id` IS the review binding (bead 54y step 1,
/// `hmcm_scan::review::binding`); the binding columns below pin the exact
/// policy/prompts/reviewers the approval was issued against. All are
/// `Option` so pre-54y rows (binding NULL) read back instead of failing —
/// such rows can never pass the consumption gate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewRequestRow {
    pub id: String,
    pub ts: Timestamp,
    pub evidence_hash: String,
    pub candidate_ids: Vec<String>,
    pub bundle_json: String,
    pub status: String,
    pub quorum_needed: u32,
    pub expires_at: Timestamp,
    pub policy_version: Option<String>,
    pub prompt_sha256: Option<String>,
    pub binding: Option<String>,
    pub reviewers_json: Option<String>,
    pub approved_at: Option<Timestamp>,
    pub assurance: String,
}

/// review_verdicts row. INSERT-OR-IGNORE semantics (bead 54y step 2):
/// first vote per (request_id, reviewer) wins — a later conflicting
/// verdict is dropped, never overwriting the stored vote.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewVerdictRow {
    pub request_id: String,
    pub reviewer: String,
    pub session_id: Option<String>,
    pub model_label: Option<String>,
    /// approve|reject|abstain
    pub decision: String,
    pub confidence: Option<f64>,
    pub reasons: Option<String>,
    pub missing_evidence: Option<String>,
    pub latency_ms: Option<u64>,
    pub ts: Timestamp,
    /// Review binding this vote was cast against (== request id for rows
    /// written by the 54y dispatcher; NULL for legacy rows).
    pub binding: Option<String>,
}

/// leases row (path/owner/session_id composite PK).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseRow {
    pub path: PathBuf,
    pub owner: String,
    pub session_id: String,
    pub kind: String,
    pub agent_meta: Option<String>,
    pub acquired_at: Timestamp,
    pub heartbeat_at: Timestamp,
    pub expires_at: Timestamp,
}

/// agent_sessions row.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentSessionRow {
    pub agent: String,
    pub session_id: String,
    pub state: String,
    pub worktree: Option<PathBuf>,
    pub registry: String,
    pub last_activity: Timestamp,
}

/// plans index row.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlanRow {
    pub plan_id: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub mode: String,
    pub policy_version: String,
    pub fingerprint: String,
    pub item_count: u32,
    pub total_bytes: u64,
}

/// Quarantine entry → row mapping helpers.
pub fn qentry_to_row_json(e: &QuarantineEntry) -> (String, String, String, String) {
    (
        serde_json::to_string(&e.state).unwrap_or_else(|_| "\"unknown\"".into()),
        serde_json::to_string(&e.manifest).unwrap_or_else(|_| "{}".into()),
        serde_json::to_string(&e.journal_seqs).unwrap_or_else(|_| "[]".into()),
        serde_json::to_string(&e.volume).unwrap_or_else(|_| "{}".into()),
    )
}

pub fn qstate_from_str(s: &str) -> QState {
    serde_json::from_str(&format!("\"{}\"", s.trim_matches('"'))).unwrap_or(QState::Unknown)
}

/// sweep_index row — §46 (dev,ino,file_id) → path+attrs per root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepIndexRow {
    pub root: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub file_id: u64,
    pub path: PathBuf,
    pub kind: String,
    pub size_bytes: u64,
    pub mtime_ns: i64,
    pub nlink: u32,
    pub fs_flags: u32,
}

/// lease_records row — opaque JSON payload + indexed expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecordRow {
    pub lease_id: String,
    pub payload: String,
    pub expires_at: Timestamp,
}
