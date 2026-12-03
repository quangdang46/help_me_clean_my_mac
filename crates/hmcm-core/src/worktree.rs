use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::clock::Timestamp;
use crate::verdict::GitEvidence;

/// Worktree lifecycle state machine (spec §51.2):
/// Active → SuspectedIdle → StaleCandidate → Reclaimable;
/// terminal: Deleted | Protected | Unknown.
/// Transitions require multi-signal evidence; lease expiry alone →
/// SuspectedIdle + grace period, never straight to reclaimable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorktreeState {
    Discovered,
    Collecting,
    EvidenceGathering,
    Classified,
    Planned,
    Executing,
    Committed,
    Aborted,
    Active,
    SuspectedIdle,
    StaleCandidate,
    Reclaimable,
    Deleted,
    Protected,
    Unknown,
}

impl WorktreeState {
    pub fn as_str(&self) -> &'static str {
        match self {
            WorktreeState::Discovered => "discovered",
            WorktreeState::Collecting => "collecting",
            WorktreeState::EvidenceGathering => "evidence_gathering",
            WorktreeState::Classified => "classified",
            WorktreeState::Planned => "planned",
            WorktreeState::Executing => "executing",
            WorktreeState::Committed => "committed",
            WorktreeState::Aborted => "aborted",
            WorktreeState::Active => "active",
            WorktreeState::SuspectedIdle => "suspected_idle",
            WorktreeState::StaleCandidate => "stale_candidate",
            WorktreeState::Reclaimable => "reclaimable",
            WorktreeState::Deleted => "deleted",
            WorktreeState::Protected => "protected",
            WorktreeState::Unknown => "unknown",
        }
    }
}

/// Full evidence bundle for one worktree (spec §23.7 + §10).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorktreeEvidence {
    pub path: PathBuf,
    pub repo: PathBuf,
    /// absolute gitdir (admin dir) resolved via rev-parse — NEVER hand-built
    pub git_dir: Option<PathBuf>,
    pub common_dir: Option<PathBuf>,
    pub head_sha: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub lock_reason: Option<String>,
    pub prunable_reason: Option<String>,
    pub state: WorktreeState,
    pub git: GitEvidence,
    /// newest file mtime across the worktree (idle computation)
    pub newest_mtime: Option<Timestamp>,
    /// last lease/session activity touching this worktree
    pub last_session_activity: Option<Timestamp>,
    pub collected_at: Timestamp,
    /// Veto reasons accumulated during evidence collection
    pub vetoes: Vec<crate::skipreason::SkipReason>,
}

impl WorktreeEvidence {
    /// Days since the worktree last showed signs of life.
    pub fn idle_days(&self, now: Timestamp) -> f64 {
        let newest = self
            .newest_mtime
            .into_iter()
            .chain(self.last_session_activity)
            .max();
        match newest {
            Some(t) => now.days_since(t).max(0.0),
            None => f64::INFINITY,
        }
    }

    /// Hard vetoes that forbid ALL auto-ops regardless of state
    /// (spec §23.7: has_submodules → excluded from ALL auto-ops).
    pub fn has_absolute_veto(&self) -> bool {
        self.git.has_submodules
            || self.bare
            || self.git.in_progress_op.is_some()
            || self.locked
    }
}
