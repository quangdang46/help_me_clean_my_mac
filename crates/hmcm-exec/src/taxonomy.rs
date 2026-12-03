//! Failure taxonomy + per-op-kind recovery contracts (bead e8g).
//!
//! Two halves:
//! 1. [`FailureClass`] — the S24.5 failure-response vocabulary, mapped from
//!    `HmcmError`/raw errnos so dispatch and walkers share ONE classification.
//! 2. [`RecoveryContract`] — the §52.1 per-CleanOp crash-semantics table,
//!    encoded as data so tests can assert the full matrix and the executor
//!    produces the correct TERMINAL state for each op kind.
//!
//! Terminal states (S52.1): `committed | partial | aborted | unrecorded |
//! unknown` plus `skipped`/`no_effect`/`refused` for non-mutating outcomes.
//! Any op ending `unknown`/`partial`/`unrecorded` HALTS new destructive ops
//! on that volume until reconcile completes (§52.1 rule, bead tx8/e8g).

use hmcm_core::cleaop::CleanOp;
use hmcm_core::error::HmcmError;
use hmcm_core::skipreason::SkipReason;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Failure classification (S24.5)
// ---------------------------------------------------------------------------

/// Coarse failure class — what KIND of thing went wrong, independent of op.
/// Dispatch maps these to the S24.5 response column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureClass {
    /// Path vanished between scan and exec — CORRECT outcome, not an error.
    PathGone,
    /// Identity/fingerprint drift — world changed since scan; correct.
    IdentityChanged,
    /// Journal INTENT/COMMIT write failed.
    JournalFailure,
    /// Store worker / ledger unhealthy.
    StoreUnhealthy,
    /// Partial mutation — some entries deleted, remainder kept.
    PartialDelete,
    /// Tool-prune subprocess failed (stderr tail recorded).
    ToolFailure,
    /// Quarantine move/restore/check failed.
    QuarantineFailure,
    /// Mutation happened but COMMIT record could not be proven durable.
    Unrecorded,
    /// Volume unmounted / statfs failed mid-op.
    VolumeUnmounted,
    /// Cooperative cancel / deadline.
    Cancelled,
    /// Filesystem refused the op shape (ENOTCAPABLE, EOPNOTSUPP…).
    Unsupported,
    /// Everything else.
    Other,
}

impl FailureClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureClass::PathGone => "path_gone",
            FailureClass::IdentityChanged => "identity_changed",
            FailureClass::JournalFailure => "journal_failure",
            FailureClass::StoreUnhealthy => "store_unhealthy",
            FailureClass::PartialDelete => "partial_delete",
            FailureClass::ToolFailure => "tool_failure",
            FailureClass::QuarantineFailure => "quarantine_failure",
            FailureClass::Unrecorded => "unrecorded",
            FailureClass::VolumeUnmounted => "volume_unmounted",
            FailureClass::Cancelled => "cancelled",
            FailureClass::Unsupported => "unsupported",
            FailureClass::Other => "other",
        }
    }
}

/// Classify a raw errno (Darwin values). `ENOENT` races are PathGone —
/// never an anomaly. `ENOTEMPTY`/`EEXIST` on `AT_REMOVEDIR` is the SAFE
/// abort signal (raced content in), NOT an error — callers handle it before
/// consulting this table.
pub fn classify_errno(errno: i32) -> FailureClass {
    // Darwin errno values (stable ABI).
    const ENOENT: i32 = 2;
    const EPERM: i32 = 1;
    const EACCES: i32 = 13;
    const EBUSY: i32 = 16;
    const EEXIST: i32 = 17;
    const ENOTDIR: i32 = 20;
    const EISDIR: i32 = 21;
    const EINVAL: i32 = 22;
    const ENOSPC: i32 = 28;
    const EROFS: i32 = 30;
    const ELOOP: i32 = 62;
    const ENOTEMPTY: i32 = 66;
    const ENOTSUP: i32 = 45;
    const ENOTCAPABLE: i32 = 107;
    const EIO: i32 = 5;
    const ENXIO: i32 = 6;
    const ESTALE: i32 = 70;
    const EDQUOT: i32 = 69;
    const EMLINK: i32 = 31;
    const ENAMETOOLONG: i32 = 63;
    match errno {
        ENOENT => FailureClass::PathGone,
        EROFS => FailureClass::VolumeUnmounted, // read-only ⇒ treat as volume-level
        EIO | ENXIO | ESTALE => FailureClass::VolumeUnmounted,
        ENOTSUP | ENOTCAPABLE | EINVAL => FailureClass::Unsupported,
        EACCES | EPERM | EBUSY => FailureClass::Other, // caller maps to taxonomy row
        EEXIST | ENOTEMPTY | EISDIR | ENOTDIR | EMLINK | ENAMETOOLONG => {
            FailureClass::PartialDelete
        }
        ENOSPC | EDQUOT => FailureClass::Other,
        ELOOP => FailureClass::IdentityChanged,
        _ => FailureClass::Other,
    }
}

/// Extract a raw errno from `HmcmError` when the platform layer preserved it.
pub fn errno_of(err: &HmcmError) -> Option<i32> {
    match err {
        HmcmError::Io(io) => io.raw_os_error(),
        HmcmError::NotFound(_) => Some(2), // ENOENT
        HmcmError::PermissionDenied(_) => Some(13), // EACCES
        HmcmError::Unsupported(_) => Some(45),      // ENOTSUP
        _ => None,
    }
}

/// Map `HmcmError` → FailureClass for journal/store-level failures.
/// FS-level errors inside ops are classified per-entry by the walkers.
pub fn classify_hmcm_error(err: &HmcmError) -> FailureClass {
    match err {
        HmcmError::JournalUnhealthy(_) => FailureClass::JournalFailure,
        HmcmError::StoreUnhealthy(_) => FailureClass::StoreUnhealthy,
        HmcmError::Cancelled => FailureClass::Cancelled,
        HmcmError::NotFound(_) => FailureClass::PathGone,
        HmcmError::PermissionDenied(_) => FailureClass::Other,
        HmcmError::Unsupported(_) => FailureClass::Unsupported,
        HmcmError::Io(io) => {
            io.raw_os_error()
                .map(classify_errno)
                .unwrap_or(FailureClass::Other)
        }
        _ => FailureClass::Other,
    }
}

// ---------------------------------------------------------------------------
// Terminal states + recovery contracts (§52.1)
// ---------------------------------------------------------------------------

/// Terminal state an op can end in. The executor MUST produce exactly one
/// of these per attempt; `unrecorded`/`unknown`/`partial` halt the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TerminalState {
    /// Fully applied + COMMIT durable.
    Committed,
    /// Some mutation applied, remainder kept — retry needs FRESH evidence.
    Partial,
    /// Nothing mutated (or safely stopped before commit).
    Aborted,
    /// Mutation applied but COMMIT could not be proven durable — BLOCKS
    /// new destructive ops on that volume until reconcile.
    Unrecorded,
    /// Outcome cannot be proven (e.g. statfs died post-mutation).
    Unknown,
    /// L4/ratelimit/breaker skip — nothing attempted.
    Skipped,
    /// Op ran but had nothing to do (already clean / report-only).
    NoEffect,
    /// Refused before L4 (store unhealthy, breaker open, blocked volume).
    Refused,
}

impl TerminalState {
    pub fn as_str(&self) -> &'static str {
        match self {
            TerminalState::Committed => "committed",
            TerminalState::Partial => "partial",
            TerminalState::Aborted => "aborted",
            TerminalState::Unrecorded => "unrecorded",
            TerminalState::Unknown => "unknown",
            TerminalState::Skipped => "skipped",
            TerminalState::NoEffect => "no_effect",
            TerminalState::Refused => "refused",
        }
    }

    /// §52.1 rule: these states halt NEW destructive ops on that volume
    /// until reconcile completes.
    pub fn halts_volume(self) -> bool {
        matches!(
            self,
            TerminalState::Partial | TerminalState::Unrecorded | TerminalState::Unknown
        )
    }
}

/// The §52.1 per-op-kind recovery contract, as data.
pub struct RecoveryContract {
    /// CleanOp kind_name() this contract covers.
    pub op_kind: &'static str,
    /// Journal record kinds this op's INTENT phase must write (S52.1 col 2).
    pub intent_records: &'static [&'static str],
    /// What recovery must do if the process dies mid-op (S52.1 col 3).
    pub crash_recovery: &'static str,
    /// Legal terminal states for this kind.
    pub terminal_states: &'static [&'static str],
}

const fn contract(
    op_kind: &'static str,
    intent_records: &'static [&'static str],
    crash_recovery: &'static str,
    terminal_states: &'static [&'static str],
) -> RecoveryContract {
    RecoveryContract {
        op_kind,
        intent_records,
        crash_recovery,
        terminal_states,
    }
}

// §52.1 table, verbatim semantics. Journal kind strings match
// hmcm-store recover.rs expectations ("intent"/"commit"/"abort" family).
pub const RECOVERY_CONTRACTS: &[RecoveryContract] = &[
    contract(
        "delete_tree",
        &["intent"],
        "reconcile: tree partially/fully gone → mark partial/committed; \
         NEVER auto-retry with stale evidence; new scan required for remainder",
        &["committed", "partial", "aborted", "unrecorded"],
    ),
    contract(
        "delete_empty_dirs",
        &["intent"],
        "idempotent — re-run safe (ENOTEMPTY just skips)",
        &["committed", "aborted"],
    ),
    contract(
        "truncate_log",
        &["intent"],
        "if rotated tmp exists → complete rotation or restore original; \
         if truncated in place → verify size<=keep_bytes else unknown+alert",
        &["committed", "compensated", "unknown"],
    ),
    contract(
        "prune_tool_cache",
        &["intent"],
        "tool may have partially pruned — DO NOT re-run blindly; record \
         partial, verify via tool's own state next cycle",
        &["committed", "partial", "unknown"],
    ),
    contract(
        "git_worktree_remove",
        &["intent"],
        "git ops are not journaled internally — reconcile via \
         `git worktree list`: entry gone+admin gone→committed; entry gone+\
         admin remains→repair or unknown; admin only→prune candidate \
         (REPORT_ONLY)",
        &["committed", "partial", "unknown"],
    ),
    contract(
        "git_worktree_prune",
        &["intent"],
        "REPORT_ONLY in v1 — no mutation, no crash window",
        &["no_effect", "aborted"],
    ),
    contract(
        "quarantine_move",
        &["qintent"],
        "src/dst existence determines outcome (§8.1 matrix); \
         moved-uncommitted→commit-on-reconcile",
        &["committed", "moved-uncommitted", "aborted", "unknown"],
    ),
    contract(
        "quarantine_restore",
        &["qintent"],
        "same matrix as move (inverse); collision→suffix, never replace",
        &["committed", "aborted", "collision-suffixed"],
    ),
    contract(
        "purge_quarantine_entry",
        &["qintent"],
        "entry partially deleted → partial; NEVER resume with stale \
         manifest — re-verify first",
        &["committed", "partial", "aborted"],
    ),
];

/// Look up the recovery contract for an op kind. Unknown kinds get a
/// conservative default (treated as abort-safe, halts on unknown).
pub fn recovery_contract(op_kind: &str) -> &'static RecoveryContract {
    RECOVERY_CONTRACTS
        .iter()
        .find(|c| c.op_kind == op_kind)
        .unwrap_or(&RECOVERY_CONTRACTS[0])
}

/// Convenience: contract for a `CleanOp` value.
pub fn contract_for_op(op: &CleanOp) -> &'static RecoveryContract {
    recovery_contract(op.kind_name())
}

/// Does this SkipReason represent "already clean / world changed" — i.e. a
/// CORRECT non-error outcome per S24.5 (path_gone, identity drift)?
pub fn is_correct_skip(r: SkipReason) -> bool {
    matches!(
        r,
        SkipReason::PathGone
            | SkipReason::IdentityMismatch
            | SkipReason::FingerprintChanged
            | SkipReason::IdentityUnavailable
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::cleaop::CleanOp;
    use hmcm_core::PathFingerprint;
    use std::path::PathBuf;

    fn fp() -> PathFingerprint {
        PathFingerprint {
            canonical_path: PathBuf::from("/tmp/x"),
            identity: None,
            size_bytes: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            link_id: None,
            computed_at: hmcm_core::Timestamp::from_millis(0),
        }
    }

    #[test]
    fn every_cleanop_kind_has_contract() {
        let ops = [
            CleanOp::DeleteTree {
                path: PathBuf::from("/a"),
                fingerprint: fp(),
                deletion_unit: hmcm_core::DeletionUnit::WholeTree,
                partial_policy: hmcm_core::PartialPolicy::AbortAll,
                max_entries: 100,
                expected_min_bytes: 0,
            },
            CleanOp::DeleteEmptyDirs {
                root: PathBuf::from("/a"),
                fingerprint: fp(),
                max_depth: 8,
            },
            CleanOp::TruncateLog {
                path: PathBuf::from("/a"),
                fingerprint: fp(),
                keep_bytes: 0,
            },
            CleanOp::GitWorktreePrune {
                repo: PathBuf::from("/r"),
                dry_run_validated: vec![],
            },
            CleanOp::QuarantineRestore {
                quarantine_id: "q1".into(),
                fingerprint: fp(),
            },
        ];
        for op in &ops {
            let c = contract_for_op(op);
            assert_eq!(c.op_kind, op.kind_name());
            assert!(!c.terminal_states.is_empty());
        }
    }

    #[test]
    fn errno_classification() {
        assert_eq!(classify_errno(2), FailureClass::PathGone); // ENOENT
        assert_eq!(classify_errno(66), FailureClass::PartialDelete); // ENOTEMPTY
        assert_eq!(classify_errno(107), FailureClass::Unsupported); // ENOTCAPABLE
        assert_eq!(classify_errno(5), FailureClass::VolumeUnmounted); // EIO
        assert_eq!(classify_errno(62), FailureClass::IdentityChanged); // ELOOP
    }

    #[test]
    fn halt_states() {
        assert!(TerminalState::Partial.halts_volume());
        assert!(TerminalState::Unrecorded.halts_volume());
        assert!(TerminalState::Unknown.halts_volume());
        assert!(!TerminalState::Committed.halts_volume());
        assert!(!TerminalState::Aborted.halts_volume());
        assert!(!TerminalState::Skipped.halts_volume());
    }

    #[test]
    fn correct_skips_are_not_errors() {
        assert!(is_correct_skip(SkipReason::PathGone));
        assert!(is_correct_skip(SkipReason::FingerprintChanged));
        assert!(!is_correct_skip(SkipReason::ActiveLease));
        assert!(!is_correct_skip(SkipReason::ProcessUsing));
    }
}
