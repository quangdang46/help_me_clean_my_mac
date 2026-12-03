use serde::{Deserialize, Serialize};

/// Deterministic veto reason — the ONLY vocabulary for "why not" (SI-5).
/// Order in enum is irrelevant; evaluation order is cheap→expensive (§23.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SkipReason {
    // identity/path
    PathGone,
    IdentityUnavailable,
    SymlinkEscape,
    SourceRootDenied,
    FingerprintChanged,
    IdentityMismatch,
    CrossDevice,
    CrossVolumeQuarantineUnavailable,
    // protection
    ContainsProtectedMarker,
    FloorMatch,
    ProtectedClass,
    SacredStowaway,
    StowawayBudgetExhausted,
    IgnoredNonRegenerable,
    ContainsGit,
    // usage evidence
    ActiveLease,
    ProcessUsing,
    ExecutableRunning,
    OpenScanIncomplete,
    CoverageDegraded,
    FsEventsDropped,
    TccDenied,
    DatalessFile,
    ImmutableFlag,
    AppendFlag,
    // policy/state
    CategorySuspended,
    ModeObserve,
    ModeCanaryRestriction,
    PolicyChanged,
    VolumeReadOnly,
    VolumeReserveBreached,
    QuarantineRootUnavailable,
    ReviewRejected,
    ReviewPartial,
    ReviewUnavailable,
    RateLimited,
    CircuitOpen,
    RegretSuspended,
    WorktreeLocked,
    WorktreeSubmodules,
    WorktreeInProgressOp,
    UnpushedCommits,
    // tool ops
    ToolProcessActive,
    ToolVersionUnknown,
    ToolNeverAllowed,
    // quarantine/purge
    QuarantineCheckFailed,
    ManifestChanged,
    ProtectionMarkerNew,
    RestoreCollision,
    JournalUnhealthy,
    // misc
    BudgetExhausted,
    Cancelled,
    InternalError,
}

impl SkipReason {
    /// Stable snake_case token for ledger/JSON.
    pub fn as_str(&self) -> &'static str {
        // serde rename_all = "snake_case" equivalent, hand-maintained so the
        // token is usable without serde.
        match self {
            SkipReason::PathGone => "path_gone",
            SkipReason::IdentityUnavailable => "identity_unavailable",
            SkipReason::SymlinkEscape => "symlink_escape",
            SkipReason::SourceRootDenied => "source_root_denied",
            SkipReason::FingerprintChanged => "fingerprint_changed",
            SkipReason::IdentityMismatch => "identity_mismatch",
            SkipReason::CrossDevice => "cross_device",
            SkipReason::CrossVolumeQuarantineUnavailable => {
                "cross_volume_quarantine_unavailable"
            }
            SkipReason::ContainsProtectedMarker => "contains_protected_marker",
            SkipReason::FloorMatch => "floor_match",
            SkipReason::ProtectedClass => "protected_class",
            SkipReason::SacredStowaway => "sacred_stowaway",
            SkipReason::StowawayBudgetExhausted => "stowaway_budget_exhausted",
            SkipReason::IgnoredNonRegenerable => "ignored_non_regenerable",
            SkipReason::ContainsGit => "contains_git",
            SkipReason::ActiveLease => "active_lease",
            SkipReason::ProcessUsing => "process_using",
            SkipReason::ExecutableRunning => "executable_running",
            SkipReason::OpenScanIncomplete => "open_scan_incomplete",
            SkipReason::CoverageDegraded => "coverage_degraded",
            SkipReason::FsEventsDropped => "fs_events_dropped",
            SkipReason::TccDenied => "tcc_denied",
            SkipReason::DatalessFile => "dataless_file",
            SkipReason::ImmutableFlag => "immutable_flag",
            SkipReason::AppendFlag => "append_flag",
            SkipReason::CategorySuspended => "category_suspended",
            SkipReason::ModeObserve => "mode_observe",
            SkipReason::ModeCanaryRestriction => "mode_canary_restriction",
            SkipReason::PolicyChanged => "policy_changed",
            SkipReason::VolumeReadOnly => "volume_read_only",
            SkipReason::VolumeReserveBreached => "volume_reserve_breached",
            SkipReason::QuarantineRootUnavailable => "quarantine_root_unavailable",
            SkipReason::ReviewRejected => "review_rejected",
            SkipReason::ReviewPartial => "review_partial",
            SkipReason::ReviewUnavailable => "review_unavailable",
            SkipReason::RateLimited => "rate_limited",
            SkipReason::CircuitOpen => "circuit_open",
            SkipReason::RegretSuspended => "regret_suspended",
            SkipReason::WorktreeLocked => "worktree_locked",
            SkipReason::WorktreeSubmodules => "worktree_submodules",
            SkipReason::WorktreeInProgressOp => "worktree_in_progress_op",
            SkipReason::UnpushedCommits => "unpushed_commits",
            SkipReason::ToolProcessActive => "tool_process_active",
            SkipReason::ToolVersionUnknown => "tool_version_unknown",
            SkipReason::ToolNeverAllowed => "tool_never_allowed",
            SkipReason::QuarantineCheckFailed => "quarantine_check_failed",
            SkipReason::ManifestChanged => "manifest_changed",
            SkipReason::ProtectionMarkerNew => "protection_marker_new",
            SkipReason::RestoreCollision => "restore_collision",
            SkipReason::JournalUnhealthy => "journal_unhealthy",
            SkipReason::BudgetExhausted => "budget_exhausted",
            SkipReason::Cancelled => "cancelled",
            SkipReason::InternalError => "internal_error",
        }
    }

    /// Coarse class used for regret-calibration cells
    /// (tier × skip_reason-class × artifact_class, spec §23.9/§48).
    pub fn regret_class(&self) -> &'static str {
        match self {
            SkipReason::PathGone
            | SkipReason::IdentityUnavailable
            | SkipReason::IdentityMismatch
            | SkipReason::FingerprintChanged => "identity",
            SkipReason::SymlinkEscape | SkipReason::SourceRootDenied | SkipReason::CrossDevice => {
                "path"
            }
            SkipReason::CrossVolumeQuarantineUnavailable
            | SkipReason::QuarantineRootUnavailable
            | SkipReason::QuarantineCheckFailed
            | SkipReason::RestoreCollision => "quarantine",
            SkipReason::ContainsProtectedMarker
            | SkipReason::FloorMatch
            | SkipReason::ProtectedClass
            | SkipReason::SacredStowaway
            | SkipReason::StowawayBudgetExhausted
            | SkipReason::IgnoredNonRegenerable
            | SkipReason::ContainsGit
            | SkipReason::ProtectionMarkerNew => "protection",
            SkipReason::ActiveLease
            | SkipReason::ProcessUsing
            | SkipReason::ExecutableRunning
            | SkipReason::OpenScanIncomplete
            | SkipReason::CoverageDegraded
            | SkipReason::FsEventsDropped
            | SkipReason::TccDenied => "usage",
            SkipReason::DatalessFile | SkipReason::ImmutableFlag | SkipReason::AppendFlag => {
                "fs_flags"
            }
            SkipReason::CategorySuspended
            | SkipReason::ModeObserve
            | SkipReason::ModeCanaryRestriction
            | SkipReason::PolicyChanged
            | SkipReason::VolumeReadOnly
            | SkipReason::VolumeReserveBreached
            | SkipReason::RegretSuspended
            | SkipReason::RateLimited
            | SkipReason::CircuitOpen => "policy",
            SkipReason::ReviewRejected
            | SkipReason::ReviewPartial
            | SkipReason::ReviewUnavailable => "review",
            SkipReason::WorktreeLocked
            | SkipReason::WorktreeSubmodules
            | SkipReason::WorktreeInProgressOp
            | SkipReason::UnpushedCommits => "worktree",
            SkipReason::ToolProcessActive
            | SkipReason::ToolVersionUnknown
            | SkipReason::ToolNeverAllowed => "tool",
            SkipReason::ManifestChanged | SkipReason::JournalUnhealthy => "integrity",
            SkipReason::BudgetExhausted | SkipReason::Cancelled | SkipReason::InternalError => {
                "ops"
            }
        }
    }
}
