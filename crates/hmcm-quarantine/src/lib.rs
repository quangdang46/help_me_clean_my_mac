// Spec-shaped signatures and hand-formatted module maps are intentional;
// keep clippy focused on correctness in this safety-critical crate.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]
#![allow(clippy::too_many_arguments)]

//! hmcm-quarantine — quarantine subsystem (beads o52, iy2, p52, xm1,
//! adz, 76f, 46m; spec §8, §23.6, §52.2).
//!
//! Module map:
//! - [`root`]        — QuarantineRootResolver (o52): per-volume
//!                     user-writable, probe-verified quarantine roots.
//! - [`entry`]       — entry path layout, basename sanitization,
//!                     QuarantineEntry population (iy2, §8.2).
//! - [`txn`]         — 3-phase INTENT/MOVE/COMMIT transaction (p52,
//!                     §8.1/§23.6) over renameatx_np(RENAME_EXCL|
//!                     RENAME_NOFOLLOW_ANY) on pinned parent dirfds.
//! - [`revalidate`] — check_in_quarantine() 7-point chain (adz, §8.3).
//! - [`restore`]     — collision-safe never-overwrite restore (xm1, §8.3).
//! - [`purge`]       — purge chain: TTL + capacity gates + revalidation
//!                     + fd-relative delete (76f, §8.3 v2.2).
//! - [`index`]       — SQLite quarantine_entries index helpers (the
//!                     rebuildable index; JSONL stays authoritative).
//! - [`recover`]     — crash-recovery reconciliation glue (§8.1 matrix).
//!
//! Design: pure-ish core + PAL injection. All fs mutation goes through
//! `hmcm_core::traits::FsOps` (real impl = hmcm-macos MacOsPal, fake =
//! hmcm-testkit FakeFs). Journal/ledger writes go through [`audit::QAudit`]
//! (real impl = hmcm-store Store/DirectAudit).

pub mod audit;
pub mod entry;
pub mod index;
pub mod purge;
pub mod recover;
pub mod restore;
pub mod revalidate;
pub mod root;
pub mod txn;

use hmcm_core::error::HmcmError;
use hmcm_core::volume::VolumeKey;

/// Quarantine-subsystem error. Callers match on variants; `code()` gives
/// a stable machine-readable string for IPC/CLI surfaces.
#[derive(Debug, thiserror::Error)]
pub enum QError {
    /// No safe quarantine root on the target volume → preserve + report.
    /// There is deliberately NO data-root fallback (spec §8.2 v2.1).
    #[error("quarantine root unavailable for volume {0:?}: {1}")]
    RootUnavailable(VolumeKey, String),

    /// Source and destination are not on the same volume — quarantine is
    /// same-volume rename ONLY; cross-volume → preserve + report (§1/#2).
    #[error("cross-volume quarantine refused: {0}")]
    CrossVolume(String),

    /// Transaction aborted before/without commit (ENOENT/EEXIST on the
    /// atomic rename, INTENT fsync failure, capability missing). The
    /// source item is untouched.
    #[error("quarantine txn aborted: {0}")]
    Aborted(String),

    /// fs/journal disagree in a way that forbids touching either side
    /// (both src and dst exist, or neither exists). Alert + manual review.
    #[error("ambiguous quarantine state for entry {0}")]
    Ambiguous(String),

    /// check_in_quarantine() failed — entry must be RETAINED.
    #[error("revalidation failed: {0}")]
    RevalidationFailed(String),

    /// Purge capacity/TTL/policy gate refused.
    #[error("purge deferred: {0}")]
    PurgeDeferred(String),

    /// Path/layout invariant violated (name too long, bad plan-id, …).
    #[error("invalid quarantine layout: {0}")]
    Layout(String),

    /// Wrapped store/platform error.
    #[error(transparent)]
    Store(#[from] HmcmError),
}

impl QError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            QError::RootUnavailable(..) => "HMCMM-Q001",
            QError::CrossVolume(_) => "HMCMM-Q002",
            QError::Aborted(_) => "HMCMM-Q003",
            QError::Ambiguous(_) => "HMCMM-Q004",
            QError::RevalidationFailed(_) => "HMCMM-Q005",
            QError::PurgeDeferred(_) => "HMCMM-Q006",
            QError::Layout(_) => "HMCMM-Q007",
            QError::Store(_) => "HMCMM-Q099",
        }
    }
}

impl From<QError> for HmcmError {
    fn from(e: QError) -> Self {
        match e {
            QError::RootUnavailable(..) => HmcmError::Unsupported(e.to_string()),
            QError::CrossVolume(_) => HmcmError::Unsupported(e.to_string()),
            QError::Aborted(m) => HmcmError::JournalUnhealthy(format!("txn aborted: {m}")),
            QError::Ambiguous(m) => HmcmError::JournalUnhealthy(format!("ambiguous: {m}")),
            QError::RevalidationFailed(m) => HmcmError::InvalidInput(m),
            QError::PurgeDeferred(m) => HmcmError::InvalidInput(m),
            QError::Layout(m) => HmcmError::InvalidInput(m),
            QError::Store(e) => e,
        }
    }
}
