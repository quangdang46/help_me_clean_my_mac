//! Exec-side quarantine seam (bead di3/anb dependency note).
//!
//! `hmcm-quarantine` is being built in parallel; its public API is not yet
//! stable. Rather than couple hmcm-exec to a moving target, the executor
//! codes against THIS trait. The quarantine crate (or daemon wiring) will
//! provide the real impl; tests provide fakes.
//!
//! Contract notes (spec §23.4/§23.6, §52.1):
//! - `check_in_quarantine` is the L4/purge precondition: entry must
//!   canonically resolve INSIDE the quarantine root, match layout, have
//!   no symlink components, and agree with the journal. `false` ⇒ skip,
//!   NEVER force.
//! - All mutations are fd-relative inside the quarantine crate; exec only
//!   asks for the transaction outcome.
//! - A failed move leaves the entry in its ORIGINAL location and alerts
//!   if critical (S24.5) — the impl owns that; exec records the error.

use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use std::path::Path;

/// Outcome of a quarantine move, for terminal-state mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineMoveOutcome {
    /// rename_atx committed + dir fsyncs done.
    Moved,
    /// dst already existed → collision; spec says collision→suffix or
    /// abort, never replace. Reported distinctly so dispatch can map it.
    Collision,
}

/// The quarantine transaction surface exec needs. Object-safe, Send+Sync.
pub trait QuarantineTxn: Send + Sync {
    /// L4 + purge precondition (spec §23.4 `check_in_quarantine`):
    /// `true` ⇒ entry verified inside qroot and journal-consistent.
    /// `false` ⇒ treat as QuarantineCheckFailed skip — never force.
    fn check_in_quarantine(&self, entry_id: &str) -> Result<bool, HmcmError>;

    /// `quarantine_move_safe(path)` BOTH halves (filesystem_move_capable ∧
    /// operationally_move_safe, §7.5/§23.4) — used at L4 for QuarantineMove.
    fn move_safe(&self, path: &Path) -> Result<bool, HmcmError>;

    /// Execute a QuarantineMove for the source `path` (CleanOp::
    /// QuarantineMove carries path+fingerprint+reason+tier+evidence_hash,
    /// NOT an entry_id — the quarantine crate resolves/registers the entry
    /// itself and owns dst layout
    /// `<qroot>/<plan-id>/<NNN>-<sanitized-basename>`).
    fn move_path(
        &self,
        path: &Path,
        fingerprint: &PathFingerprint,
        reason: &str,
        tier_at_scan: &str,
        evidence_hash: &str,
    ) -> Result<QuarantineMoveOutcome, HmcmError>;

    /// QuarantineRestore: check_in_quarantine → collision-suffix → rename
    /// back → dir fsyncs (§24.2). Never overwrites existing dest.
    fn restore_entry(&self, entry_id: &str) -> Result<(), HmcmError>;

    /// PurgeQuarantineEntry: §23.6 checks + fd-relative delete under qroot.
    /// The impl MUST re-verify the entry manifest before ANY delete
    /// (§52.1: never resume with a stale manifest). `fingerprint` is the
    /// op's scan-time fingerprint for identity cross-check.
    fn purge_entry(
        &self,
        entry_id: &str,
        fingerprint: &PathFingerprint,
    ) -> Result<(), HmcmError>;
}

/// Permissive default for tests / pre-wiring: every check passes, every
/// mutation reports Unsupported so dispatch maps it to a taxonomy abort
/// rather than silently "succeeding".
pub struct NoQuarantine;

impl QuarantineTxn for NoQuarantine {
    fn check_in_quarantine(&self, _entry_id: &str) -> Result<bool, HmcmError> {
        Ok(true)
    }
    fn move_safe(&self, _path: &Path) -> Result<bool, HmcmError> {
        Ok(false) // conservative: no qroot resolved ⇒ not move-safe
    }
    fn move_path(
        &self,
        _path: &Path,
        _fingerprint: &PathFingerprint,
        _reason: &str,
        _tier_at_scan: &str,
        _evidence_hash: &str,
    ) -> Result<QuarantineMoveOutcome, HmcmError> {
        Err(HmcmError::Unsupported("quarantine txn not wired".into()))
    }
    fn restore_entry(&self, _entry_id: &str) -> Result<(), HmcmError> {
        Err(HmcmError::Unsupported("quarantine txn not wired".into()))
    }
    fn purge_entry(
        &self,
        _entry_id: &str,
        _fingerprint: &PathFingerprint,
    ) -> Result<(), HmcmError> {
        Err(HmcmError::Unsupported("quarantine txn not wired".into()))
    }
}

/// Bridge: expose a `QuarantineTxn` through the `L4Hooks` surface so the
/// daemon can wire ONE object for both L4 checks and dispatch mutations.
/// Only the quarantine-related hooks delegate; everything else keeps the
/// `L4Hooks` defaults — if the daemon also needs real proc/lease/volume
/// hooks it must compose them itself (GAP: a two-field composite
/// `{inner_hooks, quarantine}` is the natural next step once the daemon
/// wiring lands).
pub struct QuarantineL4Hooks(pub std::sync::Arc<dyn QuarantineTxn>);

impl crate::revalidate::L4Hooks for QuarantineL4Hooks {
    fn quarantine_move_safe(&self, path: &Path) -> Result<bool, HmcmError> {
        self.0.move_safe(path)
    }
    fn check_in_quarantine(&self, entry_id: &str) -> Result<bool, HmcmError> {
        self.0.check_in_quarantine(entry_id)
    }
}

/// Map quarantine-layer errors into the S24.5 taxonomy response:
/// check failures → skip (QuarantineCheckFailed); move failures → entry
/// stays put + alert-if-critical is the CALLER's ledger duty.
pub fn quarantine_error_to_skip(err: &HmcmError) -> SkipReason {
    match err {
        HmcmError::NotFound(_) => SkipReason::QuarantineCheckFailed,
        HmcmError::PermissionDenied(_) => SkipReason::QuarantineCheckFailed,
        _ => SkipReason::QuarantineCheckFailed,
    }
}
