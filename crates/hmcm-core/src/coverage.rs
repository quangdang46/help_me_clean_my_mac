use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::clock::Timestamp;
use crate::verdict::Tier;

/// TCC (Transparency, Consent, Control) coverage — FDA + per-folder grants.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct TccCoverage {
    /// None = untested; Some(false) = denied/missing FDA
    pub fda: Option<bool>,
    /// Roots where Files&Folders access was denied
    pub folders_denied: Vec<PathBuf>,
}

/// Per-root FSEvents observation window — fs_idle_days can ONLY be claimed
/// for roots with CONTINUOUS coverage since (now - fs_idle_days) and no drop
/// flags in that window. Fresh install ⇒ window starts at install; there is
/// NO retroactive history (spec §21.3 v2.1 P1.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootWindow {
    pub root: PathBuf,
    /// stream start / resume point after restart
    pub fsevents_since: Timestamp,
    /// FSEventStreamEventId for resume
    pub last_event_id: u64,
    pub drops_in_window: u32,
    /// event-id jump / MustScanSubDirs seen
    pub gap_detected: bool,
    /// min over (now - fsevents_since, gap-free span)
    pub observed_days: f64,
}

/// Evidence-availability object — SI-6 enforcement (spec §5.1/§21.3).
/// `pids_denied > 0 || fsevents_dropped || !fd_sweep_completed` ⇒ tier
/// ceiling UNCERTAIN. In v1: `pids_denied > 0` anywhere in scope ⇒ no SAFE
/// at all that cycle (conservative; revisit with shadow data).
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Coverage {
    pub pids_seen: u32,
    /// EPERM on proc_pidinfo — other users/root/SIP
    pub pids_denied: u32,
    pub fd_sweep_completed: bool,
    pub region_sweep_completed: bool,
    /// MustScanSubDirs/KernelDropped/UserDropped seen
    pub fsevents_dropped: bool,
    pub tcc: TccCoverage,
    pub network_volumes_skipped: u32,
    /// Direct /Volumes mounts observed but never admitted as scan roots.
    /// Report-only observation: their bytes are NOT part of managed scope.
    #[serde(default)]
    pub external_volumes_observed: u32,
    /// 86p: roots whose sweep_index was reused without a real walk at
    /// boot. Derived index evidence is stale-possible ⇒ REPORT_ONLY
    /// ceiling until those roots are actually walked.
    #[serde(default)]
    pub index_reused_roots: Vec<PathBuf>,
    pub scan_completed_at: Timestamp,
    pub roots_covered: Vec<PathBuf>,
    pub root_windows: Vec<RootWindow>,
    /// budget exhaustion is coverage LOSS, not silence
    pub subtrees_skipped_budget: u32,
    pub subtrees_scan_error: u32,
}

impl Coverage {
    /// v1 conservative rule (spec §5.1): degraded coverage ⇒ ceiling UNCERTAIN.
    pub fn clean_for_safe(&self) -> bool {
        self.index_reused_roots.is_empty()
            // Budget-truncated walks (stop/dir-cap folds into these
            // counters) never certify SAFE: candidates from a partial
            // tree rest on truncated evidence, mirroring the reconcile
            // path's walk_truncated gate.
            && self.subtrees_skipped_budget == 0
            && self.subtrees_scan_error == 0
            && self.pids_denied == 0
            && !self.fsevents_dropped
            && self.fd_sweep_completed
            // Fail-closed: TCC FDA must be PROVEN granted (Some(true)).
            // None = untested ⇒ coverage unknown ⇒ no SAFE certification.
            && self.tcc.fda == Some(true)
            && self.tcc.folders_denied.is_empty()
    }

    /// Highest tier this coverage permits. Anything above ⇒ clamp.
    /// 86p: an un-walked reused index never outranks REPORT_ONLY —
    /// derived rows are not fresh evidence, even if other gates pass.
    pub fn tier_ceiling(&self) -> Tier {
        if !self.index_reused_roots.is_empty() {
            Tier::ReportOnly
        } else if self.clean_for_safe() {
            Tier::Safe
        } else {
            Tier::Uncertain
        }
    }

    /// May this root claim `days` of FSEvents-quiet history?
    /// Requires continuous coverage, no drops/gaps, observed_days >= days.
    pub fn fs_idle_days_ok(&self, root: &std::path::Path, days: f64) -> bool {
        self.root_windows.iter().any(|w| {
            w.root == root && !w.gap_detected && w.drops_in_window == 0 && w.observed_days >= days
        })
    }
}
