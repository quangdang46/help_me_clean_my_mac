//! Serializable snapshot of [`DecisionCtx`] for replay fixtures (bead avk;
//! spec S23.8/S32 — "re-run the classifier/tier-decision logic against
//! that EXACT recorded evidence").
//!
//! `DecisionCtx` carries `Arc<dyn PolicyView>` — not serializable and not
//! needed for evidence fidelity: the policy performing the REPLAY is the
//! policy under test (possibly a different version than recorded). The
//! snapshot therefore captures every *evidence* input verbatim and leaves
//! policy injection to [`DecisionCtxSnapshot::restore`].
//!
//! Producer convention: a scan cycle records, per candidate,
//! `case.evidence = serde_json::to_value(&EvidenceBundle)` and
//! `case.decision = serde_json::to_value(&DecisionCtxSnapshot::capture(ctx,
//! &static_policy_view))`. `static_policy_view` is the `StaticPolicy`
//! equivalent of the live `PolicyView` (see [`PolicySnapshotData`]); the
//! production `hmcm::policy::PolicySnapshot` → static mapping is the
//! `hmcm ledger replay` CLI seam (S25.3), owned by crates/hmcm.
//!
//! Determinism: all set-like fields serialize in sorted order so fixture
//! bytes are stable across runs/platforms.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use hmcm_core::{Coverage, Lease, Mode, ProcPathRef, ReviewLevel, Timestamp, WorktreeState};
use serde::{Deserialize, Serialize};

use crate::veto::{
    ClassAssessment, DecisionCtx, PathProbe, PolicyView, StaticPolicy, StowawayScan,
};

/// Deterministic, serializable form of [`StaticPolicy`] (sorted
/// collections) — the replay-side policy encoding.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PolicySnapshotData {
    /// When non-empty, ONLY these classes are enabled (StaticPolicy
    /// semantics: empty = all enabled).
    #[serde(default)]
    pub enabled_classes: Vec<String>,
    /// class → review level overrides.
    #[serde(default)]
    pub reviews: BTreeMap<String, ReviewLevel>,
    /// When non-empty, ONLY these op kinds are allowed.
    #[serde(default)]
    pub allowed_ops: Vec<String>,
}

impl PolicySnapshotData {
    pub fn from_static(p: &StaticPolicy) -> Self {
        let mut enabled: Vec<String> = p.enabled_classes.iter().cloned().collect();
        enabled.sort();
        let mut allowed: Vec<String> = p.allowed_ops.iter().cloned().collect();
        allowed.sort();
        PolicySnapshotData {
            enabled_classes: enabled,
            reviews: p.reviews.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            allowed_ops: allowed,
        }
    }

    pub fn to_static(&self) -> StaticPolicy {
        StaticPolicy {
            enabled_classes: self.enabled_classes.iter().cloned().collect::<HashSet<_>>(),
            reviews: self.reviews.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            allowed_ops: self.allowed_ops.iter().cloned().collect::<HashSet<_>>(),
        }
    }
}

/// Every `DecisionCtx` field except `policy`, in serializable form.
/// Field names mirror `DecisionCtx` exactly for audit readability.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionCtxSnapshot {
    pub now: Timestamp,
    pub mode: Mode,
    pub home: PathBuf,
    pub admitted_roots: Vec<PathBuf>,
    pub coverage: Coverage,
    /// Sorted for deterministic serialization.
    pub suspended_categories: Vec<String>,
    pub tcc_gated_roots: Vec<PathBuf>,
    pub open_files: Vec<ProcPathRef>,
    pub lease_index: Vec<Lease>,
    pub stowaway: StowawayScan,
    pub worktree_state: Option<WorktreeState>,
    pub probe: PathProbe,
    /// The policy that was live at RECORD time (context/audit). The policy
    /// used at REPLAY time is supplied to [`Self::restore`] — replaying
    /// "under a different policy" is the point of the harness.
    #[serde(default)]
    pub recorded_policy: PolicySnapshotData,
    pub quarantine_move_safe: bool,
    pub volume_avail_bytes: u64,
    pub volume_reserve_bytes: u64,
    pub fs_idle_days: f64,
    pub plan_referenced: bool,
    pub class: ClassAssessment,
}

impl DecisionCtxSnapshot {
    /// Capture the evidence half of `ctx`. `recorded_policy` should be the
    /// static encoding of the `PolicyView` live at record time (pass the
    /// `StaticPolicy` used to build the ctx, or a faithful equivalent).
    pub fn capture(ctx: &DecisionCtx, recorded_policy: &StaticPolicy) -> Self {
        let mut suspended: Vec<String> = ctx.suspended_categories.iter().cloned().collect();
        suspended.sort();
        DecisionCtxSnapshot {
            now: ctx.now,
            mode: ctx.mode,
            home: ctx.home.clone(),
            admitted_roots: ctx.admitted_roots.clone(),
            coverage: ctx.coverage.clone(),
            suspended_categories: suspended,
            tcc_gated_roots: ctx.tcc_gated_roots.clone(),
            open_files: ctx.open_files.clone(),
            lease_index: ctx.lease_index.clone(),
            stowaway: ctx.stowaway,
            worktree_state: ctx.worktree_state,
            probe: ctx.probe.clone(),
            recorded_policy: PolicySnapshotData::from_static(recorded_policy),
            quarantine_move_safe: ctx.quarantine_move_safe,
            volume_avail_bytes: ctx.volume_avail_bytes,
            volume_reserve_bytes: ctx.volume_reserve_bytes,
            fs_idle_days: ctx.fs_idle_days,
            plan_referenced: ctx.plan_referenced,
            class: ctx.class.clone(),
            // Region probes (bead 5vh) are live evidence, not recorded
            // here — replay restores with fd-evidence-only behavior.
        }
    }

    /// Rebuild a `DecisionCtx` for replay. `policy` is the PolicyView
    /// UNDER TEST — typically the new code's policy, NOT necessarily the
    /// recorded one. To replay under the recorded policy instead, pass
    /// `Arc::new(self.recorded_policy.to_static())`.
    pub fn restore(&self, policy: Arc<dyn PolicyView>) -> DecisionCtx {
        DecisionCtx {
            now: self.now,
            mode: self.mode,
            home: self.home.clone(),
            admitted_roots: self.admitted_roots.clone(),
            coverage: self.coverage.clone(),
            suspended_categories: self
                .suspended_categories
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<HashSet<_>>(),
            tcc_gated_roots: self.tcc_gated_roots.clone(),
            open_files: self.open_files.clone(),
            // Index is a per-cycle perf cache — rebuilt by the caller or
            // left None (linear fallback) for replay scale.
            open_files_index: None,
            lease_index: self.lease_index.clone(),
            stowaway: self.stowaway,
            worktree_state: self.worktree_state,
            probe: self.probe.clone(),
            policy,
            quarantine_move_safe: self.quarantine_move_safe,
            volume_avail_bytes: self.volume_avail_bytes,
            volume_reserve_bytes: self.volume_reserve_bytes,
            fs_idle_days: self.fs_idle_days,
            plan_referenced: self.plan_referenced,
            class: self.class.clone(),
            region_proc: None,
            live_procs: vec![],
            region_budget: None,
        }
    }
}
