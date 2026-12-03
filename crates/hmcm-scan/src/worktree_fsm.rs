//! Worktree lifecycle state machine — spec §51.2 diagram / §10.3 /
//! §23.7 / §46 (bead help_me_clean_my_mac-tnj).
//!
//! ```text
//!   DISCOVERED → COLLECTING →(any veto)→ PROTECTED | UNCERTAIN(veto)
//!                  │ all checks pass
//!                  ▼
//!            EVIDENCE_GATHERING  (two-sided snapshot intent: worktree dir +
//!                  │              admin dir; lease cross-check via LeaseView)
//!                  ▼ coverage not OK → UNCERTAIN + report
//!            CLASSIFIED  (Reclaimable = stale ∧ merged-or-abandoned ∧
//!                  │       no lease ∧ no veto → SAFE | UNCERTAIN by tier)
//!                  ▼ dual review may ONLY downgrade UNCERTAIN→proceed,
//!                    NEVER upgrade (same ratchet as §23.8 / E4.10)
//!            PLANNED  (CleanOp=GitWorktreeRemove, fingerprint, expiry,
//!                  │   policy_version stamped)
//!                  ▼ approved (SAFE auto per mode; UNCERTAIN needs the
//!                    review ratchet to reach Proceed)
//!            EXECUTING  (meta-lock → revalidate git state →
//!                  │     `git worktree remove`, NEVER --force, NEVER
//!                  │     `git worktree lock` → verify)
//!                  ▼
//!            COMMITTED | ABORTED (unlock ONLY the lock this run created —
//!                  journal proves it; never a user's/pre-existing lock;
//!                  never leave locked/half-removed state)
//!   UNKNOWN (evidence conflict) → preserve + alert.
//! ```
//!
//! ## Hard rules encoded here
//!
//! - Transitions require MULTI-SIGNAL evidence: a single fresh mtime or a
//!   single `merged_into_main` bit is never sufficient — staleness needs
//!   idle-time AND content-safety AND lease-posture AND clean evidence.
//! - Lease expiry ALONE only advances a lease to SuspectedIdle + grace
//!   (`worktrees.grace_after_lease_expiry_days`, default 7). A crashed
//!   agent session is not proof of abandonment; within grace the worktree
//!   can be at most [`WorktreeState::SuspectedIdle`], never
//!   [`WorktreeState::StaleCandidate`]/[`WorktreeState::Reclaimable`].
//! - Worktrees NEVER enter the generic quarantine path in v1
//!   (`Verdict::quarantine_eligible` is always `false` here; the only op
//!   ever planned is [`CleanOp::GitWorktreeRemove`]).
//! - Every transition is journaled through [`WorktreeJournal`] as a
//!   [`WorktreeTransition`] record (state, reason, vetoes, wall time).
//!
//! ## Trait seams (what e3l / the daemon wire in)
//!
//! - [`LeaseView`] — hmcm-scan does NOT depend on `hmcm` (dependency
//!   direction is hmcm→hmcm-scan), so the daemon adapts
//!   `LeaseManager::{leases_for_path, leases_under}` into this trait.
//!   `None` = lease data unavailable → UNCERTAIN (fail-safe, never
//!   silently "no leases").
//! - [`WorktreeOps`] — the EXECUTING/COMMITTED/ABORTED half: meta-lock,
//!   git-state revalidation, `git worktree remove` (plain, never
//!   `--force`), post-remove verification. e3l implements this against
//!   the verified §43 command set; this module owns the *decision*
//!   logic and is fully testable without exec-crate internals.
//! - [`WorktreeJournal`] — append port for [`WorktreeTransition`]
//!   records; [`MemoryJournal`] is provided for tests/daemon buffering.
//!
//! ## What this module deliberately does NOT do
//!
//! - No git invocation, no filesystem mutation, no wall-clock reads of
//!   its own — time flows through [`Clock`] (`mono_ms` for lease TTL
//!   math, `wall` for idle-day thresholds), evidence arrives pre-collected
//!   in [`WorktreeEvidence`] (yuc's collector output).
//! - "same-uid-denied" / "nested-dir" vetoes from the §51.2 diagram are
//!   upstream concerns: TCC denial surfaces via [`Coverage::clean_for_safe`]
//!   (`tcc.fda == Some(false)` → UNCERTAIN), and nested-worktree
//!   detection is a walker/collector input, not an FSM transition.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hmcm_core::clock::{SharedClock, Timestamp};
use hmcm_core::coverage::Coverage;
use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::verdict::{Certainty, ReviewLevel, Tier, Verdict};
use hmcm_core::worktree::{WorktreeEvidence, WorktreeState};
use hmcm_core::CleanOp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;

pub type Result<T> = std::result::Result<T, HmcmError>;

const DAY_MS: u64 = 86_400_000;

// ---------------------------------------------------------------------------
// Configuration — guardian.yaml `worktrees:` section (spec §28 defaults)
// ---------------------------------------------------------------------------

/// Squash-merge handling for the merged-or-abandoned signal.
/// `allow_squash` (spec default): the collector's four-condition merged
/// check (§10.3/§43, worktrunk 6-condition) already detects squash-merges
/// via tree-equality/patch-id/simulated-merge, so `merged_into_main ==
/// Some(true)` is trusted regardless of merge style.
/// `DisallowSquash`: conservative — the collector does not expose WHICH
/// merged-detection method matched, so a `Some(true)` cannot be proven to
/// be a true ancestor merge; reclaimable-via-merge degrades to UNCERTAIN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergedPolicy {
    DisallowSquash,
    #[default]
    AllowSquash,
}

/// `worktrees:` config knobs (spec §28 / bead acceptance list).
/// Defaults ARE the spec; [`WorktreeConfig::from_guardian_yaml`] overlays
/// a tolerant YAML-subset parse (same contract as
/// `hmcm::agent::config::LeaseConfig::from_guardian_yaml` — missing keys
/// keep defaults, malformed values are ignored, not fatal).
#[derive(Clone, Debug)]
pub struct WorktreeConfig {
    /// `worktrees.idle_threshold_days` — 14. Newest-fs-activity age required
    /// for the idle signal.
    pub idle_threshold_days: f64,
    /// `worktrees.session_idle_days` — 30. Last-session-activity age
    /// required when session evidence exists.
    pub session_idle_days: f64,
    /// `worktrees.grace_after_lease_expiry_days` — 7. SuspectedIdle grace
    /// before a lease counts as stale evidence. NEVER bypassed: lease
    /// expiry alone cannot skip this window.
    pub grace_after_lease_expiry_days: f64,
    /// `worktrees.require_clean` — dirty worktree → PROTECTED.
    pub require_clean: bool,
    /// `worktrees.require_no_unpushed` — unpushed commits → PROTECTED.
    pub require_no_unpushed: bool,
    /// `worktrees.merged_policy` — `allow_squash` (default) | strict.
    pub merged_policy: MergedPolicy,
    /// `worktrees.check_locks` — git `locked` flag → PROTECTED.
    pub check_locks: bool,
    /// `worktrees.check_ignored_regenerable` — non-regenerable ignored
    /// entries → PROTECTED (edge case #37, `.env` trap).
    pub check_ignored_regenerable: bool,
    /// `worktrees.exclude_submodules` — populated submodules → PROTECTED
    /// (§10.2/§23.7: excluded from ALL auto-ops).
    pub exclude_submodules: bool,
    /// `worktrees.dual_review` — UNCERTAIN reclaimables need a 2-approval
    /// quorum to reach PLANNED; the ratchet can only downgrade.
    pub dual_review: bool,
    /// Plan lifetime stamped on every [`WorktreePlan`] (spec §21.6: 24h).
    pub plan_ttl: std::time::Duration,
}

impl Default for WorktreeConfig {
    fn default() -> Self {
        WorktreeConfig {
            idle_threshold_days: 14.0,
            session_idle_days: 30.0,
            grace_after_lease_expiry_days: 7.0,
            require_clean: true,
            require_no_unpushed: true,
            merged_policy: MergedPolicy::AllowSquash,
            check_locks: true,
            check_ignored_regenerable: true,
            exclude_submodules: true,
            dual_review: true,
            plan_ttl: std::time::Duration::from_secs(24 * 3600),
        }
    }
}

impl WorktreeConfig {
    /// Tolerant `worktrees:`-section parser. No YAML dep in this crate —
    /// a line-oriented subset parser: top-level `worktrees:` opens the
    /// section, indented `key: scalar` lines set knobs, the next
    /// non-indented key closes it. Scalars: int/float days, `true`/`false`,
    /// `allow_squash`/`disallow_squash`/`strict`/`merged_only`.
    pub fn from_guardian_yaml(yaml: &str) -> Self {
        let mut cfg = WorktreeConfig::default();
        let mut in_section = false;
        for raw in yaml.lines() {
            let line = raw.trim_end();
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if indent == 0 {
                in_section = line.trim_end() == "worktrees:";
                continue;
            }
            if !in_section {
                continue;
            }
            let body = line.trim_start();
            let Some((key, val)) = body.split_once(':') else {
                continue;
            };
            // strip inline comment + whitespace
            let val = val.split('#').next().unwrap_or("").trim();
            let key = key.trim();
            match key {
                "idle_threshold_days" => {
                    if let Ok(v) = val.parse::<f64>() {
                        cfg.idle_threshold_days = v;
                    }
                }
                "session_idle_days" => {
                    if let Ok(v) = val.parse::<f64>() {
                        cfg.session_idle_days = v;
                    }
                }
                "grace_after_lease_expiry_days" => {
                    if let Ok(v) = val.parse::<f64>() {
                        cfg.grace_after_lease_expiry_days = v;
                    }
                }
                "require_clean" => {
                    if let Ok(v) = val.parse::<bool>() {
                        cfg.require_clean = v;
                    }
                }
                "require_no_unpushed" => {
                    if let Ok(v) = val.parse::<bool>() {
                        cfg.require_no_unpushed = v;
                    }
                }
                "merged_policy" => match val {
                    "allow_squash" => cfg.merged_policy = MergedPolicy::AllowSquash,
                    "disallow_squash" | "strict" | "merged_only" => {
                        cfg.merged_policy = MergedPolicy::DisallowSquash
                    }
                    _ => {}
                },
                "check_locks" => {
                    if let Ok(v) = val.parse::<bool>() {
                        cfg.check_locks = v;
                    }
                }
                "check_ignored_regenerable" => {
                    if let Ok(v) = val.parse::<bool>() {
                        cfg.check_ignored_regenerable = v;
                    }
                }
                "exclude_submodules" => {
                    if let Ok(v) = val.parse::<bool>() {
                        cfg.exclude_submodules = v;
                    }
                }
                "dual_review" => {
                    if let Ok(v) = val.parse::<bool>() {
                        cfg.dual_review = v;
                    }
                }
                _ => {} // unknown keys ignored — tolerant by contract
            }
        }
        cfg
    }

    fn grace_mono_ms(&self) -> u64 {
        (self.grace_after_lease_expiry_days * DAY_MS as f64) as u64
    }
}

// ---------------------------------------------------------------------------
// Lease view — the ONLY lease signal the FSM consumes
// ---------------------------------------------------------------------------

/// Lease lifecycle as seen by the worktree FSM. Mirrors
/// `hmcm_core::lease::LeaseState` minus `Released`/`Expired` (released
/// leases hold nothing and are filtered out by the view; `Expired` is a
/// wall-clock label the monotonic fields supersede).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseSnapshotState {
    Active,
    SuspectedIdle,
    StaleCandidate,
}

/// One non-released lease covering or inside a worktree path.
/// The daemon adapter maps `LeaseEntry` fields 1:1 —
/// `expires_mono_ms`/`state_since_mono_ms` are the monotonic authorities
/// (spec §14.2: TTL math is NEVER wall-clock).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSnapshot {
    pub owner: String,
    pub session_id: Option<String>,
    pub path: PathBuf,
    pub state: LeaseSnapshotState,
    /// Wall-clock deadline — display/audit only.
    pub expires_at: Timestamp,
    /// Monotonic deadline — the ONLY expiry authority.
    pub expires_mono_ms: u64,
    /// Mono ms when `state` last changed — grace-period anchor.
    pub state_since_mono_ms: u64,
}

/// Minimal lease read port. hmcm-scan cannot name `LeaseManager` (it
/// lives in the `hmcm` crate, which depends on this one), so the daemon
/// adapts it. Contract: return EVERY non-released lease whose canonical
/// path equals `path`, is an ANCESTOR of it, OR lies strictly UNDER it —
/// i.e. the union of `LeaseManager::leases_for_path(path)` and
/// `LeaseManager::leases_under(path)`, mapped into [`LeaseSnapshot`].
///
/// `None` means "lease state undeterminable" → the FSM answers UNCERTAIN.
/// Returning `Some(vec![])` asserts positively that no lease covers the
/// worktree — only do that when the underlying store was actually read.
pub trait LeaseView: Send + Sync {
    fn leases_for_worktree(&self, path: &Path) -> Option<Vec<LeaseSnapshot>>;
}

/// Conservative default: no lease data → `None` → UNCERTAIN. NEVER
/// silently treat "unwired" as "no leases".
pub struct NoopLeaseView;

impl LeaseView for NoopLeaseView {
    fn leases_for_worktree(&self, _path: &Path) -> Option<Vec<LeaseSnapshot>> {
        None
    }
}

/// Test/daemon helper: a fixed lease set.
pub struct StaticLeaseView {
    pub leases: Vec<LeaseSnapshot>,
}

impl LeaseView for StaticLeaseView {
    fn leases_for_worktree(&self, _path: &Path) -> Option<Vec<LeaseSnapshot>> {
        Some(self.leases.clone())
    }
}

// ---------------------------------------------------------------------------// Journaling — every transition recorded
// ---------------------------------------------------------------------------

/// One FSM transition, journaled. `from`/`to` are [`WorktreeState`]s;
/// `reason` is a short machine token plus human detail;
/// `vetoes` carries the SkipReason set active at transition time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeTransition {
    pub path: PathBuf,
    pub from: WorktreeState,
    pub to: WorktreeState,
    pub at: Timestamp,
    pub reason: String,
    pub vetoes: Vec<SkipReason>,
}

/// Append port for [`WorktreeTransition`] records. The daemon maps this
/// onto the §22.3 journal/ledger; scan-side it is a plain trait (same
/// pattern as `sweep::StaleSink`).
pub trait WorktreeJournal: Send + Sync {
    fn record(&self, t: &WorktreeTransition) -> Result<()>;
}

/// Drops everything — observe-mode/tests that don't assert on the journal.
pub struct NoopJournal;

impl WorktreeJournal for NoopJournal {
    fn record(&self, _t: &WorktreeTransition) -> Result<()> {
        Ok(())
    }
}

/// In-memory journal for tests and daemon-side buffering before flush.
#[derive(Default)]
pub struct MemoryJournal {
    inner: Mutex<Vec<WorktreeTransition>>,
}

impl MemoryJournal {
    pub fn new() -> Self {
        MemoryJournal {
            inner: Mutex::new(Vec::new()),
        }
    }
    pub fn records(&self) -> Vec<WorktreeTransition> {
        self.inner.lock().unwrap().clone()
    }
    pub fn last(&self) -> Option<WorktreeTransition> {
        self.inner.lock().unwrap().last().cloned()
    }
}

impl WorktreeJournal for MemoryJournal {
    fn record(&self, t: &WorktreeTransition) -> Result<()> {
        self.inner.lock().unwrap().push(t.clone());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Review ratchet — §23.8 / E4.10: approval can ONLY downgrade
// ---------------------------------------------------------------------------

/// Outcome of the advisory review gate for a classified worktree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewDecision {
    /// May proceed to PLANNED.
    Proceed,
    /// Review said no (or tier can never be approved) → preserve + report.
    Preserve,
    /// Quorum not reached (abstain/timeout/unavailable) → preserve this
    /// cycle, retry next scan. Defer is NOT approval.
    Defer,
}

/// The ratchet. SAFE worktrees proceed without review (auto per mode —
/// the daemon's Mode gate still applies). UNCERTAIN worktrees proceed
/// ONLY on a clean dual quorum when `dual_review` is on; with
/// `dual_review` off they can never be planned (v1
/// `uncertain_action: preserve_report`). PROTECTED/UNKNOWN/REPORT_ONLY
/// can NEVER be upgraded to Proceed by any vote count.
pub fn review_ratchet(
    tier: Tier,
    approvals: u32,
    rejections: u32,
    timed_out: bool,
    dual_review: bool,
) -> ReviewDecision {
    match tier {
        Tier::Safe => ReviewDecision::Proceed,
        Tier::Uncertain if dual_review => {
            if rejections > 0 {
                ReviewDecision::Preserve
            } else if approvals >= 2 && !timed_out {
                ReviewDecision::Proceed
            } else {
                ReviewDecision::Defer
            }
        }
        // Uncertain without dual review, or any non-actionable tier:
        // preserve. The ratchet has no upgrade path.
        _ => ReviewDecision::Preserve,
    }
}

// ---------------------------------------------------------------------------
// Classification result
// ---------------------------------------------------------------------------

/// What [`WorktreeFsm::classify`] decided for one worktree. `state` is
/// the furthest lifecycle state reached / terminal state landed on;
/// `tier` is the verdict tier (Protected/Uncertain/Safe/ReportOnly/Unknown).
/// Worktrees NEVER get `quarantine_eligible` — v1 has no generic-quarantine
/// path for them (§10.1/§10.2 deferred).
#[derive(Clone, Debug)]
pub struct Classification {
    pub state: WorktreeState,
    pub tier: Tier,
    pub vetoes: Vec<SkipReason>,
    pub requires_review: ReviewLevel,
    pub verdict: Verdict,
    /// Human-readable evidence notes ("dirty worktree", "lease active").
    pub notes: Vec<String>,
    /// Transitions emitted this pass — also pushed to the journal.
    pub transitions: Vec<WorktreeTransition>,
}

impl Classification {
    fn new(state: WorktreeState, tier: Tier, basis: String) -> Self {
        let requires_review = if tier == Tier::Uncertain {
            ReviewLevel::Dual
        } else {
            ReviewLevel::None
        };
        Classification {
            state,
            tier,
            vetoes: vec![],
            requires_review,
            verdict: Verdict {
                tier,
                certainty: if tier == Tier::Safe {
                    Certainty::PolicySufficient
                } else {
                    Certainty::Likely
                },
                confidence: if tier == Tier::Safe { 0.9 } else { 0.5 },
                basis,
                alternatives: vec![],
                factors: vec![],
                vetoes: vec![],
                requires_review,
                safe_eligible: tier == Tier::Safe,
                // §10.2 deferred: worktrees NEVER enter generic quarantine.
                quarantine_eligible: false,
                policy_rule_id: Some("worktrees.fsm".into()),
            },
            notes: vec![],
            transitions: vec![],
        }
    }
}

// ---------------------------------------------------------------------------
// Plan + ops seam (EXECUTING → COMMITTED | ABORTED)
// ---------------------------------------------------------------------------

/// A fingerprinted, expiring GitWorktreeRemove plan (PLANNED state).
/// `policy_version` + `evidence_hash` bind approval to the exact evidence
/// set; `expires_at` makes stale plans invalid (§21.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorktreePlan {
    pub path: PathBuf,
    pub repo: PathBuf,
    /// HEAD observed at classify time — revalidation fails if it moved.
    pub head_sha: Option<String>,
    pub branch: Option<String>,
    pub op: CleanOp,
    pub tier: Tier,
    pub fingerprint: PathFingerprint,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub policy_version: String,
    /// sha256 over the canonical evidence summary (path/head/branch/
    /// merged/idle-days/vetoes-empty) — drift detection for re-review.
    pub evidence_hash: String,
}

impl WorktreePlan {
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }
    pub fn worktree_path(&self) -> &Path {
        match &self.op {
            CleanOp::GitWorktreeRemove { worktree, .. } => worktree,
            _ => &self.path,
        }
    }
}

/// Proof that THIS run created the `lock:<canon>` meta-lock. The daemon
/// adapter wraps `LeaseManager::begin_clean_op`/`end_clean_op`; the
/// journal's EXECUTING transition records the lock key, which is what
/// makes "unlock only if journal proves hmcm created that lock" checkable.
/// The FSM never calls `git worktree lock` and never unlocks a lock it
/// did not acquire through [`WorktreeOps::acquire_meta_lock`].
#[derive(Clone, Debug)]
pub struct MetaLock {
    /// `lock:<canonical-path>` key handed to the lease/cleanup-lock store.
    pub key: String,
}

/// Exec-side port for the EXECUTING/COMMITTED/ABORTED half. e3l implements
/// this against the §43 verified command set + `LeaseManager` meta-locks.
/// Contract the implementor MUST honor:
///   * `git_worktree_remove` runs plain `git worktree remove` — NEVER
///     `--force`, and the worktree must NOT be `git worktree lock`ed
///     beforehand (a locked worktree needs double `--force`; we want
///     neither).
///   * `revalidate` re-collects fresh [`WorktreeEvidence`] immediately
///     pre-dispatch (L4 revalidation, §24.3) — including the fingerprint
///     check against the plan's [`PathFingerprint`].
///   * `release_meta_lock` is only ever called with the [`MetaLock`] this
///     run acquired; a foreign/pre-existing lock is never touched.
pub trait WorktreeOps {
    /// Install the hmcm meta-lock denying lease acquisition on `path`.
    fn acquire_meta_lock(&mut self, path: &Path) -> Result<MetaLock>;
    /// Release a meta-lock previously returned by `acquire_meta_lock`.
    fn release_meta_lock(&mut self, lock: &MetaLock) -> Result<()>;
    /// Fresh git-state evidence for `worktree` at exec time.
    fn revalidate(&mut self, repo: &Path, worktree: &Path) -> Result<WorktreeEvidence>;
    /// `git -C <repo> worktree remove <worktree>` — plain, never --force.
    /// `Err` = git refused (dirty/unlocked-mismatch) → caller aborts.
    fn git_worktree_remove(&mut self, repo: &Path, worktree: &Path) -> Result<()>;
    /// Post-remove verification: worktree absent from `worktree list`
    /// AND directory gone. `Ok(false)` = unverified → ABORTED+report,
    /// never claim success.
    fn verify_removed(&self, repo: &Path, worktree: &Path) -> Result<bool>;
}

/// Terminal outcome of [`WorktreeFsm::execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecuteOutcome {
    /// journal COMMIT recorded; ledger/reclaimed-verdict is the daemon's.
    Committed { path: PathBuf },
    /// Failure at any exec step: meta-lock released (only if WE created
    /// it), worktree preserved or reported — never locked/half-removed.
    Aborted { path: PathBuf, reason: String },
}

// ---------------------------------------------------------------------------
// The state machine
// ---------------------------------------------------------------------------

/// Worktree lifecycle FSM. Holds config + clock; all evidence arrives
/// per-call (stateless across worktrees — safe to share).
pub struct WorktreeFsm {
    pub config: WorktreeConfig,
    clock: SharedClock,
}

/// Effective lease posture for the worktree at `now_mono`, mirroring
/// `LeaseManager::sweep` semantics: Active past `expires_mono_ms` is
/// SuspectedIdle (grace anchored at the expiry instant); SuspectedIdle
/// past `grace` is StaleCandidate. StaleCandidate is terminal-ish stale
/// evidence — the sweeper never deletes on TTL alone and neither do we.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeasePosture {
    /// At least one lease still live → worktree is Active.
    Active,
    /// Only SuspectedIdle leases inside grace → worktree SuspectedIdle.
    SuspectedIdle,
    /// No live/idle-blocking leases: either none at all, or every lease
    /// has aged past grace into StaleCandidate (positive stale signal).
    StaleOrNone,
}

impl WorktreeFsm {
    pub fn new(config: WorktreeConfig, clock: SharedClock) -> Self {
        WorktreeFsm { config, clock }
    }

    pub fn config(&self) -> &WorktreeConfig {
        &self.config
    }

    // -- internal helpers ----------------------------------------------------

    fn tr(
        &self,
        path: &Path,
        from: WorktreeState,
        to: WorktreeState,
        reason: impl Into<String>,
        vetoes: &[SkipReason],
    ) -> WorktreeTransition {
        WorktreeTransition {
            path: path.to_path_buf(),
            from,
            to,
            at: self.clock.wall(),
            reason: reason.into(),
            vetoes: vetoes.to_vec(),
        }
    }

    /// Push a transition onto `out` AND best-effort journal it. Journal
    /// failure during classify degrades to a warn — classification is
    /// advisory; EXECUTING propagates journal errors instead (INTENT must
    /// be durable before any mutation, §23.6 analog).
    fn emit(
        &self,
        out: &mut Vec<WorktreeTransition>,
        journal: &dyn WorktreeJournal,
        t: WorktreeTransition,
    ) {
        if let Err(e) = journal.record(&t) {
            warn!(path = %t.path.display(), error = %e, "worktree transition journal failed");
        }
        out.push(t);
    }

    /// Compute each lease's effective state at `now_mono` (sweep-equivalent).
    fn effective_lease_state(
        l: &LeaseSnapshot,
        now_mono: u64,
        grace_ms: u64,
    ) -> LeaseSnapshotState {
        match l.state {
            LeaseSnapshotState::Active => {
                if now_mono > l.expires_mono_ms {
                    // expired → SuspectedIdle; grace restarts at expiry
                    if now_mono.saturating_sub(l.expires_mono_ms) > grace_ms {
                        LeaseSnapshotState::StaleCandidate
                    } else {
                        LeaseSnapshotState::SuspectedIdle
                    }
                } else {
                    LeaseSnapshotState::Active
                }
            }
            LeaseSnapshotState::SuspectedIdle => {
                if now_mono.saturating_sub(l.state_since_mono_ms) > grace_ms {
                    LeaseSnapshotState::StaleCandidate
                } else {
                    LeaseSnapshotState::SuspectedIdle
                }
            }
            LeaseSnapshotState::StaleCandidate => LeaseSnapshotState::StaleCandidate,
        }
    }

    /// Worst-case posture across all covering leases: any Active blocks
    /// everything; else any in-grace SuspectedIdle blocks staleness;
    /// else stale-or-none.
    fn lease_posture(&self, leases: &[LeaseSnapshot], now_mono: u64) -> LeasePosture {
        let grace = self.config.grace_mono_ms();
        let mut saw_idle = false;
        for l in leases {
            match Self::effective_lease_state(l, now_mono, grace) {
                LeaseSnapshotState::Active => return LeasePosture::Active,
                LeaseSnapshotState::SuspectedIdle => saw_idle = true,
                LeaseSnapshotState::StaleCandidate => {}
            }
        }
        if saw_idle {
            LeasePosture::SuspectedIdle
        } else {
            LeasePosture::StaleOrNone
        }
    }

    /// Synthesize FSM-level vetoes on top of the collector's `ev.vetoes`.
    /// Returns (merged dedup'd veto list, evidence-gap notes). Gaps are
    /// NOT vetoes — they route to UNCERTAIN, not PROTECTED.
    fn screen_vetoes(&self, ev: &WorktreeEvidence) -> (Vec<SkipReason>, Vec<String>) {
        let mut vetoes = ev.vetoes.clone();
        let mut notes = Vec::new();
        let push =
            |r: SkipReason, note: &str, vetoes: &mut Vec<SkipReason>, notes: &mut Vec<String>| {
                if !vetoes.contains(&r) {
                    vetoes.push(r);
                }
                notes.push(note.to_string());
            };

        if self.config.check_locks && (ev.locked || ev.git.locked) {
            push(
                SkipReason::WorktreeLocked,
                "worktree locked",
                &mut vetoes,
                &mut notes,
            );
        }
        if self.config.exclude_submodules && ev.git.has_submodules {
            push(
                SkipReason::WorktreeSubmodules,
                "populated submodules excluded from all auto-ops",
                &mut vetoes,
                &mut notes,
            );
        }
        if ev.git.in_progress_op.is_some() {
            push(
                SkipReason::WorktreeInProgressOp,
                &format!(
                    "git operation in progress: {}",
                    ev.git.in_progress_op.as_deref().unwrap_or("?")
                ),
                &mut vetoes,
                &mut notes,
            );
        }
        if ev.bare || ev.git.is_bare {
            push(
                SkipReason::ProtectedClass,
                "bare repository worktree",
                &mut vetoes,
                &mut notes,
            );
        }
        if self.config.require_clean {
            match ev.git.dirty {
                Some(true) => push(
                    SkipReason::ProtectedClass,
                    "worktree has uncommitted changes",
                    &mut vetoes,
                    &mut notes,
                ),
                None => notes.push("cleanliness undetermined (status probe failed)".into()),
                _ => {}
            }
        }
        if self.config.require_no_unpushed {
            match ev.git.unpushed_count {
                Some(n) if n > 0 => push(
                    SkipReason::UnpushedCommits,
                    &format!("{n} unpushed commits"),
                    &mut vetoes,
                    &mut notes,
                ),
                None => notes.push("unpushed-commit count undetermined".into()),
                _ => {}
            }
        }
        if self.config.check_ignored_regenerable && !ev.git.ignored_non_regenerable.is_empty() {
            push(
                SkipReason::IgnoredNonRegenerable,
                &format!(
                    "{} ignored non-regenerable entries",
                    ev.git.ignored_non_regenerable.len()
                ),
                &mut vetoes,
                &mut notes,
            );
        }
        (vetoes, notes)
    }

    /// merged-or-abandoned content signal (§51.2). `merged` = collector's
    /// four-condition check says HEAD is in main (policy-filtered);
    /// `abandoned` = nothing local-only exists (`unpushed_count == 0`
    /// means every commit is reachable from a remote — the branch ref
    /// survives `git worktree remove`, so no work is lost).
    fn merged_or_abandoned(&self, ev: &WorktreeEvidence) -> (bool, &'static str) {
        let merged = match ev.git.merged_into_main {
            Some(true) => match self.config.merged_policy {
                MergedPolicy::AllowSquash => true,
                // Squash merges are indistinguishable from true merges in
                // the evidence bundle — conservative: not proven.
                MergedPolicy::DisallowSquash => false,
            },
            _ => false,
        };
        if merged {
            return (true, "merged-into-main");
        }
        if ev.git.unpushed_count == Some(0) {
            return (true, "abandoned-all-commits-on-remotes");
        }
        (false, "not-merged-or-abandoned")
    }

    /// Idle signals. Returns (idle_ok, gap_notes).
    ///   * fs idle: `newest_mtime` age ≥ `idle_threshold_days`.
    ///   * session idle: when `last_session_activity` exists its age must
    ///     be ≥ `session_idle_days`; absent session evidence does not
    ///     block (the fs signal stands alone).
    ///   * BOTH absent → cannot prove idle → gap (UNCERTAIN), not stale.
    fn idle_signals(&self, ev: &WorktreeEvidence, now: Timestamp) -> (bool, Vec<String>) {
        let mut notes = Vec::new();
        let fs_days = ev.newest_mtime.map(|t| now.days_since(t));
        let sess_days = ev.last_session_activity.map(|t| now.days_since(t));
        match (fs_days, sess_days) {
            (None, None) => {
                notes.push("no filesystem/session activity evidence".into());
                return (false, notes);
            }
            _ => {}
        }
        let fs_ok = fs_days
            .map(|d| d >= self.config.idle_threshold_days)
            .unwrap_or(false);
        if fs_days.is_none() {
            notes.push("newest_mtime absent — fs idle unproven".into());
        }
        let sess_ok = match sess_days {
            // A fresh session is NOT an evidence gap — it simply means
            // "not idle" → Active downstream. Only MISSING signals gap.
            Some(d) => d >= self.config.session_idle_days,
            None => true, // no session evidence — fs signal decides
        };
        (fs_ok && sess_ok, notes)
    }

    // -- public API ------------------------------------------------------------

    /// Drive one worktree through DISCOVERED → COLLECTING →
    /// EVIDENCE_GATHERING → coverage → CLASSIFIED. Mutates `ev.state` to
    /// the landed state and `ev.vetoes` with synthesized vetoes; returns
    /// the [`Classification`] (tier + notes + journaled transitions).
    ///
    /// `coverage` is the scan-cycle [`Coverage`]; `None` = unknown →
    /// UNCERTAIN (fail-safe). `leases` is the [`LeaseView`] port — `None`
    /// lease data → UNCERTAIN.
    pub fn classify(
        &self,
        ev: &mut WorktreeEvidence,
        leases: &dyn LeaseView,
        coverage: Option<&Coverage>,
        journal: &dyn WorktreeJournal,
    ) -> Classification {
        let mut out_transitions: Vec<WorktreeTransition> = Vec::new();
        let now_wall = self.clock.wall();
        let now_mono = self.clock.mono_ms();

        // Idempotent: already-terminal inputs echo their state.
        if matches!(
            ev.state,
            WorktreeState::Protected
                | WorktreeState::Deleted
                | WorktreeState::Committed
                | WorktreeState::Aborted
                | WorktreeState::Unknown
        ) {
            let tier = match ev.state {
                WorktreeState::Protected => Tier::Protected,
                WorktreeState::Unknown => Tier::Unknown,
                _ => Tier::ReportOnly,
            };
            let mut c = Classification::new(
                ev.state,
                tier,
                format!(
                    "worktree {} already terminal ({})",
                    ev.path.display(),
                    ev.state.as_str()
                ),
            );
            c.requires_review = ReviewLevel::None;
            return c;
        }

        // -- DISCOVERED → COLLECTING -------------------------------------
        // Only DISCOVERED gets an explicit Collecting transition; the
        // collector already hands us EvidenceGathering (and re-entry on
        // Classified/Reclaimable must not emit backwards edges).
        if ev.state == WorktreeState::Discovered {
            let t = self.tr(
                &ev.path,
                WorktreeState::Discovered,
                WorktreeState::Collecting,
                "discovered via worktree inventory/hooks",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Collecting;
        }
        // `from` for the next transitions = wherever the machine sits now.
        let mut from = ev.state;

        // -- evidence conflict → UNKNOWN (preserve + alert) ---------------
        // `prunable` in porcelain while we still hold evidence = git and
        // the filesystem disagree; never guess.
        if ev.prunable_reason.is_some() {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Unknown,
                format!(
                    "evidence conflict: prunable ({})",
                    ev.prunable_reason.as_deref().unwrap_or("?")
                ),
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Unknown;
            let mut c = Classification::new(
                WorktreeState::Unknown,
                Tier::Unknown,
                format!(
                    "worktree {} prunable-but-present: evidence conflict",
                    ev.path.display()
                ),
            );
            c.transitions = out_transitions;
            return c;
        }
        if !ev.git.is_worktree {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Unknown,
                "evidence conflict: git.is_worktree=false",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Unknown;
            let mut c = Classification::new(
                WorktreeState::Unknown,
                Tier::Unknown,
                format!(
                    "worktree {} evidence says not-a-worktree",
                    ev.path.display()
                ),
            );
            c.transitions = out_transitions;
            return c;
        }

        // -- COLLECTING veto screen → PROTECTED | UNCERTAIN --------------
        let (vetoes, mut notes) = self.screen_vetoes(ev);
        ev.vetoes = vetoes.clone();

        if vetoes.iter().any(|v| crate::decide::is_hard_veto(*v)) {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Protected,
                format!(
                    "hard veto: {}",
                    vetoes
                        .iter()
                        .map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                &vetoes,
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Protected;
            let mut c = Classification::new(
                WorktreeState::Protected,
                Tier::Protected,
                format!(
                    "worktree {} protected: {} veto(s) at {}",
                    ev.path.display(),
                    vetoes.len(),
                    ev.path.display()
                ),
            );
            c.vetoes = vetoes;
            c.notes = notes;
            c.verdict.vetoes = c.vetoes.clone();
            c.transitions = out_transitions;
            return c;
        }
        // Soft vetoes only (e.g. countermanded by config): UNCERTAIN.
        if !vetoes.is_empty() {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Classified,
                format!(
                    "soft veto: {}",
                    vetoes
                        .iter()
                        .map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                &vetoes,
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Classified;
            let mut c = Classification::new(
                WorktreeState::Classified,
                Tier::Uncertain,
                format!(
                    "worktree {} uncertain: soft veto {}",
                    ev.path.display(),
                    vetoes[0].as_str()
                ),
            );
            c.vetoes = vetoes;
            c.notes = notes;
            c.verdict.vetoes = c.vetoes.clone();
            c.transitions = out_transitions;
            return c;
        }

        // -- EVIDENCE_GATHERING: lease cross-check + coverage -------------
        // Only emit the transition when we actually passed through
        // Collecting this pass (collector input already sits at
        // EvidenceGathering — a self-edge would be journal noise).
        if ev.state == WorktreeState::Collecting {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::EvidenceGathering,
                "two-sided snapshot intent + lease cross-check",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::EvidenceGathering;
            from = WorktreeState::EvidenceGathering;
        }

        // Lease view unavailable → UNCERTAIN (never assume no leases).
        let Some(lease_list) = leases.leases_for_worktree(&ev.path) else {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Classified,
                "lease view unavailable — cannot prove no-lease",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Classified;
            notes.push("lease cross-check unavailable".into());
            let mut c = Classification::new(
                WorktreeState::Classified,
                Tier::Uncertain,
                format!(
                    "worktree {} uncertain: lease view unavailable at {}",
                    ev.path.display(),
                    now_wall.as_millis()
                ),
            );
            c.notes = notes;
            c.transitions = out_transitions;
            return c;
        };

        // Active lease → worktree is Active, full stop.
        if self.lease_posture(&lease_list, now_mono) == LeasePosture::Active {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Active,
                "active lease covers worktree",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Active;
            let mut c = Classification::new(
                WorktreeState::Active,
                Tier::ReportOnly,
                format!(
                    "worktree {} active: live lease at {}",
                    ev.path.display(),
                    now_wall.as_millis()
                ),
            );
            c.notes = notes;
            c.transitions = out_transitions;
            return c;
        }

        // Coverage gate (spec §51.2: not OK → UNCERTAIN + report).
        let coverage_ok = coverage.map(|c| c.clean_for_safe()).unwrap_or(false);
        if !coverage_ok {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Classified,
                "coverage not clean_for_safe — UNCERTAIN ceiling",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Classified;
            notes.push("coverage degraded (pids_denied/fsevents_dropped/tcc/fd-sweep)".into());
            let mut c = Classification::new(
                WorktreeState::Classified,
                Tier::Uncertain,
                format!(
                    "worktree {} uncertain: coverage ceiling at {}",
                    ev.path.display(),
                    now_wall.as_millis()
                ),
            );
            c.notes = notes;
            c.transitions = out_transitions;
            return c;
        }

        // -- CLASSIFIED ----------------------------------------------------
        if from != WorktreeState::Classified {
            let t = self.tr(
                &ev.path,
                from,
                WorktreeState::Classified,
                "evidence complete: classified",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
        }
        ev.state = WorktreeState::Classified;

        // Evidence gaps → UNCERTAIN (multi-signal rule: missing signals
        // can never be promoted to stale/reclaimable).
        let mut gaps = notes.clone();
        let (idle_ok, idle_notes) = self.idle_signals(ev, now_wall);
        gaps.extend(idle_notes);
        let (content_ok, content_which) = self.merged_or_abandoned(ev);
        if ev.git.head_sha.is_none() {
            gaps.push("head_sha absent — cannot bind revalidation".into());
        }
        // merged_into_main undetermined AND unpushed not proven zero →
        // content safety unproven (gap, not veto).
        if !content_ok && ev.git.merged_into_main.is_none() && ev.git.unpushed_count != Some(0) {
            gaps.push("merged-into-main undetermined and unpushed unknown".into());
        }
        if !gaps.is_empty() {
            let t = self.tr(
                &ev.path,
                WorktreeState::Classified,
                WorktreeState::Classified,
                format!("evidence gaps: {}", gaps.join("; ")),
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            let mut c = Classification::new(
                WorktreeState::Classified,
                Tier::Uncertain,
                format!(
                    "worktree {} uncertain: {} evidence gap(s) at {}",
                    ev.path.display(),
                    gaps.len(),
                    now_wall.as_millis()
                ),
            );
            c.notes = gaps;
            c.transitions = out_transitions;
            return c;
        }

        // Lease posture gates staleness. In-grace SuspectedIdle → the
        // worktree itself is SuspectedIdle (lease expiry alone never
        // reaches StaleCandidate).
        match self.lease_posture(&lease_list, now_mono) {
            LeasePosture::Active => unreachable!("active handled above"),
            LeasePosture::SuspectedIdle => {
                let t = self.tr(
                    &ev.path,
                    WorktreeState::Classified,
                    WorktreeState::SuspectedIdle,
                    "leases suspected-idle within grace period",
                    &[],
                );
                self.emit(&mut out_transitions, journal, t);
                ev.state = WorktreeState::SuspectedIdle;
                let mut c = Classification::new(
                    WorktreeState::SuspectedIdle,
                    Tier::ReportOnly,
                    format!(
                        "worktree {} suspected-idle: lease grace at {}",
                        ev.path.display(),
                        now_wall.as_millis()
                    ),
                );
                c.notes = notes;
                c.transitions = out_transitions;
                return c;
            }
            LeasePosture::StaleOrNone => {}
        }

        // Not idle → still in use → Active.
        if !idle_ok {
            let t = self.tr(
                &ev.path,
                WorktreeState::Classified,
                WorktreeState::Active,
                "activity within idle thresholds",
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::Active;
            let mut c = Classification::new(
                WorktreeState::Active,
                Tier::ReportOnly,
                format!(
                    "worktree {} active: idle threshold not met at {}",
                    ev.path.display(),
                    now_wall.as_millis()
                ),
            );
            c.notes = notes;
            c.transitions = out_transitions;
            return c;
        }

        // Idle but content not proven merged-or-abandoned → StaleCandidate
        // (stale, but NOT reclaimable — preserve + report as UNCERTAIN).
        if !content_ok {
            let t = self.tr(
                &ev.path,
                WorktreeState::Classified,
                WorktreeState::StaleCandidate,
                format!("stale but {}", content_which),
                &[],
            );
            self.emit(&mut out_transitions, journal, t);
            ev.state = WorktreeState::StaleCandidate;
            let mut c = Classification::new(
                WorktreeState::StaleCandidate,
                Tier::Uncertain,
                format!(
                    "worktree {} stale-candidate: {} at {}",
                    ev.path.display(),
                    content_which,
                    now_wall.as_millis()
                ),
            );
            c.notes = notes;
            c.transitions = out_transitions;
            return c;
        }

        // All gates passed → Reclaimable. Tier: SAFE only on the strong
        // merged-into-main proof; abandoned-via-remotes alone is UNCERTAIN
        // (dual review required to plan, §51.2 ratchet).
        let strong = ev.git.merged_into_main == Some(true)
            && self.config.merged_policy == MergedPolicy::AllowSquash;
        let (tier, basis_which) = if strong {
            (Tier::Safe, "merged-into-main")
        } else {
            (Tier::Uncertain, content_which)
        };
        let t = self.tr(
            &ev.path,
            WorktreeState::Classified,
            WorktreeState::Reclaimable,
            format!("reclaimable: idle+{}+no-lease+no-veto", basis_which),
            &[],
        );
        self.emit(&mut out_transitions, journal, t);
        ev.state = WorktreeState::Reclaimable;

        let idle_days = ev.idle_days(now_wall);
        let mut c = Classification::new(
            WorktreeState::Reclaimable,
            tier,
            format!(
                "worktree {} reclaimable: {} content proof, {:.1}d idle, no lease/veto at {}",
                ev.path.display(),
                basis_which,
                idle_days,
                now_wall.as_millis()
            ),
        );
        if tier == Tier::Uncertain && self.config.dual_review {
            c.requires_review = ReviewLevel::Dual;
        }
        c.notes = notes;
        c.transitions = out_transitions;
        c
    }

    /// PLANNED — build the [`WorktreePlan`] (CleanOp=GitWorktreeRemove,
    /// fingerprint, expiry, policy_version stamped). Only a
    /// [`WorktreeState::Reclaimable`] classification may plan; UNCERTAIN
    /// additionally requires [`ReviewDecision::Proceed`] from
    /// [`review_ratchet`] — the ratchet can downgrade but never upgrade.
    pub fn plan(
        &self,
        ev: &WorktreeEvidence,
        cls: &Classification,
        fingerprint: PathFingerprint,
        policy_version: &str,
        review: ReviewDecision,
        journal: &dyn WorktreeJournal,
    ) -> Result<Option<WorktreePlan>> {
        if cls.state != WorktreeState::Reclaimable {
            return Ok(None);
        }
        match cls.tier {
            Tier::Safe => {}
            Tier::Uncertain => {
                // v1: UNCERTAIN worktrees proceed ONLY via clean dual
                // review; otherwise preserve + report (§10.1, §28
                // uncertain_action: preserve_report).
                if review != ReviewDecision::Proceed {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        }
        let now = self.clock.wall();
        let evidence_hash = evidence_hash(ev, cls);
        let op = CleanOp::GitWorktreeRemove {
            repo: ev.repo.clone(),
            worktree: ev.path.clone(),
            fingerprint: fingerprint.clone(),
        };
        let plan = WorktreePlan {
            path: ev.path.clone(),
            repo: ev.repo.clone(),
            head_sha: ev.head_sha.clone(),
            branch: ev.branch.clone(),
            op,
            tier: cls.tier,
            fingerprint,
            created_at: now,
            expires_at: now.add(self.config.plan_ttl),
            policy_version: policy_version.to_string(),
            evidence_hash,
        };
        // journal Classified/Reclaimable → Planned
        let t = WorktreeTransition {
            path: ev.path.clone(),
            from: WorktreeState::Reclaimable,
            to: WorktreeState::Planned,
            at: now,
            reason: format!(
                "planned git_worktree_remove tier={} policy={} evidence_hash={}",
                cls.tier.as_str(),
                policy_version,
                &plan.evidence_hash[..12.min(plan.evidence_hash.len())]
            ),
            vetoes: vec![],
        };
        journal.record(&t)?;
        Ok(Some(plan))
    }

    /// EXECUTING → COMMITTED | ABORTED. Order is locked by spec:
    /// expiry check → meta-lock → L4 revalidation → plain
    /// `git worktree remove` (never --force, never pre-lock) → verify.
    /// Any failure releases ONLY the meta-lock this call created and
    /// reports ABORTED — never leaves locked/half-removed state, never
    /// touches a foreign lock.
    pub fn execute(
        &self,
        plan: &WorktreePlan,
        ops: &mut dyn WorktreeOps,
        journal: &dyn WorktreeJournal,
    ) -> Result<ExecuteOutcome> {
        let path = plan.worktree_path().to_path_buf();
        let now = self.clock.wall();

        let abort = |reason: String,
                     ops: &mut dyn WorktreeOps,
                     lock: Option<&MetaLock>,
                     journal: &dyn WorktreeJournal|
         -> Result<ExecuteOutcome> {
            if let Some(l) = lock {
                if let Err(e) = ops.release_meta_lock(l) {
                    warn!(path = %path.display(), error = %e, "meta-lock release failed on abort");
                }
            }
            let t = WorktreeTransition {
                path: path.clone(),
                from: WorktreeState::Executing,
                to: WorktreeState::Aborted,
                at: self.clock.wall(),
                reason: format!("aborted: {reason}"),
                vetoes: vec![],
            };
            journal.record(&t)?;
            Ok(ExecuteOutcome::Aborted {
                path: path.clone(),
                reason,
            })
        };

        // Expired plan → never started; no lock held, nothing to release.
        if plan.is_expired(now) {
            let t = WorktreeTransition {
                path: path.clone(),
                from: WorktreeState::Planned,
                to: WorktreeState::Aborted,
                at: now,
                reason: "plan expired before execution".into(),
                vetoes: vec![],
            };
            journal.record(&t)?;
            return Ok(ExecuteOutcome::Aborted {
                path,
                reason: "plan_expired".into(),
            });
        }

        // Planned → Executing (journal INTENT — durable-or-abort).
        let intent = WorktreeTransition {
            path: path.clone(),
            from: WorktreeState::Planned,
            to: WorktreeState::Executing,
            at: now,
            reason: format!(
                "executing git_worktree_remove repo={} evidence_hash={}",
                plan.repo.display(),
                &plan.evidence_hash[..12.min(plan.evidence_hash.len())]
            ),
            vetoes: vec![],
        };
        journal.record(&intent)?;

        // Meta-lock: deny lease acquisition during the op. Failure here
        // means a CleanOp/foreign hold exists → abort, release NOTHING.
        let lock = match ops.acquire_meta_lock(&path) {
            Ok(l) => l,
            Err(e) => {
                return abort(format!("meta-lock acquire failed: {e}"), ops, None, journal);
            }
        };
        // Record lock provenance in the journal stream (the "journal
        // proves hmcm created that lock" evidence for any later unlock).
        let lock_rec = WorktreeTransition {
            path: path.clone(),
            from: WorktreeState::Executing,
            to: WorktreeState::Executing,
            at: self.clock.wall(),
            reason: format!("meta-lock acquired: {}", lock.key),
            vetoes: vec![],
        };
        journal.record(&lock_rec)?;

        // L4 revalidation — fresh git state must still satisfy every gate.
        let fresh = match ops.revalidate(&plan.repo, &path) {
            Ok(f) => f,
            Err(e) => return abort(format!("revalidate failed: {e}"), ops, Some(&lock), journal),
        };
        if let Err(why) = self.revalidation_passes(&fresh, plan) {
            return abort(
                format!("revalidation failed: {why}"),
                ops,
                Some(&lock),
                journal,
            );
        }

        // The actual op: plain `git worktree remove`, never --force.
        if let Err(e) = ops.git_worktree_remove(&plan.repo, &path) {
            return abort(
                format!("git worktree remove refused: {e}"),
                ops,
                Some(&lock),
                journal,
            );
        }

        // Verify — unverified is ABORTED+report, never claimed success.
        match ops.verify_removed(&plan.repo, &path) {
            Ok(true) => {
                // Op complete — release OUR meta-lock (end_clean_op
                // analog). Best-effort: a stuck lock only blocks future
                // leases on a now-deleted path; never mask COMMITTED.
                if let Err(e) = ops.release_meta_lock(&lock) {
                    warn!(path = %path.display(), error = %e, "meta-lock release failed post-commit");
                }
                let t = WorktreeTransition {
                    path: path.clone(),
                    from: WorktreeState::Executing,
                    to: WorktreeState::Committed,
                    at: self.clock.wall(),
                    reason: "git worktree remove verified; journal COMMIT".into(),
                    vetoes: vec![],
                };
                journal.record(&t)?;
                Ok(ExecuteOutcome::Committed { path })
            }
            Ok(false) => abort(
                "post-remove verification failed".into(),
                ops,
                Some(&lock),
                journal,
            ),
            Err(e) => abort(format!("verify error: {e}"), ops, Some(&lock), journal),
        }
    }

    /// L4 revalidation predicate (§24.3): fresh evidence must still pass
    /// every gate the plan was built on. Returns `Err(reason)` on drift.
    /// Fingerprint-vs-FsMeta checking is the ops adapter's job (it owns
    /// the live `FsMeta`); this checks the git-side signals.
    pub fn revalidation_passes(
        &self,
        fresh: &WorktreeEvidence,
        plan: &WorktreePlan,
    ) -> std::result::Result<(), String> {
        if fresh.path != plan.path {
            return Err("worktree path drifted".into());
        }
        // head moved or lost → the plan's evidence no longer describes
        // reality.
        match (&plan.head_sha, &fresh.head_sha) {
            (Some(p), Some(f)) if p != f => {
                return Err(format!("HEAD moved: plan {p} vs live {f}"));
            }
            (Some(_), None) => return Err("head_sha lost in revalidation".into()),
            _ => {}
        }
        if !fresh.vetoes.is_empty() || fresh.has_absolute_veto() {
            return Err(format!(
                "fresh vetoes: {}",
                fresh
                    .vetoes
                    .iter()
                    .map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if self.config.require_clean && fresh.git.dirty != Some(false) {
            return Err("cleanliness not re-proven (dirty != Some(false))".into());
        }
        if self.config.require_no_unpushed && fresh.git.unpushed_count != Some(0) {
            return Err("unpushed commits appeared".into());
        }
        let (ok, which) = self.merged_or_abandoned(fresh);
        if !ok {
            return Err(format!("content safety lost: {which}"));
        }
        Ok(())
    }
}

/// sha256 hex over a canonical JSON summary of the evidence the plan
/// binds to — drift between classify and exec is detectable.
fn evidence_hash(ev: &WorktreeEvidence, cls: &Classification) -> String {
    let summary = serde_json::json!({
        "path": ev.path,
        "repo": ev.repo,
        "head_sha": ev.head_sha,
        "branch": ev.branch,
        "merged_into_main": ev.git.merged_into_main,
        "unpushed_count": ev.git.unpushed_count,
        "dirty": ev.git.dirty,
        "state": cls.state.as_str(),
        "tier": cls.tier.as_str(),
        "vetoes": cls.vetoes.iter().map(|v| v.as_str()).collect::<Vec<_>>(),
    });
    let bytes = serde_json::to_vec(&summary).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------------------
// Tests — state-matrix coverage per bead acceptance list
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::clock::Clock;
    use hmcm_testkit::ManualClock;
    use std::sync::Arc;

    const DAY_MS_I: i64 = 86_400_000;

    fn clock() -> (SharedClock, Arc<ManualClock>) {
        // mono starts ~400 days in so day-scale lease arithmetic never
        // underflows; wall stays at a fixed epoch for readable math.
        let mc = Arc::new(ManualClock::new(400 * DAY_MS as u64, 1_700_000_000_000));
        (mc.clone() as SharedClock, mc)
    }

    fn fsm() -> (WorktreeFsm, Arc<ManualClock>) {
        let (c, mc) = clock();
        (WorktreeFsm::new(WorktreeConfig::default(), c), mc)
    }

    /// Clean coverage: fd+region sweeps done, no pids denied, no drops,
    /// FDA not denied.
    fn clean_coverage() -> Coverage {
        Coverage {
            fd_sweep_completed: true,
            region_sweep_completed: true,
            pids_denied: 0,
            tcc: hmcm_core::coverage::TccCoverage {
                fda: Some(true),
                folders_denied: vec![],
            },
            ..Default::default()
        }
    }

    fn days_ago(mc: &ManualClock, days: i64) -> Timestamp {
        Timestamp(mc.wall_ms() - days * DAY_MS_I)
    }

    /// Base evidence: clean, merged, unlocked, no submodules, idle 20d.
    fn ev(mc: &ManualClock, name: &str) -> WorktreeEvidence {
        let old = days_ago(mc, 20);
        WorktreeEvidence {
            path: PathBuf::from(format!("/repos/x/{name}")),
            repo: PathBuf::from("/repos/x"),
            git_dir: Some(PathBuf::from(format!("/repos/x/.git/worktrees/{name}"))),
            common_dir: Some(PathBuf::from("/repos/x/.git")),
            head_sha: Some("abc123".into()),
            branch: Some("refs/heads/feature".into()),
            detached: false,
            bare: false,
            locked: false,
            lock_reason: None,
            prunable_reason: None,
            state: WorktreeState::EvidenceGathering,
            git: hmcm_core::verdict::GitEvidence {
                is_worktree: true,
                is_bare: false,
                dirty: Some(false),
                unpushed_count: Some(0),
                merged_into_main: Some(true),
                locked: false,
                has_submodules: false,
                in_progress_op: None,
                upstream: Some("origin/feature".into()),
                head_sha: Some("abc123".into()),
                branch: Some("refs/heads/feature".into()),
                ignored_non_regenerable: vec![],
            },
            newest_mtime: Some(old),
            // session idle must clear session_idle_days=30 → 40d
            last_session_activity: Some(days_ago(mc, 40)),
            collected_at: mc.wall(),
            vetoes: vec![],
        }
    }

    fn no_leases() -> StaticLeaseView {
        StaticLeaseView { leases: vec![] }
    }

    fn lease(
        state: LeaseSnapshotState,
        expires_in_ms: i64,
        state_since_ago_ms: i64,
        mc: &ManualClock,
    ) -> LeaseSnapshot {
        LeaseSnapshot {
            owner: "devin".into(),
            session_id: Some("s1".into()),
            path: PathBuf::from("/repos/x/wt"),
            state,
            expires_at: Timestamp(mc.wall_ms() + expires_in_ms),
            expires_mono_ms: mc.mono() + expires_in_ms.max(0) as u64,
            state_since_mono_ms: mc.mono().saturating_sub(state_since_ago_ms.max(0) as u64),
        }
    }

    // -- 1. clean + merged + no lease + idle → Reclaimable / SAFE -----------

    #[test]
    fn clean_merged_no_lease_reclaimable_safe() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt1");
        e.state = WorktreeState::Discovered; // exercise the full path
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Reclaimable);
        assert_eq!(c.tier, Tier::Safe);
        assert!(c.verdict.safe_eligible);
        assert!(
            !c.verdict.quarantine_eligible,
            "worktrees never quarantine v1"
        );
        assert_eq!(e.state, WorktreeState::Reclaimable);
        // journal trail: Collecting→EvidenceGathering→Classified→Reclaimable
        let states: Vec<_> = j.records().iter().map(|t| t.to).collect();
        assert!(states.contains(&WorktreeState::Collecting));
        assert!(states.contains(&WorktreeState::EvidenceGathering));
        assert!(states.contains(&WorktreeState::Reclaimable));
        assert!(c.verdict.basis.contains("reclaimable"));
    }

    // -- 2. dirty → PROTECTED ----------------------------------------------

    #[test]
    fn dirty_worktree_protected() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt2");
        e.git.dirty = Some(true);
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Protected);
        assert_eq!(c.tier, Tier::Protected);
        assert!(!c.verdict.safe_eligible);
    }

    // -- 3. unpushed → veto (PROTECTED) --------------------------------------

    #[test]
    fn unpushed_commits_veto() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt3");
        e.git.unpushed_count = Some(3);
        e.vetoes.push(SkipReason::UnpushedCommits);
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Protected);
        assert_eq!(c.tier, Tier::Protected);
        assert!(c.vetoes.contains(&SkipReason::UnpushedCommits));
    }

    // -- 4. active lease → not stale ------------------------------------------

    #[test]
    fn active_lease_blocks_stale() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt4");
        let lv = StaticLeaseView {
            leases: vec![lease(LeaseSnapshotState::Active, 900_000, 0, &mc)],
        };
        let c = fsm.classify(&mut e, &lv, Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Active);
        assert_ne!(c.state, WorktreeState::StaleCandidate);
        assert_ne!(c.state, WorktreeState::Reclaimable);
    }

    // -- 5. lease expired → SuspectedIdle + grace only ------------------------

    #[test]
    fn expired_lease_grace_blocks_stale_candidate() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt5");
        // Lease expired 1 day ago → SuspectedIdle, still inside 7d grace.
        let lv = StaticLeaseView {
            leases: vec![lease(LeaseSnapshotState::Active, -DAY_MS_I, 0, &mc)],
        };
        // expires_mono must be in the past: our helper clamps ≥0, so build manually.
        let mut l = lv.leases[0].clone();
        l.expires_mono_ms = mc.mono() - DAY_MS;
        l.expires_at = Timestamp(mc.wall_ms() - DAY_MS_I);
        let lv = StaticLeaseView { leases: vec![l] };
        let c = fsm.classify(&mut e, &lv, Some(&cov), &j);
        // lease expiry ALONE → SuspectedIdle, NEVER straight to stale.
        assert_eq!(c.state, WorktreeState::SuspectedIdle);
        assert_ne!(c.state, WorktreeState::StaleCandidate);
        assert_ne!(c.state, WorktreeState::Reclaimable);
    }

    #[test]
    fn lease_past_grace_allows_stale_path() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt5b");
        // Expired 10 days ago → past 7d grace → StaleCandidate evidence.
        let mut l = lease(LeaseSnapshotState::Active, 0, 0, &mc);
        l.expires_mono_ms = mc.mono() - 10 * DAY_MS;
        l.expires_at = Timestamp(mc.wall_ms() - 10 * DAY_MS_I);
        let lv = StaticLeaseView { leases: vec![l] };
        let c = fsm.classify(&mut e, &lv, Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Reclaimable);
        assert_eq!(c.tier, Tier::Safe);
    }

    // -- 6. squash-merged under allow_squash → Reclaimable ---------------------

    #[test]
    fn squash_merged_allow_squash_reclaimable() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt6");
        // Collector's 4-condition check already folded squash detection
        // into merged_into_main=Some(true) — allow_squash trusts it.
        assert_eq!(e.git.merged_into_main, Some(true));
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Reclaimable);
        assert_eq!(c.tier, Tier::Safe);
    }

    #[test]
    fn disallow_squash_downgrades_merged_to_uncertain() {
        let (c, mc) = clock();
        let mut cfg = WorktreeConfig::default();
        cfg.merged_policy = MergedPolicy::DisallowSquash;
        let fsm = WorktreeFsm::new(cfg, c);
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt6b");
        // merged via squash can't be distinguished → falls to abandoned
        // check: unpushed==0 still proves content-safe → UNCERTAIN tier.
        let cls = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(cls.state, WorktreeState::Reclaimable);
        assert_eq!(
            cls.tier,
            Tier::Uncertain,
            "disallow_squash cannot prove merge"
        );
    }

    // -- 7. submodule → veto ---------------------------------------------------

    #[test]
    fn submodules_veto() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt7");
        e.git.has_submodules = true;
        e.vetoes.push(SkipReason::WorktreeSubmodules);
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Protected);
        assert_eq!(c.tier, Tier::Protected);
    }

    // -- 8. in-progress op → veto -----------------------------------------------

    #[test]
    fn in_progress_op_veto() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt8");
        e.git.in_progress_op = Some("rebase".into());
        e.vetoes.push(SkipReason::WorktreeInProgressOp);
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Protected);
        assert_eq!(c.tier, Tier::Protected);
    }

    // -- 9. UNKNOWN on evidence conflict -----------------------------------------

    #[test]
    fn evidence_conflict_unknown() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt9");
        e.prunable_reason = Some("gitdir file points to non-existent location".into());
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Unknown);
        assert_eq!(c.tier, Tier::Unknown);
        assert!(!c.verdict.safe_eligible);
    }

    // -- 10. coverage degraded → UNCERTAIN ----------------------------------------

    #[test]
    fn degraded_coverage_uncertain() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let mut cov = clean_coverage();
        cov.pids_denied = 2;
        let mut e = ev(&mc, "wt10");
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.tier, Tier::Uncertain);
        assert_ne!(c.state, WorktreeState::Reclaimable);
    }

    #[test]
    fn missing_coverage_uncertain() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let mut e = ev(&mc, "wt10b");
        let c = fsm.classify(&mut e, &no_leases(), None, &j);
        assert_eq!(c.tier, Tier::Uncertain);
    }

    #[test]
    fn lease_view_unavailable_uncertain() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt10c");
        let c = fsm.classify(&mut e, &NoopLeaseView, Some(&cov), &j);
        assert_eq!(c.tier, Tier::Uncertain);
        assert!(c.notes.iter().any(|n| n.contains("lease")));
    }

    // -- 11. stale but not merged → StaleCandidate (not reclaimable) ----------------

    #[test]
    fn stale_not_merged_is_stale_candidate() {
        // require_no_unpushed off so unique commits don't veto; the work
        // is then stale-but-not-merged-or-abandoned → StaleCandidate.
        let (c2, mc2) = clock();
        let mut cfg = WorktreeConfig::default();
        cfg.require_no_unpushed = false;
        let fsm2 = WorktreeFsm::new(cfg, c2);
        let j2 = MemoryJournal::new();
        let cov2 = clean_coverage();
        let mut e2 = ev(&mc2, "wt11");
        e2.git.merged_into_main = Some(false);
        e2.git.unpushed_count = Some(5);
        let cls = fsm2.classify(&mut e2, &no_leases(), Some(&cov2), &j2);
        assert_eq!(cls.state, WorktreeState::StaleCandidate);
        assert_eq!(cls.tier, Tier::Uncertain);
    }

    // -- 12. review ratchet ---------------------------------------------------------

    #[test]
    fn review_ratchet_downgrades_never_upgrades() {
        // SAFE proceeds without review.
        assert_eq!(
            review_ratchet(Tier::Safe, 0, 0, true, true),
            ReviewDecision::Proceed
        );
        // UNCERTAIN + dual quorum → Proceed.
        assert_eq!(
            review_ratchet(Tier::Uncertain, 2, 0, false, true),
            ReviewDecision::Proceed
        );
        // UNCERTAIN + any reject → Preserve.
        assert_eq!(
            review_ratchet(Tier::Uncertain, 2, 1, false, true),
            ReviewDecision::Preserve
        );
        // UNCERTAIN + timeout/partial → Defer (preserve this cycle).
        assert_eq!(
            review_ratchet(Tier::Uncertain, 2, 0, true, true),
            ReviewDecision::Defer
        );
        assert_eq!(
            review_ratchet(Tier::Uncertain, 1, 0, false, true),
            ReviewDecision::Defer
        );
        // UNCERTAIN + dual_review off → Preserve (v1 preserve_report).
        assert_eq!(
            review_ratchet(Tier::Uncertain, 5, 0, false, false),
            ReviewDecision::Preserve
        );
        // PROTECTED/UNKNOWN can NEVER be upgraded by votes.
        assert_eq!(
            review_ratchet(Tier::Protected, 99, 0, false, true),
            ReviewDecision::Preserve
        );
        assert_eq!(
            review_ratchet(Tier::Unknown, 99, 0, false, true),
            ReviewDecision::Preserve
        );
    }

    // -- 13. plan gating ---------------------------------------------------------------

    fn fp(path: &Path) -> PathFingerprint {
        PathFingerprint {
            canonical_path: path.to_path_buf(),
            identity: None,
            size_bytes: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            link_id: None,
            computed_at: Timestamp(0),
        }
    }

    #[test]
    fn plan_requires_reclaimable_and_review_for_uncertain() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wtp");
        let cls = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(cls.tier, Tier::Safe);

        // SAFE → plan proceeds, GitWorktreeRemove stamped.
        let plan = fsm
            .plan(
                &e,
                &cls,
                fp(&e.path),
                "policy-v1",
                ReviewDecision::Proceed,
                &j,
            )
            .unwrap()
            .expect("safe reclaimable plans");
        assert!(matches!(plan.op, CleanOp::GitWorktreeRemove { .. }));
        assert_eq!(plan.tier, Tier::Safe);
        assert_eq!(plan.policy_version, "policy-v1");
        assert!(plan.expires_at > plan.created_at);
        assert_eq!(plan.head_sha.as_deref(), Some("abc123"));

        // Non-reclaimable classification → no plan.
        let mut e2 = ev(&mc, "wtp2");
        e2.git.dirty = Some(true);
        let cls2 = fsm.classify(&mut e2, &no_leases(), Some(&cov), &j);
        assert!(fsm
            .plan(&e2, &cls2, fp(&e2.path), "v", ReviewDecision::Proceed, &j)
            .unwrap()
            .is_none());
    }

    #[test]
    fn uncertain_reclaimable_needs_dual_review_to_plan() {
        // Reclaimable via abandoned-only (merged undetermined/false,
        // unpushed==0) → UNCERTAIN tier.
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wtu");
        e.git.merged_into_main = Some(false); // not merged…
        e.git.unpushed_count = Some(0); // …but nothing local-only
        let cls = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(cls.state, WorktreeState::Reclaimable);
        assert_eq!(cls.tier, Tier::Uncertain);

        // Defer/Preserve → no plan.
        assert!(fsm
            .plan(&e, &cls, fp(&e.path), "v", ReviewDecision::Defer, &j)
            .unwrap()
            .is_none());
        // Clean dual quorum → plan.
        let plan = fsm
            .plan(&e, &cls, fp(&e.path), "v", ReviewDecision::Proceed, &j)
            .unwrap()
            .expect("dual-approved uncertain plans");
        assert_eq!(plan.tier, Tier::Uncertain);
    }

    // -- 14. execute: happy path → COMMITTED -----------------------------------------

    struct FakeOps {
        revalidate_ev: WorktreeEvidence,
        remove_ok: bool,
        verify_ok: bool,
        released: Vec<String>,
        acquired: usize,
        removed: Vec<(PathBuf, PathBuf)>,
    }

    impl FakeOps {
        fn new(revalidate_ev: WorktreeEvidence) -> Self {
            FakeOps {
                revalidate_ev,
                remove_ok: true,
                verify_ok: true,
                released: vec![],
                acquired: 0,
                removed: vec![],
            }
        }
    }

    impl WorktreeOps for FakeOps {
        fn acquire_meta_lock(&mut self, path: &Path) -> Result<MetaLock> {
            self.acquired += 1;
            Ok(MetaLock {
                key: format!("lock:{}", path.display()),
            })
        }
        fn release_meta_lock(&mut self, lock: &MetaLock) -> Result<()> {
            self.released.push(lock.key.clone());
            Ok(())
        }
        fn revalidate(&mut self, _repo: &Path, _wt: &Path) -> Result<WorktreeEvidence> {
            Ok(self.revalidate_ev.clone())
        }
        fn git_worktree_remove(&mut self, _repo: &Path, wt: &Path) -> Result<()> {
            if self.remove_ok {
                self.removed.push((_repo.to_path_buf(), wt.to_path_buf()));
                Ok(())
            } else {
                Err(HmcmError::Internal("git refused".into()))
            }
        }
        fn verify_removed(&self, _repo: &Path, _wt: &Path) -> Result<bool> {
            Ok(self.verify_ok)
        }
    }

    fn make_plan(fsm: &WorktreeFsm, mc: &ManualClock, name: &str) -> WorktreePlan {
        let mut e = ev(mc, name);
        e.state = WorktreeState::Reclaimable;
        WorktreePlan {
            path: e.path.clone(),
            repo: e.repo.clone(),
            head_sha: e.head_sha.clone(),
            branch: e.branch.clone(),
            op: CleanOp::GitWorktreeRemove {
                repo: e.repo.clone(),
                worktree: e.path.clone(),
                fingerprint: fp(&e.path),
            },
            tier: Tier::Safe,
            fingerprint: fp(&e.path),
            created_at: mc.wall(),
            expires_at: mc.wall().add(fsm.config.plan_ttl),
            policy_version: "test".into(),
            evidence_hash: "deadbeef".into(),
        }
    }

    #[test]
    fn execute_commits_on_success() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let plan = make_plan(&fsm, &mc, "wte");
        let mut fresh = ev(&mc, "wte");
        fresh.state = WorktreeState::EvidenceGathering;
        let mut ops = FakeOps::new(fresh);
        let out = fsm.execute(&plan, &mut ops, &j).unwrap();
        assert!(matches!(out, ExecuteOutcome::Committed { .. }));
        assert_eq!(ops.removed.len(), 1);
        assert_eq!(ops.released.len(), 1, "our meta-lock released post-commit");
        assert!(ops.released[0].starts_with("lock:"));
        let last = j.last().unwrap();
        assert_eq!(last.to, WorktreeState::Committed);
        // Journal has Executing + lock-acquired provenance + Committed.
        let recs = j.records();
        assert!(recs.iter().any(|t| t.reason.contains("meta-lock acquired")));
        assert!(recs.iter().any(|t| t.to == WorktreeState::Executing));
    }

    #[test]
    fn execute_aborts_on_remove_failure_and_releases_own_lock() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let plan = make_plan(&fsm, &mc, "wtf");
        let mut fresh = ev(&mc, "wtf");
        fresh.state = WorktreeState::EvidenceGathering;
        let mut ops = FakeOps::new(fresh);
        ops.remove_ok = false;
        let out = fsm.execute(&plan, &mut ops, &j).unwrap();
        match out {
            ExecuteOutcome::Aborted { reason, .. } => {
                assert!(reason.contains("refused"), "{reason}");
            }
            other => panic!("expected aborted, got {other:?}"),
        }
        // only OUR lock released — exactly once, key proves provenance
        assert_eq!(ops.released, vec!["lock:/repos/x/wtf".to_string()]);
        let last = j.last().unwrap();
        assert_eq!(last.to, WorktreeState::Aborted);
    }

    #[test]
    fn execute_aborts_on_revalidation_drift() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let plan = make_plan(&fsm, &mc, "wtr");
        let mut fresh = ev(&mc, "wtr");
        fresh.head_sha = Some("different".into()); // HEAD moved
        fresh.git.head_sha = Some("different".into());
        let mut ops = FakeOps::new(fresh);
        let out = fsm.execute(&plan, &mut ops, &j).unwrap();
        assert!(matches!(out, ExecuteOutcome::Aborted { .. }));
        assert!(ops.removed.is_empty(), "remove must not run on drift");
        assert_eq!(ops.released.len(), 1);
    }

    #[test]
    fn execute_never_unlocks_foreign_lock() {
        // acquire_meta_lock fails (foreign CleanOp holds lock:<canon>)
        // → ABORTED and release_meta_lock is NEVER called.
        struct LockedOps;
        impl WorktreeOps for LockedOps {
            fn acquire_meta_lock(&mut self, _p: &Path) -> Result<MetaLock> {
                Err(HmcmError::PermissionDenied("lock held".into()))
            }
            fn release_meta_lock(&mut self, _l: &MetaLock) -> Result<()> {
                panic!("must never release a lock we did not create")
            }
            fn revalidate(&mut self, _r: &Path, _w: &Path) -> Result<WorktreeEvidence> {
                unreachable!()
            }
            fn git_worktree_remove(&mut self, _r: &Path, _w: &Path) -> Result<()> {
                unreachable!()
            }
            fn verify_removed(&self, _r: &Path, _w: &Path) -> Result<bool> {
                unreachable!()
            }
        }
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let plan = make_plan(&fsm, &mc, "wtg");
        let mut ops = LockedOps;
        let out = fsm.execute(&plan, &mut ops, &j).unwrap();
        assert!(matches!(out, ExecuteOutcome::Aborted { .. }));
    }

    #[test]
    fn execute_expired_plan_aborts_before_lock() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let mut plan = make_plan(&fsm, &mc, "wtx");
        plan.expires_at = Timestamp(mc.wall_ms() - 1); // already expired
        let mut ops = FakeOps::new(ev(&mc, "wtx"));
        let out = fsm.execute(&plan, &mut ops, &j).unwrap();
        assert!(matches!(out, ExecuteOutcome::Aborted { .. }));
        assert_eq!(ops.acquired, 0, "no meta-lock on expired plan");
        assert!(ops.released.is_empty());
    }

    // -- 15. config parsing -------------------------------------------------------------

    #[test]
    fn config_defaults_match_spec() {
        let c = WorktreeConfig::default();
        assert_eq!(c.idle_threshold_days, 14.0);
        assert_eq!(c.session_idle_days, 30.0);
        assert_eq!(c.grace_after_lease_expiry_days, 7.0);
        assert!(c.require_clean);
        assert!(c.require_no_unpushed);
        assert_eq!(c.merged_policy, MergedPolicy::AllowSquash);
        assert!(c.check_locks);
        assert!(c.check_ignored_regenerable);
        assert!(c.exclude_submodules);
        assert!(c.dual_review);
    }

    #[test]
    fn config_parses_worktrees_yaml_subset() {
        let yaml = r#"
leases:
  default_ttl_secs: 300
worktrees:
  idle_threshold_days: 30
  session_idle_days: 60
  grace_after_lease_expiry_days: 3
  require_clean: false
  require_no_unpushed: false
  merged_policy: disallow_squash
  check_locks: false
  check_ignored_regenerable: false
  exclude_submodules: false
  dual_review: false
  unknown_key: ignored
other_section:
  idle_threshold_days: 99
"#;
        let c = WorktreeConfig::from_guardian_yaml(yaml);
        assert_eq!(c.idle_threshold_days, 30.0);
        assert_eq!(c.session_idle_days, 60.0);
        assert_eq!(c.grace_after_lease_expiry_days, 3.0);
        assert!(!c.require_clean);
        assert!(!c.require_no_unpushed);
        assert_eq!(c.merged_policy, MergedPolicy::DisallowSquash);
        assert!(!c.check_locks);
        assert!(!c.check_ignored_regenerable);
        assert!(!c.exclude_submodules);
        assert!(!c.dual_review);
    }

    #[test]
    fn config_missing_section_keeps_defaults() {
        let c = WorktreeConfig::from_guardian_yaml("leases:\n  default_ttl_secs: 120\n");
        assert_eq!(c.idle_threshold_days, 14.0);
        assert!(c.dual_review);
    }

    // -- 16. idle threshold respected -----------------------------------------------------

    #[test]
    fn recent_activity_not_stale() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt16");
        let recent = days_ago(&mc, 2); // only 2d idle < 14d
        e.newest_mtime = Some(recent);
        e.last_session_activity = Some(recent);
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Active);
        assert_ne!(c.state, WorktreeState::Reclaimable);
    }

    #[test]
    fn session_activity_fresh_blocks_stale() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt16b");
        e.newest_mtime = Some(days_ago(&mc, 20)); // fs idle 20d
        e.last_session_activity = Some(days_ago(&mc, 5)); // session 5d < 30d
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(
            c.state,
            WorktreeState::Active,
            "fresh session blocks staleness"
        );
    }

    // -- 17. no activity evidence → UNCERTAIN -----------------------------------------------

    #[test]
    fn no_activity_evidence_uncertain() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt17");
        e.newest_mtime = None;
        e.last_session_activity = None;
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.tier, Tier::Uncertain);
        assert_ne!(c.state, WorktreeState::Reclaimable);
    }

    // -- 18. locked worktree → PROTECTED -----------------------------------------------------

    #[test]
    fn locked_worktree_protected() {
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt18");
        e.locked = true;
        e.lock_reason = Some("user hold".into());
        e.git.locked = true;
        let c = fsm.classify(&mut e, &no_leases(), Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::Protected);
        assert!(c.vetoes.contains(&SkipReason::WorktreeLocked));
    }

    // -- 19. abandoned-only reclaimable is UNCERTAIN, needs dual review ------------------------

    #[test]
    fn lease_expiry_alone_never_reclaimable() {
        // Even with ALL other signals green, an in-grace SuspectedIdle
        // lease caps the worktree at SuspectedIdle.
        let (fsm, mc) = fsm();
        let j = MemoryJournal::new();
        let cov = clean_coverage();
        let mut e = ev(&mc, "wt19");
        let lv = StaticLeaseView {
            leases: vec![lease(LeaseSnapshotState::SuspectedIdle, -1000, 1000, &mc)],
        };
        let c = fsm.classify(&mut e, &lv, Some(&cov), &j);
        assert_eq!(c.state, WorktreeState::SuspectedIdle);
        assert_ne!(c.state, WorktreeState::Reclaimable);
    }
}
