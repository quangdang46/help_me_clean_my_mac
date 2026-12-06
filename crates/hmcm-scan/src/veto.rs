//! Spec §23.5 — scan-time veto evaluation.
//!
//! `evaluate_vetoes` is the logical twin of exec-time L4 revalidation
//! (§24.3): the SAME helpers (`lease_active_on`, `tcc_denied`,
//! `open_files_intersect`, `path_outside_admitted_roots`, …) are `pub` so
//! hmcm-exec can re-run the L4-relevant subset live via fd-relative ops.
//! Scan-time and exec-time must never silently diverge on what counts as
//! a veto — extend helpers, don't fork them.
//!
//! Pure logic only: NO I/O, NO fs, NO wall-clock. All filesystem facts
//! arrive pre-probed via [`DecisionCtx::probe`] / coverage / indexes.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmcm_core::traits::ProcOps;
use hmcm_core::verdict::ProcRelation;
use hmcm_core::{
    Certainty, Coverage, EvidenceBundle, Lease, LeaseRef, Mode, ProcInfo, ProcPathRef, ReviewLevel,
    SkipReason, Timestamp, WorktreeState,
};

/// Per-scan cap on targeted `ProcOps::region_backed_by` checks (bead
/// 5vh). One check is a bounded kernel region walk — expensive next to
/// the fd-index lookups the veto normally does — so a scan may issue at
/// most this many (pid, path) probes total. Derived from the existing
/// walk budgets: `DEFAULT_PROC_REGION_BUDGET` (4096 region refs/pid) is
/// the per-pid sweep bound; this const bounds the *targeted* probes the
/// veto layer adds on top. 64 keeps the added latency to a handful of
/// timeout-bounded calls per cycle while still covering the plausible
/// holder set of one candidate tree (live pids that touch it).
/// Exhaustion fails closed: no region evidence ⇒ fd evidence only.
pub const MAX_REGION_CHECKS_PER_SCAN: usize = 64;

/// Shared, decrementing budget for targeted region checks. One per scan
/// cycle, shared by `Arc` across every candidate's `DecisionCtx` (the
/// same sharing pattern as `OpenFilesIndex`). `evaluate_vetoes` takes a
/// token BEFORE calling `region_backed_by`; no token ⇒ no call ⇒ no
/// region evidence. `Clone` shares the same counter.
#[derive(Debug, Clone)]
pub struct RegionCheckBudget {
    pub(crate) remaining: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for RegionCheckBudget {
    fn default() -> Self {
        RegionCheckBudget::new(MAX_REGION_CHECKS_PER_SCAN)
    }
}

impl RegionCheckBudget {
    pub fn new(cap: usize) -> Self {
        RegionCheckBudget {
            remaining: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(cap)),
        }
    }

    /// Take one check token; `false` when the budget is exhausted.
    pub fn take(&self) -> bool {
        use std::sync::atomic::Ordering;
        // CAS loop (not fetch_sub) so an exhausted budget never wraps.
        let mut cur = self.remaining.load(Ordering::SeqCst);
        loop {
            if cur == 0 {
                return false;
            }
            match self.remaining.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn remaining(&self) -> usize {
        self.remaining.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Does any live process hold a memory region backed by a file at/under
/// `canon`? Targeted companion to the fd open-file index: catches the
/// mmap-without-fd holder the fd sweep cannot see (bead 5vh).
///
/// Budget discipline: each (pid, path) probe takes one token from
/// `budget` BEFORE the kernel call; once exhausted no further calls are
/// made and the answer is `false` (fail closed — fd evidence only, never
/// fabricated usage). Stops at the first hit. `procs` are the cycle's
/// live process rows; denied/zombie rows are skipped (no region evidence
/// is obtainable for them). Normally called by `evaluate_vetoes` via
/// `DecisionCtx::region_proc`/`region_budget`; exported for tests and
/// exec-time reuse.
pub fn region_using(
    canon: &Path,
    procs: &[ProcInfo],
    ops: &dyn ProcOps,
    budget: &RegionCheckBudget,
) -> bool {
    for p in procs {
        if p.denied || p.zombie {
            continue;
        }
        if !budget.take() {
            return false;
        }
        if ops.region_backed_by(p.pid, canon) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Context — everything veto evaluation needs, precomputed by the caller.
// ---------------------------------------------------------------------------

/// Per-candidate filesystem probes (the I/O half of §23.5, done upstream by
/// the walker/collector). `evaluate_vetoes` NEVER touches the filesystem —
/// it only interprets these recorded facts. Exec re-probes live at L4.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PathProbe {
    /// `lstat(cand.path)` result: `Some(false)` = gone (PathGone).
    /// `None` = not probed this cycle — treated as present (the scan that
    /// built the EvidenceBundle already proved existence).
    pub exists: Option<bool>,
    /// Identity (canonical path + fingerprint material) resolvable.
    /// `false` → IdentityUnavailable.
    pub identity_available: bool,
    /// `canonicalize` succeeded.
    pub canonical_ok: bool,
    /// Canonical path resolved OUTSIDE every admitted root (precomputed;
    /// `path_outside_admitted_roots` is the pure re-check).
    pub escapes_admitted_roots: bool,
    /// H1: no symlink component in the canonicalization chain.
    pub no_symlink_components: bool,
    /// `.hmcm-protect` marker found on the path or any ancestor.
    pub ancestor_has_protect_marker: bool,
}

impl Default for PathProbe {
    fn default() -> Self {
        PathProbe {
            exists: None,
            identity_available: true,
            canonical_ok: true,
            escapes_admitted_roots: false,
            no_symlink_components: true,
            ancestor_has_protect_marker: false,
        }
    }
}

/// Result of the stowaway walk (nested sacred-artifact scan inside a
/// candidate tree). Budget exhaustion is FAIL CLOSED — it is a veto, never
/// a silent pass (spec §23.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StowawayScan {
    /// Walk not applicable / not run for this candidate.
    #[default]
    NotRun,
    /// Walk completed, no sacred artifact found inside.
    Clean,
    /// A nested sacred/protected artifact was found → SacredStowaway.
    Found,
    /// Walk hit its entry/byte budget before completing →
    /// StowawayBudgetExhausted (fail closed).
    BudgetExhausted,
}

/// Policy view — the guardian.yaml decisions decide() needs, injected so
/// scan stays pure. Object-safe; implement once in the policy layer and
/// share via `Arc<dyn PolicyView>`.
pub trait PolicyView: Send + Sync {
    /// guardian.yaml enables this artifact class for management at all.
    fn class_enabled(&self, class: &str) -> bool;
    /// Review level the policy assigns to this class (SI-8: advisory only).
    fn review_for(&self, class: &str) -> ReviewLevel;
    /// H12: policy mode permits this op kind ("delete_tree",
    /// "prune_tool_cache", "git_worktree_remove", "quarantine_move", …).
    fn op_allowed(&self, op_kind: &str) -> bool;
}

/// In-memory policy for tests / bootstrap defaults.
/// Empty sets are permissive (no guardian.yaml loaded yet ⇒ nothing is
/// explicitly forbidden); use `deny_all`-style configs by populating sets.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct StaticPolicy {
    /// When non-empty, ONLY these classes are enabled.
    pub enabled_classes: HashSet<String>,
    pub reviews: HashMap<String, ReviewLevel>,
    /// When non-empty, ONLY these op kinds are allowed.
    pub allowed_ops: HashSet<String>,
}

impl PolicyView for StaticPolicy {
    fn class_enabled(&self, class: &str) -> bool {
        self.enabled_classes.is_empty() || self.enabled_classes.contains(class)
    }
    fn review_for(&self, class: &str) -> ReviewLevel {
        self.reviews
            .get(class)
            .copied()
            .unwrap_or(ReviewLevel::None)
    }
    fn op_allowed(&self, op_kind: &str) -> bool {
        self.allowed_ops.is_empty() || self.allowed_ops.contains(op_kind)
    }
}

/// Classifier output for THIS candidate — the per-candidate facts core's
/// `EvidenceBundle` deliberately does NOT carry. SI-13: certainty and
/// class identity are decision inputs, never raw evidence; keeping them
/// here (not in the bundle) preserves that separation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ClassAssessment {
    /// Name/markers matched an adapter or builtin rule (cond 1).
    pub identified: bool,
    /// Ranking aid only — can NEVER create SAFE eligibility (SI-13).
    pub certainty: Certainty,
    pub confidence: f32,
    /// Adapter-declared `deterministic = true`.
    pub deterministic: bool,
    /// Policy cell key (adapter class name, e.g. "rust_target").
    pub class_name: Option<String>,
    /// Adapter/rule id for `policy_rule_id` provenance.
    pub adapter_id: Option<String>,
    /// A tool-native prune op exists for this class (e.g. `brew cleanup`).
    pub tool_native_prune: bool,
    /// Descendant audit completed clean: no veto flags, no unrecognized
    /// user-content files (§23.3 v2.1 marker-strengthening).
    pub descendant_audit_clean: bool,
    /// Tree size within `descendant_audit_max_entries` budget.
    pub descendant_audit_within_budget: bool,
    /// Class is concurrent-use tolerant (caches/tmp, NOT databases or
    /// agent state with absolute-path references). Ranking aid ONLY: a
    /// clean process sweep behind this flag is not mutual exclusion.
    pub concurrent_use_tolerant: bool,
    /// Concurrency exclusion for THIS exact target is proven by a source
    /// that can prove locking/atomic semantics (identifier + evidence).
    /// No such source exists in v1: default false keeps generic DeleteTree
    /// out of SAFE. A clean sweep must NEVER set this.
    pub concurrency_exclusive_proven: bool,
    /// Class tolerates degraded coverage (pids_denied>0 etc.) — rare;
    /// feeds H8's "OR class explicitly tolerant" clause.
    pub tolerates_degraded_coverage: bool,
}

impl Default for ClassAssessment {
    fn default() -> Self {
        ClassAssessment {
            identified: false,
            certainty: Certainty::Unclear,
            confidence: 0.0,
            deterministic: false,
            class_name: None,
            adapter_id: None,
            tool_native_prune: false,
            descendant_audit_clean: false,
            descendant_audit_within_budget: false,
            concurrent_use_tolerant: false,
            concurrency_exclusive_proven: false,
            tolerates_degraded_coverage: false,
        }
    }
}

/// Everything `evaluate_vetoes` (and `decide`) needs for ONE candidate.
///
/// NOTE: several fields are per-candidate (probe, stowaway, worktree_state,
/// quarantine_move_safe). Callers typically keep a template `DecisionCtx`
/// for the shared/global fields and clone+fill the per-candidate ones —
/// or build one ctx per candidate. `Arc` fields keep that cheap.
#[derive(Clone)]
pub struct DecisionCtx {
    /// Cycle timestamp — lease expiry / idle math uses THIS, never wall clock.
    pub now: Timestamp,
    pub mode: Mode,
    /// User home — floor root expansion (`{home}`) and TCC root checks.
    pub home: PathBuf,
    /// Roots the scan is admitted to touch. Canonical paths outside ALL of
    /// them → SymlinkEscape / H1 failure.
    pub admitted_roots: Vec<PathBuf>,
    /// Global coverage for this cycle (pids/fsevents/tcc/fd-sweep).
    pub coverage: Coverage,
    /// Regret-calibration suspended categories (E11). Match is on
    /// `ArtifactCategory::as_str()`.
    pub suspended_categories: HashSet<String>,
    /// Roots under TCC Files&Folders gating. `tcc.fda == Some(false)` under
    /// one of these (or anywhere, when the list is empty = unknown scope)
    /// → TccDenied. Fail closed.
    pub tcc_gated_roots: Vec<PathBuf>,
    /// Open-file index (path + canonical forms) for `intersects` checks.
    pub open_files: Vec<ProcPathRef>,
    /// Optional precomputed ancestor index over `open_files` — built once
    /// per scan cycle, shared by Arc across candidates (lzw). When `Some`,
    /// `evaluate_vetoes` answers the intersection in O(1) instead of
    /// scanning every open file per candidate. `None` → linear fallback
    /// (correct for tests/replay/small inputs).
    pub open_files_index: Option<Arc<OpenFilesIndex>>,
    /// Full lease table for ancestor matching. Candidate-local lease refs
    /// arrive on `EvidenceBundle::leases`; ancestor leases live here.
    pub lease_index: Vec<Lease>,
    /// Stowaway-walk result for this candidate.
    pub stowaway: StowawayScan,
    /// Worktree lifecycle state when the candidate IS a worktree
    /// (E7 state machine). `None` for non-worktrees.
    pub worktree_state: Option<WorktreeState>,
    /// Per-candidate fs probes.
    pub probe: PathProbe,
    /// guardian.yaml view.
    pub policy: Arc<dyn PolicyView>,
    /// `quarantine_move_safe(path, ctx)` precomputed result — BOTH halves
    /// (filesystem_move_capable ∧ operationally_move_safe, §7.5/§23.4).
    /// decide() consumes it; it is NEVER recomputed here (needs statfs/fs).
    pub quarantine_move_safe: bool,
    /// Volume headroom inputs for H10.
    pub volume_avail_bytes: u64,
    pub volume_reserve_bytes: u64,
    /// fs_idle_days threshold for H5.
    pub fs_idle_days: f64,
    /// Path is referenced by an approved/pending plan item (blocks move).
    pub plan_referenced: bool,
    /// Classifier assessment for this candidate (see [`ClassAssessment`]).
    pub class: ClassAssessment,
    /// Targeted region-evidence probes (bead 5vh): when `Some`,
    /// `evaluate_vetoes` asks `region_backed_by` about live pids the fd
    /// index did not already prove as users. `None` ⇒ fd evidence only
    /// (replay/tests/old callers — behavior unchanged). Shared mutable
    /// state: one budget per scan cycle, cloned by `Arc` into every
    /// candidate's ctx.
    pub region_proc: Option<Arc<dyn ProcOps>>,
    /// Live process rows for targeted region probes (same cycle sweep
    /// that fed `open_files`). Empty ⇒ no probes.
    pub live_procs: Vec<ProcInfo>,
    /// Per-scan region-check budget (see [`MAX_REGION_CHECKS_PER_SCAN`]).
    /// `None` ⇒ a fresh full budget for this ctx alone — only sensible
    /// for single-candidate callers; production shares one via `Arc`
    /// semantics of the struct's internal counter (clone shares it).
    pub region_budget: Option<RegionCheckBudget>,
}

// ---------------------------------------------------------------------------
// Pure helpers — shared by scan-time vetoes AND exec-time L4 revalidation.
// ---------------------------------------------------------------------------

/// H1/SymlinkEscape core: is `canon` outside every admitted root?
/// Empty `admitted_roots` ⇒ cannot prove containment ⇒ treated as INSIDE
/// (the walker only produces candidates under admitted roots; exec passes
/// its pinned root explicitly and gets a real answer).
pub fn path_outside_admitted_roots(canon: &Path, admitted_roots: &[PathBuf]) -> bool {
    if admitted_roots.is_empty() {
        return false;
    }
    !admitted_roots
        .iter()
        .any(|r| canon == r || canon.starts_with(r))
}

/// Is any ACTIVE lease held on `canon` or an ancestor of `canon`?
/// `now` is the ctx Timestamp — lease expiry is wall-time by spec §14.2.
pub fn lease_active_on(canon: &Path, now: Timestamp, leases: &[Lease]) -> bool {
    leases
        .iter()
        .any(|l| l.is_active(now) && (canon == l.path || canon.starts_with(&l.path)))
}

/// Candidate-local lease refs (EvidenceBundle::leases) — already scoped to
/// the candidate, so any non-expired/non-released ref is active.
pub fn lease_refs_active(refs: &[LeaseRef], now: Timestamp) -> bool {
    refs.iter()
        .any(|r| !matches!(r.state.as_str(), "expired" | "released") && now <= r.expires_at)
}

/// TCC denial for this candidate: FDA denied AND the canonical path is
/// under a TCC-gated root. Empty `gated_roots` ⇒ scope unknown ⇒ fail
/// closed (denied everywhere) — consistent with `Coverage::clean_for_safe`
/// which already rejects `fda == Some(false)` outright.
pub fn tcc_denied(coverage: &Coverage, canon: &Path, gated_roots: &[PathBuf]) -> bool {
    if coverage.tcc.fda != Some(false) {
        return false;
    }
    if gated_roots.is_empty() {
        return true;
    }
    gated_roots
        .iter()
        .any(|r| canon == r || canon.starts_with(r))
}

/// Does the open-file index intersect the candidate tree?
/// Matches on path/canonical prefix. Exec-time L4 refines this with
/// dev+ino equality (PID-reuse safe per spec §5.3).
pub fn open_files_intersect(canon: &Path, open_files: &[ProcPathRef]) -> bool {
    open_files.iter().any(|r| {
        r.path == *canon
            || r.path.starts_with(canon)
            || r.canonical
                .as_ref()
                .map(|c| c == canon || c.starts_with(canon))
                .unwrap_or(false)
    })
}

/// Precomputed ancestor-or-self set over every open-file `path` and
/// `canonical`. `f.starts_with(canon)` ⟺ `canon` is an ancestor-or-self
/// of `f`, so [`OpenFilesIndex::intersects`] is exactly equivalent to
/// [`open_files_intersect`] but O(1) per candidate instead of O(open
/// files) — the difference between ~3B path compares and ~111k hash
/// lookups on a full Caches scan (bead lzw).
#[derive(Debug, Default)]
pub struct OpenFilesIndex {
    ancestors: HashSet<PathBuf>,
}

impl OpenFilesIndex {
    /// Build the index once per cycle. Cost is O(Σ path depth) inserts —
    /// shared prefixes dedupe in the set, so real-world size stays far
    /// below open_files × depth.
    pub fn from_refs(open_files: &[ProcPathRef]) -> Self {
        let mut ancestors = HashSet::new();
        for r in open_files {
            for p in r.path.ancestors() {
                ancestors.insert(p.to_path_buf());
            }
            if let Some(c) = &r.canonical {
                for p in c.ancestors() {
                    ancestors.insert(p.to_path_buf());
                }
            }
        }
        OpenFilesIndex { ancestors }
    }

    /// `true` iff some open file equals `canon` or lives inside its tree —
    /// identical semantics to `open_files_intersect`.
    pub fn intersects(&self, canon: &Path) -> bool {
        self.ancestors.contains(canon)
    }

    /// Number of distinct ancestor paths indexed (diagnostics/tests).
    pub fn len(&self) -> usize {
        self.ancestors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ancestors.is_empty()
    }
}

/// Worktree-specific vetoes (E7): locked / submodules / in-progress op.
/// Bare repos and unpushed commits are handled by the worktree state
/// machine (§24), not by the generic veto path.
fn worktree_vetoes(cand: &EvidenceBundle) -> Vec<SkipReason> {
    let mut out = Vec::new();
    if let Some(g) = &cand.git {
        if g.is_worktree {
            if g.locked {
                out.push(SkipReason::WorktreeLocked);
            }
            if g.has_submodules {
                out.push(SkipReason::WorktreeSubmodules);
            }
            if g.in_progress_op.is_some() {
                out.push(SkipReason::WorktreeInProgressOp);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// §23.5 — evaluate_vetoes
// ---------------------------------------------------------------------------

/// Evaluate ALL applicable vetoes for `cand`, cheap → expensive.
/// Non-empty output ALWAYS forces the tier down in `decide` (SI-13).
/// Order is contractual (spec §23.5 / bead 24y):
/// PathGone → IdentityUnavailable → SymlinkEscape → ContainsProtectedMarker
/// → ActiveLease → CategorySuspended → ModeObserve → FsEventsDropped
/// → CoverageDegraded → TccDenied → ProcessUsing|ExecutableRunning
/// → OpenScanIncomplete → SacredStowaway|StowawayBudgetExhausted
/// → WorktreeLocked|WorktreeSubmodules|WorktreeInProgressOp.
pub fn evaluate_vetoes(cand: &EvidenceBundle, ctx: &DecisionCtx) -> Vec<SkipReason> {
    let mut v: Vec<SkipReason> = Vec::new();
    let canon = if cand.canonical.as_os_str().is_empty() {
        &cand.path
    } else {
        &cand.canonical
    };

    // 1. PathGone — lstat failed.
    if matches!(ctx.probe.exists, Some(false)) {
        v.push(SkipReason::PathGone);
    }

    // 2. IdentityUnavailable — canonicalization/identity resolution failed.
    if !ctx.probe.identity_available || !ctx.probe.canonical_ok {
        v.push(SkipReason::IdentityUnavailable);
    }

    // 3. SymlinkEscape — canonical path outside admitted roots.
    if ctx.probe.escapes_admitted_roots || path_outside_admitted_roots(canon, &ctx.admitted_roots) {
        v.push(SkipReason::SymlinkEscape);
    }

    // 4. ContainsProtectedMarker — .hmcm-protect on path or ancestor.
    if ctx.probe.ancestor_has_protect_marker {
        v.push(SkipReason::ContainsProtectedMarker);
    }

    // 5. ActiveLease — lease on canon or any ancestor (index + bundle refs).
    if lease_active_on(canon, ctx.now, &ctx.lease_index) || lease_refs_active(&cand.leases, ctx.now)
    {
        v.push(SkipReason::ActiveLease);
    }

    // 6. CategorySuspended — regret calibration (E11).
    if ctx.suspended_categories.contains(cand.category.as_str()) {
        v.push(SkipReason::CategorySuspended);
    }

    // 7. ModeObserve — Observe short-circuits everything to read-only.
    //    (Remaining checks still run so the veto list is a complete
    //    diagnostic; decide() treats ANY veto as force-down.)
    if ctx.mode == Mode::Observe {
        v.push(SkipReason::ModeObserve);
    }

    // 8. FsEventsDropped.
    if ctx.coverage.fsevents_dropped {
        v.push(SkipReason::FsEventsDropped);
    }

    // 9. CoverageDegraded — pids_denied > 0 in scope.
    if ctx.coverage.pids_denied > 0 {
        v.push(SkipReason::CoverageDegraded);
    }

    // 10. TccDenied — FDA denied under a TCC-gated root (fail closed).
    if tcc_denied(&ctx.coverage, canon, &ctx.tcc_gated_roots) {
        v.push(SkipReason::TccDenied);
    }

    // 11. ProcessUsing | ExecutableRunning — process refs inside the tree,
    //     then open-file index intersection.
    let mut using = false;
    let mut exec = false;
    for p in &cand.processes {
        match p.relation {
            ProcRelation::ExecutableInside => exec = true,
            ProcRelation::CwdInside
            | ProcRelation::OpenFdInside
            | ProcRelation::MmapInside
            | ProcRelation::RegionInside => using = true,
        }
    }
    if using {
        v.push(SkipReason::ProcessUsing);
    }
    if exec {
        v.push(SkipReason::ExecutableRunning);
    }
    let open_hit = match &ctx.open_files_index {
        Some(idx) => idx.intersects(canon),
        None => open_files_intersect(canon, &ctx.open_files),
    };
    if open_hit && !v.contains(&SkipReason::ProcessUsing) {
        v.push(SkipReason::ProcessUsing);
    }
    // 11b. Region evidence (bead 5vh) — only when fd/bundle evidence did
    //      not already prove usage. A live pid holding an mmap region
    //      backed by a file inside the tree counts as using, even with
    //      no open fd. Budget-gated: exhausted ⇒ no probe ⇒ no evidence
    //      (fail closed, fd evidence only — never fabricated usage).
    if !v.contains(&SkipReason::ProcessUsing) {
        if let (Some(ops), Some(budget)) = (&ctx.region_proc, &ctx.region_budget) {
            if region_using(canon, &ctx.live_procs, ops.as_ref(), budget) {
                v.push(SkipReason::ProcessUsing);
            }
        }
    }

    // 12. OpenScanIncomplete — fd sweep did not complete; the open-file
    //     index cannot be trusted as "no users".
    if !ctx.coverage.fd_sweep_completed {
        v.push(SkipReason::OpenScanIncomplete);
    }

    // 13. SacredStowaway / StowawayBudgetExhausted — fail closed.
    match ctx.stowaway {
        StowawayScan::Found => v.push(SkipReason::SacredStowaway),
        StowawayScan::BudgetExhausted => v.push(SkipReason::StowawayBudgetExhausted),
        StowawayScan::NotRun | StowawayScan::Clean => {}
    }

    // 14. Worktree vetoes (E7).
    v.extend(worktree_vetoes(cand));

    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::{ArtifactCategory, GitEvidence, LeaseKind, ProcessRef};
    use std::path::PathBuf;

    fn ts(ms: i64) -> Timestamp {
        Timestamp::from_millis(ms)
    }

    fn cand(path: &str) -> EvidenceBundle {
        EvidenceBundle {
            path: PathBuf::from(path),
            canonical: PathBuf::from(path),
            category: ArtifactCategory::new("build_cache"),
            collected_at: ts(1_000),
            ..Default::default()
        }
    }

    fn clean_coverage() -> Coverage {
        Coverage {
            pids_seen: 10,
            pids_denied: 0,
            fd_sweep_completed: true,
            region_sweep_completed: true,
            fsevents_dropped: false,
            tcc: hmcm_core::TccCoverage {
                fda: Some(true),
                folders_denied: vec![],
            },
            scan_completed_at: ts(1_000),
            ..Default::default()
        }
    }

    fn ctx() -> DecisionCtx {
        DecisionCtx {
            now: ts(2_000),
            mode: Mode::Enforce,
            home: PathBuf::from("/Users/test"),
            admitted_roots: vec![PathBuf::from("/Users/test/Library/Caches")],
            coverage: clean_coverage(),
            suspended_categories: HashSet::new(),
            tcc_gated_roots: vec![],
            open_files: vec![],
            open_files_index: None,
            lease_index: vec![],
            stowaway: StowawayScan::NotRun,
            worktree_state: None,
            probe: PathProbe::default(),
            policy: Arc::new(StaticPolicy::default()),
            quarantine_move_safe: false,
            volume_avail_bytes: 100 << 30,
            volume_reserve_bytes: 10 << 30,
            fs_idle_days: 7.0,
            plan_referenced: false,
            class: ClassAssessment::default(),
            region_proc: None,
            live_procs: vec![],
            region_budget: None,
        }
    }

    // path used by most tests — inside admitted roots
    const P: &str = "/Users/test/Library/Caches/rust/target";

    #[test]
    fn clean_candidate_has_no_vetoes() {
        let c = cand(P);
        let v = evaluate_vetoes(&c, &ctx());
        assert!(v.is_empty(), "unexpected vetoes: {v:?}");
    }

    #[test]
    fn ordering_is_cheap_to_expensive() {
        // Trigger nearly everything at once; assert relative order.
        let mut c = cand("/etc/passwd-cache"); // outside admitted roots
        c.canonical = PathBuf::from("/etc/passwd-cache");
        c.git = Some(GitEvidence {
            is_worktree: true,
            locked: true,
            has_submodules: true,
            in_progress_op: Some("rebase".into()),
            ..Default::default()
        });
        c.processes = vec![ProcessRef {
            pid: 1,
            start_time_ns: 0,
            boot_uuid: None,
            comm: "x".into(),
            relation: ProcRelation::ExecutableInside,
        }];
        let mut x = ctx();
        x.probe.exists = Some(false);
        x.probe.identity_available = false;
        x.probe.ancestor_has_protect_marker = true;
        x.coverage.pids_denied = 3;
        x.coverage.fsevents_dropped = true;
        x.coverage.fd_sweep_completed = false;
        x.coverage.tcc.fda = Some(false);
        x.stowaway = StowawayScan::Found;
        x.mode = Mode::Observe;
        x.suspended_categories.insert("build_cache".into());
        x.lease_index.push(hmcm_core::Lease {
            path: PathBuf::from("/etc"),
            owner: "devin".into(),
            session_id: None,
            kind: hmcm_core::LeaseKind::AgentSession,
            agent_meta: None,
            acquired_at: ts(0),
            heartbeat_at: ts(0),
            expires_at: ts(9_999_999),
        });
        let v = evaluate_vetoes(&c, &x);
        let pos = |r: SkipReason| v.iter().position(|e| *e == r).expect("missing veto");
        // full ordering assertions
        assert!(pos(SkipReason::PathGone) < pos(SkipReason::IdentityUnavailable));
        assert!(pos(SkipReason::IdentityUnavailable) < pos(SkipReason::SymlinkEscape));
        assert!(pos(SkipReason::SymlinkEscape) < pos(SkipReason::ContainsProtectedMarker));
        assert!(pos(SkipReason::ContainsProtectedMarker) < pos(SkipReason::ActiveLease));
        assert!(pos(SkipReason::ActiveLease) < pos(SkipReason::CategorySuspended));
        assert!(pos(SkipReason::CategorySuspended) < pos(SkipReason::ModeObserve));
        assert!(pos(SkipReason::ModeObserve) < pos(SkipReason::FsEventsDropped));
        assert!(pos(SkipReason::FsEventsDropped) < pos(SkipReason::CoverageDegraded));
        assert!(pos(SkipReason::CoverageDegraded) < pos(SkipReason::TccDenied));
        assert!(pos(SkipReason::TccDenied) < pos(SkipReason::ExecutableRunning));
        assert!(pos(SkipReason::ExecutableRunning) < pos(SkipReason::OpenScanIncomplete));
        assert!(pos(SkipReason::OpenScanIncomplete) < pos(SkipReason::SacredStowaway));
        assert!(pos(SkipReason::SacredStowaway) < pos(SkipReason::WorktreeLocked));
        assert!(pos(SkipReason::WorktreeLocked) < pos(SkipReason::WorktreeSubmodules));
        assert!(pos(SkipReason::WorktreeSubmodules) < pos(SkipReason::WorktreeInProgressOp));
    }

    #[test]
    fn path_gone_only_when_lstat_false() {
        let c = cand(P);
        let mut x = ctx();
        x.probe.exists = Some(false);
        let v = evaluate_vetoes(&c, &x);
        assert_eq!(v, vec![SkipReason::PathGone]);
        // None (unprobed) does NOT veto
        x.probe.exists = None;
        assert!(evaluate_vetoes(&c, &x).is_empty());
    }

    #[test]
    fn identity_unavailable() {
        let c = cand(P);
        let mut x = ctx();
        x.probe.canonical_ok = false;
        assert_eq!(
            evaluate_vetoes(&c, &x),
            vec![SkipReason::IdentityUnavailable]
        );
        x.probe.canonical_ok = true;
        x.probe.identity_available = false;
        assert_eq!(
            evaluate_vetoes(&c, &x),
            vec![SkipReason::IdentityUnavailable]
        );
    }

    #[test]
    fn symlink_escape_via_probe_and_via_roots() {
        let c = cand("/outside/root/thing");
        let mut x = ctx();
        // canonical outside admitted roots — computed, no probe flag needed
        let v = evaluate_vetoes(&c, &x);
        assert_eq!(v, vec![SkipReason::SymlinkEscape]);
        // probe flag also triggers even if path looks inside
        let c2 = cand(P);
        x.probe.escapes_admitted_roots = true;
        assert_eq!(evaluate_vetoes(&c2, &x), vec![SkipReason::SymlinkEscape]);
        // empty admitted_roots ⇒ cannot prove escape ⇒ no veto
        x.probe.escapes_admitted_roots = false;
        x.admitted_roots.clear();
        assert!(evaluate_vetoes(&c, &x).is_empty());
    }

    #[test]
    fn protected_marker() {
        let c = cand(P);
        let mut x = ctx();
        x.probe.ancestor_has_protect_marker = true;
        assert_eq!(
            evaluate_vetoes(&c, &x),
            vec![SkipReason::ContainsProtectedMarker]
        );
    }

    #[test]
    fn active_lease_index_and_bundle() {
        let c = cand(P);
        let mut x = ctx();
        // lease on ancestor /etc? use ancestor of P: /Users/test/Library/Caches
        x.lease_index.push(hmcm_core::Lease {
            path: PathBuf::from("/Users/test/Library/Caches"),
            owner: "devin".into(),
            session_id: None,
            kind: LeaseKind::AgentSession,
            agent_meta: None,
            acquired_at: ts(0),
            heartbeat_at: ts(0),
            expires_at: ts(9_999_999),
        });
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::ActiveLease]);
        // expired lease → no veto
        x.lease_index[0].expires_at = ts(1);
        assert!(evaluate_vetoes(&c, &x).is_empty());
        // bundle-local lease ref, state active
        let mut c2 = cand(P);
        c2.leases = vec![LeaseRef {
            owner: "claude".into(),
            session_id: None,
            expires_at: ts(9_999_999),
            state: "active".into(),
        }];
        x.lease_index.clear();
        assert_eq!(evaluate_vetoes(&c2, &x), vec![SkipReason::ActiveLease]);
        // released state → no veto
        c2.leases[0].state = "released".into();
        assert!(evaluate_vetoes(&c2, &x).is_empty());
    }

    #[test]
    fn category_suspended() {
        let c = cand(P);
        let mut x = ctx();
        x.suspended_categories.insert("build_cache".into());
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::CategorySuspended]);
        x.suspended_categories.insert("other".into());
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::CategorySuspended]);
    }

    #[test]
    fn mode_observe_vetoes() {
        let c = cand(P);
        let mut x = ctx();
        x.mode = Mode::Observe;
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::ModeObserve]);
        // FallbackSafe does NOT produce ModeObserve (blocks at decide instead)
        x.mode = Mode::FallbackSafe;
        assert!(evaluate_vetoes(&c, &x).is_empty());
    }

    #[test]
    fn coverage_vetoes() {
        let c = cand(P);
        let mut x = ctx();
        x.coverage.fsevents_dropped = true;
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::FsEventsDropped]);
        x.coverage.fsevents_dropped = false;
        x.coverage.pids_denied = 2;
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::CoverageDegraded]);
        x.coverage.pids_denied = 0;
        x.coverage.fd_sweep_completed = false;
        assert_eq!(
            evaluate_vetoes(&c, &x),
            vec![SkipReason::OpenScanIncomplete]
        );
    }

    #[test]
    fn tcc_denied_fail_closed() {
        let c = cand(P);
        let mut x = ctx();
        x.coverage.tcc.fda = Some(false);
        x.tcc_gated_roots = vec![PathBuf::from("/Users/test/Library")];
        // P is under /Users/test/Library/Caches → denied
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::TccDenied]);
        // gated root elsewhere → no veto
        x.tcc_gated_roots = vec![PathBuf::from("/Users/test/Documents")];
        assert!(evaluate_vetoes(&c, &x).is_empty());
        // empty gated roots ⇒ unknown scope ⇒ fail closed
        x.tcc_gated_roots.clear();
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::TccDenied]);
        // fda granted → clean
        x.coverage.tcc.fda = Some(true);
        assert!(evaluate_vetoes(&c, &x).is_empty());
    }

    #[test]
    fn process_using_and_executable_running() {
        let mut c = cand(P);
        c.processes = vec![
            ProcessRef {
                pid: 1,
                start_time_ns: 0,
                boot_uuid: None,
                comm: "a".into(),
                relation: ProcRelation::CwdInside,
            },
            ProcessRef {
                pid: 2,
                start_time_ns: 0,
                boot_uuid: None,
                comm: "b".into(),
                relation: ProcRelation::ExecutableInside,
            },
        ];
        let v = evaluate_vetoes(&c, &ctx());
        assert_eq!(
            v,
            vec![SkipReason::ProcessUsing, SkipReason::ExecutableRunning]
        );
    }

    #[test]
    fn open_file_index_intersects() {
        let c = cand(P);
        let mut x = ctx();
        x.open_files = vec![hmcm_core::ProcPathRef {
            pid: 42,
            path: PathBuf::from(format!("{P}/sub/file")),
            canonical: None,
            dev: 1,
            ino: 2,
            relation: hmcm_core::traits::ProcRelation::Fd,
        }];
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::ProcessUsing]);
        // unrelated path → clean
        x.open_files[0].path = PathBuf::from("/tmp/other");
        assert!(evaluate_vetoes(&c, &x).is_empty());
    }

    #[test]
    fn open_files_index_matches_linear_scan() {
        // lzw: the ancestor-set index must be EXACTLY equivalent to the
        // linear open_files_intersect — same hits, same misses — across
        // dense prefix collisions. Small component alphabet forces many
        // shared prefixes (the case a naive string-prefix index would
        // get wrong).
        let parts = ["a", "ab", "b", "c", "target", "sub", "f.txt"];
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rng = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let rand_path = |rng: &mut dyn FnMut() -> u64| -> PathBuf {
            let depth = (rng() % 5 + 1) as usize;
            let mut p = PathBuf::from("/");
            for _ in 0..depth {
                p.push(parts[(rng() as usize) % parts.len()]);
            }
            p
        };
        for round in 0..50 {
            let n_refs = (rng() % 30 + 1) as usize;
            let refs: Vec<hmcm_core::ProcPathRef> = (0..n_refs)
                .map(|i| {
                    let path = rand_path(&mut rng);
                    let canonical = if rng() % 3 == 0 {
                        Some(rand_path(&mut rng))
                    } else {
                        None
                    };
                    hmcm_core::ProcPathRef {
                        pid: i as u32,
                        path,
                        canonical,
                        dev: 1,
                        ino: i as u64,
                        relation: hmcm_core::traits::ProcRelation::Fd,
                    }
                })
                .collect();
            let idx = OpenFilesIndex::from_refs(&refs);
            for _ in 0..200 {
                let canon = rand_path(&mut rng);
                assert_eq!(
                    idx.intersects(&canon),
                    open_files_intersect(&canon, &refs),
                    "round {round} canon {} refs {:?}",
                    canon.display(),
                    refs.iter().map(|r| &r.path).collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn stowaway_fail_closed() {
        let c = cand(P);
        let mut x = ctx();
        x.stowaway = StowawayScan::Found;
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::SacredStowaway]);
        x.stowaway = StowawayScan::BudgetExhausted;
        assert_eq!(
            evaluate_vetoes(&c, &x),
            vec![SkipReason::StowawayBudgetExhausted]
        );
        x.stowaway = StowawayScan::Clean;
        assert!(evaluate_vetoes(&c, &x).is_empty());
    }

    #[test]
    fn worktree_vetoes() {
        let mut c = cand(P);
        c.git = Some(GitEvidence {
            is_worktree: true,
            locked: true,
            has_submodules: true,
            in_progress_op: Some("merge".into()),
            ..Default::default()
        });
        let v = evaluate_vetoes(&c, &ctx());
        assert_eq!(
            v,
            vec![
                SkipReason::WorktreeLocked,
                SkipReason::WorktreeSubmodules,
                SkipReason::WorktreeInProgressOp
            ]
        );
        // not a worktree → git flags alone don't veto via this path
        c.git.as_mut().unwrap().is_worktree = false;
        assert!(evaluate_vetoes(&c, &ctx()).is_empty());
    }

    // ---- bead 5vh: targeted region evidence --------------------------

    fn proc_info(pid: u32) -> hmcm_core::ProcInfo {
        hmcm_core::ProcInfo {
            pid,
            ppid: 1,
            uid: 501,
            comm: "holder".into(),
            start_time_ns: 0,
            boot_uuid: None,
            denied: false,
            zombie: false,
        }
    }

    fn region_ctx(ops: hmcm_testkit::mocks::MockProcOps, budget: RegionCheckBudget) -> DecisionCtx {
        let mut x = ctx();
        x.live_procs = vec![proc_info(42), proc_info(43)];
        x.region_budget = Some(budget);
        x.region_proc = Some(std::sync::Arc::new(ops));
        x
    }

    #[test]
    fn region_backed_fires_process_using_without_fd_evidence() {
        // (a) No fd evidence (open_files empty, bundle processes
        // empty), but pid 43 has a region backed inside the tree →
        // ProcessUsing fires via the targeted region probe alone.
        let ops = hmcm_testkit::mocks::MockProcOps::new().region_backed(43, PathBuf::from(P));
        let budget = RegionCheckBudget::new(8);
        let x = region_ctx(ops.clone(), budget);
        let c = cand(P);
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::ProcessUsing]);
        // Both pids probed in order until the hit (42 miss, 43 hit).
        assert_eq!(*ops.region_backed_calls.lock().unwrap(), 2);
    }

    #[test]
    fn region_budget_exhausted_makes_no_calls_and_no_veto() {
        // (b) Budget exhausted → zero region calls, fd evidence only.
        let ops = hmcm_testkit::mocks::MockProcOps::new().region_backed(42, PathBuf::from(P));
        let budget = RegionCheckBudget::new(1);
        // Burn the single token on a first candidate (42 would hit, but
        // budget 1 with pid 42 first: it hits and vetoes).
        let x = region_ctx(ops.clone(), budget.clone());
        let c = cand(P);
        assert_eq!(evaluate_vetoes(&c, &x), vec![SkipReason::ProcessUsing]);
        assert_eq!(*ops.region_backed_calls.lock().unwrap(), 1);
        assert_eq!(budget.remaining(), 0);
        // Second candidate (same shared budget counter): no probe left.
        let x2 = region_ctx(ops.clone(), budget.clone());
        assert!(evaluate_vetoes(&c, &x2).is_empty());
        assert_eq!(*ops.region_backed_calls.lock().unwrap(), 1);
        // A fresh zero-cap budget never calls at all.
        let ops0 = hmcm_testkit::mocks::MockProcOps::new().region_backed(42, PathBuf::from(P));
        let x0 = region_ctx(ops0.clone(), RegionCheckBudget::new(0));
        assert!(evaluate_vetoes(&c, &x0).is_empty());
        assert_eq!(*ops0.region_backed_calls.lock().unwrap(), 0);
    }

    #[test]
    fn region_default_impl_false_keeps_existing_vetoes() {
        // (c) A ProcOps that does NOT override region_backed_by (the
        // trait default) yields no region veto — existing tests above
        // (which leave region_proc=None) stay green by construction;
        // here the default is exercised through a live ctx.
        struct DefaultOnly;
        impl hmcm_core::traits::ProcOps for DefaultOnly {
            fn list_processes(&self) -> Result<Vec<hmcm_core::ProcInfo>, hmcm_core::HmcmError> {
                Ok(vec![])
            }
            fn proc_paths(
                &self,
                _pid: u32,
            ) -> Result<Vec<hmcm_core::ProcPathRef>, hmcm_core::HmcmError> {
                Ok(vec![])
            }
        }
        let mut x = ctx();
        x.live_procs = vec![proc_info(42)];
        x.region_budget = Some(RegionCheckBudget::new(8));
        x.region_proc = Some(std::sync::Arc::new(DefaultOnly));
        assert!(evaluate_vetoes(&cand(P), &x).is_empty());
        // And with no region ctx at all (the pre-5vh shape) — clean.
        assert!(evaluate_vetoes(&cand(P), &ctx()).is_empty());
    }

    #[test]
    fn helpers_direct() {
        // path_outside_admitted_roots
        let roots = vec![PathBuf::from("/a/b")];
        assert!(!path_outside_admitted_roots(Path::new("/a/b/c"), &roots));
        assert!(path_outside_admitted_roots(Path::new("/a/x"), &roots));
        assert!(!path_outside_admitted_roots(Path::new("/z"), &[]));
        // lease_active_on
        let leases = vec![hmcm_core::Lease {
            path: PathBuf::from("/a"),
            owner: "u".into(),
            session_id: None,
            kind: LeaseKind::Manual,
            agent_meta: None,
            acquired_at: ts(0),
            heartbeat_at: ts(0),
            expires_at: ts(5_000),
        }];
        assert!(lease_active_on(Path::new("/a/b/c"), ts(4_000), &leases));
        assert!(!lease_active_on(Path::new("/a/b/c"), ts(6_000), &leases));
        assert!(!lease_active_on(Path::new("/x/y"), ts(4_000), &leases));
        // tcc_denied
        let mut cov = clean_coverage();
        cov.tcc.fda = Some(false);
        assert!(tcc_denied(
            &cov,
            Path::new("/u/lib/x"),
            &[PathBuf::from("/u/lib")]
        ));
        assert!(!tcc_denied(
            &cov,
            Path::new("/u/lib/x"),
            &[PathBuf::from("/u/doc")]
        ));
        assert!(tcc_denied(&cov, Path::new("/u/lib/x"), &[]));
        cov.tcc.fda = Some(true);
        assert!(!tcc_denied(&cov, Path::new("/u/lib/x"), &[]));
        cov.tcc.fda = None;
        assert!(!tcc_denied(&cov, Path::new("/u/lib/x"), &[]));
        // open_files_intersect
        let ofs = vec![hmcm_core::ProcPathRef {
            pid: 1,
            path: PathBuf::from("/a/b/c/f"),
            canonical: Some(PathBuf::from("/a/b/c/g")),
            dev: 0,
            ino: 0,
            relation: hmcm_core::traits::ProcRelation::Mmap,
        }];
        assert!(open_files_intersect(Path::new("/a/b/c"), &ofs));
        assert!(!open_files_intersect(Path::new("/a/b/d"), &ofs));
    }
}
