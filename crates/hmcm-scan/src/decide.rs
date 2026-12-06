//! Spec §23.4 / §7.5 v2 — `decide(cand, ctx) -> Verdict`.
//!
//! THE single most safety-critical function in the scanner. It mechanically
//! enforces **SI-13**: SAFE eligibility derives ONLY from deterministic
//! rules — statistical/AI outputs may reorder work but never create
//! eligibility. There is no promotion path: every gate below must pass.
//!
//! Pure logic only: NO I/O, NO fs, NO wall-clock. All filesystem facts
//! arrive via `EvidenceBundle` + `DecisionCtx` (pre-probed).

use std::path::Path;

use hmcm_core::{
    basis_ok, floor_match, AdapterClass, Certainty, EvidenceBundle, FsFlags, ReviewLevel,
    SkipReason, Tier, Verdict, WorktreeState, HARD_VETO_FLAGS,
};

use crate::veto::{evaluate_vetoes, path_outside_admitted_roots, DecisionCtx};

// ---------------------------------------------------------------------------
// Hard-veto classification (which SkipReasons forbid ALL mutation, incl.
// quarantine move — vs. soft vetoes that only block the SAFE tier).
// ---------------------------------------------------------------------------

/// Vetoes after which the candidate must not be touched AT ALL — not even
/// quarantined. Identity/path escapes, protection markers, sacred
/// stowaways, git internals, hard fs flags, worktree-absolute vetoes.
/// Soft vetoes (leases, process use, coverage, mode, policy, budget) still
/// allow the UNCERTAIN-preserve/quarantine evaluation — `quarantine_move_safe`
/// re-checks the operational half independently.
pub fn is_hard_veto(r: SkipReason) -> bool {
    matches!(
        r,
        SkipReason::PathGone
            | SkipReason::IdentityUnavailable
            | SkipReason::SymlinkEscape
            | SkipReason::SourceRootDenied
            | SkipReason::FingerprintChanged
            | SkipReason::IdentityMismatch
            | SkipReason::CrossDevice
            | SkipReason::ContainsProtectedMarker
            | SkipReason::FloorMatch
            | SkipReason::ProtectedClass
            | SkipReason::SacredStowaway
            | SkipReason::StowawayBudgetExhausted
            | SkipReason::IgnoredNonRegenerable
            | SkipReason::ContainsGit
            | SkipReason::DatalessFile
            | SkipReason::ImmutableFlag
            | SkipReason::AppendFlag
            | SkipReason::WorktreeLocked
            | SkipReason::WorktreeSubmodules
            | SkipReason::WorktreeInProgressOp
            | SkipReason::UnpushedCommits
            | SkipReason::QuarantineCheckFailed
            | SkipReason::ManifestChanged
            | SkipReason::ProtectionMarkerNew
            | SkipReason::JournalUnhealthy
            | SkipReason::InternalError
    )
}

/// Worktree states the generic decide path may act on. Anything else is
/// deferred to the E7/§24 state machine (spec §23.4: "worktree &&
/// !final_state → per §24 state machine"). `Deleted`/`Protected` are
/// terminal outcomes, never decide() inputs — treated as final anyway.
fn worktree_state_is_final(s: WorktreeState) -> bool {
    matches!(
        s,
        WorktreeState::Deleted | WorktreeState::Protected | WorktreeState::Unknown
    )
}

/// The CleanOp kind this candidate would map to — feeds H12
/// (`policy.op_allowed`) and `Mode` gating. DeleteTree is the default;
/// tool-native-prune classes and worktrees have their own op kinds.
fn op_kind_for(cand: &EvidenceBundle, class_tool_native_prune: bool) -> &'static str {
    if class_tool_native_prune {
        "prune_tool_cache"
    } else if cand.git.as_ref().map(|g| g.is_worktree).unwrap_or(false) {
        "git_worktree_remove"
    } else {
        "delete_tree"
    }
}

/// Class key used for policy lookups: prefer the adapter class name,
/// fall back to the adapter/rule id.
fn class_key(ctx: &DecisionCtx) -> Option<&str> {
    ctx.class
        .class_name
        .as_deref()
        .or(ctx.class.adapter_id.as_deref())
}

fn canon_of(cand: &EvidenceBundle) -> &Path {
    if cand.canonical.as_os_str().is_empty() {
        &cand.path
    } else {
        &cand.canonical
    }
}

// ---------------------------------------------------------------------------
// H1–H12 hard conditions (§3.2) — the parts not already covered by vetoes.
// ---------------------------------------------------------------------------

struct HardCheck {
    h1_rooted_no_symlink: bool,
    h5_fs_idle_ok: bool,
    h6_git_clean: bool,
    h7_flags_clean: bool,
    h8_coverage_sufficient: bool,
    h9_category_not_suspended: bool,
    h10_headroom_ok: bool,
    h11_identity_established: bool,
    h12_mode_and_policy_op: bool,
}

fn hard_conditions(cand: &EvidenceBundle, ctx: &DecisionCtx, op_kind: &str) -> HardCheck {
    let canon = canon_of(cand);

    // H1 — canonical inside admitted roots AND no symlink components.
    let h1 = ctx.probe.canonical_ok
        && ctx.probe.no_symlink_components
        && !path_outside_admitted_roots(canon, &ctx.admitted_roots);

    // H2 (floor) is enforced BEFORE this point — a floor match already
    // returned Protected. Asserted again inside `all_hard()` via floor_match.

    // H5 — FSEvents-quiet for fs_idle_days with continuous coverage:
    // find the admitted root containing canon, then require its
    // RootWindow to satisfy fs_idle_days_ok (no retroactive history,
    // spec §21.3 v2.1).
    let idle_root = ctx
        .admitted_roots
        .iter()
        .filter(|r| canon == r.as_path() || canon.starts_with(r))
        .max_by_key(|r| r.as_os_str().len());
    let h5 = idle_root
        .map(|r| ctx.coverage.fs_idle_days_ok(r, ctx.fs_idle_days))
        .unwrap_or(false);

    // H6 — git state clean where applicable: no in-progress op (already a
    // worktree veto), no `.git` path component (floor also covers this —
    // defense in depth), dirty non-worktree repos do NOT block caches.
    let has_git_component = canon.components().any(|c| c.as_os_str() == ".git");
    let git_in_progress = cand
        .git
        .as_ref()
        .map(|g| g.in_progress_op.is_some())
        .unwrap_or(false);
    let h6 = !has_git_component && !git_in_progress;

    // H7 — HARD_VETO_FLAGS clean. Dataless/immutable/append candidates are
    // diverted to ReportOnly/Protected before this point; reaching here
    // with any hard flag set is still a fail (defense in depth).
    let h7 = (cand.fs_flags & HARD_VETO_FLAGS).is_empty();

    // H8 — coverage sufficient: pids_denied==0 OR class explicitly tolerant.
    let h8 = ctx.coverage.pids_denied == 0 || ctx.class.tolerates_degraded_coverage;

    // H9 — category not suspended by regret calibration.
    let h9 = !ctx.suspended_categories.contains(cand.category.as_str());

    // H10 — volume headroom ≥ reserve after op estimate.
    let h10 = ctx
        .volume_avail_bytes
        .saturating_sub(ctx.volume_reserve_bytes)
        >= cand.size_bytes;

    // H11 — scan-time identity established (fingerprint present). The
    // exec-time revalidation itself is L4's job; at decide time we require
    // that identity EXISTS so there is something to revalidate.
    let h11 = cand.fingerprint.is_some();

    // H12 — mode permits mutation AND policy permits this op kind.
    let h12 = ctx.mode.allows_mutation() && ctx.policy.op_allowed(op_kind);

    HardCheck {
        h1_rooted_no_symlink: h1,
        h5_fs_idle_ok: h5,
        h6_git_clean: h6,
        h7_flags_clean: h7,
        h8_coverage_sufficient: h8,
        h9_category_not_suspended: h9,
        h10_headroom_ok: h10,
        h11_identity_established: h11,
        h12_mode_and_policy_op: h12,
    }
}

impl HardCheck {
    fn all(&self, cand: &EvidenceBundle, ctx: &DecisionCtx) -> bool {
        // H2/H3/H4 are enforced via earlier branches + empty vetoes:
        // floor_match → Protected (before SAFE), ActiveLease/ProcessUsing/
        // ExecutableRunning are vetoes (vetoes.is_empty() required).
        self.h1_rooted_no_symlink
            && !floor_match(canon_of(cand), &ctx.home) // H2 re-assert
            && self.h5_fs_idle_ok
            && self.h6_git_clean
            && self.h7_flags_clean
            && self.h8_coverage_sufficient
            && self.h9_category_not_suspended
            && self.h10_headroom_ok
            && self.h11_identity_established
            && self.h12_mode_and_policy_op
    }
}

// ---------------------------------------------------------------------------
// Verdict builders — every basis must pass the SI-5 phrase gate.
// ---------------------------------------------------------------------------

fn verdict(
    tier: Tier,
    certainty: Certainty,
    confidence: f32,
    basis: String,
    vetoes: Vec<SkipReason>,
    requires_review: ReviewLevel,
    safe_eligible: bool,
    quarantine_eligible: bool,
    policy_rule_id: Option<String>,
) -> Verdict {
    debug_assert!(
        basis_ok(&basis),
        "verdict basis failed SI-5 phrase gate: {basis}"
    );
    Verdict {
        tier,
        certainty,
        confidence,
        basis,
        alternatives: vec![],
        factors: vec![],
        vetoes,
        requires_review,
        safe_eligible,
        quarantine_eligible,
        policy_rule_id,
    }
}

fn size_str(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1}GB", bytes as f64 / (1u64 << 30) as f64)
    } else if bytes >= 1 << 20 {
        format!("{:.1}MB", bytes as f64 / (1u64 << 20) as f64)
    } else {
        format!("{bytes}B")
    }
}

// ---------------------------------------------------------------------------
// §23.4 — decide
// ---------------------------------------------------------------------------

/// The tier decision. See module docs for the gate structure.
pub fn decide(cand: &EvidenceBundle, ctx: &DecisionCtx) -> Verdict {
    // 86p: a boot sweep that reused a warm index never produced fresh
    // walk evidence. Cap every candidate from that cycle at REPORT_ONLY,
    // independent of adapter class or certainty (SI-6 fail-closed).
    if !ctx.coverage.index_reused_roots.is_empty() {
        let mut v = evaluate_vetoes(cand, ctx);
        if !v.contains(&SkipReason::CoverageDegraded) {
            v.push(SkipReason::CoverageDegraded);
        }
        return verdict(
            Tier::ReportOnly,
            Certainty::Unclear,
            0.0,
            format!(
                "REPORT_ONLY: {} — sweep_index reused without a walk (stale derived evidence)",
                canon_of(cand).display()
            ),
            v,
            ReviewLevel::None,
            false,
            false,
            Some("sweep_index_reused".into()),
        );
    }
    let vetoes = evaluate_vetoes(cand, ctx);
    let canon = canon_of(cand);
    let a = &ctx.class;
    let key = class_key(ctx).map(|s| s.to_string());
    let review = key
        .as_deref()
        .map(|k| ctx.policy.review_for(k))
        .unwrap_or(ReviewLevel::None);
    let rule_id = a.adapter_id.clone().or_else(|| key.clone());

    // ---- PROTECTED: floor match, protected/user-data class, or residual
    // hard fs flags (dataless handled in ReportOnly below). ---------------
    let floor_hit = floor_match(canon, &ctx.home);
    let protected_class = matches!(
        cand.adapter_class,
        Some(AdapterClass::Protected) | Some(AdapterClass::UserData)
    );
    // HARD_VETO_FLAGS minus SF_DATALESS (dataless → ReportOnly per §7.4-2).
    let mut non_dataless_hard = cand.fs_flags & HARD_VETO_FLAGS;
    non_dataless_hard.remove(FsFlags::SF_DATALESS);
    if floor_hit || protected_class || !non_dataless_hard.is_empty() {
        let reason = if floor_hit {
            SkipReason::FloorMatch
        } else if protected_class {
            SkipReason::ProtectedClass
        } else if non_dataless_hard.intersects(FsFlags::SF_IMMUTABLE | FsFlags::UF_IMMUTABLE) {
            SkipReason::ImmutableFlag
        } else if non_dataless_hard.intersects(FsFlags::SF_APPEND | FsFlags::UF_APPEND) {
            SkipReason::AppendFlag
        } else {
            // SF_NOUNLINK has no dedicated SkipReason — closest honest token.
            SkipReason::ImmutableFlag
        };
        let basis = format!(
            "PROTECTED: {} matched floor/protected class; {} allocated, category {}, vetoes={}",
            canon.display(),
            size_str(cand.allocated_bytes),
            cand.category.as_str(),
            vetoes.len()
        );
        // Ensure basis passes the gate even with zero vetoes/short paths.
        let basis = if basis_ok(&basis) {
            basis
        } else {
            format!(
                "PROTECTED: {} is floor-matched ({}B), never auto-managed",
                canon.display(),
                cand.size_bytes
            )
        };
        let mut v = vetoes.clone();
        if !v.contains(&reason) {
            v.insert(0, reason);
        }
        return verdict(
            Tier::Protected,
            Certainty::Definite,
            1.0,
            basis,
            v,
            ReviewLevel::None,
            false,
            false,
            rule_id,
        );
    }

    // ---- REPORT_ONLY: report-only class, dataless flag, or dataless field.
    let dataless = cand.dataless || cand.fs_flags.contains(FsFlags::SF_DATALESS);
    if matches!(cand.adapter_class, Some(AdapterClass::ReportOnly)) || dataless {
        let basis = if dataless {
            format!(
                "REPORT_ONLY: {} is dataless (SF_DATALESS), {}B logical — materialization risk, stats only",
                canon.display(),
                cand.size_bytes
            )
        } else {
            format!(
                "REPORT_ONLY: {} class report_only, {}B — known-large, never auto-managed",
                canon.display(),
                size_str(cand.allocated_bytes)
            )
        };
        let mut v = vetoes.clone();
        if dataless && !v.contains(&SkipReason::DatalessFile) {
            v.push(SkipReason::DatalessFile);
        }
        return verdict(
            Tier::ReportOnly,
            Certainty::Definite,
            1.0,
            basis,
            v,
            ReviewLevel::None,
            false,
            false,
            rule_id,
        );
    }

    // ---- Worktree defer: non-final worktree state → E7/§24 state machine.
    let is_worktree = cand.git.as_ref().map(|g| g.is_worktree).unwrap_or(false);
    if is_worktree {
        let defer = match ctx.worktree_state {
            Some(s) => !worktree_state_is_final(s),
            // No state supplied: conservatively defer unless git evidence
            // already produced absolute vetoes (handled below anyway).
            None => true,
        };
        if defer {
            let basis = format!(
                "UNCERTAIN: {} is a git worktree in non-final state — deferred to worktree state machine (E7)",
                canon.display()
            );
            return verdict(
                Tier::Uncertain,
                a.certainty,
                a.confidence,
                basis,
                vetoes,
                ReviewLevel::None,
                false,
                false, // git-aware protocol only — never generic move (E-worktree)
                rule_id,
            );
        }
    }

    // ================= SAFE GATE — v2.2 FIVE explicit conditions ==========
    // ALL required, plus certainty/vetoes/coverage/suspension/mode/H1-H12.
    let op_kind = op_kind_for(cand, a.tool_native_prune);

    // 1. artifact_identity — name/markers matched an adapter/builtin rule.
    let cond_identity = a.identified;
    // 2. regeneration_contract — class=regenerable AND deterministic=true
    //    AND (tool-native prune OR descendant audit proves tree_integrity).
    let cond_regen = matches!(cand.adapter_class, Some(AdapterClass::Regenerable))
        && a.deterministic
        && (a.tool_native_prune || (a.descendant_audit_clean && a.descendant_audit_within_budget));
    // 3. tree_integrity — descendant audit clean + within budget.
    let cond_tree = a.descendant_audit_clean && a.descendant_audit_within_budget;
    // 4. execution_safety: a clean process sweep proves only that no
    //    process was OBSERVED at that instant, never mutual exclusion.
    //    Tool-native prune qualifies only through the typed
    //    `concurrency_exclusive` precondition enforced at exec L4.
    //    Generic DeleteTree requires an explicit exact-target exclusion
    //    proof (identifier + evidence); a clean sweep alone cannot do it.
    let cond_exec = (op_kind == "prune_tool_cache" || a.concurrency_exclusive_proven)
        && ctx.coverage.clean_for_safe();
    // 5. policy_permission — guardian.yaml enables class; floor respected.
    let cond_policy = key
        .as_deref()
        .map(|k| ctx.policy.class_enabled(k))
        .unwrap_or(false)
        && !floor_hit;

    let certainty_ok = matches!(
        a.certainty,
        Certainty::Definite | Certainty::PolicySufficient
    );
    let category_ok = !ctx.suspended_categories.contains(cand.category.as_str());
    let mode_ok = ctx.mode.allows_mutation();
    let hard = hard_conditions(cand, ctx, op_kind);
    let hard_all = hard.all(cand, ctx);

    let safe = cond_identity
        && cond_regen
        && cond_tree
        && cond_exec
        && cond_policy
        && certainty_ok
        && vetoes.is_empty()
        && ctx.coverage.clean_for_safe()
        && category_ok
        && mode_ok
        && hard_all;

    if safe {
        let basis = format!(
            "SAFE: {} adapter class regenerable+deterministic, {}B, certainty {}, vetoes=0, coverage clean, H1-H12 pass",
            canon.display(),
            size_str(cand.size_bytes),
            a.certainty.as_str()
        );
        return verdict(
            Tier::Safe,
            a.certainty,
            a.confidence,
            basis,
            vec![],
            review, // usually None; Dual only if policy marks class review-gated
            true,
            false,
            rule_id,
        );
    }

    // ================= UNCERTAIN / UNKNOWN =================================
    let certainty_rank_ok = matches!(
        a.certainty,
        Certainty::Likely | Certainty::PolicySufficient | Certainty::Definite
    );
    let hard_veto = vetoes.iter().any(|r| is_hard_veto(*r));

    if a.identified && certainty_rank_ok && !hard_veto {
        // quarantine_move_safe = filesystem_move_capable ∧
        // operationally_move_safe — PRECOMPUTED in ctx (needs statfs/fs).
        // Mode must also permit mutation; plan-referenced paths never move.
        let quarantinable =
            ctx.quarantine_move_safe && ctx.mode.allows_mutation() && !ctx.plan_referenced;
        let basis = if quarantinable {
            format!(
                "UNCERTAIN: {} identified ({}, {}B) but SAFE gates incomplete (vetoes={}, conds i{}/r{}/t{}/e{}/p{}) — quarantine_move_safe",
                canon.display(),
                a.certainty.as_str(),
                size_str(cand.size_bytes),
                vetoes.len(),
                cond_identity as u8,
                cond_regen as u8,
                cond_tree as u8,
                cond_exec as u8,
                cond_policy as u8,
            )
        } else {
            format!(
                "UNCERTAIN: {} identified ({}, {}B) — SAFE gates incomplete, quarantine_move_safe=false or mode/policy blocks move; preserve in place",
                canon.display(),
                a.certainty.as_str(),
                size_str(cand.size_bytes),
            )
        };
        return verdict(
            Tier::Uncertain,
            a.certainty,
            a.confidence,
            basis,
            vetoes,
            review, // 54y: UNCERTAIN propagates the class review level like SAFE
            false,
            quarantinable,
            rule_id,
        );
    }

    if a.identified {
        // Identified but certainty too low or hard veto present → preserve.
        let basis = format!(
            "UNCERTAIN: {} identified but certainty {} with {} hard veto(s) — preserve in place, report only",
            canon.display(),
            a.certainty.as_str(),
            vetoes.iter().filter(|r| is_hard_veto(**r)).count(),
        );
        return verdict(
            Tier::Uncertain,
            a.certainty,
            a.confidence,
            basis,
            vetoes,
            review, // 54y: UNCERTAIN propagates the class review level like SAFE
            false,
            false,
            rule_id,
        );
    }

    // ---- UNKNOWN: cannot classify / evidence insufficient.
    let basis = format!(
        "UNKNOWN: {} unidentified (certainty {}, {}B, category {}) — insufficient evidence, stays in place",
        canon.display(),
        a.certainty.as_str(),
        size_str(cand.size_bytes),
        cand.category.as_str(),
    );
    verdict(
        Tier::Unknown,
        a.certainty,
        a.confidence,
        basis,
        vetoes,
        ReviewLevel::None,
        false,
        false,
        rule_id,
    )
}

// Re-export for callers building assessments.
pub use crate::veto::ClassAssessment;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::veto::{ClassAssessment, PathProbe, StaticPolicy, StowawayScan};
    use hmcm_core::{
        ArtifactCategory, Coverage, EvidenceBundle, FsIdentity, GitEvidence, Mode, PathFingerprint,
        TccCoverage, Timestamp,
    };
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::Arc;

    const HOME: &str = "/Users/test";
    const CACHE: &str = "/Users/test/Library/Caches/rustproj/target";

    fn ts(ms: i64) -> Timestamp {
        Timestamp::from_millis(ms)
    }

    fn fp() -> PathFingerprint {
        PathFingerprint {
            canonical_path: PathBuf::from(CACHE),
            identity: Some(FsIdentity {
                dev: 1,
                ino: 2,
                kind: hmcm_core::EntryKind::Dir,
            }),
            size_bytes: 1 << 30,
            mtime_ns: 1,
            ctime_ns: 1,
            link_id: None,
            computed_at: ts(0),
        }
    }

    fn clean_coverage() -> Coverage {
        Coverage {
            pids_seen: 10,
            pids_denied: 0,
            fd_sweep_completed: true,
            region_sweep_completed: true,
            fsevents_dropped: false,
            tcc: TccCoverage {
                fda: Some(true),
                folders_denied: vec![],
            },
            scan_completed_at: ts(1_000),
            root_windows: vec![hmcm_core::RootWindow {
                root: PathBuf::from("/Users/test/Library/Caches"),
                fsevents_since: ts(0),
                last_event_id: 1,
                drops_in_window: 0,
                gap_detected: false,
                observed_days: 30.0,
            }],
            ..Default::default()
        }
    }

    /// A fully SAFE-eligible candidate + ctx. Individual tests break ONE
    /// thing at a time (the five-condition matrix requires independence).
    fn safe_cand() -> EvidenceBundle {
        EvidenceBundle {
            path: PathBuf::from(CACHE),
            canonical: PathBuf::from(CACHE),
            fingerprint: Some(fp()),
            category: ArtifactCategory::new("rust_target"),
            size_bytes: 1 << 30,
            allocated_bytes: 1 << 30,
            reclaimable_bytes_est: 1 << 30,
            adapter_class: Some(AdapterClass::Regenerable),
            fs_flags: FsFlags::empty(),
            dataless: false,
            collected_at: ts(1_000),
            ..Default::default()
        }
    }

    fn safe_class() -> ClassAssessment {
        ClassAssessment {
            identified: true,
            certainty: Certainty::Definite,
            confidence: 0.95,
            deterministic: true,
            class_name: Some("rust_target".into()),
            adapter_id: Some("rust".into()),
            tool_native_prune: false,
            descendant_audit_clean: true,
            descendant_audit_within_budget: true,
            concurrent_use_tolerant: true,
            // Test fixture: only a real exact-target proof can set this.
            concurrency_exclusive_proven: true,
            tolerates_degraded_coverage: false,
        }
    }

    fn ctx() -> DecisionCtx {
        DecisionCtx {
            now: ts(2_000),
            mode: Mode::Enforce,
            home: PathBuf::from(HOME),
            admitted_roots: vec![
                PathBuf::from("/Users/test/Library/Caches"),
                PathBuf::from("/Users/test"),
            ],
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
            quarantine_move_safe: true,
            volume_avail_bytes: 500 << 30,
            volume_reserve_bytes: 50 << 30,
            fs_idle_days: 7.0,
            plan_referenced: false,
            class: safe_class(),
            region_proc: None,
            live_procs: vec![],
            region_budget: None,
        }
    }

    // ---- baseline -------------------------------------------------------

    #[test]
    fn baseline_is_safe() {
        let v = decide(&safe_cand(), &ctx());
        assert_eq!(v.tier, Tier::Safe, "basis={}", v.basis);
        assert!(v.safe_eligible);
        assert!(v.vetoes.is_empty());
        assert!(!v.quarantine_eligible);
        assert_eq!(v.requires_review, ReviewLevel::None);
        assert_eq!(v.policy_rule_id.as_deref(), Some("rust"));
        assert!(basis_ok(&v.basis));
    }

    #[test]
    fn clean_process_sweep_cannot_make_generic_delete_safe() {
        // A clean sweep (no processes, clean coverage, tolerant class) is
        // still only an instantaneous observation. Without an exact-target
        // concurrency-exclusion proof, generic DeleteTree must stay out of
        // SAFE.
        let mut c = safe_cand();
        c.processes.clear();
        let mut x = ctx();
        x.open_files.clear();
        x.class.tool_native_prune = false;
        x.class.concurrent_use_tolerant = true;
        x.class.concurrency_exclusive_proven = false;

        let v = decide(&c, &x);
        assert_ne!(v.tier, Tier::Safe, "basis={}", v.basis);
        assert!(!v.safe_eligible);

        // Once an exact-target lock proof is supplied, SAFE is reachable.
        x.class.concurrency_exclusive_proven = true;
        let v = decide(&c, &x);
        assert_eq!(v.tier, Tier::Safe, "basis={}", v.basis);
        assert!(v.safe_eligible);
    }

    #[test]
    fn review_gated_class_gets_dual() {
        let mut x = ctx();
        let mut pol = StaticPolicy::default();
        pol.reviews.insert("rust_target".into(), ReviewLevel::Dual);
        x.policy = Arc::new(pol);
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Safe);
        assert_eq!(v.requires_review, ReviewLevel::Dual);
    }

    #[test]
    fn uncertain_branch_propagates_review_level() {
        // 54y step 2: the UNCERTAIN (quarantinable) branch must propagate
        // policy.review_for(class) exactly like the SAFE branch — an
        // identified-but-not-safe candidate is the primary review target.
        let mut x = ctx();
        let mut pol = StaticPolicy::default();
        pol.reviews.insert("rust_target".into(), ReviewLevel::Dual);
        x.policy = Arc::new(pol);
        x.class.certainty = Certainty::Likely;
        x.class.deterministic = false; // breaks SAFE cond2
        x.class.descendant_audit_clean = false;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert_eq!(v.requires_review, ReviewLevel::Dual);
    }

    // ---- PROTECTED / REPORT_ONLY ----------------------------------------

    #[test]
    fn floor_match_protects() {
        // ~/.ssh is floor-protected
        let mut c = safe_cand();
        c.path = PathBuf::from("/Users/test/.ssh/id_rsa");
        c.canonical = PathBuf::from("/Users/test/.ssh/id_rsa");
        c.category = ArtifactCategory::new("keys");
        let mut x = ctx();
        x.admitted_roots = vec![PathBuf::from("/Users/test")];
        let v = decide(&c, &x);
        assert_eq!(v.tier, Tier::Protected);
        assert!(!v.safe_eligible && !v.quarantine_eligible);
        assert!(v.vetoes.contains(&SkipReason::FloorMatch));
    }

    #[test]
    fn protected_and_userdata_classes() {
        for class in [AdapterClass::Protected, AdapterClass::UserData] {
            let mut c = safe_cand();
            c.adapter_class = Some(class);
            let v = decide(&c, &ctx());
            assert_eq!(v.tier, Tier::Protected, "class {class:?}");
            assert!(v.vetoes.contains(&SkipReason::ProtectedClass));
        }
    }

    #[test]
    fn hard_fs_flags_protect() {
        let mut c = safe_cand();
        c.fs_flags = FsFlags::SF_NOUNLINK | FsFlags::UF_IMMUTABLE;
        let v = decide(&c, &ctx());
        assert_eq!(v.tier, Tier::Protected);
        assert!(v.vetoes.contains(&SkipReason::ImmutableFlag));
    }

    #[test]
    fn dataless_is_report_only() {
        let mut c = safe_cand();
        c.dataless = true;
        c.fs_flags = FsFlags::SF_DATALESS;
        let v = decide(&c, &ctx());
        assert_eq!(v.tier, Tier::ReportOnly);
        assert!(v.vetoes.contains(&SkipReason::DatalessFile));
    }

    #[test]
    fn report_only_class() {
        let mut c = safe_cand();
        c.adapter_class = Some(AdapterClass::ReportOnly);
        let v = decide(&c, &ctx());
        assert_eq!(v.tier, Tier::ReportOnly);
    }

    // ---- worktree defer -----------------------------------------------

    #[test]
    fn worktree_nonfinal_defers() {
        let mut c = safe_cand();
        c.git = Some(GitEvidence {
            is_worktree: true,
            ..Default::default()
        });
        let v = decide(&c, &ctx());
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(!v.quarantine_eligible);
    }

    // ---- SAFE five-condition matrix: each fails independently -----------

    #[test]
    fn cond1_identity_required() {
        let mut x = ctx();
        x.class.identified = false;
        // unidentified → UNKNOWN, not merely not-safe
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Unknown);
    }

    #[test]
    fn cond2_regeneration_contract() {
        // deterministic=false
        let mut x = ctx();
        x.class.deterministic = false;
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
        // class != Regenerable
        let mut c = safe_cand();
        c.adapter_class = Some(AdapterClass::PolicyScoped);
        let v2 = decide(&c, &ctx());
        assert_ne!(v2.tier, Tier::Safe);
        // no tool-native prune AND audit not clean
        let mut x3 = ctx();
        x3.class.descendant_audit_clean = false;
        let v3 = decide(&safe_cand(), &x3);
        assert_ne!(v3.tier, Tier::Safe);
        // audit clean but over budget
        let mut x4 = ctx();
        x4.class.descendant_audit_within_budget = false;
        let v4 = decide(&safe_cand(), &x4);
        assert_ne!(v4.tier, Tier::Safe);
    }

    #[test]
    fn cond3_tree_integrity() {
        let mut x = ctx();
        x.class.descendant_audit_clean = false;
        // audit not clean also breaks cond2's audit path AND cond3
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
    }

    #[test]
    fn cond4_execution_safety() {
        // neither native prune nor tolerant class
        let mut x = ctx();
        x.class.concurrent_use_tolerant = false;
        x.class.tool_native_prune = false;
        x.class.concurrency_exclusive_proven = false;
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
        // tolerant but coverage degraded
        let mut x2 = ctx();
        x2.coverage.pids_denied = 1;
        let v2 = decide(&safe_cand(), &x2);
        assert_ne!(v2.tier, Tier::Safe);
        assert!(v2.vetoes.contains(&SkipReason::CoverageDegraded));
    }

    #[test]
    fn cond5_policy_permission() {
        // class not enabled by policy
        let mut pol = StaticPolicy::default();
        pol.enabled_classes = ["other_class".to_string()].into_iter().collect();
        let mut x = ctx();
        x.policy = Arc::new(pol);
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
        // op kind not allowed
        let mut pol2 = StaticPolicy::default();
        pol2.allowed_ops = ["prune_tool_cache".to_string()].into_iter().collect();
        let mut x2 = ctx();
        x2.policy = Arc::new(pol2);
        let v2 = decide(&safe_cand(), &x2);
        assert_ne!(v2.tier, Tier::Safe);
    }

    #[test]
    fn certainty_gate() {
        for cert in [Certainty::Unclear, Certainty::Likely] {
            let mut x = ctx();
            x.class.certainty = cert;
            let v = decide(&safe_cand(), &x);
            assert_ne!(v.tier, Tier::Safe, "certainty {cert:?}");
        }
        // PolicySufficient also qualifies
        let mut x = ctx();
        x.class.certainty = Certainty::PolicySufficient;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Safe);
    }

    #[test]
    fn vetoes_force_down() {
        // any veto → not SAFE even with all five conditions + H checks
        let mut x = ctx();
        x.suspended_categories.insert("rust_target".into());
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
        assert!(v.vetoes.contains(&SkipReason::CategorySuspended));
    }

    #[test]
    fn coverage_clean_required() {
        let mut x = ctx();
        x.coverage.fd_sweep_completed = false;
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
        assert!(v.vetoes.contains(&SkipReason::OpenScanIncomplete));
    }

    #[test]
    fn mode_gating() {
        for mode in [Mode::Observe, Mode::FallbackSafe] {
            let mut x = ctx();
            x.mode = mode;
            let v = decide(&safe_cand(), &x);
            assert_ne!(v.tier, Tier::Safe, "mode {mode:?}");
        }
        let mut x = ctx();
        x.mode = Mode::Canary;
        let v = decide(&safe_cand(), &x);
        assert_eq!(
            v.tier,
            Tier::Safe,
            "canary allows mutation on allowlisted roots"
        );
    }

    #[test]
    fn hard_conditions_individually() {
        // H1: symlink component
        let mut x = ctx();
        x.probe.no_symlink_components = false;
        assert_ne!(decide(&safe_cand(), &x).tier, Tier::Safe);
        // H5: no qualifying root window
        let mut x = ctx();
        x.coverage.root_windows.clear();
        assert_ne!(decide(&safe_cand(), &x).tier, Tier::Safe);
        // H5b: window too short
        let mut x = ctx();
        x.coverage.root_windows[0].observed_days = 1.0;
        x.fs_idle_days = 7.0;
        assert_ne!(decide(&safe_cand(), &x).tier, Tier::Safe);
        // H7: residual hard flag (SF_NOUNLINK isn't diverted? it IS → protected;
        // use a flag combo that survives: none — all hard flags divert.
        //  instead verify via direct hard_conditions)
        let c = safe_cand();
        let hc = hard_conditions(&c, &ctx(), "delete_tree");
        assert!(hc.h7_flags_clean);
        // H10: headroom insufficient
        let mut x = ctx();
        x.volume_avail_bytes = 60 << 30; // reserve 50G + size 1G → 10G < 1G? 60-50=10G >= 1G ok
        x.volume_avail_bytes = 50 << 30; // 0 headroom < 1G
        assert_ne!(decide(&safe_cand(), &x).tier, Tier::Safe);
        // H11: no fingerprint
        let mut c = safe_cand();
        c.fingerprint = None;
        assert_ne!(decide(&c, &ctx()).tier, Tier::Safe);
        // H12 covered by cond5/mode tests; suspended covered by vetoes.
    }

    #[test]
    fn suspended_category_blocks_safe() {
        let mut x = ctx();
        x.suspended_categories.insert("rust_target".into());
        let v = decide(&safe_cand(), &x);
        assert_ne!(v.tier, Tier::Safe);
        assert!(v.vetoes.contains(&SkipReason::CategorySuspended));
    }

    // ---- UNCERTAIN branches --------------------------------------------

    #[test]
    fn uncertain_quarantinable() {
        // identified + Likely + soft veto only + quarantine_move_safe
        let mut x = ctx();
        x.class.certainty = Certainty::Likely;
        x.class.deterministic = false; // breaks SAFE cond2
        x.class.descendant_audit_clean = false;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(v.quarantine_eligible);
        assert!(!v.safe_eligible);
    }

    #[test]
    fn uncertain_preserve_when_move_unsafe() {
        let mut x = ctx();
        x.class.certainty = Certainty::Likely;
        x.class.deterministic = false;
        x.quarantine_move_safe = false;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(!v.quarantine_eligible);
    }

    #[test]
    fn uncertain_preserve_on_hard_veto() {
        let mut x = ctx();
        x.class.certainty = Certainty::Likely;
        x.class.deterministic = false;
        x.probe.ancestor_has_protect_marker = true; // hard veto
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(!v.quarantine_eligible);
        assert!(v.vetoes.contains(&SkipReason::ContainsProtectedMarker));
    }

    #[test]
    fn uncertain_preserve_in_observe_mode() {
        let mut x = ctx();
        x.mode = Mode::Observe;
        x.class.certainty = Certainty::Likely;
        x.class.deterministic = false;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(!v.quarantine_eligible); // observe never mutates
    }

    #[test]
    fn plan_referenced_blocks_move() {
        let mut x = ctx();
        x.class.certainty = Certainty::Likely;
        x.class.deterministic = false;
        x.plan_referenced = true;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(!v.quarantine_eligible);
    }

    #[test]
    fn low_certainty_identified_preserves() {
        let mut x = ctx();
        x.class.certainty = Certainty::Unclear;
        x.class.deterministic = false;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Uncertain);
        assert!(!v.quarantine_eligible);
    }

    #[test]
    fn unidentified_is_unknown() {
        let mut x = ctx();
        x.class.identified = false;
        let v = decide(&safe_cand(), &x);
        assert_eq!(v.tier, Tier::Unknown);
        assert!(!v.safe_eligible && !v.quarantine_eligible);
        assert!(basis_ok(&v.basis));
    }

    #[test]
    fn all_bases_pass_phrase_gate() {
        // exercise every tier's basis through basis_ok
        let cases: Vec<Verdict> = vec![
            decide(&safe_cand(), &ctx()),
            {
                let mut x = ctx();
                x.class.certainty = Certainty::Likely;
                x.class.deterministic = false;
                decide(&safe_cand(), &x)
            },
            {
                let mut c = safe_cand();
                c.dataless = true;
                decide(&c, &ctx())
            },
            {
                let mut c = safe_cand();
                c.path = PathBuf::from("/Users/test/.ssh/k");
                c.canonical = c.path.clone();
                let mut x = ctx();
                x.admitted_roots = vec![PathBuf::from("/Users/test")];
                decide(&c, &x)
            },
            {
                let mut x = ctx();
                x.class.identified = false;
                decide(&safe_cand(), &x)
            },
        ];
        for v in cases {
            assert!(basis_ok(&v.basis), "basis failed gate: {}", v.basis);
        }
    }

    #[test]
    fn is_hard_veto_classification() {
        assert!(is_hard_veto(SkipReason::PathGone));
        assert!(is_hard_veto(SkipReason::SacredStowaway));
        assert!(is_hard_veto(SkipReason::WorktreeLocked));
        assert!(!is_hard_veto(SkipReason::ProcessUsing));
        assert!(!is_hard_veto(SkipReason::CoverageDegraded));
        assert!(!is_hard_veto(SkipReason::ModeObserve));
        assert!(!is_hard_veto(SkipReason::CategorySuspended));
    }
}
