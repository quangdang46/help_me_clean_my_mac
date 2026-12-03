//! Git worktree exec ops — bead help_me_clean_my_mac-e3l (spec §24.2
//! dispatch table, §51.2 state machine, §10.2/§43 command set, §52.2
//! P0.6, v2.2 ruling 4.3).
//!
//! ## What lives here and why
//!
//! `WorktreeFsm::execute` (hmcm-scan, bead tnj) owns the DECISION logic —
//! expiry → meta-lock → L4 revalidation → remove → verify → journal —
//! and drives it through the [`WorktreeOps`] seam. This module is the
//! REAL implementation of that seam plus the `L4Hooks` methods the
//! exec-worker dispatch calls for `CleanOp::GitWorktreeRemove` /
//! `GitWorktreePrune`.
//!
//! Placement: `crates/hmcm/src/` (not hmcm-exec) because the meta-lock
//! authority — `LeaseManager::{begin_clean_op,end_clean_op}` and the
//! `lock:<canon>` key format — lives in `hmcm::agent`, and `hmcm` is the
//! only crate that depends on `hmcm-exec` + `hmcm-scan` + `hmcm-macos`
//! + the agent layer simultaneously. hmcm-exec already depends on
//! hmcm-scan, so nothing here required new dependency edges; the
//! exec-side `worker.rs` dispatch arms for both op kinds already existed
//! (bead di3) and call `L4Hooks` — [`WorktreeHooks`] is the real impl.
//!
//! ## Hard rules encoded (do not weaken)
//!
//! - `git_worktree_remove` runs PLAIN `git worktree remove` — NEVER
//!   `--force` in any form, and `git worktree lock` is NEVER issued on
//!   the remove path (a locked worktree needs double `--force`; we want
//!   neither). `git worktree lock` is reserved exclusively for the
//!   DEFERRED two-sided quarantine-hold protocol (S10.2 / bead dwp).
//! - If git refuses (locked/dirty/submodules/in-progress op) → the error
//!   propagates → FSM/exec aborts and PRESERVES. Never retry with
//!   escalated flags.
//! - Concurrency guard = hmcm meta-lock `lock:<canon>` via
//!   `LeaseManager::begin_clean_op`/`end_clean_op`. A second acquirer
//!   sees `is_locked` and fails — that IS the concurrent-remove guard.
//!   Only the [`MetaLock`] this run created is ever released.
//! - `GitWorktreePrune` is REPORT_ONLY in v1 (v2.2 ruling, edge 4.3):
//!   `git worktree prune` has no per-path args and dry-run→prune is
//!   racy. We list candidates + git's reasons; NOTHING is pruned.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::FsOps;
use hmcm_core::worktree::WorktreeEvidence;
use hmcm_core::CleanOp;
use hmcm_exec::revalidate::L4Hooks;
use hmcm_scan::worktree::{
    list_worktrees, prune_candidates, worktree_remove, WorktreeCollector,
};
use hmcm_scan::worktree_fsm::{
    MetaLock, Result as ScanResult, WorktreeOps, WorktreePlan,
};

use crate::agent::manager::{canon_path, LeaseManager};

// ---------------------------------------------------------------------------
// GitWorktreeOps — the WorktreeOps seam impl (FSM EXECUTING path)
// ---------------------------------------------------------------------------

/// Real [`WorktreeOps`] for `WorktreeFsm::execute`.
///
/// Holds shared handles the daemon already owns: the lease manager
/// (meta-lock authority), an `FsOps` for the plan-fingerprint re-check,
/// and a [`WorktreeCollector`] for fresh L4 evidence.
pub struct GitWorktreeOps {
    leases: Arc<Mutex<LeaseManager>>,
    fs: Arc<dyn FsOps>,
    collector: WorktreeCollector,
    /// Plan-bound fingerprint checked during `revalidate` — the FSM doc
    /// assigns fingerprint-vs-FsMeta checking to the ops adapter. Bound
    /// per-plan via [`Self::with_fingerprint`]; `None` skips the check
    /// (direct/ad-hoc use only — production always binds a plan fp).
    fingerprint: Option<PathFingerprint>,
}

impl GitWorktreeOps {
    pub fn new(leases: Arc<Mutex<LeaseManager>>, fs: Arc<dyn FsOps>) -> Self {
        GitWorktreeOps {
            leases,
            fs,
            collector: WorktreeCollector::default(),
            fingerprint: None,
        }
    }

    /// Bind the plan's [`PathFingerprint`] for the revalidation check.
    pub fn with_fingerprint(mut self, fp: PathFingerprint) -> Self {
        self.fingerprint = Some(fp);
        self
    }

    /// Convenience: build ops bound to a `CleanOp::GitWorktreeRemove`'s
    /// fingerprint (the only op kind this seam executes).
    pub fn for_plan(
        plan: &WorktreePlan,
        leases: Arc<Mutex<LeaseManager>>,
        fs: Arc<dyn FsOps>,
    ) -> Self {
        let fp = match &plan.op {
            CleanOp::GitWorktreeRemove { fingerprint, .. } => fingerprint.clone(),
            _ => plan.fingerprint.clone(),
        };
        Self::new(leases, fs).with_fingerprint(fp)
    }

    fn lock_leases(&self) -> ScanResult<std::sync::MutexGuard<'_, LeaseManager>> {
        self.leases
            .lock()
            .map_err(|_| HmcmError::Internal("lease manager mutex poisoned".into()))
    }
}

impl WorktreeOps for GitWorktreeOps {
    /// Install `lock:<canon>` via `LeaseManager::begin_clean_op` so new
    /// lease acquisition on the worktree is DENIED for the op's duration.
    /// Fails when the lock is already held — that is the concurrent-op
    /// guard (a second `execute` on the same path aborts here, before
    /// any git invocation).
    fn acquire_meta_lock(&mut self, path: &Path) -> ScanResult<MetaLock> {
        let canon = canon_path(path);
        let mut mgr = self.lock_leases()?;
        if mgr.is_locked(&canon) {
            return Err(HmcmError::Internal(format!(
                "meta-lock already held for {} — concurrent clean op in flight",
                canon.display()
            )));
        }
        let key = mgr.begin_clean_op(&canon);
        debug_assert_eq!(key, format!("lock:{}", canon.display()));
        Ok(MetaLock { key })
    }

    /// Release ONLY the [`MetaLock`] this run acquired (end_clean_op).
    /// A foreign/pre-existing lock is never touched — acquire fails
    /// before acquiring whenever `is_locked` is already true.
    fn release_meta_lock(&mut self, lock: &MetaLock) -> ScanResult<()> {
        self.lock_leases()?.end_clean_op(&lock.key);
        Ok(())
    }

    /// L4 revalidation (§24.3): fresh [`WorktreeEvidence`] via the §43
    /// collector, PLUS the plan-fingerprint check against live `FsMeta`
    /// (the FSM delegates this half to the ops adapter). Any drift →
    /// `Err` → caller aborts.
    fn revalidate(&mut self, repo: &Path, worktree: &Path) -> ScanResult<WorktreeEvidence> {
        let fresh = self.collector.collect_worktree(repo, worktree)?;
        if let Some(fp) = &self.fingerprint {
            let canon = &fp.canonical_path;
            let meta = self
                .fs
                .stat_path(canon)?
                .ok_or_else(|| {
                    HmcmError::NotFound(format!(
                        "worktree vanished during revalidation: {}",
                        canon.display()
                    ))
                })?;
            if !fp.still_matches(&meta) {
                return Err(HmcmError::InvalidInput(format!(
                    "worktree fingerprint drifted: {}",
                    canon.display()
                )));
            }
            // canonical path must still resolve to itself (rename-out /T3).
            let resolved = self.fs.canonicalize(canon)?;
            if resolved != *canon {
                return Err(HmcmError::InvalidInput(format!(
                    "worktree canonical path drifted: {} -> {}",
                    canon.display(),
                    resolved.display()
                )));
            }
        }
        Ok(fresh)
    }

    /// `git -C <repo> worktree remove <worktree>` — PLAIN. NEVER
    /// `--force`, NEVER a preceding `git worktree lock`. `Err` = git
    /// refused → the FSM aborts and preserves; never escalate flags.
    fn git_worktree_remove(&mut self, repo: &Path, worktree: &Path) -> ScanResult<()> {
        worktree_remove(repo, worktree)
    }

    /// Post-remove verification: worktree absent from `worktree list`
    /// AND directory gone. `Ok(false)` = unverified → ABORTED+report,
    /// never claim success.
    fn verify_removed(&self, repo: &Path, worktree: &Path) -> ScanResult<bool> {
        let listed = list_worktrees(repo)?;
        let want = canon_lenient_local(worktree);
        let still_listed = listed
            .iter()
            .any(|e| canon_lenient_local(&e.path) == want);
        if still_listed {
            return Ok(false);
        }
        Ok(!worktree.exists())
    }
}

/// Local canonicalize-or-lexical helper (mirrors hmcm-scan's private
/// `canon_lenient`; kept crate-local to avoid widening scan's API).
fn canon_lenient_local(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

// ---------------------------------------------------------------------------
// WorktreeHooks — the L4Hooks impl for the exec-worker dispatch path
// ---------------------------------------------------------------------------

/// Real [`L4Hooks`] for the `CleanOp::GitWorktreeRemove` /
/// `GitWorktreePrune` dispatch arms in `hmcm_exec::worker::dispatch`
/// (§24.2). Separate from [`GitWorktreeOps`] so the two traits' identical
/// method names never collide at call sites.
///
/// `git_worktree_remove` here ALSO wraps the op in the `lock:<canon>`
/// meta-lock — lease acquisition is denied for the op's duration on BOTH
/// the FSM path and the dispatch path.
pub struct WorktreeHooks {
    leases: Arc<Mutex<LeaseManager>>,
    collector: WorktreeCollector,
}

impl WorktreeHooks {
    pub fn new(leases: Arc<Mutex<LeaseManager>>) -> Self {
        WorktreeHooks {
            leases,
            collector: WorktreeCollector::default(),
        }
    }

    fn lock_leases(&self) -> Result<std::sync::MutexGuard<'_, LeaseManager>, HmcmError> {
        self.leases
            .lock()
            .map_err(|_| HmcmError::Internal("lease manager mutex poisoned".into()))
    }
}

impl L4Hooks for WorktreeHooks {
    /// Exec-side worktree re-check (L4 step 10, E7): fresh §43 evidence —
    /// mirrors the FSM's veto screen essentials. Any doubt → `Err(skip)`
    /// → no mutation. The full classify/plan pipeline remains the
    /// planner-side gate; this is the last check before dispatch.
    fn worktree_recheck(&self, repo: &Path, worktree: &Path) -> Result<(), SkipReason> {
        let ev = self
            .collector
            .collect_worktree(repo, worktree)
            .map_err(|_| SkipReason::PathGone)?;
        if ev.prunable_reason.is_some() || !worktree.exists() {
            return Err(SkipReason::PathGone);
        }
        if ev.locked || ev.git.locked {
            return Err(SkipReason::WorktreeLocked);
        }
        if ev.bare || ev.git.is_bare {
            return Err(SkipReason::ProtectedClass);
        }
        if ev.git.has_submodules {
            return Err(SkipReason::WorktreeSubmodules);
        }
        if ev.git.in_progress_op.is_some() {
            return Err(SkipReason::WorktreeInProgressOp);
        }
        if !ev.git.ignored_non_regenerable.is_empty() {
            return Err(SkipReason::IgnoredNonRegenerable);
        }
        if !ev.vetoes.is_empty() {
            return Err(ev.vetoes[0]);
        }
        // cleanliness + content safety must be PROVEN, not assumed
        if ev.git.dirty != Some(false) {
            return Err(SkipReason::ProtectedClass);
        }
        if ev.git.unpushed_count != Some(0) && ev.git.merged_into_main != Some(true) {
            return Err(SkipReason::UnpushedCommits);
        }
        Ok(())
    }

    /// `git worktree remove` PLAIN under the `lock:<canon>` meta-lock —
    /// the dispatch-path twin of `WorktreeOps::git_worktree_remove`.
    /// NEVER `--force`, NEVER `git worktree lock`. git refusal propagates
    /// as `Err` → exec records abort/unknown and preserves.
    fn git_worktree_remove(&self, repo: &Path, worktree: &Path) -> Result<(), HmcmError> {
        let canon = canon_path(worktree);
        let key = {
            let mut mgr = self.lock_leases()?;
            if mgr.is_locked(&canon) {
                return Err(HmcmError::Internal(format!(
                    "meta-lock already held for {} — concurrent clean op in flight",
                    canon.display()
                )));
            }
            mgr.begin_clean_op(&canon)
        };
        let res = worktree_remove(repo, worktree);
        // Release OUR lock regardless of outcome — end_clean_op analog.
        if let Ok(mut mgr) = self.lock_leases() {
            mgr.end_clean_op(&key);
        }
        res
    }

    /// GitWorktreePrune is REPORT_ONLY in v1 (v2.2 ruling 4.3): list
    /// prune candidates + git's reasons for user visibility. NEVER runs
    /// `git worktree prune` — no per-path args exist and dry-run→real
    /// is racy. `_dry_run_validated` is accepted for signature parity;
    /// v1 ignores it because nothing is pruned.
    fn git_worktree_prune_report(
        &self,
        repo: &Path,
        _dry_run_validated: &[PathBuf],
    ) -> Result<Vec<String>, HmcmError> {
        let cands = prune_candidates(repo)?;
        Ok(cands
            .iter()
            .map(|c| format!("{}: {}", c.path.display(), c.reason))
            .collect())
    }
}

// ---------------------------------------------------------------------------
// Convenience constructors for daemon wiring
// ---------------------------------------------------------------------------

/// Shared lease-manager handle type used by both impls.
pub type SharedLeases = Arc<Mutex<LeaseManager>>;

/// Build the standard pair: FSM-path ops + dispatch-path hooks sharing
/// one lease manager.
pub fn worktree_ops_pair(
    leases: SharedLeases,
    fs: Arc<dyn FsOps>,
) -> (GitWorktreeOps, WorktreeHooks) {
    (
        GitWorktreeOps::new(leases.clone(), fs),
        WorktreeHooks::new(leases),
    )
}

// ---------------------------------------------------------------------------
// Tests — real-git fixtures (hmcm-testkit GitFixture, spec S49)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::clock::{system_clock, Timestamp};
    use hmcm_core::coverage::{Coverage, TccCoverage};
    use hmcm_core::verdict::Tier;
    use hmcm_core::worktree::WorktreeState;
    use hmcm_macos::pal::MacOsPal;
    use hmcm_scan::worktree_fsm::{
        ExecuteOutcome, LeaseSnapshot, LeaseView, MemoryJournal, ReviewDecision, WorktreeConfig,
        WorktreeFsm,
    };
    use hmcm_testkit::GitFixture;
    use std::process::Command;
    use std::time::Duration;

    use crate::agent::LeaseConfig;

    fn git(dir: &Path, args: &[&str]) -> Result<(), HmcmError> {
        let out = Command::new("git").args(args).current_dir(dir).output()?;
        if !out.status.success() {
            return Err(HmcmError::Internal(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(())
    }

    fn git_out(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git spawn");
        assert!(out.status.success(), "git {:?} failed", args);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Repo + pushed feature worktree: clean, unpushed_count == 0
    /// (bare `origin` remote covers every ref), merged-or-abandoned via
    /// the abandoned signal. Returns (fixture, canonical worktree path).
    fn fixture_clean_worktree() -> (GitFixture, PathBuf) {
        let fx = GitFixture::new().expect("fixture");
        // bare remote so `rev-list HEAD --not --remotes` == 0
        let remote = fx.root.join("remote.git");
        git(&fx.root, &["init", "--bare", "remote.git"]).unwrap();
        let remote_s = remote.to_string_lossy().into_owned();
        git(&fx.repo, &["remote", "add", "origin", &remote_s]).unwrap();
        git(&fx.repo, &["push", "-u", "origin", "main"]).unwrap();

        let wt = fx.add_worktree("wt", Some("feature")).unwrap();
        std::fs::write(wt.join("feature.txt"), "work\n").unwrap();
        git(&wt, &["add", "-A"]).unwrap();
        git(&wt, &["commit", "-m", "feature work"]).unwrap();
        git(&wt, &["push", "-u", "origin", "feature"]).unwrap();

        let canon = std::fs::canonicalize(&wt).unwrap();
        (fx, canon)
    }

    fn leases() -> SharedLeases {
        Arc::new(Mutex::new(LeaseManager::in_memory(
            LeaseConfig::default(),
            system_clock(),
        )))
    }

    fn fs_ops() -> Arc<dyn FsOps> {
        MacOsPal::new().fs
    }

    fn fingerprint_of(fs: &Arc<dyn FsOps>, canon: &Path) -> PathFingerprint {
        let meta = fs.stat_path(canon).unwrap().expect("stat worktree");
        PathFingerprint::from_meta(canon.to_path_buf(), &meta, Timestamp::now_wall())
    }

    /// Hand-built plan — execute() only needs plan fields + ops; the
    /// classify/plan pipeline is tnj's tested surface.
    fn plan_for(repo: &Path, wt: &Path, fp: PathFingerprint) -> WorktreePlan {
        let now = Timestamp::now_wall();
        WorktreePlan {
            path: wt.to_path_buf(),
            repo: repo.to_path_buf(),
            head_sha: Some(git_out(wt, &["rev-parse", "HEAD"])),
            branch: Some("refs/heads/feature".into()),
            op: CleanOp::GitWorktreeRemove {
                repo: repo.to_path_buf(),
                worktree: wt.to_path_buf(),
                fingerprint: fp.clone(),
            },
            tier: Tier::Safe,
            fingerprint: fp,
            created_at: now,
            expires_at: now.add(Duration::from_secs(3600)),
            policy_version: "test".into(),
            evidence_hash: "test".into(),
        }
    }

    fn fsm() -> WorktreeFsm {
        WorktreeFsm::new(WorktreeConfig::default(), system_clock())
    }

    #[test]
    fn execute_commits_and_removes_worktree() {
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        let fs = fs_ops();
        let fp = fingerprint_of(&fs, &wt);
        let plan = plan_for(&repo, &wt, fp.clone());

        let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
        let journal = MemoryJournal::new();
        let out = fsm().execute(&plan, &mut ops, &journal).unwrap();

        match out {
            ExecuteOutcome::Committed { .. } => {}
            other => panic!("expected Committed, got {other:?}"),
        }
        // worktree dir gone AND absent from `git worktree list`
        assert!(!wt.exists(), "worktree dir must be gone");
        let listed = list_worktrees(&repo).unwrap();
        assert!(listed.iter().all(|e| canon_lenient_local(&e.path) != wt));
        // journal proves the meta-lock was acquired and COMMITTED landed
        let records = journal.records();
        assert!(records
            .iter()
            .any(|t| t.reason.contains("meta-lock acquired")));
        assert!(records
            .iter()
            .any(|t| t.to == WorktreeState::Committed));
    }

    #[test]
    fn locked_worktree_aborts_and_preserves() {
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        // USER lock — hmcm must never remove a locked worktree; git
        // refuses plain `worktree remove` (would need double --force).
        git(&repo, &["worktree", "lock", wt.to_str().unwrap()]).unwrap();

        let fs = fs_ops();
        let fp = fingerprint_of(&fs, &wt);
        let plan = plan_for(&repo, &wt, fp.clone());
        let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
        let journal = MemoryJournal::new();
        let out = fsm().execute(&plan, &mut ops, &journal).unwrap();

        match out {
            ExecuteOutcome::Aborted { .. } => {}
            other => panic!("expected Aborted, got {other:?}"),
        }
        // preserved: dir still there, still listed, still locked
        assert!(wt.exists(), "locked worktree must be preserved");
        let listed = list_worktrees(&repo).unwrap();
        assert!(listed.iter().any(|e| e.locked));

        // direct op call: git refuses, NO flag escalation, still preserved
        let res = WorktreeOps::git_worktree_remove(&mut ops, &repo, &wt);
        assert!(res.is_err(), "git must refuse locked worktree");
        assert!(wt.exists());
    }

    #[test]
    fn dirty_worktree_aborts_and_preserves() {
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        // untracked file → dirty → revalidation must fail pre-dispatch
        std::fs::write(wt.join("dirty.txt"), "x").unwrap();

        let fs = fs_ops();
        let fp = fingerprint_of(&fs, &wt); // fresh fp so the DIRTY gate is what fires
        let plan = plan_for(&repo, &wt, fp);
        let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
        let journal = MemoryJournal::new();
        let out = fsm().execute(&plan, &mut ops, &journal).unwrap();

        match out {
            ExecuteOutcome::Aborted { reason, .. } => {
                assert!(reason.contains("revalid"), "reason: {reason}");
            }
            other => panic!("expected Aborted, got {other:?}"),
        }
        assert!(wt.exists(), "dirty worktree must be preserved");
        assert!(list_worktrees(&repo)
            .unwrap()
            .iter()
            .any(|e| canon_lenient_local(&e.path) == wt));
    }

    #[test]
    fn meta_lock_blocks_concurrent_remove() {
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        let l = leases();
        let fs = fs_ops();
        let fp = fingerprint_of(&fs, &wt);
        let plan = plan_for(&repo, &wt, fp);

        // first holder acquires the meta-lock directly
        let mut holder = GitWorktreeOps::new(l.clone(), fs.clone());
        let lock = WorktreeOps::acquire_meta_lock(&mut holder, &wt).unwrap();
        assert!(l.lock().unwrap().is_locked(&wt));

        // a second ops on the SAME lease manager cannot acquire → the
        // execute() path aborts at meta-lock before touching git
        let mut ops = GitWorktreeOps::for_plan(&plan, l.clone(), fs);
        let journal = MemoryJournal::new();
        let out = fsm().execute(&plan, &mut ops, &journal).unwrap();
        match out {
            ExecuteOutcome::Aborted { reason, .. } => {
                assert!(reason.contains("meta-lock"), "reason: {reason}");
            }
            other => panic!("expected Aborted, got {other:?}"),
        }
        assert!(wt.exists());

        // release OUR lock only; is_locked clears; worktree still intact
        WorktreeOps::release_meta_lock(&mut holder, &lock).unwrap();
        assert!(!l.lock().unwrap().is_locked(&wt));
        assert!(wt.exists());
    }

    #[test]
    fn lease_acquire_denied_while_meta_lock_held() {
        let (_fx, wt) = fixture_clean_worktree();
        let l = leases();
        let mut ops = GitWorktreeOps::new(l.clone(), fs_ops());
        let lock = WorktreeOps::acquire_meta_lock(&mut ops, &wt).unwrap();
        // the meta-lock's whole point: new leases on the path are denied
        assert!(l.lock().unwrap().is_locked(&wt));
        WorktreeOps::release_meta_lock(&mut ops, &lock).unwrap();
        assert!(!l.lock().unwrap().is_locked(&wt));
    }

    #[test]
    fn prune_report_only_lists_candidates() {
        let (fx, _wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        // simulate an abandoned worktree: dir deleted out from under git
        let gone = fx.add_worktree("gone", Some("gonebr")).unwrap();
        std::fs::remove_dir_all(&gone).unwrap();

        let cands = prune_candidates(&repo).unwrap();
        assert!(
            cands.iter().any(|c| c.path.ends_with("gone")),
            "prunable candidate missing: {cands:?}"
        );
        assert!(cands.iter().all(|c| !c.reason.is_empty()));

        // report path: lines for user visibility, NOTHING pruned
        let hooks = WorktreeHooks::new(leases());
        let lines = hooks
            .git_worktree_prune_report(&repo, &[])
            .unwrap();
        assert!(lines.iter().any(|l| l.contains("gone")));

        // admin entry still present — report-only means no mutation
        let listed = list_worktrees(&repo).unwrap();
        assert!(listed.iter().any(|e| e.path.ends_with("gone")));
        assert!(repo.join(".git").join("worktrees").exists());
    }

    #[test]
    fn hooks_remove_path_and_recheck() {
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        let l = leases();
        let hooks = WorktreeHooks::new(l.clone());

        // clean worktree passes L4 recheck
        assert!(L4Hooks::worktree_recheck(&hooks, &repo, &wt).is_ok());

        // dispatch-path remove: meta-locked plain `git worktree remove`
        L4Hooks::git_worktree_remove(&hooks, &repo, &wt).unwrap();
        assert!(!wt.exists());
        assert!(!l.lock().unwrap().is_locked(&wt)); // lock released
        assert!(list_worktrees(&repo)
            .unwrap()
            .iter()
            .all(|e| canon_lenient_local(&e.path) != wt));

        // locked worktree: recheck refuses AND remove refuses+preserves
        let wt2 = fx.add_worktree("wt2", Some("lockedbr")).unwrap();
        git(&repo, &["worktree", "lock", wt2.to_str().unwrap()]).unwrap();
        let canon2 = std::fs::canonicalize(&wt2).unwrap();
        assert_eq!(
            L4Hooks::worktree_recheck(&hooks, &repo, &canon2),
            Err(SkipReason::WorktreeLocked)
        );
        assert!(L4Hooks::git_worktree_remove(&hooks, &repo, &canon2).is_err());
        assert!(canon2.exists(), "locked worktree preserved");
        assert!(!l.lock().unwrap().is_locked(&canon2));
    }

    #[test]
    fn dirty_worktree_recheck_refuses() {
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        std::fs::write(wt.join("dirty.txt"), "x").unwrap();
        let hooks = WorktreeHooks::new(leases());
        let res = L4Hooks::worktree_recheck(&hooks, &repo, &wt);
        assert_eq!(res, Err(SkipReason::ProtectedClass));
    }

    #[test]
    fn classify_plan_execute_roundtrip() {
        // end-to-end sanity: collector → fsm.classify → fsm.plan →
        // fsm.execute with the REAL ops impl. Uses the abandoned signal
        // (unpushed_count == 0) → Reclaimable/Uncertain → needs review
        // Proceed; we pass ReviewDecision::Proceed directly.
        let (fx, wt) = fixture_clean_worktree();
        let repo = std::fs::canonicalize(&fx.repo).unwrap();
        let fs = fs_ops();
        let fp = fingerprint_of(&fs, &wt);

        let collector = WorktreeCollector::default();
        let mut ev = collector.collect_worktree(&repo, &wt).unwrap();
        // collector leaves newest_mtime None (walker-owned); age it so
        // the idle gate passes — 20 days old.
        ev.newest_mtime = Some(Timestamp::from_millis(
            Timestamp::now_wall().as_millis() - 20 * 86_400_000,
        ));
        ev.state = WorktreeState::EvidenceGathering;

        struct NoLeases;
        impl LeaseView for NoLeases {
            fn leases_for_worktree(
                &self,
                _p: &Path,
            ) -> Option<Vec<LeaseSnapshot>> {
                Some(vec![])
            }
        }
        // coverage clean_for_safe — same shape as the fsm test helper
        let cov = Coverage {
            fd_sweep_completed: true,
            region_sweep_completed: true,
            pids_denied: 0,
            tcc: TccCoverage {
                fda: Some(true),
                folders_denied: vec![],
            },
            ..Default::default()
        };

        let f = fsm();
        let journal = MemoryJournal::new();
        let cls = f.classify(&mut ev, &NoLeases, Some(&cov), &journal);
        assert_eq!(cls.state, WorktreeState::Reclaimable, "notes: {:?}", cls.notes);

        let plan = f
            .plan(&ev, &cls, fp.clone(), "test-policy", ReviewDecision::Proceed, &journal)
            .unwrap()
            .expect("plan");

        let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
        let out = f.execute(&plan, &mut ops, &journal).unwrap();
        assert!(matches!(out, ExecuteOutcome::Committed { .. }), "got {out:?}");
        assert!(!wt.exists());
    }
}
