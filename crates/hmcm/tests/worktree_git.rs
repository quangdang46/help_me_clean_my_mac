//! worktree-git — REAL-git worktree fixture suite (bead help_me_clean_my_mac-j8e,
//! spec §17/§32/§49 catalog `fixtures/git/`).
//!
//! Every fixture is built with REAL `git init/commit/worktree add` inside
//! disposable tempdirs via `hmcm_testkit::GitFixture` — NEVER a real user
//! repo. Each test logs (a) the exact git command sequence that constructed
//! the fixture and (b) the evidence the §43 collector gathered, so a
//! classification mismatch traces to fixture-vs-collector, not guesswork.
//!
//! v2.2 EXPLICIT EXCLUSION: there is NO quarantine roundtrip test here —
//! the git-aware two-sided quarantine protocol is deferred (§10.2, E7.4)
//! and does not exist in v1. `verdict.quarantine_eligible` is asserted
//! `false` everywhere instead.
//!
//! Fixture → expectation matrix (S49 `fixtures/git/`):
//!   clean_repo            → Reclaimable (abandoned: unpushed==0) → plan+execute → Committed
//!   dirty_untracked       → Protected / ProtectedClass
//!   dirty_ignored_env     → Protected / IgnoredNonRegenerable (.env trap, edge #37)
//!   unpushed              → Protected / UnpushedCommits
//!   squash_merged         → Reclaimable+Safe (cherry patch-id kills rev-list false positive, edge #38)
//!   detached              → Reclaimable (detached HEAD is not a veto)
//!   locked_worktree       → Protected / WorktreeLocked; execute ABORTS, entry stays non-prunable
//!   submodule_wt          → Protected / WorktreeSubmodules — excluded from ALL auto-ops
//!   in_progress_merge     → Protected / WorktreeInProgressOp (+ProtectedClass for staged merge)
//!   bare                  → Protected / ProtectedClass — never a delete candidate
//!   nested (.git FILE)    → stowaway Clean (edge #43: gitfile allowed)
//!   nested (.git DIR)     → stowaway Found / SacredStowaway (edge #43: gitdir vetoed)
//!   worktree_on_other_vol → UNCERTAIN → preserve+report; quarantine_eligible==false always
//!   stale_prunable        → Unknown (evidence conflict); prune REPORT_ONLY, never auto-pruned
//!
//! After EVERY remove/abort path exercised, `git worktree list` must show
//! the entry NON-PRUNABLE — a failed `git worktree remove` must never
//! leave the repo prunable-but-not-gone (the GitWorktreeRemove abort-path
//! guard).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hmcm::agent::{LeaseConfig, LeaseManager};
use hmcm::worktree_ops::{GitWorktreeOps, WorktreeHooks};
use hmcm_core::clock::{system_clock, Timestamp};
use hmcm_core::coverage::{Coverage, TccCoverage};
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::FsOps;
use hmcm_core::verdict::Tier;
use hmcm_core::worktree::{WorktreeEvidence, WorktreeState};
use hmcm_core::CleanOp;
use hmcm_exec::revalidate::L4Hooks;
use hmcm_macos::pal::MacOsPal;
use hmcm_scan::stowaway::{stowaway_scan, StowawayConfig};
use hmcm_scan::veto::StowawayScan;
use hmcm_scan::worktree::{list_worktrees, prune_candidates, WorktreeCollector};
use hmcm_scan::worktree_fsm::{
    Classification, ExecuteOutcome, LeaseSnapshot, LeaseView, MemoryJournal, ReviewDecision,
    WorktreeConfig, WorktreeFsm,
};
use hmcm_testkit::GitFixture;

const DAY_MS: i64 = 86_400_000;

// ---------------------------------------------------------------------------
// small local helpers (fixture-side git + canon + logging)
// ---------------------------------------------------------------------------

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn dev_of(p: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| m.dev())
}

/// Log one fixture-construction step (the "exact git command sequence").
fn log_cmd(cmds: &mut Vec<String>, s: impl Into<String>) {
    cmds.push(s.into());
}

fn dump_cmds(tag: &str, cmds: &[String]) {
    eprintln!("[{tag}] fixture git command sequence:");
    for c in cmds {
        eprintln!("    $ {c}");
    }
}

/// Log the exact evidence the §43 collector produced.
fn dump_evidence(tag: &str, ev: &WorktreeEvidence) {
    eprintln!(
        "[{tag}] evidence: path={} repo={} head={:?} branch={:?} detached={} bare={} locked={:?} lock_reason={:?} prunable={:?}\n    \
         git: dirty={:?} unpushed={:?} merged={:?} upstream={:?} submodules={} in_progress={:?} ignored_non_regen={:?} locked_flag={} is_bare={}\n    \
         vetoes={:?}",
        ev.path.display(),
        ev.repo.display(),
        ev.head_sha,
        ev.branch,
        ev.detached,
        ev.bare,
        ev.locked,
        ev.lock_reason,
        ev.prunable_reason,
        ev.git.dirty,
        ev.git.unpushed_count,
        ev.git.merged_into_main,
        ev.git.upstream,
        ev.git.has_submodules,
        ev.git.in_progress_op,
        ev.git.ignored_non_regenerable,
        ev.git.locked,
        ev.git.is_bare,
        ev.vetoes.iter().map(|v| v.as_str()).collect::<Vec<_>>(),
    );
}

fn dump_classification(tag: &str, cls: &Classification) {
    eprintln!(
        "[{tag}] classification: state={} tier={} vetoes={:?} requires_review={:?} quarantine_eligible={} basis={}",
        cls.state.as_str(),
        cls.tier.as_str(),
        cls.vetoes.iter().map(|v| v.as_str()).collect::<Vec<_>>(),
        cls.requires_review,
        cls.verdict.quarantine_eligible,
        cls.verdict.basis,
    );
}

// ---------------------------------------------------------------------------
// classify/plan/execute plumbing
// ---------------------------------------------------------------------------

struct NoLeases;
impl LeaseView for NoLeases {
    fn leases_for_worktree(&self, _p: &Path) -> Option<Vec<LeaseSnapshot>> {
        Some(vec![])
    }
}

fn clean_coverage() -> Coverage {
    Coverage {
        fd_sweep_completed: true,
        region_sweep_completed: true,
        pids_denied: 0,
        tcc: TccCoverage {
            fda: Some(true),
            folders_denied: vec![],
        },
        ..Default::default()
    }
}

fn fsm() -> WorktreeFsm {
    WorktreeFsm::new(WorktreeConfig::default(), system_clock())
}

/// Collect §43 evidence for `wt` of `repo`, age `newest_mtime` past the
/// idle threshold (walker-owned field — the collector leaves it `None`),
/// then run the FSM classify. Returns (evidence, classification).
fn classify_wt(
    tag: &str,
    repo: &Path,
    wt: &Path,
    age_idle: bool,
) -> (WorktreeEvidence, Classification) {
    let mut ev = WorktreeCollector::default()
        .collect_worktree(repo, wt)
        .unwrap_or_else(|e| panic!("[{tag}] collect_worktree failed: {e}"));
    if age_idle {
        // newest_mtime is walker-owned (§10.3 documented gap); age it so
        // the idle gate is the ONLY thing under test.
        ev.newest_mtime = Some(Timestamp::from_millis(
            Timestamp::now_wall().as_millis() - 20 * DAY_MS,
        ));
    }
    dump_evidence(tag, &ev);
    let f = fsm();
    let journal = MemoryJournal::new();
    let cls = f.classify(&mut ev, &NoLeases, Some(&clean_coverage()), &journal);
    dump_classification(tag, &cls);
    (ev, cls)
}

fn fs_ops() -> Arc<dyn FsOps> {
    MacOsPal::new().fs
}

fn leases() -> Arc<Mutex<LeaseManager>> {
    Arc::new(Mutex::new(LeaseManager::in_memory(
        LeaseConfig::default(),
        system_clock(),
    )))
}

fn fingerprint_of(fs: &Arc<dyn FsOps>, canon_path: &Path) -> PathFingerprint {
    let meta = fs.stat_path(canon_path).unwrap().expect("stat worktree");
    PathFingerprint::from_meta(canon_path.to_path_buf(), &meta, Timestamp::now_wall())
}

/// `plan()` returns early for non-Reclaimable classifications before the
/// fingerprint is ever inspected — a dummy satisfies the signature.
fn dummy_fp() -> PathFingerprint {
    PathFingerprint {
        canonical_path: PathBuf::new(),
        identity: None,
        size_bytes: 0,
        mtime_ns: 0,
        ctime_ns: 0,
        link_id: None,
        computed_at: Timestamp::from_millis(0),
    }
}

/// Assert `plan()` yields NOTHING for a non-Reclaimable classification.
fn assert_no_plan(tag: &str, ev: &WorktreeEvidence, cls: &Classification) {
    let f = fsm();
    let journal = MemoryJournal::new();
    let fp = dummy_fp();
    let plan = f
        .plan(
            ev,
            cls,
            fp,
            "test-policy",
            ReviewDecision::Proceed,
            &journal,
        )
        .unwrap();
    assert!(
        plan.is_none(),
        "[{tag}] non-reclaimable must not plan: {plan:?}"
    );
}

/// The abort-path guard: after ANY remove/abort, the porcelain entry must
/// still be listed and must NOT carry a `prunable` reason.
fn assert_listed_non_prunable(tag: &str, repo: &Path, wt: &Path) {
    let listed = list_worktrees(repo).unwrap();
    let want = canon(wt);
    let entry = listed
        .iter()
        .find(|e| canon(&e.path) == want)
        .unwrap_or_else(|| panic!("[{tag}] worktree missing from `git worktree list`: {wt:?}"));
    assert!(
        entry.prunable_reason.is_none(),
        "[{tag}] FAILED remove/abort left repo prunable-but-not-gone: {:?}",
        entry.prunable_reason
    );
}

fn assert_absent_from_list(tag: &str, repo: &Path, wt: &Path) {
    let listed = list_worktrees(repo).unwrap();
    let want = canon(wt);
    assert!(
        listed.iter().all(|e| canon(&e.path) != want),
        "[{tag}] worktree still listed after verified remove"
    );
}

fn assert_veto(cls: &Classification, reason: SkipReason) {
    assert!(
        cls.vetoes.contains(&reason),
        "expected veto {:?}, got {:?}",
        reason,
        cls.vetoes
    );
}

// ---------------------------------------------------------------------------
// fixture builders — each returns (fixture, canonical worktree path, cmd log)
// ---------------------------------------------------------------------------

/// Repo with `main` committed+pushed to a bare `origin` remote, so
/// `rev-list HEAD --not --remotes` == 0 for pushed branches (the "abandoned"
/// signal needs remotes to exist).
fn repo_with_remote() -> (GitFixture, Vec<String>) {
    let mut cmds = Vec::new();
    let fx = GitFixture::new().expect("git init -b main + init commit");
    log_cmd(&mut cmds, "git init -b main (hmcm-testkit GitFixture::new)");
    log_cmd(&mut cmds, "git config user.email/user.name (fixture-local)");
    log_cmd(&mut cmds, "write README.md; git add -A; git commit -m init");
    let remote = fx.init_bare("remote.git").expect("init bare remote");
    log_cmd(&mut cmds, format!("git init --bare {}", remote.display()));
    fx.add_remote("origin", &remote).expect("remote add");
    log_cmd(
        &mut cmds,
        format!("git remote add origin {}", remote.display()),
    );
    fx.push_upstream(&fx.repo, "main").expect("push main");
    log_cmd(&mut cmds, "git -C repo push -u origin main");
    (fx, cmds)
}

/// `repo_with_remote` + `.gitignore` committed on main (inherited by every
/// worktree) — for the dirty_ignored_env fixture.
fn repo_with_remote_and_gitignore() -> (GitFixture, Vec<String>) {
    let (fx, mut cmds) = repo_with_remote();
    fx.commit_file(
        ".gitignore",
        ".env\nsecrets/\ntarget/\n",
        "ignore env/secrets/target",
    )
    .expect("commit .gitignore");
    log_cmd(&mut cmds, "write .gitignore; git add -A; git commit (main)");
    fx.push_upstream(&fx.repo, "main").expect("push main");
    log_cmd(&mut cmds, "git -C repo push -u origin main");
    (fx, cmds)
}

/// Add a linked worktree `name` on new branch `branch`, commit `file`,
/// push it upstream. Returns canonical worktree path + extra cmd log.
fn pushed_worktree(
    fx: &GitFixture,
    name: &str,
    branch: &str,
    file: &str,
) -> (PathBuf, Vec<String>) {
    let mut cmds = Vec::new();
    let wt = fx.add_worktree(name, Some(branch)).expect("worktree add");
    log_cmd(
        &mut cmds,
        format!("git -C repo worktree add {name} -b {branch}"),
    );
    fx.commit_file_in(&wt, file, "work\n", "feature work")
        .expect("commit in worktree");
    log_cmd(
        &mut cmds,
        format!("git -C {name} add -A; git commit -m 'feature work'"),
    );
    fx.push_upstream(&wt, branch).expect("push branch");
    log_cmd(&mut cmds, format!("git -C {name} push -u origin {branch}"));
    (canon(&wt), cmds)
}

// ---------------------------------------------------------------------------
// S49 fixture: clean_repo — clean pushed worktree → Reclaimable → Committed
// ---------------------------------------------------------------------------

#[test]
fn clean_repo_reclaimable_and_executes() {
    let tag = "clean_repo";
    let (fx, mut cmds) = repo_with_remote();
    let (wt, c) = pushed_worktree(&fx, "wt-clean", "feat-clean", "feature.txt");
    cmds.extend(c);
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);

    // collector-level sanity: clean + fully pushed
    let ev0 = WorktreeCollector::default()
        .collect_worktree(&repo, &wt)
        .unwrap();
    dump_evidence(tag, &ev0);
    assert_eq!(ev0.git.dirty, Some(false), "[{tag}] dirty evidence");
    assert_eq!(ev0.git.unpushed_count, Some(0), "[{tag}] unpushed evidence");
    assert!(
        ev0.vetoes.is_empty(),
        "[{tag}] collector vetoes: {:?}",
        ev0.vetoes
    );

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert_eq!(
        cls.state,
        WorktreeState::Reclaimable,
        "[{tag}] notes: {:?}",
        cls.notes
    );
    // abandoned-via-remotes (not merged-into-main) → UNCERTAIN tier needing review
    assert_eq!(cls.tier, Tier::Uncertain, "[{tag}] tier");
    assert!(
        !cls.verdict.quarantine_eligible,
        "[{tag}] worktrees never quarantine (v1)"
    );

    // plan → execute with the REAL GitWorktreeOps → Committed
    let fs = fs_ops();
    let fp = fingerprint_of(&fs, &wt);
    let journal = MemoryJournal::new();
    let f = fsm();
    let plan = f
        .plan(
            &ev,
            &cls,
            fp,
            "test-policy",
            ReviewDecision::Proceed,
            &journal,
        )
        .unwrap()
        .expect("reclaimable+review-proceed must plan");
    assert!(
        matches!(plan.op, CleanOp::GitWorktreeRemove { .. }),
        "[{tag}] only GitWorktreeRemove may ever be planned"
    );
    let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
    let out = f.execute(&plan, &mut ops, &journal).unwrap();
    assert!(
        matches!(out, ExecuteOutcome::Committed { .. }),
        "[{tag}] got {out:?}"
    );
    assert!(!wt.exists(), "[{tag}] worktree dir must be gone");
    assert_absent_from_list(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: dirty_untracked → Protected / ProtectedClass
// ---------------------------------------------------------------------------

#[test]
fn dirty_untracked_protected() {
    let tag = "dirty_untracked";
    let (fx, mut cmds) = repo_with_remote();
    let wt = fx
        .add_worktree("wt-dirty", Some("feat-dirty"))
        .expect("worktree add");
    log_cmd(&mut cmds, "git -C repo worktree add wt-dirty -b feat-dirty");
    std::fs::write(wt.join("dirty.txt"), "uncommitted\n").unwrap();
    log_cmd(
        &mut cmds,
        "write wt-dirty/dirty.txt (untracked, uncommitted)",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert_eq!(ev.git.dirty, Some(true), "[{tag}] dirty evidence");
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::ProtectedClass);
    assert!(!cls.verdict.quarantine_eligible);
    assert_no_plan(tag, &ev, &cls);
    assert!(wt.exists(), "[{tag}] dirty worktree must be preserved");
    assert_listed_non_prunable(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: dirty_ignored_env — .env inside ignored dirs (edge case #37)
// ---------------------------------------------------------------------------

#[test]
fn dirty_ignored_env_protected() {
    let tag = "dirty_ignored_env";
    let (fx, mut cmds) = repo_with_remote_and_gitignore();
    let wt = fx
        .add_worktree("wt-env", Some("feat-env"))
        .expect("worktree add");
    log_cmd(&mut cmds, "git -C repo worktree add wt-env -b feat-env");
    // ignored-but-NOT-regenerable content: .env file + secrets/ dir;
    // target/ IS regenerable and must NOT appear in the veto list.
    std::fs::write(wt.join(".env"), "SECRET=1\n").unwrap();
    std::fs::create_dir_all(wt.join("secrets")).unwrap();
    std::fs::write(wt.join("secrets/key.txt"), "k\n").unwrap();
    std::fs::create_dir_all(wt.join("target")).unwrap();
    std::fs::write(wt.join("target/out.bin"), "o\n").unwrap();
    log_cmd(
        &mut cmds,
        "write wt-env/.env, wt-env/secrets/key.txt, wt-env/target/out.bin (all gitignored)",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    // edge #37: ignored entries are NOT dirt — dirty must be Some(false)…
    assert_eq!(
        ev.git.dirty,
        Some(false),
        "[{tag}] ignored entries must not count as dirty"
    );
    // …but "ignored" ≠ "safe": non-regenerable ignored entries veto.
    assert!(
        ev.git.ignored_non_regenerable.iter().any(|p| p == ".env"),
        "[{tag}] .env must be flagged non-regenerable: {:?}",
        ev.git.ignored_non_regenerable
    );
    assert!(
        ev.git
            .ignored_non_regenerable
            .iter()
            .any(|p| p == "secrets/"),
        "[{tag}] secrets/ must be flagged: {:?}",
        ev.git.ignored_non_regenerable
    );
    assert!(
        !ev.git
            .ignored_non_regenerable
            .iter()
            .any(|p| p.starts_with("target")),
        "[{tag}] regenerable target/ must NOT be flagged: {:?}",
        ev.git.ignored_non_regenerable
    );
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::IgnoredNonRegenerable);
    assert!(!cls.verdict.quarantine_eligible);
    assert_no_plan(tag, &ev, &cls);
    assert!(wt.exists());
    assert_listed_non_prunable(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: unpushed — local commits on no remote → UnpushedCommits
// ---------------------------------------------------------------------------

#[test]
fn unpushed_protected() {
    let tag = "unpushed";
    let (fx, mut cmds) = repo_with_remote();
    let wt = fx
        .add_worktree("wt-unpushed", Some("feat-unpushed"))
        .expect("worktree add");
    log_cmd(
        &mut cmds,
        "git -C repo worktree add wt-unpushed -b feat-unpushed",
    );
    fx.commit_file_in(&wt, "local.txt", "local only\n", "unpushed commit")
        .expect("commit");
    log_cmd(
        &mut cmds,
        "git -C wt-unpushed add -A; git commit (NOT pushed)",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert_eq!(ev.git.unpushed_count, Some(1), "[{tag}] unpushed evidence");
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::UnpushedCommits);
    assert_no_plan(tag, &ev, &cls);
    assert!(wt.exists());
    assert_listed_non_prunable(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: squash_merged — the rev-list false-positive trap (edge #38)
// ---------------------------------------------------------------------------

#[test]
fn squash_merged_reclaimable_safe() {
    let tag = "squash_merged";
    let (fx, mut cmds) = repo_with_remote();
    let wt = fx
        .add_worktree("wt-squash", Some("squashbr"))
        .expect("worktree add");
    log_cmd(&mut cmds, "git -C repo worktree add wt-squash -b squashbr");
    fx.commit_file_in(&wt, "squash.txt", "squashed work\n", "squash work")
        .expect("commit");
    log_cmd(
        &mut cmds,
        "git -C wt-squash add -A; git commit -m 'squash work'",
    );
    // push so origin/squashbr exists, then squash-merge into main on the
    // repo side — the classic edge-#38 shape (branch deleted upstream is
    // equivalent for our purposes; we then re-point @{u} at origin/main so
    // `git cherry` can prove patch-equivalence).
    fx.push_upstream(&wt, "squashbr").expect("push branch");
    log_cmd(&mut cmds, "git -C wt-squash push -u origin squashbr");
    // edge #38 shape: squash-merge THEN delete the branch upstream —
    // after prune, the feature SHA is unreachable from every remote.
    fx.git_in(&fx.repo, &["merge", "--squash", "squashbr"])
        .expect("merge --squash");
    log_cmd(&mut cmds, "git -C repo merge --squash squashbr");
    fx.git_in(&fx.repo, &["commit", "-m", "squash merge squashbr"])
        .expect("squash commit");
    log_cmd(&mut cmds, "git -C repo commit -m 'squash merge squashbr'");
    fx.push_upstream(&fx.repo, "main").expect("push main");
    log_cmd(&mut cmds, "git -C repo push -u origin main");
    fx.git_in(&fx.repo, &["push", "origin", "--delete", "squashbr"])
        .expect("delete remote branch");
    log_cmd(&mut cmds, "git -C repo push origin --delete squashbr");
    fx.git_in(&fx.repo, &["fetch", "--prune", "origin"])
        .expect("prune remote-tracking");
    log_cmd(
        &mut cmds,
        "git -C repo fetch --prune origin  (origin/squashbr gone)",
    );
    // upstream = origin/main → `cherry` compares patch-ids against the
    // squashed commit (marked `-`), NOT raw SHAs.
    fx.git_in(&wt, &["config", "branch.squashbr.remote", "origin"])
        .expect("set upstream remote");
    fx.git_in(&wt, &["config", "branch.squashbr.merge", "refs/heads/main"])
        .expect("set upstream merge");
    log_cmd(
        &mut cmds,
        "git -C wt-squash config branch.squashbr.{remote=origin,merge=refs/heads/main}",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    // The trap, made visible: raw rev-list counts the feature commit as
    // "unpushed" (its SHA is not on any remote — the squash created a NEW
    // sha on main). `cherry` must override this to 0.
    let raw = fx
        .git_out(&wt, &["rev-list", "--count", "HEAD", "--not", "--remotes"])
        .expect("rev-list");
    eprintln!("[{tag}] raw `rev-list --count HEAD --not --remotes` = {raw} (pre-cherry)");
    assert_eq!(
        raw, "1",
        "[{tag}] fixture must reproduce the rev-list false positive"
    );

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert_eq!(
        ev.git.unpushed_count,
        Some(0),
        "[{tag}] cherry patch-id must override rev-list false positive"
    );
    assert_eq!(
        ev.git.merged_into_main,
        Some(true),
        "[{tag}] squash-merge must be detected merged (tree-equality/cherry)"
    );
    assert_eq!(
        cls.state,
        WorktreeState::Reclaimable,
        "[{tag}] notes: {:?}",
        cls.notes
    );
    assert_eq!(
        cls.tier,
        Tier::Safe,
        "[{tag}] merged-into-main is the strong signal"
    );
    assert!(cls.vetoes.is_empty(), "[{tag}] vetoes: {:?}", cls.vetoes);
    assert!(!cls.verdict.quarantine_eligible);

    // full path: plan (Safe → no review needed) → execute → Committed
    let fs = fs_ops();
    let fp = fingerprint_of(&fs, &wt);
    let journal = MemoryJournal::new();
    let f = fsm();
    let plan = f
        .plan(
            &ev,
            &cls,
            fp,
            "test-policy",
            ReviewDecision::Proceed,
            &journal,
        )
        .unwrap()
        .expect("reclaimable must plan");
    assert!(matches!(plan.op, CleanOp::GitWorktreeRemove { .. }));
    let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
    let out = f.execute(&plan, &mut ops, &journal).unwrap();
    assert!(
        matches!(out, ExecuteOutcome::Committed { .. }),
        "[{tag}] got {out:?}"
    );
    assert!(!wt.exists());
    assert_absent_from_list(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: detached — detached HEAD is evidence, not a veto
// ---------------------------------------------------------------------------

#[test]
fn detached_reclaimable() {
    let tag = "detached";
    let (fx, mut cmds) = repo_with_remote();
    let wt = fx.root.join("wt-detached");
    let wt_s = wt.to_string_lossy().into_owned();
    fx.git_in(
        &fx.repo,
        &["worktree", "add", "--detach", wt_s.as_str(), "HEAD"],
    )
    .expect("worktree add --detach");
    log_cmd(
        &mut cmds,
        "git -C repo worktree add --detach wt-detached HEAD",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert!(ev.detached, "[{tag}] evidence.detached");
    assert_eq!(ev.branch, None, "[{tag}] detached has no branch");
    assert_eq!(
        cls.state,
        WorktreeState::Reclaimable,
        "[{tag}] notes: {:?}",
        cls.notes
    );
    // HEAD == main → merged-into-main → Safe tier
    assert_eq!(cls.tier, Tier::Safe, "[{tag}]");
    assert!(cls.vetoes.is_empty(), "[{tag}] vetoes: {:?}", cls.vetoes);
    // plan is allowed (detached worktrees are removable by git natively);
    // we assert planability, not execution — remove coverage lives elsewhere.
    let f = fsm();
    let journal = MemoryJournal::new();
    let fp = dummy_fp();
    let plan = f
        .plan(
            &ev,
            &cls,
            fp,
            "test-policy",
            ReviewDecision::Proceed,
            &journal,
        )
        .unwrap();
    assert!(plan.is_some(), "[{tag}] detached reclaimable must plan");
    assert!(wt.exists());
    assert_listed_non_prunable(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: locked_worktree → Protected + execute ABORTS, non-prunable
// ---------------------------------------------------------------------------

#[test]
fn locked_worktree_protected_and_abort_preserves() {
    let tag = "locked_worktree";
    let (fx, mut cmds) = repo_with_remote();
    let (wt, c) = pushed_worktree(&fx, "wt-locked", "feat-locked", "feature.txt");
    cmds.extend(c);
    fx.worktree_lock(&wt, Some("user hold — do not touch"))
        .expect("worktree lock");
    log_cmd(
        &mut cmds,
        "git -C repo worktree lock --reason 'user hold' wt-locked",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert!(ev.locked, "[{tag}] evidence.locked");
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::WorktreeLocked);
    assert_no_plan(tag, &ev, &cls);

    // --- abort path 1: force a plan (bypass classify) → execute → the
    // L4 revalidation sees fresh WorktreeLocked veto → ABORTED. ---
    let fs = fs_ops();
    let fp = fingerprint_of(&fs, &wt);
    let head = fx
        .git_out(&wt, &["rev-parse", "HEAD"])
        .expect("rev-parse HEAD");
    let now = Timestamp::now_wall();
    let plan = hmcm_scan::worktree_fsm::WorktreePlan {
        path: wt.clone(),
        repo: repo.clone(),
        head_sha: Some(head),
        branch: Some("refs/heads/feat-locked".into()),
        op: CleanOp::GitWorktreeRemove {
            repo: repo.clone(),
            worktree: wt.clone(),
            fingerprint: fp.clone(),
        },
        tier: Tier::Safe,
        fingerprint: fp,
        created_at: now,
        expires_at: now.add(Duration::from_secs(3600)),
        policy_version: "test".into(),
        evidence_hash: "test".into(),
    };
    let journal = MemoryJournal::new();
    let f = fsm();
    let mut ops = GitWorktreeOps::for_plan(&plan, leases(), fs);
    let out = f.execute(&plan, &mut ops, &journal).unwrap();
    match out {
        ExecuteOutcome::Aborted { reason, .. } => {
            eprintln!("[{tag}] execute aborted as required: {reason}");
        }
        other => panic!("[{tag}] expected Aborted, got {other:?}"),
    }
    assert!(wt.exists(), "[{tag}] locked worktree must be preserved");
    assert_listed_non_prunable(tag, &repo, &wt);

    // --- abort path 2: git's own refusal. Plain `worktree remove` (never
    // --force) must fail AND must not leave the entry prunable. ---
    let res = hmcm_scan::worktree::worktree_remove(&repo, &wt);
    assert!(
        res.is_err(),
        "[{tag}] git must refuse locked worktree remove"
    );
    eprintln!("[{tag}] git worktree remove refused: {}", res.unwrap_err());
    assert!(wt.exists(), "[{tag}] still preserved after refused remove");
    let listed = list_worktrees(&repo).unwrap();
    let entry = listed
        .iter()
        .find(|e| canon(&e.path) == wt)
        .expect("entry must remain listed");
    assert!(
        entry.locked,
        "[{tag}] user lock must survive — hmcm never unlocks"
    );
    assert!(
        entry.prunable_reason.is_none(),
        "[{tag}] non-prunable after refusal"
    );

    // dispatch-path recheck refuses locked worktrees too
    let hooks = WorktreeHooks::new(leases());
    assert_eq!(
        L4Hooks::worktree_recheck(&hooks, &repo, &wt),
        Err(SkipReason::WorktreeLocked),
        "[{tag}] dispatch-path recheck must refuse locked"
    );
}

// ---------------------------------------------------------------------------
// S49 fixture: submodule_wt — populated submodule → excluded from ALL auto-ops
// ---------------------------------------------------------------------------

#[test]
fn submodule_wt_excluded_from_all_auto_ops() {
    let tag = "submodule_wt";
    let (fx, mut cmds) = repo_with_remote();
    // independent repo to act as the submodule source
    let sub = GitFixture::new().expect("submodule source repo");
    log_cmd(&mut cmds, "git init -b main (submodule source repo)");
    let wt = fx
        .add_worktree("wt-sub", Some("feat-sub"))
        .expect("worktree add");
    log_cmd(&mut cmds, "git -C repo worktree add wt-sub -b feat-sub");
    let src = sub.repo.to_string_lossy().into_owned();
    fx.git_in(
        &wt,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            src.as_str(),
            "vendor/lib",
        ],
    )
    .expect("submodule add");
    log_cmd(
        &mut cmds,
        "git -C wt-sub -c protocol.file.allow=always submodule add <src> vendor/lib",
    );
    fx.git_in(&wt, &["add", "-A"]).expect("stage submodule");
    fx.git_in(&wt, &["commit", "-m", "add submodule"])
        .expect("commit");
    log_cmd(
        &mut cmds,
        "git -C wt-sub add -A; git commit -m 'add submodule'",
    );
    fx.push_upstream(&wt, "feat-sub").expect("push branch");
    log_cmd(&mut cmds, "git -C wt-sub push -u origin feat-sub");
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert!(ev.git.has_submodules, "[{tag}] has_submodules evidence");
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::WorktreeSubmodules);
    // EXCLUDED from ALL auto-ops: no plan, no quarantine eligibility, and
    // the exec-dispatch L4 recheck refuses before any git invocation.
    assert_no_plan(tag, &ev, &cls);
    assert!(
        !cls.verdict.quarantine_eligible,
        "[{tag}] submodule worktrees never quarantine"
    );
    let hooks = WorktreeHooks::new(leases());
    assert_eq!(
        L4Hooks::worktree_recheck(&hooks, &repo, &wt),
        Err(SkipReason::WorktreeSubmodules),
        "[{tag}] dispatch-path recheck must refuse submodules"
    );
    assert!(wt.exists());
    assert_listed_non_prunable(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: in_progress_merge → WorktreeInProgressOp veto
// ---------------------------------------------------------------------------

#[test]
fn in_progress_merge_protected() {
    let tag = "in_progress_merge";
    let (fx, mut cmds) = repo_with_remote();
    let wt = fx
        .add_worktree("wt-merge", Some("feat-merge"))
        .expect("worktree add");
    log_cmd(&mut cmds, "git -C repo worktree add wt-merge -b feat-merge");
    fx.commit_file_in(&wt, "feature.txt", "feature\n", "feature commit")
        .expect("commit");
    log_cmd(
        &mut cmds,
        "git -C wt-merge add -A; git commit -m 'feature commit'",
    );
    fx.push_upstream(&wt, "feat-merge").expect("push");
    log_cmd(&mut cmds, "git -C wt-merge push -u origin feat-merge");
    // diverge main, then start a merge inside the worktree and leave it
    // UNCOMMITTED → MERGE_HEAD in the worktree's admin dir.
    fx.commit_file("main.txt", "main side\n", "main commit")
        .expect("main commit");
    log_cmd(
        &mut cmds,
        "write repo/main.txt; git add -A; git commit (main)",
    );
    fx.git_in(&wt, &["merge", "--no-ff", "--no-commit", "main"])
        .expect("merge --no-commit");
    log_cmd(
        &mut cmds,
        "git -C wt-merge merge --no-ff --no-commit main  (MERGE_HEAD left)",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = canon(&wt);

    let (ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert_eq!(
        ev.git.in_progress_op.as_deref(),
        Some("merge"),
        "[{tag}] in_progress_op evidence"
    );
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::WorktreeInProgressOp);
    assert_no_plan(tag, &ev, &cls);
    assert!(wt.exists());
    assert_listed_non_prunable(tag, &repo, &wt);
}

// ---------------------------------------------------------------------------
// S49 fixture: bare — never a delete candidate
// ---------------------------------------------------------------------------

#[test]
fn bare_never_a_delete_candidate() {
    let tag = "bare";
    let mut cmds = vec!["git init --bare bare.git (GitFixture::bare)".to_string()];
    let fx = GitFixture::bare().expect("bare fixture");
    dump_cmds(tag, &cmds);
    cmds.clear();
    let repo = canon(&fx.repo);

    let all = WorktreeCollector::default()
        .collect(&repo)
        .expect("collect");
    assert_eq!(all.len(), 1, "[{tag}] bare repo lists exactly itself");
    let ev0 = &all[0];
    dump_evidence(tag, ev0);
    assert!(ev0.bare, "[{tag}] bare evidence");
    assert!(ev0.git.is_bare, "[{tag}] git.is_bare");

    let mut ev = ev0.clone();
    ev.newest_mtime = Some(Timestamp::from_millis(
        Timestamp::now_wall().as_millis() - 20 * DAY_MS,
    ));
    let f = fsm();
    let journal = MemoryJournal::new();
    let cls = f.classify(&mut ev, &NoLeases, Some(&clean_coverage()), &journal);
    dump_classification(tag, &cls);
    assert_eq!(cls.state, WorktreeState::Protected, "[{tag}]");
    assert_eq!(cls.tier, Tier::Protected, "[{tag}]");
    assert_veto(&cls, SkipReason::ProtectedClass);
    // NEVER a delete candidate: no plan, no quarantine, nothing to remove.
    assert_no_plan(tag, &ev, &cls);
    assert!(!cls.verdict.quarantine_eligible);
}

// ---------------------------------------------------------------------------
// S49 fixture: nested — .git FILE allowed / .git DIR vetoed (edge case #43)
// ---------------------------------------------------------------------------

#[test]
fn nested_gitfile_allowed() {
    let tag = "nested_gitfile";
    let (fx, mut cmds) = repo_with_remote();
    let (wt, c) = pushed_worktree(&fx, "wt-outer", "feat-outer", "outer.txt");
    cmds.extend(c);
    // nested worktree of the SAME repo inside the outer worktree →
    // inner/.git is a FILE (gitfile pointer), explicitly allowed by #43.
    let inner = wt.join("inner-wt");
    let inner_s = inner.to_string_lossy().into_owned();
    fx.git_in(
        &wt,
        &["worktree", "add", "--detach", inner_s.as_str(), "HEAD"],
    )
    .expect("nested worktree add");
    log_cmd(
        &mut cmds,
        "git -C wt-outer worktree add --detach inner-wt HEAD  (inner/.git = FILE)",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);

    assert!(
        inner.join(".git").is_file(),
        "[{tag}] inner/.git must be a gitfile"
    );
    assert!(
        !inner.join(".git").is_dir(),
        "[{tag}] inner/.git must NOT be a directory"
    );

    // stowaway layer: .git FILE is allowed → Clean (no sacred marker).
    let fs = fs_ops();
    let report = stowaway_scan(&*fs, &wt, &StowawayConfig::default(), None).expect("stowaway scan");
    eprintln!(
        "[{tag}] stowaway scan: {:?} sacred_paths={:?} entries={}",
        report.scan,
        report.sacred_paths,
        report.walk.entries.len()
    );
    assert_eq!(
        report.scan,
        StowawayScan::Clean,
        "[{tag}] .git FILE must not be a sacred stowaway"
    );
    assert!(
        report.sacred_paths.is_empty(),
        "[{tag}] no sacred paths expected"
    );

    // FSM layer note: the nested checkout makes the outer worktree dirty
    // (untracked inner-wt/) → ProtectedClass — conservative, and exactly
    // why the .git-file/DIR distinction lives in the stowaway layer.
    let (_ev, cls) = classify_wt(tag, &repo, &wt, true);
    assert_eq!(
        cls.state,
        WorktreeState::Protected,
        "[{tag}] nested repo dirties outer wt"
    );
    assert_veto(&cls, SkipReason::ProtectedClass);
}

#[test]
fn nested_gitdir_vetoed() {
    let tag = "nested_gitdir";
    let (fx, mut cmds) = repo_with_remote();
    let sub = GitFixture::new().expect("nested repo source");
    log_cmd(&mut cmds, "git init -b main (nested repo source)");
    let (wt, c) = pushed_worktree(&fx, "wt-nested", "feat-nested", "nested-outer.txt");
    cmds.extend(c);
    // real `git clone` inside the worktree → nested/.git is a DIRECTORY.
    let src = sub.repo.to_string_lossy().into_owned();
    fx.git_in(
        &wt,
        &[
            "-c",
            "protocol.file.allow=always",
            "clone",
            src.as_str(),
            "nested",
        ],
    )
    .expect("nested clone");
    log_cmd(
        &mut cmds,
        "git -C wt-nested -c protocol.file.allow=always clone <src> nested  (nested/.git = DIR)",
    );
    dump_cmds(tag, &cmds);
    let _repo = canon(&fx.repo);

    assert!(
        wt.join("nested").join(".git").is_dir(),
        "[{tag}] nested/.git must be a directory"
    );

    // stowaway layer: .git DIR is sacred → Found (SacredStowaway upstream).
    let fs = fs_ops();
    let report = stowaway_scan(&*fs, &wt, &StowawayConfig::default(), None).expect("stowaway scan");
    eprintln!(
        "[{tag}] stowaway scan: {:?} sacred_paths={:?} entries={}",
        report.scan,
        report.sacred_paths,
        report.walk.entries.len()
    );
    assert_eq!(
        report.scan,
        StowawayScan::Found,
        "[{tag}] .git DIR must be a sacred stowaway"
    );
    assert!(
        report
            .sacred_paths
            .iter()
            .any(|p| p.to_str() == Some("nested/.git")),
        "[{tag}] sacred_paths must contain nested/.git: {:?}",
        report.sacred_paths
    );
}

// ---------------------------------------------------------------------------
// S49 fixture: worktree_on_other_volume — UNCERTAIN → preserve, never quarantine
// ---------------------------------------------------------------------------

/// Locate (or fake) a second volume for the worktree. Returns
/// (parent_dir_for_tempdir, is_real_other_volume, note).
fn other_volume_base(fx_root: &Path) -> (tempfile::TempDir, bool, String) {
    // 1. explicit override for CI/real-second-volume runs
    if let Ok(dir) = std::env::var("HMCM_TEST_WT_VOL2") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            // keep a TempDir alive by leaking the path check — caller uses p directly
            let dev_diff = dev_of(&p) != dev_of(fx_root);
            // tempfile::TempDir can't wrap an existing dir; return a tempdir
            // in /tmp as the keep-alive and signal the real path via note.
            let keep = tempfile::tempdir().expect("keepalive tempdir");
            return (
                keep,
                dev_diff,
                format!("env HMCM_TEST_WT_VOL2={}", p.display()),
            );
        }
    }
    // 2. scan /Volumes for a writable mount on a different st_dev
    let root_dev = dev_of(fx_root);
    if let Ok(vols) = std::fs::read_dir("/Volumes") {
        for e in vols.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            if dev_of(&p) == root_dev {
                continue;
            }
            if let Ok(td) = tempfile::tempdir_in(&p) {
                let real = dev_of(td.path()) != root_dev;
                return (
                    td,
                    real,
                    format!("/Volumes/{}", p.file_name().unwrap().to_string_lossy()),
                );
            }
        }
    }
    // 3. surrogate: same-volume tempdir — volume-specific assertions skipped,
    //    the v1 invariant (UNCERTAIN→preserve, never quarantine) still runs.
    let td = tempfile::tempdir().expect("surrogate tempdir");
    (
        td,
        false,
        "no second volume found — same-volume surrogate (v1 invariant still asserted)".into(),
    )
}

#[test]
fn worktree_on_other_volume_preserved_never_quarantined() {
    let tag = "worktree_on_other_volume";
    let (fx, mut cmds) = repo_with_remote();
    let (wt, c) = pushed_worktree(&fx, "wt-vol-base", "feat-vol-base", "base.txt");
    cmds.extend(c);
    // NOTE: wt-vol-base is only here so `repo` has ≥1 normal worktree;
    // the volume fixture below is the subject.

    let (vol_td, is_real_vol, vol_note) = other_volume_base(&fx.root);
    eprintln!("[{tag}] volume source: {vol_note} (real_other_volume={is_real_vol})");
    let vol_parent = if std::env::var("HMCM_TEST_WT_VOL2").is_ok() {
        PathBuf::from(std::env::var("HMCM_TEST_WT_VOL2").unwrap())
    } else {
        vol_td.path().to_path_buf()
    };
    let wt_vol = vol_parent.join("wt-vol");
    let wt_vol_s = wt_vol.to_string_lossy().into_owned();
    fx.git_in(
        &fx.repo,
        &["worktree", "add", wt_vol_s.as_str(), "-b", "feat-vol"],
    )
    .expect("worktree add on vol2");
    log_cmd(
        &mut cmds,
        format!("git -C repo worktree add {} -b feat-vol", wt_vol.display()),
    );
    fx.commit_file_in(&wt_vol, "vol.txt", "on other volume\n", "vol commit")
        .expect("commit");
    log_cmd(
        &mut cmds,
        "git -C wt-vol add -A; git commit -m 'vol commit'",
    );
    fx.push_upstream(&wt_vol, "feat-vol").expect("push");
    log_cmd(&mut cmds, "git -C wt-vol push -u origin feat-vol");
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt_vol = canon(&wt_vol);

    if is_real_vol {
        assert_ne!(
            dev_of(&wt_vol),
            dev_of(&repo),
            "[{tag}] fixture MUST be on a different volume"
        );
    } else {
        eprintln!("[{tag}] SKIP volume-difference assert — surrogate same-volume fixture");
    }

    // UNCERTAIN worktree (no idle evidence — newest_mtime left None, exactly
    // what the collector produces before the walker runs): v1 rule is
    // preserve-in-place + report. NO quarantine exists for worktrees at all.
    let (ev, cls) = classify_wt(tag, &repo, &wt_vol, false);
    assert_ne!(
        cls.state,
        WorktreeState::Reclaimable,
        "[{tag}] unproven-idle must not reclaim"
    );
    assert_eq!(cls.tier, Tier::Uncertain, "[{tag}] tier");
    assert!(
        !cls.verdict.quarantine_eligible,
        "[{tag}] worktrees NEVER quarantine in v1"
    );
    assert_no_plan(tag, &ev, &cls);
    assert!(
        wt_vol.exists(),
        "[{tag}] cross-volume worktree must be preserved"
    );
    assert_listed_non_prunable(tag, &repo, &wt_vol);
    // sanity: the OTHER (same-volume, clean) worktree is unaffected
    let _ = wt;
}

// ---------------------------------------------------------------------------
// S49 fixture: stale_prunable — externally deleted worktree dir
// ---------------------------------------------------------------------------

#[test]
fn stale_prunable_unknown_and_report_only() {
    let tag = "stale_prunable";
    let (fx, mut cmds) = repo_with_remote();
    let wt = fx
        .add_worktree("wt-gone", Some("feat-gone"))
        .expect("worktree add");
    log_cmd(&mut cmds, "git -C repo worktree add wt-gone -b feat-gone");
    // canonicalize BEFORE the dir disappears — post-delete canonicalize
    // fails and the lexical /var vs /private/var prefix would mismatch
    // the path git recorded in the admin metadata.
    let wt_canon = canon(&wt);
    fx.commit_file_in(&wt, "gone.txt", "gone\n", "gone commit")
        .expect("commit");
    log_cmd(
        &mut cmds,
        "git -C wt-gone add -A; git commit -m 'gone commit'",
    );
    fx.push_upstream(&wt, "feat-gone").expect("push");
    log_cmd(&mut cmds, "git -C wt-gone push -u origin feat-gone");
    // externally delete the worktree dir → git marks the entry prunable
    fx.remove_dir("wt-gone").expect("delete worktree dir");
    log_cmd(
        &mut cmds,
        "rm -rf wt-gone  (external delete — simulates crash/lost dir)",
    );
    dump_cmds(tag, &cmds);
    let repo = canon(&fx.repo);
    let wt = wt_canon;

    // collector sees the prunable entry
    let all = WorktreeCollector::default()
        .collect(&repo)
        .expect("collect");
    let ev0 = all
        .iter()
        .find(|e| canon(&e.path) == wt)
        .expect("prunable entry must still be listed");
    dump_evidence(tag, ev0);
    assert!(
        ev0.prunable_reason.is_some(),
        "[{tag}] prunable_reason evidence"
    );
    assert!(
        ev0.vetoes.contains(&SkipReason::PathGone),
        "[{tag}] PathGone veto"
    );

    // classify → UNKNOWN (evidence conflict: prunable-but-present metadata)
    let mut ev = ev0.clone();
    ev.newest_mtime = Some(Timestamp::from_millis(
        Timestamp::now_wall().as_millis() - 20 * DAY_MS,
    ));
    let f = fsm();
    let journal = MemoryJournal::new();
    let cls = f.classify(&mut ev, &NoLeases, Some(&clean_coverage()), &journal);
    dump_classification(tag, &cls);
    assert_eq!(cls.state, WorktreeState::Unknown, "[{tag}]");
    assert_eq!(cls.tier, Tier::Unknown, "[{tag}]");
    assert_no_plan(tag, &ev, &cls);
    assert!(!cls.verdict.quarantine_eligible);

    // prune is REPORT_ONLY in v1: candidate listed with git's reason,
    // admin metadata NOT auto-pruned.
    let cands = prune_candidates(&repo).expect("prune candidates");
    eprintln!("[{tag}] prune candidates (report-only): {cands:?}");
    assert!(
        cands.iter().any(|c| canon(&c.path) == wt),
        "[{tag}] stale worktree must appear as prune candidate"
    );
    assert!(cands.iter().all(|c| !c.reason.is_empty()));
    let listed = list_worktrees(&repo).unwrap();
    assert!(
        listed
            .iter()
            .any(|e| canon(&e.path) == wt && e.prunable_reason.is_some()),
        "[{tag}] admin entry must remain (report-only — nothing pruned)"
    );
}
