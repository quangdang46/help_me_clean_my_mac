//! L4 live revalidation (bead anb, spec §24.3).
//!
//! `revalidate_l4(op, ctx) -> Result<(), SkipReason>` runs IMMEDIATELY
//! pre-dispatch for EVERY op — no exceptions, including maintenance ops
//! (restore/purge are first-class ops, v2.1 P1.5).
//!
//! Everything is checked LIVE against the real filesystem via fd-relative
//! ops — never cached scan-time evidence:
//!
//! 1. pinned fd FIRST (`O_NOFOLLOW_ANY` via `open_dir_pinned` /
//!    `open_file_at`), THEN fstat-equivalent vs fingerprint
//!    {identity,size,mtime,link_id}.
//! 2. `F_GETPATH(fd) == canonical_path` (via `Fd::path()` + canonicalize).
//! 3. `fs_flags & HARD_VETO_FLAGS == 0` — the SAME single const as
//!    walker/classifier/planner/quarantine/audit (E1.2/P0.2).
//! 4. (dev,ino)→canon still resolves under the approved root — the T3
//!    anti-rename-out-of-root mitigation: fd pins the INODE not the path,
//!    so a same-UID process can rename the approved dir OUT of scope
//!    before/during delete; mitigation = re-resolve canon at L4 AND verify
//!    (dev,ino)→canon is still under root post-open; moved out → ABORT.
//! 5. ancestor walk (bounded depth): no `.hmcm-protect`, no symlink comps.
//! 6. volume: same VolumeKey, !read_only, caps support the op.
//! 7. leases for canon+ancestors → none active.
//! 8. process/open-file index re-query (fresh sweep if cached >60s).
//! 9. policy.recheck(op, mode, pressure) → PolicyChanged if tightened.
//! 10. per-kind hooks: quarantine check_in_quarantine, worktree state,
//!     tool preflight.
//!
//! ## HONESTY REQUIREMENT (v2.2 explicit correction — keep in code docs)
//!
//! This proves `no_process_observed`, NOT `concurrent_use_excluded` — a
//! process can open the tree in the gap between this check and the actual
//! unlink. File-deletion ops therefore REQUIRE EITHER native-tool
//! semantics (PruneToolCache relies on the tool's OWN locking, E8) OR the
//! artifact class marked `concurrent_use_tolerant`. Ops lacking BOTH are
//! UNCERTAIN at best — polling frequency literally cannot close this gap,
//! so do NOT "fix" it by polling faster.

use hmcm_core::clock::Timestamp;
use hmcm_core::error::HmcmError;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::{FsOps, OpenFlags, ProcPathRef, SharedFd};
use hmcm_core::types::{EntryKind, HARD_VETO_FLAGS};
use hmcm_core::volume::{FsCaps, VolumeKey};
use hmcm_core::{CleanOp, Lease, Mode, PathFingerprint, ToolKind};
use hmcm_scan::veto::{lease_active_on, open_files_intersect, path_outside_admitted_roots};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::fsutil::veto_flag_skip;

// ---------------------------------------------------------------------------
// Context + hooks
// ---------------------------------------------------------------------------

/// Volume view for L4: identity + writability + capabilities.
#[derive(Clone, Debug)]
pub struct VolumeView {
    pub key: VolumeKey,
    pub read_only: bool,
    pub caps: FsCaps,
}

/// Live evidence providers L4 needs beyond `FsOps`. The daemon wires real
/// implementations (lease table, proc sweep, policy, quarantine, git,
/// tool adapters); tests use `NoopL4Hooks` or fakes.
///
/// Every method is cheap-to-fail: returning Err maps to a conservative
/// skip (fail closed), never to "assume safe".
pub trait L4Hooks: Send + Sync {
    /// Full lease table for ancestor matching (spec §14.2).
    fn leases(&self) -> Vec<Lease> {
        Vec::new()
    }

    /// Open-file index (path + canonical + dev/ino). Called fresh when
    /// `open_files_stale()` reports the cache older than 60s.
    fn open_files(&self) -> Result<Vec<ProcPathRef>, HmcmError> {
        Ok(Vec::new())
    }

    /// Is the cached open-file index older than the 60s freshness bound?
    fn open_files_stale(&self) -> bool {
        false
    }

    /// Trigger a fresh sweep (called when stale). Default: Err — an impl
    /// that cannot refresh must say so, and L4 fails closed on Err
    /// (bead hyi). Returning Ok(()) on a stale cache would silently
    /// pass L4 with old process evidence.
    fn refresh_open_files(&self) -> Result<(), HmcmError> {
        Err(HmcmError::Unsupported(
            "open-file refresh not implemented by hooks".into(),
        ))
    }

    /// policy.recheck(op, mode, pressure) → PolicyChanged if the policy
    /// tightened since scan-time.
    fn policy_recheck(&self, _op: &CleanOp) -> Result<(), SkipReason> {
        Ok(())
    }

    /// Volume view for `path`'s mount (VolumeKey + read_only + caps).
    fn volume_view(&self, _path: &Path) -> Result<VolumeView, HmcmError> {
        Err(HmcmError::Unsupported("volume_view not wired".into()))
    }

    /// `quarantine_move_safe(path)` BOTH halves (§7.5/§23.4) for
    /// QuarantineMove ops.
    fn quarantine_move_safe(&self, _path: &Path) -> Result<bool, HmcmError> {
        Ok(false)
    }

    /// `check_in_quarantine(entry_id)` for QuarantineRestore /
    /// PurgeQuarantineEntry (spec §23.4/§23.6 — never force on failure).
    fn check_in_quarantine(&self, _entry_id: &str) -> Result<bool, HmcmError> {
        Ok(true)
    }

    /// Worktree ops: git_dirs resolve + state re-check + !locked (E7).
    /// `Ok(())` = still safe to proceed.
    fn worktree_recheck(&self, _repo: &Path, _worktree: &Path) -> Result<(), SkipReason> {
        Ok(())
    }

    /// PruneToolCache preflight (E8): binary exists, owner user/root,
    /// not world-writable, no active process cwd'd in target root,
    /// tool_version still matches adapter min_version.
    fn tool_preflight(
        &self,
        _kind: ToolKind,
        _argv: &[String],
        _cwd: Option<&Path>,
        _version: &str,
    ) -> Result<(), SkipReason> {
        Ok(())
    }

    /// Preflight bound to the op's exact declared target (bead tq8).
    /// Mutating dispatch must use THIS, not the legacy cwd-only seam:
    /// without a declared target the concurrency proof cannot be bound
    /// and the command fails closed.
    fn tool_preflight_target(
        &self,
        _kind: ToolKind,
        _argv: &[String],
        _target: Option<&Path>,
        _version: &str,
    ) -> Result<(), SkipReason> {
        Err(SkipReason::CoverageDegraded)
    }

    // ---- dispatch-time seams (di3) --------------------------------------
    // These are NOT L4 checks — they are the ONLY mutation sites for op
    // kinds exec cannot perform through `FsOps` alone (subprocess tools,
    // git). Default impls return Unsupported so an unwired engine fails
    // closed rather than silently "succeeding".

    /// PruneToolCache execution: fixed argv (§11 table), no-shell,
    /// env-scrubbed, timeout 10m, version gate. `argv` was already
    /// NEVER-list validated at adapter load AND re-validated at dispatch.
    /// Returns (exit_success, stderr_tail) — the caller records the tail
    /// per S24.5 ("record stderr tail, increment breaker count").
    fn run_tool_prune(
        &self,
        _kind: ToolKind,
        _argv: &[String],
        _cwd: Option<&Path>,
        _version: &str,
    ) -> Result<ToolRunOutput, HmcmError> {
        Err(HmcmError::Unsupported("tool runner not wired".into()))
    }

    /// Target-bound variant of [`L4Hooks::run_tool_prune`] (bead tq8).
    /// `target` is the exact path the op declares; `cwd` is only the
    /// subprocess working directory. Implementations must bind safety
    /// gates to `target` and fail closed when it is absent.
    fn run_tool_prune_target(
        &self,
        _kind: ToolKind,
        _argv: &[String],
        _cwd: Option<&Path>,
        _target: Option<&Path>,
        _version: &str,
    ) -> Result<ToolRunOutput, HmcmError> {
        self.run_tool_prune(_kind, _argv, _cwd, _version)
    }

    /// GitWorktreeRemove: `git worktree remove` PLAIN — NEVER `--force`,
    /// NEVER `worktree lock` beforehand (§24.2). If git refuses → the
    /// caller aborts+preserves. Concurrency guard = hmcm-internal
    /// meta lock `lock:<canon>` (the impl owns it).
    fn git_worktree_remove(&self, _repo: &Path, _worktree: &Path) -> Result<(), HmcmError> {
        Err(HmcmError::Unsupported(
            "git worktree remove not wired".into(),
        ))
    }

    /// GitWorktreePrune is REPORT_ONLY in v1 (§24.2 v2.2): the daemon lists
    /// prune candidates + reasons only; never auto-prunes. This hook
    /// produces the report; exec records it as `no_effect`.
    fn git_worktree_prune_report(
        &self,
        _repo: &Path,
        _dry_run_validated: &[PathBuf],
    ) -> Result<Vec<String>, HmcmError> {
        Ok(Vec::new())
    }
}

/// Output of a tool-prune subprocess run (bead wp8 — see `toolprune`).
#[derive(Clone, Debug)]
pub struct ToolRunOutput {
    pub exit_code: Option<i32>,
    /// bounded stderr tail for the ledger (S24.5)
    pub stderr_tail: String,
    /// bounded stdout tail (wp8: §11 requires stdout/stderr tail recorded)
    pub stdout_tail: String,
    /// EXACT argv executed (fixed table row — audit/ledger).
    pub argv: Vec<String>,
    /// `tool_version_detected` supplied by the planner.
    pub tool_version: String,
    /// statfs f_bavail bracket around the subprocess (None if probe
    /// unavailable — never fabricated).
    pub avail_before_bytes: Option<u64>,
    pub avail_after_bytes: Option<u64>,
    /// 10-minute timeout fired → child SIGKILLed.
    pub timed_out: bool,
    /// REPORT_ONLY gate outcome (version gate / report_only cls): the
    /// command was NOT executed; this carries the machine reason.
    /// `None` ⇒ a real exec attempt happened.
    pub report_only_reason: Option<String>,
    /// wall time of the subprocess (0 for report-only)
    pub duration_ms: u64,
}

/// Permissive hooks for tests: no leases, no open files. NOTE (bead
/// q90): there is NO volume leniency anymore — volume_view Err or a
/// missing expected_volume fails L4 closed. Tests that reach the
/// volume check must provide a real VolumeView.
pub struct NoopL4Hooks;

impl L4Hooks for NoopL4Hooks {}

/// Everything `revalidate_l4` needs for one op.
pub struct L4Context {
    pub fs: Arc<dyn FsOps>,
    /// Cycle timestamp — lease expiry uses THIS, never wall clock.
    pub now: Timestamp,
    pub mode: Mode,
    /// Roots the op is admitted under (canonical). Used for the
    /// rename-out-of-root check and ancestor containment.
    pub admitted_roots: Vec<PathBuf>,
    /// User home for the compiled-floor re-check (SI-3/SI-12).
    pub home: PathBuf,
    /// Volume the plan recorded for this op (from EvidenceBundle). `None`
    /// ⇒ volume-identity check skipped (GAP: ops should always carry it;
    /// planner fills from candidate.volume).
    pub expected_volume: Option<VolumeKey>,
    /// Extra live checks (leases/open-files/policy/quarantine/worktree/tool).
    pub hooks: Arc<dyn L4Hooks>,
}

// ---------------------------------------------------------------------------
// revalidate_l4
// ---------------------------------------------------------------------------

/// Max ancestor-walk depth for `.hmcm-protect`/symlink-component checks.
const MAX_ANCESTOR_DEPTH: usize = 64;
/// Open-file index freshness bound (spec §24.3: fresh sweep if >60s old).
pub const OPEN_FILES_MAX_AGE_MS: u64 = 60_000;

/// Re-run ALL L4 checks live. `Ok(())` ⇒ dispatch may proceed;
/// `Err(SkipReason)` ⇒ record the decision, NO mutation occurs.
pub fn revalidate_l4(op: &CleanOp, ctx: &L4Context) -> Result<(), SkipReason> {
    // Mode gate first (cheap): Observe/FallbackSafe never mutate.
    // GAP: no dedicated SkipReason for fallback_safe — ModeObserve is the
    // closest honest token (both mean "this mode does not execute").
    if !ctx.mode.allows_mutation() {
        return Err(SkipReason::ModeObserve);
    }

    match op {
        CleanOp::DeleteTree { fingerprint, .. }
        | CleanOp::DeleteEmptyDirs { fingerprint, .. }
        | CleanOp::TruncateLog { fingerprint, .. }
        | CleanOp::QuarantineMove { fingerprint, .. } => revalidate_path_op(ctx, fingerprint),
        CleanOp::GitWorktreeRemove { repo, worktree, .. } => {
            // worktree: git_dirs resolve + state re-check + !locked (E7)
            // plus the worktree path itself must still exist.
            if !ctx.fs.exists_lstat(worktree).unwrap_or(false) {
                return Err(SkipReason::PathGone);
            }
            ctx.hooks.worktree_recheck(repo, worktree)
        }
        CleanOp::GitWorktreePrune { repo, .. } => {
            // REPORT_ONLY in v1 — nothing mutates; still require the repo
            // to exist so the report isn't fabricated.
            if ctx.fs.exists_lstat(repo).unwrap_or(false) {
                Ok(())
            } else {
                Err(SkipReason::PathGone)
            }
        }
        CleanOp::QuarantineRestore { quarantine_id, .. }
        | CleanOp::PurgeQuarantineEntry { quarantine_id, .. } => {
            // check_in_quarantine — never force on failure (S24.5).
            match ctx.hooks.check_in_quarantine(quarantine_id) {
                Ok(true) => Ok(()),
                Ok(false) => Err(SkipReason::QuarantineCheckFailed),
                Err(_) => Err(SkipReason::QuarantineCheckFailed),
            }
        }
        CleanOp::PruneToolCache {
            tool,
            argv,
            cwd: _,
            tool_version_detected,
            target,
            fingerprint,
        } => {
            // P0#1: tool-native prune still touches the filesystem.
            // Revalidate the declared canonical target through the SAME
            // path/volume/ancestor/fingerprint pipeline as DeleteTree,
            // then run the tool preflight. Missing contract is fail-closed.
            let (Some(t), Some(fp)) = (target.as_ref(), fingerprint.as_ref()) else {
                return Err(SkipReason::IdentityUnavailable);
            };
            // The fingerprint must describe the same path the op declares.
            if fp.canonical_path != *t {
                return Err(SkipReason::FingerprintChanged);
            }
            revalidate_path_op(ctx, fp)?;
            // Bead tq8: bind preflight to the op's exact declared target,
            // not merely its (optional) cwd.
            ctx.hooks
                .tool_preflight_target(*tool, argv, Some(t), tool_version_detected)
        }
    }
    .and_then(|()| {
        // kind-specific extras that apply AFTER the path/id checks
        match op {
            CleanOp::QuarantineMove { path, .. } => match ctx.hooks.quarantine_move_safe(path) {
                Ok(true) => Ok(()),
                _ => Err(SkipReason::QuarantineCheckFailed),
            },
            _ => Ok(()),
        }
    })
    .and_then(|()| ctx.hooks.policy_recheck(op))
}

/// Shared path-bearing L4 pipeline (steps 1–9 of §24.3).
fn revalidate_path_op(ctx: &L4Context, fp: &PathFingerprint) -> Result<(), SkipReason> {
    let fs = &*ctx.fs;
    let canon = &fp.canonical_path;

    // ---- existence (lstat, no-follow) ----------------------------------
    match fs.exists_lstat(canon) {
        Ok(true) => {}
        Ok(false) => return Err(SkipReason::PathGone),
        Err(_) => return Err(SkipReason::IdentityUnavailable),
    }

    // ---- kind probe to choose the right pinned open --------------------
    let meta0 = fs
        .stat_path(canon)
        .map_err(|_| SkipReason::IdentityUnavailable)?;
    let Some(meta0) = meta0 else {
        return Err(SkipReason::PathGone);
    };
    if meta0.kind == EntryKind::Symlink {
        // ops never target a symlink itself (TruncateLog forbids; tree ops
        // take dirs) — canonicalize would have resolved it already.
        return Err(SkipReason::SymlinkEscape);
    }

    // ---- 1. open pinned fd FIRST (O_NOFOLLOW_ANY) -----------------------
    let fd: SharedFd = if meta0.kind == EntryKind::Dir {
        fs.open_dir_pinned(canon)
            .map_err(|_| SkipReason::IdentityUnavailable)?
    } else {
        fs.open_file_at(None, canon, OpenFlags::READ_FILE)
            .map_err(|_| SkipReason::IdentityUnavailable)?
    };

    // ---- 2. F_GETPATH(fd) == canonical_path -----------------------------
    // GAP: `Fd::path()` is the impl's verified canonical path (F_GETPATH
    // layer, traits.rs). We re-canonicalize it and require equality with
    // the fingerprint's canonical path — detects rename-out AND
    // fd/path divergence.
    let fd_path = fd.path();
    if fd_path.as_os_str().is_empty() {
        return Err(SkipReason::IdentityUnavailable);
    }
    let fd_resolved = fs
        .canonicalize(fd_path)
        .map_err(|_| SkipReason::IdentityUnavailable)?;
    if fd_resolved != *canon {
        return Err(SkipReason::IdentityMismatch);
    }

    // ---- 3. fstat-equivalent vs fingerprint ----------------------------
    // GAP: FsOps has no fstat(fd); stat_path on the fd's verified path is
    // the closest available (see fsutil::verify_root_identity note).
    let meta = fs
        .stat_path(fd_path)
        .map_err(|_| SkipReason::IdentityUnavailable)?
        .ok_or(SkipReason::PathGone)?;
    if !fp.still_matches(&meta) {
        return Err(match &fp.identity {
            Some(id) if id.dev != meta.dev || id.ino != meta.ino => SkipReason::IdentityMismatch,
            _ => SkipReason::FingerprintChanged,
        });
    }
    if let Some(want) = fp.link_id {
        let got = if meta.file_id != 0 {
            Some(meta.file_id)
        } else {
            None
        };
        if got != Some(want) {
            return Err(SkipReason::IdentityMismatch);
        }
    }

    // ---- 4. HARD_VETO flags (single const, E1.2) ------------------------
    if meta.fs_flags.intersects(HARD_VETO_FLAGS) {
        return Err(veto_flag_skip(meta.fs_flags));
    }

    // ---- 5. (dev,ino)→canon still under approved root (T3) --------------
    // Re-resolve canon NOW (post-open) and re-stat: same (dev,ino) must
    // still live under an admitted root, else the dir was renamed out.
    let resolved = fs
        .canonicalize(canon)
        .map_err(|_| SkipReason::IdentityUnavailable)?;
    if resolved != *canon {
        return Err(SkipReason::FingerprintChanged);
    }
    if let Some(m2) = fs
        .stat_path(&resolved)
        .map_err(|_| SkipReason::IdentityUnavailable)?
    {
        if m2.dev != meta.dev || m2.ino != meta.ino {
            return Err(SkipReason::IdentityMismatch);
        }
    } else {
        return Err(SkipReason::PathGone);
    }
    if !ctx.admitted_roots.is_empty() && path_outside_admitted_roots(&resolved, &ctx.admitted_roots)
    {
        return Err(SkipReason::SymlinkEscape);
    }

    // ---- 5b. compiled floor re-check (SI-3/SI-12) ---------------------
    // The scan/decide floor can be bypassed by a forged/stale plan or a
    // path that moved under a protected root since planning. The floor
    // is non-overridable: re-check it live, before any mutation.
    if hmcm_core::floor::floor_match(&resolved, &ctx.home) {
        return Err(SkipReason::FloorMatch);
    }

    // ---- 6. ancestor walk: .hmcm-protect + symlink components -----------
    check_ancestors(fs, canon)?;

    // ---- 7. volume: same VolumeKey, !read_only, caps --------------------
    check_volume(ctx, canon)?;

    // ---- 8. leases ------------------------------------------------------
    let leases = ctx.hooks.leases();
    if lease_active_on(canon, ctx.now, &leases) {
        return Err(SkipReason::ActiveLease);
    }

    // ---- 9. open-file index (fresh if stale >60s) ------------------------
    // Bead hyi: a stale cache must never be treated as fresh evidence.
    // Refresh failure (or a still-stale index after refresh) aborts the op.
    if ctx.hooks.open_files_stale() {
        ctx.hooks
            .refresh_open_files()
            .map_err(|_| SkipReason::OpenScanIncomplete)?;
        if ctx.hooks.open_files_stale() {
            return Err(SkipReason::OpenScanIncomplete);
        }
    }
    let open_files = ctx
        .hooks
        .open_files()
        .map_err(|_| SkipReason::OpenScanIncomplete)?;
    if open_files_hit(canon, &meta, &open_files) {
        return Err(SkipReason::ProcessUsing);
    }

    Ok(())
}

/// Bounded ancestor walk: `.hmcm-protect` on the path itself OR any
/// ancestor (spec §23.5 ContainsProtectedMarker), plus symlink components
/// among the ancestors (canonicalize resolved the final path; mid-chain
/// symlinks are still possible on case-insensitive/firmlink filesystems).
fn check_ancestors(fs: &dyn FsOps, canon: &Path) -> Result<(), SkipReason> {
    // marker on the path itself first ("on the path or any ancestor")
    let self_marker = canon.join(".hmcm-protect");
    match fs.exists_lstat(&self_marker) {
        Ok(true) => return Err(SkipReason::ContainsProtectedMarker),
        Ok(false) => {}
        Err(_) => return Err(SkipReason::IdentityUnavailable),
    }
    let mut cur = canon.parent();
    let mut depth = 0usize;
    while let Some(dir) = cur {
        depth += 1;
        if depth > MAX_ANCESTOR_DEPTH {
            // Bead g0k: unchecked ancestors remain — cannot prove no
            // marker/symlink above. Fail closed, never fall through to Ok.
            return Err(SkipReason::IdentityUnavailable);
        }
        // .hmcm-protect marker on this ancestor?
        let marker = dir.join(".hmcm-protect");
        match fs.exists_lstat(&marker) {
            Ok(true) => return Err(SkipReason::ContainsProtectedMarker),
            Ok(false) => {}
            Err(_) => return Err(SkipReason::IdentityUnavailable),
        }
        // symlink component? lstat each ancestor to be sure.
        match fs.stat_path(dir) {
            Ok(Some(m)) if m.kind == EntryKind::Symlink => {
                return Err(SkipReason::SymlinkEscape);
            }
            // Bead g0k: Ok(None) = ancestor vanished/unprovable — not proof
            // of "no symlink, no marker". Fail closed.
            Ok(None) => return Err(SkipReason::IdentityUnavailable),
            Ok(Some(_)) => {}
            Err(_) => return Err(SkipReason::IdentityUnavailable),
        }
        if dir == Path::new("/") {
            break;
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Volume checks: same VolumeKey (when expected known), !read_only,
/// caps non-empty (a volume reporting zero caps can't prove support).
fn check_volume(ctx: &L4Context, canon: &Path) -> Result<(), SkipReason> {
    // Bead q90: volume identity is mandatory in production. A missing
    // expected_volume means the scan-time identity was never bound —
    // fail closed instead of skipping the comparison (the old
    // expected==None leniency leaked from tests into production).
    if ctx.expected_volume.is_none() {
        return Err(SkipReason::IdentityUnavailable);
    }
    let view = match ctx.hooks.volume_view(canon) {
        Ok(v) => v,
        Err(_) => return Err(SkipReason::IdentityUnavailable),
    };
    if view.read_only {
        return Err(SkipReason::VolumeReadOnly);
    }
    if let Some(want) = &ctx.expected_volume {
        if &view.key != want {
            return Err(SkipReason::CrossDevice);
        }
    }
    if view.caps.is_empty() {
        // GAP: no dedicated "caps unsupported" SkipReason — InternalError
        // is the honest token (op cannot prove fs support).
        return Err(SkipReason::InternalError);
    }
    Ok(())
}

/// Open-file intersection, refined by dev+ino per §24.3 ("Exec-time L4
/// refines this with dev+ino equality — PID-reuse safe").
fn open_files_hit(canon: &Path, meta: &hmcm_core::types::FsMeta, files: &[ProcPathRef]) -> bool {
    files.iter().any(|r| {
        // path-prefix match (scan-time helper semantics)…
        let path_hit = open_files_intersect(canon, std::slice::from_ref(r));
        // …OR dev+ino equality (catches renamed/hardlinked refs the path
        // check misses — spec §5.3 PID-reuse-safe identity).
        let id_hit = r.dev == meta.dev && r.ino == meta.ino;
        path_hit || id_hit
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::cleaop::CleanOp;
    use hmcm_core::types::FsFlags;
    use hmcm_core::{Mode, PathFingerprint};
    use hmcm_testkit::FakeFs;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn fp_for(fs: &FakeFs, canon: &Path) -> PathFingerprint {
        let meta = fs.stat_path(canon).unwrap().unwrap();
        PathFingerprint::from_meta(
            canon.to_path_buf(),
            &meta,
            hmcm_core::Timestamp::from_millis(0),
        )
    }

    fn test_volume_key() -> VolumeKey {
        VolumeKey {
            fstypename: "apfs".into(),
            mount_uuid: Some("test-uuid".into()),
            container_id: None,
            mount_point_display: None,
        }
    }

    /// Hooks with a working volume view matching `test_volume_key()`
    /// (bead q90 removed the expected_volume==None leniency, so tests
    /// must bind a key like production).
    struct VolHooks;
    impl L4Hooks for VolHooks {
        fn volume_view(&self, _path: &Path) -> Result<VolumeView, HmcmError> {
            Ok(VolumeView {
                key: test_volume_key(),
                read_only: false,
                caps: FsCaps::CLONE,
            })
        }
    }

    fn ctx_for(fs: &FakeFs) -> L4Context {
        L4Context {
            fs: Arc::new(fs.clone()),
            now: hmcm_core::Timestamp::from_millis(1_000),
            mode: Mode::Enforce,
            admitted_roots: vec![PathBuf::from("/")],
            home: PathBuf::from("/Users/sample-user"),
            expected_volume: Some(test_volume_key()),
            hooks: Arc::new(VolHooks),
        }
    }

    fn dt_op(canon: &Path, fp: PathFingerprint) -> CleanOp {
        CleanOp::DeleteTree {
            path: canon.to_path_buf(),
            fingerprint: fp,
            deletion_unit: hmcm_core::DeletionUnit::WholeTree,
            partial_policy: hmcm_core::PartialPolicy::AbortAll,
            max_entries: 1000,
            expected_min_bytes: 0,
        }
    }

    #[test]
    fn floor_hit_blocks_l4_even_with_admitted_root() {
        // A forged/stale plan targeting a floor-protected tree must be
        // refused at L4 even when the root is admitted (SI-3/SI-12).
        let fs = FakeFs::new();
        fs.insert_dir("/Users");
        fs.insert_dir("/Users/sample-user");
        fs.insert_dir("/Users/sample-user/Documents");
        fs.insert_file("/Users/sample-user/Documents/secret.txt", b"x");
        let canon = fs
            .canonicalize(Path::new("/Users/sample-user/Documents/secret.txt"))
            .unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.admitted_roots = vec![PathBuf::from("/Users/sample-user")];
        match revalidate_l4(&dt_op(&canon, fp), &ctx) {
            Err(SkipReason::FloorMatch) => {}
            other => panic!("expected FloorMatch skip, got {other:?}"),
        }
    }

    #[test]
    fn clean_path_op_passes() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/f", b"x");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let ctx = ctx_for(&fs);
        assert!(revalidate_l4(&dt_op(&canon, fp), &ctx).is_ok());
    }

    #[test]
    fn path_gone_skips() {
        let fs = FakeFs::new();
        let canon = PathBuf::from("/nonexistent");
        let fp = PathFingerprint {
            canonical_path: canon.clone(),
            identity: None,
            size_bytes: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            link_id: None,
            computed_at: hmcm_core::Timestamp::from_millis(0),
        };
        let ctx = ctx_for(&fs);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::PathGone)
        );
    }

    #[test]
    fn fingerprint_drift_skips() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let mut fp = fp_for(&fs, &canon);
        fp.mtime_ns += 1;
        let ctx = ctx_for(&fs);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::FingerprintChanged)
        );
    }

    #[test]
    fn veto_flag_blocks() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.set_flags("/root", FsFlags::SF_DATALESS);
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        // fingerprint on UNFLAGGED meta then flag appears → L4 must catch
        fs.set_flags("/root", FsFlags::empty());
        let fp = fp_for(&fs, &canon);
        fs.set_flags("/root", FsFlags::SF_DATALESS);
        let ctx = ctx_for(&fs);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::DatalessFile)
        );
    }

    #[test]
    fn observe_mode_never_mutates() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.mode = Mode::Observe;
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp.clone()), &ctx),
            Err(SkipReason::ModeObserve)
        );
        ctx.mode = Mode::FallbackSafe;
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp.clone()), &ctx),
            Err(SkipReason::ModeObserve)
        );
    }

    #[test]
    fn active_lease_blocks() {
        struct LeaseHooks;
        impl L4Hooks for LeaseHooks {
            fn volume_view(&self, _p: &Path) -> Result<VolumeView, HmcmError> {
                Ok(VolumeView {
                    key: test_volume_key(),
                    read_only: false,
                    caps: FsCaps::CLONE,
                })
            }
            fn leases(&self) -> Vec<Lease> {
                vec![Lease {
                    path: PathBuf::from("/root"),
                    owner: "devin".into(),
                    session_id: None,
                    kind: hmcm_core::LeaseKind::AgentSession,
                    agent_meta: None,
                    acquired_at: hmcm_core::Timestamp::from_millis(0),
                    heartbeat_at: hmcm_core::Timestamp::from_millis(0),
                    expires_at: hmcm_core::Timestamp::from_millis(9_999_999),
                }]
            }
        }
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.hooks = Arc::new(LeaseHooks);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::ActiveLease)
        );
    }

    #[test]
    fn open_file_blocks() {
        struct ProcHooks;
        impl L4Hooks for ProcHooks {
            fn volume_view(&self, _p: &Path) -> Result<VolumeView, HmcmError> {
                Ok(VolumeView {
                    key: test_volume_key(),
                    read_only: false,
                    caps: FsCaps::CLONE,
                })
            }
            fn open_files(&self) -> Result<Vec<ProcPathRef>, HmcmError> {
                Ok(vec![ProcPathRef {
                    pid: 1,
                    path: PathBuf::from("/root/f"),
                    canonical: Some(PathBuf::from("/root/f")),
                    dev: 0,
                    ino: 0,
                    relation: hmcm_core::traits::ProcRelation::Fd,
                }])
            }
        }
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/f", b"x");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.hooks = Arc::new(ProcHooks);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::ProcessUsing)
        );
    }

    #[test]
    fn missing_expected_volume_fails_closed() {
        // Bead q90: no scan-time volume identity bound → cannot prove
        // same-volume → IdentityUnavailable (never skip the check).
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.expected_volume = None;
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::IdentityUnavailable)
        );
    }

    #[test]
    fn stale_open_files_refresh_failure_fails_closed() {
        // Bead hyi: stale cache + refresh Err → OpenScanIncomplete,
        // never evaluate against the old index.
        struct StaleHooks;
        impl L4Hooks for StaleHooks {
            fn volume_view(&self, _p: &Path) -> Result<VolumeView, HmcmError> {
                Ok(VolumeView {
                    key: test_volume_key(),
                    read_only: false,
                    caps: FsCaps::CLONE,
                })
            }
            fn open_files_stale(&self) -> bool {
                true
            }
            fn refresh_open_files(&self) -> Result<(), HmcmError> {
                Err(HmcmError::Io(std::io::Error::from_raw_os_error(5)))
            }
        }
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.hooks = Arc::new(StaleHooks);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::OpenScanIncomplete)
        );
    }

    #[test]
    fn deep_ancestor_path_fails_closed() {
        // Bead g0k: more ancestors than MAX_ANCESTOR_DEPTH → the walk
        // cannot finish → IdentityUnavailable, not Ok.
        let fs = FakeFs::new();
        let mut p = String::new();
        for i in 0..80 {
            p.push_str(&format!("/d{i}"));
            fs.insert_dir(&p);
        }
        let canon = fs.canonicalize(Path::new(&p)).unwrap();
        let fp = fp_for(&fs, &canon);
        let mut ctx = ctx_for(&fs);
        ctx.admitted_roots = vec![PathBuf::from("/")];
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::IdentityUnavailable)
        );
    }

    #[test]
    fn protect_marker_blocks() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/.hmcm-protect", b"protected");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let ctx = ctx_for(&fs);
        assert_eq!(
            revalidate_l4(&dt_op(&canon, fp), &ctx),
            Err(SkipReason::ContainsProtectedMarker)
        );
    }
}
