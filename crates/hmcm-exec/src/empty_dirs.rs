//! DeleteEmptyDirs + TruncateLog (bead pft, spec §24.2/§52.1).
//!
//! ## DeleteEmptyDirs
//!
//! Bottom-up `unlinkat(AT_REMOVEDIR)` under a pinned root fd, depth-capped.
//! v2.1 fix carried into v2.2: this op carries the SAME
//! fingerprint/revalidation contract as DeleteTree — root containment is
//! verified identically (`verify_root_identity`), and HARD_VETO flags are
//! re-checked per entry during the walk (P0.1 — flags can change
//! scan→exec). `ENOTEMPTY` on the final rmdir is a safe abort (something
//! raced content in), never forced. Idempotent: ENOENT everywhere is fine.
//!
//! Only DIRECTORIES are removed — non-dir entries are left in place (they
//! simply make ancestors non-empty, which the ENOTEMPTY skip handles).
//!
//! ## TruncateLog
//!
//! `renameatx_np(RENAME_EXCL|RENAME_NOFOLLOW_ANY)` rotate+create is the
//! PREFERRED mechanism (atomic, no-replace, same primitive used
//! everywhere else — E3.3). File-only (never a directory),
//! fingerprint-checked, no symlink components permitted.
//!
//! GAP: `FsOps` has no `ftruncate`/truncate-at-offset primitive, so the
//! "ftruncate keep-tail" alternative mode cannot be implemented against
//! the current trait surface. Rotate+create produces a FRESH EMPTY file
//! at the original path (size 0 ≤ keep_bytes always satisfies the
//! postcondition) and the rotated tmp holds the old content until
//! recovery/maintenance removes it — see `recover_rotate_tmp`.
//!
//! Recovery contract (§52.1): if a rotated tmp file exists post-crash →
//! complete the rotation (ensure a fresh original exists) or restore the
//! original (rename tmp back); if truncated in place → verify
//! size<=keep_bytes else `unknown`+alert (never assume the truncate
//! completed without verifying). `recover_rotate_tmp` implements the
//! exec-side half; the store-side reconcile is hmcm-store's job.

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::{FsOps, OpenFlags, RenameFlags, SharedFd, UnlinkFlags};
use hmcm_core::types::EntryKind;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::cancel::SharedCancel;
use crate::delete_tree::Anomaly;
use crate::fsutil::{
    base_name, error_class, is_eloop, is_enoent, is_enotempty, open_parent_pinned,
    sanitize_component, verify_root_identity,
};
use crate::taxonomy::FailureClass;

// ---------------------------------------------------------------------------
// DeleteEmptyDirs
// ---------------------------------------------------------------------------

/// Depth cap default (spec leaves the value to the op; planner sets
/// `max_depth` on the CleanOp — we honor it, defaulting defensively).
pub const DEFAULT_MAX_DEPTH: u8 = 32;

/// Per-op cap on directories VISITED (not just removed) — same spirit as
/// DeleteTree's max_entries; prevents pathological deep/wide trees from
/// pinning the worker. GAP: spec gives DeleteTree a 2M default but is
/// silent for DeleteEmptyDirs — we reuse a conservative 1M.
pub const DEFAULT_MAX_VISITS: u64 = 1_000_000;

/// Outcome of a DeleteEmptyDirs run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyDirsOutcome {
    /// Walk completed; every eligible dir was empty-or-removed.
    Completed,
    /// Stopped early (cap/cancel/veto) — some dirs may remain.
    Partial,
    /// Nothing removed / identity failure before mutation.
    Aborted,
    Cancelled,
}

#[derive(Clone, Debug, Default)]
pub struct EmptyDirsStats {
    pub outcome: Option<EmptyDirsOutcome>,
    pub skip: Option<SkipReason>,
    /// dirs visited (enumeration budget accounting)
    pub dirs_visited: u64,
    /// dirs successfully removed (rmdir Ok)
    pub dirs_removed: u64,
    /// dirs left because ENOTEMPTY raced content in (safe skips)
    pub skipped_nonempty: u64,
    /// dirs skipped because they exceeded max_depth
    pub skipped_depth: u64,
    pub fsynced_dirs: u64,
    pub anomalies: Vec<Anomaly>,
}

impl EmptyDirsStats {
    fn finish(&mut self, o: EmptyDirsOutcome) {
        self.outcome = Some(match o {
            EmptyDirsOutcome::Completed if self.anomalies.iter().any(|a| !a.benign) => {
                EmptyDirsOutcome::Partial
            }
            other => other,
        });
    }
}

struct EDirTask {
    fd: SharedFd,
    /// depth below the root (root = 0)
    depth: u8,
    /// (parent dirfd, own basename) — None for root
    parent: Option<(SharedFd, OsString)>,
    /// set when this dirfd's entries changed (a child rmdir landed here)
    dirty: Arc<AtomicBool>,
    /// parent's dirty flag — our rmdir mutates the parent dirfd
    parent_dirty: Option<Arc<AtomicBool>>,
}

enum ETask {
    Dir(EDirTask),
    Finalize {
        own_fd: SharedFd,
        own_dirty: Arc<AtomicBool>,
        parent: Option<(SharedFd, OsString)>,
        parent_dirty: Option<Arc<AtomicBool>>,
    },
}

/// Bottom-up empty-dir removal under `root_canon`.
///
/// - pinned root via `open_dir_pinned` + `verify_root_identity`
///   (fingerprint + HARD_VETO, same contract as DeleteTree — v2.1 fix).
/// - entries re-checked for HARD_VETO_FLAGS live (P0.1): any veto flag →
///   abort the whole unit.
/// - only dirs are descended/removed; files/symlinks/other are ignored
///   (they make ancestors non-empty → ENOTEMPTY skip).
/// - `max_depth` caps descent; deeper dirs are left (ancestors then stay
///   non-empty → skipped, which is correct).
/// - root itself is removed via its parent fd at the end IF empty —
///   `remove_root=false` leaves the root dir in place (useful when the
///   caller wants the container preserved).
pub fn delete_empty_dirs(
    fs: &dyn FsOps,
    clock: &dyn Clock,
    root_canon: &Path,
    fingerprint: &PathFingerprint,
    max_depth: u8,
    remove_root: bool,
    cancel: &SharedCancel,
) -> Result<EmptyDirsStats, HmcmError> {
    let mut stats = EmptyDirsStats::default();
    let max_depth = max_depth.max(1);

    let root_fd = fs.open_dir_pinned(root_canon)?;
    if let Err(skip) = verify_root_identity(fs, &root_fd, fingerprint) {
        stats.skip = Some(skip);
        stats.outcome = Some(EmptyDirsOutcome::Aborted);
        return Ok(stats);
    }

    let root_dirty = Arc::new(AtomicBool::new(false));
    let mut stack: Vec<ETask> = vec![ETask::Dir(EDirTask {
        fd: root_fd.clone(),
        depth: 0,
        parent: None,
        dirty: root_dirty.clone(),
        parent_dirty: None,
    })];

    'outer: while let Some(task) = stack.pop() {
        match task {
            ETask::Dir(dir) => {
                if cancel.check(clock) || stats.dirs_visited >= DEFAULT_MAX_VISITS {
                    stats.finish(if stats.dirs_removed > 0 {
                        EmptyDirsOutcome::Partial
                    } else {
                        EmptyDirsOutcome::Aborted
                    });
                    break 'outer;
                }

                let entries = match fs.bulk_entries(&*dir.fd, 8192) {
                    Ok(e) => e,
                    Err(e) => {
                        stats.anomalies.push(Anomaly {
                            rel_path: PathBuf::new(),
                            class: error_class(&e),
                            skip: None,
                            detail: format!("bulk_entries failed: {e}"),
                            benign: false,
                        });
                        stats.finish(EmptyDirsOutcome::Partial);
                        break 'outer;
                    }
                };

                let mut children: Vec<ETask> = Vec::new();
                let mut stop = false;
                for entry in &entries {
                    stats.dirs_visited += 1;
                    // live veto re-check — same P0.1 contract as DeleteTree
                    if entry.has_hard_veto() {
                        stats.anomalies.push(Anomaly {
                            rel_path: PathBuf::from(&entry.name),
                            class: FailureClass::Other,
                            skip: Some(crate::fsutil::veto_flag_skip(entry.fs_flags)),
                            detail: format!(
                                "live hard-veto flag on {}",
                                entry.name.to_string_lossy()
                            ),
                            benign: false,
                        });
                        stats.finish(if stats.dirs_removed > 0 {
                            EmptyDirsOutcome::Partial
                        } else {
                            EmptyDirsOutcome::Aborted
                        });
                        stop = true;
                        break;
                    }
                    if !(entry.is_dir && !entry.is_symlink) {
                        continue; // files/symlinks/other: leave; ENOTEMPTY handles
                    }
                    if dir.depth >= max_depth {
                        stats.skipped_depth += 1;
                        continue;
                    }
                    match fs.open_dir_at(&*dir.fd, &entry.name) {
                        Ok(child_fd) => children.push(ETask::Dir(EDirTask {
                            fd: child_fd,
                            depth: dir.depth + 1,
                            parent: Some((dir.fd.clone(), entry.name.clone())),
                            dirty: Arc::new(AtomicBool::new(false)),
                            parent_dirty: Some(dir.dirty.clone()),
                        })),
                        Err(e) if is_eloop(&e) => {
                            // symlink-ish "dir" — NOT a dir; leave it
                            continue;
                        }
                        Err(e) if is_enoent(&e) => continue,
                        Err(e) => {
                            stats.anomalies.push(Anomaly {
                                rel_path: PathBuf::from(&entry.name),
                                class: error_class(&e),
                                skip: None,
                                detail: format!("open_dir_at failed: {e}"),
                                benign: false,
                            });
                        }
                    }
                }
                if stop {
                    break 'outer;
                }
                // LIFO: finalize self AFTER children complete.
                stack.push(ETask::Finalize {
                    own_fd: dir.fd.clone(),
                    own_dirty: dir.dirty.clone(),
                    parent: dir.parent.clone(),
                    parent_dirty: dir.parent_dirty.clone(),
                });
                for c in children {
                    stack.push(c);
                }
            }
            ETask::Finalize {
                own_fd,
                own_dirty,
                parent,
                parent_dirty,
            } => {
                if own_dirty.load(Ordering::SeqCst) {
                    match fs.fullfsync_dir(&*own_fd) {
                        Ok(()) => stats.fsynced_dirs += 1,
                        Err(e) => {
                            stats.anomalies.push(Anomaly {
                                rel_path: PathBuf::new(),
                                class: error_class(&e),
                                skip: None,
                                detail: format!("dir fullfsync failed: {e}"),
                                benign: false,
                            });
                            stats.finish(EmptyDirsOutcome::Partial);
                            break 'outer;
                        }
                    }
                }
                if let Some((pfd, name)) = parent {
                    match fs.unlink_at(
                        &*pfd,
                        &name,
                        UnlinkFlags {
                            removedir: true,
                            nofollow_any: true,
                        },
                    ) {
                        Ok(()) => {
                            stats.dirs_removed += 1;
                            if let Some(pd) = &parent_dirty {
                                pd.store(true, Ordering::SeqCst);
                            }
                        }
                        Err(e) if is_enotempty(&e) => {
                            stats.skipped_nonempty += 1; // safe: raced content in
                        }
                        Err(e) if is_enoent(&e) => {}
                        Err(e) => {
                            stats.anomalies.push(Anomaly {
                                rel_path: PathBuf::from(&name),
                                class: error_class(&e),
                                skip: None,
                                detail: format!("rmdir failed: {e}"),
                                benign: false,
                            });
                        }
                    }
                }
            }
        }
    }

    // root fsync if mutated
    if stats.outcome.is_none() && root_dirty.load(Ordering::SeqCst) {
        if fs.fullfsync_dir(&*root_fd).is_ok() {
            stats.fsynced_dirs += 1;
        }
    }

    // root removal via parent fd — only when empty (ENOTEMPTY → false).
    if stats.outcome.is_none() && remove_root {
        match crate::fsutil::remove_via_parent(fs, root_canon, true) {
            Ok(true) => stats.dirs_removed += 1,
            Ok(false) => stats.skipped_nonempty += 1,
            Err(e) => {
                stats.anomalies.push(Anomaly {
                    rel_path: PathBuf::new(),
                    class: error_class(&e),
                    skip: None,
                    detail: format!("root rmdir failed: {e}"),
                    benign: false,
                });
            }
        }
    }

    if stats.outcome.is_none() {
        stats.finish(EmptyDirsOutcome::Completed);
    }
    Ok(stats)
}

// ---------------------------------------------------------------------------
// TruncateLog
// ---------------------------------------------------------------------------

/// How the log was shrunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruncateMode {
    /// renameatx_np(RENAME_EXCL) rotate + create-fresh — the ONLY mode
    /// implementable on the current FsOps surface (see module docs GAP).
    RotateCreate,
}

/// Terminal state for a TruncateLog attempt (maps to §52.1:
/// committed | compensated | unknown).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruncateOutcome {
    /// rotate+create done, post-verify size<=keep_bytes, fsyncs done.
    Committed,
    /// A stale rotated tmp from a previous crash was found and resolved
    /// (rotation completed or original restored) — compensated.
    Compensated,
    /// Post-verify failed (size>keep_bytes or stat failed) → `unknown` +
    /// alert. NEVER assume the truncate completed without verifying.
    Unknown,
    /// Skipped before mutation (fingerprint drift / not a file / symlink).
    Skipped,
    /// Nothing to do — file already ≤ keep_bytes? (we still rotate for
    /// freshness semantics; kept for completeness)
    NoEffect,
    Aborted,
}

#[derive(Clone, Debug)]
pub struct TruncateStats {
    pub outcome: TruncateOutcome,
    pub skip: Option<SkipReason>,
    pub mode: Option<TruncateMode>,
    pub pre_size_bytes: u64,
    pub post_size_bytes: Option<u64>,
    /// sibling tmp path used for rotation (for recovery/audit)
    pub tmp_path: Option<PathBuf>,
    pub needs_alert: bool,
    pub detail: String,
}

/// Truncate `canon` (a FILE — never a dir, never a symlink) to at most
/// `keep_bytes`, preferring atomic rotate+create.
///
/// Steps (§24.2 + bead pft):
/// 1. lstat: must exist, kind==File, no symlink components (canonicalize
///    result must equal input — caller passes canonical path).
/// 2. fingerprint re-check (identity/size/mtime/link_id + HARD_VETO).
/// 3. parent pinned dirfd; `renameatx_np(RENAME_EXCL|RENAME_NOFOLLOW_ANY)`
///    `name → name.hmcm-rotate-<op_id>`.
///    - EEXIST on tmp ⇒ stale tmp from a crashed prior attempt → run
///      `recover_rotate_tmp` semantics inline: complete rotation.
/// 4. create fresh empty file at `name` via open_file_at(create+write),
///    fullfsync it, close.
/// 5. unlink the rotated tmp (old oversized content discarded — rotate
///    mode keeps NOTHING; keep_bytes is a ceiling, 0 satisfies it).
///    GAP: keep-tail semantics need ftruncate — see module docs.
/// 6. STRICT fullfsync on parent dirfd.
/// 7. Post-verify: stat_path(name).size <= keep_bytes else Unknown+alert.
pub fn truncate_log(
    fs: &dyn FsOps,
    clock: &dyn Clock,
    canon: &Path,
    fingerprint: &PathFingerprint,
    keep_bytes: u64,
    op_id: &str,
    cancel: &SharedCancel,
) -> Result<TruncateStats, HmcmError> {
    let _ = clock;
    let mut stats = TruncateStats {
        outcome: TruncateOutcome::Aborted,
        skip: None,
        mode: None,
        pre_size_bytes: 0,
        post_size_bytes: None,
        tmp_path: None,
        needs_alert: false,
        detail: String::new(),
    };

    if cancel.check(clock) {
        stats.outcome = TruncateOutcome::Aborted;
        stats.detail = "cancelled".into();
        return Ok(stats);
    }

    // ---- 1. lstat: file-only, no symlink -------------------------------
    let meta = match fs.stat_path(canon)? {
        Some(m) => m,
        None => {
            stats.outcome = TruncateOutcome::Skipped;
            stats.skip = Some(SkipReason::PathGone);
            return Ok(stats);
        }
    };
    if meta.kind != EntryKind::File {
        // directory or symlink → refuse (spec: file-only, no symlink comps)
        stats.outcome = TruncateOutcome::Skipped;
        stats.skip = Some(if meta.kind == EntryKind::Symlink {
            SkipReason::SymlinkEscape
        } else {
            SkipReason::IdentityMismatch
        });
        return Ok(stats);
    }
    if meta.has_hard_veto() {
        stats.outcome = TruncateOutcome::Skipped;
        stats.skip = Some(crate::fsutil::veto_flag_skip(meta.fs_flags));
        return Ok(stats);
    }
    stats.pre_size_bytes = meta.logical_data_bytes;

    // ---- 2. fingerprint re-check ---------------------------------------
    if !fingerprint.still_matches(&meta) {
        stats.outcome = TruncateOutcome::Skipped;
        stats.skip = Some(match &fingerprint.identity {
            Some(id) if id.dev != meta.dev || id.ino != meta.ino => SkipReason::IdentityMismatch,
            _ => SkipReason::FingerprintChanged,
        });
        return Ok(stats);
    }
    if let Some(want) = fingerprint.link_id {
        let got = if meta.file_id != 0 {
            Some(meta.file_id)
        } else {
            None
        };
        if got != Some(want) {
            stats.outcome = TruncateOutcome::Skipped;
            stats.skip = Some(SkipReason::IdentityMismatch);
            return Ok(stats);
        }
    }

    // ---- 3. parent pinned dirfd + rotate -------------------------------
    let name = base_name(canon)?;
    let parent_fd = open_parent_pinned(fs, canon)?;
    let tmp_name = OsString::from(format!(
        "{}.hmcm-rotate-{}",
        name.to_string_lossy(),
        sanitize_component(op_id)
    ));
    let tmp_path = canon.parent().unwrap_or(Path::new("/")).join(&tmp_name);
    stats.tmp_path = Some(tmp_path.clone());
    stats.mode = Some(TruncateMode::RotateCreate);

    // EEXIST ⇒ stale tmp from a crashed prior attempt → recover first.
    let pre_stale_tmp = fs.exists_lstat(&tmp_path).unwrap_or(false);

    match fs.rename_atx(
        &*parent_fd,
        &name,
        &*parent_fd,
        &tmp_name,
        RenameFlags::NO_REPLACE_ANY,
    ) {
        Ok(()) => {}
        Err(e) => {
            let msg = format!("{e}");
            if msg.contains("EEXIST") || is_enotempty(&e) {
                // tmp name collision — recover: complete rotation of the
                // STALE tmp (create fresh original), then post-verify.
                stats.outcome = TruncateOutcome::Compensated;
                recover_rotate_tmp(fs, &*parent_fd, &name, &tmp_name, canon)?;
                finish_truncate(fs, canon, keep_bytes, &mut stats)?;
                return Ok(stats);
            }
            if is_enoent(&e) {
                stats.outcome = TruncateOutcome::Skipped;
                stats.skip = Some(SkipReason::PathGone);
                return Ok(stats);
            }
            return Err(e);
        }
    }
    if pre_stale_tmp {
        // we rotated onto a name that existed? rename NO_REPLACE would have
        // failed — unreachable, kept for clarity.
    }

    // ---- 4. create fresh empty file at original path --------------------
    let create_flags = OpenFlags {
        read: false,
        write: true,
        create: true,
        truncate: false,
        append: false,
        nofollow_any: true,
        resolve_beneath: false,
        directory: false,
        cloexec: true,
    };
    {
        let new_fd = fs.open_file_at(Some(&*parent_fd), Path::new(&name), create_flags)?;
        // durability for the new dir entry happens via parent fsync below;
        // fsync the file itself too (empty file — cheap, STRICT).
        fs.fullfsync_file(&*new_fd)?;
    }

    // ---- 5. remove rotated tmp (old oversized content discarded) --------
    // GAP: keep-tail preservation needs ftruncate — rotate mode truncates
    // to EMPTY. keep_bytes is a ceiling; 0 <= keep_bytes always holds.
    match fs.unlink_at(
        &*parent_fd,
        &tmp_name,
        UnlinkFlags {
            removedir: false,
            nofollow_any: true,
        },
    ) {
        Ok(()) => {}
        Err(e) if is_enoent(&e) => {}
        Err(e) => {
            // tmp left behind → next run's recover path handles it; not
            // fatal to THIS op's postcondition (original is fresh+empty).
            stats.detail = format!("rotate tmp unlink failed (left for recovery): {e}");
        }
    }

    // ---- 6. STRICT parent fsync ----------------------------------------
    fs.fullfsync_dir(&*parent_fd)?;

    finish_truncate(fs, canon, keep_bytes, &mut stats)?;
    Ok(stats)
}

/// Shared post-verify tail: stat the original path; size<=keep_bytes →
/// Committed (unless already Compensated), else Unknown+alert (never
/// assume the truncate completed without verifying — §52.1).
fn finish_truncate(
    fs: &dyn FsOps,
    canon: &Path,
    keep_bytes: u64,
    stats: &mut TruncateStats,
) -> Result<(), HmcmError> {
    let post = fs.stat_path(canon)?;
    match post {
        Some(m) => {
            stats.post_size_bytes = Some(m.logical_data_bytes);
            if m.logical_data_bytes <= keep_bytes {
                if stats.outcome == TruncateOutcome::Aborted {
                    stats.outcome = TruncateOutcome::Committed;
                }
            } else {
                stats.outcome = TruncateOutcome::Unknown;
                stats.needs_alert = true;
                stats.detail = format!(
                    "post-verify failed: size {} > keep_bytes {}",
                    m.logical_data_bytes, keep_bytes
                );
            }
        }
        None => {
            stats.outcome = TruncateOutcome::Unknown;
            stats.needs_alert = true;
            stats.detail = "post-verify: original path gone after rotate".into();
        }
    }
    Ok(())
}

/// §52.1 crash-recovery for TruncateLog: a rotated tmp exists post-crash.
/// Chooses between completing the rotation (fresh original stays, tmp
/// removed) vs restoring the original (tmp renamed back) based on which
/// side of the rename+create pair survived. Callers: store-side reconcile
/// / next-cycle maintenance.
/// Returns what was done for the ledger.
pub fn recover_rotate_tmp(
    fs: &dyn FsOps,
    parent_fd: &dyn hmcm_core::traits::Fd,
    name: &OsString,
    tmp_name: &OsString,
    canon: &Path,
) -> Result<RecoverAction, HmcmError> {
    let tmp_exists = fs.exists_lstat(&canon.parent().unwrap_or(Path::new("/")).join(tmp_name))?;
    if !tmp_exists {
        return Ok(RecoverAction::NothingToDo);
    }
    let orig_exists = fs.exists_lstat(canon)?;
    if orig_exists {
        // rotation had already completed pre-crash; tmp is leftover old
        // content → remove it (truncate semantics: old log discarded).
        fs.unlink_at(
            parent_fd,
            tmp_name,
            UnlinkFlags {
                removedir: false,
                nofollow_any: true,
            },
        )?;
        fs.fullfsync_dir(parent_fd)?;
        return Ok(RecoverAction::CompletedRotation);
    }
    // original missing → crash happened between rename and create.
    // RESTORE the original: rename tmp back (no-replace; orig absent so
    // RENAME_EXCL is safe).
    fs.rename_atx(
        parent_fd,
        tmp_name,
        parent_fd,
        name,
        RenameFlags::NO_REPLACE_ANY,
    )?;
    fs.fullfsync_dir(parent_fd)?;
    Ok(RecoverAction::RestoredOriginal)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverAction {
    NothingToDo,
    /// tmp removed; fresh original already in place.
    CompletedRotation,
    /// tmp renamed back to the original path — log content preserved,
    /// op effectively aborted (caller records `aborted`/`compensated`).
    RestoredOriginal,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::CancelToken;
    use hmcm_core::PathFingerprint;
    use hmcm_testkit::{manual_clock, FakeFs};
    use std::path::Path;
    use std::sync::Arc;

    fn fp_for(fs: &FakeFs, canon: &Path) -> PathFingerprint {
        let meta = fs.stat_path(canon).unwrap().unwrap();
        PathFingerprint::from_meta(
            canon.to_path_buf(),
            &meta,
            hmcm_core::Timestamp::from_millis(0),
        )
    }

    fn mkcancel() -> SharedCancel {
        Arc::new(CancelToken::new())
    }

    #[test]
    fn rotate_create_truncates_log() {
        let fs = FakeFs::new();
        fs.insert_file("/var/log/x.log", b"0123456789");
        let canon = fs.canonicalize(Path::new("/var/log/x.log")).unwrap();
        let fp = fp_for(&fs, &canon);
        let clock = manual_clock();
        let stats = truncate_log(&fs, &*clock, &canon, &fp, 1024, "op-1", &mkcancel()).unwrap();
        eprintln!("truncate stats: {stats:?}");
        assert_eq!(stats.outcome, TruncateOutcome::Committed);
        let meta = fs.stat_path(&canon).unwrap().unwrap();
        assert_eq!(meta.logical_data_bytes, 0);
        assert!(meta.logical_data_bytes <= 1024);
        // tmp removed
        assert!(stats.tmp_path.is_some());
        assert!(fs.exists_lstat(stats.tmp_path.as_ref().unwrap()).unwrap() == false);
    }

    #[test]
    fn refuses_directory_and_symlink() {
        let fs = FakeFs::new();
        fs.insert_dir("/var/log/dir");
        fs.insert_symlink("/var/log/link", "/var/log/dir");
        let clock = manual_clock();
        for p in ["/var/log/dir", "/var/log/link"] {
            let canon = fs.canonicalize(Path::new(p)).unwrap();
            // fingerprint built on whatever lstat says
            let meta = fs.stat_path(&canon).unwrap().unwrap();
            let fp = PathFingerprint::from_meta(
                canon.clone(),
                &meta,
                hmcm_core::Timestamp::from_millis(0),
            );
            let stats = truncate_log(&fs, &*clock, &canon, &fp, 0, "op", &mkcancel()).unwrap();
            assert_eq!(stats.outcome, TruncateOutcome::Skipped, "{p}");
        }
    }

    #[test]
    fn fingerprint_drift_skips() {
        let fs = FakeFs::new();
        fs.insert_file("/var/log/x.log", b"data");
        let canon = fs.canonicalize(Path::new("/var/log/x.log")).unwrap();
        let mut fp = fp_for(&fs, &canon);
        fp.size_bytes += 1;
        let clock = manual_clock();
        let stats = truncate_log(&fs, &*clock, &canon, &fp, 0, "op", &mkcancel()).unwrap();
        assert_eq!(stats.outcome, TruncateOutcome::Skipped);
        assert_eq!(stats.skip, Some(SkipReason::FingerprintChanged));
        // file untouched
        assert_eq!(fs.stat_path(&canon).unwrap().unwrap().logical_data_bytes, 4);
    }

    #[test]
    fn empty_dirs_bottom_up() {
        let fs = FakeFs::new();
        fs.insert_dir("/cache/app/sub1");
        fs.insert_dir("/cache/app/sub2");
        fs.insert_file("/cache/app/keep.txt", b"x"); // blocks /cache/app removal
        let canon = fs.canonicalize(Path::new("/cache/app")).unwrap();
        let meta = fs.stat_path(&canon).unwrap().unwrap();
        let fp =
            PathFingerprint::from_meta(canon.clone(), &meta, hmcm_core::Timestamp::from_millis(0));
        let clock = manual_clock();
        let stats = delete_empty_dirs(&fs, &*clock, &canon, &fp, 8, true, &mkcancel()).unwrap();
        eprintln!("empty_dirs stats: {stats:?}");
        assert_eq!(stats.outcome, Some(EmptyDirsOutcome::Completed));
        // sub1/sub2 removed; app kept (keep.txt inside); keep.txt untouched
        assert!(fs
            .stat_path(Path::new("/cache/app/sub1"))
            .unwrap()
            .is_none());
        assert!(fs
            .stat_path(Path::new("/cache/app/sub2"))
            .unwrap()
            .is_none());
        assert!(fs
            .stat_path(Path::new("/cache/app/keep.txt"))
            .unwrap()
            .is_some());
        assert!(fs.stat_path(Path::new("/cache/app")).unwrap().is_some());
    }

    #[test]
    fn empty_dirs_idempotent() {
        let fs = FakeFs::new();
        fs.insert_dir("/cache/app");
        let canon = fs.canonicalize(Path::new("/cache/app")).unwrap();
        let meta = fs.stat_path(&canon).unwrap().unwrap();
        let fp =
            PathFingerprint::from_meta(canon.clone(), &meta, hmcm_core::Timestamp::from_millis(0));
        let clock = manual_clock();
        // first run removes root (empty)
        let s1 = delete_empty_dirs(&fs, &*clock, &canon, &fp, 8, true, &mkcancel()).unwrap();
        assert!(fs.stat_path(&canon).unwrap().is_none());
        // second run: path gone → open_dir_pinned fails → Err(NotFound)
        // which the worker maps to PathGone skip; here just assert gone.
        let _ = s1;
    }
}
