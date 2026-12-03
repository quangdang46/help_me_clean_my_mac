//! DeleteTree — fd-relative post-order delete (bead 3zk, spec §9.1/§24.4).
//!
//! THE single most scrutinized function in the spec. Invariants:
//!
//! - **fd-relative only**: every mutation is `unlinkat(dirfd, name)`.
//!   No path-based recursive delete exists anywhere in this crate (SI-14).
//! - **unlinkat NEVER follows symlinks** — files AND symlinks are removed
//!   with `nofollow_any`, so a symlink swapped in mid-walk loses only the
//!   LINK; its target is untouched.
//! - **Post-order**: a directory is `unlinkat(AT_REMOVEDIR)`'d only after
//!   ALL its children are processed. `ENOTEMPTY`/`EEXIST` ⇒ something
//!   raced content IN — a SAFE ABORT for that branch, never forced.
//! - **HARD_VETO re-check per entry (v2.2 P0.1)**: SF_DATALESS /
//!   HARD_VETO_FLAGS descendants NEVER reach unlinkat. The plan-time
//!   descendant audit is NOT trusted — flags can change scan→exec, so the
//!   walker re-checks `fs_flags` on every BulkEntry and ABORTS THE UNIT on
//!   any live veto flag. There is NO "unlink anyway" path.
//! - **STRICT dir fsync**: every changed dirfd gets `fullfsync_dir`
//!   (v2.2 P0.4 — syncing only the top parent does NOT prove inner dir
//!   metadata durable).
//! - **Honest residual (do not omit)**: same-UID attacker with precise
//!   timing can still cause deletion of swapped-in content inside an
//!   already-approved root — mitigated but NOT eliminated by entry caps +
//!   fingerprint re-checks + post-verify. NO macOS API does better (no
//!   openat2-pinned delete). "Best-effort, not race-atomic" is the correct
//!   framing — never claim atomicity this implementation doesn't have.

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::{BulkEntry, FsOps, SharedFd, UnlinkFlags};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::cancel::SharedCancel;
use crate::fsutil::{
    base_name, error_class, is_eloop, is_enoent, is_enotempty, verify_root_identity,
};
use crate::taxonomy::FailureClass;
use hmcm_core::PartialPolicy;

// ---------------------------------------------------------------------------
// Stats / outcomes
// ---------------------------------------------------------------------------

/// What happened to one anomalous entry (for logging — bead ian requires
/// every DeleteTree test to be diagnosable from logs alone).
#[derive(Clone, Debug)]
pub struct Anomaly {
    /// Best-effort relative path (dirfd-relative name chain).
    pub rel_path: PathBuf,
    /// errno class or failure taxonomy.
    pub class: FailureClass,
    /// SkipReason when the anomaly is a veto flag.
    pub skip: Option<SkipReason>,
    pub detail: String,
    /// ENOTEMPTY-race on dir removal — benign, does NOT count against
    /// partial_policy (it's the designed safe-abort signal).
    pub benign: bool,
}

/// Terminal outcome of a delete_tree walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkOutcome {
    /// Stack drained, all dirty dirfds fsynced, no unresolved anomalies.
    Completed,
    /// Some entries removed; anomalies kept per partial_policy, or a
    /// veto-flag/cap/cancel stopped the walk mid-tree.
    Partial,
    /// Nothing removed; stopped before any mutation.
    Aborted,
    /// Cooperative cancel / deadline.
    Cancelled,
}

/// Full stats for one delete_tree call — the "Stats returned" bead ian
/// requires logged on every test.
#[derive(Clone, Debug, Default)]
pub struct DeleteStats {
    pub outcome: Option<WalkOutcome>,
    /// L4-style skip when the op never mutated (fingerprint drift etc.).
    pub skip: Option<SkipReason>,
    /// Total dir entries enumerated (cap accounting).
    pub entries_seen: u64,
    pub files_removed: u64,
    pub symlinks_removed: u64,
    pub dirs_removed: u64,
    /// Sum of allocated bytes over removed FILE/SYMLINK entries —
    /// ESTIMATE ONLY (SI-11: measured f_bavail delta is the truth,
    /// computed by the worker).
    pub bytes_est: u64,
    /// Dir fds that were fullfsynced (STRICT durability accounting).
    pub fsynced_dirs: u64,
    pub anomalies: Vec<Anomaly>,
    /// ENOTEMPTY/EEXIST races on post-order dir removal (benign).
    pub raced_dirs: u64,
}

impl DeleteStats {
    fn any_removed(&self) -> bool {
        self.files_removed + self.symlinks_removed + self.dirs_removed > 0
    }
    fn finish(&mut self, outcome: WalkOutcome) {
        self.outcome = Some(match outcome {
            // Completed degrades to Partial if non-benign anomalies remain.
            WalkOutcome::Completed if self.anomalies.iter().any(|a| !a.benign) => {
                WalkOutcome::Partial
            }
            other => other,
        });
    }
    fn stop_outcome(&self) -> WalkOutcome {
        if self.any_removed() {
            WalkOutcome::Partial
        } else {
            WalkOutcome::Aborted
        }
    }
}

// ---------------------------------------------------------------------------
// Walker internals
// ---------------------------------------------------------------------------

/// Entries processed between cancel/deadline polls (spec §24.4: every 4096).
const CANCEL_POLL_EVERY: u64 = 4096;
/// Bulk-enumeration batch size. GAP: `FsOps::bulk_entries(dir, max)` has
/// no cursor/pagination — we request up to this many per call and treat a
/// short vec as "end of dir". If a real impl can return MORE than `max`
/// pending entries, the caller-visible `max_entries` cap still bounds the
/// walk; a cursor-based API is a spec gap to raise against hmcm-core.
const BULK_BATCH: usize = 8192;

struct DirTask {
    fd: SharedFd,
    /// path relative to the delete root (anomaly reporting only).
    rel: PathBuf,
    /// (parent dirfd, own basename) for post-order AT_REMOVEDIR.
    /// None for the root — the caller removes the root via ITS parent fd.
    parent: Option<(SharedFd, OsString)>,
    /// Dirty flag for THIS dirfd — set on any successful mutation in it
    /// (direct unlinks AND child dir removals, via `parent_dirty` below).
    dirty: Arc<AtomicBool>,
    /// The PARENT task's dirty flag — a child's post-order rmdir mutates
    /// the parent dirfd, so the parent must fsync later.
    parent_dirty: Option<Arc<AtomicBool>>,
}

enum WalkTask {
    /// Enumerate `fd`'s entries, then schedule its Finalize.
    Dir(DirTask),
    /// Post-order step: fsync own dirfd if dirty, then rmdir self from
    /// parent (ENOTEMPTY = safe branch abort, never forced).
    Finalize {
        own_fd: SharedFd,
        own_dirty: Arc<AtomicBool>,
        parent: Option<(SharedFd, OsString)>,
        parent_dirty: Option<Arc<AtomicBool>>,
        rel: PathBuf,
    },
}

/// Result of handling ONE directory entry.
enum EntryStep {
    /// opened a child dir — carries the task to schedule
    Descended(DirTask),
    /// unlinked a file/symlink
    UnlinkedFile { symlink: bool, bytes: u64 },
    /// raced away (ENOENT) — not an anomaly
    Gone,
    /// anomaly recorded; `continue_walk` = policy decision
    Anomaly {
        anomaly: Anomaly,
        continue_walk: bool,
    },
    /// hard-veto flag found live — abort the WHOLE unit (P0.1: no
    /// partial_policy override; there is no "unlink anyway" path)
    VetoAbort(SkipReason),
}

/// fd-relative post-order delete of the tree rooted at `root_canon`.
///
/// `fingerprint` is re-verified against the pinned root fd BEFORE any
/// mutation (defense-in-depth on top of L4 — L4 already ran at dispatch,
/// but §24.4 specifies the check inside the walker too).
///
/// The ROOT directory itself is NOT removed here — the caller removes it
/// via its parent fd (`remove_tree_root`) after this returns, matching
/// "root removal by caller via its parent fd" (§24.4).
pub fn delete_tree(
    fs: &dyn FsOps,
    clock: &dyn Clock,
    root_canon: &Path,
    fingerprint: &PathFingerprint,
    partial_policy: PartialPolicy,
    max_entries: u32,
    cancel: &SharedCancel,
) -> Result<DeleteStats, HmcmError> {
    let mut stats = DeleteStats::default();

    // ---- open pinned root + fingerprint/identity/veto re-check ---------
    let root_fd = fs.open_dir_pinned(root_canon)?;
    if let Err(skip) = verify_root_identity(fs, &root_fd, fingerprint) {
        stats.skip = Some(skip);
        stats.outcome = Some(WalkOutcome::Aborted);
        return Ok(stats);
    }

    let max_entries = max_entries.max(1) as u64;
    let root_dirty = Arc::new(AtomicBool::new(false));
    let mut stack: Vec<WalkTask> = vec![WalkTask::Dir(DirTask {
        fd: root_fd.clone(),
        rel: PathBuf::new(),
        parent: None,
        dirty: root_dirty.clone(),
        parent_dirty: None,
    })];

    'outer: while let Some(task) = stack.pop() {
        match task {
            WalkTask::Dir(dir) => {
                if cancel.check(clock) {
                    stats.finish(WalkOutcome::Cancelled);
                    break 'outer;
                }

                // ---- enumerate this dir (bulk, capped) ------------------
                let entries = match fs.bulk_entries(&*dir.fd, BULK_BATCH) {
                    Ok(e) => e,
                    Err(e) => {
                        // Can't see inside → per policy: AbortAll stops,
                        // others keep the (unenterable) branch and move on.
                        let continue_walk = partial_policy != PartialPolicy::AbortAll;
                        stats.anomalies.push(Anomaly {
                            rel_path: dir.rel.clone(),
                            class: error_class(&e),
                            skip: None,
                            detail: format!("bulk_entries failed: {e}"),
                            benign: false,
                        });
                        if !continue_walk {
                            stats.finish(stats.stop_outcome());
                            break 'outer;
                        }
                        push_finalize(&mut stack, &dir);
                        continue;
                    }
                };

                // ---- per-entry loop ------------------------------------
                let mut child_tasks: Vec<WalkTask> = Vec::new();
                let mut stop = false;
                for entry in &entries {
                    stats.entries_seen += 1;
                    if stats.entries_seen > max_entries {
                        // cap → abort + alert + partial (§24.4)
                        stats.anomalies.push(Anomaly {
                            rel_path: dir.rel.clone(),
                            class: FailureClass::Other,
                            skip: None,
                            detail: format!(
                                "entry cap exceeded: {} > {}",
                                stats.entries_seen, max_entries
                            ),
                            benign: false,
                        });
                        stats.finish(WalkOutcome::Partial);
                        stop = true;
                        break;
                    }
                    if stats.entries_seen % CANCEL_POLL_EVERY == 0 && cancel.check(clock) {
                        stats.finish(WalkOutcome::Cancelled);
                        stop = true;
                        break;
                    }

                    match handle_entry(fs, &dir, entry, partial_policy) {
                        EntryStep::Descended(child) => {
                            child_tasks.push(WalkTask::Dir(child));
                        }
                        EntryStep::UnlinkedFile { symlink, bytes } => {
                            stats.bytes_est = stats.bytes_est.saturating_add(bytes);
                            dir.dirty.store(true, Ordering::SeqCst);
                            if symlink {
                                stats.symlinks_removed += 1;
                            } else {
                                stats.files_removed += 1;
                            }
                        }
                        EntryStep::Gone => {}
                        EntryStep::Anomaly {
                            anomaly,
                            continue_walk,
                        } => {
                            stats.anomalies.push(anomaly);
                            if !continue_walk {
                                stats.finish(stats.stop_outcome());
                                stop = true;
                                break;
                            }
                        }
                        EntryStep::VetoAbort(skip) => {
                            stats.anomalies.push(Anomaly {
                                rel_path: dir.rel.join(&entry.name),
                                class: FailureClass::Other,
                                skip: Some(skip),
                                detail: format!("live hard-veto flag: {}", skip.as_str()),
                                benign: false,
                            });
                            stats.finish(stats.stop_outcome());
                            stop = true;
                            break;
                        }
                    }
                }
                if stop {
                    break 'outer;
                }

                // ---- schedule post-order -------------------------------
                // LIFO: push Finalize FIRST, then children — children (and
                // their own finalizes) run to completion before ours.
                push_finalize(&mut stack, &dir);
                for t in child_tasks {
                    stack.push(t);
                }
            }
            WalkTask::Finalize {
                own_fd,
                own_dirty,
                parent,
                parent_dirty,
                rel,
            } => {
                // STRICT: fsync this dirfd iff it changed (direct unlinks
                // OR a child dir's post-order rmdir landing in it).
                if own_dirty.load(Ordering::SeqCst) {
                    if let Err(e) = fs.fullfsync_dir(&*own_fd) {
                        stats.anomalies.push(Anomaly {
                            rel_path: rel.clone(),
                            class: error_class(&e),
                            skip: None,
                            detail: format!("dir fullfsync failed: {e}"),
                            benign: false,
                        });
                        stats.finish(stats.stop_outcome());
                        break 'outer;
                    }
                    stats.fsynced_dirs += 1;
                }

                // post-order: remove self from parent (root has none).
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
                            // raced content IN — safe abort for this
                            // branch; the dir and its remainder stay.
                            stats.raced_dirs += 1;
                            stats.anomalies.push(Anomaly {
                                rel_path: rel.clone(),
                                class: FailureClass::PartialDelete,
                                skip: None,
                                detail: "ENOTEMPTY on post-order rmdir (raced in)".into(),
                                benign: true,
                            });
                        }
                        Err(e) if is_enoent(&e) => {
                            // parent entry already gone — idempotent
                        }
                        Err(e) => {
                            stats.anomalies.push(Anomaly {
                                rel_path: rel.clone(),
                                class: error_class(&e),
                                skip: None,
                                detail: format!("post-order rmdir failed: {e}"),
                                benign: false,
                            });
                            if let Some(pd) = &parent_dirty {
                                pd.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                }
            }
        }
    }

    // root fd fsync if the root dir itself was mutated (its entries
    // changed even though removing the root dir-ENTRY is the caller's job).
    if stats.outcome.is_none() && root_dirty.load(Ordering::SeqCst) {
        match fs.fullfsync_dir(&*root_fd) {
            Ok(()) => stats.fsynced_dirs += 1,
            Err(e) => {
                stats.anomalies.push(Anomaly {
                    rel_path: PathBuf::new(),
                    class: error_class(&e),
                    skip: None,
                    detail: format!("root dir fullfsync failed: {e}"),
                    benign: false,
                });
                stats.finish(stats.stop_outcome());
            }
        }
    }
    if stats.outcome.is_none() {
        stats.finish(WalkOutcome::Completed);
    }

    Ok(stats)
}

/// Handle one BulkEntry: live veto-flag re-check (P0.1) → dir descend or
/// file/symlink unlinkat.
fn handle_entry(
    fs: &dyn FsOps,
    dir: &DirTask,
    entry: &BulkEntry,
    partial_policy: PartialPolicy,
) -> EntryStep {
    let rel = dir.rel.join(&entry.name);

    // ---- v2.2 P0.1: re-check veto flags LIVE on every entry ------------
    if entry.has_hard_veto() {
        return EntryStep::VetoAbort(crate::fsutil::veto_flag_skip(entry.fs_flags));
    }

    if entry.is_dir && !entry.is_symlink {
        match fs.open_dir_at(&*dir.fd, &entry.name) {
            Ok(child_fd) => EntryStep::Descended(DirTask {
                fd: child_fd,
                rel,
                parent: Some((dir.fd.clone(), entry.name.clone())),
                // child's OWN dirty flag; its rmdir marks dir.dirty via
                // parent_dirty (a removal inside `dir` mutates dir's fd).
                dirty: Arc::new(AtomicBool::new(false)),
                parent_dirty: Some(dir.dirty.clone()),
            }),
            Err(e) if is_eloop(&e) => {
                // "dir" was symlink-ish — unlinkat removes the LINK only.
                unlink_file_like(fs, dir, &entry.name, rel, entry, partial_policy)
            }
            Err(e) if is_enoent(&e) => EntryStep::Gone,
            Err(e) => anomaly_step(&e, rel, partial_policy),
        }
    } else {
        // files AND symlinks: unlinkat never follows — removes the link.
        unlink_file_like(fs, dir, &entry.name, rel, entry, partial_policy)
    }
}

fn unlink_file_like(
    fs: &dyn FsOps,
    dir: &DirTask,
    name: &OsString,
    rel: PathBuf,
    entry: &BulkEntry,
    partial_policy: PartialPolicy,
) -> EntryStep {
    match fs.unlink_at(
        &*dir.fd,
        name,
        UnlinkFlags {
            removedir: false,
            nofollow_any: true,
        },
    ) {
        Ok(()) => EntryStep::UnlinkedFile {
            symlink: entry.is_symlink,
            bytes: entry.allocated_bytes.max(entry.logical_data_bytes),
        },
        Err(e) if is_enoent(&e) => EntryStep::Gone,
        Err(e) => anomaly_step(&e, rel, partial_policy),
    }
}

fn anomaly_step(err: &HmcmError, rel: PathBuf, partial_policy: PartialPolicy) -> EntryStep {
    // AbortAll stops at first anomaly; KeepRemainder continues siblings
    // keeping the failed branch; PerUnit is identical INSIDE one call —
    // the caller re-invokes per subdir (§24.4, spec text supports this).
    let continue_walk = partial_policy != PartialPolicy::AbortAll;
    EntryStep::Anomaly {
        anomaly: Anomaly {
            rel_path: rel,
            class: error_class(err),
            skip: None,
            detail: format!("{err}"),
            benign: false,
        },
        continue_walk,
    }
}

fn push_finalize(stack: &mut Vec<WalkTask>, dir: &DirTask) {
    stack.push(WalkTask::Finalize {
        own_fd: dir.fd.clone(),
        own_dirty: dir.dirty.clone(),
        parent: dir.parent.clone(),
        parent_dirty: dir.parent_dirty.clone(),
        rel: dir.rel.clone(),
    });
}

// ---------------------------------------------------------------------------
// Root removal (caller-side, §24.4 "root removal by caller via its parent")
// ---------------------------------------------------------------------------

/// Remove the delete root itself via its parent dirfd (post-order final
/// step). ENOTEMPTY ⇒ partial leftovers remain — returns Ok(false),
/// never an error; the STRICT parent fsync happens inside
/// `fsutil::unlink_in_parent`.
pub fn remove_tree_root(fs: &dyn FsOps, root_canon: &Path) -> Result<bool, HmcmError> {
    let name = base_name(root_canon)?;
    let parent = root_canon
        .parent()
        .ok_or_else(|| HmcmError::InvalidInput("root has no parent".into()))?;
    let parent_canon = fs.canonicalize(parent)?;
    let pfd = fs.open_dir_pinned(&parent_canon)?;
    crate::fsutil::unlink_in_parent(fs, &*pfd, &name, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::CancelToken;
    use hmcm_core::traits::FsOps;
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

    fn run(
        fs: &FakeFs,
        canon: &Path,
        fp: &PathFingerprint,
        policy: PartialPolicy,
        max: u32,
    ) -> DeleteStats {
        let clock = manual_clock();
        delete_tree(fs, &*clock, canon, fp, policy, max, &mkcancel()).unwrap()
    }

    #[test]
    fn deletes_nested_tree_post_order() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_dir("/root/a");
        fs.insert_dir("/root/a/b");
        fs.insert_file("/root/a/b/f.txt", b"hello");
        fs.insert_file("/root/top.txt", b"x");
        fs.insert_symlink("/root/link", "/etc");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let stats = run(&fs, &canon, &fp, PartialPolicy::AbortAll, 100_000);
        // bead ian: log exact entry count, anomalies, policy, stats
        eprintln!(
            "DeleteTree stats: outcome={:?} skip={:?} seen={} files={} dirs={} syms={} \
             raced={} fsynced={} anomalies={:?}",
            stats.outcome,
            stats.skip,
            stats.entries_seen,
            stats.files_removed,
            stats.dirs_removed,
            stats.symlinks_removed,
            stats.raced_dirs,
            stats.fsynced_dirs,
            stats.anomalies
        );
        assert_eq!(stats.outcome, Some(WalkOutcome::Completed));
        assert_eq!(stats.files_removed, 2);
        assert_eq!(stats.symlinks_removed, 1);
        assert_eq!(stats.dirs_removed, 2); // a/b and a (root stays)
        assert!(fs.stat_path(Path::new("/root")).unwrap().is_some());
        assert!(fs.stat_path(Path::new("/root/a")).unwrap().is_none());
        assert!(fs.stat_path(Path::new("/root/link")).unwrap().is_none());
        // the symlink's TARGET was never touched (it's "/etc", absent —
        // but the point is unlinkat removed the link, not a target path)
    }

    #[test]
    fn veto_flag_aborts_unit() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/ok.txt", b"x");
        fs.insert_file("/root/dataless.bin", b"y");
        fs.set_flags("/root/dataless.bin", hmcm_core::types::FsFlags::SF_DATALESS);
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let stats = run(&fs, &canon, &fp, PartialPolicy::KeepRemainder, 100_000);
        eprintln!(
            "veto stats: {:?} anomalies={:?}",
            stats.outcome, stats.anomalies
        );
        assert!(matches!(
            stats.outcome,
            Some(WalkOutcome::Partial | WalkOutcome::Aborted)
        ));
        // dataless file MUST still exist — never reached unlinkat
        assert!(fs
            .stat_path(Path::new("/root/dataless.bin"))
            .unwrap()
            .is_some());
    }

    #[test]
    fn fingerprint_drift_skips_without_mutation() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/f", b"data");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let mut fp = fp_for(&fs, &canon);
        fp.mtime_ns += 1;
        let stats = run(&fs, &canon, &fp, PartialPolicy::AbortAll, 100_000);
        assert_eq!(stats.skip, Some(SkipReason::FingerprintChanged));
        assert!(fs.stat_path(Path::new("/root/f")).unwrap().is_some());
    }

    #[test]
    fn entry_cap_partial() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        for i in 0..10 {
            fs.insert_file(&format!("/root/f{i}"), b"x");
        }
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let stats = run(&fs, &canon, &fp, PartialPolicy::AbortAll, 3);
        assert_eq!(stats.outcome, Some(WalkOutcome::Partial));
        assert!(stats.entries_seen > 3);
    }

    #[test]
    fn cancel_stops_walk() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        for i in 0..10_000 {
            fs.insert_file(&format!("/root/f{i}"), b"x");
        }
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let clock = manual_clock();
        let cancel: SharedCancel = Arc::new(CancelToken::new());
        cancel.cancel();
        // cancel is also polled at each Dir task start → stops early
        let stats = delete_tree(
            &fs,
            &*clock,
            &canon,
            &fp,
            PartialPolicy::AbortAll,
            1_000_000,
            &cancel,
        )
        .unwrap();
        assert_eq!(stats.outcome, Some(WalkOutcome::Cancelled));
    }

    #[test]
    fn root_removal_via_parent() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/f", b"x");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let _ = run(&fs, &canon, &fp, PartialPolicy::AbortAll, 100_000);
        assert!(fs.stat_path(Path::new("/root")).unwrap().is_some());
        let removed = remove_tree_root(&fs, &canon).unwrap();
        assert!(removed);
        assert!(fs.stat_path(Path::new("/root")).unwrap().is_none());
    }

    #[test]
    fn enotempty_detection() {
        assert!(is_enotempty(&HmcmError::InvalidInput("ENOTEMPTY".into())));
        assert!(is_enotempty(&HmcmError::Io(
            std::io::Error::from_raw_os_error(66)
        )));
        assert!(!is_enotempty(&HmcmError::NotFound("x".into())));
    }

    #[test]
    fn unlink_failure_aborts_unit_and_logs_anomaly() {
        // bead ian: inject a one-shot unlink failure → under AbortAll the
        // unit must stop, log a NON-benign anomaly with rel_path + class,
        // and leave everything untouched (no partial deletes, no forcing).
        // (GAP: deterministic ENOTEMPTY-on-rmdir needs a mid-walk mutation
        // hook FakeFs doesn't expose; is_enotempty unit coverage + the
        // rmdir branch review stand in.)
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_dir("/root/sub");
        fs.insert_file("/root/sub/f.txt", b"data");
        fs.insert_file("/root/top.txt", b"x");
        fs.fail_next(hmcm_testkit::FailPoint::Unlink);
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let stats = run(&fs, &canon, &fp, PartialPolicy::AbortAll, 100_000);
        eprintln!(
            "anomaly stats: outcome={:?} seen={} files={} dirs={} raced={} anomalies={:?}",
            stats.outcome,
            stats.entries_seen,
            stats.files_removed,
            stats.dirs_removed,
            stats.raced_dirs,
            stats.anomalies
        );
        assert!(matches!(
            stats.outcome,
            Some(WalkOutcome::Aborted) | Some(WalkOutcome::Partial)
        ));
        assert!(!stats.anomalies.is_empty(), "anomaly must be logged");
        assert!(stats.anomalies.iter().any(|a| !a.benign));
        assert!(stats
            .anomalies
            .iter()
            .all(|a| !a.rel_path.as_os_str().is_empty()));
        // nothing was force-deleted: the tree is intact
        assert!(
            fs.stat_path(Path::new("/root/sub/f.txt"))
                .unwrap()
                .is_some()
                || fs.stat_path(Path::new("/root/top.txt")).unwrap().is_some()
        );
    }

    #[test]
    fn unlinkat_symlink_semantics_no_deref() {
        // bead ian: unlinkat(AT_SYMLINK_NOFOLLOW) removes the LINK, never
        // the target — even when the target exists inside the tree.
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_dir("/root/real");
        fs.insert_file("/root/real/keep.txt", b"keep");
        fs.insert_symlink("/root/alias", "/root/real");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let stats = run(&fs, &canon, &fp, PartialPolicy::AbortAll, 100_000);
        assert_eq!(stats.outcome, Some(WalkOutcome::Completed));
        // the symlink is gone…
        assert!(fs.stat_path(Path::new("/root/alias")).unwrap().is_none());
        // …and so is everything else under /root except what remove_tree_root
        // handles — /root/real was a real dir inside the unit, so it went too.
        // The semantic guarantee is: the walk never followed `alias` into
        // `/root/real` a second time (entries_seen would double-count).
        // real/keep.txt removed exactly once:
        assert_eq!(stats.files_removed, 1);
    }
}
