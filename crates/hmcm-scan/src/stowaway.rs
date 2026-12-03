//! Spec §23.5 `stowaway_walk` + bead j7o — budgeted nested-artifact
//! detection inside a candidate tree.
//!
//! The walk is fd-relative end to end (SI-14): it opens the candidate root
//! via [`FsOps::open_dir_pinned`], enumerates each directory with
//! [`FsOps::bulk_entries`], and descends only through
//! [`FsOps::open_dir_at`] — the same discipline as the §23.2 walker
//! (iterative DFS, explicit fd stack, 256-fd budget, symlinks never
//! followed, veto-flag-bearing entries never opened — bulk attrs only).
//!
//! What counts as "stowaway" (sacred/protected nested artifact):
//! - any entry carrying a `HARD_VETO_FLAGS` bit (SF_DATALESS /
//!   SF_NOUNLINK / SF_IMMUTABLE / SF_APPEND / UF_IMMUTABLE / UF_APPEND),
//! - VCS metadata directories nested inside the candidate (`.git`, `.hg`,
//!   `.svn` as DIRECTORIES — per §34 a `.git` *file* worktree pointer is
//!   allowed, a `.git` *dir* is vetoed),
//! - `.hmcm-protect` markers at any depth,
//! - (conservatively) any descendant judged `Provenance::Unrecognized` by
//!   the caller-supplied predicate — unrecognized content may hide a nested
//!   candidate; fail closed.
//!
//! Budgets (all fail CLOSED — an incomplete walk is never `Clean`):
//! - `max_entries` defaults to [`DESCENDANT_AUDIT_MAX_ENTRIES`] (guardian
//!   `scan.stowaway_budget_entries` = 20000 may override via config),
//! - `max_depth` defaults to 12 (`scan.stowaway_max_depth`, §44/§28),
//! - `max_open_fds` defaults to 256 (§23.2 walker fd budget),
//! - depth-cap truncation, fd-budget exhaustion, and directory-open errors
//!   all mark the walk `incomplete` → [`StowawayScan::BudgetExhausted`].
//!
//! The result feeds `veto::DecisionCtx.stowaway` verbatim: `Found` →
//! `SkipReason::SacredStowaway`, `BudgetExhausted` →
//! `SkipReason::StowawayBudgetExhausted` (both force the tier down).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{BulkEntry, FsOps, SharedFd};
use hmcm_core::types::{EntryKind, FsFlags};

use crate::classify::{
    audit_tree, AuditEntry, AuditReport, AuditStatus, Provenance, AUDIT_PATH_CAP,
    DESCENDANT_AUDIT_MAX_ENTRIES,
};
use crate::veto::StowawayScan;

// ---------------------------------------------------------------------------
// Configuration & walk output
// ---------------------------------------------------------------------------

/// Budgets for the stowaway walk. All limits are FAIL-CLOSED: hitting any
/// of them makes the walk `incomplete`, which maps to
/// [`StowawayScan::BudgetExhausted`] — never a silent `Clean`.
#[derive(Clone, Debug)]
pub struct StowawayConfig {
    /// Max descendant entries examined (incl. the +1 that trips the cap,
    /// mirroring `classify::audit_tree` semantics). Default:
    /// [`DESCENDANT_AUDIT_MAX_ENTRIES`]; guardian.yaml
    /// `scan.stowaway_budget_entries` (default 20000, §44) should be passed
    /// in by the caller when a policy value exists.
    pub max_entries: u64,
    /// Max directory depth below the candidate root. Default 12
    /// (`scan.stowaway_max_depth`). Deeper subtrees are NOT walked — the
    /// walk is marked incomplete (fail closed).
    pub max_depth: u32,
    /// Simultaneous open directory fds (root + pending stack). Default
    /// 256 per §23.2 walker fd budget.
    pub max_open_fds: usize,
    /// Entries per `bulk_entries` call; the caller loops until an empty
    /// batch (§23.2 "caller loops for more").
    pub batch_size: usize,
}

impl Default for StowawayConfig {
    fn default() -> Self {
        StowawayConfig {
            max_entries: DESCENDANT_AUDIT_MAX_ENTRIES,
            max_depth: 12,
            max_open_fds: 256,
            batch_size: 512,
        }
    }
}

/// One descendant entry observed by [`walk_tree`]. Superset of
/// [`AuditEntry`] (keeps the identity/metadata fields the sweep module
/// needs for the §46 inode index).
#[derive(Clone, Debug)]
pub struct WalkedEntry {
    /// Path relative to the walked root.
    pub rel_path: PathBuf,
    pub name: OsString,
    pub kind: EntryKind,
    pub is_symlink: bool,
    pub is_dir: bool,
    pub fs_flags: FsFlags,
    pub ext_flags: Option<u64>,
    /// Upper-bound size: max(allocated, logical_data).
    pub size_bytes: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub dev: u64,
    pub ino: u64,
    /// ATTR_CMNEXT_LINKID — preferred dedup key over ino (§21.1).
    pub file_id: u64,
    pub nlink: u32,
    /// Directory depth below the root (root's children = 1).
    pub depth: u32,
}

impl WalkedEntry {
    /// Project to the [`AuditEntry`] view `classify::audit_tree` consumes.
    pub fn to_audit_entry(&self) -> AuditEntry {
        AuditEntry {
            rel_path: self.rel_path.clone(),
            name: self.name.clone(),
            kind: self.kind,
            fs_flags: self.fs_flags,
            size_bytes: self.size_bytes,
        }
    }
}

/// Outcome of [`walk_tree`] — the raw material for both the stowaway
/// verdict and the §46 reconciliation index.
#[derive(Clone, Debug, Default)]
pub struct TreeWalk {
    /// Every entry yielded before the walk stopped (≤ max_entries + 1).
    pub entries: Vec<WalkedEntry>,
    /// Directories actually enumerated.
    pub dirs_visited: u64,
    /// Directory opens that failed (EACCES/ELOOP/…) — subtree skipped.
    pub open_errors: u64,
    /// Directories skipped because depth would exceed `max_depth`.
    pub depth_truncated_dirs: u64,
    /// Directories skipped because the fd budget was exhausted.
    pub fd_limited_dirs: u64,
    /// Walk stopped before covering the whole tree (any cause).
    pub incomplete: bool,
    /// Specifically the `max_entries` budget tripped.
    pub budget_exhausted: bool,
}

impl TreeWalk {
    /// True only when the walk covered the entire tree within budget.
    pub fn complete(&self) -> bool {
        !self.incomplete
    }
}

// ---------------------------------------------------------------------------
// The fd-relative walk
// ---------------------------------------------------------------------------

/// VCS/protect markers that make a descendant "sacred". `.git`/`.hg`/`.svn`
/// count ONLY as directories — a `.git` *file* is a worktree gitfile and is
/// explicitly allowed (§34 edge case 43). `.hmcm-protect` counts at any
/// kind/depth. Symlinks never count (never followed anyway).
fn is_sacred_marker(name: &OsStr, is_dir: bool, is_symlink: bool) -> bool {
    if is_symlink {
        return false;
    }
    if name == OsStr::new(".hmcm-protect") {
        return true;
    }
    is_dir
        && (name == OsStr::new(".git") || name == OsStr::new(".hg") || name == OsStr::new(".svn"))
}

fn entry_kind(e: &BulkEntry) -> EntryKind {
    if e.is_symlink {
        EntryKind::Symlink
    } else if e.is_dir {
        EntryKind::Dir
    } else {
        match e.kind_hint {
            EntryKind::Other => EntryKind::Other,
            _ => EntryKind::File,
        }
    }
}

/// Walk `root` fd-relative, collecting every descendant entry until the
/// tree is covered or a budget trips. Pure w.r.t. policy — no decisions,
/// just observation. Errors opening the ROOT propagate; per-directory
/// open failures are recorded and mark the walk incomplete (fail closed).
pub fn walk_tree(fs: &dyn FsOps, root: &Path, cfg: &StowawayConfig) -> Result<TreeWalk, HmcmError> {
    let root_fd = fs.open_dir_pinned(root)?;
    let mut walk = TreeWalk::default();
    // (dirfd, path-relative-to-root, depth-of-this-dir)
    let mut stack: Vec<(SharedFd, PathBuf, u32)> = vec![(root_fd, PathBuf::new(), 0)];
    let mut stop = false;

    while let Some((dirfd, rel, depth)) = stack.pop() {
        if stop {
            break;
        }
        walk.dirs_visited += 1;
        // getattrlistbulk-style pagination: call until an empty batch.
        // Each non-empty batch adds ≥1 entry, and entries are capped at
        // max_entries+1, so this loop always terminates.
        loop {
            if walk.entries.len() as u64 > cfg.max_entries {
                walk.budget_exhausted = true;
                walk.incomplete = true;
                stop = true;
                break;
            }
            let batch = fs.bulk_entries(dirfd.as_ref(), cfg.batch_size)?;
            if batch.is_empty() {
                break;
            }
            for e in &batch {
                if walk.entries.len() as u64 > cfg.max_entries {
                    walk.budget_exhausted = true;
                    walk.incomplete = true;
                    stop = true;
                    break;
                }
                let child_rel = rel.join(&e.name);
                let child_depth = depth + 1;
                let is_symlink = e.is_symlink;
                let is_dir = e.is_dir && !is_symlink;
                let kind = entry_kind(e);
                walk.entries.push(WalkedEntry {
                    rel_path: child_rel.clone(),
                    name: e.name.clone(),
                    kind,
                    is_symlink,
                    is_dir: e.is_dir,
                    fs_flags: e.fs_flags,
                    ext_flags: e.ext_flags,
                    size_bytes: e.allocated_bytes.max(e.logical_data_bytes),
                    logical_bytes: e.logical_data_bytes,
                    allocated_bytes: e.allocated_bytes,
                    mtime_ns: e.mtime_ns,
                    ctime_ns: e.ctime_ns,
                    dev: e.dev,
                    ino: e.ino,
                    file_id: e.file_id,
                    nlink: e.nlink,
                    depth: child_depth,
                });

                // Descend into real directories only — never symlinks
                // (§23.2: ELOOP on open_dir_at is the belt; we don't even
                // try for known symlinks).
                if is_dir {
                    if child_depth > cfg.max_depth {
                        walk.depth_truncated_dirs += 1;
                        walk.incomplete = true;
                    } else if stack.len() + 1 >= cfg.max_open_fds {
                        // +1 accounts for `dirfd` still open in this loop.
                        walk.fd_limited_dirs += 1;
                        walk.incomplete = true;
                    } else {
                        match fs.open_dir_at(dirfd.as_ref(), &e.name) {
                            Ok(child_fd) => {
                                stack.push((child_fd, child_rel, child_depth));
                            }
                            Err(_) => {
                                walk.open_errors += 1;
                                walk.incomplete = true;
                            }
                        }
                    }
                }
            }
            if stop {
                break;
            }
        }
    }
    Ok(walk)
}

// ---------------------------------------------------------------------------
// Stowaway verdict
// ---------------------------------------------------------------------------

/// Detailed stowaway result. `scan` is the value stamped into
/// `veto::DecisionCtx.stowaway`; the rest is diagnostic/audit material.
#[derive(Clone, Debug)]
pub struct StowawayReport {
    /// Verdict consumed by `evaluate_vetoes` (§23.5 step 13).
    pub scan: StowawayScan,
    pub walk: TreeWalk,
    /// Descendant audit folded over the same entries (veto flags +
    /// caller-supplied provenance). Respects `max_entries` /
    /// `AUDIT_PATH_CAP` via `classify::audit_tree`.
    pub audit: AuditReport,
    /// Relative paths of sacred markers (`.git` dir, `.hg`, `.svn`,
    /// `.hmcm-protect`), capped at `AUDIT_PATH_CAP`.
    pub sacred_paths: Vec<PathBuf>,
}

/// Run the full stowaway scan for `root`.
///
/// `provenance` decides whether a descendant is tool output, a recognized
/// artifact, or unrecognized user content — the same predicate the exec
/// layer supplies to `classify::audit_tree`. Pass `None` to audit veto
/// flags + sacred markers only (everything else treated as
/// `Provenance::ToolOutput`).
pub fn stowaway_scan(
    fs: &dyn FsOps,
    root: &Path,
    cfg: &StowawayConfig,
    provenance: Option<&dyn Fn(&AuditEntry) -> Provenance>,
) -> Result<StowawayReport, HmcmError> {
    let walk = walk_tree(fs, root, cfg)?;

    // Fold entries through the SAME audit machinery the classifier uses —
    // one budget, one path cap, one veto-reason vocabulary.
    let audit_entries = walk.entries.iter().map(WalkedEntry::to_audit_entry);
    let audit = match provenance {
        Some(p) => audit_tree(audit_entries, cfg.max_entries, |e| p(e)),
        None => audit_tree(audit_entries, cfg.max_entries, |_| Provenance::ToolOutput),
    };

    let mut sacred_paths: Vec<PathBuf> = Vec::new();
    let mut sacred_total: u64 = 0;
    for e in &walk.entries {
        if is_sacred_marker(&e.name, e.is_dir, e.is_symlink) {
            sacred_total += 1;
            if sacred_paths.len() < AUDIT_PATH_CAP {
                sacred_paths.push(e.rel_path.clone());
            }
        }
    }
    let _ = sacred_total; // counts beyond the cap are implied by walk stats

    let found = !sacred_paths.is_empty()
        || matches!(
            audit.status,
            AuditStatus::VetoFlagInside | AuditStatus::UnrecognizedContent
        );

    // Fail closed: anything found vetoes; an incomplete walk with nothing
    // found is BudgetExhausted (spec §23.5 — never a silent pass).
    let scan = if found {
        StowawayScan::Found
    } else if walk.incomplete || !audit.is_clean() {
        StowawayScan::BudgetExhausted
    } else {
        StowawayScan::Clean
    };

    Ok(StowawayReport {
        scan,
        walk,
        audit,
        sacred_paths,
    })
}

// ---------------------------------------------------------------------------
// Tests — fake FsOps over an in-memory tree (hmcm-testkit not required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::traits::{Fd, OpenFlags, RenameFlags, StatFs, UnlinkFlags};
    use hmcm_core::types::FsMeta;
    use hmcm_core::volume::FsCaps;
    use std::collections::HashMap;
    use std::sync::Arc;

    // -- fake fs ---------------------------------------------------------

    struct FakeFd {
        path: PathBuf,
    }
    impl Fd for FakeFd {
        fn raw(&self) -> i32 {
            -1
        }
        fn path(&self) -> &Path {
            &self.path
        }
    }

    /// dir path → child BulkEntries. Files have no children entry.
    /// `drained` emulates the getattrlistbulk cursor: each dirfd yields its
    /// entries ONCE, then empty batches (the real impl advances an
    /// internal offset per call).
    struct FakeFs {
        dirs: HashMap<PathBuf, Vec<BulkEntry>>,
        drained: std::sync::Mutex<std::collections::HashSet<PathBuf>>,
    }

    impl FakeFs {
        fn new() -> Self {
            FakeFs {
                dirs: HashMap::new(),
                drained: std::sync::Mutex::new(std::collections::HashSet::new()),
            }
        }
        fn add_dir(&mut self, path: &Path, children: Vec<BulkEntry>) {
            self.dirs.insert(path.to_path_buf(), children);
        }
        fn entry(name: &str, is_dir: bool, is_symlink: bool, flags: FsFlags) -> BulkEntry {
            BulkEntry {
                name: OsString::from(name),
                kind_hint: if is_dir {
                    EntryKind::Dir
                } else {
                    EntryKind::File
                },
                is_symlink,
                is_dir,
                logical_data_bytes: 100,
                allocated_bytes: 128,
                fs_flags: flags,
                ext_flags: None,
                mtime_ns: 1_700_000_000_000_000_000,
                ctime_ns: 1_700_000_000_000_000_000,
                ino: 1,
                dev: 1,
                nlink: 1,
                file_id: 0,
            }
        }
    }

    impl FsOps for FakeFs {
        fn open_dir_pinned(&self, canon: &Path) -> Result<SharedFd, HmcmError> {
            if self.dirs.contains_key(canon) {
                Ok(Arc::new(FakeFd {
                    path: canon.to_path_buf(),
                }))
            } else {
                Err(HmcmError::NotFound(canon.display().to_string()))
            }
        }
        fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError> {
            let p = dir.path().join(name);
            if self.dirs.contains_key(&p) {
                Ok(Arc::new(FakeFd { path: p }))
            } else {
                Err(HmcmError::NotFound(p.display().to_string()))
            }
        }
        fn bulk_entries(&self, dir: &dyn Fd, _max: usize) -> Result<Vec<BulkEntry>, HmcmError> {
            let p = dir.path().to_path_buf();
            let mut drained = self.drained.lock().unwrap();
            if drained.contains(&p) {
                return Ok(vec![]);
            }
            drained.insert(p.clone());
            Ok(self.dirs.get(&p).cloned().unwrap_or_default())
        }
        fn stat_at(&self, _d: Option<&dyn Fd>, _n: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
            unimplemented!()
        }
        fn stat_path(&self, _p: &Path) -> Result<Option<FsMeta>, HmcmError> {
            unimplemented!()
        }
        fn unlink_at(&self, _d: &dyn Fd, _n: &OsStr, _f: UnlinkFlags) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn rename_atx(
            &self,
            _s: &dyn Fd,
            _sn: &OsStr,
            _d: &dyn Fd,
            _dn: &OsStr,
            _f: RenameFlags,
        ) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn open_file_at(
            &self,
            _d: Option<&dyn Fd>,
            _p: &Path,
            _f: OpenFlags,
        ) -> Result<SharedFd, HmcmError> {
            unimplemented!()
        }
        fn fullfsync_file(&self, _f: &dyn Fd) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn fullfsync_dir(&self, _d: &dyn Fd) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn write_at(&self, _f: &dyn Fd, _b: &[u8]) -> Result<usize, HmcmError> {
            unimplemented!()
        }
        fn read_at(&self, _f: &dyn Fd, _b: &mut [u8]) -> Result<usize, HmcmError> {
            unimplemented!()
        }
        fn canonicalize(&self, p: &Path) -> Result<PathBuf, HmcmError> {
            Ok(p.to_path_buf())
        }
        fn statfs(&self, _p: &Path) -> Result<StatFs, HmcmError> {
            unimplemented!()
        }
        fn exists_lstat(&self, _p: &Path) -> Result<bool, HmcmError> {
            unimplemented!()
        }
        fn caps(&self) -> FsCaps {
            FsCaps::default()
        }
        fn probe_caps(&self) -> Result<FsCaps, HmcmError> {
            Ok(FsCaps::default())
        }
    }

    fn tree_fs() -> FakeFs {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![
                FakeFs::entry("a.txt", false, false, FsFlags::empty()),
                FakeFs::entry("sub", true, false, FsFlags::empty()),
                FakeFs::entry("link", false, true, FsFlags::empty()),
            ],
        );
        fs.add_dir(
            &root.join("sub"),
            vec![
                FakeFs::entry(".git", true, false, FsFlags::empty()),
                FakeFs::entry("f.bin", false, false, FsFlags::empty()),
            ],
        );
        fs.add_dir(&root.join("sub").join(".git"), vec![]);
        fs
    }

    #[test]
    fn clean_tree_is_clean() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![FakeFs::entry("a.txt", false, false, FsFlags::empty())],
        );
        let cfg = StowawayConfig::default();
        let rep = stowaway_scan(&fs, &root, &cfg, None).unwrap();
        assert_eq!(rep.scan, StowawayScan::Clean);
        assert!(rep.walk.complete());
        assert_eq!(rep.audit.status, AuditStatus::Clean);
        assert_eq!(rep.walk.entries.len(), 1);
        assert_eq!(rep.walk.dirs_visited, 1);
    }

    #[test]
    fn nested_git_dir_is_sacred_stowaway() {
        let fs = tree_fs();
        let rep = stowaway_scan(&fs, Path::new("/cand"), &StowawayConfig::default(), None).unwrap();
        assert_eq!(rep.scan, StowawayScan::Found);
        assert_eq!(rep.sacred_paths, vec![PathBuf::from("sub/.git")]);
    }

    #[test]
    fn git_file_is_not_sacred() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![FakeFs::entry(".git", false, false, FsFlags::empty())],
        );
        let rep = stowaway_scan(&fs, &root, &StowawayConfig::default(), None).unwrap();
        assert_eq!(rep.scan, StowawayScan::Clean);
    }

    #[test]
    fn veto_flag_descendant_fails_closed() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![FakeFs::entry("locked", false, false, FsFlags::UF_IMMUTABLE)],
        );
        let rep = stowaway_scan(&fs, &root, &StowawayConfig::default(), None).unwrap();
        assert_eq!(rep.scan, StowawayScan::Found);
        assert_eq!(rep.audit.status, AuditStatus::VetoFlagInside);
        assert!(rep.audit.veto_paths.contains(&PathBuf::from("locked")));
    }

    #[test]
    fn unrecognized_content_is_found_when_predicate_supplied() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![FakeFs::entry("notes.txt", false, false, FsFlags::empty())],
        );
        let prov = |e: &AuditEntry| {
            if e.name == "notes.txt" {
                Provenance::Unrecognized
            } else {
                Provenance::ToolOutput
            }
        };
        let rep = stowaway_scan(&fs, &root, &StowawayConfig::default(), Some(&prov)).unwrap();
        assert_eq!(rep.scan, StowawayScan::Found);
        assert_eq!(rep.audit.status, AuditStatus::UnrecognizedContent);
    }

    #[test]
    fn entry_budget_exhaustion_is_fail_closed() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        // 4 entries: a, b, sub(dir), sub/c — budget of 2 trips mid-walk.
        fs.add_dir(
            &root,
            vec![
                FakeFs::entry("a", false, false, FsFlags::empty()),
                FakeFs::entry("b", false, false, FsFlags::empty()),
                FakeFs::entry("sub", true, false, FsFlags::empty()),
            ],
        );
        fs.add_dir(
            &root.join("sub"),
            vec![FakeFs::entry("c", false, false, FsFlags::empty())],
        );
        let cfg = StowawayConfig {
            max_entries: 2,
            ..Default::default()
        };
        let rep = stowaway_scan(&fs, &root, &cfg, None).unwrap();
        assert!(rep.walk.budget_exhausted);
        assert!(!rep.walk.complete());
        // nothing sacred/vetoed/unrecognized found, but incomplete ⇒ veto
        assert_eq!(rep.scan, StowawayScan::BudgetExhausted);
    }

    #[test]
    fn depth_cap_truncation_is_fail_closed() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![FakeFs::entry("d1", true, false, FsFlags::empty())],
        );
        fs.add_dir(
            &root.join("d1"),
            vec![FakeFs::entry("d2", true, false, FsFlags::empty())],
        );
        fs.add_dir(
            &root.join("d1").join("d2"),
            vec![FakeFs::entry("x", false, false, FsFlags::empty())],
        );
        let cfg = StowawayConfig {
            max_depth: 1,
            ..Default::default()
        };
        let rep = stowaway_scan(&fs, &root, &cfg, None).unwrap();
        assert_eq!(rep.walk.depth_truncated_dirs, 1);
        assert_eq!(rep.scan, StowawayScan::BudgetExhausted);
    }

    #[test]
    fn fd_budget_limits_descents() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![
                FakeFs::entry("d1", true, false, FsFlags::empty()),
                FakeFs::entry("d2", true, false, FsFlags::empty()),
            ],
        );
        fs.add_dir(&root.join("d1"), vec![]);
        fs.add_dir(&root.join("d2"), vec![]);
        let cfg = StowawayConfig {
            max_open_fds: 2,
            ..Default::default()
        };
        let rep = stowaway_scan(&fs, &root, &cfg, None).unwrap();
        // root fd + one pending child = 2; second child is fd-limited
        assert!(rep.walk.fd_limited_dirs >= 1 || rep.walk.incomplete);
        assert_ne!(rep.scan, StowawayScan::Clean);
    }

    #[test]
    fn symlinked_dir_is_never_descended() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        // symlink to a dir: is_symlink=true, is_dir=true — must not descend
        fs.add_dir(
            &root,
            vec![FakeFs::entry("slink", true, true, FsFlags::empty())],
        );
        // even if a dir existed at that path it must not be opened
        fs.add_dir(
            &root.join("slink"),
            vec![FakeFs::entry("secret", false, false, FsFlags::empty())],
        );
        let rep = stowaway_scan(&fs, &root, &StowawayConfig::default(), None).unwrap();
        assert_eq!(rep.walk.entries.len(), 1);
        assert_eq!(rep.scan, StowawayScan::Clean);
    }

    #[test]
    fn budget_math_default_respects_classify_caps() {
        let cfg = StowawayConfig::default();
        assert_eq!(cfg.max_entries, DESCENDANT_AUDIT_MAX_ENTRIES);
        assert_eq!(cfg.max_depth, 12);
        assert_eq!(cfg.max_open_fds, 256);
        assert!(cfg.batch_size > 0);
    }

    #[test]
    fn protect_marker_at_any_depth_is_sacred() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        fs.add_dir(
            &root,
            vec![FakeFs::entry("sub", true, false, FsFlags::empty())],
        );
        fs.add_dir(
            &root.join("sub"),
            vec![FakeFs::entry(
                ".hmcm-protect",
                false,
                false,
                FsFlags::empty(),
            )],
        );
        let rep = stowaway_scan(&fs, &root, &StowawayConfig::default(), None).unwrap();
        assert_eq!(rep.scan, StowawayScan::Found);
        assert_eq!(rep.sacred_paths, vec![PathBuf::from("sub/.hmcm-protect")]);
    }

    #[test]
    fn hardlink_dedup_fields_carried_for_sweep() {
        let root = PathBuf::from("/cand");
        let mut fs = FakeFs::new();
        let mut e = FakeFs::entry("f", false, false, FsFlags::empty());
        e.ino = 42;
        e.file_id = 4242;
        e.dev = 7;
        fs.add_dir(&root, vec![e]);
        let rep = stowaway_scan(&fs, &root, &StowawayConfig::default(), None).unwrap();
        let w = &rep.walk.entries[0];
        assert_eq!(w.ino, 42);
        assert_eq!(w.file_id, 4242);
        assert_eq!(w.dev, 7);
    }
}
