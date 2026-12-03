//! fd-relative directory walker core — spec §7.3 (walker v2), §23.2
//! (iterative DFS + fd budget), §6.2 (O_NOFOLLOW_ANY / O_RESOLVE_BENEATH
//! handled inside `FsOps` impls), §44 config defaults (bead tb9).
//!
//! Invariants enforced here:
//! - **SI-14**: every syscall is fd-relative (`open_dir_at(dirfd, name)`,
//!   `bulk_entries(dirfd)`, `stat_at(dirfd, name)`, `open_dir_pinned(canon)`
//!   only for the scan root and its ≤3 display-only ancestors). Paths are
//!   NEVER reconstructed for syscalls — `canon` fields exist for display,
//!   volume resolution and classifier context ONLY.
//! - **No symlink following**: `BulkEntry::is_symlink`/kind mapping never
//!   produces a dir we descend into; `open_dir_at` uses O_NOFOLLOW_ANY in
//!   real impls (ELOOP → `DirOpenFailed`, counted as scan error).
//! - **Escape detection**: after `open_dir_at` succeeds we re-`stat_at`
//!   (dirfd, name) and require `(dev, ino, kind==Dir)` to match the bulk
//!   entry. Mismatch → `FdEscape` event + subtree skipped (fail closed).
//!   GAP: `FsOps` has no `fstat(fd)`; the name-relative re-stat is the
//!   closest contract equivalent — a swap *between* open and stat is still
//!   caught because stat_at observes the CURRENT dirent, not the opened fd.
//!   A residual same-name-swap race remains (documented best-effort, §9/§35).
//! - **Budget = coverage loss, never silence** (§21.3): depth/entry/fd/time
//!   exhaustion emits `BudgetExhausted`/`DirEntryCap` events and bumps
//!   `budget_skipped_dirs`, which `walker::WalkResult::merge_into_coverage`
//!   folds into `Coverage::subtrees_skipped_budget`.
//!
//! Pagination note (GAP): `FsOps::bulk_entries(dir, max)` has no cursor.
//! We call it with `max = remaining per-dir budget` and treat a SHORT page
//! (< max) as EOF — correct for impls that exhaust internally (hmcm-macos
//! `bulk::bulk_entries` loops until the syscall reports 0; FakeFs returns
//! all children in one shot). A hypothetical paging impl is handled by
//! looping while pages come back FULL, with a per-dir name dedup set
//! guarding restart-style impls, capped at [`MAX_BULK_PAGES_PER_DIR`].

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::traits::{BulkEntry, Fd, FsOps, SharedFd};
use hmcm_core::types::{EntryKind, FsFlags, FsMeta};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Budget constants — spec §44 "Config defaults table" (scan.* keys)
// ---------------------------------------------------------------------------

/// `scan.max_depth` (spec §44: default 64, range 8–256).
pub const DEFAULT_MAX_DEPTH: u32 = 64;
/// `scan.max_entries_per_dir` (spec §44: default 50000).
pub const DEFAULT_MAX_ENTRIES_PER_DIR: usize = 50_000;
/// `scan.max_walk_entries_per_pass` (spec §44: default 2_000_000 — this is
/// a PER-PASS budget; we apply it per `scan_root` call, i.e. per root).
pub const DEFAULT_MAX_ENTRIES_TOTAL: u64 = 2_000_000;
/// `scan.fd_budget` (spec §44/§23.2: default 256, range 64–1024).
/// Our lazy-open DFS holds at most `depth + 1` dir fds, so the EFFECTIVE
/// depth cap is `min(max_depth, fd_budget - 1)` — documented in code.
pub const DEFAULT_FD_BUDGET: usize = 256;
/// Safety cap on `bulk_entries` pages per directory (only reached by
/// paging-style impls; exhaust-in-one-call impls never loop).
pub const MAX_BULK_PAGES_PER_DIR: usize = 64;
/// Hard cap on retained `WalkEvent`s — a hostile/huge fs must not OOM the
/// event log; overflow is counted in `WalkStats::events_dropped`.
pub const MAX_EVENTS: usize = 10_000;
/// Ancestor marker lookback — spec §7.4 step 3 / §30: "ancestors ≤3".
pub const ANCESTOR_DEPTH: usize = 3;
/// Default per-pid region/mmap sweep bound passed to `ProcOps::region_paths`.
/// Region sweeps are EXPENSIVE (trait docs); 4k refs/pid is generous for
/// open-file index purposes.
pub const DEFAULT_PROC_REGION_BUDGET: usize = 4096;
/// Entry counter granularity for time-budget/cancel checks inside a
/// single directory enumeration.
const STOP_CHECK_INTERVAL: u64 = 4096;

pub(crate) const NONE: u32 = u32::MAX;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Which budget fired — carried inside `WalkEventKind::BudgetExhausted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BudgetKind {
    /// `max_depth` (or the fd-budget-derived depth cap) reached.
    MaxDepth,
    /// `max_entries_per_dir` reached inside one directory.
    MaxEntriesPerDir,
    /// `max_entries_total` reached for this `scan_root` call.
    MaxEntriesTotal,
    /// Live dir-fd count would exceed `fd_budget`.
    FdBudget,
    /// `time_budget` elapsed (monotonic clock).
    TimeBudget,
    /// `cancel` flag observed.
    Cancelled,
}

/// Walker configuration. Defaults are the spec §44 `scan.*` values.
#[derive(Clone)]
pub struct WalkConfig {
    /// Deepest directory the walker will OPEN (root = depth 0). Entries
    /// deeper than this are still RECORDED as leaf candidates.
    pub max_depth: u32,
    /// Max bulk entries recorded per directory; overflow → `DirEntryCap`
    /// event + that directory's tail is unenumerated (coverage loss).
    pub max_entries_per_dir: usize,
    /// Max total tree entries per `scan_root` call (spec per-pass budget).
    pub max_entries_total: u64,
    /// Max simultaneously-open directory fds. Effective depth cap =
    /// `min(max_depth, fd_budget - 1)` because the lazy-open DFS retains
    /// one fd per ancestor level.
    pub fd_budget: usize,
    /// Wall/monotonic time bound for the FS walk (proc sweep excluded —
    /// it has its own per-pid budgets). `None` = unbounded.
    pub time_budget: Option<Duration>,
    /// Gather `ProcPathRef`s once per scan for the open-file index.
    pub collect_proc_refs: bool,
    /// Per-pid budget passed to `ProcOps::region_paths`.
    pub proc_region_budget: usize,
    /// Cooperative cancellation (checked every [`STOP_CHECK_INTERVAL`]
    /// entries and at every directory boundary).
    pub cancel: Option<Arc<AtomicBool>>,
    /// Never-touch subtrees (policy `exclude_roots`, canonicalized).
    /// Any entry whose canonical path equals or sits under one of these
    /// is skipped entirely — not recorded, not descended (bead wse).
    pub exclude_paths: Vec<PathBuf>,
}

impl Default for WalkConfig {
    fn default() -> Self {
        WalkConfig {
            max_depth: DEFAULT_MAX_DEPTH,
            max_entries_per_dir: DEFAULT_MAX_ENTRIES_PER_DIR,
            max_entries_total: DEFAULT_MAX_ENTRIES_TOTAL,
            fd_budget: DEFAULT_FD_BUDGET,
            time_budget: None,
            collect_proc_refs: true,
            proc_region_budget: DEFAULT_PROC_REGION_BUDGET,
            cancel: None,
            exclude_paths: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Events — anomalies + budget exhaustion (coverage, not silence)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WalkEventKind {
    /// A budget cap fired. `path` = directory/context where first seen.
    BudgetExhausted {
        budget: BudgetKind,
    },
    /// One directory hit `max_entries_per_dir` — its tail is unenumerated.
    DirEntryCap {
        limit: usize,
    },
    /// `open_dir_at` failed for a recorded dir entry (ELOOP race, EPERM,
    /// ENOTDIR, …). Subtree skipped; counted in `scan_errors`.
    DirOpenFailed {
        error: String,
    },
    /// `bulk_entries` failed mid/post enumeration. Partial dir recorded.
    DirEnumFailed {
        error: String,
    },
    /// Dir entry carries HARD_VETO_FLAGS — never descended (spec §7.3:
    /// "record FsMeta; continue — never open content").
    HardVetoFlags {
        flags: FsFlags,
    },
    /// Post-open `(dev, ino[, kind])` verification failed — possible fd
    /// escape / dirent swap. Subtree skipped; counted in `fd_escapes`.
    FdEscape {
        expected_dev: u64,
        expected_ino: u64,
        found_dev: u64,
        found_ino: u64,
    },
    /// `stat_at` verification itself failed — fail closed, subtree skipped.
    StatVerifyFailed {
        error: String,
    },
    /// Entry's effective volume discriminator differs from its parent —
    /// a mount boundary inside the walked tree (spec §7.3: compare
    /// volume per subtree, not st_dev).
    CrossVolume {
        dev: u64,
    },
    /// An above-root ancestor directory (display context only) could not
    /// be enumerated — ancestor marker context degraded, walk continues.
    AncestorEnumFailed {
        error: String,
    },
    /// Process-table or per-pid sweep failures (coverage accounting).
    ProcListFailed {
        error: String,
    },
    ProcPathFailed {
        pid: u32,
        error: String,
    },
    ProcRegionFailed {
        pid: u32,
        error: String,
    },
    /// Entry skipped because its canonical path is under
    /// `WalkConfig::exclude_paths` — policy never-touch subtree.
    Excluded,
}

/// One walk anomaly/budget event. `path` is the CANONICAL display path —
/// never used for syscalls.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalkEvent {
    pub kind: WalkEventKind,
    pub path: PathBuf,
    pub depth: u32,
}

// ---------------------------------------------------------------------------
// Internal walk state
// ---------------------------------------------------------------------------

/// Per-entry record. `agg_*` fields are seeded with SELF values at record
/// time; [`aggregate`] folds children into parents in one reverse pass
/// (entries are stored in DFS preorder ⇒ parent index < child index).
pub(crate) struct WalkedEntry {
    pub name: OsString,
    /// Canonical display path (realpath root + lexical descent). NEVER
    /// used for syscalls — display/volume/classify context only.
    pub canon: PathBuf,
    pub parent: u32,
    pub depth: u32,
    pub kind: EntryKind,
    // ---- self metadata (BulkEntry / root FsMeta)
    pub fs_flags: FsFlags,
    pub ext_flags: Option<u64>,
    pub logical_data_bytes: u64,
    pub allocated_bytes: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    /// Effective volume discriminator: `dev`, or parent's when `dev == 0`
    /// (unknown). GAP: `BulkEntry` carries no `volume_id`; `dev` is the
    /// only per-entry volume signal the trait surface provides.
    pub vol_dev: u64,
    pub nlink: u32,
    pub file_id: u64,
    // ---- tree links
    pub first_child: u32,
    pub next_sibling: u32,
    // ---- subtree aggregates (self + descendants after `aggregate`)
    pub agg_size: u64,
    pub agg_alloc: u64,
    pub agg_entries: u64,
    /// kind == File count only (symlinks/other excluded — documented).
    pub agg_files: u64,
    pub agg_flags: FsFlags,
    /// Max mtime_ns over File-kind descendants (i64::MIN = none).
    pub agg_newest_mtime: i64,
    /// Longest descendant chain BELOW self (-1 sentinel pre-pass, ≥0 after).
    pub agg_height: i32,
    pub agg_has_git: bool,
    pub agg_has_cargo_toml: bool,
    pub agg_has_package_json: bool,
    pub agg_has_pyvenv_cfg: bool,
    pub agg_has_cachedir_tag: bool,
    pub agg_has_lockfile: bool,
}

/// Structural-marker basenames (spec §7.4 step 6 / §30 required_markers).
/// Compared ASCII-case-insensitively (APFS default volume is
/// case-insensitive; classifier lowercases the same way).
fn name_markers(name: &OsStr) -> (bool, bool, bool, bool, bool, bool) {
    let Some(s) = name.to_str() else {
        return (false, false, false, false, false, false);
    };
    let is = |pat: &str| s.eq_ignore_ascii_case(pat);
    let has_git = is(".git");
    let has_cargo_toml = is("Cargo.toml");
    let has_package_json = is("package.json");
    let has_pyvenv_cfg = is("pyvenv.cfg");
    let has_cachedir_tag = is("CACHEDIR.TAG");
    let has_lockfile = [
        "Cargo.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Podfile.lock",
        "Gemfile.lock",
        "poetry.lock",
        "uv.lock",
        "go.sum",
        "composer.lock",
        "Package.resolved",
        "flake.lock",
        "deno.lock",
    ]
    .iter()
    .any(|p| is(p));
    (
        has_git,
        has_cargo_toml,
        has_package_json,
        has_pyvenv_cfg,
        has_cachedir_tag,
        has_lockfile,
    )
}

/// `BulkEntry` → `EntryKind`. `is_symlink` is authoritative for the
/// never-follow rule; `kind_hint` is only a hint (trait docs).
fn bulk_kind(e: &BulkEntry) -> EntryKind {
    if e.is_symlink {
        EntryKind::Symlink
    } else if e.is_dir {
        EntryKind::Dir
    } else {
        match e.kind_hint {
            EntryKind::File => EntryKind::File,
            EntryKind::Dir => EntryKind::Dir,
            EntryKind::Symlink => EntryKind::Symlink,
            EntryKind::Other => EntryKind::Other,
        }
    }
}

impl WalkedEntry {
    fn from_bulk(e: &BulkEntry, parent: u32, depth: u32, vol_dev: u64) -> Self {
        let kind = bulk_kind(e);
        let (hg, hc, hp, hv, ht, hl) = name_markers(&e.name);
        WalkedEntry {
            name: e.name.clone(),
            canon: PathBuf::new(), // filled by caller (needs parent canon)
            parent,
            depth,
            kind,
            fs_flags: e.fs_flags,
            ext_flags: e.ext_flags,
            logical_data_bytes: e.logical_data_bytes,
            allocated_bytes: e.allocated_bytes,
            mtime_ns: e.mtime_ns,
            ctime_ns: e.ctime_ns,
            ino: e.ino,
            dev: e.dev,
            vol_dev,
            nlink: e.nlink,
            file_id: e.file_id,
            first_child: NONE,
            next_sibling: NONE,
            agg_size: e.logical_data_bytes,
            agg_alloc: e.allocated_bytes,
            agg_entries: 1,
            agg_files: if kind == EntryKind::File { 1 } else { 0 },
            agg_flags: e.fs_flags,
            agg_newest_mtime: if kind == EntryKind::File && e.mtime_ns > 0 {
                e.mtime_ns
            } else {
                i64::MIN
            },
            agg_height: -1,
            agg_has_git: hg,
            agg_has_cargo_toml: hc,
            agg_has_package_json: hp,
            agg_has_pyvenv_cfg: hv,
            agg_has_cachedir_tag: ht,
            agg_has_lockfile: hl,
        }
    }

    fn from_meta_root(name: OsString, canon: PathBuf, meta: &FsMeta) -> Self {
        let kind = if meta.kind == EntryKind::Dir {
            EntryKind::Dir
        } else {
            meta.kind
        };
        let (hg, hc, hp, hv, ht, hl) = name_markers(&name);
        WalkedEntry {
            name,
            canon,
            parent: NONE,
            depth: 0,
            kind,
            fs_flags: meta.fs_flags,
            ext_flags: meta.ext_flags,
            logical_data_bytes: meta.logical_data_bytes,
            allocated_bytes: meta.allocated_bytes,
            mtime_ns: meta.mtime_ns,
            ctime_ns: meta.ctime_ns,
            ino: meta.ino,
            dev: meta.dev,
            vol_dev: meta.dev,
            nlink: meta.nlink,
            file_id: meta.file_id,
            first_child: NONE,
            next_sibling: NONE,
            agg_size: meta.logical_data_bytes,
            agg_alloc: meta.allocated_bytes,
            agg_entries: 1,
            agg_files: if kind == EntryKind::File { 1 } else { 0 },
            agg_flags: meta.fs_flags,
            agg_newest_mtime: if kind == EntryKind::File && meta.mtime_ns > 0 {
                meta.mtime_ns
            } else {
                i64::MIN
            },
            agg_height: -1,
            agg_has_git: hg,
            agg_has_cargo_toml: hc,
            agg_has_package_json: hp,
            agg_has_pyvenv_cfg: hv,
            agg_has_cachedir_tag: ht,
            agg_has_lockfile: hl,
        }
    }
}

/// Single reverse pass folding each entry's subtree aggregate into its
/// parent. Requires DFS-preorder storage (parent index < child index) —
/// guaranteed by the walker's recording order.
pub(crate) fn aggregate(entries: &mut [WalkedEntry]) {
    for i in (0..entries.len()).rev() {
        if entries[i].agg_height < 0 {
            entries[i].agg_height = 0;
        }
        let height = entries[i].agg_height;
        let p = entries[i].parent;
        if p == NONE {
            continue;
        }
        let pi = p as usize;
        debug_assert!(pi < i, "parent must precede child in preorder");
        // pi < i ⇒ disjoint slices via split_at_mut.
        let (head, tail) = entries.split_at_mut(i);
        let e = &tail[0];
        let pe = &mut head[pi];
        pe.agg_size += e.agg_size;
        pe.agg_alloc += e.agg_alloc;
        pe.agg_entries += e.agg_entries;
        pe.agg_files += e.agg_files;
        pe.agg_flags |= e.agg_flags;
        pe.agg_newest_mtime = pe.agg_newest_mtime.max(e.agg_newest_mtime);
        pe.agg_height = pe.agg_height.max(height + 1);
        pe.agg_has_git |= e.agg_has_git;
        pe.agg_has_cargo_toml |= e.agg_has_cargo_toml;
        pe.agg_has_package_json |= e.agg_has_package_json;
        pe.agg_has_pyvenv_cfg |= e.agg_has_pyvenv_cfg;
        pe.agg_has_cachedir_tag |= e.agg_has_cachedir_tag;
        pe.agg_has_lockfile |= e.agg_has_lockfile;
    }
}

// ---------------------------------------------------------------------------
// fd accounting — live dir-fd counter for `fd_budget` enforcement
// ---------------------------------------------------------------------------

/// RAII wrapper counting DISTINCT open dir fds in `live`. `Clone`
/// shares the same underlying fd — it bumps a per-fd refcount, NOT
/// `live`, so N pending `OpenChild` tasks on one parent still count as
/// ONE open fd (the OS reality `fd_budget` bounds). `live` decrements
/// only when the last clone drops.
struct FdState {
    refs: AtomicUsize,
}

struct CountedFd {
    inner: SharedFd,
    state: Arc<FdState>,
    live: Arc<AtomicUsize>,
}

impl CountedFd {
    fn wrap(inner: SharedFd, live: Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        CountedFd {
            inner,
            state: Arc::new(FdState {
                refs: AtomicUsize::new(1),
            }),
            live,
        }
    }
}

impl Clone for CountedFd {
    fn clone(&self) -> Self {
        self.state.refs.fetch_add(1, Ordering::SeqCst);
        CountedFd {
            inner: self.inner.clone(),
            state: self.state.clone(),
            live: self.live.clone(),
        }
    }
}

impl Drop for CountedFd {
    fn drop(&mut self) {
        if self.state.refs.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl std::ops::Deref for CountedFd {
    type Target = dyn Fd + 'static;
    fn deref(&self) -> &Self::Target {
        &*self.inner
    }
}

// ---------------------------------------------------------------------------
// Walk statistics
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct WalkStats {
    /// Tree entries recorded (incl. root; excludes above-root ancestor
    /// context names, which are not tree entries).
    pub entries_seen: u64,
    /// Successful `open_dir_pinned`/`open_dir_at` calls.
    pub dirs_opened: u64,
    /// Directories/subtrees skipped due to budget or mid-walk stop —
    /// folds into `Coverage::subtrees_skipped_budget`.
    pub budget_skipped_dirs: u64,
    /// Open/enum/stat-verify failures — folds into
    /// `Coverage::subtrees_scan_error`.
    pub scan_errors: u64,
    /// `(dev,ino)` mismatches on post-open verification.
    pub fd_escapes: u64,
    /// Peak simultaneous open dir fds observed.
    pub fd_peak: u32,
    /// First/primary budget stop reason, if the walk halted early.
    pub stop: Option<BudgetKind>,
    /// Entries skipped by `exclude_paths` (enumerated but never recorded).
    pub excluded_entries: u64,
    /// Events dropped at [`MAX_EVENTS`].
    pub events_dropped: u64,
}

// ---------------------------------------------------------------------------
// Walk tasks
// ---------------------------------------------------------------------------

enum Task {
    /// Enumerate `dir`'s children via `bulk_entries`, record them, and
    /// queue `OpenChild` for each eligible subdir.
    Enumerate { fd: CountedFd, dir: u32 },
    /// Lazily open a recorded subdir relative to its parent fd, verify
    /// identity, then queue `Enumerate`. Lazy-open keeps live fds ≈
    /// depth (≤ fd_budget) even for pathologically wide directories.
    OpenChild {
        parent: CountedFd,
        name: OsString,
        child: u32,
    },
}

/// Result of [`walk_tree`].
pub(crate) struct WalkTree {
    /// DFS-preorder entries; index 0 = root.
    pub entries: Vec<WalkedEntry>,
    /// Names within each of up to [`ANCESTOR_DEPTH`] ancestors ABOVE the
    /// root (nearest first), padded with empty lists. Display/classify
    /// context only — collected via `open_dir_pinned` + one bounded
    /// `bulk_entries` each; failures yield empty lists + event.
    pub above_root_names: Vec<Arc<Vec<OsString>>>,
}

fn emit(
    events: &mut Vec<WalkEvent>,
    stats: &mut WalkStats,
    kind: WalkEventKind,
    path: &Path,
    depth: u32,
) {
    if events.len() >= MAX_EVENTS {
        stats.events_dropped += 1;
        return;
    }
    events.push(WalkEvent {
        kind,
        path: path.to_path_buf(),
        depth,
    });
}

/// Crate-visible event emitter for sibling modules (proc sweep lives in
/// `walker.rs`).
pub(crate) fn emit_pub(
    events: &mut Vec<WalkEvent>,
    stats: &mut WalkStats,
    kind: WalkEventKind,
    path: &Path,
    depth: u32,
) {
    emit(events, stats, kind, path, depth);
}

fn is_dot_name(name: &OsStr) -> bool {
    name == "." || name == ".."
}

/// Enumerate ONE directory's entry names for ancestor context (display
/// only). Single bounded `bulk_entries` call; `.``/`..` filtered.
fn collect_dir_names(
    fs: &dyn FsOps,
    dir_canon: &Path,
    max_entries: usize,
    live: &Arc<AtomicUsize>,
) -> Result<Vec<OsString>, HmcmError> {
    let fd = CountedFd::wrap(fs.open_dir_pinned(dir_canon)?, live.clone());
    let batch = fs.bulk_entries(&*fd, max_entries.max(1))?;
    Ok(batch
        .into_iter()
        .map(|e| e.name)
        .filter(|n| !is_dot_name(n))
        .collect())
}

/// The fd-relative walk itself. `root_meta` must describe `canon_root`
/// (caller obtains via `stat_path`); the root fd is opened pinned here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_tree(
    fs: &dyn FsOps,
    canon_root: &Path,
    root_meta: &FsMeta,
    cfg: &WalkConfig,
    clock: &dyn Clock,
    events: &mut Vec<WalkEvent>,
    stats: &mut WalkStats,
) -> Result<WalkTree, HmcmError> {
    let live = Arc::new(AtomicUsize::new(0));
    // Canonicalize exclude paths once per walk — callers may pass
    // unresolved paths (e.g. /tmp vs /private/tmp); child_canon is
    // built from the canonical root so compares must be canonical too.
    let excludes: Vec<PathBuf> = cfg
        .exclude_paths
        .iter()
        .map(|x| fs.canonicalize(x).unwrap_or_else(|_| x.clone()))
        .collect();
    let mut entries: Vec<WalkedEntry> = Vec::with_capacity(1024);
    let mut tails: Vec<u32> = Vec::with_capacity(1024);
    let mut stack: Vec<Task> = Vec::new();
    let mut notified_budgets: HashSet<BudgetKind> = HashSet::new();
    let mut cross_volume_seen: HashSet<u64> = HashSet::new();

    let deadline = cfg.time_budget.map(|d| {
        clock
            .mono_ms()
            .saturating_add(d.as_millis().min(u64::MAX as u128) as u64)
    });
    // Lazy-open DFS holds ≤ depth+1 fds ⇒ effective depth respects fd_budget.
    let eff_max_depth = cfg.max_depth.min(cfg.fd_budget.saturating_sub(1) as u32);

    // -- root entry (index 0) ------------------------------------------------
    let root_name = canon_root
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| canon_root.as_os_str().to_os_string());
    entries.push(WalkedEntry::from_meta_root(
        root_name,
        canon_root.to_path_buf(),
        root_meta,
    ));
    tails.push(NONE);
    stats.entries_seen = 1;

    // -- above-root ancestor name context (≤3, display only) ---------------
    let mut above_root_names: Vec<Arc<Vec<OsString>>> = Vec::with_capacity(ANCESTOR_DEPTH);
    let anc_paths: Vec<PathBuf> = canon_root
        .ancestors()
        .skip(1)
        .take(ANCESTOR_DEPTH)
        .map(Path::to_path_buf)
        .collect();
    for anc in anc_paths {
        match collect_dir_names(fs, &anc, cfg.max_entries_per_dir, &live) {
            Ok(names) => above_root_names.push(Arc::new(names)),
            Err(e) => {
                emit(
                    events,
                    stats,
                    WalkEventKind::AncestorEnumFailed {
                        error: e.to_string(),
                    },
                    &anc,
                    0,
                );
                above_root_names.push(Arc::new(Vec::new()));
            }
        }
    }
    while above_root_names.len() < ANCESTOR_DEPTH {
        above_root_names.push(Arc::new(Vec::new()));
    }

    // -- root fd -------------------------------------------------------------
    // A scan root that IS an exclude root (or nested under one) records
    // only the root entry — no enumeration, no descent.
    let root_excluded = excludes.iter().any(|x| canon_root.starts_with(x));
    if root_excluded {
        stats.excluded_entries += 1;
        emit(
            events,
            stats,
            WalkEventKind::Excluded,
            canon_root,
            0,
        );
    }
    let root_fd = CountedFd::wrap(fs.open_dir_pinned(canon_root)?, live.clone());
    stats.dirs_opened += 1;
    stats.fd_peak = stats.fd_peak.max(live.load(Ordering::SeqCst) as u32);
    if !root_excluded {
        stack.push(Task::Enumerate {
            fd: root_fd,
            dir: 0,
        });
    }

    // Tree links are u32 indices — hard ceiling regardless of config.
    let entry_cap = cfg.max_entries_total.min(u32::MAX as u64 - 1);
    let mut stop: Option<BudgetKind> = None;
    // Set `stop` once and emit the BudgetExhausted event exactly once per kind.
    macro_rules! set_stop {
        ($kind:expr, $path:expr, $depth:expr) => {{
            if stop.is_none() {
                stop = Some($kind);
                stats.stop = Some($kind);
            }
            if notified_budgets.insert($kind) {
                emit(
                    events,
                    stats,
                    WalkEventKind::BudgetExhausted { budget: $kind },
                    $path,
                    $depth,
                );
            }
        }};
    }

    // Per-subtree budget note (MaxDepth / FdBudget): emits the event once
    // per kind but does NOT halt the walk — other subtrees continue.
    macro_rules! note_budget {
        ($kind:expr, $path:expr, $depth:expr) => {{
            if notified_budgets.insert($kind) {
                emit(
                    events,
                    stats,
                    WalkEventKind::BudgetExhausted { budget: $kind },
                    $path,
                    $depth,
                );
            }
        }};
    }

    'outer: while let Some(task) = stack.pop() {
        // Global stop → unwind; every remaining dir task is skipped coverage.
        if let Some(_k) = stop {
            for t in stack.drain(..) {
                if matches!(t, Task::Enumerate { .. } | Task::OpenChild { .. }) {
                    stats.budget_skipped_dirs += 1;
                }
            }
            // `task` itself was popped — count it too if it was dir work.
            if matches!(task, Task::Enumerate { .. } | Task::OpenChild { .. }) {
                stats.budget_skipped_dirs += 1;
            }
            break;
        }
        // Time budget + cooperative cancel (cheap checks per task).
        if let Some(d) = deadline {
            if clock.mono_ms() > d {
                set_stop!(BudgetKind::TimeBudget, canon_root, 0);
                continue;
            }
        }
        if let Some(c) = &cfg.cancel {
            if c.load(Ordering::Relaxed) {
                set_stop!(BudgetKind::Cancelled, canon_root, 0);
                continue;
            }
        }
        stats.fd_peak = stats.fd_peak.max(live.load(Ordering::SeqCst) as u32);

        match task {
            Task::OpenChild {
                parent,
                name,
                child,
            } => {
                let child_idx = child as usize;
                let (canon, depth) = {
                    let e = &entries[child_idx];
                    (e.canon.clone(), e.depth)
                };
                match fs.open_dir_at(&*parent, &name) {
                    Ok(raw) => {
                        let fd = CountedFd::wrap(raw, live.clone());
                        stats.dirs_opened += 1;
                        stats.fd_peak = stats.fd_peak.max(live.load(Ordering::SeqCst) as u32);
                        // Escape verification: re-stat (dirfd,name); the
                        // CURRENT dirent must still be the same (dev,ino) dir
                        // the bulk enumeration reported.
                        match fs.stat_at(Some(&*parent), &name) {
                            Ok(Some(meta)) => {
                                let e = &entries[child_idx];
                                let same_id = meta.dev == e.dev && meta.ino == e.ino;
                                let same_kind = meta.kind == EntryKind::Dir;
                                let still_clean =
                                    !meta.fs_flags.intersects(hmcm_core::types::HARD_VETO_FLAGS);
                                if same_id && same_kind && still_clean {
                                    stack.push(Task::Enumerate { fd, dir: child });
                                } else {
                                    stats.fd_escapes += 1;
                                    emit(
                                        events,
                                        stats,
                                        WalkEventKind::FdEscape {
                                            expected_dev: e.dev,
                                            expected_ino: e.ino,
                                            found_dev: meta.dev,
                                            found_ino: meta.ino,
                                        },
                                        &canon,
                                        depth,
                                    );
                                    // fd dropped here — never descended.
                                }
                            }
                            Ok(None) => {
                                stats.scan_errors += 1;
                                emit(
                                    events,
                                    stats,
                                    WalkEventKind::StatVerifyFailed {
                                        error: "entry vanished between bulk and stat".into(),
                                    },
                                    &canon,
                                    depth,
                                );
                            }
                            Err(e) => {
                                stats.scan_errors += 1;
                                emit(
                                    events,
                                    stats,
                                    WalkEventKind::StatVerifyFailed {
                                        error: e.to_string(),
                                    },
                                    &canon,
                                    depth,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        stats.scan_errors += 1;
                        emit(
                            events,
                            stats,
                            WalkEventKind::DirOpenFailed {
                                error: e.to_string(),
                            },
                            &canon,
                            depth,
                        );
                    }
                }
            }

            Task::Enumerate { fd, dir } => {
                let dir_idx = dir as usize;
                let (dir_canon, dir_depth, dir_entries_start) = {
                    let e = &entries[dir_idx];
                    (e.canon.clone(), e.depth, entries.len())
                };
                let mut dir_recorded = 0usize;
                let mut pages = 0usize;
                // Lazy dedup set — only built if a SECOND page arrives
                // (guards restart-style impls; normal case pays nothing).
                let mut seen: Option<HashSet<OsString>> = None;
                let mut interrupted = false;
                // Child opens deferred until this dir's enumeration ends —
                // pushed reversed so DFS visits children in order.
                let mut pending: Vec<Task> = Vec::new();

                'pages: loop {
                    pages += 1;
                    if pages > MAX_BULK_PAGES_PER_DIR {
                        // Each cap site breaks immediately ⇒ at most one
                        // DirEntryCap per directory.
                        emit(
                            events,
                            stats,
                            WalkEventKind::DirEntryCap {
                                limit: cfg.max_entries_per_dir,
                            },
                            &dir_canon,
                            dir_depth,
                        );
                        break;
                    }
                    if stop.is_some() {
                        interrupted = true;
                        break 'pages;
                    }
                    let remaining_dir = cfg.max_entries_per_dir.saturating_sub(dir_recorded);
                    if remaining_dir == 0 {
                        emit(
                            events,
                            stats,
                            WalkEventKind::DirEntryCap {
                                limit: cfg.max_entries_per_dir,
                            },
                            &dir_canon,
                            dir_depth,
                        );
                        break;
                    }
                    let want = remaining_dir;
                    let batch = match fs.bulk_entries(&*fd, want) {
                        Ok(b) => b,
                        Err(e) => {
                            stats.scan_errors += 1;
                            emit(
                                events,
                                stats,
                                WalkEventKind::DirEnumFailed {
                                    error: e.to_string(),
                                },
                                &dir_canon,
                                dir_depth,
                            );
                            break;
                        }
                    };
                    if batch.is_empty() {
                        break;
                    }
                    let batch_len = batch.len();
                    let mut new_in_batch = 0usize;
                    // Second+ page ⇒ build dedup set from already-recorded
                    // entries of THIS dir (they are contiguous in preorder).
                    if pages > 1 && seen.is_none() {
                        let mut s = HashSet::with_capacity(dir_recorded);
                        for e in &entries[dir_entries_start..] {
                            if e.parent == dir {
                                s.insert(e.name.clone());
                            }
                        }
                        seen = Some(s);
                    }
                    for e in batch {
                        if is_dot_name(&e.name) {
                            continue;
                        }
                        if let Some(s) = &seen {
                            if !s.contains(&e.name) {
                                // genuinely new on a later page — fine
                            } else {
                                continue; // restart-style impl replay
                            }
                        }
                        // Global per-pass entry budget.
                        if stats.entries_seen >= entry_cap {
                            set_stop!(BudgetKind::MaxEntriesTotal, &dir_canon, dir_depth);
                            interrupted = true;
                            break 'pages;
                        }
                        // Time/cancel granularity inside huge dirs.
                        if stats.entries_seen & (STOP_CHECK_INTERVAL - 1) == 0 {
                            if let Some(d) = deadline {
                                if clock.mono_ms() > d {
                                    set_stop!(BudgetKind::TimeBudget, &dir_canon, dir_depth);
                                    interrupted = true;
                                    break 'pages;
                                }
                            }
                            if let Some(c) = &cfg.cancel {
                                if c.load(Ordering::Relaxed) {
                                    set_stop!(BudgetKind::Cancelled, &dir_canon, dir_depth);
                                    interrupted = true;
                                    break 'pages;
                                }
                            }
                        }

                        new_in_batch += 1;
                        let idx = entries.len() as u32;
                        let child_depth = dir_depth + 1;
                        let child_canon = dir_canon.join(&e.name);
                        let parent_vol_dev = entries[dir_idx].vol_dev;
                        let vol_dev = if e.dev == 0 { parent_vol_dev } else { e.dev };
                        let kind = bulk_kind(&e);
                        let has_veto = e.has_hard_veto();
                        // exclude_roots (bead wse): never-touch paths are
                        // skipped BEFORE recording — no candidate, no
                        // descent. Enumeration bandwidth still counts
                        // toward dir/global budgets (honest coverage).
                        if excludes.iter().any(|x| child_canon.starts_with(x)) {
                            stats.excluded_entries += 1;
                            stats.entries_seen += 1;
                            dir_recorded += 1;
                            emit(
                                events,
                                stats,
                                WalkEventKind::Excluded,
                                &child_canon,
                                child_depth,
                            );
                            continue;
                        }
                        let mut we = WalkedEntry::from_bulk(&e, dir, child_depth, vol_dev);
                        we.canon = child_canon.clone();
                        // sibling linked-list append (tails parallel to entries)
                        let p = dir_idx;
                        if entries[p].first_child == NONE {
                            entries[p].first_child = idx;
                        }
                        let t = tails[p];
                        if t != NONE {
                            entries[t as usize].next_sibling = idx;
                        }
                        tails[p] = idx;
                        entries.push(we);
                        tails.push(NONE);
                        stats.entries_seen += 1;
                        dir_recorded += 1;

                        // Cross-volume boundary detection (once per dev).
                        if vol_dev != 0
                            && vol_dev != parent_vol_dev
                            && cross_volume_seen.insert(vol_dev)
                        {
                            emit(
                                events,
                                stats,
                                WalkEventKind::CrossVolume { dev: vol_dev },
                                &child_canon,
                                child_depth,
                            );
                        }

                        // Recursion decision — dirs only, never symlinks.
                        // `e.is_dir` re-checked: kind_hint alone must not
                        // qualify (it's only a hint per trait docs).
                        if kind == EntryKind::Dir && e.is_dir {
                            if has_veto {
                                emit(
                                    events,
                                    stats,
                                    WalkEventKind::HardVetoFlags { flags: e.fs_flags },
                                    &child_canon,
                                    child_depth,
                                );
                            } else if child_depth > eff_max_depth {
                                // Per-subtree skip — walk continues elsewhere.
                                stats.budget_skipped_dirs += 1;
                                note_budget!(BudgetKind::MaxDepth, &child_canon, child_depth);
                            } else if live.load(Ordering::SeqCst) >= cfg.fd_budget {
                                stats.budget_skipped_dirs += 1;
                                note_budget!(BudgetKind::FdBudget, &child_canon, child_depth);
                            } else {
                                pending.push(Task::OpenChild {
                                    parent: fd.clone(),
                                    name: e.name.clone(),
                                    child: idx,
                                });
                            }
                        }
                    }
                    // Short page (< want) or a fully-replayed page ⇒ EOF.
                    if batch_len < want || new_in_batch == 0 {
                        break;
                    }
                }
                if interrupted {
                    // The current dir's unenumerated tail is coverage loss.
                    stats.budget_skipped_dirs += 1;
                }
                for t in pending.drain(..).rev() {
                    stack.push(t);
                }
                continue 'outer;
            }
        }
    }

    Ok(WalkTree {
        entries,
        above_root_names,
    })
}
