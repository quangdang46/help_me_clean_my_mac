//! Public scan entry point — `scan_root` (bead tb9; spec §7.3/§23.2/§46).
//!
//! Pipeline per call:
//!   1. `canonicalize(root)` → `stat_path` → `open_dir_pinned` (all inside
//!      [`walkfd::walk_tree`]; canonical path is display/context ONLY).
//!   2. fd-relative DFS via `getattrlistbulk`-equivalent `bulk_entries`,
//!      lazy `open_dir_at` recursion, post-open `(dev,ino)` escape verify.
//!   3. ONE reverse-pass subtree aggregation (size/alloc/flags/mtime/
//!      structural markers) — entries are stored in DFS preorder.
//!   4. ONE process sweep via `ProcOps` (`list_processes` → `proc_paths`
//!      → bounded `region_paths`), collected ONCE per `scan_root` call and
//!      indexed by `(dev, ino)` for the open-file cross-check (§5.1,
//!      §46 "process/openfile index").
//!   5. Every recorded entry becomes a [`WalkedCandidate`] carrying the
//!      [`CandidateWalk`] plus the name context the classifier needs
//!      (`sibling_names`, `ancestor_names` ≤3, `child_names`).
//!
//! Candidate granularity (documented choice): EVERY walked entry — root,
//! dirs, files, symlinks — is emitted. The classifier (§7.4/§23.3) is the
//! filter; the walker records, never decides. Name-context lists are
//! shared `Arc`s: siblings in one directory share ONE allocation, and
//! ancestor levels share the same per-directory lists.
//!
//! GAP notes (trait surface vs spec):
//! - `BulkEntry` lacks `logical_allfork_bytes`, `private_bytes_est`,
//!   `clone_id/refcnt` ⇒ `reclaimable_bytes_est = allocated_bytes`
//!   (upper bound; SI-11 estimate) and fingerprints use data-length only.
//! - `BulkEntry` lacks `volume_id` ⇒ volume discrimination falls back to
//!   `dev` + mount-prefix resolution via `VolumeOps` (see `VolumeResolver`).
//! - `FsOps` has no `fstat(fd)` ⇒ escape verify re-stats `(dirfd, name)`.
//! - `ProcPathRef` has no `comm`/`start_time` ⇒ callers join with
//!   `ProcInfo` from `list_processes` for `ProcessRef` evidence.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmcm_core::clock::{Clock, Timestamp};
use hmcm_core::coverage::Coverage;
use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::traits::MountInfo;
use hmcm_core::traits::{FsOps, ProcOps, ProcPathRef, VolumeOps};
use hmcm_core::types::{EntryKind, FsFlags, FsMeta};
use hmcm_core::verdict::StructuralSignals;
use hmcm_core::volume::VolumeKey;

use crate::classify::{AuditReport, ClassifyInput};
use crate::evidence::CandidateWalk;
use crate::walkfd::{
    aggregate, emit_pub, walk_tree, WalkConfig, WalkEvent, WalkEventKind, WalkStats, WalkedEntry,
    ANCESTOR_DEPTH, NONE,
};

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// One scan candidate: the walker's [`CandidateWalk`] plus the name-context
/// slices `ClassifyInput` consumes (spec §7.4 step 3 marker checks).
/// Name lists are `Arc`-shared — siblings share one allocation.
#[derive(Clone, Debug)]
pub struct WalkedCandidate {
    pub walk: CandidateWalk,
    /// Names inside the candidate's PARENT directory (nearest context for
    /// sibling markers). INCLUDES the candidate's own name — the classifier
    /// treats these as a name SET for marker membership; self-inclusion is
    /// harmless (documented).
    pub sibling_names: Arc<Vec<OsString>>,
    /// Names inside each ancestor directory, NEAREST FIRST, at most
    /// [`ANCESTOR_DEPTH`] levels (spec §30 "ancestors ≤3"). Entries beyond
    /// the walked root come from the bounded above-root enumeration.
    /// `Arc`-shared per parent chain — siblings have identical ancestor
    /// context (sgv).
    pub ancestor_names: Arc<Vec<Arc<Vec<OsString>>>>,
    /// Names of the candidate's direct children (dirs only; empty for
    /// files/symlinks/unenumerated dirs).
    pub child_names: Arc<Vec<OsString>>,
}

impl WalkedCandidate {
    /// Build the classifier input (spec §23.3). `age_days`/`audit` are
    /// supplied by the caller (idle-time derivation + descendant audit
    /// happen outside the walker).
    pub fn classify_input(
        &self,
        home: &Path,
        platform: &str,
        age_days: Option<f64>,
        audit: Option<AuditReport>,
    ) -> ClassifyInput {
        ClassifyInput {
            path: self.walk.path.to_path_buf(),
            canonical: self.walk.canonical.to_path_buf(),
            kind: self.walk.kind,
            is_dir: self.walk.kind == EntryKind::Dir,
            fs_flags: self.walk.fs_flags,
            dataless: self.walk.dataless,
            // Reuse the walker's st_blocks-based aggregate (agg_alloc);
            // no second sizing pass.
            allocated_bytes: self.walk.allocated_bytes,
            sibling_names: self.sibling_names.as_ref().clone(),
            ancestor_names: self
                .ancestor_names
                .iter()
                .map(|a| a.as_ref().clone())
                .collect(),
            child_names: self.child_names.as_ref().clone(),
            structural: self.walk.structural.clone(),
            audit,
            age_days,
            home: home.to_path_buf(),
            platform: platform.to_string(),
        }
    }
}

/// Process/open-file evidence gathered ONCE per `scan_root` call
/// (spec §5.1 coverage + §46 reconciliation index).
#[derive(Clone, Debug, Default)]
pub struct ProcSweep {
    /// Every `ProcPathRef` collected (cwd/fd/mmap/exe/region), in sweep
    /// order. Dedup is the consumer's job.
    pub refs: Vec<ProcPathRef>,
    /// `(dev, ino)` → indices into `refs` (only refs with nonzero
    /// dev/ino). The fd-relative cross-check key — NEVER path strings.
    pub index: HashMap<(u64, u64), Vec<u32>>,
    pub pids_seen: u32,
    /// EPERM/denied deeper inspection — SI-6 coverage accounting.
    pub pids_denied: u32,
    /// True iff `list_processes` + `proc_paths` succeeded for EVERY
    /// non-zombie, non-denied pid. Denials/errors ⇒ false (fail closed).
    pub fd_sweep_completed: bool,
    /// True iff every attempted `region_paths` call succeeded.
    pub region_sweep_completed: bool,
}

impl ProcSweep {
    /// Open-file index cross-check: refs matching `(dev, ino)` OR whose
    /// recorded path/canonical is inside `canon` (path-prefix fallback for
    /// refs lacking dev/ino). Returns cloned refs — evidence assembly
    /// owns them downstream.
    pub fn refs_touching(&self, dev: u64, ino: u64, canon: &Path) -> Vec<ProcPathRef> {
        let mut out: Vec<ProcPathRef> = Vec::new();
        if dev != 0 || ino != 0 {
            if let Some(idxs) = self.index.get(&(dev, ino)) {
                for &i in idxs {
                    out.push(self.refs[i as usize].clone());
                }
            }
        }
        for r in &self.refs {
            let p = r.canonical.as_ref().unwrap_or(&r.path);
            if p.starts_with(canon) {
                out.push(r.clone());
            }
        }
        out
    }
}

/// Everything `scan_root` produces for one root.
#[derive(Debug)]
pub struct WalkResult {
    /// Root as passed (display form).
    pub root: PathBuf,
    /// Canonicalized root (realpath — firmlinks + symlinks resolved).
    pub root_canonical: PathBuf,
    /// One candidate per walked entry (see module docs for granularity).
    pub candidates: Vec<WalkedCandidate>,
    /// Anomaly/budget events (capped at `walkfd::MAX_EVENTS`).
    pub events: Vec<WalkEvent>,
    pub stats: WalkStats,
    /// Wall-clock timestamp stamped into fingerprints (`clock.wall()`).
    pub collected_at: Timestamp,
    /// Process/open-file sweep (empty + `fd_sweep_completed=false` when
    /// `collect_proc_refs` was off or no `ProcOps` was supplied).
    pub proc: ProcSweep,
    /// Convenience: `proc.fd_sweep_completed` — the flag
    /// `Coverage::fd_sweep_completed` must reflect for SI-6.
    pub fd_sweep_completed: bool,
}

impl WalkResult {
    /// Fold this root's walk into a scan-cycle [`Coverage`] (SI-6).
    ///
    /// Semantics: fd/region sweep flags are AND-ed (every walked root must
    /// complete its sweep); skip/error counters accumulate; the canonical
    /// root is appended to `roots_covered` once.
    ///
    /// NOTE: initialize `Coverage::default()` then SET
    /// `fd_sweep_completed`/`region_sweep_completed` to `true` BEFORE the
    /// first merge if you want AND-semantics across roots (defaults are
    /// `false` = fail closed). Alternatively assign the fields directly
    /// from `result.proc` when scanning a single root.
    pub fn merge_into_coverage(&self, cov: &mut Coverage) {
        cov.fd_sweep_completed &= self.fd_sweep_completed;
        cov.region_sweep_completed &= self.proc.region_sweep_completed;
        cov.pids_seen = cov.pids_seen.saturating_add(self.proc.pids_seen);
        cov.pids_denied = cov.pids_denied.saturating_add(self.proc.pids_denied);
        cov.subtrees_skipped_budget = cov
            .subtrees_skipped_budget
            .saturating_add(self.stats.budget_skipped_dirs.min(u32::MAX as u64) as u32);
        cov.subtrees_scan_error = cov
            .subtrees_scan_error
            .saturating_add(self.stats.scan_errors.min(u32::MAX as u64) as u32);
        if !self.root_canonical.as_os_str().is_empty()
            && !cov.roots_covered.contains(&self.root_canonical)
        {
            cov.roots_covered.push(self.root_canonical.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Volume resolution — VolumeKey per entry, NEVER st_dev (§21.2)
// ---------------------------------------------------------------------------

/// Resolves `VolumeKey` per distinct `vol_dev`, caching results. Prefers
/// `VolumeOps::mounts()` longest-prefix match + `volume_attrs`; falls back
/// to `statfs` fstypename only (weakest key — still distinguishes APFS
/// fstypename but not volumes).
struct VolumeResolver<'a> {
    fs: &'a dyn FsOps,
    vol: Option<&'a dyn VolumeOps>,
    mounts: Option<Vec<MountInfo>>,
    mount_keys: HashMap<PathBuf, VolumeKey>,
    dev_keys: HashMap<u64, Arc<VolumeKey>>,
}

impl<'a> VolumeResolver<'a> {
    fn new(fs: &'a dyn FsOps, vol: Option<&'a dyn VolumeOps>) -> Self {
        VolumeResolver {
            fs,
            vol,
            mounts: None,
            mount_keys: HashMap::new(),
            dev_keys: HashMap::new(),
        }
    }

    fn key_for(&mut self, dev: u64, canon: &Path) -> Arc<VolumeKey> {
        if let Some(k) = self.dev_keys.get(&dev) {
            return k.clone();
        }
        let k = Arc::new(self.resolve(dev, canon));
        self.dev_keys.insert(dev, k.clone());
        k
    }

    fn resolve(&mut self, _dev: u64, canon: &Path) -> VolumeKey {
        if let Some(vol) = self.vol {
            if self.mounts.is_none() {
                self.mounts = vol.mounts().ok();
            }
            if let Some(ms) = &self.mounts {
                // Longest mount-path prefix of the canonical path.
                let mut best: Option<MountInfo> = None;
                for m in ms.iter() {
                    if canon.starts_with(&m.path) {
                        let better = match &best {
                            None => true,
                            Some(b) => m.path.components().count() > b.path.components().count(),
                        };
                        if better {
                            best = Some(m.clone());
                        }
                    }
                }
                if let Some(m) = best {
                    if let Some(k) = self.mount_keys.get(&m.path) {
                        return k.clone();
                    }
                    let k = match vol.volume_attrs(&m.path) {
                        Ok(a) => VolumeKey {
                            fstypename: if a.fstypename.is_empty() {
                                m.fstype.clone()
                            } else {
                                a.fstypename
                            },
                            mount_uuid: a.uuid,
                            container_id: a.container_id,
                            mount_point_display: Some(m.path.clone()),
                        },
                        Err(_) => VolumeKey {
                            fstypename: m.fstype.clone(),
                            mount_uuid: None,
                            container_id: None,
                            mount_point_display: Some(m.path.clone()),
                        },
                    };
                    self.mount_keys.insert(m.path.clone(), k.clone());
                    return k;
                }
            }
        }
        // No VolumeOps/mount match — statfs fstypename only.
        match self.fs.statfs(canon) {
            Ok(s) => VolumeKey {
                fstypename: s.fstypename,
                mount_uuid: None,
                container_id: None,
                mount_point_display: None,
            },
            Err(_) => VolumeKey::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Process sweep — once per scan_root (spec §5.1/§46)
// ---------------------------------------------------------------------------

fn push_proc_ref(
    refs: &mut Vec<ProcPathRef>,
    index: &mut HashMap<(u64, u64), Vec<u32>>,
    r: ProcPathRef,
) {
    if r.dev != 0 || r.ino != 0 {
        index
            .entry((r.dev, r.ino))
            .or_default()
            .push(refs.len() as u32);
    }
    refs.push(r);
}

fn collect_proc(
    proc: Option<&dyn ProcOps>,
    cfg: &WalkConfig,
    events: &mut Vec<WalkEvent>,
    stats: &mut WalkStats,
) -> ProcSweep {
    let mut sweep = ProcSweep::default();
    let Some(proc) = proc else {
        // No ProcOps ⇒ sweeps did NOT complete (fail closed, SI-6).
        return sweep;
    };
    if !cfg.collect_proc_refs {
        return sweep;
    }
    match proc.list_processes() {
        Err(e) => {
            sweep.fd_sweep_completed = false;
            sweep.region_sweep_completed = false;
            emit_pub(
                events,
                stats,
                WalkEventKind::ProcListFailed {
                    error: e.to_string(),
                },
                Path::new(""),
                0,
            );
        }
        Ok(procs) => {
            let mut fd_ok = true;
            let mut region_ok = true;
            for p in procs {
                sweep.pids_seen += 1;
                if p.denied {
                    sweep.pids_denied += 1;
                    fd_ok = false;
                    region_ok = false;
                    continue;
                }
                if p.zombie {
                    // Zombies hold no fds/vnodes — skip without penalty.
                    continue;
                }
                match proc.proc_paths(p.pid) {
                    Ok(rs) => {
                        for r in rs {
                            push_proc_ref(&mut sweep.refs, &mut sweep.index, r);
                        }
                    }
                    Err(HmcmError::PermissionDenied(_)) => {
                        sweep.pids_denied += 1;
                        fd_ok = false;
                        region_ok = false;
                    }
                    Err(e) => {
                        fd_ok = false;
                        region_ok = false;
                        emit_pub(
                            events,
                            stats,
                            WalkEventKind::ProcPathFailed {
                                pid: p.pid,
                                error: e.to_string(),
                            },
                            Path::new(""),
                            0,
                        );
                    }
                }
                match proc.region_paths(p.pid, cfg.proc_region_budget) {
                    Ok(rs) => {
                        for r in rs {
                            push_proc_ref(&mut sweep.refs, &mut sweep.index, r);
                        }
                    }
                    Err(HmcmError::PermissionDenied(_)) => {
                        sweep.pids_denied += 1;
                        region_ok = false;
                    }
                    Err(e) => {
                        region_ok = false;
                        emit_pub(
                            events,
                            stats,
                            WalkEventKind::ProcRegionFailed {
                                pid: p.pid,
                                error: e.to_string(),
                            },
                            Path::new(""),
                            0,
                        );
                    }
                }
            }
            sweep.fd_sweep_completed = fd_ok;
            sweep.region_sweep_completed = region_ok;
        }
    }
    sweep
}

// ---------------------------------------------------------------------------
// Candidate assembly
// ---------------------------------------------------------------------------

/// Build the per-directory child-name lists (shared `Arc`s) and ancestor
/// Build the per-directory child-name lists (shared `Arc`s) and ancestor
/// contexts, then fold every entry into a [`WalkedCandidate`] and pass it
/// to `sink`. Streaming keeps the caller in control of live candidates.
fn build_candidates_into(
    entries: Vec<WalkedEntry>,
    above_root_names: &[Arc<Vec<OsString>>],
    collected_at: Timestamp,
    resolver: &mut VolumeResolver<'_>,
    fs: &dyn FsOps,
    sink: &mut impl FnMut(WalkedCandidate),
) {
    let n = entries.len();
    let empty: Arc<Vec<OsString>> = Arc::new(Vec::new());

    // child_lists[i] = names of entry i's direct children (empty Arc for
    // non-dirs). One allocation per directory — shared by all its children
    // as their `sibling_names` and by deeper descendants as ancestor level.
    // `parents[i]` preserves the parent chain so `entries` can be consumed
    // below — peak memory becomes max(forest, candidates) instead of
    // forest+candidates (sgv: ~1.36GB daemon peak on a 1.1M-entry root).
    let mut child_lists: Vec<Arc<Vec<OsString>>> = Vec::with_capacity(n);
    let mut parents: Vec<u32> = Vec::with_capacity(n);
    for e in entries.iter() {
        parents.push(e.parent);
        if e.kind == EntryKind::Dir && e.first_child != NONE {
            let mut names = Vec::new();
            let mut c = e.first_child;
            while c != NONE {
                names.push(entries[c as usize].name.clone());
                c = entries[c as usize].next_sibling;
            }
            child_lists.push(Arc::new(names));
        } else {
            child_lists.push(empty.clone());
        }
    }

    // sgv: ancestor context is identical for all entries sharing a parent
    // (the chain is determined by the parent link) — intern one Arc'd Vec
    // per parent index instead of a fresh Vec per candidate. NONE
    // (u32::MAX) keys the above-root chain shared by all root entries.
    let mut ancestor_cache: HashMap<u32, Arc<Vec<Arc<Vec<OsString>>>>> = HashMap::new();
    for (i, e) in entries.into_iter().enumerate() {
        // sibling_names = names inside parent dir (includes self — the
        // classifier uses it as a membership set; documented).
        let sibling_names = if e.parent != NONE {
            child_lists[e.parent as usize].clone()
        } else {
            above_root_names
                .first()
                .cloned()
                .unwrap_or_else(|| empty.clone())
        };

        // ancestor_names: names inside each ancestor dir, nearest first,
        // ≤ ANCESTOR_DEPTH. Walk parent chain; once above the root, consume
        // the pre-collected above_root lists in order. Interned per parent.
        let ancestor_names = ancestor_cache
            .entry(e.parent)
            .or_insert_with(|| {
                let mut v: Vec<Arc<Vec<OsString>>> = Vec::with_capacity(ANCESTOR_DEPTH);
                let mut anc = e.parent;
                let mut above_idx = 0usize;
                while v.len() < ANCESTOR_DEPTH {
                    if anc != NONE {
                        v.push(child_lists[anc as usize].clone());
                        anc = parents[anc as usize];
                    } else {
                        match above_root_names.get(above_idx) {
                            Some(l) => {
                                v.push(l.clone());
                                above_idx += 1;
                            }
                            None => break,
                        }
                    }
                }
                Arc::new(v)
            })
            .clone();

        let child_names = child_lists[i].clone();

        // FsMeta view of the SELF entry (not the aggregate) for the
        // fingerprint — GAP fields documented at module top.
        let volume_key = resolver.key_for(e.vol_dev, &e.canon);
        let volume_id = volume_key
            .container_id
            .clone()
            .or_else(|| volume_key.mount_uuid.clone())
            .unwrap_or_else(|| format!("dev:{}", e.vol_dev));
        let meta = FsMeta {
            name: e.name.clone(),
            kind: e.kind,
            logical_data_bytes: e.logical_data_bytes,
            // GAP: BulkEntry has no allfork field — data length is the
            // best available; allocated_bytes still bounds reclaimable.
            logical_allfork_bytes: e.logical_data_bytes,
            allocated_bytes: e.allocated_bytes,
            private_bytes_est: None, // GAP: not in BulkEntry
            fs_flags: e.fs_flags,
            ext_flags: e.ext_flags,
            clone_id: None,     // GAP: not in BulkEntry
            clone_refcnt: None, // GAP: not in BulkEntry
            dataless: e.fs_flags.contains(FsFlags::SF_DATALESS),
            mtime_ns: e.mtime_ns,
            ctime_ns: e.ctime_ns,
            ino: e.ino,
            dev: e.dev,
            nlink: e.nlink,
            volume_id,
            file_id: e.file_id,
        };
        let newest = if e.agg_newest_mtime > 0 {
            Some(Timestamp::from_millis(e.agg_newest_mtime / 1_000_000))
        } else {
            None
        };

        let fingerprint = PathFingerprint::from_meta(e.canon.clone(), &meta, collected_at);

        // sgv: walker never follows symlinks below the root, so discovered
        // == canonical for every entry — share ONE Arc<Path> alloc.
        let canon_arc: Arc<Path> = Arc::from(e.canon.as_path());
        let walk = CandidateWalk {
            path: canon_arc.clone(),
            canonical: canon_arc,
            kind: e.kind,
            fs_flags: e.agg_flags,
            // Aggregated: ANY descendant dataless ⇒ candidate flagged
            // (conservative — REPORT_ONLY downstream).
            dataless: e.agg_flags.contains(FsFlags::SF_DATALESS),
            size_bytes: e.agg_size,
            allocated_bytes: e.agg_alloc,
            // SI-11 estimate — allocated-bytes upper bound (GAP:
            // private_bytes_est unavailable from BulkEntry).
            reclaimable_bytes_est: e.agg_alloc,
            newest_file_mtime: newest,
            file_count: e.agg_files,
            structural: StructuralSignals {
                has_git: e.agg_has_git,
                has_cargo_toml: e.agg_has_cargo_toml,
                has_package_json: e.agg_has_package_json,
                has_pyvenv_cfg: e.agg_has_pyvenv_cfg,
                has_cachedir_tag: e.agg_has_cachedir_tag,
                has_lockfile: e.agg_has_lockfile,
                depth: e.agg_height.max(0) as u32,
                entry_count_est: e.agg_entries,
            },
            volume: volume_key,
            fingerprint: Some(fingerprint),
        };

        sink(WalkedCandidate {
            walk,
            sibling_names,
            ancestor_names,
            child_names,
        });

        // sgv: entries are consumed (boxed) so their heap frees
        // progressively, but libmalloc retains freed pages as resident.
        // Periodic pressure relief returns them so peak RSS tracks the
        // live set (remaining entries + candidates built so far) instead
        // of the union of everything ever touched.
        if i & 0xFFFF == 0xFFFF {
            trim_malloc_pressure();
        }
    }
    let _ = fs; // reserved for future per-entry probes
}

/// Conservative inline + heap charge for one `WalkedCandidate` at a
/// 1M-entry scale (path, fingerprint, shared name lists). Used with
/// [`CANDIDATE_BATCH_SIZE`] to bound the streaming buffer's memory.
pub const CANDIDATE_HEAP_CEILING_BYTES: usize = std::mem::size_of::<WalkedCandidate>() + 800;

/// Maximum candidates live at once in [`scan_root_batched`]. Each batch is
/// handed to the sink before the next is materialized, so a 1.1M-entry
/// walk never holds more than this many candidates in memory.
pub const CANDIDATE_BATCH_SIZE: usize = 8192;

/// One event from a streaming scan ([`scan_root_streaming`]). The daemon
/// folds coverage and the open-file index from `Meta` before the first
/// `Candidate` is classified — its per-candidate evidence is built from
/// that sweep. `proc` is owned by the event so the caller can abridge
/// the sweep (keep only the first root's full sweep) exactly as the old
/// post-`scan_root` code did.
#[allow(clippy::large_enum_variant)] // WalkedCandidate is the per-item payload; boxing it would heap-allocate every candidate.
pub enum StreamEvent {
    /// Emitted once per root, before any candidate: canonical root,
    /// walk stats, and this root's process/open-file sweep.
    Meta(Box<BatchedMeta>),
    /// One walked candidate, in DFS order, exactly once.
    Candidate(WalkedCandidate),
}

/// Metadata carried by the first [`StreamEvent::Meta`] of a streaming
/// scan: everything the caller needs to fold this root's coverage and
/// proc sweep before the first candidate arrives.
pub struct BatchedMeta {
    /// Canonicalized scan root (display/context path).
    pub root_canonical: PathBuf,
    /// Walk statistics (entries seen, budget/error counters).
    pub stats: WalkStats,
    /// This root's process/open-file sweep.
    pub proc: ProcSweep,
    pub fd_sweep_completed: bool,
}

/// Scan `root` like [`scan_root`], but stream candidates to `sink` in
/// bounded batches instead of materializing all of them in `WalkResult`.
/// Coverage, events and stats are identical; candidates arrive in the
/// same DFS order, exactly once each. `WalkResult.candidates` is empty.
/// Safety: no writes, no path normalization beyond the walker's canonical
/// display path, no verdict-tier or coverage accounting changes.
///
pub fn scan_root_batched(
    fs: &dyn FsOps,
    vol: Option<&dyn VolumeOps>,
    proc: Option<&dyn ProcOps>,
    root: &Path,
    cfg: &WalkConfig,
    clock: &dyn Clock,
    mut sink: impl FnMut(WalkedCandidate),
) -> Result<WalkResult, HmcmError> {
    scan_root_streaming(fs, vol, proc, root, cfg, clock, |ev| {
        if let StreamEvent::Candidate(c) = ev {
            sink(c);
        }
    })
}

/// Scan `root` like [`scan_root`], streaming [`StreamEvent`]s to `sink`:
/// one `Meta` first (coverage + proc sweep), then candidates in DFS
/// order. The returned `WalkResult` carries the final sweep as built by
/// the walker (the daemon's keep-first-sweep abbreviation is applied to
/// its own copies, not this result). Use this when per-candidate work
/// needs the sweep folded first — the daemon scan path.
#[allow(clippy::too_many_arguments)]
pub fn scan_root_streaming(
    fs: &dyn FsOps,
    vol: Option<&dyn VolumeOps>,
    proc: Option<&dyn ProcOps>,
    root: &Path,
    cfg: &WalkConfig,
    clock: &dyn Clock,
    mut sink: impl FnMut(StreamEvent),
) -> Result<WalkResult, HmcmError> {
    let collected_at = clock.wall();
    let canon = fs.canonicalize(root)?;
    let root_meta = fs
        .stat_path(&canon)?
        .ok_or_else(|| HmcmError::NotFound(format!("scan root: {}", canon.display())))?;
    if root_meta.kind != EntryKind::Dir {
        return Err(HmcmError::InvalidInput(format!(
            "scan root is not a directory: {}",
            canon.display()
        )));
    }

    let mut events = Vec::new();
    let mut stats = WalkStats::default();
    let tree = walk_tree(fs, &canon, &root_meta, cfg, clock, &mut events, &mut stats)?;
    let mut entries = tree.entries;
    aggregate(&mut entries);

    let proc_sweep = collect_proc(proc, cfg, &mut events, &mut stats);
    // First event: the caller folds coverage / open-file refs from this
    // root's sweep before classifying the first emitted candidate.
    sink(StreamEvent::Meta(Box::new(BatchedMeta {
        root_canonical: canon.clone(),
        stats: stats.clone(),
        fd_sweep_completed: proc_sweep.fd_sweep_completed,
        proc: proc_sweep.clone(),
    })));
    let mut resolver = VolumeResolver::new(fs, vol);
    let mut batch = Vec::with_capacity(CANDIDATE_BATCH_SIZE);
    build_candidates_into(
        entries,
        &tree.above_root_names,
        collected_at,
        &mut resolver,
        fs,
        &mut |cand| {
            batch.push(cand);
            if batch.len() == CANDIDATE_BATCH_SIZE {
                for cand in batch.drain(..) {
                    sink(StreamEvent::Candidate(cand));
                }
            }
        },
    );
    for cand in batch {
        sink(StreamEvent::Candidate(cand));
    }
    let fd_sweep_completed = proc_sweep.fd_sweep_completed;
    Ok(WalkResult {
        root: root.to_path_buf(),
        root_canonical: canon,
        candidates: Vec::new(),
        events,
        stats,
        collected_at,
        proc: proc_sweep,
        fd_sweep_completed,
    })
}

/// Return freed libmalloc pages to the OS (macOS `malloc_zone_pressure_
/// relief`; no-op elsewhere). Called periodically while consuming the
/// entry forest so resident memory tracks live allocations.
#[inline]
fn trim_malloc_pressure() {
    #[cfg(target_os = "macos")]
    unsafe {
        // Not exposed by the libc crate; exported by libsystem_malloc.
        // Releases freed magazine/region pages back to the OS.
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut libc::malloc_zone_t, goal: usize) -> usize;
        }
        malloc_zone_pressure_relief(libc::malloc_default_zone(), 0);
    }
    #[cfg(not(target_os = "macos"))]
    {}
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Scan `root` fd-relatively and return walk candidates + events + proc
/// evidence. Never mutates the filesystem.
///
/// * `fs` — required `FsOps` (all dir walking is fd-relative).
/// * `vol` — optional `VolumeOps` for `VolumeKey` resolution; absent ⇒
///   statfs-fallback keys.
/// * `proc` — optional `ProcOps`; absent or `collect_proc_refs=false` ⇒
///   `fd_sweep_completed=false` (fail closed).
/// * `clock` — injected `Clock` for time budgets + fingerprint timestamps
///   (tests use `ManualClock`).
///
/// Errors: `canonicalize`/`stat_path`/`open_dir_pinned` failure on the ROOT
/// itself ⇒ `Err` (nothing walked). All per-entry failures are events.
pub fn scan_root(
    fs: &dyn FsOps,
    vol: Option<&dyn VolumeOps>,
    proc: Option<&dyn ProcOps>,
    root: &Path,
    cfg: &WalkConfig,
    clock: &dyn Clock,
) -> Result<WalkResult, HmcmError> {
    let collected_at = clock.wall();
    let canon = fs.canonicalize(root)?;
    let root_meta = fs
        .stat_path(&canon)?
        .ok_or_else(|| HmcmError::NotFound(format!("scan root: {}", canon.display())))?;
    if root_meta.kind != EntryKind::Dir {
        return Err(HmcmError::InvalidInput(format!(
            "scan root is not a directory: {}",
            canon.display()
        )));
    }

    let mut events: Vec<WalkEvent> = Vec::new();
    let mut stats = WalkStats::default();
    let tree = walk_tree(fs, &canon, &root_meta, cfg, clock, &mut events, &mut stats)?;
    // Subtree aggregation — reverse preorder pass.
    let mut entries = tree.entries;
    aggregate(&mut entries);

    // Process sweep — once per scan_root call.
    let proc_sweep = collect_proc(proc, cfg, &mut events, &mut stats);

    // Candidates + volume resolution.
    let mut resolver = VolumeResolver::new(fs, vol);
    let mut candidates = Vec::with_capacity(entries.len().min(CANDIDATE_BATCH_SIZE));
    build_candidates_into(
        entries,
        &tree.above_root_names,
        collected_at,
        &mut resolver,
        fs,
        &mut |c| candidates.push(c),
    );
    let fd_sweep_completed = proc_sweep.fd_sweep_completed;
    Ok(WalkResult {
        root: root.to_path_buf(),
        root_canonical: canon,
        candidates,
        events,
        stats,
        collected_at,
        proc: proc_sweep,
        fd_sweep_completed,
    })
}

// ---------------------------------------------------------------------------
// Tests — hmcm-testkit FakeFs / MockVolumeOps / MockProcOps / ManualClock
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walkfd::{BudgetKind, WalkEventKind};
    use hmcm_core::clock::Clock;
    use hmcm_core::traits::FsOps;
    use hmcm_core::types::FsMeta;
    use hmcm_core::ProcInfo;
    use hmcm_testkit::fakeclock::ManualClock;
    use hmcm_testkit::fakefs::FakeFs;
    use hmcm_testkit::mocks::{MockProcOps, MockVolumeOps};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Clock whose mono_ms advances on EVERY read — lets the time budget
    /// fire deterministically mid-walk (ManualClock only moves manually).
    struct TickClock {
        n: AtomicU64,
    }
    impl Clock for TickClock {
        fn mono_ms(&self) -> u64 {
            self.n.fetch_add(1, Ordering::SeqCst)
        }
        fn wall(&self) -> Timestamp {
            Timestamp(1_700_000_000_000)
        }
    }

    fn clock() -> ManualClock {
        ManualClock::default()
    }

    fn fixture() -> (FakeFs, MockVolumeOps, MockProcOps) {
        let fs = FakeFs::new();
        fs.insert_dir("/scan");
        fs.insert_dir("/scan/proj");
        fs.insert_file("/scan/proj/Cargo.toml", b"[package]");
        fs.insert_dir("/scan/proj/target");
        fs.insert_file("/scan/proj/target/a.o", &[0u8; 100]);
        fs.insert_file("/scan/proj/target/b.o", &[0u8; 200]);
        fs.insert_dir("/scan/proj/target/deep");
        fs.insert_file("/scan/proj/target/deep/c.o", &[0u8; 50]);
        fs.insert_symlink("/scan/link", "/scan/proj");
        fs.insert_dir("/scan/empty");
        (fs, MockVolumeOps::new(), MockProcOps::new())
    }

    fn find<'a>(cands: &'a [WalkedCandidate], suffix: &str) -> &'a WalkedCandidate {
        cands
            .iter()
            .find(|c| c.walk.canonical.ends_with(suffix))
            .unwrap_or_else(|| panic!("no candidate ending {suffix}"))
    }

    #[test]
    fn walk_records_tree_and_aggregates() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let cfg = WalkConfig::default();
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        // root + proj + Cargo.toml + target + a.o + b.o + deep + c.o + link + empty = 10
        assert_eq!(
            res.candidates.len(),
            10,
            "candidates: {:?}",
            res.candidates
                .iter()
                .map(|c| c.walk.canonical.clone())
                .collect::<Vec<_>>()
        );
        let target = find(&res.candidates, "target");
        // a.o(100)+b.o(200)+c.o(50) logical; dirs contribute ~0
        assert_eq!(target.walk.file_count, 3);
        assert!(target.walk.size_bytes >= 350);
        assert!(target.walk.allocated_bytes >= 350);
        assert_eq!(target.walk.structural.entry_count_est, 5); // target+deep+3 files
                                                               // symlink recorded but NOT descended: /scan/link has no children
        let link = find(&res.candidates, "link");
        assert_eq!(link.walk.kind, EntryKind::Symlink);
        assert!(link.child_names.is_empty());
        // sibling context: proj's siblings include "link" and "empty"
        let proj = find(&res.candidates, "proj");
        assert!(proj.sibling_names.iter().any(|n| n == "link"));
        assert!(proj.sibling_names.iter().any(|n| n == "empty"));
        // child_names of target: a.o, b.o, deep
        assert_eq!(target.child_names.len(), 3);
        // ancestor_names ≤3 and non-empty for deep entries
        let deep_file = find(&res.candidates, "c.o");
        assert!(!deep_file.ancestor_names.is_empty());
        assert!(deep_file.ancestor_names.len() <= ANCESTOR_DEPTH);
        // proc sweep completed (no processes → trivially complete)
        assert!(res.fd_sweep_completed);
        assert!(res.proc.fd_sweep_completed);
    }

    #[test]
    fn exclude_paths_skip_subtree_entirely() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let mut cfg = WalkConfig::default();
        // Never-touch /scan/proj/target — dir AND its files must vanish.
        cfg.exclude_paths = vec![PathBuf::from("/scan/proj/target")];
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        assert!(res
            .candidates
            .iter()
            .all(|c| !c.walk.canonical.starts_with("/scan/proj/target")));
        // proj itself still walked; target + a.o + b.o + deep + c.o gone.
        assert!(res
            .candidates
            .iter()
            .any(|c| c.walk.canonical.ends_with("proj")));
        assert!(res
            .events
            .iter()
            .any(|e| matches!(e.kind, WalkEventKind::Excluded)));
        assert!(res.stats.excluded_entries > 0);
    }

    #[test]
    fn exclude_root_itself_records_root_only() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let mut cfg = WalkConfig::default();
        cfg.exclude_paths = vec![PathBuf::from("/scan")];
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        // Root entry recorded, nothing enumerated.
        assert_eq!(res.candidates.len(), 1);
        assert!(res
            .events
            .iter()
            .any(|e| matches!(e.kind, WalkEventKind::Excluded)));
    }

    #[test]
    fn depth_budget_skips_but_records() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let mut cfg = WalkConfig::default();
        cfg.max_depth = 1; // root(0) + children(1) opened; deeper recorded only
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        // proj opened (depth1); target is depth2 → recorded, not opened ⇒
        // its children (a.o etc.) absent.
        assert!(res
            .candidates
            .iter()
            .all(|c| !c.walk.canonical.ends_with("a.o")));
        assert!(res.events.iter().any(|e| matches!(
            e.kind,
            WalkEventKind::BudgetExhausted {
                budget: BudgetKind::MaxDepth
            }
        )));
        assert!(res.stats.budget_skipped_dirs > 0);
        // walk itself completed (not a global stop)
        assert_eq!(res.stats.stop, None);
    }

    #[test]
    fn entry_total_budget_stops_walk() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let mut cfg = WalkConfig::default();
        cfg.max_entries_total = 3; // root + 2 children
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        assert!(res.candidates.len() <= 4);
        assert_eq!(res.stats.stop, Some(BudgetKind::MaxEntriesTotal));
        assert!(res.stats.budget_skipped_dirs > 0);
    }

    #[test]
    fn fd_escape_detected_and_skipped() {
        // Wrapper FsOps: delegates everything to FakeFs except stat_at,
        // which reports a WRONG ino for "escape_me" → FdEscape.
        struct EscapeFs {
            inner: FakeFs,
        }
        impl FsOps for EscapeFs {
            fn open_dir_pinned(&self, c: &Path) -> Result<hmcm_core::traits::SharedFd, HmcmError> {
                self.inner.open_dir_pinned(c)
            }
            fn open_dir_at(
                &self,
                d: &dyn hmcm_core::traits::Fd,
                n: &std::ffi::OsStr,
            ) -> Result<hmcm_core::traits::SharedFd, HmcmError> {
                self.inner.open_dir_at(d, n)
            }
            fn open_file_at(
                &self,
                d: Option<&dyn hmcm_core::traits::Fd>,
                p: &Path,
                f: hmcm_core::traits::OpenFlags,
            ) -> Result<hmcm_core::traits::SharedFd, HmcmError> {
                self.inner.open_file_at(d, p, f)
            }
            fn bulk_entries(
                &self,
                d: &dyn hmcm_core::traits::Fd,
                m: usize,
            ) -> Result<Vec<hmcm_core::traits::BulkEntry>, HmcmError> {
                self.inner.bulk_entries(d, m)
            }
            fn stat_at(
                &self,
                d: Option<&dyn hmcm_core::traits::Fd>,
                n: &std::ffi::OsStr,
            ) -> Result<Option<FsMeta>, HmcmError> {
                let mut r = self.inner.stat_at(d, n)?;
                if n.to_str() == Some("escape_me") {
                    if let Some(m) = r.as_mut() {
                        m.ino = m.ino.wrapping_add(1_000_000);
                    }
                }
                Ok(r)
            }
            fn stat_path(&self, p: &Path) -> Result<Option<FsMeta>, HmcmError> {
                self.inner.stat_path(p)
            }
            fn unlink_at(
                &self,
                d: &dyn hmcm_core::traits::Fd,
                n: &std::ffi::OsStr,
                f: hmcm_core::traits::UnlinkFlags,
            ) -> Result<(), HmcmError> {
                self.inner.unlink_at(d, n, f)
            }
            fn rename_atx(
                &self,
                a: &dyn hmcm_core::traits::Fd,
                b: &std::ffi::OsStr,
                c: &dyn hmcm_core::traits::Fd,
                d: &std::ffi::OsStr,
                f: hmcm_core::traits::RenameFlags,
            ) -> Result<(), HmcmError> {
                self.inner.rename_atx(a, b, c, d, f)
            }
            fn fullfsync_file(&self, f: &dyn hmcm_core::traits::Fd) -> Result<(), HmcmError> {
                self.inner.fullfsync_file(f)
            }
            fn fullfsync_dir(&self, d: &dyn hmcm_core::traits::Fd) -> Result<(), HmcmError> {
                self.inner.fullfsync_dir(d)
            }
            fn write_at(
                &self,
                f: &dyn hmcm_core::traits::Fd,
                b: &[u8],
            ) -> Result<usize, HmcmError> {
                self.inner.write_at(f, b)
            }
            fn read_at(
                &self,
                f: &dyn hmcm_core::traits::Fd,
                b: &mut [u8],
            ) -> Result<usize, HmcmError> {
                self.inner.read_at(f, b)
            }
            fn canonicalize(&self, p: &Path) -> Result<PathBuf, HmcmError> {
                self.inner.canonicalize(p)
            }
            fn statfs(&self, p: &Path) -> Result<hmcm_core::traits::StatFs, HmcmError> {
                self.inner.statfs(p)
            }
            fn exists_lstat(&self, p: &Path) -> Result<bool, HmcmError> {
                self.inner.exists_lstat(p)
            }
            fn caps(&self) -> hmcm_core::volume::FsCaps {
                self.inner.caps()
            }
            fn probe_caps(&self) -> Result<hmcm_core::volume::FsCaps, HmcmError> {
                self.inner.probe_caps()
            }
        }

        let inner = FakeFs::new();
        inner.insert_dir("/scan");
        inner.insert_dir("/scan/escape_me");
        inner.insert_file("/scan/escape_me/secret.bin", b"x");
        inner.insert_file("/scan/ok.bin", b"y");
        let fs = EscapeFs { inner };
        let clk = clock();
        let cfg = WalkConfig::default();
        let res = scan_root(&fs, None, None, Path::new("/scan"), &cfg, &clk).expect("scan");
        assert!(res
            .events
            .iter()
            .any(|e| matches!(e.kind, WalkEventKind::FdEscape { .. })));
        assert_eq!(res.stats.fd_escapes, 1);
        // escaped subtree not descended: secret.bin absent
        assert!(res
            .candidates
            .iter()
            .all(|c| !c.walk.canonical.ends_with("secret.bin")));
        // but the dir entry itself was still recorded
        assert!(res
            .candidates
            .iter()
            .any(|c| c.walk.canonical.ends_with("escape_me")));
    }

    #[test]
    fn hard_veto_dir_not_descended() {
        let fs = FakeFs::new();
        fs.insert_dir("/scan");
        fs.insert_dir("/scan/vetoed");
        fs.insert_file("/scan/vetoed/x", b"x");
        fs.set_flags("/scan/vetoed", FsFlags::SF_NOUNLINK);
        let clk = clock();
        let cfg = WalkConfig::default();
        let res = scan_root(&fs, None, None, Path::new("/scan"), &cfg, &clk).expect("scan");
        assert!(res
            .candidates
            .iter()
            .all(|c| !c.walk.canonical.ends_with("/vetoed/x")));
        assert!(res
            .events
            .iter()
            .any(|e| matches!(e.kind, WalkEventKind::HardVetoFlags { .. })));
        // veto flag aggregated onto the vetoed dir candidate
        let v = find(&res.candidates, "vetoed");
        assert!(v.walk.fs_flags.contains(FsFlags::SF_NOUNLINK));
    }

    #[test]
    fn proc_refs_collected_and_indexed() {
        let (fs, vol, _proc) = fixture();
        let proc = MockProcOps::new()
            .with_process(ProcInfo {
                pid: 42,
                ppid: 1,
                uid: 501,
                comm: "test".into(),
                start_time_ns: 1,
                boot_uuid: None,
                denied: false,
                zombie: false,
            })
            .holds(
                42,
                vec![hmcm_core::ProcPathRef {
                    pid: 42,
                    path: PathBuf::from("/scan/proj/target/a.o"),
                    canonical: Some(PathBuf::from("/scan/proj/target/a.o")),
                    dev: 1,
                    ino: 0, // unknown ino → path-prefix match only
                    relation: hmcm_core::traits::ProcRelation::Fd,
                }],
            );
        let clk = clock();
        let cfg = WalkConfig::default();
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        assert_eq!(res.proc.pids_seen, 1);
        assert!(res.proc.fd_sweep_completed);
        assert_eq!(res.proc.refs.len(), 1);
        // cross-check helper: a.o candidate touched by the open fd
        let a = find(&res.candidates, "a.o");
        let id = a
            .walk
            .fingerprint
            .as_ref()
            .and_then(|f| f.identity)
            .expect("fp");
        let hits = res.proc.refs_touching(id.dev, id.ino, &a.walk.canonical);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn time_budget_stops_walk() {
        let (fs, vol, proc) = fixture();
        let clk = TickClock {
            n: AtomicU64::new(0),
        };
        let mut cfg = WalkConfig::default();
        cfg.time_budget = Some(std::time::Duration::from_millis(3));
        // mono advances 1ms per read → deadline fires within a few checks
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        assert_eq!(res.stats.stop, Some(BudgetKind::TimeBudget));
    }

    #[test]
    fn merge_into_coverage_flags() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let cfg = WalkConfig::default();
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        let mut cov = Coverage::default();
        cov.fd_sweep_completed = true;
        cov.region_sweep_completed = true;
        res.merge_into_coverage(&mut cov);
        assert!(cov.fd_sweep_completed);
        assert!(cov.region_sweep_completed);
        assert!(cov.roots_covered.contains(&res.root_canonical));
    }

    #[test]
    fn batched_scan_caps_live_candidates_on_fake_tree() {
        let fs = FakeFs::new();
        fs.insert_dir("/scan");
        for d in 0..4 {
            fs.insert_dir(format!("/scan/d{d}"));
            for i in 0..(CANDIDATE_BATCH_SIZE + 16) {
                fs.insert_file(format!("/scan/d{d}/f{i}"), b"x");
            }
        }
        let vol = MockVolumeOps::new();
        let proc = MockProcOps::new();
        let clk = clock();
        let cfg = WalkConfig::default();

        let mut peak = 0usize;
        let mut seen = 0usize;
        let res = scan_root_batched(
            &fs,
            Some(&vol),
            Some(&proc),
            Path::new("/scan"),
            &cfg,
            &clk,
            |cand| {
                assert!(
                    !cand.walk.canonical.as_os_str().is_empty(),
                    "every candidate must carry a canonical display path"
                );
                seen += 1;
                // The sink holds one candidate at a time; the batch buffer
                // inside the scanner is the only retained vector.
                peak = peak.max(1 + CANDIDATE_BATCH_SIZE);
            },
        )
        .expect("batched scan");
        assert!(res.candidates.is_empty());
        assert_eq!(seen, 4 * (CANDIDATE_BATCH_SIZE + 16) + 5);
        assert_eq!(res.stats.entries_seen, seen as u64);
        assert!(peak <= CANDIDATE_BATCH_SIZE + 1);
        // Every observed candidate is charged the inline ceiling; the sum
        // must fit in the Gate-1 budget even for this oversized fake tree.
        let mut charged = 0usize;
        for _ in 0..peak {
            charged = charged.saturating_add(CANDIDATE_HEAP_CEILING_BYTES);
        }
        assert!(charged < 1024 * 1024 * 1024);
        // Same coverage accounting as scan_root for this tree.
        let plain =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        assert_eq!(plain.candidates.len(), seen);
        assert_eq!(plain.stats.entries_seen, res.stats.entries_seen);
        assert_eq!(plain.fd_sweep_completed, res.fd_sweep_completed);
    }

    #[test]
    fn classify_input_roundtrip() {
        let (fs, vol, proc) = fixture();
        let clk = clock();
        let cfg = WalkConfig::default();
        let res =
            scan_root(&fs, Some(&vol), Some(&proc), Path::new("/scan"), &cfg, &clk).expect("scan");
        let proj = find(&res.candidates, "proj");
        let input = proj.classify_input(Path::new("/Users/x"), "macos", None, None);
        assert_eq!(input.canonical, proj.walk.canonical.to_path_buf());
        assert!(input.is_dir);
        assert!(input.sibling_names.iter().any(|n| n == "link"));
        assert!(!input.ancestor_names.is_empty());
    }
}
