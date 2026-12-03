//! Spec §46 reconciliation sweep + bead fqi.1 — diff the store's inode
//! index against a fresh fd-relative walk and classify the drift.
//!
//! §46 builds `index: (dev,ino) → {path, mtime, size, flags}` per root and
//! detects drift; §21.1/§23.2 prefer `ATTR_CMNEXT_LINKID` (`file_id`) over
//! `st_ino` for identity, so [`IndexKey`] keys on `(dev, file_id)` with an
//! `ino` fallback when linkid is absent.
//!
//! Drift classes implemented (the six §46 index-diff classes):
//! - [`DriftClass::FileChangedOutsideScan`] — same identity+path, but
//!   `size_bytes` or `mtime_ns` changed (content rewritten outside a scan).
//! - [`DriftClass::DeletedOutsideScan`] — indexed entry absent from the walk.
//! - [`DriftClass::NewFile`] — walked entry absent from the index.
//! - [`DriftClass::MovedOrRenamed`] — same identity at a different path
//!   (rename preserves dev/ino/linkid), OR a deleted+new pair with an
//!   identical (size, mtime, kind) signature (copy+delete heuristic).
//! - [`DriftClass::MetadataOnlyDrift`] — size+mtime identical but `ctime`,
//!   `nlink`, or `kind` changed (touch/link-count churn).
//! - [`DriftClass::PermissionFlagDrift`] — `fs_flags` or `ext_flags`
//!   changed (chmod/chflags outside a scan).
//!
//! Every drifted path whose stored evidence may now be wrong is emitted in
//! `SweepReport::stale_paths` (§46 "paths in plans/ops no longer match
//! fingerprint → mark stale"; `PathFingerprint::still_matches` binds
//! size+mtime+ctime+identity, so ALL non-`NewFile` classes stale the path).
//!
//! GAP (peer p3A owns hmcm-store): the store exposes journal/ledger append
//! and `decisions` upsert ONLY — there is no candidate inode-index table,
//! no `mark_stale` API, and no sweep-snapshot read (see
//! `crates/hmcm-store/src/store.rs` / `schema.sql`). This module therefore
//! defines scan-side traits ([`SweepIndexSource`], [`StaleSink`]) plus pure
//! [`reconcile`]/[`diff_index`] functions; a store adapter must implement
//! them (or the schema must grow the §22.2 `candidates` index columns).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{BulkEntry, FsOps};
use hmcm_core::types::{EntryKind, FsFlags, FsMeta};
use serde::{Deserialize, Serialize};

use crate::stowaway::{walk_tree, StowawayConfig, WalkedEntry};

// ---------------------------------------------------------------------------
// Index entries — one shape for BOTH the stored index and fresh observations
// ---------------------------------------------------------------------------

/// Stable per-entry identity for the §46 inode map. `id` is
/// `ATTR_CMNEXT_LINKID` (`file_id`) when non-zero, else `st_ino` — matching
/// `PathFingerprint::link_id` preference (§21.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IndexKey {
    pub dev: u64,
    pub id: u64,
}

impl IndexKey {
    pub fn of(dev: u64, ino: u64, file_id: u64) -> Self {
        IndexKey {
            dev,
            id: if file_id != 0 { file_id } else { ino },
        }
    }
}

/// One row of the §46 inode index — `{path, mtime, size, flags}` plus the
/// ctime/nlink/kind fields needed to separate the six drift classes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub key: IndexKey,
    /// Canonical absolute path (index stores canonical paths).
    pub path: PathBuf,
    pub kind: EntryKind,
    /// max(logical_allfork, logical_data) — the fingerprint size basis.
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub nlink: u32,
    pub fs_flags: FsFlags,
    pub ext_flags: Option<u64>,
}

impl IndexEntry {
    /// From a `bulk_entries` row + the absolute path it was found at.
    pub fn from_bulk(path: PathBuf, e: &BulkEntry) -> Self {
        let kind = if e.is_symlink {
            EntryKind::Symlink
        } else if e.is_dir {
            EntryKind::Dir
        } else {
            match e.kind_hint {
                EntryKind::Other => EntryKind::Other,
                _ => EntryKind::File,
            }
        };
        IndexEntry {
            key: IndexKey::of(e.dev, e.ino, e.file_id),
            path,
            kind,
            size_bytes: e.logical_data_bytes.max(e.allocated_bytes),
            allocated_bytes: e.allocated_bytes,
            mtime_ns: e.mtime_ns,
            ctime_ns: e.ctime_ns,
            nlink: e.nlink,
            fs_flags: e.fs_flags,
            ext_flags: e.ext_flags,
        }
    }

    /// From an `FsMeta` (stat_path/stat_at results) + canonical path.
    pub fn from_meta(path: PathBuf, m: &FsMeta) -> Self {
        IndexEntry {
            key: IndexKey::of(m.dev, m.ino, m.file_id),
            path,
            kind: m.kind,
            size_bytes: m.logical_allfork_bytes.max(m.logical_data_bytes),
            allocated_bytes: m.allocated_bytes,
            mtime_ns: m.mtime_ns,
            ctime_ns: m.ctime_ns,
            nlink: m.nlink,
            fs_flags: m.fs_flags,
            ext_flags: m.ext_flags,
        }
    }

    /// From a [`WalkedEntry`] — `root` is the walked root, `rel_path` is
    /// joined onto it to reconstruct the absolute path.
    pub fn from_walked(root: &Path, w: &WalkedEntry) -> Self {
        IndexEntry {
            key: IndexKey::of(w.dev, w.ino, w.file_id),
            path: root.join(&w.rel_path),
            kind: w.kind,
            size_bytes: w.size_bytes,
            allocated_bytes: w.allocated_bytes,
            mtime_ns: w.mtime_ns,
            ctime_ns: w.ctime_ns,
            nlink: w.nlink,
            fs_flags: w.fs_flags,
            ext_flags: w.ext_flags,
        }
    }
}

/// The §46 index: identity → entry. `BTreeMap` keeps diff output
/// deterministic for tests and ledger records.
pub type IndexMap = BTreeMap<IndexKey, IndexEntry>;

// ---------------------------------------------------------------------------
// Drift classification
// ---------------------------------------------------------------------------

/// The six §46 drift classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DriftClass {
    /// size or mtime changed at the same path+identity.
    FileChangedOutsideScan,
    /// Indexed entry no longer observed.
    DeletedOutsideScan,
    /// Observed entry absent from the index.
    NewFile,
    /// Same identity at a different path (rename), or a delete+create pair
    /// with an identical content signature (copy+delete).
    MovedOrRenamed,
    /// ctime/nlink/kind changed while size+mtime are identical.
    MetadataOnlyDrift,
    /// fs_flags or ext_flags changed (chmod/chflags outside a scan).
    PermissionFlagDrift,
}

impl DriftClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            DriftClass::FileChangedOutsideScan => "file_changed_outside_scan",
            DriftClass::DeletedOutsideScan => "deleted_outside_scan",
            DriftClass::NewFile => "new_file",
            DriftClass::MovedOrRenamed => "moved_or_renamed",
            DriftClass::MetadataOnlyDrift => "metadata_only_drift",
            DriftClass::PermissionFlagDrift => "permission_flag_drift",
        }
    }
    /// True when this class invalidates stored evidence for the path
    /// (§46 "mark stale"). `NewFile` has no prior evidence to stale.
    pub fn stales_evidence(&self) -> bool {
        !matches!(self, DriftClass::NewFile)
    }
}

/// One detected drift. A single key may emit several events (e.g. content
/// AND flag drift); each event names exactly one class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DriftEvent {
    pub class: DriftClass,
    pub key: IndexKey,
    /// Observed (new) path — set for NewFile/MovedOrRenamed and for
    /// same-path drift.
    pub path: Option<PathBuf>,
    /// Previously indexed path — set for DeletedOutsideScan and
    /// MovedOrRenamed.
    pub prior_path: Option<PathBuf>,
    pub detail: String,
}

impl DriftEvent {
    /// The path whose stored evidence this event stales (if any).
    pub fn stale_path(&self) -> Option<PathBuf> {
        if !self.class.stales_evidence() {
            return None;
        }
        self.path.clone().or_else(|| self.prior_path.clone())
    }
}

/// Compare attribute fields of two entries sharing an identity+path and
/// push the applicable drift events (content → flags → metadata).
fn attr_drift_events(key: IndexKey, prior: &IndexEntry, obs: &IndexEntry, out: &mut Vec<DriftEvent>) {
    let path = Some(obs.path.clone());
    if prior.size_bytes != obs.size_bytes || prior.mtime_ns != obs.mtime_ns {
        out.push(DriftEvent {
            class: DriftClass::FileChangedOutsideScan,
            key,
            path: path.clone(),
            prior_path: None,
            detail: format!(
                "size {}→{} mtime {}→{}",
                prior.size_bytes, obs.size_bytes, prior.mtime_ns, obs.mtime_ns
            ),
        });
    }
    if prior.fs_flags != obs.fs_flags || prior.ext_flags != obs.ext_flags {
        out.push(DriftEvent {
            class: DriftClass::PermissionFlagDrift,
            key,
            path: path.clone(),
            prior_path: None,
            detail: format!(
                "fs_flags {:#x}→{:#x} ext_flags {:?}→{:?}",
                prior.fs_flags.bits(),
                obs.fs_flags.bits(),
                prior.ext_flags,
                obs.ext_flags
            ),
        });
    }
    // Metadata-only: nothing content/flag-relevant changed, but ctime /
    // nlink / kind did — PathFingerprint binds ctime+identity, so this
    // still stales stored evidence.
    let content_or_flag_changed = prior.size_bytes != obs.size_bytes
        || prior.mtime_ns != obs.mtime_ns
        || prior.fs_flags != obs.fs_flags
        || prior.ext_flags != obs.ext_flags;
    if !content_or_flag_changed
        && (prior.ctime_ns != obs.ctime_ns
            || prior.nlink != obs.nlink
            || prior.kind != obs.kind)
    {
        out.push(DriftEvent {
            class: DriftClass::MetadataOnlyDrift,
            key,
            path,
            prior_path: None,
            detail: format!(
                "ctime {}→{} nlink {}→{} kind {:?}→{:?}",
                prior.ctime_ns, obs.ctime_ns, prior.nlink, obs.nlink, prior.kind, obs.kind
            ),
        });
    }
}

/// Content signature for copy+delete move detection: entries with the same
/// (kind, size, mtime, allocated) are treated as the same content.
fn content_signature(e: &IndexEntry) -> (EntryKind, u64, i64, u64) {
    (e.kind, e.size_bytes, e.mtime_ns, e.allocated_bytes)
}

/// Pure diff: prior index vs fresh observations → drift events.
/// Deterministic (BTreeMap iteration); one event per (key, class).
pub fn diff_index(prior: &IndexMap, observed: &IndexMap) -> Vec<DriftEvent> {
    let mut out: Vec<DriftEvent> = Vec::new();

    // Phase A — keys present in both.
    for (key, p) in prior {
        if let Some(o) = observed.get(key) {
            if p.path != o.path {
                out.push(DriftEvent {
                    class: DriftClass::MovedOrRenamed,
                    key: *key,
                    path: Some(o.path.clone()),
                    prior_path: Some(p.path.clone()),
                    detail: "same (dev,linkid/ino) at a new path".into(),
                });
            }
            attr_drift_events(*key, p, o, &mut out);
        }
    }

    // Phase B — keys only on one side.
    let mut gone: Vec<(&IndexKey, &IndexEntry)> = Vec::new();
    let mut fresh: Vec<(&IndexKey, &IndexEntry)> = Vec::new();
    for (key, p) in prior {
        if !observed.contains_key(key) {
            gone.push((key, p));
        }
    }
    for (key, o) in observed {
        if !prior.contains_key(key) {
            fresh.push((key, o));
        }
    }

    // Move heuristic: pair gone↔fresh by identical content signature —
    // a rename that changed identity (copy+delete) still surfaces as a
    // move rather than unrelated delete+create noise.
    let mut used_fresh: BTreeSet<IndexKey> = BTreeSet::new();
    let mut deferred_gone: Vec<(&IndexKey, &IndexEntry)> = Vec::new();
    'gone: for (gkey, g) in &gone {
        let sig = content_signature(g);
        for (fkey, f) in &fresh {
            if used_fresh.contains(*fkey) {
                continue;
            }
            if content_signature(f) == sig {
                used_fresh.insert(**fkey);
                out.push(DriftEvent {
                    class: DriftClass::MovedOrRenamed,
                    key: **fkey,
                    path: Some(f.path.clone()),
                    prior_path: Some(g.path.clone()),
                    detail: "identity changed; identical (kind,size,mtime,alloc) signature".into(),
                });
                continue 'gone;
            }
        }
        deferred_gone.push((gkey, g));
    }

    for (gkey, g) in deferred_gone {
        out.push(DriftEvent {
            class: DriftClass::DeletedOutsideScan,
            key: *gkey,
            path: None,
            prior_path: Some(g.path.clone()),
            detail: "indexed entry absent from fresh walk".into(),
        });
    }
    for (fkey, f) in &fresh {
        if used_fresh.contains(*fkey) {
            continue;
        }
        out.push(DriftEvent {
            class: DriftClass::NewFile,
            key: **fkey,
            path: Some(f.path.clone()),
            prior_path: None,
            detail: "entry absent from stored index".into(),
        });
    }

    out
}

// ---------------------------------------------------------------------------
// Report & coverage impact
// ---------------------------------------------------------------------------

/// How the drift affects this cycle's coverage claims (§46 emits a
/// heartbeat coverage block; degraded index ⇒ degraded trust).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageImpact {
    pub drift_events: u64,
    pub new_files: u64,
    pub deletions: u64,
    pub moves: u64,
    /// Canonical paths whose stored evidence is stale (sorted, deduped).
    pub stale_paths: Vec<PathBuf>,
    /// True when drift was found OR the walk was incomplete — prior-cycle
    /// coverage can no longer be assumed accurate.
    pub coverage_degraded: bool,
}

/// Result of a §46 reconciliation sweep over one (or more) roots.
#[derive(Clone, Debug, Default)]
pub struct SweepReport {
    pub drift: Vec<DriftEvent>,
    pub coverage_impact: CoverageImpact,
    /// Roots actually walked this sweep.
    pub roots_swept: Vec<PathBuf>,
    /// False when any root walk was incomplete (budget/fd/depth/errors).
    pub complete: bool,
}

/// Build a [`SweepReport`] from prior index + fresh observations.
/// `observed` entries are folded into an [`IndexMap`] (first entry per
/// key wins — hardlink aliases share a key and are not double-counted).
pub fn reconcile(prior: &IndexMap, observed: impl IntoIterator<Item = IndexEntry>) -> SweepReport {
    let mut obs_map: IndexMap = BTreeMap::new();
    for e in observed {
        obs_map.entry(e.key).or_insert(e);
    }
    let drift = diff_index(prior, &obs_map);

    let mut stale: BTreeSet<PathBuf> = BTreeSet::new();
    let mut impact = CoverageImpact::default();
    for ev in &drift {
        impact.drift_events += 1;
        match ev.class {
            DriftClass::NewFile => impact.new_files += 1,
            DriftClass::DeletedOutsideScan => impact.deletions += 1,
            DriftClass::MovedOrRenamed => impact.moves += 1,
            _ => {}
        }
        if let Some(p) = ev.stale_path() {
            stale.insert(p);
        }
    }
    impact.stale_paths = stale.into_iter().collect();
    impact.coverage_degraded = !drift.is_empty();

    SweepReport {
        drift,
        coverage_impact: impact,
        roots_swept: vec![],
        complete: true,
    }
}

/// §46 sweep of ONE root: fd-relative walk via [`walk_tree`], fold to
/// [`IndexEntry`], diff against `prior`. Incomplete walks degrade coverage
/// but still report whatever drift was observed (fail-visible, not silent).
pub fn sweep_root(
    fs: &dyn FsOps,
    root: &Path,
    prior: &IndexMap,
    cfg: &StowawayConfig,
) -> Result<SweepReport, HmcmError> {
    let walk = walk_tree(fs, root, cfg)?;
    let observed = walk.entries.iter().map(|w| IndexEntry::from_walked(root, w));
    let mut report = reconcile(prior, observed);
    report.roots_swept = vec![root.to_path_buf()];
    report.complete = walk.complete();
    if !report.complete {
        report.coverage_impact.coverage_degraded = true;
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// Store boundary — GAP: no store API exists yet (see module docs)
// ---------------------------------------------------------------------------

/// Read side of the §46 index. GAP(p3A): hmcm-store has no inode-index
/// table/read API — implement against the future `candidates` index or a
/// dedicated `sweep_index` table (§22.2/§46).
pub trait SweepIndexSource: Send + Sync {
    /// Snapshot of the stored index for `root` (canonical paths).
    fn snapshot(&self, root: &Path) -> Result<Vec<IndexEntry>, HmcmError>;
}

/// Write side: mark candidates stale (§46 "paths in plans/ops no longer
/// match fingerprint → mark stale", §34.66 evidence-hash staleness).
/// GAP(p3A): no `mark_stale`/staleness column exists in hmcm-store yet —
/// adapter must map `stale_paths` onto candidate rows or journal a
/// `sweep_drift` ledger record.
pub trait StaleSink: Send + Sync {
    fn mark_stale(&self, paths: &[PathBuf], reason: &str) -> Result<(), HmcmError>;
}

/// No-op sink for observe-only cycles/tests.
pub struct NoopStaleSink;

impl StaleSink for NoopStaleSink {
    fn mark_stale(&self, _paths: &[PathBuf], _reason: &str) -> Result<(), HmcmError> {
        Ok(())
    }
}

/// Push `report.coverage_impact.stale_paths` into the store boundary.
/// Returns the number of paths submitted. `reason` should identify the
/// sweep (e.g. "sweep_drift" or a cycle id).
pub fn apply_stale(
    sink: &dyn StaleSink,
    report: &SweepReport,
    reason: &str,
) -> Result<usize, HmcmError> {
    let paths = &report.coverage_impact.stale_paths;
    sink.mark_stale(paths, reason)?;
    Ok(paths.len())
}

// ---------------------------------------------------------------------------
// Tests — pure diff/reconcile logic (no fs needed)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(dev: u64, ino: u64, file_id: u64, path: &str) -> IndexEntry {
        IndexEntry {
            key: IndexKey::of(dev, ino, file_id),
            path: PathBuf::from(path),
            kind: EntryKind::File,
            size_bytes: 100,
            allocated_bytes: 128,
            mtime_ns: 1_000,
            ctime_ns: 1_000,
            nlink: 1,
            fs_flags: FsFlags::empty(),
            ext_flags: None,
        }
    }

    fn classes(events: &[DriftEvent]) -> Vec<DriftClass> {
        events.iter().map(|e| e.class).collect()
    }

    #[test]
    fn identical_maps_produce_no_drift() {
        let mut prior = IndexMap::new();
        prior.insert(IndexKey::of(1, 10, 0), entry(1, 10, 0, "/a/f"));
        let mut obs = IndexMap::new();
        obs.insert(IndexKey::of(1, 10, 0), entry(1, 10, 0, "/a/f"));
        assert!(diff_index(&prior, &obs).is_empty());
    }

    #[test]
    fn file_changed_outside_scan_on_size_or_mtime() {
        let key = IndexKey::of(1, 10, 0);
        let mut prior = IndexMap::new();
        prior.insert(key, entry(1, 10, 0, "/a/f"));
        let mut changed = entry(1, 10, 0, "/a/f");
        changed.size_bytes = 200;
        let mut obs = IndexMap::new();
        obs.insert(key, changed);
        let ev = diff_index(&prior, &obs);
        assert_eq!(classes(&ev), vec![DriftClass::FileChangedOutsideScan]);
        assert!(ev[0].stale_path().is_some());

        // mtime-only content change also counts as changed, not metadata
        let mut prior2 = IndexMap::new();
        prior2.insert(key, entry(1, 10, 0, "/a/f"));
        let mut m = entry(1, 10, 0, "/a/f");
        m.mtime_ns = 2_000;
        let mut obs2 = IndexMap::new();
        obs2.insert(key, m);
        assert_eq!(classes(&diff_index(&prior2, &obs2)), vec![DriftClass::FileChangedOutsideScan]);
    }

    #[test]
    fn deleted_and_new_files() {
        let gone = IndexKey::of(1, 10, 0);
        let newk = IndexKey::of(1, 11, 0);
        let mut prior = IndexMap::new();
        prior.insert(gone, entry(1, 10, 0, "/a/old"));
        let mut obs = IndexMap::new();
        // different size+mtime so it is NOT a move candidate
        let mut n = entry(1, 11, 0, "/a/new");
        n.size_bytes = 999;
        n.mtime_ns = 5_000;
        obs.insert(newk, n);
        let ev = diff_index(&prior, &obs);
        assert!(ev.iter().any(|e| e.class == DriftClass::DeletedOutsideScan && e.prior_path.as_deref() == Some(Path::new("/a/old"))));
        assert!(ev.iter().any(|e| e.class == DriftClass::NewFile && e.path.as_deref() == Some(Path::new("/a/new"))));
    }

    #[test]
    fn rename_same_identity_is_moved() {
        let key = IndexKey::of(1, 10, 0);
        let mut prior = IndexMap::new();
        prior.insert(key, entry(1, 10, 0, "/a/oldname"));
        let mut obs = IndexMap::new();
        obs.insert(key, entry(1, 10, 0, "/a/newname"));
        let ev = diff_index(&prior, &obs);
        assert_eq!(classes(&ev), vec![DriftClass::MovedOrRenamed]);
        let e = &ev[0];
        assert_eq!(e.path.as_deref(), Some(Path::new("/a/newname")));
        assert_eq!(e.prior_path.as_deref(), Some(Path::new("/a/oldname")));
    }

    #[test]
    fn copy_delete_signature_pairs_as_move() {
        // different ino/file_id but identical content signature
        let gk = IndexKey::of(1, 10, 0);
        let fk = IndexKey::of(1, 20, 0);
        let mut prior = IndexMap::new();
        prior.insert(gk, entry(1, 10, 0, "/a/old"));
        let mut obs = IndexMap::new();
        obs.insert(fk, entry(1, 20, 0, "/b/new"));
        let ev = diff_index(&prior, &obs);
        assert_eq!(classes(&ev), vec![DriftClass::MovedOrRenamed]);
        assert_eq!(ev[0].prior_path.as_deref(), Some(Path::new("/a/old")));
    }

    #[test]
    fn ctime_only_diff_is_metadata_drift() {
        let key = IndexKey::of(1, 10, 0);
        let mut prior = IndexMap::new();
        prior.insert(key, entry(1, 10, 0, "/a/f"));
        let mut obs = IndexMap::new();
        let mut o = entry(1, 10, 0, "/a/f");
        o.ctime_ns = 9_999;
        obs.insert(key, o);
        assert_eq!(classes(&diff_index(&prior, &obs)), vec![DriftClass::MetadataOnlyDrift]);
    }

    #[test]
    fn flag_diff_is_permission_flag_drift() {
        let key = IndexKey::of(1, 10, 0);
        let mut prior = IndexMap::new();
        prior.insert(key, entry(1, 10, 0, "/a/f"));
        let mut obs = IndexMap::new();
        let mut o = entry(1, 10, 0, "/a/f");
        o.fs_flags = FsFlags::UF_IMMUTABLE;
        obs.insert(key, o);
        let ev = diff_index(&prior, &obs);
        assert!(ev.iter().any(|e| e.class == DriftClass::PermissionFlagDrift));
        // flags are not content: no FileChanged event
        assert!(!ev.iter().any(|e| e.class == DriftClass::FileChangedOutsideScan));
    }

    #[test]
    fn stale_paths_exclude_new_files() {
        let gone = IndexKey::of(1, 10, 0);
        let newk = IndexKey::of(1, 11, 0);
        let mut prior = IndexMap::new();
        prior.insert(gone, entry(1, 10, 0, "/a/old"));
        let mut obs = IndexMap::new();
        let mut n = entry(1, 11, 0, "/a/new");
        n.size_bytes = 1;
        n.mtime_ns = 1;
        obs.insert(newk, n);
        let rep = reconcile(&prior, obs.values().cloned());
        assert_eq!(rep.coverage_impact.stale_paths, vec![PathBuf::from("/a/old")]);
        assert_eq!(rep.coverage_impact.deletions, 1);
        assert_eq!(rep.coverage_impact.new_files, 1);
        assert!(rep.coverage_impact.coverage_degraded);
    }

    #[test]
    fn linkid_preferred_over_ino_for_key() {
        // same ino, different file_id → different keys (linkid wins)
        assert_ne!(IndexKey::of(1, 5, 100), IndexKey::of(1, 5, 200));
        // file_id == 0 → falls back to ino
        assert_eq!(IndexKey::of(1, 5, 0), IndexKey::of(1, 5, 0));
        assert_eq!(IndexKey::of(1, 5, 0).id, 5);
        assert_eq!(IndexKey::of(1, 5, 77).id, 77);
    }

    #[test]
    fn apply_stale_forwards_paths() {
        struct Rec(std::sync::Mutex<Vec<PathBuf>>);
        impl StaleSink for Rec {
            fn mark_stale(&self, paths: &[PathBuf], _r: &str) -> Result<(), HmcmError> {
                self.0.lock().unwrap().extend_from_slice(paths);
                Ok(())
            }
        }
        let mut prior = IndexMap::new();
        prior.insert(IndexKey::of(1, 1, 0), entry(1, 1, 0, "/x"));
        let rep = reconcile(&prior, std::iter::empty());
        let sink = Rec(std::sync::Mutex::new(vec![]));
        let n = apply_stale(&sink, &rep, "test").unwrap();
        assert_eq!(n, 1);
        assert_eq!(sink.0.lock().unwrap().as_slice(), &[PathBuf::from("/x")]);
        let _ = NoopStaleSink.mark_stale(&[], "x");
    }
}
