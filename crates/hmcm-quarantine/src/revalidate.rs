//! check_in_quarantine() — the 7-point revalidation chain (bead adz;
//! spec §8.3/S23.6, SI-7). REQUIRED before purge OR restore; ANY single
//! failure → RETAIN the entry, retry next sweep (min interval 10 min),
//! increment `purge_deferred`.
//!
//! The seven points (spec order):
//! 1. canonical path strictly inside the CORRECT qroot for its volume
//! 2. layout `<plan-id>/<NNN>-*` matches exactly
//! 3. no symlink component anywhere in the path
//! 4. journal agrees — LAST record for entry_id is qcommit
//! 5. state == Quarantined in the index
//! 6. manifest spot-check (size+mtime) unchanged since the move
//! 7. no `.hmcm-protect` marker at original_path or inside the entry

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use hmcm_core::clock::Timestamp;
use hmcm_core::quarantine::{QState, QuarantineEntry};
use hmcm_core::traits::FsOps;
use hmcm_core::types::EntryKind;
use hmcm_store::journal;

use crate::entry;
use crate::index;
use crate::root::QuarantineRootResolver;

/// Default minimum interval between revalidation attempts per entry
/// (spec §8.3: "retry at the next sweep (minimum interval 10 minutes)").
pub const DEFAULT_MIN_INTERVAL: Duration = Duration::from_secs(600);

/// Marker filename honored at original_path and inside quarantine entries.
pub const PROTECT_MARKER: &str = ".hmcm-protect";

/// One failed revalidation point (diagnostics + purge_deferred accounting).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckFailure {
    /// 1. path escaped / wrong qroot for the entry's volume
    OutsideQroot,
    /// 2. layout doesn't match `<plan-id>/<NNN>-<basename>`
    BadLayout,
    /// 3. a symlink component exists in the stored path
    SymlinkComponent(String),
    /// 4. journal last record isn't qcommit (or journal unreadable)
    JournalDisagrees(String),
    /// 5. index state != quarantined (or row missing)
    BadState(String),
    /// 6. size/mtime drift since move — full rehash investigation needed
    ManifestDrift(String),
    /// 7. `.hmcm-protect` marker present at original or inside entry
    ProtectMarker(String),
    /// entry itself missing on disk
    Missing,
}

impl std::fmt::Display for CheckFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckFailure::OutsideQroot => write!(f, "outside correct qroot"),
            CheckFailure::BadLayout => write!(f, "layout mismatch"),
            CheckFailure::SymlinkComponent(p) => write!(f, "symlink component: {p}"),
            CheckFailure::JournalDisagrees(m) => write!(f, "journal: {m}"),
            CheckFailure::BadState(m) => write!(f, "state: {m}"),
            CheckFailure::ManifestDrift(m) => write!(f, "manifest drift: {m}"),
            CheckFailure::ProtectMarker(p) => write!(f, "protect marker: {p}"),
            CheckFailure::Missing => write!(f, "entry missing on disk"),
        }
    }
}

/// Context bundle for [`check_in_quarantine`].
pub struct RevalidationCtx<'a> {
    pub fs: &'a dyn FsOps,
    /// path to the authoritative JSONL journal (journal/journal.jsonl)
    pub journal_path: &'a Path,
    /// rebuildable index connection (for state lookup)
    pub db: &'a rusqlite::Connection,
    /// resolver used to re-derive the CORRECT qroot for entry.volume
    pub resolver: &'a QuarantineRootResolver,
}

/// Per-entry attempt throttling: enforces the minimum revalidation
/// interval so a failing entry isn't hammered every sweep.
#[derive(Default)]
pub struct RevalidationTracker {
    last_attempt: Mutex<HashMap<String, Timestamp>>,
}

impl RevalidationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true when an attempt is permitted now (and records it).
    /// `now`/`min_interval` are caller-supplied for determinism.
    pub fn allow_attempt(
        &self,
        entry_id: &str,
        now: Timestamp,
        min_interval: Duration,
    ) -> bool {
        let mut g = self.last_attempt.lock().unwrap();
        if let Some(prev) = g.get(entry_id) {
            let elapsed_ms = now.as_millis() - prev.as_millis();
            if elapsed_ms >= 0 && (elapsed_ms as u64) < min_interval.as_millis() as u64 {
                return false;
            }
        }
        g.insert(entry_id.to_string(), now);
        true
    }
}

/// THE gate for purge and restore. Returns Ok(()) only when ALL seven
/// points pass; otherwise the full failure list (retain + count deferred).
pub fn check_in_quarantine(
    entry: &QuarantineEntry,
    ctx: &RevalidationCtx,
) -> Result<(), Vec<CheckFailure>> {
    let mut failures = Vec::new();

    // ---------- point 1: canonical path inside CORRECT qroot ----------
    let root = match ctx.resolver.resolve(&entry.volume, None) {
        Ok(r) => Some(r),
        Err(_) => {
            failures.push(CheckFailure::OutsideQroot);
            None
        }
    };
    let qroot_canon = root
        .as_ref()
        .and_then(|r| ctx.fs.canonicalize(&r.path).ok());
    let entry_canon = ctx.fs.canonicalize(&entry.quarantine_path).ok();

    if let (Some(qc), Some(ec)) = (&qroot_canon, &entry_canon) {
        if !ec.starts_with(qc) {
            failures.push(CheckFailure::OutsideQroot);
        }
    } else {
        // canonicalize failed — entry may be gone (Missing covers it) or
        // path raced; treat as OutsideQroot only when we can't prove
        // containment. Missing check below reports the real cause.
        if entry_canon.is_none() {
            // fallthrough — Missing will fire
        } else {
            failures.push(CheckFailure::OutsideQroot);
        }
    }

    // ---------- point 2: layout `<plan-id>/<NNN>-*` ----------
    // Reconstruct the two-component relative path from the immediate
    // parent dir name (= plan-id) + file name — robust whether or not
    // canonical containment held (point 1 reports that separately).
    let rel = entry
        .quarantine_path
        .parent()
        .and_then(|p| p.file_name())
        .zip(entry.quarantine_path.file_name())
        .map(|(plan, name)| PathBuf::from(plan).join(name));
    let rel_ok = rel
        .as_deref()
        .and_then(entry::parse_layout)
        .map(|l| l.plan_id == entry.plan_id && l.seq == entry.seq)
        .unwrap_or(false);
    if !rel_ok {
        failures.push(CheckFailure::BadLayout);
    }

    // ---------- point 3: no symlink component ----------
    // canonicalize() already resolved links, so we lstat each component of
    // the STORED path (entry.quarantine_path) — a symlink anywhere in the
    // chain is a rejection even if it currently resolves inside qroot.
    let mut cur = PathBuf::new();
    for comp in entry.quarantine_path.components() {
        cur.push(comp.as_os_str());
        if let Ok(Some(meta)) = ctx.fs.stat_path(&cur) {
            if meta.kind == EntryKind::Symlink {
                failures.push(CheckFailure::SymlinkComponent(cur.display().to_string()));
                break;
            }
        }
    }

    // ---------- point 4: journal agrees — last record = qcommit ----------
    match journal::read_all(ctx.journal_path) {
        Ok(records) => {
            let relevant: Vec<&journal::JournalRecord> = records
                .iter()
                .filter(|r| {
                    r.payload
                        .get("entry_id")
                        .and_then(|v| v.as_str())
                        == Some(entry.id.as_str())
                        && matches!(r.kind.as_str(), "qintent" | "qcommit" | "qabort")
                })
                .collect();
            match relevant.last() {
                Some(last) if last.kind == "qcommit" => {}
                Some(last) => failures.push(CheckFailure::JournalDisagrees(format!(
                    "last record kind={} seq={}",
                    last.kind, last.seq
                ))),
                None => failures.push(CheckFailure::JournalDisagrees(
                    "no qintent/qcommit records for entry".into(),
                )),
            }
        }
        Err(e) => failures.push(CheckFailure::JournalDisagrees(format!("read: {e}"))),
    }

    // ---------- point 5: state == Quarantined ----------
    match index::get_state(ctx.db, &entry.id) {
        Ok(Some(s)) if s == QState::Quarantined.as_str() => {}
        Ok(Some(s)) => failures.push(CheckFailure::BadState(format!(
            "index state={s}"
        ))),
        Ok(None) => failures.push(CheckFailure::BadState("no index row".into())),
        Err(e) => failures.push(CheckFailure::BadState(format!("db: {e}"))),
    }

    // ---------- point 6: manifest spot-check (size+mtime) ----------
    match ctx.fs.stat_path(&entry.quarantine_path) {
        Ok(None) => failures.push(CheckFailure::Missing),
        Ok(Some(meta)) => {
            if let Err(f) = manifest_spot_check(entry, &meta) {
                failures.push(f);
            }
        }
        Err(e) => failures.push(CheckFailure::ManifestDrift(format!("stat: {e}"))),
    }

    // ---------- point 7: .hmcm-protect marker ----------
    if let Some(p) = find_protect_marker(entry, ctx.fs) {
        failures.push(CheckFailure::ProtectMarker(p));
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

/// Point-6 helper: size+mtime spot-check against the stored manifest.
/// Single-file entries compare size+mtime exactly; directory entries
/// compare the root's allocated size (cheap proxy — full merkle rehash is
/// reserved for detected drift, spec §8.3 point 2 / §23.6).
fn manifest_spot_check(
    entry: &QuarantineEntry,
    meta: &hmcm_core::types::FsMeta,
) -> Result<(), CheckFailure> {
    let m = &entry.manifest;
    // mtime must lie inside the recorded [oldest,newest] window.
    if m.oldest_mtime_ns > 0
        && m.newest_mtime_ns > 0
        && (meta.mtime_ns < m.oldest_mtime_ns || meta.mtime_ns > m.newest_mtime_ns)
    {
        return Err(CheckFailure::ManifestDrift(format!(
            "mtime {} outside [{},{}]",
            meta.mtime_ns, m.oldest_mtime_ns, m.newest_mtime_ns
        )));
    }
    if m.file_count == 1 && meta.kind != EntryKind::Dir {
        // single file: size must match (logical OR allocated, same rule
        // as PathFingerprint::still_matches — sparse/cloned files).
        let size_ok = meta.logical_data_bytes == m.allocated_bytes
            || meta.allocated_bytes == m.allocated_bytes
            || meta.logical_allfork_bytes == m.allocated_bytes;
        if !size_ok {
            return Err(CheckFailure::ManifestDrift(format!(
                "size {} != manifest {}",
                meta.logical_data_bytes, m.allocated_bytes
            )));
        }
    }
    // GAP: for DIRECTORY entries there is no cheap size spot-check —
    // FsMeta.allocated_bytes on a dir is the inode's own allocsize, NOT
    // the descendant-byte sum stored in manifest.allocated_bytes, so
    // equality would always false-positive. Dir drift detection relies
    // on the mtime window above + merkle rehash triggered by callers
    // when warranted (spec leaves "size" undefined for trees).
    Ok(())
}

/// Point-7 helper: look for `.hmcm-protect` at the original path and
/// inside the quarantine entry.
///
/// Interpretation (GAP — spec doesn't pin the exact marker placement):
/// - `<original_path>/.hmcm-protect` when original is a directory
/// - `<quarantine_path>/.hmcm-protect` when entry is a directory
/// - one level INSIDE the quarantine entry (immediate children named
///   `.hmcm-protect`) — a marker dropped post-move by a user/process.
fn find_protect_marker(entry: &QuarantineEntry, fs: &dyn FsOps) -> Option<String> {
    let marker_name = PROTECT_MARKER;

    // original_path side: only meaningful for dir originals
    let orig_marker = entry.original_path.join(marker_name);
    if fs.exists_lstat(&orig_marker).unwrap_or(false) {
        return Some(format!("original: {}", orig_marker.display()));
    }

    // quarantine side: marker at entry root or one level inside
    let q_marker = entry.quarantine_path.join(marker_name);
    if fs.exists_lstat(&q_marker).unwrap_or(false) {
        return Some(format!("quarantine: {}", q_marker.display()));
    }
    // one level inside — bounded scan via pinned dirfd
    if let Ok(dirfd) = fs.open_dir_pinned(&entry.quarantine_path) {
        if let Ok(batch) = fs.bulk_entries(dirfd.as_ref(), 4096) {
            for b in batch {
                if b.name == std::ffi::OsStr::new(marker_name) {
                    return Some(format!(
                        "inside entry: {}",
                        entry.quarantine_path.join(marker_name).display()
                    ));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::types::FsMeta;

    fn meta(kind: EntryKind, size: u64, alloc: u64, mtime: i64) -> FsMeta {
        FsMeta {
            kind,
            logical_data_bytes: size,
            allocated_bytes: alloc,
            mtime_ns: mtime,
            ..Default::default()
        }
    }

    fn entry_with_manifest(file_count: u64, alloc: u64, oldest: i64, newest: i64) -> QuarantineEntry {
        QuarantineEntry {
            id: "q-test".into(),
            plan_id: "20261203-a1b2c3".into(),
            seq: 1,
            original_path: PathBuf::from("/orig"),
            quarantine_path: PathBuf::from("/q/20261203-a1b2c3/001-x"),
            volume: Default::default(),
            fs_fsid: 0,
            src_parent_dev: 0,
            src_parent_ino: 0,
            bytes: alloc,
            reason: "test".into(),
            tier_at_scan: hmcm_core::verdict::Tier::Uncertain,
            evidence_hash: "h".into(),
            manifest: hmcm_core::quarantine::EntryManifest {
                file_count,
                dir_count: 0,
                allocated_bytes: alloc,
                private_bytes_est: None,
                newest_mtime_ns: newest,
                oldest_mtime_ns: oldest,
                root_fingerprint: crate::entry::empty_root_fingerprint(),
                entries_merkle: None,
                sampled: false,
            },
            state: QState::Quarantined,
            journal_seqs: vec![],
            quarantined_at: Timestamp(0),
            expires_at: Timestamp(0),
            restored_at: None,
            purged_at: None,
        }
    }

    #[test]
    fn spot_check_file_ok() {
        let e = entry_with_manifest(1, 100, 1000, 2000);
        let m = meta(EntryKind::File, 100, 100, 1500);
        assert!(manifest_spot_check(&e, &m).is_ok());
    }

    #[test]
    fn spot_check_size_drift() {
        let e = entry_with_manifest(1, 100, 1000, 2000);
        let m = meta(EntryKind::File, 200, 200, 1500);
        assert!(matches!(
            manifest_spot_check(&e, &m),
            Err(CheckFailure::ManifestDrift(_))
        ));
    }

    #[test]
    fn spot_check_mtime_outside_window() {
        let e = entry_with_manifest(1, 100, 1000, 2000);
        let m = meta(EntryKind::File, 100, 100, 5000);
        assert!(matches!(
            manifest_spot_check(&e, &m),
            Err(CheckFailure::ManifestDrift(_))
        ));
    }

    #[test]
    fn spot_check_dir_no_size_compare() {
        // dirs: allocsize of the inode is incomparable to the manifest's
        // descendant-byte sum → no drift from alloc difference (GAP noted
        // in manifest_spot_check); mtime window still enforced.
        let e = entry_with_manifest(3, 4096, 1000, 2000);
        let m = meta(EntryKind::Dir, 0, 8192, 1500);
        assert!(manifest_spot_check(&e, &m).is_ok());
        let m2 = meta(EntryKind::Dir, 0, 8192, 9000);
        assert!(matches!(
            manifest_spot_check(&e, &m2),
            Err(CheckFailure::ManifestDrift(_))
        ));
    }

    #[test]
    fn tracker_min_interval() {
        let t = RevalidationTracker::new();
        let now = Timestamp(1_000_000);
        assert!(t.allow_attempt("e1", now, DEFAULT_MIN_INTERVAL));
        // 1s later → denied
        assert!(!t.allow_attempt("e1", now.add(Duration::from_secs(1)), DEFAULT_MIN_INTERVAL));
        // 601s later → allowed
        assert!(t.allow_attempt("e1", now.add(Duration::from_secs(601)), DEFAULT_MIN_INTERVAL));
        // different entry unaffected
        assert!(t.allow_attempt("e2", now, DEFAULT_MIN_INTERVAL));
    }

    #[test]
    fn failure_display() {
        assert!(CheckFailure::OutsideQroot.to_string().contains("qroot"));
        assert!(CheckFailure::ProtectMarker("x".into()).to_string().contains("x"));
    }
}
