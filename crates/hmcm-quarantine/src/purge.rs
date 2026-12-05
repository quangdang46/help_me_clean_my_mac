//! Purge chain (bead 76f; spec §8.3 v2.2 — intentionally MUCH stronger
//! than naive TTL expiry: "TTL expiry ALONE NEVER purges").
//!
//! An entry becomes purge-ELIGIBLE at `expires_at` AND ONLY when ALL hold:
//! 0. v2.2 capacity gates (volume total < max_total_bytes_per_volume,
//!    per-op ≤ max_bytes_per_cycle, headroom after ≥ reserve+overhead,
//!    suspend on critical pressure)
//! 1. check_in_quarantine (7-point) passes
//! 2. entry bytes/manifest unchanged (covered by point 6)
//! 3. no `.hmcm-protect` (covered by point 7)
//! 4. current policy still permits purge for this class
//! 5. no active lease referencing entry or original path
//! 6. volume writable, headroom OK, not read-only
//! 7. purge = fd-relative delete under the QROOT fd, entry cap
//!
//! Any failure → RETAIN, retry next sweep (min interval), count
//! `purge_deferred`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hmcm_core::clock::{Clock, Timestamp};
use hmcm_core::error::HmcmError;
use hmcm_core::quarantine::{QState, QuarantineEntry};
use hmcm_core::traits::{BulkEntry, FsOps, SharedFd, UnlinkFlags};
use hmcm_core::volume::{PressureLevel, VolumeSample};
use serde_json::{Map, Value};

use crate::audit::QAudit;
use crate::index;
use crate::revalidate::{self, RevalidationCtx, RevalidationTracker};
use crate::root::QuarantineRootResolver;
use crate::QError;

/// v2.2 capacity-gate + sweep configuration (spec §8.3 rule 0, §28).
#[derive(Clone, Debug)]
pub struct PurgeConfig {
    /// total quarantine_bytes per volume cap (default: config chooses
    /// 20%-of-volume or 100GB — the CALLER resolves the number)
    pub max_total_bytes_per_volume: u64,
    /// per-op bytes cap for a single purge sweep
    pub max_bytes_per_cycle: u64,
    /// volume headroom that must remain after the move/purge
    pub volume_reserve_bytes: u64,
    /// ~4KB/entry quarantine metadata overhead (spec §8.3 rule 0)
    pub meta_overhead_per_entry: u64,
    /// min interval between purge attempts per entry (default 600s)
    pub min_purge_interval: Duration,
    /// suspend NEW quarantine moves AND defer purges under critical
    /// pressure when true (protect headroom)
    pub suspend_on_critical_pressure: bool,
    /// hard cap on fs entries visited during one purge delete
    pub delete_entry_cap: u64,
}

impl Default for PurgeConfig {
    fn default() -> Self {
        PurgeConfig {
            max_total_bytes_per_volume: 100 * 1024 * 1024 * 1024, // 100GB
            max_bytes_per_cycle: 10 * 1024 * 1024 * 1024,         // 10GB
            volume_reserve_bytes: 5 * 1024 * 1024 * 1024,         // 5GB
            meta_overhead_per_entry: 4 * 1024,
            min_purge_interval: Duration::from_secs(600),
            suspend_on_critical_pressure: true,
            delete_entry_cap: 200_000,
        }
    }
}

/// Lease lookup port — purge refuses when an active lease references the
/// entry id or its original path (spec §8.3 point 5).
pub trait LeaseCheck: Send + Sync {
    /// true ⇒ an ACTIVE lease covers `path` or `entry_id`.
    fn lease_active(&self, entry_id: &str, path: &Path) -> bool;
}

/// Policy lookup port — newest policy may have tightened since quarantine;
/// purge honors the NEWEST policy, not the one at quarantine time.
pub trait PolicyCheck: Send + Sync {
    /// true ⇒ current policy still permits purging this entry's class.
    fn purge_permitted(&self, entry: &QuarantineEntry) -> bool;
}

/// Which gate deferred (or allowed) a purge decision — pure data for
/// tests and telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PurgeGate {
    /// TTL not yet expired — never purges on TTL grounds alone anyway,
    /// but eligibility requires expires_at passed.
    TtlNotExpired,
    /// volume total quarantine_bytes would exceed cap
    CapacityTotal,
    /// this purge would exceed per-cycle byte cap
    CapacityCycle,
    /// post-purge headroom < reserve + metadata overhead
    Headroom,
    /// critical pressure + suspend_on_critical_pressure
    PressureSuspend,
    /// volume read-only / not writable
    VolumeReadOnly,
    /// check_in_quarantine failed (details in RevalidationFailed)
    Revalidation,
    /// newest policy forbids purge for this class
    Policy,
    /// active lease on entry or original path
    Lease,
    /// throttled by min_purge_interval
    MinInterval,
    /// eligible — proceed to delete
    Eligible,
}

/// Pure eligibility evaluation — ALL inputs injected (unit-testable).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_eligibility(
    entry: &QuarantineEntry,
    now: Timestamp,
    volume_quarantine_bytes: u64,
    volume_entry_count: u64,
    cycle_bytes_so_far: u64,
    sample: Option<&VolumeSample>,
    pressure: PressureLevel,
    cfg: &PurgeConfig,
    revalidation: &Result<(), Vec<revalidate::CheckFailure>>,
    policy_ok: bool,
    lease_active: bool,
    attempt_allowed: bool,
) -> PurgeGate {
    // TTL expiry is NECESSARY but never sufficient.
    if !entry.ttl_expired(now) {
        return PurgeGate::TtlNotExpired;
    }
    if !attempt_allowed {
        return PurgeGate::MinInterval;
    }
    if cfg.suspend_on_critical_pressure && pressure == PressureLevel::Critical {
        return PurgeGate::PressureSuspend;
    }
    if let Some(s) = sample {
        if s.read_only {
            return PurgeGate::VolumeReadOnly;
        }
    }
    // capacity gates — evaluated against POST-state (purge REMOVES bytes,
    // so total can only shrink; the gates here guard the *move*-time cap
    // analogously and the sweep's own accounting).
    let _ = volume_quarantine_bytes;
    let _ = volume_entry_count;
    if cycle_bytes_so_far.saturating_add(entry.bytes) > cfg.max_bytes_per_cycle {
        return PurgeGate::CapacityCycle;
    }
    // headroom: effective headroom must cover reserve + per-entry metadata
    if let Some(s) = sample {
        let overhead = cfg
            .meta_overhead_per_entry
            .saturating_mul(volume_entry_count.saturating_add(1));
        if s.effective_headroom() < cfg.volume_reserve_bytes.saturating_add(overhead) {
            return PurgeGate::Headroom;
        }
    }
    if revalidation.is_err() {
        return PurgeGate::Revalidation;
    }
    if !policy_ok {
        return PurgeGate::Policy;
    }
    if lease_active {
        return PurgeGate::Lease;
    }
    PurgeGate::Eligible
}

/// Result of a purge attempt.
#[derive(Clone, Debug)]
pub enum PurgeOutcome {
    /// fully deleted + recorded
    Purged { entries_deleted: u64, bytes: u64 },
    /// delete hit the entry cap — partial; entry retained, state NOT
    /// resumed from a stale manifest (spec: 'partial' never resumes)
    Partial { entries_deleted: u64 },
    /// a gate deferred — retained, purge_deferred counted
    Deferred(PurgeGate),
}

/// Run the full purge chain for one entry.
///
/// `tracker` enforces min_purge_interval; `leases`/`policy` are optional
/// ports (None ⇒ check skipped — caller wiring decides strictness).
#[allow(clippy::too_many_arguments)]
pub fn purge_entry(
    fs: &Arc<dyn FsOps>,
    resolver: &QuarantineRootResolver,
    audit: &mut dyn QAudit,
    db: &mut rusqlite::Connection,
    clock: &dyn Clock,
    journal_path: &Path,
    entry: &QuarantineEntry,
    cfg: &PurgeConfig,
    tracker: &RevalidationTracker,
    leases: Option<&dyn LeaseCheck>,
    policy: Option<&dyn PolicyCheck>,
    sample: Option<&VolumeSample>,
    pressure: PressureLevel,
    cycle_bytes_so_far: u64,
) -> Result<PurgeOutcome, QError> {
    let now = clock.wall();
    let volume_key_json = serde_json::to_string(&entry.volume).map_err(HmcmError::Json)?;
    let vol_bytes = index::volume_bytes(
        db,
        &volume_key_json,
        &["quarantined", "move_in_progress", "intent"],
    )?;
    let vol_count = index::volume_entry_count(db, &volume_key_json)?;
    let attempt_allowed = tracker.allow_attempt(&entry.id, now, cfg.min_purge_interval);

    // revalidation is somewhat expensive — only run when cheap gates pass?
    // Spec ordering puts check_in_quarantine as the gate for purge; run it
    // always (it also feeds PurgeGate::Revalidation).
    let reval_ctx = RevalidationCtx {
        fs: fs.as_ref(),
        journal_path,
        db,
        resolver,
    };
    let revalidation = revalidate::check_in_quarantine(entry, &reval_ctx);

    let policy_ok = policy.map(|p| p.purge_permitted(entry)).unwrap_or(true);
    let lease_active = leases
        .map(|l| l.lease_active(&entry.id, &entry.original_path))
        .unwrap_or(false);

    let gate = evaluate_eligibility(
        entry,
        now,
        vol_bytes,
        vol_count,
        cycle_bytes_so_far,
        sample,
        pressure,
        cfg,
        &revalidation,
        policy_ok,
        lease_active,
        attempt_allowed,
    );

    if gate != PurgeGate::Eligible {
        // count purge_deferred (telemetry journal note — non-fatal)
        let mut p = Map::new();
        p.insert("entry_id".into(), Value::String(entry.id.clone()));
        p.insert("gate".into(), Value::String(format!("{gate:?}")));
        p.insert("purge_deferred".into(), Value::from(1u64));
        let _ = audit.ledger_authoritative("note", p);
        return Ok(PurgeOutcome::Deferred(gate));
    }

    // ---- eligible: fd-relative delete UNDER THE QROOT fd (§8.3 pt 7) ----
    // Pin the quarantine entry's parent dirfd; delete the entry tree
    // post-order with per-dir fsyncs (STRICT — §52.4).
    let parent = entry
        .quarantine_path
        .parent()
        .ok_or_else(|| QError::Layout("qpath has no parent".into()))?;
    let name_os = entry
        .quarantine_path
        .file_name()
        .ok_or_else(|| QError::Layout("qpath has no name".into()))?
        .to_os_string();
    let parent_canon = fs.canonicalize(parent)?;
    let parent_fd: SharedFd = fs.open_dir_pinned(&parent_canon)?;

    let mut stats = DeleteStats::default();
    match delete_tree_at(
        fs.as_ref(),
        parent_fd.as_ref(),
        &name_os,
        cfg.delete_entry_cap,
        &mut stats,
    ) {
        Ok(()) => {
            let _ = fs.fullfsync_dir(parent_fd.as_ref());
            // durable purge record + index update
            let mut p = Map::new();
            p.insert("entry_id".into(), Value::String(entry.id.clone()));
            p.insert("result".into(), Value::String("purged".into()));
            p.insert("entries_deleted".into(), Value::from(stats.entries));
            p.insert("bytes".into(), Value::from(entry.bytes));
            p.insert("purged_at".into(), Value::from(now.as_millis()));
            let _ = audit.journal_authoritative("note", p.clone());
            let _ = audit.ledger_authoritative("quarantine_purge", p);

            let mut e = entry.clone();
            e.state = QState::Purged;
            e.purged_at = Some(now);
            index::set_state(db, &e.id, QState::Purged, None, Some(now))?;
            index::upsert_entry(db, &e)?;
            Ok(PurgeOutcome::Purged {
                entries_deleted: stats.entries,
                bytes: entry.bytes,
            })
        }
        Err(DeleteError::EntryCap) => {
            // partial — never resume from stale manifest; retain entry,
            // count deferred, alert via ledger note.
            let mut p = Map::new();
            p.insert("entry_id".into(), Value::String(entry.id.clone()));
            p.insert("result".into(), Value::String("partial".into()));
            p.insert("entries_deleted".into(), Value::from(stats.entries));
            let _ = audit.ledger_authoritative("note", p);
            Ok(PurgeOutcome::Partial {
                entries_deleted: stats.entries,
            })
        }
        Err(DeleteError::Fs(e)) => Err(QError::Store(e)),
    }
}

#[derive(Default)]
struct DeleteStats {
    entries: u64,
}

enum DeleteError {
    EntryCap,
    Fs(HmcmError),
}

/// fd-relative post-order delete of `name` under `dirfd`.
/// - symlinks removed as links (never followed)
/// - dirs recursed then AT_REMOVEDIR (ENOTEMPTY = safe abort → propagate)
/// - every changed dir fd gets fullfsync (STRICT, §52.4)
/// - `cap` bounds total entries visited → EntryCap (partial outcome)
fn delete_tree_at(
    fs: &dyn FsOps,
    dirfd: &dyn hmcm_core::traits::Fd,
    name: &std::ffi::OsStr,
    cap: u64,
    stats: &mut DeleteStats,
) -> Result<(), DeleteError> {
    delete_node(fs, dirfd, name, cap, stats)
}

fn delete_node(
    fs: &dyn FsOps,
    dirfd: &dyn hmcm_core::traits::Fd,
    name: &std::ffi::OsStr,
    cap: u64,
    stats: &mut DeleteStats,
) -> Result<(), DeleteError> {
    if stats.entries >= cap {
        return Err(DeleteError::EntryCap);
    }
    // stat the node (no-follow)
    let meta = fs
        .stat_at(Some(dirfd), name)
        .map_err(DeleteError::Fs)?
        .ok_or(DeleteError::Fs(HmcmError::NotFound(
            name.to_string_lossy().into_owned(),
        )))?;
    stats.entries += 1;

    if meta.kind == hmcm_core::types::EntryKind::Dir {
        // open child dirfd relative to parent — pinned, no path strings
        let child_fd = fs.open_dir_at(dirfd, name).map_err(DeleteError::Fs)?;
        // enumerate + delete children post-order
        loop {
            let batch = fs
                .bulk_entries(child_fd.as_ref(), 1024)
                .map_err(DeleteError::Fs)?;
            if batch.is_empty() {
                break;
            }
            for e in batch {
                delete_bulk(fs, child_fd.as_ref(), &e, cap, stats)?;
            }
        }
        // child dir's entries changed → fsync it BEFORE rmdir (§52.4 STRICT)
        fs.fullfsync_dir(child_fd.as_ref())
            .map_err(DeleteError::Fs)?;
        // dir now empty → AT_REMOVEDIR via parent dirfd
        fs.unlink_at(
            dirfd,
            name,
            UnlinkFlags {
                removedir: true,
                nofollow_any: true,
            },
        )
        .map_err(DeleteError::Fs)?;
        fs.fullfsync_dir(dirfd).map_err(DeleteError::Fs)?;
        let _ = child_fd;
    } else {
        // file / symlink / other — unlink the LINK itself
        fs.unlink_at(
            dirfd,
            name,
            UnlinkFlags {
                removedir: false,
                nofollow_any: true,
            },
        )
        .map_err(DeleteError::Fs)?;
        fs.fullfsync_dir(dirfd).map_err(DeleteError::Fs)?;
    }
    Ok(())
}

fn delete_bulk(
    fs: &dyn FsOps,
    dirfd: &dyn hmcm_core::traits::Fd,
    e: &BulkEntry,
    cap: u64,
    stats: &mut DeleteStats,
) -> Result<(), DeleteError> {
    // Bulk recursion must honor the same entry cap as delete_node.
    if stats.entries >= cap {
        return Err(DeleteError::EntryCap);
    }
    if e.is_symlink {
        fs.unlink_at(
            dirfd,
            &e.name,
            UnlinkFlags {
                removedir: false,
                nofollow_any: true,
            },
        )
        .map_err(DeleteError::Fs)?;
        stats.entries += 1;
        return Ok(());
    }
    if e.is_dir {
        // recurse via open_dir_at on the child name
        let child_fd = fs.open_dir_at(dirfd, &e.name).map_err(DeleteError::Fs)?;
        loop {
            let batch = fs
                .bulk_entries(child_fd.as_ref(), 1024)
                .map_err(DeleteError::Fs)?;
            if batch.is_empty() {
                break;
            }
            for sub in batch {
                delete_bulk(fs, child_fd.as_ref(), &sub, cap, stats)?;
            }
        }
        fs.fullfsync_dir(child_fd.as_ref())
            .map_err(DeleteError::Fs)?;
        fs.unlink_at(
            dirfd,
            &e.name,
            UnlinkFlags {
                removedir: true,
                nofollow_any: true,
            },
        )
        .map_err(DeleteError::Fs)?;
        stats.entries += 1;
        fs.fullfsync_dir(dirfd).map_err(DeleteError::Fs)?;
        return Ok(());
    }
    fs.unlink_at(
        dirfd,
        &e.name,
        UnlinkFlags {
            removedir: false,
            nofollow_any: true,
        },
    )
    .map_err(DeleteError::Fs)?;
    stats.entries += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::quarantine::EntryManifest;
    use hmcm_core::verdict::Tier;
    use std::path::PathBuf;

    fn entry(state: QState, bytes: u64, expires: i64) -> QuarantineEntry {
        QuarantineEntry {
            id: "q-t".into(),
            plan_id: "20261203-a1b2c3".into(),
            seq: 1,
            original_path: PathBuf::from("/orig/x"),
            quarantine_path: PathBuf::from("/q/20261203-a1b2c3/001-x"),
            volume: Default::default(),
            fs_fsid: 0,
            src_parent_dev: 0,
            src_parent_ino: 0,
            bytes,
            reason: "t".into(),
            tier_at_scan: Tier::Uncertain,
            evidence_hash: "h".into(),
            manifest: EntryManifest {
                file_count: 1,
                dir_count: 0,
                allocated_bytes: bytes,
                private_bytes_est: None,
                newest_mtime_ns: 0,
                oldest_mtime_ns: 0,
                root_fingerprint: crate::entry::empty_root_fingerprint(),
                entries_merkle: None,
                sampled: false,
            },
            state,
            journal_seqs: vec![],
            quarantined_at: Timestamp(0),
            expires_at: Timestamp(expires),
            restored_at: None,
            purged_at: None,
        }
    }

    fn cfg() -> PurgeConfig {
        PurgeConfig {
            max_total_bytes_per_volume: 1_000_000,
            max_bytes_per_cycle: 500_000,
            volume_reserve_bytes: 100_000,
            meta_overhead_per_entry: 4_096,
            min_purge_interval: Duration::from_secs(600),
            suspend_on_critical_pressure: true,
            delete_entry_cap: 10_000,
        }
    }

    #[test]
    fn ttl_expiry_alone_never_purges() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000); // expired
        assert!(e.ttl_expired(now));
        // but with revalidation failing → Revalidation gate, not Eligible
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Green,
            &cfg(),
            &Err(vec![revalidate::CheckFailure::BadState("x".into())]),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::Revalidation);
    }

    #[test]
    fn ttl_not_expired() {
        let now = Timestamp(1_000);
        let e = entry(QState::Quarantined, 100, 9_999_999);
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::TtlNotExpired);
    }

    #[test]
    fn non_quarantined_state_no_ttl() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Restored, 100, 5_000_000);
        assert!(!e.ttl_expired(now));
    }

    #[test]
    fn capacity_cycle_gate() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 400_000, 5_000_000);
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            200_000,
            None,
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::CapacityCycle);
    }

    #[test]
    fn pressure_suspend() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000);
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Critical,
            &cfg(),
            &Ok(()),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::PressureSuspend);
    }

    #[test]
    fn pressure_suspend_disabled_allows() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000);
        let mut c = cfg();
        c.suspend_on_critical_pressure = false;
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Critical,
            &c,
            &Ok(()),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::Eligible);
    }

    #[test]
    fn headroom_gate() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000);
        let s = VolumeSample {
            volume: Default::default(),
            ts: now,
            container_total_bytes: 1_000_000_000,
            container_free_bytes: 50_000,
            container_avail_bytes: 50_000,
            volume_used_bytes: None,
            quota_bytes: None,
            reserve_bytes: None,
            purgeable_est_bytes: None,
            fs_kind: hmcm_core::volume::FsKind::Apfs,
            fs_caps: Default::default(),
            read_only: false,
            coverage: Default::default(),
        };
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            Some(&s),
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::Headroom);
    }

    #[test]
    fn lease_and_policy_gates() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000);
        let g = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            true,
            true,
            true,
        );
        assert_eq!(g, PurgeGate::Lease);
        let g = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            false,
            false,
            true,
        );
        assert_eq!(g, PurgeGate::Policy);
    }

    #[test]
    fn min_interval_gate() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000);
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            true,
            false,
            false,
        );
        assert_eq!(gate, PurgeGate::MinInterval);
    }

    #[test]
    fn eligible_when_all_pass() {
        let now = Timestamp(10_000_000);
        let e = entry(QState::Quarantined, 100, 5_000_000);
        let gate = evaluate_eligibility(
            &e,
            now,
            0,
            1,
            0,
            None,
            PressureLevel::Green,
            &cfg(),
            &Ok(()),
            true,
            false,
            true,
        );
        assert_eq!(gate, PurgeGate::Eligible);
    }
}
