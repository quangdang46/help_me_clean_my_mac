//! Post-op verification resolution + regret feed (bead 4m5, spec
//! §22.3 `verification`/`regret_event`, §23.9/§23.10, E2.3).
//!
//! The exec worker appends a `verification` ledger record at commit
//! time with `verdict: null` and three scheduled points (+30s/+60s/+5m,
//! [`hmcm_exec::verify::VERIFY_OFFSETS_MS`]). This pass is the missing
//! resolver: on each sweep it
//!
//! 1. reads the latest `verification` record per op_id,
//! 2. resolves every point whose `fire_at_mono_ms` has passed by
//!    re-sampling `volume.avail_bytes` (f_bavail) on the op's recorded
//!    `target_path`,
//! 3. when ALL points carry a verdict, rolls up the final
//!    [`VerifyVerdict`] and appends the resolved `verification` record
//!    (authoritative — ledger is append-only, so resolution is a NEW
//!    record superseding the scheduled one), and
//! 4. feeds the outcome into [`RegretTracker`] AND persists a
//!    `regret_event` record via [`crate::policy::regret_events`].
//!
//! Verdict → [`WatchOutcome`] mapping (§23.9): only
//! `confirmed_reclaimed` earns `Clean` (the op freed space and nothing
//! measurable came back). Every other verdict — no_reclaim, pending,
//! refuted, unknown — maps to `Unknown`: honest "we don't know", which
//! earns NO Beta credit and NO penalty by design. A user RESTORE of a
//! quarantined item is the `RecreatedInUse` regret signal and is wired
//! separately (daemon `quarantine_restore` IPC).
//!
//! GAP (documented): per-point intermediate resolutions are NOT
//! persisted until the final verdict lands — a daemon restart re-
//! resolves due points from the scheduled record (re-measurement is
//! honest; avail may differ slightly). The 30-minute recreated/in-use
//! watch sweep of §23.9 (path-recreation + process-use detection) is a
//! separate bead; until it lands, `Clean` here means "reclaim
//! confirmed", the strongest available non-regret signal.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use hmcm_core::clock::Clock;
use hmcm_core::traits::FsOps;
use hmcm_exec::verify::{resolve_point, rollup_verdict, VerificationRecord, VerifyVerdict};
use hmcm_store::ledger::kinds;
use hmcm_store::Store;
use serde_json::Value;

use crate::policy::regret::{CellKey, RegretTracker, WatchOutcome};
use crate::policy::regret_events::{self, RegretSignal};
use crate::policy::rollout::ledger_records;

/// What one verify sweep did.
#[derive(Clone, Debug, Default)]
pub struct VerifyPassReport {
    /// ops with ≥1 newly-resolved point.
    pub progressed: usize,
    /// ops whose final verdict was determined + persisted this pass.
    pub completed: usize,
    /// records that failed to deserialize (counted, never fatal).
    pub malformed: usize,
}

/// Final verification verdict → watch outcome (§23.9).
pub fn outcome_for_verdict(v: VerifyVerdict) -> WatchOutcome {
    match v {
        // reclaim confirmed ⇒ clean credit.
        VerifyVerdict::ConfirmedReclaimed => WatchOutcome::Clean,
        // no_reclaim / pending / refuted / unknown ⇒ we cannot prove the
        // path stayed gone — NO credit, NO penalty (Unknown is excluded
        // from Beta counts by RegretTracker::window_counts).
        _ => WatchOutcome::Unknown,
    }
}

/// f_bavail sample for a verification record's target volume.
fn sample_avail(fs: &Arc<dyn FsOps>, target_path: Option<&str>) -> Option<u64> {
    let p = target_path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    fs.statfs(&p).ok().map(|s| s.avail_bytes())
}

/// §23.9 cell for a resolved verification record. Missing metadata
/// (pre-4m5 records) degrades to "unknown"/"executed" — consistent
/// bucketing, never a panic.
fn cell_for_record(v: &VerificationRecord) -> CellKey {
    CellKey::new(
        v.tier.clone().unwrap_or_else(|| "unknown".into()),
        v.skip_class.clone().unwrap_or_else(|| "executed".into()),
        v.artifact_class.clone().unwrap_or_else(|| "unknown".into()),
    )
}

/// Lock-free half of the verify sweep: scans the ledger, resolves due
/// points, appends resolved `verification` records, and returns the
/// [`RegretSignal`]s for outcomes finalized THIS pass. The caller folds
/// them into `RegretTracker` + persists `regret_event` records — doing
/// that under a shared-state lock is what stalled IPC/FSEvents for
/// minutes when this ran while holding `shared` (bead ngx6).
pub fn run_verify_pass_collect(
    fs: &Arc<dyn FsOps>,
    store: &Store,
    clock: &dyn Clock,
) -> (VerifyPassReport, Vec<RegretSignal>) {
    let mut rep = VerifyPassReport::default();
    let mut signals = Vec::new();
    let recs = match ledger_records(store.ledger_dir(), &[kinds::VERIFICATION]) {
        Ok(r) => r,
        Err(_) => return (rep, signals), // unreadable ledger → nothing to do
    };

    // Latest record per op_id wins (records arrive seq-sorted; resolved
    // records supersede their scheduled predecessors).
    let mut latest: HashMap<String, VerificationRecord> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for r in &recs {
        let Some(id) = r
            .payload
            .get("op_id")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        match serde_json::from_value::<VerificationRecord>(Value::Object(r.payload.clone())) {
            Ok(v) => {
                if !latest.contains_key(&id) {
                    order.push(id.clone());
                }
                latest.insert(id, v);
            }
            Err(_) => rep.malformed += 1,
        }
    }

    let now_mono = clock.mono_ms();
    for id in order {
        let Some(mut v) = latest.remove(&id) else {
            continue;
        };
        if v.verdict.is_some() {
            continue; // already resolved by an earlier pass
        }
        let mut progressed = false;
        for p in &mut v.points {
            if p.verdict.is_none() && p.fire_at_mono_ms <= now_mono {
                let avail = sample_avail(fs, v.target_path.as_deref());
                resolve_point(p, v.before_avail_bytes, avail, v.expected_reclaim_bytes);
                progressed = true;
            }
        }
        if !progressed {
            continue;
        }
        rep.progressed += 1;

        // Final verdict ONLY when every scheduled point resolved —
        // rollup_verdict's last-resolved-wins would otherwise fire at
        // +60s while the +5m point is still pending (dishonest early
        // "confirmed").
        if v.points.iter().all(|p| p.verdict.is_some()) {
            v.verdict = rollup_verdict(&v.points);
        }
        let Some(verdict) = v.verdict else {
            continue;
        };

        // Persist the resolved record (authoritative §22.3 kind).
        if let Ok(val) = serde_json::to_value(&v) {
            if let Some(m) = val.as_object().cloned() {
                let _ = store.ledger_append("verification", m, true);
            }
        }
        rep.completed += 1;

        // Feed the regret cell + persist regret_event (§22.3) — deferred
        // to the caller so the tracker/store work happens outside any
        // shared-state lock.
        signals.push(RegretSignal {
            cell: cell_for_record(&v),
            outcome: outcome_for_verdict(verdict),
            op_id: v.op_id.clone(),
            candidate_id: v.candidate_id.clone(),
            detected_via: "verification",
            detail: format!("verdict={} op_kind={}", verdict.as_str(), v.op_kind),
        });
    }
    (rep, signals)
}

/// One verify sweep over the authoritative ledger: collect lock-free,
/// then fold outcomes into `tracker` + append `regret_event` records.
/// Kept for tests and single-shot callers; the daemon uses
/// [`run_verify_pass_collect`] so the shared mutex is never held across
/// the ledger scan (bead ngx6).
pub fn run_verify_pass(
    fs: &Arc<dyn FsOps>,
    store: &Store,
    clock: &dyn Clock,
    tracker: &mut RegretTracker,
) -> VerifyPassReport {
    let (rep, signals) = run_verify_pass_collect(fs, store, clock);
    for sig in &signals {
        let _ = regret_events::record_outcome(tracker, store, clock, sig);
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::regret_events::cell_for;
    use crate::policy::rollout::{ledger_records, phase2_exit_report, Phase2Criteria};
    use crate::policy::schema::RegretConfig;
    use hmcm_exec::verify::{schedule_points, Confounders};
    use hmcm_testkit::{manual_clock, FakeFs};

    /// avail_bytes FakeFs reports (f_bavail × f_bsize).
    fn fake_avail(fs: &FakeFs) -> u64 {
        let g = fs.inner.lock().unwrap();
        g.statfs_value.f_bavail * g.statfs_value.f_bsize
    }

    /// Write a scheduled (unresolved) verification record for `op_id`
    /// whose points fired `age_ms` ago on the manual clock.
    fn seed_verification(
        store: &Store,
        clock: &hmcm_testkit::SharedManualClock,
        op_id: &str,
        before_avail: u64,
        expected: u64,
        age_ms: u64,
    ) {
        let commit_mono = clock.mono_ms().saturating_sub(age_ms);
        let rec = VerificationRecord {
            op_id: op_id.into(),
            op_kind: "delete_tree".into(),
            before_avail_bytes: before_avail,
            after_avail_bytes: before_avail,
            signed_delta_bytes: 0,
            expected_reclaim_bytes: expected,
            scheduled_offsets_ms: [30_000, 60_000, 300_000],
            points: schedule_points(commit_mono),
            verdict: None,
            confounded: false,
            confounders: Confounders::default(),
            candidate_id: Some("cand-1".into()),
            tier: Some("safe".into()),
            artifact_class: Some("npm_cache".into()),
            skip_class: Some("executed".into()),
            target_path: Some("/".into()),
        };
        let v = serde_json::to_value(&rec).unwrap();
        store
            .ledger_append("verification", v.as_object().cloned().unwrap(), true)
            .unwrap();
    }

    #[test]
    fn confirmed_reclaim_feeds_clean_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _r) = Store::open(dir.path(), clock.clone()).unwrap();
        let fs = FakeFs::new();
        let avail = fake_avail(&fs);
        // before_avail < current avail by `expected` ⇒ delta == expected
        // ⇒ ConfirmedReclaimed at every point.
        seed_verification(&store, &clock, "op-1", avail - 500, 500, 400_000);
        clock.advance(400_000); // all three points now due

        let mut t = RegretTracker::new(RegretConfig::default());
        let rep = run_verify_pass(
            &(Arc::new(fs) as Arc<dyn FsOps>),
            &store,
            clock.as_ref(),
            &mut t,
        );
        assert_eq!(rep.completed, 1, "report: {rep:?}");

        // tracker got a Clean credit on the op's cell
        let cell = cell_for("safe", "executed", "npm_cache");
        assert_eq!(t.cell_counts(&cell, clock.wall()), (1, 0));

        // resolved verification record persisted with verdict
        let vrecs = ledger_records(store.ledger_dir(), &[kinds::VERIFICATION]).unwrap();
        assert_eq!(vrecs.len(), 2, "scheduled + resolved");
        let resolved = vrecs.last().unwrap();
        assert_eq!(resolved.payload["verdict"], "ConfirmedReclaimed");

        // regret_event kind=clean persisted; regret_zero still passes
        let erecs = ledger_records(store.ledger_dir(), &[kinds::REGRET_EVENT]).unwrap();
        assert_eq!(erecs.len(), 1);
        assert_eq!(erecs[0].payload["outcome"], "clean");
        let p = phase2_exit_report(
            store.ledger_dir(),
            &Phase2Criteria {
                min_verified_ops: 0,
                require_restore_roundtrip: false,
                require_reclaim_confirmed: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.regret_events, 0);
    }

    #[test]
    fn no_reclaim_is_unknown_not_regret() {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _r) = Store::open(dir.path(), clock.clone()).unwrap();
        let fs = FakeFs::new();
        let avail = fake_avail(&fs);
        // before == current ⇒ delta 0 ⇒ ConfirmedNoReclaim.
        seed_verification(&store, &clock, "op-2", avail, 500, 400_000);
        clock.advance(400_000);

        let mut t = RegretTracker::new(RegretConfig::default());
        let rep = run_verify_pass(
            &(Arc::new(fs) as Arc<dyn FsOps>),
            &store,
            clock.as_ref(),
            &mut t,
        );
        assert_eq!(rep.completed, 1);
        // Unknown ⇒ NO Beta credit/penalty.
        let cell = cell_for("safe", "executed", "npm_cache");
        assert_eq!(t.cell_counts(&cell, clock.wall()), (0, 0));
        let erecs = ledger_records(store.ledger_dir(), &[kinds::REGRET_EVENT]).unwrap();
        assert_eq!(erecs[0].payload["outcome"], "unknown");
    }

    #[test]
    fn not_due_points_wait() {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _r) = Store::open(dir.path(), clock.clone()).unwrap();
        let fs = FakeFs::new();
        // only 10s elapsed — even the +30s point isn't due.
        seed_verification(&store, &clock, "op-3", 1_000_000, 500, 10_000);
        let mut t = RegretTracker::new(RegretConfig::default());
        let rep = run_verify_pass(
            &(Arc::new(fs) as Arc<dyn FsOps>),
            &store,
            clock.as_ref(),
            &mut t,
        );
        assert_eq!(rep.completed, 0);
        assert_eq!(rep.progressed, 0);
        let erecs = ledger_records(store.ledger_dir(), &[kinds::REGRET_EVENT]).unwrap();
        assert!(erecs.is_empty());
    }

    #[test]
    fn verdict_maps_per_spec() {
        assert_eq!(
            outcome_for_verdict(VerifyVerdict::ConfirmedReclaimed),
            WatchOutcome::Clean
        );
        for v in [
            VerifyVerdict::ConfirmedNoReclaim,
            VerifyVerdict::PendingReclaim,
            VerifyVerdict::Refuted,
            VerifyVerdict::Unknown,
        ] {
            assert_eq!(outcome_for_verdict(v), WatchOutcome::Unknown);
        }
    }
}
