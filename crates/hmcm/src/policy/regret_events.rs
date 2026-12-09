//! `regret_event` persistence bridge (bead 4m5, spec §22.3/§23.9/§38.5).
//!
//! [`RegretTracker`] stays PURE (state + math, no I/O). This module is
//! the ONLY production path that turns a resolved watch outcome into
//! BOTH the in-memory Beta-posterior event AND the authoritative
//! `regret_event` ledger record (§22.3 kind table lists `regret_event`
//! as an authoritative/fullfsync kind — see `ledger.rs`).
//!
//! Producers today:
//! - [`crate::verify_pass`] — post-op `verification` verdicts
//!   (confirmed_reclaimed ⇒ Clean; everything else ⇒ Unknown).
//! - `DaemonDispatcher::quarantine_restore` — a user restore of a
//!   quarantined item IS the regret signal (RecreatedInUse).
//!
//! The sqlite `regret_events` table (§22.2) is rebuildable index data;
//! the ledger record written here is the authority `phase2_report`'s
//! `regret_zero` check reads.

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_store::ledger::kinds;
use hmcm_store::Store;
use serde_json::{Map, Value};

use super::regret::{CellKey, RegretTracker, WatchOutcome};

/// One resolved watch outcome ready to persist.
#[derive(Clone, Debug)]
pub struct RegretSignal {
    /// (tier × skip_reason-class × artifact_class) — §23.9 cell.
    pub cell: CellKey,
    pub outcome: WatchOutcome,
    /// clean_op id / quarantine entry id the outcome belongs to.
    pub op_id: String,
    /// originating candidate when known (§22.3 required field — Null
    /// when the producer has no candidate linkage, e.g. restores).
    pub candidate_id: Option<String>,
    /// §38.5 vocabulary: "verification" | "restore" | "manual" | "sweep".
    pub detected_via: &'static str,
    pub detail: String,
}

/// Build a cell key — thin named constructor so call sites read as the
/// spec formula: `cell_for(tier, skip_class, artifact_class)`.
pub fn cell_for(tier: &str, skip_class: &str, artifact_class: &str) -> CellKey {
    CellKey::new(tier, skip_class, artifact_class)
}

/// Tracker fold + `regret_event` payload build, WITHOUT the ledger
/// append. Splitting this out lets callers hold a shared-state lock
/// only for the in-memory fold and perform the (blocking) store
/// append after unlocking — the verify sweep learned this the hard
/// way (bead ngx6: a multi-GB ledger scan under `shared` stalled IPC
/// + FSEvents for minutes).
pub fn outcome_payload(
    tracker: &mut RegretTracker,
    clock: &dyn Clock,
    sig: &RegretSignal,
) -> Map<String, Value> {
    let at = clock.wall();
    tracker.record_outcome(&sig.cell, sig.outcome, sig.op_id.clone(), at);
    let (cleans, regrets) = tracker.cell_counts(&sig.cell, at);

    // §22.3 required fields: category, kind, candidate_id, posterior.
    // NOTE: the outcome vocabulary (recreated_in_use|clean|unknown) is
    // carried in `outcome`, NOT `kind` — a payload `kind` key collides
    // with the envelope's own `kind`="regret_event" and serde flatten
    // would emit a duplicate JSON key (last-one-wins on parse, silently
    // corrupting rec.kind). `outcome` is the honest name.
    let mut p = Map::new();
    p.insert(
        "category".into(),
        Value::String(sig.cell.artifact_class.clone()),
    );
    p.insert("outcome".into(), Value::String(sig.outcome.as_str().into()));
    p.insert(
        "candidate_id".into(),
        sig.candidate_id
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    p.insert("op_id".into(), Value::String(sig.op_id.clone()));
    p.insert("cell".into(), Value::String(sig.cell.as_str()));
    p.insert(
        "detected_via".into(),
        Value::String(sig.detected_via.into()),
    );
    p.insert("detail".into(), Value::String(sig.detail.clone()));
    p.insert(
        "posterior".into(),
        serde_json::json!({
            "alpha": 1.0 + regrets as f64, // Beta(1+regrets, 1+cleans)
            "beta": 1.0 + cleans as f64,
            "cleans": cleans,
            "regrets": regrets,
        }),
    );
    p
}

/// Feed the tracker AND append the authoritative `regret_event` ledger
/// record. The in-memory outcome is recorded FIRST so `posterior`
/// reflects post-event counts; a ledger failure is returned to the
/// caller (the live suspension gate still has the event — the ledger
/// is the audit/replay trail, and `store.health()` gating keeps exec
/// honest about degraded durability).
pub fn record_outcome(
    tracker: &mut RegretTracker,
    store: &Store,
    clock: &dyn Clock,
    sig: &RegretSignal,
) -> Result<(), HmcmError> {
    let p = outcome_payload(tracker, clock, sig);
    store
        .ledger_append(kinds::REGRET_EVENT, p, true)
        .map(|_seq| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::rollout::{ledger_records, phase2_exit_report, Phase2Criteria};
    use crate::policy::schema::RegretConfig;
    use hmcm_testkit::manual_clock;

    fn tracker() -> RegretTracker {
        RegretTracker::new(RegretConfig::default())
    }

    #[test]
    fn record_persists_authoritative_regret_event() {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _rec) = Store::open(dir.path(), clock.clone()).unwrap();
        let mut t = tracker();
        let cell = cell_for("safe", "executed", "npm_cache");
        let sig = RegretSignal {
            cell: cell.clone(),
            outcome: WatchOutcome::RecreatedInUse,
            op_id: "op-1".into(),
            candidate_id: Some("cand-1".into()),
            detected_via: "restore",
            detail: "restored".into(),
        };
        record_outcome(&mut t, &store, clock.as_ref(), &sig).unwrap();

        // tracker saw it
        assert_eq!(t.cell_counts(&cell, clock.wall()), (0, 1));

        // ledger has the authoritative record
        let recs = ledger_records(store.ledger_dir(), &[kinds::REGRET_EVENT]).unwrap();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.kind, "regret_event");
        assert_eq!(r.payload["outcome"], "recreated_in_use");
        assert_eq!(r.payload["category"], "npm_cache");
        assert_eq!(r.payload["candidate_id"], "cand-1");
        assert_eq!(r.payload["cell"], "safe|executed|npm_cache");
        assert_eq!(r.payload["posterior"]["regrets"], 1);
        assert_eq!(r.payload["posterior"]["cleans"], 0);
    }

    #[test]
    fn record_clean_does_not_trip_regret_zero() {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _rec) = Store::open(dir.path(), clock.clone()).unwrap();
        let mut t = tracker();
        let cell = cell_for("safe", "executed", "npm_cache");
        for i in 0..3 {
            let sig = RegretSignal {
                cell: cell.clone(),
                outcome: WatchOutcome::Clean,
                op_id: format!("op-{i}"),
                candidate_id: None,
                detected_via: "verification",
                detail: String::new(),
            };
            record_outcome(&mut t, &store, clock.as_ref(), &sig).unwrap();
        }
        assert_eq!(t.cell_counts(&cell, clock.wall()), (3, 0));

        // roundtrip: report sees the records but regret_zero still passes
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
        assert_eq!(p.regret_events, 0, "clean outcomes are not regrets");
        let regret_zero = p.checks.iter().find(|c| c.name == "regret_zero").unwrap();
        assert!(regret_zero.pass);
    }

    #[test]
    fn record_regret_fails_regret_zero() {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _rec) = Store::open(dir.path(), clock.clone()).unwrap();
        let mut t = tracker();
        let sig = RegretSignal {
            cell: cell_for("safe", "quarantine", "unknown"),
            outcome: WatchOutcome::RecreatedInUse,
            op_id: "q-1".into(),
            candidate_id: None,
            detected_via: "restore",
            detail: "user restored".into(),
        };
        record_outcome(&mut t, &store, clock.as_ref(), &sig).unwrap();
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
        assert_eq!(p.regret_events, 1);
        assert!(p.checks.iter().any(|c| c.name == "regret_zero" && !c.pass));
    }

    #[test]
    fn watch_outcome_strings_match_ledger_vocab() {
        assert_eq!(WatchOutcome::RecreatedInUse.as_str(), "recreated_in_use");
        assert_eq!(WatchOutcome::Clean.as_str(), "clean");
        assert_eq!(WatchOutcome::Unknown.as_str(), "unknown");
        assert!(WatchOutcome::RecreatedInUse.is_regret());
        assert!(!WatchOutcome::Clean.is_regret());
        assert!(!WatchOutcome::Unknown.is_regret());
    }
}
