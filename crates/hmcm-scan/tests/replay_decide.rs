// Fixtures use spec-shaped structs and explicit field setup.
#![allow(clippy::field_reassign_with_default, clippy::type_complexity)]

//! End-to-end replay test with the REAL classifier: `hmcm_scan::decide`
//! (bead avk; spec S23.8/S32). Records an EvidenceBundle + DecisionCtx
//! snapshot + Verdict to a fixture via hmcm-testkit, replays through
//! `decide` under the current code, asserts identical verdicts, then
//! mutates one input and asserts the verdict diff is detected.
//!
//! This is the seam e4k (canary/shadow gate) and the future
//! `hmcm ledger replay` CLI consume: `DecisionCtxSnapshot::restore`
//! injects the policy UNDER TEST while evidence stays byte-identical.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use hmcm_core::{
    AdapterClass, ArtifactCategory, Certainty, Coverage, EvidenceBundle, FsFlags, FsIdentity, Mode,
    PathFingerprint, RootWindow, TccCoverage, Timestamp,
};
use hmcm_scan::decide::decide;
use hmcm_scan::replayctx::DecisionCtxSnapshot;
use hmcm_scan::veto::{
    ClassAssessment, DecisionCtx, PathProbe, PolicyView, StaticPolicy, StowawayScan,
};
use hmcm_testkit::replay::{
    load_fixture, replay, FixtureMeta, Recorder, ReplayCase, ReplayOptions, TierMove,
};
use serde_json::{json, Value};

const HOME: &str = "/Users/test";
const CACHE: &str = "/Users/test/Library/Caches/rustproj/target";

fn ts(ms: i64) -> Timestamp {
    Timestamp::from_millis(ms)
}

fn fp() -> PathFingerprint {
    PathFingerprint {
        canonical_path: PathBuf::from(CACHE),
        identity: Some(FsIdentity {
            dev: 1,
            ino: 2,
            kind: hmcm_core::EntryKind::Dir,
        }),
        size_bytes: 1 << 30,
        mtime_ns: 1,
        ctime_ns: 1,
        link_id: None,
        computed_at: ts(0),
    }
}

fn clean_coverage() -> Coverage {
    Coverage {
        pids_seen: 10,
        pids_denied: 0,
        fd_sweep_completed: true,
        region_sweep_completed: true,
        fsevents_dropped: false,
        tcc: TccCoverage {
            fda: Some(true),
            folders_denied: vec![],
        },
        scan_completed_at: ts(1_000),
        root_windows: vec![RootWindow {
            root: PathBuf::from("/Users/test/Library/Caches"),
            fsevents_since: ts(0),
            last_event_id: 1,
            drops_in_window: 0,
            gap_detected: false,
            observed_days: 30.0,
        }],
        ..Default::default()
    }
}

fn safe_cand() -> EvidenceBundle {
    EvidenceBundle {
        path: PathBuf::from(CACHE),
        canonical: PathBuf::from(CACHE),
        fingerprint: Some(fp()),
        category: ArtifactCategory::new("rust_target"),
        size_bytes: 1 << 30,
        allocated_bytes: 1 << 30,
        reclaimable_bytes_est: 1 << 30,
        adapter_class: Some(AdapterClass::Regenerable),
        fs_flags: FsFlags::empty(),
        dataless: false,
        collected_at: ts(1_000),
        ..Default::default()
    }
}

fn safe_class() -> ClassAssessment {
    ClassAssessment {
        identified: true,
        certainty: Certainty::Definite,
        confidence: 0.95,
        deterministic: true,
        class_name: Some("rust_target".into()),
        adapter_id: Some("rust".into()),
        tool_native_prune: false,
        descendant_audit_clean: true,
        descendant_audit_within_budget: true,
        concurrent_use_tolerant: true,
        concurrency_exclusive_proven: true,
        tolerates_degraded_coverage: false,
    }
}

/// Build ctx; returns (ctx, the StaticPolicy inside it) so the snapshot
/// can record the policy that was live at record time.
fn ctx_with_policy() -> (DecisionCtx, StaticPolicy) {
    let policy = StaticPolicy::default();
    let ctx = DecisionCtx {
        now: ts(2_000),
        mode: Mode::Enforce,
        home: PathBuf::from(HOME),
        admitted_roots: vec![
            PathBuf::from("/Users/test/Library/Caches"),
            PathBuf::from("/Users/test"),
        ],
        coverage: clean_coverage(),
        suspended_categories: HashSet::new(),
        tcc_gated_roots: vec![],
        open_files: vec![],
        open_files_index: None,
        lease_index: vec![],
        stowaway: StowawayScan::NotRun,
        worktree_state: None,
        probe: PathProbe::default(),
        policy: Arc::new(policy.clone()) as Arc<dyn PolicyView>,
        quarantine_move_safe: true,
        volume_avail_bytes: 500 << 30,
        volume_reserve_bytes: 50 << 30,
        fs_idle_days: 7.0,
        plan_referenced: false,
        class: safe_class(),
        region_proc: None,
        live_procs: vec![],
        region_budget: None,
    };
    (ctx, policy)
}

/// The replay decider: deserialize recorded evidence + ctx snapshot,
/// restore ctx under the POLICY UNDER TEST (here: the recorded static
/// policy — "same code, same policy" baseline), run real decide().
fn scan_decider(policy_under_test: StaticPolicy) -> impl Fn(&ReplayCase) -> Result<Value, String> {
    move |case: &ReplayCase| {
        let bundle: EvidenceBundle = serde_json::from_value(case.evidence.clone())
            .map_err(|e| format!("evidence deserialize: {e}"))?;
        let snap: DecisionCtxSnapshot = serde_json::from_value(case.decision.clone())
            .map_err(|e| format!("decision deserialize: {e}"))?;
        let ctx = snap.restore(Arc::new(policy_under_test.clone()));
        serde_json::to_value(decide(&bundle, &ctx)).map_err(|e| format!("verdict serialize: {e}"))
    }
}

fn record_fixture(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let (ctx, policy) = ctx_with_policy();
    let bundle = safe_cand();
    let verdict = decide(&bundle, &ctx);
    assert_eq!(verdict.tier, hmcm_core::Tier::Safe, "baseline must be SAFE");

    let mut rec = Recorder::new(FixtureMeta {
        code_version: "git:recorded".into(),
        policy_version: "sha256:recorded".into(),
        adapter_set_version: "adapters:v1".into(),
        mode: "enforce".into(),
        recorded_at_ms: 1_700_000_000_000,
        ..Default::default()
    });
    rec.record(ReplayCase {
        seq: 0,
        case_id: "cycle-1/cand-0".into(),
        cycle_id: "cycle-1".into(),
        candidate_id: "cand-0".into(),
        path: CACHE.into(),
        evidence: serde_json::to_value(&bundle).unwrap(),
        decision: serde_json::to_value(DecisionCtxSnapshot::capture(&ctx, &policy)).unwrap(),
        expected_verdict: serde_json::to_value(&verdict).unwrap(),
        note: String::new(),
    });
    let p = dir.path().join("scan-cycle.jsonl");
    rec.finish(&p).unwrap();
    p
}

fn opts() -> ReplayOptions {
    ReplayOptions {
        code_version: "git:under-test".into(),
        policy_version: "sha256:under-test".into(),
        explained: Default::default(),
    }
}

#[test]
fn real_decide_replays_identical_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let p = record_fixture(&dir);
    let fixture = load_fixture(&p).unwrap();
    assert_eq!(fixture.cases.len(), 1);

    let decider = scan_decider(StaticPolicy::default());
    let report = replay(&fixture, &decider, &opts());
    assert!(report.is_clean(), "{}", report.render_text());
    assert!(report.gate_passes());
    let o = &report.outcomes[0];
    assert_eq!(o.expected_tier.as_deref(), Some("safe"));
    assert_eq!(o.actual_tier.as_deref(), Some("safe"));
    assert_eq!(o.tier_move, TierMove::Unchanged);
}

#[test]
fn mutated_evidence_detected_by_real_decide() {
    let dir = tempfile::tempdir().unwrap();
    let p = record_fixture(&dir);
    let mut fixture = load_fixture(&p).unwrap();

    // Same recorded inputs, but the classifier evidence now says the
    // artifact is USER DATA (e.g. adapter rule change mis-fired, or the
    // recorded bundle was for a different class) → Safe→Protected.
    fixture.cases[0].evidence["adapter_class"] = json!("UserData");

    let decider = scan_decider(StaticPolicy::default());
    let report = replay(&fixture, &decider, &opts());
    assert!(!report.is_clean());
    assert!(!report.gate_passes());
    let un = report.unexplained_regressions();
    assert_eq!(un.len(), 1);
    assert_eq!(un[0].tier_move, TierMove::SafeToProtected);
    assert_eq!(un[0].expected_tier.as_deref(), Some("safe"));
    assert_eq!(un[0].actual_tier.as_deref(), Some("protected"));

    // explained → gate passes
    let mut o = opts();
    o.explained.insert(
        "cycle-1/cand-0".into(),
        "adapter_class mislabeled in mutated fixture — intentional test diff".into(),
    );
    let report2 = replay(&fixture, &decider, &o);
    assert!(report2.gate_passes());
}

#[test]
fn replay_under_different_policy_is_possible() {
    let dir = tempfile::tempdir().unwrap();
    let p = record_fixture(&dir);
    let fixture = load_fixture(&p).unwrap();

    // Replay under a policy that disables ALL classes: class_enabled=false
    // → cond_policy fails → SAFE gate cannot pass → tier drops. This is the
    // "different policy" half of the harness contract.
    let mut deny = StaticPolicy::default();
    deny.enabled_classes = ["nothing_enabled".to_string()].into_iter().collect();
    let decider = scan_decider(deny);
    let report = replay(&fixture, &decider, &opts());
    let o = &report.outcomes[0];
    assert_ne!(o.actual_tier.as_deref(), Some("safe"));
    // any diff vs recorded Safe is a regression-direction move → flagged
    assert!(report.gate_passes() == report.unexplained_regressions().is_empty());
}
