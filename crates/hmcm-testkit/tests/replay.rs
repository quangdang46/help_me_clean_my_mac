//! Replay harness tests (bead avk; spec S23.8/S32/S25.2).
//!
//! Covers: record a synthetic scan cycle via testkit fakes → JSONL fixture
//! → deterministic replay → identical verdicts; mutate one input → diff
//! detected and reported (incl. both regression directions); ledger-record
//! → fixture adapter.

use std::collections::BTreeMap;
use std::path::Path;

use hmcm_core::traits::FsOps;
use hmcm_store::ledger::{kinds, Ledger};
use hmcm_testkit::fakeclock::manual_clock;
use hmcm_testkit::fakefs::FakeFs;
use hmcm_testkit::replay::{
    fixture_from_ledger_records, load_fixture, replay, FixtureMeta, Recorder, ReplayCase,
    ReplayOptions, TierMove,
};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Toy "classifier" — stands in for hmcm_scan::decide. Deterministic, pure,
// emits the same verdict-JSON shape (tier/safe_eligible/vetoes/basis).
// ---------------------------------------------------------------------------

fn toy_verdict(path: &str, regenerable: bool) -> Value {
    if path.contains(".ssh") || path.starts_with("/System") {
        json!({
            "tier": "Protected",
            "certainty": "Definite",
            "confidence": 1.0,
            "basis": format!("PROTECTED: {path} floor-matched"),
            "alternatives": [],
            "factors": [],
            "vetoes": ["FloorMatch"],
            "requires_review": "None",
            "safe_eligible": false,
            "quarantine_eligible": false,
            "policy_rule_id": null,
        })
    } else if regenerable {
        json!({
            "tier": "Safe",
            "certainty": "Definite",
            "confidence": 0.95,
            "basis": format!("SAFE: {path} regenerable cache"),
            "alternatives": [],
            "factors": [],
            "vetoes": [],
            "requires_review": "None",
            "safe_eligible": true,
            "quarantine_eligible": false,
            "policy_rule_id": "toy",
        })
    } else {
        json!({
            "tier": "Uncertain",
            "certainty": "Likely",
            "confidence": 0.4,
            "basis": format!("UNCERTAIN: {path} unclassified"),
            "alternatives": [],
            "factors": [],
            "vetoes": [],
            "requires_review": "Single",
            "safe_eligible": false,
            "quarantine_eligible": false,
            "policy_rule_id": null,
        })
    }
}

fn toy_decide(case: &ReplayCase) -> Result<Value, String> {
    let path = case
        .evidence
        .get("path")
        .and_then(Value::as_str)
        .ok_or("evidence.path missing")?;
    let regenerable = case
        .evidence
        .get("regenerable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(toy_verdict(path, regenerable))
}

// ---------------------------------------------------------------------------
// Synthetic cycle built on FakeFs + ManualClock
// ---------------------------------------------------------------------------

struct CycleCandidate {
    path: &'static str,
    regenerable: bool,
}

/// "Scan" the fake tree: stat each candidate path for size evidence.
fn record_synthetic_cycle(
    fs: &FakeFs,
    clock: &hmcm_testkit::fakeclock::SharedManualClock,
) -> Recorder {
    let cands = [
        CycleCandidate {
            path: "/Users/x/Library/Caches/proj/target",
            regenerable: true,
        },
        CycleCandidate {
            path: "/Users/x/.ssh",
            regenerable: false,
        },
        CycleCandidate {
            path: "/Users/x/Downloads/misc",
            regenerable: false,
        },
    ];
    let mut rec = Recorder::new(FixtureMeta {
        code_version: "git:recorded".into(),
        policy_version: "sha256:recorded".into(),
        adapter_set_version: "adapters:v1".into(),
        mode: "observe".into(),
        recorded_at_ms: clock.wall_ms(),
        ..Default::default()
    });
    for (i, c) in cands.iter().enumerate() {
        let meta = fs
            .stat_path(Path::new(c.path))
            .ok()
            .flatten()
            .expect("candidate must exist in FakeFs");
        let evidence = json!({
            "path": c.path,
            "canonical": c.path,
            "size_bytes": meta.logical_data_bytes,
            "allocated_bytes": meta.allocated_bytes,
            "regenerable": c.regenerable,
        });
        let expected = toy_verdict(c.path, c.regenerable);
        rec.record(ReplayCase {
            seq: 0,
            case_id: format!("cycle-1/cand-{i}"),
            cycle_id: "cycle-1".into(),
            candidate_id: format!("cand-{i}"),
            path: c.path.into(),
            evidence,
            decision: json!({"coverage": {"pids_denied": 0}}),
            expected_verdict: expected,
            note: String::new(),
        });
    }
    rec
}

fn fake_tree() -> FakeFs {
    let fs = FakeFs::new();
    fs.insert_dir("/Users/x/Library/Caches/proj/target");
    fs.insert_file("/Users/x/Library/Caches/proj/target/a.o", &[0u8; 1024]);
    fs.insert_dir("/Users/x/.ssh");
    fs.insert_file("/Users/x/.ssh/id_rsa", b"key");
    fs.insert_dir("/Users/x/Downloads/misc");
    fs.insert_file("/Users/x/Downloads/misc/file.bin", &[1u8; 64]);
    fs
}

fn opts() -> ReplayOptions {
    ReplayOptions {
        code_version: "git:under-test".into(),
        policy_version: "sha256:under-test".into(),
        explained: BTreeMap::new(),
    }
}

#[test]
fn record_replay_identical_verdicts() {
    let dir = hmcm_testkit::isolated_temp_root();
    let fixture_path = dir.path().join("cycle1.jsonl");
    let fs = fake_tree();
    let clock = manual_clock();
    record_synthetic_cycle(&fs, &clock)
        .finish(&fixture_path)
        .unwrap();

    let fixture = load_fixture(&fixture_path).unwrap();
    assert_eq!(fixture.meta.code_version, "git:recorded");
    assert_eq!(fixture.cases.len(), 3);
    // seq order preserved
    assert_eq!(fixture.cases[0].seq, 1);

    let report = replay(&fixture, &toy_decide, &opts());
    assert!(report.is_clean(), "{}", report.render_text());
    assert!(report.gate_passes());
    assert_eq!(report.unexplained_regressions().len(), 0);
    assert!(report
        .outcomes
        .iter()
        .all(|o| o.tier_move == TierMove::Unchanged));
}

#[test]
fn fixture_jsonl_envelope_shape() {
    let dir = hmcm_testkit::isolated_temp_root();
    let p = dir.path().join("f.jsonl");
    let fs = fake_tree();
    let clock = manual_clock();
    record_synthetic_cycle(&fs, &clock).finish(&p).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    let mut lines = text.lines();
    let header: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(header["kind"], "replay_fixture");
    assert_eq!(header["v"], 1);
    let case: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(case["kind"], "replay_case");
    assert!(case["evidence"]["path"].is_string());
    assert!(case["expected_verdict"]["tier"].is_string());
}

#[test]
fn mutated_input_detects_safe_to_protected() {
    let dir = hmcm_testkit::isolated_temp_root();
    let p = dir.path().join("f.jsonl");
    let fs = fake_tree();
    let clock = manual_clock();
    record_synthetic_cycle(&fs, &clock).finish(&p).unwrap();
    let mut fixture = load_fixture(&p).unwrap();

    // "policy change under test": the rust target dir moved under .ssh —
    // same evidence fields, different path → verdict must flip Safe→Protected.
    fixture.cases[0].evidence["path"] = json!("/Users/x/.ssh/target");
    fixture.cases[0].evidence["canonical"] = json!("/Users/x/.ssh/target");

    let report = replay(&fixture, &toy_decide, &opts());
    assert!(!report.is_clean());
    assert!(!report.gate_passes());
    let un = report.unexplained_regressions();
    assert_eq!(un.len(), 1);
    assert_eq!(un[0].case_id, "cycle-1/cand-0");
    assert_eq!(un[0].tier_move, TierMove::SafeToProtected);
    assert_eq!(un[0].expected_tier.as_deref(), Some("safe"));
    assert_eq!(un[0].actual_tier.as_deref(), Some("protected"));

    // same diff, but explained → gate passes, diff still reported
    let mut o = opts();
    o.explained.insert(
        "cycle-1/cand-0".into(),
        "intentional: target dir relocated under protected root".into(),
    );
    let report2 = replay(&fixture, &toy_decide, &o);
    assert!(report2.gate_passes());
    assert_eq!(report2.unexplained_regressions().len(), 0);
    assert_eq!(report2.diffs().count(), 1);
    assert!(report2.diffs().next().unwrap().explanation.is_some());
}

#[test]
fn protected_to_safe_is_flagged_dangerous_direction() {
    let dir = hmcm_testkit::isolated_temp_root();
    let p = dir.path().join("f.jsonl");
    let fs = fake_tree();
    let clock = manual_clock();
    record_synthetic_cycle(&fs, &clock).finish(&p).unwrap();
    let mut fixture = load_fixture(&p).unwrap();

    // case 1 was Protected (.ssh); mutate evidence so the decider now sees
    // a regenerable cache path → Protected→Safe, the dangerous direction.
    fixture.cases[1].evidence["path"] = json!("/Users/x/Library/Caches/proj/target2");
    fixture.cases[1].evidence["canonical"] = json!("/Users/x/Library/Caches/proj/target2");
    fixture.cases[1].evidence["regenerable"] = json!(true);

    let report = replay(&fixture, &toy_decide, &opts());
    let un = report.unexplained_regressions();
    assert_eq!(un.len(), 1);
    assert_eq!(un[0].tier_move, TierMove::ProtectedToSafe);
    assert!(!report.gate_passes());
}

#[test]
fn decider_error_is_unexplained_regression() {
    let dir = hmcm_testkit::isolated_temp_root();
    let p = dir.path().join("f.jsonl");
    let fs = fake_tree();
    let clock = manual_clock();
    record_synthetic_cycle(&fs, &clock).finish(&p).unwrap();
    let fixture = load_fixture(&p).unwrap();

    let failing = |_case: &ReplayCase| -> Result<Value, String> { Err("boom".into()) };
    let report = replay(&fixture, &failing, &opts());
    assert_eq!(report.unexplained_regressions().len(), 3);
    assert!(!report.gate_passes());
}

#[test]
fn ledger_records_become_fixture() {
    let dir = hmcm_testkit::isolated_temp_root();
    let clock = manual_clock();
    let ledger_dir = dir.path().join("ledger");
    let mut ledger = Ledger::open(&ledger_dir).unwrap();

    // scan_cycle: version stamps
    ledger
        .append(
            kinds::SCAN_CYCLE,
            json!({
                "cycle_id": "cyc-7",
                "policy_version": "sha256:pol7",
                "adapter_set_version": "adapters:v7",
                "mode": "canary",
            })
            .as_object()
            .unwrap()
            .clone(),
            &*clock,
            false,
        )
        .unwrap();
    // candidate: evidence
    ledger
        .append(
            kinds::CANDIDATE,
            json!({
                "cycle_id": "cyc-7",
                "candidate_id": "cand-9",
                "path": "/Users/x/Library/Caches/proj/target",
                "evidence": {"path": "/Users/x/Library/Caches/proj/target", "regenerable": true, "size_bytes": 42},
            })
            .as_object()
            .unwrap()
            .clone(),
            &*clock,
            false,
        )
        .unwrap();
    // decision: expected verdict + ctx
    ledger
        .append(
            kinds::DECISION,
            json!({
                "cycle_id": "cyc-7",
                "candidate_id": "cand-9",
                "path": "/Users/x/Library/Caches/proj/target",
                "coverage": {"pids_denied": 0},
                "verdict": toy_verdict("/Users/x/Library/Caches/proj/target", true),
            })
            .as_object()
            .unwrap()
            .clone(),
            &*clock,
            true,
        )
        .unwrap();

    let records = ledger
        .read_range(
            0,
            i64::MAX,
            &[kinds::SCAN_CYCLE, kinds::CANDIDATE, kinds::DECISION],
        )
        .unwrap();
    assert_eq!(records.len(), 3);

    let fixture = fixture_from_ledger_records(
        &records,
        FixtureMeta {
            code_version: "git:rec".into(),
            ..Default::default()
        },
    );
    assert_eq!(fixture.cases.len(), 1);
    assert_eq!(fixture.meta.policy_version, "sha256:pol7");
    assert_eq!(fixture.meta.adapter_set_version, "adapters:v7");
    assert_eq!(fixture.meta.mode, "canary");
    let case = &fixture.cases[0];
    assert_eq!(case.case_id, "cyc-7/cand-9");
    assert_eq!(case.evidence["regenerable"], json!(true));
    assert_eq!(case.expected_verdict["tier"], json!("Safe"));
    // coverage stayed in the opaque decision context
    assert_eq!(case.decision["coverage"]["pids_denied"], json!(0));

    // replay: decider reads evidence, ignores recorded ctx — same verdict
    let report = replay(&fixture, &toy_decide, &opts());
    assert!(report.is_clean(), "{}", report.render_text());
}

#[test]
fn load_fixture_rejects_missing_header() {
    let dir = hmcm_testkit::isolated_temp_root();
    let p = dir.path().join("bad.jsonl");
    std::fs::write(
        &p,
        "{\"kind\":\"replay_case\",\"seq\":1,\"case_id\":\"x\"}\n",
    )
    .unwrap();
    let err = load_fixture(&p).unwrap_err();
    assert!(err.to_string().contains("header"));
}

#[test]
fn report_renders_gate_verdict() {
    let dir = hmcm_testkit::isolated_temp_root();
    let p = dir.path().join("f.jsonl");
    let fs = fake_tree();
    let clock = manual_clock();
    record_synthetic_cycle(&fs, &clock).finish(&p).unwrap();
    let fixture = load_fixture(&p).unwrap();
    let report = replay(&fixture, &toy_decide, &opts());
    let text = report.render_text();
    assert!(text.contains("GATE PASS"));
    // serde round-trip of report for IPC/CLI consumers
    let v: Value = serde_json::to_value(&report).unwrap();
    assert_eq!(v["outcomes"].as_array().unwrap().len(), 3);
}
