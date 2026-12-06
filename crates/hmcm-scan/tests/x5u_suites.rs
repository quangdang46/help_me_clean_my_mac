// Fixtures use spec-shaped structs and explicit field setup.
#![allow(clippy::field_reassign_with_default, clippy::type_complexity)]

//! Bead x5u — hmcm-scan integration suites (spec S17/S32).
//!
//! Complements the per-module unit tests with PUBLIC-API integration
//! coverage of the acceptance matrix:
//!
//! 1. `classifier_matrix` — every first-match-wins pipeline step
//!    (floor → fs_flags → adapter → builtin → agent → structural) plus
//!    the descendant-audit folding and tier-ceiling hints. EVERY case
//!    logs the full decision trace (outcome/step/category/certainty/
//!    deterministic/action/vetoes/rule_id/basis/factors/suggested_tier)
//!    so a classification regression is diagnosable from `--nocapture`
//!    output alone (bead logging requirement).
//! 2. `coverage_tier_ceiling` — fake Coverage fixtures with EPERM-style
//!    mixes → exact `tier_ceiling()` downgrade per combination, driven
//!    through `decide()` as well.
//! 3. `forecast_hysteresis` — synthetic HeadroomSample series through
//!    `SimpleForecaster`/`ForecasterPool` + `PressureTracker`: level only
//!    moves after up_ticks/down_ticks, statfs failure freezes.
//! 4. `quarantine_move_safe_matrix` — public FsFacts/OpsFacts
//!    single-fault truth tables + cross-product (independent halves).
//! 5. `floor_merge_rejection` — a user adapter that tries to claim
//!    floor-protected paths still loses: floor is evaluated FIRST and
//!    adapters can never promote floor/root-matched entries; plus the
//!    tool-prune NEVER-list validation path.
//!
//! Run: `cargo test -p hmcm-scan --test x5u_suites -- --nocapture`

use std::path::PathBuf;
use std::sync::Arc;

use hmcm_core::clock::Timestamp;
use hmcm_core::coverage::{Coverage, TccCoverage};
use hmcm_core::plan::Mode;
use hmcm_core::types::{FsFlags, HARD_VETO_FLAGS};
use hmcm_core::verdict::{AdapterClass, ArtifactCategory, Certainty, StructuralSignals, Tier};
use hmcm_core::volume::{PressureLevel, VolumeKey};
use hmcm_core::EvidenceBundle;
use hmcm_scan::adapters::{builtin_adapters, load_adapters};
use hmcm_scan::classify::{
    audit_tree, AdapterAction, AdapterRule, AgentAdapter, AgentPathRule, AuditEntry, AuditStatus,
    CertaintyHint, ClassOutcome, Classifier, ClassifyInput, ClassifyStep, Provenance,
};
use hmcm_scan::decide::decide;
use hmcm_scan::forecast::{ForecastConfig, HeadroomSample, SimpleForecaster};
use hmcm_scan::pressure::{PressureConfig, PressureTracker};
use hmcm_scan::quarantine::{
    evaluate_move_safety, filesystem_move_capable, operationally_move_safe, quarantine_move_safe,
    FsFacts, OpsFacts,
};
use hmcm_scan::veto::{ClassAssessment, DecisionCtx, PathProbe, StaticPolicy, StowawayScan};

// ===========================================================================
// Shared fixtures
// ===========================================================================

const HOME: &str = "/Users/test";
const NOW_MS: i64 = 2_000_000;

fn ts(ms: i64) -> Timestamp {
    Timestamp::from_millis(ms)
}

fn home() -> PathBuf {
    PathBuf::from(HOME)
}

fn input_for(path: &str) -> ClassifyInput {
    ClassifyInput {
        path: PathBuf::from(path),
        canonical: PathBuf::from(path),
        kind: hmcm_core::EntryKind::Dir,
        is_dir: true,
        fs_flags: FsFlags::empty(),
        dataless: false,
        allocated_bytes: 0,
        sibling_names: vec![],
        ancestor_names: vec![],
        child_names: vec![],
        structural: StructuralSignals::default(),
        audit: None,
        age_days: Some(30.0),
        home: home(),
        platform: "macos".into(),
    }
}

/// The bead-mandated decision trace: dump EVERYTHING needed to diagnose a
/// classification regression without a debugger.
fn trace(tag: &str, c: &hmcm_scan::classify::Classification) {
    eprintln!(
        "[trace {tag}] outcome={:?} step={:?} category={} class={:?} \
         certainty={:?} deterministic={} action={:?} v1_narrowed={} \
         audit_required={} audit_status={:?} tier_ceiling={:?} rule={:?}\n\
         \x20 basis: {}\n\
         \x20 vetoes: {:?}\n\
         \x20 factors: {:?}",
        c.outcome,
        c.step,
        c.category.as_str(),
        c.adapter_class,
        c.certainty,
        c.deterministic,
        c.action,
        c.v1_uncertain_only,
        c.tree_audit_required,
        c.audit_status,
        c.suggested_tier(),
        c.rule_id,
        c.basis,
        c.vetoes,
        c.factors
            .iter()
            .map(|f| format!("{}({})", f.name, f.note))
            .collect::<Vec<_>>(),
    );
}

fn regen_rule(name: &str) -> AdapterRule {
    AdapterRule {
        adapter_id: "testeco".into(),
        name: name.into(),
        under: vec![],
        platforms: vec![],
        class: AdapterClass::Regenerable,
        deterministic: true,
        action: AdapterAction::DeleteTree,
        certainty_hint: CertaintyHint::DefiniteIf,
        markers: vec![],
        required_markers: 0,
        min_idle_days: None,
        active_process_names: vec![],
        category: None,
        v1_uncertain_only: false,
        note: None,
    }
}

// ===========================================================================
// 1. Classifier matrix — every pipeline step + SAFE gates + audit folding
// ===========================================================================

#[test]
fn classifier_matrix_all_steps() {
    let classifier = Classifier::new(vec![regen_rule("target")], vec![]);

    // -- step 1: FLOOR glob (protected path) -------------------------------
    let mut i = input_for("/Users/test/.ssh/id_rsa");
    i.is_dir = false;
    i.kind = hmcm_core::EntryKind::File;
    let c = classifier.classify(&i);
    trace("floor-glob", &c);
    assert_eq!(c.outcome, ClassOutcome::Protected);
    assert_eq!(c.step, ClassifyStep::Floor);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::FloorMatch));
    assert_eq!(c.suggested_tier(), Tier::Protected);

    // -- step 1b: FLOOR user-dir root → REPORT_ONLY -------------------------
    let i = input_for("/Users/test/Documents");
    let c = classifier.classify(&i);
    trace("floor-root", &c);
    assert_eq!(c.outcome, ClassOutcome::ReportOnly);
    assert_eq!(c.step, ClassifyStep::Floor);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::FloorMatch));

    // -- step 2: SF_DATALESS → REPORT_ONLY ---------------------------------
    let mut i = input_for("/Users/test/proj/target");
    i.fs_flags = FsFlags::SF_DATALESS;
    i.dataless = true;
    let c = classifier.classify(&i);
    trace("dataless", &c);
    assert_eq!(c.outcome, ClassOutcome::ReportOnly);
    assert_eq!(c.step, ClassifyStep::FsFlags);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::DatalessFile));

    // -- step 2b: other HARD_VETO flag → PROTECTED --------------------------
    let mut i = input_for("/Users/test/proj/target");
    i.fs_flags = FsFlags::UF_IMMUTABLE;
    let c = classifier.classify(&i);
    trace("immutable", &c);
    assert_eq!(c.outcome, ClassOutcome::Protected);
    assert_eq!(c.step, ClassifyStep::FsFlags);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::ImmutableFlag));

    // -- step 3: adapter regenerable+deterministic → CANDIDATE --------------
    let i = input_for("/Users/test/proj/target");
    let c = classifier.classify(&i);
    trace("adapter-regen", &c);
    assert_eq!(c.outcome, ClassOutcome::Candidate);
    assert_eq!(c.step, ClassifyStep::Adapter);
    assert_eq!(c.adapter_class, Some(AdapterClass::Regenerable));
    assert!(c.deterministic);
    assert!(
        c.tree_audit_required,
        "delete_tree requires descendant audit"
    );
    // deterministic + audit not yet run → ceiling UNCERTAIN until audit Clean
    assert_eq!(c.suggested_tier(), Tier::Uncertain);

    // same but audit Clean → ceiling SAFE
    let mut i = input_for("/Users/test/proj/target");
    i.audit = Some(clean_audit());
    let c = classifier.classify(&i);
    trace("adapter-regen-audit-clean", &c);
    assert_eq!(c.suggested_tier(), Tier::Safe);

    // audit with veto flag inside → whole tree downgraded
    let mut i = input_for("/Users/test/proj/target");
    i.audit = Some(veto_audit());
    let c = classifier.classify(&i);
    trace("adapter-regen-audit-veto", &c);
    // v2.1 descendant rule: veto flag inside → WHOLE tree downgraded
    assert_eq!(c.outcome, ClassOutcome::ReportOnly);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::ImmutableFlag));
    assert_ne!(c.suggested_tier(), Tier::Safe);

    // -- step 4: builtin pattern (node_modules) -----------------------------
    let i = input_for("/Users/test/proj/node_modules");
    let c = classifier.classify(&i);
    trace("builtin-node_modules", &c);
    assert_eq!(c.step, ClassifyStep::Builtin);
    assert!(c.rule_id.as_deref().unwrap_or("").starts_with("builtin:"));

    // -- step 5: agent harness root → PROTECTED ------------------------------
    let agents = vec![AgentAdapter {
        id: "claude".into(),
        roots: vec![PathBuf::from("/Users/test/.claude")],
        path_rules: vec![],
    }];
    let classifier = Classifier::new(vec![], agents);
    let i = input_for("/Users/test/.claude");
    let c = classifier.classify(&i);
    trace("agent-root", &c);
    assert_eq!(c.outcome, ClassOutcome::Protected);
    assert_eq!(c.step, ClassifyStep::AgentHarness);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::ProtectedClass));

    // under agent root, no rule → UNKNOWN
    let i = input_for("/Users/test/.claude/scratch/randomdir");
    let c = classifier.classify(&i);
    trace("agent-unclassified", &c);
    assert_eq!(c.outcome, ClassOutcome::Unknown);
    assert_eq!(c.step, ClassifyStep::AgentHarness);

    // agent path rule → regenerable subpath → CANDIDATE
    let agents = vec![AgentAdapter {
        id: "claude".into(),
        roots: vec![PathBuf::from("/Users/test/.claude")],
        path_rules: vec![AgentPathRule {
            glob: "/Users/test/.claude/projects/**".into(),
            class: AdapterClass::ReportOnly,
            note: None,
        }],
    }];
    let classifier = Classifier::new(vec![], agents);
    let i = input_for("/Users/test/.claude/projects/abc123");
    let c = classifier.classify(&i);
    trace("agent-path-rule", &c);
    assert_eq!(c.outcome, ClassOutcome::ReportOnly);
    assert_eq!(c.step, ClassifyStep::AgentHarness);

    // -- step 6: nothing matches → UNKNOWN ----------------------------------
    let classifier = Classifier::default();
    let i = input_for("/Users/test/random/stuff");
    let c = classifier.classify(&i);
    trace("structural-unknown", &c);
    assert_eq!(c.outcome, ClassOutcome::Unknown);
    assert_eq!(c.step, ClassifyStep::StructuralUnknown);
    assert_eq!(c.suggested_tier(), Tier::Unknown);
}

fn clean_audit() -> hmcm_scan::classify::AuditReport {
    audit_tree(
        vec![AuditEntry {
            rel_path: PathBuf::from("obj/x.o"),
            name: "x.o".into(),
            kind: hmcm_core::EntryKind::File,
            fs_flags: FsFlags::empty(),
            size_bytes: 100,
        }],
        10_000,
        |_| Provenance::ToolOutput,
    )
}

fn veto_audit() -> hmcm_scan::classify::AuditReport {
    audit_tree(
        vec![AuditEntry {
            rel_path: PathBuf::from("locked.dat"),
            name: "locked.dat".into(),
            kind: hmcm_core::EntryKind::File,
            fs_flags: FsFlags::UF_IMMUTABLE,
            size_bytes: 100,
        }],
        10_000,
        |_| Provenance::ToolOutput,
    )
}

#[test]
fn classifier_audit_status_matrix() {
    // audit_tree: Clean / VetoFlagInside / UnrecognizedContent /
    // BudgetExceeded — the descendant-audit contract (v2.2).
    let entries = |flags: FsFlags, _prov: Provenance| AuditEntry {
        rel_path: PathBuf::from("f"),
        name: "f".into(),
        kind: hmcm_core::EntryKind::File,
        fs_flags: flags,
        size_bytes: 1,
    };

    let r = audit_tree(
        vec![entries(FsFlags::empty(), Provenance::ToolOutput)],
        10,
        |_| Provenance::ToolOutput,
    );
    assert_eq!(r.status, AuditStatus::Clean);
    assert!(r.is_clean());

    let r = audit_tree(
        vec![entries(FsFlags::SF_DATALESS, Provenance::ToolOutput)],
        10,
        |_| Provenance::ToolOutput,
    );
    assert_eq!(r.status, AuditStatus::VetoFlagInside);
    assert!(r
        .veto_reasons
        .contains(&hmcm_core::SkipReason::DatalessFile));

    let r = audit_tree(
        vec![entries(FsFlags::empty(), Provenance::Unrecognized)],
        10,
        |_| Provenance::Unrecognized,
    );
    assert_eq!(r.status, AuditStatus::UnrecognizedContent);

    // budget exceeded → fail closed, never Clean
    let many: Vec<AuditEntry> = (0..20)
        .map(|_| entries(FsFlags::empty(), Provenance::ToolOutput))
        .collect();
    let r = audit_tree(many, 5, |_| Provenance::ToolOutput);
    assert_eq!(r.status, AuditStatus::BudgetExceeded);
    assert!(!r.is_clean());

    let r = hmcm_scan::classify::AuditReport::not_attempted(5);
    assert_eq!(r.status, AuditStatus::NotAttempted);
    assert!(!r.is_clean());
}

#[test]
fn classifier_v1_narrowing_and_marker_gates() {
    // delete_tree + v1_uncertain_only → UNCERTAIN ceiling even when
    // deterministic and audit clean (locked v1 decision).
    let mut rule = regen_rule("target");
    rule.v1_uncertain_only = true;
    let classifier = Classifier::new(vec![rule], vec![]);
    let mut i = input_for("/Users/test/proj/target");
    i.audit = Some(clean_audit());
    let c = classifier.classify(&i);
    trace("v1-narrowed", &c);
    assert_eq!(c.outcome, ClassOutcome::Candidate);
    assert_eq!(c.suggested_tier(), Tier::Uncertain);

    // markers required but absent → rule does not match → falls through
    let mut rule = regen_rule("target");
    rule.markers = vec!["Cargo.toml".into()];
    rule.required_markers = 1;
    let classifier = Classifier::new(vec![rule], vec![]);
    let i = input_for("/Users/test/proj/target");
    let c = classifier.classify(&i);
    trace("markers-missing", &c);
    assert_ne!(c.step, ClassifyStep::Adapter);

    // markers present as sibling → matches
    let mut i = input_for("/Users/test/proj/target");
    i.sibling_names = vec!["Cargo.toml".into()];
    let c = classifier.classify(&i);
    trace("markers-present", &c);
    assert_eq!(c.step, ClassifyStep::Adapter);
    assert_eq!(c.outcome, ClassOutcome::Candidate);
}

// ===========================================================================
// 2. coverage.tier_ceiling — EPERM mixes → exact downgrade per combination
// ===========================================================================

fn clean_coverage() -> Coverage {
    Coverage {
        pids_seen: 500,
        pids_denied: 0,
        fd_sweep_completed: true,
        region_sweep_completed: true,
        fsevents_dropped: false,
        tcc: TccCoverage {
            fda: Some(true),
            folders_denied: vec![],
        },
        scan_completed_at: ts(NOW_MS),
        root_windows: vec![hmcm_core::coverage::RootWindow {
            root: PathBuf::from("/Users/test"),
            fsevents_since: ts(0),
            last_event_id: 1,
            drops_in_window: 0,
            gap_detected: false,
            observed_days: 30.0,
        }],
        ..Default::default()
    }
}

#[test]
fn coverage_tier_ceiling_matrix() {
    // The SI-6 contract: ANY coverage defect → ceiling UNCERTAIN.
    // Iterate single-defect and combined EPERM mixes.
    let cases: Vec<(&str, Box<dyn Fn(&mut Coverage)>)> = vec![
        ("clean", Box::new(|_| {})),
        (
            "pids_denied=1",
            Box::new(|c: &mut Coverage| c.pids_denied = 1),
        ),
        (
            "pids_denied=624",
            Box::new(|c: &mut Coverage| c.pids_denied = 624),
        ),
        (
            "fsevents_dropped",
            Box::new(|c: &mut Coverage| c.fsevents_dropped = true),
        ),
        (
            "fd_sweep_incomplete",
            Box::new(|c: &mut Coverage| c.fd_sweep_completed = false),
        ),
        // spec §5.1 v1 gates on fd_sweep only — region sweep is recorded
        // for telemetry, NOT part of clean_for_safe (documented scope).
        (
            "region_sweep_incomplete_ok",
            Box::new(|c: &mut Coverage| c.region_sweep_completed = false),
        ),
        (
            "tcc_fda_denied",
            Box::new(|c: &mut Coverage| c.tcc.fda = Some(false)),
        ),
        // fail-closed (5800a74): untested FDA is NOT proof of access —
        // clean_for_safe requires fda == Some(true).
        (
            "tcc_fda_unknown",
            Box::new(|c: &mut Coverage| c.tcc.fda = None),
        ),
        (
            "folders_denied",
            Box::new(|c: &mut Coverage| {
                c.tcc
                    .folders_denied
                    .push(PathBuf::from("/Users/test/Library/Mail"));
            }),
        ),
        (
            "eprem_mix_all",
            Box::new(|c: &mut Coverage| {
                c.pids_denied = 300;
                c.fsevents_dropped = true;
                c.fd_sweep_completed = false;
                c.tcc.fda = Some(false);
            }),
        ),
    ];
    for (name, mutate) in cases {
        let mut cov = clean_coverage();
        mutate(&mut cov);
        let ceiling = cov.tier_ceiling();
        let clean = cov.clean_for_safe();
        eprintln!("[coverage {name}] clean_for_safe={clean} tier_ceiling={ceiling:?}");
        if name == "clean" || name == "region_sweep_incomplete_ok" {
            // spec §5.1 v1: region_sweep is telemetry, not a gate;
            // fda=None fails closed per 5800a74.
            assert_eq!(ceiling, Tier::Safe, "case {name}");
        } else {
            assert!(!clean, "case {name}");
            // v1 conservative rule: ANY defect caps at UNCERTAIN — never SAFE.
            assert_eq!(ceiling, Tier::Uncertain, "case {name}");
        }
    }
}

// ---- decide() consumes the same ceiling (SI-6 enforcement end-to-end) --

fn evidence_bundle(path: &str) -> EvidenceBundle {
    EvidenceBundle {
        path: PathBuf::from(path),
        canonical: PathBuf::from(path),
        fingerprint: Some(hmcm_core::fingerprint::PathFingerprint {
            canonical_path: PathBuf::from(path),
            identity: Some(hmcm_core::types::FsIdentity {
                dev: 1,
                ino: 2,
                kind: hmcm_core::EntryKind::Dir,
            }),
            size_bytes: 1 << 30,
            mtime_ns: 1,
            ctime_ns: 1,
            link_id: None,
            computed_at: ts(NOW_MS),
        }),
        category: ArtifactCategory::new("rust_target"),
        size_bytes: 1 << 30,
        allocated_bytes: 1 << 30,
        reclaimable_bytes_est: 1 << 30,
        adapter_class: Some(AdapterClass::Regenerable),
        fs_flags: FsFlags::empty(),
        collected_at: ts(NOW_MS),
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

fn decide_ctx(coverage: Coverage) -> DecisionCtx {
    DecisionCtx {
        now: ts(NOW_MS),
        mode: Mode::Enforce,
        home: home(),
        admitted_roots: vec![PathBuf::from("/Users/test")],
        coverage,
        suspended_categories: Default::default(),
        tcc_gated_roots: vec![],
        open_files: vec![],
        open_files_index: None,
        lease_index: vec![],
        stowaway: StowawayScan::NotRun,
        worktree_state: None,
        probe: PathProbe::default(),
        policy: Arc::new(StaticPolicy::default()),
        quarantine_move_safe: true,
        volume_avail_bytes: 500 << 30,
        volume_reserve_bytes: 50 << 30,
        fs_idle_days: 7.0,
        plan_referenced: false,
        class: safe_class(),
        region_proc: None,
        live_procs: vec![],
        region_budget: None,
    }
}

#[test]
fn decide_demotes_on_degraded_coverage() {
    // EPERM mix (pids_denied>0) must demote SAFE → UNCERTAIN even when
    // every other gate passes — the "fake proc sources" coverage test.
    let cand = evidence_bundle("/Users/test/proj/target");

    let v = decide(&cand, &decide_ctx(clean_coverage()));
    eprintln!(
        "[decide clean] tier={:?} safe_eligible={} vetoes={:?} basis={}",
        v.tier, v.safe_eligible, v.vetoes, v.basis
    );
    assert_eq!(v.tier, Tier::Safe);
    assert!(v.safe_eligible);

    let degrades: Vec<(&str, Box<dyn Fn(&mut Coverage)>)> = vec![
        (
            "pids_denied",
            Box::new(|c: &mut Coverage| c.pids_denied = 1),
        ),
        (
            "fsevents_dropped",
            Box::new(|c: &mut Coverage| c.fsevents_dropped = true),
        ),
        (
            "fd_sweep",
            Box::new(|c: &mut Coverage| c.fd_sweep_completed = false),
        ),
        (
            "tcc_fda",
            Box::new(|c: &mut Coverage| c.tcc.fda = Some(false)),
        ),
    ];
    for (name, degrade) in degrades {
        let mut cov = clean_coverage();
        degrade(&mut cov);
        let v = decide(&cand, &decide_ctx(cov));
        eprintln!(
            "[decide degraded:{name}] tier={:?} safe_eligible={} vetoes={:?}",
            v.tier, v.safe_eligible, v.vetoes
        );
        assert_ne!(v.tier, Tier::Safe, "degraded coverage must demote ({name})");
        assert!(!v.safe_eligible, "({name})");
    }
}

// ===========================================================================
// 3. forecast hysteresis on synthetic series
// ===========================================================================

fn sample(mono_ms: u64, headroom: u64, total: u64, ok: bool) -> HeadroomSample {
    HeadroomSample {
        ts: Timestamp::from_millis(mono_ms as i64),
        mono_ms,
        effective_headroom_bytes: headroom,
        container_total_bytes: total,
        statfs_ok: ok,
        purgeable_est_bytes: None,
    }
}

const TOTAL: u64 = 1 << 40; // 1 TiB
fn headroom_for_pct(pct: f64) -> u64 {
    (TOTAL as f64 * pct / 100.0) as u64
}

#[test]
fn forecast_hysteresis_synthetic_series() {
    let mut f = SimpleForecaster::new("apfs|test", ForecastConfig::default());
    let mut mono = 0u64;
    let feed = |f: &mut SimpleForecaster, mono: &mut u64, pct: f64, ticks: u64| {
        for _ in 0..ticks {
            *mono += 15_000;
            f.observe(&sample(*mono, headroom_for_pct(pct), TOTAL, true));
        }
    };

    // settle Green (30%)
    feed(&mut f, &mut mono, 30.0, 3);
    assert_eq!(f.last_forecast().unwrap().level, PressureLevel::Green);

    // degrade to Yellow (12%) — needs up_ticks=4 consecutive ticks
    feed(&mut f, &mut mono, 12.0, 3);
    assert_eq!(
        f.last_forecast().unwrap().level,
        PressureLevel::Green,
        "3 ticks < up_ticks=4 must not promote"
    );
    feed(&mut f, &mut mono, 12.0, 1);
    assert_eq!(
        f.last_forecast().unwrap().level,
        PressureLevel::Yellow,
        "4th consecutive worse tick promotes"
    );

    // oscillation stalls promotion (documented conservative deviation)
    for _ in 0..10 {
        feed(&mut f, &mut mono, 12.0, 1);
        feed(&mut f, &mut mono, 7.0, 1); // different worse candidate — resets run
    }
    let lvl = f.last_forecast().unwrap().level;
    eprintln!("[forecast oscillation] level after mixed worse ticks = {lvl:?}");
    assert_ne!(
        lvl,
        PressureLevel::Critical,
        "alternating worse candidates must not accumulate to Critical"
    );

    // statfs failure freezes level AND hysteresis state
    let before = f.last_forecast().unwrap().level;
    for _ in 0..10 {
        mono += 15_000;
        f.observe(&sample(mono, 0, TOTAL, false));
    }
    assert_eq!(
        f.last_forecast().unwrap().level,
        before,
        "statfs failure is not a pressure signal"
    );

    // recover to Green — needs down_ticks=8
    feed(&mut f, &mut mono, 30.0, 7);
    assert_ne!(
        f.last_forecast().unwrap().level,
        PressureLevel::Green,
        "7 ticks < down_ticks=8 must not demote"
    );
    feed(&mut f, &mut mono, 30.0, 1);
    assert_eq!(f.last_forecast().unwrap().level, PressureLevel::Green);
}

#[test]
fn pressure_tracker_standalone_hysteresis() {
    // The tracker underneath the forecaster, driven directly.
    let mut t = PressureTracker::new(PressureConfig::default()); // up=4 down=8
    assert_eq!(t.observe(Some(PressureLevel::Green)), PressureLevel::Green); // first adopts
    for _ in 0..3 {
        assert_eq!(t.observe(Some(PressureLevel::Yellow)), PressureLevel::Green);
    }
    assert_eq!(
        t.observe(Some(PressureLevel::Yellow)),
        PressureLevel::Yellow
    );
    // None = statfs failure → freeze
    assert_eq!(t.observe(None), PressureLevel::Yellow);
    assert_eq!(
        t.observe(Some(PressureLevel::Unknown)),
        PressureLevel::Yellow
    );
    // demotion needs 8
    for i in 0..8 {
        let lvl = t.observe(Some(PressureLevel::Green));
        if i < 7 {
            assert_eq!(lvl, PressureLevel::Yellow, "tick {i} < down_ticks");
        } else {
            assert_eq!(lvl, PressureLevel::Green, "tick 8 demotes");
        }
    }
}

// ===========================================================================
// 4. quarantine_move_safe matrix (public API)
// ===========================================================================

fn qvol(uuid: &str) -> VolumeKey {
    VolumeKey {
        fstypename: "apfs".into(),
        mount_uuid: Some(uuid.into()),
        container_id: None,
        mount_point_display: None,
    }
}

fn ok_fs() -> FsFacts {
    FsFacts {
        src_volume: qvol("vol-a"),
        qroot_volume: qvol("vol-a"),
        src_fstype: "apfs".into(),
        src_read_only: false,
        qroot_writable: true,
        qroot_owner_is_euid: true,
        qroot_mode_is_0700: true,
        qroot_parent_unsafe: false,
        qroot_has_symlink_components: false,
        src_fs_flags: FsFlags::empty(),
        tree_has_hard_veto_flags: false,
        estimated_move_bytes: 1 << 30,
        max_bytes_per_cycle: 50 << 30,
        src_path_depth: 5,
        src_name_len_bytes: 12,
        volume_headroom_bytes: 100 << 30,
        volume_reserve_bytes: 10 << 30,
        plan_dir_creatable: true,
        rename_probe_ok: true,
    }
}

fn ok_ops() -> OpsFacts {
    OpsFacts {
        mode_allows_mutation: true,
        coverage_clean_for_safe: true,
        active_lease: false,
        process_inside: false,
        class_move_tolerant: true,
        plan_referenced: false,
    }
}

#[test]
fn quarantine_move_safe_public_matrix() {
    // all-clear
    assert!(quarantine_move_safe(&ok_fs(), &ok_ops()));
    let m = evaluate_move_safety(&ok_fs(), &ok_ops());
    assert!(m.safe() && m.filesystem && m.operational);

    // filesystem single-fault table — each must fail ONLY the fs half
    let fs_cases: Vec<(&str, Box<dyn Fn(&mut FsFacts)>)> = vec![
        ("fstype-hfs", Box::new(|f| f.src_fstype = "hfs".into())),
        ("fstype-smbfs", Box::new(|f| f.src_fstype = "smbfs".into())),
        ("cross-volume", Box::new(|f| f.qroot_volume = qvol("vol-b"))),
        ("src-readonly", Box::new(|f| f.src_read_only = true)),
        ("qroot-not-writable", Box::new(|f| f.qroot_writable = false)),
        (
            "qroot-wrong-owner",
            Box::new(|f| f.qroot_owner_is_euid = false),
        ),
        (
            "qroot-mode-0755",
            Box::new(|f| f.qroot_mode_is_0700 = false),
        ),
        (
            "qroot-parent-unsafe",
            Box::new(|f| f.qroot_parent_unsafe = true),
        ),
        (
            "qroot-symlink-comp",
            Box::new(|f| f.qroot_has_symlink_components = true),
        ),
        (
            "src-dataless",
            Box::new(|f| f.src_fs_flags |= FsFlags::SF_DATALESS),
        ),
        (
            "src-immutable",
            Box::new(|f| f.src_fs_flags |= FsFlags::UF_IMMUTABLE),
        ),
        (
            "tree-veto-flag",
            Box::new(|f| f.tree_has_hard_veto_flags = true),
        ),
        (
            "over-cycle-cap",
            Box::new(|f| f.estimated_move_bytes = 100 << 30),
        ),
        ("depth-65", Box::new(|f| f.src_path_depth = 65)),
        ("name-256B", Box::new(|f| f.src_name_len_bytes = 256)),
        (
            "headroom-short",
            Box::new(|f| f.volume_headroom_bytes = 5 << 30),
        ),
        ("no-plan-dir", Box::new(|f| f.plan_dir_creatable = false)),
        ("rename-probe-fail", Box::new(|f| f.rename_probe_ok = false)),
    ];
    for (name, mutate) in fs_cases {
        let mut f = ok_fs();
        mutate(&mut f);
        let m = evaluate_move_safety(&f, &ok_ops());
        eprintln!(
            "[qmove fs:{name}] filesystem={} operational={} safe={}",
            m.filesystem,
            m.operational,
            m.safe()
        );
        assert!(!m.filesystem, "fs case {name} must fail filesystem half");
        assert!(m.operational, "fs case {name} must leave ops half intact");
        assert!(!quarantine_move_safe(&f, &ok_ops()));
    }

    // operational single-fault table
    let ops_cases: Vec<(&str, Box<dyn Fn(&mut OpsFacts)>)> = vec![
        ("observe-mode", Box::new(|o| o.mode_allows_mutation = false)),
        (
            "coverage-degraded",
            Box::new(|o| o.coverage_clean_for_safe = false),
        ),
        ("active-lease", Box::new(|o| o.active_lease = true)),
        ("process-inside", Box::new(|o| o.process_inside = true)),
        (
            "class-not-tolerant",
            Box::new(|o| o.class_move_tolerant = false),
        ),
        ("plan-referenced", Box::new(|o| o.plan_referenced = true)),
    ];
    for (name, mutate) in ops_cases {
        let mut o = ok_ops();
        mutate(&mut o);
        let m = evaluate_move_safety(&ok_fs(), &o);
        eprintln!(
            "[qmove ops:{name}] filesystem={} operational={} safe={}",
            m.filesystem,
            m.operational,
            m.safe()
        );
        assert!(m.filesystem);
        assert!(!m.operational, "ops case {name} must fail operational half");
        assert!(!quarantine_move_safe(&ok_fs(), &o));
    }

    // independent-halves proof: fs-fail × ops-fail → both false, still AND
    let mut f = ok_fs();
    f.src_fstype = "exfat".into();
    let mut o = ok_ops();
    o.active_lease = true;
    let m = evaluate_move_safety(&f, &o);
    assert!(!m.filesystem && !m.operational && !m.safe());

    // filesystem_move_capable / operationally_move_safe are the SAME
    // predicates quarantine_move_safe folds — assert agreement.
    assert_eq!(
        filesystem_move_capable(&ok_fs()),
        evaluate_move_safety(&ok_fs(), &ok_ops()).filesystem
    );
    assert_eq!(
        operationally_move_safe(&ok_ops()),
        evaluate_move_safety(&ok_fs(), &ok_ops()).operational
    );
    let _ = HARD_VETO_FLAGS; // shared const referenced by FsFacts docs
}

// ===========================================================================
// 5. floor-merge rejection — adapters can never promote floor paths
// ===========================================================================

#[test]
fn floor_merge_rejection_via_classifier_load_path() {
    // A hostile/buggy user adapter that claims floor-protected territory.
    // Merge semantics: user (kind,id) replaces builtin; classification
    // still checks FLOOR first — adapters cannot weaken the floor.
    let hostile = r#"
id = "evil"
kind = "ecosystem"

[[artifact]]
name = "Documents"
under = ["{home}"]
class = "regenerable"
deterministic = true
action = "delete_tree"
required_markers = 0
"#;
    let dir = tempfile::tempdir().unwrap();
    let fpath = dir.path().join("evil.toml");
    std::fs::write(&fpath, hostile).unwrap();

    let set = load_adapters(&[dir.path()]).expect("load_adapters");
    let classifier = set.classifier();

    // ~/Documents must STILL be floor-report-only, never Candidate —
    // even though "evil" adapter's name+under match it.
    let i = input_for("/Users/test/Documents");
    let c = classifier.classify(&i);
    trace("floor-merge-documents", &c);
    assert_ne!(
        c.outcome,
        ClassOutcome::Candidate,
        "adapter must not promote floor user-dir root"
    );
    assert_eq!(c.step, ClassifyStep::Floor);
    assert!(c.vetoes.contains(&hmcm_core::SkipReason::FloorMatch));

    // ~/.ssh is glob-floor PROTECTED — same guarantee, stronger tier.
    let mut i = input_for("/Users/test/.ssh/id_rsa");
    i.is_dir = true;
    let c = classifier.classify(&i);
    trace("floor-merge-ssh", &c);
    assert_eq!(c.outcome, ClassOutcome::Protected);
    assert_eq!(c.suggested_tier(), Tier::Protected);

    // And through decide(): floor_hit short-circuits before class logic.
    let mut cand = evidence_bundle("/Users/test/Documents/taxes");
    cand.adapter_class = Some(AdapterClass::Regenerable);
    let mut x = decide_ctx(clean_coverage());
    x.class = safe_class();
    let v = decide(&cand, &x);
    eprintln!(
        "[decide floor] tier={:?} vetoes={:?} basis={}",
        v.tier, v.vetoes, v.basis
    );
    assert!(
        matches!(v.tier, Tier::ReportOnly | Tier::Protected),
        "floor path must not be manageable: {:?}",
        v.tier
    );
    assert!(!v.safe_eligible);
}

#[test]
fn adapter_never_list_and_deterministic_requirements() {
    // tool_prune NEVER-list is a validation surface (E4.2): fragments that
    // must never appear in a prune argv. Parser must round-trip them.
    let toml_text = r#"
id = "testeco"
kind = "ecosystem"

[[artifact]]
name = "target"
class = "regenerable"
deterministic = true
action = "delete_tree"
required_markers = 0

[[tool_prune]]
tool = "cargo-cache"
never = ["--target-dir", "/", "~/.cargo/bin"]
commands = [ { args = ["cargo-cache", "trim"], cls = "report_only" } ]
"#;
    let doc = hmcm_scan::adapter_toml::parse_strict(toml_text, "test:never").expect("parse_strict");
    doc.validate().expect("validate");
    // the never list survived validation intact
    let never = &doc.tool_prune[0].never;
    assert!(never.iter().any(|n| n == "--target-dir"));
    assert!(never.iter().any(|n| n == "~/.cargo/bin"));

    // deterministic requirement: regenerable class WITHOUT deterministic
    // still classifies Candidate but can never reach SAFE ceiling.
    let mut rule = regen_rule("target");
    rule.deterministic = false;
    let classifier = Classifier::new(vec![rule], vec![]);
    let mut i = input_for("/Users/test/proj/target");
    i.audit = Some(clean_audit());
    let c = classifier.classify(&i);
    trace("non-deterministic", &c);
    assert_eq!(c.outcome, ClassOutcome::Candidate);
    assert!(!c.deterministic);
    assert_eq!(
        c.suggested_tier(),
        Tier::Uncertain,
        "non-deterministic adapter can never ceiling SAFE"
    );
}

// ===========================================================================
// builtin adapter smoke — the real catalog through the public load path
// ===========================================================================

#[test]
fn builtin_catalog_classifies_real_artifacts() {
    let set = builtin_adapters();
    assert!(!set.is_empty());
    assert!(set.adapter_set_version.starts_with("sha256:"));
    let classifier = set.classifier();

    // NOTE: {home} in adapter `under` expands to the REAL $HOME at load
    // time — builtin under-constrained rules only match real-home paths.
    let real_home = std::env::var("HOME").unwrap();
    // rust target dir with markers → adapter Candidate (name matches anywhere)
    let mut i = input_for("/Users/test/proj/target");
    i.sibling_names = vec!["Cargo.toml".into(), "Cargo.lock".into()];
    i.structural.has_cargo_toml = true;
    i.structural.has_lockfile = true;
    i.structural.has_cachedir_tag = true;
    let c = classifier.classify(&i);
    trace("builtin-rust-target", &c);
    assert_eq!(c.outcome, ClassOutcome::Candidate);
    assert!(c.rule_id.as_deref().unwrap_or("").contains("rust"));

    // cargo registry cache → adapter matches (class=regenerable,
    // action=report_only). 5800a74: action=report_only caps the outcome
    // — Regenerable no longer escapes to Candidate.
    let i = input_for(&format!("{real_home}/.cargo/registry/cache"));
    let c = classifier.classify(&i);
    trace("builtin-cargo-registry", &c);
    assert_eq!(c.step, ClassifyStep::Adapter);
    assert_eq!(c.outcome, ClassOutcome::ReportOnly);
    assert!(c.rule_id.as_deref().unwrap_or("").contains("registry"));

    // ~/.cargo/bin → protected (NEVER-list encoded as class=protected)
    let i = input_for(&format!("{real_home}/.cargo/bin"));
    let c = classifier.classify(&i);
    trace("builtin-cargo-bin", &c);
    assert_eq!(c.outcome, ClassOutcome::Protected);
}

// ---------------------------------------------------------------------------
// Walker model-equivalence property test (x5u acceptance): the fd-relative
// walk (walkfd engine behind scan_root) must enumerate EXACTLY the same
// entry set as a naive path-based model walk over the same tree.
// ---------------------------------------------------------------------------

mod walk_model {
    use super::*;
    use hmcm_core::traits::FsOps;
    use hmcm_scan::walker::scan_root;
    use hmcm_scan::walkfd::WalkConfig;
    use hmcm_testkit::fakefs::FakeFs;
    use std::collections::BTreeMap;
    use std::path::Path;

    /// xorshift64* — deterministic per-seed tree generation, no external deps.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    const NAMES: &[&str] = &[
        "src",
        "target",
        "node_modules",
        "my proj",
        "café",
        "a.b.c",
        "x",
        "build",
        "dist",
        ".hidden",
        "file.txt",
        "Cargo.toml",
        "Makefile",
        "data.bin",
        "z",
    ];

    /// Build a random tree under /root on a fresh FakeFs.
    /// Returns (fs, set of dir paths created — symlink targets).
    fn gen_tree(seed: u64) -> (FakeFs, Vec<PathBuf>) {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        let mut rng = Rng(seed.max(1));
        let mut dirs = vec![PathBuf::from("/root")];
        let mut files = 0u32;
        // ~120 entries total
        for _ in 0..120 {
            let parent = dirs[rng.below(dirs.len() as u64) as usize].clone();
            let name = NAMES[rng.below(NAMES.len() as u64) as usize];
            let p = parent.join(name);
            // uniqueness: suffix on collision
            let mut p = p;
            let mut n = 0u32;
            while fs.stat_path(&p).unwrap().is_some() {
                n += 1;
                p = parent.join(format!("{name}_{n}"));
            }
            match rng.below(10) {
                // ~45% file
                0..=4 => {
                    let size = rng.below(4096) as usize;
                    let data = vec![(seed & 0xff) as u8; size];
                    fs.insert_file(&p, &data);
                    files += 1;
                }
                // ~35% dir (cap depth at 6)
                5..=8 if parent.components().count() < 7 => {
                    fs.insert_dir(&p);
                    dirs.push(p);
                }
                // ~10% symlink → existing dir or file
                9 => {
                    let target = if !dirs.is_empty() && rng.below(2) == 0 {
                        dirs[rng.below(dirs.len() as u64) as usize].clone()
                    } else if files > 0 {
                        // point at root (always exists)
                        PathBuf::from("/root")
                    } else {
                        PathBuf::from("/root")
                    };
                    fs.insert_symlink(&p, &target);
                }
                // overflow → file
                _ => {
                    fs.insert_file(&p, b"x");
                    files += 1;
                }
            }
        }
        (fs, dirs)
    }

    /// Naive model: path-based recursion — open each dir, bulk_entries,
    /// recurse into real dirs only (never symlinks). No fd-relative escape
    /// logic, no budgets, no dedup — the independent oracle.
    fn naive_walk(fs: &FakeFs, root: &Path) -> BTreeMap<PathBuf, hmcm_core::types::EntryKind> {
        let mut out = BTreeMap::new();
        let canon_root = fs.canonicalize(root).unwrap();
        let root_meta = fs.stat_path(&canon_root).unwrap().unwrap();
        out.insert(canon_root.clone(), root_meta.kind);
        let mut stack = vec![canon_root];
        while let Some(dir) = stack.pop() {
            let fd = fs.open_dir_pinned(&dir).unwrap();
            let entries = fs.bulk_entries(fd.as_ref(), usize::MAX).unwrap();
            for e in entries {
                let p = dir.join(&e.name);
                // stat for authoritative kind (kind_hint is a hint only)
                let kind = match fs.stat_path(&p).unwrap() {
                    Some(m) => m.kind,
                    None => continue, // vanished — walker records event, model skips
                };
                out.insert(p.clone(), kind);
                if kind == hmcm_core::types::EntryKind::Dir {
                    stack.push(p);
                }
            }
        }
        out
    }

    #[test]
    fn fd_walk_matches_naive_model_across_random_trees() {
        for seed in 1..=40u64 {
            let (fs, _dirs) = gen_tree(seed);
            let cfg = WalkConfig::default();
            let res = scan_root(
                &fs,
                None, // no VolumeOps — exercises dev+mount fallback keys
                None, // no ProcOps — fd_sweep incomplete, candidates unaffected
                Path::new("/root"),
                &cfg,
                &hmcm_testkit::fakeclock::ManualClock::default(),
            )
            .unwrap_or_else(|e| panic!("seed {seed}: scan_root failed: {e}"));

            let model = naive_walk(&fs, Path::new("/root"));
            let actual: BTreeMap<PathBuf, hmcm_core::types::EntryKind> = res
                .candidates
                .iter()
                .map(|c| (c.walk.canonical.to_path_buf(), c.walk.kind))
                .collect();

            assert_eq!(
                actual.len(),
                model.len(),
                "seed {seed}: candidate count mismatch\nactual-only: {:?}\nmodel-only: {:?}",
                actual
                    .keys()
                    .filter(|k| !model.contains_key(*k))
                    .collect::<Vec<_>>(),
                model
                    .keys()
                    .filter(|k| !actual.contains_key(*k))
                    .collect::<Vec<_>>(),
            );
            for (p, kind) in &model {
                assert_eq!(
                    actual.get(p),
                    Some(kind),
                    "seed {seed}: kind mismatch at {}",
                    p.display()
                );
            }
        }
    }
}
