//! Bench: RSS 24h soak — replayed scan-cycle data through the avk replay
//! harness (bead kj5.1, measurement 2; spec S32 "RSS 24h soak", S36
//! "Memory RSS <1GB steady / <2GB critical", S47 throttle thresholds).
//!
//! GATED: `#[ignore]` + `HMCM_BENCH=1`. NEVER runs in default CI —
//! timings/memory are machine-dependent. Run:
//!
//! ```sh
//! HMCM_BENCH=1 cargo test -p hmcm-testkit --test bench_soak -- --ignored --nocapture
//! ```
//!
//! What it does: simulates `cycles` daemon cycles at the scheduler cadence
//! (default 60s ⇒ 1440 cycles ≈ 24h), each replaying `cases_per_cycle`
//! recorded candidate decisions through `hmcm_testkit::replay::replay`
//! with an identity decider (deterministic, zero diffs). RSS is sampled
//! every cycle; the peak must stay under the S47 throttle-scan threshold
//! (1 GiB) with margin — default bound 512 MiB, override via
//! `HMCM_BENCH_RSS_MAX_BYTES`. This validates that the self-monitor
//! (bead 6f8) thresholds sit ABOVE real steady-state usage.
//!
//! HARD RULE: synthetic replay data only — no filesystem access at all.

use hmcm_testkit::benchutil::{bench_enabled, env_u64, sample_rss_bytes, BenchReport, BenchTimer};
use hmcm_testkit::replay::{
    replay, CaseDecider, FixtureMeta, ReplayCase, ReplayFixture, ReplayOptions,
};
use serde_json::{json, Map, Value};

/// S47 self-monitor thresholds (crates/hmcm/src/monitor.rs) — mirrored here
/// so the bound assertion cites the spec values without a crate dep.
const RSS_WARN_BYTES: u64 = 768 * 1024 * 1024;
const RSS_THROTTLE_SCAN_BYTES: u64 = 1024 * 1024 * 1024;

/// Build a synthetic replay fixture: `cases` decisions shaped like
/// ledger-derived replay cases (evidence + decision context + expected
/// verdict). Deterministic — same input every cycle.
fn synthetic_fixture(cases_per_cycle: usize) -> ReplayFixture {
    let mut cases = Vec::with_capacity(cases_per_cycle);
    for i in 0..cases_per_cycle {
        let mut evidence = Map::new();
        evidence.insert("path".into(), json!(format!("/synthetic/root/cand-{i:06}")));
        evidence.insert("kind".into(), json!("dir"));
        evidence.insert("size_bytes".into(), json!(i as u64 * 4096));
        let mut decision = Map::new();
        decision.insert("cycle_id".into(), json!("bench-cycle"));
        decision.insert("candidate_id".into(), json!(format!("cand-{i:06}")));
        // Deterministic verdict mix: mostly safe, some protected/uncertain.
        let tier = match i % 20 {
            0 => "protected",
            1..=3 => "uncertain",
            _ => "safe",
        };
        let expected = json!({
            "tier": tier,
            "safe_eligible": tier == "safe",
            "quarantine_eligible": tier == "safe",
            "requires_review": tier != "safe",
            "certainty": if tier == "safe" { "high" } else { "medium" },
            "confidence": 0.9,
            "policy_rule_id": "bench.rule",
            "vetoes": [],
            "basis": "synthetic bench verdict",
        });
        cases.push(ReplayCase {
            seq: i as u64 + 1,
            case_id: format!("cycle0/cand-{i:06}"),
            cycle_id: "bench-cycle".into(),
            candidate_id: format!("cand-{i:06}"),
            path: format!("/synthetic/root/cand-{i:06}"),
            evidence: Value::Object(evidence),
            decision: Value::Object(decision),
            expected_verdict: expected,
            note: String::new(),
        });
    }
    ReplayFixture {
        meta: FixtureMeta {
            code_version: "bench".into(),
            policy_version: "bench-policy".into(),
            adapter_set_version: "bench-adapters".into(),
            mode: "observe".into(),
            note: "synthetic soak fixture".into(),
            ..Default::default()
        },
        cases,
    }
}

/// Identity decider — returns the recorded verdict unchanged, so replay
/// produces zero diffs while exercising the full compare/diff path.
struct IdentityDecider;
impl CaseDecider for IdentityDecider {
    fn decide(&self, case: &ReplayCase) -> Result<Value, String> {
        Ok(case.expected_verdict.clone())
    }
}

#[test]
#[ignore = "bench: machine-dependent, run with HMCM_BENCH=1"]
fn rss_24h_soak_replay_cycles() {
    if !bench_enabled() {
        eprintln!("bench_soak: set HMCM_BENCH=1 to run (skipping)");
        return;
    }
    // ---- knobs -----------------------------------------------------------
    // Default = one daemon-day at the 60s scheduler cadence (§36 "Daemon
    // tick 15s pressure, 60s scheduler"). Override for quick smoke runs.
    let cycles = env_u64("HMCM_BENCH_SOAK_CYCLES", 1440);
    let cases_per_cycle = env_u64("HMCM_BENCH_SOAK_CASES", 1000) as usize;
    // S47 throttle-scan = 1GiB; assert peak under warn (768MiB) by default
    // — "under throttle thresholds with margin". Override to probe.
    let rss_bound = env_u64("HMCM_BENCH_RSS_MAX_BYTES", 512 * 1024 * 1024);

    let fixture = synthetic_fixture(cases_per_cycle);
    let decider = IdentityDecider;
    let opts = ReplayOptions {
        code_version: "bench-soak".into(),
        policy_version: "bench-policy".into(),
        explained: Default::default(),
    };

    let mut report = BenchReport::new("rss-24h-soak");
    report.meta.env_notes = vec![
        format!("cycles={cycles} ({}h at 60s cadence)", cycles / 60),
        format!("cases_per_cycle={cases_per_cycle}"),
        format!("rss_bound_bytes={rss_bound}"),
    ];

    // warmup: build fixture + JIT-ish paths before sampling baseline
    let warm = replay(&fixture, &decider, &opts);
    assert!(warm.is_clean(), "identity decider must produce zero diffs");
    drop(warm);

    let rss_start = sample_rss_bytes();
    let mut rss_peak = rss_start.unwrap_or(0);
    let timer = BenchTimer::start();
    let mut total_cases = 0u64;
    let mut unexplained = 0u64;

    for _cycle in 0..cycles {
        // Per-cycle variation: rotate a few precomputed fixtures would be
        // ideal; the harness cost is in the diff compare, which is
        // data-independent, so one fixture per cycle is representative.
        let rep = replay(&fixture, &decider, &opts);
        unexplained += rep.unexplained_regressions().len() as u64;
        total_cases += rep.total() as u64;
        // proc_pid_rusage is a cheap syscall — sample EVERY cycle while the
        // cycle's report is still live so intra-cycle peaks can't hide.
        if let Some(rss) = sample_rss_bytes() {
            rss_peak = rss_peak.max(rss);
        }
        drop(rep);
    }
    let elapsed = timer.elapsed();
    let rss_end = sample_rss_bytes();

    // ---- metrics ---------------------------------------------------------
    report.metric("cycles", cycles as f64, "cycles");
    report.metric("cases_per_cycle", cases_per_cycle as f64, "cases");
    report.metric("total_cases", total_cases as f64, "cases");
    report.metric("elapsed_s", elapsed.as_secs_f64(), "s");
    report.metric(
        "cases_per_sec",
        total_cases as f64 / elapsed.as_secs_f64().max(1e-9),
        "cases/s",
    );
    if let Some(r) = rss_start {
        report.metric("rss_start_bytes", r as f64, "bytes");
    }
    report.metric("rss_peak_bytes", rss_peak as f64, "bytes");
    if let Some(r) = rss_end {
        report.metric("rss_end_bytes", r as f64, "bytes");
        if let Some(s) = rss_start {
            report.metric(
                "rss_growth_bytes",
                (r as i64 - s as i64).max(0) as f64,
                "bytes",
            );
        }
    }
    report.metric("unexplained_regressions", unexplained as f64, "count");
    report.metric_json(
        "s47_thresholds",
        json!({
            "rss_warn_bytes": RSS_WARN_BYTES,
            "rss_throttle_scan_bytes": RSS_THROTTLE_SCAN_BYTES,
            "rss_pause_scan_bytes": 1536u64 * 1024 * 1024,
            "rss_critical_bytes": 2048u64 * 1024 * 1024,
        }),
    );

    // ---- bounds (LOOSE — regression-catching, not flaky) -----------------
    // Peak RSS must sit under the S47 throttle-scan threshold with margin.
    // Default bound = 512MiB (half of warn). On a leak this trips orders of
    // magnitude before the monitor's 1GiB throttle would.
    let ok_rss = report.bound(
        "rss_peak_under_s47_throttle_with_margin",
        rss_peak as f64,
        None,
        Some(rss_bound as f64),
    );
    let ok_clean = unexplained == 0;
    report.bound(
        "replay_zero_unexplained_regressions",
        unexplained as f64,
        Some(0.0),
        Some(0.0),
    );

    let path = report.write_default().expect("bench report write");
    eprintln!("bench_soak report: {}", path.display());
    eprintln!(
        "rss soak: {} cycles × {} cases in {:.1}s, peak RSS {:.1} MiB (bound {:.0} MiB)",
        cycles,
        cases_per_cycle,
        elapsed.as_secs_f64(),
        rss_peak as f64 / 1048576.0,
        rss_bound as f64 / 1048576.0,
    );
    assert!(ok_rss, "RSS peak {rss_peak} exceeded bound {rss_bound}");
    assert!(ok_clean, "replay produced unexplained regressions");
}
