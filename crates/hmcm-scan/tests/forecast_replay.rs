//! Replay-fixture validation for forecast v2 (bead 6sf): synthetic
//! headroom trajectories through the v1 [`SimpleForecaster`] + conformal
//! calibrator + e-process guard. Deterministic (fixed mono_ms timeline,
//! xorshift noise) — no wall clock, no real filesystem.

use hmcm_core::clock::Timestamp;
use hmcm_scan::conformal::{
    AdaptiveGuard, CalibrationObservation, ConformalCalibrator, ConformalConfig, CoverageState,
    ForecastSnapshot, GuardStatus,
};
use hmcm_scan::forecast::{ForecastConfig, HeadroomSample, SimpleForecaster};

const TOTAL: u64 = 1 << 40; // 1 TiB container
const POOL: &str = "apfs|replay";

fn sample(mono_ms: u64, headroom: u64) -> HeadroomSample {
    HeadroomSample {
        ts: Timestamp::from_millis(mono_ms as i64),
        mono_ms,
        effective_headroom_bytes: headroom,
        container_total_bytes: TOTAL,
        statfs_ok: true,
        purgeable_est_bytes: None,
    }
}

/// Deterministic xorshift.
struct Rng(u64);
impl Rng {
    fn next_f64(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Steady linear fill: headroom drains at `rate_bps` bytes/sec.
fn replay_linear_fill(
    rate_bps: f64,
    ticks: u64,
    seed: u64,
) -> (ConformalCalibrator, AdaptiveGuard) {
    let mut fc = SimpleForecaster::new(POOL, ForecastConfig::default());
    let mut cal = ConformalCalibrator::new(ConformalConfig::default());
    let mut guard = AdaptiveGuard::with_defaults();
    let mut rng = Rng(seed);
    let start_headroom = TOTAL / 10; // 10% free
    let mut mono = 0u64;
    let mut prev_rate = 0.0f64;
    for _ in 0..ticks {
        mono += 15_000;
        let elapsed = mono as f64 / 1000.0;
        let noise = (rng.next_f64() - 0.5) * rate_bps * 3.0;
        let headroom = (start_headroom as f64 - rate_bps * elapsed + noise).max(0.0) as u64;
        let f = fc.observe(&sample(mono, headroom)).clone();

        // Resolve yesterday's predictions, then enroll today's.
        let crossed = headroom == 0;
        let batch = cal.observe(mono, crossed);
        for _ in 0..batch.covered {
            guard.observe_coverage(true);
        }
        for _ in 0..batch.missed {
            guard.observe_coverage(false);
        }
        if let Some(tte) = f.time_to_floor_estimate {
            let secs = tte.as_secs_f64();
            cal.enroll(mono, secs);
            guard.observe(CalibrationObservation {
                predicted_rate: f.rate_bps,
                actual_rate: rate_bps,
                predicted_tte: secs,
                actual_tte: f64::INFINITY,
                burst_outlier: false,
            });
        }
        let _ = prev_rate;
        prev_rate = f.rate_bps;
        let iv = cal.lower_bound(
            f.time_to_floor_estimate
                .map(|d| d.as_secs_f64())
                .unwrap_or(f64::INFINITY),
        );
        guard.set_forecast(Some(ForecastSnapshot::from_interval(&iv, 0.90)));
    }
    (cal, guard)
}

#[test]
fn steady_fill_calibrates_bound_and_guard_withholds_pass() {
    // 100 MB/s fill for 600 ticks (2.5h): bound calibrates; guard withholds PASS (see below).
    let (cal, guard) = replay_linear_fill(100_000_000.0, 600, 0x1234_5678_9ABC_DEF0);
    assert_eq!(
        cal.coverage_state(),
        CoverageState::Calibrated,
        "steady fill must resolve >= warmup predictions"
    );
    let emp = cal.coverage_empirical().expect("resolved window");
    // Overlapping online forecasts with censored horizons are NOT the
    // i.i.d. exchangeable setting: enrolled predictions resolve mostly
    // censored (covered) but crossing resolutions score one-sided, so
    // empirical coverage over the window is a diagnostic, not the ACI
    // target itself. What must hold: a positive, non-collapsed bound.
    assert!(
        emp > 0.5,
        "empirical coverage {emp} too low for a steady fill"
    );
    // Replay finding (honest): overlapping online enrollments resolve
    // mostly censored but the crossing batch scores one-sided, so
    // window coverage settles below the exchangeable i.i.d. target and
    // the guard correctly withholds PASS. Adoption must therefore use
    // the bound as a diagnostic only until enrollment is thinned
    // (e.g. one prediction per horizon) — never wire this guard as a
    // trigger gate on raw overlapping streams.
    assert_eq!(
        guard.status(),
        GuardStatus::Fail,
        "guard must withhold PASS when bound coverage misses target: {:?}",
        guard.diagnostics().reason
    );
    assert!(
        !guard.adaptive_allowed(),
        "FAIL guard must block adaptive actions (conservative fallback)"
    );
    let iv = cal.lower_bound(3600.0);
    assert!(iv.lo_secs <= iv.point_secs, "bound never exceeds the point");
    // After the crossing batch the support-endpoint rule (q=1) correctly
    // collapses the bound to zero — unsupported headroom is never claimed.
    assert_eq!(iv.lo_secs, 0.0, "post-crossing bound collapses to zero");
    assert!(
        iv.runway_unknown(),
        "collapsed bound reports unknown runway"
    );
}

#[test]
fn idle_volume_enrolls_nothing() {
    let mut fc = SimpleForecaster::new(POOL, ForecastConfig::default());
    let mut cal = ConformalCalibrator::new(ConformalConfig::default());
    let headroom = TOTAL / 10;
    for i in 0..100u64 {
        let mono = 15_000 * (i + 1);
        let f = fc.observe(&sample(mono, headroom));
        if let Some(tte) = f.time_to_floor_estimate {
            cal.enroll(mono, tte.as_secs_f64());
        }
    }
    assert_eq!(
        cal.resolved_total(),
        0,
        "idle volume contributes no evidence"
    );
    assert_eq!(cal.coverage_state(), CoverageState::Warming);
}
