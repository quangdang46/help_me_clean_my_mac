//! Adaptive conformal lower bound on time-to-exhaustion (TTE) + e-process
//! drift guard (bead 6sf, spec §7.2 deferred machinery). Offline-validated
//! port of the `storage_ballast_helper` monitor math (Angelopoulos/Bates
//! arXiv:2107.07511 finite-sample quantile; Gibbs/Candes arXiv:2106.00170
//! ACI alpha tracking): the point TTE from [`crate::forecast`] is turned
//! into a calibrated lower bound `tte_lo`, and an e-process accumulates
//! anytime-valid evidence against calibration drift.
//!
//! NOT wired into trigger decisions yet (post-Gate-1 adoption): the v1
//! forecaster stays the only live path until the replay validation in
//! this module justifies adoption — a wrong guard can only cost an extra
//! scan (SI-13 corollary), never relax safety.
//!
//! Time is injected `mono_ms` (never wall clock / `Instant`), matching
//! the forecast module's discipline.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Rate (bytes/sec) below which calibration observations are neutral:
/// a fill that cannot reach the floor within a day is noise, not signal.
pub const NOISE_FLOOR_RATE_BYTES_PER_SEC: f64 = 10.0;
/// Horizon behind the material-rate floor (`headroom / day`).
pub const MATERIAL_RATE_HORIZON_SECS: f64 = 86_400.0;
/// E-process log clamp bounds: exp(-5) ≈ 0.0067 (no banked credit),
/// exp(3.5) ≈ 33 (recoverable within a few good observations).
pub const E_PROCESS_LOG_MIN: f64 = -5.0;
pub const E_PROCESS_LOG_MAX: f64 = 3.5;

/// Material rate floor for a volume with `headroom_bytes` free.
#[must_use]
pub fn material_rate_for_headroom(headroom_bytes: u64) -> f64 {
    (headroom_bytes as f64 / MATERIAL_RATE_HORIZON_SECS).max(NOISE_FLOOR_RATE_BYTES_PER_SEC)
}

// ---------------------------------------------------------------------------
// Conformal calibrator (ACI)
// ---------------------------------------------------------------------------

/// Tunables of one calibrator (per container pool).
#[derive(Debug, Clone, PartialEq)]
pub struct ConformalConfig {
    /// Resolved scores kept for the quantile.
    pub window: usize,
    /// Resolved samples before the bound is trusted; below it `tte_lo`
    /// is the point estimate and the state is `Warming`.
    pub warmup: usize,
    /// ACI step size.
    pub gamma: f64,
    /// Target probability that `tte_actual >= tte_lo`.
    pub coverage_target: f64,
    /// Predictions further out than this (seconds) are not enrolled.
    pub horizon_cap_secs: f64,
}

impl Default for ConformalConfig {
    fn default() -> Self {
        Self {
            window: 500,
            warmup: 30,
            gamma: 0.01,
            coverage_target: 0.90,
            horizon_cap_secs: 7200.0,
        }
    }
}

/// Whether the calibration warmup has completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// Fewer than `warmup` resolved samples: `tte_lo` is the point estimate.
    Warming,
    /// Warmup met; not a per-forecast guarantee under distribution shift.
    Calibrated,
}

/// A point forecast with its conformal lower bound.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TteInterval {
    /// The point estimate (seconds to floor).
    pub point_secs: f64,
    /// The conformal lower bound (seconds); the point while warming.
    pub lo_secs: f64,
    /// The miscoverage level in force when the bound was computed.
    pub alpha: f64,
    /// Whether warmup has completed.
    pub coverage_state: CoverageState,
    /// Resolved samples in the window.
    pub samples: usize,
    /// Fraction of resolved predictions the bound covered.
    pub coverage_empirical: Option<f64>,
}

impl TteInterval {
    /// True when calibration collapsed the bound to <1% of a positive
    /// point forecast — report runway as unknown, not a fake deadline.
    #[must_use]
    pub fn runway_unknown(&self) -> bool {
        self.point_secs.is_finite()
            && self.point_secs > 0.0
            && self.lo_secs.is_finite()
            && self.lo_secs >= 0.0
            && self.lo_secs / self.point_secs < 0.01
    }
}

/// What one `observe` call resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResolvedBatch {
    pub resolved: usize,
    pub covered: usize,
    pub missed: usize,
}

#[derive(Debug, Clone)]
struct Pending {
    issued_ms: u64,
    tte_pred: f64,
    lo_at_issue: f64,
}

/// Online split-conformal calibrator with the ACI update:
///
/// ```text
/// s_t = max(0, tte_pred - tte_actual) / tte_pred     relative overestimate
/// q   = ceil((n + 1)(1 - alpha))-th smallest score  (rank > n ⇒ q = 1)
/// tte_lo = tte_pred * (1 - q)
/// alpha += gamma * ((1 - coverage_target) - err_t)
/// ```
#[derive(Debug, Clone)]
pub struct ConformalCalibrator {
    config: ConformalConfig,
    scores: VecDeque<f64>,
    covered: VecDeque<bool>,
    pending: VecDeque<Pending>,
    alpha: f64,
    resolved_total: u64,
    last_enrolled_ms: Option<u64>,
    last_observed_ms: Option<u64>,
}

impl ConformalCalibrator {
    #[must_use]
    pub fn new(config: ConformalConfig) -> Self {
        let alpha = (1.0 - config.coverage_target).clamp(0.0, 1.0);
        Self {
            config,
            scores: VecDeque::new(),
            covered: VecDeque::new(),
            pending: VecDeque::new(),
            alpha,
            resolved_total: 0,
            last_enrolled_ms: None,
            last_observed_ms: None,
        }
    }

    #[must_use]
    pub fn config(&self) -> &ConformalConfig {
        &self.config
    }

    #[must_use]
    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    #[must_use]
    pub fn samples(&self) -> usize {
        self.scores.len()
    }

    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn resolved_total(&self) -> u64 {
        self.resolved_total
    }

    #[must_use]
    pub fn coverage_state(&self) -> CoverageState {
        if self.scores.is_empty() || self.scores.len() < self.config.warmup {
            CoverageState::Warming
        } else {
            CoverageState::Calibrated
        }
    }

    #[must_use]
    pub fn coverage_empirical(&self) -> Option<f64> {
        if self.covered.is_empty() {
            return None;
        }
        let hits = self.covered.iter().filter(|c| **c).count();
        Some(hits as f64 / self.covered.len() as f64)
    }

    /// `(1 - alpha)` empirical quantile with the finite-sample rank
    /// correction. Rank beyond the sample count (or non-positive alpha)
    /// yields `q = 1` (bound of zero) rather than the largest observed
    /// score — unsupported headroom is never claimed after severe misses.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss
    )]
    pub fn quantile(&self) -> f64 {
        let n = self.scores.len();
        if n == 0 || !self.alpha.is_finite() || self.alpha <= 0.0 {
            return 1.0;
        }
        if self.alpha >= 1.0 {
            return 0.0;
        }
        let rank = ((n as f64 + 1.0) * (1.0 - self.alpha)).ceil();
        if rank > n as f64 {
            return 1.0;
        }
        let mut sorted: Vec<f64> = self.scores.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        let k = rank.max(1.0) as usize;
        sorted[k - 1]
    }

    /// The bound for a point estimate: the point itself while warming or
    /// invalid, otherwise `point * (1 - q)` clamped to `[0, point]`.
    #[must_use]
    pub fn lower_bound(&self, tte_pred: f64) -> TteInterval {
        let state = self.coverage_state();
        let lo = if !tte_pred.is_finite() || tte_pred < 0.0 || state == CoverageState::Warming {
            tte_pred
        } else {
            (tte_pred * (1.0 - self.quantile())).clamp(0.0, tte_pred)
        };
        TteInterval {
            point_secs: tte_pred,
            lo_secs: lo,
            alpha: self.alpha,
            coverage_state: state,
            samples: self.scores.len(),
            coverage_empirical: self.coverage_empirical(),
        }
    }

    /// Enroll a prediction issued at `now_ms`. Infinite, non-positive and
    /// beyond-cap estimates are not enrolled (idle neutrality). Duplicate
    /// or out-of-order issue times are not independent evidence.
    pub fn enroll(&mut self, now_ms: u64, tte_pred: f64) -> bool {
        if !tte_pred.is_finite() || tte_pred <= 0.0 || tte_pred > self.config.horizon_cap_secs {
            return false;
        }
        if self.pending.len() >= self.config.window
            || self.last_enrolled_ms.is_some_and(|last| now_ms <= last)
            || self.last_observed_ms.is_some_and(|last| now_ms < last)
        {
            return false;
        }
        let lo_at_issue = self.lower_bound(tte_pred).lo_secs;
        self.pending.push_back(Pending {
            issued_ms: now_ms,
            tte_pred,
            lo_at_issue,
        });
        self.last_enrolled_ms = Some(now_ms);
        true
    }

    /// Resolve pending predictions at `now_ms`: `crossed` means the floor
    /// was reached, so every pending prediction learns its actual time;
    /// otherwise predictions past their own horizon resolve censored
    /// (score 0 — the forecaster was not too optimistic).
    pub fn observe(&mut self, now_ms: u64, crossed: bool) -> ResolvedBatch {
        let mut batch = ResolvedBatch::default();
        if self.last_observed_ms.is_some_and(|last| now_ms <= last)
            || self.last_enrolled_ms.is_some_and(|last| now_ms < last)
        {
            return batch;
        }
        self.last_observed_ms = Some(now_ms);
        let mut keep = VecDeque::with_capacity(self.pending.len());
        while let Some(p) = self.pending.pop_front() {
            if now_ms <= p.issued_ms {
                keep.push_back(p);
                continue;
            }
            let elapsed = (now_ms - p.issued_ms) as f64 / 1000.0;
            let outcome = if crossed {
                self.record(p.tte_pred, elapsed, p.lo_at_issue)
            } else if elapsed >= p.tte_pred {
                self.record(p.tte_pred, p.tte_pred, p.lo_at_issue)
            } else {
                keep.push_back(p);
                continue;
            };
            if let Some(covered) = outcome {
                batch.resolved += 1;
                if covered {
                    batch.covered += 1;
                } else {
                    batch.missed += 1;
                }
            }
        }
        self.pending = keep;
        batch
    }

    /// Forget every pending prediction (intervention changed the
    /// trajectory they were made on).
    pub fn discard_pending(&mut self) -> usize {
        let n = self.pending.len();
        self.pending.clear();
        n
    }

    /// Record one resolved prediction: push its score, note whether the
    /// bound held, take the ACI step. `None` for an unusable pair.
    pub fn record(&mut self, tte_pred: f64, tte_actual: f64, lo_at_issue: f64) -> Option<bool> {
        if !tte_pred.is_finite()
            || tte_pred <= 0.0
            || !tte_actual.is_finite()
            || tte_actual < 0.0
            || !lo_at_issue.is_finite()
            || !(0.0..=tte_pred).contains(&lo_at_issue)
            || self.config.window == 0
            || !(0.0..=1.0).contains(&self.config.coverage_target)
            || !self.config.gamma.is_finite()
            || self.config.gamma < 0.0
        {
            return None;
        }
        let score = ((tte_pred - tte_actual) / tte_pred).clamp(0.0, 1.0);
        let err = tte_actual < lo_at_issue;
        self.scores.push_back(score);
        while self.scores.len() > self.config.window {
            self.scores.pop_front();
        }
        self.covered.push_back(!err);
        while self.covered.len() > self.config.window {
            self.covered.pop_front();
        }
        let target = (1.0 - self.config.coverage_target).clamp(0.0, 1.0);
        let err_value = if err { 1.0 } else { 0.0 };
        // ACI may leave [0, 1] briefly by design; `quantile` maps the
        // out-of-range alphas to the support endpoints (see above).
        self.alpha = self
            .config
            .gamma
            .mul_add(target - err_value, self.alpha)
            .clamp(-0.5, 1.0);
        self.resolved_total = self.resolved_total.saturating_add(1);
        Some(!err)
    }

    pub fn reset(&mut self) {
        self.scores.clear();
        self.covered.clear();
        self.pending.clear();
        self.alpha = (1.0 - self.config.coverage_target).clamp(0.0, 1.0);
        self.resolved_total = 0;
        self.last_enrolled_ms = None;
        self.last_observed_ms = None;
    }
}

// ---------------------------------------------------------------------------
// E-process drift guard
// ---------------------------------------------------------------------------

/// Current status of the statistical guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardStatus {
    /// Calibration verified; adaptive actions allowed.
    Pass,
    /// Insufficient data; conservative fallback enforced.
    Unknown,
    /// Calibration failed or drift detected; adaptive actions blocked.
    Fail,
}

impl GuardStatus {
    #[must_use]
    pub fn adaptive_allowed(self) -> bool {
        self == Self::Pass
    }
}

/// One forecast-vs-actual observation for calibration tracking.
#[derive(Debug, Clone, Copy)]
pub struct CalibrationObservation {
    /// Predicted consumption rate (bytes/sec).
    pub predicted_rate: f64,
    /// Actual observed rate (bytes/sec).
    pub actual_rate: f64,
    /// Predicted time-to-floor (seconds).
    pub predicted_tte: f64,
    /// Actual elapsed before floor breach; `f64::INFINITY` if none.
    pub actual_tte: f64,
    /// Taken during a burst: excluded from calibration (EWMA damping a
    /// spike is correct behavior, not miscalibration).
    pub burst_outlier: bool,
}

impl CalibrationObservation {
    /// Directional danger ratio with a noise floor: only underestimation
    /// (actual consumption faster than predicted) is penalized — the safe
    /// direction (early cleanup) never poisons the guard.
    #[must_use]
    pub fn rate_danger_ratio_with_floor(self, floor: f64) -> f64 {
        let floor = floor.max(NOISE_FLOOR_RATE_BYTES_PER_SEC);
        if self.actual_rate.abs() < floor && self.predicted_rate.abs() < floor {
            return 0.0;
        }
        let under = self.actual_rate - self.predicted_rate;
        if under <= 0.0 {
            return 0.0;
        }
        let denom = self
            .actual_rate
            .abs()
            .max(self.predicted_rate.abs())
            .max(1.0);
        under / denom
    }

    #[must_use]
    pub fn tte_conservative(self) -> bool {
        self.predicted_tte <= self.actual_tte
    }
}

/// Tunables of the e-process guard.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardrailConfig {
    /// Minimum observations before PASS is possible.
    pub min_observations: usize,
    /// Rolling window size.
    pub window_size: usize,
    /// Maximum acceptable median rate-error ratio.
    pub max_rate_error: f64,
    /// Target coverage of the conformal bound.
    pub coverage_target: f64,
    /// Empirical coverage may fall this far below target before FAIL.
    pub coverage_tolerance: f64,
    /// E-process alarm threshold (evidence ratio, anytime-valid).
    pub e_process_threshold: f64,
    /// Likelihood ratio per bad observation.
    pub e_process_penalty: f64,
    /// Likelihood ratio per good observation (symmetric in log space).
    pub e_process_reward: f64,
    /// Consecutive good observations required to recover FAIL → PASS.
    pub recovery_clean_windows: usize,
}

impl Default for GuardrailConfig {
    fn default() -> Self {
        Self {
            min_observations: 60,
            window_size: 500,
            max_rate_error: 0.30,
            coverage_target: 0.90,
            coverage_tolerance: 0.05,
            e_process_threshold: 20.0,
            e_process_penalty: 1.5,
            e_process_reward: 2.0 / 3.0,
            recovery_clean_windows: 3,
        }
    }
}

/// Snapshot of the conformal bound handed to the guard for one tick.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForecastSnapshot {
    pub tte_point_s: Option<f64>,
    pub tte_lo_s: Option<f64>,
    #[serde(default)]
    pub runway_unknown: bool,
    pub coverage_target: f64,
    pub coverage_empirical: Option<f64>,
    pub alpha: f64,
    pub samples: usize,
    pub coverage_state: CoverageState,
}

impl ForecastSnapshot {
    #[must_use]
    pub fn from_interval(interval: &TteInterval, coverage_target: f64) -> Self {
        let finite = |v: f64| (v.is_finite() && v >= 0.0).then_some(v);
        Self {
            tte_point_s: finite(interval.point_secs),
            tte_lo_s: finite(interval.lo_secs),
            runway_unknown: interval.runway_unknown(),
            coverage_target,
            coverage_empirical: interval.coverage_empirical,
            alpha: interval.alpha,
            samples: interval.samples,
            coverage_state: interval.coverage_state,
        }
    }

    /// Calibrated and coverage within tolerance (or nothing resolved yet).
    #[must_use]
    pub fn coverage_ok(&self, tolerance: f64) -> bool {
        self.coverage_state != CoverageState::Calibrated
            || self
                .coverage_empirical
                .is_none_or(|c| c >= self.coverage_target - tolerance)
    }
}

/// Diagnostic summary of the guard.
#[derive(Debug, Clone, Serialize)]
pub struct GuardDiagnostics {
    pub status: GuardStatus,
    pub observation_count: usize,
    pub median_rate_error: f64,
    pub conservative_fraction: f64,
    pub e_process_value: f64,
    pub e_process_alarm: bool,
    pub consecutive_clean: usize,
    pub reason: String,
    pub forecast: Option<ForecastSnapshot>,
}

/// Anytime-valid e-process guard over calibration observations: good
/// observations multiply evidence by `e_process_reward`, bad ones by
/// `e_process_penalty` (severity-scaled). Alarm at ≥ threshold evidence
/// (default 20:1) is valid at any stopping time.
#[derive(Debug, Clone)]
pub struct AdaptiveGuard {
    config: GuardrailConfig,
    observations: VecDeque<CalibrationObservation>,
    e_process_log: f64,
    status: GuardStatus,
    consecutive_clean: usize,
    material_rate: f64,
    forecast: Option<ForecastSnapshot>,
}

impl AdaptiveGuard {
    #[must_use]
    pub fn new(config: GuardrailConfig) -> Self {
        Self {
            config,
            observations: VecDeque::new(),
            e_process_log: 0.0,
            status: GuardStatus::Unknown,
            consecutive_clean: 0,
            material_rate: NOISE_FLOOR_RATE_BYTES_PER_SEC,
            forecast: None,
        }
    }

    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(GuardrailConfig::default())
    }

    pub fn set_forecast(&mut self, forecast: Option<ForecastSnapshot>) {
        self.forecast = forecast;
    }

    #[must_use]
    pub fn forecast(&self) -> Option<&ForecastSnapshot> {
        self.forecast.as_ref()
    }

    pub fn set_material_rate(&mut self, bytes_per_sec: f64) {
        self.material_rate = bytes_per_sec.max(NOISE_FLOOR_RATE_BYTES_PER_SEC);
    }

    #[must_use]
    pub const fn material_rate(&self) -> f64 {
        self.material_rate
    }

    /// A resolved conformal prediction: covered rewards the e-process,
    /// a miss penalizes it — same drift alarm as rate under-prediction.
    pub fn observe_coverage(&mut self, covered: bool) {
        let lr = if covered {
            self.config.e_process_reward.ln()
        } else {
            self.config.e_process_penalty.ln()
        };
        // Accumulate unclamped: clamping per-observation makes batched
        // feeding order-dependent (covered-first parks at the ceiling,
        // missed-first hides the alarm). The alarm threshold compares
        // the true accumulator; only `diagnostics` reports the clamped
        // value, and recovery resets the accumulator to 0.
        self.e_process_log += lr;
        self.recompute_status(covered);
    }

    /// Record one forecast-vs-actual observation.
    pub fn observe(&mut self, obs: CalibrationObservation) {
        let ratio = obs.rate_danger_ratio_with_floor(self.material_rate);
        let obs_good =
            obs.burst_outlier || (ratio <= self.config.max_rate_error && obs.tte_conservative());

        self.observations.push_back(obs);
        while self.observations.len() > self.config.window_size {
            self.observations.pop_front();
        }

        let lr = if obs_good {
            self.config.e_process_reward.ln()
        } else {
            let severity = ((ratio - self.config.max_rate_error)
                / (1.0 - self.config.max_rate_error))
                .clamp(0.0, 1.0);
            let scale = 0.7f64.mul_add(severity, 0.3);
            self.config.e_process_penalty.ln() * scale
        };
        // Unclamped accumulation (see observe_coverage): batch order
        // must not change the alarm outcome.
        self.e_process_log += lr;
        self.recompute_status(obs_good);
    }

    #[must_use]
    pub fn status(&self) -> GuardStatus {
        self.status
    }

    #[must_use]
    pub fn adaptive_allowed(&self) -> bool {
        self.status.adaptive_allowed()
    }

    #[must_use]
    pub fn diagnostics(&self) -> GuardDiagnostics {
        let (median_error, conservative_frac) = self.calibration_metrics();
        let e_val = self
            .e_process_log
            .clamp(E_PROCESS_LOG_MIN, E_PROCESS_LOG_MAX)
            .exp();
        let alarm = e_val >= self.config.e_process_threshold;
        let reason = match self.status {
            GuardStatus::Pass => "calibration verified; adaptive actions allowed".to_string(),
            GuardStatus::Unknown => format!(
                "insufficient observations ({}/{})",
                self.observations.len(),
                self.config.min_observations
            ),
            GuardStatus::Fail => {
                if alarm {
                    format!("e-process drift alarm (evidence={e_val:.1})")
                } else if median_error > self.config.max_rate_error {
                    format!("rate calibration failed (median error={median_error:.2})")
                } else {
                    let coverage = self
                        .forecast
                        .as_ref()
                        .and_then(|f| f.coverage_empirical)
                        .unwrap_or(conservative_frac);
                    format!(
                        "tte coverage low ({:.1}% vs target {:.1}%)",
                        coverage * 100.0,
                        self.config.coverage_target * 100.0
                    )
                }
            }
        };
        GuardDiagnostics {
            status: self.status,
            observation_count: self.observations.len(),
            median_rate_error: median_error,
            conservative_fraction: conservative_frac,
            e_process_value: e_val,
            e_process_alarm: alarm,
            consecutive_clean: self.consecutive_clean,
            reason,
            forecast: self.forecast.clone(),
        }
    }

    pub fn reset(&mut self) {
        self.observations.clear();
        self.e_process_log = 0.0;
        self.status = GuardStatus::Unknown;
        self.consecutive_clean = 0;
    }

    #[must_use]
    pub fn observation_count(&self) -> usize {
        self.observations.len()
    }

    fn coverage_ok(&self) -> bool {
        self.forecast
            .as_ref()
            .is_none_or(|f| f.coverage_ok(self.config.coverage_tolerance))
    }

    fn recompute_status(&mut self, latest_obs_good: bool) {
        let alarm = self.e_process_log.exp() >= self.config.e_process_threshold;
        if self.observations.len() < self.config.min_observations {
            self.status = if self.status == GuardStatus::Fail || alarm {
                GuardStatus::Fail
            } else {
                GuardStatus::Unknown
            };
            self.consecutive_clean = 0;
            return;
        }
        let (median_error, _) = self.calibration_metrics();
        let calibrated = median_error <= self.config.max_rate_error && self.coverage_ok() && !alarm;
        match self.status {
            GuardStatus::Pass => {
                if !calibrated {
                    self.status = GuardStatus::Fail;
                    self.consecutive_clean = 0;
                }
            }
            GuardStatus::Unknown => {
                if calibrated {
                    self.status = GuardStatus::Pass;
                    self.consecutive_clean = self.config.recovery_clean_windows;
                } else {
                    self.status = GuardStatus::Fail;
                    self.consecutive_clean = 0;
                }
            }
            GuardStatus::Fail => {
                // Recovery requires the window metrics to be back inside
                // tolerance too — good observations alone (e.g. covered
                // resolutions while coverage is still miscovered) must
                // not restore PASS and flap the gate.
                if latest_obs_good && calibrated {
                    self.consecutive_clean += 1;
                    if self.consecutive_clean >= self.config.recovery_clean_windows {
                        self.status = GuardStatus::Pass;
                        self.e_process_log = 0.0;
                    }
                } else {
                    self.consecutive_clean = 0;
                }
            }
        }
    }

    fn calibration_metrics(&self) -> (f64, f64) {
        let non_burst: Vec<&CalibrationObservation> = self
            .observations
            .iter()
            .filter(|o| !o.burst_outlier)
            .collect();
        if non_burst.is_empty() {
            return (0.0, 1.0);
        }
        let floor = self.material_rate;
        let mut errors: Vec<f64> = non_burst
            .iter()
            .map(|o| o.rate_danger_ratio_with_floor(floor))
            .collect();
        errors.sort_by(f64::total_cmp);
        let median_error = if errors.len().is_multiple_of(2) {
            let mid = errors.len() / 2;
            f64::midpoint(errors[mid - 1], errors[mid])
        } else {
            errors[errors.len() / 2]
        };
        let conservative = non_burst.iter().filter(|o| o.tte_conservative()).count();
        (median_error, conservative as f64 / non_burst.len() as f64)
    }
}

/// Gate an adaptive action: PASS passes through; FAIL/UNKNOWN downgrade
/// high-impact actions to the conservative fallback (never proceed).
#[must_use]
pub fn gate_action(guard: &AdaptiveGuard, is_high_impact: bool) -> ActionDecision {
    if !is_high_impact {
        return ActionDecision::Allow {
            reason: "low-impact action — no guard check needed",
        };
    }
    match guard.status() {
        GuardStatus::Pass => ActionDecision::Allow {
            reason: "guard PASS — calibration verified",
        },
        GuardStatus::Unknown => ActionDecision::ConservativeFallback {
            reason: "guard UNKNOWN — insufficient calibration data",
        },
        GuardStatus::Fail => ActionDecision::ConservativeFallback {
            reason: "guard FAIL — calibration drift or alarm",
        },
    }
}

/// Outcome of [`gate_action`].
#[derive(Debug, Clone, PartialEq)]
pub enum ActionDecision {
    Allow { reason: &'static str },
    ConservativeFallback { reason: &'static str },
}

impl ActionDecision {
    #[must_use]
    pub fn should_proceed(self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    #[must_use]
    pub fn adaptive_ok(self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small deterministic xorshift generator (reproducible noise).
    struct Rng(u64);
    impl Rng {
        fn next_f64(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    #[test]
    fn warming_bound_is_point_and_enrollment_rules_hold() {
        let mut c = ConformalCalibrator::new(ConformalConfig::default());
        let iv = c.lower_bound(3600.0);
        assert_eq!(iv.coverage_state, CoverageState::Warming);
        assert_eq!(iv.lo_secs, 3600.0, "warming bound is the point estimate");
        assert!(!c.enroll(0, f64::INFINITY), "infinite TTE never enrolled");
        assert!(!c.enroll(0, 0.0), "zero TTE never enrolled");
        assert!(
            !c.enroll(0, 7200.0 + 1.0),
            "beyond horizon cap not enrolled"
        );
        assert!(c.enroll(1_000, 3600.0));
        assert!(
            !c.enroll(1_000, 3600.0),
            "duplicate issue time not enrolled"
        );
        // Horizon pass without crossing resolves censored (covered).
        let b = c.observe(4_601_000, false);
        assert_eq!(b.resolved, 1);
        assert_eq!(b.covered, 1);
        // Out-of-order observe is a no-op.
        assert_eq!(c.observe(4_600_000, true).resolved, 0);
    }

    #[test]
    fn coverage_on_iid_residuals_tracks_target() {
        let mut c = ConformalCalibrator::new(ConformalConfig::default());
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let mut covered = Vec::new();
        for _ in 0..3000 {
            let pred = 300.0 + 3300.0 * rng.next_f64();
            let actual = pred * (0.7 + 0.6 * rng.next_f64());
            let lo = c.lower_bound(pred).lo_secs;
            let hit = c.record(pred, actual, lo).expect("valid pair");
            covered.push(hit);
        }
        assert_eq!(c.coverage_state(), CoverageState::Calibrated);
        let tail = &covered[1000..];
        let rate = tail.iter().filter(|b| **b).count() as f64 / tail.len() as f64;
        assert!(
            (rate - 0.90).abs() <= 0.04,
            "empirical coverage {rate} must track the 0.90 target"
        );
        let reported = c.coverage_empirical().unwrap();
        assert!(
            (reported - 0.90).abs() <= 0.06,
            "window coverage {reported}"
        );
    }

    #[test]
    fn severe_misses_collapse_bound_to_zero() {
        let mut c = ConformalCalibrator::new(ConformalConfig::default());
        // Every actual is half the prediction: scores stuck at 0.5, ACI
        // drives alpha negative -> rank beyond support -> q = 1 -> lo = 0.
        for _ in 0..200 {
            let lo = c.lower_bound(1000.0).lo_secs;
            c.record(1000.0, 500.0, lo).unwrap();
        }
        let iv = c.lower_bound(1000.0);
        assert_eq!(iv.lo_secs, 0.0, "unsupported quantile gives a zero bound");
        assert!(
            iv.runway_unknown(),
            "collapsed bound reports unknown runway"
        );
    }

    #[test]
    fn crossed_observation_teaches_elapsed_actual() {
        let mut c = ConformalCalibrator::new(ConformalConfig::default());
        assert!(c.enroll(0, 3600.0));
        // Floor reached at 1800s: score = (3600-1800)/3600 = 0.5.
        let b = c.observe(1_800_000, true);
        assert_eq!(b.resolved, 1);
        assert_eq!(c.samples(), 1, "crossed prediction recorded one score");
        // Single-sample window: rank ceil(2*(1-alpha)) = 2 exceeds n=1,
        // so the finite-sample rule returns q=1 (zero bound), never the
        // unsupported largest observed score.
        assert_eq!(c.quantile(), 1.0);
    }

    fn good_obs() -> CalibrationObservation {
        CalibrationObservation {
            predicted_rate: 1000.0,
            actual_rate: 900.0,
            predicted_tte: 3600.0,
            actual_tte: 4000.0,
            burst_outlier: false,
        }
    }

    fn bad_obs() -> CalibrationObservation {
        CalibrationObservation {
            predicted_rate: 1000.0,
            actual_rate: 100_000.0,
            predicted_tte: 3600.0,
            actual_tte: 100.0,
            burst_outlier: false,
        }
    }

    #[test]
    fn guard_unknown_until_min_observations_then_pass() {
        let mut g = AdaptiveGuard::with_defaults();
        for _ in 0..59 {
            g.observe(good_obs());
        }
        assert_eq!(g.status(), GuardStatus::Unknown, "below min observations");
        g.observe(good_obs());
        assert_eq!(g.status(), GuardStatus::Pass, "calibrated at the minimum");
        assert!(g.adaptive_allowed());
    }

    #[test]
    fn repeated_bad_observations_alarm_e_process() {
        let mut g = AdaptiveGuard::with_defaults();
        for _ in 0..40 {
            g.observe(bad_obs());
        }
        assert_eq!(g.status(), GuardStatus::Fail);
        let d = g.diagnostics();
        assert!(
            d.e_process_alarm,
            "evidence {} must alarm at >= 20",
            d.e_process_value
        );
        assert!(!gate_action(&g, true).should_proceed());
        assert!(
            gate_action(&g, false).should_proceed(),
            "low-impact actions bypass the guard"
        );
    }

    #[test]
    fn burst_outliers_do_not_poison_guard() {
        let mut g = AdaptiveGuard::with_defaults();
        let burst = CalibrationObservation {
            burst_outlier: true,
            ..bad_obs()
        };
        for _ in 0..80 {
            g.observe(burst);
        }
        assert_eq!(g.status(), GuardStatus::Pass);
    }

    #[test]
    fn coverage_misses_feed_e_process() {
        let mut g = AdaptiveGuard::with_defaults();
        for _ in 0..30 {
            g.observe_coverage(false);
        }
        let d = g.diagnostics();
        assert!(
            d.e_process_alarm,
            "30 misses at 1.5x must alarm: {}",
            d.e_process_value
        );
        assert_eq!(g.status(), GuardStatus::Fail);
    }

    #[test]
    fn material_rate_floor_scales_with_headroom() {
        assert_eq!(
            material_rate_for_headroom(0),
            NOISE_FLOOR_RATE_BYTES_PER_SEC
        );
        let day = material_rate_for_headroom(86_400 * 1000);
        assert!(
            (day - 1000.0).abs() < 1e-9,
            "1KB/s fills 1000 B/s headroom in a day"
        );
    }
    #[test]
    fn covered_resolutions_alone_do_not_recover_from_coverage_fail() {
        let mut g = AdaptiveGuard::with_defaults();
        for _ in 0..60 {
            g.observe(good_obs());
        }
        assert_eq!(g.status(), GuardStatus::Pass);
        // Bound goes miscovered: snapshot with empirical coverage far
        // below target forces Fail on the next rate observation.
        let mut snap = ForecastSnapshot::from_interval(
            &ConformalCalibrator::new(ConformalConfig::default()).lower_bound(1000.0),
            0.90,
        );
        snap.coverage_state = CoverageState::Calibrated;
        snap.coverage_empirical = Some(0.10);
        g.set_forecast(Some(snap));
        g.observe(good_obs());
        assert_eq!(
            g.status(),
            GuardStatus::Fail,
            "bad coverage must fail the guard"
        );
        // Covered resolutions accumulate recovery credit but must NOT
        // restore PASS while coverage is still miscovered.
        for _ in 0..10 {
            g.observe_coverage(true);
        }
        assert_eq!(
            g.status(),
            GuardStatus::Fail,
            "coverage still bad: PASS must not flap back"
        );
    }

    #[test]
    fn e_process_alarm_is_batch_order_independent() {
        let mut a = AdaptiveGuard::with_defaults();
        let mut b = AdaptiveGuard::with_defaults();
        for _ in 0..30 {
            a.observe_coverage(true);
        }
        for _ in 0..20 {
            a.observe_coverage(false);
        }
        for _ in 0..20 {
            b.observe_coverage(false);
        }
        for _ in 0..30 {
            b.observe_coverage(true);
        }
        // Same multiset, different order: true accumulator is identical
        // (30*ln(2/3) + 20*ln(1.5) ≈ -4.05), so neither may alarm.
        assert!(!a.diagnostics().e_process_alarm);
        assert!(!b.diagnostics().e_process_alarm);
        assert!(
            (a.diagnostics().e_process_value - b.diagnostics().e_process_value).abs() < 1e-9,
            "reported evidence must not depend on batch order"
        );
    }
}
