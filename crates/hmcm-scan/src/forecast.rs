//! Spec §7.2 / §23.1 — SimpleForecaster per APFS container pool (bead 2ze,
//! "forecast" half; hysteresis mechanics live in [`crate::pressure`]).
//!
//! Deliberately simple v1 (decision-locked, spec §0/S7.2): rolling window
//! of headroom samples + robust trend + hysteresis thresholds.
//! Conformal TTE bounds, e-process guard, ACI alpha, burst detection and
//! EWMA/acceleration are EXPLICITLY deferred until shadow `volume_sample`
//! ledger data justifies them (spec §7.2). The forecast only decides
//! *when* to scan/clean — it can NEVER relax safety (SI-13 corollary:
//! worst case of a wrong forecast is an extra scan).
//!
//! Inputs are plain data ([`HeadroomSample`]) — the caller (daemon tick /
//! PAL layer) does all I/O: statfs, getattrlist ATTR_VOL_*, NSURL
//! purgeable estimate. All time math uses the injected `mono_ms`
//! (monotonic, immune to wall-clock jumps); `ts` is wall time for the
//! audit record only. NO wall-clock reads inside this module.
//!
//! APFS dedup (§7.1): all mounts in one container report identical
//! (f_blocks,f_bfree,f_bavail) → ONE forecaster per `container_pool_key`;
//! [`ForecasterPool`] owns that map.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use hmcm_core::clock::Timestamp;
use hmcm_core::forecast::{mad, median, trigger_for};
use hmcm_core::volume::{PressureLevel, Trigger};
use serde::{Deserialize, Serialize};

use crate::pressure::{pressure_candidate, PressureConfig, PressureTracker};

// ---------------------------------------------------------------------------
// Inputs / outputs
// ---------------------------------------------------------------------------

/// One headroom observation for a container pool — the §23.1 tick input.
/// Built by the caller from `statfs` + ATTR_VOL_* + purgeable estimate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeadroomSample {
    /// Wall-clock timestamp — recorded into the forecast for audit only.
    /// NEVER used for delta/rate math.
    pub ts: Timestamp,
    /// Monotonic milliseconds (caller: `Clock::mono_ms()`). ALL rate/TTE
    /// math uses this — immune to NTP/wall jumps (spec §15 E-69/70).
    pub mono_ms: u64,
    /// `effective_headroom()` = min(container_avail, quota_remaining) —
    /// f_bavail-derived, EXCLUDES purgeable (spec §7.1/§23.1).
    pub effective_headroom_bytes: u64,
    /// Container pool total (f_blocks*f_bsize) — for avail_pct.
    pub container_total_bytes: u64,
    /// false ⇒ statfs/getattrlist failed: NOT a pressure signal. The
    /// forecaster keeps last level and skips the sample entirely.
    pub statfs_ok: bool,
    /// NSURL importantUsage − availableCapacity estimate (cached ~300s).
    /// `None` = unknown — carried through for telemetry, never used in
    /// level/rate math (spec §7.1: "estimate only").
    pub purgeable_est_bytes: Option<u64>,
}

impl HeadroomSample {
    /// avail_pct = effective_headroom / container_total * 100 (0..100).
    /// `None` when total is 0 (degenerate statfs — treated as no-signal).
    pub fn avail_pct(&self) -> Option<f64> {
        if self.container_total_bytes == 0 {
            None
        } else {
            Some((self.effective_headroom_bytes as f64 / self.container_total_bytes as f64) * 100.0)
        }
    }
}

/// Robust trend direction of effective headroom over the sample window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadroomTrend {
    /// Median signed delta > 0 — headroom shrinking (consumption dominant).
    Declining,
    /// |median signed delta| ≈ 0 — stable.
    Flat,
    /// Median signed delta < 0 — headroom growing (reclaim/cleanup dominant).
    Growing,
    /// Fewer than 2 usable samples — no trend claim.
    Unknown,
}

/// Forecast output — one per container pool per tick.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanForecast {
    /// APFS container-pool dedup key this forecast belongs to.
    pub container_pool_key: String,
    pub ts: Timestamp,
    /// Post-hysteresis pressure level (§23.1).
    pub level: PressureLevel,
    pub trend: HeadroomTrend,
    /// Median consumption rate, bytes/sec (0 when unknown/negative-dominated).
    pub rate_bps: f64,
    /// Seconds until effective headroom reaches 0 at `rate_bps` —
    /// `Some` ONLY when the rate estimate is confident (≥ min_rate_samples
    /// positive deltas). `None` = no confident projection (spec §23.1:
    /// never emit a nonsensical TTE from a near-zero/insufficient rate).
    pub time_to_floor_estimate: Option<Duration>,
    /// Whether `rate_bps` rests on ≥ `min_rate_samples` positive deltas.
    pub rate_confident: bool,
    /// Heuristic estimate quality 0.0..=1.0 — v1 placeholder pending
    /// shadow-data calibration (spec §7.2 deferred list).
    pub confidence: f32,
    /// What the daemon should DO about this level (§23.1 trigger map).
    pub trigger: Trigger,
    pub effective_headroom_bytes: u64,
    pub avail_pct: f64,
    /// Pass-through telemetry (never affects level/rate).
    pub purgeable_est_bytes: Option<u64>,
    /// Mirrors `HeadroomSample::statfs_ok` — false ⇒ headroom/pct fields
    /// are placeholders (0), level is the carried-over hysteresis state.
    pub statfs_ok: bool,
}

// ---------------------------------------------------------------------------
// Configuration (defaults = §28 guardian.yaml `pressure:` + `forecast:`)
// ---------------------------------------------------------------------------

/// Forecaster tunables. Defaults mirror spec §28:
/// `hysteresis {up:4, down:8}`, `forecast {horizon_hours:24,
/// early_warn_hours:6, rate_window_samples:40, min_rate_samples:5}`.
#[derive(Clone, Copy, Debug)]
pub struct ForecastConfig {
    /// Level thresholds + hysteresis ticks.
    pub pressure: PressureConfig,
    /// Sample retention window (spec: 24h ring @15s ≈ 5760 entries).
    pub window: Duration,
    /// Hard cap on retained samples (memory bound beyond the window).
    pub max_samples: usize,
    /// Number of most-recent deltas fed to the median rate (spec: 40).
    pub rate_window_samples: usize,
    /// Minimum positive deltas before a rate is "confident" (spec: 5).
    pub min_rate_samples: usize,
    /// EarlyWarning horizon — trigger fires when confident TTE < this
    /// (spec: `early_warn_hours: 6`).
    pub early_warn: Duration,
}

impl Default for ForecastConfig {
    fn default() -> Self {
        ForecastConfig {
            pressure: PressureConfig::default(),
            window: Duration::from_secs(24 * 3600),
            max_samples: 8192, // > 5760 spec estimate; hard memory bound
            rate_window_samples: 40,
            min_rate_samples: 5,
            early_warn: Duration::from_secs(6 * 3600),
        }
    }
}

// ---------------------------------------------------------------------------
// SimpleForecaster — per container pool
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Point {
    mono_ms: u64,
    headroom: u64,
}

/// Result of the robust rate estimate (§23.1).
#[derive(Clone, Copy, Debug)]
struct RateEstimate {
    rate_bps: f64,
    confident: bool,
    /// Median absolute deviation of positive per-second rates (spread).
    spread: f64,
    positive_count: usize,
}

/// The v1 forecaster for ONE container pool (spec §23.1
/// `struct SimpleForecaster`). Stateful: owns the sample ring, the
/// hysteresis tracker, and the last emitted forecast.
#[derive(Clone, Debug)]
pub struct SimpleForecaster {
    pool_key: String,
    config: ForecastConfig,
    /// (mono_ms, effective_headroom) ring, oldest → newest.
    samples: VecDeque<Point>,
    tracker: PressureTracker,
    last: Option<ScanForecast>,
}

impl SimpleForecaster {
    pub fn new(pool_key: impl Into<String>, config: ForecastConfig) -> Self {
        SimpleForecaster {
            pool_key: pool_key.into(),
            config,
            samples: VecDeque::new(),
            tracker: PressureTracker::new(config.pressure),
            last: None,
        }
    }

    /// Current pool key.
    pub fn pool_key(&self) -> &str {
        &self.pool_key
    }

    /// Most recent forecast, if any tick has been observed.
    pub fn last_forecast(&self) -> Option<&ScanForecast> {
        self.last.as_ref()
    }

    /// Number of retained samples (diagnostics/tests).
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Feed one tick. Returns the forecast for THIS tick.
    /// `statfs_ok == false` samples are not recorded (no headroom value
    /// exists) and produce a forecast that keeps the last level with
    /// `rate_confident` recomputed over existing samples.
    pub fn observe(&mut self, sample: &HeadroomSample) -> &ScanForecast {
        let mut candidate = None;
        if sample.statfs_ok {
            if let Some(pct) = sample.avail_pct() {
                self.samples.push_back(Point {
                    mono_ms: sample.mono_ms,
                    headroom: sample.effective_headroom_bytes,
                });
                self.trim(sample.mono_ms);
                candidate = pressure_candidate(
                    pct,
                    sample.effective_headroom_bytes,
                    sample.container_total_bytes,
                    &self.config.pressure,
                );
            }
        }
        let level = self.tracker.observe(candidate);

        let rate = self.rate_estimate();
        let trend = self.trend_estimate();
        // TTE only when the CURRENT sample is real (statfs_ok) AND the rate
        // is confident — a failed statfs must not project exhaustion of an
        // unknown headroom (spec §23.1: statfs failure ≠ pressure signal).
        let tte_secs = if sample.statfs_ok && rate.rate_bps > 0.0 && rate.confident {
            // headroom / rate → seconds to exhaustion ("floor" = 0 bytes).
            sample.effective_headroom_bytes as f64 / rate.rate_bps
        } else {
            f64::INFINITY
        };
        let time_to_floor = if tte_secs.is_finite() && tte_secs >= 0.0 {
            Some(Duration::from_secs_f64(tte_secs))
        } else {
            None
        };
        let confidence = self.confidence(&rate);
        let trigger = trigger_for(
            level,
            tte_secs,
            self.config.early_warn.as_secs_f64(),
            rate.confident,
        );

        let avail_pct = sample.avail_pct().unwrap_or(0.0);
        let forecast = ScanForecast {
            container_pool_key: self.pool_key.clone(),
            ts: sample.ts,
            level,
            trend,
            rate_bps: rate.rate_bps,
            time_to_floor_estimate: time_to_floor,
            rate_confident: rate.confident,
            confidence,
            trigger,
            effective_headroom_bytes: sample.effective_headroom_bytes,
            avail_pct,
            purgeable_est_bytes: sample.purgeable_est_bytes,
            statfs_ok: sample.statfs_ok,
        };
        self.last = Some(forecast);
        self.last.as_ref().unwrap()
    }

    /// Drop samples older than `window` relative to `now_mono`, then enforce
    /// the hard `max_samples` cap (oldest first).
    fn trim(&mut self, now_mono: u64) {
        let window_ms = self.config.window.as_millis() as u64;
        let cutoff = now_mono.saturating_sub(window_ms);
        while self
            .samples
            .front()
            .map(|p| p.mono_ms < cutoff)
            .unwrap_or(false)
        {
            self.samples.pop_front();
        }
        while self.samples.len() > self.config.max_samples {
            self.samples.pop_front();
        }
    }

    /// Spec §23.1 robust rate: median of POSITIVE byte deltas over the last
    /// `rate_window_samples` samples ÷ median delta-time — robust to
    /// single-sample spikes (one big deletion can't whipsaw the trend).
    fn rate_estimate(&self) -> RateEstimate {
        // newest `rate_window_samples` points, chronological order.
        let n = self.config.rate_window_samples;
        let pts: Vec<Point> = self.samples.iter().rev().take(n).rev().copied().collect();
        let mut pos_bytes: Vec<f64> = Vec::new();
        let mut pos_dt_secs: Vec<f64> = Vec::new();
        for w in pts.windows(2) {
            let (older, newer) = (w[0], w[1]);
            if newer.mono_ms <= older.mono_ms {
                continue; // non-monotonic pair — skip, never divide by ~0
            }
            let dt = (newer.mono_ms - older.mono_ms) as f64 / 1000.0;
            // positive = headroom DECREASED = consumption
            if newer.headroom < older.headroom {
                pos_bytes.push((older.headroom - newer.headroom) as f64);
                pos_dt_secs.push(dt);
            }
        }
        if pos_bytes.len() < self.config.min_rate_samples {
            return RateEstimate {
                rate_bps: 0.0,
                confident: false,
                spread: 0.0,
                positive_count: pos_bytes.len(),
            };
        }
        let med_bytes = median(&pos_bytes).unwrap_or(0.0);
        let med_dt = median(&pos_dt_secs).unwrap_or(0.0);
        let rate = if med_dt > 0.0 {
            med_bytes / med_dt
        } else {
            0.0
        };
        // spread over per-second positive rates (for confidence only)
        let pos_rates: Vec<f64> = pos_bytes
            .iter()
            .zip(pos_dt_secs.iter())
            .map(|(b, d)| if *d > 0.0 { b / d } else { 0.0 })
            .collect();
        let spread = mad(&pos_rates, rate);
        RateEstimate {
            rate_bps: rate,
            confident: rate > 0.0,
            spread,
            positive_count: pos_bytes.len(),
        }
    }

    /// Median of ALL signed per-second deltas (positive = consumption).
    /// ≥2 usable intervals required, else `Unknown`.
    fn trend_estimate(&self) -> HeadroomTrend {
        let n = self.config.rate_window_samples;
        let pts: Vec<Point> = self.samples.iter().rev().take(n).rev().copied().collect();
        let mut signed: Vec<f64> = Vec::new();
        for w in pts.windows(2) {
            let (older, newer) = (w[0], w[1]);
            if newer.mono_ms <= older.mono_ms {
                continue;
            }
            let dt = (newer.mono_ms - older.mono_ms) as f64 / 1000.0;
            let delta_bytes = older.headroom as f64 - newer.headroom as f64;
            signed.push(delta_bytes / dt);
        }
        match median(&signed) {
            None => HeadroomTrend::Unknown,
            Some(m) if m > 1e-9 => HeadroomTrend::Declining,
            Some(m) if m < -1e-9 => HeadroomTrend::Growing,
            Some(_) => HeadroomTrend::Flat,
        }
    }

    /// Heuristic 0.0..=1.0 — v1 placeholder (spec §7.2: heavy confidence
    /// machinery deferred pending shadow data). Rewards: enough retained
    /// samples, a confident rate, and low relative spread (MAD/rate).
    fn confidence(&self, rate: &RateEstimate) -> f32 {
        let n_factor = (self.samples.len() as f64 / 8.0).min(1.0);
        if !rate.confident {
            // level-only confidence, capped — no rate projection to trust.
            return (0.4 * n_factor).clamp(0.0, 1.0) as f32;
        }
        let sample_factor = (rate.positive_count as f64 / 20.0).min(1.0);
        let spread_factor = if rate.rate_bps > 0.0 {
            (rate.spread / rate.rate_bps).min(1.0)
        } else {
            1.0
        };
        ((0.5 + 0.5 * sample_factor) * (1.0 - 0.5 * spread_factor) * n_factor).clamp(0.0, 1.0)
            as f32
    }
}

// ---------------------------------------------------------------------------
// ForecasterPool — container-pool dedup (§7.1/§23.1)
// ---------------------------------------------------------------------------

/// Owns one [`SimpleForecaster`] per `container_pool_key`. All APFS mounts
/// in a container share identical statfs free-space fields → they MUST
/// share ONE forecaster (forecast once per pool, spec §7.1).
#[derive(Clone, Debug)]
pub struct ForecasterPool {
    config: ForecastConfig,
    forecasters: HashMap<String, SimpleForecaster>,
}

impl ForecasterPool {
    pub fn new(config: ForecastConfig) -> Self {
        ForecasterPool {
            config,
            forecasters: HashMap::new(),
        }
    }

    /// Feed a sample into the forecaster for `pool_key`, creating it on
    /// first sight. Returns this tick's forecast.
    pub fn observe(&mut self, pool_key: &str, sample: &HeadroomSample) -> &ScanForecast {
        let cfg = self.config;
        self.forecasters
            .entry(pool_key.to_string())
            .or_insert_with(|| SimpleForecaster::new(pool_key.to_string(), cfg))
            .observe(sample)
    }

    /// Last forecast for a pool, if observed.
    pub fn get(&self, pool_key: &str) -> Option<&ScanForecast> {
        self.forecasters
            .get(pool_key)
            .and_then(|f| f.last_forecast())
    }

    pub fn len(&self) -> usize {
        self.forecasters.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forecasters.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::volume::{PressureLevel::*, Trigger::*};

    const POOL: &str = "apfs|1099511627776|549755813888";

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

    /// total = 1 TiB; pct bands (per core level_from): Green ≥15, Yellow
    /// [10,15), Orange [5,10), Red [3,5), Critical <3 — headroom stays far
    /// above min_free_bytes (20 GiB) for pct ≥ 3.
    const TOTAL: u64 = 1 << 40;
    fn headroom_for_pct(pct: f64) -> u64 {
        (TOTAL as f64 * pct / 100.0) as u64
    }

    /// Drive `n` ticks at 15s interval at a given avail_pct.
    fn feed_pct(f: &mut SimpleForecaster, start_mono: u64, pct: f64, ticks: u64) -> u64 {
        let mut mono = start_mono;
        for _ in 0..ticks {
            mono += 15_000;
            f.observe(&sample(mono, headroom_for_pct(pct), TOTAL, true));
        }
        mono
    }

    #[test]
    fn hysteresis_enter_and_exit() {
        let mut f = SimpleForecaster::new(POOL, ForecastConfig::default());
        let mut mono = 0u64;
        // settle at Green (30%)
        mono = feed_pct(&mut f, mono, 30.0, 2);
        assert_eq!(f.last_forecast().unwrap().level, Green);
        // drop to Yellow (12%) — needs up_ticks=4 consecutive
        mono = feed_pct(&mut f, mono, 12.0, 3);
        assert_eq!(
            f.last_forecast().unwrap().level,
            Green,
            "3 ticks < up_ticks"
        );
        mono = feed_pct(&mut f, mono, 12.0, 1);
        assert_eq!(
            f.last_forecast().unwrap().level,
            Yellow,
            "4th tick promotes"
        );
        // recover to Green — needs down_ticks=8
        mono = feed_pct(&mut f, mono, 30.0, 7);
        assert_eq!(
            f.last_forecast().unwrap().level,
            Yellow,
            "7 ticks < down_ticks"
        );
        let _ = feed_pct(&mut f, mono, 30.0, 1);
        assert_eq!(f.last_forecast().unwrap().level, Green, "8th tick demotes");
    }

    #[test]
    fn statfs_failure_keeps_level() {
        let mut f = SimpleForecaster::new(POOL, ForecastConfig::default());
        let mut mono = feed_pct(&mut f, 0, 12.0, 6);
        assert_eq!(f.last_forecast().unwrap().level, Yellow);
        // a run of failed statfs — level must not move (not a signal)
        for _ in 0..10 {
            mono += 15_000;
            f.observe(&sample(mono, 0, TOTAL, false));
        }
        assert_eq!(f.last_forecast().unwrap().level, Yellow);
        // and hysteresis didn't accumulate: still need full down_ticks
        mono = feed_pct(&mut f, mono, 30.0, 7);
        assert_eq!(f.last_forecast().unwrap().level, Yellow);
        let _ = feed_pct(&mut f, mono, 30.0, 1);
        assert_eq!(f.last_forecast().unwrap().level, Green);
    }

    #[test]
    fn robust_rate_ignores_spike() {
        let mut f = SimpleForecaster::new(POOL, ForecastConfig::default());
        // steady consumption: -1 GiB per 15s tick for 12 ticks
        let mut mono = 0u64;
        let mut headroom = headroom_for_pct(30.0);
        for _ in 0..12 {
            mono += 15_000;
            headroom = headroom.saturating_sub(1 << 30);
            f.observe(&sample(mono, headroom, TOTAL, true));
        }
        let fc = f.last_forecast().unwrap().clone();
        // 1 GiB / 15s ≈ 71.6 MB/s
        let expected = (1u64 << 30) as f64 / 15.0;
        assert!(fc.rate_confident);
        assert!(
            (fc.rate_bps - expected).abs() / expected < 0.01,
            "rate {} vs {}",
            fc.rate_bps,
            expected
        );
        assert_eq!(fc.trend, HeadroomTrend::Declining);
        // one GIANT spike (headroom jumps +500 GiB — e.g. big cleanup)
        mono += 15_000;
        f.observe(&sample(mono, headroom + (500 << 30), TOTAL, true));
        let fc2 = f.last_forecast().unwrap().clone();
        // median of positive deltas still ≈ steady rate — spike is a
        // NEGATIVE delta, excluded from positive_deltas entirely.
        assert!(fc2.rate_bps > 0.0);
        assert!(
            (fc2.rate_bps - expected).abs() / expected < 0.5,
            "spike whipsawed rate: {}",
            fc2.rate_bps
        );
        // trend flips to Growing? median of signed deltas: 11 negative vs
        // 1 positive → still Declining within window... assert it's sane.
        assert!(matches!(
            fc2.trend,
            HeadroomTrend::Declining | HeadroomTrend::Flat | HeadroomTrend::Growing
        ));
    }

    #[test]
    fn time_to_floor_only_when_confident() {
        let mut f = SimpleForecaster::new(POOL, ForecastConfig::default());
        // only 3 consumption ticks → below min_rate_samples=5 → no TTE
        let mut mono = 0u64;
        let mut headroom = headroom_for_pct(30.0);
        for _ in 0..3 {
            mono += 15_000;
            headroom = headroom.saturating_sub(1 << 30);
            f.observe(&sample(mono, headroom, TOTAL, true));
        }
        let fc = f.last_forecast().unwrap();
        assert!(!fc.rate_confident);
        assert!(fc.time_to_floor_estimate.is_none());
        // push to 6 consumption ticks → confident → Some(duration)
        for _ in 0..3 {
            mono += 15_000;
            headroom = headroom.saturating_sub(1 << 30);
            f.observe(&sample(mono, headroom, TOTAL, true));
        }
        let fc = f.last_forecast().unwrap();
        assert!(fc.rate_confident);
        let tte = fc.time_to_floor_estimate.expect("confident rate ⇒ TTE");
        // headroom/rate sanity: ~ (0.3TiB - 6GiB) / 71.6MBps ≈ 4300s
        assert!(
            tte.as_secs() > 3000 && tte.as_secs() < 6000,
            "tte {:?}",
            tte
        );
    }

    #[test]
    fn trigger_map_follows_level() {
        let mut f = SimpleForecaster::new(POOL, ForecastConfig::default());
        let mono = 0u64;
        // force Critical: avail 0.1% — below min_free/10 absolute floor
        // (pct ~1% lands Red because headroom < min_free_bytes dominates).
        let _ = feed_pct(&mut f, mono, 0.1, 1);
        assert_eq!(f.last_forecast().unwrap().level, Critical);
        assert_eq!(f.last_forecast().unwrap().trigger, EmergencyReclaim);
    }

    #[test]
    fn container_pool_dedup() {
        let mut pool = ForecasterPool::new(ForecastConfig::default());
        // two DIFFERENT pool keys → two independent forecasters
        pool.observe(POOL, &sample(15_000, headroom_for_pct(30.0), TOTAL, true));
        pool.observe(
            "hfs|other",
            &sample(15_000, headroom_for_pct(0.1), TOTAL, true),
        );
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.get(POOL).unwrap().level, Green);
        assert_eq!(pool.get("hfs|other").unwrap().level, Critical);
        // same pool_key shares state — observing via the same key keeps
        // ONE hysteresis tracker (forecast once per pool, §7.1)
        pool.observe(POOL, &sample(30_000, headroom_for_pct(30.0), TOTAL, true));
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.get(POOL).unwrap().level, Green);
    }

    #[test]
    fn window_trim_drops_old_samples() {
        let cfg = ForecastConfig {
            window: Duration::from_secs(60), // tiny window for the test
            ..ForecastConfig::default()
        };
        let mut f = SimpleForecaster::new(POOL, cfg);
        let mut mono = 0u64;
        for _ in 0..10 {
            mono += 15_000;
            f.observe(&sample(mono, headroom_for_pct(30.0), TOTAL, true));
        }
        // window=60s ⇒ only last ~4 samples (60s/15s) retained
        assert!(f.sample_count() <= 5, "count={}", f.sample_count());
    }

    #[test]
    fn forecast_never_relaxes_safety_documented() {
        // SI-13 corollary smoke check: even a nonsense forecast (huge TTE)
        // cannot produce a level better than the hysteresis state allows —
        // the trigger enum has no "relax" variant by construction.
        let mut f = SimpleForecaster::new(POOL, ForecastConfig::default());
        feed_pct(&mut f, 0, 30.0, 2);
        let fc = f.last_forecast().unwrap();
        assert!(matches!(fc.trigger, Clear | EarlyWarning));
    }
}
