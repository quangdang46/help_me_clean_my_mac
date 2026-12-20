//! Simple forecaster TYPES + pure math (spec §7.2/§23.1).
//! The stateful forecaster lives in hmcm-scan; core provides the pure
//! helpers so both scan and tests share identical math.

use serde::{Deserialize, Serialize};

use crate::clock::Timestamp;
use crate::volume::VolumeSample;

/// One forecast output per container pool per tick.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Forecast {
    pub container_pool_key: String,
    pub ts: Timestamp,
    pub level: crate::volume::PressureLevel,
    pub trigger: crate::volume::Trigger,
    /// median consumption rate, bytes/sec (0 when unknown/negative-dominated)
    pub rate_bps: f64,
    /// seconds until headroom exhausted at current rate (f64::INFINITY if !rate>0)
    pub tte_secs: f64,
    pub effective_headroom_bytes: u64,
    pub avail_pct: f64,
    /// whether the rate estimate is confident enough for EarlyWarning
    pub rate_confident: bool,
}

/// Median of a slice (sorts a copy; empty → None).
pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n % 2 == 1 {
        Some(v[n / 2])
    } else {
        Some((v[n / 2 - 1] + v[n / 2]) / 2.0)
    }
}

/// Median absolute deviation — robust spread estimate.
pub fn mad(values: &[f64], center: f64) -> f64 {
    let devs: Vec<f64> = values.iter().map(|v| (v - center).abs()).collect();
    median(&devs).unwrap_or(0.0)
}

/// Median of POSITIVE deltas only (consumption events), per spec §23.1.
pub fn positive_deltas(samples: &[(u64, u64)]) -> Vec<f64> {
    // samples: (mono_ts_ms, avail_bytes) chronological
    let mut out = Vec::new();
    for w in samples.windows(2) {
        let (t0, a0) = w[0];
        let (t1, a1) = w[1];
        if t1 <= t0 {
            continue;
        }
        // consumption = avail decreased
        if a1 < a0 {
            out.push((a0 - a1) as f64 / ((t1 - t0) as f64 / 1000.0));
        }
    }
    out
}

/// Robust consumption rate (bytes/sec) = median of positive per-second
/// deltas over the window. None when insufficient positive samples.
pub fn robust_rate_bps(deltas: &[f64], min_samples: usize) -> Option<f64> {
    if deltas.len() < min_samples {
        return None;
    }
    median(deltas).filter(|r| *r > 0.0)
}

/// Pressure level from avail_pct + absolute floors (spec §28 defaults:
/// green 20 / yellow 15 / orange 10 / red 5 / critical 3, plus
/// min_free_bytes absolute floor). Unknown handled by caller (keeps last).
///
/// The absolute floor is CAPACITY-SCALED (audit fix 2026-12-20): a volume
/// whose whole container pool is smaller than `min_free_bytes` can NEVER
/// satisfy the floor — applying it per-volume would pin every such volume
/// (e.g. macOS's ~500MB sealed system volumes xarts/iSCPreboot/Hardware)
/// at Red/Critical forever and keep the daemon in a permanent
/// EmergencyReclaim loop even with a 100%-free, 96%-free tiny volume.
/// Scaled rule: the floor only bites on volumes with ≥2×min_free_bytes of
/// total pool; smaller pools degrade linearly to a zero floor at
/// ≤0.5×min_free_bytes. On a real full boot volume (total >> min_free)
/// behavior is byte-identical to the old absolute rule.
pub fn level_from(
    avail_pct: f64,
    headroom_bytes: u64,
    min_free_bytes: u64,
    total_bytes: u64,
    cfg: &PressureThresholds,
) -> crate::volume::PressureLevel {
    use crate::volume::PressureLevel::*;
    // Absolute floor dominates percentage when headroom is tiny — but only
    // on pools large enough for the floor to mean "nearly full".
    let scale: f64 = if total_bytes == 0 {
        0.0 // degenerate sample: fall back to percentage-only signal
    } else if total_bytes >= min_free_bytes.saturating_mul(2) {
        1.0 // full floor (old behavior on any realistically sized pool)
    } else {
        (total_bytes as f64 / (2.0 * min_free_bytes.max(1) as f64)).min(1.0)
    };
    let red_floor = ((min_free_bytes as f64) * scale) as u64;
    let critical_floor = red_floor / 10;
    if headroom_bytes < critical_floor {
        return Critical;
    }
    if headroom_bytes < red_floor {
        return Red;
    }
    if avail_pct < cfg.critical_min_free_pct {
        Critical
    } else if avail_pct < cfg.red_min_free_pct {
        Red
    } else if avail_pct < cfg.orange_min_free_pct {
        Orange
    } else if avail_pct < cfg.yellow_min_free_pct {
        Yellow
    } else if avail_pct < cfg.green_min_free_pct {
        // between green_min and 100 — still Green; below green_min but above
        // yellow handled above. avail_pct >= green_min → Green.
        Green
    } else {
        Green
    }
}

/// Threshold config mirroring guardian.yaml `pressure.levels` + `min_free_bytes`.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct PressureThresholds {
    pub green_min_free_pct: f64,
    pub yellow_min_free_pct: f64,
    pub orange_min_free_pct: f64,
    pub red_min_free_pct: f64,
    pub critical_min_free_pct: f64,
    pub min_free_bytes: u64,
}

impl Default for PressureThresholds {
    fn default() -> Self {
        PressureThresholds {
            green_min_free_pct: 20.0,
            yellow_min_free_pct: 15.0,
            orange_min_free_pct: 10.0,
            red_min_free_pct: 5.0,
            critical_min_free_pct: 3.0,
            min_free_bytes: 20 * 1024 * 1024 * 1024, // 20GB
        }
    }
}

/// Trigger selection given level + TTE (spec §23.1 ordering).
pub fn trigger_for(
    level: crate::volume::PressureLevel,
    tte_secs: f64,
    early_warn_secs: f64,
    rate_confident: bool,
) -> crate::volume::Trigger {
    use crate::volume::{PressureLevel::*, Trigger::*};
    match level.rank() {
        Some(r) if r >= Red.rank().unwrap() => EmergencyReclaim,
        Some(r) if r >= Orange.rank().unwrap() => PreemptiveCleanup,
        Some(r) if r >= Yellow.rank().unwrap() => DeepScan,
        _ => {
            if rate_confident && tte_secs < early_warn_secs {
                EarlyWarning
            } else {
                Clear
            }
        }
    }
}

/// Build a Forecast from a VolumeSample + forecaster state outputs.
pub fn forecast_from_sample(
    sample: &VolumeSample,
    level: crate::volume::PressureLevel,
    rate_bps: f64,
    rate_confident: bool,
    early_warn_secs: f64,
) -> Forecast {
    let headroom = sample.effective_headroom();
    let tte = if rate_bps > 0.0 {
        headroom as f64 / rate_bps
    } else {
        f64::INFINITY
    };
    Forecast {
        container_pool_key: sample.container_pool_key(),
        ts: sample.ts,
        level,
        trigger: trigger_for(level, tte, early_warn_secs, rate_confident),
        rate_bps,
        tte_secs: tte,
        effective_headroom_bytes: headroom,
        avail_pct: sample.avail_pct(),
        rate_confident,
    }
}
