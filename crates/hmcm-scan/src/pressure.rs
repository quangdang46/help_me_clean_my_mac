//! Spec §7.2 / §23.1 / §28 — pressure-level classification + hysteresis
//! (bead 2ze, "pressure" half; the stateful forecaster lives in
//! [`crate::forecast`]).
//!
//! The level classifier is a PURE step function of the current volume
//! sample: `avail_pct` (effective headroom / container total) plus the
//! absolute `min_free_bytes` floor → one of Green/Yellow/Orange/Red/
//! Critical. Hysteresis lives in [`PressureTracker`]: the emitted level
//! only moves after `up_ticks` CONSECUTIVE ticks at a worse candidate or
//! `down_ticks` consecutive ticks at a better candidate (guardian.yaml
//! `pressure.hysteresis: {up_ticks: 4, down_ticks: 8}` ≈ 1min/2min @15s).
//! A `None`/`Unknown` candidate (statfs failure) is NOT a pressure signal
//! — the tracker keeps `level_state` and freezes the pending counter
//! (spec §23.1 v2.1).
//!
//! Pure logic only: NO I/O, NO fs, NO wall-clock. Timestamps are
//! injected by the caller; this module never reads a clock.

use hmcm_core::forecast::{level_from, PressureThresholds};
use hmcm_core::volume::PressureLevel;

/// Hysteresis + threshold configuration. Defaults mirror guardian.yaml
/// `pressure:` (§28): levels 20/15/10/5/3% + `min_free_bytes: 20GB`,
/// `hysteresis: {up_ticks: 4, down_ticks: 8}`.
#[derive(Clone, Copy, Debug)]
pub struct PressureConfig {
    /// Percentage + absolute-floor thresholds (§28 `pressure.levels`).
    pub thresholds: PressureThresholds,
    /// Consecutive ticks at a WORSE candidate required to promote.
    /// Up must be < down (enforced by [`PressureConfig::validated`]).
    pub up_ticks: u32,
    /// Consecutive ticks at a BETTER candidate required to demote.
    pub down_ticks: u32,
}

impl Default for PressureConfig {
    fn default() -> Self {
        PressureConfig {
            thresholds: PressureThresholds::default(),
            up_ticks: 4,
            down_ticks: 8,
        }
    }
}

impl PressureConfig {
    /// Spec constraint (§28 config reference: "up<down required").
    /// Returns false for nonsensical configs — callers should treat a
    /// false result as a config error, not silently clamp.
    pub fn validated(&self) -> bool {
        self.up_ticks >= 1 && self.down_ticks > self.up_ticks
    }
}

/// Candidate level for one tick — `None` means "no signal" (statfs
/// failure / zero total). `Some(Unknown)` is normalized to `None` by the
/// tracker; both freeze hysteresis state.
pub fn pressure_candidate(
    avail_pct: f64,
    headroom_bytes: u64,
    total_bytes: u64,
    cfg: &PressureConfig,
) -> Option<PressureLevel> {
    Some(level_from(
        avail_pct,
        headroom_bytes,
        cfg.thresholds.min_free_bytes,
        total_bytes,
        &cfg.thresholds,
    ))
}

/// Stateful hysteresis filter — one per container pool (§23.1
/// `SimpleForecaster.level_state`/`level_run`).
///
/// Semantics (spec §23.1, v2.1 both-directions fix):
/// - candidate == `Unknown`/`None` → keep `level_state`, freeze counters.
/// - `level_state == Unknown` (fresh forecaster or post-gap) → adopt the
///   first valid candidate immediately: there is no "last good level" to
///   protect, and erring toward a real level only costs an extra scan
///   (SI-13 corollary: forecast never relaxes safety).
/// - candidate worse than state → promote only after `up_ticks`
///   consecutive ticks at THAT SAME candidate level.
/// - candidate better than state → demote only after `down_ticks`
///   consecutive ticks at THAT SAME candidate level.
/// - candidate == state → reset pending counters.
///
/// Deviation note (documented, conservative): the spec pseudocode keeps a
/// single `level_run` counter that accumulates across *any* above-state
/// candidates. We instead require the pending candidate to be IDENTICAL
/// tick-over-tick — a level oscillating between two worse candidates
/// stalls promotion rather than promoting on the latest reading. This is
/// strictly more conservative (slower to escalate AND slower to relax).
#[derive(Clone, Debug)]
pub struct PressureTracker {
    config: PressureConfig,
    level_state: PressureLevel,
    /// Candidate currently accumulating hysteresis ticks, if any.
    pending: Option<PressureLevel>,
    /// Consecutive ticks `pending` has been observed.
    run: u32,
}

impl PressureTracker {
    pub fn new(config: PressureConfig) -> Self {
        PressureTracker {
            config,
            level_state: PressureLevel::Unknown,
            pending: None,
            run: 0,
        }
    }

    /// Current (post-hysteresis) level.
    pub fn level(&self) -> PressureLevel {
        self.level_state
    }

    /// Feed one tick's candidate. Returns the level AFTER hysteresis.
    /// `None`/`Some(Unknown)` = statfs failure → not a pressure signal.
    pub fn observe(&mut self, candidate: Option<PressureLevel>) -> PressureLevel {
        let cand = match candidate {
            Some(c) if c != PressureLevel::Unknown => c,
            _ => return self.level_state, // freeze: failure ≠ signal (§23.1)
        };

        if self.level_state == PressureLevel::Unknown {
            // First valid reading adopts immediately (see type docs).
            self.level_state = cand;
            self.pending = None;
            self.run = 0;
            return self.level_state;
        }

        // level_state is never Unknown past this point → rank() is Some.
        let state_rank = self.level_state.rank().unwrap_or(0);
        let cand_rank = cand.rank().unwrap_or(state_rank);
        match cand_rank.cmp(&state_rank) {
            std::cmp::Ordering::Greater => self.step(cand, true),
            std::cmp::Ordering::Less => self.step(cand, false),
            std::cmp::Ordering::Equal => {
                self.pending = None;
                self.run = 0;
                self.level_state
            }
        }
    }

    /// Accumulate one tick toward `cand`; promote/demote at threshold.
    fn step(&mut self, cand: PressureLevel, worse: bool) -> PressureLevel {
        let need = if worse {
            self.config.up_ticks
        } else {
            self.config.down_ticks
        };
        if self.pending == Some(cand) {
            self.run = self.run.saturating_add(1);
        } else {
            self.pending = Some(cand);
            self.run = 1;
        }
        if self.run >= need {
            self.level_state = cand;
            self.pending = None;
            self.run = 0;
        }
        self.level_state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::volume::PressureLevel::*;

    fn cfg() -> PressureConfig {
        PressureConfig::default() // up=4, down=8, §28 thresholds
    }

    /// avail_pct that lands in each level (total = 1000 units → pct = headroom/10).
    /// Green ≥20, Yellow ≥15, Orange ≥10, Red ≥5, Critical <5. Total is 1 TiB
    /// (≥ 2×min_free_bytes) so the absolute floor runs at full strength and
    /// pct bands decide for every band ≥2%; below that the floor dominates.
    fn pct_candidate(tracker_cfg: &PressureConfig, avail_pct: f64) -> Option<PressureLevel> {
        // total chosen so headroom stays above min_free_bytes when pct ≥ ~2%:
        // min_free = 20GB → total = 20GB/0.02 = 1TB; headroom = pct% of that.
        let total = 1u64 << 40; // 1 TiB
        let headroom = (total as f64 * avail_pct / 100.0) as u64;
        pressure_candidate(avail_pct, headroom, total, tracker_cfg)
    }

    #[test]
    fn candidate_levels_match_spec_thresholds() {
        let c = cfg();
        assert_eq!(pct_candidate(&c, 25.0), Some(Green));
        assert_eq!(pct_candidate(&c, 12.0), Some(Yellow));
        assert_eq!(pct_candidate(&c, 8.0), Some(Orange));
        assert_eq!(pct_candidate(&c, 4.0), Some(Red));
        assert_eq!(pct_candidate(&c, 2.0), Some(Critical));
    }

    /// Audit fix 2026-12-20: the absolute min_free_bytes floor is
    /// capacity-scaled, so tiny sealed APFS volumes (xarts/iSCPreboot/
    /// Hardware ~500MB, 96% free) are no longer pinned at Critical forever
    /// on a healthy host. A 1.6GB DMG volume at 26% free stays Green.
    #[test]
    fn tiny_volume_floor_does_not_permanently_trigger_emergency() {
        let c = cfg();
        // xarts-like: 500MB total, 483MB free (96.6%) → pct decides → Green.
        let xarts_total = 500 * 1024 * 1024;
        let xarts_head = (xarts_total as f64 * 0.966) as u64;
        assert_eq!(
            pressure_candidate(96.6, xarts_head, xarts_total, &c),
            Some(Green)
        );
        // A genuinely tiny pool that IS nearly full must still escalate:
        // 500MB total → scaled red floor = 250MB*0.02? No: scale =
        // total/(2*min_free) = 0.0238 → scaled red ≈ 488MB, scaled
        // critical ≈ 48.8MB. 10MB free < 48.8MB → Critical. Escalation on
        // tiny pools is preserved.
        let tiny_total = 500 * 1024 * 1024;
        assert_eq!(
            pressure_candidate(2.0, 10 * 1024 * 1024, tiny_total, &c),
            Some(Critical)
        );
        // 300MB free (60%) on the 500MB pool → scaled red floor is
        // 20GB × scale where scale = total/(2×min_free) = 500MB/40GB
        // ≈ 0.0122 → scaled red ≈ 250MB. 300MB ≥ 250MB clears the floor;
        // pct 60 ≥ 20 → Green. A tiny pool escalates only when its
        // headroom genuinely drops below the (scaled) floor.
        assert_eq!(
            pressure_candidate(60.0, 300 * 1024 * 1024, tiny_total, &c),
            Some(Green)
        );
        // 200MB free (40%) → below scaled red floor (250MB) → Red.
        assert_eq!(
            pressure_candidate(40.0, 200 * 1024 * 1024, tiny_total, &c),
            Some(Red)
        );
        // 490MB free (98%) → above scaled red floor → pct decides → Green.
        assert_eq!(
            pressure_candidate(98.0, 490 * 1024 * 1024, tiny_total, &c),
            Some(Green)
        );
        // Large-pool behavior unchanged: headroom below full 20GB floor
        // still Red even at a comfortable pct (e.g. 100GB pool, 10GB free).
        let big_total = 100 * 1024 * 1024 * 1024;
        assert_eq!(
            pressure_candidate(10.0, 10 * 1024 * 1024 * 1024, big_total, &c),
            Some(Red)
        );
        // Degenerate zero-total sample → percentage-only signal, no floor.
        assert_eq!(pressure_candidate(96.0, 500, 0, &c), Some(Green));
    }

    #[test]
    fn hysteresis_requires_up_ticks_to_escalate() {
        let mut t = PressureTracker::new(cfg());
        // Adopt Green immediately (first valid candidate).
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green);
        // 3 ticks at Yellow (< up_ticks=4) → stays Green.
        for _ in 0..3 {
            assert_eq!(t.observe(pct_candidate(&cfg(), 12.0)), Green);
        }
        // 4th consecutive Yellow → promote.
        assert_eq!(t.observe(pct_candidate(&cfg(), 12.0)), Yellow);
    }

    #[test]
    fn hysteresis_requires_down_ticks_to_relax() {
        let mut t = PressureTracker::new(cfg());
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green);
        // escalate to Yellow
        for _ in 0..4 {
            t.observe(pct_candidate(&cfg(), 12.0));
        }
        assert_eq!(t.level(), Yellow);
        // 7 ticks at Green (< down_ticks=8) → stays Yellow.
        for _ in 0..7 {
            assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Yellow);
        }
        // 8th → demote.
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green);
    }

    #[test]
    fn single_tick_blip_does_not_move_level() {
        let mut t = PressureTracker::new(cfg());
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green);
        assert_eq!(t.observe(pct_candidate(&cfg(), 2.0)), Green); // Critical blip
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green); // back to Green resets
                                                                   // still Green — the blip neither promoted nor left residue
        for _ in 0..3 {
            assert_eq!(t.observe(pct_candidate(&cfg(), 12.0)), Green);
        }
        assert_eq!(t.observe(pct_candidate(&cfg(), 12.0)), Yellow);
    }

    #[test]
    fn unknown_candidate_keeps_last_level() {
        let mut t = PressureTracker::new(cfg());
        assert_eq!(t.observe(pct_candidate(&cfg(), 12.0)), Yellow);
        // statfs failures — must NOT be treated as pressure signals.
        for _ in 0..20 {
            assert_eq!(t.observe(None), Yellow);
            assert_eq!(t.observe(Some(Unknown)), Yellow);
        }
        // hysteresis state frozen: still need full down_ticks to relax.
        for _ in 0..7 {
            assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Yellow);
        }
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green);
    }

    #[test]
    fn oscillating_worse_candidates_stall_promotion() {
        // Documented conservative deviation: pending candidate must repeat.
        let mut t = PressureTracker::new(cfg());
        assert_eq!(t.observe(pct_candidate(&cfg(), 30.0)), Green);
        // Alternate Yellow/Orange forever — never 4-in-a-row same candidate.
        for i in 0..16 {
            let pct = if i % 2 == 0 { 12.0 } else { 8.0 }; // Yellow / Orange
            assert_eq!(t.observe(pct_candidate(&cfg(), pct)), Green);
        }
    }

    #[test]
    fn config_validation_requires_up_lt_down() {
        assert!(cfg().validated());
        let bad = PressureConfig {
            up_ticks: 8,
            down_ticks: 4,
            ..cfg()
        };
        assert!(!bad.validated());
    }
}
