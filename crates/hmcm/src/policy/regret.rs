//! Regret calibration — spec §23.9/S48, bead vwa. v2.1 UNIFIED formula.
//!
//! There is EXACTLY ONE regret mechanism in the codebase (v2.2 P1.5) —
//! the top-level `regret:` config block feeds THIS module; the removed
//! `classify:`-section keys must never come back.
//!
//! ```text
//! cell = (tier × skip_reason-class × artifact_class)
//! on_delete_complete(op): watch {(dev,ino,parent_canon)} for
//!   regret.watch_window_secs; sweep every 60s:
//!     recreated AND in-use  → recreated_in_use → Beta FAIL
//!     not recreated         → clean               → Beta SUCCESS
//!     recreated but idle    → unknown             → NO credit, NO penalty
//! posterior = Beta(1+regrets, 1+cleans) over trailing regret.window_days
//! suspend cell iff P(true_rate > alpha | data) > suspend_confidence
//!             AND n ≥ min_samples          ← gate checked FIRST
//! alpha = alpha_definite (0.02) for Definite-marker cells,
//!         alpha_other   (0.005) otherwise
//! re-enable: MANUAL ONLY — auto-unsuspend removed in v2.1, never reintroduce
//! ```
//!
//! CRITICAL FRAMING (mirrored in code): regret statistics are a
//! CALIBRATION SIGNAL ONLY — they can SUSPEND a cell (more restrictive),
//! they can NEVER justify bypassing an SI invariant or relaxing a gate.
//! One-way ratchet, structurally symmetric to the review-advisory ratchet
//! (E4.10, SI-8).
//!
//! Math: regularized incomplete beta I_x(a,b) via Lentz continued
//! fraction (Numerical Recipes `betai`), ~200 iterations, eps 3e-14.
//! Deterministic — no rand, no external crates. Documented choice per
//! S48 ("incomplete-beta (or normal approx for large n — document choice)"):
//! we use the exact incomplete-beta for ALL n; it is cheap (≤~200 frac
//! iterations) and avoids approx error at the decision boundary.

use std::collections::HashMap;

use hmcm_core::Timestamp;

use super::schema::RegretConfig;

// ---------------------------------------------------------------------------
// Regularized incomplete beta I_x(a,b) — continued fraction (NR betacf).
// ---------------------------------------------------------------------------

const BETAI_EPS: f64 = 3.0e-14;
const BETAI_MAX_ITER: usize = 500;
const BETAI_FPMIN: f64 = 1.0e-300;

fn ln_gamma(x: f64) -> f64 {
    // Lanczos approximation (g=7, n=9) — accurate to ~1e-15 for x>0.
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.5203681218851,
        -1259.1392167224028,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507343278686905,
        -0.13857109526572012,
        9.984_369_578_019_572e-6,
        1.5056327351493116e-7,
    ];
    if x < 0.5 {
        // reflection: Gamma(x)Gamma(1-x) = pi / sin(pi x)
        return std::f64::consts::PI.ln()
            - (std::f64::consts::PI * x).sin().ln()
            - ln_gamma(1.0 - x);
    }
    let z = x - 1.0;
    let mut acc = C[0];
    for i in 1..9 {
        acc += C[i] / (z + i as f64);
    }
    let t = z + 7.5;
    0.918_938_533_204_672_7 + (z + 0.5) * t.ln() - t + acc.ln()
}

/// Continued fraction for incomplete beta (NR `betacf`).
fn beta_cf(a: f64, b: f64, x: f64) -> f64 {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < BETAI_FPMIN {
        d = BETAI_FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=BETAI_MAX_ITER {
        let m2 = 2 * m;
        let mut aa = m as f64 * (b - m as f64) * x / ((qam + m2 as f64) * (a + m2 as f64));
        d = 1.0 + aa * d;
        if d.abs() < BETAI_FPMIN {
            d = BETAI_FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < BETAI_FPMIN {
            c = BETAI_FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m as f64) * (qab + m as f64) * x / ((a + m2 as f64) * (qap + m2 as f64));
        d = 1.0 + aa * d;
        if d.abs() < BETAI_FPMIN {
            d = BETAI_FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < BETAI_FPMIN {
            c = BETAI_FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < BETAI_EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta I_x(a,b) = B(x;a,b)/B(a,b), a,b > 0, x∈[0,1].
pub fn betainc(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let bt = (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * beta_cf(a, b, x) / a
    } else {
        1.0 - bt * beta_cf(b, a, 1.0 - x) / b
    }
}

// ---------------------------------------------------------------------------
// Cells, outcomes, suspensions
// ---------------------------------------------------------------------------

/// Regret-statistics cell: (tier × skip_reason-class × artifact_class).
/// Stringly-typed to avoid coupling to scan-side enums; `as_str` is the
/// canonical "tier|skip_class|artifact_class" form used in the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CellKey {
    pub tier: String,
    pub skip_class: String,
    pub artifact_class: String,
}

impl CellKey {
    pub fn new(
        tier: impl Into<String>,
        skip_class: impl Into<String>,
        artifact_class: impl Into<String>,
    ) -> Self {
        CellKey {
            tier: tier.into(),
            skip_class: skip_class.into(),
            artifact_class: artifact_class.into(),
        }
    }
    pub fn as_str(&self) -> String {
        format!("{}|{}|{}", self.tier, self.skip_class, self.artifact_class)
    }
}

/// Post-op watch outcome (§23.9). `Unknown` (recreated but idle) earns
/// NO credit and NO penalty — it is recorded for audit but excluded from
/// the Beta counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchOutcome {
    /// Path recreated AND a process is using it → regret.
    RecreatedInUse,
    /// Path not recreated → clean.
    Clean,
    /// Recreated but idle → unknown; excluded from stats.
    Unknown,
}

impl WatchOutcome {
    /// §22.3 `regret_event.kind` vocabulary.
    pub fn as_str(&self) -> &'static str {
        match self {
            WatchOutcome::RecreatedInUse => "recreated_in_use",
            WatchOutcome::Clean => "clean",
            WatchOutcome::Unknown => "unknown",
        }
    }

    /// True ONLY for the regret signal. `clean`/`unknown` outcomes are
    /// audit records, never regrets (phase2 `regret_zero` semantics).
    pub fn is_regret(&self) -> bool {
        matches!(self, WatchOutcome::RecreatedInUse)
    }
}

/// One timestamped outcome inside a cell (for the trailing window).
#[derive(Clone, Debug)]
struct CellEvent {
    at: Timestamp,
    outcome: WatchOutcome,
    op_id: String,
}

/// Posterior parameters at suspension time (persisted in the
/// `suspensions` ledger table per S48).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PosteriorParams {
    /// Beta(α,β) = Beta(1+regrets, 1+cleans)
    pub alpha: f64,
    pub beta: f64,
    /// P(true_rate > alpha_threshold | data)
    pub prob_rate_exceeds_alpha: f64,
}

/// Persisted suspension record — S48 shape:
/// {cell_key, suspended_at, observed_n, observed_regrets,
///  posterior_params, alpha, evidence_op_ids[]}.
#[derive(Clone, Debug, PartialEq)]
pub struct Suspension {
    pub cell_key: CellKey,
    pub suspended_at: Timestamp,
    /// n = cleans + regrets over the window at suspension time.
    pub observed_n: u64,
    pub observed_regrets: u64,
    pub posterior: PosteriorParams,
    /// The alpha threshold this cell was judged against.
    pub alpha_threshold: f64,
    /// Op ids contributing FAIL outcomes (evidence trail).
    pub evidence_op_ids: Vec<String>,
}

/// Why `evaluate` declined to suspend (diagnostics/tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoSuspend {
    /// n < min_samples — checked FIRST, before any posterior math (§48:
    /// "zero-regret with a tiny sample size NEVER proves safety").
    InsufficientSamples,
    /// P(rate > alpha | data) ≤ suspend_confidence.
    BelowConfidence,
    /// Cell already suspended (idempotent — no duplicate record).
    AlreadySuspended,
}

/// The regret tracker. Pure state + math; persistence to the
/// `suspensions` ledger table is the store layer's job — this type emits
/// [`Suspension`] records the caller writes.
#[derive(Clone, Debug)]
pub struct RegretTracker {
    cfg: RegretConfig,
    /// cell → timestamped outcomes (window applied at evaluate time).
    events: HashMap<CellKey, Vec<CellEvent>>,
    /// MANUAL-ONLY suspension set. There is deliberately NO automatic
    /// clearing path — `reenable` is the only exit and it is manual.
    suspensions: HashMap<CellKey, Suspension>,
}

impl RegretTracker {
    pub fn new(cfg: RegretConfig) -> Self {
        RegretTracker {
            cfg,
            events: HashMap::new(),
            suspensions: HashMap::new(),
        }
    }

    pub fn config(&self) -> &RegretConfig {
        &self.cfg
    }

    /// `on_delete_complete` watch resolution + `regret_sweep` fold-in.
    /// `at` = sweep timestamp; `op_id` links the outcome to its clean_op.
    /// `WatchOutcome::Unknown` is stored (audit) but never counted.
    pub fn record_outcome(
        &mut self,
        cell: &CellKey,
        outcome: WatchOutcome,
        op_id: impl Into<String>,
        at: Timestamp,
    ) {
        self.events
            .entry(cell.clone())
            .or_default()
            .push(CellEvent {
                at,
                outcome,
                op_id: op_id.into(),
            });
    }

    /// Trailing-window (cleans, regrets) for `cell` at `now` — the
    /// counts folded into a persisted `regret_event.posterior` (§22.3).
    /// `Unknown` outcomes are excluded by `window_counts` itself.
    pub fn cell_counts(&self, cell: &CellKey, now: Timestamp) -> (u64, u64) {
        let (cleans, regrets, _) = self.window_counts(cell, now);
        (cleans, regrets)
    }

    /// Trailing-window counts for a cell at `now`.
    /// Returns (cleans, regrets, unknowns_ignored, regret_op_ids).
    fn window_counts(&self, cell: &CellKey, now: Timestamp) -> (u64, u64, Vec<String>) {
        let window_ms = (self.cfg.window_days as i64) * 86_400_000;
        let cutoff = now.0 - window_ms;
        let mut cleans = 0u64;
        let mut regrets = 0u64;
        let mut regret_ops = Vec::new();
        if let Some(evs) = self.events.get(cell) {
            for e in evs {
                if e.at.0 < cutoff {
                    continue; // outside trailing window_days
                }
                match e.outcome {
                    WatchOutcome::Clean => cleans += 1,
                    WatchOutcome::RecreatedInUse => {
                        regrets += 1;
                        regret_ops.push(e.op_id.clone());
                    }
                    WatchOutcome::Unknown => {} // NO credit, NO penalty
                }
            }
        }
        (cleans, regrets, regret_ops)
    }

    /// P(true regret rate > `alpha_threshold` | data) for a cell.
    /// posterior = Beta(1+regrets, 1+cleans); P(rate>α) = 1 − I_α(a,b)
    ///            = I_{1−α}(b,a)   [beta symmetry — exact, no approx].
    pub fn prob_rate_exceeds_alpha(&self, cleans: u64, regrets: u64, alpha_threshold: f64) -> f64 {
        // Beta(α_post, β_post) with α_post = 1+regrets ("successes"=regrets
        // for the rate-of-regret distribution), β_post = 1+cleans.
        let a = 1.0 + regrets as f64;
        let b = 1.0 + cleans as f64;
        // P(rate > t) = I_{1-t}(b, a)
        betainc(b, a, 1.0 - alpha_threshold)
    }

    /// Alpha for a cell: Definite-marker cells get the higher tolerance.
    pub fn alpha_for(&self, definite_marker: bool) -> f64 {
        if definite_marker {
            self.cfg.alpha_definite
        } else {
            self.cfg.alpha_other
        }
    }

    /// Evaluate a cell for suspension. ORDER MATTERS (§48): the
    /// n ≥ min_samples gate is checked BEFORE the posterior probability —
    /// a bug that checks probability first could suspend on n=1.
    ///
    /// `definite_marker` selects alpha_definite vs alpha_other.
    /// Returns `Ok(Suspension)` when the cell crosses the suspend rule and
    /// records it; `Err(NoSuspend)` otherwise (idempotent if suspended).
    pub fn evaluate(
        &mut self,
        cell: &CellKey,
        definite_marker: bool,
        now: Timestamp,
    ) -> Result<Suspension, NoSuspend> {
        if self.suspensions.contains_key(cell) {
            return Err(NoSuspend::AlreadySuspended);
        }
        let (cleans, regrets, regret_ops) = self.window_counts(cell, now);
        let n = cleans + regrets;
        // GATE 1 — sample size FIRST. n < min_samples NEVER suspends,
        // regardless of how bad the observed rate looks.
        if n < self.cfg.min_samples {
            return Err(NoSuspend::InsufficientSamples);
        }
        // GATE 2 — posterior probability.
        let alpha = self.alpha_for(definite_marker);
        let prob = self.prob_rate_exceeds_alpha(cleans, regrets, alpha);
        if prob <= self.cfg.suspend_confidence {
            return Err(NoSuspend::BelowConfidence);
        }
        let suspension = Suspension {
            cell_key: cell.clone(),
            suspended_at: now,
            observed_n: n,
            observed_regrets: regrets,
            posterior: PosteriorParams {
                alpha: 1.0 + regrets as f64,
                beta: 1.0 + cleans as f64,
                prob_rate_exceeds_alpha: prob,
            },
            alpha_threshold: alpha,
            evidence_op_ids: regret_ops,
        };
        self.suspensions.insert(cell.clone(), suspension.clone());
        Ok(suspension)
    }

    /// Is this exact cell suspended?
    pub fn is_suspended(&self, cell: &CellKey) -> bool {
        self.suspensions.contains_key(cell)
    }

    /// Artifact classes with ANY suspended cell — feeds
    /// `DecisionCtx::suspended_categories` (H9). Match is on
    /// `ArtifactCategory::as_str()`.
    pub fn suspended_categories(&self) -> std::collections::HashSet<String> {
        self.suspensions
            .values()
            .map(|s| s.cell_key.artifact_class.clone())
            .collect()
    }

    /// All suspensions (for ledger persistence / `hmcm regret_report`).
    pub fn suspensions(&self) -> impl Iterator<Item = &Suspension> {
        self.suspensions.values()
    }

    /// MANUAL re-enable — the ONLY exit from suspension (v2.1: auto-
    /// unsuspend removed). Returns the cleared record for the audit
    /// journal; `None` if the cell was not suspended.
    ///
    /// There is deliberately no `auto_reenable`/`clear_expired`/timer path
    /// anywhere in this module — property-tested in the 8mp suite.
    pub fn reenable(&mut self, cell: &CellKey) -> Option<Suspension> {
        self.suspensions.remove(cell)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> RegretConfig {
        RegretConfig::default() // min_samples=10, confidence=0.95,
                                // alpha_definite=0.02, alpha_other=0.005
    }

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_millis(secs * 1000)
    }

    #[test]
    fn betainc_known_values() {
        // I_0.5(1,1) = 0.5 (uniform)
        assert!((betainc(1.0, 1.0, 0.5) - 0.5).abs() < 1e-12);
        // I_1(a,b) = 1, I_0 = 0
        assert_eq!(betainc(2.0, 3.0, 1.0), 1.0);
        assert_eq!(betainc(2.0, 3.0, 0.0), 0.0);
        // Symmetry: I_x(a,b) = 1 - I_{1-x}(b,a)
        let x = betainc(2.0, 5.0, 0.3);
        let y = 1.0 - betainc(5.0, 2.0, 0.7);
        assert!((x - y).abs() < 1e-12);
        // Reference: I_0.5(2,2) = 0.5 (symmetric Beta(2,2))
        assert!((betainc(2.0, 2.0, 0.5) - 0.5).abs() < 1e-12);
        // I_0.25(1,1) = 0.25
        assert!((betainc(1.0, 1.0, 0.25) - 0.25).abs() < 1e-12);
    }

    #[test]
    fn posterior_prob_sanity() {
        let t = RegretTracker::new(cfg());
        // Beta(1,1) prior, no data: P(rate > 0.5) should be ~0.5 for
        // alpha=0.5 — but our alphas are tiny; use direct fn check:
        // cleans=0,regrets=0 → Beta(1,1): P(rate>0.005)=0.995 > 0.95 BUT
        // n=0 < min_samples so evaluate() must refuse (gate order).
        let cell = CellKey::new("safe", "skip", "npm_cache");
        assert_eq!(
            t.prob_rate_exceeds_alpha(0, 0, 0.005),
            0.995,
            "Beta(1,1) P(rate>0.005) = 0.995"
        );
        let mut t2 = RegretTracker::new(cfg());
        assert_eq!(
            t2.evaluate(&cell, false, ts(1000)),
            Err(NoSuspend::InsufficientSamples)
        );
    }

    #[test]
    fn n_gate_checked_before_probability() {
        // n=9 all-regrets: posterior is terrible but n<10 must NOT suspend.
        let mut t = RegretTracker::new(cfg());
        let cell = CellKey::new("safe", "skip", "cat");
        for i in 0..9 {
            t.record_outcome(&cell, WatchOutcome::RecreatedInUse, format!("op{i}"), ts(i));
        }
        assert_eq!(
            t.evaluate(&cell, false, ts(100)),
            Err(NoSuspend::InsufficientSamples)
        );
        assert!(!t.is_suspended(&cell));
        // 10th regret → n=10, rate≈10/11≈0.91 >> alpha → suspend.
        t.record_outcome(&cell, WatchOutcome::RecreatedInUse, "op9", ts(10));
        let s = t.evaluate(&cell, false, ts(100)).expect("should suspend");
        assert_eq!(s.observed_n, 10);
        assert_eq!(s.observed_regrets, 10);
        assert!(s.posterior.prob_rate_exceeds_alpha > 0.95);
    }

    #[test]
    fn unknown_outcome_no_credit_no_penalty() {
        let mut t = RegretTracker::new(cfg());
        let cell = CellKey::new("safe", "skip", "cat");
        for i in 0..20 {
            t.record_outcome(&cell, WatchOutcome::Unknown, format!("u{i}"), ts(i));
        }
        // 20 unknowns → n=0 → never suspends.
        assert_eq!(
            t.evaluate(&cell, false, ts(100)),
            Err(NoSuspend::InsufficientSamples)
        );
    }

    #[test]
    fn zero_regret_never_suspends() {
        let mut t = RegretTracker::new(cfg());
        let cell = CellKey::new("safe", "skip", "cat");
        for i in 0..50 {
            t.record_outcome(&cell, WatchOutcome::Clean, format!("c{i}"), ts(i));
        }
        assert_eq!(
            t.evaluate(&cell, false, ts(100)),
            Err(NoSuspend::BelowConfidence)
        );
    }

    #[test]
    fn window_excludes_old_events() {
        let mut t = RegretTracker::new(cfg()); // window_days=30
        let cell = CellKey::new("safe", "skip", "cat");
        // 20 regrets 40 days ago — outside 30d window.
        let old = ts(0);
        for i in 0..20 {
            t.record_outcome(&cell, WatchOutcome::RecreatedInUse, format!("old{i}"), old);
        }
        let now = ts(40 * 86_400);
        assert_eq!(
            t.evaluate(&cell, false, now),
            Err(NoSuspend::InsufficientSamples)
        );
    }

    #[test]
    fn reenable_is_manual_only() {
        let mut t = RegretTracker::new(cfg());
        let cell = CellKey::new("safe", "skip", "cat");
        for i in 0..10 {
            t.record_outcome(&cell, WatchOutcome::RecreatedInUse, format!("op{i}"), ts(i));
        }
        t.evaluate(&cell, false, ts(100)).unwrap();
        assert!(t.is_suspended(&cell));
        assert!(t.suspended_categories().contains("cat"));
        // Re-evaluate → idempotent, no duplicate.
        assert_eq!(
            t.evaluate(&cell, false, ts(200)),
            Err(NoSuspend::AlreadySuspended)
        );
        // The ONLY clearing path is explicit manual reenable.
        let cleared = t.reenable(&cell).expect("suspension record");
        assert_eq!(cleared.cell_key, cell);
        assert!(!t.is_suspended(&cell));
        assert!(t.suspended_categories().is_empty());
        // reenable on non-suspended → None.
        assert!(t.reenable(&cell).is_none());
        // No API exists that clears suspensions implicitly — grep-level
        // guarantee: `suspensions` map is private, `reenable` is the sole
        // `remove` call site (asserted by code review + this test's shape).
    }

    #[test]
    fn alpha_selection() {
        let t = RegretTracker::new(cfg());
        assert_eq!(t.alpha_for(true), 0.02);
        assert_eq!(t.alpha_for(false), 0.005);
    }
}
