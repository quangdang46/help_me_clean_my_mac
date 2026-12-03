//! Circuit breaker (bead tx8, spec S9.4/E5.5, config §28).
//!
//! `circuit_breaker_failures` (default 3) CONSECUTIVE same-kind failures →
//! suspend that op kind for `circuit_breaker_suspend_secs` (default 3600).
//! After the suspend window the breaker goes HALF-OPEN: exactly one probe
//! op is allowed; success closes, failure re-opens for a full window.
//!
//! State is per op-kind and lives in the exec-worker (single-threaded).
//! Trips are surfaced via [`CircuitBreaker::open_kinds`] so the daemon can
//! persist them to the ledger and evaluate fallback_safe transitions
//! (E11 mode machine — "possible transition to fallback_safe if severe
//! enough"; severity policy lives in the daemon, not here — GAP noted).

use hmcm_core::clock::Clock;
use hmcm_core::skipreason::SkipReason;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    /// Ops flow normally.
    Closed,
    /// Suspended until `open_until_mono_ms`; no ops admitted.
    Open,
    /// Suspend window elapsed; one probe op in flight.
    HalfOpen,
}

#[derive(Clone, Debug)]
struct KindState {
    /// Consecutive failures since last success.
    consecutive_failures: u32,
    /// mono-ms when the current open window ends (None = closed).
    open_until_mono_ms: Option<u64>,
    /// A half-open probe is currently in flight.
    probe_in_flight: bool,
}

impl Default for KindState {
    fn default() -> Self {
        KindState {
            consecutive_failures: 0,
            open_until_mono_ms: None,
            probe_in_flight: false,
        }
    }
}

pub struct CircuitBreaker {
    clock: Arc<dyn Clock>,
    /// Failures before tripping (exec.circuit_breaker_failures, default 3).
    threshold: u32,
    /// Suspend duration ms (exec.circuit_breaker_suspend_secs, default 3600).
    suspend_ms: u64,
    kinds: HashMap<String, KindState>,
}

impl CircuitBreaker {
    pub fn new(clock: Arc<dyn Clock>, threshold: u32, suspend_secs: u64) -> Self {
        CircuitBreaker {
            clock,
            threshold: threshold.max(1),
            suspend_ms: suspend_secs.saturating_mul(1000),
            kinds: HashMap::new(),
        }
    }

    pub fn defaults(clock: Arc<dyn Clock>) -> Self {
        // §28: circuit_breaker_failures: 3, circuit_breaker_suspend_secs: 3600
        Self::new(clock, 3, 3600)
    }

    fn state_of(&self, kind: &str) -> BreakerState {
        let Some(s) = self.kinds.get(kind) else {
            return BreakerState::Closed;
        };
        match s.open_until_mono_ms {
            None => BreakerState::Closed,
            Some(until) => {
                if self.clock.mono_ms() < until {
                    BreakerState::Open
                } else {
                    BreakerState::HalfOpen
                }
            }
        }
    }

    /// PRE-dispatch gate. `&mut self` because admitting a half-open probe
    /// marks it in-flight (only one probe at a time — single-threaded
    /// worker makes this trivially correct).
    pub fn check(&mut self, kind: &str) -> Result<(), SkipReason> {
        let now = self.clock.mono_ms();
        let s = self.kinds.entry(kind.to_string()).or_default();
        match s.open_until_mono_ms {
            None => Ok(()),
            Some(until) if now < until => Err(SkipReason::CircuitOpen),
            Some(_) => {
                // window elapsed → half-open; admit ONE probe
                if s.probe_in_flight {
                    // a probe is already running; further ops wait
                    Err(SkipReason::CircuitOpen)
                } else {
                    s.probe_in_flight = true;
                    Ok(())
                }
            }
        }
    }

    /// Op of `kind` succeeded (committed or legitimately no-op).
    /// Resets the consecutive-failure counter and closes the breaker.
    pub fn record_success(&mut self, kind: &str) {
        let s = self.kinds.entry(kind.to_string()).or_default();
        s.consecutive_failures = 0;
        s.open_until_mono_ms = None;
        s.probe_in_flight = false;
    }

    /// Op of `kind` failed. Returns `true` when THIS failure tripped (or
    /// re-tripped) the breaker — caller should log/alert + record ledger.
    /// A failed HALF-OPEN probe re-opens for a full suspend window
    /// immediately (it doesn't need a fresh streak — the probe WAS the
    /// test).
    pub fn record_failure(&mut self, kind: &str) -> bool {
        let now = self.clock.mono_ms();
        let s = self.kinds.entry(kind.to_string()).or_default();
        let was_probe = s.probe_in_flight;
        s.probe_in_flight = false;
        if was_probe {
            s.open_until_mono_ms = Some(now + self.suspend_ms);
            s.consecutive_failures = 0;
            return true;
        }
        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
        if s.consecutive_failures >= self.threshold {
            s.open_until_mono_ms = Some(now + self.suspend_ms);
            s.consecutive_failures = 0; // window resets; reopen needs fresh streak
            return true;
        }
        false
    }

    /// A skipped op (path_gone, lease, rate-limit…) is NEITHER success nor
    /// failure — it does not touch the streak. (S24.5: skips are correct
    /// behavior, not errors.)
    pub fn record_skip(&mut self, _kind: &str) {}

    pub fn state(&self, kind: &str) -> BreakerState {
        self.state_of(kind)
    }

    /// Kinds currently suspended (open or half-open awaiting probe result).
    pub fn open_kinds(&self) -> Vec<String> {
        let now = self.clock.mono_ms();
        self.kinds
            .iter()
            .filter(|(_, s)| {
                s.open_until_mono_ms
                    .map(|u| now < u || s.probe_in_flight)
                    .unwrap_or(false)
            })
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Diagnostics snapshot for ledger/self_monitor.
    pub fn snapshot(&self) -> Vec<(String, BreakerState, u32)> {
        self.kinds
            .iter()
            .map(|(k, s)| (k.clone(), self.state_of(k), s.consecutive_failures))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_testkit::{manual_clock, ManualClock};
    use std::sync::Arc;

    fn clock() -> Arc<ManualClock> {
        manual_clock()
    }

    #[test]
    fn trips_after_threshold_consecutive_failures() {
        let c = clock();
        let mut b = CircuitBreaker::new(c.clone(), 3, 3600);
        assert!(b.check("delete_tree").is_ok());
        assert!(!b.record_failure("delete_tree"));
        assert!(!b.record_failure("delete_tree"));
        assert!(b.record_failure("delete_tree")); // 3rd → trip
        assert_eq!(b.check("delete_tree"), Err(SkipReason::CircuitOpen));
        // other kinds unaffected
        assert!(b.check("truncate_log").is_ok());
    }

    #[test]
    fn success_resets_streak() {
        let c = clock();
        let mut b = CircuitBreaker::new(c.clone(), 3, 3600);
        b.record_failure("k");
        b.record_failure("k");
        b.record_success("k");
        assert!(!b.record_failure("k"));
        assert!(!b.record_failure("k"));
        assert!(b.record_failure("k")); // streak restarted at 1..3
    }

    #[test]
    fn half_open_probe_then_close_or_reopen() {
        let c = clock();
        let mut b = CircuitBreaker::new(c.clone(), 2, 60);
        b.record_failure("k");
        b.record_failure("k"); // trip, open 60s
        assert_eq!(b.check("k"), Err(SkipReason::CircuitOpen));

        c.advance(61_000); // window elapsed
        assert!(b.check("k").is_ok()); // probe admitted
        assert_eq!(b.check("k"), Err(SkipReason::CircuitOpen)); // 2nd waits
        b.record_success("k"); // probe succeeded → closed
        assert!(b.check("k").is_ok());
        assert_eq!(b.state("k"), BreakerState::Closed);

        // now fail twice → reopen
        b.record_failure("k");
        assert!(b.record_failure("k"));
        c.advance(61_000);
        assert!(b.check("k").is_ok());
        assert!(b.record_failure("k")); // probe failed → reopen full window
        assert_eq!(b.check("k"), Err(SkipReason::CircuitOpen));
    }

    #[test]
    fn skips_do_not_touch_streak() {
        let c = clock();
        let mut b = CircuitBreaker::new(c.clone(), 2, 60);
        b.record_failure("k");
        b.record_skip("k");
        b.record_skip("k");
        // streak preserved across skips: 1 + 1 = 2 → trips
        assert!(b.record_failure("k"));
        assert_eq!(b.check("k"), Err(SkipReason::CircuitOpen));
    }
}
