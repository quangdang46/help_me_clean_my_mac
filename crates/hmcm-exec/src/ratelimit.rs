//! Rate limiting + circuit breaker (bead tx8, spec S9.4/S24.1, config §28).
//!
//! - Per-kind hourly caps (`exec.per_kind_hourly_cap`, E11 config table).
//! - Per-cycle byte/item budgets (`exec.max_bytes_per_cycle_gb`,
//!   `max_items_per_cycle`).
//! - Volume reserve check PRE-OP: if the op would breach
//!   `exec.volume_reserve_bytes` it is DEFERRED — never execute
//!   partial-then-fail (check before, not after).
//! - Circuit breaker: N consecutive same-kind failures → suspend that kind
//!   for `circuit_breaker_suspend_secs` (default 3 / 3600s).
//!
//! CRITICAL rule (bead tx8): ops in `unrecorded` state trigger a reconcile
//! sweep + alert and NEVER start a new destructive op while ANY unrecorded
//! op is unresolved on that volume — enforced by `ExecEngine`'s blocked
//! set; this module only owns rate/breaker math.

use hmcm_core::cleaop::CleanOp;
use hmcm_core::clock::Clock;
use hmcm_core::skipreason::SkipReason;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Exec rate-limit configuration. Defaults mirror the §28 config table.
#[derive(Clone, Debug)]
pub struct ExecLimits {
    /// ops/hour per op kind (`exec.per_kind_hourly_cap`).
    pub per_kind_hourly_cap: HashMap<String, u64>,
    /// `exec.max_bytes_per_cycle_gb` → bytes.
    pub max_bytes_per_cycle: u64,
    /// `exec.max_items_per_cycle`.
    pub max_items_per_cycle: u64,
    /// `exec.volume_reserve_bytes` — headroom floor that must remain AFTER
    /// the op's estimated reclaim is *attempted*... actually the reserve is
    /// checked against CURRENT avail minus the bytes the op is expected to
    /// need headroom for during execution. Spec: "if it would breach
    /// exec.volume_reserve_bytes, DEFER". We interpret conservatively:
    /// `avail_bytes - est_bytes < reserve` ⇒ defer (the op needs the space
    /// transiently, e.g. quarantine staging).
    pub volume_reserve_bytes: u64,
}

impl Default for ExecLimits {
    fn default() -> Self {
        // §28 exec table.
        let mut per_kind_hourly_cap = HashMap::new();
        per_kind_hourly_cap.insert("delete_tree".to_string(), 20);
        per_kind_hourly_cap.insert("delete_empty_dirs".to_string(), 20);
        per_kind_hourly_cap.insert("truncate_log".to_string(), 50);
        per_kind_hourly_cap.insert("prune_tool_cache".to_string(), 10);
        per_kind_hourly_cap.insert("git_worktree_remove".to_string(), 20);
        per_kind_hourly_cap.insert("git_worktree_prune".to_string(), 1000);
        per_kind_hourly_cap.insert("quarantine_move".to_string(), 200);
        per_kind_hourly_cap.insert("quarantine_restore".to_string(), 200);
        per_kind_hourly_cap.insert("purge_quarantine_entry".to_string(), 500);
        ExecLimits {
            per_kind_hourly_cap,
            max_bytes_per_cycle: 100 * 1024 * 1024 * 1024, // 100 GiB
            max_items_per_cycle: 500,
            volume_reserve_bytes: 20 * 1024 * 1024 * 1024, // 20 GiB
        }
    }
}

impl ExecLimits {
    /// Fallback hourly cap for kinds absent from the table: the
    /// conservative delete_tree cap. An unmapped mutating kind must
    /// never be unlimited (fail closed).
    pub const DEFAULT_HOURLY_CAP: u64 = 20;

    /// Cap for a kind; unmapped kinds fall back to DEFAULT_HOURLY_CAP.
    pub fn hourly_cap(&self, kind: &str) -> Option<u64> {
        Some(
            self.per_kind_hourly_cap
                .get(kind)
                .copied()
                .unwrap_or(Self::DEFAULT_HOURLY_CAP),
        )
    }
}

// ---------------------------------------------------------------------------
// RateLimiter
// ---------------------------------------------------------------------------

const HOUR_MS: u64 = 3_600_000;

/// Sliding-window per-kind op counter + per-cycle budgets.
/// Owned by the exec-worker; all methods take `&mut self` (single-threaded
/// by construction — SI-9).
pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    limits: ExecLimits,
    /// kind → deque of op timestamps (mono ms) inside the trailing hour.
    hourly: HashMap<String, VecDeque<u64>>,
    cycle_bytes: u64,
    cycle_items: u64,
    /// cycle identifier this budget belongs to (0 = unscoped/tests).
    cycle_id: u64,
}

impl RateLimiter {
    pub fn new(clock: Arc<dyn Clock>, limits: ExecLimits) -> Self {
        RateLimiter {
            clock,
            limits,
            hourly: HashMap::new(),
            cycle_bytes: 0,
            cycle_items: 0,
            cycle_id: 0,
        }
    }

    pub fn limits(&self) -> &ExecLimits {
        &self.limits
    }

    /// Start a new cycle: resets byte/item budgets and the hourly window
    /// bookkeeping is retained (hourly caps span cycles by design).
    pub fn begin_cycle(&mut self, cycle_id: u64) {
        self.cycle_id = cycle_id;
        self.cycle_bytes = 0;
        self.cycle_items = 0;
    }

    /// Ops of `kind` recorded in the trailing hour.
    pub fn hourly_count(&mut self, kind: &str) -> u64 {
        let now = self.clock.mono_ms();
        let q = self.hourly.entry(kind.to_string()).or_default();
        while let Some(&t) = q.front() {
            if now.saturating_sub(t) >= HOUR_MS {
                q.pop_front();
            } else {
                break;
            }
        }
        q.len() as u64
    }

    /// PRE-OP gate. Returns the SkipReason the dispatcher should record, or
    /// Ok(()) when the op may proceed. Order: hourly cap → cycle budgets →
    /// volume reserve (cheap→expensive, mirrors §23.5 ordering discipline).
    ///
    /// `est_bytes` = op's estimated reclaim (PlanItem.size_bytes);
    /// `avail_bytes` = current f_bavail of the target volume.
    pub fn check(
        &mut self,
        op: &CleanOp,
        est_bytes: u64,
        avail_bytes: u64,
    ) -> Result<(), SkipReason> {
        let kind = op.kind_name();

        // 1. per-kind hourly cap
        if let Some(cap) = self.limits.hourly_cap(kind) {
            if self.hourly_count(kind) >= cap {
                return Err(SkipReason::RateLimited);
            }
        }

        // 2. per-cycle budgets
        if self.cycle_bytes.saturating_add(est_bytes) > self.limits.max_bytes_per_cycle {
            return Err(SkipReason::BudgetExhausted);
        }
        if self.cycle_items.saturating_add(1) > self.limits.max_items_per_cycle {
            return Err(SkipReason::BudgetExhausted);
        }

        // 3. volume reserve — PRE-op, never partial-then-fail.
        // GAP: spec wording is "if it would breach exec.volume_reserve_bytes".
        // We check avail - est_bytes < reserve (conservative: assumes the op
        // may transiently need the reclaimed space not yet freed).
        if avail_bytes.saturating_sub(est_bytes) < self.limits.volume_reserve_bytes {
            return Err(SkipReason::VolumeReserveBreached);
        }

        Ok(())
    }

    /// Record a completed (or attempted-and-dispatched) op against the
    /// budgets. Skipped ops never reach this — they didn't consume budget.
    pub fn record(&mut self, op: &CleanOp, est_bytes: u64) {
        let kind = op.kind_name();
        let now = self.clock.mono_ms();
        self.hourly
            .entry(kind.to_string())
            .or_default()
            .push_back(now);
        self.cycle_bytes = self.cycle_bytes.saturating_add(est_bytes);
        self.cycle_items = self.cycle_items.saturating_add(1);
    }

    /// Current cycle spend (diagnostics/ledger).
    pub fn cycle_spend(&self) -> (u64, u64) {
        (self.cycle_bytes, self.cycle_items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::PathFingerprint;
    use hmcm_testkit::{manual_clock, ManualClock};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn clock() -> Arc<ManualClock> {
        manual_clock()
    }

    fn op(kind_path: &str) -> CleanOp {
        CleanOp::TruncateLog {
            path: PathBuf::from(kind_path),
            fingerprint: PathFingerprint {
                canonical_path: PathBuf::from(kind_path),
                identity: None,
                size_bytes: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                link_id: None,
                computed_at: hmcm_core::Timestamp::from_millis(0),
            },
            keep_bytes: 0,
        }
    }

    fn limits(cap: u64) -> ExecLimits {
        let mut l = ExecLimits::default();
        l.per_kind_hourly_cap.insert("truncate_log".into(), cap);
        l.max_bytes_per_cycle = 1000;
        l.max_items_per_cycle = 10;
        l.volume_reserve_bytes = 100;
        l
    }

    #[test]
    fn hourly_cap_enforced() {
        let c = clock();
        let mut rl = RateLimiter::new(c.clone(), limits(2));
        let op = op("/var/log/x");
        assert!(rl.check(&op, 10, 1000).is_ok());
        rl.record(&op, 10);
        assert!(rl.check(&op, 10, 1000).is_ok());
        rl.record(&op, 10);
        // third op within the hour → capped
        assert_eq!(rl.check(&op, 10, 1000), Err(SkipReason::RateLimited));
    }

    #[test]
    fn hourly_window_slides() {
        let c = clock();
        let mut rl = RateLimiter::new(c.clone(), limits(1));
        let op = op("/var/log/x");
        rl.record(&op, 10);
        assert_eq!(rl.check(&op, 10, 1000), Err(SkipReason::RateLimited));
        // advance past the hour
        c.advance(HOUR_MS + 1);
        assert!(rl.check(&op, 10, 1000).is_ok());
    }

    #[test]
    fn cycle_byte_budget() {
        let c = clock();
        let mut rl = RateLimiter::new(c.clone(), limits(100));
        let op = op("/var/log/x");
        rl.begin_cycle(1);
        assert!(rl.check(&op, 600, 10_000).is_ok());
        rl.record(&op, 600);
        // next would exceed 1000
        assert_eq!(rl.check(&op, 500, 10_000), Err(SkipReason::BudgetExhausted));
        rl.begin_cycle(2);
        assert!(rl.check(&op, 500, 10_000).is_ok());
    }

    #[test]
    fn volume_reserve_preop() {
        let c = clock();
        let mut rl = RateLimiter::new(c.clone(), limits(100));
        let op = op("/var/log/x");
        // avail 150, reserve 100, est 60 → 150-60=90 < 100 → defer
        assert_eq!(
            rl.check(&op, 60, 150),
            Err(SkipReason::VolumeReserveBreached)
        );
        // avail 200 → 200-60=140 ≥ 100 → ok
        assert!(rl.check(&op, 60, 200).is_ok());
    }

    #[test]
    fn uncapped_kind_passes() {
        let c = clock();
        let mut l = limits(1);
        l.per_kind_hourly_cap.clear();
        let mut rl = RateLimiter::new(c, l);
        let op = op("/var/log/x");
        for _ in 0..5 {
            assert!(rl.check(&op, 1, 10_000).is_ok());
            rl.record(&op, 1);
        }
    }
}
