//! Self-monitor (bead 6f8, spec §47 / S47 thresholds).
//!
//! Thresholds (exact, spec-mandated):
//!
//! | signal | threshold | action |
//! |---|---|---|
//! | RSS | warn >768MB | log warn |
//! | RSS | throttle-scan >1024MB | reduce scan throughput |
//! | RSS | pause-scan >1536MB | pause scanning |
//! | RSS | critical >2048MB | TRANSITION TO `fallback_safe` mode |
//! | CPU | sustained >50% for 5min | reduce parallelism |
//! | FDs | >80% of fd_budget | halve walker concurrency |
//! | IO | high disk queue depth | skip stowaway walk (setiopolicy already throttles) |
//! | Ledger | >400MB | trigger `db_gc` now |
//! | Ledger | >512MB | degrade telemetry retention to 7 days |
//! | Journal | fsync p99 >50ms sustained | batch NOTE records only (NEVER INTENT/COMMIT) + alert |
//! | Errors | 3 consecutive exec failures | circuit-breaker trip (E5.5) |
//! | Journal | ANY journal fault | HALT exec entirely (no mutate-before-audit) |
//!
//! Every evaluation emits a `self_monitor` ledger record shape
//! `{rss_bytes, cpu_pct, degradation_level, ledger_bytes, queue_depths}`
//! — the daemon loop (e4h-owned) persists it; this module is pure logic
//! + a sampler for RSS/FDs so it's unit-testable.
//!
//! GAP(e4h): wiring `evaluate()` into the daemon scheduler loop,
//! mode-state-machine transition calls, and ledger emission belong to
//! the process-model bead. This module owns ONLY the threshold math.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Threshold constants (spec §47 — do not retune casually)
// ---------------------------------------------------------------------------

pub const RSS_WARN_BYTES: u64 = 768 * 1024 * 1024;
pub const RSS_THROTTLE_SCAN_BYTES: u64 = 1024 * 1024 * 1024;
pub const RSS_PAUSE_SCAN_BYTES: u64 = 1536 * 1024 * 1024;
pub const RSS_CRITICAL_BYTES: u64 = 2048 * 1024 * 1024;

/// CPU sustained-hot threshold: >50% for 5 minutes.
pub const CPU_PCT_THRESHOLD: f64 = 50.0;
pub const CPU_SUSTAIN_MS: u64 = 5 * 60 * 1000;

/// FD usage fraction of budget that halves walker concurrency.
pub const FD_BUDGET_FRACTION: f64 = 0.80;

/// Ledger size thresholds.
pub const LEDGER_GC_BYTES: u64 = 400 * 1024 * 1024;
pub const LEDGER_DEGRADE_RETENTION_BYTES: u64 = 512 * 1024 * 1024;
/// Above the active-cap target the backlog is no longer controlled by
/// normal archival; escalate from retention-only degradation to throttled.
pub const LEDGER_THROTTLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Degraded telemetry retention: 7 days (spec §47).
pub const DEGRADED_RETENTION_DAYS: u32 = 7;

/// Journal fsync p99 sustained threshold.
pub const JOURNAL_FSYNC_P99_MS: f64 = 50.0;

/// Consecutive exec failures that trip the circuit breaker (E5.5).
pub const EXEC_FAIL_BREAKER: u32 = 3;

// ---------------------------------------------------------------------------
// Sample + actions
// ---------------------------------------------------------------------------

/// One monitor sample — gathered by the daemon loop each cycle.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MonitorSample {
    pub rss_bytes: u64,
    /// CPU percent over the sample window (0..=100+).
    pub cpu_pct: f64,
    /// Open FDs held by the daemon process.
    pub fd_used: u64,
    /// Effective fd budget (from launchd SoftResourceLimits / rlimit).
    pub fd_budget: u64,
    /// Total ledger bytes on disk.
    pub ledger_bytes: u64,
    /// p99 journal fsync latency over the window, milliseconds.
    pub journal_fsync_p99_ms: f64,
    /// Disk queue depth proxy (e.g. from iostat); high ⇒ skip stowaway.
    pub disk_queue_depth: f64,
    /// Consecutive exec-worker failures (reset on success).
    pub exec_consec_failures: u32,
    /// Journal fault flag — ANY true ⇒ halt exec.
    pub journal_fault: bool,
    /// Sample timestamp, monotonic ms (Clock::mono_ms).
    pub mono_ms: u64,
}

/// Action the monitor recommends — the daemon loop performs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorAction {
    /// Log a warning (RSS >768MB etc.).
    Warn,
    /// Reduce scan throughput (RSS >1GB).
    ThrottleScan,
    /// Pause scanning entirely (RSS >1.5GB).
    PauseScan,
    /// Transition policy mode → `fallback_safe` (RSS >2GB, journal fault
    /// halt is separate). One of the few automatic fallback_safe triggers.
    FallbackSafe,
    /// CPU sustained >50%/5min → reduce parallelism.
    ReduceParallelism,
    /// FDs >80% budget → halve walker concurrency.
    HalveWalkerConcurrency,
    /// High disk queue depth → skip stowaway walk this cycle.
    SkipStowawayWalk,
    /// Ledger >400MB → run `db_gc` now.
    TriggerDbGc,
    /// Ledger >512MB → degrade telemetry retention to 7 days.
    DegradeTelemetryRetention,
    /// Journal fsync p99 >50ms sustained → batch NOTE records only
    /// (INTENT/COMMIT records always stay per-record).
    BatchNoteRecords,
    /// Emit an alert-level notification.
    Alert,
    /// 3 consecutive exec failures → circuit-breaker trip (E5.5).
    BreakerTrip,
    /// ANY journal fault → halt exec entirely (no mutate-before-audit).
    HaltExec,
}

/// Degradation level reported in `self_monitor` ledger records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradationLevel {
    Normal,
    Warn,
    Throttled,
    Paused,
    Critical,
}

impl DegradationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warn => "warn",
            Self::Throttled => "throttled",
            Self::Paused => "paused",
            Self::Critical => "critical",
        }
    }
}

/// Configurable ledger thresholds (defaults match spec S47).
#[derive(Clone, Debug)]
pub struct LedgerThresholds {
    pub gc_bytes: u64,
    pub degrade_bytes: u64,
    pub throttle_bytes: u64,
    pub rss_warn_bytes: u64,
    pub rss_throttle_bytes: u64,
    pub rss_pause_bytes: u64,
    pub rss_critical_bytes: u64,
}
impl Default for LedgerThresholds {
    fn default() -> Self {
        Self {
            gc_bytes: LEDGER_GC_BYTES,
            degrade_bytes: LEDGER_DEGRADE_RETENTION_BYTES,
            throttle_bytes: LEDGER_THROTTLE_BYTES,
            rss_warn_bytes: RSS_WARN_BYTES,
            rss_throttle_bytes: RSS_THROTTLE_SCAN_BYTES,
            rss_pause_bytes: RSS_PAUSE_SCAN_BYTES,
            rss_critical_bytes: RSS_CRITICAL_BYTES,
        }
    }
}

/// Mutable monitor state across cycles (CPU-sustain tracking).
#[derive(Clone, Debug, Default)]
pub struct MonitorState {
    cpu_hot_since_ms: Option<u64>,
    journal_slow_since_ms: Option<u64>,
    ledger: LedgerThresholds,
}

impl MonitorState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_ledger_thresholds(mut self, t: LedgerThresholds) -> Self {
        self.ledger = t;
        self
    }

    /// Evaluate one sample; returns `(actions, degradation_level)`.
    /// Pure w.r.t. inputs except internal sustain timers in `self`.
    pub fn evaluate(&mut self, s: &MonitorSample) -> (Vec<MonitorAction>, DegradationLevel) {
        let mut actions = Vec::new();
        let mut level = DegradationLevel::Normal;

        // ---- Journal fault: ANY ⇒ halt exec + alert (highest priority).
        if s.journal_fault {
            actions.push(MonitorAction::HaltExec);
            actions.push(MonitorAction::Alert);
            return (actions, DegradationLevel::Critical);
        }

        // ---- RSS ladder (spec §47 exact thresholds).
        if s.rss_bytes > self.ledger.rss_critical_bytes {
            actions.push(MonitorAction::FallbackSafe);
            actions.push(MonitorAction::PauseScan);
            level = DegradationLevel::Critical;
        } else if s.rss_bytes > self.ledger.rss_pause_bytes {
            actions.push(MonitorAction::PauseScan);
            level = level.max(DegradationLevel::Paused);
        } else if s.rss_bytes > self.ledger.rss_throttle_bytes {
            actions.push(MonitorAction::ThrottleScan);
            level = level.max(DegradationLevel::Throttled);
        } else if s.rss_bytes > self.ledger.rss_warn_bytes {
            actions.push(MonitorAction::Warn);
            level = level.max(DegradationLevel::Warn);
        }

        // ---- CPU sustained >50% for 5min → reduce parallelism.
        if s.cpu_pct > CPU_PCT_THRESHOLD {
            let since = *self.cpu_hot_since_ms.get_or_insert(s.mono_ms);
            if s.mono_ms.saturating_sub(since) >= CPU_SUSTAIN_MS {
                actions.push(MonitorAction::ReduceParallelism);
                level = level.max(DegradationLevel::Throttled);
            }
        } else {
            self.cpu_hot_since_ms = None;
        }

        // ---- FDs >80% of budget → halve walker concurrency.
        if s.fd_budget > 0 && (s.fd_used as f64) > (s.fd_budget as f64) * FD_BUDGET_FRACTION {
            actions.push(MonitorAction::HalveWalkerConcurrency);
            level = level.max(DegradationLevel::Throttled);
        }

        // ---- IO: high disk queue depth → skip stowaway walk.
        // GAP: queue-depth source is platform-dependent; caller supplies
        // the metric (iostat delta or setiopolicy feedback). Threshold is
        // caller-tuned — spec gives no numeric bound, only "high".
        if s.disk_queue_depth > DISK_QUEUE_DEPTH_HIGH {
            actions.push(MonitorAction::SkipStowawayWalk);
        }

        // ---- Ledger size (ACTIVE bytes only; archive excluded by caller).
        // Configurable via self_monitor.ledger_max_bytes (default 512MB degrade).
        let lt = &self.ledger;
        if s.ledger_bytes > lt.degrade_bytes {
            actions.push(MonitorAction::DegradeTelemetryRetention);
            if s.ledger_bytes > lt.throttle_bytes {
                level = level.max(DegradationLevel::Throttled);
            }
        } else if s.ledger_bytes > lt.gc_bytes {
            actions.push(MonitorAction::TriggerDbGc);
        }

        // ---- Journal fsync p99 >50ms sustained → batch NOTE records +
        // alert. INTENT/COMMIT batching is FORBIDDEN (spec §47) — that
        // constraint lives in the journal writer (hmcm-store), not here.
        if s.journal_fsync_p99_ms > JOURNAL_FSYNC_P99_MS {
            let since = *self.journal_slow_since_ms.get_or_insert(s.mono_ms);
            if s.mono_ms.saturating_sub(since) >= CPU_SUSTAIN_MS {
                actions.push(MonitorAction::BatchNoteRecords);
                actions.push(MonitorAction::Alert);
                level = level.max(DegradationLevel::Warn);
            }
        } else {
            self.journal_slow_since_ms = None;
        }

        // ---- Exec error breaker: 3 consecutive failures → trip.
        if s.exec_consec_failures >= EXEC_FAIL_BREAKER {
            actions.push(MonitorAction::BreakerTrip);
            actions.push(MonitorAction::Alert);
            level = level.max(DegradationLevel::Critical);
        }

        (actions, level)
    }

    /// Build the `self_monitor` ledger payload for one cycle (§47:
    /// emitted every cycle for observability).
    pub fn ledger_payload(
        &self,
        s: &MonitorSample,
        level: DegradationLevel,
        queue_depths: Value,
    ) -> serde_json::Map<String, serde_json::Value> {
        use serde_json::json;
        let mut m = serde_json::Map::new();
        m.insert("rss_bytes".into(), json!(s.rss_bytes));
        m.insert("cpu_pct".into(), json!(s.cpu_pct));
        m.insert("degradation_level".into(), json!(level.as_str()));
        m.insert("ledger_bytes".into(), json!(s.ledger_bytes));
        m.insert("queue_depths".into(), queue_depths);
        m.insert("fd_used".into(), json!(s.fd_used));
        m.insert("fd_budget".into(), json!(s.fd_budget));
        m.insert("journal_fsync_p99_ms".into(), json!(s.journal_fsync_p99_ms));
        m.insert("disk_queue_depth".into(), json!(s.disk_queue_depth));
        m.insert("exec_consec_failures".into(), json!(s.exec_consec_failures));
        m
    }
}

/// High disk-queue-depth cutoff for `SkipStowawayWalk`. Spec §47 gives
/// no number — this is a conservative default pending platform tuning.
/// GAP(pol/6f8 follow-up): calibrate against real `iostat` data.
pub const DISK_QUEUE_DEPTH_HIGH: f64 = 4.0;

// `serde_json::Value` import for ledger_payload signature.
use serde_json::Value;

// ---------------------------------------------------------------------------
// Process samplers (RSS / FD count) — used by the daemon loop
// ---------------------------------------------------------------------------

/// Read this process's resident set size in bytes via `proc_pid_rusage`
/// (`ri_resident_size`). Returns `None` on failure — monitor degrades
/// gracefully rather than fabricating numbers.
pub fn sample_rss_bytes() -> Option<u64> {
    hmcm_macos::sys::proc_pid_rusage_v4_resident(std::process::id() as i32)
}

/// Count open FDs for this process by scanning `/dev/fd` (cheap,
/// same-uid). Returns `None` if the dir can't be read.
pub fn sample_fd_count() -> Option<u64> {
    std::fs::read_dir("/dev/fd")
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            // skip ".", "..", and the dirfd itself — count real fds
            e.file_name().to_string_lossy().parse::<u32>().is_ok()
        })
        .count()
        .try_into()
        .ok()
}

/// CPU percent requires two samples — the daemon loop keeps the previous
/// `(mono_ms, cpu_ms)` and calls this. `cpu_ms` is total process CPU time.
/// Returns percent over the elapsed window (0..=100 per core; we report
/// the raw value — threshold compares against 50).
pub fn cpu_pct_between(
    prev_mono_ms: u64,
    prev_cpu_ms: u64,
    now_mono_ms: u64,
    now_cpu_ms: u64,
) -> f64 {
    let dmono = now_mono_ms.saturating_sub(prev_mono_ms);
    let dcpu = now_cpu_ms.saturating_sub(prev_cpu_ms);
    if dmono == 0 {
        return 0.0;
    }
    (dcpu as f64 / dmono as f64) * 100.0
}

/// Total CPU time (user+system) for this process in ms — pairs with
/// [`cpu_pct_between`].
pub fn process_cpu_ms() -> Option<u64> {
    hmcm_macos::sys::self_cpu_ms()
}

// ---------------------------------------------------------------------------
// Tests — pure threshold math
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn base_sample() -> MonitorSample {
        MonitorSample {
            rss_bytes: 100 * 1024 * 1024,
            cpu_pct: 10.0,
            fd_used: 10,
            fd_budget: 4096,
            ledger_bytes: 10 * 1024 * 1024,
            journal_fsync_p99_ms: 5.0,
            disk_queue_depth: 0.0,
            exec_consec_failures: 0,
            journal_fault: false,
            mono_ms: 1_000_000,
        }
    }

    #[test]
    fn healthy_sample_is_normal() {
        let mut st = MonitorState::new();
        let (actions, level) = st.evaluate(&base_sample());
        assert!(actions.is_empty());
        assert_eq!(level, DegradationLevel::Normal);
    }

    #[test]
    fn rss_ladder_exact_thresholds() {
        let mut st = MonitorState::new();
        // warn >768MB (strictly greater)
        let mut s = base_sample();
        s.rss_bytes = RSS_WARN_BYTES;
        let (a, _l) = st.evaluate(&s);
        assert!(
            !a.contains(&MonitorAction::Warn),
            "768MB exactly is not >768MB"
        );
        s.rss_bytes = RSS_WARN_BYTES + 1;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::Warn));
        assert_eq!(l, DegradationLevel::Warn);

        s.rss_bytes = RSS_THROTTLE_SCAN_BYTES + 1;
        let (a, _) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::ThrottleScan));

        s.rss_bytes = RSS_PAUSE_SCAN_BYTES + 1;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::PauseScan));
        assert_eq!(l, DegradationLevel::Paused);

        s.rss_bytes = RSS_CRITICAL_BYTES + 1;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::FallbackSafe));
        assert!(a.contains(&MonitorAction::PauseScan));
        assert_eq!(l, DegradationLevel::Critical);
    }

    #[test]
    fn cpu_sustain_requires_five_minutes() {
        let mut st = MonitorState::new();
        let mut s = base_sample();
        s.cpu_pct = 80.0;
        s.mono_ms = 0;
        let (a1, _) = st.evaluate(&s);
        assert!(!a1.contains(&MonitorAction::ReduceParallelism));
        // 4 minutes in — still not sustained
        s.mono_ms = 4 * 60 * 1000;
        let (a2, _) = st.evaluate(&s);
        assert!(!a2.contains(&MonitorAction::ReduceParallelism));
        // 5 minutes — trips
        s.mono_ms = CPU_SUSTAIN_MS;
        let (a3, _) = st.evaluate(&s);
        assert!(a3.contains(&MonitorAction::ReduceParallelism));
        // cool down resets the timer
        s.cpu_pct = 10.0;
        s.mono_ms = CPU_SUSTAIN_MS + 1;
        st.evaluate(&s);
        s.cpu_pct = 80.0;
        s.mono_ms = CPU_SUSTAIN_MS + 2;
        let (a4, _) = st.evaluate(&s);
        assert!(!a4.contains(&MonitorAction::ReduceParallelism));
    }

    #[test]
    fn fd_threshold_halves_walker() {
        let mut st = MonitorState::new();
        let mut s = base_sample();
        s.fd_budget = 1000;
        s.fd_used = 800; // exactly 80% — spec says ">80%"
        let (a, _) = st.evaluate(&s);
        assert!(!a.contains(&MonitorAction::HalveWalkerConcurrency));
        s.fd_used = 801;
        let (a, _) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::HalveWalkerConcurrency));
    }

    #[test]
    fn ledger_thresholds_gc_then_degrade() {
        let mut st = MonitorState::new();
        let mut s = base_sample();
        s.ledger_bytes = LEDGER_GC_BYTES + 1;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::TriggerDbGc));
        assert!(!a.contains(&MonitorAction::DegradeTelemetryRetention));
        assert_eq!(l, DegradationLevel::Normal);
        // >512MB: degrade retention (spec §47); still within 2GiB cap => not throttled.
        s.ledger_bytes = LEDGER_DEGRADE_RETENTION_BYTES + 1;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::DegradeTelemetryRetention));
        assert!(!a.contains(&MonitorAction::TriggerDbGc)); // else-if branch
        assert_eq!(l, DegradationLevel::Normal);
        // >2GiB cap target: archival backlog uncontrolled => throttle scans.
        s.ledger_bytes = LEDGER_THROTTLE_BYTES + 1;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::DegradeTelemetryRetention));
        assert_eq!(l, DegradationLevel::Throttled);
    }

    #[test]
    fn journal_fault_halts_exec_immediately() {
        let mut st = MonitorState::new();
        let mut s = base_sample();
        s.journal_fault = true;
        let (a, l) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::HaltExec));
        assert!(a.contains(&MonitorAction::Alert));
        assert_eq!(l, DegradationLevel::Critical);
    }

    #[test]
    fn exec_failures_trip_breaker_at_three() {
        let mut st = MonitorState::new();
        let mut s = base_sample();
        s.exec_consec_failures = 2;
        let (a, _) = st.evaluate(&s);
        assert!(!a.contains(&MonitorAction::BreakerTrip));
        s.exec_consec_failures = 3;
        let (a, _) = st.evaluate(&s);
        assert!(a.contains(&MonitorAction::BreakerTrip));
    }

    #[test]
    fn journal_fsync_p99_sustained_batches_notes() {
        let mut st = MonitorState::new();
        let mut s = base_sample();
        s.journal_fsync_p99_ms = 80.0;
        s.mono_ms = 0;
        let (a1, _) = st.evaluate(&s);
        assert!(!a1.contains(&MonitorAction::BatchNoteRecords));
        s.mono_ms = CPU_SUSTAIN_MS;
        let (a2, _) = st.evaluate(&s);
        assert!(a2.contains(&MonitorAction::BatchNoteRecords));
        assert!(a2.contains(&MonitorAction::Alert));
    }

    #[test]
    fn ledger_payload_has_spec_fields() {
        let st = MonitorState::new();
        let s = base_sample();
        let p = st.ledger_payload(&s, DegradationLevel::Warn, json!({"scan":1}));
        assert_eq!(p["rss_bytes"], json!(s.rss_bytes));
        assert_eq!(p["cpu_pct"], json!(s.cpu_pct));
        assert_eq!(p["degradation_level"], "warn");
        assert_eq!(p["ledger_bytes"], json!(s.ledger_bytes));
        assert!(p.get("queue_depths").is_some());
    }

    use serde_json::json;
}
