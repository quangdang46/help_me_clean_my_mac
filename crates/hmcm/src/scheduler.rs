//! Scheduler core (bead e4h, spec §25.1/S39–§47).
//!
//! This module is the PURE, unit-testable half of the daemon's tick
//! engine. The async shell that drives it lives in [`crate::daemon`];
//! everything here is synchronous and clock-injected (`now_mono_ms` is a
//! parameter — the daemon passes `Clock::mono_ms()`).
//!
//! Responsibilities:
//! - [`SchedulerConfig`] — cadences from guardian.yaml (`pressure.
//!   sample_interval_secs`, `scan.rescan_interval_hours`,
//!   `quarantine.min_purge_interval_secs`, `exec.shutdown_timeout_secs`).
//! - [`SchedulerState::plan_tick`] — one tick → [`TickAction`]s. The
//!   pressure/forecast trigger only ever *schedules* a scan; FSEvents
//!   NEVER trigger a scan by themselves (spec §25.1 design principle —
//!   mutation/scanning timing is scheduler-controlled, not
//!   event-triggered-directly). Dirty roots ride along on the next
//!   scheduled scan; `MustScanSubDirs`/drop flags force a
//!   [`TickAction::ReconcileSweep`] instead (§46).
//! - [`DirtyRoots`] — the FSEvents dirty-set (bounded, canonical paths).
//! - [`PauseSet`] — `pause`/`resume` IPC scopes (exec|scan|all) with
//!   monotonic expiry.
//! - [`CycleTracker`] — `cycle_id` allocation + stale-result discard
//!   (a scan result from an older cycle must never feed a decision made
//!   for the current cycle, spec §25.1).
//! - [`mode_allows`] — mode gating matrix: observe = scan+report only,
//!   canary = limited, enforce = full, fallback_safe = preserve-only.
//! - [`SHUTDOWN_ORDER`] — the §40 graceful-shutdown sequence, as data so
//!   tests can assert the ordering contract.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hmcm_core::{Mode, Trigger};

use crate::policy::schema::GuardianConfig;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Scheduler cadences — every field traces to a guardian.yaml key
/// (spec §28/§44). `From<&GuardianConfig>` is the production mapping.
#[derive(Clone, Debug)]
pub struct SchedulerConfig {
    /// `pressure.sample_interval_secs` — pressure tick + monitor sample.
    pub sample_interval: Duration,
    /// `scan.rescan_interval_hours` — periodic full scan AND the §46
    /// reconciliation sweep share this cadence.
    pub rescan_interval: Duration,
    /// `quarantine.min_purge_interval_secs` — purge-maintenance cadence
    /// floor (per-entry throttle is stricter; this is the sweep cadence).
    pub purge_interval: Duration,
    /// `exec.shutdown_timeout_secs` — exec-worker drain budget (§40:
    /// must stay < launchd ExitTimeOut=35s).
    pub shutdown_timeout: Duration,
    /// Bounded work-queue capacity (~10k, spec §25.1 backpressure).
    pub queue_capacity: usize,
    /// Max retained scan plans for `list`/`show` IPC (memory bound).
    pub plan_history: usize,
    /// Max retained per-candidate evidence JSON blobs for `show`.
    pub evidence_history: usize,
    /// Post-op verification resolution cadence (bead 4m5). Points fire
    /// at +30s/+60s/+5m; a 30s sweep resolves them promptly. GAP: no
    /// guardian.yaml knob yet — fixed default.
    pub verify_interval: Duration,
    /// Minimum gap between pressure-triggered scans. Without this a
    /// sustained non-Clear trigger re-fires a full scan on EVERY tick
    /// after the previous one finishes (scan storm — the trigger stays
    /// asserted until headroom recovers, which is exactly when scanning
    /// is most expensive). GAP: not yet a guardian.yaml knob.
    pub pressure_scan_interval: Duration,
}

impl SchedulerConfig {
    /// §44 compiled defaults when guardian.yaml is absent/observe-only.
    pub fn defaults() -> Self {
        SchedulerConfig {
            sample_interval: Duration::from_secs(15),
            rescan_interval: Duration::from_secs(24 * 3600),
            purge_interval: Duration::from_secs(600),
            shutdown_timeout: Duration::from_secs(30),
            queue_capacity: 10_000,
            plan_history: 16,
            evidence_history: 4_096,
            pressure_scan_interval: Duration::from_secs(30 * 60),
            verify_interval: Duration::from_secs(30),
        }
    }
}

impl From<&GuardianConfig> for SchedulerConfig {
    fn from(cfg: &GuardianConfig) -> Self {
        let mut c = SchedulerConfig::defaults();
        if cfg.pressure.sample_interval_secs > 0 {
            c.sample_interval = Duration::from_secs(cfg.pressure.sample_interval_secs);
        }
        if cfg.scan.rescan_interval_hours > 0 {
            c.rescan_interval =
                Duration::from_secs(cfg.scan.rescan_interval_hours.saturating_mul(3600));
        }
        if cfg.quarantine.min_purge_interval_secs > 0 {
            c.purge_interval = Duration::from_secs(cfg.quarantine.min_purge_interval_secs);
        }
        if cfg.exec.shutdown_timeout_secs > 0 {
            c.shutdown_timeout = Duration::from_secs(cfg.exec.shutdown_timeout_secs);
        }
        c
    }
}

// ---------------------------------------------------------------------------
// Tick planning
// ---------------------------------------------------------------------------

/// Why a scan cycle was scheduled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanKind {
    /// `scan.rescan_interval_hours` elapsed.
    Periodic,
    /// Pressure/forecast trigger fired (§23.1 trigger map).
    Pressure(Trigger),
    /// Operator `scan_now` IPC.
    Manual,
    /// Reconciliation sweep found drift requiring re-classification
    /// (§46 — e.g. marker appeared/disappeared under a watched root).
    ReconcileDriven,
}

impl ScanKind {
    /// Stable lowercase name for diagnostics (bead yrl). The pressure
    /// trigger value is folded in (`pressure_deep_scan`) so a wedged
    /// cycle can be attributed without parsing Debug output.
    pub fn as_diag_str(self) -> String {
        match self {
            ScanKind::Periodic => "periodic".into(),
            ScanKind::Pressure(t) => format!("pressure_{t:?}").to_lowercase(),
            ScanKind::Manual => "manual".into(),
            ScanKind::ReconcileDriven => "reconcile_driven".into(),
        }
    }
}

/// One unit of scheduler work emitted by [`SchedulerState::plan_tick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TickAction {
    /// Run a scan/classify/decide cycle for the given reason.
    Scan(ScanKind),
    /// §46 reconciliation sweep (walk + index reconcile + drift report).
    ReconcileSweep,
    /// Quarantine purge-maintenance pass (TTL/capacity/revalidation gates
    /// live in hmcm-quarantine; this is only the cadence trigger).
    QuarantinePurge,
    /// Self-monitor sample (RSS/CPU/FD/ledger → degrade/fallback_safe).
    MonitorSample,
    /// Resolve due post-op verification points (+30s/+60s/+5m) and feed
    /// outcomes into RegretTracker + `regret_event` records (bead 4m5).
    /// Read-only measurement + ledger append — runs in every mode.
    VerifySweep,
}

/// Inputs to one tick — all gathered by the daemon shell.
#[derive(Clone, Debug)]
pub struct TickInput {
    /// Monotonic ms (NEVER wall clock — TTL/rate math is monotonic).
    pub now_mono_ms: u64,
    /// Worst forecast trigger across container pools this tick
    /// (`Trigger::Clear` = none). The forecaster owns hysteresis; the
    /// scheduler only reacts to the emitted trigger.
    pub trigger: Trigger,
    /// FSEvents drop-ish flags seen since last sweep (MustScanSubDirs /
    /// KernelDropped / UserDropped / RootChanged / id-wrap).
    pub fsevents_dropped: bool,
    /// Number of roots currently dirty-marked (telemetry only — dirty
    /// roots NEVER trigger a scan by themselves).
    pub dirty_roots: usize,
    /// Scan scope is paused (`pause scan|all` active).
    pub scan_paused: bool,
    /// Exec scope paused (suppresses purge + exec dispatch; scans still
    /// run — they are read-only).
    pub exec_paused: bool,
    /// Whether the current mode permits the action at all — the gate is
    /// applied HERE so paused/mode-denied work never reaches workers.
    pub mode: Mode,
    /// Store ledger is `Failed` (journal unhealthy — e.g. ENOSPC while
    /// flushing). Every scan persists actionable candidate+decision
    /// records plus per-cycle aggregates (bead vmtk), so emitting a scan
    /// would only write into a dead store and deepen the disk-full hole
    /// (bead kyrd: 27GB ledger, pressure-triggered scan→fail→scan loop).
    /// Suppresses scan emission like a pause — manual requests stay
    /// queued, periodic/pressure re-arm when the store recovers.
    pub store_unhealthy: bool,
}

impl Default for TickInput {
    fn default() -> Self {
        TickInput {
            now_mono_ms: 0,
            trigger: Trigger::Clear,
            fsevents_dropped: false,
            dirty_roots: 0,
            scan_paused: false,
            exec_paused: false,
            mode: Mode::Observe,
            store_unhealthy: false,
        }
    }
}

/// Mutable scheduler state. One instance lives inside the daemon's
/// shared-state mutex; `plan_tick` is `&mut self` because it consumes
/// pending manual-scan requests and advances cadence clocks.
#[derive(Clone, Debug)]
pub struct SchedulerState {
    /// Mono-ms of the last completed scan cycle (0 = never).
    pub last_scan_mono_ms: u64,
    /// Mono-ms of the last reconciliation sweep (0 = never → boot sweep).
    pub last_sweep_mono_ms: u64,
    /// Mono-ms of the last purge-maintenance pass.
    pub last_purge_mono_ms: u64,
    /// Mono-ms of the last verify-resolution sweep (0 = never → the
    /// first tick resolves anything left over from a previous run).
    pub last_verify_mono_ms: u64,
    /// Boot mono-ms — the first sweep is due immediately after boot
    /// (spec §46: "runs at boot").
    pub boot_mono_ms: u64,
    /// 86p: roots whose boot sweep reused a warm sweep_index without a
    /// walk. Candidates from these roots are capped at REPORT_ONLY until
    /// a real walk refreshes the evidence.
    pub index_reused_roots: BTreeSet<PathBuf>,
    /// 86p: number of warm-index probe attempts (0 = boot pass). Set
    /// once even when the probe fails, so a slow/failed boot read never
    /// causes repeated attempts on later sweeps.
    pub sweep_reuse_attempted: u32,
    /// 2ih: roots walked by a reconcile sweep since boot. FSEvents only
    /// covers changes after watch start, so a persisted sweep_index
    /// predating this boot is unproven until one real walk lands;
    /// steady-state index reuse is gated on membership here.
    pub sweep_validated: BTreeSet<PathBuf>,
    /// Queued manual scan requests (`scan_now` IPC). Drained one per
    /// tick — bounded by the IPC channel, not here.
    pub pending_manual_scans: VecDeque<ScanKind>,
    /// A scan cycle is currently running (one at a time — the scan
    /// worker is a bounded pool of ONE per spec §25.1 "one root at a
    /// time" walker discipline; classify batches may parallelize later).
    pub scan_in_flight: bool,
    /// Set when the last scan finished (ok or error) — cleared when the
    /// next scan starts.
    pub last_scan_ok: Option<bool>,
    /// Consecutive failed scan cycles (bead kyrd). Drives the
    /// exponential emission backoff in `next_scan_kind`; reset by any
    /// successful cycle. A failed cycle (e.g. ENOSPC mid-persist) must
    /// NOT re-arm the next pressure scan on the plain 30m cadence —
    /// that loop filled the disk faster than scans could finish.
    pub scan_fail_streak: u32,
    /// Mono-ms until which scan emission is suppressed after failures.
    pub scan_backoff_until_mono_ms: u64,
}

/// First-failure backoff floor — emission stamps `last_scan_mono_ms`
/// (0 until the first real emission), so the floor alone gates the
/// first retry; afterwards the gap to the previous emission counts.
const SCAN_FAIL_BACKOFF_BASE_MS: u64 = 30 * 60 * 1000;
/// Backoff ceiling (6h) — a store that stays dead must not be probed
/// more often than this, but must eventually re-probe once space is
/// freed externally.
const SCAN_FAIL_BACKOFF_CAP_MS: u64 = 6 * 3600 * 1000;

impl SchedulerState {
    pub fn new(boot_mono_ms: u64) -> Self {
        SchedulerState {
            last_scan_mono_ms: 0,
            last_sweep_mono_ms: 0,
            last_purge_mono_ms: 0,
            last_verify_mono_ms: 0,
            boot_mono_ms,
            index_reused_roots: BTreeSet::new(),
            sweep_reuse_attempted: 0,
            sweep_validated: BTreeSet::new(),
            pending_manual_scans: VecDeque::new(),
            scan_in_flight: false,
            last_scan_ok: None,
            scan_fail_streak: 0,
            scan_backoff_until_mono_ms: 0,
        }
    }

    /// Queue a manual scan (IPC `scan_now`). Returns false when the
    /// pending queue is at `cap` (backpressure — caller maps to E_BUSY).
    pub fn request_manual_scan(&mut self, cap: usize) -> bool {
        if self.pending_manual_scans.len() >= cap {
            return false;
        }
        self.pending_manual_scans.push_back(ScanKind::Manual);
        true
    }

    /// Plan one tick. Emits at most ONE scan per tick (manual requests
    /// drain FIFO, one per tick) plus at most one sweep and one purge —
    /// cadence work never piles up because each action resets its clock
    /// when EMITTED (not when finished; a slow scan simply delays the
    /// next emission since `last_*` is stamped at emission).
    pub fn plan_tick(&mut self, cfg: &SchedulerConfig, input: &TickInput) -> Vec<TickAction> {
        let mut out = Vec::with_capacity(4);

        // ---- reconciliation sweep -------------------------------------
        // Boot sweep is due immediately; thereafter every rescan_interval;
        // FSEvents drop flags force it NOW (§46 "on FSEvents
        // MustScanSubDirs"). Sweeps are read-only index work — they run
        // even when scan is paused, but NOT in fallback_safe? GAP: §46
        // doesn't mode-gate the sweep; it's read-only reconciliation, so
        // it runs in every mode (observe included — it produces the
        // drift report that feeds decisions).
        let sweep_due = input.fsevents_dropped
            || self.last_sweep_mono_ms == 0
            || elapsed_ms(input.now_mono_ms, self.last_sweep_mono_ms)
                >= cfg.rescan_interval.as_millis() as u64;
        if sweep_due {
            self.last_sweep_mono_ms = input.now_mono_ms;
            out.push(TickAction::ReconcileSweep);
        }

        // ---- scan -------------------------------------------------------
        // Priority: manual > pressure trigger > periodic. A paused scan
        // scope SUPPRESSES emission entirely (the request stays queued —
        // manual scans are not dropped, they wait out the pause).
        if !input.scan_paused && mode_allows(input.mode, Capability::Scan) {
            if let Some(kind) = self.next_scan_kind(cfg, input) {
                // stamp cadence clock for periodic/triggered scans; manual
                // scans do NOT reset the periodic clock (a manual scan is
                // not a substitute for the scheduled full pass — GAP:
                // spec is silent; conservative reading keeps periodic
                // cadence honest).
                if !matches!(kind, ScanKind::Manual) {
                    self.last_scan_mono_ms = input.now_mono_ms;
                }
                self.scan_in_flight = true;
                out.push(TickAction::Scan(kind));
            }
        }

        // ---- quarantine purge maintenance -------------------------------
        // Read-only-ish cadence trigger; the purge gates (TTL, capacity,
        // revalidation, mode) live in hmcm-quarantine + mode_allows.
        if mode_allows(input.mode, Capability::Purge)
            && !input.exec_paused
            && elapsed_ms(input.now_mono_ms, self.last_purge_mono_ms)
                >= cfg.purge_interval.as_millis() as u64
        {
            self.last_purge_mono_ms = input.now_mono_ms;
            out.push(TickAction::QuarantinePurge);
        }

        // ---- post-op verification resolution (bead 4m5) ------------------
        // Measurement + ledger append only — NOT a mutation, so it runs
        // in every mode including observe/fallback_safe (a restored op's
        // regret signal must land regardless of current mode).
        if elapsed_ms(input.now_mono_ms, self.last_verify_mono_ms)
            >= cfg.verify_interval.as_millis() as u64
        {
            self.last_verify_mono_ms = input.now_mono_ms;
            out.push(TickAction::VerifySweep);
        }

        // ---- self-monitor ------------------------------------------------
        // Every tick — RSS/CPU/FD/ledger sampling feeds degrade/fallback.
        out.push(TickAction::MonitorSample);

        out
    }

    /// Which scan (if any) this tick wants. Manual queue drains first —
    /// one per tick so a burst of `scan_now` calls can't starve cadence
    /// work or stack unbounded scan load.
    /// Minimum ms between scan EMISSIONS after `streak` consecutive
    /// failures — exponential from the 30m floor, capped at 6h
    /// (bead kyrd). Streak 0 (healthy) → no extra gap.
    fn fail_backoff_ms(streak: u32) -> u64 {
        if streak == 0 {
            return 0;
        }
        SCAN_FAIL_BACKOFF_BASE_MS
            .saturating_mul(1u64.checked_shl(streak - 1).unwrap_or(u64::MAX))
            .min(SCAN_FAIL_BACKOFF_CAP_MS)
    }

    fn next_scan_kind(&mut self, cfg: &SchedulerConfig, input: &TickInput) -> Option<ScanKind> {
        if self.scan_in_flight {
            return None; // one scan at a time
        }
        // Bead kyrd: a dead store (ENOSPC on persist flush) suppresses
        // ALL scan emission — every scan writes actionable
        // candidate+decision records (bead vmtk) into it. Manual
        // requests stay QUEUED (pause semantics); periodic/pressure
        // re-arm once the store recovers.
        if input.store_unhealthy {
            return None;
        }
        if let Some(kind) = self.pending_manual_scans.pop_front() {
            return Some(kind);
        }
        // Failure backoff (bead kyrd): after failed cycles the required
        // emission gap grows past the plain cadence. Manual scans above
        // bypass it — an operator `scan_now` is explicit intent; a
        // still-dead store is caught by the tail flush failing closed.
        let backoff_ms = Self::fail_backoff_ms(self.scan_fail_streak);
        let past_floor = input.now_mono_ms >= self.scan_backoff_until_mono_ms;
        let gap_ok = |interval_ms: u64| {
            past_floor
                && (self.last_scan_mono_ms == 0
                    || elapsed_ms(input.now_mono_ms, self.last_scan_mono_ms)
                        >= interval_ms.max(backoff_ms))
        };
        // Pressure/forecast triggers — the ONLY event-adjacent scan path,
        // and it is still scheduler-timed (the forecaster emits the
        // trigger on the sample tick; we react on the same tick).
        if trigger_wants_scan(input.trigger)
            && gap_ok(cfg.pressure_scan_interval.as_millis() as u64)
        {
            return Some(ScanKind::Pressure(input.trigger));
        }
        // Periodic rescan.
        if gap_ok(cfg.rescan_interval.as_millis() as u64) {
            return Some(ScanKind::Periodic);
        }
        None
    }

    /// Record scan completion (called by the daemon shell with the
    /// cycle's success flag and the monotonic now). A failure arms the
    /// exponential emission backoff (bead kyrd) —
    /// `scan_backoff_until_mono_ms` is an absolute floor for the first
    /// retry after a failure streak that followed a manual scan
    /// (manual scans never stamp `last_scan_mono_ms`, so the gap check
    /// alone would re-arm instantly). Success resets the streak.
    pub fn scan_finished(&mut self, ok: bool, now_mono_ms: u64) {
        self.scan_in_flight = false;
        self.last_scan_ok = Some(ok);
        if ok {
            self.scan_fail_streak = 0;
            self.scan_backoff_until_mono_ms = 0;
        } else {
            self.scan_fail_streak = self.scan_fail_streak.saturating_add(1);
            self.scan_backoff_until_mono_ms =
                now_mono_ms.saturating_add(Self::fail_backoff_ms(self.scan_fail_streak));
        }
    }
}

/// Saturating ms difference (monotonic clocks can wrap/jump backwards in
/// tests; never panic, never go negative).
fn elapsed_ms(now: u64, then: u64) -> u64 {
    now.saturating_sub(then)
}

/// §23.1 trigger → does it want a scan this tick?
/// `Clear` never scans; `EarlyWarning` schedules a DeepScan-class pass
/// (spec: forecast only decides WHEN to scan — never relaxes safety).
pub fn trigger_wants_scan(t: Trigger) -> bool {
    !matches!(t, Trigger::Clear)
}

// ---------------------------------------------------------------------------
// Dirty roots (FSEvents → next-cycle marks; NEVER a direct scan trigger)
// ---------------------------------------------------------------------------

/// Bounded set of canonical root paths dirtied by FSEvents since the
/// last scan. `mark` is called from the FSEvents callback thread — it
/// must be cheap (Mutex<BTreeSet> in the daemon; this type is the pure
/// bookkeeping half).
#[derive(Clone, Debug, Default)]
pub struct DirtyRoots {
    roots: BTreeSet<PathBuf>,
    /// FsEventsDropped / MustScanSubDirs seen — forces the next
    /// reconciliation sweep (§46) and sets `coverage.fsevents_dropped`
    /// for the next scan cycle (SI-6: degraded coverage ⇒ no SAFE).
    pub dropped: bool,
    /// Hard cap — beyond it we collapse to `dropped` (coverage loss is
    /// recorded honestly rather than silently truncating the set).
    pub max_entries: usize,
}

impl DirtyRoots {
    pub fn new(max_entries: usize) -> Self {
        DirtyRoots {
            roots: BTreeSet::new(),
            dropped: false,
            max_entries,
        }
    }

    /// Mark `root` dirty. `drop_flags` = the FsEvent's drop-ish bits —
    /// those set `dropped` (full-rescan semantics) in addition to dirty.
    pub fn mark(&mut self, root: PathBuf, drop_flags: bool) {
        if drop_flags {
            self.dropped = true;
        }
        if self.roots.len() >= self.max_entries {
            // Bound hit: record coverage loss, don't grow unboundedly.
            self.dropped = true;
            return;
        }
        self.roots.insert(root);
    }

    /// 86p: whether FSEvents reported ANY change under `root` (or the
    /// event stream dropped events). An index-reuse decision is only
    /// valid when this is false — dirty roots must always be walked.
    pub fn is_dirty(&self, root: &Path) -> bool {
        self.dropped || self.roots.iter().any(|r| r == root || r.starts_with(root))
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && !self.dropped
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Consume the dirty set for the next scan cycle — returns the
    /// marked roots AND whether drop flags were seen (caller folds the
    /// latter into `Coverage::fsevents_dropped`). Clears both.
    pub fn take(&mut self) -> (Vec<PathBuf>, bool) {
        let roots: Vec<PathBuf> = self.roots.iter().cloned().collect();
        self.roots.clear();
        let dropped = self.dropped;
        self.dropped = false;
        (roots, dropped)
    }

    /// Rebuild a taken set for read-only decisions (2ih: the sweep
    /// replays pre-sweep marks without re-marking them).
    pub fn from_take(roots: Vec<PathBuf>, dropped: bool) -> Self {
        DirtyRoots {
            roots: roots.into_iter().collect(),
            dropped,
            max_entries: usize::MAX,
        }
    }

    /// Peek without consuming (status IPC).
    pub fn snapshot(&self) -> (Vec<PathBuf>, bool) {
        (self.roots.iter().cloned().collect(), self.dropped)
    }
}

// ---------------------------------------------------------------------------
// Pause scopes (`pause`/`resume` IPC)
// ---------------------------------------------------------------------------

/// Pause scope names accepted by IPC (`exec|scan|all`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseScope {
    Exec,
    Scan,
    All,
}

impl PauseScope {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exec" => Some(PauseScope::Exec),
            "scan" => Some(PauseScope::Scan),
            "all" => Some(PauseScope::All),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            PauseScope::Exec => "exec",
            PauseScope::Scan => "scan",
            PauseScope::All => "all",
        }
    }
}

/// Active pauses with monotonic expiry. `pause all` covers both scopes;
/// a more specific `resume` clears only its own scope entries.
#[derive(Clone, Debug, Default)]
pub struct PauseSet {
    /// (scope, resume_mono_ms)
    pauses: Vec<(PauseScope, u64)>,
}

impl PauseSet {
    pub fn pause(&mut self, scope: PauseScope, secs: u64, now_mono_ms: u64) {
        // Replace any existing pause for the same scope (latest wins).
        self.pauses.retain(|(s, _)| *s != scope);
        self.pauses
            .push((scope, now_mono_ms.saturating_add(secs.saturating_mul(1000))));
    }

    pub fn resume(&mut self, scope: PauseScope) {
        self.pauses.retain(|(s, _)| *s != scope);
        if scope == PauseScope::All {
            // `resume all` also clears scoped pauses? Spec §39:
            // `resume scope=all` — we treat `all` as clearing EVERYTHING
            // (operator intent: unpause the daemon). Scoped `resume exec`
            // leaves `scan`/`all` pauses intact.
            self.pauses.clear();
        }
    }

    fn active(&self, scope: PauseScope, now_mono_ms: u64) -> bool {
        self.pauses
            .iter()
            .any(|(s, until)| (*s == scope || *s == PauseScope::All) && now_mono_ms < *until)
    }

    pub fn scan_paused(&self, now_mono_ms: u64) -> bool {
        self.active(PauseScope::Scan, now_mono_ms) || self.active(PauseScope::All, now_mono_ms)
    }

    pub fn exec_paused(&self, now_mono_ms: u64) -> bool {
        self.active(PauseScope::Exec, now_mono_ms) || self.active(PauseScope::All, now_mono_ms)
    }

    pub fn is_empty(&self) -> bool {
        self.pauses.is_empty()
    }

    /// Active pauses for status IPC (scope + resume_in_secs).
    pub fn active_list(&self, now_mono_ms: u64) -> Vec<(PauseScope, u64)> {
        self.pauses
            .iter()
            .filter(|(_, until)| now_mono_ms < *until)
            .map(|(s, until)| (*s, until.saturating_sub(now_mono_ms) / 1000))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Mode gating (§39 requirement: observe=scan+report, canary=limited,
// enforce=full, fallback_safe=preserve-only)
// ---------------------------------------------------------------------------

/// Capability classes the daemon gates on mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// Walk + classify + decide (read-only). Allowed in EVERY mode —
    /// even fallback_safe keeps observing so the regret/coverage signal
    /// stays alive.
    Scan,
    /// Build/refresh the cleanup plan from scan results.
    Plan,
    /// Dispatch mutating CleanOps to the exec worker.
    Exec,
    /// QuarantineMove mutations (via exec worker / approve path).
    QuarantineMutate,
    /// QuarantineRestore — a PRESERVE action (puts user data back).
    QuarantineRestore,
    /// PurgeQuarantineEntry — permanent delete of quarantined data.
    Purge,
}

/// Mode → capability matrix.
///
/// - Observe: scan + report/plan only. ZERO mutations (SI floor).
/// - Canary: limited-scope enforce — scan/plan/exec/quarantine-mutate/
///   restore allowed; the "limited" half is enforced by admitted-roots
///   scoping + SAFE-tier gating upstream, NOT relaxed here. Purge is
///   denied in canary (destructive maintenance waits for enforce —
///   GAP: §27.3 doesn't enumerate canary's purge rights; conservative
///   reading chosen, revisit with rollout data).
/// - Enforce: everything.
/// - FallbackSafe: preserve-only — scan (report) + quarantine_restore
///   allowed so user data can be recovered; every destructive path
///   (exec, quarantine move, purge) denied.
pub fn mode_allows(mode: Mode, cap: Capability) -> bool {
    match mode {
        Mode::Observe => matches!(cap, Capability::Scan | Capability::Plan),
        Mode::Canary => !matches!(cap, Capability::Purge),
        Mode::Enforce => true,
        Mode::FallbackSafe => matches!(
            cap,
            Capability::Scan | Capability::Plan | Capability::QuarantineRestore
        ),
    }
}

/// Whether an approved plan op may be dispatched to the exec worker.
/// Combines mode gating with the policy view's `op_allowed` (which
/// itself checks `mode.allows_mutation()` + disabled_ops). This is the
/// single admission point — the exec worker trusts it (SI-9 serialization
/// is separate; admission is policy's job).
pub fn exec_admitted(mode: Mode, op_kind: &str, policy: &dyn hmcm_scan::veto::PolicyView) -> bool {
    mode_allows(mode, Capability::Exec) && policy.op_allowed(op_kind)
}

// ---------------------------------------------------------------------------
// Cycle tracker — stale-result discard (spec §25.1)
// ---------------------------------------------------------------------------

/// Allocates `cycle_id`s and decides whether a completed scan result is
/// still current. Scans are serialized (one in flight), so "stale" means
/// "a result arrived for a cycle that is no longer the latest issued" —
/// e.g. after a shutdown/restart race or a manual supersede. The check
/// is deliberately strict: ANY older cycle_id is discarded.
#[derive(Clone, Debug, Default)]
pub struct CycleTracker {
    next: u64,
    /// Highest cycle_id issued so far (0 = none).
    pub current: u64,
}

impl CycleTracker {
    pub fn new() -> Self {
        CycleTracker {
            next: 1,
            current: 0,
        }
    }

    /// Issue the next cycle id. `current` always advances — an in-flight
    /// older scan becomes stale the moment a newer cycle is requested.
    pub fn issue(&mut self) -> u64 {
        let id = self.next;
        self.next += 1;
        self.current = id;
        id
    }

    /// Accept a result only if it belongs to the CURRENT cycle.
    /// `cycle_id == 0` (legacy/untracked) is rejected — honest stale.
    pub fn accept(&self, cycle_id: u64) -> bool {
        cycle_id != 0 && cycle_id == self.current
    }
}

// ---------------------------------------------------------------------------
// Shutdown ordering (spec §40 / bead acceptance)
// ---------------------------------------------------------------------------

/// The graceful-shutdown phases, IN ORDER. Kept as data so the ordering
/// contract is unit-testable and the daemon shell can't silently reorder.
///
/// 1. `StopAccept`   — IPC accept loop exits; no new requests.
/// 2. `DrainExec`    — exec worker drains ≤ `exec.shutdown_timeout_secs`
///                     (30s default; launchd ExitTimeOut=35 ⇒ 5s margin).
/// 3. `FlushLedger`  — store worker flush + journal/ledger fsync, then
///                     `Store::shutdown()` joins the worker.
/// 4. `Bootout`      — `launchctl bootout gui/$UID/ai.hmcm.daemon` —
///                     MANDATORY: KeepAlive=true would respawn a plain
///                     exit(0) (research finding #17). Not launchd-
///                     managed ⇒ bootout fails harmlessly.
/// 5. `Exit`         — process exit 0.
pub const SHUTDOWN_ORDER: &[&str] = &[
    "stop_accept",
    "drain_exec",
    "flush_ledger",
    "bootout",
    "exit",
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::Mode;

    fn cfg() -> SchedulerConfig {
        SchedulerConfig {
            sample_interval: Duration::from_secs(15),
            rescan_interval: Duration::from_secs(3600),
            purge_interval: Duration::from_secs(600),
            shutdown_timeout: Duration::from_secs(30),
            queue_capacity: 128,
            plan_history: 4,
            evidence_history: 64,
            pressure_scan_interval: Duration::from_secs(1800),
            verify_interval: Duration::from_secs(30),
        }
    }

    fn input(now: u64) -> TickInput {
        TickInput {
            now_mono_ms: now,
            trigger: Trigger::Clear,
            ..Default::default()
        }
    }

    // ---- tick math -------------------------------------------------------

    #[test]
    fn first_tick_runs_boot_sweep_and_monitor() {
        let mut s = SchedulerState::new(0);
        let c = cfg();
        let acts = s.plan_tick(&c, &input(1000));
        assert!(acts.contains(&TickAction::ReconcileSweep), "boot sweep due");
        assert!(acts.contains(&TickAction::MonitorSample));
        // no scan yet? last_scan==0 → Periodic IS due immediately.
        assert!(acts.contains(&TickAction::Scan(ScanKind::Periodic)));
    }

    #[test]
    fn periodic_scan_respects_rescan_interval() {
        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 10_000;
        s.last_sweep_mono_ms = 10_000;
        s.last_purge_mono_ms = 10_000;
        let c = cfg(); // rescan 3600s
                       // +1h−1ms → not due
        let acts = s.plan_tick(&c, &input(10_000 + 3_599_999));
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
        // +1h → due
        let acts = s.plan_tick(&c, &input(10_000 + 3_600_000));
        assert!(acts.contains(&TickAction::Scan(ScanKind::Periodic)));
    }

    #[test]
    fn pressure_trigger_schedules_scan_before_periodic() {
        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 5_000;
        s.last_sweep_mono_ms = 5_000;
        s.last_purge_mono_ms = u64::MAX; // suppress purge noise
        let c = cfg();
        // Inside the pressure-scan cooldown → suppressed (anti-storm).
        let mut i = input(20_000);
        i.trigger = Trigger::DeepScan;
        let acts = s.plan_tick(&c, &i);
        assert!(
            !acts.iter().any(|a| matches!(a, TickAction::Scan(_))),
            "pressure scan inside cooldown must be suppressed"
        );
        // Past the cooldown → pressure scan wins over periodic.
        i.now_mono_ms = 5_000 + 1_800_000 + 1;
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Pressure(Trigger::DeepScan))));
        // Clear → periodic cadence resumes on its own clock. Emission
        // stamped last_scan_mono_ms=1_805_001 and set scan_in_flight —
        // simulate the scan finishing, then jump past rescan_interval.
        s.scan_finished(true, 0);
        i.trigger = Trigger::Clear;
        i.now_mono_ms = 1_805_001 + 3_600_000;
        s.last_sweep_mono_ms = i.now_mono_ms; // avoid re-sweep noise
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Periodic)));
    }

    #[test]
    fn dirty_roots_alone_never_trigger_scan() {
        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 1_000;
        s.last_sweep_mono_ms = 1_000;
        s.last_purge_mono_ms = u64::MAX;
        let c = cfg();
        let mut i = input(2_000);
        i.dirty_roots = 7; // lots of FSEvents activity
        let acts = s.plan_tick(&c, &i);
        assert!(
            !acts.iter().any(|a| matches!(a, TickAction::Scan(_))),
            "FSEvents dirty marks must NOT trigger a scan by themselves"
        );
    }

    #[test]
    fn fsevents_drop_forces_reconcile_sweep() {
        let mut s = SchedulerState::new(0);
        s.last_sweep_mono_ms = 999_999; // sweep NOT due by cadence
        s.last_scan_mono_ms = 999_999;
        s.last_purge_mono_ms = u64::MAX;
        let c = cfg();
        let mut i = input(1_000);
        i.fsevents_dropped = true;
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::ReconcileSweep));
    }

    #[test]
    fn scan_pause_suppresses_but_keeps_manual_queued() {
        let mut s = SchedulerState::new(0);
        s.request_manual_scan(4);
        s.last_sweep_mono_ms = 0;
        s.last_purge_mono_ms = u64::MAX;
        let c = cfg();
        let mut i = input(1_000);
        i.scan_paused = true;
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
        assert_eq!(
            s.pending_manual_scans.len(),
            1,
            "manual scan waits out pause"
        );
        // unpause → drains
        i.scan_paused = false;
        i.now_mono_ms = 2_000;
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Manual)));
        assert!(s.pending_manual_scans.is_empty());
    }

    #[test]
    fn dirty_roots_blocks_index_reuse() {
        let mut d = DirtyRoots::new(8);
        let root = PathBuf::from("/admitted/a");
        assert!(!d.is_dirty(&root));
        d.mark(PathBuf::from("/admitted/a/subdir"), false);
        assert!(
            d.is_dirty(&root),
            "changes under a root invalidate its index"
        );
        assert!(!d.is_dirty(&PathBuf::from("/admitted/b")));

        let (_, dropped) = d.take();
        assert!(!dropped);
        d.mark(PathBuf::from("/elsewhere"), true);
        assert!(d.is_dirty(&root), "a global drop invalidates every root");
    }

    #[test]
    fn manual_scans_drain_in_order_after_slow_boot_sweep() {
        let mut s = SchedulerState::new(0);
        // A boot sweep was emitted at t=0 and is still running; two scans
        // queue while IPC keeps serving status.
        assert!(s.request_manual_scan(4));
        assert!(s.request_manual_scan(4));
        s.scan_in_flight = true;
        let c = cfg();
        let mut i = input(1_000);
        i.fsevents_dropped = true; // the slow sweep re-fires each tick
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
        assert_eq!(s.pending_manual_scans.len(), 2);

        s.scan_finished(true, 0);
        let acts = s.plan_tick(&c, &i);
        assert_eq!(
            acts.iter()
                .filter(|a| matches!(a, TickAction::Scan(_)))
                .count(),
            1,
            "at most one scan per tick even after a long stall"
        );
        // next tick drains the second queued manual scan
        s.scan_finished(true, 0);
        i.now_mono_ms = 2_000;
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Manual)));
        assert!(s.pending_manual_scans.is_empty());
    }

    #[test]
    fn one_scan_at_a_time() {
        let mut s = SchedulerState::new(0);
        s.scan_in_flight = true;
        s.last_sweep_mono_ms = u64::MAX;
        s.last_purge_mono_ms = u64::MAX;
        let c = cfg();
        let mut i = input(1_000);
        i.trigger = Trigger::EmergencyReclaim;
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
    }

    #[test]
    fn purge_interval_and_mode_gate() {
        let mut s = SchedulerState::new(0);
        s.last_sweep_mono_ms = u64::MAX;
        s.last_scan_mono_ms = u64::MAX;
        s.last_purge_mono_ms = 0;
        let c = cfg(); // purge 600s
                       // observe mode → no purge (preserve-only would allow restore only)
        let mut i = input(700_000);
        i.mode = Mode::Observe;
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.contains(&TickAction::QuarantinePurge));
        // enforce → due
        i.mode = Mode::Enforce;
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::QuarantinePurge));
        // fallback_safe → denied
        i.mode = Mode::FallbackSafe;
        i.now_mono_ms = 1_400_000;
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.contains(&TickAction::QuarantinePurge));
    }

    #[test]
    fn manual_scan_does_not_reset_periodic_clock() {
        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 0;
        s.last_sweep_mono_ms = u64::MAX;
        s.last_purge_mono_ms = u64::MAX;
        s.request_manual_scan(4);
        let c = cfg();
        let acts = s.plan_tick(&c, &input(100));
        // manual drains first; periodic ALSO due (last_scan==0) but
        // scan_in_flight blocks the second — one scan per tick.
        assert!(acts.contains(&TickAction::Scan(ScanKind::Manual)));
        assert!(!acts.contains(&TickAction::Scan(ScanKind::Periodic)));
        s.scan_finished(true, 0);
        // next tick: periodic still due (clock never stamped by manual)
        let acts = s.plan_tick(&c, &input(200));
        assert!(acts.contains(&TickAction::Scan(ScanKind::Periodic)));
    }

    #[test]
    fn store_unhealthy_suppresses_all_scan_emission() {
        // Bead kyrd: ENOSPC loop — dead store must not receive new
        // write-heavy scans; manual requests stay queued (pause
        // semantics), periodic/pressure re-arm on recovery.
        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 1_000;
        s.last_sweep_mono_ms = 1_000;
        s.last_purge_mono_ms = u64::MAX;
        assert!(s.request_manual_scan(4));
        let c = cfg();
        let mut i = input(10_000_000);
        i.trigger = Trigger::EmergencyReclaim;
        i.store_unhealthy = true;
        let acts = s.plan_tick(&c, &i);
        assert!(
            !acts.iter().any(|a| matches!(a, TickAction::Scan(_))),
            "unhealthy store suppresses every scan kind"
        );
        assert_eq!(s.pending_manual_scans.len(), 1, "manual waits, not dropped");
        // recovery → queued manual drains first
        i.store_unhealthy = false;
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Manual)));
    }

    #[test]
    fn failed_scan_arms_exponential_backoff() {
        // Bead kyrd: a failed cycle must not re-arm on the plain 30m
        // pressure cadence; gap grows 30m → 60m → … capped at 6h, and
        // a success resets it. Manual scans bypass the gap (explicit
        // operator intent) but still fail closed on the dead store.
        assert_eq!(SchedulerState::fail_backoff_ms(0), 0);
        assert_eq!(SchedulerState::fail_backoff_ms(1), 30 * 60 * 1000);
        assert_eq!(SchedulerState::fail_backoff_ms(2), 60 * 60 * 1000);
        assert_eq!(SchedulerState::fail_backoff_ms(3), 120 * 60 * 1000);
        assert_eq!(SchedulerState::fail_backoff_ms(99), 6 * 3600 * 1000);

        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 5_000;
        s.last_sweep_mono_ms = 5_000;
        s.last_purge_mono_ms = u64::MAX;
        let c = cfg(); // pressure 1800s, rescan 3600s
        let mut i = input(5_000 + 1_800_000 + 1);
        i.trigger = Trigger::EmergencyReclaim;

        // first failure at t0 → floor t0+30m gates even though the
        // emission gap (30m+1ms) already exceeds the plain cadence.
        s.scan_finished(false, i.now_mono_ms);
        assert_eq!(s.scan_fail_streak, 1);
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
        // manual bypasses the backoff gap
        assert!(s.request_manual_scan(4));
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Manual)));
        // second failure (manual never stamps last_scan=5_000) →
        // floor now+60m; past the floor the 60m gap also applies.
        let t1 = i.now_mono_ms + 30 * 60 * 1000;
        s.scan_finished(false, t1);
        assert_eq!(s.scan_fail_streak, 2);
        i.now_mono_ms = t1 + 30 * 60 * 1000; // past old floor, inside new
        let acts = s.plan_tick(&c, &i);
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
        i.now_mono_ms = t1 + 60 * 60 * 1000; // floor reached, gap from
                                             // last emission (5_000) long exceeded → pressure scan re-arms
        let acts = s.plan_tick(&c, &i);
        assert!(acts.contains(&TickAction::Scan(ScanKind::Pressure(
            Trigger::EmergencyReclaim
        ))));
        // success resets the streak
        s.scan_finished(true, i.now_mono_ms);
        assert_eq!(s.scan_fail_streak, 0);
        assert_eq!(s.scan_backoff_until_mono_ms, 0);
    }

    #[test]
    fn backoff_gap_extends_periodic_cadence_after_failures() {
        // Emission-stamped path: after N failures the required gap is
        // max(rescan_interval, backoff) — a 1h rescan with a 2-failure
        // streak waits the full 60m backoff… covered above for
        // pressure; here the floor alone (manual-fail path) with
        // streak 1 = 30m, shorter than rescan 1h, so periodic still
        // waits for rescan — backoff must never SPEED UP cadence.
        let mut s = SchedulerState::new(0);
        s.last_scan_mono_ms = 10_000;
        s.last_sweep_mono_ms = 10_000;
        s.last_purge_mono_ms = u64::MAX;
        let c = cfg();
        s.scan_finished(false, 10_000); // floor = 10_000+30m
        let acts = s.plan_tick(&c, &input(10_000 + 3_599_999));
        assert!(!acts.iter().any(|a| matches!(a, TickAction::Scan(_))));
        let acts = s.plan_tick(&c, &input(10_000 + 3_600_000));
        assert!(acts.contains(&TickAction::Scan(ScanKind::Periodic)));
    }

    // ---- dirty roots ------------------------------------------------------

    #[test]
    fn dirty_roots_mark_take_and_drop_collapse() {
        let mut d = DirtyRoots::new(3);
        d.mark(PathBuf::from("/a"), false);
        d.mark(PathBuf::from("/b"), false);
        d.mark(PathBuf::from("/a"), false); // dedup
        assert_eq!(d.len(), 2);
        let (roots, dropped) = d.take();
        assert_eq!(roots.len(), 2);
        assert!(!dropped);
        assert!(d.is_empty());

        // drop flags
        let mut d = DirtyRoots::new(8);
        d.mark(PathBuf::from("/x"), true);
        let (_, dropped) = d.take();
        assert!(dropped);

        // bound collapse → dropped
        let mut d = DirtyRoots::new(2);
        d.mark(PathBuf::from("/1"), false);
        d.mark(PathBuf::from("/2"), false);
        d.mark(PathBuf::from("/3"), false);
        assert!(d.dropped, "overflow must record coverage loss");
    }

    // ---- pause ------------------------------------------------------------

    #[test]
    fn pause_expiry_and_resume() {
        let mut p = PauseSet::default();
        p.pause(PauseScope::Scan, 60, 1_000);
        assert!(p.scan_paused(30_000)); // now=31_000 < until=61_000? no:
                                        // now_mono 30_000 → until 61_000 → active
        assert!(p.scan_paused(60_999));
        assert!(!p.scan_paused(61_000)); // expired
        p.pause(PauseScope::Exec, 60, 1_000);
        assert!(p.exec_paused(2_000));
        assert!(!p.exec_paused(62_000));
        // resume all clears everything
        p.resume(PauseScope::All);
        assert!(p.is_empty());
    }

    // ---- mode gating ------------------------------------------------------

    #[test]
    fn mode_matrix() {
        use Capability::*;
        // observe: scan+plan only
        for cap in [Scan, Plan] {
            assert!(mode_allows(Mode::Observe, cap), "observe {cap:?}");
        }
        for cap in [Exec, QuarantineMutate, QuarantineRestore, Purge] {
            assert!(!mode_allows(Mode::Observe, cap), "observe denies {cap:?}");
        }
        // canary: all but purge
        for cap in [Scan, Plan, Exec, QuarantineMutate, QuarantineRestore] {
            assert!(mode_allows(Mode::Canary, cap), "canary {cap:?}");
        }
        assert!(!mode_allows(Mode::Canary, Purge));
        // enforce: everything
        for cap in [Scan, Plan, Exec, QuarantineMutate, QuarantineRestore, Purge] {
            assert!(mode_allows(Mode::Enforce, cap));
        }
        // fallback_safe: preserve-only
        for cap in [Scan, Plan, QuarantineRestore] {
            assert!(mode_allows(Mode::FallbackSafe, cap), "fs {cap:?}");
        }
        for cap in [Exec, QuarantineMutate, Purge] {
            assert!(!mode_allows(Mode::FallbackSafe, cap), "fs denies {cap:?}");
        }
    }

    #[test]
    fn exec_admission_respects_mode_and_policy_view() {
        use hmcm_scan::veto::StaticPolicy;
        // Permissive policy (empty allowed_ops ⇒ all kinds allowed).
        let pol = StaticPolicy::default();
        // observe mode → mode_allows(Exec)=false ⇒ denied even though
        // policy.op_allowed would say yes.
        assert!(!exec_admitted(Mode::Observe, "delete_tree", &pol));
        assert!(!exec_admitted(Mode::FallbackSafe, "delete_tree", &pol));
        // enforce → admitted.
        assert!(exec_admitted(Mode::Enforce, "delete_tree", &pol));
        assert!(exec_admitted(Mode::Canary, "delete_tree", &pol));
        // policy denylist wins over mode.
        let mut pol2 = StaticPolicy::default();
        pol2.allowed_ops.insert("delete_tree".into());
        assert!(exec_admitted(Mode::Enforce, "delete_tree", &pol2));
        assert!(!exec_admitted(Mode::Enforce, "truncate_log", &pol2));
    }

    // ---- cycle tracker ----------------------------------------------------

    #[test]
    fn stale_cycle_results_discarded() {
        let mut t = CycleTracker::new();
        let c1 = t.issue();
        let c2 = t.issue(); // c1 now stale the moment c2 is issued
        assert!(!t.accept(c1));
        assert!(t.accept(c2));
        assert!(!t.accept(0));
        assert!(!t.accept(999));
    }

    // ---- shutdown order ----------------------------------------------------

    #[test]
    fn shutdown_order_is_mandated_sequence() {
        assert_eq!(
            SHUTDOWN_ORDER,
            &[
                "stop_accept",
                "drain_exec",
                "flush_ledger",
                "bootout",
                "exit"
            ]
        );
        // bootout MUST precede exit — plain exit(0) respawns under
        // KeepAlive=true (research finding #17).
        let bootout = SHUTDOWN_ORDER.iter().position(|s| *s == "bootout").unwrap();
        let exit = SHUTDOWN_ORDER.iter().position(|s| *s == "exit").unwrap();
        assert!(bootout < exit);
    }

    #[test]
    fn config_from_guardian_yaml_values() {
        let g = GuardianConfig::default();
        let c = SchedulerConfig::from(&g);
        assert_eq!(c.sample_interval, Duration::from_secs(15));
        assert_eq!(c.rescan_interval, Duration::from_secs(24 * 3600));
        assert_eq!(c.shutdown_timeout, Duration::from_secs(30));
    }
}
