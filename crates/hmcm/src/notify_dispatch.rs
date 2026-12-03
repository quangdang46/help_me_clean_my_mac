//! Notification dispatcher (bead baz.1, spec §45 catalog).
//!
//! Sits ABOVE the E3.7 primitives (`hmcm_macos::notify`: os_log baseline
//! + best-effort osascript). This module owns the event→category→
//! channel→throttle routing and the audit trail.
//!
//! ## S45 catalog (verbatim)
//!
//! | category        | trigger                                              | channel                    | throttle |
//! |-----------------|------------------------------------------------------|----------------------------|----------|
//! | critical_free   | pressure=critical/red sustained 2 ticks              | osascript+os_log error     | 1/hr     |
//! | forecast_warn   | projected <min_free within early_warn_hours          | osascript+os_log           | 4/hr     |
//! | plan_ready      | UNCERTAIN ops awaiting review                        | osascript+CLI list         | 1/hr     |
//! | exec_summary    | cycle completed                                      | os_log info (+osascript if reclaimed>threshold) | 1/4hr |
//! | regret_detected | restore/reopen within window (E11.4 watch firing)    | osascript+os_log error     | immediate|
//! | mode_change     | any mode state-machine transition (E11.3)            | os_log+osascript           | immediate|
//! | degraded        | coverage.tier_ceiling<SAFE or journal warn           | os_log warn                | 1/hr     |
//! | self_fault      | breaker/journal/db fault                             | os_log fault+osascript     | immediate|
//!
//! ## Throttle state
//!
//! Per-category fixed-window counters, persisted to
//! `<data_root>/notify-throttle.json` so a daemon crash-loop cannot
//! spam notifications. `'immediate'` categories bypass the throttle
//! but STILL write delivery records.
//!
//! GAP(uh1/04k): spec says throttle state lives in the store `meta`
//! table; `hmcm-store` exposes no meta API yet, so we persist a small
//! JSON file atomically (tmp+rename). Switch to the meta table when it
//! lands — the [`ThrottleStore`] trait keeps that swap local.
//!
//! ## Delivery records
//!
//! Every channel attempt appends a ledger record `kind="notify"`
//! `{ts, category, channel, rc}` via the store handle. An osascript
//! failure (`rc!=0`/timeout → `DeliveryStatus != Delivered`) writes a
//! warn-level ledger `error` record and NEVER propagates — a
//! notification failure must not stall exec/scan/policy paths.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use hmcm_macos::notify::{self, DeliveryStatus, OsLogLevel};

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// The eight S45 notification categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    CriticalFree,
    ForecastWarn,
    PlanReady,
    ExecSummary,
    RegretDetected,
    ModeChange,
    Degraded,
    SelfFault,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::CriticalFree => "critical_free",
            Category::ForecastWarn => "forecast_warn",
            Category::PlanReady => "plan_ready",
            Category::ExecSummary => "exec_summary",
            Category::RegretDetected => "regret_detected",
            Category::ModeChange => "mode_change",
            Category::Degraded => "degraded",
            Category::SelfFault => "self_fault",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "critical_free" => Category::CriticalFree,
            "forecast_warn" => Category::ForecastWarn,
            "plan_ready" => Category::PlanReady,
            "exec_summary" => Category::ExecSummary,
            "regret_detected" => Category::RegretDetected,
            "mode_change" => Category::ModeChange,
            "degraded" => Category::Degraded,
            "self_fault" => Category::SelfFault,
            _ => return None,
        })
    }

    /// Throttle policy per S45: `(window, max_per_window)`; `None` ⇒
    /// immediate (bypass throttle, still ledger-recorded).
    pub fn throttle(self) -> Option<(Duration, u32)> {
        match self {
            Category::CriticalFree => Some((Duration::from_secs(3600), 1)),
            Category::ForecastWarn => Some((Duration::from_secs(3600), 4)),
            Category::PlanReady => Some((Duration::from_secs(3600), 1)),
            Category::ExecSummary => Some((Duration::from_secs(4 * 3600), 1)),
            Category::RegretDetected | Category::ModeChange | Category::SelfFault => None,
            Category::Degraded => Some((Duration::from_secs(3600), 1)),
        }
    }

    /// Channels per S45 catalog.
    pub fn channels(self) -> &'static [Channel] {
        match self {
            Category::CriticalFree => &[Channel::Osascript, Channel::OsLogError],
            Category::ForecastWarn => &[Channel::Osascript, Channel::OsLog],
            Category::PlanReady => &[Channel::Osascript, Channel::CliList],
            Category::ExecSummary => &[Channel::OsLogInfo, Channel::Osascript],
            Category::RegretDetected => &[Channel::Osascript, Channel::OsLogError],
            Category::ModeChange => &[Channel::OsLog, Channel::Osascript],
            Category::Degraded => &[Channel::OsLogWarn],
            Category::SelfFault => &[Channel::OsLogFault, Channel::Osascript],
        }
    }

    /// Default os_log severity for this category.
    pub fn log_level(self) -> OsLogLevel {
        match self {
            Category::CriticalFree | Category::RegretDetected => OsLogLevel::Error,
            Category::Degraded => OsLogLevel::Default, // warn — see deliver()
            Category::SelfFault => OsLogLevel::Fault,
            _ => OsLogLevel::Info,
        }
    }
}

/// Delivery channel (S45 "channel" column).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// `os_log` baseline via hmcm_macos::notify (always available).
    OsLog,
    OsLogInfo,
    OsLogWarn,
    OsLogError,
    OsLogFault,
    /// `osascript display notification` — best-effort banner.
    Osascript,
    /// "CLI list" — surfaced via `hmcm advise`/`status`, no push channel.
    CliList,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Channel::OsLog
            | Channel::OsLogInfo
            | Channel::OsLogWarn
            | Channel::OsLogError
            | Channel::OsLogFault => "os_log",
            Channel::Osascript => "osascript",
            Channel::CliList => "cli_list",
        }
    }
}

// ---------------------------------------------------------------------------
// Throttle state (persisted, restart-safe)
// ---------------------------------------------------------------------------

/// One category's throttle window state: count within the current window.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WindowState {
    /// Window start, unix millis.
    pub window_start_ms: i64,
    /// Deliveries counted in this window.
    pub count: u32,
}

/// Persisted throttle map: category → window state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ThrottleState {
    pub windows: HashMap<String, WindowState>,
}

/// Storage backend for throttle state — trait so the future `meta` table
/// can replace the JSON file without touching dispatch logic.
pub trait ThrottleStore: Send + Sync {
    fn load(&self) -> ThrottleState;
    fn save(&self, state: &ThrottleState);
}

/// JSON-file throttle store (atomic tmp+rename writes).
pub struct JsonThrottleStore {
    path: PathBuf,
    inner: Mutex<ThrottleState>,
}

impl JsonThrottleStore {
    pub fn open(path: PathBuf) -> Self {
        let state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        JsonThrottleStore {
            path,
            inner: Mutex::new(state),
        }
    }

    fn persist(&self) {
        let state = self.inner.lock().unwrap().clone();
        let tmp = self.path.with_extension("tmp");
        if let Ok(bytes) = serde_json::to_vec(&state) {
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }
}

impl ThrottleStore for JsonThrottleStore {
    fn load(&self) -> ThrottleState {
        self.inner.lock().unwrap().clone()
    }
    fn save(&self, state: &ThrottleState) {
        *self.inner.lock().unwrap() = state.clone();
        self.persist();
    }
}

/// In-memory throttle store for tests.
#[derive(Default)]
pub struct MemThrottleStore {
    inner: Mutex<ThrottleState>,
}
impl ThrottleStore for MemThrottleStore {
    fn load(&self) -> ThrottleState {
        self.inner.lock().unwrap().clone()
    }
    fn save(&self, state: &ThrottleState) {
        *self.inner.lock().unwrap() = state.clone();
    }
}

/// Fixed-window throttle decision — PURE logic, unit-tested.
///
/// Returns `true` when a delivery for `cat` at `now_ms` is permitted;
/// on permit, records the delivery into `state` (caller persists).
/// `immediate` categories always permit.
///
/// Window semantics: a delivery is allowed while `count < max` inside
/// `[window_start, window_start+window)`; the first delivery after the
/// window expires opens a fresh window.
pub fn throttle_allows(cat: Category, state: &mut ThrottleState, now_ms: i64) -> bool {
    let Some((window, max)) = cat.throttle() else {
        return true; // immediate — bypass, still ledger-recorded
    };
    let window_ms = window.as_millis() as i64;
    let key = cat.as_str().to_string();
    let w = state.windows.entry(key).or_default();
    if w.window_start_ms == 0 || now_ms - w.window_start_ms >= window_ms {
        // Open a new window.
        w.window_start_ms = now_ms;
        w.count = 0;
    }
    if w.count < max {
        w.count += 1;
        true
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// Dispatcher
// ---------------------------------------------------------------------------

/// Ledger sink — the daemon passes `hmcm_store::Store`; tests pass a
/// recorder. `record_notify` appends kind="notify" `{ts,category,
/// channel,rc}`; failures are swallowed by the dispatcher.
pub trait LedgerSink: Send + Sync {
    fn append_notify(&self, category: &str, channel: &str, rc: &str, extra: Value);
}

/// No-op sink (CLI `advise` path, tests without a store).
pub struct NullLedger;
impl LedgerSink for NullLedger {
    fn append_notify(&self, _c: &str, _ch: &str, _rc: &str, _e: Value) {}
}

/// Adapter over `hmcm_store::Store` — appends `kind="notify"` ledger
/// records (telemetry durability; notify is never authoritative).
pub struct StoreLedger {
    pub store: hmcm_store::Store,
}
impl LedgerSink for StoreLedger {
    fn append_notify(&self, category: &str, channel: &str, rc: &str, extra: Value) {
        let mut payload = Map::new();
        payload.insert(
            "ts".into(),
            json!(hmcm_core::Timestamp::now_wall().as_millis()),
        );
        payload.insert("category".into(), json!(category));
        payload.insert("channel".into(), json!(channel));
        payload.insert("rc".into(), json!(rc));
        if let Value::Object(o) = extra {
            for (k, v) in o {
                payload.insert(k, v);
            }
        }
        // Notification records are telemetry — never block the producer
        // on ledger failure; log and move on.
        if let Err(e) = self.store.ledger_append("notify", payload, false) {
            notify::hmcm_log(
                OsLogLevel::Fault,
                notify::categories::NOTIFY,
                &format!("notify ledger append failed: {e}"),
            );
        }
    }
}

/// The dispatcher. Cheap to clone (Arc internals); safe to call from any
/// subsystem — `dispatch` NEVER returns an error to the caller.
pub struct NotifyDispatcher {
    throttle: Box<dyn ThrottleStore>,
    ledger: Box<dyn LedgerSink>,
    /// Test hook: replaces osascript delivery (returns canned status).
    osascript_override: Option<Box<dyn Fn(&str, &str) -> DeliveryStatus + Send + Sync>>,
}

/// Outcome of one dispatch attempt (for tests / `advise` display).
#[derive(Clone, Debug)]
pub struct DispatchReport {
    pub category: Category,
    /// false ⇒ throttled — no channel was touched.
    pub delivered_attempted: bool,
    /// Per-channel rc strings recorded to the ledger.
    pub deliveries: Vec<(Channel, &'static str)>,
}

impl NotifyDispatcher {
    pub fn new(throttle: Box<dyn ThrottleStore>, ledger: Box<dyn LedgerSink>) -> Self {
        NotifyDispatcher {
            throttle,
            ledger,
            osascript_override: None,
        }
    }

    /// Build the production dispatcher: JSON throttle file at
    /// `<data_root>/notify-throttle.json` + store-backed ledger.
    pub fn production(store: hmcm_store::Store) -> Self {
        let path = crate::paths::notify_throttle_path();
        Self::new(
            Box::new(JsonThrottleStore::open(path)),
            Box::new(StoreLedger { store }),
        )
    }

    /// Test hook: inject a fake osascript delivery.
    #[cfg(test)]
    pub fn with_osascript_override(
        mut self,
        f: impl Fn(&str, &str) -> DeliveryStatus + Send + Sync + 'static,
    ) -> Self {
        self.osascript_override = Some(Box::new(f));
        self
    }

    /// Fire a notification for `cat`. Applies the S45 throttle (skip ⇒
    /// no channels touched, no ledger records), then delivers on each
    /// catalog channel, recording `{ts,category,channel,rc}` per attempt.
    ///
    /// NEVER fails the caller: every internal error is logged and
    /// ledger-recorded, then swallowed (S45 "never let notify block").
    pub fn dispatch(&self, cat: Category, title: &str, body: &str) -> DispatchReport {
        let now_ms = hmcm_core::Timestamp::now_wall().as_millis();
        let mut state = self.throttle.load();
        if !throttle_allows(cat, &mut state, now_ms) {
            // Throttled: do NOT persist — the window state didn't change
            // (throttle_allows only mutates on permit).
            return DispatchReport {
                category: cat,
                delivered_attempted: false,
                deliveries: vec![],
            };
        }
        self.throttle.save(&state);

        let mut report = DispatchReport {
            category: cat,
            delivered_attempted: true,
            deliveries: vec![],
        };
        for &ch in cat.channels() {
            let rc = self.deliver(ch, cat, title, body);
            self.ledger
                .append_notify(cat.as_str(), ch.as_str(), rc, json!({}));
            report.deliveries.push((ch, rc));
        }
        report
    }

    /// Deliver on one channel; returns the rc string for the ledger.
    /// osascript rc!=0/timeout ⇒ warn ledger entry via os_log, never
    /// propagated (§45 / E3.7 contract).
    fn deliver(&self, ch: Channel, cat: Category, title: &str, body: &str) -> &'static str {
        match ch {
            Channel::Osascript => {
                let status = match &self.osascript_override {
                    Some(f) => f(title, body),
                    None => notify::osascript_notify(title, body),
                };
                match status {
                    DeliveryStatus::Delivered => "delivered",
                    DeliveryStatus::Denied => {
                        notify::hmcm_log(
                            OsLogLevel::Error,
                            notify::categories::NOTIFY,
                            &format!("osascript denied for {}: {title}", cat.as_str()),
                        );
                        "denied"
                    }
                    DeliveryStatus::Unknown => {
                        notify::hmcm_log(
                            OsLogLevel::Default,
                            notify::categories::NOTIFY,
                            &format!("osascript unknown rc for {}: {title}", cat.as_str()),
                        );
                        "unknown"
                    }
                }
            }
            Channel::CliList => {
                // No push — the notification is already in the ledger;
                // `hmcm advise` surfaces pending items. Record rc only.
                "listed"
            }
            Channel::OsLog
            | Channel::OsLogInfo
            | Channel::OsLogWarn
            | Channel::OsLogError
            | Channel::OsLogFault => {
                let level = match ch {
                    Channel::OsLogInfo => OsLogLevel::Info,
                    Channel::OsLogWarn => OsLogLevel::Default, // warn-level → default/os_log
                    Channel::OsLogError => OsLogLevel::Error,
                    Channel::OsLogFault => OsLogLevel::Fault,
                    _ => cat.log_level(),
                };
                notify::hmcm_log(
                    level,
                    notify::categories::NOTIFY,
                    &format!("[{title}] {body}"),
                );
                "logged"
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Default)]
    struct RecLedger {
        records: Mutex<Vec<(String, String, String)>>,
    }
    impl LedgerSink for RecLedger {
        fn append_notify(&self, c: &str, ch: &str, rc: &str, _e: Value) {
            self.records
                .lock()
                .unwrap()
                .push((c.to_string(), ch.to_string(), rc.to_string()));
        }
    }

    fn dispatcher() -> (NotifyDispatcher, Arc<RecLedger>) {
        let ledger = Arc::new(RecLedger::default());
        // LedgerSink isn't object-safe-cloneable; wrap Arc in adapter.
        struct ArcLedger(Arc<RecLedger>);
        impl LedgerSink for ArcLedger {
            fn append_notify(&self, c: &str, ch: &str, rc: &str, e: Value) {
                self.0.append_notify(c, ch, rc, e);
            }
        }
        (
            NotifyDispatcher::new(
                Box::new(MemThrottleStore::default()),
                Box::new(ArcLedger(ledger.clone())),
            ),
            ledger,
        )
    }

    #[test]
    fn catalog_has_all_eight_categories_with_exact_throttles() {
        let cases = [
            (Category::CriticalFree, Some(3600), 1),
            (Category::ForecastWarn, Some(3600), 4),
            (Category::PlanReady, Some(3600), 1),
            (Category::ExecSummary, Some(4 * 3600), 1),
            (Category::Degraded, Some(3600), 1),
        ];
        for (cat, win, max) in cases {
            let (w, m) = cat.throttle().unwrap();
            assert_eq!(w.as_secs(), win.unwrap());
            assert_eq!(m, max);
        }
        for cat in [
            Category::RegretDetected,
            Category::ModeChange,
            Category::SelfFault,
        ] {
            assert_eq!(cat.throttle(), None, "{} must be immediate", cat.as_str());
        }
        assert_eq!(
            Category::parse("critical_free"),
            Some(Category::CriticalFree)
        );
        assert_eq!(Category::parse("nope"), None);
    }

    #[test]
    fn throttle_fixed_window_math() {
        let mut st = ThrottleState::default();
        let cat = Category::CriticalFree; // 1/hr
        assert!(throttle_allows(cat, &mut st, 1_000));
        assert!(!throttle_allows(cat, &mut st, 2_000)); // same window, count=max
                                                        // window is 3600s = 3_600_000 ms
        assert!(throttle_allows(cat, &mut st, 1_000 + 3_600_000)); // new window
                                                                   // forecast_warn allows 4/hr
        let mut st2 = ThrottleState::default();
        let fw = Category::ForecastWarn;
        for i in 0..4 {
            assert!(throttle_allows(fw, &mut st2, 1000 + i), "perm {i}");
        }
        assert!(!throttle_allows(fw, &mut st2, 5000));
        // immediate always allows
        assert!(throttle_allows(Category::SelfFault, &mut st2, 1));
        assert!(throttle_allows(Category::SelfFault, &mut st2, 2));
    }

    #[test]
    fn dispatch_records_ledger_per_channel_and_throttles() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        let (d, ledger) = dispatcher();
        let d = d.with_osascript_override(move |_t, _b| {
            calls2.fetch_add(1, Ordering::SeqCst);
            DeliveryStatus::Delivered
        });

        // critical_free: osascript + os_log_error → 2 ledger records
        let r1 = d.dispatch(Category::CriticalFree, "disk", "critical");
        assert!(r1.delivered_attempted);
        assert_eq!(r1.deliveries.len(), 2);
        let recs = ledger.records.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert!(recs.iter().all(|(c, _, _)| c == "critical_free"));
        assert!(recs.iter().any(|(_, ch, _)| ch == "osascript"));
        assert!(recs.iter().any(|(_, ch, _)| ch == "os_log"));
        drop(recs);

        // second dispatch within the hour → throttled, no new records,
        // osascript NOT invoked again.
        let before = calls.load(Ordering::SeqCst);
        let r2 = d.dispatch(Category::CriticalFree, "disk", "critical");
        assert!(!r2.delivered_attempted);
        assert_eq!(calls.load(Ordering::SeqCst), before);
        assert_eq!(ledger.records.lock().unwrap().len(), 2);

        // immediate category bypasses throttle entirely.
        let r3 = d.dispatch(Category::ModeChange, "mode", "observe→enforce");
        assert!(r3.delivered_attempted);
    }

    #[test]
    fn osascript_failure_never_blocks_and_is_recorded() {
        let (d, ledger) = dispatcher();
        let d = d.with_osascript_override(|_t, _b| DeliveryStatus::Denied);
        let r = d.dispatch(Category::SelfFault, "fault", "breaker trip");
        assert!(r.deliveries.iter().any(|(_, rc)| *rc == "denied"));
        let recs = ledger.records.lock().unwrap();
        assert!(recs
            .iter()
            .any(|(_, ch, rc)| ch == "osascript" && rc == "denied"));
    }

    #[test]
    fn throttle_state_survives_via_store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify-throttle.json");
        {
            let store = JsonThrottleStore::open(path.clone());
            let mut st = store.load();
            assert!(throttle_allows(Category::PlanReady, &mut st, 42));
            store.save(&st);
        }
        // "restart": new store over same file sees the consumed window.
        let store2 = JsonThrottleStore::open(path);
        let mut st2 = store2.load();
        assert!(!throttle_allows(Category::PlanReady, &mut st2, 43));
        assert!(throttle_allows(
            Category::PlanReady,
            &mut st2,
            43 + 3_600_000
        ));
    }
}
