//! §26.3 hook-shim IPC handlers: `lease_scan` + `lease_release_candidate`
//! (bead 7uf shim surface; spec §14.2 / §26.3 / §26.4).
//!
//! These commands arrive from agent hook shims over `hmcm.sock`:
//!
//! - `lease_scan` — SessionStart / WorktreeCreate|Remove send a scan
//!   HINT: "refresh lease/worktree inventory under `path`". The daemon
//!   owns the ≥60s debounce (hook events can be hyperactive); the actual
//!   inventory refresh is delegated to a [`ScanHintSink`] the daemon
//!   wires to its scan/worktree pipeline. This module NEVER scans inline.
//! - `lease_release_candidate` — SessionEnd sends a CANDIDATE, not a
//!   release order. The daemon cross-checks each of the session's leases
//!   against live registries ([`LeaseManager::cross_check`] /
//!   [`RegistryProbe`]) and releases ONLY leases probed `NotFound`.
//!   `Live` keeps the lease; `Unknown` keeps it too — fail-closed: a
//!   stale SessionEnd or an unreadable registry must never drop a lease
//!   still legitimately in use (§26.3 "stale payload ≠ release").
//!
//! ## Fail-closed contract
//!
//! Every handler refuses with an error (never a silent ok) when:
//! - the [`LeaseManager`] mutex is poisoned or the store is degraded
//!   ([`LeaseManager::store_degraded`] — lease evidence untrustworthy);
//! - args are malformed (`E_ARG`).
//!
//! ## Wire-type decoupling
//!
//! `ipc.rs` lives in the BINARY crate (`main.rs`), while this module is
//! in the `hmcm` lib — handlers therefore speak `serde_json::Value` +
//! [`HandlerError`] instead of `Request`/`IpcError`. Post-e4h hookup in
//! `DaemonDispatcher::handle` is one arm:
//!
//! ```ignore
//! "lease_scan" | "lease_release_candidate" => self.lease_ipc
//!     .handle(&req.cmd, &req.args)
//!     .map_err(|e| IpcError::protocol(&e.code, e.message)),
//! ```
//!
//! `lease_ipc` must be a LONG-LIVED field — the debounce table lives in
//! the handler, so constructing per call would reset it.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use hmcm_core::clock::SharedClock;

use crate::agent::manager::{canon_path, LeaseManager};
use crate::agent::probe::ProbeResult;

/// Scan-hint debounce window (spec §26.3: daemon owns ≥60s debounce —
/// same cadence as `leases.heartbeat_debounce_secs` default).
const SCAN_HINT_DEBOUNCE: Duration = Duration::from_secs(60);

// Wire codes (mirror `ipc::codes` + the daemon's `HMCMM-L001` lease-error
// convention — duplicated here because `ipc` is binary-crate only).
pub mod codes {
    pub const E_ARG: &str = "E_ARG";
    pub const HMCMM_4001: &str = "HMCMM-4001";
}
/// Lease-domain failure code (same value daemon.rs uses for `LeaseError`).
pub const ERR_LEASE: &str = "HMCMM-L001";

/// Handler failure carrying the wire `{code,message}` pair. The daemon
/// maps this onto `IpcError::protocol` verbatim.
#[derive(Clone, Debug)]
pub struct HandlerError {
    pub code: String,
    pub message: String,
}

impl HandlerError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        HandlerError {
            code: code.to_string(),
            message: message.into(),
        }
    }
}
impl fmt::Display for HandlerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for HandlerError {}

fn lease_err(msg: impl Into<String>) -> HandlerError {
    HandlerError::new(ERR_LEASE, msg)
}
fn arg_err(msg: impl Into<String>) -> HandlerError {
    HandlerError::new(codes::E_ARG, msg)
}

// ---------------------------------------------------------------------------
// Scan-hint surface
// ---------------------------------------------------------------------------

/// Inventory scope a `lease_scan` asks the daemon to refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanScope {
    /// `scope:"cwd"` — SessionStart: refresh inventory under the session cwd.
    Cwd,
    /// `scope:"worktree_inventory"` — WorktreeCreate/Remove: refresh the
    /// worktree inventory rooted at `path` (ties to the E7 worktree pipeline).
    WorktreeInventory,
}

impl ScanScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanScope::Cwd => "cwd",
            ScanScope::WorktreeInventory => "worktree_inventory",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "cwd" => Some(ScanScope::Cwd),
            "worktree_inventory" => Some(ScanScope::WorktreeInventory),
            _ => None,
        }
    }
}

/// One accepted scan hint, forwarded to the daemon's inventory pipeline.
#[derive(Clone, Debug)]
pub struct ScanHint {
    pub scope: ScanScope,
    /// Canonicalized hint root (`path` arg).
    pub root: PathBuf,
    pub owner: String,
    pub session_id: Option<String>,
    /// Hook event that produced the hint (`SessionStart`, `WorktreeCreate`, …).
    pub event: Option<String>,
}

/// Where accepted scan hints go. The daemon wires this to whatever
/// refreshes lease/worktree inventory (scan worker, worktree collector —
/// E7); until then [`NoopScanSink`] records nothing and `lease_scan`
/// still answers honestly (`accepted:true` — the sink is advisory).
pub trait ScanHintSink: Send + Sync {
    fn on_scan_hint(&self, hint: &ScanHint);
}

/// Default sink: drop hints. Used until the inventory pipeline lands.
pub struct NoopScanSink;
impl ScanHintSink for NoopScanSink {
    fn on_scan_hint(&self, _hint: &ScanHint) {}
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// Stateful handler for the §26.3 lease IPC commands. Owns the scan-hint
/// debounce table; shares the daemon's [`LeaseManager`] (same
/// `Arc<Mutex<..>>` the sweeper and other lease cmds use).
pub struct LeaseIpcHandlers {
    leases: Arc<Mutex<LeaseManager>>,
    scan: Arc<dyn ScanHintSink>,
    clock: SharedClock,
    /// Debounce anchors: `scope|owner|session|canon(root)` → last-accepted
    /// mono ms. Entries are overwritten in place; stale keys are harmless
    /// (bounded by distinct hook roots).
    scan_seen: Mutex<HashMap<String, u64>>,
}

impl LeaseIpcHandlers {
    pub fn new(
        leases: Arc<Mutex<LeaseManager>>,
        scan: Arc<dyn ScanHintSink>,
        clock: SharedClock,
    ) -> Self {
        LeaseIpcHandlers {
            leases,
            scan,
            clock,
            scan_seen: Mutex::new(HashMap::new()),
        }
    }

    /// Convenience: [`NoopScanSink`] wiring for tests/early daemon. Pass
    /// the same clock the `LeaseManager` was built with.
    pub fn with_noop_sink(leases: Arc<Mutex<LeaseManager>>, clock: SharedClock) -> Self {
        Self::new(leases, Arc::new(NoopScanSink), clock)
    }

    /// Dispatch entry mirroring `CommandHandler::handle` shape — the
    /// daemon delegates both cmds through this one call.
    pub fn handle(&self, cmd: &str, args: &Value) -> Result<Value, HandlerError> {
        match cmd {
            "lease_scan" => self.lease_scan(args),
            "lease_release_candidate" => self.lease_release_candidate(args),
            _ => Err(HandlerError::new(
                codes::HMCMM_4001,
                format!("unknown command: {cmd}"),
            )),
        }
    }

    /// True for the commands this handler owns (dispatch routing aid).
    pub fn handles(cmd: &str) -> bool {
        matches!(cmd, "lease_scan" | "lease_release_candidate")
    }

    fn lock_leases(&self) -> Result<std::sync::MutexGuard<'_, LeaseManager>, HandlerError> {
        self.leases
            .lock()
            .map_err(|_| lease_err("lease manager mutex poisoned — refusing lease IPC"))
    }

    fn degraded_err(&self) -> HandlerError {
        lease_err("lease store degraded — lease evidence untrustworthy (fail-closed)")
    }

    // -- lease_scan ---------------------------------------------------------

    /// `lease_scan` — accept a debounced inventory-refresh hint.
    ///
    /// Args (shim §26.3): `path` (required string), `scope` ∈
    /// {`cwd`,`worktree_inventory`} (default `cwd`), `owner`/`agent`,
    /// `session_id`, `event`, `debounce` (default ON — the daemon owns
    /// the ≥60s window; `debounce:false` is an explicit opt-out).
    pub fn lease_scan(&self, args: &Value) -> Result<Value, HandlerError> {
        let path_s = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| arg_err("lease_scan: path (string) required"))?;
        let scope_s = args.get("scope").and_then(Value::as_str).unwrap_or("cwd");
        let scope = ScanScope::parse(scope_s)
            .ok_or_else(|| arg_err(format!("lease_scan: unknown scope {scope_s:?}")))?;
        let root = canon_path(Path::new(path_s));
        let owner = args
            .get("owner")
            .or_else(|| args.get("agent"))
            .and_then(Value::as_str)
            .unwrap_or("hook")
            .to_string();
        let session_id = args
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        let event = args.get("event").and_then(Value::as_str).map(str::to_string);
        let debounce = args.get("debounce").and_then(Value::as_bool) != Some(false);

        // Fail-closed BEFORE accepting: degraded store ⇒ lease evidence
        // untrustworthy ⇒ refuse rather than pretend inventory is fresh.
        let covering = {
            let mgr = self.lock_leases()?;
            if mgr.store_degraded() {
                return Err(self.degraded_err());
            }
            mgr.leases_for_path(&root).len()
        };

        let key = format!(
            "{}|{}|{}|{}",
            scope.as_str(),
            owner,
            session_id.as_deref().unwrap_or(""),
            root.display()
        );
        let now = self.clock.mono_ms();
        let mut seen = self
            .scan_seen
            .lock()
            .map_err(|_| lease_err("scan debounce state poisoned"))?;

        if debounce {
            if let Some(last) = seen.get(&key) {
                let elapsed = now.saturating_sub(*last);
                if elapsed < SCAN_HINT_DEBOUNCE.as_millis() as u64 {
                    let retry = (SCAN_HINT_DEBOUNCE.as_millis() as u64).saturating_sub(elapsed);
                    return Ok(json!({
                        "accepted": false,
                        "debounced": true,
                        "scope": scope.as_str(),
                        "path": root,
                        "retry_after_ms": retry,
                    }));
                }
            }
            seen.insert(key, now);
        }
        drop(seen);

        self.scan.on_scan_hint(&ScanHint {
            scope,
            root: root.clone(),
            owner,
            session_id,
            event,
        });

        Ok(json!({
            "accepted": true,
            "debounced": false,
            "scope": scope.as_str(),
            "path": root,
            "covering_leases": covering,
            "debounce_ms": SCAN_HINT_DEBOUNCE.as_millis() as u64,
        }))
    }

    // -- lease_release_candidate --------------------------------------------

    /// `lease_release_candidate` — SessionEnd flow (§26.3).
    ///
    /// Args (shim `lease_args`): `owner`/`agent` + `session_id` required;
    /// `path` is informational (SessionEnd covers the whole session —
    /// leases may span worktrees beyond `cwd`).
    ///
    /// Verification per candidate lease via [`LeaseManager::cross_check`]:
    /// - `ProbeResult::Live`     → kept (registry says session alive);
    /// - `ProbeResult::NotFound` → released (verified dead);
    /// - `ProbeResult::Unknown`  → kept (fail-closed: cannot prove death).
    pub fn lease_release_candidate(&self, args: &Value) -> Result<Value, HandlerError> {
        let owner = args
            .get("owner")
            .or_else(|| args.get("agent"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| arg_err("lease_release_candidate: owner required"))?;
        let session = args
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| arg_err("lease_release_candidate: session_id required"))?;
        let cwd = args.get("path").and_then(Value::as_str).map(PathBuf::from);

        let mut mgr = self.lock_leases()?;
        if mgr.store_degraded() {
            return Err(self.degraded_err());
        }

        // Session's live leases (any path — SessionEnd is session-scoped).
        let candidates: Vec<_> = mgr
            .all_entries()
            .into_iter()
            .filter(|e| {
                !e.is_released()
                    && e.key().owner == owner
                    && e.key().session_id == session
            })
            .collect();

        let mut released = Vec::new();
        let mut kept_live = Vec::new();
        let mut kept_unknown = Vec::new();
        for cand in &candidates {
            match mgr.cross_check(&cand.lease_id) {
                Some(ProbeResult::Live { .. }) => kept_live.push(cand.lease_id.clone()),
                Some(ProbeResult::NotFound) => {
                    // Verified dead: release exactly this lease's slot.
                    mgr.release(owner, Some(session), Some(&cand.lease.path));
                    released.push(cand.lease_id.clone());
                }
                // Unknown/None → cannot prove the session is gone → keep.
                _ => kept_unknown.push(cand.lease_id.clone()),
            }
        }

        Ok(json!({
            "session_id": session,
            "owner": owner,
            "cwd": cwd,
            "candidates": candidates.len(),
            "released": released,
            "kept_live": kept_live,
            "kept_unknown": kept_unknown,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::config::LeaseConfig;
    use crate::agent::manager::AcquireRequest;
    use crate::agent::probe::{NoopProbe, RegistryProbe};
    use crate::agent::store::{LeaseStore, MemoryLeaseStore, PersistedLease};
    use hmcm_core::clock::SystemClock;
    use hmcm_core::lease::{Lease, LeaseKind, RegistryKind};
    use hmcm_testkit::ManualClock;
    use std::sync::Arc;

    // -- test doubles --------------------------------------------------------

    #[derive(Default)]
    struct RecordingSink {
        hints: Mutex<Vec<ScanHint>>,
    }
    impl ScanHintSink for RecordingSink {
        fn on_scan_hint(&self, hint: &ScanHint) {
            self.hints.lock().unwrap().push(hint.clone());
        }
    }

    struct FixedProbe(ProbeResult);
    impl RegistryProbe for FixedProbe {
        fn probe(&self, _l: &Lease) -> ProbeResult {
            self.0.clone()
        }
    }

    /// Store whose load_all always fails → manager boots degraded.
    struct FailStore;
    impl LeaseStore for FailStore {
        fn load_all(&self) -> Result<Vec<PersistedLease>, String> {
            Err("disk on fire".into())
        }
        fn upsert(&self, _r: &PersistedLease) -> Result<(), String> {
            Ok(())
        }
        fn remove(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
    }

    // -- fixtures ------------------------------------------------------------

    fn clock() -> (SharedClock, Arc<ManualClock>) {
        let mc = Arc::new(ManualClock::new(1_000_000, 1_700_000_000_000));
        (mc.clone() as SharedClock, mc)
    }

    fn mgr_with(
        probe: Arc<dyn RegistryProbe>,
        store: Arc<dyn LeaseStore>,
    ) -> (LeaseManager, SharedClock) {
        let (c, _mc) = clock();
        (
            LeaseManager::new(LeaseConfig::default(), c.clone(), store, probe),
            c,
        )
    }

    fn handlers(
        mgr: LeaseManager,
        clock: SharedClock,
    ) -> (LeaseIpcHandlers, Arc<Mutex<LeaseManager>>, Arc<RecordingSink>) {
        let leases = Arc::new(Mutex::new(mgr));
        let sink = Arc::new(RecordingSink::default());
        let h = LeaseIpcHandlers::new(leases.clone(), sink.clone(), clock);
        (h, leases, sink)
    }

    fn acquire(m: &mut LeaseManager, path: &str, owner: &str, session: &str) {
        m.acquire(AcquireRequest {
            path: PathBuf::from(path),
            owner: owner.into(),
            session_id: Some(session.into()),
            kind: LeaseKind::AgentSession,
            agent_meta: None,
        })
        .unwrap();
    }

    // -- lease_scan ----------------------------------------------------------

    #[test]
    fn scan_accepted_forwards_hint_to_sink() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, sink) = handlers(mgr, c);
        let r = h
            .lease_scan(&json!({"path": "/repo", "owner": "devin", "session_id": "s1",
                                "agent": "devin", "event": "SessionStart", "scope": "cwd"}))
            .unwrap();
        assert_eq!(r["accepted"], true);
        assert_eq!(r["scope"], "cwd");
        let hints = sink.hints.lock().unwrap();
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].scope, ScanScope::Cwd);
        assert_eq!(hints[0].owner, "devin");
        assert_eq!(hints[0].session_id.as_deref(), Some("s1"));
        assert_eq!(hints[0].event.as_deref(), Some("SessionStart"));
    }

    #[test]
    fn scan_debounced_within_60s_then_accepted() {
        let mc = Arc::new(ManualClock::new(1_000_000, 1_700_000_000_000));
        let c = mc.clone() as SharedClock;
        let mgr = LeaseManager::in_memory(LeaseConfig::default(), c.clone());
        let (h, _l, sink) = handlers(mgr, c);
        let args = || {
            json!({"path": "/repo", "owner": "devin", "session_id": "s1", "scope": "cwd"})
        };
        assert_eq!(
            h.lease_scan(&args()).unwrap()["accepted"],
            true
        );

        // Same session+root inside the window → debounced, no sink call.
        let r = h.lease_scan(&args()).unwrap();
        assert_eq!(r["accepted"], false);
        assert_eq!(r["debounced"], true);
        assert!(r["retry_after_ms"].as_u64().unwrap() > 0);
        assert_eq!(sink.hints.lock().unwrap().len(), 1);

        // Different session same root → independent debounce key → accepted.
        let other =
            json!({"path": "/repo", "owner": "devin", "session_id": "s2", "scope": "cwd"});
        assert_eq!(
            h.lease_scan(&other).unwrap()["accepted"],
            true
        );

        // After the window the original key accepts again.
        mc.advance(61_000);
        assert_eq!(
            h.lease_scan(&args()).unwrap()["accepted"],
            true
        );
        assert_eq!(sink.hints.lock().unwrap().len(), 3);
    }

    #[test]
    fn scan_scope_worktree_inventory_routes() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, sink) = handlers(mgr, c);
        let r = h
            .lease_scan(&json!({"path": "/repo/.wt/feature", "owner": "claude",
                                "session_id": "c1", "event": "WorktreeCreate",
                                "scope": "worktree_inventory"}))
            .unwrap();
        assert_eq!(r["scope"], "worktree_inventory");
        assert_eq!(
            sink.hints.lock().unwrap()[0].scope,
            ScanScope::WorktreeInventory
        );
    }

    #[test]
    fn scan_debounce_false_opt_out() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, sink) = handlers(mgr, c);
        let args = || {
            json!({"path": "/repo", "owner": "devin", "session_id": "s1",
                   "scope": "cwd", "debounce": false})
        };
        assert_eq!(
            h.lease_scan(&args()).unwrap()["accepted"],
            true
        );
        assert_eq!(
            h.lease_scan(&args()).unwrap()["accepted"],
            true
        );
        assert_eq!(sink.hints.lock().unwrap().len(), 2);
    }

    #[test]
    fn scan_malformed_args_rejected() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, _s) = handlers(mgr, c);
        for bad in [
            json!({"owner": "devin"}),                        // no path
            json!({"path": 42}),                             // path not string
            json!({"path": "/x", "scope": "bogus"}),         // bad scope
        ] {
            let e = h.lease_scan(&bad).unwrap_err();
            assert_eq!(e.code.as_str(), codes::E_ARG);
        }
    }

    // -- lease_release_candidate ----------------------------------------------

    #[test]
    fn release_candidate_unknown_probe_keeps_everything() {
        // NoopProbe → Unknown → fail-closed: nothing released.
        let (mut mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        acquire(&mut mgr, "/a", "devin", "s1");
        acquire(&mut mgr, "/b", "devin", "s1");
        acquire(&mut mgr, "/a", "devin", "other-session");
        let (h, _l, _s) = handlers(mgr, c);
        let r = h
            .lease_release_candidate(&json!({"path": "/a", "owner": "devin",
                                             "session_id": "s1", "agent": "devin",
                                             "event": "SessionEnd", "kind": "AgentSession"}))
            .unwrap();
        assert_eq!(r["candidates"], 2);
        assert_eq!(r["released"].as_array().unwrap().len(), 0);
        assert_eq!(r["kept_unknown"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn release_candidate_not_found_probe_releases_only_that_session() {
        let probe: Arc<dyn RegistryProbe> = Arc::new(FixedProbe(ProbeResult::NotFound));
        let (mut mgr, c) = mgr_with(probe, Arc::new(MemoryLeaseStore::new()));
        acquire(&mut mgr, "/a", "devin", "s1");
        acquire(&mut mgr, "/b", "devin", "s1");
        acquire(&mut mgr, "/a", "devin", "s2"); // different session — untouched
        let (h, leases, _s) = handlers(mgr, c);
        let r = h
            .lease_release_candidate(&json!({"path": "/a", "owner": "devin",
                                             "session_id": "s1"}))
            .unwrap();
        assert_eq!(r["candidates"], 2);
        assert_eq!(r["released"].as_array().unwrap().len(), 2);
        let m = leases.lock().unwrap();
        let live: Vec<_> = m
            .all_entries()
            .into_iter()
            .filter(|e| !e.is_released())
            .map(|e| e.lease.session_id.clone().unwrap())
            .collect();
        assert_eq!(live, vec!["s2".to_string()]);
    }

    #[test]
    fn release_candidate_live_probe_keeps_lease() {
        let probe: Arc<dyn RegistryProbe> = Arc::new(FixedProbe(ProbeResult::Live {
            registry: RegistryKind::DevinSessionsDb,
        }));
        let (mut mgr, c) = mgr_with(probe, Arc::new(MemoryLeaseStore::new()));
        acquire(&mut mgr, "/a", "devin", "s1");
        let (h, _l, _s) = handlers(mgr, c);
        let r = h
            .lease_release_candidate(&json!({"owner": "devin", "session_id": "s1"}))
            .unwrap();
        assert_eq!(r["released"].as_array().unwrap().len(), 0);
        assert_eq!(r["kept_live"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn release_candidate_malformed_args_rejected() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, _s) = handlers(mgr, c);
        for bad in [
            json!({"session_id": "s1"}),                    // no owner
            json!({"owner": "devin"}),                      // no session_id
            json!({"owner": "", "session_id": "s1"}),       // empty owner
            json!({"owner": "devin", "session_id": ""}),    // empty session
        ] {
            let e = h.lease_release_candidate(&bad).unwrap_err();
            assert_eq!(e.code.as_str(), codes::E_ARG);
        }
    }

    // -- fail-closed -----------------------------------------------------------

    #[test]
    fn degraded_store_refuses_both_commands() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(FailStore));
        assert!(mgr.store_degraded());
        let (h, _l, _s) = handlers(mgr, c);
        let e = h.handle("lease_scan", &json!({"path": "/x"})).unwrap_err();
        assert_eq!(e.code.as_str(), ERR_LEASE);
        let e = h
            .handle(
                "lease_release_candidate",
                &json!({"owner": "devin", "session_id": "s1"}),
            )
            .unwrap_err();
        assert_eq!(e.code.as_str(), ERR_LEASE);
    }

    #[test]
    fn poisoned_mutex_refuses_commands() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let leases = Arc::new(Mutex::new(mgr));
        let sink = Arc::new(RecordingSink::default());
        let h = LeaseIpcHandlers::new(leases.clone(), sink, c);
        // Poison the mutex: panic while holding the guard.
        let l2 = leases.clone();
        let _ = std::panic::catch_unwind(move || {
            let _g = l2.lock().unwrap();
            panic!("poison");
        });
        assert!(leases.lock().is_err());
        let e = h.handle("lease_scan", &json!({"path": "/x"})).unwrap_err();
        assert_eq!(e.code.as_str(), ERR_LEASE);
        let e = h
            .handle(
                "lease_release_candidate",
                &json!({"owner": "devin", "session_id": "s1"}),
            )
            .unwrap_err();
        assert_eq!(e.code.as_str(), ERR_LEASE);
    }

    #[test]
    fn handle_dispatch_and_unknown_cmd() {
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, _s) = handlers(mgr, c);
        assert!(LeaseIpcHandlers::handles("lease_scan"));
        assert!(LeaseIpcHandlers::handles("lease_release_candidate"));
        assert!(!LeaseIpcHandlers::handles("lease_acquire"));
        let e = h.handle("bogus", &json!({})).unwrap_err();
        assert_eq!(e.code.as_str(), codes::HMCMM_4001);
        // End-to-end through handle(): shim-shaped SessionEnd payload.
        let r = h
            .handle(
                "lease_release_candidate",
                &json!({"path": "/repo", "owner": "devin", "session_id": "s9",
                        "agent": "devin", "event": "SessionEnd", "kind": "AgentSession"}),
            )
            .unwrap();
        assert_eq!(r["candidates"], 0);
    }

    #[test]
    fn scan_does_not_require_existing_path() {
        // canon_path lexical-fallback: hint on a not-yet-created dir works.
        let (mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        let (h, _l, sink) = handlers(mgr, c);
        let r = h
            .lease_scan(&json!({"path": "/definitely/not/here"}))
            .unwrap();
        assert_eq!(r["accepted"], true);
        assert_eq!(sink.hints.lock().unwrap().len(), 1);
    }

    #[test]
    fn scan_reports_covering_leases() {
        let (mut mgr, c) = mgr_with(Arc::new(NoopProbe), Arc::new(MemoryLeaseStore::new()));
        acquire(&mut mgr, "/repo", "devin", "s1");
        let (h, _l, _s) = handlers(mgr, c);
        let r = h
            .lease_scan(&json!({"path": "/repo/sub/dir", "owner": "devin",
                                "session_id": "s2"}))
            .unwrap();
        // /repo lease covers the descendant query path.
        assert_eq!(r["covering_leases"], 1);
    }

    #[test]
    fn system_clock_smoke() {
        // SystemClock is what the daemon will pass at startup.
        let mgr = LeaseManager::in_memory(
            LeaseConfig::default(),
            Arc::new(SystemClock::new()),
        );
        let leases = Arc::new(Mutex::new(mgr));
        let h =
            LeaseIpcHandlers::with_noop_sink(leases, Arc::new(SystemClock::new()));
        let r = h.lease_scan(&json!({"path": "/tmp"})).unwrap();
        assert_eq!(r["accepted"], true);
    }
}
