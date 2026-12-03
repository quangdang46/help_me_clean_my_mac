//! Minimal daemon bootstrap (bead baz scope; GAP(e4h): the full process
//! model — scheduler, exec-worker, scan-worker thread topology, FSEvents
//! supervision, lease sweeper — is owned by the e4h bead and NOT
//! implemented here).
//!
//! What this DOES provide (the infrastructure the other beads need):
//! 1. single-instance flock (`instance.rs`, §13.3);
//! 2. private data dirs (0700) + Store open (journal/ledger/db);
//! 3. PAL construction (`hmcm_macos::pal::MacOsPal::new()`);
//! 4. IPC unix-socket server with getpeereid auth + backpressure
//!    (`ipc.rs`, §25.2);
//! 5. a command dispatcher covering the IPC surface — commands whose
//!    backends belong to other beads (scan/exec/leases/policy store)
//!    return `E_CAP` with a GAP pointer rather than pretending;
//! 6. graceful shutdown on SIGTERM/SIGINT + IPC `shutdown` cmd:
//!    stop accepting → drain briefly → `launchctl bootout` self
//!    (REQUIRED — KeepAlive=true would respawn a plain exit(0), §40) →
//!    exit 0.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::ipc::{self, codes, CommandHandler, EventBus, IpcError, Request};
use crate::notify_dispatch::NotifyDispatcher;

/// Shared daemon state passed to the IPC dispatcher.
pub struct DaemonState {
    pub store: hmcm_store::Store,
    pub pal: hmcm_core::traits::Pal,
    pub notify: NotifyDispatcher,
    pub started: std::time::Instant,
    pub mode: Arc<AtomicU8>, // 0=observe 1=canary 2=enforce 3=fallback_safe (GAP: real machine is uh1/e11)
    pub shutdown: Arc<tokio::sync::Notify>,
    pub instance: crate::instance::InstanceLock,
    pub data_root: PathBuf,
}

/// Minimal mode encoding until E11's state machine lands.
pub mod mode_codes {
    pub const OBSERVE: u8 = 0;
    pub const CANARY: u8 = 1;
    pub const ENFORCE: u8 = 2;
    pub const FALLBACK_SAFE: u8 = 3;
}

impl DaemonState {
    fn mode_str(&self) -> &'static str {
        match self.mode.load(Ordering::Relaxed) {
            mode_codes::CANARY => "canary",
            mode_codes::ENFORCE => "enforce",
            mode_codes::FALLBACK_SAFE => "fallback_safe",
            _ => "observe",
        }
    }
}

/// IPC command dispatcher. Routes what exists; returns E_CAP for
/// commands owned by not-yet-landed beads (e4h scheduler, exec, leases).
struct DaemonDispatcher {
    state: Arc<DaemonState>,
    events: EventBus,
}

/// Commands this minimal daemon actually answers meaningfully.
/// Everything else in `ipc::COMMANDS` → `E_CAP` (capability not yet
/// wired — honest error, not a stub pretending to work).
const IMPLEMENTED: &[&str] = &[
    "status",
    "doctor",
    "ledger_tail",
    "ledger_stats",
    "journal_tail",
    "config_get",
    "policy_get",
    "policy_set_mode",
    "shutdown",
];

impl CommandHandler for DaemonDispatcher {
    fn handle(&self, req: &Request) -> Result<Value, IpcError> {
        match req.cmd.as_str() {
            "status" => Ok(self.status()),
            "doctor" => {
                let deep = req.args.get("deep").and_then(Value::as_bool).unwrap_or(false)
                    || req.args.get("fix").and_then(Value::as_bool).unwrap_or(false);
                let mut report = crate::doctor::collect(deep);
                if deep {
                    report.checks.extend(crate::doctor::collect_deep_extras());
                }
                serde_json::to_value(&report)
                    .map_err(|e| IpcError::Frame(format!("doctor serialize: {e}")))
            }
            "ledger_tail" => self.ledger_tail(req),
            "ledger_stats" => self.ledger_stats(),
            "journal_tail" => self.journal_tail(req),
            "config_get" => self.config_get(req),
            "policy_get" => self.policy_get(),
            "policy_set_mode" => self.policy_set_mode(req),
            "shutdown" => {
                // Ack first, then trigger graceful stop.
                self.state.shutdown.notify_one();
                Ok(json!({"draining": true, "timeout_secs": 30}))
            }
            cmd if IMPLEMENTED.contains(&cmd) => unreachable!("implemented cmd {cmd} handled above"),
            _ => Err(IpcError::protocol(
                codes::E_CAP,
                format!("command '{}' not yet available in this build", req.cmd),
            )
            .with_hint("capability pending: scheduler/exec/lease beads (e4h et al.)")),
        }
    }
}

impl DaemonDispatcher {
    fn status(&self) -> Value {
        let s = &self.state;
        json!({
            "daemon": {
                "pid": std::process::id(),
                "uptime_secs": s.started.elapsed().as_secs(),
                "mode": s.mode_str(),
                "version": env!("CARGO_PKG_VERSION"),
            },
            "socket": self.state.data_root.join("hmcm.sock"),
            "ledger": {
                "health": format!("{:?}", s.store.health()),
            },
            // GAP(e4h): pressure/forecast/last-cycle/pending-reviews/
            // quarantine-expiring/coverage fields arrive with the
            // scheduler + scan pipeline.
        })
    }

    fn ledger_tail(&self, req: &Request) -> Result<Value, IpcError> {
        let n = req
            .args
            .get("n")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .min(1000);
        let ledger_dir = self.state.store.ledger_dir().clone();
        // Read the newest segment(s) tail — bounded.
        let mut segs: Vec<PathBuf> = std::fs::read_dir(&ledger_dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
                    .collect()
            })
            .unwrap_or_default();
        segs.sort();
        let mut lines: Vec<Value> = Vec::new();
        'outer: for seg in segs.iter().rev() {
            if let Ok(text) = std::fs::read_to_string(seg) {
                for line in text.lines().rev() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if let Ok(v) = serde_json::from_str::<Value>(line) {
                        // optional kind filter
                        if let Some(kinds) = req.args.get("kinds").and_then(Value::as_array) {
                            let k = v.get("kind").and_then(Value::as_str).unwrap_or("");
                            if !kinds.iter().any(|x| x.as_str() == Some(k)) {
                                continue;
                            }
                        }
                        lines.push(v);
                        if lines.len() >= n as usize {
                            break 'outer;
                        }
                    }
                }
            }
        }
        lines.reverse();
        Ok(json!(lines))
    }

    fn ledger_stats(&self) -> Result<Value, IpcError> {
        let dir = self.state.store.ledger_dir();
        let mut bytes = 0u64;
        let mut segments = 0u32;
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if let Ok(md) = e.metadata() {
                    bytes += md.len();
                    segments += 1;
                }
            }
        }
        Ok(json!({
            "bytes": bytes,
            "segments": segments,
            "health": format!("{:?}", self.state.store.health()),
        }))
    }

    fn journal_tail(&self, req: &Request) -> Result<Value, IpcError> {
        let n = req
            .args
            .get("n")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .min(1000);
        let path = self.state.store.journal_path().clone();
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut lines: Vec<Value> = text
            .lines()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(n as usize)
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        lines.reverse();
        Ok(json!(lines))
    }

    fn config_get(&self, req: &Request) -> Result<Value, IpcError> {
        let key = req.args.get("key").and_then(Value::as_str).unwrap_or("");
        // GAP(uh1): real config schema + key lookup owned by policy bead.
        // Return the raw guardian.yaml parse for now.
        let path = crate::paths::config_path();
        let cfg = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_yaml::from_str::<serde_yaml::Value>(&s).ok());
        Ok(json!({
            "key": key,
            "path": path,
            "config": cfg,
        }))
    }

    fn policy_get(&self) -> Result<Value, IpcError> {
        Ok(json!({
            "mode": self.state.mode_str(),
            "version": "default",
            // GAP(uh1): policy hash/version from guardian.yaml.
        }))
    }

    fn policy_set_mode(&self, req: &Request) -> Result<Value, IpcError> {
        let mode = req.args.get("mode").and_then(Value::as_str).unwrap_or("");
        let code = match mode {
            "observe" => mode_codes::OBSERVE,
            "canary" => mode_codes::CANARY,
            "enforce" => mode_codes::ENFORCE,
            "fallback_safe" => mode_codes::FALLBACK_SAFE,
            _ => {
                return Err(IpcError::protocol(
                    "HMCMM-4003",
                    format!("invalid mode '{mode}'"),
                ))
            }
        };
        // GAP(E11.3): real transition guards/journal records belong to
        // the policy state machine; we record the request and flip the
        // in-memory mode so `status` reflects it.
        self.state.mode.store(code, Ordering::Relaxed);
        let _ = self.state.store.ledger_append(
            "policy_transition",
            {
                let mut m = serde_json::Map::new();
                m.insert("mode".into(), json!(mode));
                m.insert("source".into(), json!("ipc_minimal"));
                m
            },
            true,
        );
        Ok(json!({"mode": mode, "transitioned": true}))
    }
}

// ---------------------------------------------------------------------------
// run_daemon — foreground entry (`hmcm daemon run` / launchd ProgramArguments)
// ---------------------------------------------------------------------------

pub async fn run_daemon(data_root_override: Option<PathBuf>) -> i32 {
    // 1. Data dirs FIRST (lock file lives inside), then the
    //    single-instance flock — second invocation exits cleanly.
    let root = data_root_override.unwrap_or_else(crate::paths::data_root);
    if let Err(e) = crate::paths::ensure_private_dir(&root) {
        eprintln!("hmcm daemon: data root {e}");
        return 1;
    }
    let lock_path = root.join("daemon.lock");
    let instance = match crate::instance::InstanceLock::acquire(&lock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hmcm daemon: {e}");
            return 1;
        }
    };
    let clock = hmcm_core::system_clock();
    let (store, _recovery) = match hmcm_store::Store::open(&root, clock) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("hmcm daemon: store open: {e}");
            return 1;
        }
    };

    // 3. PAL + notify dispatcher.
    let pal = hmcm_macos::pal::MacOsPal::new();
    let notify = NotifyDispatcher::production(store.clone());

    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let state = Arc::new(DaemonState {
        store: store.clone(),
        pal,
        notify,
        started: std::time::Instant::now(),
        mode: Arc::new(AtomicU8::new(mode_codes::OBSERVE)),
        shutdown: shutdown_notify.clone(),
        instance,
        data_root: root.clone(),
    });

    // 4. IPC socket — derive from the SAME root as the lock/store
    //    (paths::socket_path() would re-read $HMCM_DATA_ROOT and could
    //    diverge from --data-root).
    let sock = root.join("hmcm.sock");
    let listener = match ipc::bind_socket(&sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hmcm daemon: bind {}: {e}", sock.display());
            return 1;
        }
    };

    // daemon_started ledger record (authoritative kind).
    let _ = state.store.ledger_append(
        "daemon_started",
        {
            let mut m = serde_json::Map::new();
            m.insert("pid".into(), json!(std::process::id()));
            m.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
            m.insert("socket".into(), json!(sock));
            m
        },
        true,
    );

    let events = EventBus::new();
    let dispatcher = Arc::new(DaemonDispatcher {
        state: state.clone(),
        events: events.clone(),
    });

    // 5. Signal handling: SIGTERM/SIGINT → graceful shutdown notify.
    {
        let n = shutdown_notify.clone();
        tokio::spawn(async move {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM handler");
            tokio::select! {
                _ = term.recv() => n.notify_one(),
                _ = tokio::signal::ctrl_c() => n.notify_one(),
            }
        });
    }

    tracing::info!(socket = %sock.display(), "hmcm daemon listening");

    // 6. Serve until shutdown fires (IPC `shutdown` cmd or signal).
    let server = ipc::serve(listener, dispatcher, events, async move {
        shutdown_notify.notified().await;
    });
    let _ = server.await;

    // 7. Graceful drain: brief window for in-flight replies, then
    //    store shutdown, then SELF-BOOTOUT (KeepAlive=true would
    //    respawn a plain exit — §40 mandates bootout).
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    state.store.shutdown();
    let target = hmcm_macos::launchd::daemon_target();
    match hmcm_macos::launchd::bootout(&target) {
        Ok(out) if out.success() => {
            tracing::info!("bootout {} ok", target);
        }
        Ok(out) => {
            // Not loaded under launchd (foreground run) — fine.
            tracing::debug!(stderr = %out.stderr, "bootout returned nonzero (likely not launchd-managed)");
        }
        Err(e) => tracing::debug!("bootout: {e}"),
    }
    0
}
