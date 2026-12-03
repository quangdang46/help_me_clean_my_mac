//! Fallback session pollers (spec §14.2 "Fallback (no hooks)" / §26.4,
//! bead help_me_clean_my_mac-8im).
//!
//! These pollers run REGARDLESS of whether agent hooks are installed —
//! hooks alone miss crashed sessions (SessionEnd never fires), cloud
//! sessions (no SessionEnd exists for some execution modes), and
//! pre-install sessions (started before hmcm's hooks landed).
//!
//! ## Evidence model (the seam)
//!
//! Pollers NEVER decide anything and NEVER touch [`LeaseManager`]
//! internals. Each [`SessionPoller`] emits [`hmcm_core::lease::AgentSession`]
//! records — the same shape §14.2 defines for "a live agent session
//! merged from hooks + registries + proc evidence". The agent layer
//! consumes them through:
//!
//! - [`session_to_acquire`] — map one record onto a public
//!   [`AcquireRequest`](crate::agent::manager::AcquireRequest) for
//!   `LeaseManager::acquire` / `heartbeat`. `AgentSession.state` carries
//!   the liveness verdict (`"active"`, `"crashed"`, `"mtime_only"`, …) so
//!   the consumer can choose NOT to heartbeat a crashed session — poller
//!   evidence is evidence, not truth (§14.2).
//! - [`SessionSink`] — batch-ingest trait the daemon wires to the lease
//!   manager; [`spawn`] is the tokio interval runner (default cadence
//!   `agents.session_poll_interval_secs` = 30s, spec E11/§27.1).
//!
//! ## Sources (§26.4)
//!
//! - [`devin`]   — `sessions.db` (SQLite WAL, read-only, stable columns
//!   only: `working_directory`, `last_activity_at`, `hidden`, `id`) +
//!   `session_locks/<slug>.lock` PID liveness. Schema is VOLATILE (20
//!   migrations observed) — unknown/missing columns degrade to `None`,
//!   never panic.
//! - [`claude`]  — `~/.claude/sessions/*.json` ({pid,sessionId,cwd,status})
//!   + PID liveness; optional FSEvents wake-up via [`claude::ClaudePoller::start_watcher`].
//! - [`codex`]   — `$CODEX_HOME/sessions/**/rollout-*.jsonl` mtimes (no
//!   live registry exists; mtime recency is the only signal) + cwd
//!   scraped from the first JSONL line.
//! - [`proc_cwd`]— universal same-uid cwd sweep via `hmcm-macos` process
//!   evidence; the catch-all covering every agent at the cost of
//!   precision (a cwd proves a rooted process, not an agent session).
//!
//! ## Testability
//!
//! Filesystem/DB/proc access sits behind traits ([`devin::SessionsDb`],
//! [`devin::LockSource`], [`claude::ClaudeJsonSource`],
//! [`codex::RolloutSource`], [`proc_cwd::ProcCwdSource`],
//! [`PidProbe`]) with real implementations plus fakes in tests — no real
//! agent install is required.

use std::sync::Arc;
use std::time::Duration;

use hmcm_core::lease::{AgentMeta, AgentSession, LeaseKind};

use crate::agent::manager::AcquireRequest;

pub mod claude;
pub mod codex;
pub mod devin;
pub mod proc_cwd;

/// Errors surfaced by poller sources. Pollers convert these into
/// [`PollReport::warnings`] — a broken registry degrades coverage, it
/// must never crash the daemon.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PollError(pub String);

impl PollError {
    pub fn new(msg: impl Into<String>) -> Self {
        PollError(msg.into())
    }
}

/// What one poll pass produced.
#[derive(Clone, Debug, Default)]
pub struct PollReport {
    /// Live-session evidence records (may be empty).
    pub sessions: Vec<AgentSession>,
    /// Degradation notes: unreadable DB, schema drift, parse failures.
    /// Surfaced for observability — never fatal.
    pub warnings: Vec<String>,
}

/// A fallback session poller. Implementations must be cheap enough to
/// run every `session_poll_interval_secs` (30s default) and failure-
/// tolerant: report problems via [`PollReport::warnings`], return
/// partial data, never panic on malformed agent state.
pub trait SessionPoller: Send + Sync {
    /// Stable identifier matching `agents.enabled` entries
    /// ("devin" | "claude" | "codex" | "proc").
    fn name(&self) -> &'static str;
    fn poll(&self) -> PollReport;
}

/// Fan-out poller — mirrors `CompositeProbe` in `probe.rs`: merges every
/// child report, concatenating warnings. Pollers are independent; one
/// broken source cannot suppress another's evidence.
pub struct CompositePoller {
    pub pollers: Vec<Arc<dyn SessionPoller>>,
}

impl SessionPoller for CompositePoller {
    fn name(&self) -> &'static str {
        "composite"
    }
    fn poll(&self) -> PollReport {
        let mut out = PollReport::default();
        for p in &self.pollers {
            let r = p.poll();
            out.sessions.extend(r.sessions);
            out.warnings.extend(r.warnings);
        }
        out
    }
}

/// PID liveness verdict — the difference between an active session and
/// a crashed one whose lock/registry entry lingers (§26.4: "a lock file
/// whose PID is dead signals a crashed session, not an active one").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidLiveness {
    Alive,
    Dead,
    /// Could not decide (EPERM, race, unsupported) — treat as evidence
    /// of *possible* life, never as proof of death.
    Unknown,
}

/// PID liveness seam. Production impl is [`KillPidProbe`] (`kill(pid,0)`);
/// tests inject fakes. `proc_pidinfo`-backed probes can implement the
/// same trait (see `hmcm_macos::proc::pidinfo_shortbsdinfo`).
pub trait PidProbe: Send + Sync {
    fn liveness(&self, pid: u32) -> PidLiveness;
}

/// `kill(pid, 0)` liveness: signal-0 permission/existence probe.
/// Cross-uid safe (EPERM still proves the pid exists). Limitation:
/// zombies answer `Alive` — PID-reuse/zombie exclusion is the proc
/// evidence layer's job (`hmcm-macos::proc` filters `p_stat == SZOMB`).
pub struct KillPidProbe;

impl PidProbe for KillPidProbe {
    fn liveness(&self, pid: u32) -> PidLiveness {
        if pid == 0 {
            return PidLiveness::Dead;
        }
        // SAFETY: `kill` with sig 0 performs error checking only; `pid`
        // is a plain pid_t value, no pointer involved.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return PidLiveness::Alive;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => PidLiveness::Dead,
            // EPERM: process exists but is owned by another uid/root.
            Some(libc::EPERM) => PidLiveness::Alive,
            _ => PidLiveness::Unknown,
        }
    }
}

/// Batch consumer seam — the agent layer implements this to feed poller
/// evidence into `LeaseManager` (acquire missing leases, heartbeat live
/// ones). Pollers stay decoupled: they emit records, the sink decides.
pub trait SessionSink: Send + Sync {
    fn ingest(&self, report: PollReport);
}

/// Map one poller record onto the public lease-acquire shape (§14.2:
/// `path = canon(cwd|worktree)`, `owner = agent`, `kind = AgentSession`).
/// Returns `None` when the record carries no usable path — there is
/// nothing to lease.
///
/// NOTE for consumers: check `session.state` before heartbeating —
/// `"crashed"`/`"ended"` records are evidence a session *existed*, not
/// that it is *live*.
pub fn session_to_acquire(session: &AgentSession) -> Option<AcquireRequest> {
    let path = session.worktree.clone().or_else(|| session.cwd.clone())?;
    Some(AcquireRequest {
        path,
        owner: session.agent.clone(),
        session_id: if session.session_id.is_empty() {
            None
        } else {
            Some(session.session_id.clone())
        },
        kind: LeaseKind::AgentSession,
        agent_meta: Some(AgentMeta {
            pid: session.pid,
            status: Some(session.state.clone()),
            registry: Some(session.registry),
        }),
    })
}

/// Poller cadence/config — `agents:` section of guardian.yaml (spec
/// §27.1: `enabled`, `poll_fallback`, `session_poll_interval_secs`).
#[derive(Clone, Debug)]
pub struct PollerConfig {
    /// `agents.poll_fallback` — master switch for fallback polling.
    pub poll_fallback: bool,
    /// `agents.session_poll_interval_secs` — default 30 (spec E11).
    pub session_poll_interval: Duration,
    /// `agents.enabled` — agent ids allowed to poll. Empty = all.
    /// The universal `"proc"` poller is NOT gated by this list (it is
    /// the catch-all covering agents with no registry at all).
    pub enabled: Vec<String>,
}

impl Default for PollerConfig {
    fn default() -> Self {
        PollerConfig {
            poll_fallback: true,
            session_poll_interval: Duration::from_secs(30),
            enabled: Vec::new(),
        }
    }
}

impl PollerConfig {
    /// Tolerant guardian.yaml parse: only the `agents:` keys we own are
    /// read; everything else is ignored (policy validation is the
    /// policy loader's job — same contract as `LeaseConfig`).
    pub fn from_guardian_yaml(yaml: &str) -> Result<Self, hmcm_core::error::HmcmError> {
        let mut cfg = PollerConfig::default();
        let doc: serde_yaml::Value = serde_yaml::from_str(yaml)?;
        if let Some(agents) = doc.get("agents") {
            if let Some(b) = agents.get("poll_fallback").and_then(|v| v.as_bool()) {
                cfg.poll_fallback = b;
            }
            if let Some(secs) = agents
                .get("session_poll_interval_secs")
                .and_then(|v| v.as_u64())
            {
                cfg.session_poll_interval = Duration::from_secs(secs);
            }
            if let Some(list) = agents.get("enabled").and_then(|v| v.as_sequence()) {
                cfg.enabled = list
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
            }
        }
        Ok(cfg)
    }

    /// Is `name` allowed to poll under `agents.enabled`? `"proc"` (the
    /// universal catch-all) always runs — it covers agents with no
    /// registry, including ones not in the enabled list.
    pub fn allows(&self, name: &str) -> bool {
        name == "proc" || self.enabled.is_empty() || self.enabled.iter().any(|e| e == name)
    }
}

/// tokio interval runner — polls every poller each `interval` and feeds
/// the merged [`PollReport`] to `sink`. Mirrors `sweeper::spawn`:
/// spawn at daemon start, abort the handle on shutdown. Warnings are
/// logged, never fatal.
pub fn spawn(
    pollers: Vec<Arc<dyn SessionPoller>>,
    sink: Arc<dyn SessionSink>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            for p in &pollers {
                let report = p.poll();
                for w in &report.warnings {
                    tracing::debug!(poller = p.name(), warning = %w, "session poll degraded");
                }
                if !report.sessions.is_empty() {
                    sink.ingest(report);
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::clock::Timestamp;
    use std::path::PathBuf;

    fn session(agent: &str) -> AgentSession {
        AgentSession {
            agent: agent.into(),
            session_id: "s1".into(),
            state: "active".into(),
            worktree: None,
            cwd: Some(PathBuf::from("/w")),
            registry: hmcm_core::lease::RegistryKind::ProcOnly,
            pid: Some(42),
            last_activity: Timestamp::from_millis(1_000),
        }
    }

    #[test]
    fn session_to_acquire_maps_lease_shape() {
        let req = session_to_acquire(&session("devin")).unwrap();
        assert_eq!(req.owner, "devin");
        assert_eq!(req.path, PathBuf::from("/w"));
        assert_eq!(req.session_id.as_deref(), Some("s1"));
        assert_eq!(req.kind, LeaseKind::AgentSession);
        let meta = req.agent_meta.unwrap();
        assert_eq!(meta.pid, Some(42));
        assert_eq!(meta.registry, Some(hmcm_core::lease::RegistryKind::ProcOnly));
    }

    #[test]
    fn session_to_acquire_prefers_worktree_and_skips_no_path() {
        let mut s = session("claude");
        s.worktree = Some(PathBuf::from("/wt"));
        assert_eq!(
            session_to_acquire(&s).unwrap().path,
            PathBuf::from("/wt")
        );
        s.worktree = None;
        s.cwd = None;
        assert!(session_to_acquire(&s).is_none());
        // empty session_id collapses to None (manual-hold bucket)
        let mut s2 = session("codex");
        s2.session_id = String::new();
        assert!(session_to_acquire(&s2).unwrap().session_id.is_none());
    }

    struct FixedPoller(&'static str, PollReport);
    impl SessionPoller for FixedPoller {
        fn name(&self) -> &'static str {
            self.0
        }
        fn poll(&self) -> PollReport {
            self.1.clone()
        }
    }

    #[test]
    fn composite_merges_sessions_and_warnings() {
        let c = CompositePoller {
            pollers: vec![
                Arc::new(FixedPoller("a", PollReport {
                    sessions: vec![session("a")],
                    warnings: vec!["w1".into()],
                })),
                Arc::new(FixedPoller("b", PollReport {
                    sessions: vec![session("b")],
                    warnings: vec![],
                })),
            ],
        };
        let r = c.poll();
        assert_eq!(r.sessions.len(), 2);
        assert_eq!(r.warnings, vec!["w1".to_string()]);
    }

    #[test]
    fn kill_pid_probe_real_pid_is_alive() {
        // Our own pid must report Alive through the real probe.
        assert_eq!(KillPidProbe.liveness(std::process::id()), PidLiveness::Alive);
        // pid 0 is never a valid session holder.
        assert_eq!(KillPidProbe.liveness(0), PidLiveness::Dead);
    }

    #[test]
    fn poller_config_defaults_and_yaml() {
        let c = PollerConfig::default();
        assert!(c.poll_fallback);
        assert_eq!(c.session_poll_interval, Duration::from_secs(30));
        assert!(c.allows("devin"));
        assert!(c.allows("proc")); // catch-all never gated

        let y = r#"
agents:
  enabled: [devin, claude]
  poll_fallback: true
  session_poll_interval_secs: 15
"#;
        let c = PollerConfig::from_guardian_yaml(y).unwrap();
        assert_eq!(c.session_poll_interval, Duration::from_secs(15));
        assert!(c.allows("devin"));
        assert!(c.allows("proc"));
        assert!(!c.allows("codex"));
    }
}
