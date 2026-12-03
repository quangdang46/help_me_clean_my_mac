//! Universal proc-cwd fallback poller (spec §26.4, bead help_me_clean_my_mac-8im).
//!
//! The catch-all: sweep same-uid processes for their cwd via
//! `hmcm-macos` process evidence (`proc_pidinfo` flavors — E3.5). This
//! covers EVERY agent regardless of hook/registry support — crashed
//! sessions, cloud sessions, pre-install sessions — at the cost of
//! precision: a cwd proves a process is *rooted* there, not that an
//! agent session is *active* there. Consumers must treat these records
//! as weak evidence (registry = `ProcOnly`).
//!
//! Deep evidence (`fd_paths`, `mapped_regions`) is NOT collected —
//! `include_regions=false` and the budget stays shallow; we only need
//! `cwd`/`comm`/`pid`/`uid` per process, every 30s.

use std::path::PathBuf;
use std::sync::Arc;

use hmcm_core::clock::Timestamp;
use hmcm_core::lease::{AgentSession, RegistryKind};
use hmcm_macos::proc::{self, ProcBudget};

use super::{PollError, PollReport, SessionPoller};

/// One same-uid process's cwd observation.
#[derive(Clone, Debug)]
pub struct ProcCwd {
    pub pid: u32,
    pub uid: u32,
    /// `p_comm` — process name (e.g. "devin", "claude", "node").
    pub comm: String,
    pub cwd: PathBuf,
}

/// Process-evidence seam: production impl wraps
/// `hmcm_macos::proc::scan_processes`; tests inject fakes — no real
/// process table needed.
pub trait ProcCwdSource: Send + Sync {
    fn cwds(&self) -> Result<Vec<ProcCwd>, PollError>;
}

/// Real impl: `scan_processes` with regions disabled (cwd-only sweep).
/// `scan_processes` already restricts deep evidence to same-uid
/// processes; other-uid procs land in `shallow` (no cwd) and are
/// excluded here — matching spec §6.1 "same-uid deep" coverage.
pub struct MacosProcCwdSource {
    pub budget: ProcBudget,
}

impl Default for MacosProcCwdSource {
    fn default() -> Self {
        MacosProcCwdSource {
            budget: ProcBudget {
                include_regions: false,
                ..ProcBudget::default()
            },
        }
    }
}

impl ProcCwdSource for MacosProcCwdSource {
    fn cwds(&self) -> Result<Vec<ProcCwd>, PollError> {
        let scan = proc::scan_processes(&self.budget)
            .map_err(|e| PollError::new(format!("proc scan: {e}")))?;
        Ok(scan
            .evidence
            .into_iter()
            .filter_map(|ev| {
                ev.cwd.map(|cwd| ProcCwd {
                    pid: ev.proc.pid.max(0) as u32,
                    uid: ev.proc.uid,
                    comm: ev.proc.comm.clone(),
                    cwd,
                })
            })
            .collect())
    }
}

/// Universal cwd poller. Emits one `AgentSession` per (pid, cwd) with
/// `registry = ProcOnly` — deliberately unattributed: `agent` carries
/// the process `comm` so consumers can correlate with known agent
/// binary names, but nothing here proves an agent session exists.
pub struct ProcCwdPoller {
    pub source: Arc<dyn ProcCwdSource>,
    /// Pids to exclude (hmcm itself, test harnesses). Defaults to own pid.
    pub exclude_pids: Vec<u32>,
}

impl ProcCwdPoller {
    pub fn new(source: Arc<dyn ProcCwdSource>) -> Self {
        ProcCwdPoller {
            source,
            exclude_pids: vec![std::process::id()],
        }
    }

    /// Production constructor.
    pub fn system() -> Self {
        ProcCwdPoller::new(Arc::new(MacosProcCwdSource::default()))
    }
}

impl SessionPoller for ProcCwdPoller {
    fn name(&self) -> &'static str {
        "proc"
    }

    fn poll(&self) -> PollReport {
        let mut report = PollReport::default();
        let cwds = match self.source.cwds() {
            Ok(c) => c,
            Err(e) => {
                report
                    .warnings
                    .push(format!("proc cwd sweep failed: {e}"));
                return report;
            }
        };
        for p in cwds {
            if self.exclude_pids.contains(&p.pid) {
                continue;
            }
            let comm = p.comm.trim();
            if comm.is_empty() {
                continue;
            }
            report.sessions.push(AgentSession {
                // `agent` = comm: honest attribution — this IS the
                // process name; consumers decide if it names a known
                // agent. session_id stays empty (proc has none).
                agent: comm.to_string(),
                session_id: String::new(),
                state: "cwd_only".into(),
                worktree: None,
                cwd: Some(p.cwd),
                registry: RegistryKind::ProcOnly,
                pid: Some(p.pid),
                // Process evidence has no activity timestamp; epoch 0
                // signals "unknown" — consumers must not treat it as
                // stale-or-fresh evidence either way.
                last_activity: Timestamp::from_millis(0),
            });
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::pollers::PollReport;
    use std::path::Path;
    use std::sync::Mutex;

    struct FakeSource(Mutex<Result<Vec<ProcCwd>, PollError>>);
    impl ProcCwdSource for FakeSource {
        fn cwds(&self) -> Result<Vec<ProcCwd>, PollError> {
            match &*self.0.lock().unwrap() {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(PollError::new(e.to_string())),
            }
        }
    }

    fn cwd(pid: u32, comm: &str, dir: &str) -> ProcCwd {
        ProcCwd {
            pid,
            uid: 501,
            comm: comm.into(),
            cwd: PathBuf::from(dir),
        }
    }

    #[test]
    fn emits_proc_only_evidence_per_pid_cwd() {
        let mut p = ProcCwdPoller::new(Arc::new(FakeSource(Mutex::new(Ok(vec![
            cwd(100, "devin", "/repo/a"),
            cwd(200, "claude", "/repo/b"),
            cwd(300, "zsh", "/"),
        ])))));
        p.exclude_pids = vec![]; // don't exclude own pid in test
        let r: PollReport = p.poll();
        assert_eq!(r.sessions.len(), 3);
        for s in &r.sessions {
            assert_eq!(s.registry, RegistryKind::ProcOnly);
            assert_eq!(s.state, "cwd_only");
            assert!(s.session_id.is_empty());
        }
        assert_eq!(r.sessions[0].agent, "devin");
        assert_eq!(r.sessions[0].pid, Some(100));
        assert_eq!(r.sessions[0].cwd.as_deref(), Some(Path::new("/repo/a")));
    }

    #[test]
    fn excludes_configured_pids() {
        let mut p = ProcCwdPoller::new(Arc::new(FakeSource(Mutex::new(Ok(vec![
            cwd(1, "hmcm", "/x"),
            cwd(2, "devin", "/y"),
        ])))));
        p.exclude_pids = vec![1];
        let r = p.poll();
        assert_eq!(r.sessions.len(), 1);
        assert_eq!(r.sessions[0].pid, Some(2));
    }

    #[test]
    fn source_error_degrades_to_warning() {
        let p = ProcCwdPoller::new(Arc::new(FakeSource(Mutex::new(Err(
            PollError::new("EPERM"),
        )))));
        let r = p.poll();
        assert!(r.sessions.is_empty());
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn empty_comm_skipped() {
        let mut p = ProcCwdPoller::new(Arc::new(FakeSource(Mutex::new(Ok(vec![
            cwd(5, "   ", "/z"),
        ])))));
        p.exclude_pids = vec![];
        assert!(p.poll().sessions.is_empty());
    }
}
