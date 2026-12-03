//! Registry cross-check port (spec §14.2: "lease claims are cross-checked
//! against the live registries — sessions.db / ~/.claude/sessions / proc cwd").
//!
//! The actual adapters (Devin sessions.db, Claude sessions dir, Codex
//! rollouts, proc-cwd sweep — spec §26.4) are OTHER beads. This trait is the
//! seam the daemon wires them into.
//!
//! Semantics (locked by spec): the cross-check only ever ADDS confidence.
//! A lease with no live process still expires on its monotonic TTL; a probe
//! result NEVER extends `expires_mono_ms`. `LeaseManager::cross_check`
//! records the verdict for observability only.

use std::sync::Arc;

use hmcm_core::lease::{Lease, RegistryKind};

/// Outcome of probing live registries for a lease's claimed session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeResult {
    /// Live evidence found; `registry` says which source confirmed it.
    Live { registry: RegistryKind },
    /// Probed successfully; no live evidence for this lease.
    NotFound,
    /// Probe could not decide (registry unreadable, race, unsupported).
    Unknown,
}

/// Live-registry probe. Implementations must be cheap and non-blocking-ish:
/// the sweeper may call them, but TTL decisions never wait on probe latency.
pub trait RegistryProbe: Send + Sync {
    fn probe(&self, lease: &Lease) -> ProbeResult;
}

/// Default probe: no registries wired yet → always `Unknown`.
pub struct NoopProbe;

impl RegistryProbe for NoopProbe {
    fn probe(&self, _lease: &Lease) -> ProbeResult {
        ProbeResult::Unknown
    }
}

/// Fan-out probe: first `Live` wins; else `NotFound` if any probe says so;
/// else `Unknown`. Lets the daemon stack sessions.db + sessions-dir +
/// proc-cwd adapters behind one [`RegistryProbe`].
pub struct CompositeProbe {
    pub probes: Vec<Arc<dyn RegistryProbe>>,
}

impl RegistryProbe for CompositeProbe {
    fn probe(&self, lease: &Lease) -> ProbeResult {
        let mut saw_not_found = false;
        for p in &self.probes {
            match p.probe(lease) {
                ProbeResult::Live { registry } => return ProbeResult::Live { registry },
                ProbeResult::NotFound => saw_not_found = true,
                ProbeResult::Unknown => {}
            }
        }
        if saw_not_found {
            ProbeResult::NotFound
        } else {
            ProbeResult::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::clock::Timestamp;
    use std::path::PathBuf;
    use std::time::Duration;

    fn lease() -> Lease {
        Lease {
            path: PathBuf::from("/w"),
            owner: "devin".into(),
            session_id: Some("s".into()),
            kind: hmcm_core::lease::LeaseKind::AgentSession,
            agent_meta: None,
            acquired_at: Timestamp(0),
            heartbeat_at: Timestamp(0),
            expires_at: Timestamp(0).add(Duration::from_secs(900)),
        }
    }

    struct Fixed(ProbeResult);
    impl RegistryProbe for Fixed {
        fn probe(&self, _l: &Lease) -> ProbeResult {
            self.0.clone()
        }
    }

    #[test]
    fn composite_first_live_wins() {
        let c = CompositeProbe {
            probes: vec![
                Arc::new(Fixed(ProbeResult::NotFound)),
                Arc::new(Fixed(ProbeResult::Live {
                    registry: RegistryKind::ClaudeSessionsDir,
                })),
                Arc::new(Fixed(ProbeResult::NotFound)),
            ],
        };
        assert_eq!(
            c.probe(&lease()),
            ProbeResult::Live {
                registry: RegistryKind::ClaudeSessionsDir
            }
        );
    }

    #[test]
    fn composite_unknown_when_all_unknown() {
        let c = CompositeProbe {
            probes: vec![Arc::new(NoopProbe), Arc::new(NoopProbe)],
        };
        assert_eq!(c.probe(&lease()), ProbeResult::Unknown);
    }
}
