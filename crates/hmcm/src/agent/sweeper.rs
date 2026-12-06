//! Sweeper runner — drives [`LeaseManager::sweep`] on the configured
//! `leases.sweep_interval_secs` cadence (spec §14.2: every 30s default).
//!
//! The core sweep logic is sync and unit-tested in
//! [`crate::agent::manager`]; this module is only the tokio timer shell the
//! daemon spawns. Locking uses `std::sync::Mutex` — sweeps are short and
//! must not hold the lock across `.await`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tracing::debug;

use crate::agent::manager::{LeaseManager, SweepReport};

/// Run `manager.sweep()` every `interval` forever. Spawned by the daemon;
/// abort the returned handle on shutdown.
pub fn spawn(manager: Arc<Mutex<LeaseManager>>, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let report = match manager.lock() {
                Ok(mut m) => Some(m.sweep()),
                Err(_) => {
                    tracing::error!("lease manager mutex poisoned; sweeper continuing");
                    None
                }
            };
            if let Some(r) = report {
                log_report(&r);
            }
        }
    })
}

fn log_report(r: &SweepReport) {
    for id in &r.to_suspected_idle {
        debug!(lease_id = %id, "lease expired → SUSPECTED_IDLE (grace started)");
    }
    for id in &r.to_stale_candidate {
        debug!(lease_id = %id, "lease grace elapsed → STALE_CANDIDATE");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::config::LeaseConfig;
    use crate::agent::manager::AcquireRequest;
    use hmcm_core::clock::SystemClock;
    use hmcm_core::lease::LeaseKind;
    use hmcm_testkit::ManualClock;
    use std::path::PathBuf;
    use std::sync::Arc;

    /// The tokio shell compiles and ticks; sweep logic itself is covered
    /// by the sync unit tests (this test uses a real-time clock, so it
    /// only asserts the loop runs without panic).
    #[tokio::test(flavor = "current_thread")]
    async fn spawn_ticks_without_panic() {
        let mgr = Arc::new(Mutex::new(LeaseManager::in_memory(
            LeaseConfig::default(),
            Arc::new(SystemClock::new()),
        )));
        let handle = spawn(mgr.clone(), Duration::from_millis(5));
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.abort();
        // manager still usable after sweeps
        let mut m = mgr.lock().unwrap();
        m.acquire(AcquireRequest {
            path: PathBuf::from("/tmp/hmcm-sweeper-test"),
            owner: "test".into(),
            session_id: Some("s".into()),
            kind: LeaseKind::Manual,
            ttl: None,
            agent_meta: None,
        })
        .unwrap();
    }

    /// ManualClock + direct sweep through the same path the runner uses.
    #[test]
    fn sweep_via_mutex_matches_direct() {
        let mc = Arc::new(ManualClock::default());
        let mgr = Arc::new(Mutex::new(LeaseManager::in_memory(
            LeaseConfig::default(),
            mc.clone() as hmcm_core::clock::SharedClock,
        )));
        {
            let mut m = mgr.lock().unwrap();
            m.acquire(AcquireRequest {
                path: PathBuf::from("/a"),
                owner: "devin".into(),
                session_id: Some("s".into()),
                kind: LeaseKind::AgentSession,
                ttl: None,
                agent_meta: None,
            })
            .unwrap();
        }
        mc.advance(901_000);
        let report = mgr.lock().unwrap().sweep();
        assert_eq!(report.to_suspected_idle.len(), 1);
    }
}
