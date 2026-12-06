//! `TimeoutProcOps` — per-call timeout wrapper for `ProcOps`.
//!
//! Same stall class as `TimeoutFsOps` (see its module docs): the
//! proc-sweep syscalls (`proc_pidinfo`/`proc_pidfdinfo` flavors,
//! `PROC_PIDLISTFDS`, lsof fallback) resolve vnode paths through the
//! kernel and can pend forever on TCC-protected paths, dead mounts,
//! or synthetic filesystems — and they run OUTSIDE the fs wrapper.
//! Observed live: multi-root scan froze mid-cycle at ~0% CPU inside
//! `~/Library/Containers` with the walk position stale (bead gwv
//! follow-up). The sweep runs once per `scan_root` — 20 roots means
//! 20 exposures per cycle.
//!
//! Every method is wrapped: `list_processes`, `proc_paths`,
//! `region_paths`, `region_backed_by`, `lsof_paths`. A timeout returns
//! `Err(TimedOut)` (or `false` for `region_backed_by` — no evidence) —
//! the walker already treats per-pid errors as sweep-incomplete +
//! continues to the next pid (fail-closed coverage, no stall).
//!
//! Leaked-thread trade-off is identical to `run_bounded` in
//! `timeout_fs`: a still-blocked kernel call parks until process end;
//! bounded by pathological-pid count.

use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{ProcInfo, ProcOps, ProcPathRef};
use std::path::Path;

/// `ProcOps` decorator adding a per-call timeout to every method.
pub struct TimeoutProcOps {
    inner: Arc<dyn ProcOps>,
    timeout: Duration,
}

impl TimeoutProcOps {
    pub fn new(inner: Arc<dyn ProcOps>, timeout: Duration) -> Self {
        TimeoutProcOps { inner, timeout }
    }
}

/// Run `f` on a fresh thread; `Err(TimedOut)` if it exceeds `timeout`.
fn run_bounded<T, F>(timeout: Duration, f: F) -> Result<T, HmcmError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, HmcmError> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(timeout) {
        Ok(r) => r,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(HmcmError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "hmcm proc op exceeded timeout (blocked kernel call?)",
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(HmcmError::Internal("hmcm proc worker panicked".into()))
        }
    }
}

impl ProcOps for TimeoutProcOps {
    fn list_processes(&self) -> Result<Vec<ProcInfo>, HmcmError> {
        let inner = self.inner.clone();
        run_bounded(self.timeout, move || inner.list_processes())
    }

    fn proc_paths(&self, pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        let inner = self.inner.clone();
        run_bounded(self.timeout, move || inner.proc_paths(pid))
    }

    fn region_paths(&self, pid: u32, budget: usize) -> Result<Vec<ProcPathRef>, HmcmError> {
        let inner = self.inner.clone();
        run_bounded(self.timeout, move || inner.region_paths(pid, budget))
    }

    fn region_backed_by(&self, pid: u32, path: &Path) -> bool {
        // Same bounded-call discipline as region_paths: a wedged kernel
        // region walk must not stall a scan. Timeout/panic ⇒ false
        // (no evidence), matching the trait contract.
        let inner = self.inner.clone();
        let path = path.to_path_buf();
        run_bounded(self.timeout, move || Ok(inner.region_backed_by(pid, &path))).unwrap_or(false)
    }

    fn lsof_paths(&self, pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        let inner = self.inner.clone();
        run_bounded(self.timeout, move || inner.lsof_paths(pid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    struct SlowProc {
        calls: AtomicUsize,
    }

    impl ProcOps for SlowProc {
        fn list_processes(&self) -> Result<Vec<ProcInfo>, HmcmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_secs(30));
            Ok(vec![])
        }
        fn proc_paths(&self, _pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
            Ok(vec![])
        }
    }

    #[test]
    fn timeout_fires_and_returns_error() {
        let p = TimeoutProcOps::new(
            Arc::new(SlowProc {
                calls: AtomicUsize::new(0),
            }),
            Duration::from_millis(100),
        );
        let t = Instant::now();
        let r = p.list_processes();
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(r.is_err());
    }

    #[test]
    fn fast_call_passes_through() {
        struct Fast;
        impl ProcOps for Fast {
            fn list_processes(&self) -> Result<Vec<ProcInfo>, HmcmError> {
                Ok(vec![])
            }
            fn proc_paths(&self, _pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
                Ok(vec![])
            }
        }
        let p = TimeoutProcOps::new(Arc::new(Fast), Duration::from_secs(5));
        assert!(p.list_processes().unwrap().is_empty());
        assert!(p.proc_paths(1).unwrap().is_empty());
        // Default trait impl (false) passes through the wrapper.
        assert!(!p.region_backed_by(1, Path::new("/x")));
    }

    #[test]
    fn region_backed_by_timeout_is_false_no_evidence() {
        struct SlowRegion;
        impl ProcOps for SlowRegion {
            fn list_processes(&self) -> Result<Vec<ProcInfo>, HmcmError> {
                Ok(vec![])
            }
            fn proc_paths(&self, _pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
                Ok(vec![])
            }
            fn region_backed_by(&self, _pid: u32, _path: &Path) -> bool {
                thread::sleep(Duration::from_secs(30));
                true
            }
        }
        let p = TimeoutProcOps::new(Arc::new(SlowRegion), Duration::from_millis(100));
        let t = Instant::now();
        assert!(!p.region_backed_by(1, Path::new("/x")));
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
