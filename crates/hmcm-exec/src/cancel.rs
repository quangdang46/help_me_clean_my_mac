//! Per-op cancel token + cooperative deadline checks.
//!
//! Spec §24.1 rule 6: "Cancel token per op". The exec-worker is
//! single-threaded, so cancellation is a shared atomic flag polled by the
//! fd-relative walkers every N entries (never async, never mid-syscall).

use hmcm_core::clock::Clock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Cooperative cancellation handle. Cheap to clone; safe to share between
/// the dispatcher and the in-flight op.
#[derive(Debug)]
pub struct CancelToken {
    cancelled: AtomicBool,
    /// Optional monotonic-ms deadline; `None` = no deadline.
    deadline_mono_ms: Option<u64>,
}

impl CancelToken {
    pub fn new() -> Self {
        CancelToken {
            cancelled: AtomicBool::new(false),
            deadline_mono_ms: None,
        }
    }

    /// Token that auto-cancels at `deadline` (monotonic ms, `Clock` epoch).
    pub fn with_deadline(deadline_mono_ms: u64) -> Self {
        CancelToken {
            cancelled: AtomicBool::new(false),
            deadline_mono_ms: Some(deadline_mono_ms),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// True when explicitly cancelled OR the monotonic deadline passed.
    /// `clock` supplies `mono_ms()` — wall clock is never consulted (TTL
    /// math is monotonic-only per spec §15).
    pub fn check(&self, clock: &dyn Clock) -> bool {
        if self.is_cancelled() {
            return true;
        }
        match self.deadline_mono_ms {
            Some(d) => clock.mono_ms() >= d,
            None => false,
        }
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

pub type SharedCancel = Arc<CancelToken>;

/// Never-cancelled token for ops/tests that don't need one.
pub fn never_cancel() -> SharedCancel {
    Arc::new(CancelToken::new())
}

/// Deadline = now + `d` on the given clock.
pub fn deadline_in(clock: &dyn Clock, d: Duration) -> SharedCancel {
    Arc::new(CancelToken::with_deadline(
        clock.mono_ms() + d.as_millis() as u64,
    ))
}
