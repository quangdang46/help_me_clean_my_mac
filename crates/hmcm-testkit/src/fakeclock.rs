//! FakeClock — deterministic Clock impl (bead gyn).
//! TTL/lease/quarantine tests MUST use this, never real sleeps.

use hmcm_core::clock::{Clock, Timestamp};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

#[derive(Debug)]
pub struct ManualClock {
    mono_ms: AtomicU64,
    wall_ms: AtomicI64,
}

impl ManualClock {
    pub fn new(mono_ms: u64, wall_ms: i64) -> Self {
        ManualClock {
            mono_ms: AtomicU64::new(mono_ms),
            wall_ms: AtomicI64::new(wall_ms),
        }
    }
    /// Advance both clocks by `ms`.
    pub fn advance(&self, ms: u64) {
        self.mono_ms.fetch_add(ms, Ordering::SeqCst);
        self.wall_ms.fetch_add(ms as i64, Ordering::SeqCst);
    }
    /// Set wall clock independently (NTP-jump simulation — mono must NOT move).
    pub fn set_wall_ms(&self, ms: i64) {
        self.wall_ms.store(ms, Ordering::SeqCst);
    }
    pub fn mono(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
    pub fn wall_ms(&self) -> i64 {
        self.wall_ms.load(Ordering::SeqCst)
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        // epoch-aligned defaults make assertions readable
        ManualClock::new(0, 1_700_000_000_000)
    }
}

impl Clock for ManualClock {
    fn mono_ms(&self) -> u64 {
        self.mono()
    }
    fn wall(&self) -> Timestamp {
        Timestamp(self.wall_ms())
    }
}

/// Shared handle type used across testkit.
pub type SharedManualClock = std::sync::Arc<ManualClock>;

pub fn manual_clock() -> SharedManualClock {
    std::sync::Arc::new(ManualClock::default())
}
