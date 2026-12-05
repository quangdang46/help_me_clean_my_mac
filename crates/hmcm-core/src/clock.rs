use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Wall-clock timestamp, milliseconds since unix epoch.
/// Serialized as integer millis everywhere; RFC3339 rendering is a
/// presentation-layer concern (store/bin), never used for TTL math.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub const fn from_millis(ms: i64) -> Self {
        Timestamp(ms)
    }
    pub fn now_wall() -> Self {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| Timestamp(d.as_millis() as i64))
            .unwrap_or(Timestamp(0))
    }
    pub fn as_millis(self) -> i64 {
        self.0
    }
    // Kept as named helpers: callers use them for TTL arithmetic, not std::ops semantics.
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, d: Duration) -> Self {
        Timestamp(self.0 + d.as_millis() as i64)
    }
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, other: Timestamp) -> Duration {
        Duration::from_millis((self.0 - other.0).max(0) as u64)
    }
    /// Days difference (floating), for idle-day thresholds.
    pub fn days_since(self, earlier: Timestamp) -> f64 {
        (self.0 - earlier.0) as f64 / 86_400_000.0
    }
}

/// Monotonic millisecond clock — immune to wall-clock jumps (spec §15 E-69/70).
/// TTLs and all elapsed-time math MUST use this, never `Timestamp`.
pub trait Clock: Send + Sync {
    /// Monotonic milliseconds (any epoch; only differences matter).
    fn mono_ms(&self) -> u64;
    /// Wall time for display/audit only.
    fn wall(&self) -> Timestamp;
}

/// Production clock: `Instant`-based monotonic + system wall clock.
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        SystemClock {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn mono_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    fn wall(&self) -> Timestamp {
        Timestamp::now_wall()
    }
}

pub type SharedClock = Arc<dyn Clock>;

pub fn system_clock() -> SharedClock {
    Arc::new(SystemClock::new())
}
