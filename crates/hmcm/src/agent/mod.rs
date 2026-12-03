//! Agent integration: lease protocol behavior (spec §14.2 / §26.2).
//!
//! Module map:
//! - [`config`]   — `LeaseConfig` (TTL/debounce/sweep/grace constants).
//! - [`store`]    — `LeaseStore` persistence trait + in-memory impl.
//! - [`probe`]    — `RegistryProbe` cross-check trait (live registries are
//!   wired by other beads; adapters implement this trait later).
//! - [`manager`]  — `LeaseManager`: acquire/heartbeat/release/rotate/sweep,
//!   cleanup locks, `leases_for_path` queries. Sync + testable core.
//! - [`sweeper`]  — tokio interval runner around `LeaseManager::sweep`.

pub mod config;
pub mod manager;
pub mod probe;
pub mod store;
pub mod sweeper;

pub use config::LeaseConfig;
pub use manager::{
    AcquireRequest, AcquireResult, HeartbeatOutcome, LeaseEntry, LeaseManager, SweepReport,
};
pub use probe::{NoopProbe, ProbeResult, RegistryProbe};
pub use store::{LeaseKey, LeaseStore, MemoryLeaseStore, PersistedLease};
