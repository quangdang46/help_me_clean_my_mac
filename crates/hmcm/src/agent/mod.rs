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
//! - [`pollers`]  — fallback session pollers (spec §26.4): devin
//!   sessions.db, claude sessions dir, codex rollouts, proc cwd sweep.
//!   Emit `AgentSession` evidence records; never touch LeaseManager
//!   internals (seam: `session_to_acquire` / `SessionSink`).
//! - [`installer`]— agent hook installer (bead k2f, spec §26.3):
//!   idempotent JSON merge into per-agent settings files driven by the
//!   adapter TOML `[[hooks]]` `events` list; `--dry-run`/doctor.

pub mod config;
pub mod installer;
pub mod manager;
pub mod pollers;
pub mod probe;
pub mod store;
pub mod sweeper;

pub use config::LeaseConfig;
pub use manager::{
    AcquireRequest, AcquireResult, HeartbeatOutcome, LeaseEntry, LeaseManager, SweepReport,
};
pub use probe::{NoopProbe, ProbeResult, RegistryProbe};
pub use store::{LeaseKey, LeaseStore, MemoryLeaseStore, PersistedLease};
