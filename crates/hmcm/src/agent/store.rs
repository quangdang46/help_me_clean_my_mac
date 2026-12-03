//! Lease persistence abstraction.
//!
//! GAP (store integration): `hmcm-store` already has a `leases` SQLite table
//! (`schema.sql`), a `LeaseRow` (`rows.rs`), and a `lease_event` ledger kind
//! (`ledger.rs`), but the `Store` worker API (`store.rs::StoreCmd`) exposes
//! NO lease commands — only journal/ledger/decision upserts. p3A owns
//! hmcm-store, so this bead does NOT add `StoreCmd::UpsertLease` /
//! `DeleteLease` / lease queries there.
//!
//! Needed store extension (bead note for whoever wires the daemon):
//!   - `StoreCmd::UpsertLease { row: LeaseRow, reply }`
//!   - `StoreCmd::DeleteLease { key, reply }` (or upsert with tombstone)
//!   - a read path `Store::leases()` / `leases_expiring_before(ts)` backed
//!     by `idx_lease_exp`, plus `lease_event` ledger appends for
//!     acquire/heartbeat/expire/rotate transitions (telemetry-grade).
//!
//! Until then `LeaseManager` runs on `MemoryLeaseStore` (or any impl of
//! [`LeaseStore`]); leases are in-memory authoritative for the daemon
//! lifetime and reload best-effort after restart.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use hmcm_core::lease::{Lease, LeaseState};
use serde::{Deserialize, Serialize};

use hmcm_core::clock::Timestamp;

/// Identity of a lease slot: canonical path + owner + normalized session id.
/// Mirrors the store's `leases` composite PK `(path, owner, session_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LeaseKey {
    pub path: PathBuf,
    pub owner: String,
    /// `""` when the lease has no session (manual/user holds).
    pub session_id: String,
}

/// Durable form of a [`crate::agent::manager::LeaseEntry`]. Only wall-clock
/// fields persist — monotonic deadlines are reconstructed on load (see
/// `LeaseManager::new`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedLease {
    /// Stable per-generation id (`owner|session|gN`); store PK candidate.
    pub lease_id: String,
    pub generation: u64,
    pub key: LeaseKey,
    pub lease: Lease,
    pub state: LeaseState,
    /// Wall time the state last changed (grace anchor after reload is
    /// conservatively reset to load-time — see manager docs).
    #[serde(default)]
    pub state_changed_wall: Timestamp,
}

/// Persistence port for lease records. Implementations must be `Send+Sync`;
/// the manager serializes access itself (single-threaded core, sync API).
pub trait LeaseStore: Send + Sync {
    /// All persisted lease records (any state). Used at manager startup.
    fn load_all(&self) -> Vec<PersistedLease>;
    /// Insert or replace by `lease_id`.
    fn upsert(&self, rec: &PersistedLease) -> Result<(), String>;
    /// Drop a record by `lease_id` (rare; Released records are normally kept
    /// for audit and filtered at query time).
    fn remove(&self, lease_id: &str) -> Result<(), String>;
}

/// Default store: process-lifetime memory map. Swap for a `hmcm-store`
/// adapter once `Store` grows lease commands (see module docs).
#[derive(Default)]
pub struct MemoryLeaseStore {
    map: Mutex<BTreeMap<String, PersistedLease>>,
}

impl MemoryLeaseStore {
    pub fn new() -> Self {
        Self::default()
    }
    /// Test/inspection helper.
    pub fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

impl LeaseStore for MemoryLeaseStore {
    fn load_all(&self) -> Vec<PersistedLease> {
        self.map.lock().unwrap().values().cloned().collect()
    }
    fn upsert(&self, rec: &PersistedLease) -> Result<(), String> {
        self.map
            .lock()
            .unwrap()
            .insert(rec.lease_id.clone(), rec.clone());
        Ok(())
    }
    fn remove(&self, lease_id: &str) -> Result<(), String> {
        self.map.lock().unwrap().remove(lease_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::clock::Timestamp;
    use std::time::Duration;

    fn sample() -> PersistedLease {
        PersistedLease {
            lease_id: "devin|s1|g1".into(),
            generation: 1,
            key: LeaseKey {
                path: PathBuf::from("/a/b"),
                owner: "devin".into(),
                session_id: "s1".into(),
            },
            lease: Lease {
                path: PathBuf::from("/a/b"),
                owner: "devin".into(),
                session_id: Some("s1".into()),
                kind: hmcm_core::lease::LeaseKind::AgentSession,
                agent_meta: None,
                acquired_at: Timestamp(1_000),
                heartbeat_at: Timestamp(1_000),
                expires_at: Timestamp(1_000).add(Duration::from_secs(900)),
            },
            state: LeaseState::Active,
            state_changed_wall: Timestamp(1_000),
        }
    }

    #[test]
    fn memory_store_roundtrip() {
        let s = MemoryLeaseStore::new();
        let r = sample();
        s.upsert(&r).unwrap();
        let loaded = s.load_all();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].lease_id, r.lease_id);
        assert_eq!(loaded[0].state, r.state);
        s.remove(&r.lease_id).unwrap();
        assert!(s.load_all().is_empty());
    }
}
