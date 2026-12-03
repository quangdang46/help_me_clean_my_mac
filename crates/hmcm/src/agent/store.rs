//! Lease persistence.
//!
//! Two implementations of [`LeaseStore`]:
//! - [`MemoryLeaseStore`] — process-lifetime map (tests, `--no-daemon` runs).
//! - [`StoreLeaseStore`] — durable adapter over `hmcm_store::Store`
//!   (`lease_records` table: `lease_id` PK + JSON payload + indexed
//!   `expires_at`, added by p3A). `PersistedLease` serializes whole into
//!   `payload`; `lease.expires_at` feeds the indexed column so
//!   `lease_expiring_before` can serve sweeper queries later.
//!
//! `lease_event` ledger appends for acquire/heartbeat/expire/rotate
//! transitions are the caller's job (daemon wires journal writes); this
//! port only owns the record table.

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
    /// FAIL-CLOSED: an error must propagate — silently returning empty
    /// would present "no active leases" while agent dirs lose protection.
    fn load_all(&self) -> Result<Vec<PersistedLease>, String>;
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
    fn load_all(&self) -> Result<Vec<PersistedLease>, String> {
        Ok(self.map.lock().unwrap().values().cloned().collect())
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

/// Durable [`LeaseStore`] over `hmcm_store::Store` (`lease_records` table).
/// `PersistedLease` is JSON-encoded into `payload`; `expires_at` indexes
/// `lease.expires_at` (wall deadline) for sweeper queries.
pub struct StoreLeaseStore {
    store: hmcm_store::Store,
}

impl StoreLeaseStore {
    pub fn new(store: hmcm_store::Store) -> Self {
        Self { store }
    }
}

impl LeaseStore for StoreLeaseStore {
    fn load_all(&self) -> Result<Vec<PersistedLease>, String> {
        self.store
            .lease_load_all()
            .map_err(|e| e.to_string())?
            .iter()
            .filter_map(
                |row| match serde_json::from_str::<PersistedLease>(&row.payload) {
                    Ok(rec) => Some(Ok(rec)),
                    Err(e) => {
                        tracing::error!(lease_id = %row.lease_id, "corrupt lease payload: {e}");
                        None
                    }
                },
            )
            .collect()
    }

    fn upsert(&self, rec: &PersistedLease) -> Result<(), String> {
        let payload = serde_json::to_string(rec).map_err(|e| e.to_string())?;
        self.store
            .lease_upsert(hmcm_store::rows::LeaseRecordRow {
                lease_id: rec.lease_id.clone(),
                payload,
                expires_at: rec.lease.expires_at,
            })
            .map_err(|e| e.to_string())
    }

    fn remove(&self, lease_id: &str) -> Result<(), String> {
        self.store.lease_delete(lease_id).map_err(|e| e.to_string())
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
        let loaded = s.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].lease_id, r.lease_id);
        assert_eq!(loaded[0].state, r.state);
        s.remove(&r.lease_id).unwrap();
        assert!(s.load_all().unwrap().is_empty());
    }

    #[test]
    fn store_backed_roundtrip_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let clock = hmcm_testkit::manual_clock();
        let (store, _) = hmcm_store::Store::open(&dir.path().to_path_buf(), clock).unwrap();
        let ls = StoreLeaseStore::new(store.clone());

        let r = sample();
        ls.upsert(&r).unwrap();
        let loaded = ls.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].lease_id, r.lease_id);
        assert_eq!(loaded[0].state, r.state);

        // Durable across reopen.
        drop(ls);
        drop(store);
        let clock2 = hmcm_testkit::manual_clock();
        let (store2, _) = hmcm_store::Store::open(&dir.path().to_path_buf(), clock2).unwrap();
        let ls2 = StoreLeaseStore::new(store2);
        assert_eq!(ls2.load_all().unwrap().len(), 1);

        ls2.remove(&r.lease_id).unwrap();
        assert!(ls2.load_all().unwrap().is_empty());
    }
}
