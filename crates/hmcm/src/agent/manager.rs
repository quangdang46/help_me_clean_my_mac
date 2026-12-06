//! `LeaseManager` — the behavior layer around `hmcm_core::lease::Lease`
//! (spec §14.2 / §26.2, bead help_me_clean_my_mac-lhs).
//!
//! ## Time model (locked)
//!
//! TTL/expiry math uses ONLY the monotonic clock (`Clock::mono_ms`).
//! `Lease::{acquired_at,heartbeat_at,expires_at}` are wall-clock
//! `Timestamp`s for display/persistence; the authoritative deadline is
//! `LeaseEntry::expires_mono_ms`. Wall-clock jumps can never extend or
//! kill a lease early.
//!
//! ## Protocol summary
//!
//! - acquire: canonicalize path → deny if `lock:<canon>` held by a
//!   CleanOp → else create entry with `expires = now + ttl` where ttl is
//!   the caller's validated request or `default_ttl` when none given.
//! - heartbeat: per-session debounce ≥ `heartbeat_debounce`; extends
//!   `expires` to `now + ttl` (capped at `acquired + max_ttl`, so one
//!   lease_id's total lifetime still rotates at `max_ttl`); if
//!   `now > acquired + max_ttl` → LEASE ROTATION instead: old entry →
//!   Released, new lease_id, SAME session_id, `LeaseRotation` continuity
//!   record. Rotation is atomic — the sweeper can never observe a gap.
//! - sweep (every `sweep_interval`, driven by [`crate::agent::sweeper`]):
//!   Active + past `expires_mono` → SuspectedIdle; SuspectedIdle older
//!   than `grace_after_expiry` → StaleCandidate. NEVER Released/expired-
//!   deleted on TTL alone — a crashed agent is common, not proof.
//! - cross-check (`RegistryProbe`): records confidence only; NEVER
//!   extends TTL (spec: leases are evidence, not truth).
//!
//! ## Persistence
//!
//! All mutations are upserted to the [`LeaseStore`] port. The store's
//! monotonic fields do not survive restart; on `LeaseManager::new` they
//! are reconstructed from wall-clock remainders (clamped to `max_ttl`)
//! and SuspectedIdle grace restarts conservatively. See
//! [`crate::agent::store`] for the needed `hmcm-store` extension.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hmcm_core::clock::{SharedClock, Timestamp};
use hmcm_core::error::HmcmError;
use hmcm_core::lease::{AgentMeta, Lease, LeaseKind, LeaseRotation, LeaseState};
use tracing::warn;

use crate::agent::config::LeaseConfig;
use crate::agent::probe::{NoopProbe, ProbeResult, RegistryProbe};
use crate::agent::store::{LeaseKey, LeaseStore, MemoryLeaseStore, PersistedLease};

/// Per-session runtime state: heartbeat debounce anchor + lease_id
/// generation counter (rotation/re-acquire both consume a generation).
#[derive(Clone, Debug)]
struct SessionRt {
    last_heartbeat_mono_ms: u64,
    next_generation: u64,
}

/// Runtime view of one lease: the durable [`Lease`] plus monotonic TTL
/// bookkeeping and sweeper lifecycle state.
#[derive(Clone, Debug)]
pub struct LeaseEntry {
    pub lease: Lease,
    /// Stable id for this lease generation, e.g. `devin|sess-1|g3`.
    /// Rotation issues a NEW lease_id for the SAME session_id.
    pub lease_id: String,
    pub generation: u64,
    pub state: LeaseState,
    /// Mono ms when `state` last changed — grace-period anchor.
    pub state_since_mono_ms: u64,
    pub acquired_mono_ms: u64,
    pub heartbeat_mono_ms: u64,
    /// Mono-ms deadline — the ONLY expiry authority (never wall-clock).
    pub expires_mono_ms: u64,
    /// Last registry cross-check verdict (confidence only; never extends TTL).
    pub last_probe: Option<ProbeResult>,
}

impl LeaseEntry {
    pub fn key(&self) -> LeaseKey {
        LeaseKey {
            path: self.lease.path.clone(),
            owner: self.lease.owner.clone(),
            session_id: session_norm(&self.lease.session_id).to_string(),
        }
    }
    /// Terminal for coverage purposes: released leases hold nothing.
    /// SuspectedIdle/StaleCandidate still count as coverage evidence —
    /// the sweeper never deletes on TTL alone.
    pub fn is_released(&self) -> bool {
        self.state == LeaseState::Released
    }
}

/// Minimum caller-requested TTL. Matches the daemon's `.max(60)` floor on
/// `leases.default_ttl_secs` (daemon.rs `agent_lease_config`): a sub-60s
/// lease would be shorter than one heartbeat debounce window and is
/// almost certainly an operator error, so it fails closed (see
/// [`LeaseError::InvalidTtl`]) instead of silently clamping.
pub const MIN_REQUESTED_TTL: Duration = Duration::from_secs(60);

/// What an acquire call asks for.
#[derive(Clone, Debug)]
pub struct AcquireRequest {
    /// Raw path; canonicalized internally (lexical fallback if the path
    /// does not exist yet — leases may precede the directory).
    pub path: PathBuf,
    /// "devin"|"claude"|"codex"|"user"|"hmcm"|…
    pub owner: String,
    pub session_id: Option<String>,
    pub kind: LeaseKind,
    pub agent_meta: Option<AgentMeta>,
    /// Caller-requested TTL (`ttl_secs` on the wire). `None` grants
    /// `LeaseConfig.default_ttl`; `Some` must satisfy
    /// `MIN_REQUESTED_TTL <= ttl <= LeaseConfig.max_ttl` or the call
    /// fails with [`LeaseError::InvalidTtl`] (fail-closed, never clamped).
    pub ttl: Option<Duration>,
}

/// Result of [`LeaseManager::acquire`].
#[derive(Clone, Debug)]
pub struct AcquireResult {
    pub entry: LeaseEntry,
    /// True when an existing live lease for the same key was heartbeat-
    /// refreshed instead of creating a new record (idempotent acquire).
    pub deduplicated: bool,
    /// Effective TTL granted for this acquire (requested or default),
    /// before the `acquired + max_ttl` rotation cap is applied. For a
    /// deduplicated acquire this is the TTL the refresh attempted.
    pub ttl: Duration,
}

/// Per-lease heartbeat verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeartbeatOutcome {
    /// TTL extended (or lease revived from SuspectedIdle/StaleCandidate).
    /// `ttl_secs` is the effective extension grant (already capped at
    /// `acquired + max_ttl` — so it can be shorter than requested near
    /// the cap); `expires_at_ms` is the resulting wall-clock deadline.
    Extended {
        lease_id: String,
        ttl_secs: u64,
        expires_at_ms: i64,
    },
    /// Within the per-session debounce window — no write performed.
    Debounced { lease_id: String },
    /// 24h cap hit: old lease Released, new lease_id issued, same session.
    /// `ttl_secs`/`expires_at_ms` describe the NEW lease's grant.
    Rotated {
        old_lease_id: String,
        new_lease_id: String,
        ttl_secs: u64,
        expires_at_ms: i64,
    },
    /// No live lease matched (unknown session/path, or already Released).
    Unknown,
}

/// What one [`LeaseManager::sweep`] pass transitioned.
#[derive(Clone, Debug, Default)]
pub struct SweepReport {
    /// lease_ids moved Active → SuspectedIdle this pass.
    pub to_suspected_idle: Vec<String>,
    /// lease_ids moved SuspectedIdle → StaleCandidate this pass.
    pub to_stale_candidate: Vec<String>,
}

/// Errors from lease operations.
#[derive(Debug, thiserror::Error)]
pub enum LeaseError {
    /// A CleanOp holds `lock:<canon(path)>` — new leases denied on P
    /// (spec §14.2 cleanup lock; prevents leasing a mid-deletion dir).
    #[error("path {path} is under an active CleanOp lock")]
    Locked { path: PathBuf },
    /// Caller-requested TTL outside `[MIN_REQUESTED_TTL, max_ttl]` —
    /// fail-closed (bead elx): never silently clamp an operator's TTL.
    #[error("ttl_secs {requested_secs} out of range [{min_secs}, {max_secs}]")]
    InvalidTtl {
        requested_secs: u64,
        min_secs: u64,
        max_secs: u64,
    },
    #[error("lease store: {0}")]
    Store(String),
    #[error("internal: {0}")]
    Internal(String),
}

impl From<HmcmError> for LeaseError {
    fn from(e: HmcmError) -> Self {
        LeaseError::Internal(e.to_string())
    }
}

/// Normalize `session_id`: `None` and `""` are the same bucket (manual holds).
fn session_norm(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("")
}

/// Canonicalize a path for lease identity. Uses `fs::canonicalize` when the
/// path exists; otherwise a lexical normalize (absolute-ized, `.`/`..`
/// resolved textually) so leases can be taken on not-yet-created dirs.
pub fn canon_path(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Meta-lock key denying lease acquisition during a CleanOp on P.
pub fn cleanup_lock_key(canon: &Path) -> String {
    format!("lock:{}", canon.display())
}

/// The lease authority. Single-threaded sync core; wrap in
/// `Arc<Mutex<..>>` (or tokio `Mutex`) at the daemon layer. The sweeper
/// runner in [`crate::agent::sweeper`] expects `Arc<std::sync::Mutex<..>>`.
pub struct LeaseManager {
    config: LeaseConfig,
    clock: SharedClock,
    store: Arc<dyn LeaseStore>,
    probe: Arc<dyn RegistryProbe>,
    entries: HashMap<LeaseKey, LeaseEntry>,
    /// Retired generations from rotation: same LeaseKey as their successor,
    /// so they live here (keyed by lease_id) for audit/query completeness.
    retired: HashMap<String, LeaseEntry>,
    sessions: HashMap<(String, String), SessionRt>,
    /// Held `lock:<canon>` keys for paths mid-CleanOp.
    cleanup_locks: HashSet<String>,
    /// Rotation audit trail (continuity evidence, spec §14.2).
    rotations: Vec<LeaseRotation>,
    /// Set when the lease store failed to load — sweeper/coverage must
    /// treat lease evidence as degraded (fail-closed, never silent-empty).
    store_degraded: bool,
}

impl LeaseManager {
    /// Build a manager, reloading persisted leases from `store`.
    /// `probe` may be [`NoopProbe`] until registry adapters land.
    pub fn new(
        config: LeaseConfig,
        clock: SharedClock,
        store: Arc<dyn LeaseStore>,
        probe: Arc<dyn RegistryProbe>,
    ) -> Self {
        let mut mgr = LeaseManager {
            config,
            clock,
            store,
            probe,
            entries: HashMap::new(),
            retired: HashMap::new(),
            sessions: HashMap::new(),
            cleanup_locks: HashSet::new(),
            rotations: Vec::new(),
            store_degraded: false,
        };
        mgr.load_persisted();
        mgr
    }

    /// Convenience: in-memory store + noop probe (tests, early daemon).
    pub fn in_memory(config: LeaseConfig, clock: SharedClock) -> Self {
        Self::new(
            config,
            clock,
            Arc::new(MemoryLeaseStore::new()),
            Arc::new(NoopProbe),
        )
    }

    // ---------- persistence ----------

    fn persist(&self, e: &LeaseEntry) {
        let rec = PersistedLease {
            lease_id: e.lease_id.clone(),
            generation: e.generation,
            key: e.key(),
            lease: e.lease.clone(),
            state: e.state,
            state_changed_wall: self.clock.wall(),
        };
        if let Err(e) = self.store.upsert(&rec) {
            // Persistence is recovery-aid, not authority — never fail a
            // lease op on store trouble, but make it loud.
            warn!(lease_id = %rec.lease_id, error = %e, "lease persist failed");
        }
    }

    /// Reload persisted records. Monotonic deadlines are reconstructed from
    /// wall-clock remainders clamped to `max_ttl`; SuspectedIdle grace
    /// restarts at load (conservative — errs toward MORE protection).
    /// When several generations share a LeaseKey (rotation history), the
    /// highest-generation non-Released record wins.
    fn load_persisted(&mut self) {
        let now_mono = self.mono();
        let now_wall = self.clock.wall();
        let max_ms = self.config.max_ttl.as_millis() as u64;

        let mut by_key: HashMap<LeaseKey, Vec<PersistedLease>> = HashMap::new();
        match self.store.load_all() {
            Ok(recs) => {
                for rec in recs {
                    by_key.entry(rec.key.clone()).or_default().push(rec);
                }
            }
            Err(e) => {
                // FAIL-CLOSED: an unreadable lease store means we cannot
                // prove which agent dirs are protected — mark degraded so
                // coverage consumers downgrade instead of seeing "no leases".
                self.store_degraded = true;
                warn!("lease store load failed; lease evidence degraded: {e}");
            }
        }
        for (_key, mut recs) in by_key {
            recs.sort_by_key(|r| r.generation);
            // newest non-released wins; if all released, newest released.
            let pick = recs
                .iter()
                .rev()
                .find(|r| r.state != LeaseState::Released)
                .or_else(|| recs.last());
            let Some(rec) = pick else { continue };

            let remaining_wall_ms =
                u64::try_from(rec.lease.expires_at.sub(now_wall).as_millis()).unwrap_or(u64::MAX);
            let remaining_ms = remaining_wall_ms.min(max_ms);
            let expires_mono_ms = now_mono.saturating_add(remaining_ms);
            let acquired_age_ms =
                u64::try_from(now_wall.sub(rec.lease.acquired_at).as_millis()).unwrap_or(u64::MAX);
            let acquired_mono_ms = now_mono.saturating_sub(acquired_age_ms);
            let heartbeat_age_ms =
                u64::try_from(now_wall.sub(rec.lease.heartbeat_at).as_millis()).unwrap_or(u64::MAX);
            let heartbeat_mono_ms = now_mono.saturating_sub(heartbeat_age_ms);

            let entry = LeaseEntry {
                lease: rec.lease.clone(),
                lease_id: rec.lease_id.clone(),
                generation: rec.generation,
                state: rec.state,
                state_since_mono_ms: now_mono,
                acquired_mono_ms,
                heartbeat_mono_ms,
                expires_mono_ms,
                last_probe: None,
            };
            let skey = (
                entry.lease.owner.clone(),
                session_norm(&entry.lease.session_id).to_string(),
            );
            let srt = self.sessions.entry(skey).or_insert(SessionRt {
                last_heartbeat_mono_ms: heartbeat_mono_ms,
                next_generation: rec.generation + 1,
            });
            srt.last_heartbeat_mono_ms = srt.last_heartbeat_mono_ms.max(heartbeat_mono_ms);
            srt.next_generation = srt.next_generation.max(rec.generation + 1);
            self.entries.insert(rec.key.clone(), entry);
        }
    }

    // ---------- clock helpers ----------

    fn mono(&self) -> u64 {
        self.clock.mono_ms()
    }
    fn wall(&self) -> Timestamp {
        self.clock.wall()
    }
    fn max_ttl_ms(&self) -> u64 {
        self.config.max_ttl.as_millis() as u64
    }
    fn debounce_ms(&self) -> u64 {
        self.config.heartbeat_debounce.as_millis() as u64
    }
    fn grace_ms(&self) -> u64 {
        self.config.grace_after_expiry.as_millis() as u64
    }

    /// Inclusive `[min, max]` bounds for a caller-requested TTL
    /// (`MIN_REQUESTED_TTL`, `LeaseConfig.max_ttl`). The daemon validates
    /// wire input against these before calling acquire/heartbeat.
    pub fn requested_ttl_bounds(&self) -> (Duration, Duration) {
        (MIN_REQUESTED_TTL, self.config.max_ttl)
    }

    /// Validate + resolve a caller-requested TTL: `None` grants
    /// `default_ttl` (always trusted — it comes from guardian.yaml,
    /// floored at daemon boot); `Some` must lie in
    /// `[MIN_REQUESTED_TTL, max_ttl]` or [`LeaseError::InvalidTtl`] —
    /// never clamped, since silently granting a different TTL hides
    /// operator error. Public so the daemon fails closed at the IPC
    /// boundary with the manager's own bounds.
    pub fn validate_requested_ttl(
        &self,
        requested: Option<Duration>,
    ) -> Result<Duration, LeaseError> {
        self.resolve_ttl(requested)
    }

    fn resolve_ttl(&self, requested: Option<Duration>) -> Result<Duration, LeaseError> {
        let Some(ttl) = requested else {
            return Ok(self.config.default_ttl);
        };
        if ttl < MIN_REQUESTED_TTL || ttl > self.config.max_ttl {
            return Err(LeaseError::InvalidTtl {
                requested_secs: ttl.as_secs(),
                min_secs: MIN_REQUESTED_TTL.as_secs(),
                max_secs: self.config.max_ttl.as_secs(),
            });
        }
        Ok(ttl)
    }

    // ---------- cleanup locks (spec §14.2) ----------

    /// Begin a CleanOp on `path`: installs `lock:<canon(path)>` so new
    /// lease acquisition on that path is DENIED until [`Self::end_clean_op`].
    /// Returns the lock key (hand to the CleanOp for release).
    pub fn begin_clean_op(&mut self, path: &Path) -> String {
        let key = cleanup_lock_key(&canon_path(path));
        self.cleanup_locks.insert(key.clone());
        key
    }

    /// End a CleanOp; removes the meta-lock.
    pub fn end_clean_op(&mut self, lock_key: &str) {
        self.cleanup_locks.remove(lock_key);
    }

    /// True while `lock:<canon(path)>` is held.
    pub fn is_locked(&self, path: &Path) -> bool {
        self.cleanup_locks
            .contains(&cleanup_lock_key(&canon_path(path)))
    }

    // ---------- acquire / heartbeat / release ----------

    /// Acquire (or idempotently refresh) a lease on `req.path`.
    /// Denied with [`LeaseError::Locked`] while a CleanOp holds the path,
    /// or [`LeaseError::InvalidTtl`] for an out-of-range `req.ttl`.
    /// Validation runs FIRST (before the lock/idempotency checks) so a
    /// malformed TTL fails closed even when no lease would be created.
    pub fn acquire(&mut self, req: AcquireRequest) -> Result<AcquireResult, LeaseError> {
        let ttl = self.resolve_ttl(req.ttl)?;
        let ttl_ms = ttl.as_millis() as u64;
        let canon = canon_path(&req.path);
        if self.is_locked(&canon) {
            return Err(LeaseError::Locked { path: canon });
        }
        let key = LeaseKey {
            path: canon,
            owner: req.owner.clone(),
            session_id: session_norm(&req.session_id).to_string(),
        };

        // Idempotent acquire: a live lease on the same slot is a heartbeat
        // granting the same effective TTL.
        if let Some(existing) = self.entries.get(&key) {
            if !existing.is_released() {
                let _ = self.heartbeat_entry(&key, ttl);
                let entry = self.entries.get(&key).unwrap().clone();
                return Ok(AcquireResult {
                    entry,
                    deduplicated: true,
                    ttl,
                });
            }
        }

        let now = self.mono();
        let wall = self.wall();
        let skey = (req.owner.clone(), key.session_id.clone());
        let gen = {
            let srt = self.sessions.entry(skey).or_insert(SessionRt {
                last_heartbeat_mono_ms: now,
                next_generation: 1,
            });
            let g = srt.next_generation;
            srt.next_generation += 1;
            srt.last_heartbeat_mono_ms = now;
            g
        };

        let lease = Lease {
            path: key.path.clone(),
            owner: req.owner.clone(),
            session_id: req.session_id.clone(),
            kind: req.kind,
            agent_meta: req.agent_meta.clone(),
            acquired_at: wall,
            heartbeat_at: wall,
            expires_at: wall.add(ttl),
        };
        let entry = LeaseEntry {
            lease_id: lease_id_for(&req.owner, session_norm(&req.session_id), gen),
            generation: gen,
            lease,
            state: LeaseState::Active,
            state_since_mono_ms: now,
            acquired_mono_ms: now,
            heartbeat_mono_ms: now,
            expires_mono_ms: now.saturating_add(ttl_ms),
            last_probe: None,
        };
        self.entries.insert(key.clone(), entry.clone());
        self.persist(&entry);
        Ok(AcquireResult {
            entry,
            deduplicated: false,
            ttl,
        })
    }

    /// Heartbeat for a session (optionally narrowed to one path).
    /// Debounced per session; extends TTL; rotates past the 24h cap.
    /// Returns one outcome per matched lease ([] → caller sees `Unknown`
    /// only when nothing matched at all — see return contract below).
    ///
    /// `ttl` is the caller's validated grant (`None` → `default_ttl`).
    /// Validation is the caller's job (`resolve_ttl` is private); the
    /// daemon IPC layer rejects out-of-range values before calling.
    pub fn heartbeat(
        &mut self,
        owner: &str,
        session_id: Option<&str>,
        path: Option<&Path>,
        ttl: Option<Duration>,
    ) -> Vec<HeartbeatOutcome> {
        let grant = ttl.unwrap_or(self.config.default_ttl);
        let sess = session_id.unwrap_or("");
        let canon_filter = path.map(canon_path);
        let keys: Vec<LeaseKey> = self
            .entries
            .iter()
            .filter(|(k, e)| {
                k.owner == owner
                    && k.session_id == sess
                    && !e.is_released()
                    && canon_filter.as_ref().is_none_or(|c| *c == k.path)
            })
            .map(|(k, _)| k.clone())
            .collect();
        if keys.is_empty() {
            return vec![HeartbeatOutcome::Unknown];
        }
        keys.iter()
            .map(|k| self.heartbeat_entry(k, grant))
            .collect()
    }

    /// Heartbeat one lease slot. Applies debounce → rotation-or-extend.
    fn heartbeat_entry(&mut self, key: &LeaseKey, grant: Duration) -> HeartbeatOutcome {
        let Some(entry) = self.entries.get(key).cloned() else {
            return HeartbeatOutcome::Unknown;
        };
        if entry.is_released() {
            return HeartbeatOutcome::Unknown;
        }
        let now = self.mono();
        let skey = (key.owner.clone(), key.session_id.clone());

        // Per-session debounce: heartbeats closer than the configured
        // interval are absorbed — the lease was already extended recently.
        let last_hb = self
            .sessions
            .get(&skey)
            .map(|s| s.last_heartbeat_mono_ms)
            .unwrap_or(entry.heartbeat_mono_ms);
        if now.saturating_sub(last_hb) < self.debounce_ms() {
            return HeartbeatOutcome::Debounced {
                lease_id: entry.lease_id,
            };
        }

        // 24h cap per lease_id → rotation (new lease_id, same session_id,
        // continuity via LeaseRotation — never a coverage gap).
        if now > entry.acquired_mono_ms.saturating_add(self.max_ttl_ms()) {
            let new_entry = self.rotate(key, &entry, grant);
            return HeartbeatOutcome::Rotated {
                old_lease_id: entry.lease_id,
                new_lease_id: new_entry.lease_id,
                ttl_secs: new_entry.expires_mono_ms.saturating_sub(now) / 1000,
                expires_at_ms: new_entry.lease.expires_at.as_millis(),
            };
        }

        // Extend: expires = min(now + grant, acquired + max_ttl). The cap
        // bounds one lease_id's total lifetime: a large grant near the cap
        // shortens to the cap (reported in `ttl_secs`), and the NEXT
        // heartbeat past the cap rotates to a fresh lease_id.
        let cap = entry.acquired_mono_ms.saturating_add(self.max_ttl_ms());
        let new_expiry = now.saturating_add(grant.as_millis() as u64).min(cap);
        let wall = self.wall();
        let mut updated = entry.clone();
        updated.heartbeat_mono_ms = now;
        updated.expires_mono_ms = new_expiry;
        updated.lease.heartbeat_at = wall;
        updated.lease.expires_at = wall.add(Duration::from_millis(new_expiry.saturating_sub(now)));
        if updated.state != LeaseState::Active {
            // Fresh heartbeat is evidence of life: revive from
            // SuspectedIdle/StaleCandidate (grace exists precisely for
            // crashed-then-revived sessions).
            updated.state = LeaseState::Active;
            updated.state_since_mono_ms = now;
        }
        self.entries.insert(key.clone(), updated.clone());
        self.persist(&updated);
        if let Some(s) = self.sessions.get_mut(&skey) {
            s.last_heartbeat_mono_ms = now;
        }
        HeartbeatOutcome::Extended {
            lease_id: updated.lease_id.clone(),
            ttl_secs: new_expiry.saturating_sub(now) / 1000,
            expires_at_ms: updated.lease.expires_at.as_millis(),
        }
    }

    /// Lease rotation: old generation Released, new lease_id issued for the
    /// SAME (path, owner, session_id) slot, continuity recorded. Atomic —
    /// sweeper never sees a gap. The new generation is granted `grant`
    /// (the heartbeat's effective TTL) so a caller-requested TTL survives
    /// rotation instead of silently reverting to the default.
    fn rotate(&mut self, key: &LeaseKey, old: &LeaseEntry, grant: Duration) -> LeaseEntry {
        let now = self.mono();
        let wall = self.wall();
        let skey = (key.owner.clone(), key.session_id.clone());

        let mut retired = old.clone();
        retired.state = LeaseState::Released;
        retired.state_since_mono_ms = now;
        self.persist(&retired);
        self.retired.insert(retired.lease_id.clone(), retired);

        let gen = {
            let srt = self.sessions.entry(skey.clone()).or_insert(SessionRt {
                last_heartbeat_mono_ms: now,
                next_generation: old.generation + 1,
            });
            let g = srt.next_generation.max(old.generation + 1);
            srt.next_generation = g + 1;
            srt.last_heartbeat_mono_ms = now;
            g
        };

        let lease = Lease {
            path: key.path.clone(),
            owner: key.owner.clone(),
            session_id: old.lease.session_id.clone(),
            kind: old.lease.kind,
            // Continuity note: AgentMeta has no dedicated field (core type,
            // owned by bead fkh) — rotation continuity is carried by the
            // LeaseRotation record + shared session_id. See bead report.
            agent_meta: old.lease.agent_meta.clone(),
            acquired_at: wall,
            heartbeat_at: wall,
            expires_at: wall.add(grant),
        };
        let new_entry = LeaseEntry {
            lease_id: lease_id_for(&key.owner, &key.session_id, gen),
            generation: gen,
            lease,
            state: LeaseState::Active,
            state_since_mono_ms: now,
            acquired_mono_ms: now,
            heartbeat_mono_ms: now,
            expires_mono_ms: now.saturating_add(grant.as_millis() as u64),
            last_probe: None,
        };

        self.rotations.push(LeaseRotation {
            session_id: key.session_id.clone(),
            old_lease_path: key.path.clone(),
            new_lease_path: key.path.clone(),
            rotated_at: wall,
        });

        self.entries.insert(key.clone(), new_entry.clone());
        self.persist(&new_entry);
        new_entry
    }

    /// Release live leases matching (owner, session, optional path).
    /// Returns how many leases were released.
    pub fn release(&mut self, owner: &str, session_id: Option<&str>, path: Option<&Path>) -> usize {
        let sess = session_id.unwrap_or("");
        let canon_filter = path.map(canon_path);
        let keys: Vec<LeaseKey> = self
            .entries
            .iter()
            .filter(|(k, e)| {
                k.owner == owner
                    && k.session_id == sess
                    && !e.is_released()
                    && canon_filter.as_ref().is_none_or(|c| *c == k.path)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut n = 0;
        let now = self.mono();
        for k in keys {
            if let Some(e) = self.entries.get_mut(&k) {
                e.state = LeaseState::Released;
                e.state_since_mono_ms = now;
                let snapshot = e.clone();
                self.persist(&snapshot);
                n += 1;
            }
        }
        n
    }

    // ---------- sweeper (spec §14.2) ----------

    /// One sweeper pass. Expired → SuspectedIdle; grace elapsed →
    /// StaleCandidate. Never releases/deletes — expiry alone is not proof
    /// of abandonment.
    pub fn sweep(&mut self) -> SweepReport {
        let now = self.mono();
        let grace = self.grace_ms();
        let keys: Vec<LeaseKey> = self.entries.keys().cloned().collect();
        let mut report = SweepReport::default();
        for k in keys {
            let Some(e) = self.entries.get(&k).cloned() else {
                continue;
            };
            if e.is_released() {
                continue;
            }
            let new_state = match e.state {
                LeaseState::Active if now > e.expires_mono_ms => LeaseState::SuspectedIdle,
                LeaseState::SuspectedIdle if now.saturating_sub(e.state_since_mono_ms) > grace => {
                    LeaseState::StaleCandidate
                }
                _ => continue,
            };
            if let Some(slot) = self.entries.get_mut(&k) {
                slot.state = new_state;
                slot.state_since_mono_ms = now;
                let snapshot = slot.clone();
                self.persist(&snapshot);
            }
            match new_state {
                LeaseState::SuspectedIdle => report.to_suspected_idle.push(e.lease_id.clone()),
                LeaseState::StaleCandidate => report.to_stale_candidate.push(e.lease_id.clone()),
                _ => {}
            }
        }
        report
    }

    // ---------- cross-check ----------

    /// All lease slots: live entries plus retired rotation generations.
    fn all_slots(&self) -> impl Iterator<Item = &LeaseEntry> {
        self.entries.values().chain(self.retired.values())
    }

    /// Cross-check a lease against live registries via the wired
    /// [`RegistryProbe`]. Records the verdict on the entry for observability.
    /// NEVER extends TTL — spec: a lease without live process+heartbeat
    /// still expires normally; the probe only adds confidence.
    pub fn cross_check(&mut self, lease_id: &str) -> Option<ProbeResult> {
        let entry = self.all_slots().find(|e| e.lease_id == lease_id)?;
        let lease = entry.lease.clone();
        let result = self.probe.probe(&lease);
        if let Some(slot) = self
            .entries
            .values_mut()
            .chain(self.retired.values_mut())
            .find(|e| e.lease_id == lease_id)
        {
            slot.last_probe = Some(result.clone());
        }
        Some(result)
    }

    // ---------- queries ----------

    /// Leases covering `path`: every non-Released lease whose canonical
    /// path equals `path` or is an ANCESTOR of it ("path + ancestors" —
    /// an ancestor lease covers everything below it). Includes
    /// SuspectedIdle/StaleCandidate: they remain coverage evidence until
    /// explicitly released.
    pub fn leases_for_path(&self, path: &Path) -> Vec<LeaseEntry> {
        let q = canon_path(path);
        let mut out: Vec<LeaseEntry> = self
            .all_slots()
            .filter(|e| !e.is_released() && (e.lease.path == q || q.starts_with(&e.lease.path)))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.lease.path.cmp(&b.lease.path));
        out
    }

    /// Non-Released leases strictly UNDER `path` (descendants) — e.g. all
    /// session leases inside a worktree root being evaluated for cleanup.
    pub fn leases_under(&self, path: &Path) -> Vec<LeaseEntry> {
        let q = canon_path(path);
        let mut out: Vec<LeaseEntry> = self
            .all_slots()
            .filter(|e| !e.is_released() && e.lease.path != q && e.lease.path.starts_with(&q))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.lease.path.cmp(&b.lease.path));
        out
    }

    /// True when the lease store failed to load — lease-derived evidence
    /// is degraded and coverage consumers should downgrade (fail-closed).
    pub fn store_degraded(&self) -> bool {
        self.store_degraded
    }

    /// All leases in Active state (the "active lease listing").
    pub fn active_leases(&self) -> Vec<LeaseEntry> {
        let mut out: Vec<LeaseEntry> = self
            .all_slots()
            .filter(|e| e.state == LeaseState::Active)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.lease.path.cmp(&b.lease.path));
        out
    }

    /// Every tracked entry, any state (audit/debug) — includes retired
    /// rotation generations.
    pub fn all_entries(&self) -> Vec<LeaseEntry> {
        let mut out: Vec<LeaseEntry> = self.all_slots().cloned().collect();
        out.sort_by(|a, b| a.lease.path.cmp(&b.lease.path));
        out
    }

    /// Rotation audit trail — continuity evidence for >24h sessions.
    pub fn rotations(&self) -> &[LeaseRotation] {
        &self.rotations
    }

    /// Config snapshot (daemon diagnostics).
    pub fn config(&self) -> &LeaseConfig {
        &self.config
    }
}

/// lease_id format: `{owner}|{session}|g{generation}`. Session `""` for
/// manual holds. Generation makes every rotation/re-acquire unique while
/// keeping ids deterministic for tests.
fn lease_id_for(owner: &str, session: &str, gen: u64) -> String {
    format!("{owner}|{session}|g{gen}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::probe::NoopProbe;
    use hmcm_core::clock::Timestamp;
    use hmcm_testkit::ManualClock;
    use std::sync::Arc;

    const DAY_MS: u64 = 86_400_000;

    fn clock() -> (SharedClock, Arc<ManualClock>) {
        let mc = Arc::new(ManualClock::new(1_000_000, 1_700_000_000_000));
        (mc.clone() as SharedClock, mc)
    }

    fn mgr() -> (LeaseManager, Arc<ManualClock>) {
        let (c, mc) = clock();
        (LeaseManager::in_memory(LeaseConfig::default(), c), mc)
    }

    fn acquire(m: &mut LeaseManager, path: &str, session: &str) -> LeaseEntry {
        m.acquire(AcquireRequest {
            path: PathBuf::from(path),
            owner: "devin".into(),
            session_id: Some(session.into()),
            kind: LeaseKind::AgentSession,
            agent_meta: None,
            ttl: None,
        })
        .unwrap()
        .entry
    }

    // ---------- TTL expiry + sweeper grace ----------

    #[test]
    fn ttl_expiry_progresses_idle_then_stale_never_deleted() {
        let (mut m, mc) = mgr();
        let e = acquire(&mut m, "/a/b", "s1");
        let expires = e.expires_mono_ms;

        // Just before expiry: sweep is a no-op.
        mc.advance(899_000);
        let r = m.sweep();
        assert!(r.to_suspected_idle.is_empty());
        assert_eq!(m.all_entries()[0].state, LeaseState::Active);

        // Past expiry: SuspectedIdle — NOT released/deleted.
        mc.advance(2_000);
        assert!(mc.mono() > expires);
        let r = m.sweep();
        assert_eq!(r.to_suspected_idle.len(), 1);
        let e = &m.all_entries()[0];
        assert_eq!(e.state, LeaseState::SuspectedIdle);
        assert!(!e.is_released());

        // Within grace: still SuspectedIdle.
        mc.advance(3 * DAY_MS);
        let r = m.sweep();
        assert!(r.to_stale_candidate.is_empty());
        assert_eq!(m.all_entries()[0].state, LeaseState::SuspectedIdle);

        // Grace elapsed (>7d): StaleCandidate — still not deleted.
        mc.advance(5 * DAY_MS);
        let r = m.sweep();
        assert_eq!(r.to_stale_candidate.len(), 1);
        let e = &m.all_entries()[0];
        assert_eq!(e.state, LeaseState::StaleCandidate);
        assert!(!e.is_released());
        assert_eq!(m.all_entries().len(), 1, "expiry alone must never delete");
    }

    #[test]
    fn heartbeat_revives_from_suspected_idle() {
        let (mut m, mc) = mgr();
        acquire(&mut m, "/a/b", "s1");
        mc.advance(901_000);
        m.sweep();
        assert_eq!(m.all_entries()[0].state, LeaseState::SuspectedIdle);

        // Heartbeat during grace: debounce long past → Extended + Active.
        let out = m.heartbeat("devin", Some("s1"), None, None);
        assert!(matches!(out[0], HeartbeatOutcome::Extended { .. }));
        let e = &m.all_entries()[0];
        assert_eq!(e.state, LeaseState::Active);
        assert!(e.expires_mono_ms > mc.mono());
    }

    // ---------- heartbeat debounce ----------

    #[test]
    fn heartbeat_debounced_within_60s() {
        let (mut m, mc) = mgr();
        let e0 = acquire(&mut m, "/a/b", "s1");
        let exp0 = e0.expires_mono_ms;

        mc.advance(30_000); // < 60s debounce
        let out = m.heartbeat("devin", Some("s1"), None, None);
        assert!(matches!(out[0], HeartbeatOutcome::Debounced { .. }));
        assert_eq!(
            m.all_entries()[0].expires_mono_ms,
            exp0,
            "debounced = no extension"
        );

        mc.advance(31_000); // 61s since acquire
        let out = m.heartbeat("devin", Some("s1"), None, None);
        assert!(matches!(out[0], HeartbeatOutcome::Extended { .. }));
        let e = &m.all_entries()[0];
        assert_eq!(e.expires_mono_ms, mc.mono() + 900_000);
        assert!(e.expires_mono_ms > exp0);
    }

    // ---------- 24h rotation ----------

    #[test]
    fn rotation_at_24h_same_session_continuous() {
        let (mut m, mc) = mgr();
        let e0 = acquire(&mut m, "/a/b", "long-session");
        let old_id = e0.lease_id.clone();

        // Heartbeat just past the 24h cap → rotation, not expiry.
        mc.advance(24 * 3_600_000 + 1_000);
        let out = m.heartbeat("devin", Some("long-session"), None, None);
        let HeartbeatOutcome::Rotated {
            old_lease_id,
            new_lease_id,
            ttl_secs,
            expires_at_ms,
        } = &out[0]
        else {
            panic!("expected rotation, got {out:?}");
        };
        assert_eq!(old_lease_id, &old_id);
        assert_ne!(new_lease_id, &old_id);
        assert_eq!(*ttl_secs, 900, "rotation grants default_ttl by default");
        assert_eq!(
            *expires_at_ms,
            m.all_entries()
                .iter()
                .find(|e| e.lease_id == *new_lease_id)
                .unwrap()
                .lease
                .expires_at
                .as_millis()
        );

        // Same session_id retained; continuity recorded.
        let entries = m.all_entries();
        let live = entries
            .iter()
            .find(|e| e.lease_id == *new_lease_id)
            .unwrap();
        assert_eq!(live.lease.session_id.as_deref(), Some("long-session"));
        assert_eq!(live.state, LeaseState::Active);
        assert_eq!(m.rotations().len(), 1);
        assert_eq!(m.rotations()[0].session_id, "long-session");

        // Sweeper sees NO coverage gap: still Active, fresh TTL.
        let r = m.sweep();
        assert!(r.to_suspected_idle.is_empty());
        assert_eq!(m.active_leases().len(), 1);

        // The retired generation is Released (audit), not deleted.
        let old = entries.iter().find(|e| e.lease_id == old_id).unwrap();
        assert_eq!(old.state, LeaseState::Released);
    }

    #[test]
    fn heartbeat_before_cap_extends_but_capped_at_max() {
        let (mut m, mc) = mgr();
        let e0 = acquire(&mut m, "/a/b", "s1");
        // 23h59m in: now+ttl would exceed acquired+24h → expiry capped at max.
        mc.advance(24 * 3_600_000 - 800_000);
        let out = m.heartbeat("devin", Some("s1"), None, None);
        assert!(matches!(out[0], HeartbeatOutcome::Extended { .. }));
        let e = &m.all_entries()[0];
        assert_eq!(e.expires_mono_ms, e0.acquired_mono_ms + 24 * 3_600_000);
    }

    // ---------- cleanup lock ----------

    #[test]
    fn clean_op_lock_denies_new_lease() {
        let (mut m, _mc) = mgr();
        let lock = m.begin_clean_op(Path::new("/a/b"));
        assert!(m.is_locked(Path::new("/a/b")));

        let err = m
            .acquire(AcquireRequest {
                path: PathBuf::from("/a/b"),
                owner: "claude".into(),
                session_id: Some("s9".into()),
                kind: LeaseKind::AgentSession,
                ttl: None,
                agent_meta: None,
            })
            .unwrap_err();
        assert!(matches!(err, LeaseError::Locked { .. }));

        // Different path unaffected.
        acquire(&mut m, "/a/c", "s9");

        m.end_clean_op(&lock);
        assert!(!m.is_locked(Path::new("/a/b")));
        acquire(&mut m, "/a/b", "s9"); // now allowed
    }

    // ---------- queries ----------

    #[test]
    fn leases_for_path_covers_path_and_ancestors() {
        let (mut m, _mc) = mgr();
        acquire(&mut m, "/a", "s1");
        acquire(&mut m, "/a/b", "s2");
        acquire(&mut m, "/a/b/c", "s3");
        acquire(&mut m, "/x", "s4");

        // Query deep path: leases at /a, /a/b, /a/b/c all cover it.
        let got = m.leases_for_path(Path::new("/a/b/c/d"));
        let paths: Vec<_> = got.iter().map(|e| e.lease.path.clone()).collect();
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/a"),
                PathBuf::from("/a/b"),
                PathBuf::from("/a/b/c")
            ]
        );

        // Query /a/b: covering = /a + /a/b (NOT descendant /a/b/c).
        let got = m.leases_for_path(Path::new("/a/b"));
        assert_eq!(got.len(), 2);
        // Descendants query finds /a/b/c under /a/b.
        let under = m.leases_under(Path::new("/a/b"));
        assert_eq!(under.len(), 1);
        assert_eq!(under[0].lease.path, PathBuf::from("/a/b/c"));
    }

    #[test]
    fn active_leases_excludes_released_and_idle() {
        let (mut m, mc) = mgr();
        acquire(&mut m, "/a", "s1");
        acquire(&mut m, "/b", "s2");
        m.release("devin", Some("s2"), None);
        mc.advance(901_000);
        m.sweep(); // /a → SuspectedIdle

        let active = m.active_leases();
        assert!(active.is_empty(), "active = strictly Active state");
        assert_eq!(
            m.leases_for_path(Path::new("/a")).len(),
            1,
            "idle still covers"
        );
        assert!(
            m.leases_for_path(Path::new("/b")).is_empty(),
            "released holds nothing"
        );
    }

    // ---------- cross-check never extends TTL ----------

    #[test]
    fn cross_check_records_confidence_but_never_extends() {
        let (c, mc) = clock();
        let mut m = LeaseManager::new(
            LeaseConfig::default(),
            c,
            Arc::new(MemoryLeaseStore::new()),
            Arc::new(NoopProbe),
        );
        let e = acquire(&mut m, "/a/b", "s1");
        let exp0 = e.expires_mono_ms;

        let verdict = m.cross_check(&e.lease_id).unwrap();
        assert_eq!(verdict, ProbeResult::Unknown);
        assert_eq!(
            m.all_entries()[0].expires_mono_ms,
            exp0,
            "probe must not extend TTL"
        );
        assert_eq!(m.all_entries()[0].last_probe, Some(ProbeResult::Unknown));

        // Dead lease (no live process) still expires normally.
        mc.advance(901_000);
        m.sweep();
        assert_eq!(m.all_entries()[0].state, LeaseState::SuspectedIdle);
    }

    // ---------- persistence roundtrip ----------

    #[test]
    fn leases_survive_manager_restart_via_store() {
        let store = Arc::new(MemoryLeaseStore::new());
        let (c1, _mc) = clock();
        {
            let mut m = LeaseManager::new(
                LeaseConfig::default(),
                c1.clone(),
                store.clone(),
                Arc::new(NoopProbe),
            );
            acquire(&mut m, "/a/b", "s1");
        }
        // "Restart": new manager over the same store AND same clock.
        let mut m2 = LeaseManager::new(LeaseConfig::default(), c1, store, Arc::new(NoopProbe));
        let entries = m2.all_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].lease.session_id.as_deref(), Some("s1"));
        assert_eq!(entries[0].state, LeaseState::Active);
        // Reloaded expiry derives from the wall remainder — still future.
        mc_advance_check(&mut m2);
    }

    /// The reloaded lease must still be live: a heartbeat extends it rather
    /// than reporting Unknown.
    fn mc_advance_check(m: &mut LeaseManager) {
        let out = m.heartbeat("devin", Some("s1"), None, None);
        assert!(
            matches!(
                out[0],
                HeartbeatOutcome::Extended { .. } | HeartbeatOutcome::Debounced { .. }
            ),
            "reloaded lease must accept heartbeats, got {out:?}"
        );
    }

    // ---------- misc ----------

    #[test]
    fn acquire_is_idempotent_and_release_works() {
        let (mut m, _mc) = mgr();
        let a = m
            .acquire(AcquireRequest {
                path: PathBuf::from("/a/b"),
                owner: "devin".into(),
                session_id: Some("s1".into()),
                kind: LeaseKind::AgentSession,
                ttl: None,
                agent_meta: None,
            })
            .unwrap();
        let b = m
            .acquire(AcquireRequest {
                path: PathBuf::from("/a/b"),
                owner: "devin".into(),
                session_id: Some("s1".into()),
                kind: LeaseKind::AgentSession,
                ttl: None,
                agent_meta: None,
            })
            .unwrap();
        assert!(b.deduplicated);
        assert_eq!(a.entry.lease_id, b.entry.lease_id);
        assert_eq!(m.all_entries().len(), 1);

        assert_eq!(m.release("devin", Some("s1"), None), 1);
        assert!(m.leases_for_path(Path::new("/a/b")).is_empty());
        // Heartbeat after release → Unknown.
        assert_eq!(
            m.heartbeat("devin", Some("s1"), None, None),
            vec![HeartbeatOutcome::Unknown]
        );
    }

    #[test]
    fn wall_clock_jump_does_not_affect_ttl() {
        // Monotonic clock is authoritative: jumping WALL time backwards
        // must not extend a lease.
        let mc = Arc::new(ManualClock::new(1_000_000, 1_700_000_000_000));
        let mut m = LeaseManager::in_memory(LeaseConfig::default(), mc.clone() as SharedClock);
        let e = acquire(&mut m, "/a/b", "s1");
        let exp = e.expires_mono_ms;

        // Wall jumps backward 1h; mono does not move.
        mc.set_wall_ms(1_700_000_000_000 - 3_600_000);
        assert_eq!(m.all_entries()[0].expires_mono_ms, exp);
        mc.advance(901_000);
        m.sweep();
        assert_eq!(m.all_entries()[0].state, LeaseState::SuspectedIdle);
    }

    #[test]
    fn canon_path_normalizes_nonexistent() {
        let p = canon_path(Path::new("/a/./b/../c"));
        assert_eq!(p, PathBuf::from("/a/c"));
    }

    // ---------- caller-requested TTL (bead elx) ----------

    fn acquire_with_ttl(
        m: &mut LeaseManager,
        path: &str,
        session: &str,
        ttl: Option<Duration>,
    ) -> Result<AcquireResult, LeaseError> {
        m.acquire(AcquireRequest {
            path: PathBuf::from(path),
            owner: "devin".into(),
            session_id: Some(session.into()),
            kind: LeaseKind::AgentSession,
            ttl,
            agent_meta: None,
        })
    }

    #[test]
    fn requested_ttl_sets_expiry() {
        let (mut m, mc) = mgr();
        let res = acquire_with_ttl(&mut m, "/a/b", "s1", Some(Duration::from_secs(3600))).unwrap();
        assert!(!res.deduplicated);
        assert_eq!(res.ttl, Duration::from_secs(3600));
        assert_eq!(res.entry.expires_mono_ms, mc.mono() + 3_600_000);
        assert_eq!(
            res.entry.lease.expires_at.as_millis() - res.entry.lease.acquired_at.as_millis(),
            3_600_000
        );
        // And it survives the sweeper at the requested horizon (not 900s).
        mc.advance(901_000);
        assert!(m.sweep().to_suspected_idle.is_empty());
        mc.advance(3_600_000 - 901_000 + 1_000);
        assert_eq!(m.sweep().to_suspected_idle.len(), 1);
    }

    #[test]
    fn requested_ttl_defaults_and_boundaries() {
        let (mut m, mc) = mgr();
        // None => default_ttl (900s).
        let res = acquire_with_ttl(&mut m, "/a", "dflt", None).unwrap();
        assert_eq!(res.ttl, Duration::from_secs(900));
        assert_eq!(res.entry.expires_mono_ms, mc.mono() + 900_000);
        // Inclusive floor (60s) and cap (max_ttl = 24h) both grant.
        let lo = acquire_with_ttl(&mut m, "/b", "lo", Some(Duration::from_secs(60))).unwrap();
        assert_eq!(lo.ttl, Duration::from_secs(60));
        assert_eq!(lo.entry.expires_mono_ms, mc.mono() + 60_000);
        let hi = acquire_with_ttl(&mut m, "/c", "hi", Some(Duration::from_secs(86_400))).unwrap();
        assert_eq!(hi.ttl, Duration::from_secs(86_400));
        assert_eq!(hi.entry.expires_mono_ms, mc.mono() + 86_400_000);
        // Bounds accessor agrees with the enforced limits.
        assert_eq!(
            m.requested_ttl_bounds(),
            (Duration::from_secs(60), Duration::from_secs(86_400))
        );
    }

    #[test]
    fn requested_ttl_out_of_range_fails_closed() {
        let (mut m, _mc) = mgr();
        for secs in [0u64, 1, 59, 86_401, 999_999_999] {
            let err =
                acquire_with_ttl(&mut m, "/x", "s1", Some(Duration::from_secs(secs))).unwrap_err();
            assert!(
                matches!(
                    err,
                    LeaseError::InvalidTtl {
                        requested_secs,
                        min_secs: 60,
                        max_secs: 86_400,
                    } if requested_secs == secs
                ),
                "secs={secs}: got {err:?}"
            );
        }
        assert!(m.all_entries().is_empty(), "nothing granted on failure");

        // Fail-closed even when the slot already holds a live lease
        // (validation precedes the idempotent-acquire path).
        acquire_with_ttl(&mut m, "/y", "s1", None).unwrap();
        let err = acquire_with_ttl(&mut m, "/y", "s1", Some(Duration::from_secs(30))).unwrap_err();
        assert!(matches!(err, LeaseError::InvalidTtl { .. }));
    }

    #[test]
    fn requested_ttl_respected_on_dedup_refresh() {
        let (mut m, mc) = mgr();
        acquire_with_ttl(&mut m, "/a/b", "s1", None).unwrap();
        mc.advance(61_000); // past debounce so the refresh extends
        let res = acquire_with_ttl(&mut m, "/a/b", "s1", Some(Duration::from_secs(3600))).unwrap();
        assert!(res.deduplicated);
        assert_eq!(res.ttl, Duration::from_secs(3600));
        assert_eq!(res.entry.expires_mono_ms, mc.mono() + 3_600_000);
    }

    #[test]
    fn heartbeat_requested_ttl_extends_to_grant() {
        let (mut m, mc) = mgr();
        acquire_with_ttl(&mut m, "/a/b", "s1", None).unwrap();
        mc.advance(61_000);
        let out = m.heartbeat("devin", Some("s1"), None, Some(Duration::from_secs(3600)));
        let HeartbeatOutcome::Extended {
            ttl_secs,
            expires_at_ms,
            ..
        } = out[0]
        else {
            panic!("expected Extended, got {out:?}");
        };
        assert_eq!(ttl_secs, 3600);
        let e = &m.all_entries()[0];
        assert_eq!(e.expires_mono_ms, mc.mono() + 3_600_000);
        assert_eq!(expires_at_ms, e.lease.expires_at.as_millis());
    }

    #[test]
    fn heartbeat_requested_ttl_capped_at_max_then_rotates() {
        let (mut m, mc) = mgr();
        let e0 = acquire_with_ttl(&mut m, "/a/b", "s1", None).unwrap().entry;
        // Near the 24h cap: a 24h grant shortens to the cap.
        mc.advance(24 * 3_600_000 - 800_000);
        let out = m.heartbeat("devin", Some("s1"), None, Some(Duration::from_secs(86_400)));
        let HeartbeatOutcome::Extended { ttl_secs, .. } = out[0] else {
            panic!("expected Extended, got {out:?}");
        };
        assert_eq!(ttl_secs, 800, "grant capped at acquired + max_ttl");
        assert_eq!(
            m.all_entries()[0].expires_mono_ms,
            e0.acquired_mono_ms + 24 * 3_600_000
        );
        // Past the cap the next heartbeat rotates and the NEW lease
        // carries the requested grant (not the default).
        mc.advance(801_000);
        let out = m.heartbeat("devin", Some("s1"), None, Some(Duration::from_secs(3600)));
        let HeartbeatOutcome::Rotated { ttl_secs, .. } = out[0] else {
            panic!("expected Rotated, got {out:?}");
        };
        assert_eq!(ttl_secs, 3600);
        assert_eq!(
            m.all_entries().iter().filter(|e| !e.is_released()).count(),
            1
        );
    }

    #[test]
    fn timestamp_unused_import_guard() {
        // silence unused-import style drift: Timestamp is part of public API surface
        let _ = Timestamp::from_millis(0);
    }
}
