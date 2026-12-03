use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::clock::Timestamp;

/// What holds the lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseKind {
    AgentSession,
    Editor,
    Process,
    Manual,
}

/// Where lease evidence came from — leases are evidence, not truth (§14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryKind {
    DevinSessionsDb,
    ClaudeSessionsDir,
    CodexRollouts,
    HookOnly,
    ProcOnly,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentMeta {
    pub pid: Option<u32>,
    pub status: Option<String>,
    pub registry: Option<RegistryKind>,
}

/// A hold on a path by an agent session or user process.
/// TTL'd, heartbeat-renewed; sweeper expiry → SUSPECTED_IDLE grace →
/// STALE_CANDIDATE — never instant delete.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lease {
    pub path: PathBuf,
    /// "devin"|"claude"|"codex"|"user"|"hmcm"
    pub owner: String,
    pub session_id: Option<String>,
    pub kind: LeaseKind,
    pub agent_meta: Option<AgentMeta>,
    pub acquired_at: Timestamp,
    pub heartbeat_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Lifecycle state for lease-derived suspicion (worktree/lease pipeline).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseState {
    Active,
    SuspectedIdle,
    StaleCandidate,
    Released,
    Expired,
}

impl Lease {
    /// Expired iff now > expires_at. Monotonic-time based at call sites.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }
    /// Active iff not expired and not released.
    pub fn is_active(&self, now: Timestamp) -> bool {
        !self.is_expired(now)
    }
}

/// A live agent session merged from hooks + registries + proc evidence.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentSession {
    pub agent: String,
    pub session_id: String,
    pub state: String,
    pub worktree: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub registry: RegistryKind,
    pub pid: Option<u32>,
    pub last_activity: Timestamp,
}

/// Rotation record: sessions living >24h get lease ROTATION (new lease_id,
/// same session_id, continuity noted) — sweeper treats rotation as
/// continuous evidence, never a gap (spec §14.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseRotation {
    pub session_id: String,
    pub old_lease_path: PathBuf,
    pub new_lease_path: PathBuf,
    pub rotated_at: Timestamp,
}
