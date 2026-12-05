use serde::{Deserialize, Serialize};

use crate::clock::Timestamp;

/// Daemon policy mode — the state machine in plan.rs drives transitions;
/// the mode only ever AUTO-DOWNGRADES to fallback_safe, never auto-promotes
/// past the canary→enforce gate (spec §51.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Mode {
    /// Shadow: scan+decide+record, ZERO mutations.
    Observe,
    /// Limited-scope enforce on allowlisted roots (separate rollout opt-in).
    Canary,
    /// Full policy enforcement per guardian.yaml.
    Enforce,
    /// Degraded safe mode: observe-like, no destructive exec.
    FallbackSafe,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Canary => "canary",
            Mode::Enforce => "enforce",
            Mode::FallbackSafe => "fallback_safe",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "observe" => Some(Mode::Observe),
            "canary" => Some(Mode::Canary),
            "enforce" => Some(Mode::Enforce),
            "fallback_safe" => Some(Mode::FallbackSafe),
            _ => None,
        }
    }
    /// May this mode execute a mutating CleanOp at all?
    /// Observe and FallbackSafe NEVER mutate (SI floor).
    pub fn allows_mutation(&self) -> bool {
        matches!(self, Mode::Canary | Mode::Enforce)
    }
}

/// One item in an approved/executable plan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlanItem {
    pub candidate_id: String,
    pub op: crate::cleaop::CleanOp,
    pub tier: crate::verdict::Tier,
    pub size_bytes: u64,
    pub evidence_hash: String,
    /// Scan-time volume identity (bead q90) — the exec revalidation
    /// fails closed when it no longer matches. None only for plans
    /// built before this field existed (serde default) or when no
    /// volume identity was available at plan time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<crate::volume::VolumeKey>,
}

/// Item excluded from a plan, with the deterministic reason.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SkippedItem {
    pub candidate_id: String,
    pub path: std::path::PathBuf,
    pub reason: crate::skipreason::SkipReason,
    pub detail: String,
}

/// A fingerprinted, expiring set of ops awaiting/under execution.
/// `fingerprint` binds approval to the EXACT item set — any change invalidates.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub plan_id: String,
    pub created_at: Timestamp,
    /// 24h default
    pub expires_at: Timestamp,
    pub policy_version: String,
    pub mode: Mode,
    pub items: Vec<PlanItem>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<String>,
    /// binds approval to exact item set (sha256 over canonical items)
    pub fingerprint: String,
}

impl Plan {
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }
    pub fn item_count(&self) -> usize {
        self.items.len()
    }
    pub fn total_bytes(&self) -> u64 {
        self.items.iter().map(|i| i.size_bytes).sum()
    }
}
