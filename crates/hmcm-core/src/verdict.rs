use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::clock::Timestamp;
use crate::coverage::Coverage;
use crate::fingerprint::PathFingerprint;
use crate::skipreason::SkipReason;
use crate::types::{FsFlags, FsMeta};
use crate::volume::VolumeKey;

/// The five tiers (spec §3.1). Ordering matters: Safe > Uncertain > Unknown;
/// Protected and ReportOnly are side-conditions, not "worse" tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    Unknown,
    ReportOnly,
    Uncertain,
    Safe,
    Protected,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Safe => "safe",
            Tier::Uncertain => "uncertain",
            Tier::Protected => "protected",
            Tier::Unknown => "unknown",
            Tier::ReportOnly => "report_only",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "safe" => Some(Tier::Safe),
            "uncertain" => Some(Tier::Uncertain),
            "protected" => Some(Tier::Protected),
            "unknown" => Some(Tier::Unknown),
            "report_only" => Some(Tier::ReportOnly),
            _ => None,
        }
    }
}

/// Certainty is a RANKING aid — it can never create SAFE eligibility (SI-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Certainty {
    Unclear,
    Likely,
    /// Deterministic-allowlisted class; structural proof beyond adapter
    /// markers not required.
    PolicySufficient,
    Definite,
}

impl Certainty {
    pub fn as_str(&self) -> &'static str {
        match self {
            Certainty::Definite => "definite",
            Certainty::Likely => "likely",
            Certainty::PolicySufficient => "policy_sufficient",
            Certainty::Unclear => "unclear",
        }
    }
}

/// How much review an op requires. Review is ADVISORY-ONLY (SI-8): approval
/// can move UNCERTAIN→proceed-to-plan or →preserve; it can NEVER upgrade
/// PROTECTED/UNKNOWN/vetoed candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewLevel {
    None,
    Single,
    Dual,
}

/// Artifact category — the regret-calibration and policy cell key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArtifactCategory(pub String);

impl ArtifactCategory {
    pub fn new(s: impl Into<String>) -> Self {
        ArtifactCategory(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Adapter-declared class (spec §30): what the artifact fundamentally is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdapterClass {
    /// Tool output, provably regenerable — SAFE-eligible ONLY with
    /// deterministic=true + all hard conditions.
    Regenerable,
    UserData,
    Protected,
    Model,
    Download,
    Mixed,
    ReportOnly,
    /// Only via tool-native prune semantics (e.g. brew cleanup).
    PolicyScoped,
}

impl AdapterClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdapterClass::Regenerable => "regenerable",
            AdapterClass::UserData => "user_data",
            AdapterClass::Protected => "protected",
            AdapterClass::Model => "model",
            AdapterClass::Download => "download",
            AdapterClass::Mixed => "mixed",
            AdapterClass::ReportOnly => "report_only",
            AdapterClass::PolicyScoped => "policy_scoped",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "regenerable" => AdapterClass::Regenerable,
            "user_data" => AdapterClass::UserData,
            "protected" => AdapterClass::Protected,
            "model" => AdapterClass::Model,
            "download" => AdapterClass::Download,
            "mixed" => AdapterClass::Mixed,
            "report_only" => AdapterClass::ReportOnly,
            "policy_scoped" => AdapterClass::PolicyScoped,
            _ => return None,
        })
    }
}

/// One scored contribution to a verdict (SI-5: verdicts must be justified).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FactorContribution {
    pub name: String,
    pub weight: f32,
    pub note: String,
}

/// Structural signals — confidence inputs for UNCERTAIN tier and review
/// bundles, NEVER for SAFE promotion alone (spec §7.4 step 6).
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct StructuralSignals {
    pub has_git: bool,
    pub has_cargo_toml: bool,
    pub has_package_json: bool,
    pub has_pyvenv_cfg: bool,
    pub has_cachedir_tag: bool,
    pub has_lockfile: bool,
    pub depth: u32,
    pub entry_count_est: u64,
}

/// Git-specific evidence collected by the worktree collector.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct GitEvidence {
    pub is_worktree: bool,
    pub is_bare: bool,
    pub dirty: Option<bool>,
    pub unpushed_count: Option<u64>,
    pub merged_into_main: Option<bool>,
    pub locked: bool,
    pub has_submodules: bool,
    pub in_progress_op: Option<String>, // merge|rebase|cherry-pick|bisect
    pub upstream: Option<String>,
    pub head_sha: Option<String>,
    pub branch: Option<String>,
    /// ignored entries that are NOT regenerable → IgnoredNonRegenerable veto
    pub ignored_non_regenerable: Vec<String>,
}

/// A process observed using/near a candidate path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    /// (pid, start-time, boot-session) — PID-reuse safe (spec §5.3)
    pub start_time_ns: i64,
    pub boot_uuid: Option<String>,
    pub comm: String,
    pub relation: ProcRelation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcRelation {
    CwdInside,
    OpenFdInside,
    MmapInside,
    ExecutableInside,
    RegionInside,
}

/// Reference to a lease overlapping the candidate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseRef {
    pub owner: String,
    pub session_id: Option<String>,
    pub expires_at: Timestamp,
    pub state: String,
}

/// Everything the classifier/planner needs to decide (spec §5.1).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub path: PathBuf,
    pub canonical: PathBuf,
    pub fingerprint: Option<PathFingerprint>,
    pub category: ArtifactCategory,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    /// ESTIMATE — always labeled as such; measured deltas are the truth (SI-11)
    pub reclaimable_bytes_est: u64,
    pub newest_file_mtime: Option<Timestamp>,
    pub file_count: u64,
    pub structural: StructuralSignals,
    pub git: Option<GitEvidence>,
    pub processes: Vec<ProcessRef>,
    pub leases: Vec<LeaseRef>,
    pub fs_flags: FsFlags,
    pub dataless: bool,
    pub volume: VolumeKey,
    pub coverage: Coverage,
    pub adapter_class: Option<AdapterClass>,
    pub collected_at: Timestamp,
}

/// The decision record (spec §21.4). `basis` must satisfy the phrase gate
/// (SI-5, phrase.rs) — a verdict without justification is invalid.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Verdict {
    pub tier: Tier,
    /// ranking aid — never creates SAFE (SI-13)
    pub certainty: Certainty,
    pub confidence: f32,
    pub basis: String,
    pub alternatives: Vec<String>,
    pub factors: Vec<FactorContribution>,
    pub vetoes: Vec<SkipReason>,
    pub requires_review: ReviewLevel,
    /// deterministic gates ALL passed — the only honest "safe" claim
    pub safe_eligible: bool,
    /// same-volume move provably safe (filesystem ∧ operational halves)
    pub quarantine_eligible: bool,
    pub policy_rule_id: Option<String>,
}

impl Verdict {
    pub fn protected(reason: SkipReason, basis: impl Into<String>) -> Self {
        Verdict {
            tier: Tier::Protected,
            certainty: Certainty::Definite,
            confidence: 1.0,
            basis: basis.into(),
            alternatives: vec![],
            factors: vec![],
            vetoes: vec![reason],
            requires_review: ReviewLevel::None,
            safe_eligible: false,
            quarantine_eligible: false,
            policy_rule_id: None,
        }
    }

    pub fn report_only(reason: Option<SkipReason>, basis: impl Into<String>) -> Self {
        Verdict {
            tier: Tier::ReportOnly,
            certainty: Certainty::Definite,
            confidence: 1.0,
            basis: basis.into(),
            alternatives: vec![],
            factors: vec![],
            vetoes: reason.into_iter().collect(),
            requires_review: ReviewLevel::None,
            safe_eligible: false,
            quarantine_eligible: false,
            policy_rule_id: None,
        }
    }

    pub fn unknown(basis: impl Into<String>) -> Self {
        Verdict {
            tier: Tier::Unknown,
            certainty: Certainty::Unclear,
            confidence: 0.0,
            basis: basis.into(),
            alternatives: vec![],
            factors: vec![],
            vetoes: vec![],
            requires_review: ReviewLevel::None,
            safe_eligible: false,
            quarantine_eligible: false,
            policy_rule_id: None,
        }
    }
}

/// Convenience re-export so callers don't need types::EntryKind separately.
pub type FsMetaRef<'a> = &'a FsMeta;
