use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The sealed set of filesystem mutations (SI-1). This enum is the ONLY way
/// anything may mutate the filesystem — constructed by the planner, consumed
/// by the single exec-worker. No other code path may delete/move/truncate.
///
/// Cross-volume copy variant does NOT exist: QuarantineMove is same-volume
/// rename only; `quarantine_move_safe()` is a precondition, never a fallback.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanOp {
    DeleteTree {
        path: PathBuf,
        fingerprint: PathFingerprint,
        deletion_unit: DeletionUnit,
        partial_policy: PartialPolicy,
        max_entries: u32,
        expected_min_bytes: u64,
    },
    DeleteEmptyDirs {
        root: PathBuf,
        fingerprint: PathFingerprint,
        max_depth: u8,
    },
    TruncateLog {
        path: PathBuf,
        fingerprint: PathFingerprint,
        keep_bytes: u64,
    },
    PruneToolCache {
        tool: ToolKind,
        /// fixed argv table ONLY — NEVER-list validated at adapter load AND
        /// re-validated at dispatch (spec §9.3/T9)
        argv: Vec<String>,
        cwd: Option<PathBuf>,
        tool_version_detected: String,
    },
    GitWorktreeRemove {
        repo: PathBuf,
        worktree: PathBuf,
        fingerprint: PathFingerprint,
    },
    /// REPORT_ONLY in v1 (spec §24.2 v2.2): daemon lists prune candidates and
    /// reasons only; never auto-prunes.
    GitWorktreePrune {
        repo: PathBuf,
        dry_run_validated: Vec<PathBuf>,
    },
    QuarantineMove {
        path: PathBuf,
        fingerprint: PathFingerprint,
        reason: String,
        tier_at_scan: Tier,
        evidence_hash: String,
    },
    /// First-class op (v2.1 P1.5): restore/purge are mutations too — SI-1
    /// requires EVERY mutation go through dispatcher with revalidation+journal.
    QuarantineRestore {
        quarantine_id: String,
        fingerprint: PathFingerprint,
    },
    PurgeQuarantineEntry {
        quarantine_id: String,
        fingerprint: PathFingerprint,
    },
}

use crate::fingerprint::PathFingerprint;
use crate::verdict::Tier;

impl CleanOp {
    /// Stable kind name for rate-limit counters, ledger, IPC.
    pub fn kind_name(&self) -> &'static str {
        match self {
            CleanOp::DeleteTree { .. } => "delete_tree",
            CleanOp::DeleteEmptyDirs { .. } => "delete_empty_dirs",
            CleanOp::TruncateLog { .. } => "truncate_log",
            CleanOp::PruneToolCache { .. } => "prune_tool_cache",
            CleanOp::GitWorktreeRemove { .. } => "git_worktree_remove",
            CleanOp::GitWorktreePrune { .. } => "git_worktree_prune",
            CleanOp::QuarantineMove { .. } => "quarantine_move",
            CleanOp::QuarantineRestore { .. } => "quarantine_restore",
            CleanOp::PurgeQuarantineEntry { .. } => "purge_quarantine_entry",
        }
    }

    /// Primary filesystem path this op touches (for rate-limit scoping,
    /// cancel matching, regret watch). None for repo-level ops w/o single path.
    pub fn primary_path(&self) -> Option<&std::path::Path> {
        match self {
            CleanOp::DeleteTree { path, .. }
            | CleanOp::DeleteEmptyDirs { root: path, .. }
            | CleanOp::TruncateLog { path, .. }
            | CleanOp::QuarantineMove { path, .. } => Some(path),
            CleanOp::GitWorktreeRemove { worktree, .. } => Some(worktree),
            CleanOp::PruneToolCache { cwd, .. } => cwd.as_deref(),
            _ => None,
        }
    }

    /// Does this op mutate (vs. report-only)? GitWorktreePrune is the only
    /// non-mutating variant — it exists for ledger/decision symmetry.
    pub fn is_mutating(&self) -> bool {
        !matches!(self, CleanOp::GitWorktreePrune { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeletionUnit {
    WholeTree,
    PerAppSubdir,
    PerEntry,
}

/// What to do when part of a deletion fails mid-op (spec §9.2).
/// AbortAll is NOT rollback — already-deleted entries stay deleted (§52.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartialPolicy {
    /// stop at first unverifiable entry; keep remainder; retry next cycle
    AbortAll,
    /// continue siblings, keep failed branch (pure-regenerable trees only)
    KeepRemainder,
    /// caller re-invokes per subdir independently
    PerUnit,
}

/// Tool-prune kinds — classification table lives in adapters (§11).
/// NEVER auto: M2Repo(full), Rustup, CargoBin, DockerVolumes,
/// XcodeArchives, SimDevices, Avd, SystemImages, YarnBerryProjectCache,
/// OllamaBlobsRaw, HfBlobsRaw, BrewAutoremove, GemCleanup, BundleCleanForce,
/// GradleProps, PlaywrightHermetic — these have NO ToolKind variant and
/// must never be constructed (adapter validation rejects them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolKind {
    Npm,
    Pnpm,
    YarnV1,
    Bun,
    Brew,
    Go,
    CargoProject,
    Uv,
    Pip,
    GemCache,
    Composer,
    GradleCache,
    DockerBuilder,
    DockerImages,
    XcodeDerived,
    XcodeSimCache,
    HfCache,
    Ollama,
    Playwright,
}

impl ToolKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolKind::Npm => "npm",
            ToolKind::Pnpm => "pnpm",
            ToolKind::YarnV1 => "yarn_v1",
            ToolKind::Bun => "bun",
            ToolKind::Brew => "brew",
            ToolKind::Go => "go",
            ToolKind::CargoProject => "cargo_project",
            ToolKind::Uv => "uv",
            ToolKind::Pip => "pip",
            ToolKind::GemCache => "gem_cache",
            ToolKind::Composer => "composer",
            ToolKind::GradleCache => "gradle_cache",
            ToolKind::DockerBuilder => "docker_builder",
            ToolKind::DockerImages => "docker_images",
            ToolKind::XcodeDerived => "xcode_derived",
            ToolKind::XcodeSimCache => "xcode_sim_cache",
            ToolKind::HfCache => "hf_cache",
            ToolKind::Ollama => "ollama",
            ToolKind::Playwright => "playwright",
        }
    }
}
