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
        /// Canonical cache target the prune is expected to affect (P0#1
        /// execution contract). When present, L4 revalidates it via the
        /// same path/volume/ancestor/fingerprint pipeline as DeleteTree.
        /// `None` is fail-closed at L4 for mutating dispatch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<PathBuf>,
        /// Fingerprint of `target` at plan time (same contract).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<PathFingerprint>,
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
            CleanOp::PruneToolCache { target, cwd, .. } => target.as_deref().or(cwd.as_deref()),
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

/// §11/S21.5 NEVER-list — the exact set of prune targets that must NEVER
/// execute as `PruneToolCache`, regardless of adapter config.
///
/// Two enforcement layers (spec: "compile-time AND runtime"):
/// 1. **Compile-time**: none of these have a [`ToolKind`] variant, so a
///    `CleanOp::PruneToolCache` carrying one cannot even be constructed.
/// 2. **Runtime**: [`ToolKind::adapter_name_is_never`] checks adapter
///    `tool = "..."` strings (TOML is data, not types) at adapter-load
///    (hmcm-scan `adapter_toml`) AND again at dispatch (hmcm-exec
///    `toolprune`).
///
/// Entries are stored NORMALIZED via [`normalize_tool_key`] (lowercase
/// ASCII alphanumerics only) so "M2Repo(full)", "m2repo_full" and
/// "M2RepoFull" all collide.
pub const NEVER_TOOL_KEYS: &[&str] = &[
    "m2repofull",            // M2Repo(full)
    "rustup",                // Rustup
    "cargobin",              // CargoBin (~/.cargo/bin installs)
    "dockervolumes",         // DockerVolumes (--volumes / volume prune)
    "xcodearchives",         // XcodeArchives
    "simdevices",            // SimDevices (raw device dirs; simctl-only ok)
    "avd",                   // Avd
    "systemimages",          // SystemImages
    "yarnberryprojectcache", // YarnBerryProjectCache (.yarn/cache zero-install)
    "ollamablobsraw",        // OllamaBlobsRaw
    "hfblobsraw",            // HfBlobsRaw
    "brewautoremove",        // BrewAutoremove
    "gemcleanup",            // GemCleanup (gem cleanup/bundle clean uninstall)
    "bundlecleanforce",      // BundleCleanForce
    "gradleprops",           // GradleProps
    "playwrighthermetic",    // PlaywrightHermetic (PLAYWRIGHT_BROWSERS_PATH=0)
];

/// Canonical comparison key for tool names: lowercase ASCII
/// alphanumerics only. "cargo-cache", "CargoCache" and "cargo_cache"
/// all normalize to "cargocache".
pub fn normalize_tool_key(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// True when `name` (an adapter `tool = "..."` string, an argv[0] basename,
/// or any caller-supplied tool label) names a §11 NEVER-list target.
pub fn is_never_tool_name(name: &str) -> bool {
    NEVER_TOOL_KEYS.contains(&normalize_tool_key(name).as_str())
}

impl ToolKind {
    /// Adapter `tool = "..."` names (§30 `[[tool_prune]]` / artifact
    /// `tool=` hints) that may legitimately drive this kind. Comparison is
    /// always via [`normalize_tool_key`]. A `[[tool_prune]]` table whose
    /// tool name is NOT in the matching kind's list cannot produce ops of
    /// that kind (dispatch rejects the pairing).
    pub fn adapter_tool_names(&self) -> &'static [&'static str] {
        match self {
            ToolKind::Npm => &["npm"],
            ToolKind::Pnpm => &["pnpm"],
            ToolKind::YarnV1 => &["yarn"],
            ToolKind::Bun => &["bun"],
            ToolKind::Brew => &["brew"],
            ToolKind::Go => &["go"],
            ToolKind::CargoProject => &["cargo", "cargo-cache", "cargo_cache"],
            ToolKind::Uv => &["uv"],
            ToolKind::Pip => &["pip", "pip3"],
            ToolKind::GemCache => &["gem"],
            ToolKind::Composer => &["composer"],
            ToolKind::GradleCache => &["gradle"],
            ToolKind::DockerBuilder => &["docker"],
            ToolKind::DockerImages => &["docker"],
            ToolKind::XcodeDerived => &["xcode", "xcodebuild", "xcrun"],
            ToolKind::XcodeSimCache => &["xcrun", "simctl", "xcode"],
            ToolKind::HfCache => &["hf", "huggingface"],
            ToolKind::Ollama => &["ollama"],
            ToolKind::Playwright => &["playwright"],
        }
    }

    /// §11/S21.5 runtime NEVER check for adapter tool names.
    pub fn adapter_name_is_never(name: &str) -> bool {
        is_never_tool_name(name)
    }

    /// True when adapter tool `name` (normalized) is one of this kind's
    /// declared adapter names.
    pub fn adapter_name_matches(&self, name: &str) -> bool {
        let key = normalize_tool_key(name);
        self.adapter_tool_names()
            .iter()
            .any(|n| normalize_tool_key(n) == key)
    }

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
