//! guardian.yaml schema — spec §28 (config reference) + §44 (defaults table).
//!
//! EVERY field has a compiled default matching §44 so a MINIMAL config
//! (`{}` or just `version: 2`) is valid and the daemon behaves sensibly.
//! The compiled floor (hmcm-core `floor.rs`) is NOT represented here — it
//! cannot be weakened by any file (SI-3/SI-12).
//!
//! All path-ish fields stay `String` in the schema; template expansion
//! (`~`, `{env:VAR|fallback}`, `{home}`, `{tmpdir}`, `{quarantine_root}`)
//! and canonicalization happen in `loader.rs`, producing `ResolvedPaths`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Byte-size helper — accepts `20GB`, `512MB`, `1TB`, `500` (bytes) etc.
// GAP: SI decimal units chosen (KB=1000 … TB=10^12); spec does not pin
// binary-vs-decimal. Documented here; revisit if §44 ever disagrees.
// ---------------------------------------------------------------------------

fn de_u64_bytes<'de, D>(d: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Int(u64),
        Str(String),
    }
    let v = Repr::deserialize(d)?;
    match v {
        Repr::Int(n) => Ok(n),
        Repr::Str(s) => parse_byte_size(&s).ok_or_else(|| {
            D::Error::custom(format!(
                "invalid byte size: {s:?} (want e.g. 20GB, 512MB, 1024)"
            ))
        }),
    }
}

/// Parse `<number><optional unit>` byte sizes. Units: B, KB, MB, GB, TB
/// (SI decimal). Bare numbers are bytes. Case-insensitive, spaces allowed.
pub fn parse_byte_size(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_lowercase().replace(' ', "");
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num.parse().ok()?;
    if !n.is_finite() || n < 0.0 {
        return None;
    }
    let mult: f64 = match unit {
        "" | "b" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        _ => return None,
    };
    Some((n * mult).round() as u64)
}

// ---------------------------------------------------------------------------
// Top-level
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardianConfig {
    /// Policy schema version; currently 2.
    pub version: u32,
    /// observe|canary|enforce|fallback_safe — observe is the floor default.
    /// Stored as String because `hmcm_core::Mode`'s derived serde expects
    /// variant names ("Observe"); guardian.yaml uses lowercase. Parse via
    /// `GuardianConfig::mode()` / `Mode::parse` — invalid values fail
    /// validation, not deserialization.
    pub mode: String,

    /// Inventory roots. One item per line (v2.2 P1.4 YAML fix).
    pub roots: Vec<String>,
    /// Never-touch roots, in addition to the compiled floor.
    /// `{quarantine_root}` is auto-added by the loader (never user-removable).
    pub exclude_roots: Vec<String>,

    pub pressure: PressureConfig,
    pub scan: ScanConfig,
    pub classify: ClassifyConfig,
    pub worktrees: WorktreeConfig,
    pub leases: LeaseConfig,
    pub agents: AgentConfig,
    pub quarantine: QuarantineConfig,
    pub exec: ExecConfig,
    pub review: ReviewConfig,
    /// v2.2: SINGLE regret calibration mechanism — Beta posterior (§23.9/§48).
    /// No parallel mechanism may exist elsewhere (P1.5).
    pub regret: RegretConfig,
    pub modes: ModeConfig,
    /// `canary:` block — S52.3 explicit opt-in scope for `mode: canary`.
    /// `roots` = allowlist of real-cache roots canary ops may touch;
    /// EMPTY ⇒ canary scope matches nothing (fail-closed). Canary is a
    /// production-rollout activity, NEVER a test activity.
    pub canary: CanaryConfig,
    pub notify: NotifyConfig,
    pub self_monitor: SelfMonitorConfig,

    /// Optional `policy:` block — v2.2 P1.4: `extra_files` is the ONLY way a
    /// repo-local guardian.yaml is consulted; never auto-loaded.
    pub policy: PolicyMetaConfig,

    // --- Paths (template-expanded + canonicalized at load) ---
    pub adapters_dir: String,
    pub policy_file: String,
    pub data_root: String,
    pub socket_path: String,
    /// trace|debug|info|warn|error
    pub log_level: String,
}

/// Optional metadata block. `extra_files` is an explicit allowlist of
/// additional guardian.yaml files merged AFTER the main file (user's own
/// config only — see rd0 single-source model).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyMetaConfig {
    pub extra_files: Vec<String>,
}

// ---------------------------------------------------------------------------
// §28 subsections — defaults per §44 table
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PressureConfig {
    /// range 5–60
    pub sample_interval_secs: u64,
    pub hysteresis: HysteresisConfig,
    pub levels: PressureLevels,
    pub forecast: ForecastConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct HysteresisConfig {
    /// ~1min @15s; must be < down_ticks (§44)
    pub up_ticks: u64,
    /// ~2min @15s
    pub down_ticks: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PressureLevels {
    /// strictly decreasing green>yellow>orange>red>critical (§44)
    pub green_min_free_pct: u32,
    pub yellow_min_free_pct: u32,
    pub orange_min_free_pct: u32,
    pub red_min_free_pct: u32,
    pub critical_min_free_pct: u32,
    /// range 1GB–1TB
    #[serde(deserialize_with = "de_u64_bytes")]
    pub min_free_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ForecastConfig {
    /// range 6–72
    pub horizon_hours: u64,
    /// range 1–24
    pub early_warn_hours: u64,
    /// range 10–200
    pub rate_window_samples: u64,
    pub min_rate_samples: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    /// range 1–8
    pub max_parallel_walkers: u64,
    /// range 8–256
    pub max_depth: u64,
    /// range 5–80
    pub cpu_budget_pct: u64,
    pub io_nice: i64,
    /// range 1k–500k
    pub max_entries_per_dir: u64,
    /// range 100k–20M
    pub max_walk_entries_per_pass: u64,
    pub incremental: bool,
    /// range 1–720
    pub rescan_interval_hours: u64,
    /// range 0–200k
    pub stowaway_budget_entries: u64,
    pub stowaway_max_depth: u64,
    /// range 64–1024
    pub fd_budget: u64,
    /// Observe-only /Volumes inventory in doctor/scan reports. Never
    /// admits external mounts as scan roots or cleanup targets.
    pub observe_external_volumes: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassifyConfig {
    /// range 0–365
    pub min_idle_days_default: u64,
    /// range 1–90 — H5 fs-idle threshold
    pub fs_idle_days: u64,
    /// v2.2: audit budget — over this threshold forces UNCERTAIN not SAFE
    pub descendant_audit_max_entries: u64,
    /// Ranking aid ONLY — NEVER creates SAFE eligibility (SI-13).
    /// Free-form map; kept as raw YAML value.
    pub location_priors: serde_yaml::Value,
    // v2.2 P1.5: regret calibration keys REMOVED from this section — the
    // single source is the top-level `regret:` block. Do NOT re-add.
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct WorktreeConfig {
    /// range 1–365
    pub idle_threshold_days: u64,
    /// range 1–365
    pub session_idle_days: u64,
    /// range 0–90
    pub grace_after_lease_expiry_days: u64,
    pub require_clean: bool,
    pub require_no_unpushed: bool,
    /// e.g. "allow_squash" — GAP: spec §28 shows one example; full enum
    /// set not enumerated in §44. Kept as free string, validated non-empty.
    pub merged_policy: String,
    pub check_locks: bool,
    pub check_ignored_regenerable: bool,
    pub exclude_submodules: bool,
    /// only fully-verified stale worktrees
    pub safe_action: String,
    /// v1: NO quarantine for worktrees
    pub uncertain_action: String,
    pub dual_review: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LeaseConfig {
    /// range 60–86400
    pub default_ttl_secs: u64,
    /// ≤7d
    pub max_ttl_secs: u64,
    pub sweep_interval_secs: u64,
    /// range 10–600
    pub heartbeat_debounce_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// v1 scope: devin | claude | codex
    pub enabled: Vec<String>,
    pub hooks_install: bool,
    pub poll_fallback: bool,
    pub session_poll_interval_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineConfig {
    /// range 1–90
    pub retention_days: u64,
    /// range 60–86400
    pub min_purge_interval_secs: u64,
    /// range 1–500
    pub max_bytes_per_cycle_gb: u64,
    /// v2.2 capacity gate (§8.3 rule 0)
    pub max_total_bytes_per_volume_gb: u64,
    pub max_total_pct_of_volume: u32,
    /// quarantine defers under red/critical pressure
    pub suspend_on_critical_pressure: bool,
    /// suffix | fail — never replace
    pub restore_collision: String,
    /// always F_FULLFSYNC — validation rejects `false` (§28: not configurable)
    pub journal_fsync: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecConfig {
    /// range 1–1000
    pub max_bytes_per_cycle_gb: u64,
    /// range 10–10000
    pub max_items_per_cycle: u64,
    /// per-kind hourly caps (§21.9) — every value must be ≥1 (§44)
    pub per_kind_hourly_cap: HashMap<String, u64>,
    /// range 1–10
    pub circuit_breaker_failures: u64,
    pub circuit_breaker_suspend_secs: u64,
    /// range 1GB–500GB
    #[serde(deserialize_with = "de_u64_bytes")]
    pub volume_reserve_bytes: u64,
    /// must be < launchd ExitTimeOut (35)
    pub shutdown_timeout_secs: u64,
    /// no mutate-before-audit
    pub require_healthy_journal: bool,
    /// GAP/schema-extension: op kinds explicitly forbidden even when the
    /// mode allows mutation. guardian.yaml "decides what's enabled" (rd0)
    /// but §28 shows no dedicated op-disable list; this is the minimal
    /// hook feeding `PolicyView::op_allowed`. Empty = all known ops allowed.
    #[serde(default)]
    pub disabled_ops: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewConfig {
    pub enabled: bool,
    /// range 1–3; must be ≤ len(reviewers)
    pub quorum: u32,
    pub reviewers: Vec<String>,
    pub approval_ttl_secs: u64,
    /// range 300–7200
    pub request_ttl_secs: u64,
    /// range 1–500
    pub max_cycles_per_day: u64,
    /// range 100k–50M
    pub max_tokens_per_day: u64,
    pub max_concurrency: u64,
    /// <=32KB each — validated post-load
    pub prompts: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RegretConfig {
    /// post-op watch window; range 300–86400
    pub watch_window_secs: u64,
    pub window_days: u64,
    /// n ≥ min_samples gate — checked BEFORE the posterior probability (§48)
    pub min_samples: u64,
    /// P(rate>alpha|data) must exceed this to suspend
    pub suspend_confidence: f64,
    /// higher tolerance for Definite-marker cells
    pub alpha_definite: f64,
    /// lower tolerance for all other cells
    pub alpha_other: f64,
    /// MUST be "manual" — auto-unsuspend was removed in v2.1 and must never
    /// be reintroduced (S48). Any other value fails validation.
    pub re_enable: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ModeConfig {
    /// range 1–90
    pub min_shadow_days: u64,
    /// range 1–30
    pub min_canary_cycles: u64,
    /// HARD RULE (§27.3): mode NEVER auto-promotes past canary→enforce;
    /// default false and the state machine treats auto promotion as opt-in.
    pub auto_promote: bool,
    /// enable automatic fallback_safe entry on guardrail/calibration breach
    pub fallback_safe: bool,
    /// fallback_safe recovers to THIS mode only — NEVER enforce (§27.3).
    /// Validated to be "observe" or "canary".
    pub auto_recover_to: String,
}

/// `canary:` section — the ONLY roots `mode: canary` may mutate
/// (spec §52.3). One item per line; templates expanded + canonicalized
/// into `ResolvedPaths::canary_roots` at load.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CanaryConfig {
    pub roots: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    pub enabled: bool,
    /// range 300–86400
    pub min_interval_per_category_secs: u64,
    pub critical_free_pct: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SelfMonitorConfig {
    /// range 256–8192
    pub max_rss_mb: u64,
    pub critical_rss_mb: u64,
    /// range 64MB–10GB
    #[serde(deserialize_with = "de_u64_bytes")]
    pub ledger_max_bytes: u64,
    pub degrade_after_cycles: u64,
}

/// Optional per-class policy overrides — GAP/schema-extension.
///
/// §28's guardian.yaml has NO explicit per-class enable/review/op lists,
/// yet `PolicyView` (hmcm-scan veto.rs) needs `class_enabled`,
/// `review_for`, `op_allowed`. guardian.yaml "decides what's ENABLED"
/// (rd0), so this block is the schema-conformant hook:
///   classes.disabled      — adapter class names never eligible
///   classes.review        — class → none|single|dual (SI-8 advisory only)
///   classes.disabled_ops  — see ExecConfig::disabled_ops (kept here too so
///                           class-scoped op bans live next to class bans)
/// Unknown/missing ⇒ permissive defaults (StaticPolicy semantics).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassesConfig {
    pub disabled: Vec<String>,
    /// class name → "none" | "single" | "dual"
    pub review: HashMap<String, String>,
    pub disabled_ops: Vec<String>,
}

impl GuardianConfig {
    /// Parsed policy mode; `Err` on unrecognized value (validation also
    /// rejects it, so a loaded config always yields `Ok`).
    pub fn mode(&self) -> Result<hmcm_core::Mode, String> {
        hmcm_core::Mode::parse(&self.mode).ok_or_else(|| {
            format!(
                "mode {:?} must be observe|canary|enforce|fallback_safe",
                self.mode
            )
        })
    }
}

// ---------------------------------------------------------------------------
// §44 defaults
// ---------------------------------------------------------------------------

impl Default for GuardianConfig {
    fn default() -> Self {
        GuardianConfig {
            version: 2,
            mode: "observe".into(),
            roots: Vec::new(),
            exclude_roots: Vec::new(),
            pressure: PressureConfig::default(),
            scan: ScanConfig::default(),
            classify: ClassifyConfig::default(),
            worktrees: WorktreeConfig::default(),
            leases: LeaseConfig::default(),
            agents: AgentConfig::default(),
            quarantine: QuarantineConfig::default(),
            exec: ExecConfig::default(),
            review: ReviewConfig::default(),
            regret: RegretConfig::default(),
            modes: ModeConfig::default(),
            canary: CanaryConfig::default(),
            notify: NotifyConfig::default(),
            self_monitor: SelfMonitorConfig::default(),
            policy: PolicyMetaConfig::default(),
            adapters_dir: String::new(),
            policy_file: "~/.config/hmcm/guardian.yaml".into(),
            data_root: "~/Library/Application Support/hmcm".into(),
            socket_path: String::new(), // default: "<data_root>/hmcm.sock"
            log_level: "info".into(),
        }
    }
}

impl Default for PressureConfig {
    fn default() -> Self {
        PressureConfig {
            sample_interval_secs: 15,
            hysteresis: HysteresisConfig::default(),
            levels: PressureLevels::default(),
            forecast: ForecastConfig::default(),
        }
    }
}
impl Default for HysteresisConfig {
    fn default() -> Self {
        HysteresisConfig {
            up_ticks: 4,
            down_ticks: 8,
        }
    }
}
impl Default for PressureLevels {
    fn default() -> Self {
        PressureLevels {
            green_min_free_pct: 20,
            yellow_min_free_pct: 15,
            orange_min_free_pct: 10,
            red_min_free_pct: 5,
            critical_min_free_pct: 3,
            min_free_bytes: 20 * 1_000_000_000, // 20GB
        }
    }
}
impl Default for ForecastConfig {
    fn default() -> Self {
        ForecastConfig {
            horizon_hours: 24,
            early_warn_hours: 6,
            rate_window_samples: 40,
            min_rate_samples: 5,
        }
    }
}
impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            max_parallel_walkers: 3,
            max_depth: 64,
            cpu_budget_pct: 25,
            io_nice: 19,
            max_entries_per_dir: 50_000,
            max_walk_entries_per_pass: 2_000_000,
            incremental: true,
            rescan_interval_hours: 24,
            stowaway_budget_entries: 20_000,
            stowaway_max_depth: 12,
            fd_budget: 256,
            observe_external_volumes: false,
        }
    }
}
impl Default for ClassifyConfig {
    fn default() -> Self {
        ClassifyConfig {
            min_idle_days_default: 14,
            fs_idle_days: 7,
            descendant_audit_max_entries: 50_000,
            location_priors: serde_yaml::Value::Null,
        }
    }
}
impl Default for WorktreeConfig {
    fn default() -> Self {
        WorktreeConfig {
            idle_threshold_days: 14,
            session_idle_days: 30,
            grace_after_lease_expiry_days: 7,
            require_clean: true,
            require_no_unpushed: true,
            merged_policy: "allow_squash".into(),
            check_locks: true,
            check_ignored_regenerable: true,
            exclude_submodules: true,
            safe_action: "git_worktree_remove".into(),
            uncertain_action: "preserve_report".into(),
            dual_review: true,
        }
    }
}
impl Default for LeaseConfig {
    fn default() -> Self {
        LeaseConfig {
            default_ttl_secs: 900,
            max_ttl_secs: 86_400,
            sweep_interval_secs: 30,
            heartbeat_debounce_secs: 60,
        }
    }
}
impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            enabled: vec!["devin".into(), "claude".into(), "codex".into()],
            hooks_install: true,
            poll_fallback: true,
            session_poll_interval_secs: 30,
        }
    }
}
impl Default for QuarantineConfig {
    fn default() -> Self {
        QuarantineConfig {
            retention_days: 7,
            min_purge_interval_secs: 600,
            max_bytes_per_cycle_gb: 50,
            max_total_bytes_per_volume_gb: 100,
            max_total_pct_of_volume: 20,
            suspend_on_critical_pressure: true,
            restore_collision: "suffix".into(),
            journal_fsync: true,
        }
    }
}
impl Default for ExecConfig {
    fn default() -> Self {
        let mut per_kind_hourly_cap = HashMap::new();
        per_kind_hourly_cap.insert("delete_tree".into(), 20);
        per_kind_hourly_cap.insert("quarantine_move".into(), 200);
        per_kind_hourly_cap.insert("prune_tool_cache".into(), 10);
        per_kind_hourly_cap.insert("truncate_log".into(), 50);
        per_kind_hourly_cap.insert("git_worktree_remove".into(), 20);
        per_kind_hourly_cap.insert("delete_empty_dirs".into(), 20);
        per_kind_hourly_cap.insert("git_worktree_prune".into(), 1000);
        per_kind_hourly_cap.insert("quarantine_restore".into(), 200);
        per_kind_hourly_cap.insert("purge_quarantine_entry".into(), 500);
        ExecConfig {
            max_bytes_per_cycle_gb: 100,
            max_items_per_cycle: 500,
            per_kind_hourly_cap,
            circuit_breaker_failures: 3,
            circuit_breaker_suspend_secs: 3600,
            volume_reserve_bytes: 20 * 1_000_000_000, // 20GB
            shutdown_timeout_secs: 30,
            require_healthy_journal: true,
            disabled_ops: Vec::new(),
        }
    }
}
impl Default for ReviewConfig {
    fn default() -> Self {
        ReviewConfig {
            // Bead 0ho: review sends redacted evidence bundles to
            // external reviewer CLIs — opt-in OFF by default (privacy).
            enabled: false,
            quorum: 2,
            reviewers: vec!["claude".into(), "codex".into()],
            approval_ttl_secs: 1800,
            request_ttl_secs: 1800,
            max_cycles_per_day: 50,
            max_tokens_per_day: 2_000_000,
            max_concurrency: 2,
            prompts: HashMap::new(),
        }
    }
}
impl Default for RegretConfig {
    fn default() -> Self {
        RegretConfig {
            watch_window_secs: 1800,
            window_days: 30,
            min_samples: 10,
            suspend_confidence: 0.95,
            alpha_definite: 0.02,
            alpha_other: 0.005,
            re_enable: "manual".into(),
        }
    }
}
impl Default for ModeConfig {
    fn default() -> Self {
        ModeConfig {
            min_shadow_days: 7,
            min_canary_cycles: 3,
            auto_promote: false,
            fallback_safe: true,
            auto_recover_to: "observe".into(),
        }
    }
}
impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            enabled: true,
            min_interval_per_category_secs: 3600,
            critical_free_pct: 5,
        }
    }
}
impl Default for SelfMonitorConfig {
    fn default() -> Self {
        SelfMonitorConfig {
            max_rss_mb: 1024,
            critical_rss_mb: 2048,
            ledger_max_bytes: 512 * 1_000_000, // 512MB
            degrade_after_cycles: 3,
        }
    }
}
