//! guardian.yaml loader — spec §27.1/S27, bead rd0.
//!
//! Single-source model (v2.1 P1.1 / v2.2 P1.4):
//!   * compiled floor = Rust consts (hmcm-core `floor.rs`) — NOT a file,
//!     cannot be overridden;
//!   * ONE user-editable file: `~/.config/hmcm/guardian.yaml`
//!     (`policy_file` default). Repo-local `policies/guardian.yaml` is NOT
//!     auto-loaded — only via explicit `policy.extra_files` allowlist;
//!   * `adapters/*.toml` are a technical registry, not policy.
//!
//! Parsing rules (§27.1):
//!   * serde_yaml with WARN-on-unknown-keys (forward-compatible; NOT
//!     `deny_unknown_fields`, which would reject outright);
//!   * type errors / missing required fields FAIL the load;
//!   * on load failure the CALLER falls back to last-good; with no
//!     last-good → observe-only + alert (see `Policy::load_or_fallback`).
//!
//! `policy_version = "sha256:" + sha256(raw file bytes)` — stamped on every
//! decision/clean_op/heartbeat so audit entries trace to exact policy text.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use super::schema::{parse_byte_size, ClassesConfig, GuardianConfig};

// ---------------------------------------------------------------------------
// Errors / results
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("yaml parse: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// Schema type error or missing required field.
    #[error("schema: {0}")]
    Schema(String),
    /// §44/S44 validation failures — ALL aggregated, load rejected.
    #[error("validation failed ({} error(s))", .0.len())]
    Validation(Vec<String>),
    /// Config tried to weaken/reference the compiled floor (SI-3/SI-12).
    #[error("floor-weakening rejected: {0}")]
    FloorWeakening(String),
}

/// A successfully loaded + validated + resolved policy file.
#[derive(Clone, Debug)]
pub struct LoadedConfig {
    pub config: GuardianConfig,
    /// Optional `classes:` block (§28 has none — schema extension feeding
    /// PolicyView; see schema.rs `ClassesConfig` docs).
    pub classes: ClassesConfig,
    /// Template-expanded + canonicalized paths.
    pub paths: ResolvedPaths,
    /// Non-fatal problems (unknown keys etc.) — caller logs/alerts.
    pub warnings: Vec<String>,
    /// `"sha256:<hex>"` over the raw file bytes — stamped on every record.
    pub policy_version: String,
    /// Which file this came from (for diagnostics).
    pub source: PathBuf,
}

/// Canonicalized path fields after template expansion.
#[derive(Clone, Debug, Default)]
pub struct ResolvedPaths {
    pub roots: Vec<PathBuf>,
    pub exclude_roots: Vec<PathBuf>,
    /// `canary.roots` — S52.3 canary allowlist, expanded + canonicalized.
    /// Empty ⇒ canary scope matches nothing (fail-closed).
    pub canary_roots: Vec<PathBuf>,
    pub quarantine_root_template: PathBuf,
    pub adapters_dir: PathBuf,
    pub policy_file: PathBuf,
    pub data_root: PathBuf,
    pub socket_path: PathBuf,
}

// ---------------------------------------------------------------------------
// Known-key tables for warn-on-unknown (top level + one level of sections)
// ---------------------------------------------------------------------------

const TOP_KEYS: &[&str] = &[
    "version",
    "mode",
    "roots",
    "exclude_roots",
    "pressure",
    "scan",
    "classify",
    "worktrees",
    "leases",
    "agents",
    "quarantine",
    "exec",
    "review",
    "regret",
    "modes",
    "canary",
    "notify",
    "self_monitor",
    "policy",
    "classes",
    "adapters_dir",
    "policy_file",
    "data_root",
    "socket_path",
    "log_level",
];

fn section_keys(section: &str) -> &'static [&'static str] {
    match section {
        "pressure" => &["sample_interval_secs", "hysteresis", "levels", "forecast"],
        "hysteresis" => &["up_ticks", "down_ticks"],
        "levels" => &[
            "green_min_free_pct",
            "yellow_min_free_pct",
            "orange_min_free_pct",
            "red_min_free_pct",
            "critical_min_free_pct",
            "min_free_bytes",
        ],
        "forecast" => &[
            "horizon_hours",
            "early_warn_hours",
            "rate_window_samples",
            "min_rate_samples",
        ],
        "scan" => &[
            "max_parallel_walkers",
            "max_depth",
            "cpu_budget_pct",
            "io_nice",
            "max_entries_per_dir",
            "max_walk_entries_per_pass",
            "incremental",
            "rescan_interval_hours",
            "stowaway_budget_entries",
            "stowaway_max_depth",
            "fd_budget",
            "observe_external_volumes",
        ],
        "classify" => &[
            "min_idle_days_default",
            "fs_idle_days",
            "descendant_audit_max_entries",
            "location_priors",
        ],
        "worktrees" => &[
            "idle_threshold_days",
            "session_idle_days",
            "grace_after_lease_expiry_days",
            "require_clean",
            "require_no_unpushed",
            "merged_policy",
            "check_locks",
            "check_ignored_regenerable",
            "exclude_submodules",
            "safe_action",
            "uncertain_action",
            "dual_review",
        ],
        "leases" => &[
            "default_ttl_secs",
            "max_ttl_secs",
            "sweep_interval_secs",
            "heartbeat_debounce_secs",
        ],
        "agents" => &[
            "enabled",
            "hooks_install",
            "poll_fallback",
            "session_poll_interval_secs",
        ],
        "quarantine" => &[
            "retention_days",
            "min_purge_interval_secs",
            "max_bytes_per_cycle_gb",
            "max_total_bytes_per_volume_gb",
            "max_total_pct_of_volume",
            "suspend_on_critical_pressure",
            "restore_collision",
            "journal_fsync",
        ],
        "exec" => &[
            "max_bytes_per_cycle_gb",
            "max_items_per_cycle",
            "per_kind_hourly_cap",
            "circuit_breaker_failures",
            "circuit_breaker_suspend_secs",
            "volume_reserve_bytes",
            "shutdown_timeout_secs",
            "require_healthy_journal",
            "disabled_ops",
        ],
        "review" => &[
            "enabled",
            "quorum",
            "reviewers",
            "approval_ttl_secs",
            "request_ttl_secs",
            "max_cycles_per_day",
            "max_tokens_per_day",
            "max_concurrency",
            "prompts",
        ],
        "regret" => &[
            "watch_window_secs",
            "window_days",
            "min_samples",
            "suspend_confidence",
            "alpha_definite",
            "alpha_other",
            "re_enable",
        ],
        "modes" => &[
            "min_shadow_days",
            "min_canary_cycles",
            "auto_promote",
            "fallback_safe",
            "auto_recover_to",
        ],
        "canary" => &["roots"],
        "notify" => &[
            "enabled",
            "min_interval_per_category_secs",
            "critical_free_pct",
        ],
        "self_monitor" => &[
            "max_rss_mb",
            "critical_rss_mb",
            "ledger_max_bytes",
            "degrade_after_cycles",
        ],
        "policy" => &["extra_files"],
        "classes" => &["disabled", "review", "disabled_ops"],
        _ => &[],
    }
}

/// Mappings whose keys are user-defined (not schema keys) — never warn
/// inside them. Keyed by the mapping's own dotted path.
const FREE_FORM_PATHS: &[&str] = &[
    "review.prompts",
    "exec.per_kind_hourly_cap",
    "classify.location_priors",
    "classes.review",
];

/// Warn-on-unknown-key walk over the parsed YAML value. `path` is the
/// dotted path OF THIS MAPPING ("" = top level). serde_yaml 0.9
/// `Value::Mapping` preserves order; we only need key names.
fn collect_unknown_keys(v: &serde_yaml::Value, path: &str, out: &mut Vec<String>) {
    let serde_yaml::Value::Mapping(m) = v else {
        return;
    };
    if FREE_FORM_PATHS.contains(&path) {
        return;
    }
    let known: &[&str] = if path.is_empty() {
        TOP_KEYS
    } else {
        // `path` is like "pressure.levels" — take last segment as section.
        section_keys(path.rsplit('.').next().unwrap_or(path))
    };
    for (k, val) in m {
        let Some(key) = k.as_str() else { continue };
        let child_path = if path.is_empty() {
            key.to_string()
        } else {
            format!("{path}.{key}")
        };
        if !known.contains(&key) {
            out.push(format!("unknown key: {child_path}"));
            continue; // don't descend into unknown subtrees
        }
        if matches!(val, serde_yaml::Value::Mapping(_)) {
            collect_unknown_keys(val, &child_path, out);
        }
    }
}

// ---------------------------------------------------------------------------
// Template expansion + canonicalization
// ---------------------------------------------------------------------------

/// Expansion context: `{home}`, `{tmpdir}`, `{quarantine_root}`, `{env:…}`.
#[derive(Clone, Debug)]
pub struct ExpandCtx {
    pub home: PathBuf,
    pub tmpdir: PathBuf,
    /// Config-level quarantine placeholder = `<data_root>/quarantine`.
    /// GAP: runtime `QuarantineRootResolver` (§8.2 v2.1) picks a
    /// per-volume user-writable root that may differ; this is only for
    /// static config expansion of `{quarantine_root}` in exclude_roots.
    pub quarantine_root: PathBuf,
}

impl ExpandCtx {
    pub fn system() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let tmpdir = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        ExpandCtx {
            home: home.clone(),
            tmpdir,
            // resolved by caller once data_root is known; placeholder here
            quarantine_root: home.join("Library/Application Support/hmcm/quarantine"),
        }
    }
}

/// Expand `~`, `{home}`, `{tmpdir}`, `{quarantine_root}`, `{env:VAR|fb}`.
/// Unknown `{…}` placeholders are left verbatim (validation may flag them).
pub fn expand_templates(raw: &str, ctx: &ExpandCtx) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    let mut rest = raw;
    // leading ~ or ~/…
    if rest == "~" {
        out.push_str(&ctx.home.to_string_lossy());
        return out;
    }
    if let Some(r) = rest.strip_prefix("~/") {
        out.push_str(&ctx.home.to_string_lossy());
        out.push('/');
        rest = r;
    }
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = &after[..end];
        match inner {
            "home" => out.push_str(&ctx.home.to_string_lossy()),
            "tmpdir" => out.push_str(&ctx.tmpdir.to_string_lossy()),
            "quarantine_root" => out.push_str(&ctx.quarantine_root.to_string_lossy()),
            _ if inner.starts_with("env:") => {
                let spec = &inner[4..];
                let (var, fallback) = match spec.split_once('|') {
                    Some((v, f)) => (v, Some(f)),
                    None => (spec, None),
                };
                let val = std::env::var(var).ok().filter(|s| !s.is_empty());
                match (val, fallback) {
                    (Some(v), _) => out.push_str(&v),
                    (None, Some(f)) => out.push_str(f),
                    (None, None) => out.push_str(&format!("{{{{{inner}}}}}")),
                }
            }
            _ => {
                out.push('{');
                out.push_str(inner);
                out.push('}');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Canonicalize leniently: `fs::canonicalize` when the path exists;
/// otherwise absolutize + lexically normalize (`.`/`..`). Non-existent
/// config paths (socket, data_root before first run) must still load.
pub fn canonicalize_lenient(p: &Path) -> PathBuf {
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
    // lexical normalize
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

fn expand_path(raw: &str, ctx: &ExpandCtx) -> PathBuf {
    canonicalize_lenient(Path::new(&expand_templates(raw, ctx)))
}

// ---------------------------------------------------------------------------
// §44/S44 validation — errors aggregated; ANY error rejects the load.
// ---------------------------------------------------------------------------

/// Does a config path string reference a compiled-floor pattern?
/// Component-aware matching (floor globs like `**/.git` match whole path
/// components, not substrings — ".github" must NOT trip ".git").
///
/// Applied ONLY to `roots:` — `exclude_roots:` may legitimately name
/// floor REPORT_ONLY dirs (~/Library/Mail etc.) because exclusions can
/// only ever RESTRICT further, never weaken the floor (GAP: spec §27.2
/// says "rejects any config key that would reference/override a floor
/// pattern"; reading "override" strictly, exclude_roots cannot override —
/// policies/guardian.example.yaml itself lists ~/Library/Mail there).
fn references_floor_pattern(s: &str) -> bool {
    let l = s.to_lowercase();
    let comps: Vec<&str> = l.split('/').filter(|c| !c.is_empty()).collect();
    // Whole-component protected names.
    for stem in [
        ".git",
        ".ssh",
        ".gnupg",
        ".aws",
        ".beads",
        ".hmcm-quarantine",
        ".hmcm-protect",
        "keychains",
    ] {
        if comps.contains(&stem) {
            return true;
        }
    }
    // .env / .env.*
    if comps.iter().any(|c| *c == ".env" || c.starts_with(".env.")) {
        return true;
    }
    // Key material filenames (floor: *.pem, *.key, id_rsa*, id_ed25519*).
    if comps.iter().any(|c| {
        c.starts_with("id_rsa")
            || c.starts_with("id_ed25519")
            || c.ends_with(".pem")
            || c.ends_with(".key")
    }) {
        return true;
    }
    // Absolute floor-protected roots — boundary-anchored prefix match.
    for root in [
        "/system",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/private/var/db",
        "/var/db/dslocal",
    ] {
        if l == root || l.starts_with(&format!("{root}/")) {
            return true;
        }
    }
    // REPORT_ONLY user dirs under */Library/{Mail,Messages,Safari,…} as a
    // managed ROOT would attempt cleanup of floor-protected user data.
    for w in comps.windows(2) {
        if w[0] == "library"
            && matches!(
                w[1],
                "mail" | "messages" | "safari" | "pictures" | "movies" | "music"
            )
        {
            return true;
        }
    }
    false
}

/// Aggregate ALL validation failures. Empty vec = valid.
pub fn validate(cfg: &GuardianConfig) -> Vec<String> {
    let mut errs = Vec::new();

    // --- pressure ---------------------------------------------------------
    let lv = &cfg.pressure.levels;
    let pct = [
        ("green", lv.green_min_free_pct),
        ("yellow", lv.yellow_min_free_pct),
        ("orange", lv.orange_min_free_pct),
        ("red", lv.red_min_free_pct),
        ("critical", lv.critical_min_free_pct),
    ];
    for w in pct.windows(2) {
        if w[0].1 <= w[1].1 {
            errs.push(format!(
                "pressure.levels not strictly decreasing: {}% !> {}%",
                w[0].0, w[1].0
            ));
        }
    }
    if lv.green_min_free_pct > 100 || lv.critical_min_free_pct == 0 {
        errs.push("pressure.levels percentages out of range (0<pct<=100)".into());
    }
    // min_free_bytes range 1GB–1TB
    if !(1_000_000_000..=1_000_000_000_000).contains(&lv.min_free_bytes) {
        errs.push(format!(
            "pressure.levels.min_free_bytes {} outside 1GB–1TB",
            lv.min_free_bytes
        ));
    }
    let h = &cfg.pressure.hysteresis;
    if h.up_ticks >= h.down_ticks {
        errs.push(format!(
            "pressure.hysteresis up_ticks({}) must be < down_ticks({})",
            h.up_ticks, h.down_ticks
        ));
    }
    let p = &cfg.pressure;
    if !(5..=60).contains(&p.sample_interval_secs) {
        errs.push(format!(
            "pressure.sample_interval_secs {} outside 5–60",
            p.sample_interval_secs
        ));
    }
    let f = &p.forecast;
    if !(6..=72).contains(&f.horizon_hours) {
        errs.push(format!(
            "pressure.forecast.horizon_hours {} outside 6–72",
            f.horizon_hours
        ));
    }
    if !(1..=24).contains(&f.early_warn_hours) {
        errs.push(format!(
            "pressure.forecast.early_warn_hours {} outside 1–24",
            f.early_warn_hours
        ));
    }
    if !(10..=200).contains(&f.rate_window_samples) {
        errs.push(format!(
            "pressure.forecast.rate_window_samples {} outside 10–200",
            f.rate_window_samples
        ));
    }

    // --- scan -------------------------------------------------------------
    let s = &cfg.scan;
    let ranges: &[(&str, u64, u64, u64)] = &[
        ("max_parallel_walkers", s.max_parallel_walkers, 1, 8),
        ("max_depth", s.max_depth, 8, 256),
        ("cpu_budget_pct", s.cpu_budget_pct, 5, 80),
        ("max_entries_per_dir", s.max_entries_per_dir, 1_000, 500_000),
        (
            "max_walk_entries_per_pass",
            s.max_walk_entries_per_pass,
            100_000,
            20_000_000,
        ),
        ("rescan_interval_hours", s.rescan_interval_hours, 1, 720),
        (
            "stowaway_budget_entries",
            s.stowaway_budget_entries,
            0,
            200_000,
        ),
        ("fd_budget", s.fd_budget, 64, 1024),
    ];
    for (name, val, lo, hi) in ranges {
        if !(*lo..=*hi).contains(val) {
            errs.push(format!("scan.{name} {val} outside {lo}–{hi}"));
        }
    }

    // --- leases: ttl ≤ max_ttl (§44) --------------------------------------
    if cfg.leases.default_ttl_secs > cfg.leases.max_ttl_secs {
        errs.push(format!(
            "leases.default_ttl_secs {} > max_ttl_secs {}",
            cfg.leases.default_ttl_secs, cfg.leases.max_ttl_secs
        ));
    }
    if cfg.leases.max_ttl_secs > 7 * 86_400 {
        errs.push("leases.max_ttl_secs exceeds 7d (§44)".into());
    }
    if !(10..=600).contains(&cfg.leases.heartbeat_debounce_secs) {
        errs.push(format!(
            "leases.heartbeat_debounce_secs {} outside 10–600",
            cfg.leases.heartbeat_debounce_secs
        ));
    }

    // --- review: quorum ≤ reviewers count; unique + whitelisted ids ------
    // Bead 0ho: `review.quorum` is the approval threshold; `reviewers`
    // must be unique ids from the {claude, codex} whitelist (the only
    // CLIs the daemon knows how to dispatch). Duplicates would inflate
    // the pool without adding an independent vote; unknown ids would
    // abstain at dispatch and silently shrink the effective pool.
    let r = &cfg.review;
    if r.enabled {
        if r.quorum == 0 || r.quorum > 3 {
            errs.push(format!("review.quorum {} outside 1–3", r.quorum));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for id in &r.reviewers {
            if id != "claude" && id != "codex" {
                errs.push(format!(
                    "review.reviewers contains unknown reviewer {id:?} (allowed: claude, codex)"
                ));
            } else if !seen.insert(id.as_str()) {
                errs.push(format!("review.reviewers contains duplicate {id:?}"));
            }
        }
        if (r.quorum as usize) > seen.len() {
            errs.push(format!(
                "review.quorum {} > distinct valid reviewers count {}",
                r.quorum,
                seen.len()
            ));
        }
    }
    if !(300..=7200).contains(&r.request_ttl_secs) {
        errs.push(format!(
            "review.request_ttl_secs {} outside 300–7200",
            r.request_ttl_secs
        ));
    }
    for (k, v) in &r.prompts {
        if v.len() > 32 * 1024 {
            errs.push(format!("review.prompts.{k} exceeds 32KB"));
        }
    }

    // --- exec: all caps ≥ 1 ------------------------------------------------
    let e = &cfg.exec;
    if e.per_kind_hourly_cap.values().any(|&c| c < 1) {
        errs.push("exec.per_kind_hourly_cap contains a cap < 1".into());
    }
    if e.max_items_per_cycle < 10 {
        errs.push(format!(
            "exec.max_items_per_cycle {} < 10",
            e.max_items_per_cycle
        ));
    }
    if !(1..=10).contains(&e.circuit_breaker_failures) {
        errs.push(format!(
            "exec.circuit_breaker_failures {} outside 1–10",
            e.circuit_breaker_failures
        ));
    }
    if !(1_000_000_000..=500_000_000_000).contains(&e.volume_reserve_bytes) {
        errs.push(format!(
            "exec.volume_reserve_bytes {} outside 1GB–500GB",
            e.volume_reserve_bytes
        ));
    }
    if e.shutdown_timeout_secs >= 35 {
        errs.push(format!(
            "exec.shutdown_timeout_secs {} must be < launchd ExitTimeOut (35)",
            e.shutdown_timeout_secs
        ));
    }

    // --- regret (S48) ------------------------------------------------------
    let g = &cfg.regret;
    if !(300..=86_400).contains(&g.watch_window_secs) {
        errs.push(format!(
            "regret.watch_window_secs {} outside 300–86400",
            g.watch_window_secs
        ));
    }
    if g.min_samples == 0 {
        errs.push("regret.min_samples must be ≥ 1".into());
    }
    if !(0.0..1.0).contains(&g.suspend_confidence) {
        errs.push("regret.suspend_confidence outside (0,1)".into());
    }
    if !(0.0..1.0).contains(&g.alpha_definite) || !(0.0..1.0).contains(&g.alpha_other) {
        errs.push("regret.alpha_* outside (0,1)".into());
    }
    if g.re_enable != "manual" {
        errs.push(format!(
            "regret.re_enable {:?} rejected — auto-unsuspend was removed in v2.1; only \"manual\" is valid",
            g.re_enable
        ));
    }

    // --- modes --------------------------------------------------------------
    let m = &cfg.modes;
    if !(1..=90).contains(&m.min_shadow_days) {
        errs.push(format!(
            "modes.min_shadow_days {} outside 1–90",
            m.min_shadow_days
        ));
    }
    if !(1..=30).contains(&m.min_canary_cycles) {
        errs.push(format!(
            "modes.min_canary_cycles {} outside 1–30",
            m.min_canary_cycles
        ));
    }
    match m.auto_recover_to.as_str() {
        "observe" | "canary" => {}
        other => errs.push(format!(
            "modes.auto_recover_to {other:?} invalid — fallback_safe NEVER auto-recovers to enforce (§27.3)"
        )),
    }

    // --- quarantine ---------------------------------------------------------
    let q = &cfg.quarantine;
    if !(1..=90).contains(&q.retention_days) {
        errs.push(format!(
            "quarantine.retention_days {} outside 1–90",
            q.retention_days
        ));
    }
    if !(60..=86_400).contains(&q.min_purge_interval_secs) {
        errs.push(format!(
            "quarantine.min_purge_interval_secs {} outside 60–86400",
            q.min_purge_interval_secs
        ));
    }
    if !(1..=500).contains(&q.max_bytes_per_cycle_gb) {
        errs.push(format!(
            "quarantine.max_bytes_per_cycle_gb {} outside 1–500",
            q.max_bytes_per_cycle_gb
        ));
    }
    if !matches!(q.restore_collision.as_str(), "suffix" | "fail") {
        errs.push(format!(
            "quarantine.restore_collision {:?} must be suffix|fail",
            q.restore_collision
        ));
    }
    if !q.journal_fsync {
        errs.push("quarantine.journal_fsync must be true (F_FULLFSYNC, not configurable)".into());
    }

    // --- self_monitor --------------------------------------------------------
    let sm = &cfg.self_monitor;
    if !(256..=8192).contains(&sm.max_rss_mb) {
        errs.push(format!(
            "self_monitor.max_rss_mb {} outside 256–8192",
            sm.max_rss_mb
        ));
    }
    if !(64_000_000..=10_000_000_000).contains(&sm.ledger_max_bytes) {
        errs.push(format!(
            "self_monitor.ledger_max_bytes {} outside 64MB–10GB",
            sm.ledger_max_bytes
        ));
    }

    // --- log_level -------------------------------------------------------------
    if !matches!(
        cfg.log_level.as_str(),
        "trace" | "debug" | "info" | "warn" | "error"
    ) {
        errs.push(format!(
            "log_level {:?} must be trace|debug|info|warn|error",
            cfg.log_level
        ));
    }

    // --- version ------------------------------------------------------------------
    if cfg.version != 2 {
        errs.push(format!("version {} unsupported — currently 2", cfg.version));
    }
    if let Err(e) = cfg.mode() {
        errs.push(e);
    }

    // --- floor-weakening rejection (SI-3/SI-12, ties to E1.8 floor-merge test) -----
    // A `roots:` entry that references a floor pattern would put
    // floor-protected data in management scope — rejected. `exclude_roots:`
    // is exempt (exclusions only restrict; see references_floor_pattern).
    let mut floor_hits: Vec<String> = Vec::new();
    for v in &cfg.roots {
        if references_floor_pattern(v) {
            floor_hits.push(format!("roots: {v:?}"));
        }
    }
    for hit in floor_hits {
        errs.push(format!("floor-pattern reference rejected (SI-3): {hit}"));
    }

    errs
}

// ---------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------

/// Parse + validate + resolve a guardian.yaml from raw text.
/// `raw` is used verbatim for the policy_version hash.
// Two-pass template resolution fills ResolvedPaths incrementally by design.
#[allow(clippy::field_reassign_with_default)]
pub fn load_from_str(raw: &str, source: &Path) -> Result<LoadedConfig, LoadError> {
    // 1. Parse to Value for unknown-key warnings.
    let value: serde_yaml::Value = serde_yaml::from_str(raw)?;
    let mut warnings = Vec::new();
    collect_unknown_keys(&value, "", &mut warnings);

    // 2. Deserialize typed config — type errors / missing required FAIL.
    let mut config: GuardianConfig =
        serde_yaml::from_value(value).map_err(|e| LoadError::Schema(e.to_string()))?;

    // 3. Optional `classes:` block (schema extension — §28 has none).
    let classes: ClassesConfig = {
        // Re-parse just the classes key.
        let v: serde_yaml::Value = serde_yaml::from_str(raw)?;
        match v.get("classes") {
            Some(cv) => serde_yaml::from_value(cv.clone())
                .map_err(|e| LoadError::Schema(format!("classes: {e}")))?,
            None => ClassesConfig::default(),
        }
    };

    // 4. Two-pass path resolution: data_root first (quarantine_root +
    //    <data_root>/… placeholders depend on it), then the rest.
    let mut ctx = ExpandCtx::system();
    let data_root_default = "~/Library/Application Support/hmcm";
    let data_root_raw = expand_templates(
        if config.data_root.is_empty() {
            data_root_default
        } else {
            &config.data_root
        },
        &ctx,
    );
    let data_root = canonicalize_lenient(Path::new(&data_root_raw));
    ctx.quarantine_root = data_root.join("quarantine");

    let mut paths = ResolvedPaths::default();
    paths.data_root = data_root.clone();
    paths.quarantine_root_template = ctx.quarantine_root.clone();

    // `<data_root>` placeholder used by adapters_dir/socket_path defaults.
    let adapters_raw = if config.adapters_dir.is_empty() {
        "<data_root>/adapters".to_string()
    } else {
        expand_templates(&config.adapters_dir, &ctx)
    };
    let adapters_raw = adapters_raw.replace("<data_root>", &data_root.to_string_lossy());
    paths.adapters_dir = canonicalize_lenient(Path::new(&adapters_raw));

    paths.policy_file = expand_path(
        if config.policy_file.is_empty() {
            "~/.config/hmcm/guardian.yaml"
        } else {
            &config.policy_file
        },
        &ctx,
    );

    let sock_raw = if config.socket_path.is_empty() {
        "<data_root>/hmcm.sock".to_string()
    } else {
        expand_templates(&config.socket_path, &ctx)
    };
    let sock_raw = sock_raw.replace("<data_root>", &data_root.to_string_lossy());
    paths.socket_path = canonicalize_lenient(Path::new(&sock_raw));
    if paths.socket_path.as_os_str().len() > 100 {
        // sun_path limit ~104B — warn, don't fail (spec §34 #91 keeps it short)
        warnings.push(format!(
            "socket_path {:?} exceeds ~104B sun_path limit",
            paths.socket_path
        ));
    }

    // roots / exclude_roots — expanded + canonicalized; quarantine_root
    // auto-added to exclude_roots (never user-removable).
    let mut seen_excl = HashSet::new();
    for raw_root in &config.exclude_roots {
        let p = expand_path(raw_root, &ctx);
        if seen_excl.insert(p.clone()) {
            paths.exclude_roots.push(p);
        }
    }
    // User may list "{quarantine_root}" explicitly — dedup is silent;
    // the auto-add guarantee holds either way.
    if seen_excl.insert(ctx.quarantine_root.clone()) {
        paths.exclude_roots.push(ctx.quarantine_root.clone());
    }
    for raw_root in &config.roots {
        paths.roots.push(expand_path(raw_root, &ctx));
    }
    // canary.roots — the ONLY real-cache roots mode:canary may mutate
    // (S52.3). Same template expansion + canonicalization as `roots`.
    for raw_root in &config.canary.roots {
        paths.canary_roots.push(expand_path(raw_root, &ctx));
    }

    // policy.extra_files — expand + canonicalize (explicit allowlist only).
    config.policy.extra_files = config
        .policy
        .extra_files
        .iter()
        .map(|f| expand_path(f, &ctx).to_string_lossy().into_owned())
        .collect();

    // 5. §44 validation — aggregated; any error rejects the load.
    let errors = validate(&config);
    if !errors.is_empty() {
        return Err(LoadError::Validation(errors));
    }

    // 6. policy_version stamp.
    let digest = Sha256::digest(raw.as_bytes());
    let policy_version = format!("sha256:{}", hex::encode(digest));

    // S52.3: mode:canary with an empty canary.roots allowlist can never
    // mutate anything (fail-closed) — surface that loudly, not silently.
    if config.mode() == Ok(hmcm_core::Mode::Canary) && config.canary.roots.is_empty() {
        warnings.push(
            "mode:canary with empty canary.roots — canary scope matches \
             nothing; canary ops are fail-closed until roots are listed"
                .into(),
        );
    }

    Ok(LoadedConfig {
        config,
        classes,
        paths,
        warnings,
        policy_version,
        source: source.to_path_buf(),
    })
}

/// Load guardian.yaml from an explicit path.
pub fn load_file(path: &Path) -> Result<LoadedConfig, LoadError> {
    let raw = std::fs::read_to_string(path)?;
    load_from_str(&raw, path)
}

/// Default search locations. §27.1/S27 single-source: ONLY
/// `~/.config/hmcm/guardian.yaml` (the `policy_file` default). Repo-local
/// files are never auto-loaded. `/etc/hmcm/` is intentionally NOT a
/// default — GAP: spec does not define a system-wide path; if product
/// wants one it must be added to `policy.extra_files` explicitly.
pub fn default_search_paths() -> Vec<PathBuf> {
    vec![crate::paths::config_path()]
}

/// Load from the first existing default location. `Ok(None)` = no config
/// file present (caller decides observe-only bootstrap).
pub fn load_default() -> Result<Option<LoadedConfig>, LoadError> {
    for p in default_search_paths() {
        if p.exists() {
            return load_file(&p).map(Some);
        }
    }
    Ok(None)
}

/// Byte-size sanity re-export for tests.
#[allow(dead_code)]
pub fn parse_size(s: &str) -> Option<u64> {
    parse_byte_size(s)
}
