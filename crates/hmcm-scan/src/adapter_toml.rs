//! Serde schema + validation for HMCM adapter TOML files (spec §30, bead ro7).
//!
//! One file = one adapter (`kind = "ecosystem"` | `"agent"`). Ecosystem
//! files carry `[[artifact]]` rules (suffix path patterns consumed by
//! [`crate::classify::Classifier`]) plus `[[tool_prune]]` argv tables.
//! Agent files carry `[[paths]]` subpath globs plus `[[worktree_roots]]`,
//! `[[hooks]]`, `[[processes]]` and `[[session_registry]]` metadata used
//! by later beads (hooks installer, worktree collector, session pollers).
//!
//! Strictness (locked for ro7):
//!   * `deny_unknown_fields` on EVERY table — a typo'd key is a load error,
//!     never silently ignored (T7: adapters are a technical registry).
//!   * `class` / `action` / `certainty` / prune `cls` / registry `kind`
//!     strings map onto closed enums — unknown values are errors.
//!   * `{}` alternation groups must be balanced, non-empty, non-nested;
//!     artifact `name` patterns may not be absolute or contain `..`.
//!   * `deterministic = true` without `class = "regenerable"`, markers, or
//!     an explicit `action` is a *warning* (not fatal) — the built-in
//!     catalog intentionally ships `deterministic` tool-prune caches whose
//!     name pattern is itself the proof (e.g. `.npm/_cacache`).
//!
//! Placeholders expanded at load time (see [`expand_placeholders`]):
//!   `{home}`     → `$HOME` (left literal when HOME is unset — the
//!                  classifier expands it defensively per-candidate)
//!   `{env:VAR}`  → `$VAR`, else a built-in default for known vars
//!                  (CODEX_HOME, GOPATH, ANDROID_HOME, ANDROID_SDK_ROOT),
//!                  else a load error on required positions.
//!   `{repo}`     → left literal (worktree roots are repo-relative and are
//!                  resolved by the worktree collector, not the loader).

use std::collections::HashMap;

use serde::Deserialize;

use hmcm_core::cleaop::is_never_tool_name;
use hmcm_core::error::HmcmError;
use hmcm_core::verdict::AdapterClass;

use crate::classify::{AdapterAction, CertaintyHint};

pub type Result<T> = std::result::Result<T, HmcmError>;

fn invalid(msg: impl Into<String>) -> HmcmError {
    HmcmError::InvalidInput(format!("adapter toml: {}", msg.into()))
}

// ---------------------------------------------------------------------------
// Top-level document
// ---------------------------------------------------------------------------

/// One parsed + validated adapter file. `kind` selects which sections are
/// legal; sections belonging to the other kind are rejected.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterFile {
    /// Adapter id, e.g. "rust", "claude". Becomes `AdapterRule::adapter_id`
    /// and `AgentAdapter::id`.
    pub id: String,
    /// "ecosystem" | "agent" — anything else is a load error.
    pub kind: String,
    /// e.g. ["macos"]; empty = all platforms. Applies to every rule the
    /// file contributes (agent adapters are not platform-gated — the
    /// classifier has no per-agent platform check — the field is kept for
    /// future gating and validation).
    #[serde(default)]
    pub platforms: Vec<String>,
    /// Agent files only: harness root prefixes (placeholders allowed).
    /// When absent the loader derives roots from `[[paths]]` scopes or
    /// from the built-in per-agent defaults (see `adapters.rs`).
    #[serde(default)]
    pub roots: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,

    // -- ecosystem sections -------------------------------------------------
    #[serde(default)]
    pub artifact: Vec<ArtifactToml>,
    #[serde(default)]
    pub tool_prune: Vec<ToolPruneToml>,

    // -- agent sections -----------------------------------------------------
    #[serde(default)]
    pub paths: Vec<AgentPathToml>,
    #[serde(default)]
    pub worktree_roots: Vec<NamedPathToml>,
    #[serde(default)]
    pub hooks: Vec<HookToml>,
    #[serde(default)]
    pub processes: Vec<ProcessToml>,
    #[serde(default)]
    pub session_registry: Vec<SessionRegistryToml>,
}

impl AdapterFile {
    pub fn is_agent(&self) -> bool {
        self.kind == "agent"
    }

    /// Section/kind consistency + per-field validation. Called by
    /// [`parse_strict`] after serde succeeds.
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(invalid("missing or empty `id`"));
        }
        match self.kind.as_str() {
            "ecosystem" => {
                for (what, n) in [
                    ("paths", self.paths.len()),
                    ("worktree_roots", self.worktree_roots.len()),
                    ("hooks", self.hooks.len()),
                    ("processes", self.processes.len()),
                    ("session_registry", self.session_registry.len()),
                ] {
                    if n > 0 {
                        return Err(invalid(format!(
                            "kind=\"ecosystem\" file '{}' must not contain [[{what}]]",
                            self.id
                        )));
                    }
                }
                if !self.roots.is_empty() {
                    return Err(invalid(format!(
                        "kind=\"ecosystem\" file '{}' must not set `roots`",
                        self.id
                    )));
                }
            }
            "agent" => {
                for (what, n) in [
                    ("artifact", self.artifact.len()),
                    ("tool_prune", self.tool_prune.len()),
                ] {
                    if n > 0 {
                        return Err(invalid(format!(
                            "kind=\"agent\" file '{}' must not contain [[{what}]]",
                            self.id
                        )));
                    }
                }
            }
            other => {
                return Err(invalid(format!(
                    "unknown kind '{other}' (expected \"ecosystem\" or \"agent\")"
                )))
            }
        }
        for p in &self.platforms {
            if p.trim().is_empty() {
                return Err(invalid(format!("file '{}': empty platform entry", self.id)));
            }
        }
        for a in &self.artifact {
            a.validate(self)?;
        }
        for t in &self.tool_prune {
            t.validate(self)?;
        }
        for p in &self.paths {
            p.validate()?;
        }
        for w in &self.worktree_roots {
            validate_braces(&w.path)
                .map_err(|e| invalid(format!("file '{}': worktree root: {e}", self.id)))?;
        }
        for h in &self.hooks {
            h.validate()?;
        }
        for p in &self.processes {
            if p.names.is_empty() {
                return Err(invalid(format!(
                    "file '{}': [[processes]] with empty `names`",
                    self.id
                )));
            }
        }
        for s in &self.session_registry {
            s.validate()?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// [[artifact]] — ecosystem rules
// ---------------------------------------------------------------------------

/// One `[[artifact]]` table (§30). Field names mirror the TOML keys;
/// `note`/`notes` are merged by the loader (note wins).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactToml {
    /// Bare name or relative `/`-separated suffix pattern
    /// (".cargo/registry/{cache,src}"). `{}` groups may span components.
    pub name: String,
    /// Absolute-path prefixes the candidate must live under
    /// (`{home}`/`{env:VAR}` allowed). Empty = anywhere.
    #[serde(default)]
    pub under: Vec<String>,
    /// Per-rule platform override; falls back to file-level `platforms`.
    #[serde(default)]
    pub platforms: Option<Vec<String>>,
    #[serde(default)]
    pub markers: Vec<String>,
    /// Groups of `markers` that must be satisfied. Default: all groups.
    #[serde(default)]
    pub required_markers: Option<u32>,
    /// AdapterClass string — strict parse at load.
    pub class: String,
    #[serde(default)]
    pub deterministic: bool,
    /// AdapterAction string — strict parse; absent → `report_only`.
    #[serde(default)]
    pub action: Option<String>,
    /// "definite_if" | "likely" | "policy_sufficient" — strict parse;
    /// absent → `likely`.
    #[serde(default)]
    pub certainty: Option<String>,
    #[serde(default)]
    pub min_idle_days: Option<f64>,
    #[serde(default)]
    pub active_process_names: Vec<String>,
    /// Reserved (§30) — parsed for forward compatibility, not yet consumed
    /// by the classifier.
    #[serde(default)]
    pub editor_names: Vec<String>,
    /// Free-form category override; defaults to the adapter id.
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    /// Explicit v1 narrowing override; default = (action == delete_tree).
    #[serde(default)]
    pub v1_uncertain_only: Option<bool>,

    // -- tool-prune hints carried on the artifact (§30 `tool`+`argv`) ------
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub argv_template: Option<Vec<String>>,
    /// Prune semantic class: "auto_safe" | "policy_scoped" | "report_only".
    #[serde(default)]
    pub cls: Option<String>,
    #[serde(default)]
    pub never: Vec<String>,
    #[serde(default)]
    pub requires: Option<String>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub project_only: bool,
    #[serde(default)]
    pub subdirs_prefer_tool: bool,
}

impl ArtifactToml {
    fn validate(&self, file: &AdapterFile) -> Result<()> {
        validate_name_pattern(&self.name).map_err(|e| {
            invalid(format!(
                "file '{}': artifact name '{}': {e}",
                file.id, self.name
            ))
        })?;
        AdapterClass::parse(&self.class).ok_or_else(|| {
            invalid(format!(
                "file '{}': artifact '{}': unknown class '{}'",
                file.id, self.name, self.class
            ))
        })?;
        if let Some(a) = &self.action {
            AdapterAction::parse(a).ok_or_else(|| {
                invalid(format!(
                    "file '{}': artifact '{}': unknown action '{a}'",
                    file.id, self.name
                ))
            })?;
        }
        if let Some(c) = &self.certainty {
            parse_certainty_hint(c).ok_or_else(|| {
                invalid(format!(
                    "file '{}': artifact '{}': unknown certainty '{c}'",
                    file.id, self.name
                ))
            })?;
        }
        if let Some(p) = &self.platforms {
            for plat in p {
                if plat.trim().is_empty() {
                    return Err(invalid(format!(
                        "file '{}': artifact '{}': empty platform entry",
                        file.id, self.name
                    )));
                }
            }
        }
        if self.markers.is_empty() && self.required_markers.unwrap_or(0) > 0 {
            return Err(invalid(format!(
                "file '{}': artifact '{}': required_markers > 0 but no markers",
                file.id, self.name
            )));
        }
        for m in &self.markers {
            if m.trim().is_empty() {
                return Err(invalid(format!(
                    "file '{}': artifact '{}': empty marker group",
                    file.id, self.name
                )));
            }
        }
        if let Some(cls) = &self.cls {
            parse_prune_class(cls).ok_or_else(|| {
                invalid(format!(
                    "file '{}': artifact '{}': unknown cls '{cls}'",
                    file.id, self.name
                ))
            })?;
        }
        if let Some(argv) = &self.argv_template {
            if argv.is_empty() {
                return Err(invalid(format!(
                    "file '{}': artifact '{}': empty argv_template",
                    file.id, self.name
                )));
            }
        }
        // §11/S21.5 NEVER-list — a `tool` hint naming a never-prune target
        // is a load error (runtime re-check happens again at dispatch).
        if let Some(t) = &self.tool {
            if is_never_tool_name(t) {
                return Err(invalid(format!(
                    "file '{}': artifact '{}': tool '{t}' is on the §11 NEVER-list",
                    file.id, self.name
                )));
            }
        }
        if let Some(d) = self.min_idle_days {
            if !(d.is_finite() && d >= 0.0) {
                return Err(invalid(format!(
                    "file '{}': artifact '{}': invalid min_idle_days {d}",
                    file.id, self.name
                )));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// [[tool_prune]] — tool-native prune argv tables (§30 / §11)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPruneToml {
    pub tool: String,
    #[serde(default)]
    pub min_version: Option<String>,
    /// EXCLUSIVE upper bound ("detected < max_version" required), e.g.
    /// yarn v1 rows use `max_version = "2.0"` while berry rows use
    /// `min_version = "2.0"` — one shared argv, two version-disjoint
    /// classes (§11 yarn row). Exec-side gate: hmcm-exec `version_gate`.
    #[serde(default)]
    pub max_version: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub commands: Vec<PruneCommandToml>,
    /// NEVER-list: argv fragments that must never appear in a prune
    /// invocation. Enforced again at exec time (runtime argv check, T9).
    #[serde(default)]
    pub never: Vec<String>,
    #[serde(default)]
    pub requires: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

impl ToolPruneToml {
    fn validate(&self, file: &AdapterFile) -> Result<()> {
        if self.tool.trim().is_empty() {
            return Err(invalid(format!(
                "file '{}': [[tool_prune]] with empty `tool`",
                file.id
            )));
        }
        // §11/S21.5 NEVER-list — validated at load AND re-validated at
        // dispatch (hmcm-exec toolprune). NEVER tools have no ToolKind
        // variant, so they can never become a CleanOp::PruneToolCache.
        if is_never_tool_name(&self.tool) {
            return Err(invalid(format!(
                "file '{}': [[tool_prune]] tool '{}' is on the §11 NEVER-list",
                file.id, self.tool
            )));
        }
        if self.commands.is_empty() {
            return Err(invalid(format!(
                "file '{}': [[tool_prune]] '{}' has no commands",
                file.id, self.tool
            )));
        }
        for v in [&self.min_version, &self.max_version].into_iter().flatten() {
            if v.trim().is_empty() {
                return Err(invalid(format!(
                    "file '{}': [[tool_prune]] '{}' has empty version bound",
                    file.id, self.tool
                )));
            }
        }
        for c in &self.commands {
            c.validate(file)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneCommandToml {
    pub args: Vec<String>,
    /// "auto_safe" | "policy_scoped" | "report_only".
    pub cls: String,
}

impl PruneCommandToml {
    fn validate(&self, file: &AdapterFile) -> Result<()> {
        if self.args.is_empty() || self.args.iter().any(|a| a.trim().is_empty()) {
            return Err(invalid(format!(
                "file '{}': prune command with empty args",
                file.id
            )));
        }
        parse_prune_class(&self.cls).ok_or_else(|| {
            invalid(format!(
                "file '{}': unknown prune cls '{}'",
                file.id, self.cls
            ))
        })?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Agent sections
// ---------------------------------------------------------------------------

/// `[[paths]]` inside an agent file — an absolute glob (whole-path match)
/// mapping a subtree to an AdapterClass (§26.5).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPathToml {
    /// Absolute glob, e.g. "{home}/.claude/projects/**".
    pub path: String,
    pub class: String,
    /// Parsed for forward compatibility — `AgentPathRule` has no action
    /// slot; preserved in the document, not consumed by the classifier.
    #[serde(default)]
    pub action: Option<String>,
    /// Parsed for forward compatibility — same as `action`.
    #[serde(default)]
    pub min_idle_days: Option<f64>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

impl AgentPathToml {
    fn validate(&self) -> Result<()> {
        validate_braces(&self.path)?;
        AdapterClass::parse(&self.class).ok_or_else(|| {
            invalid(format!(
                "agent path '{}': unknown class '{}'",
                self.path, self.class
            ))
        })?;
        if let Some(a) = &self.action {
            AdapterAction::parse(a).ok_or_else(|| {
                invalid(format!("agent path '{}': unknown action '{a}'", self.path))
            })?;
        }
        if let Some(d) = self.min_idle_days {
            if !(d.is_finite() && d >= 0.0) {
                return Err(invalid(format!(
                    "agent path '{}': invalid min_idle_days {d}",
                    self.path
                )));
            }
        }
        Ok(())
    }
}

/// `[[worktree_roots]]` — repo-relative glob templates (`{repo}` resolved
/// per-repo by the worktree collector, not here).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedPathToml {
    pub path: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// `[[hooks]]` — per-agent hook installer descriptor (§16/§26.3).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookToml {
    pub agent: String,
    pub config_file: String,
    #[serde(default)]
    pub project_file: Option<String>,
    #[serde(default)]
    pub alt_config_file: Option<String>,
    /// Hook payload format; currently only "claude-hooks-v1" exists but we
    /// accept any non-empty string (new formats land via adapter updates).
    pub format: String,
    /// STRICT event names this agent accepts (PascalCase, e.g.
    /// "SessionStart"). The hook installer (bead k2f, §26.3) emits ONLY
    /// these — Devin rejects the whole hooks file on an unknown event, so
    /// the list is the compatibility contract, never guessed downstream.
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub project_dir_env: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl HookToml {
    fn validate(&self) -> Result<()> {
        for (k, v) in [
            ("agent", &self.agent),
            ("config_file", &self.config_file),
            ("format", &self.format),
        ] {
            if v.trim().is_empty() {
                return Err(invalid(format!("[[hooks]]: empty `{k}`")));
            }
        }
        let mut seen = std::collections::HashSet::new();
        for e in &self.events {
            if e.trim().is_empty() {
                return Err(invalid("[[hooks]]: empty event name"));
            }
            if !seen.insert(e.as_str()) {
                return Err(invalid(format!("[[hooks]]: duplicate event '{e}'")));
            }
        }
        Ok(())
    }
}

/// `[[processes]]` — process names that protect an agent's data while
/// running.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessToml {
    pub names: Vec<String>,
    /// Default true: listed processes veto cleanup of the agent's trees.
    #[serde(default = "default_true")]
    pub protect: bool,
    #[serde(default)]
    pub note: Option<String>,
}

fn default_true() -> bool {
    true
}

/// `[[session_registry]]` — where live agent sessions are recorded
/// (§26.3). `cols` maps logical columns (id/dir/activity/hidden/pid/status)
/// onto registry-specific keys.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRegistryToml {
    /// "sqlite" | "json_dir" | "jsonl_mtime" (catalog v1 set; new kinds
    /// require a loader update — strict by design).
    pub kind: String,
    pub path: String,
    #[serde(default)]
    pub table: Option<String>,
    #[serde(default)]
    pub cols: HashMap<String, String>,
    #[serde(default)]
    pub lock_dir: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl SessionRegistryToml {
    fn validate(&self) -> Result<()> {
        match self.kind.as_str() {
            "sqlite" | "json_dir" | "jsonl_mtime" => {}
            other => {
                return Err(invalid(format!(
                    "unknown session_registry kind '{other}' \
                     (expected sqlite|json_dir|jsonl_mtime)"
                )))
            }
        }
        if self.path.trim().is_empty() {
            return Err(invalid("session_registry with empty `path`"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Enum-string parsers (strict — unknown values are errors upstream)
// ---------------------------------------------------------------------------

/// Strict `certainty` mapping. `CertaintyHint::parse` is deliberately
/// lenient (unknown → Likely); the loader must reject typos instead.
pub fn parse_certainty_hint(s: &str) -> Option<CertaintyHint> {
    Some(match s {
        "definite_if" => CertaintyHint::DefiniteIf,
        "likely" => CertaintyHint::Likely,
        "policy_sufficient" => CertaintyHint::PolicySufficient,
        _ => return None,
    })
}

/// Strict prune-class mapping (§30/§11 vocabulary).
pub fn parse_prune_class(s: &str) -> Option<PruneClass> {
    Some(match s {
        "auto_safe" => PruneClass::AutoSafe,
        "policy_scoped" => PruneClass::PolicyScoped,
        "report_only" => PruneClass::ReportOnly,
        _ => return None,
    })
}

/// Semantic class of a tool-prune command (§11 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PruneClass {
    /// May run automatically when all hard gates pass.
    AutoSafe,
    /// Requires explicit policy opt-in / scoped preconditions.
    PolicyScoped,
    /// Measure/report only — never executed as a prune.
    ReportOnly,
}

impl PruneClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            PruneClass::AutoSafe => "auto_safe",
            PruneClass::PolicyScoped => "policy_scoped",
            PruneClass::ReportOnly => "report_only",
        }
    }
}

// ---------------------------------------------------------------------------
// Pattern validation
// ---------------------------------------------------------------------------

/// Validate `{}` alternation groups: balanced, non-empty, non-nested,
/// no empty alternatives. Shared by artifact names, agent globs and
/// worktree roots.
pub fn validate_braces(s: &str) -> Result<()> {
    let mut depth = 0usize;
    let mut group_start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if depth > 0 {
                    return Err(invalid(format!("nested '{{' in '{s}'")));
                }
                depth = 1;
                group_start = i;
            }
            b'}' => {
                if depth == 0 {
                    return Err(invalid(format!("unbalanced '}}' in '{s}'")));
                }
                let inner = &s[group_start + 1..i];
                if inner.trim().is_empty() {
                    return Err(invalid(format!("empty '{{}}' group in '{s}'")));
                }
                if inner.split(',').any(|a| a.trim().is_empty()) {
                    return Err(invalid(format!(
                        "empty alternative in '{{{inner}}}' of '{s}'"
                    )));
                }
                depth = 0;
            }
            _ => {}
        }
        i += 1;
    }
    if depth > 0 {
        return Err(invalid(format!("unclosed '{{' in '{s}'")));
    }
    Ok(())
}

/// Artifact `name` is a RELATIVE suffix pattern: non-empty, not absolute,
/// no `..` components, braces valid.
pub fn validate_name_pattern(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(invalid("empty artifact name"));
    }
    validate_braces(name)?;
    if name.starts_with('/') {
        return Err(invalid(format!(
            "artifact name '{name}' must be relative (suffix match)"
        )));
    }
    if name.split('/').any(|c| c == "..") || name.contains("//") || name.ends_with('/') {
        return Err(invalid(format!(
            "artifact name '{name}' has empty/'..' component"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Placeholder expansion
// ---------------------------------------------------------------------------

/// Built-in defaults for `{env:VAR}` when the variable is unset.
/// Values may themselves contain `{home}` (expanded in a second pass).
fn env_default(var: &str) -> Option<&'static str> {
    Some(match var {
        "CODEX_HOME" => "{home}/.codex",
        "GOPATH" => "{home}/go",
        "ANDROID_HOME" | "ANDROID_SDK_ROOT" => "{home}/Library/Android/sdk",
        _ => return None,
    })
}

/// Expand `{env:VAR}` and `{home}` placeholders in `s`.
///
/// `home` is the caller-supplied home dir string; pass `None` to leave
/// `{home}` literal (the classifier re-expands it per-candidate against
/// `ClassifyInput::home`, which is the authoritative value at scan time).
///
/// `{env:VAR}` resolution order: process env → [`env_default`] → error.
/// `{repo}` is left literal — it is resolved per-repo downstream.
pub fn expand_placeholders(s: &str, home: Option<&str>) -> Result<String> {
    let mut out = s.to_string();
    // {env:VAR} first — its default may itself contain {home}.
    while let Some(start) = out.find("{env:") {
        let Some(end_rel) = out[start..].find('}') else {
            return Err(invalid(format!("unclosed '{{env:' in '{s}'")));
        };
        let end = start + end_rel;
        let var = &out[start + 5..end];
        if var.is_empty() || var.contains('{') || var.contains('}') {
            return Err(invalid(format!("malformed '{{env:…}}' in '{s}'")));
        }
        let replacement = match std::env::var(var) {
            Ok(v) if !v.is_empty() => v,
            _ => env_default(var).map(|d| d.to_string()).ok_or_else(|| {
                invalid(format!(
                    "cannot resolve '{{env:{var}}}' in '{s}': env unset and no default"
                ))
            })?,
        };
        out.replace_range(start..=end, &replacement);
    }
    if let Some(h) = home {
        out = out.replace("{home}", h);
    }
    Ok(out)
}

/// Parse one adapter file's text into a validated [`AdapterFile`].
/// `source` is only used for error context.
pub fn parse_strict(text: &str, source: &str) -> Result<AdapterFile> {
    let file: AdapterFile =
        toml::from_str(text).map_err(|e| invalid(format!("{source}: TOML parse error: {e}")))?;
    file.validate().map_err(|e| match e {
        HmcmError::InvalidInput(m) => HmcmError::InvalidInput(format!("{source}: {m}")),
        other => other,
    })?;
    Ok(file)
}
