//! Adapter loader — spec §23.3 / §30 (bead ro7).
//!
//! Loads adapter TOML files ([`adapter_toml`]) into the in-memory types
//! consumed by [`crate::classify::Classifier`], merges them over the
//! built-in catalog, and stamps a content hash (`adapter_set_version`)
//! for evidence/ledger traceability (§27.1: every decision stamps
//! `policy_version` AND `adapter_set_version`).
//!
//! Built-in catalog: the repo's `adapters/` tree is embedded via
//! `include_str!` (spec layout: "adapters/ # built-in TOML (include_str!)").
//! User-supplied files merge over builtins: a file whose `(kind, id)`
//! matches a built-in REPLACES that adapter wholesale; new ids append.
//!
//! `{home}`/`{env:VAR}` placeholders are expanded at load time
//! ([`adapter_toml::expand_placeholders`]); the classifier still expands
//! `{home}` defensively per-candidate, so an unset `$HOME` degrades
//! gracefully rather than failing the load.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use hmcm_core::error::HmcmError;
use hmcm_core::verdict::AdapterClass;

use crate::adapter_toml::{self, AdapterFile};
use crate::classify::{
    AdapterAction, AdapterRule, AgentAdapter, AgentPathRule, CertaintyHint, Classifier,
};

pub type Result<T> = std::result::Result<T, HmcmError>;

fn invalid(msg: impl Into<String>) -> HmcmError {
    HmcmError::InvalidInput(format!("adapters: {}", msg.into()))
}

// ---------------------------------------------------------------------------
// AdapterSet
// ---------------------------------------------------------------------------

/// A fully loaded adapter set: classifier-ready rules + agents, the
/// validated source documents (tool-prune argv tables, hooks, process
/// names, session registries, worktree roots — consumed by later beads),
/// non-fatal warnings, and the content hash stamped on every decision.
#[derive(Clone, Debug)]
pub struct AdapterSet {
    /// Ecosystem `[[artifact]]` rules, sorted by (adapter_id, name).
    pub rules: Vec<AdapterRule>,
    /// Agent-harness adapters, sorted by id.
    pub agents: Vec<AgentAdapter>,
    /// Validated source documents in sorted (kind, id) order.
    pub documents: Vec<AdapterFile>,
    /// `"sha256:<hex>"` over every contributing file's raw TOML text —
    /// the `adapter_set_version` evidence field (§27.1).
    pub adapter_set_version: String,
    /// Non-fatal load findings (e.g. deterministic without markers).
    pub warnings: Vec<String>,
}

impl AdapterSet {
    /// Produce the [`Classifier`] consumed by the scan pipeline.
    pub fn into_classifier_input(self) -> Classifier {
        Classifier::new(self.rules, self.agents)
    }

    /// Borrowing variant for callers that keep the set around.
    pub fn classifier(&self) -> Classifier {
        Classifier::new(self.rules.clone(), self.agents.clone())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.agents.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Built-in catalog (include_str! of repo adapters/ — spec §29 layout)
// ---------------------------------------------------------------------------

/// (source label, TOML text) pairs embedded at compile time.
const BUILTIN_TOMLS: &[(&str, &str)] = &[
    (
        "builtin:agents/claude.toml",
        include_str!("../../../adapters/agents/claude.toml"),
    ),
    (
        "builtin:agents/codex.toml",
        include_str!("../../../adapters/agents/codex.toml"),
    ),
    (
        "builtin:agents/devin.toml",
        include_str!("../../../adapters/agents/devin.toml"),
    ),
    (
        "builtin:ecosystems/agent-clis.toml",
        include_str!("../../../adapters/ecosystems/agent-clis.toml"),
    ),
    (
        "builtin:ecosystems/android.toml",
        include_str!("../../../adapters/ecosystems/android.toml"),
    ),
    (
        "builtin:ecosystems/brew.toml",
        include_str!("../../../adapters/ecosystems/brew.toml"),
    ),
    (
        "builtin:ecosystems/docker.toml",
        include_str!("../../../adapters/ecosystems/docker.toml"),
    ),
    (
        "builtin:ecosystems/go.toml",
        include_str!("../../../adapters/ecosystems/go.toml"),
    ),
    (
        "builtin:ecosystems/hf.toml",
        include_str!("../../../adapters/ecosystems/hf.toml"),
    ),
    (
        "builtin:ecosystems/ios-backup.toml",
        include_str!("../../../adapters/ecosystems/ios-backup.toml"),
    ),
    (
        "builtin:ecosystems/jvm.toml",
        include_str!("../../../adapters/ecosystems/jvm.toml"),
    ),
    (
        "builtin:ecosystems/node.toml",
        include_str!("../../../adapters/ecosystems/node.toml"),
    ),
    (
        "builtin:ecosystems/ollama.toml",
        include_str!("../../../adapters/ecosystems/ollama.toml"),
    ),
    (
        "builtin:ecosystems/php.toml",
        include_str!("../../../adapters/ecosystems/php.toml"),
    ),
    (
        "builtin:ecosystems/playwright.toml",
        include_str!("../../../adapters/ecosystems/playwright.toml"),
    ),
    (
        "builtin:ecosystems/python.toml",
        include_str!("../../../adapters/ecosystems/python.toml"),
    ),
    (
        "builtin:ecosystems/ruby.toml",
        include_str!("../../../adapters/ecosystems/ruby.toml"),
    ),
    (
        "builtin:ecosystems/rust.toml",
        include_str!("../../../adapters/ecosystems/rust.toml"),
    ),
    (
        "builtin:ecosystems/systemlog.toml",
        include_str!("../../../adapters/ecosystems/systemlog.toml"),
    ),
    (
        "builtin:ecosystems/xcode.toml",
        include_str!("../../../adapters/ecosystems/xcode.toml"),
    ),
];

/// The built-in Part III catalog as an [`AdapterSet`]. Panics are
/// impossible in practice — the embedded TOML is validated by the unit
/// tests below — but any regression surfaces as a load error, never a
/// silent empty set.
pub fn builtin_adapters() -> AdapterSet {
    match try_builtin_adapters() {
        Ok(set) => set,
        Err(e) => {
            // A broken built-in catalog is a build-time defect; fail loud.
            panic!("built-in adapter catalog failed validation: {e}");
        }
    }
}

fn try_builtin_adapters() -> Result<AdapterSet> {
    let mut sources: Vec<(String, String)> = Vec::with_capacity(BUILTIN_TOMLS.len());
    let mut docs = Vec::with_capacity(BUILTIN_TOMLS.len());
    for (label, text) in BUILTIN_TOMLS {
        let doc = adapter_toml::parse_strict(text, label)?;
        sources.push(((*label).to_string(), (*text).to_string()));
        docs.push(doc);
    }
    build_set(docs, sources)
}

// ---------------------------------------------------------------------------
// Public load API
// ---------------------------------------------------------------------------

/// Load adapters from `paths` (each may be a `.toml` file or a directory
/// scanned non-recursively for `*.toml`, sorted by file name) and merge
/// over [`builtin_adapters`].
///
/// Merge rule: a user document with the same `(kind, id)` as a built-in
/// REPLACES it; otherwise it is appended. Duplicate `(kind, id)` among
/// user files: the LAST one in path order wins (sorted dir order makes
/// this deterministic).
pub fn load_adapters<P: AsRef<Path>>(paths: &[P]) -> Result<AdapterSet> {
    // Start from builtins so their (label, text) pairs feed the hash.
    let mut docs = Vec::new();
    let mut sources: Vec<(String, String)> = Vec::new();
    for (label, text) in BUILTIN_TOMLS {
        docs.push(adapter_toml::parse_strict(text, label)?);
        sources.push(((*label).to_string(), (*text).to_string()));
    }

    let mut user_files = Vec::new();
    for p in paths {
        collect_toml_files(p.as_ref(), &mut user_files)?;
    }
    user_files.sort();
    user_files.dedup();

    for file in &user_files {
        let text = std::fs::read_to_string(file)
            .map_err(|e| invalid(format!("cannot read '{}': {e}", file.display())))?;
        let label = format!("file:{}", file.display());
        let doc = adapter_toml::parse_strict(&text, &label)?;
        sources.push((label, text));
        docs.push(doc);
    }

    build_set(docs, sources)
}

/// Expand `path` into concrete `.toml` files: a file is taken as-is; a
/// directory contributes its immediate `*.toml` children (sorted later).
fn collect_toml_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if path.is_dir() {
        let rd = std::fs::read_dir(path)
            .map_err(|e| invalid(format!("cannot read dir '{}': {e}", path.display())))?;
        for entry in rd {
            let entry =
                entry.map_err(|e| invalid(format!("cannot read dir '{}': {e}", path.display())))?;
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("toml") && p.is_file() {
                out.push(p);
            }
        }
        return Ok(());
    }
    Err(invalid(format!(
        "adapter path does not exist: {}",
        path.display()
    )))
}

// ---------------------------------------------------------------------------
// Document → classifier-type conversion
// ---------------------------------------------------------------------------

struct Build {
    rules: Vec<AdapterRule>,
    agents: Vec<AgentAdapter>,
    warnings: Vec<String>,
}

/// Merge documents (user-over-builtin by `(kind,id)`), convert, hash.
fn build_set(docs: Vec<AdapterFile>, sources: Vec<(String, String)>) -> Result<AdapterSet> {
    // Dedupe by (kind, id): LAST document wins (user files sort after
    // builtins in `sources`, and dir order is deterministic).
    let mut by_key: BTreeMap<(bool, String), (usize, AdapterFile)> = BTreeMap::new();
    for (i, d) in docs.into_iter().enumerate() {
        by_key.insert((d.is_agent(), d.id.clone()), (i, d));
    }
    let mut merged: Vec<AdapterFile> = by_key.into_values().map(|(_, d)| d).collect();
    merged.sort_by(|a, b| (a.is_agent(), &a.id).cmp(&(b.is_agent(), &b.id)));

    let mut b = Build {
        rules: vec![],
        agents: vec![],
        warnings: vec![],
    };
    for doc in &merged {
        if doc.is_agent() {
            b.agents.push(agent_from_doc(doc, &mut b.warnings)?);
        } else {
            for rule in rules_from_doc(doc, &mut b.warnings)? {
                b.rules.push(rule);
            }
        }
    }
    // Deterministic order: rules by (adapter_id, name, under) — the
    // Classifier re-sorts by specificity anyway (stable).
    b.rules
        .sort_by(|x, y| (&x.adapter_id, &x.name).cmp(&(&y.adapter_id, &y.name)));
    b.agents.sort_by(|x, y| x.id.cmp(&y.id));

    let adapter_set_version = content_hash(&sources)?;
    Ok(AdapterSet {
        rules: b.rules,
        agents: b.agents,
        documents: merged,
        adapter_set_version,
        warnings: b.warnings,
    })
}

/// `sha256:<hex>` over `label NUL text NUL` pairs in source order —
/// every contributing file's raw bytes feed the version stamp.
fn content_hash(sources: &[(String, String)]) -> Result<String> {
    let mut h = Sha256::new();
    for (label, text) in sources {
        h.update(label.as_bytes());
        h.update([0u8]);
        h.update(text.as_bytes());
        h.update([0u8]);
    }
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

// -- ecosystem --------------------------------------------------------------

/// Convert one ecosystem document into `AdapterRule`s. Artifact `name`
/// patterns containing `{}` groups that span `/` (e.g.
/// "{.ivy2/cache,.sbt/boot}") are expanded into one rule per alternative —
/// the classifier's component matcher only handles single-component
/// alternation.
fn rules_from_doc(doc: &AdapterFile, warnings: &mut Vec<String>) -> Result<Vec<AdapterRule>> {
    let home = home_dir();
    let mut out = Vec::new();
    for art in &doc.artifact {
        let names = expand_name_alternations(&art.name)?;
        for name in names {
            let under = expand_under_list(&art.under, home.as_deref(), &doc.id, warnings)?;
            let platforms = art
                .platforms
                .clone()
                .unwrap_or_else(|| doc.platforms.clone());
            let action = match &art.action {
                Some(a) => AdapterAction::parse(a).ok_or_else(|| {
                    invalid(format!("{}: artifact '{}': bad action", doc.id, art.name))
                })?,
                // Absent action → report_only (fail-safe default; §30
                // requires explicit action only when deterministic=true).
                None => AdapterAction::ReportOnly,
            };
            let certainty_hint = match &art.certainty {
                Some(c) => adapter_toml::parse_certainty_hint(c).ok_or_else(|| {
                    invalid(format!(
                        "{}: artifact '{}': bad certainty",
                        doc.id, art.name
                    ))
                })?,
                None => CertaintyHint::Likely,
            };
            let class = AdapterClass::parse(&art.class).ok_or_else(|| {
                invalid(format!("{}: artifact '{}': bad class", doc.id, art.name))
            })?;
            let required_markers = art.required_markers.unwrap_or(art.markers.len() as u32);
            // v1 narrowing (locked decision, classify.rs module docs):
            // delete_tree artifact dirs are UNCERTAIN-only in v1.
            let v1_uncertain_only = art
                .v1_uncertain_only
                .unwrap_or(action == AdapterAction::DeleteTree);
            if art.deterministic
                && (class != AdapterClass::Regenerable
                    || art.markers.is_empty()
                    || art.action.is_none())
            {
                warnings.push(format!(
                    "{}.{}: deterministic=true without regenerable class + markers + explicit action",
                    doc.id, art.name
                ));
            }
            out.push(AdapterRule {
                adapter_id: doc.id.clone(),
                name,
                under,
                platforms,
                class,
                deterministic: art.deterministic,
                action,
                certainty_hint,
                markers: art.markers.clone(),
                required_markers,
                min_idle_days: art.min_idle_days,
                active_process_names: art.active_process_names.clone(),
                category: art.category.clone(),
                v1_uncertain_only,
                note: art.note.clone().or_else(|| art.notes.clone()),
            });
        }
    }
    Ok(out)
}

/// Expand `under` entries; unresolvable `{env:VAR}` alternatives are
/// dropped with a warning (the list is a disjunction — dropping one
/// branch narrows, never widens, matching).
fn expand_under_list(
    under: &[String],
    home: Option<&str>,
    adapter_id: &str,
    warnings: &mut Vec<String>,
) -> Result<Vec<PathBuf>> {
    let mut out = Vec::with_capacity(under.len());
    for u in under {
        match adapter_toml::expand_placeholders(u, home) {
            Ok(s) => {
                let p = PathBuf::from(s);
                if !p.is_absolute() {
                    warnings.push(format!(
                        "{adapter_id}: dropped under '{u}': not absolute after expansion"
                    ));
                    continue;
                }
                out.push(p);
            }
            Err(e) => warnings.push(format!("{adapter_id}: dropped under '{u}': {e}")),
        }
    }
    // env-var alternatives often collapse to the same default (e.g.
    // ANDROID_HOME == ANDROID_SDK_ROOT == ~/Library/Android/sdk) — dedup.
    let mut seen = std::collections::HashSet::new();
    out.retain(|p| seen.insert(p.clone()));
    Ok(out)
}

/// Expand `{}` alternation groups that SPAN `/` into separate patterns.
/// Single-component groups ("{cache,src}") are left for the classifier's
/// `component_match`; multi-component groups ("{.ivy2/cache,.sbt/boot}")
/// would be mangled by its `/`-first split, so they become N patterns.
/// `{home}`/`{env:…}` groups never contain `/` and pass through.
fn expand_name_alternations(pattern: &str) -> Result<Vec<String>> {
    const MAX_VARIANTS: usize = 64;
    // Find the first brace group whose inner text contains '/'.
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // braces already validated balanced/non-nested upstream
            let end = pattern[i..]
                .find('}')
                .map(|e| i + e)
                .ok_or_else(|| invalid(format!("unclosed '{{' in '{pattern}'")))?;
            let inner = &pattern[i + 1..end];
            if inner.contains('/') {
                let mut variants = Vec::new();
                for alt in inner.split(',') {
                    let alt = alt.trim();
                    if alt.is_empty() {
                        return Err(invalid(format!("empty alternative in '{pattern}'")));
                    }
                    let substituted = format!("{}{}{}", &pattern[..i], alt, &pattern[end + 1..]);
                    for v in expand_name_alternations(&substituted)? {
                        if !variants.contains(&v) {
                            variants.push(v);
                        }
                        if variants.len() > MAX_VARIANTS {
                            return Err(invalid(format!(
                                "pattern '{pattern}' expands beyond {MAX_VARIANTS} variants"
                            )));
                        }
                    }
                }
                return Ok(variants);
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    Ok(vec![pattern.to_string()])
}

// -- agents -----------------------------------------------------------------

/// Per-agent-id default harness roots used when the file does not declare
/// `roots` (spec §7.4.5 / §26.5). `{env:CODEX_HOME}` falls back to
/// `~/.codex` via [`adapter_toml::expand_placeholders`].
fn default_agent_roots(id: &str) -> Vec<String> {
    match id {
        "claude" => vec!["{home}/.claude".into()],
        "codex" => vec!["{env:CODEX_HOME}".into()],
        "devin" => vec![
            "{home}/.config/devin".into(),
            "{home}/.devin".into(),
            "{home}/Library/Application Support/devin".into(),
        ],
        _ => vec![],
    }
}

fn agent_from_doc(doc: &AdapterFile, warnings: &mut Vec<String>) -> Result<AgentAdapter> {
    let home = home_dir();

    // -- roots ---------------------------------------------------------------
    let root_strs: Vec<String> = if !doc.roots.is_empty() {
        doc.roots.clone()
    } else if !default_agent_roots(&doc.id).is_empty() {
        default_agent_roots(&doc.id)
    } else {
        derive_roots_from_paths(doc)
    };
    let mut roots = Vec::with_capacity(root_strs.len());
    for r in &root_strs {
        let expanded = adapter_toml::expand_placeholders(r, home.as_deref())?;
        let p = PathBuf::from(expanded);
        if !p.is_absolute() {
            return Err(invalid(format!(
                "agent '{}': root '{r}' is not absolute after expansion",
                doc.id
            )));
        }
        if !roots.contains(&p) {
            roots.push(p);
        }
    }
    if roots.is_empty() {
        return Err(invalid(format!(
            "agent '{}': no roots (declare `roots` or add [[paths]])",
            doc.id
        )));
    }
    roots.sort();

    // -- path rules ------------------------------------------------------------
    let mut path_rules = Vec::with_capacity(doc.paths.len() * 2);
    for p in &doc.paths {
        let glob = adapter_toml::expand_placeholders(&p.path, home.as_deref())
            .map_err(|e| invalid(format!("agent '{}': path '{}': {e}", doc.id, p.path)))?;
        if !glob.starts_with('/') {
            return Err(invalid(format!(
                "agent '{}': path '{glob}' is not absolute after expansion",
                doc.id
            )));
        }
        let class = AdapterClass::parse(&p.class)
            .ok_or_else(|| invalid(format!("agent '{}': path '{}': bad class", doc.id, p.path)))?;
        let note = p.note.clone().or_else(|| p.notes.clone());
        if p.action.is_some() || p.min_idle_days.is_some() {
            warnings.push(format!(
                "agent '{}': path '{}' declares action/min_idle_days — \
                 AgentPathRule has no slot for them; preserved in document only",
                doc.id, p.path
            ));
        }
        path_rules.push(AgentPathRule {
            glob: glob.clone(),
            class,
            note: note.clone(),
        });
        // Subtree companion: a NON-regenerable glob without `**` whose
        // final component has no `*`/`?` wildcard names directories
        // ("{logs,session_locks}", ".config/devin") whose CONTENTS must
        // inherit the class — glob_match is whole-path, so emit `…/**`
        // alongside. Regenerable paths are excluded: the directory itself
        // is already the single tree candidate; marking every descendant
        // Candidate would double-count and flag e.g. session_locks/*.lock.
        // File-ish patterns ("sessions/*.json") keep single-rule semantics.
        if class != AdapterClass::Regenerable && needs_subtree_companion(&p.path) {
            path_rules.push(AgentPathRule {
                glob: format!("{glob}/**"),
                class,
                note,
            });
        }
    }

    Ok(AgentAdapter {
        id: doc.id.clone(),
        roots,
        path_rules,
    })
}

/// True when a `[[paths]]` glob should also match descendants: no `**`
/// component anywhere, and the last component contains no `*`/`?`
/// (braces are alternation of literal names — dir groups like
/// `{logs,session_locks}` DO want subtree semantics; `*.json` does not).
fn needs_subtree_companion(path: &str) -> bool {
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    if comps.contains(&"**") {
        return false;
    }
    match comps.last() {
        Some(last) => !last.contains('*') && !last.contains('?'),
        None => false,
    }
}

/// Fallback root derivation for agent files that declare neither `roots`
/// nor match a known id: the literal directory prefix of each `[[paths]]`
/// glob (components before the first wildcard/`{}` component; for fully
/// literal paths the leaf component is dropped, assuming file-or-leaf).
fn derive_roots_from_paths(doc: &AdapterFile) -> Vec<String> {
    let home = home_dir();
    let mut roots = Vec::new();
    for p in &doc.paths {
        let expanded = match adapter_toml::expand_placeholders(&p.path, home.as_deref()) {
            Ok(s) => s,
            Err(_) => continue, // unresolvable env → skip this root candidate
        };
        let comps: Vec<&str> = expanded.split('/').filter(|c| !c.is_empty()).collect();
        let first_wild = comps
            .iter()
            .position(|c| c.contains('*') || c.contains('?') || c.contains('{'));
        let keep = match first_wild {
            Some(0) => 0,
            Some(i) => i,
            // fully literal → assume leaf, keep parent dir
            None => comps.len().saturating_sub(1),
        };
        if keep == 0 {
            continue;
        }
        let root = format!("/{}", comps[..keep].join("/"));
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// `$HOME` for load-time expansion; `None` leaves `{home}` literal
/// (classifier expands it per-candidate — authoritative at scan time).
fn home_dir() -> Option<String> {
    std::env::var("HOME").ok().filter(|h| !h.is_empty())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter_toml::PruneClass;
    use hmcm_core::verdict::AdapterClass;

    // -- schema coverage ------------------------------------------------------

    #[test]
    fn parses_full_ecosystem_document() {
        let toml = r#"
id = "testeco"
kind = "ecosystem"
platforms = ["macos"]

[[artifact]]
name = "target"
under = ["{home}/src"]
markers = ["Cargo.toml", "package-lock.json|pnpm-lock.yaml"]
required_markers = 1
class = "regenerable"
deterministic = true
action = "delete_tree"
certainty = "definite_if"
min_idle_days = 3.5
active_process_names = ["cargo", "rustc"]
editor_names = ["vim"]
category = "rust.target"
note = "test note"
subdirs_prefer_tool = true
v1_uncertain_only = true

[[artifact]]
name = ".cache/{blobs,tmp}"
class = "report_only"
action = "report_only"
notes = "plural notes variant"
tool = "x"
argv_template = ["x", "prune"]
cls = "policy_scoped"
never = ["--volumes"]
requires = "no_active"
min_version = "1.0"
optional = true
project_only = true

[[tool_prune]]
tool = "x"
min_version = "2.0"
optional = true
commands = [
  { args = ["x", "prune", "-f"], cls = "auto_safe" },
  { args = ["x", "list"], cls = "report_only" },
]
never = ["--volumes", "rm -rf"]
requires = "quiescent"
note = "prune note"
"#;
        let doc = adapter_toml::parse_strict(toml, "test").expect("parse");
        assert_eq!(doc.id, "testeco");
        assert!(!doc.is_agent());
        assert_eq!(doc.artifact.len(), 2);
        assert_eq!(doc.tool_prune.len(), 1);
        assert_eq!(doc.tool_prune[0].commands.len(), 2);
        assert_eq!(doc.tool_prune[0].never.len(), 2);

        let mut warnings = vec![];
        let rules = rules_from_doc(&doc, &mut warnings).expect("convert");
        // ".cache/{blobs,tmp}" has no '/' inside braces → single rule.
        assert_eq!(rules.len(), 2);
        let r = &rules[0];
        assert_eq!(r.adapter_id, "testeco");
        assert_eq!(r.name, "target");
        assert_eq!(r.class, AdapterClass::Regenerable);
        assert_eq!(r.action, AdapterAction::DeleteTree);
        assert_eq!(r.certainty_hint, CertaintyHint::DefiniteIf);
        assert!(r.deterministic);
        assert_eq!(r.required_markers, 1);
        assert_eq!(r.markers.len(), 2);
        assert_eq!(r.min_idle_days, Some(3.5));
        assert_eq!(r.active_process_names, vec!["cargo", "rustc"]);
        assert_eq!(r.category.as_deref(), Some("rust.target"));
        assert_eq!(r.note.as_deref(), Some("test note"));
        assert!(r.v1_uncertain_only);
        // {home} expanded in `under`
        let home = std::env::var("HOME").unwrap();
        assert!(r
            .under
            .iter()
            .any(|u| u == &PathBuf::from(format!("{home}/src"))));
        // second rule: notes→note fallback, default action explicit, certainty default Likely
        let r2 = rules
            .iter()
            .find(|r| r.name == ".cache/{blobs,tmp}")
            .unwrap();
        assert_eq!(r2.note.as_deref(), Some("plural notes variant"));
        assert_eq!(r2.certainty_hint, CertaintyHint::Likely);
        assert!(!r2.v1_uncertain_only); // action=report_only
    }

    #[test]
    fn parses_full_agent_document() {
        let toml = r#"
id = "myagent"
kind = "agent"
platforms = ["macos"]
roots = ["{home}/.myagent", "{home}/.myagent2"]

[[paths]]
path = "{home}/.myagent/projects/**"
class = "protected"
note = "transcripts"

[[paths]]
path = "{home}/.myagent/{logs,tmp}"
class = "regenerable"
min_idle_days = 7
action = "preserve"

[[paths]]
path = "{home}/.myagent/state"
class = "protected"

[[worktree_roots]]
path = "{repo}/.myagent/worktrees/*"

[[hooks]]
agent = "myagent"
config_file = "{home}/.myagent/config.json"
project_file = ".myagent/hooks.json"
alt_config_file = "{home}/.myagent/alt.json"
format = "claude-hooks-v1"
project_dir_env = "MYAGENT_PROJECT_DIR"
note = "hook note"

[[processes]]
names = ["myagent", "myagentd"]
protect = true

[[session_registry]]
kind = "sqlite"
path = "{home}/.myagent/sessions.db"
table = "sessions"
cols = { id = "id", dir = "cwd", activity = "last_activity_at" }
lock_dir = "{home}/.myagent/locks"
note = "registry note"
"#;
        let doc = adapter_toml::parse_strict(toml, "test").expect("parse");
        assert!(doc.is_agent());
        assert_eq!(doc.paths.len(), 3);
        assert_eq!(doc.hooks.len(), 1);
        assert_eq!(doc.processes.len(), 1);
        assert_eq!(doc.session_registry.len(), 1);
        assert_eq!(doc.session_registry[0].cols["dir"], "cwd");

        let mut warnings = vec![];
        let agent = agent_from_doc(&doc, &mut warnings).expect("convert");
        assert_eq!(agent.id, "myagent");
        assert_eq!(agent.roots.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("min_idle_days")));
        // path 1 ends with /** → single rule; regenerable path 2 → single
        // rule (no subtree companion); protected dir path 3 → +/** companion
        assert_eq!(agent.path_rules.len(), 4);
        let globs: Vec<String> = agent.path_rules.iter().map(|r| r.glob.clone()).collect();
        let home = std::env::var("HOME").unwrap();
        assert!(globs.contains(&format!("{home}/.myagent/projects/**")));
        assert!(globs.contains(&format!("{home}/.myagent/{{logs,tmp}}")));
        assert!(!globs.contains(&format!("{home}/.myagent/{{logs,tmp}}/**")));
        assert!(globs.contains(&format!("{home}/.myagent/state")));
        assert!(globs.contains(&format!("{home}/.myagent/state/**")));
        // regenerable path stays a single exact rule
        let regen = agent
            .path_rules
            .iter()
            .find(|r| r.class == AdapterClass::Regenerable)
            .unwrap();
        assert!(!regen.glob.ends_with("/**"));
        // companion inherits the protected class
        let comp = agent
            .path_rules
            .iter()
            .find(|r| r.glob.ends_with("state/**"))
            .unwrap();
        assert_eq!(comp.class, AdapterClass::Protected);
    }

    #[test]
    fn agent_file_without_roots_uses_known_defaults() {
        let toml = r#"
id = "devin"
kind = "agent"

[[paths]]
path = "{home}/.config/devin"
class = "mixed"
"#;
        let doc = adapter_toml::parse_strict(toml, "test").expect("parse");
        let mut warnings = vec![];
        let agent = agent_from_doc(&doc, &mut warnings).expect("convert");
        let home = std::env::var("HOME").unwrap();
        assert!(agent
            .roots
            .contains(&PathBuf::from(format!("{home}/.config/devin"))));
        assert!(agent
            .roots
            .contains(&PathBuf::from(format!("{home}/.devin"))));
        assert!(agent.roots.contains(&PathBuf::from(format!(
            "{home}/Library/Application Support/devin"
        ))));
        // codex default resolves CODEX_HOME → ~/.codex
        let toml2 = r#"
id = "codex"
kind = "agent"
[[paths]]
path = "{env:CODEX_HOME}/sessions/**"
class = "protected"
"#;
        let doc2 = adapter_toml::parse_strict(toml2, "test").expect("parse");
        let agent2 = agent_from_doc(&doc2, &mut warnings).expect("convert");
        let expected =
            std::env::var("CODEX_HOME").unwrap_or_else(|_| format!("{home}/.codex", home = home));
        assert!(agent2.roots.contains(&PathBuf::from(expected)));
        assert!(agent2.path_rules[0].glob.contains("/sessions/**"));
    }

    // -- name alternation expansion -------------------------------------------

    #[test]
    fn multi_component_brace_group_expands() {
        let toml = r#"
id = "jvm"
kind = "ecosystem"

[[artifact]]
name = "{.ivy2/cache,.sbt/boot,.cache/coursier}"
under = ["{home}"]
class = "regenerable"
action = "report_only"
"#;
        let doc = adapter_toml::parse_strict(toml, "test").expect("parse");
        let mut warnings = vec![];
        let rules = rules_from_doc(&doc, &mut warnings).expect("convert");
        assert_eq!(rules.len(), 3);
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&".ivy2/cache"));
        assert!(names.contains(&".sbt/boot"));
        assert!(names.contains(&".cache/coursier"));
    }

    #[test]
    fn single_component_braces_not_expanded() {
        let toml = r#"
id = "x"
kind = "ecosystem"
[[artifact]]
name = ".cargo/registry/{cache,src}"
class = "regenerable"
action = "report_only"
"#;
        let doc = adapter_toml::parse_strict(toml, "t").unwrap();
        let mut w = vec![];
        let rules = rules_from_doc(&doc, &mut w).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, ".cargo/registry/{cache,src}");
    }

    // -- validation errors ------------------------------------------------------

    #[test]
    fn rejects_unknown_field() {
        let toml = r#"
id = "bad"
kind = "ecosystem"
[[artifact]]
name = "x"
class = "regenerable"
action = "report_only"
bogus_field = 1
"#;
        assert!(adapter_toml::parse_strict(toml, "t").is_err());
    }

    #[test]
    fn rejects_unknown_class_action_certainty() {
        let cases = [
            (
                "class",
                r#"id="b" kind="ecosystem"
[[artifact]]
name="x"
class="super_safe"
action="report_only"
"#,
            ),
            (
                "action",
                r#"id="b" kind="ecosystem"
[[artifact]]
name="x"
class="regenerable"
action="nuke"
"#,
            ),
            (
                "certainty",
                r#"id="b" kind="ecosystem"
[[artifact]]
name="x"
class="regenerable"
action="report_only"
certainty="definitely"
"#,
            ),
        ];
        for (field, toml) in cases {
            assert!(
                adapter_toml::parse_strict(toml, "t").is_err(),
                "expected error for bad {field}"
            );
        }
    }

    #[test]
    fn rejects_unbalanced_braces_and_bad_names() {
        for name in [
            "target{",
            "a{,b}",
            "a{}",
            "a{b{c}",
            "/abs/path",
            "a/../b",
            "a//b",
        ] {
            let toml = format!(
                r#"id="b" kind="ecosystem"
[[artifact]]
name="{name}"
class="regenerable"
action="report_only"
"#
            );
            assert!(
                adapter_toml::parse_strict(&toml, "t").is_err(),
                "name '{name}' should fail"
            );
        }
    }

    #[test]
    fn rejects_kind_section_mismatch() {
        let toml = r#"id="b" kind="agent"
[[artifact]]
name="x"
class="regenerable"
"#;
        assert!(adapter_toml::parse_strict(toml, "t").is_err());
        let toml2 = r#"id="b" kind="ecosystem"
[[paths]]
path="{home}/x"
class="protected"
"#;
        assert!(adapter_toml::parse_strict(toml2, "t").is_err());
        let toml3 = r#"id="b" kind="weird"
"#;
        assert!(adapter_toml::parse_strict(toml3, "t").is_err());
    }

    #[test]
    fn rejects_empty_required_markers_without_markers() {
        let toml = r#"id="b" kind="ecosystem"
[[artifact]]
name="x"
class="regenerable"
action="report_only"
required_markers = 2
"#;
        assert!(adapter_toml::parse_strict(toml, "t").is_err());
    }

    // -- built-in catalog -------------------------------------------------------

    #[test]
    fn builtin_set_is_nonempty_sorted_and_hashed() {
        let set = builtin_adapters();
        assert!(!set.is_empty());
        assert_eq!(set.documents.len(), BUILTIN_TOMLS.len());
        assert!(set.adapter_set_version.starts_with("sha256:"));
        assert_eq!(set.adapter_set_version.len(), "sha256:".len() + 64);
        // rules sorted by (adapter_id, name)
        let keys: Vec<(&str, &str)> = set
            .rules
            .iter()
            .map(|r| (r.adapter_id.as_str(), r.name.as_str()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "rules must be sorted by (adapter_id, name)");
        // agents sorted by id
        let ids: Vec<&str> = set.agents.iter().map(|a| a.id.as_str()).collect();
        let mut sids = ids.clone();
        sids.sort();
        assert_eq!(ids, sids);
        // every rule's adapter_id corresponds to a document
        for r in &set.rules {
            assert!(
                set.documents
                    .iter()
                    .any(|d| d.id == r.adapter_id && !d.is_agent()),
                "rule {} has no source doc",
                r.adapter_id
            );
        }
        // spot-check known catalog entries survived conversion
        assert!(set
            .rules
            .iter()
            .any(|r| r.adapter_id == "rust" && r.name == "target"));
        assert!(set
            .rules
            .iter()
            .any(|r| r.adapter_id == "node" && r.name == "node_modules"));
        assert!(set.agents.iter().any(|a| a.id == "claude"));
        assert!(set.agents.iter().any(|a| a.id == "codex"));
        assert!(set.agents.iter().any(|a| a.id == "devin"));
        // jvm multi-component brace group expanded into 3 rules
        let jvm = set
            .rules
            .iter()
            .filter(|r| r.adapter_id == "jvm")
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>();
        assert!(jvm.contains(&".ivy2/cache"));
        assert!(jvm.contains(&".sbt/boot"));
        assert!(jvm.contains(&".cache/coursier"));
        // node .yarn/{cache,berry/cache} expanded
        let node_yarn = set
            .rules
            .iter()
            .filter(|r| r.adapter_id == "node")
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>();
        assert!(node_yarn.contains(&".yarn/cache"));
        assert!(node_yarn.contains(&".yarn/berry/cache"));
        // into_classifier_input produces a working classifier
        let n_rules = set.rules.len();
        let n_agents = set.agents.len();
        let clf = set.into_classifier_input();
        assert_eq!(clf.adapters.len(), n_rules);
        assert_eq!(clf.agents.len(), n_agents);
    }

    #[test]
    fn builtin_rules_have_sane_defaults() {
        let set = builtin_adapters();
        for r in &set.rules {
            // every delete_tree artifact dir is v1-narrowed unless overridden
            if r.action == AdapterAction::DeleteTree {
                assert!(
                    r.v1_uncertain_only,
                    "{}: delete_tree rule must be v1_uncertain_only",
                    r.name
                );
            }
            // deterministic rules must be regenerable (warning-level, but
            // the catalog should not trip it)
            if r.deterministic {
                assert_eq!(r.class, AdapterClass::Regenerable, "{}", r.name);
            }
            // under entries absolute
            for u in &r.under {
                assert!(u.is_absolute(), "{}: under {:?} not absolute", r.name, u);
            }
        }
        // every agent has roots and path rules
        for a in &set.agents {
            assert!(!a.roots.is_empty(), "agent {} no roots", a.id);
            assert!(a.roots.iter().all(|r| r.is_absolute()));
            assert!(!a.path_rules.is_empty(), "agent {} no path rules", a.id);
        }
    }

    #[test]
    fn load_adapters_merges_user_over_builtin() {
        // write a user adapter file overriding `rust` id + adding `neweco`
        let dir = std::env::temp_dir().join(format!("hmcm-adapter-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("custom.toml");
        std::fs::write(
            &f,
            r#"id = "rust"
kind = "ecosystem"

[[artifact]]
name = "target"
class = "protected"
action = "preserve"
note = "user override"
"#,
        )
        .unwrap();
        // second file: brand-new adapter
        let f2 = dir.join("neweco.toml");
        std::fs::write(
            &f2,
            r#"id = "neweco"
kind = "ecosystem"
[[artifact]]
name = "newcache"
class = "regenerable"
action = "report_only"
"#,
        )
        .unwrap();

        let set = load_adapters(&[dir.as_path()]).expect("load");
        std::fs::remove_dir_all(&dir).ok();

        // rust/target overridden → only ONE rust/target rule, class protected
        let rust_target: Vec<_> = set
            .rules
            .iter()
            .filter(|r| r.adapter_id == "rust" && r.name == "target")
            .collect();
        assert_eq!(rust_target.len(), 1);
        assert_eq!(rust_target[0].class, AdapterClass::Protected);
        assert_eq!(rust_target[0].note.as_deref(), Some("user override"));
        // other rust rules from builtin gone (whole-adapter replace)
        assert!(!set
            .rules
            .iter()
            .any(|r| r.adapter_id == "rust" && r.name == ".cargo/bin"));
        // new adapter appended
        assert!(set
            .rules
            .iter()
            .any(|r| r.adapter_id == "neweco" && r.name == "newcache"));
        // hash differs from builtin
        assert_ne!(
            set.adapter_set_version,
            builtin_adapters().adapter_set_version
        );
        // agents still present
        assert!(set.agents.iter().any(|a| a.id == "claude"));
    }

    #[test]
    fn load_adapters_missing_path_errors() {
        assert!(load_adapters(&[Path::new("/nonexistent/hmcm/adapters")]).is_err());
    }

    // -- system junk: logs/diagnostics are report-only inventory ----------

    #[test]
    fn systemlog_rows_classify_report_only() {
        let clf = s265_classifier();
        let home = std::env::var("HOME").unwrap();
        for p in [
            format!("{home}/Library/Logs"),
            format!("{home}/Library/Logs/DiagnosticReports"),
            format!("{home}/Library/Diagnostics"),
        ] {
            let r = s265_classify(&clf, &p, true);
            assert_eq!(r.outcome, ClassOutcome::ReportOnly, "{p}");
            assert_eq!(r.step, ClassifyStep::Adapter, "{p}");
            assert_eq!(r.adapter_class, Some(AdapterClass::ReportOnly), "{p}");
            assert_eq!(r.action, Some(AdapterAction::ReportOnly), "{p}");
            assert_ne!(r.suggested_tier(), Tier::Safe, "{p}");
        }
        // floor still wins inside agent dirs (step order preserved)
        let r = s265_classify(
            &clf,
            &format!("{home}/.claude/projects/p/.env.local"),
            false,
        );
        assert_eq!(r.step, ClassifyStep::Floor);
    }

    #[test]
    fn ios_backup_rows_classify_report_only() {
        let clf = builtin_adapters().into_classifier_input();
        let home = std::env::var("HOME").unwrap();
        for p in [
            format!("{home}/Library/MobileSync/Backup"),
            format!("{home}/Library/MobileSync/Backup/00000000-0000-0000-0000-000000000000"),
        ] {
            let r = s265_classify(&clf, &p, true);
            assert_eq!(r.outcome, ClassOutcome::ReportOnly, "{p}");
            assert_eq!(r.step, ClassifyStep::Adapter, "{p}");
            assert_eq!(r.adapter_class, Some(AdapterClass::ReportOnly), "{p}");
            assert_eq!(r.action, Some(AdapterAction::ReportOnly), "{p}");
        }
        // A different Application Support child stays unclassified —
        // the adapter does not widen to all app data.
        let r = s265_classify(
            &clf,
            &format!("{home}/Library/Application Support/OtherApp"),
            true,
        );
        assert_ne!(r.step, ClassifyStep::Adapter);
    }

    #[test]
    fn certainty_and_action_strictness_via_public_parsers() {
        assert_eq!(
            adapter_toml::parse_certainty_hint("definite_if"),
            Some(CertaintyHint::DefiniteIf)
        );
        assert_eq!(adapter_toml::parse_certainty_hint("bogus"), None);
        assert_eq!(
            AdapterAction::parse("delete_tree"),
            Some(AdapterAction::DeleteTree)
        );
        assert_eq!(AdapterAction::parse("bogus"), None);
        assert_eq!(
            AdapterClass::parse("regenerable"),
            Some(AdapterClass::Regenerable)
        );
        assert_eq!(AdapterClass::parse("bogus"), None);
        assert_eq!(
            adapter_toml::parse_prune_class("auto_safe"),
            Some(PruneClass::AutoSafe)
        );
        assert_eq!(adapter_toml::parse_prune_class("bogus"), None);
    }

    // -- §26.5 / S26.5 agent-dir data classification table (bead 717) ---------
    //
    // These tests run the REAL builtin adapter set through the REAL
    // classifier — proving the TOML data is consulted end-to-end, not just
    // parsed. Paths use the live $HOME/$CODEX_HOME expansion (the loader
    // expands {home}/{env:CODEX_HOME} at load); classify() is pure — no fs
    // access, so no fake home dirs are needed.

    use crate::classify::{ClassOutcome, Classification, ClassifyInput, ClassifyStep};
    use hmcm_core::types::EntryKind;
    use hmcm_core::verdict::Tier;

    fn s265_classifier() -> crate::classify::Classifier {
        builtin_adapters().into_classifier_input()
    }

    fn s265_classify(
        clf: &crate::classify::Classifier,
        canon: &str,
        is_dir: bool,
    ) -> Classification {
        let home = std::env::var("HOME").expect("HOME set for adapter expansion");
        let kind = if is_dir {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        let input = ClassifyInput {
            path: PathBuf::from(canon),
            canonical: PathBuf::from(canon),
            kind,
            is_dir,
            home: PathBuf::from(home),
            platform: "macos".to_string(),
            ..Default::default()
        };
        clf.classify(&input)
    }

    fn codex_home() -> String {
        std::env::var("CODEX_HOME")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{}/.codex", std::env::var("HOME").expect("HOME set")))
    }

    #[test]
    fn s26_5_claude_rows_classify_as_specified() {
        let clf = s265_classifier();
        let home = std::env::var("HOME").unwrap();
        // ~/.claude/projects/** transcripts → PROTECTED (absolute, no exceptions)
        for p in [
            format!("{home}/.claude/projects/-Users-x/sess.jsonl"),
            format!("{home}/.claude/projects/-Users-x/deep/nested/transcript.jsonl"),
        ] {
            let r = s265_classify(&clf, &p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
            assert_eq!(r.adapter_class, Some(AdapterClass::Protected), "{p}");
        }
        // v2.1 DOWNGRADE rows: debug/file-history/shell-snapshots/paste-cache/
        // statsig/telemetry → PROTECTED (may hold file versions, commands,
        // clipboard, session/path data — do NOT loosen).
        for sub in [
            "debug",
            "file-history",
            "shell-snapshots",
            "paste-cache",
            "statsig",
            "telemetry",
        ] {
            for p in [
                format!("{home}/.claude/{sub}"),
                format!("{home}/.claude/{sub}/something"),
            ] {
                let r = s265_classify(&clf, &p, true);
                assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
                assert_eq!(r.step, ClassifyStep::AgentHarness, "{p}");
            }
        }
        // ~/.claude/sessions/*.json → ephemeral, report-only (not auto-delete).
        let r = s265_classify(&clf, &format!("{home}/.claude/sessions/1234.json"), false);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
        assert_eq!(r.adapter_class, Some(AdapterClass::ReportOnly));
        // non-JSON session files match NO rule → UNKNOWN elsewhere (§7.4.5).
        let r = s265_classify(&clf, &format!("{home}/.claude/sessions/notes.txt"), false);
        assert_eq!(r.outcome, ClassOutcome::Unknown);
        // harness root itself → PROTECTED.
        let r = s265_classify(&clf, &format!("{home}/.claude"), true);
        assert_eq!(r.outcome, ClassOutcome::Protected);
    }

    #[test]
    fn s26_5_codex_rows_classify_as_specified() {
        let clf = s265_classifier();
        let codex = codex_home();
        // $CODEX_HOME/sessions/** rollouts → PROTECTED.
        for p in [
            format!("{codex}/sessions/2026/01/02/rollout-abc.jsonl"),
            format!("{codex}/sessions/rollout-def.jsonl"),
        ] {
            let r = s265_classify(&clf, &p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
            assert_eq!(r.adapter_class, Some(AdapterClass::Protected), "{p}");
        }
        // auth/config NEVER entries → PROTECTED.
        for f in ["auth.json", "config.toml", "history.jsonl"] {
            let p = format!("{codex}/{f}");
            let r = s265_classify(&clf, &p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
        }
        // $CODEX_HOME/worktrees/** → handled by the worktree protocol (E7):
        // NO generic agent-dir rule may claim it → UNKNOWN, never a candidate.
        let p = format!("{codex}/worktrees/wt-feature/src/main.rs");
        let r = s265_classify(&clf, &p, false);
        assert_eq!(r.outcome, ClassOutcome::Unknown, "{p}");
        assert_eq!(r.step, ClassifyStep::AgentHarness, "{p}");
    }

    #[test]
    fn s26_5_devin_rows_classify_as_specified() {
        let clf = s265_classifier();
        let home = std::env::var("HOME").unwrap();
        // ~/.config/devin → exact harness root → PROTECTED; contents fall
        // under the §30 "mixed" rule → ReportOnly.
        let r = s265_classify(&clf, &format!("{home}/.config/devin"), true);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        assert_eq!(r.step, ClassifyStep::AgentHarness);
        let r = s265_classify(&clf, &format!("{home}/.config/devin/config.json"), false);
        assert_eq!(
            r.outcome,
            ClassOutcome::ReportOnly,
            "config.json under mixed root"
        );
        assert_eq!(r.adapter_class, Some(AdapterClass::Mixed));

        // ~/Library/Application Support/devin: PROTECTED except the
        // explicitly-identified regenerable cli/{logs,session_locks}.
        // The regenerable DIRS are the tree candidates; their CONTENTS hit
        // the protected catch-all (whole-path globs + first-match — the
        // conservative direction, never a loosening).
        let app_support = format!("{home}/Library/Application Support/devin");
        for p in [
            format!("{app_support}/cli/logs"),
            format!("{app_support}/cli/session_locks"),
        ] {
            let r = s265_classify(&clf, &p, true);
            assert_eq!(r.outcome, ClassOutcome::Candidate, "{p}");
            assert_eq!(r.adapter_class, Some(AdapterClass::Regenerable), "{p}");
            assert_eq!(r.step, ClassifyStep::AgentHarness, "{p}");
        }
        // contents of a regenerable dir → PROTECTED via catch-all (safe).
        let r = s265_classify(&clf, &format!("{app_support}/cli/logs/x.log"), false);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        // session data → PROTECTED (sessions.db also hits the **/*.db floor).
        for p in [
            format!("{app_support}/cli/transcripts/sess.jsonl"),
            format!("{app_support}/cli/summaries/sum.md"),
        ] {
            let r = s265_classify(&clf, &p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
        }
        // catch-all: previously-UNKNOWN subtrees are now PROTECTED (§26.5).
        for p in [
            format!("{app_support}/cli/mystery-dir/blob"),
            format!("{app_support}/extensions/some-ext"),
        ] {
            let r = s265_classify(&clf, &p, true);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
            assert_eq!(r.step, ClassifyStep::AgentHarness, "{p}");
        }
        // Verified XDG data root (~/.local/share/devin — signoff Q4): same split.
        let xdg = format!("{home}/.local/share/devin");
        let r = s265_classify(&clf, &format!("{xdg}/cli/logs"), true);
        assert_eq!(r.outcome, ClassOutcome::Candidate);
        assert_eq!(r.adapter_class, Some(AdapterClass::Regenerable));
        for p in [
            format!("{xdg}/cli/transcripts/t.jsonl"),
            format!("{xdg}/cli/sessions.db"),
            format!("{xdg}/anything-else"),
        ] {
            let r = s265_classify(&clf, &p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
        }
    }

    #[test]
    fn s26_5_agent_cli_binaries_are_protected() {
        let clf = s265_classifier();
        // PATH-installed binaries under well-known bin prefixes → PROTECTED
        // via the agent-clis adapter (Adapter step, class=protected).
        for p in [
            "/opt/homebrew/bin/claude",
            "/opt/homebrew/bin/codex",
            "/opt/homebrew/sbin/gemini",
        ] {
            let r = s265_classify(&clf, p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
            assert_eq!(r.step, ClassifyStep::Adapter, "{p}");
            assert_eq!(r.adapter_class, Some(AdapterClass::Protected), "{p}");
        }
        // /usr/local/** is inside the compiled `/usr` floor root → the floor
        // (ReportOnly) preempts the adapter rule — still never a candidate.
        let r = s265_classify(&clf, "/usr/local/bin/devin", false);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
        assert_eq!(r.step, ClassifyStep::Floor);
        let home = std::env::var("HOME").unwrap();
        let r = s265_classify(&clf, &format!("{home}/.local/bin/devin"), false);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        // A non-agent binary in the same dir is NOT claimed by agent-clis.
        let r = s265_classify(&clf, &format!("{home}/.local/bin/htop"), false);
        assert_ne!(r.adapter_class, Some(AdapterClass::Protected));
        assert_eq!(
            r.outcome,
            ClassOutcome::Unknown,
            "htop must stay unclassified"
        );
        // A user file merely NAMED like an agent binary outside `under`
        // prefixes is unaffected.
        let r = s265_classify(&clf, &format!("{home}/projects/demo/claude"), true);
        assert_ne!(r.step, ClassifyStep::Adapter);
    }

    #[test]
    fn s26_5_agent_paths_reconcile_with_compiled_floor() {
        let clf = s265_classifier();
        let home = std::env::var("HOME").unwrap();
        let home_path = PathBuf::from(&home);
        // Floor (SI-3/SI-12) runs BEFORE agent rules: anything the compiled
        // floor protects inside agent dirs stays PROTECTED via Floor — the
        // adapter data can never loosen it.
        for p in [
            format!("{home}/.claude/projects/p/memory/blob"), // **/memory/**
            format!("{home}/.claude/projects/p/transcripts/t.jsonl"), // **/transcripts/**
            format!("{home}/Library/Application Support/devin/cli/sessions.db"), // **/*.db
            format!("{home}/.local/share/devin/cli/state.sqlite"), // **/*.sqlite
            format!("{home}/.claude/projects/p/.env.local"),  // **/.env.*
        ] {
            let r = s265_classify(&clf, &p, false);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
            assert_eq!(r.step, ClassifyStep::Floor, "{p} must hit floor first");
        }
        // The agent-declared REGENERABLE subpaths must NOT intersect the
        // floor — verify directly against floor_match.
        for p in [
            format!("{home}/Library/Application Support/devin/cli/logs"),
            format!("{home}/Library/Application Support/devin/cli/session_locks"),
            format!("{home}/.local/share/devin/cli/logs"),
        ] {
            assert!(
                !hmcm_core::floor::floor_match(&PathBuf::from(&p), &home_path),
                "{p} must not be floor-protected (it is agent-regenerable)"
            );
        }
        // And no agent adapter path rule anywhere declares a non-protected
        // class on a floor-matching glob: spot-check every Regenerable
        // agent rule's glob against the floor on its literal directory.
        let set = builtin_adapters();
        for agent in &set.agents {
            for rule in &agent.path_rules {
                if rule.class == AdapterClass::Regenerable {
                    // derive a concrete probe: strip trailing glob magic is
                    // fragile — instead assert the rule's glob text contains
                    // no floor-protected component names.
                    for bad in ["transcripts", "memory", ".git", ".env", ".ssh"] {
                        assert!(
                            !rule.glob.contains(&format!("/{bad}"))
                                && !rule.glob.contains(&format!("/{bad}/")),
                            "agent {} regenerable rule {} references floor-protected '{bad}'",
                            agent.id,
                            rule.glob
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn s26_5_adapter_data_shape_assertions() {
        let set = builtin_adapters();
        // agent-clis adapter exists with protected/preserve artifact rule.
        let doc = set
            .documents
            .iter()
            .find(|d| d.id == "agent-clis")
            .expect("agent-clis doc");
        assert!(!doc.is_agent());
        assert_eq!(doc.artifact.len(), 1);
        assert_eq!(doc.artifact[0].class, "protected");
        assert_eq!(doc.artifact[0].action.as_deref(), Some("preserve"));
        assert!(doc.artifact[0]
            .under
            .iter()
            .any(|u| u.contains(".local/bin")));
        assert!(doc.artifact[0]
            .under
            .iter()
            .any(|u| u == "/opt/homebrew/bin"));
        let rule = set
            .rules
            .iter()
            .find(|r| r.adapter_id == "agent-clis")
            .expect("agent-clis rule");
        assert_eq!(rule.class, AdapterClass::Protected);
        assert_eq!(rule.action, AdapterAction::Preserve);
        // devin doc: explicit roots include the verified XDG data root, and
        // protected catch-alls exist for BOTH data roots.
        let devin = set
            .documents
            .iter()
            .find(|d| d.id == "devin")
            .expect("devin doc");
        assert!(devin.roots.iter().any(|r| r.contains(".local/share/devin")));
        assert!(devin
            .paths
            .iter()
            .any(|p| p.path.contains("Application Support/devin/**")));
        assert!(devin
            .paths
            .iter()
            .any(|p| p.path.contains(".local/share/devin/**")));
        // claude/codex docs unchanged rows still present.
        let claude = set.documents.iter().find(|d| d.id == "claude").unwrap();
        assert!(claude.paths.iter().any(|p| p.path.contains("projects/**")));
        assert!(claude
            .paths
            .iter()
            .any(|p| p.path.contains("file-history") && p.class == "protected"));
        let codex = set.documents.iter().find(|d| d.id == "codex").unwrap();
        assert!(codex.paths.iter().any(|p| p.path.contains("sessions/**")));
        assert!(
            !codex.paths.iter().any(|p| p.path.contains("worktrees")),
            "codex worktrees must stay out of generic [[paths]] (E7 protocol)"
        );
    }

    // -- §11 tool-prune classification table (bead r8z) --------------------
    //
    // The research-verified table (spec §11 + S52.2 P1.8 v2.1 downgrades)
    // must be encoded faithfully as adapter DATA: exact fixed argv,
    // auto_safe/policy_scoped/report_only cls, version bounds, never
    // fragments, and declared preconditions. These tests parse the REAL
    // builtin documents — no exec, no fs.

    /// All `commands[]` rows across the builtin set as
    /// (tool, argv-joined, cls, min_version, max_version).
    fn s11_prune_rows() -> Vec<(String, String, PruneClass, Option<String>, Option<String>)> {
        let set = builtin_adapters();
        let mut rows = Vec::new();
        for doc in &set.documents {
            for t in &doc.tool_prune {
                for c in &t.commands {
                    rows.push((
                        t.tool.clone(),
                        c.args.join(" "),
                        adapter_toml::parse_prune_class(&c.cls).unwrap(),
                        t.min_version.clone(),
                        t.max_version.clone(),
                    ));
                }
            }
        }
        rows
    }

    /// cls of the (unique) row matching `argv` under `tool`.
    fn s11_cls(
        rows: &[(String, String, PruneClass, Option<String>, Option<String>)],
        tool: &str,
        argv: &str,
    ) -> PruneClass {
        let hits: Vec<_> = rows
            .iter()
            .filter(|(t, a, _, _, _)| t == tool && a == argv)
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "expected exactly one {tool} row for '{argv}', got {hits:?}"
        );
        hits[0].2
    }

    #[test]
    fn s11_auto_safe_rows_match_table() {
        let rows = s11_prune_rows();
        for (tool, argv) in [
            ("npm", "npm cache clean --force"),
            ("pnpm", "pnpm store prune"),
            ("bun", "bun pm cache prune"), // NOT `cache rm`
            ("pip", "pip cache purge"),
            ("composer", "composer clear-cache --gc"),
            ("composer", "composer clear-cache"), // full clear acceptable
            ("xcrun", "xcrun simctl delete unavailable"),
        ] {
            assert_eq!(
                s11_cls(&rows, tool, argv),
                PruneClass::AutoSafe,
                "{tool} {argv}"
            );
        }
        // bun `cache rm` must NEVER appear as a command row.
        assert!(
            !rows
                .iter()
                .any(|(t, a, ..)| t == "bun" && a.contains("cache rm")),
            "bun cache rm breaks globalStore symlinks — §11 NEVER"
        );
        // npm `cache verify` is the preferred monthly check → report_only.
        assert_eq!(
            s11_cls(&rows, "npm", "npm cache verify"),
            PruneClass::ReportOnly
        );
        // yarn v1 row: auto_safe + exclusive max_version 2.0.
        let yarn_v1: Vec<_> = rows
            .iter()
            .filter(|(t, a, ..)| t == "yarn" && a == "yarn cache clean")
            .collect();
        assert_eq!(yarn_v1.len(), 2, "yarn v1 + berry rows share argv");
        assert!(yarn_v1
            .iter()
            .any(|(_, _, c, _, max)| *c == PruneClass::AutoSafe && max.as_deref() == Some("2.0")));
        assert!(yarn_v1.iter().any(
            |(_, _, c, min, _)| *c == PruneClass::PolicyScoped && min.as_deref() == Some("2.0")
        ));
        // gem: AUTO-SAFE is file deletion (artifact), no cleanup argv row.
        assert!(
            !rows
                .iter()
                .any(|(t, a, ..)| t == "gem" && (a.contains("cleanup") || a.contains("bundle"))),
            "gem cleanup/bundle clean uninstall gems — §11 NEVER"
        );
        // composer report_only audit row present.
        assert_eq!(
            s11_cls(&rows, "composer", "composer config --list"),
            PruneClass::ReportOnly
        );
    }

    #[test]
    fn s11_policy_scoped_and_v21_downgrades() {
        let rows = s11_prune_rows();
        // v2.1 DOWNGRADES — brew cleanup + docker prunes stay POLICY-SCOPED.
        assert_eq!(
            s11_cls(&rows, "brew", "brew cleanup --prune=all"),
            PruneClass::PolicyScoped
        );
        for argv in [
            "docker builder prune -f",
            "docker image prune -f",
            "docker image prune -a -f",
            "docker system prune -f",
        ] {
            assert_eq!(
                s11_cls(&rows, "docker", argv),
                PruneClass::PolicyScoped,
                "{argv}"
            );
        }
        // docker --volumes / volume prune: NEVER — no row may carry them.
        assert!(
            !rows.iter().any(|(t, a, ..)| t == "docker"
                && (a.contains("--volumes") || a.contains("volume prune"))),
            "docker volume ops are NEVER (§11)"
        );
        // brew autoremove NEVER — no row, never-fragment present.
        assert!(!rows
            .iter()
            .any(|(t, a, ..)| t == "brew" && a.contains("autoremove")));
        let set = builtin_adapters();
        let brew = set.documents.iter().find(|d| d.id == "brew").unwrap();
        assert!(brew.tool_prune[0].never.iter().any(|n| n == "autoremove"));
        // go: -cache/-testcache POLICY-SCOPED; -modcache report_only (OFF).
        assert_eq!(
            s11_cls(&rows, "go", "go clean -cache -testcache"),
            PruneClass::PolicyScoped
        );
        assert_eq!(
            s11_cls(&rows, "go", "go clean -modcache"),
            PruneClass::ReportOnly
        );
        // uv: prune + clean POLICY-SCOPED (link-mode gate in requires).
        assert_eq!(
            s11_cls(&rows, "uv", "uv cache prune"),
            PruneClass::PolicyScoped
        );
        assert_eq!(
            s11_cls(&rows, "uv", "uv cache clean"),
            PruneClass::PolicyScoped
        );
        let uv = set
            .documents
            .iter()
            .find(|d| d.id == "python")
            .unwrap()
            .tool_prune
            .iter()
            .find(|t| t.tool == "uv")
            .unwrap();
        assert!(uv
            .requires
            .as_deref()
            .unwrap_or("")
            .contains("link_mode_not_symlink"));
        // gradle daemon-stop row POLICY-SCOPED.
        assert_eq!(
            s11_cls(&rows, "gradle", "gradle --stop"),
            PruneClass::PolicyScoped
        );
        // HF CLI-only POLICY-SCOPED incl. explicit-repo rm.
        assert_eq!(
            s11_cls(&rows, "hf", "hf cache prune"),
            PruneClass::PolicyScoped
        );
        assert_eq!(
            s11_cls(&rows, "hf", "hf cache rm {repo}"),
            PruneClass::PolicyScoped
        );
        // ollama explicit-list only.
        assert_eq!(
            s11_cls(&rows, "ollama", "ollama rm {model}"),
            PruneClass::PolicyScoped
        );
        assert_eq!(
            s11_cls(&rows, "ollama", "ollama list"),
            PruneClass::ReportOnly
        );
        // playwright POLICY-SCOPED; hermetic NEVER documented.
        assert_eq!(
            s11_cls(&rows, "playwright", "playwright uninstall"),
            PruneClass::PolicyScoped
        );
        let pw = set.documents.iter().find(|d| d.id == "playwright").unwrap();
        assert!(pw.tool_prune[0]
            .requires
            .as_deref()
            .unwrap_or("")
            .contains("no_hermetic_project_installs"));
        // process gates demanded by the table are declared in requires.
        for (tool, needle) in [
            ("npm", "no_running_procs:npm"),
            ("brew", "no_running_procs:brew"),
            ("go", "no_active_go_build_or_test"),
            ("uv", "no_running_procs:uv"),
            ("xcrun", "no_running_procs:xcodebuild"),
            ("gradle", "no_ide_sync"),
        ] {
            let t = set
                .documents
                .iter()
                .flat_map(|d| d.tool_prune.iter())
                .find(|t| t.tool == tool)
                .unwrap_or_else(|| panic!("no [[tool_prune]] for {tool}"));
            assert!(
                t.requires.as_deref().unwrap_or("").contains(needle)
                    || t.notes.as_deref().unwrap_or("").contains(needle),
                "{tool} missing process gate '{needle}'"
            );
        }
    }

    #[test]
    fn s11_every_table_tool_has_toml_entry() {
        // DRIFT GUARD: every tool in the §11 table must be wired — either a
        // [[tool_prune]] table or an [[artifact]] `tool =`/report row.
        let set = builtin_adapters();
        let prune_tools: std::collections::BTreeSet<&str> = set
            .documents
            .iter()
            .flat_map(|d| d.tool_prune.iter().map(|t| t.tool.as_str()))
            .collect();
        for tool in [
            "npm",
            "pnpm",
            "yarn",
            "bun",
            "brew",
            "go",
            "cargo-cache",
            "uv",
            "pip",
            "gem",
            "composer",
            "gradle",
            "docker",
            "xcrun",
            "hf",
            "ollama",
            "playwright",
        ] {
            assert!(
                prune_tools.contains(tool),
                "§11 tool '{tool}' has no [[tool_prune]] entry"
            );
        }
        // maven: REPORT-ONLY leaning scoped — no tool argv exists; the
        // jvm artifact row IS the encoding (age-based subdir pruning only).
        let jvm = set.documents.iter().find(|d| d.id == "jvm").unwrap();
        let m2 = jvm
            .artifact
            .iter()
            .find(|a| a.name == "repository")
            .expect("m2 repository artifact");
        assert_eq!(m2.action.as_deref(), Some("report_only"));
        assert!(m2.under.iter().any(|u| u.contains(".m2")));
        // android: IDE caches AUTO-SAFE artifact + AVD/system-images
        // REPORT-ONLY (avdmanager/sdkmanager are the sanctioned tools).
        let android = set.documents.iter().find(|d| d.id == "android").unwrap();
        assert!(android
            .artifact
            .iter()
            .any(|a| a.name == "avd" && a.action.as_deref() == Some("report_only")));
        assert!(android
            .artifact
            .iter()
            .any(|a| a.name == "system-images" && a.action.as_deref() == Some("report_only")));
        assert!(android
            .artifact
            .iter()
            .any(|a| a.action.as_deref() == Some("delete_tree")));
    }

    #[test]
    fn s11_version_bounds_and_never_load_rejection() {
        let set = builtin_adapters();
        // yarn split: v1 max_version=2.0 (exclusive), berry min_version=2.0.
        let yarn_tables: Vec<_> = set
            .documents
            .iter()
            .find(|d| d.id == "node")
            .unwrap()
            .tool_prune
            .iter()
            .filter(|t| t.tool == "yarn")
            .collect();
        assert_eq!(yarn_tables.len(), 2);
        assert!(yarn_tables
            .iter()
            .any(|t| t.max_version.as_deref() == Some("2.0") && t.min_version.is_none()));
        assert!(yarn_tables
            .iter()
            .any(|t| t.min_version.as_deref() == Some("2.0") && t.max_version.is_none()));
        // docker keeps its min_version gate.
        let docker = set.documents.iter().find(|d| d.id == "docker").unwrap();
        assert_eq!(docker.tool_prune[0].min_version.as_deref(), Some("23.0"));
        // NEVER-list tools are structurally impossible as [[tool_prune]]
        // or artifact `tool =` — load rejection (E1.6/E8.1 + r8z layer).
        for never_tool in [
            "M2Repo(full)",
            "Rustup",
            "CargoBin",
            "DockerVolumes",
            "XcodeArchives",
            "SimDevices",
            "Avd",
            "SystemImages",
            "YarnBerryProjectCache",
            "OllamaBlobsRaw",
            "HfBlobsRaw",
            "BrewAutoremove",
            "GemCleanup",
            "BundleCleanForce",
            "GradleProps",
            "PlaywrightHermetic",
        ] {
            let toml = format!(
                "id = \"bad\"\nkind = \"ecosystem\"\n[[tool_prune]]\ntool = \"{never_tool}\"\ncommands = [{{ args = [\"x\",\"y\"], cls = \"auto_safe\" }}]\n"
            );
            assert!(
                adapter_toml::parse_strict(&toml, "t").is_err(),
                "{never_tool} must fail load"
            );
            let toml2 = format!(
                "id = \"bad\"\nkind = \"ecosystem\"\n[[artifact]]\nname = \"x\"\nclass = \"regenerable\"\naction = \"tool_prune\"\ntool = \"{never_tool}\"\n"
            );
            assert!(
                adapter_toml::parse_strict(&toml2, "t").is_err(),
                "artifact tool={never_tool} must fail load"
            );
        }
        // max_version is a recognized field; unknown fields still reject.
        let toml = "id = \"b\"\nkind = \"ecosystem\"\n[[tool_prune]]\ntool = \"yarn\"\nmax_version = \"2.0\"\ncommands = [{ args = [\"yarn\",\"cache\",\"clean\"], cls = \"auto_safe\" }]\n";
        let doc = adapter_toml::parse_strict(toml, "t").expect("max_version parses");
        assert_eq!(doc.tool_prune[0].max_version.as_deref(), Some("2.0"));
    }
}
