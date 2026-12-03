//! Agent hook installer (bead help_me_clean_my_mac-k2f; spec §14.2 /
//! §26.3; threat T11 "Agent hooks spawn shell").
//!
//! Idempotent JSON merge into each agent's settings file, driven ENTIRELY
//! by the adapter TOML `[[hooks]]` block (bead ro7 schema, extended with
//! `events`): the installer never guesses event names — Devin rejects the
//! whole hooks file on an unrecognized event, so `events` is the strict
//! compatibility contract.
//!
//! Merge contract (claude-hooks-v1 shape, shared by all three v1 agents):
//! ```json
//! { "hooks": { "<Event>": [ {"matcher": "", "hooks": [{"type": "command",
//!   "command": "hmcm hook <agent> <Event>"}]} ] } }
//! ```
//! - `doc["hooks"]` is ensured to be an object; every declared event gets
//!   an array; missing arrays/elements are appended, never reordered or
//!   rewritten — preexisting user hooks are preserved in value (serde
//!   re-serializes the whole doc pretty-printed).
//! - Dedup: an event array is "ours" when ANY element serializes with the
//!   `hmcm` substring — never double-install, whatever the command shape.
//! - Write path: `.bak` copy of the pre-modification file FIRST, then
//!   `hmcm_store::fsync::atomic_write_json` (tmp + fullfsync + rename +
//!   dir fsync, spec §12.3).
//! - `--dry-run` computes the merged doc and reports the diff without
//!   touching disk; `doctor` re-verifies and reports per-event drift
//!   (missing/duplicate/malformed) from manual edits.
//!
//! Scope notes: only the adapter `config_file` (global settings) is
//! written. `project_file` / `alt_config_file` are declared alternates
//! (per-repo `.devin/hooks.v1.json`, codex `config.toml` `[[hooks.Event]]`
//! TOML variant) — the TOML variant is not JSON-mergeable and the codex
//! path is trust-gated (spec-v2-signoff Q5: one-time interactive trust
//! prompt, no headless pre-auth); both stay manual/alternate surfaces.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hmcm_core::error::HmcmError;
use hmcm_scan::adapter_toml::{self, AdapterFile};
use hmcm_scan::adapters::AdapterSet;
use serde_json::{json, Map, Value};

pub type Result<T> = std::result::Result<T, HmcmError>;

fn invalid(msg: impl Into<String>) -> HmcmError {
    HmcmError::InvalidInput(format!("hook installer: {}", msg.into()))
}

/// Substring that marks an event-array element as hmcm-owned (spec
/// §26.3 dedup rule — deliberately loose so ANY hmcm invocation shape
/// counts as already-installed).
pub const HMCM_MARKER: &str = "hmcm";
/// Marker the doctor checks for a *correct* install: the shim command is
/// `hmcm hook <agent> [event]` (hook_shim.rs / cli.rs).
fn expected_marker(agent: &str) -> String {
    format!("hmcm hook {agent}")
}

/// Only format the installer knows how to emit. Anything else is a hard
/// error — writing a guessed schema into an agent's settings file is
/// worse than refusing (Devin rejects the whole file on bad input).
const SUPPORTED_FORMAT: &str = "claude-hooks-v1";

// ---------------------------------------------------------------------------
// Target resolution (adapter TOML → concrete paths + strict event names)
// ---------------------------------------------------------------------------

/// One resolved install target from an adapter `[[hooks]]` block.
#[derive(Clone, Debug)]
pub struct HookTarget {
    pub agent: String,
    pub config_file: PathBuf,
    pub alt_config_file: Option<PathBuf>,
    pub events: Vec<String>,
    pub format: String,
    pub project_dir_env: Option<String>,
    pub note: Option<String>,
}

/// `$HOME` used for `{home}` expansion; falls back to the process env.
fn home_str(home: Option<&str>) -> Option<String> {
    home.map(str::to_string)
        .or_else(|| std::env::var("HOME").ok().filter(|h| !h.is_empty()))
}

fn expand(path_tpl: &str, home: Option<&str>) -> Result<PathBuf> {
    let s = adapter_toml::expand_placeholders(path_tpl, home)
        .map_err(|e| invalid(format!("placeholder expansion '{path_tpl}': {e}")))?;
    let p = PathBuf::from(&s);
    if !p.is_absolute() {
        return Err(invalid(format!(
            "config path '{s}' is not absolute after expansion"
        )));
    }
    Ok(p)
}

/// Resolve `[[hooks]]` blocks for `agent` out of an already-loaded
/// [`AdapterSet`] (use [`hmcm_scan::adapters::builtin_adapters`] or
/// `load_adapters` for the real catalog; tests inject parsed fixtures).
/// `home` overrides `$HOME` for `{home}`/`{env:…}` default expansion.
pub fn resolve_targets(
    set: &AdapterSet,
    agent: &str,
    home: Option<&str>,
) -> Result<Vec<HookTarget>> {
    let doc = set
        .documents
        .iter()
        .find(|d| d.is_agent() && d.id == agent)
        .ok_or_else(|| invalid(format!("no agent adapter '{agent}'")))?;
    targets_from_doc(doc, home)
}

/// Same, over raw parsed documents (tests / custom catalogs).
pub fn targets_from_documents(
    docs: &[AdapterFile],
    agent: &str,
    home: Option<&str>,
) -> Result<Vec<HookTarget>> {
    let doc = docs
        .iter()
        .find(|d| d.is_agent() && d.id == agent)
        .ok_or_else(|| invalid(format!("no agent adapter '{agent}'")))?;
    targets_from_doc(doc, home)
}

fn targets_from_doc(doc: &AdapterFile, home: Option<&str>) -> Result<Vec<HookTarget>> {
    let home = home_str(home);
    let mut out = Vec::with_capacity(doc.hooks.len());
    for h in &doc.hooks {
        if h.events.is_empty() {
            // STRICT: an adapter with no declared events gives us nothing
            // safe to emit — refuse rather than guess (T11/spec §26.3).
            return Err(invalid(format!(
                "agent '{}': [[hooks]] declares no `events` — refusing to guess event names",
                doc.id
            )));
        }
        if h.format != SUPPORTED_FORMAT {
            return Err(invalid(format!(
                "agent '{}': unsupported hook format '{}' (only '{SUPPORTED_FORMAT}')",
                doc.id, h.format
            )));
        }
        out.push(HookTarget {
            agent: doc.id.clone(),
            config_file: expand(&h.config_file, home.as_deref())?,
            alt_config_file: h
                .alt_config_file
                .as_deref()
                .map(|p| expand(p, home.as_deref()))
                .transpose()?,
            events: h.events.clone(),
            format: h.format.clone(),
            project_dir_env: h.project_dir_env.clone(),
            note: h.note.clone(),
        });
    }
    if out.is_empty() {
        return Err(invalid(format!(
            "agent '{}' has no [[hooks]] block",
            doc.id
        )));
    }
    Ok(out)
}

/// Convenience: resolve against the built-in embedded catalog.
pub fn builtin_targets(agent: &str, home: Option<&str>) -> Result<Vec<HookTarget>> {
    let set = hmcm_scan::adapters::builtin_adapters();
    resolve_targets(&set, agent, home)
}

// ---------------------------------------------------------------------------
// Merge engine (pure — no IO; fully testable)
// ---------------------------------------------------------------------------

/// The hook entry appended for `(agent, event)`. `matcher: ""` is the
/// match-all regex (claude-hooks-v1); the command is the §26.2 shim
/// invocation — bare `hmcm` resolved via the agent's PATH (T11: fixed
/// argv, no shell interpolation — the agent runs it directly).
pub fn hook_entry(agent: &str, event: &str) -> Value {
    json!({
        "matcher": "",
        "hooks": [{
            "type": "command",
            "command": format!("hmcm hook {agent} {event}"),
        }],
    })
}

fn element_is_hmcm(elem: &Value) -> bool {
    elem.to_string().contains(HMCM_MARKER)
}

/// What the merge will do for one event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventAction {
    /// Event array absent or present-but-empty-of-hmcm → entry appended.
    Add,
    /// An element already contains `hmcm` → untouched (dedup).
    Present,
}

/// Per-file merge outcome (also the dry-run diff payload).
#[derive(Clone, Debug)]
pub struct FileMerge {
    pub path: PathBuf,
    /// Merged document (what WOULD be / WAS written).
    pub doc: Value,
    /// event → action, in declared order.
    pub actions: BTreeMap<String, EventAction>,
    /// File did not exist → created.
    pub created: bool,
}

impl FileMerge {
    pub fn changed(&self) -> bool {
        self.actions.values().any(|a| *a == EventAction::Add) || self.created
    }
    pub fn added_events(&self) -> Vec<String> {
        self.actions
            .iter()
            .filter(|(_, a)| **a == EventAction::Add)
            .map(|(e, _)| e.clone())
            .collect()
    }
}

/// Load + merge one target file WITHOUT writing. Missing file → treated
/// as `{}` (created on install). Malformed JSON / non-object doc /
/// non-object `hooks` / non-array event slot → `InvalidInput` (never
/// clobber a file we don't understand).
pub fn plan_file_merge(target: &HookTarget) -> Result<FileMerge> {
    let (doc, created) = match std::fs::read_to_string(&target.config_file) {
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).map_err(|e| {
                invalid(format!(
                    "{}: malformed JSON ({e}) — refusing to modify",
                    target.config_file.display()
                ))
            })?;
            (v, false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (json!({}), true),
        Err(e) => return Err(HmcmError::Io(e)),
    };
    let mut doc = doc;
    if !doc.is_object() {
        return Err(invalid(format!(
            "{}: top-level JSON is not an object",
            target.config_file.display()
        )));
    }
    // Ensure doc["hooks"] is an object.
    match doc.get("hooks") {
        None | Some(Value::Null) => {
            doc["hooks"] = json!({});
        }
        Some(v) if v.is_object() => {}
        Some(_) => {
            return Err(invalid(format!(
                "{}: \"hooks\" key exists but is not an object",
                target.config_file.display()
            )))
        }
    }
    let hooks = doc["hooks"].as_object_mut().unwrap();

    let mut actions = BTreeMap::new();
    for event in &target.events {
        // Ensure event slot is an array.
        match hooks.get(event) {
            None => {
                hooks.insert(event.clone(), json!([]));
            }
            Some(v) if v.is_array() => {}
            Some(_) => {
                return Err(invalid(format!(
                    "{}: hooks.\"{event}\" exists but is not an array",
                    target.config_file.display()
                )))
            }
        }
        let arr = hooks.get_mut(event).unwrap().as_array_mut().unwrap();
        if arr.iter().any(element_is_hmcm) {
            actions.insert(event.clone(), EventAction::Present);
        } else {
            arr.push(hook_entry(&target.agent, event));
            actions.insert(event.clone(), EventAction::Add);
        }
    }
    Ok(FileMerge {
        path: target.config_file.clone(),
        doc,
        actions,
        created,
    })
}

// ---------------------------------------------------------------------------
// Install / dry-run / doctor
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct InstallOptions {
    /// Compute the merge but write nothing (diff-only).
    pub dry_run: bool,
    /// `$HOME` override for `{home}` expansion (tests use tempdirs).
    pub home: Option<String>,
}

#[derive(Clone, Debug)]
pub struct FileReport {
    pub path: PathBuf,
    pub changed: bool,
    pub created: bool,
    pub added_events: Vec<String>,
    pub already_present: Vec<String>,
    pub backup: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct InstallReport {
    pub agent: String,
    pub dry_run: bool,
    pub files: Vec<FileReport>,
    /// Non-fatal advisories (e.g. codex trust gate, alternate surfaces).
    pub notes: Vec<String>,
}

impl InstallReport {
    pub fn changed_any(&self) -> bool {
        self.files.iter().any(|f| f.changed)
    }
    pub fn to_json(&self) -> Value {
        json!({
            "agent": self.agent,
            "dry_run": self.dry_run,
            "changed": self.changed_any(),
            "files": self.files.iter().map(|f| json!({
                "path": f.path,
                "changed": f.changed,
                "created": f.created,
                "added_events": f.added_events,
                "already_present": f.already_present,
                "backup": f.backup,
            })).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bak");
    PathBuf::from(s)
}

/// Install (or verify-plan) hooks for one agent. Idempotent: second run
/// reports every event `already_present` and writes nothing.
pub fn install(agent: &str, opts: &InstallOptions) -> Result<InstallReport> {
    let targets = builtin_targets(agent, opts.home.as_deref())?;
    install_targets(&targets, opts)
}

/// Install across every agent adapter that declares `[[hooks]]`.
pub fn install_all(opts: &InstallOptions) -> Result<Vec<InstallReport>> {
    let set = hmcm_scan::adapters::builtin_adapters();
    let mut out = Vec::new();
    for doc in &set.documents {
        if doc.is_agent() && !doc.hooks.is_empty() {
            let targets = targets_from_doc(doc, opts.home.as_deref())?;
            out.push(install_targets(&targets, opts)?);
        }
    }
    Ok(out)
}

fn install_targets(targets: &[HookTarget], opts: &InstallOptions) -> Result<InstallReport> {
    let agent = targets.first().map(|t| t.agent.clone()).unwrap_or_default();
    let mut files = Vec::with_capacity(targets.len());
    let mut notes = Vec::new();
    for t in targets {
        if let Some(alt) = &t.alt_config_file {
            notes.push(format!(
                "{}: alternate config surface '{}' not written (JSON-merge targets config_file only)",
                t.agent,
                alt.display()
            ));
        }
        if t.agent == "codex" {
            // spec-v2-signoff Q5: codex hooks are trust-gated — first
            // execution prompts interactively; there is no headless
            // pre-auth. Surface the one-time instruction.
            notes.push(
                "codex: trust-gated — open `codex` once in the repo and approve \
                 the hook trust prompt; until then hooks may not fire"
                    .to_string(),
            );
        }
        let merge = plan_file_merge(t)?;
        let mut backup = None;
        if merge.changed() && !opts.dry_run {
            if let Some(parent) = merge.path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            // .bak BEFORE any modification (spec §26.3) — only when the
            // file already exists; a fresh install has nothing to lose.
            if merge.path.exists() {
                let bak = backup_path(&merge.path);
                std::fs::copy(&merge.path, &bak)?;
                backup = Some(bak);
            }
            let name = merge
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    invalid(format!("{}: no file name component", merge.path.display()))
                })?;
            let dir = merge
                .path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let obj = merge.doc.as_object().cloned().unwrap_or_default();
            hmcm_store::fsync::atomic_write_json(&dir, name, &Value::Object(Map::from_iter(obj)))
                .map_err(|e| match e {
                hmcm_store::fsync::FsError::Io(io) => HmcmError::Io(io),
                hmcm_store::fsync::FsError::Unsupported(m) => HmcmError::Unsupported(m),
            })?;
        }
        files.push(FileReport {
            path: merge.path.clone(),
            changed: merge.changed(),
            created: merge.created,
            added_events: merge.added_events(),
            already_present: merge
                .actions
                .iter()
                .filter(|(_, a)| **a == EventAction::Present)
                .map(|(e, _)| e.clone())
                .collect(),
            backup,
        });
    }
    Ok(InstallReport {
        agent,
        dry_run: opts.dry_run,
        files,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Doctor — verify installed hooks still match expectation (§26.3)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventHealth {
    /// Exactly the expected `hmcm hook <agent>` entry is present.
    Installed,
    /// No hmcm entry in this event's array — drift (manual edit/removal).
    Missing,
    /// More than one hmcm entry — drift (double-install or manual dup).
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileHealth {
    Ok,
    /// File absent — hooks not installed.
    Missing,
    /// File exists but is not parseable JSON / bad shape.
    Malformed,
}

#[derive(Clone, Debug)]
pub struct DoctorFile {
    pub path: PathBuf,
    pub health: FileHealth,
    /// event → health (empty when file-level health != Ok).
    pub events: BTreeMap<String, EventHealth>,
}

#[derive(Clone, Debug)]
pub struct DoctorReport {
    pub agent: String,
    pub ok: bool,
    pub files: Vec<DoctorFile>,
}

impl DoctorReport {
    pub fn to_json(&self) -> Value {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|f| {
                let mut events = Map::new();
                for (e, h) in &f.events {
                    events.insert(e.clone(), json!(format!("{:?}", h)));
                }
                json!({
                    "path": f.path,
                    "health": format!("{:?}", f.health),
                    "events": Value::Object(events),
                })
            })
            .collect();
        json!({
            "agent": self.agent,
            "ok": self.ok,
            "files": files,
        })
    }
}

/// Verify the on-disk hooks match what the installer would write.
/// Read-only — never writes, never creates `.bak`.
pub fn doctor(agent: &str, home: Option<&str>) -> Result<DoctorReport> {
    let targets = builtin_targets(agent, home)?;
    doctor_targets(&targets)
}

pub fn doctor_targets(targets: &[HookTarget]) -> Result<DoctorReport> {
    let agent = targets.first().map(|t| t.agent.clone()).unwrap_or_default();
    let marker = expected_marker(&agent);
    let mut ok = true;
    let mut files = Vec::with_capacity(targets.len());
    for t in targets {
        let mut df = DoctorFile {
            path: t.config_file.clone(),
            health: FileHealth::Ok,
            events: BTreeMap::new(),
        };
        let text = match std::fs::read_to_string(&t.config_file) {
            Ok(t_) => t_,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                df.health = FileHealth::Missing;
                ok = false;
                files.push(df);
                continue;
            }
            Err(e) => return Err(HmcmError::Io(e)),
        };
        let doc: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                df.health = FileHealth::Malformed;
                ok = false;
                files.push(df);
                continue;
            }
        };
        let hooks = doc.get("hooks").and_then(Value::as_object);
        for event in &t.events {
            let health = match hooks.and_then(|h| h.get(event)).and_then(Value::as_array) {
                Some(arr) => {
                    // "ours" = contains the EXPECTED marker (stricter than
                    // install dedup: a foreign `hmcm`-ish command is drift).
                    let n = arr
                        .iter()
                        .filter(|e| e.to_string().contains(marker.as_str()))
                        .count();
                    match n {
                        0 => EventHealth::Missing,
                        1 => EventHealth::Installed,
                        _ => EventHealth::Duplicate,
                    }
                }
                None => EventHealth::Missing,
            };
            if health != EventHealth::Installed {
                ok = false;
            }
            df.events.insert(event.clone(), health);
        }
        files.push(df);
    }
    Ok(DoctorReport { agent, ok, files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Build an AdapterFile fixture (events declared via [[hooks]] TOML).
    fn doc_with_hooks(toml_hooks: &str) -> AdapterFile {
        let text = format!(
            "id = \"testagent\"\nkind = \"agent\"\nplatforms = [\"macos\"]\n\n{toml_hooks}\n"
        );
        adapter_toml::parse_strict(&text, "test:fixture").unwrap()
    }

    fn target_for(dir: &Path, events: &[&str]) -> HookTarget {
        HookTarget {
            agent: "testagent".into(),
            config_file: dir.join("settings.json"),
            alt_config_file: None,
            events: events.iter().map(|s| s.to_string()).collect(),
            format: "claude-hooks-v1".into(),
            project_dir_env: None,
            note: None,
        }
    }

    #[test]
    fn merge_appends_and_preserves_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            json!({
                "theme": "dark",
                "hooks": {
                    "SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "other-tool start"}]}]
                }
            })
            .to_string(),
        )
        .unwrap();
        let t = target_for(dir.path(), &["SessionStart"]);
        let m = plan_file_merge(&t).unwrap();
        assert_eq!(m.actions["SessionStart"], EventAction::Add);
        let arr = m.doc["hooks"]["SessionStart"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert!(arr[0].to_string().contains("other-tool"));
        assert!(arr[1]
            .to_string()
            .contains("hmcm hook testagent SessionStart"));
        assert_eq!(m.doc["theme"], json!("dark"));
    }

    #[test]
    fn non_array_event_slot_is_error_not_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            json!({"hooks": {"Stop": {"oops": true}}}).to_string(),
        )
        .unwrap();
        let t = target_for(dir.path(), &["Stop"]);
        assert!(plan_file_merge(&t).is_err());
        assert!(std::fs::read_to_string(&path).unwrap().contains("oops"));
    }

    #[test]
    fn malformed_json_is_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("settings.json"), "{not json").unwrap();
        let t = target_for(dir.path(), &["Stop"]);
        assert!(plan_file_merge(&t).is_err());
    }

    #[test]
    fn missing_file_plans_creation() {
        let dir = tempfile::tempdir().unwrap();
        let t = target_for(dir.path(), &["SessionStart", "Stop"]);
        let m = plan_file_merge(&t).unwrap();
        assert!(m.created);
        assert!(m.changed());
        assert_eq!(m.doc["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn install_twice_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let t = target_for(dir.path(), &["SessionStart", "Stop"]);
        let opts = InstallOptions::default();
        let r1 = install_targets(&[t.clone()], &opts).unwrap();
        assert!(r1.changed_any());
        let path = dir.path().join("settings.json");
        // fresh create: no pre-existing file → no .bak needed
        assert!(!backup_path(&path).exists());
        let bytes1 = std::fs::read(&path).unwrap();

        let r2 = install_targets(&[t], &opts).unwrap();
        assert!(!r2.changed_any());
        assert!(r2.files[0].added_events.is_empty());
        assert_eq!(r2.files[0].already_present.len(), 2);
        assert_eq!(std::fs::read(&path).unwrap(), bytes1);
        assert!(!backup_path(&path).exists());
    }

    #[test]
    fn install_existing_file_takes_bak() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, json!({"existing": true}).to_string()).unwrap();
        let t = target_for(dir.path(), &["Stop"]);
        install_targets(&[t], &InstallOptions::default()).unwrap();
        let bak = backup_path(&path);
        assert!(bak.exists());
        let bak_doc: Value = serde_json::from_str(&std::fs::read_to_string(&bak).unwrap()).unwrap();
        assert_eq!(bak_doc["existing"], json!(true));
        assert!(bak_doc.get("hooks").is_none());
    }

    #[test]
    fn dedup_on_existing_hmcm_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        // user already has an hmcm entry under a DIFFERENT command shape —
        // spec dedup is substring-based, must not double-install.
        std::fs::write(
            &path,
            json!({"hooks": {"SessionStart": [
                {"matcher": "", "hooks": [{"type": "command", "command": "/opt/hmcm/bin/hmcm hook claude"}]}
            ]}})
            .to_string(),
        )
        .unwrap();
        let t = target_for(dir.path(), &["SessionStart"]);
        let r = install_targets(&[t], &InstallOptions::default()).unwrap();
        assert!(!r.changed_any());
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn dry_run_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, json!({"a": 1}).to_string()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let t = target_for(dir.path(), &["Stop"]);
        let r = install_targets(
            &[t],
            &InstallOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(r.changed_any()); // reports the WOULD-BE change
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!backup_path(&path).exists());
    }

    #[test]
    fn doctor_detects_drift() {
        let dir = tempfile::tempdir().unwrap();
        let t = target_for(dir.path(), &["SessionStart", "Stop"]);
        let d0 = doctor_targets(&[t.clone()]).unwrap();
        assert!(!d0.ok);
        assert_eq!(d0.files[0].health, FileHealth::Missing);

        install_targets(&[t.clone()], &InstallOptions::default()).unwrap();
        let d1 = doctor_targets(&[t.clone()]).unwrap();
        assert!(d1.ok);
        assert_eq!(d1.files[0].events["SessionStart"], EventHealth::Installed);

        // manual drift: remove Stop array entirely
        let path = dir.path().join("settings.json");
        let mut doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        doc["hooks"].as_object_mut().unwrap().remove("Stop");
        std::fs::write(&path, doc.to_string()).unwrap();
        let d2 = doctor_targets(&[t]).unwrap();
        assert!(!d2.ok);
        assert_eq!(d2.files[0].events["Stop"], EventHealth::Missing);
        assert_eq!(d2.files[0].events["SessionStart"], EventHealth::Installed);
    }

    #[test]
    fn doctor_flags_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let t = target_for(dir.path(), &["Stop"]);
        install_targets(&[t.clone()], &InstallOptions::default()).unwrap();
        let path = dir.path().join("settings.json");
        let mut doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entry = doc["hooks"]["Stop"][0].clone();
        doc["hooks"]["Stop"].as_array_mut().unwrap().push(entry);
        std::fs::write(&path, doc.to_string()).unwrap();
        let d = doctor_targets(&[t]).unwrap();
        assert!(!d.ok);
        assert_eq!(d.files[0].events["Stop"], EventHealth::Duplicate);
    }

    #[test]
    fn strict_event_names_come_from_adapter() {
        // Fixture [[hooks]] with events declared — installer must emit
        // exactly those, nothing else.
        let doc = doc_with_hooks(
            "[[hooks]]\nagent = \"testagent\"\nconfig_file = \"{home}/.testagent/settings.json\"\nformat = \"claude-hooks-v1\"\nevents = [\"SessionStart\", \"PreCompact\"]",
        );
        let docs = vec![doc];
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap().to_string();
        let targets = targets_from_documents(&docs, "testagent", Some(&home)).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].config_file,
            dir.path().join(".testagent/settings.json")
        );
        assert_eq!(targets[0].events, vec!["SessionStart", "PreCompact"]);

        // Adapter with NO events → hard error, never a guessed name.
        let bad = doc_with_hooks(
            "[[hooks]]\nagent = \"testagent\"\nconfig_file = \"{home}/.testagent/settings.json\"\nformat = \"claude-hooks-v1\"",
        );
        assert!(targets_from_documents(&[bad], "testagent", Some(&home)).is_err());

        // Unknown agent → error.
        assert!(targets_from_documents(&docs, "nosuch", Some(&home)).is_err());
    }

    #[test]
    fn builtin_targets_have_events_and_absolute_paths() {
        for agent in ["claude", "codex", "devin"] {
            let targets = builtin_targets(agent, None).unwrap();
            assert_eq!(targets.len(), 1);
            let t = &targets[0];
            assert!(t.config_file.is_absolute(), "{}", t.config_file.display());
            assert!(!t.events.is_empty(), "{agent} declares no events");
            assert_eq!(t.format, "claude-hooks-v1");
        }
    }

    #[test]
    fn install_writes_valid_claude_hooks_v1_shape() {
        let dir = tempfile::tempdir().unwrap();
        let t = target_for(dir.path(), &["PostToolUse"]);
        install_targets(&[t], &InstallOptions::default()).unwrap();
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("settings.json")).unwrap(),
        )
        .unwrap();
        let entry = &doc["hooks"]["PostToolUse"][0];
        assert_eq!(entry["matcher"], json!(""));
        assert_eq!(entry["hooks"][0]["type"], json!("command"));
        assert_eq!(
            entry["hooks"][0]["command"],
            json!("hmcm hook testagent PostToolUse")
        );
    }
}
