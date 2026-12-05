//! Deterministic first-match-wins classifier — spec §7.4 / §23.3 (bead 8wi).
//!
//! Order (first match wins):
//!   1. Floor globs/roots on the CANONICAL path → PROTECTED (globs) /
//!      REPORT_ONLY (user-dir roots — §27.2 comment "REPORT_ONLY floor").
//!   2. `fs_flags` hard vetoes: `SF_DATALESS` → REPORT_ONLY(dataless);
//!      `SF_NOUNLINK|SF_IMMUTABLE|SF_APPEND|UF_IMMUTABLE|UF_APPEND` →
//!      PROTECTED; `SF_FIRMLINK` is NOT a veto — it is resolved by
//!      canonicalization upstream and re-checked on the canonical path.
//!      DESCENDANT RULE (v2.1/v2.2): the result of `audit_tree` downgrades
//!      the WHOLE tree — trees are deleted whole or not at all.
//!   3. Adapter rules (`[[artifact]]`/`[[paths]]` in-memory view of §30):
//!      name + required_markers (sibling / ancestors ≤3 / children) +
//!      platform + class + deterministic flag.
//!   4. Builtin name patterns → category + certainty hint.
//!   5. Agent-harness dirs (`~/.claude`, `~/.codex`, `~/.config/devin`,
//!      `~/.devin`, `~/Library/Application Support/devin`) → protected
//!      subtrees per adapter rules; UNKNOWN elsewhere under the root.
//!   6. Sized inventory: no rule matched but the walker knows the entry's
//!      allocated size → REPORT_ONLY inventory (never SAFE, never mutable);
//!      unsized unmatched entries stay UNKNOWN.
//!   7. Structural signals → confidence inputs for UNCERTAIN ranking ONLY
//!      — never SAFE promotion alone (SI-13).
//!
//! Certainty: Definite = hard structural proof (CACHEDIR.TAG + ≥2 ecosystem
//! markers, DerivedData path, pyvenv.cfg, pnpm store layout — CACHEDIR.TAG
//! ALONE is insufficient per P0.8); Likely = name+location+age;
//! PolicySufficient = deterministic adapter allowlist with markers met;
//! Unclear = rest.
//!
//! v1 SAFE narrowing (locked decision): `target/`/`node_modules`-style
//! delete_tree artifact dirs are NEVER auto-delete eligible in v1 —
//! `suggested_tier()` caps them at UNCERTAIN until the descendant-audit
//! path is battle-tested. v1 auto-delete = OS/tmp dirs + tool-native
//! prune caches (`AdapterAction::ToolPrune`) only.
//!
//! Pure logic only: NO I/O, NO fs, NO wall-clock. The walker supplies
//! canonical paths, sibling/ancestor/child name sets, `FsFlags`, and the
//! `AuditReport` produced by [`audit_tree`]; the exec path supplies the
//! provenance predicate.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use hmcm_core::floor;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::types::{EntryKind, FsFlags, HARD_VETO_FLAGS};
use hmcm_core::verdict::{
    AdapterClass, ArtifactCategory, Certainty, FactorContribution, StructuralSignals, Tier,
};

/// Default descendant-audit budget (spec §23.3 v2.1: trees larger than
/// `descendant_audit_max_entries` without a full audit → UNCERTAIN, never SAFE).
pub const DESCENDANT_AUDIT_MAX_ENTRIES: u64 = 50_000;

/// Cap on recorded misbehaving paths inside an [`AuditReport`] so a hostile
/// or enormous tree cannot blow up memory. The COUNTS stay exact.
pub const AUDIT_PATH_CAP: usize = 32;

// ---------------------------------------------------------------------------
// Adapter in-memory types (consumed view of §30 TOML; loader is bead ro7)
// ---------------------------------------------------------------------------

/// `action` field of §30 — decides the op kind, not the tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdapterAction {
    DeleteTree,
    ToolPrune,
    ReportOnly,
    Preserve,
}

impl AdapterAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdapterAction::DeleteTree => "delete_tree",
            AdapterAction::ToolPrune => "tool_prune",
            AdapterAction::ReportOnly => "report_only",
            AdapterAction::Preserve => "preserve",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "delete_tree" => AdapterAction::DeleteTree,
            "tool_prune" => AdapterAction::ToolPrune,
            "report_only" => AdapterAction::ReportOnly,
            "preserve" => AdapterAction::Preserve,
            _ => return None,
        })
    }
}

/// Adapter-declared certainty hint (`certainty = "definite_if"` in TOML).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum CertaintyHint {
    /// e.g. rust.toml: definite when CACHEDIR.TAG or ≥2 markers —
    /// refined by the classifier's structural-proof rules (P0.8).
    DefiniteIf,
    /// name+location+age is enough for Likely.
    #[default]
    Likely,
    /// deterministic-allowlisted class; structural proof beyond markers
    /// not required → Certainty::PolicySufficient when markers are met.
    PolicySufficient,
}

impl CertaintyHint {
    pub fn parse(s: &str) -> Self {
        match s {
            "definite_if" => CertaintyHint::DefiniteIf,
            "policy_sufficient" => CertaintyHint::PolicySufficient,
            _ => CertaintyHint::Likely,
        }
    }
}

/// One `[[artifact]]` (ecosystem) or `[[paths]]` (agent) rule, already
/// resolved into in-memory form by the adapter loader (bead ro7).
///
/// `name` may be a bare name ("target", "node_modules") or a relative
/// `/`-separated path pattern (".cargo/registry/{cache,src}",
/// ".npm/_cacache"). Components support `{a,b}` alternation and `*`.
/// Matching is a SUFFIX match on the canonical path.
#[derive(Clone, Debug)]
pub struct AdapterRule {
    pub adapter_id: String,
    /// Bare name or relative path pattern matched against the path tail.
    pub name: String,
    /// Optional absolute-path prefixes the candidate must live under
    /// (`under = [...]` in TOML; `{home}` expanded at load time).
    /// Empty = anywhere.
    pub under: Vec<PathBuf>,
    /// e.g. ["macos"]; empty = all platforms.
    pub platforms: Vec<String>,
    pub class: AdapterClass,
    pub deterministic: bool,
    pub action: AdapterAction,
    pub certainty_hint: CertaintyHint,
    /// Sibling/ancestor(≤3)/child marker names. An item may contain `|`
    /// alternation ("package-lock.json|pnpm-lock.yaml|yarn.lock") — each
    /// ITEM is one marker group; a group is satisfied when ANY alternative
    /// is present. `required_markers` counts satisfied GROUPS.
    pub markers: Vec<String>,
    pub required_markers: u32,
    pub min_idle_days: Option<f64>,
    pub active_process_names: Vec<String>,
    /// Free-form category override; defaults to `adapter_id`.
    pub category: Option<String>,
    /// v1 narrowing flag: when true this rule's trees are UNCERTAIN-only in
    /// v1 (delete_tree ecosystem artifact dirs — see module docs).
    pub v1_uncertain_only: bool,
    pub note: Option<String>,
}

impl AdapterRule {
    /// Specificity for most-specific-first ordering: deeper name patterns
    /// and `under` constraints win over bare names.
    fn specificity(&self) -> usize {
        let name_depth = self.name.matches('/').count() + 1;
        let under_depth = self
            .under
            .iter()
            .map(|p| p.components().count())
            .max()
            .unwrap_or(0);
        name_depth * 100 + under_depth * 10 + self.markers.len()
    }
}

/// One `[[paths]]` rule inside an agent adapter — a glob over the canonical
/// path with `{home}` already expanded by the loader, mapping a subtree to
/// an AdapterClass (§26.5).
#[derive(Clone, Debug)]
pub struct AgentPathRule {
    /// Glob pattern, e.g. "/Users/x/.claude/projects/**".
    pub glob: String,
    pub class: AdapterClass,
    pub note: Option<String>,
}

/// An agent-harness adapter (claude/codex/devin): a set of protected root
/// prefixes plus ordered subpath rules. Anything under a root that matches
/// NO rule is UNKNOWN (spec §7.4 step 5: "UNKNOWN elsewhere").
#[derive(Clone, Debug)]
pub struct AgentAdapter {
    pub id: String,
    /// Root prefixes (canonical-absolute, `{home}` expanded). An entry is
    /// "under" the harness when its canonical path equals or descends from
    /// one of these.
    pub roots: Vec<PathBuf>,
    /// Ordered subpath rules — first match wins.
    pub path_rules: Vec<AgentPathRule>,
}

// ---------------------------------------------------------------------------
// Descendant audit (v2.1/v2.2 — REQUIRED pipeline stage for tree deletes)
// ---------------------------------------------------------------------------

/// What the audit decided about one descendant entry's provenance.
/// The walker/exec layer supplies the classifier for this — the audit
/// itself is a pure fold over entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    /// Plausibly produced by the tool itself (file types/sizes/names).
    ToolOutput,
    /// Matches a recognized artifact pattern (nested build dir, etc.).
    RecognizedArtifact,
    /// Anything else — docs, .env, media, user source files.
    Unrecognized,
}

/// One descendant entry as reported by the walker's fd-relative walk.
/// `rel_path` is relative to the audited tree root.
#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub rel_path: PathBuf,
    pub name: OsString,
    pub kind: EntryKind,
    pub fs_flags: FsFlags,
    /// Allocated/logical size used by the provenance predicate.
    pub size_bytes: u64,
}

/// Audit verdict for a whole tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditStatus {
    /// Every entry accounted for; no veto flags; no unrecognized content.
    Clean,
    /// ≥1 descendant carries a HARD_VETO_FLAGS bit → whole tree vetoed.
    VetoFlagInside,
    /// ≥1 descendant is unrecognized user-content → UNCERTAIN/REPORT_ONLY.
    UnrecognizedContent,
    /// Entry count exceeded `max_entries` before the walk finished —
    /// audit incomplete ⇒ UNCERTAIN, never SAFE.
    BudgetExceeded,
    /// Audit was required but never ran.
    NotAttempted,
}

/// Result of [`audit_tree`] — stamped on the resulting op record
/// (traceable after the fact, spec §23.3 v2.2).
#[derive(Clone, Debug)]
pub struct AuditReport {
    pub status: AuditStatus,
    /// Total entries the walk yielded before the fold stopped.
    pub entries_seen: u64,
    /// True when the walk ran to completion within budget.
    pub complete: bool,
    pub max_entries: u64,
    /// Paths carrying veto flags (capped at AUDIT_PATH_CAP).
    pub veto_paths: Vec<PathBuf>,
    /// Paths judged Unrecognized (capped at AUDIT_PATH_CAP).
    pub unrecognized_paths: Vec<PathBuf>,
    /// Veto skip-reasons observed (deduped) for basis/veto propagation.
    pub veto_reasons: Vec<SkipReason>,
}

/// Alias kept for callers that name the type per the bead wording.
pub type AuditOutcome = AuditReport;

impl AuditReport {
    /// Tree is SAFE-gate-clean ONLY when Clean. Everything else caps the
    /// candidate at UNCERTAIN (or lower) — fail closed.
    pub fn is_clean(&self) -> bool {
        self.status == AuditStatus::Clean
    }
    pub fn not_attempted(max_entries: u64) -> Self {
        AuditReport {
            status: AuditStatus::NotAttempted,
            entries_seen: 0,
            complete: false,
            max_entries,
            veto_paths: vec![],
            unrecognized_paths: vec![],
            veto_reasons: vec![],
        }
    }
}

/// REQUIRED pipeline stage for any tree-delete candidate (v2.2 enforcement).
///
/// Consumes the walker's fd-relative enumeration of the tree (the walker
/// owns the I/O; this function is a pure fold) plus a `provenance`
/// predicate supplied by the exec/classifier layer that decides whether an
/// entry looks like tool output, a recognized artifact, or user content.
///
/// Rules (spec §23.3 v2.1):
/// - ANY entry carrying a HARD_VETO_FLAGS bit → `VetoFlagInside`.
/// - ANY entry judged `Provenance::Unrecognized` → `UnrecognizedContent`.
/// - More than `max_entries` entries → `BudgetExceeded` (incomplete ⇒
///   UNCERTAIN, never SAFE). The fold stops consuming after the budget is
///   exceeded — dropping the iterator is the "stop the walk" signal for
///   fd-based walkers.
/// - Otherwise → `Clean`.
pub fn audit_tree<I, F>(entries: I, max_entries: u64, provenance: F) -> AuditReport
where
    I: IntoIterator<Item = AuditEntry>,
    F: Fn(&AuditEntry) -> Provenance,
{
    let mut report = AuditReport {
        status: AuditStatus::Clean,
        entries_seen: 0,
        complete: true,
        max_entries,
        veto_paths: Vec::new(),
        unrecognized_paths: Vec::new(),
        veto_reasons: Vec::new(),
    };
    let mut saw_veto = false;
    let mut saw_unrecognized = false;
    let mut budget_hit = false;

    for entry in entries {
        report.entries_seen += 1;
        if report.entries_seen > max_entries {
            budget_hit = true;
            // Dropping the iterator here is the correct "stop the walk"
            // signal for fd-relative walkers.
            break;
        }
        if entry.fs_flags.intersects(HARD_VETO_FLAGS) {
            saw_veto = true;
            if report.veto_paths.len() < AUDIT_PATH_CAP {
                report.veto_paths.push(entry.rel_path.clone());
            }
            for reason in veto_reasons_for(entry.fs_flags) {
                if !report.veto_reasons.contains(&reason) {
                    report.veto_reasons.push(reason);
                }
            }
            continue; // a vetoed entry is not also "unrecognized content"
        }
        if provenance(&entry) == Provenance::Unrecognized {
            saw_unrecognized = true;
            if report.unrecognized_paths.len() < AUDIT_PATH_CAP {
                report.unrecognized_paths.push(entry.rel_path.clone());
            }
        }
    }

    report.complete = !budget_hit && report.entries_seen <= max_entries;
    report.status = if saw_veto {
        AuditStatus::VetoFlagInside
    } else if saw_unrecognized {
        AuditStatus::UnrecognizedContent
    } else if budget_hit || !report.complete {
        AuditStatus::BudgetExceeded
    } else {
        AuditStatus::Clean
    };
    report
}

/// Map flag bits to the SkipReason vocabulary (§23.5 / skipreason.rs).
fn veto_reasons_for(flags: FsFlags) -> Vec<SkipReason> {
    let mut v = Vec::new();
    if flags.contains(FsFlags::SF_DATALESS) {
        v.push(SkipReason::DatalessFile);
    }
    if flags.intersects(FsFlags::SF_NOUNLINK | FsFlags::SF_IMMUTABLE | FsFlags::UF_IMMUTABLE) {
        v.push(SkipReason::ImmutableFlag);
    }
    if flags.intersects(FsFlags::SF_APPEND | FsFlags::UF_APPEND) {
        v.push(SkipReason::AppendFlag);
    }
    if v.is_empty() {
        v.push(SkipReason::ProtectedClass);
    }
    v
}

// ---------------------------------------------------------------------------
// Classifier input / output
// ---------------------------------------------------------------------------

/// Everything the classifier needs about ONE candidate entry. The walker
/// resolves `canonical` (realpath — resolves symlinks AND firmlinks) and
/// supplies the name-context slices; nothing here touches the fs.
#[derive(Clone, Debug, Default)]
pub struct ClassifyInput {
    /// Display/original path (pre-canonicalization).
    pub path: PathBuf,
    /// Canonical path — floor matching and adapter `under` checks run on
    /// THIS, never on `path` (H2: post-canonicalization).
    pub canonical: PathBuf,
    pub kind: EntryKind,
    pub is_dir: bool,
    pub fs_flags: FsFlags,
    /// derived SF_DATALESS — never open/read such entries.
    pub dataless: bool,
    /// Walker-aggregated allocated bytes (st_blocks-based subtree sum;
    /// 0 = unknown). Drives the step-6 sized-inventory classification.
    pub allocated_bytes: u64,
    /// Names of siblings in the parent directory (for marker checks).
    pub sibling_names: Vec<OsString>,
    /// Names in each ancestor directory, NEAREST FIRST, at most 3 levels
    /// (markers may live in parent ≤3 up per §30).
    pub ancestor_names: Vec<Vec<OsString>>,
    /// Names of direct children of the candidate (dirs only; used for
    /// in-artifact markers like pyvenv.cfg / CACHEDIR.TAG).
    pub child_names: Vec<OsString>,
    /// Structural signals collected by the walker (step 6 inputs).
    pub structural: StructuralSignals,
    /// Descendant-audit result for tree candidates (step 2 descendant rule).
    /// `None` = audit not run.
    pub audit: Option<AuditReport>,
    /// Idle age in days derived from newest_file_mtime vs collected_at.
    /// `None` = unknown/empty tree.
    pub age_days: Option<f64>,
    /// User home (for `{home}` floor roots and agent roots).
    pub home: PathBuf,
    /// e.g. "macos" — matched against rule.platforms.
    pub platform: String,
}

/// Coarse outcome fed into `decide()` (bead: written in parallel — this is
/// the integration point). The classifier NEVER emits a final Tier; it
/// emits an outcome plus a tier CEILING hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassOutcome {
    /// Floor/flag/adapter-protected — decide() maps to Tier::Protected.
    Protected,
    /// Dataless / report_only class / floor user-dir root.
    ReportOnly,
    /// Identified artifact — decide() applies vetoes, coverage, policy,
    /// H1–H12 and the five SAFE gates. `suggested_tier()` is only a ceiling.
    Candidate,
    /// Cannot classify / evidence insufficient — stays in place, reported.
    Unknown,
}

/// Which first-match-wins step produced the classification (audit trail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassifyStep {
    Floor,
    FsFlags,
    Adapter,
    Builtin,
    AgentHarness,
    /// Step 6: unmatched entry with known allocated size → sized inventory.
    Inventory,
    StructuralUnknown,
}

/// The classifier's verdict-shaped output for one candidate.
#[derive(Clone, Debug)]
pub struct Classification {
    pub outcome: ClassOutcome,
    /// Which pipeline step matched.
    pub step: ClassifyStep,
    pub category: ArtifactCategory,
    pub adapter_class: Option<AdapterClass>,
    pub certainty: Certainty,
    /// Deterministic gate inputs (adapter-declared).
    pub deterministic: bool,
    pub action: Option<AdapterAction>,
    /// v1 narrowing: delete_tree ecosystem dirs are UNCERTAIN-only in v1.
    pub v1_uncertain_only: bool,
    /// Tree-delete candidates REQUIRE a Clean AuditReport for SAFE.
    pub tree_audit_required: bool,
    /// Policy/idle hints carried through for decide() (H5, process gates).
    pub min_idle_days: Option<f64>,
    pub active_process_names: Vec<String>,
    /// Justification factors (SI-5 vocabulary reuse).
    pub factors: Vec<FactorContribution>,
    /// Veto reasons the classifier itself can prove (floor/flags/audit).
    pub vetoes: Vec<SkipReason>,
    /// Matched rule identifier for traceability ("adapter:rust/target",
    /// "builtin:node_modules", "agent:claude", "floor", "fs_flags:…").
    pub rule_id: Option<String>,
    /// Descendant-audit outcome folded into this classification.
    pub audit_status: Option<AuditStatus>,
    /// Human-readable basis seed for the Verdict (phrase-gate compatible).
    pub basis: String,
    /// Mirror of `ClassifyInput.allocated_bytes` (walker st_blocks-based
    /// subtree sum). Sized-inventory reports rank consumers by this.
    pub allocated_bytes: u64,
}

impl Classification {
    /// Tier CEILING this classification permits. decide() may only go
    /// DOWN from here (coverage/policy/vetoes can demote, never promote).
    ///
    /// - Protected/ReportOnly/Unknown map 1:1.
    /// - Candidate → Safe ONLY when every classifier-side gate passes:
    ///   deterministic adapter class, tree audit Clean (or not required),
    ///   and not v1-narrowed. Otherwise UNCERTAIN.
    pub fn suggested_tier(&self) -> Tier {
        match self.outcome {
            ClassOutcome::Protected => Tier::Protected,
            ClassOutcome::ReportOnly => Tier::ReportOnly,
            ClassOutcome::Unknown => Tier::Unknown,
            ClassOutcome::Candidate => {
                let audit_ok =
                    !self.tree_audit_required || self.audit_status == Some(AuditStatus::Clean);
                if self.deterministic && audit_ok && !self.v1_uncertain_only {
                    Tier::Safe
                } else {
                    Tier::Uncertain
                }
            }
        }
    }

    /// True when this candidate is a tree-delete subject — the descendant
    /// audit is a REQUIRED pipeline stage (v2.2), result stamped on op.
    pub fn requires_descendant_audit(&self) -> bool {
        self.tree_audit_required
    }
}

// ---------------------------------------------------------------------------
// The classifier
// ---------------------------------------------------------------------------

pub struct Classifier {
    /// Ecosystem + agent `[[artifact]]`/`[[paths]]` rules. Order is
    /// normalized most-specific-first at construction; ties keep input
    /// order (stable).
    pub adapters: Vec<AdapterRule>,
    /// Agent-harness adapters (claude/codex/devin) with protected roots.
    pub agents: Vec<AgentAdapter>,
    /// Descendant-audit budget (default [`DESCENDANT_AUDIT_MAX_ENTRIES`]).
    pub audit_max_entries: u64,
}

impl Default for Classifier {
    fn default() -> Self {
        Classifier {
            adapters: vec![],
            agents: vec![],
            audit_max_entries: DESCENDANT_AUDIT_MAX_ENTRIES,
        }
    }
}

impl Classifier {
    pub fn new(adapters: Vec<AdapterRule>, agents: Vec<AgentAdapter>) -> Self {
        let mut adapters = adapters;
        // most-specific-first, stable for equal specificity
        adapters.sort_by_key(|r| std::cmp::Reverse(r.specificity()));
        Classifier {
            adapters,
            agents,
            audit_max_entries: DESCENDANT_AUDIT_MAX_ENTRIES,
        }
    }

    /// First-match-wins classification (§7.4 / §23.3).
    pub fn classify(&self, input: &ClassifyInput) -> Classification {
        let canon = &input.canonical;

        // -- 1. FLOOR on canonical path ------------------------------------
        // floor_glob_match → PROTECTED. floor_root_match covers the
        // REPORT_ONLY user-dir floor (~/Documents, ~/Desktop, … §27.2).
        if floor::floor_glob_match(canon) {
            return self.finish(
                input,
                ClassOutcome::Protected,
                ClassifyStep::Floor,
                ArtifactCategory::new("protected.floor"),
                None,
                Certainty::Definite,
                false,
                vec![SkipReason::FloorMatch],
                "floor glob match on canonical path",
                Some("floor".to_string()),
            );
        }
        if floor::floor_root_match(canon, &input.home) {
            return self.finish(
                input,
                ClassOutcome::ReportOnly,
                ClassifyStep::Floor,
                ArtifactCategory::new("protected.floor_root"),
                None,
                Certainty::Definite,
                false,
                vec![SkipReason::FloorMatch],
                "floor-protected user directory root (report-only floor)",
                Some("floor_root".to_string()),
            );
        }

        // -- 2. fs_flags hard vetoes ----------------------------------------
        let flags = input.fs_flags;
        if flags.contains(FsFlags::SF_DATALESS) || input.dataless {
            return self.finish(
                input,
                ClassOutcome::ReportOnly,
                ClassifyStep::FsFlags,
                ArtifactCategory::new("fs.dataless"),
                None,
                Certainty::Definite,
                false,
                vec![SkipReason::DatalessFile],
                "SF_DATALESS: deleting frees ~0 and reading materializes",
                Some("fs_flags:dataless".to_string()),
            );
        }
        let mut veto_flags = flags & HARD_VETO_FLAGS;
        veto_flags.remove(FsFlags::SF_DATALESS); // already handled above
        if !veto_flags.is_empty() {
            let reason = if veto_flags.intersects(FsFlags::SF_APPEND | FsFlags::UF_APPEND) {
                SkipReason::AppendFlag
            } else {
                // SF_NOUNLINK | SF_IMMUTABLE | UF_IMMUTABLE
                SkipReason::ImmutableFlag
            };
            return self.finish(
                input,
                ClassOutcome::Protected,
                ClassifyStep::FsFlags,
                ArtifactCategory::new("fs.protected_flags"),
                None,
                Certainty::Definite,
                false,
                vec![reason],
                &format!("hard veto fs_flags {veto_flags:?}"),
                Some(format!("fs_flags:{reason:?}")),
            );
        }
        // SF_FIRMLINK is NOT a veto: canonicalization already resolved the
        // alias; we re-check the canonical path (which is what `canon` is).
        // Record it as a factor for auditability.
        let mut pre_factors = Vec::new();
        if flags.contains(FsFlags::SF_FIRMLINK) {
            pre_factors.push(FactorContribution {
                name: "firmlink".into(),
                weight: 0.0,
                note: "SF_FIRMLINK resolved via canonicalization; re-checked on canonical path"
                    .into(),
            });
        }

        // -- 3. ADAPTER RULES (most-specific first) -------------------------
        for rule in &self.adapters {
            if let Some(m) = self.match_adapter_rule(rule, input) {
                // clone: pre_factors is also used by later steps on paths
                // where no adapter matches.
                return self.classify_by_rule(input, rule, &m, pre_factors.clone());
            }
        }

        // -- 4. BUILTIN NAME PATTERNS ---------------------------------------
        if let Some(hit) = builtin_match(input) {
            return self.classify_builtin(input, &hit, pre_factors);
        }

        // -- 5. AGENT-HARNESS DIRS -------------------------------------------
        if let Some(c) = self.classify_agent(input, pre_factors.clone()) {
            return c;
        }

        // -- 6. SIZED INVENTORY ----------------------------------------------
        // No adapter/builtin/agent rule matched. A nonzero walker-aggregated
        // allocated size means this entry was walked under a scan root, so it
        // becomes sized REPORT_ONLY inventory — never SAFE, never mutable.
        // Floor/flag vetoes above already ran and still win.
        if input.allocated_bytes > 0 {
            let mut factors = pre_factors;
            factors.push(FactorContribution {
                name: "sized_inventory".into(),
                weight: 0.0,
                note: format!(
                    "unmatched under scan root; allocated_bytes={} feeds REPORT_ONLY inventory",
                    input.allocated_bytes
                ),
            });
            return self.finish_with_factors(
                input,
                ClassOutcome::ReportOnly,
                ClassifyStep::Inventory,
                ArtifactCategory::new("inventory.unclassified"),
                Some(AdapterClass::ReportOnly),
                Certainty::Unclear,
                false,
                vec![],
                "no adapter/builtin/agent rule matched; sized REPORT_ONLY inventory under scan root",
                Some("inventory:unclassified".to_string()),
                factors,
            );
        }

        // -- 7. STRUCTURAL SIGNALS → confidence inputs only ------------------
        // Never promotes to SAFE alone (SI-13). Unmatched unsized → UNKNOWN.
        let mut factors = pre_factors;
        factors.push(FactorContribution {
            name: "structural_signals".into(),
            weight: 0.0,
            note: format!(
                "unmatched entry; structural={:?} feeds UNCERTAIN ranking only",
                input.structural
            ),
        });
        self.finish_with_factors(
            input,
            ClassOutcome::Unknown,
            ClassifyStep::StructuralUnknown,
            ArtifactCategory::new("unknown"),
            None,
            Certainty::Unclear,
            false,
            vec![],
            "no floor/flag/adapter/builtin/agent rule matched",
            None,
            factors,
        )
    }

    // ---- internals -------------------------------------------------------

    fn match_adapter_rule(
        &self,
        rule: &AdapterRule,
        input: &ClassifyInput,
    ) -> Option<AdapterMatch> {
        // platform gate
        if !rule.platforms.is_empty() && !rule.platforms.iter().any(|p| p == &input.platform) {
            return None;
        }
        // name match: suffix match on canonical path components
        if !path_pattern_matches(&rule.name, &input.canonical) {
            return None;
        }
        // `under` constraint
        if !rule.under.is_empty() {
            let under_ok = rule.under.iter().any(|u| {
                let u = expand_under(u, &input.home);
                input.canonical == u || input.canonical.starts_with(&u)
            });
            if !under_ok {
                return None;
            }
        }
        // markers: sibling ∪ ancestors(≤3) ∪ children
        let marker_names: Vec<String> = collect_marker_names(input);
        let mut satisfied = 0u32;
        for group in &rule.markers {
            if marker_group_hit(group, &marker_names) {
                satisfied += 1;
            }
        }
        if satisfied < rule.required_markers {
            return None;
        }
        Some(AdapterMatch {
            markers_satisfied: satisfied,
            markers_required: rule.required_markers,
        })
    }

    fn classify_by_rule(
        &self,
        input: &ClassifyInput,
        rule: &AdapterRule,
        m: &AdapterMatch,
        mut factors: Vec<FactorContribution>,
    ) -> Classification {
        factors.push(FactorContribution {
            name: "adapter_rule".into(),
            weight: 1.0,
            note: format!(
                "{} name={} class={} markers {}/{}",
                rule.adapter_id,
                rule.name,
                rule.class.as_str(),
                m.markers_satisfied,
                m.markers_required
            ),
        });
        if let Some(d) = rule.min_idle_days {
            factors.push(FactorContribution {
                name: "min_idle_days".into(),
                weight: 0.0,
                note: format!("rule requires {d} idle days; observed {:?}", input.age_days),
            });
        }

        let category = ArtifactCategory::new(
            rule.category
                .clone()
                .unwrap_or_else(|| rule.adapter_id.clone()),
        );
        let certainty = self.certainty_for_rule(input, rule, m);
        let deterministic = rule.deterministic;
        let tree_audit_required = rule.action == AdapterAction::DeleteTree;
        let v1_uncertain_only = rule.v1_uncertain_only;

        let (outcome, vetoes, basis) = match rule.class {
            AdapterClass::Protected | AdapterClass::UserData => (
                ClassOutcome::Protected,
                vec![SkipReason::ProtectedClass],
                format!(
                    "adapter {} declares class={}",
                    rule.adapter_id,
                    rule.class.as_str()
                ),
            ),
            AdapterClass::ReportOnly | AdapterClass::PolicyScoped => (
                ClassOutcome::ReportOnly,
                vec![],
                format!(
                    "adapter {} declares class={} action={}",
                    rule.adapter_id,
                    rule.class.as_str(),
                    rule.action.as_str()
                ),
            ),
            AdapterClass::Regenerable => {
                // action=report_only caps the outcome regardless of class —
                // the action field must be meaningful, not decorative.
                if rule.action == AdapterAction::ReportOnly {
                    (
                        ClassOutcome::ReportOnly,
                        vec![],
                        format!(
                            "adapter {} regenerable but action=report_only caps outcome",
                            rule.adapter_id
                        ),
                    )
                } else {
                    // v1 narrowing: delete_tree artifact dirs are UNCERTAIN-only
                    // in v1 regardless of classifier confidence (locked decision).
                    let basis = if v1_uncertain_only {
                        format!(
                            "adapter {} regenerable+deterministic={} but v1-narrowed to UNCERTAIN",
                            rule.adapter_id, rule.deterministic
                        )
                    } else {
                        format!(
                            "adapter {} regenerable deterministic={} action={}",
                            rule.adapter_id,
                            rule.deterministic,
                            rule.action.as_str()
                        )
                    };
                    (ClassOutcome::Candidate, vec![], basis)
                }
            }
            // Mixed/Model/Download: identified but not auto-manageable.
            other => (
                ClassOutcome::ReportOnly,
                vec![],
                format!(
                    "adapter {} class={} → report-only (not auto-managed)",
                    rule.adapter_id,
                    other.as_str()
                ),
            ),
        };

        let mut c = self.finish_with_factors(
            input,
            outcome,
            ClassifyStep::Adapter,
            category,
            Some(rule.class),
            certainty,
            deterministic,
            vetoes,
            &basis,
            Some(format!("adapter:{}/{}", rule.adapter_id, rule.name)),
            factors,
        );
        c.action = Some(rule.action);
        c.v1_uncertain_only = v1_uncertain_only;
        // use the POST-audit outcome — a vetoed/unrecognized tree is no
        // longer a tree-delete candidate.
        c.tree_audit_required = tree_audit_required && c.outcome == ClassOutcome::Candidate;
        c.min_idle_days = rule.min_idle_days;
        c.active_process_names = rule.active_process_names.clone();
        c
    }

    fn certainty_for_rule(
        &self,
        input: &ClassifyInput,
        rule: &AdapterRule,
        m: &AdapterMatch,
    ) -> Certainty {
        if definite_proof(input) {
            return Certainty::Definite;
        }
        // markers_met requires the rule to actually demand markers —
        // required_markers == 0 means "no marker proof", not "vacuously met".
        let markers_met = m.markers_required > 0 && m.markers_satisfied >= m.markers_required;
        match rule.certainty_hint {
            CertaintyHint::PolicySufficient => {
                if rule.deterministic && markers_met {
                    Certainty::PolicySufficient
                } else {
                    Certainty::Likely
                }
            }
            CertaintyHint::DefiniteIf => {
                // "definite when CACHEDIR.TAG or >=2 markers" per rust.toml —
                // BUT P0.8: CACHEDIR.TAG alone is never sufficient.
                let eco = ecosystem_marker_count(&input.structural);
                if input.structural.has_cachedir_tag && eco >= 2 {
                    Certainty::Definite
                } else if markers_met {
                    Certainty::Likely
                } else {
                    Certainty::Unclear
                }
            }
            CertaintyHint::Likely => {
                if markers_met || input.age_days.is_some() {
                    Certainty::Likely
                } else {
                    Certainty::Unclear
                }
            }
        }
    }

    fn classify_builtin(
        &self,
        input: &ClassifyInput,
        hit: &BuiltinHit,
        mut factors: Vec<FactorContribution>,
    ) -> Classification {
        factors.push(FactorContribution {
            name: "builtin_rule".into(),
            weight: 0.6,
            note: format!("builtin pattern {} → {}", hit.name, hit.category),
        });
        let certainty = if definite_proof(input) {
            Certainty::Definite
        } else if hit.location_ok(input) && input.age_days.is_some() {
            // Likely = name + location + age (all three observed)
            Certainty::Likely
        } else {
            Certainty::Unclear
        };
        let tree_audit_required = hit.action == AdapterAction::DeleteTree;
        let mut c = self.finish_with_factors(
            input,
            hit.outcome,
            ClassifyStep::Builtin,
            ArtifactCategory::new(hit.category),
            Some(hit.class),
            certainty,
            false, // builtin rules are never adapter-declared deterministic
            vec![],
            &format!("builtin pattern {}", hit.name),
            Some(format!("builtin:{}", hit.name)),
            factors,
        );
        c.action = Some(hit.action);
        c.tree_audit_required = tree_audit_required && c.outcome == ClassOutcome::Candidate;
        c
    }

    fn classify_agent(
        &self,
        input: &ClassifyInput,
        mut factors: Vec<FactorContribution>,
    ) -> Option<Classification> {
        let canon = &input.canonical;
        for agent in &self.agents {
            // under harness root?
            let under_root = agent
                .roots
                .iter()
                .any(|r| canon == r || canon.starts_with(r));
            if !under_root {
                continue;
            }
            // exact root → protected (harness config lives here)
            let is_root = agent.roots.iter().any(|r| canon == r);
            if is_root {
                factors.push(FactorContribution {
                    name: "agent_root".into(),
                    weight: 1.0,
                    note: format!("agent harness root {}", agent.id),
                });
                return Some(self.finish_with_factors(
                    input,
                    ClassOutcome::Protected,
                    ClassifyStep::AgentHarness,
                    ArtifactCategory::new(format!("agent.{}", agent.id)),
                    Some(AdapterClass::Protected),
                    Certainty::Definite,
                    false,
                    vec![SkipReason::ProtectedClass],
                    &format!("agent harness root ({})", agent.id),
                    Some(format!("agent:{}:root", agent.id)),
                    factors,
                ));
            }
            // first matching path rule wins
            for rule in &agent.path_rules {
                if glob_match(&rule.glob, canon) {
                    factors.push(FactorContribution {
                        name: "agent_rule".into(),
                        weight: 1.0,
                        note: format!(
                            "agent {} rule {} class={}",
                            agent.id,
                            rule.glob,
                            rule.class.as_str()
                        ),
                    });
                    let (outcome, vetoes) = match rule.class {
                        AdapterClass::Protected | AdapterClass::UserData => {
                            (ClassOutcome::Protected, vec![SkipReason::ProtectedClass])
                        }
                        AdapterClass::ReportOnly
                        | AdapterClass::PolicyScoped
                        | AdapterClass::Model
                        | AdapterClass::Download
                        | AdapterClass::Mixed => (ClassOutcome::ReportOnly, vec![]),
                        AdapterClass::Regenerable => (ClassOutcome::Candidate, vec![]),
                    };
                    let mut c = self.finish_with_factors(
                        input,
                        outcome,
                        ClassifyStep::AgentHarness,
                        ArtifactCategory::new(format!("agent.{}", agent.id)),
                        Some(rule.class),
                        Certainty::Definite,
                        false,
                        vetoes,
                        &format!("agent {} subpath rule", agent.id),
                        Some(format!("agent:{}:{}", agent.id, rule.glob)),
                        factors,
                    );
                    // regenerable subpaths under agents still need audit if dirs
                    c.tree_audit_required = outcome == ClassOutcome::Candidate && input.is_dir;
                    return Some(c);
                }
            }
            // under root but no rule matched → UNKNOWN elsewhere (§7.4.5)
            factors.push(FactorContribution {
                name: "agent_unclassified".into(),
                weight: 0.0,
                note: format!(
                    "under agent {} root but no adapter path rule matched",
                    agent.id
                ),
            });
            return Some(self.finish_with_factors(
                input,
                ClassOutcome::Unknown,
                ClassifyStep::AgentHarness,
                ArtifactCategory::new(format!("agent.{}", agent.id)),
                None,
                Certainty::Unclear,
                false,
                vec![],
                &format!("unclassified subtree under agent {} root", agent.id),
                Some(format!("agent:{}:unclassified", agent.id)),
                factors,
            ));
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        input: &ClassifyInput,
        outcome: ClassOutcome,
        step: ClassifyStep,
        category: ArtifactCategory,
        adapter_class: Option<AdapterClass>,
        certainty: Certainty,
        deterministic: bool,
        vetoes: Vec<SkipReason>,
        basis: &str,
        rule_id: Option<String>,
    ) -> Classification {
        self.finish_with_factors(
            input,
            outcome,
            step,
            category,
            adapter_class,
            certainty,
            deterministic,
            vetoes,
            basis,
            rule_id,
            Vec::new(),
        )
    }

    /// Shared tail: folds the descendant-audit outcome into the
    /// classification (v2.1 descendant rule — ANY veto flag or
    /// unrecognized content inside a tree downgrades the WHOLE tree).
    #[allow(clippy::too_many_arguments)]
    fn finish_with_factors(
        &self,
        input: &ClassifyInput,
        mut outcome: ClassOutcome,
        step: ClassifyStep,
        category: ArtifactCategory,
        adapter_class: Option<AdapterClass>,
        certainty: Certainty,
        deterministic: bool,
        mut vetoes: Vec<SkipReason>,
        basis: &str,
        rule_id: Option<String>,
        mut factors: Vec<FactorContribution>,
    ) -> Classification {
        let mut audit_status = None;
        // Descendant rule applies to DIRECTORY candidates. Protected/
        // ReportOnly/Unknown outcomes are already at/below the downgrade
        // target, but the audit status is still recorded for the ledger.
        if input.is_dir {
            if let Some(audit) = &input.audit {
                audit_status = Some(audit.status);
                match audit.status {
                    AuditStatus::Clean => {
                        factors.push(FactorContribution {
                            name: "descendant_audit".into(),
                            weight: 1.0,
                            note: format!(
                                "clean: {} entries, provenance verified",
                                audit.entries_seen
                            ),
                        });
                    }
                    AuditStatus::VetoFlagInside => {
                        // whole tree carries veto-flagged descendants → the
                        // tree cannot be deleted whole → downgrade
                        for r in &audit.veto_reasons {
                            if !vetoes.contains(r) {
                                vetoes.push(*r);
                            }
                        }
                        factors.push(FactorContribution {
                            name: "descendant_audit".into(),
                            weight: -1.0,
                            note: format!(
                                "VETO inside tree: {} flagged descendant(s); whole tree downgraded",
                                audit.veto_paths.len()
                            ),
                        });
                        if outcome == ClassOutcome::Candidate {
                            outcome = ClassOutcome::ReportOnly;
                        }
                    }
                    AuditStatus::UnrecognizedContent => {
                        factors.push(FactorContribution {
                            name: "descendant_audit".into(),
                            weight: -1.0,
                            note: format!(
                                "unrecognized user content inside tree: {} path(s); whole tree → UNCERTAIN/REPORT_ONLY",
                                audit.unrecognized_paths.len()
                            ),
                        });
                        // Uncertain-or-preserve: outcome stays Candidate but
                        // suggested_tier() caps at UNCERTAIN because
                        // audit_status != Clean; record a veto marker so
                        // decide() sees it in vetoes too.
                        if !vetoes.contains(&SkipReason::SacredStowaway) {
                            vetoes.push(SkipReason::SacredStowaway);
                        }
                    }
                    AuditStatus::BudgetExceeded | AuditStatus::NotAttempted => {
                        factors.push(FactorContribution {
                            name: "descendant_audit".into(),
                            weight: -0.5,
                            note: format!(
                                "audit {:?}: {} entries seen (max {}); tree → UNCERTAIN",
                                audit.status, audit.entries_seen, audit.max_entries
                            ),
                        });
                        // stays Candidate; suggested_tier() caps at UNCERTAIN
                        // because audit_status != Clean.
                    }
                }
            }
        }
        Classification {
            outcome,
            step,
            category,
            adapter_class,
            certainty,
            deterministic,
            action: None,
            v1_uncertain_only: false,
            tree_audit_required: false,
            min_idle_days: None,
            active_process_names: vec![],
            factors,
            vetoes,
            rule_id,
            audit_status,
            basis: basis.to_string(),
            allocated_bytes: input.allocated_bytes,
        }
    }
}

struct AdapterMatch {
    markers_satisfied: u32,
    markers_required: u32,
}

// ---------------------------------------------------------------------------
// Path-pattern matching (suffix match; `{a,b}` alternation; `*` wildcard)
// ---------------------------------------------------------------------------

/// Match `pattern` (".cargo/registry/{cache,src}", "target", "*.json")
/// against the TAIL of `path`. Pattern is `/`-separated; each component
/// may be `{a,b}` alternation, contain `*`/`?` wildcards, or be literal.
/// `**` matches any number of trailing components.
pub fn path_pattern_matches(pattern: &str, path: &Path) -> bool {
    let pat_comps: Vec<String> = pattern
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let path_comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    match_suffix(&pat_comps, &path_comps)
}

fn match_suffix(pat: &[String], path: &[String]) -> bool {
    if pat.is_empty() {
        return true;
    }
    if pat[0] == "**" {
        // ** consumes zero or more path components
        for skip in 0..=path.len() {
            if match_suffix(&pat[1..], &path[skip..]) {
                return true;
            }
        }
        return false;
    }
    if path.len() < pat.len() {
        return false;
    }
    let start = path.len() - pat.len();
    for (i, p) in pat.iter().enumerate() {
        if !component_match(p, &path[start + i]) {
            return false;
        }
    }
    true
}

/// Match one pattern component against one path component.
/// Supports `{a,b}` alternation and `*`/`?` wildcards.
fn component_match(pat: &str, name: &str) -> bool {
    if let Some(start) = pat.find('{') {
        if let Some(end_rel) = pat[start..].find('}') {
            let end = start + end_rel;
            let inner = &pat[start + 1..end];
            for alt in inner.split(',') {
                let candidate = format!("{}{}{}", &pat[..start], alt.trim(), &pat[end + 1..]);
                if component_match(&candidate, name) {
                    return true;
                }
            }
            return false;
        }
    }
    wildcard_match(pat, name)
}

/// `*` (any seq) and `?` (single char) wildcard match, case-insensitive
/// (APFS default is case-insensitive-preserving; floor does the same).
fn wildcard_match(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().flat_map(|c| c.to_lowercase()).collect();
    let n: Vec<char> = name.chars().flat_map(|c| c.to_lowercase()).collect();
    wildcard_rec(&p, &n)
}

fn wildcard_rec(p: &[char], n: &[char]) -> bool {
    if p.is_empty() {
        return n.is_empty();
    }
    match p[0] {
        '*' => {
            let mut i = 0;
            while i < p.len() && p[i] == '*' {
                i += 1;
            }
            for skip in 0..=n.len() {
                if wildcard_rec(&p[i..], &n[skip..]) {
                    return true;
                }
            }
            false
        }
        '?' => !n.is_empty() && wildcard_rec(&p[1..], &n[1..]),
        c => !n.is_empty() && n[0] == c && wildcard_rec(&p[1..], &n[1..]),
    }
}

/// Glob match for agent path rules: `*`/`?` within a component, `**` across
/// components, `{a,b}` alternation. Pattern must match the WHOLE path
/// (agent rules are absolute globs, not suffixes).
pub fn glob_match(pattern: &str, path: &Path) -> bool {
    let pat_comps: Vec<String> = pattern
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let path_comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    glob_rec(&pat_comps, &path_comps)
}

fn glob_rec(pat: &[String], path: &[String]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        for skip in 0..=path.len() {
            if glob_rec(&pat[1..], &path[skip..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    component_match(&pat[0], &path[0]) && glob_rec(&pat[1..], &path[1..])
}

// ---------------------------------------------------------------------------
// Marker / name helpers
// ---------------------------------------------------------------------------

fn collect_marker_names(input: &ClassifyInput) -> Vec<String> {
    let mut names = Vec::new();
    names.extend(input.sibling_names.iter().map(os_to_lower));
    for level in input.ancestor_names.iter().take(3) {
        names.extend(level.iter().map(os_to_lower));
    }
    names.extend(input.child_names.iter().map(os_to_lower));
    names
}

fn os_to_lower(s: &OsString) -> String {
    s.to_string_lossy().to_lowercase()
}

/// A marker group like "package-lock.json|pnpm-lock.yaml|yarn.lock" is hit
/// when ANY alternative appears among the collected names.
fn marker_group_hit(group: &str, names: &[String]) -> bool {
    group
        .split('|')
        .any(|alt| names.iter().any(|n| n == &alt.trim().to_lowercase()))
}

fn expand_under(u: &Path, home: &Path) -> PathBuf {
    // `under` entries may still carry "{home}" if the loader didn't expand.
    let s = u.to_string_lossy();
    if s.contains("{home}") {
        PathBuf::from(s.replace("{home}", &home.to_string_lossy()))
    } else {
        u.to_path_buf()
    }
}

// ---------------------------------------------------------------------------
// Certainty: structural proof (P0.8 — CACHEDIR.TAG alone NEVER sufficient)
// ---------------------------------------------------------------------------

/// Count of distinct ecosystem marker families present.
fn ecosystem_marker_count(s: &StructuralSignals) -> u32 {
    [
        s.has_cargo_toml,
        s.has_package_json,
        s.has_pyvenv_cfg,
        s.has_lockfile,
    ]
    .iter()
    .filter(|b| **b)
    .count() as u32
}

fn path_contains_seq(path: &Path, seq: &[&str]) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    if seq.len() > comps.len() {
        return false;
    }
    comps
        .windows(seq.len())
        .any(|w| w.iter().zip(seq.iter()).all(|(a, b)| a == b))
}

/// Hard structural proof of regenerability (spec §7.4 Certainty::Definite).
/// CACHEDIR.TAG ALONE is insufficient (P0.8) — it needs ≥2 ecosystem markers.
pub fn definite_proof(input: &ClassifyInput) -> bool {
    let s = &input.structural;
    let canon = &input.canonical;
    // pyvenv.cfg inside a venv → Definite
    if s.has_pyvenv_cfg {
        return true;
    }
    // CACHEDIR.TAG + ≥2 ecosystem markers
    if s.has_cachedir_tag && ecosystem_marker_count(s) >= 2 {
        return true;
    }
    // Xcode DerivedData path
    if path_contains_seq(canon, &["library", "developer", "xcode", "deriveddata"]) {
        return true;
    }
    // pnpm store layout: .pnpm-store dir, or a "store"/".pnpm" dir with a
    // pnpm-lock.yaml marker in scope.
    let name = canon
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if name == ".pnpm-store" || name == ".pnpm" {
        return true;
    }
    let marker_names = collect_marker_names(input);
    let has_pnpm_lock = marker_names.iter().any(|n| n == "pnpm-lock.yaml");
    if has_pnpm_lock && (name == "store" || path_contains_seq(canon, &[".pnpm"])) {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Builtin name patterns (step 4)
// ---------------------------------------------------------------------------

struct BuiltinHit {
    name: &'static str,
    /// path components that must appear (location requirement); empty = anywhere
    location: &'static [&'static str],
    category: &'static str,
    class: AdapterClass,
    action: AdapterAction,
    outcome: ClassOutcome,
}

impl BuiltinHit {
    fn location_ok(&self, input: &ClassifyInput) -> bool {
        self.location.is_empty() || path_contains_seq(&input.canonical, self.location)
    }
}

/// Conservative builtin table. Generic names like "build"/"dist" are
/// deliberately ABSENT — too ambiguous to classify without adapter markers
/// (they fall through to UNKNOWN, the safe default).
fn builtin_match(input: &ClassifyInput) -> Option<BuiltinHit> {
    if !input.is_dir {
        // builtin artifact patterns are directories; files handled by floor/flags
        return None;
    }
    let name = input
        .canonical
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    // Xcode DerivedData: ANY dir inside the DerivedData root is a build
    // product (per-app/hash subdirs), not just the root itself.
    if path_contains_seq(
        &input.canonical,
        &["library", "developer", "xcode", "deriveddata"],
    ) {
        return Some(BuiltinHit {
            name: "DerivedData/**",
            location: &[],
            category: "xcode.derived_data",
            class: AdapterClass::Regenerable,
            action: AdapterAction::DeleteTree,
            outcome: ClassOutcome::Candidate,
        });
    }

    // (name, location seq, category, class, action, outcome)
    const BUILTINS: &[(
        &str,
        &[&str],
        &str,
        AdapterClass,
        AdapterAction,
        ClassOutcome,
    )] = &[
        // node ecosystem fallbacks (adapters are authoritative when loaded)
        (
            "node_modules",
            &[],
            "node.node_modules",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".next",
            &[],
            "node.next_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".nuxt",
            &[],
            "node.nuxt_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".turbo",
            &[],
            "node.turbo_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".parcel-cache",
            &[],
            "node.parcel_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".vite",
            &[],
            "node.vite_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // rust
        (
            "target",
            &[],
            "rust.target",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // python
        (
            ".venv",
            &[],
            "python.venv",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            "venv",
            &[],
            "python.venv",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            "__pycache__",
            &[],
            "python.pycache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".pytest_cache",
            &[],
            "python.pytest_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".mypy_cache",
            &[],
            "python.mypy_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".ruff_cache",
            &[],
            "python.ruff_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        (
            ".tox",
            &[],
            "python.tox",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // xcode — location-restricted
        (
            "deriveddata",
            &["library", "developer", "xcode", "deriveddata"],
            "xcode.derived_data",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // swiftpm
        (
            ".build",
            &[],
            "swift.build",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // go fallback — only under a go/pkg path
        (
            "pkg",
            &["go", "pkg"],
            "go.pkg_cache",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // pnpm store — tool-prune preferred (adapter node.toml); builtin
        // fallback keeps it a Candidate for UNCERTAIN review.
        (
            ".pnpm-store",
            &[],
            "pnpm.store",
            AdapterClass::Regenerable,
            AdapterAction::DeleteTree,
            ClassOutcome::Candidate,
        ),
        // generic caches under ~/Library/Caches → report-only (app-managed)
        (
            "caches",
            &["library", "caches"],
            "system.library_caches",
            AdapterClass::ReportOnly,
            AdapterAction::ReportOnly,
            ClassOutcome::ReportOnly,
        ),
    ];

    for (pat, loc, cat, class, action, outcome) in BUILTINS {
        if wildcard_match(pat, &name) {
            let hit = BuiltinHit {
                name: pat,
                location: loc,
                category: cat,
                class: *class,
                action: *action,
                outcome: *outcome,
            };
            if hit.location_ok(input) {
                return Some(hit);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::verdict::Tier;
    use std::ffi::OsStr;

    fn home() -> PathBuf {
        PathBuf::from("/Users/test")
    }

    fn names(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn input_at(canon: &str) -> ClassifyInput {
        ClassifyInput {
            path: PathBuf::from(canon),
            canonical: PathBuf::from(canon),
            kind: EntryKind::Dir,
            is_dir: true,
            fs_flags: FsFlags::empty(),
            dataless: false,
            allocated_bytes: 0,
            sibling_names: vec![],
            ancestor_names: vec![],
            child_names: vec![],
            structural: StructuralSignals::default(),
            audit: None,
            age_days: Some(30.0),
            home: home(),
            platform: "macos".into(),
        }
    }

    fn classifier() -> Classifier {
        Classifier::default()
    }

    // -- step 1: floor -----------------------------------------------------

    #[test]
    fn floor_glob_protects_git_and_env() {
        let c = classifier();
        for p in [
            "/repo/proj/.git",
            "/repo/proj/.git/objects",
            "/repo/proj/.env",
            "/repo/proj/.env.local",
            "/repo/proj/id_rsa_backup",
            "/repo/proj/data.sqlite",
            "/repo/proj/x/transcripts/y",
        ] {
            let i = input_at(p);
            let r = c.classify(&i);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{p}");
            assert_eq!(r.step, ClassifyStep::Floor, "{p}");
            assert!(r.vetoes.contains(&SkipReason::FloorMatch), "{p}");
            assert_eq!(r.suggested_tier(), Tier::Protected, "{p}");
        }
    }

    #[test]
    fn floor_root_is_report_only() {
        let c = classifier();
        let i = input_at("/Users/test/Documents");
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
        assert_eq!(r.step, ClassifyStep::Floor);
        assert_eq!(r.suggested_tier(), Tier::ReportOnly);
    }

    #[test]
    fn sized_unmatched_entry_is_report_only_inventory() {
        let c = classifier();
        let mut i = input_at("/Users/test/Library/Application Support/some-consumer");
        i.allocated_bytes = 1_234_567;
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
        assert_eq!(r.step, ClassifyStep::Inventory);
        assert_eq!(r.suggested_tier(), Tier::ReportOnly);
        assert_eq!(r.allocated_bytes, 1_234_567);
        assert_eq!(r.action, None);
    }

    #[test]
    fn floor_matches_post_canonicalization() {
        // display path innocuous, canonical path hits floor → still PROTECTED
        let c = classifier();
        let mut i = input_at("/tmp/linkdir");
        i.canonical = PathBuf::from("/repo/proj/.ssh/config");
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        assert_eq!(r.step, ClassifyStep::Floor);
    }

    // -- step 2: fs_flags ---------------------------------------------------

    #[test]
    fn dataless_is_report_only() {
        let c = classifier();
        let mut i = input_at("/tmp/bigfile.raw");
        i.is_dir = false;
        i.kind = EntryKind::File;
        i.fs_flags = FsFlags::SF_DATALESS;
        i.dataless = true;
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
        assert_eq!(r.step, ClassifyStep::FsFlags);
        assert!(r.vetoes.contains(&SkipReason::DatalessFile));
    }

    #[test]
    fn immutable_and_append_flags_protect() {
        let c = classifier();
        for (flags, reason) in [
            (FsFlags::SF_NOUNLINK, SkipReason::ImmutableFlag),
            (FsFlags::SF_IMMUTABLE, SkipReason::ImmutableFlag),
            (FsFlags::UF_IMMUTABLE, SkipReason::ImmutableFlag),
            (FsFlags::SF_APPEND, SkipReason::AppendFlag),
            (FsFlags::UF_APPEND, SkipReason::AppendFlag),
        ] {
            let mut i = input_at("/tmp/thing");
            i.is_dir = false;
            i.kind = EntryKind::File;
            i.fs_flags = flags;
            let r = c.classify(&i);
            assert_eq!(r.outcome, ClassOutcome::Protected, "{flags:?}");
            assert!(r.vetoes.contains(&reason), "{flags:?}");
        }
    }

    #[test]
    fn firmlink_is_not_a_veto() {
        let c = classifier();
        let mut i = input_at("/Users/test/Library/Caches/com.example");
        i.fs_flags = FsFlags::SF_FIRMLINK;
        let r = c.classify(&i);
        // falls through to builtin/unknown — NOT protected by the flag
        assert_ne!(r.step, ClassifyStep::FsFlags);
        assert!(r.factors.iter().any(|f| f.name == "firmlink"));
    }

    #[test]
    fn descendant_veto_downgrades_whole_tree() {
        let c = classifier();
        // adapter rule: regenerable+deterministic delete_tree dir
        let rule = AdapterRule {
            adapter_id: "rust".into(),
            name: "target".into(),
            under: vec![],
            platforms: vec!["macos".into()],
            class: AdapterClass::Regenerable,
            deterministic: true,
            action: AdapterAction::DeleteTree,
            certainty_hint: CertaintyHint::DefiniteIf,
            markers: vec!["Cargo.toml".into()],
            required_markers: 1,
            min_idle_days: None,
            active_process_names: vec![],
            category: None,
            v1_uncertain_only: true,
            note: None,
        };
        let c = Classifier::new(vec![rule], vec![]);
        let mut i = input_at("/repo/proj/target");
        i.sibling_names = names(&["Cargo.toml", "src"]);
        // clean audit → still UNCERTAIN due to v1 narrowing
        i.audit = Some(AuditReport {
            status: AuditStatus::Clean,
            entries_seen: 10,
            complete: true,
            max_entries: 100,
            veto_paths: vec![],
            unrecognized_paths: vec![],
            veto_reasons: vec![],
        });
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Candidate);
        assert_eq!(r.suggested_tier(), Tier::Uncertain); // v1 narrowed

        // veto flag inside → whole tree downgraded to ReportOnly
        i.audit = Some(AuditReport {
            status: AuditStatus::VetoFlagInside,
            entries_seen: 10,
            complete: true,
            max_entries: 100,
            veto_paths: vec![PathBuf::from("sub/locked.bin")],
            unrecognized_paths: vec![],
            veto_reasons: vec![SkipReason::ImmutableFlag],
        });
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
        assert!(r.vetoes.contains(&SkipReason::ImmutableFlag));
        assert_eq!(r.audit_status, Some(AuditStatus::VetoFlagInside));
    }

    #[test]
    fn descendant_unrecognized_caps_at_uncertain() {
        let c = classifier();
        let mut i = input_at("/proj/node_modules");
        i.sibling_names = names(&["package.json"]);
        i.audit = Some(AuditReport {
            status: AuditStatus::UnrecognizedContent,
            entries_seen: 500,
            complete: true,
            max_entries: 1000,
            veto_paths: vec![],
            unrecognized_paths: vec![PathBuf::from("docs/secret.txt")],
            veto_reasons: vec![],
        });
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Candidate); // builtin node_modules
        assert_eq!(r.suggested_tier(), Tier::Uncertain); // audit blocks SAFE
        assert!(r.vetoes.contains(&SkipReason::SacredStowaway));
    }

    #[test]
    fn descendant_budget_exceeded_uncertain() {
        let c = classifier();
        let mut i = input_at("/proj/target");
        i.sibling_names = names(&["Cargo.toml"]);
        i.audit = Some(AuditReport {
            status: AuditStatus::BudgetExceeded,
            entries_seen: 60_000,
            complete: false,
            max_entries: 50_000,
            veto_paths: vec![],
            unrecognized_paths: vec![],
            veto_reasons: vec![],
        });
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Candidate);
        assert_eq!(r.suggested_tier(), Tier::Uncertain);
    }

    // -- step 3: adapter rules ----------------------------------------------

    fn rust_rule() -> AdapterRule {
        AdapterRule {
            adapter_id: "rust".into(),
            name: "target".into(),
            under: vec![],
            platforms: vec!["macos".into()],
            class: AdapterClass::Regenerable,
            deterministic: true,
            action: AdapterAction::DeleteTree,
            certainty_hint: CertaintyHint::DefiniteIf,
            markers: vec!["Cargo.toml".into(), "CACHEDIR.TAG".into()],
            required_markers: 1,
            min_idle_days: Some(7.0),
            active_process_names: vec!["cargo".into()],
            category: None,
            v1_uncertain_only: true,
            note: None,
        }
    }

    #[test]
    fn adapter_match_requires_markers() {
        let c = Classifier::new(vec![rust_rule()], vec![]);
        let mut i = input_at("/repo/proj/target");
        i.sibling_names = names(&["src", "README.md"]); // no Cargo.toml/CACHEDIR.TAG
        let r = c.classify(&i);
        // falls through to builtin "target" (still Candidate, Uncertain)
        assert_eq!(r.step, ClassifyStep::Builtin);
        assert_eq!(r.category.as_str(), "rust.target");

        i.sibling_names = names(&["Cargo.toml"]);
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Adapter);
        assert_eq!(r.category.as_str(), "rust");
        assert_eq!(r.adapter_class, Some(AdapterClass::Regenerable));
        assert!(r.deterministic);
        assert_eq!(r.min_idle_days, Some(7.0));
        assert_eq!(r.suggested_tier(), Tier::Uncertain); // v1 narrowed
    }

    #[test]
    fn adapter_marker_in_ancestor_within_3() {
        let c = Classifier::new(vec![rust_rule()], vec![]);
        let mut i = input_at("/repo/proj/crates/foo/target");
        // Cargo.toml two levels up (crate root)
        i.ancestor_names = vec![names(&["src"]), names(&["Cargo.toml", "src"])];
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Adapter);
    }

    #[test]
    fn adapter_marker_alternation_group() {
        let rule = AdapterRule {
            adapter_id: "node".into(),
            name: "node_modules".into(),
            under: vec![],
            platforms: vec![],
            class: AdapterClass::Regenerable,
            deterministic: true,
            action: AdapterAction::DeleteTree,
            certainty_hint: CertaintyHint::Likely,
            markers: vec![
                "package.json".into(),
                "package-lock.json|pnpm-lock.yaml|yarn.lock".into(),
            ],
            required_markers: 2,
            min_idle_days: None,
            active_process_names: vec![],
            category: None,
            v1_uncertain_only: true,
            note: None,
        };
        let c = Classifier::new(vec![rule], vec![]);
        let mut i = input_at("/proj/web/node_modules");
        i.sibling_names = names(&["package.json", "yarn.lock"]);
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Adapter);
        assert_eq!(r.certainty, Certainty::Likely);
    }

    #[test]
    fn adapter_under_and_platform_gates() {
        let mut rule = rust_rule();
        rule.under = vec![PathBuf::from("{home}/.cargo-shared")];
        let c = Classifier::new(vec![rule.clone()], vec![]);
        let mut i = input_at("/repo/proj/target");
        i.sibling_names = names(&["Cargo.toml"]);
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Builtin); // under gate rejected adapter

        // platform gate
        let mut rule2 = rust_rule();
        rule2.platforms = vec!["linux".into()];
        let c2 = Classifier::new(vec![rule2], vec![]);
        let r2 = c2.classify(&i);
        assert_eq!(r2.step, ClassifyStep::Builtin);
    }

    #[test]
    fn adapter_protected_and_report_only_classes() {
        let prot = AdapterRule {
            adapter_id: "rust".into(),
            name: ".cargo/bin".into(),
            under: vec![],
            platforms: vec![],
            class: AdapterClass::Protected,
            deterministic: false,
            action: AdapterAction::Preserve,
            certainty_hint: CertaintyHint::Likely,
            markers: vec![],
            required_markers: 0,
            min_idle_days: None,
            active_process_names: vec![],
            category: None,
            v1_uncertain_only: false,
            note: None,
        };
        let c = Classifier::new(vec![prot], vec![]);
        let i = input_at("/Users/test/.cargo/bin");
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        assert_eq!(r.suggested_tier(), Tier::Protected);
        assert!(r.vetoes.contains(&SkipReason::ProtectedClass));

        let ro = AdapterRule {
            adapter_id: "docker".into(),
            name: "Docker.raw".into(),
            under: vec![],
            platforms: vec![],
            class: AdapterClass::ReportOnly,
            deterministic: false,
            action: AdapterAction::ReportOnly,
            certainty_hint: CertaintyHint::Likely,
            markers: vec![],
            required_markers: 0,
            min_idle_days: None,
            active_process_names: vec![],
            category: None,
            v1_uncertain_only: false,
            note: None,
        };
        let c2 = Classifier::new(vec![ro], vec![]);
        let i2 = input_at("/Users/test/Library/Containers/com.docker.docker/Data/Docker.raw");
        let mut i2 = i2;
        i2.is_dir = false;
        i2.kind = EntryKind::File;
        let r2 = c2.classify(&i2);
        assert_eq!(r2.outcome, ClassOutcome::ReportOnly);
        assert_eq!(r2.suggested_tier(), Tier::ReportOnly);
    }

    // -- step 4: builtin ----------------------------------------------------

    #[test]
    fn builtin_node_modules_candidate() {
        let c = classifier();
        let mut i = input_at("/proj/web/node_modules");
        i.sibling_names = names(&["package.json"]);
        i.age_days = Some(10.0);
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Builtin);
        assert_eq!(r.category.as_str(), "node.node_modules");
        assert_eq!(r.outcome, ClassOutcome::Candidate);
        // builtin → never deterministic → UNCERTAIN ceiling
        assert_eq!(r.suggested_tier(), Tier::Uncertain);
        assert_eq!(r.certainty, Certainty::Likely); // name+location+age
    }

    #[test]
    fn builtin_unknown_age_unclear() {
        let c = classifier();
        let mut i = input_at("/proj/web/node_modules");
        i.age_days = None;
        let r = c.classify(&i);
        assert_eq!(r.certainty, Certainty::Unclear);
    }

    #[test]
    fn builtin_ambiguous_names_stay_unknown() {
        let c = classifier();
        for p in ["/proj/build", "/proj/dist", "/proj/out", "/proj/random"] {
            let i = input_at(p);
            let r = c.classify(&i);
            assert_eq!(r.outcome, ClassOutcome::Unknown, "{p}");
            assert_eq!(r.step, ClassifyStep::StructuralUnknown, "{p}");
        }
    }

    // -- step 5: agent harness ----------------------------------------------

    fn claude_agent() -> AgentAdapter {
        AgentAdapter {
            id: "claude".into(),
            roots: vec![home().join(".claude")],
            path_rules: vec![
                AgentPathRule {
                    glob: "/Users/test/.claude/projects/**".into(),
                    class: AdapterClass::Protected,
                    note: Some("transcripts".into()),
                },
                AgentPathRule {
                    glob: "/Users/test/.claude/sessions/*.json".into(),
                    class: AdapterClass::ReportOnly,
                    note: None,
                },
                AgentPathRule {
                    glob: "/Users/test/.claude/debug/**".into(),
                    class: AdapterClass::Protected,
                    note: None,
                },
            ],
        }
    }

    #[test]
    fn agent_root_is_protected() {
        let c = Classifier::new(vec![], vec![claude_agent()]);
        let i = input_at("/Users/test/.claude");
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        assert_eq!(r.step, ClassifyStep::AgentHarness);
    }

    #[test]
    fn agent_protected_subpath() {
        let c = Classifier::new(vec![], vec![claude_agent()]);
        let mut i = input_at("/Users/test/.claude/projects/-Users-test/sess.jsonl");
        i.is_dir = false;
        i.kind = EntryKind::File;
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Protected);
        assert_eq!(r.step, ClassifyStep::AgentHarness);
        assert_eq!(r.adapter_class, Some(AdapterClass::Protected));
    }

    #[test]
    fn agent_report_only_subpath() {
        let c = Classifier::new(vec![], vec![claude_agent()]);
        let mut i = input_at("/Users/test/.claude/sessions/1234.json");
        i.is_dir = false;
        i.kind = EntryKind::File;
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
    }

    #[test]
    fn agent_unmatched_subtree_is_unknown() {
        let c = Classifier::new(vec![], vec![claude_agent()]);
        let i = input_at("/Users/test/.claude/some-random-dir");
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Unknown);
        assert_eq!(r.step, ClassifyStep::AgentHarness);
        assert_eq!(r.category.as_str(), "agent.claude");
    }

    #[test]
    fn outside_agent_root_unaffected() {
        let c = Classifier::new(vec![], vec![claude_agent()]);
        let i = input_at("/Users/test/.claudeish");
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::StructuralUnknown);
    }

    // -- step 6 / certainty --------------------------------------------------

    #[test]
    fn certainty_definite_pyvenv() {
        let c = classifier();
        let mut i = input_at("/proj/app/.venv");
        i.structural.has_pyvenv_cfg = true;
        i.age_days = Some(3.0);
        let r = c.classify(&i);
        assert_eq!(r.certainty, Certainty::Definite);
    }

    #[test]
    fn certainty_definite_cachedir_plus_two_markers() {
        let c = classifier();
        let mut i = input_at("/proj/app/target");
        i.structural.has_cachedir_tag = true;
        i.structural.has_cargo_toml = true;
        i.structural.has_lockfile = true;
        i.sibling_names = names(&["Cargo.toml"]);
        let r = c.classify(&i);
        assert_eq!(r.certainty, Certainty::Definite);
    }

    #[test]
    fn certainty_cachedir_tag_alone_insufficient_p08() {
        let c = classifier();
        let mut i = input_at("/proj/app/target");
        i.structural.has_cachedir_tag = true; // ONLY the tag — no other markers
        i.sibling_names = names(&["Cargo.toml"]);
        let r = c.classify(&i);
        // adapter DefiniteIf: cachedir && eco>=2 fails; markers_met → Likely
        assert_ne!(r.certainty, Certainty::Definite);
    }

    #[test]
    fn certainty_definite_deriveddata_path() {
        let c = classifier();
        let i = input_at("/Users/test/Library/Developer/Xcode/DerivedData/App-abc");
        let r = c.classify(&i);
        assert_eq!(r.certainty, Certainty::Definite);
        assert_eq!(r.category.as_str(), "xcode.derived_data");
    }

    #[test]
    fn certainty_definite_pnpm_store() {
        let c = classifier();
        let i = input_at("/Users/test/.pnpm-store");
        let r = c.classify(&i);
        assert_eq!(r.certainty, Certainty::Definite);
    }

    // -- ordering: first match wins ------------------------------------------

    #[test]
    fn floor_beats_adapter_and_flags() {
        // .git inside a "target" dir still PROTECTED via floor
        let c = classifier();
        let i = input_at("/repo/proj/target/.git");
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Floor);
        assert_eq!(r.outcome, ClassOutcome::Protected);
    }

    #[test]
    fn flags_beat_adapter() {
        let c = Classifier::new(vec![rust_rule()], vec![]);
        let mut i = input_at("/repo/proj/target");
        i.sibling_names = names(&["Cargo.toml"]);
        i.fs_flags = FsFlags::UF_IMMUTABLE;
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::FsFlags);
        assert_eq!(r.outcome, ClassOutcome::Protected);
    }

    #[test]
    fn adapter_beats_builtin() {
        // adapter rule for node_modules with ReportOnly class should win over builtin
        let rule = AdapterRule {
            adapter_id: "custom".into(),
            name: "node_modules".into(),
            under: vec![],
            platforms: vec![],
            class: AdapterClass::ReportOnly,
            deterministic: false,
            action: AdapterAction::ReportOnly,
            certainty_hint: CertaintyHint::Likely,
            markers: vec![],
            required_markers: 0,
            min_idle_days: None,
            active_process_names: vec![],
            category: None,
            v1_uncertain_only: false,
            note: None,
        };
        let c = Classifier::new(vec![rule], vec![]);
        let i = input_at("/proj/web/node_modules");
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Adapter);
        assert_eq!(r.outcome, ClassOutcome::ReportOnly);
    }

    #[test]
    fn builtin_beats_agent_for_known_names() {
        // a dir named "target" under .claude matches builtin before agent step
        let c = Classifier::new(vec![], vec![claude_agent()]);
        let i = input_at("/Users/test/.claude/target");
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Builtin);
    }

    // -- audit_tree unit tests -----------------------------------------------

    fn aentry(rel: &str, flags: FsFlags) -> AuditEntry {
        AuditEntry {
            rel_path: PathBuf::from(rel),
            name: OsString::from(rel.rsplit('/').next().unwrap_or(rel)),
            kind: EntryKind::File,
            fs_flags: flags,
            size_bytes: 100,
        }
    }

    #[test]
    fn audit_clean_tree() {
        let entries = vec![
            aentry("a.o", FsFlags::empty()),
            aentry("b.o", FsFlags::empty()),
        ];
        let r = audit_tree(entries, 100, |_| Provenance::ToolOutput);
        assert_eq!(r.status, AuditStatus::Clean);
        assert!(r.complete);
        assert_eq!(r.entries_seen, 2);
    }

    #[test]
    fn audit_veto_flag_inside() {
        let entries = vec![
            aentry("ok.o", FsFlags::empty()),
            aentry("locked.bin", FsFlags::SF_NOUNLINK),
        ];
        let r = audit_tree(entries, 100, |_| Provenance::ToolOutput);
        assert_eq!(r.status, AuditStatus::VetoFlagInside);
        assert!(r
            .veto_paths
            .iter()
            .any(|p| p == &PathBuf::from("locked.bin")));
        assert!(r.veto_reasons.contains(&SkipReason::ImmutableFlag));
    }

    #[test]
    fn audit_unrecognized_content() {
        let entries = vec![
            aentry("main.rs", FsFlags::empty()),
            aentry("notes.docx", FsFlags::empty()),
        ];
        let r = audit_tree(entries, 100, |e| {
            if e.name == "notes.docx" {
                Provenance::Unrecognized
            } else {
                Provenance::ToolOutput
            }
        });
        assert_eq!(r.status, AuditStatus::UnrecognizedContent);
        assert_eq!(r.unrecognized_paths.len(), 1);
    }

    #[test]
    fn audit_budget_exceeded() {
        let entries: Vec<AuditEntry> = (0..10)
            .map(|i| aentry(&format!("f{i}.o"), FsFlags::empty()))
            .collect();
        let r = audit_tree(entries, 3, |_| Provenance::ToolOutput);
        assert_eq!(r.status, AuditStatus::BudgetExceeded);
        assert!(!r.complete);
        assert_eq!(r.entries_seen, 4); // counted the one that broke budget
    }

    #[test]
    fn path_pattern_matches_suffix_and_braces() {
        assert!(path_pattern_matches("target", Path::new("/a/b/target")));
        assert!(path_pattern_matches("target", Path::new("target")));
        assert!(!path_pattern_matches("target", Path::new("/a/b/targeted")));
        assert!(path_pattern_matches(
            ".cargo/registry/{cache,src}",
            Path::new("/u/.cargo/registry/cache")
        ));
        assert!(path_pattern_matches(
            ".cargo/registry/{cache,src}",
            Path::new("/u/.cargo/registry/src")
        ));
        assert!(!path_pattern_matches(
            ".cargo/registry/{cache,src}",
            Path::new("/u/.cargo/registry/other")
        ));
        assert!(path_pattern_matches(
            "node_modules",
            Path::new("/p/node_modules")
        ));
    }

    #[test]
    fn glob_match_agent_patterns() {
        assert!(glob_match(
            "/Users/test/.claude/projects/**",
            Path::new("/Users/test/.claude/projects/-x/y.jsonl")
        ));
        assert!(glob_match(
            "/Users/test/.claude/sessions/*.json",
            Path::new("/Users/test/.claude/sessions/1.json")
        ));
        assert!(!glob_match(
            "/Users/test/.claude/sessions/*.json",
            Path::new("/Users/test/.claude/sessions/1.txt")
        ));
        assert!(glob_match(
            "/Users/test/.claude/debug/**",
            Path::new("/Users/test/.claude/debug")
        ));
    }

    #[test]
    fn suggested_tier_never_safe_for_builtin() {
        // builtin candidates are never adapter-declared deterministic →
        // even with clean audit they cap at UNCERTAIN (v1 narrowing).
        let c = classifier();
        let mut i = input_at("/proj/node_modules");
        i.audit = Some(AuditReport {
            status: AuditStatus::Clean,
            entries_seen: 5,
            complete: true,
            max_entries: 100,
            veto_paths: vec![],
            unrecognized_paths: vec![],
            veto_reasons: vec![],
        });
        let r = c.classify(&i);
        assert_eq!(r.suggested_tier(), Tier::Uncertain);
    }

    #[test]
    fn non_dir_files_skip_builtin() {
        let c = classifier();
        let mut i = input_at("/proj/node_modules");
        i.is_dir = false;
        i.kind = EntryKind::File;
        let r = c.classify(&i);
        assert_eq!(r.outcome, ClassOutcome::Unknown);
    }

    #[test]
    fn certainty_policy_sufficient_hint() {
        let rule = AdapterRule {
            adapter_id: "npm".into(),
            name: ".npm/_cacache".into(),
            under: vec![],
            platforms: vec![],
            class: AdapterClass::Regenerable,
            deterministic: true,
            action: AdapterAction::ToolPrune,
            certainty_hint: CertaintyHint::PolicySufficient,
            markers: vec!["_cacache".into()],
            required_markers: 1,
            min_idle_days: None,
            active_process_names: vec![],
            category: None,
            v1_uncertain_only: false,
            note: None,
        };
        let c = Classifier::new(vec![rule], vec![]);
        let mut i = input_at("/Users/test/.npm/_cacache");
        i.child_names = names(&["_cacache"]);
        i.sibling_names = names(&["_logs", "_cacache"]);
        let r = c.classify(&i);
        assert_eq!(r.step, ClassifyStep::Adapter);
        assert_eq!(r.certainty, Certainty::PolicySufficient);
        // tool_prune + deterministic + no audit requirement → Safe ceiling
        assert_eq!(r.action, Some(AdapterAction::ToolPrune));
        assert_eq!(r.suggested_tier(), Tier::Safe);
    }

    #[test]
    fn unused_imports_guard() {
        // silence: OsStr imported for names() helper signature clarity
        let _ = OsStr::new("x");
    }
}
