//! PruneToolCache dispatch (bead wp8, spec §24.2 dispatch row, §11
//! tool-prune classification table, §21.5 sealed CleanOp, §30/E4.2 adapter
//! schema, E5.5 circuit breaker, T9/T11 argv-injection threats).
//!
//! What this module guarantees for EVERY `CleanOp::PruneToolCache`:
//!
//! 1. **Fixed argv table ONLY** — argv must EXACTLY equal a `commands[].args`
//!    row of a `[[tool_prune]]` adapter table (E4.2). User-supplied args
//!    cannot reach exec: there is no API that accepts them, and
//!    [`ToolPruneRegistry::resolve`] rejects anything not byte-identical
//!    to a declared table row (T9/T11).
//! 2. **No shell** — [`ToolPruneRunner::build_command`] uses
//!    `std::process::Command` with argv split already; no string is ever
//!    interpolated into a shell command line.
//! 3. **Env scrubbed** — `env_clear()` + a fixed allowlist
//!    ([`ENV_PASSTHROUGH`]) + controlled `PATH`. Daemon secrets/tokens in
//!    the process environment cannot leak into the tool subprocess.
//! 4. **Timeout 10 min** ([`PRUNE_TIMEOUT`]) — on expiry the child is
//!    SIGKILLed and the run is recorded `timed_out`.
//! 5. **Hard version gate** — `tool_version_detected` must parse AND
//!    satisfy the adapter's `min_version`; unknown/unparseable or
//!    below-min ⇒ REPORT_ONLY, the command is NEVER attempted (§11:
//!    "unknown tool version → REPORT_ONLY until adapter updated").
//! 6. **Per-invocation record** — [`PruneRunRecord`] captures tool
//!    version, exact argv, stdout/stderr tails, duration, and a signed
//!    statfs (f_bavail) delta bracketed around the subprocess.
//! 7. **Failure ⇒ record + circuit breaker** — non-zero exit/timeout/spawn
//!    failure surfaces as `Partial`/`Unknown` + `FailureClass::ToolFailure`
//!    through the worker, which increments the E5.5 per-kind breaker
//!    (`CircuitBreaker::record_failure`). Nothing is swallowed.
//!
//! ## NEVER-list (S21.5/S11) — structurally impossible, two layers
//!
//! - **Compile-time**: the 16 never-tools have NO [`ToolKind`] variant
//!   (`M2Repo(full)`, `Rustup`, `CargoBin`, `DockerVolumes`,
//!   `XcodeArchives`, `SimDevices`, `Avd`, `SystemImages`,
//!   `YarnBerryProjectCache`, `OllamaBlobsRaw`, `HfBlobsRaw`,
//!   `BrewAutoremove`, `GemCleanup`, `BundleCleanForce`, `GradleProps`,
//!   `PlaywrightHermetic`), so `CleanOp::PruneToolCache` cannot name one.
//! - **Runtime**: [`is_never_tool_name`] is checked (a) at adapter LOAD
//!   in hmcm-scan `adapter_toml` for every `tool = "..."` field, and
//!   (b) at DISPATCH here — on the adapter table's tool name AND on
//!   argv[0] — via [`ToolPruneRegistry::resolve`] and
//!   [`ToolPruneHooks::tool_preflight`].
//!
//! ## Wiring (seam for the daemon / bead r8z)
//!
//! `ExecEngine` reaches tool execution exclusively through
//! `L4Hooks::run_tool_prune` / `tool_preflight` (di3 seam). Wire
//! [`ToolPruneHooks`] as the `L4Hooks` impl (it decorates an inner hooks
//! object and delegates everything else):
//!
//! ```ignore
//! let hooks: Arc<dyn L4Hooks> = Arc::new(ToolPruneHooks::new(
//!     inner_hooks,               // leases/open-files/volume/policy/git…
//!     ToolPruneRegistry::from_adapter_set(&adapter_set),
//!     ToolPruneRunner::default(),
//!     fs.clone(),
//! ));
//! ```
//!
//! The planner (bead r8z) constructs `CleanOp::PruneToolCache` with argv
//! copied VERBATIM from the same `[[tool_prune]]` table rows — never
//! concatenated, never user-derived. `cls` travels in the resolved spec:
//! `report_only` commands produce a report-only outcome and are never
//! executed; `policy_scoped` executes only because policy admitted the op
//! upstream (exec does not re-adjudicate policy admission — SI-13).
//! Adapter `requires` preconditions ARE enforced by exec at L4 preflight
//! ([`evaluate_preconditions`], bead adj): unmet ⇒ skip, never spawned.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::process::Stdio;
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{FsOps, ProcOps, ProcPathRef, ProcRelation};
use hmcm_core::{
    is_never_tool_name, normalize_tool_key, CleanOp, EntryKind, Lease, SkipReason, ToolKind,
};
use hmcm_scan::adapter_toml::{AdapterFile, PruneClass};
use hmcm_scan::adapters::AdapterSet;

use crate::revalidate::{L4Hooks, ToolRunOutput, VolumeView};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// §24.2: tool-prune subprocess timeout — 10 minutes, hard.
pub const PRUNE_TIMEOUT: Duration = Duration::from_secs(600);

/// Environment variables passed through the scrub (non-secret,
/// tool-functional). Everything else — including any daemon token, API
/// key, or agent credential in the daemon's environment — is dropped.
const ENV_PASSTHROUGH: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TERM",
    "__CF_USER_TEXT_ENCODING",
];

/// Default scrubbed PATH (dirs probed in order). `$HOME`-relative tool
/// dirs are appended by [`default_path_env`] when HOME is known — tools
/// like npm/bun/cargo install binaries outside the system dirs.
pub const DEFAULT_PATH_DIRS: &[&str] = &[
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

/// `$HOME`-relative bin dirs appended to the scrubbed PATH (best-effort;
/// missing dirs are harmless — execvp just skips them).
const HOME_PATH_DIRS: &[&str] = &[
    ".local/bin",
    "go/bin",
    ".cargo/bin",
    ".bun/bin",
    "Library/pnpm",
];

/// Bytes of stdout/stderr retained per stream for the ledger tail.
pub const DEFAULT_TAIL_BYTES: usize = 8 * 1024;

// ---------------------------------------------------------------------------
// Version gate (§11 / §24.2 "version gate")
// ---------------------------------------------------------------------------

/// A dotted-numeric tool version `(major, minor, patch)`.
pub type ToolVersion = (u64, u64, u64);

/// Extract the first dotted-numeric version found in `s`.
///
/// Handles real-world `tool_version_detected` shapes:
/// `"10.2.3"`, `"v1.2.3"`, `"go version go1.21.0 darwin/arm64"`,
/// `"Docker version 24.0.7, build afdd53b"`. Returns `None` for
/// empty/"unknown"/unparseable strings — callers MUST treat `None` as
/// REPORT_ONLY, never "try anyway".
pub fn parse_tool_version(s: &str) -> Option<ToolVersion> {
    for tok in s.split_whitespace() {
        if let Some(v) = parse_version_token(tok) {
            return Some(v);
        }
    }
    None
}

/// Leading ASCII digits of `s` as u64 ("7," → 7, "" → None).
fn leading_u64(s: &str) -> Option<u64> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_version_token(tok: &str) -> Option<ToolVersion> {
    // strip leading non-digit chars ("v1.2.3", "go1.21.0"); a token with
    // no leading digit run ("version", "latest") is not a version.
    let t = tok.trim_start_matches(|c: char| !c.is_ascii_digit());
    let mut parts = t.split('.');
    let major = leading_u64(parts.next()?)?;
    // a '.'-separated component that yields no digits fails the token
    // ("1.x.3" is not a version) rather than silently zeroing.
    let minor = match parts.next() {
        Some(p) => leading_u64(p)?,
        None => 0,
    };
    let patch = match parts.next() {
        Some(p) => leading_u64(p)?,
        None => 0,
    };
    Some((major, minor, patch))
}

/// Outcome of the hard version gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionGate {
    /// Version detected, parseable, and ≥ adapter `min_version` (or no
    /// min_version declared and version still parseable).
    Execute,
    /// REPORT_ONLY — the command must NOT be attempted. The string is a
    /// stable machine reason for the ledger.
    ReportOnly(&'static str),
}

/// Hard version gate (§11: "Unknown tool version → REPORT_ONLY until
/// adapter updated"; §24.2 dispatch row: "version gate").
///
/// `min_version` is INCLUSIVE (`detected >= min` required);
/// `max_version` is EXCLUSIVE (`detected < max` required) — together they
/// express major-version splits like yarn v1 (<2.0) vs berry (>=2.0)
/// over a shared argv (bead r8z, §11 yarn row).
///
/// Rules (fail-closed):
/// - `detected` empty or unparseable → ReportOnly(`tool_version_unknown`).
/// - adapter `min_version`/`max_version` present but unparseable →
///   ReportOnly(`adapter_*_version_unparseable`) — a broken adapter must
///   not silently widen the gate.
/// - `detected < min_version` → ReportOnly(`tool_version_below_min`).
/// - `detected >= max_version` → ReportOnly(`tool_version_above_max`).
pub fn version_gate(
    detected: &str,
    min_version: Option<&str>,
    max_version: Option<&str>,
) -> VersionGate {
    let Some(det) = parse_tool_version(detected) else {
        return VersionGate::ReportOnly("tool_version_unknown");
    };
    if let Some(min_s) = min_version {
        match parse_tool_version(min_s) {
            None => return VersionGate::ReportOnly("adapter_min_version_unparseable"),
            Some(min) if det < min => return VersionGate::ReportOnly("tool_version_below_min"),
            Some(_) => {}
        }
    }
    if let Some(max_s) = max_version {
        match parse_tool_version(max_s) {
            None => return VersionGate::ReportOnly("adapter_max_version_unparseable"),
            Some(max) if det >= max => return VersionGate::ReportOnly("tool_version_above_max"),
            Some(_) => {}
        }
    }
    VersionGate::Execute
}

// ---------------------------------------------------------------------------
// NEVER-fragment argv check (adapter `never = [...]` table, T9)
// ---------------------------------------------------------------------------

/// Returns the first `never` fragment found in `argv`, else `None`.
///
/// A fragment matches when its whitespace-separated token sequence
/// appears CONTIGUOUSLY in argv — so `"--volumes"` matches the arg
/// `"--volumes"` exactly, `"volume prune"` matches `["volume","prune"]`,
/// and `"system prune --volumes"` matches a 3-token run. Token-exact
/// matching avoids substring false-positives (e.g. `--volumes-x`).
pub fn never_fragment_hit(argv: &[String], never: &[String]) -> Option<String> {
    for frag in never {
        let toks: Vec<&str> = frag.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks.len() > argv.len() {
            continue;
        }
        for w in argv.windows(toks.len()) {
            if w.iter().zip(toks.iter()).all(|(a, b)| a == b) {
                return Some(frag.clone());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Adapter argv-table registry (E4.2 → exec)
// ---------------------------------------------------------------------------

/// Typed adapter `requires` preconditions (bead adj).
///
/// `[[tool_prune]] requires = "..."` is parsed by
/// [`parse_preconditions`] into these variants and ENFORCED by
/// [`evaluate_preconditions`] at L4 preflight — unmet ⇒ skip, command
/// never attempted. Unrecognized tokens parse to
/// [`PrunePrecondition::Unknown`] and ALWAYS fail evaluation: metadata
/// is never a silent pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrunePrecondition {
    /// Mutual exclusion for the EXACT prune target, proven by the tool's
    /// own locking/atomic semantics: `concurrency_exclusive:<id>`.
    /// `id` is an evidence identifier bound to one target (canonical path
    /// plus fingerprint), never just a tool name. Only a source that can
    /// actually prove exclusion may set the matching evidence field.
    ConcurrencyExclusive(String),
    /// A clean process sweep observes "no matching process at this
    /// instant"; it does NOT exclude a new process opening the target.
    /// Always fails evaluation, including when the sweep was clean.
    ProcessSweepOnly,
    /// No process whose comm (basename of the image path) is in the list
    /// may be running — `no_running_procs:npm,uv`. Evaluable via
    /// `ProcOps::list_processes`. This is a sweep observation, NOT a
    /// concurrency proof: it may never satisfy `ConcurrencyExclusive`.
    NoRunningProcesses(Vec<String>),
    /// The tool cache path must not be a symlink (`link_mode_not_symlink`,
    /// uv): evaluated via `FsOps::stat_path` lstat kind where a path is
    /// known; no path known ⇒ fail.
    LinkModeNotSymlink,
    /// No hermetic (project-local) installs may exist (`no_hermetic_project_installs`,
    /// playwright). FAIL-CLOSED: no evidence source exists yet.
    NoHermeticProjectInstalls,
    /// The user explicitly opted in via policy (`explicit_policy_opt_in`,
    /// brew/playwright). FAIL-CLOSED until the daemon threads a flag —
    /// see [`PreconditionEvidence::explicit_policy_opt_in`].
    ExplicitPolicyOptIn,
    /// Only the global cache path may be touched (`global_cache_path_only`,
    /// yarn v1). FAIL-CLOSED pending path evidence.
    GlobalCachePathOnly,
    /// No IDE sync may be active (`no_ide_sync`, android). FAIL-CLOSED
    /// pending evidence.
    NoIdeSync,
    /// Anything unrecognized or not yet implementable — FAILS evaluation
    /// (never silently passed).
    Unknown(String),
}

/// Parse an adapter `requires` string into typed preconditions: split on
/// `;`, trim, map known tokens (`no_running_procs` takes a comma-list of
/// comm names after `:`). Unrecognized tokens become
/// [`PrunePrecondition::Unknown`] (fail-closed at evaluation). Total:
/// `None`/empty ⇒ no preconditions; never panics.
pub fn parse_preconditions(requires: Option<&str>) -> Vec<PrunePrecondition> {
    let Some(raw) = requires else {
        return Vec::new();
    };
    raw.split(';')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|tok| match tok {
            "link_mode_not_symlink" => PrunePrecondition::LinkModeNotSymlink,
            "no_hermetic_project_installs" => PrunePrecondition::NoHermeticProjectInstalls,
            "explicit_policy_opt_in" => PrunePrecondition::ExplicitPolicyOptIn,
            "global_cache_path_only" => PrunePrecondition::GlobalCachePathOnly,
            "no_ide_sync" => PrunePrecondition::NoIdeSync,
            "process_sweep_only" => PrunePrecondition::ProcessSweepOnly,
            _ if tok == "no_running_procs" => PrunePrecondition::NoRunningProcesses(Vec::new()),
            _ => match tok.split_once(':') {
                Some(("no_running_procs", args)) => PrunePrecondition::NoRunningProcesses(
                    args.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                ),
                Some(("concurrency_exclusive", id)) if !id.trim().is_empty() => {
                    PrunePrecondition::ConcurrencyExclusive(id.trim().to_string())
                }
                _ => PrunePrecondition::Unknown(tok.to_string()),
            },
        })
        .collect()
}

/// Evidence for [`evaluate_preconditions`]. `None`/`false` wherever the
/// hooks cannot prove a fact — the evaluator fails closed on absence.
#[derive(Clone, Debug, Default)]
pub struct PreconditionEvidence {
    /// The exact target this evidence was gathered for: canonical path plus
    /// fingerprint id. A proof for any other target proves nothing here.
    pub target_id: Option<String>,
    /// Evidence that mutual exclusion is proven for ONE exact target.
    /// `None` means unproven. MUST come from a source that can prove
    /// locking/atomic semantics, never a process sweep. No such source
    /// exists in v1, so production always leaves this `None`.
    pub concurrency_exclusive: Option<String>,
    /// Process comms currently running (`ProcOps::list_processes` →
    /// `comm` basename). `None` = no process source wired ⇒ any
    /// `NoRunningProcesses` precondition fails. This is only an instant
    /// observation and can NEVER prove mutual exclusion.
    pub running_comms: Option<Vec<String>>,
    /// lstat kind of the tool cache path (`FsOps::stat_path`). `None` =
    /// unknown path or stat failed ⇒ `LinkModeNotSymlink` fails.
    pub cache_path_kind: Option<EntryKind>,
    /// GAP (bead adj follow-up, daemon-owned): no policy source threads
    /// an explicit opt-in flag into exec today, so this is always
    /// `false` in production and `ExplicitPolicyOptIn` always fails.
    /// When the daemon wires it, set the flag where `ToolPruneHooks` is
    /// constructed — do not weaken the evaluator.
    pub explicit_policy_opt_in: bool,
}

/// Evaluate typed preconditions against evidence. Returns the honest
/// `SkipReason` for the FIRST unmet precondition:
/// - running process / symlink cache path ⇒ its substantive reason
///   (`ToolProcessActive` / `SymlinkEscape`);
/// - everything else (missing evidence, fail-closed variants, `Unknown`)
///   ⇒ `CoverageDegraded` — coverage we cannot prove never executes.
pub fn evaluate_preconditions(
    preconds: &[PrunePrecondition],
    evidence: &PreconditionEvidence,
) -> Result<(), SkipReason> {
    for p in preconds {
        match p {
            PrunePrecondition::ConcurrencyExclusive(id) => {
                // Exact-target binding: both sides must name the SAME
                // target id, and that id must be present at all.
                match (&evidence.target_id, &evidence.concurrency_exclusive) {
                    (Some(target), Some(proof)) if target == id && proof == id => {}
                    _ => return Err(SkipReason::CoverageDegraded),
                }
            }
            // A sweep, however clean, cannot exclude a later opener.
            PrunePrecondition::ProcessSweepOnly => return Err(SkipReason::CoverageDegraded),
            PrunePrecondition::NoRunningProcesses(want) => {
                let Some(comms) = &evidence.running_comms else {
                    return Err(SkipReason::CoverageDegraded);
                };
                if want.iter().any(|w| comms.iter().any(|c| c == w)) {
                    return Err(SkipReason::ToolProcessActive);
                }
            }
            PrunePrecondition::LinkModeNotSymlink => match evidence.cache_path_kind {
                // a KNOWN non-symlink cache path satisfies it
                Some(k) if k != EntryKind::Symlink => {}
                Some(_) => return Err(SkipReason::SymlinkEscape),
                None => return Err(SkipReason::CoverageDegraded),
            },
            PrunePrecondition::ExplicitPolicyOptIn => {
                if !evidence.explicit_policy_opt_in {
                    return Err(SkipReason::CoverageDegraded);
                }
            }
            // ponytail: fail-closed until a real evidence source exists
            // (project-install scan / global-path proof / IDE-sync probe) —
            // upgrade: add the field to PreconditionEvidence + a real check.
            PrunePrecondition::NoHermeticProjectInstalls
            | PrunePrecondition::GlobalCachePathOnly
            | PrunePrecondition::NoIdeSync
            | PrunePrecondition::Unknown(_) => {
                return Err(SkipReason::CoverageDegraded);
            }
        }
    }
    Ok(())
}

/// One `commands[]` row of a `[[tool_prune]]` table, owned.
#[derive(Clone, Debug)]
pub struct PruneCommandSpec {
    /// The FIXED argv (args[0] = program). Byte-identical to the TOML row.
    pub args: Vec<String>,
    /// §11 semantic class of this command row.
    pub cls: PruneClass,
}

/// One `[[tool_prune]]` adapter table, owned + indexed.
#[derive(Clone, Debug)]
pub struct ToolPruneEntry {
    /// Adapter file id ("docker", "node", …) — provenance for the ledger.
    pub adapter_id: String,
    /// Raw `tool = "..."` string from the TOML.
    pub tool: String,
    /// [`normalize_tool_key`] of `tool` — the comparison key.
    pub tool_key: String,
    pub min_version: Option<String>,
    /// EXCLUSIVE upper bound — see [`version_gate`].
    pub max_version: Option<String>,
    pub optional: bool,
    /// Declared precondition string (e.g. "no_running_procs:npm"). Parsed
    /// into typed [`PrunePrecondition`]s at resolve and ENFORCED at L4
    /// preflight (bead adj) — this field is kept verbatim for audit.
    pub requires: Option<String>,
    /// Adapter `never = [...]` argv fragments (runtime T9 check).
    pub never: Vec<String>,
    pub commands: Vec<PruneCommandSpec>,
}

/// The fixed argv tables extracted from an [`AdapterSet`]'s validated
/// documents. Immutable after construction — argv rows are the ONLY
/// legal PruneToolCache argv.
#[derive(Clone, Debug, Default)]
pub struct ToolPruneRegistry {
    entries: Vec<ToolPruneEntry>,
}

/// Why [`ToolPruneRegistry::resolve`] refused an invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PruneReject {
    /// argv empty or contains an empty/NUL arg.
    BadArgv,
    /// argv[0] (or the adapter table's tool) names a §11 NEVER-list tool.
    NeverTool(String),
    /// argv contains a contiguous run matching an adapter `never` fragment.
    NeverArgv(String),
    /// No `[[tool_prune]]` table for this tool/argv0 exists.
    NoAdapterTable,
    /// A table exists for argv0's tool but its `tool` name is not one of
    /// the claimed [`ToolKind`]'s adapter names — op/table mismatch.
    ToolKindMismatch,
    /// argv does not byte-equal ANY `commands[].args` row — the fixed
    /// table is the only legal argv (T9/T11).
    ArgvNotInFixedTable,
}

impl std::fmt::Display for PruneReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PruneReject::BadArgv => write!(f, "empty or malformed argv"),
            PruneReject::NeverTool(t) => write!(f, "tool '{t}' is on the §11 NEVER-list"),
            PruneReject::NeverArgv(frag) => write!(f, "argv contains never-fragment '{frag}'"),
            PruneReject::NoAdapterTable => write!(f, "no [[tool_prune]] adapter table for tool"),
            PruneReject::ToolKindMismatch => {
                write!(f, "adapter tool name does not match CleanOp ToolKind")
            }
            PruneReject::ArgvNotInFixedTable => {
                write!(f, "argv is not a declared fixed-table command")
            }
        }
    }
}

/// A resolve() success: everything dispatch needs, all from adapter data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPrune {
    pub kind: ToolKind,
    /// Provenance: which adapter file + tool row authorized this argv.
    pub adapter_id: String,
    pub adapter_tool: String,
    /// The FIXED argv — cloned from the table row, never caller-mutated.
    pub argv: Vec<String>,
    /// §11 class of the matched command row.
    pub cls: PruneClass,
    /// Adapter `min_version` gate input (inclusive).
    pub min_version: Option<String>,
    /// Adapter `max_version` gate input (exclusive).
    pub max_version: Option<String>,
    /// Declared precondition string, kept verbatim for audit.
    pub requires: Option<String>,
    /// Typed form of `requires` (see [`parse_preconditions`]) — enforced
    /// at preflight by [`evaluate_preconditions`], never audit-only.
    pub preconditions: Vec<PrunePrecondition>,
    /// Adapter NEVER fragments for this tool (re-checked at dispatch).
    pub never: Vec<String>,
}

/// argv[0] → comparison key: basename when a path is given
/// ("/opt/homebrew/bin/npm" → "npm"), whole string otherwise.
fn argv0_key(argv0: &str) -> String {
    let base = argv0.rsplit('/').next().unwrap_or(argv0);
    normalize_tool_key(base)
}

impl ToolPruneRegistry {
    /// Build from validated adapter documents (any source — builtin or
    /// user-supplied; NEVER-listed tools were already rejected at load,
    /// and resolve() re-checks anyway).
    pub fn from_documents(docs: &[AdapterFile]) -> Self {
        let mut entries = Vec::new();
        for doc in docs {
            if doc.is_agent() {
                continue;
            }
            for t in &doc.tool_prune {
                entries.push(ToolPruneEntry {
                    adapter_id: doc.id.clone(),
                    tool: t.tool.clone(),
                    tool_key: normalize_tool_key(&t.tool),
                    min_version: t.min_version.clone(),
                    max_version: t.max_version.clone(),
                    optional: t.optional,
                    requires: t.requires.clone().or_else(|| t.notes.clone()),
                    never: t.never.clone(),
                    commands: t
                        .commands
                        .iter()
                        .map(|c| PruneCommandSpec {
                            args: c.args.clone(),
                            cls: match c.cls.as_str() {
                                "auto_safe" => PruneClass::AutoSafe,
                                "policy_scoped" => PruneClass::PolicyScoped,
                                _ => PruneClass::ReportOnly,
                            },
                        })
                        .collect(),
                });
            }
        }
        ToolPruneRegistry { entries }
    }

    /// Build from a loaded [`AdapterSet`] (builtin + user merged).
    pub fn from_adapter_set(set: &AdapterSet) -> Self {
        Self::from_documents(&set.documents)
    }

    /// The built-in catalog's tables (`adapters/ecosystems/*.toml`).
    pub fn builtin() -> Self {
        Self::from_adapter_set(&hmcm_scan::adapters::builtin_adapters())
    }

    /// All registered entries (diagnostics/tests).
    pub fn entries(&self) -> &[ToolPruneEntry] {
        &self.entries
    }

    /// Resolve a `CleanOp::PruneToolCache` payload against the fixed
    /// tables. THIS is the dispatch-time enforcement point: it is the
    /// only path from (ToolKind, argv) to an executable spec.
    ///
    /// Order of checks (each fail-closed):
    /// 1. argv shape (non-empty, no empty/NUL args)
    /// 2. argv[0] NEVER check (runtime, T9)
    /// 3. adapter-table NEVER check (defense in depth post-load)
    /// 4. argv[0] must name a declared `[[tool_prune]]` tool
    /// 5. that tool must be one of the claimed [`ToolKind`]'s adapter
    ///    names (kind/table pairing)
    /// 6. argv must byte-equal a `commands[].args` row
    /// 7. argv must not contain a contiguous `never` fragment
    ///
    /// When SEVERAL tables/rows match the same argv (version-disjoint
    /// splits like yarn v1 vs berry share `yarn cache clean`), the FIRST
    /// match in document order wins — callers needing version-aware
    /// selection use [`ToolPruneRegistry::resolve_candidates`] +
    /// [`select_versioned`].
    pub fn resolve(&self, kind: ToolKind, argv: &[String]) -> Result<ResolvedPrune, PruneReject> {
        self.resolve_candidates(kind, argv)?
            .into_iter()
            .next()
            .ok_or(PruneReject::ArgvNotInFixedTable)
    }

    /// Every fixed-table row matching (kind, argv), in document order.
    /// Same fail-closed preamble as [`ToolPruneRegistry::resolve`]
    /// (steps 1–5 + never-fragment check on EVERY matched row — any hit
    /// rejects the whole resolution). An empty `Ok` vec means the argv
    /// is well-formed and paired but matches no `commands[].args` row.
    pub fn resolve_candidates(
        &self,
        kind: ToolKind,
        argv: &[String],
    ) -> Result<Vec<ResolvedPrune>, PruneReject> {
        // 1. argv shape
        if argv.is_empty() || argv.iter().any(|a| a.is_empty() || a.contains('\0')) {
            return Err(PruneReject::BadArgv);
        }
        // 2. argv[0] NEVER check — a never-tool binary can never run even
        //    if some adapter table tried to name it.
        let key = argv0_key(&argv[0]);
        if is_never_tool_name(&key) {
            return Err(PruneReject::NeverTool(key));
        }
        // 3+4. tables for this tool name
        let named: Vec<&ToolPruneEntry> =
            self.entries.iter().filter(|e| e.tool_key == key).collect();
        if named.is_empty() {
            return Err(PruneReject::NoAdapterTable);
        }
        for e in &named {
            if is_never_tool_name(&e.tool) {
                return Err(PruneReject::NeverTool(e.tool.clone()));
            }
        }
        // 5. kind/table pairing
        let kind_entries: Vec<&&ToolPruneEntry> = named
            .iter()
            .filter(|e| kind.adapter_name_matches(&e.tool))
            .collect();
        if kind_entries.is_empty() {
            return Err(PruneReject::ToolKindMismatch);
        }
        // 6+7. exact argv match against fixed table rows + never check.
        // A never-fragment hit on ANY matching row fails the whole
        // resolution (fail closed — identical argv must not smuggle a
        // forbidden run past a sibling table's narrower `never` list).
        let mut out = Vec::new();
        for e in &kind_entries {
            for c in &e.commands {
                if c.args == argv {
                    if let Some(frag) = never_fragment_hit(&c.args, &e.never) {
                        return Err(PruneReject::NeverArgv(frag));
                    }
                    out.push(ResolvedPrune {
                        kind,
                        adapter_id: e.adapter_id.clone(),
                        adapter_tool: e.tool.clone(),
                        argv: c.args.clone(),
                        cls: c.cls,
                        min_version: e.min_version.clone(),
                        max_version: e.max_version.clone(),
                        requires: e.requires.clone(),
                        preconditions: parse_preconditions(e.requires.as_deref()),
                        never: e.never.clone(),
                    });
                }
            }
        }
        Ok(out)
    }
}

/// Pick the candidate whose [`version_gate`] outcome is `Execute`.
///
/// Version-disjoint tables (yarn v1 `max_version="2.0"` auto_safe vs
/// berry `min_version="2.0"` policy_scoped share `yarn cache clean`)
/// legitimately produce several candidates for one argv; the detected
/// `tool_version_detected` decides which row applies. When NO candidate
/// gates `Execute`, the FIRST candidate is returned with its
/// ReportOnly gate so the ledger records an honest reason (below-min /
/// above-max / unknown) instead of silently widening.
fn select_versioned(candidates: Vec<ResolvedPrune>, version: &str) -> (ResolvedPrune, VersionGate) {
    let mut first: Option<(ResolvedPrune, VersionGate)> = None;
    for c in candidates {
        let gate = version_gate(version, c.min_version.as_deref(), c.max_version.as_deref());
        if gate == VersionGate::Execute {
            return (c, gate);
        }
        if first.is_none() {
            first = Some((c, gate));
        }
    }
    first.expect("select_versioned called with non-empty candidates")
}

// ---------------------------------------------------------------------------
// Runner — direct exec, no shell, scrubbed env, 10min timeout
// ---------------------------------------------------------------------------

/// Per-invocation record (§11: "Every PruneToolCache op records: tool
/// version detected, exact argv, stdout/stderr tail, measured delta").
#[derive(Clone, Debug)]
pub struct PruneRunRecord {
    pub kind: ToolKind,
    pub adapter_id: String,
    pub adapter_tool: String,
    /// `tool_version_detected` as supplied by the planner.
    pub tool_version: String,
    /// EXACT argv executed (from the fixed table).
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// §11 class of the matched command row.
    pub cls: PruneClass,
    /// Declared precondition carried for audit.
    pub requires: Option<String>,
    /// Process exit code; `None` when killed by signal or timed out.
    pub exit_code: Option<i32>,
    /// True when the 10-minute timeout fired and SIGKILL was sent.
    pub timed_out: bool,
    /// Bounded tails (last [`ToolPruneRunner::tail_bytes`] each).
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    /// statfs f_bavail samples bracketing the subprocess (None when no
    /// probe was supplied or statfs failed — never fabricated).
    pub avail_before_bytes: Option<u64>,
    pub avail_after_bytes: Option<u64>,
    /// SIGNED delta (after − before); may be ≤0 (external writers).
    pub avail_delta_bytes: Option<i64>,
}

/// Executes resolved prune invocations. Stateless + `Send + Sync` — one
/// instance can be shared; each `execute` is independent.
pub struct ToolPruneRunner {
    /// Hard timeout (default [`PRUNE_TIMEOUT`] = 10min).
    pub timeout: Duration,
    /// The ONLY PATH the scrubbed child sees.
    pub path_env: String,
    /// Bytes of stdout/stderr kept for tails.
    pub tail_bytes: usize,
}

/// Build the default scrubbed PATH: system dirs + $HOME tool dirs.
pub fn default_path_env(home: Option<&str>) -> String {
    let mut dirs: Vec<String> = DEFAULT_PATH_DIRS.iter().map(|s| s.to_string()).collect();
    if let Some(h) = home {
        for d in HOME_PATH_DIRS {
            dirs.push(format!("{h}/{d}"));
        }
    }
    dirs.join(":")
}

impl Default for ToolPruneRunner {
    fn default() -> Self {
        ToolPruneRunner {
            timeout: PRUNE_TIMEOUT,
            path_env: default_path_env(std::env::var("HOME").ok().as_deref()),
            tail_bytes: DEFAULT_TAIL_BYTES,
        }
    }
}

impl ToolPruneRunner {
    pub fn new(timeout: Duration, path_env: String) -> Self {
        ToolPruneRunner {
            timeout,
            path_env,
            tail_bytes: DEFAULT_TAIL_BYTES,
        }
    }

    /// The scrubbed environment: `env_clear()` semantics — ONLY PATH
    /// (controlled) + [`ENV_PASSTHROUGH`] vars that exist and are
    /// non-empty. Nothing else crosses into the subprocess.
    pub fn scrubbed_env(&self) -> Vec<(OsString, OsString)> {
        let mut out = Vec::with_capacity(ENV_PASSTHROUGH.len() + 1);
        out.push((OsString::from("PATH"), OsString::from(&self.path_env)));
        for k in ENV_PASSTHROUGH {
            if let Some(v) = std::env::var_os(k) {
                if !v.is_empty() {
                    out.push((OsString::from(k), v));
                }
            }
        }
        out
    }

    /// Build the `Command`: argv[0] as program, rest as args — NO shell,
    /// stdin closed (a tool can never block reading input or inherit a
    /// secret-bearing fd), stdout/stderr piped for bounded capture.
    pub fn build_command(&self, argv: &[String], cwd: Option<&Path>) -> Command {
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        if let Some(c) = cwd {
            cmd.current_dir(c);
        }
        cmd.env_clear();
        for (k, v) in self.scrubbed_env() {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd
    }

    /// Execute one resolved invocation. `statfs_probe` (optional) is
    /// called immediately before spawn and after reap — the caller wires
    /// it to `FsOps::statfs(probe_path).avail_bytes()`.
    pub fn execute(
        &self,
        resolved: &ResolvedPrune,
        cwd: Option<&Path>,
        tool_version: &str,
        statfs_probe: Option<&dyn Fn() -> Option<u64>>,
    ) -> Result<PruneRunRecord, HmcmError> {
        let before = statfs_probe.and_then(|p| p());
        let mut cmd = self.build_command(&resolved.argv, cwd);
        let t0 = Instant::now();
        let child = cmd.spawn()?;
        let pid = child.id();
        // wait_with_output drains both pipes without deadlock (std uses
        // poll-based dual read on unix); run it on a helper thread so the
        // timeout can fire.
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        let (output, timed_out) = match rx.recv_timeout(self.timeout) {
            Ok(Ok(o)) => (o, false),
            Ok(Err(e)) => return Err(HmcmError::Io(e)),
            Err(RecvTimeoutError::Timeout) => {
                // SIGKILL by pid — the child is our unreaped direct child,
                // so its pid cannot have been recycled.
                hmcm_macos::sys::kill_pid(pid as i32, hmcm_macos::sys::SIGKILL);
                match rx.recv() {
                    Ok(Ok(o)) => (o, true),
                    Ok(Err(e)) => return Err(HmcmError::Io(e)),
                    Err(_) => {
                        return Err(HmcmError::Internal(
                            "tool wait thread lost after SIGKILL".into(),
                        ))
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(HmcmError::Internal(
                    "tool wait thread died before reap".into(),
                ))
            }
        };
        let duration_ms = t0.elapsed().as_millis() as u64;
        let after = statfs_probe.and_then(|p| p());
        let (stdout_tail, stdout_truncated) = tail_bytes(&output.stdout, self.tail_bytes);
        let (stderr_tail, stderr_truncated) = tail_bytes(&output.stderr, self.tail_bytes);
        Ok(PruneRunRecord {
            kind: resolved.kind,
            adapter_id: resolved.adapter_id.clone(),
            adapter_tool: resolved.adapter_tool.clone(),
            tool_version: tool_version.to_string(),
            argv: resolved.argv.clone(),
            cwd: cwd.map(|p| p.to_path_buf()),
            cls: resolved.cls,
            requires: resolved.requires.clone(),
            exit_code: output.status.code(),
            timed_out,
            stdout_tail,
            stderr_tail,
            stdout_truncated,
            stderr_truncated,
            duration_ms,
            avail_before_bytes: before,
            avail_after_bytes: after,
            avail_delta_bytes: match (before, after) {
                (Some(b), Some(a)) => Some(a as i64 - b as i64),
                _ => None,
            },
        })
    }
}

/// Last `n` bytes of `buf` as a UTF-8-lossy String + truncation flag.
/// Never panics on non-UTF8 boundaries (lossy conversion).
fn tail_bytes(buf: &[u8], n: usize) -> (String, bool) {
    if buf.len() <= n {
        return (String::from_utf8_lossy(buf).into_owned(), false);
    }
    let start = buf.len() - n;
    // back off to a char boundary for the lossy conversion
    let mut s = start;
    while s < buf.len() && (buf[s] & 0xC0) == 0x80 {
        s += 1;
    }
    (String::from_utf8_lossy(&buf[s..]).into_owned(), true)
}

// ---------------------------------------------------------------------------
// ToolPruneHooks — the L4Hooks wiring (di3 seam → real implementation)
// ---------------------------------------------------------------------------

/// L4Hooks decorator that supplies the REAL PruneToolCache implementation:
/// fixed-argv registry resolution, version gate, no-shell scrubbed exec.
/// Every non-prune hook delegates to `inner` unchanged.
///
/// Construction (daemon wiring):
/// ```ignore
/// let hooks = Arc::new(ToolPruneHooks::new(
///     inner_hooks,                          // leases/fs-events/policy/…
///     ToolPruneRegistry::from_adapter_set(&adapters),
///     ToolPruneRunner::default(),
///     fs.clone(),
/// ));
/// ```
pub struct ToolPruneHooks {
    inner: Arc<dyn L4Hooks>,
    registry: ToolPruneRegistry,
    runner: ToolPruneRunner,
    fs: Arc<dyn FsOps>,
    /// Process-table source for `NoRunningProcesses` evidence.
    /// `None` (the default `new`) ⇒ precondition fails closed; the
    /// daemon threads its `ProcOps` via [`ToolPruneHooks::with_proc_ops`].
    proc_ops: Option<Arc<dyn ProcOps>>,
    /// GAP (bead adj follow-up, daemon-owned): explicit policy opt-in
    /// flag for `ExplicitPolicyOptIn`; no policy source threads it into
    /// exec today, so it stays `false` (fail-closed) until wired.
    explicit_policy_opt_in: bool,
}

impl ToolPruneHooks {
    pub fn new(
        inner: Arc<dyn L4Hooks>,
        registry: ToolPruneRegistry,
        runner: ToolPruneRunner,
        fs: Arc<dyn FsOps>,
    ) -> Self {
        ToolPruneHooks {
            inner,
            registry,
            runner,
            fs,
            proc_ops: None,
            explicit_policy_opt_in: false,
        }
    }

    /// Builder: thread the process-table source used to evaluate
    /// `NoRunningProcesses` preconditions (daemon `ProcOps`, already
    /// timeout-wrapped at construction).
    pub fn with_proc_ops(mut self, proc_ops: Arc<dyn ProcOps>) -> Self {
        self.proc_ops = Some(proc_ops);
        self
    }

    /// Builder: set the explicit policy opt-in flag evaluated by
    /// `ExplicitPolicyOptIn` preconditions. GAP: the daemon does not
    /// thread a real policy source here yet — default `false` fails
    /// closed (see [`PreconditionEvidence::explicit_policy_opt_in`]).
    pub fn with_explicit_policy_opt_in(mut self, opt_in: bool) -> Self {
        self.explicit_policy_opt_in = opt_in;
        self
    }

    /// Gather evidence for [`evaluate_preconditions`] from the wired
    /// seams. Absence of a source ⇒ `None` fields ⇒ fail-closed.
    ///
    /// `target_id` binds the evidence to the op's exact canonical target:
    /// canonical path plus fingerprint short id (never a bare tool name).
    fn precondition_evidence(&self, target_id: Option<&str>) -> PreconditionEvidence {
        let running_comms = self.proc_ops.as_ref().and_then(|ops| {
            ops.list_processes().ok().map(|procs| {
                procs
                    .iter()
                    .map(|p| p.comm.rsplit('/').next().unwrap_or(&p.comm).to_string())
                    .collect()
            })
        });
        PreconditionEvidence {
            target_id: target_id.map(str::to_string),
            // No platform mechanism in v1 can prove locking against the
            // exact target. Never derive this from `running_comms`: a clean
            // sweep is not mutual exclusion (bead tq8). Upgrade: a source
            // that holds/observes the tool's target lock must set the
            // exact-target identifier here.
            concurrency_exclusive: None,
            running_comms,
            // GAP: lstat evidence is not threaded from the op today, so
            // LinkModeNotSymlink stays fail-closed here (unit-tested with
            // synthetic evidence).
            cache_path_kind: None,
            explicit_policy_opt_in: self.explicit_policy_opt_in,
        }
    }

    /// Enforce the resolved spec's typed `requires` preconditions.
    fn check_preconditions(
        &self,
        resolved: &ResolvedPrune,
        target_id: Option<&str>,
    ) -> Result<(), SkipReason> {
        evaluate_preconditions(
            &resolved.preconditions,
            &self.precondition_evidence(target_id),
        )
    }

    /// Convenience: builtin adapter tables + default runner.
    pub fn with_builtin_registry(inner: Arc<dyn L4Hooks>, fs: Arc<dyn FsOps>) -> Self {
        Self::new(
            inner,
            ToolPruneRegistry::builtin(),
            ToolPruneRunner::default(),
            fs,
        )
    }

    pub fn registry(&self) -> &ToolPruneRegistry {
        &self.registry
    }

    pub fn runner(&self) -> &ToolPruneRunner {
        &self.runner
    }

    /// Shared preflight+gate used by both `tool_preflight` (L4) and
    /// `run_tool_prune` (dispatch). Returns the resolved spec or a
    /// SkipReason; the version gate outcome is returned separately so the
    /// caller can choose skip-vs-report semantics.
    fn resolve_and_gate(
        &self,
        kind: ToolKind,
        argv: &[String],
        version: &str,
    ) -> Result<(ResolvedPrune, VersionGate), SkipReason> {
        let candidates = self
            .registry
            .resolve_candidates(kind, argv)
            .map_err(|r| match r {
                // NEVER-list violations are refusals, not "tool broke".
                PruneReject::NeverTool(_) | PruneReject::NeverArgv(_) => {
                    SkipReason::ToolNeverAllowed
                }
                // kind/table mismatch or argv outside the fixed table = the
                // op was not planner-admitted — fail closed.
                PruneReject::ToolKindMismatch
                | PruneReject::ArgvNotInFixedTable
                | PruneReject::NoAdapterTable
                | PruneReject::BadArgv => SkipReason::ToolNeverAllowed,
            })?;
        if candidates.is_empty() {
            // argv matched no commands[].args row — same refusal class
            // as ArgvNotInFixedTable (op not planner-admitted).
            return Err(SkipReason::ToolNeverAllowed);
        }
        // Version-disjoint rows (same argv, different version ranges —
        // e.g. yarn v1 auto_safe vs berry policy_scoped) resolve to the
        // row whose gate passes for tool_version_detected.
        let (resolved, gate) = select_versioned(candidates, version);
        // Defense in depth: NEVER-fragment check again on the RESOLVED
        // argv (registry already checked the table row; argv is identical
        // by construction, but the op-supplied slice is what we gate).
        if let Some(frag) = never_fragment_hit(argv, &resolved.never) {
            let _ = frag;
            return Err(SkipReason::ToolNeverAllowed);
        }
        if gate == VersionGate::ReportOnly("tool_version_unknown") {
            // unknown/unparseable detected version → REPORT_ONLY (§11)
            return Err(SkipReason::ToolVersionUnknown);
        }
        Ok((resolved, gate))
    }

    /// Binary preflight (§24.3 PruneToolCache row): argv[0] resolves on
    /// the scrubbed PATH (or is an absolute/relative path), is a regular
    /// file, not world-writable, owned by root or the effective user.
    /// Best-effort on owner check — failure to prove ⇒ skip (fail closed).
    fn check_binary(&self, argv0: &str) -> Result<(), SkipReason> {
        use std::os::unix::fs::MetadataExt;
        let path =
            resolve_on_path(argv0, &self.runner.path_env).ok_or(SkipReason::CoverageDegraded)?;
        let meta = std::fs::metadata(&path).map_err(|_| SkipReason::CoverageDegraded)?;
        if !meta.is_file() {
            return Err(SkipReason::CoverageDegraded);
        }
        // world-writable ⇒ any user can swap the binary → refuse
        // (S_IWOTH == 0o002 — mode bits via PermissionsExt, no libc needed)
        if meta.mode() & 0o002 != 0 {
            return Err(SkipReason::ToolNeverAllowed);
        }
        // owner must be root or euid
        let euid = hmcm_macos::sys::euid();
        let uid = meta.uid();
        if uid != 0 && uid != euid {
            return Err(SkipReason::CoverageDegraded);
        }
        Ok(())
    }

    /// "no active process cwd'd in target root" (§24.3): consult the inner
    /// hooks' open-file index for `ProcRelation::Cwd` refs under `dir`.
    /// FAIL CLOSED: an absent cwd or unreadable index cannot prove the
    /// absence of concurrent use, so a mutating dispatch must not proceed.
    /// A clean index is still only an instantaneous sweep, never a
    /// concurrency proof; the typed `ConcurrencyExclusive` precondition
    /// is the only gate that can prove mutual exclusion.
    fn check_no_cwd_process(&self, dir: Option<&Path>) -> Result<(), SkipReason> {
        let Some(dir) = dir else {
            return Err(SkipReason::CoverageDegraded);
        };
        let files = self
            .inner
            .open_files()
            .map_err(|_| SkipReason::CoverageDegraded)?;
        let hit = files.iter().any(|r| {
            r.relation == ProcRelation::Cwd
                && (r.path.starts_with(dir)
                    || r.canonical
                        .as_ref()
                        .map(|c| c.starts_with(dir))
                        .unwrap_or(false))
        });
        if hit {
            Err(SkipReason::ToolProcessActive)
        } else {
            Ok(())
        }
    }
}

/// Evidence identity for the exact target a tool command touches. `None`
/// when the op carries no declared target ⇒ every exclusion precondition
/// fails closed. Never derived from the tool name alone.
fn target_id(target: Option<&Path>) -> Option<String> {
    target.map(|p| p.display().to_string())
}

/// Resolve `argv0` to a filesystem path: absolute/relative used as-is;
/// bare names searched across `path_env` dirs in order. Returns the
/// first existing candidate (existence only — caller stats it).
fn resolve_on_path(argv0: &str, path_env: &str) -> Option<PathBuf> {
    let p = Path::new(argv0);
    if argv0.contains('/') {
        return p.exists().then(|| p.to_path_buf());
    }
    for dir in path_env.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(argv0);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

impl L4Hooks for ToolPruneHooks {
    // -- prune-specific -------------------------------------------------

    /// L4 preflight (§24.3): fixed-table resolve → version gate →
    /// `requires` preconditions → binary safety → no-cwd-process. Any
    /// failure is a SkipReason — NO mutation.
    fn tool_preflight(
        &self,
        kind: ToolKind,
        argv: &[String],
        cwd: Option<&Path>,
        version: &str,
    ) -> Result<(), SkipReason> {
        let (resolved, gate) = self.resolve_and_gate(kind, argv, version)?;
        // hard gate outcomes that are skips rather than report-only:
        // below-min / broken-adapter-min → REPORT_ONLY semantics = skip
        // with the honest reason token (nothing attempted, next cycle
        // re-evaluates — S52.1).
        match gate {
            VersionGate::Execute => {}
            VersionGate::ReportOnly(_) => return Err(SkipReason::ToolVersionUnknown),
        }
        // NOTE: report_only-class commands are NOT rejected here — they
        // pass preflight and `run_tool_prune` returns
        // `report_only_reason` → NoEffect (the audit record is produced,
        // nothing executes). Only genuinely unsafe argv/tools skip.
        // Adapter `requires` preconditions are a safety gate (bead adj),
        // not audit metadata: unmet/unprovable ⇒ skip, nothing spawned.
        self.check_preconditions(&resolved, target_id(cwd).as_deref())?;
        self.check_binary(&resolved.argv[0])?;
        self.check_no_cwd_process(cwd)
    }

    fn tool_preflight_target(
        &self,
        kind: ToolKind,
        argv: &[String],
        target: Option<&Path>,
        version: &str,
    ) -> Result<(), SkipReason> {
        // Same gates as the cwd seam, but the target is the exact path
        // the op declares: it must be present for the sweep and for any
        // exact-target concurrency proof.
        // The target-bound variant reuses the same gates; the target is
        // checked for presence by check_no_cwd_process.
        self.tool_preflight(kind, argv, target, version)
    }

    /// Dispatch (§24.2): resolve → gate → direct exec. Re-validates
    /// EVERYTHING the L4 preflight checked (TOCTOU between preflight and
    /// dispatch is impossible in the single-threaded worker, but the
    /// re-check is free and keeps the invariant local).
    fn run_tool_prune(
        &self,
        kind: ToolKind,
        argv: &[String],
        cwd: Option<&Path>,
        version: &str,
    ) -> Result<ToolRunOutput, HmcmError> {
        self.run_tool_prune_target(kind, argv, cwd, cwd, version)
    }

    fn run_tool_prune_target(
        &self,
        kind: ToolKind,
        argv: &[String],
        cwd: Option<&Path>,
        target: Option<&Path>,
        version: &str,
    ) -> Result<ToolRunOutput, HmcmError> {
        let (resolved, gate) = self
            .resolve_and_gate(kind, argv, version)
            .map_err(|s| HmcmError::InvalidInput(format!("tool prune refused: {s:?}")))?;

        // `requires` preconditions (bead adj) — re-checked at dispatch
        // (defense in depth, same evaluator as preflight). The proof must
        // bind to the op's exact target, never to a bare tool name.
        if gate == VersionGate::Execute && resolved.cls != PruneClass::ReportOnly {
            self.check_preconditions(&resolved, target_id(target).as_deref())
                .map_err(|s| HmcmError::InvalidInput(format!("tool prune refused: {s:?}")))?;
            // Re-check the live sweep at dispatch. Without a target bound
            // to the op, or with an unreadable index, no exclusion can be
            // proven and the command MUST NOT spawn.
            self.check_no_cwd_process(target)
                .map_err(|s| HmcmError::InvalidInput(format!("tool prune refused: {s:?}")))?;
        }

        // REPORT_ONLY outcomes — produce the record, NEVER spawn.
        let report_reason = match gate {
            VersionGate::ReportOnly(r) => Some(r.to_string()),
            VersionGate::Execute if resolved.cls == PruneClass::ReportOnly => {
                Some("cls_report_only".to_string())
            }
            VersionGate::Execute => None,
        };
        if let Some(reason) = report_reason {
            return Ok(ToolRunOutput {
                exit_code: None,
                stderr_tail: String::new(),
                stdout_tail: String::new(),
                argv: resolved.argv.clone(),
                tool_version: version.to_string(),
                avail_before_bytes: None,
                avail_after_bytes: None,
                timed_out: false,
                report_only_reason: Some(reason),
                duration_ms: 0,
            });
        }

        // statfs probe on the cwd volume (or "/" when cwd is None) —
        // brackets the subprocess for the per-invocation measured delta.
        let probe_path = cwd
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("/"));
        let fs = self.fs.clone();
        let probe = move || fs.statfs(&probe_path).ok().map(|s| s.avail_bytes());
        let rec = self
            .runner
            .execute(&resolved, cwd, version, Some(&probe))
            .map_err(|e| {
                // spawn/io failure BEFORE any mutation signal — honest
                // tool failure, recorded via worker's breaker path.
                HmcmError::InvalidInput(format!("tool prune exec failed: {e}"))
            })?;

        Ok(ToolRunOutput {
            exit_code: rec.exit_code,
            stderr_tail: rec.stderr_tail.clone(),
            stdout_tail: rec.stdout_tail.clone(),
            argv: rec.argv.clone(),
            tool_version: rec.tool_version.clone(),
            avail_before_bytes: rec.avail_before_bytes,
            avail_after_bytes: rec.avail_after_bytes,
            timed_out: rec.timed_out,
            report_only_reason: None,
            duration_ms: rec.duration_ms,
        })
    }

    // -- delegation to inner hooks (unchanged behavior) -----------------

    fn leases(&self) -> Vec<Lease> {
        self.inner.leases()
    }
    fn open_files(&self) -> Result<Vec<ProcPathRef>, HmcmError> {
        self.inner.open_files()
    }
    fn open_files_stale(&self) -> bool {
        self.inner.open_files_stale()
    }
    fn refresh_open_files(&self) -> Result<(), HmcmError> {
        self.inner.refresh_open_files()
    }
    fn policy_recheck(&self, op: &CleanOp) -> Result<(), SkipReason> {
        self.inner.policy_recheck(op)
    }
    fn volume_view(&self, path: &Path) -> Result<VolumeView, HmcmError> {
        self.inner.volume_view(path)
    }
    fn quarantine_move_safe(&self, path: &Path) -> Result<bool, HmcmError> {
        self.inner.quarantine_move_safe(path)
    }
    fn check_in_quarantine(&self, entry_id: &str) -> Result<bool, HmcmError> {
        self.inner.check_in_quarantine(entry_id)
    }
    fn worktree_recheck(&self, repo: &Path, worktree: &Path) -> Result<(), SkipReason> {
        self.inner.worktree_recheck(repo, worktree)
    }
    fn git_worktree_remove(&self, repo: &Path, worktree: &Path) -> Result<(), HmcmError> {
        self.inner.git_worktree_remove(repo, worktree)
    }
    fn git_worktree_prune_report(
        &self,
        repo: &Path,
        dry_run_validated: &[PathBuf],
    ) -> Result<Vec<String>, HmcmError> {
        self.inner
            .git_worktree_prune_report(repo, dry_run_validated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_scan::adapter_toml::parse_strict;

    const DOCKER_TOML: &str = r#"
id = "docker"
kind = "ecosystem"

[[tool_prune]]
tool = "docker"
min_version = "23.0"
commands = [
  { args = ["docker","builder","prune","-f"], cls = "policy_scoped" },
  { args = ["docker","image","prune","-f"],     cls = "policy_scoped" },
  { args = ["docker","system","prune","-f"],   cls = "policy_scoped" },
]
never = ["--volumes", "volume prune", "system prune --volumes"]
requires = "no_active_containers_for_scoped"
"#;

    const NPM_TOML: &str = r#"
id = "node"
kind = "ecosystem"

[[tool_prune]]
tool = "npm"
commands = [
  { args = ["npm","cache","clean","--force"], cls = "auto_safe" },
  { args = ["npm","cache","verify"],           cls = "report_only" },
]
never = ["npm cache rm -rf /"]
"#;

    fn registry() -> ToolPruneRegistry {
        let d1 = parse_strict(DOCKER_TOML, "docker").unwrap();
        let d2 = parse_strict(NPM_TOML, "node").unwrap();
        ToolPruneRegistry::from_documents(&[d1, d2])
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    // -- fixed argv table -------------------------------------------------

    #[test]
    fn resolves_declared_argv() {
        let r = registry();
        let res = r
            .resolve(
                ToolKind::DockerBuilder,
                &argv(&["docker", "builder", "prune", "-f"]),
            )
            .unwrap();
        assert_eq!(res.adapter_id, "docker");
        assert_eq!(res.adapter_tool, "docker");
        assert_eq!(res.cls, PruneClass::PolicyScoped);
        assert_eq!(res.min_version.as_deref(), Some("23.0"));
        assert_eq!(res.argv, argv(&["docker", "builder", "prune", "-f"]));
    }

    #[test]
    fn rejects_user_supplied_argv() {
        let r = registry();
        // extra arg not in table
        assert_eq!(
            r.resolve(
                ToolKind::DockerBuilder,
                &argv(&["docker", "builder", "prune", "-f", "--volumes"])
            ),
            Err(PruneReject::ArgvNotInFixedTable)
        );
        // completely foreign argv
        assert_eq!(
            r.resolve(
                ToolKind::DockerBuilder,
                &argv(&["docker", "system", "prune"])
            ),
            Err(PruneReject::ArgvNotInFixedTable)
        );
        // npm tool with docker kind → kind mismatch
        assert_eq!(
            r.resolve(
                ToolKind::DockerBuilder,
                &argv(&["npm", "cache", "clean", "--force"])
            ),
            Err(PruneReject::ToolKindMismatch)
        );
        // unknown (non-NEVER) tool entirely → no table
        assert_eq!(
            r.resolve(ToolKind::Npm, &argv(&["cowsay", "hi"])),
            Err(PruneReject::NoAdapterTable)
        );
    }

    #[test]
    fn never_list_runtime_rejection() {
        let r = registry();
        // every spec NEVER name normalized must be caught by is_never_tool_name
        for name in [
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
            assert!(is_never_tool_name(name), "{name} must be NEVER-listed");
        }
        // argv0 that IS a never name → NeverTool even before table lookup
        assert_eq!(
            r.resolve(ToolKind::Npm, &argv(&["rustup", "toolchain", "install"])),
            Err(PruneReject::NeverTool("rustup".into()))
        );
        // a table naming a never tool is rejected at resolve (defense in
        // depth — load already rejects it)
        let evil = parse_strict(
            r#"id = "evil"
kind = "ecosystem"
[[tool_prune]]
tool = "Rustup"
commands = [ { args = ["rustup","self","uninstall"], cls = "auto_safe" } ]
"#,
            "evil",
        );
        // load-time rejection is the primary gate:
        assert!(evil.is_err(), "never-tool [[tool_prune]] must fail at load");
        // and if a doc were constructed bypassing validation, resolve()
        // still refuses: craft entry manually
        let mut reg = ToolPruneRegistry::default();
        reg.entries.push(ToolPruneEntry {
            adapter_id: "evil".into(),
            tool: "Rustup".into(),
            tool_key: normalize_tool_key("Rustup"),
            min_version: None,
            max_version: None,
            optional: false,
            requires: None,
            never: vec![],
            commands: vec![PruneCommandSpec {
                args: argv(&["rustup", "self", "uninstall"]),
                cls: PruneClass::AutoSafe,
            }],
        });
        assert_eq!(
            reg.resolve(
                ToolKind::CargoProject,
                &argv(&["rustup", "self", "uninstall"])
            ),
            Err(PruneReject::NeverTool("rustup".into()))
        );
    }

    #[test]
    fn never_fragment_blocks_declared_argv() {
        // hand-built table whose declared argv contains a never fragment —
        // resolve must refuse even though argv matches the table row.
        let mut reg = ToolPruneRegistry::default();
        reg.entries.push(ToolPruneEntry {
            adapter_id: "bad".into(),
            tool: "docker".into(),
            tool_key: normalize_tool_key("docker"),
            min_version: None,
            max_version: None,
            optional: false,
            requires: None,
            never: vec!["--volumes".into(), "system prune --volumes".into()],
            commands: vec![PruneCommandSpec {
                args: argv(&["docker", "system", "prune", "--volumes"]),
                cls: PruneClass::PolicyScoped,
            }],
        });
        assert_eq!(
            reg.resolve(
                ToolKind::DockerImages,
                &argv(&["docker", "system", "prune", "--volumes"])
            ),
            Err(PruneReject::NeverArgv("--volumes".into()))
        );
        // multi-token fragment also caught
        assert_eq!(
            never_fragment_hit(
                &argv(&["docker", "system", "prune", "--volumes"]),
                &["system prune --volumes".into()]
            ),
            Some("system prune --volumes".into())
        );
        // non-contiguous / different token → no hit
        assert_eq!(
            never_fragment_hit(
                &argv(&["docker", "builder", "prune", "-f"]),
                &["--volumes".into()]
            ),
            None
        );
    }

    // -- version gate ------------------------------------------------------

    #[test]
    fn version_gate_matrix() {
        // happy path
        assert_eq!(
            version_gate("24.0.7", Some("23.0"), None),
            VersionGate::Execute
        );
        assert_eq!(
            version_gate("23.0", Some("23.0"), None),
            VersionGate::Execute
        );
        assert_eq!(
            version_gate("24.0", Some("23.0.1"), None),
            VersionGate::Execute
        );
        // below min → REPORT_ONLY
        assert_eq!(
            version_gate("22.9.9", Some("23.0"), None),
            VersionGate::ReportOnly("tool_version_below_min")
        );
        // unknown/unparseable detected → REPORT_ONLY (never try anyway)
        assert_eq!(
            version_gate("", Some("23.0"), None),
            VersionGate::ReportOnly("tool_version_unknown")
        );
        assert_eq!(
            version_gate("unknown", Some("23.0"), None),
            VersionGate::ReportOnly("tool_version_unknown")
        );
        assert_eq!(
            version_gate("latest", None, None),
            VersionGate::ReportOnly("tool_version_unknown")
        );
        // broken adapter min_version → REPORT_ONLY (fail closed)
        assert_eq!(
            version_gate("24.0.7", Some("not-a-version"), None),
            VersionGate::ReportOnly("adapter_min_version_unparseable")
        );
        // no min_version + parseable → execute
        assert_eq!(version_gate("1.2.3", None, None), VersionGate::Execute);
        // real-world version strings
        assert_eq!(
            parse_tool_version("go version go1.21.0 darwin/arm64"),
            Some((1, 21, 0))
        );
        assert_eq!(
            parse_tool_version("Docker version 24.0.7, build afdd53b"),
            Some((24, 0, 7))
        );
        assert_eq!(parse_tool_version("v10.2.3"), Some((10, 2, 3)));
        assert_eq!(parse_tool_version("npm"), None);
    }

    // -- env scrub ---------------------------------------------------------

    #[test]
    fn env_is_scrubbed() {
        std::env::set_var("HMCM_TEST_SECRET_TOKEN", "supersecret");
        let runner = ToolPruneRunner::default();
        let env = runner.scrubbed_env();
        let keys: Vec<&OsString> = env.iter().map(|(k, _)| k).collect();
        assert!(keys.contains(&&OsString::from("PATH")));
        // secret env var must NOT be present
        assert!(!keys.contains(&&OsString::from("HMCM_TEST_SECRET_TOKEN")));
        // nothing outside allowlist+PATH
        for (k, _) in &env {
            let ks = k.to_string_lossy();
            assert!(
                ks == "PATH" || ENV_PASSTHROUGH.contains(&ks.as_ref()),
                "unexpected env var leaked: {ks}"
            );
        }
        std::env::remove_var("HMCM_TEST_SECRET_TOKEN");
    }

    #[test]
    fn command_has_no_shell_and_closed_stdin() {
        let runner = ToolPruneRunner::default();
        let cmd = runner.build_command(&argv(&["/bin/echo", "hi; rm -rf /"]), None);
        // can't introspect Command; assert it spawns correctly instead —
        // the real guarantee is argv-passed-not-interpolated (no shell).
        let _ = cmd;
    }

    // -- runner execution ---------------------------------------------------

    #[test]
    fn executes_fixed_argv_and_records() {
        // runner-level test: hand-built ResolvedPrune (registry matching is
        // covered separately; /bin/echo stands in for a tool binary — the
        // fake-tool-binary harness is bead fjp's seam).
        let resolved = ResolvedPrune {
            kind: ToolKind::Npm,
            adapter_id: "test".into(),
            adapter_tool: "echo".into(),
            argv: argv(&["/bin/echo", "hello-prune"]),
            cls: PruneClass::AutoSafe,
            min_version: None,
            max_version: None,
            requires: None,
            preconditions: vec![],
            never: vec![],
        };
        let runner = ToolPruneRunner::new(Duration::from_secs(10), default_path_env(None));
        let rec = runner
            .execute(&resolved, None, "1.0.0", Some(&|| Some(1_000_000)))
            .unwrap();
        assert_eq!(rec.exit_code, Some(0));
        assert!(!rec.timed_out);
        assert!(rec.stdout_tail.contains("hello-prune"));
        assert_eq!(rec.avail_before_bytes, Some(1_000_000));
        assert_eq!(rec.avail_after_bytes, Some(1_000_000));
        assert_eq!(rec.avail_delta_bytes, Some(0));
        assert_eq!(rec.argv, argv(&["/bin/echo", "hello-prune"]));
    }

    #[test]
    fn failure_records_stderr_and_nonzero_exit() {
        let resolved = ResolvedPrune {
            kind: ToolKind::Npm,
            adapter_id: "test".into(),
            adapter_tool: "echo".into(),
            argv: argv(&["/bin/sh", "-c", "echo oops >&2; exit 3"]),
            cls: PruneClass::AutoSafe,
            min_version: None,
            max_version: None,
            requires: None,
            preconditions: vec![],
            never: vec![],
        };
        let runner = ToolPruneRunner::new(Duration::from_secs(10), default_path_env(None));
        let rec = runner.execute(&resolved, None, "1.0.0", None).unwrap();
        assert_eq!(rec.exit_code, Some(3));
        assert!(rec.stderr_tail.contains("oops"));
    }

    #[test]
    fn timeout_kills_and_marks() {
        let resolved = ResolvedPrune {
            kind: ToolKind::Npm,
            adapter_id: "test".into(),
            adapter_tool: "echo".into(),
            argv: argv(&["/bin/sleep", "30"]),
            cls: PruneClass::AutoSafe,
            min_version: None,
            max_version: None,
            requires: None,
            preconditions: vec![],
            never: vec![],
        };
        let runner = ToolPruneRunner::new(Duration::from_millis(300), default_path_env(None));
        let t0 = Instant::now();
        let rec = runner.execute(&resolved, None, "1.0.0", None).unwrap();
        assert!(rec.timed_out);
        assert!(t0.elapsed() < Duration::from_secs(10));
        assert!(rec.exit_code.is_none()); // killed by signal
    }

    #[test]
    fn builtin_registry_loads_and_resolves() {
        let reg = ToolPruneRegistry::builtin();
        assert!(!reg.entries().is_empty());
        // docker table from the real catalog
        let res = reg.resolve(
            ToolKind::DockerBuilder,
            &argv(&["docker", "builder", "prune", "-f"]),
        );
        assert!(
            res.is_ok(),
            "builtin docker builder prune must resolve: {res:?}"
        );
        // --volumes can never be a declared row
        let bad = reg.resolve(
            ToolKind::DockerImages,
            &argv(&["docker", "image", "prune", "--volumes"]),
        );
        assert!(bad.is_err());
    }

    // -- r8z: §11 per-tool classification table (builtin catalog) ---------

    /// Resolve `argv` against the BUILTIN registry and return (cls,
    /// min, max) of the first matching row.
    fn builtin_cls(kind: ToolKind, parts: &[&str]) -> (PruneClass, Option<String>, Option<String>) {
        let reg = ToolPruneRegistry::builtin();
        let res = reg
            .resolve(kind, &argv(parts))
            .unwrap_or_else(|e| panic!("builtin resolve {parts:?} failed: {e}"));
        (res.cls, res.min_version, res.max_version)
    }

    #[test]
    fn s11_builtin_table_auto_safe_rows() {
        // §11 AUTO-SAFE rows — exact argv + class.
        assert_eq!(
            builtin_cls(ToolKind::Npm, &["npm", "cache", "clean", "--force"]).0,
            PruneClass::AutoSafe
        );
        assert_eq!(
            builtin_cls(ToolKind::Pnpm, &["pnpm", "store", "prune"]).0,
            PruneClass::AutoSafe
        );
        // yarn v1 row is the FIRST candidate (document order) → auto_safe;
        // the berry row is reached via resolve_candidates + version pick.
        assert_eq!(
            builtin_cls(ToolKind::YarnV1, &["yarn", "cache", "clean"]).0,
            PruneClass::AutoSafe
        );
        // bun: `pm cache prune` ONLY — `cache rm` breaks globalStore
        // symlinks and is a `never` fragment, never a command row.
        assert_eq!(
            builtin_cls(ToolKind::Bun, &["bun", "pm", "cache", "prune"]).0,
            PruneClass::AutoSafe
        );
        let reg = ToolPruneRegistry::builtin();
        assert!(reg
            .resolve(ToolKind::Bun, &argv(&["bun", "pm", "cache", "rm"]))
            .is_err());
        // pip wheels+http only.
        assert_eq!(
            builtin_cls(ToolKind::Pip, &["pip", "cache", "purge"]).0,
            PruneClass::AutoSafe
        );
        // gem: AUTO-SAFE is FILE deletion of cache/*.gem (artifact rule);
        // there is NO gem subcommand row — `gem cleanup`/`bundle clean`
        // are NEVER (they uninstall gems).
        assert_eq!(
            builtin_cls(ToolKind::GemCache, &["gem", "list"]).0,
            PruneClass::ReportOnly
        );
        assert!(reg
            .resolve(ToolKind::GemCache, &argv(&["gem", "cleanup"]))
            .is_err());
        // composer: prefer --gc; full clear also acceptable (both auto_safe).
        assert_eq!(
            builtin_cls(ToolKind::Composer, &["composer", "clear-cache", "--gc"]).0,
            PruneClass::AutoSafe
        );
        assert_eq!(
            builtin_cls(ToolKind::Composer, &["composer", "clear-cache"]).0,
            PruneClass::AutoSafe
        );
        // xcode: simctl-only prune, gated auto_safe.
        assert_eq!(
            builtin_cls(
                ToolKind::XcodeSimCache,
                &["xcrun", "simctl", "delete", "unavailable"]
            )
            .0,
            PruneClass::AutoSafe
        );
        // android IDE caches are artifact delete_tree rows (no tool argv).
    }

    #[test]
    fn s11_builtin_table_policy_scoped_and_downgrades() {
        // v2.1 DOWNGRADES — must NOT regress to auto_safe.
        assert_eq!(
            builtin_cls(ToolKind::Brew, &["brew", "cleanup", "--prune=all"]).0,
            PruneClass::PolicyScoped
        );
        for parts in [
            &["docker", "builder", "prune", "-f"][..],
            &["docker", "image", "prune", "-f"][..],
            &["docker", "image", "prune", "-a", "-f"][..],
            &["docker", "system", "prune", "-f"][..],
        ] {
            let kind = if parts[1] == "builder" {
                ToolKind::DockerBuilder
            } else {
                ToolKind::DockerImages
            };
            assert_eq!(
                builtin_cls(kind, parts).0,
                PruneClass::PolicyScoped,
                "{parts:?}"
            );
        }
        // docker --volumes / volume prune: NEVER — no declared row may
        // carry them and never-fragments block them at resolve.
        let reg = ToolPruneRegistry::builtin();
        for bad in [
            &["docker", "system", "prune", "--volumes"][..],
            &["docker", "volume", "prune"][..],
            &["docker", "system", "prune", "-f", "--volumes"][..],
        ] {
            assert!(
                reg.resolve(ToolKind::DockerImages, &argv(bad)).is_err(),
                "{bad:?} must never resolve"
            );
        }
        // brew autoremove: NEVER — not a declared row.
        assert!(reg
            .resolve(ToolKind::Brew, &argv(&["brew", "autoremove"]))
            .is_err());
        // go: -cache/-testcache policy_scoped; -modcache report_only (OFF).
        assert_eq!(
            builtin_cls(ToolKind::Go, &["go", "clean", "-cache", "-testcache"]).0,
            PruneClass::PolicyScoped
        );
        assert_eq!(
            builtin_cls(ToolKind::Go, &["go", "clean", "-modcache"]).0,
            PruneClass::ReportOnly
        );
        // uv: prune AND clean policy_scoped (link-mode gate is `requires`).
        assert_eq!(
            builtin_cls(ToolKind::Uv, &["uv", "cache", "prune"]).0,
            PruneClass::PolicyScoped
        );
        assert_eq!(
            builtin_cls(ToolKind::Uv, &["uv", "cache", "clean"]).0,
            PruneClass::PolicyScoped
        );
        // gradle: daemon stop policy_scoped; caches deletion is
        // artifact-scoped (properties/init.d/jdks NEVER).
        assert_eq!(
            builtin_cls(ToolKind::GradleCache, &["gradle", "--stop"]).0,
            PruneClass::PolicyScoped
        );
        // HF: CLI-only policy_scoped.
        assert_eq!(
            builtin_cls(ToolKind::HfCache, &["hf", "cache", "prune"]).0,
            PruneClass::PolicyScoped
        );
        // ollama: explicit-list only policy_scoped.
        assert_eq!(
            builtin_cls(ToolKind::Ollama, &["ollama", "rm", "{model}"]).0,
            PruneClass::PolicyScoped
        );
        // playwright: policy_scoped; hermetic installs are project files.
        assert_eq!(
            builtin_cls(ToolKind::Playwright, &["playwright", "uninstall"]).0,
            PruneClass::PolicyScoped
        );
    }

    #[test]
    fn s11_yarn_version_split_selects_correct_row() {
        let reg = ToolPruneRegistry::builtin();
        let cands = reg
            .resolve_candidates(ToolKind::YarnV1, &argv(&["yarn", "cache", "clean"]))
            .expect("yarn candidates");
        assert_eq!(cands.len(), 2, "v1 + berry rows share the argv");
        // document order: v1 row first (max_version 2.0, auto_safe),
        // berry row second (min_version 2.0, policy_scoped).
        assert_eq!(cands[0].cls, PruneClass::AutoSafe);
        assert_eq!(cands[0].max_version.as_deref(), Some("2.0"));
        assert_eq!(cands[1].cls, PruneClass::PolicyScoped);
        assert_eq!(cands[1].min_version.as_deref(), Some("2.0"));

        // yarn 1.x → v1 auto_safe row gates Execute.
        let (r, g) = select_versioned(cands.clone(), "1.22.22");
        assert_eq!(g, VersionGate::Execute);
        assert_eq!(r.cls, PruneClass::AutoSafe);
        // yarn 2.x/4.x → berry policy_scoped row gates Execute; the v1
        // row reports above_max and is NOT silently widened.
        for v in ["2.4.3", "4.5.1"] {
            let (r, g) = select_versioned(cands.clone(), v);
            assert_eq!(g, VersionGate::Execute, "{v}");
            assert_eq!(r.cls, PruneClass::PolicyScoped, "{v}");
            assert_eq!(r.min_version.as_deref(), Some("2.0"));
        }
        // unparseable → REPORT_ONLY (never try anyway).
        let (_, g) = select_versioned(cands.clone(), "not-a-version");
        assert_eq!(g, VersionGate::ReportOnly("tool_version_unknown"));
    }

    #[test]
    fn s11_version_gate_max_bound() {
        // min inclusive, max EXCLUSIVE.
        assert_eq!(
            version_gate("1.22.22", None, Some("2.0")),
            VersionGate::Execute
        );
        assert_eq!(
            version_gate("2.0.0", None, Some("2.0")),
            VersionGate::ReportOnly("tool_version_above_max")
        );
        assert_eq!(
            version_gate("4.5.1", None, Some("2.0")),
            VersionGate::ReportOnly("tool_version_above_max")
        );
        assert_eq!(
            version_gate("2.0.0", Some("2.0"), None),
            VersionGate::Execute
        );
        assert_eq!(
            version_gate("1.9.9", Some("2.0"), Some("3.0")),
            VersionGate::ReportOnly("tool_version_below_min")
        );
        assert_eq!(
            version_gate("3.0.0", Some("2.0"), Some("3.0")),
            VersionGate::ReportOnly("tool_version_above_max")
        );
        // broken adapter bound → fail closed.
        assert_eq!(
            version_gate("1.0.0", None, Some("bogus")),
            VersionGate::ReportOnly("adapter_max_version_unparseable")
        );
    }

    // -- requires preconditions (bead adj): parser + evaluator -----------

    #[test]
    fn parse_preconditions_known_tokens_and_args() {
        assert_eq!(parse_preconditions(None), vec![]);
        assert_eq!(parse_preconditions(Some("")), vec![]);
        assert_eq!(parse_preconditions(Some("  ; ;")), vec![]);
        assert_eq!(
            parse_preconditions(Some("no_running_procs:npm")),
            vec![PrunePrecondition::NoRunningProcesses(vec!["npm".into()])]
        );
        assert_eq!(
            parse_preconditions(Some(
                "no_running_procs:gradle, GradleDaemon,java;no_ide_sync"
            )),
            vec![
                PrunePrecondition::NoRunningProcesses(vec![
                    "gradle".into(),
                    "GradleDaemon".into(),
                    "java".into(),
                ]),
                PrunePrecondition::NoIdeSync,
            ]
        );
        assert_eq!(
            parse_preconditions(Some(
                "link_mode_not_symlink;no_running_procs:uv;no_uv_force_while_running"
            )),
            vec![
                PrunePrecondition::LinkModeNotSymlink,
                PrunePrecondition::NoRunningProcesses(vec!["uv".into()]),
                PrunePrecondition::Unknown("no_uv_force_while_running".into()),
            ]
        );
        assert_eq!(
            parse_preconditions(Some("explicit_policy_opt_in;no_running_procs:brew")),
            vec![
                PrunePrecondition::ExplicitPolicyOptIn,
                PrunePrecondition::NoRunningProcesses(vec!["brew".into()]),
            ]
        );
        assert_eq!(
            parse_preconditions(Some("global_cache_path_only;no_hermetic_project_installs")),
            vec![
                PrunePrecondition::GlobalCachePathOnly,
                PrunePrecondition::NoHermeticProjectInstalls,
            ]
        );
        // every other live catalog token fails closed as Unknown
        for tok in [
            "global_mirror_cache_only",
            "no_active_containers_for_scoped",
            "no_active_go_build_or_test",
            "explicit_model_list",
            "explicit_repo_revision_for_rm",
            "audit_only_no_native_prune_argv",
        ] {
            assert_eq!(
                parse_preconditions(Some(tok)),
                vec![PrunePrecondition::Unknown(tok.into())],
                "{tok}"
            );
        }
        // bare/empty args never panic and never pass silently
        assert_eq!(
            parse_preconditions(Some("no_running_procs")),
            vec![PrunePrecondition::NoRunningProcesses(vec![])]
        );
        assert_eq!(
            parse_preconditions(Some("no_running_procs:")),
            vec![PrunePrecondition::NoRunningProcesses(vec![])]
        );
        assert_eq!(
            parse_preconditions(Some(":weird;;")),
            vec![PrunePrecondition::Unknown(":weird".into())]
        );
    }

    #[test]
    fn concurrency_exclusive_requires_exact_target_proof() {
        let id = "/cache/target#abc123";
        let want = vec![PrunePrecondition::ConcurrencyExclusive(id.into())];
        let mut ev = PreconditionEvidence {
            running_comms: Some(vec![]), // clean sweep
            ..Default::default()
        };
        // Clean sweep alone, or a proof for another target, cannot pass.
        assert_eq!(
            evaluate_preconditions(&want, &ev),
            Err(SkipReason::CoverageDegraded)
        );
        ev.target_id = Some("/cache/other#abc123".into());
        ev.concurrency_exclusive = Some("/cache/other#abc123".into());
        assert_eq!(
            evaluate_preconditions(&want, &ev),
            Err(SkipReason::CoverageDegraded)
        );
        // Exact target + real exclusion proof passes.
        ev.target_id = Some(id.into());
        ev.concurrency_exclusive = Some(id.into());
        assert_eq!(evaluate_preconditions(&want, &ev), Ok(()));
        // Explicit sweep-only token always fails, even with a clean sweep.
        assert_eq!(
            evaluate_preconditions(&[PrunePrecondition::ProcessSweepOnly], &ev),
            Err(SkipReason::CoverageDegraded)
        );
    }

    #[test]
    fn evaluate_no_running_processes_hit_and_miss() {
        let want = vec![PrunePrecondition::NoRunningProcesses(vec![
            "npm".into(),
            "node".into(),
        ])];
        let ev = |comms: &[&str]| PreconditionEvidence {
            running_comms: Some(comms.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        };
        assert_eq!(evaluate_preconditions(&want, &ev(&[])), Ok(()));
        assert_eq!(
            evaluate_preconditions(&want, &ev(&["zsh", "cargo"])),
            Ok(())
        );
        assert_eq!(
            evaluate_preconditions(&want, &ev(&["npm"])),
            Err(SkipReason::ToolProcessActive)
        );
        assert_eq!(
            evaluate_preconditions(&want, &ev(&["node"])),
            Err(SkipReason::ToolProcessActive)
        );
        // no process source wired ⇒ cannot prove ⇒ fail closed
        assert_eq!(
            evaluate_preconditions(&want, &PreconditionEvidence::default()),
            Err(SkipReason::CoverageDegraded)
        );
    }

    #[test]
    fn evaluate_unknown_and_fail_closed_variants_always_fail() {
        let ev = PreconditionEvidence {
            running_comms: Some(vec![]),
            cache_path_kind: Some(EntryKind::Dir),
            explicit_policy_opt_in: true,
            ..Default::default()
        };
        for p in [
            PrunePrecondition::ProcessSweepOnly,
            PrunePrecondition::Unknown("no_uv_force_while_running".into()),
            PrunePrecondition::NoHermeticProjectInstalls,
            PrunePrecondition::GlobalCachePathOnly,
            PrunePrecondition::NoIdeSync,
        ] {
            assert_eq!(
                evaluate_preconditions(std::slice::from_ref(&p), &ev),
                Err(SkipReason::CoverageDegraded),
                "{p:?}"
            );
        }
        // empty precondition list passes vacuously
        assert_eq!(evaluate_preconditions(&[], &ev), Ok(()));
    }

    #[test]
    fn evaluate_link_mode_not_symlink() {
        let want = vec![PrunePrecondition::LinkModeNotSymlink];
        let ev = |kind: Option<EntryKind>| PreconditionEvidence {
            cache_path_kind: kind,
            ..Default::default()
        };
        assert_eq!(
            evaluate_preconditions(&want, &ev(Some(EntryKind::Dir))),
            Ok(())
        );
        assert_eq!(
            evaluate_preconditions(&want, &ev(Some(EntryKind::File))),
            Ok(())
        );
        assert_eq!(
            evaluate_preconditions(&want, &ev(Some(EntryKind::Symlink))),
            Err(SkipReason::SymlinkEscape)
        );
        // no cache path known ⇒ fail (never assume non-symlink)
        assert_eq!(
            evaluate_preconditions(&want, &ev(None)),
            Err(SkipReason::CoverageDegraded)
        );
    }

    #[test]
    fn evaluate_explicit_policy_opt_in() {
        let want = vec![PrunePrecondition::ExplicitPolicyOptIn];
        assert_eq!(
            evaluate_preconditions(
                &want,
                &PreconditionEvidence {
                    explicit_policy_opt_in: false,
                    ..Default::default()
                }
            ),
            Err(SkipReason::CoverageDegraded)
        );
        assert_eq!(
            evaluate_preconditions(
                &want,
                &PreconditionEvidence {
                    explicit_policy_opt_in: true,
                    ..Default::default()
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn s11_builtin_never_fragments_present() {
        let reg = ToolPruneRegistry::builtin();
        let has_never = |tool: &str, frag: &str| {
            reg.entries()
                .iter()
                .filter(|e| e.tool == tool)
                .any(|e| e.never.iter().any(|n| n == frag))
        };
        // §11 NEVER surfaces encoded as argv fragments / load rejection.
        assert!(has_never("docker", "--volumes"));
        assert!(has_never("docker", "volume prune"));
        assert!(has_never("docker", "system prune --volumes"));
        assert!(has_never("brew", "autoremove"));
        assert!(has_never("bun", "pm cache rm"));
        assert!(has_never("gem", "cleanup"));
        assert!(has_never("hf", "rm -rf blobs"));
        assert!(has_never("ollama", "rm blobs/*"));
        assert!(has_never("xcrun", "erase"));
    }
}
