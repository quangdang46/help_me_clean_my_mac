//! Replay harness — record a real scan cycle's decision evidence, then
//! deterministically re-run the classifier/tier-decision logic against the
//! EXACT recorded inputs and diff the verdicts (bead avk; spec S23.8,
//! S32 "replay", S25.2 `replay {from,to,fixture?}` / S25.3
//! `hmcm ledger replay`).
//!
//! # Purpose
//!
//! Regression harness for classifier/policy changes. Every PR touching
//! `hmcm-scan::decide` / `classify` / adapters / `guardian.yaml` should be
//! replayed against a corpus of recorded real cycles (Phase-1 soak, E13)
//! before being trusted. The hard acceptance criterion (spec S32):
//!
//! > **no Safe→Protected regressions unexplained** — and symmetrically, no
//! > unexplained Protected→Safe, which is a safety regression in the
//! > dangerous direction.
//!
//! # Fixture format (JSONL)
//!
//! Line 1 — header (exactly one, must be first non-empty line):
//!
//! ```json
//! {"kind":"replay_fixture","v":1,"code_version":"git:abc123","policy_version":"sha256:…",
//!  "adapter_set_version":"…","mode":"enforce","recorded_at_ms":1730000000000,"note":"…"}
//! ```
//!
//! Subsequent lines — one per recorded candidate decision:
//!
//! ```json
//! {"kind":"replay_case","seq":1,"case_id":"cycle7/cand-3","cycle_id":"cycle7",
//!  "candidate_id":"cand-3","path":"/Users/x/Library/Caches/rust/target",
//!  "evidence":{ …EvidenceBundle JSON… },
//!  "decision":{ …DecisionCtxSnapshot JSON… },
//!  "expected_verdict":{ …Verdict JSON as recorded… },
//!  "note":"optional producer note"}
//! ```
//!
//! `evidence`, `decision`, and `expected_verdict` are OPAQUE JSON owned by
//! the producer (daemon scan cycle / `hmcm ledger replay` importer). The
//! harness never interprets them — it hands `evidence`+`decision` back to
//! the injected [`CaseDecider`] and compares the returned verdict JSON to
//! `expected_verdict`. This keeps hmcm-testkit free of an hmcm-scan
//! dependency (hmcm-scan already dev-depends on hmcm-testkit).
//!
//! # Producer convention (ledger → fixture)
//!
//! [`fixture_from_ledger_records`] converts `scan_cycle` / `candidate` /
//! `decision` ledger records (spec §22.3 kinds) into a fixture:
//!
//! - `candidate` payload → `ReplayCase::evidence` (matched to its
//!   `decision` record by `candidate_id`/`path`/`cycle_id`).
//! - `decision` payload → `ReplayCase::expected_verdict` (the `verdict`
//!   sub-object when present, else the whole payload) plus the remaining
//!   fields as opaque `decision` context.
//! - `scan_cycle` payloads contribute `policy_version` /
//!   `adapter_set_version` / `mode` / `cycle_id` to [`FixtureMeta`] when
//!   the caller left them empty.
//!
//! Producers SHOULD embed the serializable decision context
//! (`hmcm_scan::replayctx::DecisionCtxSnapshot`) inside the `decision`
//! record payload so replay can rebuild `DecisionCtx` exactly.
//!
//! # CLI / IPC seam (owned by crates/hmcm, NOT this crate)
//!
//! Spec S25.2 `replay {from,to,fixture?}` and S25.3 `hmcm ledger replay`
//! belong to the daemon/CLI surface: read ledger range →
//! [`fixture_from_ledger_records`] → [`replay`] with a decider backed by
//! `hmcm_scan::decide` + `DecisionCtxSnapshot::restore` → render
//! [`ReplayReport::render_text`] / `to_json`. Bead e4k (shadow/canary
//! gate) consumes [`ReplayReport::unexplained_regressions`] /
//! [`ReplayReport::gate_passes`] as its gate signal. This crate ships the
//! harness only.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use hmcm_store::ledger::{kinds, LedgerRecord};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const FIXTURE_FORMAT_VERSION: u32 = 1;
pub const HEADER_KIND: &str = "replay_fixture";
pub const CASE_KIND: &str = "replay_case";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("malformed fixture line {line}: {msg}")]
    Malformed { line: usize, msg: String },
    #[error("fixture missing {HEADER_KIND} header")]
    MissingHeader,
    #[error("fixture format v{found} unsupported (max v{FIXTURE_FORMAT_VERSION})")]
    UnsupportedVersion { found: u32 },
}

// ---------------------------------------------------------------------------
// Fixture model
// ---------------------------------------------------------------------------

/// Header metadata — identifies WHAT produced the recording and under
/// which code/policy/adapter versions, so a replay diff is attributable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FixtureMeta {
    /// Fixture format version (see [`FIXTURE_FORMAT_VERSION`]).
    #[serde(default = "default_meta_v")]
    pub v: u32,
    /// Code version that produced the expected verdicts (git sha, build id…).
    #[serde(default)]
    pub code_version: String,
    /// guardian.yaml `policy_version` stamp active during recording.
    #[serde(default)]
    pub policy_version: String,
    /// Adapter-set version (built-in TOML bundle hash/id).
    #[serde(default)]
    pub adapter_set_version: String,
    /// Daemon mode during recording (observe/canary/enforce/fallback_safe).
    #[serde(default)]
    pub mode: String,
    /// Wall ms when the cycle was recorded (audit only — never used for
    /// replay math; replay is fully deterministic).
    #[serde(default)]
    pub recorded_at_ms: i64,
    #[serde(default)]
    pub note: String,
}

fn default_meta_v() -> u32 {
    FIXTURE_FORMAT_VERSION
}

impl Default for FixtureMeta {
    fn default() -> Self {
        FixtureMeta {
            v: FIXTURE_FORMAT_VERSION,
            code_version: String::new(),
            policy_version: String::new(),
            adapter_set_version: String::new(),
            mode: String::new(),
            recorded_at_ms: 0,
            note: String::new(),
        }
    }
}

/// One recorded candidate decision — the replay unit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayCase {
    /// Monotonic position within the fixture (assigned by [`Recorder`]).
    pub seq: u64,
    /// Stable case id, e.g. "<cycle_id>/<candidate_id>". Diff reports and
    /// [`ReplayOptions::explained`] key on this.
    pub case_id: String,
    #[serde(default)]
    pub cycle_id: String,
    #[serde(default)]
    pub candidate_id: String,
    /// Canonical candidate path (display/audit only).
    #[serde(default)]
    pub path: String,
    /// Serialized classifier inputs (EvidenceBundle JSON by convention).
    #[serde(default)]
    pub evidence: Value,
    /// Serialized decision context (DecisionCtxSnapshot JSON by convention).
    #[serde(default)]
    pub decision: Value,
    /// Verdict JSON produced by the recorded run — the diff baseline.
    #[serde(default)]
    pub expected_verdict: Value,
    /// Optional producer note; also honoured as an explanation marker when
    /// [`ReplayOptions::explained`] has no entry for this case.
    #[serde(default)]
    pub note: String,
}

/// A loaded fixture: header + ordered cases.
#[derive(Clone, Debug)]
pub struct ReplayFixture {
    pub meta: FixtureMeta,
    pub cases: Vec<ReplayCase>,
}

// ---------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------

/// Builds a fixture in memory, then writes it as JSONL.
#[derive(Debug)]
pub struct Recorder {
    meta: FixtureMeta,
    cases: Vec<ReplayCase>,
}

impl Recorder {
    pub fn new(meta: FixtureMeta) -> Self {
        Recorder {
            meta,
            cases: Vec::new(),
        }
    }

    /// Append a case. `seq` is (re)assigned to preserve fixture order;
    /// callers may pre-fill `case_id`/`cycle_id`/payloads.
    pub fn record(&mut self, mut case: ReplayCase) {
        case.seq = self.cases.len() as u64 + 1;
        self.cases.push(case);
    }

    pub fn case_count(&self) -> usize {
        self.cases.len()
    }

    /// Serialize to the on-disk JSONL envelope and fsync.
    pub fn finish(self, path: &Path) -> Result<(), ReplayError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = std::fs::File::create(path)?;
        let mut write_line = |v: &Value| -> Result<(), ReplayError> {
            let mut line = serde_json::to_vec(v)?;
            line.push(b'\n');
            f.write_all(&line)?;
            Ok(())
        };
        let header = serde_json::json!({
            "kind": HEADER_KIND,
            "v": self.meta.v,
            "code_version": self.meta.code_version,
            "policy_version": self.meta.policy_version,
            "adapter_set_version": self.meta.adapter_set_version,
            "mode": self.meta.mode,
            "recorded_at_ms": self.meta.recorded_at_ms,
            "note": self.meta.note,
        });
        write_line(&header)?;
        for case in &self.cases {
            let mut v = serde_json::to_value(case)?;
            v.as_object_mut()
                .expect("ReplayCase serializes to object")
                .insert("kind".into(), Value::String(CASE_KIND.into()));
            write_line(&v)?;
        }
        f.sync_all()?;
        Ok(())
    }
}

/// Load a fixture JSONL file. Strict on the header and per-line JSON;
/// unknown `kind` lines are skipped (forward compatibility); a malformed
/// JSONL line is an error — fixtures are produced by us, not adversarial.
pub fn load_fixture(path: &Path) -> Result<ReplayFixture, ReplayError> {
    let text = std::fs::read_to_string(path)?;
    let mut meta: Option<FixtureMeta> = None;
    let mut cases = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| ReplayError::Malformed {
            line: line_no,
            msg: e.to_string(),
        })?;
        let obj = v.as_object().ok_or_else(|| ReplayError::Malformed {
            line: line_no,
            msg: "not an object".into(),
        })?;
        match obj.get("kind").and_then(Value::as_str) {
            Some(HEADER_KIND) => {
                if meta.is_some() {
                    return Err(ReplayError::Malformed {
                        line: line_no,
                        msg: "duplicate replay_fixture header".into(),
                    });
                }
                let m: FixtureMeta =
                    serde_json::from_value(v).map_err(|e| ReplayError::Malformed {
                        line: line_no,
                        msg: e.to_string(),
                    })?;
                if m.v > FIXTURE_FORMAT_VERSION {
                    return Err(ReplayError::UnsupportedVersion { found: m.v });
                }
                meta = Some(m);
            }
            Some(CASE_KIND) => {
                // `kind` is an unknown field to ReplayCase — serde ignores it.
                let case: ReplayCase =
                    serde_json::from_value(v).map_err(|e| ReplayError::Malformed {
                        line: line_no,
                        msg: e.to_string(),
                    })?;
                cases.push(case);
            }
            Some(_) | None => {
                // forward-compat: ignore unknown record kinds
            }
        }
    }
    let meta = meta.ok_or(ReplayError::MissingHeader)?;
    cases.sort_by_key(|c| c.seq);
    Ok(ReplayFixture { meta, cases })
}

// ---------------------------------------------------------------------------
// Ledger → fixture adapter (the `replay {from,to}` record path)
// ---------------------------------------------------------------------------

fn payload_str<'a>(payload: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))
}

fn match_key(cycle: &str, candidate: &str, path: &str) -> String {
    if !candidate.is_empty() {
        if !cycle.is_empty() {
            format!("{cycle}/{candidate}")
        } else {
            candidate.to_string()
        }
    } else if !path.is_empty() {
        path.to_string()
    } else {
        cycle.to_string()
    }
}

/// Convert ledger records (already range-filtered by the caller, e.g.
/// `Ledger::read_range(from,to,&[scan_cycle,candidate,decision])`) into a
/// replay fixture. Tolerant of payload-shape drift: unmatched pieces are
/// preserved opaquely rather than dropped.
///
/// Grouping: each `decision` record closes one [`ReplayCase`]; `candidate`
/// records are matched by `candidate_id`, then `path`, then `cycle_id`
/// (most recent unmatched wins). `scan_cycle` records feed [`FixtureMeta`]
/// version fields when the caller left them blank.
pub fn fixture_from_ledger_records(records: &[LedgerRecord], meta: FixtureMeta) -> ReplayFixture {
    let mut meta = meta;
    let mut cases: Vec<ReplayCase> = Vec::new();
    // pending candidate payloads awaiting their decision record
    let mut pending: Vec<(String, Map<String, Value>)> = Vec::new();

    for rec in records {
        let p = &rec.payload;
        match rec.kind.as_str() {
            k if k == kinds::SCAN_CYCLE => {
                if meta.policy_version.is_empty() {
                    if let Some(v) = payload_str(p, &["policy_version"]) {
                        meta.policy_version = v.to_string();
                    }
                }
                if meta.adapter_set_version.is_empty() {
                    if let Some(v) = payload_str(p, &["adapter_set_version"]) {
                        meta.adapter_set_version = v.to_string();
                    }
                }
                if meta.mode.is_empty() {
                    if let Some(v) = payload_str(p, &["mode"]) {
                        meta.mode = v.to_string();
                    }
                }
            }
            k if k == kinds::CANDIDATE => {
                let cycle = payload_str(p, &["cycle_id", "scan_id"])
                    .unwrap_or("")
                    .to_string();
                let cand = payload_str(p, &["candidate_id", "id"])
                    .unwrap_or("")
                    .to_string();
                let path = payload_str(p, &["path", "canonical"])
                    .unwrap_or("")
                    .to_string();
                pending.push((match_key(&cycle, &cand, &path), p.clone()));
            }
            k if k == kinds::DECISION => {
                let cycle = payload_str(p, &["cycle_id", "scan_id"])
                    .unwrap_or("")
                    .to_string();
                let cand = payload_str(p, &["candidate_id", "id"])
                    .unwrap_or("")
                    .to_string();
                let path = payload_str(p, &["path", "canonical"])
                    .unwrap_or("")
                    .to_string();

                // expected verdict: `verdict` sub-object, else whole payload
                let expected = p
                    .get("verdict")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(p.clone()));
                // opaque decision context: payload minus verdict/evidence
                let mut dec = p.clone();
                dec.remove("verdict");
                dec.remove("evidence");

                // match pending candidate evidence (exact key, then fallbacks)
                let key = match_key(&cycle, &cand, &path);
                let ev_idx = pending.iter().rposition(|(k, _)| {
                    k.as_str() == key
                        || (!cand.is_empty() && k.ends_with(&format!("/{cand}")))
                        || (!path.is_empty() && k.as_str() == path)
                });
                let evidence = ev_idx
                    .map(|i| {
                        let (_, pay) = pending.remove(i);
                        pay.get("evidence")
                            .cloned()
                            .unwrap_or_else(|| Value::Object(pay))
                    })
                    .or_else(|| p.get("evidence").cloned().filter(|v| !v.is_null()))
                    .unwrap_or_else(|| Value::Object(Map::new()));

                cases.push(ReplayCase {
                    seq: cases.len() as u64 + 1,
                    case_id: key.clone(),
                    cycle_id: cycle,
                    candidate_id: cand,
                    path,
                    evidence,
                    decision: Value::Object(dec),
                    expected_verdict: expected,
                    note: String::new(),
                });
            }
            _ => {}
        }
    }

    // unmatched candidate records become cases with empty expected verdict —
    // replay will flag them rather than silently drop evidence.
    for (key, pay) in pending {
        let cycle = payload_str(&pay, &["cycle_id", "scan_id"])
            .unwrap_or("")
            .to_string();
        let cand = payload_str(&pay, &["candidate_id", "id"])
            .unwrap_or("")
            .to_string();
        let path = payload_str(&pay, &["path", "canonical"])
            .unwrap_or("")
            .to_string();
        cases.push(ReplayCase {
            seq: cases.len() as u64 + 1,
            case_id: key,
            cycle_id: cycle,
            candidate_id: cand,
            path,
            evidence: pay
                .get("evidence")
                .cloned()
                .unwrap_or_else(|| Value::Object(pay)),
            decision: Value::Object(Map::new()),
            expected_verdict: Value::Null,
            note: "candidate without decision record".into(),
        });
    }

    cases.sort_by_key(|c| c.seq);
    ReplayFixture { meta, cases }
}

// ---------------------------------------------------------------------------
// Replay + verdict diff
// ---------------------------------------------------------------------------

/// Direction of a tier change — the regression directions are named
/// explicitly because BOTH are unacceptable unexplained (spec S32).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TierMove {
    Unchanged,
    /// SAFE → PROTECTED: lost reclaimable space; must be explained.
    SafeToProtected,
    /// PROTECTED → SAFE: DANGEROUS direction — must be explained.
    ProtectedToSafe,
    /// entered PROTECTED from a non-safe tier.
    ToProtected,
    /// left PROTECTED to a non-safe tier.
    FromProtected,
    /// any other tier change (e.g. uncertain↔report_only).
    Other,
}

impl TierMove {
    /// Is this a regression direction requiring explanation?
    pub fn is_regression(&self) -> bool {
        matches!(
            self,
            TierMove::SafeToProtected
                | TierMove::ProtectedToSafe
                | TierMove::ToProtected
                | TierMove::FromProtected
        )
    }
}

/// One differing verdict field (structural fields only — `basis` prose is
/// reported separately as `basis_changed` since wording may legitimately
/// evolve with code version).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldDiff {
    pub field: String,
    pub expected: Value,
    pub actual: Value,
}

/// Per-case replay outcome.
#[derive(Clone, Debug, Serialize)]
pub struct CaseOutcome {
    pub case_id: String,
    pub cycle_id: String,
    pub candidate_id: String,
    pub path: String,
    pub expected_tier: Option<String>,
    pub actual_tier: Option<String>,
    pub tier_move: TierMove,
    pub field_diffs: Vec<FieldDiff>,
    /// verdict `basis` prose changed (informational — tier/flags/vetoes
    /// are what matter for the safety gate).
    pub basis_changed: bool,
    /// Decider returned Err — treated as a failed case, never silently ok.
    pub decider_error: Option<String>,
    /// Explanation when the diff is intentional (policy change under test,
    /// known classifier fix). `None` ⇒ unexplained.
    pub explanation: Option<String>,
}

impl CaseOutcome {
    pub fn has_diff(&self) -> bool {
        !self.field_diffs.is_empty() || self.basis_changed || self.decider_error.is_some()
    }
    /// Unexplained AND in a regression direction (or a decider error).
    pub fn is_unexplained_regression(&self) -> bool {
        self.explanation.is_none()
            && (self.tier_move.is_regression() || self.decider_error.is_some())
    }
}

/// The deterministic replay report — the artifact e4k gates on.
#[derive(Clone, Debug, Serialize)]
pub struct ReplayReport {
    /// Meta of the fixture that was replayed.
    pub fixture_meta: FixtureMeta,
    /// Versions of the code/policy performing THIS replay (may differ from
    /// `fixture_meta` — that delta IS the change under test).
    pub replay_code_version: String,
    pub replay_policy_version: String,
    pub outcomes: Vec<CaseOutcome>,
}

impl ReplayReport {
    pub fn total(&self) -> usize {
        self.outcomes.len()
    }
    pub fn diffs(&self) -> impl Iterator<Item = &CaseOutcome> {
        self.outcomes.iter().filter(|o| o.has_diff())
    }
    /// Unexplained regressions — the S32 gate signal.
    pub fn unexplained_regressions(&self) -> Vec<&CaseOutcome> {
        self.outcomes
            .iter()
            .filter(|o| o.is_unexplained_regression())
            .collect()
    }
    /// Zero diffs of any kind and zero decider errors.
    pub fn is_clean(&self) -> bool {
        self.diffs().next().is_none()
    }
    /// Gate predicate for e4k: true iff no unexplained regressions.
    /// (Explained diffs and informational basis changes pass.)
    pub fn gate_passes(&self) -> bool {
        self.unexplained_regressions().is_empty()
    }

    /// Compact human-readable report.
    pub fn render_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "replay report: {} cases, code {}→{}, policy {}→{}\n",
            self.total(),
            self.fixture_meta.code_version,
            self.replay_code_version,
            self.fixture_meta.policy_version,
            self.replay_policy_version,
        ));
        let unexplained = self.unexplained_regressions();
        s.push_str(&format!(
            "diffs: {}, unexplained regressions: {} => {}\n",
            self.diffs().count(),
            unexplained.len(),
            if self.gate_passes() {
                "GATE PASS"
            } else {
                "GATE FAIL"
            }
        ));
        for o in self.diffs() {
            s.push_str(&format!(
                "  {} [{}->{}] {}",
                o.case_id,
                o.expected_tier.as_deref().unwrap_or("-"),
                o.actual_tier.as_deref().unwrap_or("-"),
                move_str(o.tier_move)
            ));
            if let Some(e) = &o.explanation {
                s.push_str(&format!(" explained: {e}"));
            }
            if let Some(err) = &o.decider_error {
                s.push_str(&format!(" DECIDER ERROR: {err}"));
            }
            for d in &o.field_diffs {
                s.push_str(&format!(
                    "\n      {}: {} -> {}",
                    d.field,
                    short(&d.expected),
                    short(&d.actual)
                ));
            }
            s.push('\n');
        }
        s
    }
}

fn move_str(m: TierMove) -> &'static str {
    match m {
        TierMove::Unchanged => "unchanged",
        TierMove::SafeToProtected => "SAFE->PROTECTED",
        TierMove::ProtectedToSafe => "PROTECTED->SAFE",
        TierMove::ToProtected => "->PROTECTED",
        TierMove::FromProtected => "PROTECTED->",
        TierMove::Other => "tier-change",
    }
}

fn short(v: &Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_else(|_| "?".into());
    if s.chars().count() > 80 {
        format!("{}…", s.chars().take(80).collect::<String>())
    } else {
        s
    }
}

/// Replay options — what code/policy is doing the replaying and which
/// diffs are pre-explained (e.g. a known intentional classifier change).
#[derive(Clone, Debug, Default)]
pub struct ReplayOptions {
    /// Version stamp of the code performing the replay.
    pub code_version: String,
    /// Version stamp of the policy performing the replay.
    pub policy_version: String,
    /// case_id → explanation. A diff with an entry here is "explained"
    /// and does NOT count as an unexplained regression.
    pub explained: BTreeMap<String, String>,
}

/// The replay function — supplied by the caller (hmcm-scan adapter in
/// production/tests). Receives the recorded case and must return the
/// verdict JSON under the CURRENT code/policy. MUST be deterministic:
/// same case in ⇒ same verdict out, no wall-clock, no I/O.
pub trait CaseDecider {
    fn decide(&self, case: &ReplayCase) -> Result<Value, String>;
}

impl<F> CaseDecider for F
where
    F: Fn(&ReplayCase) -> Result<Value, String>,
{
    fn decide(&self, case: &ReplayCase) -> Result<Value, String> {
        self(case)
    }
}

// ---- verdict field extraction -------------------------------------------

/// Normalize a serialized `Tier` (serde emits "Safe"; producers may emit
/// "safe") to lowercase for comparison.
fn tier_of(v: &Value) -> Option<String> {
    v.get("tier")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase())
}

fn classify_move(expected: Option<&str>, actual: Option<&str>) -> TierMove {
    let (Some(e), Some(a)) = (expected, actual) else {
        return TierMove::Other;
    };
    let e = e.to_ascii_lowercase();
    let a = a.to_ascii_lowercase();
    let (e, a) = (e.as_str(), a.as_str());
    if e == a {
        return TierMove::Unchanged;
    }
    match (e, a) {
        ("safe", "protected") => TierMove::SafeToProtected,
        ("protected", "safe") => TierMove::ProtectedToSafe,
        (_, "protected") => TierMove::ToProtected,
        ("protected", _) => TierMove::FromProtected,
        _ => TierMove::Other,
    }
}

/// Fields compared structurally between expected and actual verdicts.
/// `basis` prose is handled separately (wording may change benignly).
const DIFF_FIELDS: &[&str] = &[
    "safe_eligible",
    "quarantine_eligible",
    "requires_review",
    "certainty",
    "confidence",
    "policy_rule_id",
    "vetoes",
];

fn veto_set(v: &Value) -> Vec<String> {
    // vetoes serialize as SkipReason strings or objects; normalize to
    // strings, sorted, for set comparison.
    let mut out: Vec<String> = v
        .get("vetoes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| {
                    x.as_str()
                        .map(String::from)
                        .or_else(|| x.get("reason").and_then(Value::as_str).map(String::from))
                        .unwrap_or_else(|| x.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn canon_field(v: &Value, field: &str) -> Value {
    if field == "vetoes" {
        return Value::Array(veto_set(v).into_iter().map(Value::String).collect());
    }
    v.get(field).cloned().unwrap_or(Value::Null)
}

/// Run `decider` over every case in `fixture` (in recorded seq order) and
/// produce the deterministic diff report. The decider is invoked exactly
/// once per case; outcomes preserve fixture order regardless of decider
/// timing.
pub fn replay(
    fixture: &ReplayFixture,
    decider: &dyn CaseDecider,
    options: &ReplayOptions,
) -> ReplayReport {
    let mut outcomes = Vec::with_capacity(fixture.cases.len());
    for case in &fixture.cases {
        let expected_tier = tier_of(&case.expected_verdict);
        let explanation = options
            .explained
            .get(&case.case_id)
            .cloned()
            .or_else(|| (!case.note.is_empty()).then(|| case.note.clone()));
        match decider.decide(case) {
            Err(msg) => outcomes.push(CaseOutcome {
                case_id: case.case_id.clone(),
                cycle_id: case.cycle_id.clone(),
                candidate_id: case.candidate_id.clone(),
                path: case.path.clone(),
                expected_tier,
                actual_tier: None,
                tier_move: TierMove::Other,
                field_diffs: vec![],
                basis_changed: false,
                decider_error: Some(msg),
                explanation,
            }),
            Ok(actual) => {
                let actual_tier = tier_of(&actual);
                let mut field_diffs = Vec::new();
                if expected_tier != actual_tier {
                    field_diffs.push(FieldDiff {
                        field: "tier".into(),
                        expected: case
                            .expected_verdict
                            .get("tier")
                            .cloned()
                            .unwrap_or(Value::Null),
                        actual: actual.get("tier").cloned().unwrap_or(Value::Null),
                    });
                }
                for f in DIFF_FIELDS {
                    let e = canon_field(&case.expected_verdict, f);
                    let a = canon_field(&actual, f);
                    if e != a {
                        field_diffs.push(FieldDiff {
                            field: (*f).to_string(),
                            expected: e,
                            actual: a,
                        });
                    }
                }
                let basis_changed = case.expected_verdict.get("basis") != actual.get("basis");
                let tier_move = classify_move(expected_tier.as_deref(), actual_tier.as_deref());
                outcomes.push(CaseOutcome {
                    case_id: case.case_id.clone(),
                    cycle_id: case.cycle_id.clone(),
                    candidate_id: case.candidate_id.clone(),
                    path: case.path.clone(),
                    expected_tier,
                    actual_tier,
                    tier_move,
                    field_diffs,
                    basis_changed,
                    decider_error: None,
                    explanation,
                });
            }
        }
    }
    ReplayReport {
        fixture_meta: fixture.meta.clone(),
        replay_code_version: options.code_version.clone(),
        replay_policy_version: options.policy_version.clone(),
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_moves_classify() {
        assert_eq!(
            classify_move(Some("safe"), Some("safe")),
            TierMove::Unchanged
        );
        assert_eq!(
            classify_move(Some("Safe"), Some("protected")),
            TierMove::SafeToProtected
        );
        assert_eq!(
            classify_move(Some("protected"), Some("safe")),
            TierMove::ProtectedToSafe
        );
        assert_eq!(
            classify_move(Some("uncertain"), Some("protected")),
            TierMove::ToProtected
        );
        assert_eq!(
            classify_move(Some("protected"), Some("uncertain")),
            TierMove::FromProtected
        );
        assert_eq!(
            classify_move(Some("uncertain"), Some("safe")),
            TierMove::Other
        );
        assert!(TierMove::SafeToProtected.is_regression());
        assert!(TierMove::ProtectedToSafe.is_regression());
        assert!(!TierMove::Other.is_regression());
        assert!(!TierMove::Unchanged.is_regression());
    }
}
