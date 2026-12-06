//! Rollout gate reports — spec §52.3 / S52.3, E13 phase-exit criteria,
//! bead e4k.
//!
//! Two queryable reports over the AUTHORITATIVE ledger (JSONL segments —
//! crc-verified on read; corrupt lines are skipped, never repaired):
//!
//! - [`soak_report`] — Phase-1 gate: proves a real-machine run over N
//!   days (default 7) produced candidates+verdicts+coverage with
//!   VERIFIABLY ZERO `clean_op` records whose status != `observe`.
//! - [`phase2_exit_report`] — Phase-2 gate: ≥50 verified ops, restore
//!   roundtrip evidence, post-op reclaim confirmation, regret=0
//!   (necessary not sufficient) AND zero unexplained
//!   unknown/partial/unrecorded outcomes.
//!
//! Both are PURE functions over a ledger dir — no daemon/store-worker
//! handle needed — so IPC handlers (`ledger_stats`/`regret_report`
//! family, wired post-e4h) and CLI can call them directly.
//!
//! Canary-vs-test distinction (S52.3): tests use ONLY FakeFs/tempdirs
//! and never touch real user data (see `hmcm_testkit::guard` +
//! `crate::paths::assert_isolated_test_root`). Canary = `mode: canary`
//! + `canary.roots` allowlist on REAL caches — a separate opt-in
//! rollout whose ops are evaluated by these reports SEPARATELY from
//! test-suite results. [`canary_scope_allows`] is the fail-closed
//! allowlist check.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use hmcm_core::error::HmcmError;
use hmcm_store::ledger::{kinds, Ledger, LedgerRecord};
use serde::Serialize;
use serde_json::Value;

use super::loader::canonicalize_lenient;

// ---------------------------------------------------------------------------
// Ledger read helper
// ---------------------------------------------------------------------------

/// Record kinds the rollout reports consume.
const REPORT_KINDS: &[&str] = &[
    kinds::DAEMON_STARTED,
    kinds::HEARTBEAT,
    kinds::VOLUME_SAMPLE,
    kinds::SCAN_CYCLE,
    kinds::CANDIDATE,
    kinds::DECISION,
    kinds::CLEAN_OP,
    kinds::VERIFICATION,
    kinds::QUARANTINE_RESTORE,
    kinds::QUARANTINE_PURGE,
    kinds::REGRET_EVENT,
    kinds::POLICY_TRANSITION,
];

/// All crc-valid ledger records of `kinds` across every segment,
/// sorted by seq. Missing dir ⇒ empty (fresh install = no soak yet).
/// Read-only: never creates the dir or mutates segments.
pub fn ledger_records(dir: &Path, kinds: &[&str]) -> Result<Vec<LedgerRecord>, HmcmError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    // NOTE: Ledger::open creates the dir if absent — guarded above — and
    // resumes seq/hash for appends we never perform. read_range is the
    // bounded-scan API; i64::MIN..MAX = "all records of these kinds".
    let ledger = Ledger::open(dir)?;
    let mut out = ledger.read_range(i64::MIN, i64::MAX, kinds)?;
    out.sort_by_key(|r| r.seq);
    Ok(out)
}

/// Stream report-kind records one segment at a time. Gate reports only
/// aggregate counts and ids; materializing a multi-GB ledger as one Vec
/// would breach the daemon memory budget.
fn for_each_report_record<F>(dir: &Path, mut visit: F) -> Result<(), HmcmError>
where
    F: FnMut(&LedgerRecord) -> Result<(), HmcmError>,
{
    if !dir.is_dir() {
        return Ok(());
    }
    Ledger::open(dir)?.for_each_range(i64::MIN, i64::MAX, REPORT_KINDS, |rec| visit(rec))
}

// ---------------------------------------------------------------------------
// Shared check type
// ---------------------------------------------------------------------------

/// One pass/fail gate line inside a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GateCheck {
    pub name: String,
    pub pass: bool,
    pub detail: String,
}

fn check(name: &str, pass: bool, detail: impl Into<String>) -> GateCheck {
    GateCheck {
        name: name.to_string(),
        pass,
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------------
// clean_op status extraction
// ---------------------------------------------------------------------------

/// Terminal-state string on a `clean_op` record. Missing/unparseable
/// status → `"missing"` — counted as NON-observe (fail-safe: an
/// unattributable op can never prove the zero-mutation gate).
fn op_status(rec: &LedgerRecord) -> &str {
    rec.payload
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("missing")
}

/// op_id on a clean_op/verification/quarantine_restore record.
fn op_id(rec: &LedgerRecord) -> Option<&str> {
    rec.payload.get("op_id").and_then(Value::as_str)
}

/// `verification.verdict` — the ledger stores the serde variant name
/// ("ConfirmedReclaimed"); normalize BOTH that and the snake_case
/// `as_str()` form callers may hand-write.
fn norm_verdict(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    // "ConfirmedReclaimed" → "confirmed_reclaimed"; already-snake passes through.
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Phase-1: 7-day soak, ZERO mutations (E13 / §Phase-1 accept)
// ---------------------------------------------------------------------------

/// Default soak window: spec Phase-1 accept = "7d soak".
pub const SOAK_REQUIRED_DAYS: u64 = 7;

/// Kinds proving "candidates+verdicts+coverage" were produced on the
/// real machine. `scan_cycle` is the coverage proxy (each cycle records
/// per-root window coverage); heartbeat alone does NOT count — a daemon
/// can heartbeat forever while scanning nothing.
///
/// Bead vmtk part 2: since bulk skips no longer get individual
/// candidate/decision records, `candidates_recorded` counts legacy
/// per-candidate records PLUS the `candidates` payload field summed over
/// `scan_cycle` records, and `verdicts_recorded` counts legacy per-decision
/// records PLUS the decision totals in each scan_cycle's
/// `decision_histogram` (keys `"<tier>/<action>"` sum to the cycle's
/// decision count; `"skip:<reason>"` keys are a breakdown of the skip
/// side and are NOT added again — see [`scan_cycle_decisions`]). Counting
/// both keeps old ledgers qualifying while a heartbeat-only ledger still
/// fails closed at zero.
const SOAK_REQUIRED_KINDS: &[(&str, &str)] = &[
    (kinds::CANDIDATE, "candidates_recorded"),
    (kinds::DECISION, "verdicts_recorded"),
    (kinds::SCAN_CYCLE, "scan_coverage_recorded"),
];

/// Decisions proven by one `scan_cycle` payload: the summed
/// `decision_histogram["<tier>/<action>"]` totals. `"skip:<reason>"` keys
/// recount the skip side of that same histogram, so they are excluded.
/// Missing/non-object/non-numeric values contribute 0 (fail closed —
/// unparseable evidence never inflates the count); adds saturate.
fn scan_cycle_decisions(payload: &serde_json::Map<String, Value>) -> u64 {
    let Some(hist) = payload.get("decision_histogram").and_then(Value::as_object) else {
        return 0;
    };
    let mut total = 0u64;
    for (key, v) in hist {
        if key.starts_with("skip:") {
            continue;
        }
        if let Some(n) = v.as_u64() {
            total = total.saturating_add(n);
        }
    }
    total
}

/// Candidates proven by one `scan_cycle` payload: the `candidates`
/// field it carries (every walked candidate, persisted or aggregated).
/// Missing/non-numeric contributes 0.
fn scan_cycle_candidates(payload: &serde_json::Map<String, Value>) -> u64 {
    payload
        .get("candidates")
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

#[derive(Clone, Debug, Serialize)]
pub struct SoakReport {
    pub required_days: u64,
    /// ts_ms of first/last report-kind record (None when ledger empty).
    pub first_ts_ms: Option<i64>,
    pub last_ts_ms: Option<i64>,
    /// last - first in ms (0 when <2 records).
    pub span_ms: i64,
    pub observed_days: f64,
    /// Record count per kind, for auditability.
    pub records_by_kind: BTreeMap<String, u64>,
    /// clean_op count per status string (includes "observe" if any).
    pub clean_ops_by_status: BTreeMap<String, u64>,
    /// clean_op records whose status != "observe" — gate requires ZERO.
    /// Includes status=="missing" (unattributable ⇒ cannot prove observe).
    pub mutating_clean_ops: u64,
    pub checks: Vec<GateCheck>,
    /// true ⇔ every check passed.
    pub pass: bool,
}

/// Phase-1 soak gate over `<data_root>/ledger` (or any ledger dir).
/// `required_days` defaults to [`SOAK_REQUIRED_DAYS`] at call sites.
pub fn soak_report(ledger_dir: &Path, required_days: u64) -> Result<SoakReport, HmcmError> {
    let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
    let mut mutating = 0u64;
    // Aggregate evidence from scan_cycle payloads (bead vmtk part 2):
    // candidates/verdicts proven without per-entry records.
    let mut agg_candidates = 0u64;
    let mut agg_decisions = 0u64;
    let mut first_ts: Option<i64> = None;
    let mut last_ts: Option<i64> = None;
    for_each_report_record(ledger_dir, |r| {
        *by_kind.entry(r.kind.clone()).or_insert(0) += 1;
        if r.kind == kinds::SCAN_CYCLE {
            agg_candidates = agg_candidates.saturating_add(scan_cycle_candidates(&r.payload));
            agg_decisions = agg_decisions.saturating_add(scan_cycle_decisions(&r.payload));
        }
        if r.kind == kinds::CLEAN_OP {
            let st = op_status(r);
            *by_status.entry(st.to_string()).or_insert(0) += 1;
            if st != "observe" {
                mutating += 1;
            }
        }
        first_ts = Some(first_ts.map_or(r.ts_ms, |f: i64| f.min(r.ts_ms)));
        last_ts = Some(last_ts.map_or(r.ts_ms, |l: i64| l.max(r.ts_ms)));
        Ok(())
    })?;
    let span_ms = match (first_ts, last_ts) {
        (Some(f), Some(l)) => (l - f).max(0),
        _ => 0,
    };
    let observed_days = span_ms as f64 / 86_400_000.0;

    let mut checks = Vec::new();
    checks.push(check(
        "coverage_span",
        observed_days >= required_days as f64,
        format!(
            "observed {observed_days:.2}d of required {required_days}d \
                 (first={first_ts:?} last={last_ts:?} ms)"
        ),
    ));
    for (kind, name) in SOAK_REQUIRED_KINDS {
        let n = by_kind.get(*kind).copied().unwrap_or(0);
        // candidates/verdicts count legacy per-entry records PLUS the
        // scan_cycle aggregate evidence (bead vmtk part 2); coverage
        // stays a pure record count.
        let (total, detail) = match *kind {
            kinds::CANDIDATE => (
                n.saturating_add(agg_candidates),
                format!(
                    "{n} `{kind}` records + {agg_candidates} candidates from \
                     `scan_cycle` payloads = {} candidates_recorded",
                    n.saturating_add(agg_candidates)
                ),
            ),
            kinds::DECISION => (
                n.saturating_add(agg_decisions),
                format!(
                    "{n} `{kind}` records + {agg_decisions} decisions from \
                     `scan_cycle` decision_histogram totals = {} verdicts_recorded",
                    n.saturating_add(agg_decisions)
                ),
            ),
            _ => (n, format!("{n} `{kind}` records")),
        };
        checks.push(check(name, total > 0, detail));
    }
    checks.push(check(
        "zero_mutations",
        mutating == 0,
        format!(
            "{mutating} clean_op record(s) with status != \"observe\" \
             (by_status={by_status:?}) — Phase-1 requires ZERO"
        ),
    ));

    let pass = checks.iter().all(|c| c.pass);
    Ok(SoakReport {
        required_days,
        first_ts_ms: first_ts,
        last_ts_ms: last_ts,
        span_ms,
        observed_days,
        records_by_kind: by_kind,
        clean_ops_by_status: by_status,
        mutating_clean_ops: mutating,
        checks,
        pass,
    })
}

// ---------------------------------------------------------------------------
// Phase-2: exit criteria (E13 / §Phase-2 accept)
// ---------------------------------------------------------------------------

/// Tunable Phase-2 exit thresholds. Defaults encode the spec text:
/// ≥50 verified ops; restore roundtrip + reclaim confirmation required;
/// regret_events must be ZERO; unexplained bad outcomes must be ZERO.
#[derive(Clone, Debug, Serialize)]
pub struct Phase2Criteria {
    /// Minimum committed clean_ops that ALSO have ≥1 verification record.
    pub min_verified_ops: u64,
    /// Require ≥1 `quarantine_restore` record with result=="restored".
    pub require_restore_roundtrip: bool,
    /// Require ≥1 verification record with verdict confirmed_reclaimed.
    pub require_reclaim_confirmed: bool,
    /// regret_event records allowed (spec: regret=0 — necessary).
    pub max_regret_events: u64,
    /// unknown/partial/unrecorded final op outcomes with no verification
    /// record explaining them (spec: zero unexplained).
    pub max_unexplained_outcomes: u64,
}

impl Default for Phase2Criteria {
    fn default() -> Self {
        Phase2Criteria {
            min_verified_ops: 50,
            require_restore_roundtrip: true,
            require_reclaim_confirmed: true,
            max_regret_events: 0,
            max_unexplained_outcomes: 0,
        }
    }
}

/// Terminal states that halt a volume until reconciled (§52.1) — an op
/// whose LAST clean_op record ended here is "unresolved" unless a
/// verification/restore record explains it.
const BAD_FINAL_STATES: &[&str] = &["unknown", "partial", "unrecorded"];

#[derive(Clone, Debug, Serialize)]
pub struct Phase2Report {
    pub criteria: Phase2Criteria,
    pub clean_ops_by_status: BTreeMap<String, u64>,
    /// clean_op records with status=="committed".
    pub committed_ops: u64,
    /// committed ops having ≥1 `verification` record for the same op_id —
    /// the "verified ops" the ≥50 threshold counts.
    pub verified_ops: u64,
    pub verification_records: u64,
    /// verification records whose verdict == confirmed_reclaimed.
    pub confirmed_reclaimed: u64,
    /// quarantine_restore records with result=="restored".
    pub restore_roundtrips: u64,
    /// Regret-INDICATING `regret_event` records — kind != clean|unknown
    /// (§22.3 vocab); missing/unrecognized kinds count (fail-safe).
    pub regret_events: u64,
    /// Ops whose last clean_op status ∈ {unknown,partial,unrecorded} AND
    /// no verification record references the op_id. Conservative
    /// approximation of "unexplained" — see module docs.
    pub unexplained_outcomes: u64,
    /// op_ids counted as unexplained (audit trail, bounded).
    pub unexplained_op_ids: Vec<String>,
    pub checks: Vec<GateCheck>,
    pub pass: bool,
}

/// Phase-2 exit gate over `<data_root>/ledger` (or any ledger dir).
/// Regret=0 is NECESSARY not SUFFICIENT — the unexplained-outcomes and
/// reclaim checks are what make it sufficient here.
pub fn phase2_exit_report(
    ledger_dir: &Path,
    criteria: &Phase2Criteria,
) -> Result<Phase2Report, HmcmError> {
    let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
    let mut committed = 0u64;
    // op_id → (highest seq seen, status at that seq). Seq guard keeps the
    // result correct even if segment enumeration is ever out of order.
    let mut last_status: HashMap<String, (u64, String)> = HashMap::new();
    let mut verification_op_ids: BTreeSet<String> = BTreeSet::new();
    let mut verification_records = 0u64;
    let mut confirmed_reclaimed = 0u64;
    let mut restore_roundtrips = 0u64;
    let mut regret_events = 0u64;

    for_each_report_record(ledger_dir, |r| {
        match r.kind.as_str() {
            kinds::CLEAN_OP => {
                let st = op_status(r).to_string();
                *by_status.entry(st.clone()).or_insert(0) += 1;
                if st == "committed" {
                    committed += 1;
                }
                if let Some(id) = op_id(r) {
                    let entry = last_status
                        .entry(id.to_string())
                        .or_insert((0, String::new()));
                    if r.seq >= entry.0 {
                        *entry = (r.seq, st);
                    }
                }
            }
            kinds::VERIFICATION => {
                verification_records += 1;
                if let Some(id) = op_id(r) {
                    verification_op_ids.insert(id.to_string());
                }
                if let Some(v) = r.payload.get("verdict") {
                    if norm_verdict(v).as_deref() == Some("confirmed_reclaimed") {
                        confirmed_reclaimed += 1;
                    }
                }
            }
            kinds::QUARANTINE_RESTORE => {
                if r.payload.get("result").and_then(Value::as_str) == Some("restored") {
                    restore_roundtrips += 1;
                }
            }
            kinds::REGRET_EVENT => {
                // §22.3/§23.9 outcome vocab is recreated_in_use|clean|
                // unknown — only actual regret signals count against
                // `regret_zero`; clean/unknown watch outcomes are audit
                // records. The field is `outcome` (a payload `kind` key
                // would collide with the envelope kind). A MISSING/
                // unrecognized outcome still counts (fail-safe: an
                // unattributable regret record can never prove regret=0).
                let k = r
                    .payload
                    .get("outcome")
                    .or_else(|| r.payload.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !matches!(k, "clean" | "unknown") {
                    regret_events += 1;
                }
            }
            _ => {}
        }
        Ok(())
    })?;

    // verified_ops = committed ops with ≥1 verification record.
    let verified_ops = last_status
        .iter()
        .filter(|(id, (_, st))| st == "committed" && verification_op_ids.contains(*id))
        .count() as u64;

    // Unexplained bad outcomes: final status bad AND no verification record.
    let mut unexplained: Vec<String> = last_status
        .iter()
        .filter(|(id, (_, st))| {
            BAD_FINAL_STATES.contains(&st.as_str()) && !verification_op_ids.contains(*id)
        })
        .map(|(id, _)| id.clone())
        .collect();
    unexplained.sort();
    let unexplained_count = unexplained.len() as u64;

    let mut checks = Vec::new();
    checks.push(check(
        "min_verified_ops",
        verified_ops >= criteria.min_verified_ops,
        format!(
            "{verified_ops} verified ops (committed + verification record) \
                 of required {}",
            criteria.min_verified_ops
        ),
    ));
    if criteria.require_restore_roundtrip {
        checks.push(check(
            "restore_roundtrip",
            restore_roundtrips > 0,
            format!(
                "{restore_roundtrips} quarantine_restore record(s) with \
                     result=\"restored\" — restore roundtrip must be tested"
            ),
        ));
    }
    if criteria.require_reclaim_confirmed {
        checks.push(check(
            "post_op_reclaim",
            confirmed_reclaimed > 0,
            format!(
                "{confirmed_reclaimed} verification record(s) with verdict \
                     confirmed_reclaimed of {verification_records} total"
            ),
        ));
    }
    checks.push(check(
        "regret_zero",
        regret_events <= criteria.max_regret_events,
        format!(
            "{regret_events} regret_event record(s); spec requires 0 \
                 (necessary, not sufficient)"
        ),
    ));
    checks.push(check(
        "no_unexplained_outcomes",
        unexplained_count <= criteria.max_unexplained_outcomes,
        if unexplained.is_empty() {
            "0 unexplained unknown/partial/unrecorded outcomes".to_string()
        } else {
            format!(
                "{unexplained_count} unexplained bad outcome(s): {:?}",
                &unexplained[..unexplained.len().min(10)]
            )
        },
    ));

    let pass = checks.iter().all(|c| c.pass);
    Ok(Phase2Report {
        criteria: criteria.clone(),
        clean_ops_by_status: by_status,
        committed_ops: committed,
        verified_ops,
        verification_records,
        confirmed_reclaimed,
        restore_roundtrips,
        regret_events,
        unexplained_outcomes: unexplained_count,
        unexplained_op_ids: unexplained,
        checks,
        pass,
    })
}

// ---------------------------------------------------------------------------
// Canary scope — S52.3 allowlist check (fail-closed)
// ---------------------------------------------------------------------------

/// Canonicalize `p` resolving symlinks on the deepest EXISTING ancestor,
/// then re-append the missing tail. `canonicalize_lenient` alone leaves
/// `/tmp/…` unresolved when the leaf doesn't exist yet (macOS /tmp→
/// /private/tmp) — canary targets are often not-yet-created cache dirs.
fn canon_deep(p: &Path) -> PathBuf {
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p.to_path_buf();
    loop {
        if let Ok(c) = std::fs::canonicalize(&cur) {
            let mut out = c;
            for comp in missing.iter().rev() {
                out.push(comp);
            }
            return out;
        }
        match cur.file_name() {
            Some(name) => {
                missing.push(name.to_os_string());
                cur.pop();
            }
            None => return canonicalize_lenient(p),
        }
    }
}

/// Is `path` inside the `canary.roots` allowlist? FAIL-CLOSED: an empty
/// allowlist matches NOTHING — `mode: canary` with no configured roots
/// can never mutate. `roots` should be the RESOLVED (template-expanded,
/// canonicalized) `ResolvedPaths::canary_roots`; both sides are
/// canonicalized (deepest-existing-ancestor) before comparison.
pub fn canary_scope_allows(roots: &[PathBuf], path: &Path) -> bool {
    if roots.is_empty() {
        return false;
    }
    let canon = canon_deep(path);
    // Canonicalize each allowlist entry too — callers may pass raw paths;
    // ResolvedPaths::canary_roots are already canonical (idempotent).
    roots
        .iter()
        .map(|r| canon_deep(r))
        .any(|r| canon == r || canon.starts_with(&r))
}

// ---------------------------------------------------------------------------
// Tests — synthetic ledger data via hmcm-store's real Ledger writer
// (tempdir only; NEVER a real data_root — see paths::assert_isolated_test_root).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map};

    fn clock() -> std::sync::Arc<hmcm_testkit::ManualClock> {
        hmcm_testkit::manual_clock()
    }

    fn payload(kv: &[(&str, Value)]) -> Map<String, Value> {
        kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
    }

    /// Write `n` records of `kind` spread `step_ms` apart starting at
    /// wall=BASE. Returns the ledger dir.
    fn write_ledger(
        dir: &Path,
        entries: &[(i64, &str, Map<String, Value>)],
    ) -> Result<(), HmcmError> {
        let mut ledger = Ledger::open(dir)?;
        let clk = clock();
        for (ts_ms, kind, pl) in entries {
            clk.set_wall_ms(*ts_ms);
            // Ledger::append stamps ts from clock.wall(); set_wall_ms above
            // fixes it. authoritative=true for op-ish kinds.
            ledger.append(kind, pl.clone(), clk.as_ref(), true)?;
        }
        Ok(())
    }

    const DAY: i64 = 86_400_000;
    const BASE: i64 = 1_700_000_000_000;

    fn soak_entries() -> Vec<(i64, &'static str, Map<String, Value>)> {
        let mut v = vec![
            (BASE, kinds::DAEMON_STARTED, Map::new()),
            (BASE + DAY, kinds::SCAN_CYCLE, Map::new()),
            (BASE + DAY, kinds::CANDIDATE, Map::new()),
            (BASE + DAY, kinds::DECISION, Map::new()),
        ];
        // heartbeat daily through day 8 → 8-day span, still observe-only.
        for d in 1..=8 {
            v.push((BASE + d * DAY, kinds::HEARTBEAT, Map::new()));
            v.push((BASE + d * DAY, kinds::SCAN_CYCLE, Map::new()));
        }
        v
    }

    #[test]
    fn soak_passes_on_clean_8day_observe() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        write_ledger(&dir, &soak_entries()).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert!(r.pass, "checks: {:?}", r.checks);
        assert_eq!(r.mutating_clean_ops, 0);
        assert!(r.observed_days >= 7.0);
    }

    /// Daily scan_cycle records carrying aggregate evidence only
    /// (bead vmtk part 2 shape: candidates + decision_histogram, no
    /// per-entry candidate/decision records) across an 8-day span.
    fn soak_aggregate_entries() -> Vec<(i64, &'static str, Map<String, Value>)> {
        let mut v = vec![(BASE, kinds::DAEMON_STARTED, Map::new())];
        for d in 1..=8 {
            v.push((
                BASE + d * DAY,
                kinds::SCAN_CYCLE,
                payload(&[
                    ("candidates", json!(1200)),
                    (
                        "decision_histogram",
                        json!({"uncertain/skip": 1100, "unknown/skip": 100, "skip:mode_observe": 1200}),
                    ),
                ]),
            ));
        }
        v
    }

    #[test]
    fn soak_passes_with_aggregate_only_scan_cycle_evidence() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        write_ledger(&dir, &soak_aggregate_entries()).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert!(r.pass, "checks: {:?}", r.checks);
        // Zero legacy records; aggregates alone must satisfy both checks.
        assert_eq!(
            r.records_by_kind
                .get(kinds::CANDIDATE)
                .copied()
                .unwrap_or(0),
            0
        );
        assert_eq!(
            r.records_by_kind.get(kinds::DECISION).copied().unwrap_or(0),
            0
        );
        let cand = r
            .checks
            .iter()
            .find(|c| c.name == "candidates_recorded")
            .unwrap();
        assert!(cand.pass && cand.detail.contains("9600"), "{}", cand.detail);
        let verd = r
            .checks
            .iter()
            .find(|c| c.name == "verdicts_recorded")
            .unwrap();
        // Histogram tier/action keys sum to 1200/day (skip:* excluded — no double count).
        assert!(verd.pass && verd.detail.contains("9600"), "{}", verd.detail);
    }

    #[test]
    fn soak_fails_with_heartbeats_only() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        // 8 days of heartbeats, never a scan: must fail closed.
        let entries: Vec<_> = (0..=8)
            .map(|d| (BASE + d * DAY, kinds::HEARTBEAT, Map::new()))
            .collect();
        write_ledger(&dir, &entries).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert!(!r.pass);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "candidates_recorded" && !c.pass));
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "verdicts_recorded" && !c.pass));
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "scan_coverage_recorded" && !c.pass));
    }

    #[test]
    fn soak_legacy_records_still_count_without_aggregates() {
        // soak_entries() scan_cycle payloads are empty maps (no aggregate
        // fields): legacy per-entry records alone must pass.
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        write_ledger(&dir, &soak_entries()).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert!(r.pass, "checks: {:?}", r.checks);
        let cand = r
            .checks
            .iter()
            .find(|c| c.name == "candidates_recorded")
            .unwrap();
        assert!(
            cand.detail.contains("1 `candidate` records + 0 candidates"),
            "{}",
            cand.detail
        );
    }

    #[test]
    fn soak_fails_on_single_mutation() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        let mut entries = soak_entries();
        entries.push((
            BASE + 9 * DAY,
            kinds::CLEAN_OP,
            payload(&[("op_id", json!("op-1")), ("status", json!("committed"))]),
        ));
        write_ledger(&dir, &entries).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert!(!r.pass);
        assert_eq!(r.mutating_clean_ops, 1);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "zero_mutations" && !c.pass));
    }

    #[test]
    fn soak_fails_when_span_short() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        write_ledger(
            &dir,
            &[
                (BASE, kinds::SCAN_CYCLE, Map::new()),
                (BASE + DAY, kinds::CANDIDATE, Map::new()),
                (BASE + DAY, kinds::DECISION, Map::new()),
            ],
        )
        .unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert!(!r.pass);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "coverage_span" && !c.pass));
    }

    #[test]
    fn soak_missing_status_counts_as_mutation() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        let mut entries = soak_entries();
        entries.push((
            BASE + 9 * DAY,
            kinds::CLEAN_OP,
            payload(&[("op_id", json!("x"))]),
        ));
        write_ledger(&dir, &entries).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert_eq!(r.mutating_clean_ops, 1, "missing status must fail-safe");
        assert!(!r.pass);
    }

    #[test]
    fn soak_status_observe_is_not_a_mutation() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        let mut entries = soak_entries();
        entries.push((
            BASE + 9 * DAY,
            kinds::CLEAN_OP,
            payload(&[("op_id", json!("shadow-1")), ("status", json!("observe"))]),
        ));
        write_ledger(&dir, &entries).unwrap();
        let r = soak_report(&dir, SOAK_REQUIRED_DAYS).unwrap();
        assert_eq!(r.mutating_clean_ops, 0);
        assert!(r.pass);
    }

    fn op(id: &str, status: &str, ts: i64) -> (i64, &'static str, Map<String, Value>) {
        (
            ts,
            kinds::CLEAN_OP,
            payload(&[("op_id", json!(id)), ("status", json!(status))]),
        )
    }

    fn verification(id: &str, verdict: &str, ts: i64) -> (i64, &'static str, Map<String, Value>) {
        (
            ts,
            kinds::VERIFICATION,
            payload(&[("op_id", json!(id)), ("verdict", json!(verdict))]),
        )
    }

    /// 50 committed ops each with a verification record + restore + reclaim.
    fn phase2_passing_entries() -> Vec<(i64, &'static str, Map<String, Value>)> {
        let mut v = Vec::new();
        for i in 0..50u64 {
            let ts = BASE + i as i64 * 1000;
            v.push(op(&format!("op-{i}"), "committed", ts));
            v.push(verification(
                &format!("op-{i}"),
                "ConfirmedReclaimed",
                ts + 1,
            ));
        }
        v.push((
            BASE + 100_000,
            kinds::QUARANTINE_RESTORE,
            payload(&[("entry_id", json!("e1")), ("result", json!("restored"))]),
        ));
        v
    }

    #[test]
    fn phase2_passes_on_full_evidence() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        write_ledger(&dir, &phase2_passing_entries()).unwrap();
        let r = phase2_exit_report(&dir, &Phase2Criteria::default()).unwrap();
        assert!(r.pass, "checks: {:?}", r.checks);
        assert_eq!(r.verified_ops, 50);
        assert_eq!(r.confirmed_reclaimed, 50);
        assert_eq!(r.restore_roundtrips, 1);
        assert_eq!(r.regret_events, 0);
        assert_eq!(r.unexplained_outcomes, 0);
    }

    #[test]
    fn phase2_fails_below_min_ops() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        let mut entries = phase2_passing_entries();
        entries.truncate(10 * 2); // 10 ops only
        entries.push((
            BASE + 100_000,
            kinds::QUARANTINE_RESTORE,
            payload(&[("result", json!("restored"))]),
        ));
        write_ledger(&dir, &entries).unwrap();
        let r = phase2_exit_report(&dir, &Phase2Criteria::default()).unwrap();
        assert!(!r.pass);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "min_verified_ops" && !c.pass));
    }

    #[test]
    fn phase2_regret_and_unexplained_block() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        let mut entries = phase2_passing_entries();
        entries.push((BASE + 200_000, kinds::REGRET_EVENT, Map::new()));
        entries.push(op("op-bad", "unknown", BASE + 200_001)); // no verification
        write_ledger(&dir, &entries).unwrap();
        let r = phase2_exit_report(&dir, &Phase2Criteria::default()).unwrap();
        assert!(!r.pass);
        assert_eq!(r.regret_events, 1);
        assert_eq!(r.unexplained_outcomes, 1);
        assert_eq!(r.unexplained_op_ids, vec!["op-bad".to_string()]);
        assert!(r.checks.iter().any(|c| c.name == "regret_zero" && !c.pass));
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "no_unexplained_outcomes" && !c.pass));
    }

    #[test]
    fn phase2_verified_requires_verification_record() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        // 50 committed ops but NO verification records → verified_ops = 0.
        let entries: Vec<_> = (0..50u64)
            .map(|i| op(&format!("op-{i}"), "committed", BASE + i as i64))
            .collect();
        write_ledger(&dir, &entries).unwrap();
        let r = phase2_exit_report(&dir, &Phase2Criteria::default()).unwrap();
        assert_eq!(r.committed_ops, 50);
        assert_eq!(r.verified_ops, 0);
        assert!(!r.pass);
    }

    #[test]
    fn phase2_last_status_wins_for_unexplained() {
        let td = hmcm_testkit::isolated_temp_root();
        let dir = td.path().join("ledger");
        // op-x: partial then committed+verified → NOT unexplained.
        let entries = vec![
            op("op-x", "partial", BASE),
            op("op-x", "committed", BASE + 1),
            verification("op-x", "confirmed_reclaimed", BASE + 2),
        ];
        write_ledger(&dir, &entries).unwrap();
        let r = phase2_exit_report(
            &dir,
            &Phase2Criteria {
                min_verified_ops: 0,
                require_restore_roundtrip: false,
                require_reclaim_confirmed: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r.unexplained_outcomes, 0);
    }

    #[test]
    fn empty_ledger_reports_empty_not_error() {
        let td = hmcm_testkit::isolated_temp_root();
        let missing = td.path().join("no-such-ledger");
        let s = soak_report(&missing, 7).unwrap();
        assert!(!s.pass);
        assert_eq!(s.mutating_clean_ops, 0);
        let p = phase2_exit_report(&missing, &Phase2Criteria::default()).unwrap();
        assert!(!p.pass);
        assert_eq!(p.verified_ops, 0);
    }

    #[test]
    fn canary_scope_fail_closed() {
        assert!(!canary_scope_allows(&[], Path::new("/tmp/anything")));
        let root = PathBuf::from("/tmp/canary-root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        assert!(canary_scope_allows(
            &[root.clone()],
            &root.join("sub/cache")
        ));
        assert!(canary_scope_allows(&[root.clone()], &root));
        assert!(!canary_scope_allows(&[root], Path::new("/etc")));
    }
}
