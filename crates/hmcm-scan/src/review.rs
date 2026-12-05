//! Spec §23.8 review quorum + bead suo — advisory-only dual-review
//! dispatch for verdicts with `requires_review != None`.
//!
//! §23.8 contract (implemented literally):
//! - `bundle = build_evidence_bundle(candidates)` — JSON-safe, bounded;
//!   here each candidate's [`EvidenceBundle`] is serialized via
//!   [`crate::evidence::bundle_to_json`] (SI-11 estimate note embedded).
//! - `evidence_hash = sha256(canonical_json(bundle) + policy_version +
//!   prompt_version)` — cache key; identical evidence+policy+prompt reuses
//!   prior verdicts (the dispatcher/store layer owns the cache lookup).
//! - `ReviewRequest{quorum, expires}` — `Single` ⇒ quorum 1, `Dual` ⇒
//!   quorum 2; `expires = now + ttl` (spec default 30 min).
//! - collect until decided or all reviewers returned/timed out:
//!   `approve >= quorum && reject == 0 && abstain == 0 && no timeouts`
//!   → [`QuorumOutcome::Approved`]; any reject → [`QuorumOutcome::Rejected`];
//!   abstain/timeout/unavailable/parse-fail → [`QuorumOutcome::Partial`]
//!   which is treated as DEFER (§23.8, `SkipReason::ReviewPartial`).
//!
//! ADVISORY ONLY (SI-8, locked ratchet): approval can move UNCERTAIN →
//! proceed-to-plan or → preserve; it can NEVER upgrade
//! PROTECTED/UNKNOWN/vetoed candidates, and exec-time L4 revalidation
//! still applies. This module NEVER mutates a [`Verdict`] or a tier — it
//! only builds requests, aggregates responses, and emits evidence
//! annotations via [`quorum_annotation`].
//!
//! GAP (peer p3A owns hmcm-store): `review_requests`/`review_verdicts`
//! tables exist in `schema.sql` and row types in `rows.rs`
//! ([`hmcm_store::rows::ReviewRequestRow`]/[`ReviewVerdictRow`]) but the
//! `Store` worker has NO command variant to insert them — only
//! `JournalAuthoritative`/`JournalTelemetry`/`LedgerAppend`/
//! `UpsertDecision`/`Shutdown` (`store.rs`). Persistence is therefore left
//! to the caller/dispatcher; the annotation produced here is ledger-ready
//! JSON.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hmcm_core::clock::Timestamp;
use hmcm_core::error::HmcmError;
use hmcm_core::verdict::{EvidenceBundle, ReviewLevel, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::evidence::bundle_to_json;

// ---------------------------------------------------------------------------
// Request / response payloads (§23.8 + §22.2 review_requests/review_verdicts)
// ---------------------------------------------------------------------------

/// One candidate awaiting review, with its decision already computed.
/// Review is advisory — the `Verdict` is INPUT context for the bundle,
/// never mutated here.
#[derive(Clone, Copy)]
pub struct ReviewCandidate<'a> {
    /// Stable candidate id (ledger `candidate` record id).
    pub id: &'a str,
    pub bundle: &'a EvidenceBundle,
    pub verdict: &'a Verdict,
    /// Proposed operation kind (e.g. "delete_tree") — part of the binding.
    pub proposed_op_kind: &'a str,
    /// Approval threshold for this candidate (bead 0ho): the caller
    /// (daemon) derives it from the class level AND the configured
    /// `review.quorum` — `max(quorum_for(level), cfg.quorum)`, clamped
    /// to the reviewer pool size. `build_request` uses it verbatim so
    /// the stored `quorum_needed` and the binding always agree.
    pub quorum: u32,
}

/// Reviewer prompt pair (bead 54y step 1). Roles are POSITIONAL in
/// `ReviewRequest.reviewers`: reviewers[0] always gets `forensic`,
/// reviewers[1] (and beyond) gets `risk`.
#[derive(Clone, Debug, Default)]
pub struct ReviewPrompts {
    pub forensic: String,
    pub risk: String,
}

/// §23.8 `ReviewRequest{quorum, expires}` + §22.2 `review_requests` row
/// fields. `bundle` is the §5-schema JSON produced by
/// [`bundle_to_json`]; `reviewer` selects the dispatch target for a single
/// attempt (`None` = dispatcher's choice).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewRequest {
    /// Request identity == the review binding (see [`binding`]): binds
    /// candidate, evidence, verdict, proposed op, policy, prompts,
    /// reviewers and quorum. Not the bare `evidence_hash`.
    pub id: String,
    pub ts: Timestamp,
    pub evidence_hash: String,
    pub candidate_ids: Vec<String>,
    pub bundle: Value,
    /// Reviewers needed for quorum (1 for Single, 2 for Dual).
    pub quorum: u32,
    /// Reviewer pool to dispatch to (e.g. ["claude","codex"]).
    pub reviewers: Vec<String>,
    /// Per-attempt dispatch target; `None` on the aggregate request.
    pub reviewer: Option<String>,
    pub expires_at: Timestamp,
    /// Cache-key inputs (§23.8) — kept for re-validation/audit.
    pub policy_version: String,
    /// `sha256(forensic_prompt || 0x00 || risk_prompt)` — computed from
    /// the prompt TEXT by [`prompts_sha256`], never a free version string.
    pub prompt_sha256: String,
    pub proposed_op_kind: String,
}

impl ReviewRequest {
    /// Clone scoped to one reviewer attempt.
    pub fn for_reviewer(&self, reviewer: &str) -> Self {
        let mut r = self.clone();
        r.reviewer = Some(reviewer.to_string());
        r
    }

    /// Reviewers to dispatch to, deduplicated (first occurrence wins).
    /// A duplicated id must never count as two independent votes —
    /// `aggregate_quorum` also dedups by reviewer name, this keeps the
    /// dispatch from running the same CLI twice (bead 0p2).
    pub fn deduped_reviewers(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.reviewers
            .iter()
            .filter(|r| seen.insert(r.as_str()))
            .cloned()
            .collect()
    }
}

/// Reviewer vote vocabulary — matches `review_verdicts.decision`
/// CHECK (`approve|reject|abstain`, §22.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewVote {
    Approve,
    Reject,
    Abstain,
}

impl ReviewVote {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReviewVote::Approve => "approve",
            ReviewVote::Reject => "reject",
            ReviewVote::Abstain => "abstain",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "approve" => ReviewVote::Approve,
            "reject" => ReviewVote::Reject,
            "abstain" => ReviewVote::Abstain,
            _ => return None,
        })
    }
}

/// One reviewer's response (§22.2 `review_verdicts` row shape).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewResponse {
    pub request_id: String,
    pub reviewer: String,
    pub vote: ReviewVote,
    pub confidence: Option<f64>,
    pub reasons: Option<String>,
    pub missing_evidence: Option<String>,
    pub latency_ms: Option<u64>,
    pub ts: Timestamp,
    /// CLI-reported token usage (input+output) when the envelope carries
    /// it; `None` when unknown. Never estimated — see bead 0p2 GAP.
    #[serde(default)]
    pub tokens_used: Option<u64>,
}

// ---------------------------------------------------------------------------
// Request construction
// ---------------------------------------------------------------------------

/// True when the verdict requires advisory review (§23.8 gate).
pub fn needs_review(v: &Verdict) -> bool {
    v.requires_review != ReviewLevel::None
}

/// Quorum size for a review level: Single ⇒ 1, Dual ⇒ 2 (§23.8 `quorum:2`
/// is the Dual case; None never reaches here).
pub fn quorum_for(level: ReviewLevel) -> u32 {
    match level {
        ReviewLevel::None => 0,
        ReviewLevel::Single => 1,
        ReviewLevel::Dual => 2,
    }
}

/// Default review-attempt deadline (spec §23.8: 120s each).
pub const REVIEW_DEADLINE: Duration = Duration::from_secs(120);

/// `sha256(forensic || 0x00 || risk)` — the prompt version is derived
/// from the prompt TEXT at dispatch time, never a free version string,
/// so a prompt edit cannot silently reuse a stale approval.
pub fn prompts_sha256(prompts: &ReviewPrompts) -> String {
    let mut h = Sha256::new();
    h.update(prompts.forensic.as_bytes());
    h.update(b"\x00");
    h.update(prompts.risk.as_bytes());
    hex::encode(h.finalize())
}

/// Bundle JSON keys excluded from the evidence hash (bead xir): volatile
/// per-cycle observations. Hashing them made every approval die at the
/// next scan even when the artifact did not change. Reviewers still SEE
/// these fields in the sent bundle; the binding pins only durable facts
/// (path, fingerprint, category, sizes, structural/git signals, flags,
/// volume, adapter class). Drift in volatile facts is caught by the
/// consumption gate's fresh decide() re-pass + L4 revalidation, not by
/// the hash.
const EVIDENCE_HASH_EXCLUDED_KEYS: [&str; 5] = [
    "collected_at",
    "processes",
    "leases",
    "coverage",
    "estimate_note",
];

/// §23.8 evidence hash: `sha256(canonical_json(stable bundle facts) +
/// policy_version + prompt_sha256)`. `bundle_to_json` output is a
/// `serde_json::Value` whose object map is key-sorted (serde_json's
/// default `BTreeMap`), giving a stable canonical form.
pub fn evidence_hash(
    bundle: &EvidenceBundle,
    policy_version: &str,
    prompt_sha256: &str,
) -> Result<String, HmcmError> {
    let mut v = bundle_to_json(bundle)?;
    if let Value::Object(ref mut map) = v {
        for k in EVIDENCE_HASH_EXCLUDED_KEYS {
            map.remove(k);
        }
    }
    let canonical = serde_json::to_string(&v)?;
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    h.update(b"\x00");
    h.update(policy_version.as_bytes());
    h.update(b"\x00");
    h.update(prompt_sha256.as_bytes());
    Ok(hex::encode(h.finalize()))
}

/// Review binding (bead 54y step 1): `sha256` hex over canonical JSON of
/// `{domain:"hmcm-review-binding-v1", candidate_id, evidence_hash,
/// verdict:{tier,certainty,requires_review,policy_rule_id,vetoes},
/// proposed_op_kind, policy_version, prompt_sha256, reviewers, quorum}`.
/// A reviewer approval is only valid for the exact binding it was
/// issued against — any change to verdict, policy, prompts, reviewers
/// or quorum invalidates it.
pub fn binding(
    candidate_id: &str,
    evidence_hash: &str,
    verdict: &Verdict,
    proposed_op_kind: &str,
    policy_version: &str,
    prompt_sha256: &str,
    reviewers: &[String],
    quorum: u32,
) -> String {
    let mut vetoes: Vec<String> = verdict
        .vetoes
        .iter()
        .map(|v| v.as_str().to_string())
        .collect();
    vetoes.sort();
    let payload = serde_json::json!({
        "domain": "hmcm-review-binding-v1",
        "candidate_id": candidate_id,
        "evidence_hash": evidence_hash,
        "verdict": {
            "tier": verdict.tier.as_str(),
            "certainty": verdict.certainty.as_str(),
            "requires_review": format!("{:?}", verdict.requires_review),
            "policy_rule_id": verdict.policy_rule_id,
            "vetoes": vetoes,
        },
        "proposed_op_kind": proposed_op_kind,
        "policy_version": policy_version,
        "prompt_sha256": prompt_sha256,
        "reviewers": reviewers,
        "quorum": quorum,
    });
    // serde_json::to_string of a Map is key-sorted (default BTreeMap)
    // except arrays keep order — canonical enough here.
    let canonical = serde_json::to_string(&payload).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    hex::encode(h.finalize())
}

/// Build a [`ReviewRequest`] for ONE candidate, or `None` when the verdict
/// does not require review. `expires = now + ttl` (spec default 30 min —
/// caller passes `Duration::from_secs(30 * 60)`).
pub fn build_request(
    cand: ReviewCandidate<'_>,
    reviewers: &[String],
    now: Timestamp,
    ttl: Duration,
    policy_version: &str,
    prompts: &ReviewPrompts,
) -> Result<Option<ReviewRequest>, HmcmError> {
    if !needs_review(cand.verdict) {
        return Ok(None);
    }
    let psha = prompts_sha256(prompts);
    let eh = evidence_hash(cand.bundle, policy_version, &psha)?;
    // Bead 0ho: the threshold comes from the candidate (daemon-derived:
    // max(class-level floor, configured review.quorum)); the class level
    // alone no longer silently fixes it here.
    let quorum = cand.quorum;
    let bind = binding(
        cand.id,
        &eh,
        cand.verdict,
        cand.proposed_op_kind,
        policy_version,
        &psha,
        reviewers,
        quorum,
    );
    Ok(Some(ReviewRequest {
        id: bind,
        ts: now,
        evidence_hash: eh,
        candidate_ids: vec![cand.id.to_string()],
        bundle: bundle_to_json(cand.bundle)?,
        quorum,
        reviewers: reviewers.to_vec(),
        reviewer: None,
        expires_at: now.add(ttl),
        policy_version: policy_version.to_string(),
        prompt_sha256: psha,
        proposed_op_kind: cand.proposed_op_kind.to_string(),
    }))
}

/// Build requests for every candidate needing review (§23.8 batches the
/// EVIDENCE bundle; requests stay per-candidate so `candidate_ids` and
/// quorum stay attributable — a dispatcher may merge them later).
pub fn collect_requests(
    cands: &[ReviewCandidate<'_>],
    reviewers: &[String],
    now: Timestamp,
    ttl: Duration,
    policy_version: &str,
    prompts: &ReviewPrompts,
) -> Result<Vec<ReviewRequest>, HmcmError> {
    let mut out = Vec::new();
    for c in cands {
        if let Some(r) = build_request(*c, reviewers, now, ttl, policy_version, prompts)? {
            out.push(r);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Redaction — the copy sent to external reviewers (stored bundle untouched)
// ---------------------------------------------------------------------------

/// Per-string-field cap for the sent copy. 512 chars is plenty for paths
/// and names; anything longer is truncated to keep the prompt bounded.
const REDACT_MAX_STR: usize = 512;

fn cap_str(s: &str) -> String {
    if s.chars().count() <= REDACT_MAX_STR {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(REDACT_MAX_STR).collect();
        t.push('…');
        t
    }
}

fn strip_controls(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// `$HOME` prefix → `~` (keeps the rest of the path visible).
fn home_tilde(s: &str, home: &str) -> String {
    if home.is_empty() {
        return s.to_string();
    }
    if s == home {
        return "~".to_string();
    }
    if let Some(rest) = s.strip_prefix(home) {
        if rest.starts_with('/') {
            return format!("~{rest}");
        }
    }
    s.to_string()
}

/// Strip userinfo from a URL: `scheme://user:pass@host/path` →
/// `scheme://host/path`. Non-URL strings pass through unchanged.
fn strip_userinfo(s: &str) -> String {
    let Some(sep) = s.find("://") else {
        return s.to_string();
    };
    let (scheme, rest) = s.split_at(sep + 3);
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at) = authority.rfind('@') else {
        return s.to_string();
    };
    format!("{scheme}{}{}", &authority[at + 1..], &rest[authority_end..])
}

fn basename_of(s: &str) -> String {
    Path::new(s)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| s.to_string())
}

fn redact_string(key: Option<&str>, s: &str, home: &str) -> String {
    let mut out = strip_userinfo(s);
    out = home_tilde(&out, home);
    // Processes entries: exe basename only — never the full command line.
    if key == Some("exe") || key == Some("comm") {
        out = basename_of(&out);
    }
    out = strip_controls(&out);
    cap_str(&out)
}

fn redact_value(v: &Value, key: Option<&str>, home: &str) -> Value {
    match v {
        Value::String(s) => Value::String(redact_string(key, s, home)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|i| redact_value(i, key, home)).collect())
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                if k == "cmdline" || k == "command_line" || k == "args" {
                    continue; // full process command lines never leave
                }
                let mut val = redact_value(val, Some(k.as_str()), home);
                if k == "processes" {
                    if let Value::Array(ref mut arr) = val {
                        for item in arr.iter_mut() {
                            if let Value::Object(ref mut m) = item {
                                if let Some(Value::String(exe)) = m.get("exe").cloned() {
                                    let b = basename_of(&strip_controls(&exe));
                                    m.insert("exe".to_string(), Value::String(cap_str(&b)));
                                }
                                m.remove("cmdline");
                                m.remove("command_line");
                                m.remove("args");
                            }
                        }
                    }
                }
                out.insert(k.clone(), val);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Redacted copy of a stored evidence bundle, safe to send to external
/// reviewer CLIs (bead 54y step 1). The stored `bundle` is untouched:
/// - `$HOME` prefix → `~` (basenames and parent names survive, so
///   reviewer `.ssh`/`.env` rules still fire);
/// - git remote URLs: userinfo stripped (`scheme://host/path`);
/// - `processes` entries: `exe`/`comm` basename only, cmdline dropped;
/// - control chars/newlines stripped from every string;
/// - every string capped at 512 chars.
pub fn redact_bundle_json(bundle: &Value) -> Value {
    let home = std::env::var("HOME").unwrap_or_default();
    redact_value(bundle, None, &home)
}

// ---------------------------------------------------------------------------
// Dispatch abstraction
// ---------------------------------------------------------------------------

/// Advisory review transport (§23.8: "spawn claude.review + codex.review,
/// deadline 120s each, bounded concurrency").
///
/// Contract: `dispatch` performs ONE review attempt for
/// `req.reviewer` (or the dispatcher's default when `None`) and returns a
/// schema-shaped [`ReviewResponse`]. Transport failures, timeouts, and
/// parse failures MUST surface as `ReviewVote::Abstain` (or be omitted by
/// the caller so they count as timeouts) — never as `Approve`. Impls
/// should be deadline-bounded internally; this trait is sync so the
/// caller controls concurrency.
///
/// GAP(p3A/exec): no IPC/reviewer transport exists yet — real impls plug
/// in here (agent hook IPC, §26; bounded worker pool, §13.1).
pub trait ReviewDispatcher: Send + Sync {
    fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse;
}

/// One reviewer-CLI invocation: runs `program` with `args`, feeds
/// `stdin_text` on stdin, returns (stdout, exit_ok). Injectable so tests
/// use a fake script — real `claude`/`codex` are never invoked in tests.
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_text: &str,
        cwd: &Path,
        deadline: Duration,
    ) -> Result<(String, bool), String>;
}

struct ProdRunner;

impl CommandRunner for ProdRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_text: &str,
        cwd: &Path,
        deadline: Duration,
    ) -> Result<(String, bool), String> {
        run_cli(program, args, stdin_text, cwd, deadline)
    }
}

fn run_cli(
    program: &str,
    args: &[String],
    stdin_text: &str,
    cwd: &Path,
    deadline: Duration,
) -> Result<(String, bool), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Scrub HMCM_* so our own env never leaks into the reviewer
        // process; *_API_KEY passthrough is kept for reviewer auth.
        .env_remove("HMCM_HOME");
    for (k, _) in std::env::vars() {
        if k.starts_with("HMCM_") {
            cmd.env_remove(k);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn {program}: {e}"))?;
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(stdin_text.as_bytes());
    } // drop closes stdin so the child sees EOF
    let start = Instant::now();
    // ponytail: manual poll + process-group kill instead of a wait
    // timeout crate. Ceiling: stdin written synchronously (bounded
    // prompt+redacted bundle), stdout read after exit; fine for a
    // bounded JSON answer, not for streaming output.
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            let mut out = String::new();
            if let Some(mut so) = child.stdout.take() {
                let _ = so.read_to_string(&mut out);
            }
            return Ok((out, status.success()));
        }
        if start.elapsed() >= deadline {
            kill_group(&mut child);
            let _ = child.wait();
            return Err("timeout".to_string());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn kill_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // Negative pid targets the whole process group we created.
        let pid = child.id() as i32;
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn empty_tmpdir(tag: &str) -> Result<PathBuf, String> {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("hmcm-review-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn abstain(req: &ReviewRequest, reviewer: &str, why: &str, latency_ms: u64) -> ReviewResponse {
    ReviewResponse {
        request_id: req.id.clone(),
        reviewer: reviewer.to_string(),
        vote: ReviewVote::Abstain,
        confidence: None,
        reasons: Some(why.to_string()),
        missing_evidence: None,
        latency_ms: Some(latency_ms),
        ts: req.ts,
        tokens_used: None,
    }
}

/// Only these reviewer ids map to a real CLI (bead 0p2). Any other id
/// must abstain — never alias to another CLI, or `["claude","other"]`
/// would run claude twice and count as two independent reviewers.
pub const VALID_REVIEWERS: [&str; 2] = ["claude", "codex"];

pub fn is_valid_reviewer(id: &str) -> bool {
    VALID_REVIEWERS.contains(&id)
}

/// Unwrap a CLI envelope to the reviewer's reply text, when present:
/// - claude `--output-format json` wraps the reply in `.result`;
/// - codex `-o <file>` writes the final message raw (no envelope);
/// - a bare reply object has none of these keys and parses as-is.
///
/// Pure unwrap — the reply itself must still pass the strict
/// [`parse_reviewer_reply`] binding/candidate/verdict checks.
fn unwrap_envelope(raw: &str) -> Option<String> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    match obj.get("result") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => None, // envelope present but result is not text
        None => None,
    }
}

/// Token usage reported by a CLI envelope, when present (advisory —
/// claude json carries `usage{input_tokens,output_tokens}`; codex -o
/// writes no envelope so usage is usually absent). Never estimated.
fn envelope_tokens(raw: &str) -> Option<u64> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let usage = v.get("usage")?;
    let get = |k: &str| usage.get(k).and_then(Value::as_u64).unwrap_or(0);
    let total = get("input_tokens") + get("output_tokens");
    if total > 0 {
        Some(total)
    } else {
        None
    }
}

/// Strict reviewer-response parser: expects ONE JSON object
/// `{binding, candidate_id, verdict: approve|reject|abstain, reason,
/// missing_evidence?}`. Wrong binding/candidate or any parse failure
/// → `None` (caller maps to Abstain; no lenient text fallback).
/// `missing_evidence` (array of strings, may be omitted) is captured
/// advisory-only — it never changes the vote.
pub fn parse_reviewer_reply(
    raw: &str,
    expect_binding: &str,
    expect_candidate: &str,
) -> Option<(ReviewVote, Option<String>, Option<String>)> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    if obj.get("binding")?.as_str()? != expect_binding {
        return None;
    }
    if obj.get("candidate_id")?.as_str()? != expect_candidate {
        return None;
    }
    let vote = ReviewVote::parse(obj.get("verdict")?.as_str()?)?;
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .map(str::to_string);
    let missing = match obj.get("missing_evidence") {
        None => None,
        Some(Value::Array(items)) => {
            let fields: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            if fields.is_empty() {
                None
            } else {
                Some(fields.join(", "))
            }
        }
        Some(_) => None, // malformed advisory field must not fail a valid vote
    };
    Some((vote, reason, missing))
}

/// Transport that dispatches to real reviewer CLIs behind a
/// [`ReviewDispatcher`]. Roles are positional: reviewers[0] gets
/// `prompts.forensic`, reviewers[1] (and beyond) gets `prompts.risk`.
pub struct CliDispatcher {
    pub prompts: ReviewPrompts,
    pub runner: Box<dyn CommandRunner>,
    pub deadline: Duration,
}

impl CliDispatcher {
    pub fn production(prompts: ReviewPrompts) -> Self {
        CliDispatcher {
            prompts,
            runner: Box::new(ProdRunner),
            deadline: REVIEW_DEADLINE,
        }
    }

    pub fn with_runner(
        prompts: ReviewPrompts,
        runner: Box<dyn CommandRunner>,
        deadline: Duration,
    ) -> Self {
        CliDispatcher {
            prompts,
            runner,
            deadline,
        }
    }
}

impl ReviewDispatcher for CliDispatcher {
    fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse {
        let start = Instant::now();
        let reviewer = req.reviewer.clone().unwrap_or_default();
        // Bead 0p2: unknown reviewer ids abstain — never alias to a CLI.
        if !is_valid_reviewer(&reviewer) {
            return abstain(
                req,
                &reviewer,
                "unknown reviewer (only claude/codex are dispatchable)",
                start.elapsed().as_millis() as u64,
            );
        }
        let idx = req
            .reviewers
            .iter()
            .position(|r| r == &reviewer)
            .unwrap_or(usize::MAX);
        // Positional roles: [0] → forensic, [1+] → risk. Unknown
        // reviewer name falls back to forensic (index 0 default).
        let prompt_text = if idx == 1 || idx > 1 {
            self.prompts.risk.as_str()
        } else {
            self.prompts.forensic.as_str()
        };
        let candidate_id = req.candidate_ids.first().cloned().unwrap_or_default();
        let redacted = redact_bundle_json(&req.bundle);
        let stdin_text = format!(
            "{prompt_text}\n\nBinding: {}\nCandidate: {}\n\nEvidence:\n{}",
            req.id, candidate_id, redacted
        );

        let dir = match empty_tmpdir("run") {
            Ok(d) => d,
            Err(_) => {
                return abstain(
                    req,
                    &reviewer,
                    "temp cwd unavailable",
                    start.elapsed().as_millis() as u64,
                )
            }
        };
        // `is_valid_reviewer` above makes this match exhaustive in
        // practice; the wildcard arm is unreachable defense-in-depth.
        let (program, args): (&str, Vec<String>) = match reviewer.as_str() {
            "codex" => {
                let out = dir.join("out.json");
                (
                    "codex",
                    vec![
                        "exec".into(),
                        "--ephemeral".into(),
                        "-s".into(),
                        "read-only".into(),
                        "-o".into(),
                        out.to_string_lossy().into_owned(),
                        "-".into(),
                    ],
                )
            }
            "claude" => (
                "claude",
                vec![
                    "-p".into(),
                    "--output-format".into(),
                    "json".into(),
                    "--tools".into(),
                    "".into(),
                    "--no-session-persistence".into(),
                ],
            ),
            _ => {
                return abstain(
                    req,
                    &reviewer,
                    "unknown reviewer (only claude/codex are dispatchable)",
                    start.elapsed().as_millis() as u64,
                )
            }
        };
        let out_file = dir.join("out.json");
        let run = self
            .runner
            .run(program, &args, &stdin_text, &dir, self.deadline);
        // Codex writes its final message to the -o file; prefer it when
        // the runner produced one, else fall back to stdout.
        let file_reply = fs::read_to_string(&out_file).ok();
        let _ = fs::remove_dir_all(&dir);
        let (stdout, ok) = match run {
            Ok(v) => v,
            Err(e) => {
                return abstain(req, &reviewer, &e, start.elapsed().as_millis() as u64);
            }
        };
        if !ok {
            return abstain(
                req,
                &reviewer,
                "reviewer exited nonzero",
                start.elapsed().as_millis() as u64,
            );
        }
        let stdout = file_reply.unwrap_or(stdout);
        // Envelope unwrap (bead w16): claude --output-format json wraps
        // the reply text in `.result`; codex -o writes it raw. Try the
        // unwrap first, then the raw text — both must still pass the
        // strict parse. Token usage is read from the envelope only.
        let tokens_used = envelope_tokens(&stdout);
        let reply_text = unwrap_envelope(&stdout).unwrap_or(stdout);
        match parse_reviewer_reply(&reply_text, &req.id, &candidate_id) {
            Some((vote, reason, missing)) => ReviewResponse {
                request_id: req.id.clone(),
                reviewer: reviewer.clone(),
                vote,
                confidence: None,
                reasons: reason,
                missing_evidence: missing,
                latency_ms: Some(start.elapsed().as_millis() as u64),
                ts: req.ts,
                tokens_used,
            },
            None => abstain(
                req,
                &reviewer,
                "unparseable reviewer reply",
                start.elapsed().as_millis() as u64,
            ),
        }
    }
}

/// Always-abstain dispatcher: every request resolves to
/// `Abstain`/`unavailable` → quorum aggregates to `Partial` (defer).
/// Correct fail-safe default for observe-only cycles and tests.
pub struct NoopDispatcher;

impl ReviewDispatcher for NoopDispatcher {
    fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse {
        ReviewResponse {
            request_id: req.id.clone(),
            reviewer: req.reviewer.clone().unwrap_or_else(|| "noop".to_string()),
            vote: ReviewVote::Abstain,
            confidence: None,
            reasons: Some("review dispatcher unavailable".into()),
            missing_evidence: None,
            latency_ms: Some(0),
            ts: req.ts,
            tokens_used: None,
        }
    }
}

/// Wraps another dispatcher with a `tracing` log line per attempt —
/// the "Logging impl" for ops visibility without changing semantics.
pub struct LoggingDispatcher<D: ReviewDispatcher + ?Sized> {
    pub inner: D,
}

impl<D: ReviewDispatcher + ?Sized> ReviewDispatcher for LoggingDispatcher<D> {
    fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse {
        let r = self.inner.dispatch(req);
        tracing::info!(
            request_id = %req.id,
            reviewer = %r.reviewer,
            vote = r.vote.as_str(),
            latency_ms = ?r.latency_ms,
            "review attempt complete"
        );
        r
    }
}

// ---------------------------------------------------------------------------
// Quorum aggregation (§23.8) — pure logic
// ---------------------------------------------------------------------------

/// §23.8 outcome. `Partial` == defer (abstain/timeout/unavailable/
/// parse-fail) — it is NOT a rejection and NOT an approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumOutcome {
    Approved,
    Rejected,
    Partial,
}

impl QuorumOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            QuorumOutcome::Approved => "approved",
            QuorumOutcome::Rejected => "rejected",
            QuorumOutcome::Partial => "partial",
        }
    }
}

/// Aggregated quorum result for one request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuorumReport {
    pub request_id: String,
    pub evidence_hash: String,
    pub outcome: QuorumOutcome,
    pub approve: u32,
    pub reject: u32,
    pub abstain: u32,
    /// Expected reviewers that produced no response before the deadline.
    pub timeouts: u32,
    pub responses: Vec<ReviewResponse>,
}

/// §23.8 aggregation, exactly:
/// - `approve >= quorum && reject == 0 && abstain == 0 && timeouts == 0`
///   → Approved (spec writes `approve==2` for quorum 2; `>=` is identical
///   whenever `reviewers.len() == quorum`, and strictly more permissive
///   only for oversized reviewer pools).
/// - ANY reject → Rejected (rejection dominates; no quorum math needed).
/// - otherwise → Partial (defer).
///
/// `timeouts` = reviewers in `req.reviewers` with no (deduped) response.
/// An expired request (`now > expires_at`) is never Approved.
pub fn aggregate_quorum(
    req: &ReviewRequest,
    responses: &[ReviewResponse],
    now: Timestamp,
) -> QuorumReport {
    let expired = now > req.expires_at;
    let mut approve = 0u32;
    let mut reject = 0u32;
    let mut abstain = 0u32;
    // Dedup by reviewer name: the same id twice counts ONCE (bead 0p2).
    // `timeouts` is computed against the deduped pool below.
    let mut seen: HashSet<&str> = HashSet::new();
    for r in responses {
        if r.request_id != req.id {
            continue; // stray/foreign response — not evidence for this req
        }
        if !seen.insert(r.reviewer.as_str()) {
            continue; // same reviewer twice — first vote wins
        }
        match r.vote {
            ReviewVote::Approve => approve += 1,
            ReviewVote::Reject => reject += 1,
            ReviewVote::Abstain => abstain += 1,
        }
    }
    let pool = req.deduped_reviewers().len() as u32;
    let timeouts = pool.saturating_sub(seen.len() as u32);

    let outcome = if expired {
        QuorumOutcome::Partial
    } else if reject > 0 {
        QuorumOutcome::Rejected
    } else if approve >= req.quorum && abstain == 0 && timeouts == 0 {
        QuorumOutcome::Approved
    } else {
        QuorumOutcome::Partial
    };

    QuorumReport {
        request_id: req.id.clone(),
        evidence_hash: req.evidence_hash.clone(),
        outcome,
        approve,
        reject,
        abstain,
        timeouts,
        responses: responses.to_vec(),
    }
}

/// Dispatch `req` to every reviewer in `req.reviewers` (one attempt each,
/// `req.for_reviewer(r)` scoped) and aggregate. Synchronous and
/// sequential — callers needing the §23.8 bounded-concurrency fan-out
/// should shard across worker threads; aggregation is identical.
pub fn run_quorum<D: ReviewDispatcher + ?Sized>(
    dispatcher: &D,
    req: &ReviewRequest,
    now: Timestamp,
) -> QuorumReport {
    let deduped = req.deduped_reviewers();
    let mut responses = Vec::with_capacity(deduped.len());
    for reviewer in &deduped {
        responses.push(dispatcher.dispatch(&req.for_reviewer(reviewer)));
    }
    aggregate_quorum(req, &responses, now)
}

// ---------------------------------------------------------------------------
// Ratchet — advisory annotations only, NEVER decision changes (SI-8)
// ---------------------------------------------------------------------------

/// The SI-8 ratchet text stamped into every annotation so downstream
/// consumers (ledger, CLI, exec) cannot mistake approval for promotion.
pub const ADVISORY_RATCHET_NOTE: &str =
    "advisory-only (SI-8): approval may move UNCERTAIN→proceed-to-plan or \
     →preserve; it NEVER upgrades PROTECTED/UNKNOWN/vetoed candidates and \
     exec-time L4 revalidation still applies";

/// Serialize a [`QuorumReport`] as an evidence annotation — the "record
/// quorum results back as evidence" half of the ratchet. The annotation is
/// pure data: it carries the outcome and the advisory disclaimer, and
/// deliberately contains NO tier/verdict mutation fields.
pub fn quorum_annotation(report: &QuorumReport) -> Value {
    serde_json::json!({
        "review_quorum": {
            "request_id": report.request_id,
            "evidence_hash": report.evidence_hash,
            "outcome": report.outcome.as_str(),
            "approve": report.approve,
            "reject": report.reject,
            "abstain": report.abstain,
            "timeouts": report.timeouts,
            "advisory_only": true,
            "ratchet": ADVISORY_RATCHET_NOTE,
        }
    })
}

/// Attach the quorum annotation to a serialized evidence bundle (§23.8
/// review bundle). Mutates the JSON only — the [`Verdict`] and
/// [`EvidenceBundle`] are untouched (advisory ratchet).
pub fn annotate_bundle_json(bundle_json: &mut Value, report: &QuorumReport) {
    if let Value::Object(ref mut map) = bundle_json {
        map.insert(
            "review_quorum".to_string(),
            quorum_annotation(report)["review_quorum"].clone(),
        );
    }
}

// ---------------------------------------------------------------------------
// Tests — pure quorum/aggregation/request logic
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::verdict::{AdapterClass, ArtifactCategory, Certainty, FactorContribution, Tier};
    use std::path::PathBuf;

    fn verdict(level: ReviewLevel) -> Verdict {
        Verdict {
            tier: Tier::Uncertain,
            certainty: Certainty::Likely,
            confidence: 0.6,
            basis: "adapter rust target; v1-narrowed".into(),
            alternatives: vec![],
            factors: vec![FactorContribution {
                name: "f".into(),
                weight: 1.0,
                note: "n".into(),
            }],
            vetoes: vec![],
            requires_review: level,
            safe_eligible: false,
            quarantine_eligible: true,
            policy_rule_id: None,
        }
    }

    fn bundle() -> EvidenceBundle {
        EvidenceBundle {
            path: PathBuf::from("/proj/target"),
            canonical: PathBuf::from("/proj/target"),
            category: ArtifactCategory::new("rust"),
            adapter_class: Some(AdapterClass::Regenerable),
            collected_at: Timestamp::from_millis(1_000),
            ..Default::default()
        }
    }

    fn reviewers() -> Vec<String> {
        vec!["claude".into(), "codex".into()]
    }

    fn prompts() -> ReviewPrompts {
        ReviewPrompts {
            forensic: "FORENSIC-PROMPT".into(),
            risk: "RISK-PROMPT".into(),
        }
    }

    fn req(level: ReviewLevel) -> ReviewRequest {
        let b = bundle();
        let v = verdict(level);
        build_request(
            ReviewCandidate {
                id: "cand-1",
                bundle: &b,
                verdict: &v,
                proposed_op_kind: "delete_tree",
                quorum: quorum_for(level),
            },
            &reviewers(),
            Timestamp::from_millis(2_000),
            Duration::from_secs(1800),
            "pol-v1",
            &prompts(),
        )
        .unwrap()
        .unwrap()
    }

    fn resp(req: &ReviewRequest, reviewer: &str, vote: ReviewVote) -> ReviewResponse {
        ReviewResponse {
            request_id: req.id.clone(),
            reviewer: reviewer.into(),
            vote,
            confidence: Some(0.9),
            reasons: None,
            missing_evidence: None,
            latency_ms: Some(10),
            ts: req.ts,
            tokens_used: None,
        }
    }

    #[test]
    fn no_review_level_produces_no_request() {
        let b = bundle();
        let v = verdict(ReviewLevel::None);
        let r = build_request(
            ReviewCandidate {
                id: "c",
                bundle: &b,
                verdict: &v,
                proposed_op_kind: "delete_tree",
                quorum: 0,
            },
            &reviewers(),
            Timestamp::from_millis(0),
            Duration::from_secs(60),
            "p",
            &prompts(),
        )
        .unwrap();
        assert!(r.is_none());
    }

    #[test]
    fn dual_sets_quorum_2_single_sets_1() {
        assert_eq!(quorum_for(ReviewLevel::Dual), 2);
        assert_eq!(quorum_for(ReviewLevel::Single), 1);
        assert_eq!(req(ReviewLevel::Dual).quorum, 2);
        assert_eq!(req(ReviewLevel::Single).quorum, 1);
        assert_eq!(
            req(ReviewLevel::Dual).expires_at,
            Timestamp::from_millis(2_000 + 1_800_000)
        );
    }

    #[test]
    fn evidence_hash_is_stable_and_policy_sensitive() {
        let b = bundle();
        let h1 = evidence_hash(&b, "pol-v1", "prompt-v1").unwrap();
        let h2 = evidence_hash(&b, "pol-v1", "prompt-v1").unwrap();
        let h3 = evidence_hash(&b, "pol-v2", "prompt-v1").unwrap();
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn evidence_hash_ignores_volatile_cycle_facts() {
        // Bead xir: collected_at/processes/leases/coverage are per-cycle
        // observations — an approval must survive a rescan of the same
        // artifact, so they are excluded from the hash. Durable facts
        // (size) still change the hash.
        let b = bundle();
        let h1 = evidence_hash(&b, "pol-v1", "prompt-v1").unwrap();
        let mut b2 = b.clone();
        b2.collected_at = Timestamp::from_millis(9_999_999);
        b2.processes.push(hmcm_core::ProcessRef {
            pid: 4242,
            start_time_ns: 1,
            boot_uuid: None,
            comm: "somewhere".into(),
            relation: hmcm_core::verdict::ProcRelation::OpenFdInside,
        });
        let h2 = evidence_hash(&b2, "pol-v1", "prompt-v1").unwrap();
        assert_eq!(h1, h2, "volatile facts must not change the evidence hash");
        let mut b3 = b.clone();
        b3.size_bytes += 1;
        let h3 = evidence_hash(&b3, "pol-v1", "prompt-v1").unwrap();
        assert_ne!(h1, h3, "durable fact change must change the hash");
    }

    #[test]
    fn quorum_all_approve_is_approved() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Approve),
        ];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Approved);
        assert_eq!(rep.approve, 2);
        assert_eq!(rep.timeouts, 0);
    }

    #[test]
    fn any_reject_is_rejected() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Reject),
        ];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Rejected);
        assert_eq!(rep.reject, 1);
    }

    #[test]
    fn abstain_or_timeout_is_partial_defer() {
        let r = req(ReviewLevel::Dual);
        // one approve + one abstain
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Abstain),
        ];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
        assert_eq!(rep.abstain, 1);

        // missing second reviewer → timeout → Partial
        let only_one = vec![resp(&r, "claude", ReviewVote::Approve)];
        let rep2 = aggregate_quorum(&r, &only_one, r.ts);
        assert_eq!(rep2.outcome, QuorumOutcome::Partial);
        assert_eq!(rep2.timeouts, 1);
    }

    #[test]
    fn foreign_responses_are_ignored() {
        let r = req(ReviewLevel::Dual);
        let mut foreign = resp(&r, "mallory", ReviewVote::Approve);
        foreign.request_id = "other-req".into();
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Approve),
            foreign,
        ];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        assert_eq!(rep.approve, 2);
        assert_eq!(rep.outcome, QuorumOutcome::Approved);
    }

    #[test]
    fn noop_dispatcher_defers_everything() {
        let r = req(ReviewLevel::Dual);
        let rep = run_quorum(&NoopDispatcher, &r, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
        assert_eq!(rep.abstain, 2);
        assert_eq!(rep.timeouts, 0);
    }

    #[test]
    fn logging_dispatcher_wraps_inner() {
        struct ApproveAll;
        impl ReviewDispatcher for ApproveAll {
            fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse {
                resp(
                    req,
                    req.reviewer.as_deref().unwrap_or("x"),
                    ReviewVote::Approve,
                )
            }
        }
        let r = req(ReviewLevel::Dual);
        let d = LoggingDispatcher { inner: ApproveAll };
        let rep = run_quorum(&d, &r, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Approved);
    }

    #[test]
    fn annotation_is_advisory_and_carries_ratchet() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Approve),
        ];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        let ann = quorum_annotation(&rep);
        assert_eq!(ann["review_quorum"]["outcome"], "approved");
        assert_eq!(ann["review_quorum"]["advisory_only"], true);
        assert!(ann["review_quorum"]["ratchet"]
            .as_str()
            .unwrap()
            .contains("NEVER upgrades"));
        // no tier mutation fields anywhere in the annotation
        let s = ann.to_string();
        assert!(!s.contains("\"tier\""));

        let mut bundle_json = bundle_to_json(&bundle()).unwrap();
        annotate_bundle_json(&mut bundle_json, &rep);
        assert_eq!(
            bundle_json["review_quorum"]["request_id"],
            rep.request_id.as_str()
        );
    }

    #[test]
    fn binding_stable_and_tier_sensitive() {
        let v = verdict(ReviewLevel::Dual);
        let b1 = binding(
            "cand-1",
            "eh",
            &v,
            "delete_tree",
            "pol-v1",
            "psha",
            &reviewers(),
            2,
        );
        let b2 = binding(
            "cand-1",
            "eh",
            &v,
            "delete_tree",
            "pol-v1",
            "psha",
            &reviewers(),
            2,
        );
        assert_eq!(b1, b2);
        assert_eq!(b1.len(), 64);
        let mut v2 = v.clone();
        v2.tier = Tier::Safe;
        let b3 = binding(
            "cand-1",
            "eh",
            &v2,
            "delete_tree",
            "pol-v1",
            "psha",
            &reviewers(),
            2,
        );
        assert_ne!(b1, b3, "tier change must change binding");
    }

    #[test]
    fn request_id_is_binding_not_evidence_hash() {
        let r = req(ReviewLevel::Dual);
        assert_ne!(r.id, r.evidence_hash);
        assert_eq!(r.id.len(), 64);
        assert_eq!(r.prompt_sha256, prompts_sha256(&prompts()));
    }

    #[test]
    fn redaction_strips_userinfo_home_and_cmdline() {
        let home = std::env::var("HOME").unwrap_or_default();
        let v = serde_json::json!({
            "path": format!("{home}/.ssh/id_rsa"),
            "git": {"upstream": "https://user:secret@github.com/foo/bar.git"},
            "processes": [{
                "pid": 7,
                "exe": "/usr/bin/env",
                "comm": "/bin/zsh",
                "cmdline": "zsh -c secret-token"
            }],
            "note": "line1\nline2"
        });
        let r = redact_bundle_json(&v);
        assert_eq!(r["git"]["upstream"], "https://github.com/foo/bar.git");
        assert_eq!(r["path"], "~/.ssh/id_rsa");
        assert_eq!(r["processes"][0]["exe"], "env");
        assert_eq!(r["processes"][0]["comm"], "zsh");
        assert!(r["processes"][0].get("cmdline").is_none());
        assert!(!r["note"].as_str().unwrap().contains('\n'));
        // stored input untouched
        assert_eq!(
            v["git"]["upstream"],
            "https://user:secret@github.com/foo/bar.git"
        );
        assert!(v["path"].as_str().unwrap().contains(".ssh"));
    }

    #[test]
    fn parser_rejects_wrong_binding_and_garbage() {
        let good = r#"{"binding":"B","candidate_id":"c1","verdict":"approve","reason":"ok"}"#;
        assert_eq!(
            parse_reviewer_reply(good, "B", "c1"),
            Some((ReviewVote::Approve, Some("ok".to_string()), None))
        );
        assert_eq!(parse_reviewer_reply(good, "WRONG", "c1"), None);
        assert_eq!(parse_reviewer_reply(good, "B", "other"), None);
        assert_eq!(parse_reviewer_reply("not json", "B", "c1"), None);
        assert_eq!(
            parse_reviewer_reply(
                r#"{"binding":"B","candidate_id":"c1","verdict":"maybe"}"#,
                "B",
                "c1"
            ),
            None
        );
    }

    #[test]
    fn parser_text_format_reply_is_abstain_not_lenient() {
        // The pre-fix prompt format (VERDICT:/CANDIDATE:/REASON:) must
        // NOT parse — single JSON schema only (bead w16).
        let text = "VERDICT: approve\nCANDIDATE: c1\nREASON: looks fine";
        assert_eq!(parse_reviewer_reply(text, "B", "c1"), None);
    }

    #[test]
    fn parser_captures_missing_evidence_advisory() {
        let good = r#"{"binding":"B","candidate_id":"c1","verdict":"reject","reason":"no proof","missing_evidence":["owner","coverage"]}"#;
        assert_eq!(
            parse_reviewer_reply(good, "B", "c1"),
            Some((
                ReviewVote::Reject,
                Some("no proof".to_string()),
                Some("owner, coverage".to_string())
            ))
        );
        // Empty array / omitted field both capture as None.
        let empty = r#"{"binding":"B","candidate_id":"c1","verdict":"approve","reason":"ok","missing_evidence":[]}"#;
        assert_eq!(
            parse_reviewer_reply(empty, "B", "c1"),
            Some((ReviewVote::Approve, Some("ok".to_string()), None))
        );
    }

    #[test]
    fn unwrap_envelope_handles_claude_shape_only() {
        assert_eq!(
            unwrap_envelope(r#"{"result":"hello","usage":{}}"#),
            Some("hello".to_string())
        );
        // Bare reply JSON (codex -o raw) has no envelope.
        assert_eq!(
            unwrap_envelope(r#"{"binding":"B","candidate_id":"c1"}"#),
            None
        );
        assert_eq!(unwrap_envelope("not json"), None);
        assert_eq!(
            envelope_tokens(r#"{"usage":{"input_tokens":10,"output_tokens":5}}"#),
            Some(15)
        );
        assert_eq!(envelope_tokens(r#"{"binding":"B"}"#), None);
    }

    struct FakeRunner {
        reply_for: fn(&str, &str, &Path) -> (String, bool),
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &self,
            program: &str,
            _args: &[String],
            stdin_text: &str,
            cwd: &Path,
            _deadline: Duration,
        ) -> Result<(String, bool), String> {
            Ok((self.reply_for)(program, stdin_text, cwd))
        }
    }

    fn approve_reply(stdin_text: &str) -> String {
        // Extract binding/candidate the dispatcher embedded, echo approve.
        let binding = stdin_text
            .lines()
            .find(|l| l.starts_with("Binding: "))
            .unwrap()
            .trim_start_matches("Binding: ");
        let cand = stdin_text
            .lines()
            .find(|l| l.starts_with("Candidate: "))
            .unwrap()
            .trim_start_matches("Candidate: ");
        format!(
            r#"{{"binding":"{binding}","candidate_id":"{cand}","verdict":"approve","reason":"ok"}}"#
        )
    }

    #[test]
    fn cli_dispatcher_fake_approve_x2_reaches_quorum() {
        let r = req(ReviewLevel::Dual);
        let fake = FakeRunner {
            reply_for: |_prog, stdin, _cwd| (approve_reply(stdin), true),
        };
        let d = CliDispatcher::with_runner(prompts(), Box::new(fake), Duration::from_secs(5));
        let rep = run_quorum(&d, &r, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Approved);
        assert_eq!(rep.approve, 2);
    }

    #[test]
    fn cli_dispatcher_fake_failure_is_abstain_not_approve() {
        let r = req(ReviewLevel::Dual);
        let failing = FakeRunner {
            reply_for: |_prog, _stdin, _cwd| (String::new(), false),
        };
        let d = CliDispatcher::with_runner(prompts(), Box::new(failing), Duration::from_secs(5));
        let rep = run_quorum(&d, &r, r.ts);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
        assert_eq!(rep.approve, 0);
        assert_eq!(rep.abstain, 2);
    }

    #[test]
    fn unknown_reviewer_abstains_never_aliases() {
        // Bead 0p2: an unknown id must abstain WITHOUT running any CLI.
        // The fake runner panics if invoked, proving no alias dispatch.
        struct PanicRunner;
        impl CommandRunner for PanicRunner {
            fn run(
                &self,
                _program: &str,
                _args: &[String],
                _stdin_text: &str,
                _cwd: &Path,
                _deadline: Duration,
            ) -> Result<(String, bool), String> {
                panic!("unknown reviewer must not dispatch to any CLI");
            }
        }
        let r = req(ReviewLevel::Dual);
        let d =
            CliDispatcher::with_runner(prompts(), Box::new(PanicRunner), Duration::from_secs(5));
        let gem = d.dispatch(&r.for_reviewer("gemini"));
        assert_eq!(gem.vote, ReviewVote::Abstain);
        assert_eq!(gem.reviewer, "gemini");
        // ...and in aggregation it can never satisfy quorum.
        let mut dup = r.clone();
        dup.reviewers = vec!["claude".into(), "gemini".into()];
        let responses = vec![
            resp(&dup, "claude", ReviewVote::Approve),
            resp(&dup, "gemini", ReviewVote::Abstain),
        ];
        assert_eq!(
            aggregate_quorum(&dup, &responses, dup.ts).outcome,
            QuorumOutcome::Partial
        );
    }

    #[test]
    fn duplicate_reviewer_in_pool_counted_once() {
        // Bead 0p2: ["claude","claude"] is ONE independent reviewer.
        let mut r = req(ReviewLevel::Dual);
        r.reviewers = vec!["claude".into(), "claude".into()];
        assert_eq!(r.deduped_reviewers(), vec!["claude".to_string()]);
        let responses = vec![resp(&r, "claude", ReviewVote::Approve)];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        assert_eq!(rep.approve, 1);
        assert_eq!(rep.timeouts, 0, "deduped pool of 1, 1 answered");
        assert_eq!(
            rep.outcome,
            QuorumOutcome::Partial,
            "quorum 2 unmet by one reviewer"
        );
    }

    #[test]
    fn cli_dispatcher_claude_envelope_and_codex_raw_both_parse() {
        let r = req(ReviewLevel::Dual);
        // claude: --output-format json envelope wrapping the reply in .result
        let claude_fake = FakeRunner {
            reply_for: |prog, stdin, _cwd| {
                assert_eq!(prog, "claude");
                let inner = approve_reply(stdin);
                (
                    format!(
                        r#"{{"type":"result","result":{},"usage":{{"input_tokens":100,"output_tokens":10}}}}"#,
                        serde_json::json!(inner).to_string()
                    ),
                    true,
                )
            },
        };
        let d =
            CliDispatcher::with_runner(prompts(), Box::new(claude_fake), Duration::from_secs(5));
        let resp = d.dispatch(&r.for_reviewer("claude"));
        assert_eq!(resp.vote, ReviewVote::Approve);
        assert_eq!(resp.tokens_used, Some(110));

        // codex: -o file carries the raw JSON (exercised via stdout here;
        // the file-preference path is covered by the same parse below).
        let codex_fake = FakeRunner {
            reply_for: |prog, stdin, _cwd| {
                assert_eq!(prog, "codex");
                (approve_reply(stdin), true)
            },
        };
        let d = CliDispatcher::with_runner(prompts(), Box::new(codex_fake), Duration::from_secs(5));
        let resp = d.dispatch(&r.for_reviewer("codex"));
        assert_eq!(resp.vote, ReviewVote::Approve);
        assert_eq!(resp.tokens_used, None);
    }

    #[test]
    fn cli_dispatcher_garbage_reply_is_abstain() {
        let r = req(ReviewLevel::Dual);
        let garbage = FakeRunner {
            reply_for: |_prog, _stdin, _cwd| ("VERDICT: approve\nnot json at all".into(), true),
        };
        let d = CliDispatcher::with_runner(prompts(), Box::new(garbage), Duration::from_secs(5));
        let resp = d.dispatch(&r.for_reviewer("claude"));
        assert_eq!(resp.vote, ReviewVote::Abstain);
    }

    #[test]
    fn dedup_same_reviewer_twice_does_not_satisfy_quorum() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "claude", ReviewVote::Approve),
        ];
        let rep = aggregate_quorum(&r, &responses, r.ts);
        assert_eq!(rep.approve, 1);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
    }

    #[test]
    fn expired_request_is_not_approved() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Approve),
        ];
        let after = r.expires_at.add(Duration::from_secs(1));
        let rep = aggregate_quorum(&r, &responses, after);
        assert_ne!(rep.outcome, QuorumOutcome::Approved);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
    }

    #[test]
    fn collect_requests_filters_non_review() {
        let b = bundle();
        let v_none = verdict(ReviewLevel::None);
        let v_dual = verdict(ReviewLevel::Dual);
        let cands = [
            ReviewCandidate {
                id: "a",
                bundle: &b,
                verdict: &v_none,
                proposed_op_kind: "delete_tree",
                quorum: 0,
            },
            ReviewCandidate {
                id: "b",
                bundle: &b,
                verdict: &v_dual,
                proposed_op_kind: "delete_tree",
                quorum: quorum_for(ReviewLevel::Dual),
            },
        ];
        let reqs = collect_requests(
            &cands,
            &reviewers(),
            Timestamp::from_millis(0),
            Duration::from_secs(60),
            "p",
            &prompts(),
        )
        .unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].candidate_ids, vec!["b".to_string()]);
    }
}
