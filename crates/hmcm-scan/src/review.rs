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

use std::time::Duration;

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
}

/// §23.8 `ReviewRequest{quorum, expires}` + §22.2 `review_requests` row
/// fields. `bundle` is the §5-schema JSON produced by
/// [`bundle_to_json`]; `reviewer` selects the dispatch target for a single
/// attempt (`None` = dispatcher's choice).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewRequest {
    /// Cache/identity key — set to `evidence_hash` (§23.8 cache reuse).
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
    pub prompt_version: String,
}

impl ReviewRequest {
    /// Clone scoped to one reviewer attempt.
    pub fn for_reviewer(&self, reviewer: &str) -> Self {
        let mut r = self.clone();
        r.reviewer = Some(reviewer.to_string());
        r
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

/// §23.8 evidence hash: `sha256(canonical_json(bundle) +
/// policy_version + prompt_version)`. `bundle_to_json` output is a
/// `serde_json::Value` whose object map is key-sorted (serde_json's
/// default `BTreeMap`), giving a stable canonical form.
pub fn evidence_hash(
    bundle: &EvidenceBundle,
    policy_version: &str,
    prompt_version: &str,
) -> Result<String, HmcmError> {
    let v = bundle_to_json(bundle)?;
    let canonical = serde_json::to_string(&v)?;
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    h.update(b"\x00");
    h.update(policy_version.as_bytes());
    h.update(b"\x00");
    h.update(prompt_version.as_bytes());
    Ok(hex::encode(h.finalize()))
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
    prompt_version: &str,
) -> Result<Option<ReviewRequest>, HmcmError> {
    if !needs_review(cand.verdict) {
        return Ok(None);
    }
    let eh = evidence_hash(cand.bundle, policy_version, prompt_version)?;
    Ok(Some(ReviewRequest {
        id: eh.clone(),
        ts: now,
        evidence_hash: eh,
        candidate_ids: vec![cand.id.to_string()],
        bundle: bundle_to_json(cand.bundle)?,
        quorum: quorum_for(cand.verdict.requires_review),
        reviewers: reviewers.to_vec(),
        reviewer: None,
        expires_at: now.add(ttl),
        policy_version: policy_version.to_string(),
        prompt_version: prompt_version.to_string(),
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
    prompt_version: &str,
) -> Result<Vec<ReviewRequest>, HmcmError> {
    let mut out = Vec::new();
    for c in cands {
        if let Some(r) = build_request(*c, reviewers, now, ttl, policy_version, prompt_version)? {
            out.push(r);
        }
    }
    Ok(out)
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

/// Always-abstain dispatcher: every request resolves to
/// `Abstain`/`unavailable` → quorum aggregates to `Partial` (defer).
/// Correct fail-safe default for observe-only cycles and tests.
pub struct NoopDispatcher;

impl ReviewDispatcher for NoopDispatcher {
    fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse {
        ReviewResponse {
            request_id: req.id.clone(),
            reviewer: req
                .reviewer
                .clone()
                .unwrap_or_else(|| "noop".to_string()),
            vote: ReviewVote::Abstain,
            confidence: None,
            reasons: Some("review dispatcher unavailable".into()),
            missing_evidence: None,
            latency_ms: Some(0),
            ts: req.ts,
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
/// `timeouts` = reviewers in `req.reviewers` with no response. Responses
/// are NOT filtered by `expires_at` here — the dispatcher/collector owns
/// deadline enforcement (§23.8 "deadline 120s each"); late responses are
/// simply absent from `responses`.
pub fn aggregate_quorum(req: &ReviewRequest, responses: &[ReviewResponse]) -> QuorumReport {
    let mut approve = 0u32;
    let mut reject = 0u32;
    let mut abstain = 0u32;
    for r in responses {
        if r.request_id != req.id {
            continue; // stray/foreign response — not evidence for this req
        }
        match r.vote {
            ReviewVote::Approve => approve += 1,
            ReviewVote::Reject => reject += 1,
            ReviewVote::Abstain => abstain += 1,
        }
    }
    let responded = responses.iter().filter(|r| r.request_id == req.id).count() as u32;
    let timeouts = req.reviewers.len().saturating_sub(responded as usize) as u32;

    let outcome = if reject > 0 {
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
) -> QuorumReport {
    let mut responses = Vec::with_capacity(req.reviewers.len());
    for reviewer in &req.reviewers {
        responses.push(dispatcher.dispatch(&req.for_reviewer(reviewer)));
    }
    aggregate_quorum(req, &responses)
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
    use hmcm_core::verdict::{
        AdapterClass, ArtifactCategory, Certainty, FactorContribution, Tier,
    };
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

    fn req(level: ReviewLevel) -> ReviewRequest {
        let b = bundle();
        let v = verdict(level);
        build_request(
            ReviewCandidate { id: "cand-1", bundle: &b, verdict: &v },
            &reviewers(),
            Timestamp::from_millis(2_000),
            Duration::from_secs(1800),
            "pol-v1",
            "prompt-v1",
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
        }
    }

    #[test]
    fn no_review_level_produces_no_request() {
        let b = bundle();
        let v = verdict(ReviewLevel::None);
        let r = build_request(
            ReviewCandidate { id: "c", bundle: &b, verdict: &v },
            &reviewers(),
            Timestamp::from_millis(0),
            Duration::from_secs(60),
            "p",
            "q",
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
        assert_eq!(req(ReviewLevel::Dual).expires_at, Timestamp::from_millis(2_000 + 1_800_000));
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
    fn quorum_all_approve_is_approved() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Approve),
        ];
        let rep = aggregate_quorum(&r, &responses);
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
        let rep = aggregate_quorum(&r, &responses);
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
        let rep = aggregate_quorum(&r, &responses);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
        assert_eq!(rep.abstain, 1);

        // missing second reviewer → timeout → Partial
        let only_one = vec![resp(&r, "claude", ReviewVote::Approve)];
        let rep2 = aggregate_quorum(&r, &only_one);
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
        let rep = aggregate_quorum(&r, &responses);
        assert_eq!(rep.approve, 2);
        assert_eq!(rep.outcome, QuorumOutcome::Approved);
    }

    #[test]
    fn noop_dispatcher_defers_everything() {
        let r = req(ReviewLevel::Dual);
        let rep = run_quorum(&NoopDispatcher, &r);
        assert_eq!(rep.outcome, QuorumOutcome::Partial);
        assert_eq!(rep.abstain, 2);
        assert_eq!(rep.timeouts, 0);
    }

    #[test]
    fn logging_dispatcher_wraps_inner() {
        struct ApproveAll;
        impl ReviewDispatcher for ApproveAll {
            fn dispatch(&self, req: &ReviewRequest) -> ReviewResponse {
                resp(req, req.reviewer.as_deref().unwrap_or("x"), ReviewVote::Approve)
            }
        }
        let r = req(ReviewLevel::Dual);
        let d = LoggingDispatcher { inner: ApproveAll };
        let rep = run_quorum(&d, &r);
        assert_eq!(rep.outcome, QuorumOutcome::Approved);
    }

    #[test]
    fn annotation_is_advisory_and_carries_ratchet() {
        let r = req(ReviewLevel::Dual);
        let responses = vec![
            resp(&r, "claude", ReviewVote::Approve),
            resp(&r, "codex", ReviewVote::Approve),
        ];
        let rep = aggregate_quorum(&r, &responses);
        let ann = quorum_annotation(&rep);
        assert_eq!(ann["review_quorum"]["outcome"], "approved");
        assert_eq!(ann["review_quorum"]["advisory_only"], true);
        assert!(ann["review_quorum"]["ratchet"].as_str().unwrap().contains("NEVER upgrades"));
        // no tier mutation fields anywhere in the annotation
        let s = ann.to_string();
        assert!(!s.contains("\"tier\""));

        let mut bundle_json = bundle_to_json(&bundle()).unwrap();
        annotate_bundle_json(&mut bundle_json, &rep);
        assert_eq!(bundle_json["review_quorum"]["request_id"], rep.request_id.as_str());
    }

    #[test]
    fn collect_requests_filters_non_review() {
        let b = bundle();
        let v_none = verdict(ReviewLevel::None);
        let v_dual = verdict(ReviewLevel::Dual);
        let cands = [
            ReviewCandidate { id: "a", bundle: &b, verdict: &v_none },
            ReviewCandidate { id: "b", bundle: &b, verdict: &v_dual },
        ];
        let reqs = collect_requests(&cands, &reviewers(), Timestamp::from_millis(0), Duration::from_secs(60), "p", "q").unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].candidate_ids, vec!["b".to_string()]);
    }
}
