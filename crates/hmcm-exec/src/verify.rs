//! Post-op reclaim verification (bead hyb, spec §22.3 `verification`
//! ledger kind, E2.3/E-purgeconf/SI-11).
//!
//! After an op commits, re-measure `volume.avail_bytes` (f_bavail) at
//! +30s / +60s / +5m and compare against the before/after captured at
//! execute()-time. Produces a `verification` ledger record whose verdict
//! feeds BOTH ledger honesty (SI-11: estimated ≠ measured, ever) AND the
//! regret sweeper's `clean vs recreated_in_use` determination (E11).
//!
//! `bytes_freed` is a SIGNED f_bavail delta — it may be ≤0. Concurrent ops
//! on the same container serialize measurement windows (E-purgeconf);
//! anything else that could move avail during the window sets the
//! `confounded` flag rather than being silently attributed to the op.

use serde::{Deserialize, Serialize};

/// Post-commit re-measurement offsets (spec E2.3: +30s/+60s/+5m).
pub const VERIFY_OFFSETS_MS: [u64; 3] = [30_000, 60_000, 300_000];

/// Verdict vocabulary — matches the §22.3 ledger enum exactly:
/// `confirmed_reclaimed | confirmed_no_reclaim | pending_reclaim |
///  refuted | unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifyVerdict {
    /// Measured delta accounts for (most of) the predicted reclaim.
    ConfirmedReclaimed,
    /// Delta ≈ 0 within noise — op freed ~nothing measurable. This is
    /// itself a regret-sweeper signal even before statistics kick in.
    ConfirmedNoReclaim,
    /// Delta positive but below the expected range — reclaim may still
    /// be propagating (APFS frees asynchronously, snapshots decay).
    PendingReclaim,
    /// Delta NEGATIVE beyond noise — avail dropped; the op (or something
    /// it triggered) coincided with space loss. Never reported as success.
    Refuted,
    /// Measurement unavailable (statfs failed / volume unmounted).
    Unknown,
}

impl VerifyVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerifyVerdict::ConfirmedReclaimed => "confirmed_reclaimed",
            VerifyVerdict::ConfirmedNoReclaim => "confirmed_no_reclaim",
            VerifyVerdict::PendingReclaim => "pending_reclaim",
            VerifyVerdict::Refuted => "refuted",
            VerifyVerdict::Unknown => "unknown",
        }
    }
}

/// What could have moved `avail_bytes` during a measurement window
/// besides the op itself (E-purgeconf). Any set flag ⇒ `confounded`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confounders {
    /// Other ops that committed on the SAME volume/container inside the
    /// window — their deltas are inseparable from ours.
    pub concurrent_op_ids: Vec<String>,
    /// FSEvents/dirty-root evidence of external writes on the volume.
    pub external_write_evidence: bool,
    /// A purge/empty/snapshot operation ran concurrently (system or hmcm).
    pub concurrent_purge_activity: bool,
    /// Manual/other-UID activity observed (proc sweep delta).
    pub other_activity_observed: bool,
}

impl Confounders {
    pub fn is_confounded(&self) -> bool {
        !self.concurrent_op_ids.is_empty()
            || self.external_write_evidence
            || self.concurrent_purge_activity
            || self.other_activity_observed
    }
}

/// One scheduled re-measurement point.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyPoint {
    /// offset from commit, ms
    pub offset_ms: u64,
    /// scheduled fire time, monotonic ms (Clock epoch)
    pub fire_at_mono_ms: u64,
    /// f_bavail sampled at fire time (None until measured)
    pub avail_bytes: Option<u64>,
    /// signed delta vs pre-op avail at this point
    pub delta_vs_before: Option<i64>,
    pub verdict: Option<VerifyVerdict>,
}

/// The `verification` ledger record payload (spec §22.3).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerificationRecord {
    pub op_id: String,
    pub op_kind: String,
    /// f_bavail BEFORE the op (pre-dispatch sample).
    pub before_avail_bytes: u64,
    /// f_bavail right after commit+settle.
    pub after_avail_bytes: u64,
    /// signed immediate delta (may be ≤0 — SI-11).
    pub signed_delta_bytes: i64,
    /// op's predicted/expected reclaim (estimate — NEVER treated as truth).
    pub expected_reclaim_bytes: u64,
    pub scheduled_offsets_ms: [u64; 3],
    pub points: Vec<VerifyPoint>,
    /// final verdict once all points resolved (or early-exit reason).
    pub verdict: Option<VerifyVerdict>,
    /// confounded flag — delta attribution is unreliable this window.
    pub confounded: bool,
    pub confounders: Confounders,
    // ---- regret-cell attribution (bead 4m5, §23.9) --------------------
    // Captured at commit time so the verify-resolution pass can feed the
    // outcome into RegretTracker without re-deriving plan metadata.
    /// originating candidate id (None for ops with no candidate link).
    #[serde(default)]
    pub candidate_id: Option<String>,
    /// verdict tier at plan time ("safe"|"uncertain"|...).
    #[serde(default)]
    pub tier: Option<String>,
    /// §23.9 cell artifact_class (ArtifactCategory::as_str()).
    #[serde(default)]
    pub artifact_class: Option<String>,
    /// §23.9 cell skip_reason-class (SkipReason::regret_class()).
    #[serde(default)]
    pub skip_class: Option<String>,
    /// fs path the post-commit avail samples are taken on (the op's
    /// primary path; "/" fallback when absent).
    #[serde(default)]
    pub target_path: Option<String>,
}

/// Noise floor for "≈0" deltas: filesystem allocation granularity +
/// background jitter. 1 MiB is deliberately generous — smaller "reclaims"
/// are noise, not signal (GAP: spec gives no numeric floor; documented).
pub const DELTA_NOISE_BYTES: i64 = 1024 * 1024;

/// Fraction of expected reclaim that still counts as confirmed at the
/// final (+5m) point. APFS frees asynchronously; 50% is the honest bar —
/// below that we call it pending/no-reclaim rather than claim success.
/// (GAP: spec defines the verdict enum but not numeric thresholds.)
pub const CONFIRM_RATIO_NUM: u64 = 1;
pub const CONFIRM_RATIO_DEN: u64 = 2; // ≥50% of expected

/// Classify one measurement point. `expected` is the op's predicted
/// reclaim; deltas are SIGNED.
///
/// Decision order (noise floor applies to LOSSES only — a positive delta
/// is always real signal, however small; its SIZE vs expected decides
/// confirmed vs pending):
/// 1. `measurement: None` → Unknown (statfs failed).
/// 2. delta < -noise → Refuted (avail dropped — never call that reclaim).
/// 3. delta <= 0 (within noise) → ConfirmedNoReclaim.
/// 4. delta ≥ expected*ratio → ConfirmedReclaimed.
/// 5. 0 < delta < expected*ratio → PendingReclaim (still propagating).
pub fn classify_point(
    before_avail: u64,
    after_avail: Option<u64>,
    expected_reclaim: u64,
) -> VerifyVerdict {
    let Some(after) = after_avail else {
        return VerifyVerdict::Unknown;
    };
    let delta = after as i64 - before_avail as i64;
    classify_delta(delta, expected_reclaim)
}

/// Same classification from a precomputed signed delta.
pub fn classify_delta(delta: i64, expected_reclaim: u64) -> VerifyVerdict {
    if delta < -DELTA_NOISE_BYTES {
        return VerifyVerdict::Refuted;
    }
    if delta <= 0 {
        // zero or negative-within-noise: nothing measurable was freed
        return VerifyVerdict::ConfirmedNoReclaim;
    }
    // positive delta: compare against expected range
    let threshold =
        (expected_reclaim as u128 * CONFIRM_RATIO_NUM as u128 / CONFIRM_RATIO_DEN as u128) as u64;
    // expected==0 (unknown estimate): any positive delta is "confirmed"
    // in the weak sense — we can't predict, we can only measure.
    if expected_reclaim == 0 || delta as u64 >= threshold {
        VerifyVerdict::ConfirmedReclaimed
    } else {
        VerifyVerdict::PendingReclaim
    }
}

/// Roll up per-point verdicts into the record verdict:
/// - any Unknown and none resolved → Unknown
/// - latest resolved point wins; PendingReclaim at +5m → ConfirmedNoReclaim
///   is NOT forced — pending stays pending (honest: APFS may still be
///   freeing; regret sweeper treats pending as weak-no-reclaim signal).
pub fn rollup_verdict(points: &[VerifyPoint]) -> Option<VerifyVerdict> {
    let resolved: Vec<VerifyVerdict> = points.iter().filter_map(|p| p.verdict).collect();
    if resolved.is_empty() {
        return None;
    }
    // Last point's verdict is authoritative; earlier Pending→Resolved
    // upgrades are reflected there.
    resolved.last().copied()
}

/// Build the three scheduled points for a commit at `commit_mono_ms`.
pub fn schedule_points(commit_mono_ms: u64) -> Vec<VerifyPoint> {
    VERIFY_OFFSETS_MS
        .iter()
        .map(|&off| VerifyPoint {
            offset_ms: off,
            fire_at_mono_ms: commit_mono_ms.saturating_add(off),
            avail_bytes: None,
            delta_vs_before: None,
            verdict: None,
        })
        .collect()
}

/// Resolve a point against a fresh avail sample.
pub fn resolve_point(
    point: &mut VerifyPoint,
    before_avail: u64,
    avail_now: Option<u64>,
    expected_reclaim: u64,
) {
    point.avail_bytes = avail_now;
    point.delta_vs_before = avail_now.map(|a| a as i64 - before_avail as i64);
    point.verdict = Some(classify_point(before_avail, avail_now, expected_reclaim));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_deltas() {
        // reclaimed fully / at the 50% boundary
        assert_eq!(classify_delta(500, 500), VerifyVerdict::ConfirmedReclaimed);
        assert_eq!(classify_delta(250, 500), VerifyVerdict::ConfirmedReclaimed);
        // over-reclaim still confirmed
        assert_eq!(
            classify_delta(512_000, 500),
            VerifyVerdict::ConfirmedReclaimed
        );
        // small positive → pending
        assert_eq!(classify_delta(100, 500), VerifyVerdict::PendingReclaim);
        assert_eq!(classify_delta(1, 500), VerifyVerdict::PendingReclaim);
        // zero / negative-within-noise → no reclaim
        assert_eq!(classify_delta(0, 500), VerifyVerdict::ConfirmedNoReclaim);
        assert_eq!(
            classify_delta(-500 * 1024, 500),
            VerifyVerdict::ConfirmedNoReclaim
        );
        // negative beyond noise → refuted
        assert_eq!(
            classify_delta(-2 * 1024 * 1024, 500),
            VerifyVerdict::Refuted
        );
    }

    #[test]
    fn unknown_when_unmeasured() {
        assert_eq!(classify_point(1000, None, 500), VerifyVerdict::Unknown);
    }

    #[test]
    fn confounders_flag() {
        assert!(!Confounders::default().is_confounded());
        let mut c = Confounders::default();
        c.concurrent_op_ids.push("op-2".into());
        assert!(c.is_confounded());
    }

    #[test]
    fn schedule_offsets() {
        let pts = schedule_points(1_000);
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0].offset_ms, 30_000);
        assert_eq!(pts[2].fire_at_mono_ms, 301_000);
        assert!(rollup_verdict(&pts).is_none());
    }
}
