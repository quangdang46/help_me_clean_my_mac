//! Single exec-worker + dispatch loop (bead di3, spec §23.10/§24.1).
//!
//! Design rules implemented here:
//!
//! 1. **Single exec-worker thread** — ALL mutations serialized through it
//!    (SI-9). `ExecWorker` owns the thread; `ExecEngine` holds the state
//!    and is also drivable synchronously in tests.
//! 2. **L4 revalidation on live fs immediately before dispatch** — via
//!    [`revalidate_l4`], no exceptions (restore/purge are first-class).
//! 3. **Journal INTENT fsynced BEFORE mutation; COMMIT after; ABORT if
//!    journal unhealthy** — `store.health() != ok` ⇒ refuse ("no
//!    mutate-before-audit", SI-10).
//! 4. **fd-relative ops only** — delete paths go through `delete_tree`/
//!    `delete_empty_dirs`/`truncate_log`; no path-based recursive delete.
//! 5. **`bytes_freed` = SIGNED f_bavail delta**, confounded-flag handled
//!    by verify.rs; `quarantined_bytes` reported SEPARATELY (SI-11).
//! 6. **Cancel token per op; shutdown drains ≤30s** (launchd
//!    ExitTimeOut=35s gives 5s margin, E9).
//!
//! Per-op flow (§23.10) — `ExecEngine::execute`:
//! ```text
//! health → breaker → ratelimit(pre-op, incl. volume reserve) →
//! revalidate_l4 → journal INTENT (F_FULLFSYNC) → before=avail →
//! dispatch (THE ONLY mutation site) → settle → after=avail →
//! delta (signed) → journal COMMIT (F_FULLFSYNC) → sqlite txn +
//! ledger clean_op → verify.schedule → rate/breaker update
//! ```

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::FsOps;
use hmcm_core::verdict::Tier;
use hmcm_core::volume::VolumeKey;
use hmcm_core::{CleanOp, Mode};
use hmcm_store::rows::{CleanOpRecord, DecisionRow};
use hmcm_store::Store;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::breaker::CircuitBreaker;
use crate::cancel::SharedCancel;
use crate::delete_tree::{delete_tree, remove_tree_root, DeleteStats, WalkOutcome};
use crate::empty_dirs::{delete_empty_dirs, truncate_log, EmptyDirsOutcome, TruncateOutcome};
use crate::quarantine::{QuarantineMoveOutcome, QuarantineTxn};
use crate::ratelimit::{ExecLimits, RateLimiter};
use crate::revalidate::{revalidate_l4, L4Context, L4Hooks};
use crate::taxonomy::{classify_hmcm_error, contract_for_op, FailureClass, TerminalState};
use crate::verify::{schedule_points, Confounders, VerificationRecord};

// ---------------------------------------------------------------------------
// Request / result types
// ---------------------------------------------------------------------------

/// Per-op execution context (plan/cycle metadata + L4 inputs).
#[derive(Clone, Debug)]
pub struct OpExecContext {
    pub cycle_id: u64,
    pub candidate_id: String,
    pub tier: Tier,
    pub policy_version: String,
    pub mode: Mode,
    /// Canonical roots this op is admitted under (L4 containment).
    pub admitted_roots: Vec<PathBuf>,
    /// User home for the compiled-floor check (L4 re-check).
    pub home: PathBuf,
    /// Volume recorded at plan time (L4 volume-identity check).
    pub expected_volume: Option<VolumeKey>,
    /// Estimated reclaim bytes (PlanItem.size_bytes) — feeds ratelimit
    /// budgets and the verify expected-range. ESTIMATE, never truth.
    pub est_bytes: u64,
    /// §23.9 regret-cell artifact_class (candidate's ArtifactCategory).
    /// None ⇒ verify pass attributes the outcome to "unknown".
    pub artifact_class: Option<String>,
    /// §23.9 regret-cell skip_reason-class (SkipReason::regret_class of
    /// the candidate's dominant veto). None ⇒ "executed" — the op ran
    /// without a skip (SAFE-tier plan items carry no veto).
    pub skip_class: Option<String>,
}

impl Default for OpExecContext {
    fn default() -> Self {
        OpExecContext {
            cycle_id: 0,
            candidate_id: String::new(),
            tier: Tier::Unknown,
            policy_version: String::new(),
            mode: Mode::Observe,
            admitted_roots: Vec::new(),
            home: PathBuf::new(),
            expected_volume: None,
            est_bytes: 0,
            artifact_class: None,
            skip_class: None,
        }
    }
}

/// One op submitted to the exec-worker.
pub struct ExecRequest {
    pub op: CleanOp,
    pub ctx: OpExecContext,
    pub cancel: SharedCancel,
    /// where the result goes
    pub reply: Sender<ExecResult>,
}

impl ExecRequest {
    pub fn new(
        op: CleanOp,
        ctx: OpExecContext,
        cancel: SharedCancel,
    ) -> (Self, Receiver<ExecResult>) {
        let (tx, rx) = channel();
        (
            ExecRequest {
                op,
                ctx,
                cancel,
                reply: tx,
            },
            rx,
        )
    }
}

/// Outcome of one execute() — the terminal state + ledger-facing record.
#[derive(Clone, Debug)]
pub struct ExecResult {
    pub op_id: String,
    pub op_kind: String,
    pub terminal: TerminalState,
    pub skip: Option<SkipReason>,
    /// SIGNED f_bavail delta (may be ≤0) — measured, never estimated.
    pub bytes_freed_measured: Option<i64>,
    /// Bytes moved INTO quarantine (reported separately — SI-11).
    pub quarantined_bytes: Option<u64>,
    pub duration_ms: u64,
    /// failure taxonomy class when terminal != committed/skipped
    pub failure: Option<FailureClass>,
    /// human/ledger detail (anomaly summaries, stderr tails, skip basis)
    pub detail: String,
    /// the CleanOpRecord row written to the store index
    pub record: CleanOpRecord,
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// Mutable exec state — owned by the single worker thread (or a test).
pub struct ExecEngine {
    pub fs: Arc<dyn FsOps>,
    pub store: Store,
    pub clock: Arc<dyn Clock>,
    pub hooks: Arc<dyn L4Hooks>,
    pub quarantine: Arc<dyn QuarantineTxn>,
    pub limits: ExecLimits,
    rate: RateLimiter,
    breaker: CircuitBreaker,
    /// volumes blocked by unresolved partial/unrecorded/unknown ops
    /// (§52.1: halt NEW destructive ops on that volume until reconcile).
    /// key = VolumeKey debug string or canonical path fallback.
    blocked_volumes: HashMap<String, String>,
    /// settle delay between mutation and after-sample (§23.10: 500ms).
    pub settle_ms: u64,
}

impl ExecEngine {
    pub fn new(
        fs: Arc<dyn FsOps>,
        store: Store,
        clock: Arc<dyn Clock>,
        hooks: Arc<dyn L4Hooks>,
        quarantine: Arc<dyn QuarantineTxn>,
        limits: ExecLimits,
    ) -> Self {
        let rate = RateLimiter::new(clock.clone(), limits.clone());
        let breaker = CircuitBreaker::new(clock.clone(), 3, 3600);
        ExecEngine {
            fs,
            store,
            clock,
            hooks,
            quarantine,
            limits,
            rate,
            breaker,
            blocked_volumes: HashMap::new(),
            settle_ms: 500,
        }
    }

    pub fn with_settle_ms(mut self, ms: u64) -> Self {
        self.settle_ms = ms;
        self
    }

    /// §52.1 reconcile hook: caller (recovery path) clears a volume block
    /// after reconciliation completes.
    pub fn clear_volume_block(&mut self, key: &str) {
        self.blocked_volumes.remove(key);
    }

    /// Seed volume blocks at startup from unresolved journal recovery
    /// (boot reconcile): a volume whose op ended partial/unrecorded/
    /// ambiguous before THIS process must stay halted (§52.1) instead
    /// of silently unblocking on restart. Keys are derived from the
    /// intent's paths with the same volume_view/canonicalize inputs the
    /// runtime block check uses (`volume_block_key` shape), so a later
    /// op on that volume hits the block. Returns blocks seeded.
    pub fn seed_volume_blocks(&mut self, blocks: &[(String, String)]) -> usize {
        let before = self.blocked_volumes.len();
        for (k, reason) in blocks {
            self.blocked_volumes
                .entry(k.clone())
                .or_insert_with(|| reason.clone());
        }
        self.blocked_volumes.len().saturating_sub(before)
    }

    /// Derive a runtime block key for an arbitrary path (mirrors the
    /// `volume_block_key` derivation without needing a full op).
    pub fn block_key_for_path(&self, path: &std::path::Path) -> String {
        if let Ok(view) = self.hooks.volume_view(path) {
            return format!("vol:{:?}", view.key);
        }
        if let Ok(canon) = self.fs.canonicalize(path) {
            return format!("path:{}", canon.display());
        }
        format!("path:{}", path.display())
    }

    pub fn blocked_volumes(&self) -> Vec<(String, String)> {
        self.blocked_volumes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    // ------------------------------------------------------------------
    // execute() — §23.10 per-op flow
    // ------------------------------------------------------------------

    pub fn execute(&mut self, req: &ExecRequest) -> ExecResult {
        let t0 = self.clock.mono_ms();
        let op = &req.op;
        let kind = op.kind_name().to_string();
        let op_id = uuid::Uuid::now_v7().to_string();
        let contract = contract_for_op(op);

        let mut result = ExecResult {
            op_id: op_id.clone(),
            op_kind: kind.clone(),
            terminal: TerminalState::Refused,
            skip: None,
            bytes_freed_measured: None,
            quarantined_bytes: None,
            duration_ms: 0,
            failure: None,
            detail: String::new(),
            record: CleanOpRecord {
                id: op_id.clone(),
                ts: self.clock.wall(),
                cycle_id: req.ctx.cycle_id,
                op_kind: kind.clone(),
                target: op
                    .primary_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| kind.clone()),
                status: "refused".into(),
                bytes_freed_measured: None,
                quarantined_bytes: None,
                duration_ms: None,
                detail_json: "{}".into(),
            },
        };

        macro_rules! finish {
            ($terminal:expr, $skip:expr, $failure:expr, $detail:expr) => {{
                result.terminal = $terminal;
                result.skip = $skip;
                result.failure = $failure;
                result.detail = $detail;
                result.record.status = result.terminal.as_str().to_string();
                result.record.bytes_freed_measured = result.bytes_freed_measured;
                result.record.quarantined_bytes = result.quarantined_bytes;
                result.record.duration_ms = Some(self.clock.mono_ms().saturating_sub(t0));
                result.record.detail_json = serde_json::json!({
                    "detail": result.detail,
                    "skip": result.skip.map(|s| s.as_str()),
                    "failure": result.failure.map(|f| f.as_str()),
                })
                .to_string();
                let _ = self.store.upsert_decision(DecisionRow {
                    ts: self.clock.wall(),
                    cycle_id: req.ctx.cycle_id,
                    candidate_id: req.ctx.candidate_id.clone(),
                    tier: req.ctx.tier,
                    action: match result.terminal {
                        TerminalState::Committed | TerminalState::NoEffect => "executed",
                        TerminalState::Skipped | TerminalState::Refused => "skipped",
                        _ => "failed",
                    }
                    .to_string(),
                    op_kind: Some(kind.clone()),
                    policy_version: req.ctx.policy_version.clone(),
                    mode: req.ctx.mode.as_str().to_string(),
                    reason_codes: result
                        .skip
                        .map(|s| vec![s.as_str().to_string()])
                        .unwrap_or_else(|| vec![]),
                });
                result.duration_ms = self.clock.mono_ms().saturating_sub(t0);
                result
            }};
        }

        // ---- 0. GitWorktreePrune is REPORT_ONLY — never reaches mutation --
        // (still flows through journal for ledger symmetry per §24.2)

        // ---- 1. store health: no mutate-before-audit (SI-10) -------------
        if self.store.health() != hmcm_store::LedgerHealth::Ok {
            return finish!(
                TerminalState::Refused,
                Some(SkipReason::JournalUnhealthy),
                Some(FailureClass::StoreUnhealthy),
                "store health != ok — refusing new destructive op".into()
            );
        }

        // ---- 2. volume block (§52.1): unrecorded/unknown/partial halts ---
        let block_key = self.volume_block_key(op);
        if let Some(reason) = self.blocked_volumes.get(&block_key) {
            return finish!(
                TerminalState::Refused,
                Some(SkipReason::JournalUnhealthy),
                Some(FailureClass::JournalFailure),
                format!("volume blocked by unresolved op: {reason}")
            );
        }

        // ---- 3. circuit breaker (S9.4/E5.5) -------------------------------
        if let Err(skip) = self.breaker.check(&kind) {
            return finish!(
                TerminalState::Skipped,
                Some(skip),
                None,
                format!("circuit open for {kind}")
            );
        }

        // ---- 4. ratelimit PRE-op (hourly cap, cycle budgets, reserve) ----
        let avail_for_check = self.sample_avail(op);
        match avail_for_check {
            Ok(avail) => {
                if let Err(skip) = self.rate.check(op, req.ctx.est_bytes, avail) {
                    self.breaker.record_skip(&kind);
                    return finish!(
                        TerminalState::Skipped,
                        Some(skip),
                        None,
                        format!("rate limited: {}", skip.as_str())
                    );
                }
            }
            Err(e) => {
                // cannot prove volume headroom → fail closed
                return finish!(
                    TerminalState::Skipped,
                    Some(SkipReason::CoverageDegraded),
                    Some(classify_hmcm_error(&e)),
                    format!("statfs failed pre-op: {e}")
                );
            }
        }

        // ---- 5. L4 live revalidation (anb) — no exceptions ---------------
        let l4 = L4Context {
            fs: self.fs.clone(),
            now: self.clock.wall(),
            mode: req.ctx.mode,
            admitted_roots: req.ctx.admitted_roots.clone(),
            home: req.ctx.home.clone(),
            expected_volume: req.ctx.expected_volume.clone(),
            hooks: self.hooks.clone(),
        };
        if let Err(skip) = revalidate_l4(op, &l4) {
            self.breaker.record_skip(&kind);
            return finish!(
                TerminalState::Skipped,
                Some(skip),
                None,
                format!("L4 revalidation failed: {}", skip.as_str())
            );
        }

        // ---- 6. journal INTENT (F_FULLFSYNC) BEFORE any mutation ---------
        // Per-op-kind template: contract.intent_records[0] is the intent
        // kind ("intent" for fs ops, "qintent" for quarantine txn kinds).
        let intent_kind = contract.intent_records.first().copied().unwrap_or("intent");
        let intent_payload = op_intent_payload(&op_id, op, req);
        if let Err(e) = self
            .store
            .journal_authoritative(intent_kind, intent_payload)
        {
            // ABORT BEFORE mutation — never proceed on a failed journal
            // write, no exceptions (S24.5). Ledger write likely fails too;
            // store health tracking handles escalation.
            return finish!(
                TerminalState::Aborted,
                Some(SkipReason::JournalUnhealthy),
                Some(FailureClass::JournalFailure),
                format!("journal INTENT failed pre-mutation: {e}")
            );
        }

        // ---- 7. before = volume.avail_bytes (fresh sample) ---------------
        let before_avail = match self.sample_avail(op) {
            Ok(a) => a,
            Err(e) => {
                // volume unmounted between checks → abort, mark unknown
                // per S24.5 (no mutation has happened yet → aborted is
                // honest; journal ABORT record attempted best-effort).
                let _ = self.store.journal_authoritative(
                    "abort",
                    op_abort_payload(&op_id, "volume_statfs_failed", &e),
                );
                return finish!(
                    TerminalState::Aborted,
                    None,
                    Some(classify_hmcm_error(&e)),
                    format!("statfs failed before dispatch: {e}")
                );
            }
        };

        // ---- 8. dispatch — THE ONLY mutation site (§24.2) ----------------
        let dispatch = self.dispatch(op, req);

        // settle 500ms (spec §23.10) then after-sample
        if self.settle_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.settle_ms));
        }
        let after_avail = self.sample_avail(op).ok();

        // ---- 9. journal COMMIT (F_FULLFSYNC) ------------------------------
        let (delta, commit_status) = match after_avail {
            Some(after) => (Some(after as i64 - before_avail as i64), dispatch.terminal),
            None => (None, TerminalState::Unknown),
        };
        result.bytes_freed_measured = delta;
        result.quarantined_bytes = dispatch.quarantined_bytes;

        let commit_payload = op_commit_payload(
            &op_id,
            op,
            commit_status,
            delta,
            dispatch.quarantined_bytes,
            self.clock.mono_ms().saturating_sub(t0),
            &dispatch.detail,
        );
        let commit_res = self.store.journal_authoritative("commit", commit_payload);

        // ---- 10. terminal state resolution --------------------------------
        let (terminal, failure, detail) = match commit_res {
            Err(e) => {
                // COMMIT fsync failed POST-mutation → `unrecorded` →
                // BLOCKS new destructive ops on that volume → reconcile
                // (S24.5 + E2.5 + tx8 critical rule).
                self.blocked_volumes
                    .insert(block_key.clone(), format!("unrecorded:{op_id}"));
                (
                    TerminalState::Unrecorded,
                    Some(FailureClass::Unrecorded),
                    format!(
                        "commit journal failed post-mutation: {e}; dispatch={:?}",
                        dispatch.terminal
                    ),
                )
            }
            Ok(_) => {
                if after_avail.is_none() {
                    // volume unmounted mid-op → abort op, mark unknown
                    self.blocked_volumes
                        .insert(block_key.clone(), format!("unknown:{op_id}"));
                    (
                        TerminalState::Unknown,
                        Some(FailureClass::VolumeUnmounted),
                        format!("statfs failed post-dispatch: {}", dispatch.detail),
                    )
                } else {
                    (dispatch.terminal, dispatch.failure, dispatch.detail)
                }
            }
        };

        // ---- 11. sqlite txn + ledger clean_op + verification schedule -----
        let _ = self.store.ledger_append(
            "clean_op",
            clean_op_ledger_payload(
                &op_id,
                op,
                terminal,
                delta,
                dispatch.quarantined_bytes,
                &detail,
            ),
            true,
        );
        let verification = VerificationRecord {
            op_id: op_id.clone(),
            op_kind: kind.clone(),
            before_avail_bytes: before_avail,
            after_avail_bytes: after_avail.unwrap_or(before_avail),
            signed_delta_bytes: delta.unwrap_or(0),
            expected_reclaim_bytes: req.ctx.est_bytes,
            scheduled_offsets_ms: [30_000, 60_000, 300_000],
            points: schedule_points(self.clock.mono_ms()),
            verdict: None,
            confounded: false,
            // single-threaded worker ⇒ no concurrent hmcm ops; external
            // confounders are filled by the verify pass (hyb/GAP).
            confounders: Confounders::default(),
            // §23.9 regret-cell attribution (bead 4m5) — the verify
            // resolution pass feeds the final verdict into RegretTracker.
            candidate_id: (!req.ctx.candidate_id.is_empty()).then(|| req.ctx.candidate_id.clone()),
            tier: Some(req.ctx.tier.as_str().to_string()),
            artifact_class: req.ctx.artifact_class.clone(),
            skip_class: req.ctx.skip_class.clone(),
            target_path: op.primary_path().map(|p| p.display().to_string()),
        };
        let verification_appended = self
            .store
            .ledger_append(
                "verification",
                serde_json::to_value(&verification)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default(),
                true,
            )
            .is_ok();
        if verification_appended {
            // Bead ngx6: the daemon's verify sweep is gated on this
            // pending counter — bump only after the authoritative
            // record landed so a failed append can't phantom-pend
            // forever. Single exec worker ⇒ no increment races; a lost
            // update vs. the sweep's decrement only ever leaves the
            // counter HIGH (extra scans), never low.
            let cur = self
                .store
                .meta_get(hmcm_store::VERIFY_PENDING_META_KEY)
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let _ = self
                .store
                .meta_set(hmcm_store::VERIFY_PENDING_META_KEY, &(cur + 1).to_string());
        }

        // ---- 12. rate-limit counters + breaker ----------------------------
        self.rate.record(op, req.ctx.est_bytes);
        match terminal {
            TerminalState::Committed | TerminalState::NoEffect => {
                self.breaker.record_success(&kind);
            }
            TerminalState::Skipped | TerminalState::Refused => {
                self.breaker.record_skip(&kind);
            }
            // partial/unrecorded/unknown/aborted-with-failure count as
            // failures for the same-kind streak (S24.5/T9).
            _ => {
                if dispatch.failure.is_some() || terminal == TerminalState::Partial {
                    if self.breaker.record_failure(&kind) {
                        tracing::warn!("circuit breaker tripped for {kind}");
                    }
                } else {
                    self.breaker.record_skip(&kind);
                }
            }
        }
        if terminal.halts_volume() {
            self.blocked_volumes
                .entry(block_key.clone())
                .or_insert_with(|| format!("{}:{op_id}", terminal.as_str()));
        }

        finish!(terminal, result.skip, failure, detail)
    }

    // ------------------------------------------------------------------
    // dispatch — per-kind mutation (§24.2 table)
    // ------------------------------------------------------------------

    fn dispatch(&mut self, op: &CleanOp, req: &ExecRequest) -> DispatchOutcome {
        match op {
            CleanOp::DeleteTree {
                path,
                fingerprint,
                partial_policy,
                max_entries,
                ..
            } => {
                let canon = fingerprint.canonical_path.clone();
                let _ = path;
                match delete_tree(
                    &*self.fs,
                    &*self.clock,
                    &canon,
                    fingerprint,
                    *partial_policy,
                    *max_entries,
                    &req.cancel,
                ) {
                    Ok(stats) => {
                        let mut d = walk_outcome(&stats, "delete_tree");
                        // root removal via parent fd — ENOTEMPTY-safe.
                        if matches!(
                            stats.outcome,
                            Some(WalkOutcome::Completed | WalkOutcome::Partial)
                        ) {
                            match remove_tree_root(&*self.fs, &canon) {
                                Ok(true) => d.detail.push_str("; root removed"),
                                Ok(false) => d.detail.push_str("; root kept (nonempty)"),
                                Err(e) => d.detail.push_str(&format!("; root rmdir err: {e}")),
                            }
                        }
                        d
                    }
                    Err(e) => DispatchOutcome::err(e, "delete_tree"),
                }
            }
            CleanOp::DeleteEmptyDirs {
                root: _,
                fingerprint,
                max_depth,
            } => {
                let canon = fingerprint.canonical_path.clone();
                match delete_empty_dirs(
                    &*self.fs,
                    &*self.clock,
                    &canon,
                    fingerprint,
                    *max_depth,
                    true,
                    &req.cancel,
                ) {
                    Ok(stats) => empty_dirs_outcome(&stats),
                    Err(e) => DispatchOutcome::err(e, "delete_empty_dirs"),
                }
            }
            CleanOp::TruncateLog {
                path: _,
                fingerprint,
                keep_bytes,
            } => {
                let canon = fingerprint.canonical_path.clone();
                match truncate_log(
                    &*self.fs,
                    &*self.clock,
                    &canon,
                    fingerprint,
                    *keep_bytes,
                    &req.op_id_seed(),
                    &req.cancel,
                ) {
                    Ok(stats) => truncate_outcome(&stats),
                    Err(e) => DispatchOutcome::err(e, "truncate_log"),
                }
            }
            CleanOp::PruneToolCache {
                tool,
                argv,
                cwd,
                target,
                tool_version_detected,
                ..
            } => {
                // Bead tq8: the exact declared target, not a bare cwd, is
                // what the concurrency proof binds to. Missing target ⇒
                // fail closed before any subprocess spawn.
                if let Err(skip) = self.hooks.tool_preflight_target(
                    *tool,
                    argv,
                    target.as_deref(),
                    tool_version_detected,
                ) {
                    return DispatchOutcome {
                        terminal: TerminalState::Skipped,
                        failure: None,
                        detail: format!("tool prune preflight refused: {skip:?}"),
                        quarantined_bytes: None,
                    };
                }
                // NEVER-list + fixed-argv + version gate re-validation
                // happen inside tool_preflight (L4Hooks) AND again inside
                // run_tool_prune (wp8 toolprune.rs — defense in depth).
                match self.hooks.run_tool_prune_target(
                    *tool,
                    argv,
                    cwd.as_deref(),
                    target.as_deref(),
                    tool_version_detected,
                ) {
                    Ok(out) => {
                        // §11/§24.2 REPORT_ONLY: version gate or
                        // report_only cls — nothing was executed; record
                        // the exact argv + version + reason, honestly.
                        if let Some(reason) = &out.report_only_reason {
                            DispatchOutcome {
                                terminal: TerminalState::NoEffect,
                                failure: None,
                                detail: format!(
                                    "report_only:{reason} tool={} v={} argv={}",
                                    out.argv.first().map(|s| s.as_str()).unwrap_or("?"),
                                    out.tool_version,
                                    out.argv.join(" ")
                                ),
                                quarantined_bytes: None,
                            }
                        } else {
                            let audit = format!(
                                "tool={} v={} argv=[{}] avail_delta={:?}{}",
                                out.argv.first().map(|s| s.as_str()).unwrap_or("?"),
                                out.tool_version,
                                out.argv.join(" "),
                                out.avail_after_bytes
                                    .zip(out.avail_before_bytes)
                                    .map(|(a, b)| a as i64 - b as i64),
                                if out.timed_out { " TIMED_OUT" } else { "" }
                            );
                            if out.exit_code == Some(0) && !out.timed_out {
                                DispatchOutcome {
                                    terminal: TerminalState::Committed,
                                    failure: None,
                                    detail: format!(
                                        "tool prune ok in {}ms; {audit}",
                                        out.duration_ms
                                    ),
                                    quarantined_bytes: None,
                                }
                            } else {
                                // tool prune fails/times out → record
                                // stderr tail, breaker count via failure
                                // path (S24.5/E5.5). Tool may have
                                // partially pruned → honest `partial`.
                                DispatchOutcome {
                                    terminal: TerminalState::Partial,
                                    failure: Some(FailureClass::ToolFailure),
                                    detail: format!(
                                        "tool prune exit {:?}{}: {} | {}",
                                        out.exit_code,
                                        if out.timed_out { " (timeout)" } else { "" },
                                        tail(&out.stderr_tail, 512),
                                        audit
                                    ),
                                    quarantined_bytes: None,
                                }
                            }
                        }
                    }
                    Err(e) => DispatchOutcome {
                        terminal: TerminalState::Unknown, // tool may have partially pruned (§52.1)
                        failure: Some(FailureClass::ToolFailure),
                        detail: format!("tool prune error: {e}"),
                        quarantined_bytes: None,
                    },
                }
            }
            CleanOp::GitWorktreeRemove { repo, worktree, .. } => {
                match self.hooks.git_worktree_remove(repo, worktree) {
                    Ok(()) => DispatchOutcome {
                        terminal: TerminalState::Committed,
                        failure: None,
                        detail: "git worktree remove ok".into(),
                        quarantined_bytes: None,
                    },
                    Err(e) => DispatchOutcome {
                        // git refused → abort+preserve (§24.2); git may
                        // have partially completed → unknown is honest.
                        terminal: TerminalState::Unknown,
                        failure: Some(classify_hmcm_error(&e)),
                        detail: format!("git worktree remove failed: {e}"),
                        quarantined_bytes: None,
                    },
                }
            }
            CleanOp::GitWorktreePrune {
                repo,
                dry_run_validated,
            } => {
                // REPORT_ONLY — produces a report, never mutates.
                match self
                    .hooks
                    .git_worktree_prune_report(repo, dry_run_validated)
                {
                    Ok(lines) => DispatchOutcome {
                        terminal: TerminalState::NoEffect,
                        failure: None,
                        detail: format!("report_only: {} prune candidates", lines.len()),
                        quarantined_bytes: None,
                    },
                    Err(e) => DispatchOutcome::err(e, "git_worktree_prune"),
                }
            }
            CleanOp::QuarantineMove {
                path,
                fingerprint,
                reason,
                tier_at_scan,
                evidence_hash,
            } => match self.quarantine.move_path(
                path,
                fingerprint,
                reason,
                tier_at_scan.as_str(),
                evidence_hash,
            ) {
                Ok(QuarantineMoveOutcome::Moved) => DispatchOutcome {
                    terminal: TerminalState::Committed,
                    failure: None,
                    detail: "quarantine move committed".into(),
                    quarantined_bytes: Some(req.ctx.est_bytes),
                },
                Ok(QuarantineMoveOutcome::Collision) => DispatchOutcome {
                    terminal: TerminalState::Aborted,
                    failure: None,
                    detail: "quarantine dst collision — aborted, never replaced".into(),
                    quarantined_bytes: None,
                },
                Err(e) => DispatchOutcome {
                    // move fails → entry stays in original location;
                    // alert-if-critical is the ledger's job (S24.5).
                    terminal: TerminalState::Aborted,
                    failure: Some(classify_hmcm_error(&e)),
                    detail: format!("quarantine move failed: {e}"),
                    quarantined_bytes: None,
                },
            },
            CleanOp::QuarantineRestore { quarantine_id, .. } => {
                match self.quarantine.restore_entry(quarantine_id) {
                    Ok(()) => DispatchOutcome {
                        terminal: TerminalState::Committed,
                        failure: None,
                        detail: "quarantine restore committed".into(),
                        quarantined_bytes: None,
                    },
                    Err(e) => DispatchOutcome {
                        terminal: TerminalState::Aborted,
                        failure: Some(classify_hmcm_error(&e)),
                        detail: format!("quarantine restore failed: {e}"),
                        quarantined_bytes: None,
                    },
                }
            }
            CleanOp::PurgeQuarantineEntry {
                quarantine_id,
                fingerprint,
            } => match self.quarantine.purge_entry(quarantine_id, fingerprint) {
                Ok(()) => DispatchOutcome {
                    terminal: TerminalState::Committed,
                    failure: None,
                    detail: "quarantine purge committed".into(),
                    quarantined_bytes: None,
                },
                Err(e) => DispatchOutcome {
                    // entry may be partially deleted → per §52.1 `partial`
                    terminal: TerminalState::Partial,
                    failure: Some(classify_hmcm_error(&e)),
                    detail: format!("quarantine purge failed: {e}"),
                    quarantined_bytes: None,
                },
            },
        }
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    /// f_bavail of the op's target volume (statfs on primary path or "/").
    fn sample_avail(&self, op: &CleanOp) -> Result<u64, HmcmError> {
        let p = op
            .primary_path()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("/"));
        Ok(self.fs.statfs(&p)?.avail_bytes())
    }

    /// Block-map key: prefer VolumeKey identity, fall back to the op's
    /// primary path (quarantine entries have no single fs path).
    fn volume_block_key(&self, op: &CleanOp) -> String {
        if let Some(v) = op.primary_path() {
            if let Ok(view) = self.hooks.volume_view(v) {
                return format!("vol:{:?}", view.key);
            }
            if let Ok(canon) = self.fs.canonicalize(v) {
                return format!("path:{}", canon.display());
            }
        }
        format!("kind:{}", op.kind_name())
    }
}

impl ExecRequest {
    /// Stable seed for rotate-tmp naming (op_id assigned inside execute;
    /// use fingerprint short_id + kind for pre-op uniqueness).
    fn op_id_seed(&self) -> String {
        let fp_part = match &self.op {
            CleanOp::TruncateLog { fingerprint, .. } => fingerprint.short_id(),
            _ => String::new(),
        };
        format!("{}-{}", self.op.kind_name(), fp_part)
    }
}

// ---------------------------------------------------------------------------
// DispatchOutcome + per-kind outcome mappers
// ---------------------------------------------------------------------------

struct DispatchOutcome {
    terminal: TerminalState,
    failure: Option<FailureClass>,
    detail: String,
    quarantined_bytes: Option<u64>,
}

impl DispatchOutcome {
    fn err(e: HmcmError, _kind: &str) -> Self {
        // Top-level Err from an op = infrastructure failure before/at the
        // mutation boundary. Walkers convert per-entry failures into
        // stats, so Err here is almost always pre-mutation (open root,
        // stat) → Aborted is honest; classify for the ledger.
        DispatchOutcome {
            terminal: TerminalState::Aborted,
            failure: Some(classify_hmcm_error(&e)),
            detail: format!("dispatch error: {e}"),
            quarantined_bytes: None,
        }
    }
}

fn walk_outcome(stats: &DeleteStats, _kind: &str) -> DispatchOutcome {
    let (terminal, failure) = match (stats.outcome, stats.skip) {
        (Some(WalkOutcome::Completed), _) => (TerminalState::Committed, None),
        (Some(WalkOutcome::Partial), _) => {
            (TerminalState::Partial, Some(FailureClass::PartialDelete))
        }
        (Some(WalkOutcome::Aborted), Some(_skip)) => (TerminalState::Skipped, None),
        (Some(WalkOutcome::Aborted), None) => (TerminalState::Aborted, Some(FailureClass::Other)),
        (Some(WalkOutcome::Cancelled), _) => {
            (TerminalState::Aborted, Some(FailureClass::Cancelled))
        }
        (None, Some(skip)) => {
            // identity/fingerprint skip — correct behavior, not failure
            let _ = skip;
            (TerminalState::Skipped, None)
        }
        (None, None) => (TerminalState::Unknown, Some(FailureClass::Other)),
    };
    let anomaly_summary = if stats.anomalies.is_empty() {
        String::new()
    } else {
        format!(
            "; anomalies={} first={}",
            stats.anomalies.len(),
            stats.anomalies[0].detail
        )
    };
    DispatchOutcome {
        terminal,
        failure,
        detail: format!(
            "seen={} files={} dirs={} syms={} raced={}{anomaly_summary}",
            stats.entries_seen,
            stats.files_removed,
            stats.dirs_removed,
            stats.symlinks_removed,
            stats.raced_dirs
        ),
        quarantined_bytes: None,
    }
}

fn empty_dirs_outcome(stats: &crate::empty_dirs::EmptyDirsStats) -> DispatchOutcome {
    let terminal = match (stats.outcome, stats.skip) {
        (Some(EmptyDirsOutcome::Completed), _) => TerminalState::Committed,
        (Some(EmptyDirsOutcome::Partial), _) => TerminalState::Partial,
        (Some(EmptyDirsOutcome::Aborted), Some(_)) => TerminalState::Skipped,
        (Some(EmptyDirsOutcome::Aborted), None) => TerminalState::Aborted,
        (Some(EmptyDirsOutcome::Cancelled), _) => TerminalState::Aborted,
        (None, Some(_)) => TerminalState::Skipped,
        (None, None) => TerminalState::Unknown,
    };
    DispatchOutcome {
        terminal,
        failure: if terminal == TerminalState::Partial {
            Some(FailureClass::PartialDelete)
        } else if matches!(terminal, TerminalState::Aborted | TerminalState::Unknown) {
            Some(FailureClass::Other)
        } else {
            None
        },
        detail: format!(
            "visited={} removed={} nonempty={} depth={} anomalies={}",
            stats.dirs_visited,
            stats.dirs_removed,
            stats.skipped_nonempty,
            stats.skipped_depth,
            stats.anomalies.len()
        ),
        quarantined_bytes: None,
    }
}

fn truncate_outcome(stats: &crate::empty_dirs::TruncateStats) -> DispatchOutcome {
    let (terminal, failure) = match stats.outcome {
        TruncateOutcome::Committed => (TerminalState::Committed, None),
        TruncateOutcome::Compensated => (TerminalState::Committed, None), // §52.1 "compensated"
        TruncateOutcome::Unknown => (TerminalState::Unknown, Some(FailureClass::Other)),
        TruncateOutcome::Skipped => (TerminalState::Skipped, None),
        TruncateOutcome::NoEffect => (TerminalState::NoEffect, None),
        TruncateOutcome::Aborted => (TerminalState::Aborted, Some(FailureClass::Other)),
    };
    DispatchOutcome {
        terminal,
        failure,
        detail: format!(
            "mode={:?} pre={} post={:?} alert={} {}",
            stats.mode,
            stats.pre_size_bytes,
            stats.post_size_bytes,
            stats.needs_alert,
            stats.detail
        ),
        quarantined_bytes: None,
    }
}

fn tail(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        s[s.len() - n..].to_string()
    }
}

// ---------------------------------------------------------------------------
// Journal / ledger payload builders
// ---------------------------------------------------------------------------

fn op_intent_payload(op_id: &str, op: &CleanOp, req: &ExecRequest) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("op_id".into(), Value::String(op_id.into()));
    m.insert("op_kind".into(), Value::String(op.kind_name().into()));
    m.insert("op".into(), serde_json::to_value(op).unwrap_or(Value::Null));
    m.insert("cycle_id".into(), Value::from(req.ctx.cycle_id));
    m.insert(
        "candidate_id".into(),
        Value::String(req.ctx.candidate_id.clone()),
    );
    m.insert("est_bytes".into(), Value::from(req.ctx.est_bytes));
    m
}

fn op_commit_payload(
    op_id: &str,
    op: &CleanOp,
    terminal: TerminalState,
    delta: Option<i64>,
    quarantined: Option<u64>,
    duration_ms: u64,
    detail: &str,
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("op_id".into(), Value::String(op_id.into()));
    m.insert("op_kind".into(), Value::String(op.kind_name().into()));
    m.insert("status".into(), Value::String(terminal.as_str().into()));
    if let Some(d) = delta {
        m.insert("bytes_freed_measured".into(), Value::from(d));
    }
    if let Some(q) = quarantined {
        m.insert("quarantined_bytes".into(), Value::from(q));
    }
    m.insert("duration_ms".into(), Value::from(duration_ms));
    m.insert("detail".into(), Value::String(detail.into()));
    m
}

fn op_abort_payload(op_id: &str, reason: &str, err: &HmcmError) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("op_id".into(), Value::String(op_id.into()));
    m.insert("reason".into(), Value::String(reason.into()));
    m.insert("error".into(), Value::String(err.to_string()));
    m
}

fn clean_op_ledger_payload(
    op_id: &str,
    op: &CleanOp,
    terminal: TerminalState,
    delta: Option<i64>,
    quarantined: Option<u64>,
    detail: &str,
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("op_id".into(), Value::String(op_id.into()));
    m.insert("op_kind".into(), Value::String(op.kind_name().into()));
    m.insert("op".into(), serde_json::to_value(op).unwrap_or(Value::Null));
    m.insert("status".into(), Value::String(terminal.as_str().into()));
    if let Some(d) = delta {
        m.insert("bytes_freed_measured".into(), Value::from(d));
    }
    if let Some(q) = quarantined {
        m.insert("quarantined_bytes".into(), Value::from(q));
    }
    m.insert("detail".into(), Value::String(detail.into()));
    m.insert("durability".into(), Value::String("fullfsync".into()));
    m
}

// ---------------------------------------------------------------------------
// ExecWorker — the single thread (SI-9)
// ---------------------------------------------------------------------------

// One worker owns the channel; boxing the request would add indirection
// without changing peak memory or serialization semantics.
#[allow(clippy::large_enum_variant)]
enum WorkerMsg {
    Op(ExecRequest),
    Shutdown,
}

/// Handle to the single exec-worker thread. ALL mutations serialize here.
pub struct ExecWorker {
    tx: Sender<WorkerMsg>,
    handle: Option<JoinHandle<()>>,
}

impl ExecWorker {
    /// Spawn the worker thread owning `engine`.
    pub fn spawn(engine: ExecEngine) -> Self {
        let (tx, rx) = channel::<WorkerMsg>();
        let handle = std::thread::Builder::new()
            .name("hmcm-exec-worker".into())
            .spawn(move || worker_loop(engine, rx))
            .expect("spawn exec-worker");
        ExecWorker {
            tx,
            handle: Some(handle),
        }
    }

    /// Submit an op; returns a receiver for the ExecResult.
    /// Backpressure: queue depth is bounded (WORKER_QUEUE_BOUND via
    /// try_send semantics in `submit`; blocking variant waits).
    pub fn submit(&self, req: ExecRequest) -> Result<Receiver<ExecResult>, HmcmError> {
        // std::sync::mpsc has no bounded send; emulate bound with a
        // counting semaphore-free approach: we accept and rely on the
        // worker drain + shutdown budget. GAP: true bounded channel needs
        // tokio::sync::mpsc or a custom semaphore — noted for daemon wiring.
        let (res_tx, res_rx) = channel();
        let mut req = req;
        req.reply = res_tx;
        self.tx
            .send(WorkerMsg::Op(req))
            .map_err(|_| HmcmError::StoreUnhealthy("exec worker gone".into()))?;
        Ok(res_rx)
    }

    /// Blocking submit+wait convenience.
    pub fn execute_blocking(
        &self,
        op: CleanOp,
        ctx: OpExecContext,
        cancel: SharedCancel,
    ) -> Result<ExecResult, HmcmError> {
        let rx = self.submit(ExecRequest {
            op,
            ctx,
            cancel,
            reply: channel().0, // replaced inside submit
        })?;
        rx.recv()
            .map_err(|_| HmcmError::StoreUnhealthy("exec worker dropped result".into()))
    }

    /// Graceful shutdown: drain queued ops ≤30s then exit (E9 margin).
    pub fn shutdown(self) {
        let _ = self.tx.send(WorkerMsg::Shutdown);
        if let Some(h) = self.handle {
            let _ = h.join();
        }
    }
}

fn worker_loop(mut engine: ExecEngine, rx: Receiver<WorkerMsg>) {
    // §24.1.6 / E9: shutdown drains ≤30s (launchd ExitTimeOut=35s ⇒ 5s
    // margin). The deadline starts when Shutdown is RECEIVED, not at spawn.
    let mut draining = false;
    let mut drain_deadline = std::time::Instant::now();
    loop {
        let msg = if draining {
            match rx.try_recv() {
                Ok(m) => Some(m),
                Err(TryRecvError::Empty) => {
                    if std::time::Instant::now() >= drain_deadline {
                        break; // drain budget exhausted → exit
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => break, // Disconnected or lagged → exit
            }
        } else {
            match rx.recv() {
                Ok(m) => Some(m),
                Err(_) => break,
            }
        };
        let Some(msg) = msg else { break };
        match msg {
            WorkerMsg::Op(req) => {
                if draining && std::time::Instant::now() >= drain_deadline {
                    // past drain budget — refuse honestly, never start a
                    // new mutation during shutdown overflow.
                    let _ = req
                        .reply
                        .send(refused_result(&req, "shutdown drain deadline"));
                    continue;
                }
                let result = engine.execute(&req);
                let _ = req.reply.send(result);
            }
            WorkerMsg::Shutdown => {
                draining = true;
                drain_deadline = std::time::Instant::now() + SHUTDOWN_DRAIN;
            }
        }
    }
    // engine drops here → Store::drop shuts the store-worker down.
}

const SHUTDOWN_DRAIN: Duration = Duration::from_secs(30);

fn refused_result(req: &ExecRequest, why: &str) -> ExecResult {
    ExecResult {
        op_id: String::new(),
        op_kind: req.op.kind_name().to_string(),
        terminal: TerminalState::Refused,
        skip: Some(SkipReason::Cancelled),
        bytes_freed_measured: None,
        quarantined_bytes: None,
        duration_ms: 0,
        failure: None,
        detail: why.to_string(),
        record: CleanOpRecord {
            id: String::new(),
            ts: hmcm_core::Timestamp::now_wall(),
            cycle_id: req.ctx.cycle_id,
            op_kind: req.op.kind_name().to_string(),
            target: req
                .op
                .primary_path()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            status: "refused".into(),
            bytes_freed_measured: None,
            quarantined_bytes: None,
            duration_ms: None,
            detail_json: "{}".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quarantine::NoQuarantine;
    use hmcm_core::PathFingerprint;

    use hmcm_testkit::{manual_clock, FakeFs};
    use std::path::Path;
    use std::sync::Arc;

    /// Bead q90: production binds a VolumeKey at plan time and L4 fails
    /// closed without one — tests bind the same test key the hooks report.
    fn test_volume_key() -> VolumeKey {
        VolumeKey {
            fstypename: "apfs".into(),
            mount_uuid: Some("test-uuid".into()),
            container_id: None,
            mount_point_display: None,
        }
    }

    struct TestHooks;
    impl crate::revalidate::L4Hooks for TestHooks {
        fn volume_view(
            &self,
            _path: &Path,
        ) -> Result<crate::revalidate::VolumeView, hmcm_core::error::HmcmError> {
            Ok(crate::revalidate::VolumeView {
                key: test_volume_key(),
                read_only: false,
                caps: hmcm_core::volume::FsCaps::CLONE,
            })
        }
    }

    /// Test limits: huge budgets + zero reserve so FakeFs's small statfs
    /// (~1.6GB avail) doesn't trip volume_reserve_breached.
    fn test_limits() -> ExecLimits {
        ExecLimits {
            per_kind_hourly_cap: HashMap::new(),
            max_bytes_per_cycle: u64::MAX / 4,
            max_items_per_cycle: u64::MAX / 4,
            volume_reserve_bytes: 0,
        }
    }

    // A Store is required by ExecEngine; tests that don't exercise the
    // journal path still need a real one (tempdir).
    fn engine_with(fs: FakeFs, settle_ms: u64) -> (ExecEngine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _records) = Store::open(dir.path(), clock.clone()).unwrap();
        let engine = ExecEngine::new(
            Arc::new(fs),
            store,
            clock,
            Arc::new(TestHooks),
            Arc::new(NoQuarantine),
            test_limits(),
        )
        .with_settle_ms(settle_ms);
        (engine, dir)
    }

    fn fp_for(fs: &FakeFs, canon: &Path) -> PathFingerprint {
        let meta = fs.stat_path(canon).unwrap().unwrap();
        PathFingerprint::from_meta(
            canon.to_path_buf(),
            &meta,
            hmcm_core::Timestamp::from_millis(0),
        )
    }

    fn req_for(op: CleanOp) -> (ExecRequest, Receiver<ExecResult>) {
        ExecRequest::new(
            op,
            OpExecContext {
                mode: Mode::Enforce,
                admitted_roots: vec![PathBuf::from("/")],
                expected_volume: Some(test_volume_key()),
                ..Default::default()
            },
            crate::cancel::never_cancel(),
        )
    }

    #[test]
    fn delete_tree_end_to_end() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_dir("/root/sub");
        fs.insert_file("/root/sub/f", b"hello world");
        fs.insert_file("/root/g", b"x");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let op = CleanOp::DeleteTree {
            path: canon.clone(),
            fingerprint: fp,
            deletion_unit: hmcm_core::DeletionUnit::WholeTree,
            partial_policy: hmcm_core::PartialPolicy::AbortAll,
            max_entries: 100_000,
            expected_min_bytes: 0,
        };
        let (mut engine, _dir) = engine_with(fs.clone(), 0);
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        eprintln!(
            "exec result: {:?} detail={}",
            result.terminal, result.detail
        );
        assert_eq!(result.terminal, TerminalState::Committed);
        assert!(result.bytes_freed_measured.is_some()); // FakeFs statfs is constant → delta 0, still measured
        assert!(fs.stat_path(Path::new("/root")).unwrap().is_none()); // root removed too
                                                                      // bead ian: the CleanOpRecord is ledger-ready with final stats
        assert_eq!(result.record.status, "committed");
        assert_eq!(result.record.op_kind, "delete_tree");
        assert!(result.record.bytes_freed_measured.is_some());
        assert!(result.record.duration_ms.is_some());
        assert!(result.detail.contains("seen="));
    }

    #[test]
    fn l4_skip_leaves_everything() {
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/f", b"x");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let mut fp = fp_for(&fs, &canon);
        fp.mtime_ns += 1; // drift → L4 fingerprint_changed
        let op = CleanOp::DeleteTree {
            path: canon.clone(),
            fingerprint: fp,
            deletion_unit: hmcm_core::DeletionUnit::WholeTree,
            partial_policy: hmcm_core::PartialPolicy::AbortAll,
            max_entries: 100_000,
            expected_min_bytes: 0,
        };
        let (mut engine, _dir) = engine_with(fs.clone(), 0);
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::Skipped);
        assert_eq!(result.skip, Some(SkipReason::FingerprintChanged));
        assert!(fs.stat_path(Path::new("/root/f")).unwrap().is_some());
    }

    #[test]
    fn journal_intent_failure_aborts_before_mutation() {
        // Poison the store by shutting it down → journal write fails →
        // op must abort BEFORE touching the fs.
        let fs = FakeFs::new();
        fs.insert_dir("/root");
        fs.insert_file("/root/f", b"x");
        let canon = fs.canonicalize(Path::new("/root")).unwrap();
        let fp = fp_for(&fs, &canon);
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _) = Store::open(dir.path(), clock.clone()).unwrap();
        store.shutdown(); // worker gone → journal_authoritative errors
        let mut engine = ExecEngine::new(
            Arc::new(fs.clone()),
            store,
            clock,
            Arc::new(TestHooks),
            Arc::new(NoQuarantine),
            test_limits(),
        )
        .with_settle_ms(0);
        let op = CleanOp::DeleteTree {
            path: canon.clone(),
            fingerprint: fp,
            deletion_unit: hmcm_core::DeletionUnit::WholeTree,
            partial_policy: hmcm_core::PartialPolicy::AbortAll,
            max_entries: 100_000,
            expected_min_bytes: 0,
        };
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        eprintln!(
            "journal-fail result: {:?} {}",
            result.terminal, result.detail
        );
        // health() reads the Arc<Mutex<LedgerHealth>> — shutdown doesn't
        // necessarily set Failed; journal send will fail → Abted or Refused.
        assert!(matches!(
            result.terminal,
            TerminalState::Aborted | TerminalState::Refused
        ));
        assert!(fs.stat_path(Path::new("/root/f")).unwrap().is_some());
    }

    #[test]
    fn quarantine_move_uses_seam() {
        struct Q;
        impl QuarantineTxn for Q {
            fn check_in_quarantine(&self, _id: &str) -> Result<bool, HmcmError> {
                Ok(true)
            }
            fn move_safe(&self, _p: &Path) -> Result<bool, HmcmError> {
                Ok(true)
            }
            fn move_path(
                &self,
                _p: &Path,
                _f: &PathFingerprint,
                _r: &str,
                _t: &str,
                _e: &str,
            ) -> Result<QuarantineMoveOutcome, HmcmError> {
                Ok(QuarantineMoveOutcome::Moved)
            }
            fn restore_entry(&self, _id: &str) -> Result<(), HmcmError> {
                Ok(())
            }
            fn purge_entry(&self, _id: &str, _f: &PathFingerprint) -> Result<(), HmcmError> {
                Ok(())
            }
        }
        let fs = FakeFs::new();
        fs.insert_dir("/src");
        fs.insert_file("/src/f", b"x");
        let canon = fs.canonicalize(Path::new("/src")).unwrap();
        let fp = fp_for(&fs, &canon);
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _) = Store::open(dir.path(), clock.clone()).unwrap();
        // wire the SAME quarantine seam into L4Hooks so move_safe/
        // check_in_quarantine answers come from the txn impl
        let q: Arc<dyn QuarantineTxn> = Arc::new(Q);
        let hooks: Arc<dyn crate::revalidate::L4Hooks> =
            Arc::new(crate::quarantine::QuarantineL4Hooks {
                txn: q.clone(),
                inner: Arc::new(TestHooks),
            });
        let mut engine =
            ExecEngine::new(Arc::new(fs), store, clock, hooks, q, test_limits()).with_settle_ms(0);
        let op = CleanOp::QuarantineMove {
            path: canon,
            fingerprint: fp,
            reason: "test".into(),
            tier_at_scan: Tier::Safe,
            evidence_hash: "eh".into(),
        };
        let ctx = OpExecContext {
            mode: Mode::Enforce,
            admitted_roots: vec![PathBuf::from("/")],
            expected_volume: Some(test_volume_key()),
            est_bytes: 10,
            ..Default::default()
        };
        let (req, _rx) = ExecRequest::new(op, ctx, crate::cancel::never_cancel());
        let result = engine.execute(&req);
        eprintln!("qmove result: {:?} {}", result.terminal, result.detail);
        assert_eq!(result.terminal, TerminalState::Committed);
        assert_eq!(result.quarantined_bytes, Some(10));
        // bytes_freed should NOT include quarantined bytes (SI-11)
        assert_eq!(result.bytes_freed_measured, Some(0));
    }

    // ---- wp8: PruneToolCache dispatch via ToolPruneHooks -----------------

    use std::os::unix::fs::PermissionsExt;

    const PRUNE_TOML: &str = r#"
id = "testtools"
kind = "ecosystem"

[[tool_prune]]
tool = "npm"
min_version = "2.0"
commands = [
  { args = ["npm","cache","prune"], cls = "auto_safe" },
  { args = ["npm","cache","verify"], cls = "report_only" },
]
"#;

    /// Fake `npm` on a private PATH dir: appends to a marker file, emits
    /// stderr, exits with `exit_code`. Proves both "did it run" and
    /// "what did it print".
    fn fake_npm(tooldir: &tempfile::TempDir, exit_code: i32) -> PathBuf {
        let bindir = tooldir.path().join("bin");
        std::fs::create_dir_all(&bindir).unwrap();
        let marker = tooldir.path().join("npm_ran");
        let script = format!(
            "#!/bin/sh\necho ran >> '{}'\necho fake-stderr >&2\nexit {}\n",
            marker.display(),
            exit_code
        );
        let p = bindir.join("npm");
        std::fs::write(&p, script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        bindir
    }

    fn npm_ran(tooldir: &tempfile::TempDir) -> bool {
        tooldir.path().join("npm_ran").exists()
    }

    /// ExecEngine whose L4Hooks is ToolPruneHooks (real wp8 dispatch)
    /// decorating NoopL4Hooks, with a registry built from PRUNE_TOML and
    /// a runner whose PATH leads with the fake-tool bindir.
    fn prune_engine(fs: FakeFs, bindir: &Path) -> (ExecEngine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let clock = manual_clock();
        let (store, _records) = Store::open(dir.path(), clock.clone()).unwrap();
        let doc = hmcm_scan::adapter_toml::parse_strict(PRUNE_TOML, "test").unwrap();
        let registry = crate::toolprune::ToolPruneRegistry::from_documents(&[doc]);
        let runner = crate::toolprune::ToolPruneRunner::new(
            std::time::Duration::from_secs(10),
            format!(
                "{}:{}",
                bindir.display(),
                crate::toolprune::default_path_env(None)
            ),
        );
        let fs_arc: Arc<dyn hmcm_core::traits::FsOps> = Arc::new(fs);
        let hooks: Arc<dyn crate::revalidate::L4Hooks> =
            Arc::new(crate::toolprune::ToolPruneHooks::new(
                Arc::new(TestHooks),
                registry,
                runner,
                fs_arc.clone(),
            ));
        let engine = ExecEngine::new(
            fs_arc,
            store,
            clock,
            hooks,
            Arc::new(NoQuarantine),
            test_limits(),
        )
        .with_settle_ms(0);
        (engine, dir)
    }

    fn prune_op(argv: &[&str], version: &str) -> CleanOp {
        prune_op_with_target(argv, version, PathBuf::from("/test/.npm/_cacache"))
    }

    fn prune_op_with_target(argv: &[&str], version: &str, target: PathBuf) -> CleanOp {
        CleanOp::PruneToolCache {
            tool: hmcm_core::ToolKind::Npm,
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: None,
            tool_version_detected: version.into(),
            target: Some(target.clone()),
            fingerprint: Some(hmcm_core::fingerprint::PathFingerprint {
                canonical_path: target.clone(),
                identity: Some(hmcm_core::types::FsIdentity {
                    dev: 1,
                    ino: 1,
                    kind: hmcm_core::types::EntryKind::Dir,
                }),
                size_bytes: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                link_id: None,
                computed_at: hmcm_core::Timestamp::from_millis(0),
            }),
        }
    }

    #[test]
    fn tool_prune_success_commits_with_audit() {
        let tooldir = tempfile::tempdir().unwrap();
        let bindir = fake_npm(&tooldir, 0);
        let fs = FakeFs::new();
        fs.insert_dir("/test/.npm/_cacache");
        let (mut engine, _dir) = prune_engine(fs, &bindir);
        let op = prune_op(&["npm", "cache", "prune"], "9.9.9");
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        eprintln!("prune ok: {:?} {}", result.terminal, result.detail);
        assert_eq!(result.terminal, TerminalState::Committed);
        assert!(npm_ran(&tooldir));
        assert!(result.detail.contains("argv=[npm cache prune]"));
        assert!(result.detail.contains("v=9.9.9"));
    }

    #[test]
    fn tool_prune_version_gate_never_executes() {
        let tooldir = tempfile::tempdir().unwrap();
        let bindir = fake_npm(&tooldir, 0);
        let fs = FakeFs::new();
        fs.insert_dir("/test/.npm/_cacache");
        let (mut engine, _dir) = prune_engine(fs, &bindir);
        // 1.0.0 < adapter min_version 2.0 → REPORT_ONLY; NEVER spawned.
        let op = prune_op(&["npm", "cache", "prune"], "1.0.0");
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::Skipped);
        assert_eq!(result.skip, Some(SkipReason::ToolVersionUnknown));
        assert!(
            !npm_ran(&tooldir),
            "below-min version must never reach exec"
        );
        // unknown/unparseable version → same REPORT_ONLY
        let op = prune_op(&["npm", "cache", "prune"], "not-a-version");
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::Skipped);
        assert_eq!(result.skip, Some(SkipReason::ToolVersionUnknown));
        assert!(!npm_ran(&tooldir));
    }

    #[test]
    fn tool_prune_report_only_cls_never_executes() {
        let tooldir = tempfile::tempdir().unwrap();
        let bindir = fake_npm(&tooldir, 0);
        let fs = FakeFs::new();
        fs.insert_dir("/test/.npm/_cacache");
        let (mut engine, _dir) = prune_engine(fs, &bindir);
        // "npm cache verify" is cls=report_only in the table → NoEffect,
        // nothing spawned, reason recorded.
        let op = prune_op(&["npm", "cache", "verify"], "9.9.9");
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::NoEffect);
        assert!(result.detail.contains("cls_report_only"));
        assert!(!npm_ran(&tooldir));
    }

    #[test]
    fn tool_prune_failure_partial_and_breaker_counts() {
        let tooldir = tempfile::tempdir().unwrap();
        let bindir = fake_npm(&tooldir, 3);
        let fs = FakeFs::new();
        fs.insert_dir("/test/.npm/_cacache");
        let (mut engine, _dir) = prune_engine(fs, &bindir);
        for i in 0..3 {
            // §52.1: Partial halts the volume until reconcile; clear the
            // block to simulate the next-cycle retry path (keyed by
            // volume/path now that PruneToolCache carries a target).
            for (k, _) in engine.blocked_volumes() {
                engine.clear_volume_block(&k);
            }
            let op = prune_op(&["npm", "cache", "prune"], "9.9.9");
            let (req, _rx) = req_for(op);
            let result = engine.execute(&req);
            eprintln!("iter {i}: {:?} {}", result.terminal, result.detail);
            assert_eq!(result.terminal, TerminalState::Partial);
            assert_eq!(result.failure, Some(FailureClass::ToolFailure));
            assert!(result.detail.contains("fake-stderr"));
        }
        // 3 consecutive same-kind failures → E5.5 breaker open
        assert_eq!(
            engine.breaker().state("prune_tool_cache"),
            crate::breaker::BreakerState::Open
        );
        for (k, _) in engine.blocked_volumes() {
            engine.clear_volume_block(&k);
        }
        let op = prune_op(&["npm", "cache", "prune"], "9.9.9");
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::Skipped);
        assert_eq!(result.skip, Some(SkipReason::CircuitOpen));
    }

    #[test]
    fn tool_prune_missing_target_contract_fails_closed() {
        let tooldir = tempfile::tempdir().unwrap();
        let bindir = fake_npm(&tooldir, 0);
        let (mut engine, _dir) = prune_engine(FakeFs::new(), &bindir);
        let op = CleanOp::PruneToolCache {
            tool: hmcm_core::ToolKind::Npm,
            argv: vec!["npm".into(), "cache".into(), "prune".into()],
            cwd: None,
            tool_version_detected: "9.9.9".into(),
            target: None,
            fingerprint: None,
        };
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::Skipped);
        assert_eq!(result.skip, Some(SkipReason::IdentityUnavailable));
        assert!(
            !npm_ran(&tooldir),
            "missing execution contract must never spawn tool"
        );
    }

    #[test]
    fn tool_prune_never_list_arg_rejected_at_dispatch() {
        let tooldir = tempfile::tempdir().unwrap();
        let bindir = fake_npm(&tooldir, 0);
        let fs = FakeFs::new();
        fs.insert_dir("/test/.npm/_cacache");
        let (mut engine, _dir) = prune_engine(fs, &bindir);
        // argv not in the fixed table → ToolNeverAllowed skip at L4,
        // nothing spawned.
        let op = prune_op(&["npm", "cache", "prune", "--force", "extra"], "9.9.9");
        let (req, _rx) = req_for(op);
        let result = engine.execute(&req);
        assert_eq!(result.terminal, TerminalState::Skipped);
        assert_eq!(result.skip, Some(SkipReason::ToolNeverAllowed));
        assert!(!npm_ran(&tooldir));
    }
}
