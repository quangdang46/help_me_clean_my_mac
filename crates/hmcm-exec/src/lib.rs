//! hmcm-exec — the executor crate (epic pam, phase-2).
//!
//! The ONLY crate allowed to mutate the filesystem (SI-1). All mutations
//! are `CleanOp`s constructed by the planner and consumed by a SINGLE
//! exec-worker thread (SI-9): L4 live revalidation → journal INTENT →
//! fd-relative dispatch → STRICT dir fsyncs → signed f_bavail delta →
//! journal COMMIT → ledger + verification schedule → rate/breaker.
//!
//! Module map (bead → module):
//! - `taxonomy`   (e8g) failure taxonomy + §52.1 per-op recovery contracts
//! - `ratelimit`  (tx8) per-kind hourly caps + cycle budgets + reserve
//! - `breaker`    (tx8) per-kind circuit breaker (3-fail → 1h suspend)
//! - `revalidate` (anb) L4 live revalidation (§24.3)
//! - `delete_tree`(3zk) fd-relative post-order DeleteTree (§24.4)
//! - `empty_dirs` (pft) DeleteEmptyDirs + TruncateLog (§24.2/§52.1)
//! - `verify`     (hyb) post-op signed-delta verification (§22.3)
//! - `worker`     (di3) single exec-worker + execute() (§23.10)
//! - `toolprune`  (wp8) PruneToolCache dispatch: fixed argv table, no-shell,
//!   env-scrubbed, 10min timeout, hard version gate, NEVER-list (S24.2/§11)
//! - `quarantine`     exec-side QuarantineTxn seam (hmcm-quarantine stub)
//! - `fsutil`/`cancel` shared fd-relative helpers + cancel token
//!
//! Honesty notes carried in code (do not lose):
//! - DeleteTree is "best-effort, not race-atomic" — no macOS API is
//!   stronger (no openat2-pinned delete exists).
//! - L4 proves `no_process_observed`, NOT `concurrent_use_excluded`.
//! - `bytes_freed` is a SIGNED f_bavail delta; estimates never conflate
//!   with measurements (SI-11).

pub mod breaker;
pub mod cancel;
pub mod delete_tree;
pub mod empty_dirs;
pub mod fsutil;
pub mod quarantine;
pub mod ratelimit;
pub mod revalidate;
pub mod taxonomy;
pub mod toolprune;
pub mod verify;
pub mod worker;

pub use breaker::{BreakerState, CircuitBreaker};
pub use cancel::{never_cancel, CancelToken, SharedCancel};
pub use delete_tree::{delete_tree, remove_tree_root, DeleteStats, WalkOutcome};
pub use empty_dirs::{
    delete_empty_dirs, recover_rotate_tmp, truncate_log, EmptyDirsOutcome, EmptyDirsStats,
    RecoverAction, TruncateMode, TruncateOutcome, TruncateStats,
};
pub use quarantine::{NoQuarantine, QuarantineMoveOutcome, QuarantineTxn};
pub use ratelimit::{ExecLimits, RateLimiter};
pub use revalidate::{revalidate_l4, L4Context, L4Hooks, NoopL4Hooks, ToolRunOutput, VolumeView};
pub use taxonomy::{
    contract_for_op, recovery_contract, FailureClass, RecoveryContract, TerminalState,
};
pub use toolprune::{
    default_path_env, never_fragment_hit, parse_tool_version, version_gate, PruneCommandSpec,
    PruneReject, PruneRunRecord, ResolvedPrune, ToolPruneEntry, ToolPruneHooks, ToolPruneRegistry,
    ToolPruneRunner, VersionGate, PRUNE_TIMEOUT,
};
pub use verify::{
    classify_delta, classify_point, rollup_verdict, schedule_points, resolve_point, Confounders,
    VerificationRecord, VerifyPoint, VerifyVerdict, VERIFY_OFFSETS_MS,
};
pub use worker::{
    ExecEngine, ExecRequest, ExecResult, ExecWorker, OpExecContext,
};
