//! Store — sole owner of journal/ledger/db I/O (spec §22.3, §29).
//! One store-worker thread serializes all writes; consumers get handles.
//! Filesystem-state reconciliation stays in quarantine/exec via FsProbe.

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::OptionalExtension;

/// Map a storage-engine error into the core error at this boundary,
/// preserving its message (hmcm-core stays storage-agnostic).
fn sqlite_err(e: rusqlite::Error) -> HmcmError {
    HmcmError::Storage(e.to_string())
}

/// Store-meta key counting UNRESOLVED `verification` records (ops with
/// scheduled points still outstanding). The exec worker increments on
/// append; the daemon's verify sweep decrements per finalized verdict
/// and skips its O(ledger) scan while this is zero (bead ngx6 — the
/// scan ran every 30s tick and used to hold the daemon's shared mutex
/// for minutes on a multi-GB ledger). Lives here so both hmcm-exec
/// (producer) and hmcm (consumer) share one definition.
pub const VERIFY_PENDING_META_KEY: &str = "verify:pending_count";

use crate::db::Db;
use crate::journal::{Journal, JournalSeq};
use crate::ledger::{Ledger, LedgerHealth};
use crate::rows::{DecisionRow, LeaseRecordRow, ReviewRequestRow, ReviewVerdictRow, SweepIndexRow};

/// Command sent to the store-worker thread.
pub enum StoreCmd {
    /// Authoritative journal record (intent/commit/abort) — fullfsync.
    JournalAuthoritative {
        kind: String,
        payload: Map<String, Value>,
        reply: Sender<Result<JournalSeq, HmcmError>>,
    },
    /// Telemetry journal record — may degrade to plain fsync.
    JournalTelemetry {
        kind: String,
        payload: Map<String, Value>,
        reply: Sender<Result<JournalSeq, HmcmError>>,
    },
    /// Ledger record — authoritative kinds fullfsync.
    LedgerAppend {
        kind: String,
        payload: Map<String, Value>,
        authoritative: bool,
        reply: Sender<Result<u64, HmcmError>>,
    },
    /// Insert decision row into SQLite index.
    UpsertDecision {
        row: DecisionRow,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// Scan flush: append one ordered ledger group (candidate telemetry
    /// then authoritative decisions) and insert all decision rows in one
    /// SQLite transaction. One command / one fsync / one txn per chunk.
    ScanPersistChunk {
        ledger: Vec<(String, Map<String, Value>, bool)>,
        decisions: Vec<DecisionRow>,
        probe: Option<Arc<dyn Fn() + Send + Sync>>,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// §46 sweep index: atomically replace one root's rows (delete+insert
    /// in a single transaction, per spec "delete+insert per root txn").
    SweepReplace {
        root: PathBuf,
        rows: Vec<SweepIndexRow>,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// Bulk-class sweep ops (ilj): streamed so the worker can interleave
    /// normal-priority cmds between chunks. Order within the bulk class
    /// is preserved; everything else jumps ahead.
    SweepDeleteRoot {
        root: PathBuf,
        reply: Sender<Result<(), HmcmError>>,
    },
    SweepInsertChunk {
        root: PathBuf,
        rows: Vec<SweepIndexRow>,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// §46 sweep index read: snapshot all rows for `root`. Prefer
    /// `Store::sweep_snapshot` (read-only connection, off the worker).
    SweepSnapshot {
        root: PathBuf,
        reply: Sender<Result<Vec<SweepIndexRow>, HmcmError>>,
    },
    /// §46 warm-index probe: row counts per root, batched into ONE cmd
    /// instead of one round trip per root (86p). Reply order matches
    /// `roots`. A single slow read can no longer stall the worker on a
    /// per-root meta query.
    SweepIndexCounts {
        roots: Vec<PathBuf>,
        reply: Sender<Result<Vec<u64>, HmcmError>>,
    },
    /// Single worker-side round trip for the boot sweep's meta values
    /// plus warm-index counts (86p). Avoids one serialized meta cmd per
    /// admitted root, which was the stale-index decision path.
    MetaLoadWithSweepCounts {
        keys: Vec<String>,
        roots: Vec<PathBuf>,
        reply: Sender<Result<MetaLoadReply, HmcmError>>,
    },
    /// Lease record upsert by lease_id (agent lease port).
    LeaseUpsert {
        row: LeaseRecordRow,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// Lease record delete by lease_id.
    LeaseDelete {
        lease_id: String,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// All lease records (agent startup load).
    LeaseLoadAll {
        reply: Sender<Result<Vec<LeaseRecordRow>, HmcmError>>,
    },
    /// Lease records with expires_at <= `before` (sweeper query).
    LeaseExpiring {
        before_ms: i64,
        reply: Sender<Result<Vec<LeaseRecordRow>, HmcmError>>,
    },
    /// Review request upsert by id (review dispatcher persistence).
    ReviewRequestUpsert {
        row: ReviewRequestRow,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// Review request status transition (pending → completed/expired/…).
    ReviewRequestSetStatus {
        id: String,
        status: String,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// Fetch one review request by id.
    ReviewRequestGet {
        id: String,
        reply: Sender<Result<Option<ReviewRequestRow>, HmcmError>>,
    },
    /// Review requests with expires_at <= `before_ms` (timeout sweeps).
    ReviewRequestsExpiring {
        before_ms: i64,
        reply: Sender<Result<Vec<ReviewRequestRow>, HmcmError>>,
    },
    /// Count of review requests created in [since_ms, until_ms) (bead 0p2
    /// daily budget enforcement).
    ReviewRequestsCountSince {
        since_ms: i64,
        until_ms: i64,
        reply: Sender<Result<u64, HmcmError>>,
    },
    /// Reviewer verdict insert — UNIQUE(request_id, reviewer); first vote
    /// wins, later conflicts are IGNORED (no overwrite, bead 54y step 2).
    ReviewVerdictUpsert {
        row: ReviewVerdictRow,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// All verdicts collected for one request (quorum aggregation).
    ReviewVerdictsForRequest {
        request_id: String,
        reply: Sender<Result<Vec<ReviewVerdictRow>, HmcmError>>,
    },
    /// meta KV read (throttle state, feature flags, misc daemon state).
    MetaGet {
        key: String,
        reply: Sender<Result<Option<String>, HmcmError>>,
    },
    /// meta KV upsert.
    MetaSet {
        key: String,
        value: String,
        reply: Sender<Result<(), HmcmError>>,
    },
    /// Archive ledger segments whose newest record is older than
    /// `before_ms` into `ledger.archive/` — kx5 db_gc (spec §22.1:
    /// archive, never delete; audit chain preserved on disk).
    LedgerArchive {
        before_ms: i64,
        max_segments: usize,
        reply: Sender<Result<crate::ledger::GcReport, HmcmError>>,
    },
    /// Archive oldest closed ledger segments until total active bytes
    /// is at most `cap_bytes`, bounded to `max_segments` in this one
    /// worker command — size cap for spec §22.1 retention when
    /// age-based archival alone frees nothing (bead vmtk). Bounded so
    /// a multi-GB backlog drains in batches that let normal store
    /// commands interleave instead of timing out behind one archive.
    LedgerArchiveToCap {
        cap_bytes: u64,
        max_segments: usize,
        reply: Sender<Result<crate::ledger::GcReport, HmcmError>>,
    },
    /// Ledger dir stats (active vs archived bytes) — status/soak reports.
    LedgerStats {
        reply: Sender<Result<crate::ledger::LedgerStats, HmcmError>>,
    },
    /// SQLite index GC — WAL checkpoint + VACUUM; returns bytes reclaimed.
    DbGc {
        reply: Sender<Result<DbGcReport, HmcmError>>,
    },
    /// Periodic idle WAL checkpoint (fyo) — TRUNCATE resets the WAL so a
    /// later crash/SIGKILL can't leave a multi-GB file for the next
    /// boot's store_open replay (58617→28129: 1.4GB, ~3h).
    Checkpoint {
        reply: Sender<Result<CheckpointReport, HmcmError>>,
    },
    /// Graceful shutdown.
    Shutdown,
}

/// Test-only observer of worker command order, used by scheduling probes.
#[doc(hidden)]
pub type MetaProbe = Arc<dyn Fn(&str) + Send + Sync>;
#[doc(hidden)]
pub type SharedMetaProbe = Arc<Mutex<Option<MetaProbe>>>;

/// Reply to [`StoreCmd::MetaLoadWithSweepCounts`] — meta values in `keys`
/// order, then sweep row counts in `roots` order (86p).
pub struct MetaLoadReply {
    pub values: Vec<Option<String>>,
    pub counts: Vec<u64>,
}

/// Result of [`StoreCmd::DbGc`].
pub struct DbGcReport {
    /// freelist pages before/after VACUUM.
    pub freelist_before: i64,
    pub freelist_after: i64,
    /// page_size * (freelist_before - freelist_after) ≈ bytes reclaimed.
    pub bytes_reclaimed: i64,
}

/// Result of [`StoreCmd::Checkpoint`] — `PRAGMA wal_checkpoint(TRUNCATE)`
/// row: (busy, log_frames, checkpointed_frames).
pub struct CheckpointReport {
    /// true ⇒ a reader pinned the WAL; frames checkpointed up to the
    /// mark but the file was NOT truncated. Retry next interval.
    pub busy: bool,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

/// Public handle — all mutations funnel through the worker thread.
#[derive(Clone)]
pub struct Store {
    tx: Sender<StoreCmd>,
    journal_path: PathBuf,
    ledger_dir: PathBuf,
    db_path: PathBuf,
    worker: Arc<Mutex<Option<JoinHandle<()>>>>,
    pub health: Arc<Mutex<LedgerHealth>>,
    /// True once the worker finished Db::open_fast (schema applied).
    ready: Arc<std::sync::atomic::AtomicBool>,
    #[doc(hidden)]
    pub test_meta_probe: SharedMetaProbe,
}

impl Store {
    /// Open store at `data_dir`: data_dir/{journal/journal.jsonl,
    /// ledger/, index.sqlite}. Runs torn-tail truncation + quick_check.
    /// Returns (store, recovery_records) — journal records read on open
    /// for caller-side reconciliation (spec §12.4).
    pub fn open(
        data_dir: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, Vec<crate::journal::JournalRecord>), HmcmError> {
        let boot_started = Instant::now();
        let journal_dir = data_dir.join("journal");
        let ledger_dir = data_dir.join("ledger");
        let db_path = data_dir.join("index.sqlite");
        crate::journal::ensure_private_dir(&journal_dir)?;
        crate::journal::ensure_private_dir(&ledger_dir)?;

        // probe-open: torn-tail truncation happens inside Journal::open
        let journal_path = journal_dir.join("journal.jsonl");
        eprintln!("hmcm store: journal_probe");
        let (_j, records) = Journal::open(&journal_path, &*clock)?;
        drop(_j);

        // The fast probe skips quick_check but still applies the full
        // schema batch on every boot. On a multi-GB live index that DDL
        // can sit in SQLite for tens of seconds (ilj live 66160: the
        // 40s pause between db_probe_fast and ledger_probe). The store
        // worker opens the same index and applies the schema itself, so
        // this duplicate open adds no durability — only boot latency.
        // The worker's own open owns schema setup and fail-fast is
        // preserved by its health transition (LedgerHealth::Failed).
        eprintln!("hmcm store: db_probe_fast (worker-owned)");

        eprintln!("hmcm store: ledger_probe");
        let _ledger = Ledger::open(&ledger_dir)?;
        drop(_ledger);
        // ilj: stage timings make the next long boot obvious without a
        // sample dump (a 40s pause used to sit between these lines).
        eprintln!(
            "hmcm store: probes_done elapsed_ms={}",
            boot_started.elapsed().as_millis()
        );

        let health = Arc::new(Mutex::new(LedgerHealth::Ok));
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = channel::<StoreCmd>();
        let clock_w = clock.clone();
        let health_w = health.clone();
        let ready_w = ready.clone();
        let journal_path_w = journal_path.clone();
        let ledger_dir_w = ledger_dir.clone();
        let db_path_w = db_path.clone();
        let probe: SharedMetaProbe = Arc::new(Mutex::new(None));
        let meta_probe = probe.clone();

        let handle = std::thread::Builder::new()
            .name("hmcm-store-worker".into())
            .spawn(move || {
                let mut journal = match Journal::open(&journal_path_w, &*clock_w) {
                    Ok((j, _)) => j,
                    Err(_) => {
                        *health_w.lock().unwrap() = LedgerHealth::Failed;
                        return;
                    }
                };
                let mut ledger = match Ledger::open(&ledger_dir_w) {
                    Ok(l) => l,
                    Err(_) => {
                        *health_w.lock().unwrap() = LedgerHealth::Failed;
                        return;
                    }
                };
                // Working connection skips quick_check: it is O(db-size)
                // and would hold the recv loop (and every blocking
                // ledger_append caller, incl. daemon_started) for minutes
                // on a large index under disk pressure (u58). A detached
                // checker thread runs the full checked open — preserving
                // quick_check + drop-on-corrupt semantics asynchronously.
                let db_open_started = std::time::Instant::now();
                let mut db = match Db::open_fast(&db_path_w) {
                    Ok((d, _)) => d,
                    Err(e) => {
                        eprintln!("hmcm store: worker db open failed: {e}");
                        *health_w.lock().unwrap() = LedgerHealth::Failed;
                        return;
                    }
                };
                eprintln!(
                    "hmcm store: worker db open elapsed_ms={}",
                    db_open_started.elapsed().as_millis()
                );
                ready_w.store(true, std::sync::atomic::Ordering::Release);
                {
                    let check_path = db_path_w.clone();
                    std::thread::Builder::new()
                        .name("hmcm-db-check".into())
                        .spawn(move || {
                            if let Err(e) = Db::open(&check_path) {
                                eprintln!("hmcm store: db check open failed: {e}");
                            }
                        })
                        .ok();
                }

                'worker: loop {
                    let first = match rx.recv() {
                        Ok(c) => c,
                        Err(_) => break,
                    };
                    // ilj: drain whatever is already queued, then run
                    // normal-priority cmds before bulk sweep ops so a
                    // multi-hundred-thousand-row sweep_replace can't
                    // starve ledger/decision writes behind it. Order is
                    // preserved within each class.
                    let mut batch = vec![first];
                    while let Ok(c) = rx.try_recv() {
                        batch.push(c);
                    }
                    let (mut bulk, normal): (Vec<StoreCmd>, Vec<StoreCmd>) =
                        batch.into_iter().partition(|c| {
                            matches!(
                                c,
                                StoreCmd::SweepReplace { .. }
                                    | StoreCmd::SweepDeleteRoot { .. }
                                    | StoreCmd::SweepInsertChunk { .. }
                                    // ilj: multi-segment gzip archiving
                                    // runs to completion once started;
                                    // demote behind normal cmds the same
                                    // way bulk sweep chunks are.
                                    | StoreCmd::LedgerArchive { .. }
                                    | StoreCmd::LedgerArchiveToCap { .. }
                            )
                        });
                    for cmd in normal.into_iter().chain(bulk.drain(..)) {
                        match cmd {
                            StoreCmd::JournalAuthoritative {
                                kind,
                                payload,
                                reply,
                            } => {
                                let r = journal
                                    .append(&kind, payload, &*clock_w, true)
                                    .map_err(|e| HmcmError::JournalUnhealthy(e.to_string()));
                                let _ = reply.send(r);
                            }
                            StoreCmd::JournalTelemetry {
                                kind,
                                payload,
                                reply,
                            } => {
                                let r = journal
                                    .append(&kind, payload, &*clock_w, false)
                                    .map_err(|e| HmcmError::JournalUnhealthy(e.to_string()));
                                let _ = reply.send(r);
                            }
                            StoreCmd::LedgerAppend {
                                kind,
                                payload,
                                authoritative,
                                reply,
                            } => {
                                let r = ledger
                                    .append(&kind, payload, &*clock_w, authoritative)
                                    .map_err(|e| HmcmError::JournalUnhealthy(e.to_string()));
                                if r.is_err() {
                                    *health_w.lock().unwrap() = LedgerHealth::Failed;
                                }
                                let _ = reply.send(r);
                            }
                            StoreCmd::UpsertDecision { row, reply } => {
                                let r = upsert_decision(db.conn_mut(), &row);
                                let _ = reply.send(r);
                            }
                            StoreCmd::ScanPersistChunk {
                                ledger: ledger_cmd,
                                decisions,
                                probe,
                                reply,
                            } => {
                                if let Some(p) = probe {
                                    p();
                                }
                                // The index is rebuildable from the ledger:
                                // commit the rows first, then append the
                                // matching records. If the ledger write
                                // fails, roll back the rows so a retry
                                // cannot report records that never landed.
                                let mut r = if decisions.is_empty() {
                                    Ok(())
                                } else {
                                    stage_decisions(db.conn_mut(), &decisions)
                                };
                                if r.is_ok() {
                                    r = scan_persist_ledger(&mut ledger, &*clock_w, &ledger_cmd);
                                }
                                if r.is_ok() && !decisions.is_empty() {
                                    r = db.conn_mut().execute_batch("COMMIT").map_err(sqlite_err);
                                } else if r.is_err() {
                                    let _ = db.conn_mut().execute_batch("ROLLBACK");
                                }
                                if r.is_err() {
                                    *health_w.lock().unwrap() = LedgerHealth::Failed;
                                }
                                let _ = reply.send(r);
                            }
                            StoreCmd::SweepReplace { root, rows, reply } => {
                                let r = sweep_replace(db.conn_mut(), &root, &rows);
                                let _ = reply.send(r);
                            }
                            StoreCmd::SweepDeleteRoot { root, reply } => {
                                let r = sweep_delete(db.conn_mut(), &root);
                                let _ = reply.send(r);
                            }
                            StoreCmd::SweepInsertChunk { root, rows, reply } => {
                                let r = sweep_insert_chunk(db.conn_mut(), &root, &rows);
                                let _ = reply.send(r);
                            }
                            StoreCmd::SweepSnapshot { root, reply } => {
                                let r = sweep_snapshot(db.conn(), &root);
                                let _ = reply.send(r);
                            }
                            StoreCmd::SweepIndexCounts { roots, reply } => {
                                let r = sweep_index_counts(db.conn(), &roots);
                                let _ = reply.send(r);
                            }
                            StoreCmd::MetaLoadWithSweepCounts { keys, roots, reply } => {
                                let r = meta_load_with_sweep_counts(db.conn(), &keys, &roots);
                                let _ = reply.send(r);
                            }
                            StoreCmd::LeaseUpsert { row, reply } => {
                                let r = lease_upsert(db.conn_mut(), &row);
                                let _ = reply.send(r);
                            }
                            StoreCmd::LeaseDelete { lease_id, reply } => {
                                let r = db
                                    .conn_mut()
                                    .execute(
                                        "DELETE FROM lease_records WHERE lease_id=?1",
                                        [lease_id],
                                    )
                                    .map(|_| ())
                                    .map_err(|e| HmcmError::Internal(format!("lease delete: {e}")));
                                let _ = reply.send(r);
                            }
                            StoreCmd::LeaseLoadAll { reply } => {
                                let r = lease_query(db.conn(), None);
                                let _ = reply.send(r);
                            }
                            StoreCmd::LeaseExpiring { before_ms, reply } => {
                                let r = lease_query(db.conn(), Some(before_ms));
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewRequestUpsert { row, reply } => {
                                let r = review_request_upsert(db.conn_mut(), &row);
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewRequestSetStatus { id, status, reply } => {
                                let r = db
                                    .conn_mut()
                                    .execute(
                                        "UPDATE review_requests SET status=?2 WHERE id=?1",
                                        rusqlite::params![id, status],
                                    )
                                    .map(|_| ())
                                    .map_err(|e| {
                                        HmcmError::Internal(format!("review status: {e}"))
                                    });
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewRequestGet { id, reply } => {
                                let r = review_request_get(db.conn(), &id);
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewRequestsExpiring { before_ms, reply } => {
                                let r = review_requests_expiring(db.conn(), before_ms);
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewRequestsCountSince {
                                since_ms,
                                until_ms,
                                reply,
                            } => {
                                let r = review_requests_count_since(db.conn(), since_ms, until_ms);
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewVerdictUpsert { row, reply } => {
                                let r = review_verdict_upsert(db.conn_mut(), &row);
                                let _ = reply.send(r);
                            }
                            StoreCmd::ReviewVerdictsForRequest { request_id, reply } => {
                                let r = review_verdicts_for_request(db.conn(), &request_id);
                                let _ = reply.send(r);
                            }
                            StoreCmd::MetaGet { key, reply } => {
                                let r = db
                                    .conn()
                                    .query_row("SELECT value FROM meta WHERE key=?1", [&key], |r| {
                                        r.get::<_, String>(0)
                                    })
                                    .optional()
                                    .map_err(|e| HmcmError::Internal(format!("meta get: {e}")));
                                let _ = reply.send(r);
                            }
                            StoreCmd::MetaSet { key, value, reply } => {
                                if let Some(p) = meta_probe.lock().unwrap().as_ref() {
                                    p(&key);
                                }
                                let r = db
                                    .conn_mut()
                                    .execute(
                                        "INSERT INTO meta (key, value) VALUES (?1,?2)
                                     ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                        rusqlite::params![key, value],
                                    )
                                    .map(|_| ())
                                    .map_err(|e| HmcmError::Internal(format!("meta set: {e}")));
                                let _ = reply.send(r);
                            }
                            StoreCmd::LedgerArchive {
                                before_ms,
                                max_segments,
                                reply,
                            } => {
                                // Flush pending telemetry so segment age
                                // reflects the true tail before archiving.
                                let _ = ledger.flush_pending_telemetry();
                                let r = ledger.archive_older_than_limited(before_ms, max_segments);
                                let _ = reply.send(r);
                            }
                            StoreCmd::LedgerArchiveToCap {
                                cap_bytes,
                                max_segments,
                                reply,
                            } => {
                                // Flush pending telemetry so buffered
                                // bytes count toward active totals.
                                let _ = ledger.flush_pending_telemetry();
                                let r = ledger.archive_to_size_cap_limited(cap_bytes, max_segments);
                                let _ = reply.send(r);
                            }
                            StoreCmd::LedgerStats { reply } => {
                                // Stats must see buffered telemetry bytes.
                                let _ = ledger.flush_pending_telemetry();
                                let r = ledger.stats();
                                let _ = reply.send(r);
                            }
                            StoreCmd::DbGc { reply } => {
                                // ilj: VACUUM rewrites the whole index
                                // (tens of minutes on multi-GB under disk
                                // pressure) and cannot be preempted once
                                // started — it used to wedge every cmd
                                // queued behind it. Run the checkpoint +
                                // freelist read inline (O(WAL), not
                                // O(db)); when a VACUUM is genuinely
                                // warranted, hand it to a detached thread
                                // on its own read-write connection (the
                                // u58 db-check pattern) and reply now with
                                // the pre-vacuum freelist counts. The
                                // VACUUM thread blocks behind the worker's
                                // write txns via busy_timeout instead of
                                // blocking them; the next DbGc sees the
                                // reclaimed freelist. VACUUM is a
                                // maintenance hint on a rebuildable index
                                // — losing one at process exit is harmless.
                                let r = db_gc(db.conn_mut(), &db_path_w);
                                let _ = reply.send(r);
                            }
                            StoreCmd::Checkpoint { reply } => {
                                let r = wal_checkpoint(db.conn_mut());
                                let _ = reply.send(r);
                            }
                            StoreCmd::Shutdown => {
                                // Best-effort WAL checkpoint before exit —
                                // otherwise the next boot replays however
                                // many un-checkpointed bytes accumulated
                                // (58617→28129: 1.4GB WAL replay stalled
                                // store_open for tens of minutes). May return
                                // SQLITE_BUSY if the detached db-check reader
                                // still holds the WAL — harmless, next boot
                                // just pays the replay again.
                                match db
                                    .conn_mut()
                                    .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                                {
                                    Ok(()) => tracing::info!("shutdown wal checkpoint: truncated"),
                                    Err(e) => tracing::warn!(
                                        "shutdown wal checkpoint failed (next boot replays WAL): {e}"
                                    ),
                                }
                                break 'worker;
                            }
                        }
                        if ledger.degraded_writes > 0 {
                            *health_w.lock().unwrap() = LedgerHealth::Degraded;
                        }
                    }
                }
            })
            .map_err(|e| HmcmError::Internal(format!("store worker spawn: {e}")))?;

        Ok((
            Store {
                tx,
                journal_path,
                ledger_dir,
                db_path,
                worker: Arc::new(Mutex::new(Some(handle))),
                health,
                ready,
                test_meta_probe: probe,
            },
            records,
        ))
    }

    pub fn journal_path(&self) -> &PathBuf {
        &self.journal_path
    }
    pub fn ledger_dir(&self) -> &PathBuf {
        &self.ledger_dir
    }
    pub fn db_path(&self) -> &PathBuf {
        &self.db_path
    }

    /// Blocking journal append (authoritative). Returns assigned seq.
    pub fn journal_authoritative(
        &self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<JournalSeq, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::JournalAuthoritative {
                kind: kind.to_string(),
                payload,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "journal_authoritative", t)
    }

    pub fn journal_telemetry(
        &self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<JournalSeq, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::JournalTelemetry {
                kind: kind.to_string(),
                payload,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "journal_telemetry", t)
    }

    /// Blocking ledger append. `authoritative` per spec §22.3 kind table.
    pub fn ledger_append(
        &self,
        kind: &str,
        payload: Map<String, Value>,
        authoritative: bool,
    ) -> Result<u64, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LedgerAppend {
                kind: kind.to_string(),
                payload,
                authoritative,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "ledger_append", t)
    }

    pub fn upsert_decision(&self, row: DecisionRow) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::UpsertDecision { row, reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "upsert_decision", t)
    }

    /// Persist one scan chunk in a single worker command: ordered ledger
    /// group (one fsync) plus all decision rows in one SQLite txn. Both
    /// halves must succeed; the caller must stop scanning on error.
    pub fn scan_persist_chunk(
        &self,
        ledger: Vec<(String, Map<String, Value>, bool)>,
        decisions: Vec<DecisionRow>,
    ) -> Result<(), HmcmError> {
        if ledger.is_empty() && decisions.is_empty() {
            return Ok(());
        }
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ScanPersistChunk {
                ledger,
                decisions,
                probe: None,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "scan_persist_chunk", t)
    }

    #[doc(hidden)]
    pub fn scan_persist_chunk_with_probe(
        &self,
        ledger: Vec<(String, Map<String, Value>, bool)>,
        decisions: Vec<DecisionRow>,
        probe: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), HmcmError> {
        if ledger.is_empty() && decisions.is_empty() {
            return Ok(());
        }
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ScanPersistChunk {
                ledger,
                decisions,
                probe: Some(probe),
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "scan_persist_chunk", t)
    }

    /// §46: atomically replace the sweep index for `root`.
    pub fn sweep_replace(
        &self,
        root: &std::path::Path,
        rows: Vec<SweepIndexRow>,
    ) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::SweepReplace {
                root: root.to_path_buf(),
                rows,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "sweep_replace", t)
    }

    /// ilj: streaming variant of [`Store::sweep_replace`] — sends the
    /// delete plus per-chunk inserts as separate bulk-class commands so
    /// the worker can interleave normal-priority cmds (ledger appends,
    /// meta gets) between chunks instead of blocking on one giant op.
    /// Partial-failure semantics match `sweep_replace`: on error the
    /// root may be left partially populated; the next sweep rewrites it.
    pub fn sweep_replace_streaming(
        &self,
        root: &std::path::Path,
        rows: Vec<SweepIndexRow>,
    ) -> Result<(), HmcmError> {
        let send = |cmd: StoreCmd| -> Result<(), HmcmError> {
            self.tx
                .send(cmd)
                .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))
        };
        // delete first (must complete before inserts)
        {
            let (tx, rx) = channel();
            send(StoreCmd::SweepDeleteRoot {
                root: root.to_path_buf(),
                reply: tx,
            })?;
            recv_store_reply(rx, "sweep_chunk", Instant::now())?;
        }
        for chunk in rows.chunks(SWEEP_INSERT_CHUNK) {
            let (tx, rx) = channel();
            send(StoreCmd::SweepInsertChunk {
                root: root.to_path_buf(),
                rows: chunk.to_vec(),
                reply: tx,
            })?;
            recv_store_reply(rx, "sweep_chunk", Instant::now())?;
        }
        Ok(())
    }

    /// §46: snapshot the sweep index for `root`.
    ///
    /// ilj: pure read — served on a dedicated read-only connection
    /// instead of the single store worker. A snapshot over a ~2M-row
    /// root materializes the whole result set and used to occupy the
    /// worker for the full read, starving ledger appends behind it.
    /// WAL mode lets this reader proceed concurrently with the
    /// worker's writes (it sees the last committed state, same
    /// snapshot semantics as the queued read had). Never writes —
    /// `mode=ro` enforces it.
    pub fn sweep_snapshot(&self, root: &std::path::Path) -> Result<Vec<SweepIndexRow>, HmcmError> {
        let t = Instant::now();
        let conn = self.read_conn()?;
        let r = sweep_snapshot(&conn, root);
        // ilj: identify the slow reader in traces (the old symptom was an
        // anonymous ~95% pread on an unnamed worker thread).
        tracing::info!(
            op = "sweep_snapshot",
            elapsed_ms = t.elapsed().as_millis() as u64,
            ok = r.is_ok()
        );
        r
    }

    /// 86p: batched sweep-index row counts (one worker round trip for
    /// all `roots`, reply order matches input).
    pub fn sweep_index_counts(&self, roots: &[PathBuf]) -> Result<Vec<u64>, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::SweepIndexCounts {
                roots: roots.to_vec(),
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "sweep_index_counts", t)
    }

    /// 86p: one worker round trip loading `keys` plus sweep-index row
    /// counts for `roots`. Used by the boot reconcile planner; a single
    /// cmd cannot be stalled by another single cmd queued ahead of it.
    pub fn meta_load_with_sweep_counts(
        &self,
        keys: &[String],
        roots: &[PathBuf],
    ) -> Result<MetaLoadReply, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::MetaLoadWithSweepCounts {
                keys: keys.to_vec(),
                roots: roots.to_vec(),
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "meta_load_with_sweep_counts", t)
    }

    /// Dedicated read-only connection for pure reads that bypass the
    /// store worker (ilj). WAL-aware `mode=ro` open — reads committed
    /// frames via the shared -wal/-shm; the worker remains the sole
    /// writer. `open_with_flags` read-only pattern reused from the
    /// devin session poller.
    fn read_conn(&self) -> Result<rusqlite::Connection, HmcmError> {
        // Read-only bypass reads must not race the worker's schema
        // creation on a fresh DB (tables don't exist yet -> spurious
        // "no such table"). Wait bounded for the worker-ready flag;
        // a failed worker never sets it, and the retry loop below
        // then surfaces the real open error.
        {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !self.ready.load(std::sync::atomic::Ordering::Acquire)
                && std::time::Instant::now() < deadline
                && *self.health.lock().unwrap() != LedgerHealth::Failed
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let uri = format!("file:{}?mode=ro", self.db_path.display());
        // Fresh-DB race: the worker creates index.sqlite at open, but a
        // read-only open issued immediately afterwards can still fail
        // ("unable to open database file") until the first WAL frame /
        // -shm materializes. Retry briefly (bounded ~250ms); steady
        // state this never triggers.
        let mut last_err = None;
        for _ in 0..10 {
            match rusqlite::Connection::open_with_flags(
                &uri,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
            ) {
                Ok(conn) => {
                    conn.pragma_update(None, "busy_timeout", 5000)
                        .map_err(|e| {
                            HmcmError::Internal(format!("store read busy_timeout: {e}"))
                        })?;
                    return Ok(conn);
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
        Err(HmcmError::Internal(format!(
            "store read open: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    /// Upsert a lease record by lease_id.
    pub fn lease_upsert(&self, row: LeaseRecordRow) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LeaseUpsert { row, reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "lease_upsert", t)
    }

    /// Delete a lease record by lease_id.
    pub fn lease_delete(&self, lease_id: &str) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LeaseDelete {
                lease_id: lease_id.to_string(),
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "lease_delete", t)
    }

    /// All persisted lease records. Pure read — served on the
    /// read-only bypass so it cannot queue behind archive/checkpoint
    /// commands on the single store worker.
    pub fn lease_load_all(&self) -> Result<Vec<LeaseRecordRow>, HmcmError> {
        lease_query(&self.read_conn()?, None)
    }

    /// Lease records expiring at or before `before_ms` (sweeper query).
    pub fn lease_expiring_before(&self, before_ms: i64) -> Result<Vec<LeaseRecordRow>, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LeaseExpiring {
                before_ms,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "lease_expiring", t)
    }

    /// Insert or replace a review request by id.
    pub fn review_request_upsert(&self, row: ReviewRequestRow) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ReviewRequestUpsert { row, reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "review_request_upsert", t)
    }

    /// Transition a review request's status.
    pub fn review_request_set_status(&self, id: &str, status: &str) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ReviewRequestSetStatus {
                id: id.to_string(),
                status: status.to_string(),
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "review_request_set_status", t)
    }

    /// Fetch one review request (None if absent). Read-only bypass.
    pub fn review_request_get(&self, id: &str) -> Result<Option<ReviewRequestRow>, HmcmError> {
        review_request_get(&self.read_conn()?, id)
    }

    /// Review requests with expires_at <= `before_ms`.
    pub fn review_requests_expiring(
        &self,
        before_ms: i64,
    ) -> Result<Vec<ReviewRequestRow>, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ReviewRequestsExpiring {
                before_ms,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "review_requests_expiring", t)
    }

    /// Count review requests created in `[since_ms, until_ms)` — drives
    /// the `review.max_cycles_per_day` budget (bead 0p2). Distinct
    /// `review_requests` rows (one per candidate binding), not retries.
    pub fn review_requests_count_since(
        &self,
        since_ms: i64,
        until_ms: i64,
    ) -> Result<u64, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ReviewRequestsCountSince {
                since_ms,
                until_ms,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "review_requests_count_since", t)
    }

    /// Insert a reviewer verdict (UNIQUE request_id+reviewer). First vote
    /// wins: a second vote from the same reviewer for the same request is
    /// silently ignored (mirrors `aggregate_quorum`'s duplicate refusal),
    /// so an early approve can never be flipped — or a reject softened —
    /// by a later write.
    pub fn review_verdict_upsert(&self, row: ReviewVerdictRow) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::ReviewVerdictUpsert { row, reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "review_verdict_upsert", t)
    }

    /// All verdicts for one review request. Read-only bypass.
    pub fn review_verdicts_for_request(
        &self,
        request_id: &str,
    ) -> Result<Vec<ReviewVerdictRow>, HmcmError> {
        review_verdicts_for_request(&self.read_conn()?, request_id)
    }

    /// Read a `meta` KV value (None if absent). Read-only bypass —
    /// gate-report handlers poll this while archival may occupy the
    /// worker; it must answer promptly (or not at all), never queue.
    pub fn meta_get(&self, key: &str) -> Result<Option<String>, HmcmError> {
        self.read_conn()?
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(|e| HmcmError::Internal(format!("meta get: {e}")))
    }

    /// Upsert a `meta` KV value.
    pub fn meta_set(&self, key: &str, value: &str) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::MetaSet {
                key: key.to_string(),
                value: value.to_string(),
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "meta_set", t)
    }

    /// Current ledger health (read-side; may lag one record).
    pub fn health(&self) -> LedgerHealth {
        *self.health.lock().unwrap()
    }

    /// Archive ledger segments older than `before_ms` into
    /// `ledger.archive/` — kx5 db_gc trigger path.
    pub fn ledger_archive(
        &self,
        before_ms: i64,
        max_segments: usize,
    ) -> Result<crate::ledger::GcReport, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LedgerArchive {
                before_ms,
                max_segments,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "ledger_archive", t)
    }

    /// Archive oldest closed ledger segments until total active bytes
    /// is at most `cap_bytes`, at most `max_segments` of them in this
    /// call — size-capped retention (bead vmtk). Callers draining a
    /// large backlog loop over this bounded step so each store-worker
    /// command stays well inside the reply budget and normal commands
    /// interleave between batches.
    pub fn ledger_archive_to_cap(
        &self,
        cap_bytes: u64,
        max_segments: usize,
    ) -> Result<crate::ledger::GcReport, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LedgerArchiveToCap {
                cap_bytes,
                max_segments,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "ledger_archive_to_cap", t)
    }

    /// Ledger dir stats — active vs archived bytes (soak/status reports).
    pub fn ledger_stats(&self) -> Result<crate::ledger::LedgerStats, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::LedgerStats { reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "ledger_stats", t)
    }

    /// SQLite index GC — WAL checkpoint + VACUUM (kx5 db_gc).
    pub fn db_gc(&self) -> Result<DbGcReport, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::DbGc { reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "db_gc", t)
    }

    /// Periodic idle WAL checkpoint (fyo) — see [`StoreCmd::Checkpoint`].
    pub fn wal_checkpoint(&self) -> Result<CheckpointReport, HmcmError> {
        let (tx, rx) = channel();
        let t = Instant::now();
        self.tx
            .send(StoreCmd::Checkpoint { reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        recv_store_reply(rx, "wal_checkpoint", t)
    }

    /// Graceful shutdown — flush + join worker.
    pub fn shutdown(&self) {
        let _ = self.tx.send(StoreCmd::Shutdown);
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // Clones share the worker via `worker: Arc`. Only the LAST clone
        // may shut it down — an early clone drop (e.g. a per-connection
        // StoreLeaseStore) must not kill persistence for survivors.
        // Explicit `shutdown()` is unaffected: it is global by contract.
        if Arc::strong_count(&self.worker) == 1 {
            self.shutdown();
        }
    }
}

fn upsert_decision(conn: &mut rusqlite::Connection, r: &DecisionRow) -> Result<(), HmcmError> {
    let tx = conn.transaction().map_err(sqlite_err)?;
    insert_decision(&tx, r)?;
    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn insert_decision(conn: &rusqlite::Connection, r: &DecisionRow) -> Result<(), HmcmError> {
    conn.execute(
        "INSERT INTO decisions (ts, cycle_id, candidate_id, tier, action, op_kind,
                                policy_version, mode, reason_codes)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        rusqlite::params![
            { r.ts.as_millis() },
            r.cycle_id as i64,
            r.candidate_id,
            r.tier.as_str(),
            r.action,
            r.op_kind,
            r.policy_version,
            r.mode,
            serde_json::to_string(&r.reason_codes)?,
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Stage all rows in input order in one txn. The caller commits only
/// after the matching ledger records are durable; an error rolls back.
fn stage_decisions(conn: &mut rusqlite::Connection, rows: &[DecisionRow]) -> Result<(), HmcmError> {
    conn.execute_batch("BEGIN").map_err(sqlite_err)?;
    for r in rows {
        insert_decision(conn, r)?;
    }
    Ok(())
}

/// Telemetry records first (one flush), then authoritative records
/// (one fullfsync). The ledger order is preserved within each group.
fn scan_persist_ledger(
    ledger: &mut Ledger,
    clock: &dyn hmcm_core::Clock,
    records: &[(String, Map<String, Value>, bool)],
) -> Result<(), HmcmError> {
    let (telemetry, authoritative): (Vec<_>, Vec<_>) = records
        .iter()
        .partition(|(_, _, authoritative)| !*authoritative);
    let telemetry_refs: Vec<_> = telemetry
        .iter()
        .map(|(kind, payload, _)| (kind.as_str(), payload.clone()))
        .collect();
    let authoritative_refs: Vec<_> = authoritative
        .iter()
        .map(|(kind, payload, _)| (kind.as_str(), payload.clone()))
        .collect();
    ledger.append_group(&telemetry_refs, clock, false)?;
    ledger.append_group(&authoritative_refs, clock, true)?;
    Ok(())
}

/// Rows per insert transaction. The store worker serializes commands,
/// so chunked commits are invisible to `SweepSnapshot` readers — but
/// each tx's WAL must fit in memory/disk budget (sak: a single-tx
/// rewrite of ~/Projects' ~1.1M rows produced a ~360MB WAL spike).
const SWEEP_INSERT_CHUNK: usize = 20_000;

/// ilj: upper bound on a single reply wait. The worker keeps its durability
/// guarantees (every cmd still runs to completion on its connection); a
/// caller blocked on a wedged command reports StoreUnhealthy instead of
/// hanging forever, leaving the scheduler free to keep its own cadence.
const REPLY_WAIT: Duration = Duration::from_secs(30);

/// One reply wait with uniform instrumentation — `op=` identifies a slow
/// read in traces instead of leaving an anonymous pread on the worker.
fn recv_store_reply<T>(
    rx: std::sync::mpsc::Receiver<Result<T, HmcmError>>,
    op: &str,
    started: Instant,
) -> Result<T, HmcmError> {
    let r = match rx.recv_timeout(REPLY_WAIT) {
        Ok(r) => r,
        Err(RecvTimeoutError::Timeout) => Err(HmcmError::StoreUnhealthy(format!(
            "{op}: no store reply within {}s",
            REPLY_WAIT.as_secs()
        ))),
        Err(RecvTimeoutError::Disconnected) => Err(HmcmError::StoreUnhealthy(
            "store worker dropped reply".into(),
        )),
    };
    tracing::info!(
        op,
        elapsed_ms = started.elapsed().as_millis() as u64,
        ok = r.is_ok()
    );
    r
}

/// 86p: warm-index probe via grouped COUNT instead of materializing rows.
/// One `GROUP BY root` scan answers all admitted roots in a single query.
fn sweep_index_counts(
    conn: &rusqlite::Connection,
    roots: &[PathBuf],
) -> Result<Vec<u64>, HmcmError> {
    let mut counts = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT root, COUNT(*) FROM sweep_index GROUP BY root")
            .map_err(|e| HmcmError::Internal(format!("sweep index counts: {e}")))?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| HmcmError::Internal(format!("sweep index counts query: {e}")))?;
        for row in rows {
            let (path, n) =
                row.map_err(|e| HmcmError::Internal(format!("sweep index count row: {e}")))?;
            counts.insert(path, n.max(0) as u64);
        }
    }
    Ok(roots
        .iter()
        .map(|r| {
            counts
                .get(r.to_string_lossy().as_ref())
                .copied()
                .unwrap_or(0)
        })
        .collect())
}

/// 86p: batch the boot planner's meta reads and index counts into one
/// worker round trip.
fn meta_load_with_sweep_counts(
    conn: &rusqlite::Connection,
    keys: &[String],
    roots: &[PathBuf],
) -> Result<MetaLoadReply, HmcmError> {
    let values = keys
        .iter()
        .map(|key| {
            conn.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(|e| HmcmError::Internal(format!("meta load: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(MetaLoadReply {
        values,
        counts: sweep_index_counts(conn, roots)?,
    })
}

fn sweep_delete(conn: &mut rusqlite::Connection, root: &std::path::Path) -> Result<(), HmcmError> {
    conn.execute(
        "DELETE FROM sweep_index WHERE root=?1",
        [root.to_string_lossy().as_ref()],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn sweep_insert_chunk(
    conn: &mut rusqlite::Connection,
    root: &std::path::Path,
    rows: &[SweepIndexRow],
) -> Result<(), HmcmError> {
    if rows.is_empty() {
        return Ok(());
    }
    let root_s = root.to_string_lossy().into_owned();
    for chunk in rows.chunks(SWEEP_INSERT_CHUNK) {
        let tx = conn.transaction().map_err(sqlite_err)?;
        {
            let mut st = tx
                .prepare(
                    "INSERT INTO sweep_index (root, dev, ino, file_id, path, kind,
                                          size_bytes, mtime_ns, nlink, fs_flags)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                )
                .map_err(sqlite_err)?;
            for r in chunk {
                st.execute(rusqlite::params![
                    root_s.as_str(),
                    r.dev as i64,
                    r.ino as i64,
                    r.file_id as i64,
                    r.path.to_string_lossy().as_ref(),
                    r.kind,
                    r.size_bytes as i64,
                    r.mtime_ns,
                    r.nlink as i64,
                    r.fs_flags as i64,
                ])
                .map_err(sqlite_err)?;
            }
        }
        tx.commit().map_err(sqlite_err)?;
    }
    Ok(())
}

fn sweep_replace(
    conn: &mut rusqlite::Connection,
    root: &std::path::Path,
    rows: &[SweepIndexRow],
) -> Result<(), HmcmError> {
    sweep_delete(conn, root)?;
    sweep_insert_chunk(conn, root, rows)
}

fn sweep_snapshot(
    conn: &rusqlite::Connection,
    root: &std::path::Path,
) -> Result<Vec<SweepIndexRow>, HmcmError> {
    let mut st = conn
        .prepare(
            "SELECT root, dev, ino, file_id, path, kind, size_bytes, mtime_ns, nlink, fs_flags
         FROM sweep_index WHERE root=?1",
        )
        .map_err(sqlite_err)?;
    let rows = st
        .query_map([root.to_string_lossy().as_ref()], |r| {
            Ok(SweepIndexRow {
                root: PathBuf::from(r.get::<_, String>(0)?),
                dev: r.get::<_, i64>(1)? as u64,
                ino: r.get::<_, i64>(2)? as u64,
                file_id: r.get::<_, i64>(3)? as u64,
                path: PathBuf::from(r.get::<_, String>(4)?),
                kind: r.get(5)?,
                size_bytes: r.get::<_, i64>(6)? as u64,
                mtime_ns: r.get(7)?,
                nlink: r.get::<_, i64>(8)? as u32,
                fs_flags: r.get::<_, i64>(9)? as u32,
            })
        })
        .map_err(sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_err)?;
    Ok(rows)
}

fn lease_upsert(conn: &mut rusqlite::Connection, r: &LeaseRecordRow) -> Result<(), HmcmError> {
    conn.execute(
        "INSERT INTO lease_records (lease_id, payload, expires_at) VALUES (?1,?2,?3)
         ON CONFLICT(lease_id) DO UPDATE SET payload=excluded.payload, expires_at=excluded.expires_at",
        rusqlite::params![r.lease_id, r.payload, { r.expires_at.as_millis() }],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn lease_query(
    conn: &rusqlite::Connection,
    before_ms: Option<i64>,
) -> Result<Vec<LeaseRecordRow>, HmcmError> {
    let (sql, params): (&str, Vec<rusqlite::types::Value>) = match before_ms {
        Some(b) => (
            "SELECT lease_id, payload, expires_at FROM lease_records WHERE expires_at <= ?1",
            vec![b.into()],
        ),
        None => (
            "SELECT lease_id, payload, expires_at FROM lease_records",
            vec![],
        ),
    };
    let mut st = conn.prepare(sql).map_err(sqlite_err)?;
    let rows = st
        .query_map(rusqlite::params_from_iter(params), |r| {
            Ok(LeaseRecordRow {
                lease_id: r.get(0)?,
                payload: r.get(1)?,
                expires_at: hmcm_core::clock::Timestamp(r.get::<_, i64>(2)?),
            })
        })
        .map_err(sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_err)?;
    Ok(rows)
}

fn review_request_upsert(
    conn: &mut rusqlite::Connection,
    r: &ReviewRequestRow,
) -> Result<(), HmcmError> {
    let candidate_ids = serde_json::to_string(&r.candidate_ids)?;
    conn.execute(
        "INSERT INTO review_requests (id, ts, evidence_hash, candidate_ids,
                                      bundle_json, status, quorum_needed, expires_at,
                                      policy_version, prompt_sha256, binding,
                                      reviewers_json, approved_at, assurance)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
         ON CONFLICT(id) DO UPDATE SET
           ts=excluded.ts, evidence_hash=excluded.evidence_hash,
           candidate_ids=excluded.candidate_ids, bundle_json=excluded.bundle_json,
           status=excluded.status, quorum_needed=excluded.quorum_needed,
           expires_at=excluded.expires_at, policy_version=excluded.policy_version,
           prompt_sha256=excluded.prompt_sha256, binding=excluded.binding,
           reviewers_json=excluded.reviewers_json,
           approved_at=excluded.approved_at, assurance=excluded.assurance",
        rusqlite::params![
            r.id,
            { r.ts.as_millis() },
            r.evidence_hash,
            candidate_ids,
            r.bundle_json,
            r.status,
            r.quorum_needed as i64,
            { r.expires_at.as_millis() },
            r.policy_version,
            r.prompt_sha256,
            r.binding,
            r.reviewers_json,
            r.approved_at.map(|t| t.as_millis()),
            r.assurance,
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn review_request_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReviewRequestRow> {
    let ids_json: String = r.get(3)?;
    Ok(ReviewRequestRow {
        id: r.get(0)?,
        ts: hmcm_core::clock::Timestamp(r.get(1)?),
        evidence_hash: r.get(2)?,
        candidate_ids: serde_json::from_str(&ids_json).unwrap_or_default(),
        bundle_json: r.get(4)?,
        status: r.get(5)?,
        quorum_needed: r.get::<_, i64>(6)? as u32,
        expires_at: hmcm_core::clock::Timestamp(r.get(7)?),
        policy_version: r.get(8)?,
        prompt_sha256: r.get(9)?,
        binding: r.get(10)?,
        reviewers_json: r.get(11)?,
        approved_at: r
            .get::<_, Option<i64>>(12)?
            .map(hmcm_core::clock::Timestamp),
        // Legacy rows predating the column carry the DEFAULT via the
        // migration; COALESCE guards any other hole.
        assurance: r
            .get::<_, Option<String>>(13)?
            .unwrap_or_else(|| "same_host".into()),
    })
}

const REVIEW_REQUEST_COLS: &str = "id, ts, evidence_hash, candidate_ids, bundle_json, \
    status, quorum_needed, expires_at, policy_version, prompt_sha256, binding, \
    reviewers_json, approved_at, assurance";

fn review_request_get(
    conn: &rusqlite::Connection,
    id: &str,
) -> Result<Option<ReviewRequestRow>, HmcmError> {
    let row = conn
        .query_row(
            &format!("SELECT {REVIEW_REQUEST_COLS} FROM review_requests WHERE id=?1"),
            [id],
            review_request_row,
        )
        .optional()
        .map_err(sqlite_err)?;
    Ok(row)
}

fn review_requests_expiring(
    conn: &rusqlite::Connection,
    before_ms: i64,
) -> Result<Vec<ReviewRequestRow>, HmcmError> {
    let mut st = conn
        .prepare(&format!(
            "SELECT {REVIEW_REQUEST_COLS} FROM review_requests
         WHERE expires_at <= ?1 ORDER BY expires_at"
        ))
        .map_err(sqlite_err)?;
    let rows = st
        .query_map([before_ms], review_request_row)
        .map_err(sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_err)?;
    Ok(rows)
}

fn review_requests_count_since(
    conn: &rusqlite::Connection,
    since_ms: i64,
    until_ms: i64,
) -> Result<u64, HmcmError> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM review_requests WHERE ts >= ?1 AND ts < ?2",
            rusqlite::params![since_ms, until_ms],
            |r| r.get(0),
        )
        .map_err(sqlite_err)?;
    Ok(n.max(0) as u64)
}

fn review_verdict_upsert(
    conn: &mut rusqlite::Connection,
    r: &ReviewVerdictRow,
) -> Result<(), HmcmError> {
    // INSERT OR IGNORE (bead 54y step 2): the first vote from a reviewer
    // for a request wins; a duplicate insert is a no-op. This mirrors
    // aggregate_quorum's "same reviewer twice — first vote wins" dedup,
    // so the persisted record and the aggregated outcome cannot diverge.
    conn.execute(
        "INSERT OR IGNORE INTO review_verdicts (request_id, reviewer, session_id,
                                      model_label, decision, confidence, reasons,
                                      missing_evidence, latency_ms, ts, binding)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        rusqlite::params![
            r.request_id,
            r.reviewer,
            r.session_id,
            r.model_label,
            r.decision,
            r.confidence,
            r.reasons,
            r.missing_evidence,
            r.latency_ms.map(|v| v as i64),
            { r.ts.as_millis() },
            r.binding,
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn review_verdicts_for_request(
    conn: &rusqlite::Connection,
    request_id: &str,
) -> Result<Vec<ReviewVerdictRow>, HmcmError> {
    let mut st = conn
        .prepare(
            "SELECT request_id, reviewer, session_id, model_label, decision,
                confidence, reasons, missing_evidence, latency_ms, ts, binding
         FROM review_verdicts WHERE request_id=?1 ORDER BY ts",
        )
        .map_err(sqlite_err)?;
    let rows = st
        .query_map([request_id], |r| {
            Ok(ReviewVerdictRow {
                request_id: r.get(0)?,
                reviewer: r.get(1)?,
                session_id: r.get(2)?,
                model_label: r.get(3)?,
                decision: r.get(4)?,
                confidence: r.get(5)?,
                reasons: r.get(6)?,
                missing_evidence: r.get(7)?,
                latency_ms: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                ts: hmcm_core::clock::Timestamp(r.get(9)?),
                binding: r.get(10)?,
            })
        })
        .map_err(sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_err)?;
    Ok(rows)
}

/// Minimum freelist bytes that justify a full VACUUM rewrite — below
/// this the rewrite costs far more I/O than it reclaims.
const DB_GC_VACUUM_MIN_BYTES: i64 = 64 * 1024 * 1024;

/// fyo: TRUNCATE WAL checkpoint — folds committed frames into the db and
/// resets the WAL file so crash recovery doesn't rescan it. Best-effort:
/// returns `busy` when a reader pins the WAL (db-check, sweep_snapshot);
/// the caller retries on its own cadence.
fn wal_checkpoint(conn: &rusqlite::Connection) -> Result<CheckpointReport, HmcmError> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok(CheckpointReport {
            busy: r.get::<_, i64>(0)? != 0,
            log_frames: r.get(1)?,
            checkpointed_frames: r.get(2)?,
        })
    })
    .map_err(|e| HmcmError::Internal(format!("wal_checkpoint: {e}")))
}

/// kx5 db_gc: WAL checkpoint + freelist report on the REBUILDABLE
/// index (spec §22.1 — hmcm.db is derived state, never authoritative).
/// Returns reclaimed-bytes estimate.
///
/// ilj: VACUUM used to run inline here — a whole-DB rewrite on the
/// single store worker, un-preemptible once started (tens of minutes
/// on a multi-GB index under disk pressure; every queued cmd —
/// ledger appends, sweep chunks, checkpoints — stalled behind it).
/// Now the checkpoint + freelist read stay inline (bounded by WAL
/// size + one pragma, not DB size) and a warranted VACUUM is handed
/// to a detached thread with its own connection, replying with the
/// pre-vacuum counts. Same pattern as the u58 async db-check open.
fn db_gc(
    conn: &mut rusqlite::Connection,
    db_path: &std::path::Path,
) -> Result<DbGcReport, HmcmError> {
    let page_size: i64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .map_err(|e| HmcmError::Internal(format!("db_gc page_size: {e}")))?;
    let freelist_before: i64 = conn
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .map_err(|e| HmcmError::Internal(format!("db_gc freelist: {e}")))?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|e| HmcmError::Internal(format!("db_gc checkpoint: {e}")))?;
    // VACUUM rewrites the entire DB regardless of how much it would
    // reclaim — on a multi-GB index that's tens of minutes. Skip it
    // when the freelist is too small to be worth the rewrite; when
    // warranted, run it detached (see fn doc) so the worker keeps
    // serving normal cmds meanwhile.
    let freelist_bytes = page_size * freelist_before;
    if freelist_bytes >= DB_GC_VACUUM_MIN_BYTES {
        let path = db_path.to_path_buf();
        std::thread::Builder::new()
            .name("hmcm-db-vacuum".into())
            .spawn(move || match Db::open_fast(&path) {
                Ok((mut vacuum_db, _)) => {
                    if let Err(e) = vacuum_db.conn_mut().execute_batch("VACUUM;") {
                        eprintln!("hmcm store: db_gc vacuum failed: {e}");
                    }
                }
                Err(e) => eprintln!("hmcm store: db_gc vacuum open failed: {e}"),
            })
            .ok();
    }
    Ok(DbGcReport {
        freelist_before,
        freelist_after: freelist_before,
        bytes_reclaimed: 0,
    })
}
