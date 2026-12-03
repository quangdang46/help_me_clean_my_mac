//! Store — sole owner of journal/ledger/db I/O (spec §22.3, §29).
//! One store-worker thread serializes all writes; consumers get handles.
//! Filesystem-state reconciliation stays in quarantine/exec via FsProbe.

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::db::Db;
use crate::journal::{Journal, JournalSeq};
use crate::ledger::{Ledger, LedgerHealth};
use crate::rows::DecisionRow;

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
    /// Graceful shutdown.
    Shutdown,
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
}

impl Store {
    /// Open store at `data_dir`: data_dir/{journal/journal.jsonl,
    /// ledger/, index.sqlite}. Runs torn-tail truncation + quick_check.
    /// Returns (store, recovery_records) — journal records read on open
    /// for caller-side reconciliation (spec §12.4).
    pub fn open(
        data_dir: &PathBuf,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, Vec<crate::journal::JournalRecord>), HmcmError> {
        let journal_dir = data_dir.join("journal");
        let ledger_dir = data_dir.join("ledger");
        let db_path = data_dir.join("index.sqlite");
        crate::journal::ensure_private_dir(&journal_dir)?;
        crate::journal::ensure_private_dir(&ledger_dir)?;

        // probe-open: torn-tail truncation happens inside Journal::open
        let journal_path = journal_dir.join("journal.jsonl");
        let (_j, records) = Journal::open(&journal_path, &*clock)?;
        drop(_j);

        let (_db, _rebuilt) = Db::open(&db_path)?;
        drop(_db); // worker opens its own connection

        let _ledger = Ledger::open(&ledger_dir)?;
        drop(_ledger);

        let health = Arc::new(Mutex::new(LedgerHealth::Ok));
        let (tx, rx) = channel::<StoreCmd>();
        let clock_w = clock.clone();
        let health_w = health.clone();
        let journal_path_w = journal_path.clone();
        let ledger_dir_w = ledger_dir.clone();
        let db_path_w = db_path.clone();

        let handle = std::thread::Builder::new()
            .name("hmcm-store-worker".into())
            .spawn(move || {
                let mut journal = match Journal::open(&journal_path_w, &*clock_w) {
                    Ok((j, _)) => j,
                    Err(_) => return,
                };
                let mut ledger = match Ledger::open(&ledger_dir_w) {
                    Ok(l) => l,
                    Err(_) => {
                        *health_w.lock().unwrap() = LedgerHealth::Failed;
                        return;
                    }
                };
                let mut db = match Db::open(&db_path_w) {
                    Ok((d, _)) => d,
                    Err(_) => {
                        *health_w.lock().unwrap() = LedgerHealth::Failed;
                        return;
                    }
                };

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        StoreCmd::JournalAuthoritative { kind, payload, reply } => {
                            let r = journal
                                .append(&kind, payload, &*clock_w, true)
                                .map_err(|e| HmcmError::JournalUnhealthy(e.to_string()));
                            let _ = reply.send(r);
                        }
                        StoreCmd::JournalTelemetry { kind, payload, reply } => {
                            let r = journal
                                .append(&kind, payload, &*clock_w, false)
                                .map_err(|e| HmcmError::JournalUnhealthy(e.to_string()));
                            let _ = reply.send(r);
                        }
                        StoreCmd::LedgerAppend { kind, payload, authoritative, reply } => {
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
                        StoreCmd::Shutdown => break,
                    }
                    if ledger.degraded_writes > 0 {
                        *health_w.lock().unwrap() = LedgerHealth::Degraded;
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
        self.tx
            .send(StoreCmd::JournalAuthoritative {
                kind: kind.to_string(),
                payload,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        rx.recv()
            .map_err(|_| HmcmError::StoreUnhealthy("store worker dropped reply".into()))?
    }

    pub fn journal_telemetry(
        &self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<JournalSeq, HmcmError> {
        let (tx, rx) = channel();
        self.tx
            .send(StoreCmd::JournalTelemetry {
                kind: kind.to_string(),
                payload,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        rx.recv()
            .map_err(|_| HmcmError::StoreUnhealthy("store worker dropped reply".into()))?
    }

    /// Blocking ledger append. `authoritative` per spec §22.3 kind table.
    pub fn ledger_append(
        &self,
        kind: &str,
        payload: Map<String, Value>,
        authoritative: bool,
    ) -> Result<u64, HmcmError> {
        let (tx, rx) = channel();
        self.tx
            .send(StoreCmd::LedgerAppend {
                kind: kind.to_string(),
                payload,
                authoritative,
                reply: tx,
            })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        rx.recv()
            .map_err(|_| HmcmError::StoreUnhealthy("store worker dropped reply".into()))?
    }

    pub fn upsert_decision(&self, row: DecisionRow) -> Result<(), HmcmError> {
        let (tx, rx) = channel();
        self.tx
            .send(StoreCmd::UpsertDecision { row, reply: tx })
            .map_err(|_| HmcmError::StoreUnhealthy("store worker gone".into()))?;
        rx.recv()
            .map_err(|_| HmcmError::StoreUnhealthy("store worker dropped reply".into()))?
    }

    /// Current ledger health (read-side; may lag one record).
    pub fn health(&self) -> LedgerHealth {
        *self.health.lock().unwrap()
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
        self.shutdown();
    }
}

fn upsert_decision(conn: &mut rusqlite::Connection, r: &DecisionRow) -> Result<(), HmcmError> {
    conn.execute(
        "INSERT INTO decisions (ts, cycle_id, candidate_id, tier, action, op_kind,
                                policy_version, mode, reason_codes)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        rusqlite::params![
            r.ts.as_millis(),
            r.cycle_id,
            r.candidate_id,
            r.tier.as_str(),
            r.action,
            r.op_kind,
            r.policy_version,
            r.mode,
            serde_json::to_string(&r.reason_codes)?,
        ],
    )?;
    Ok(())
}
