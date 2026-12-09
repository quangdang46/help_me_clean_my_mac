//! hmcm-store — authoritative JSONL journal+ledger, rebuildable SQLite index.
//!
//! Authority model (spec §12.1, decision-locked):
//! - JSONL journal (`journal/journal.jsonl`) + ledger (`ledger/*.jsonl`)
//!   are AUTHORITATIVE. Append-only, one JSON/line, `write_all` +
//!   `fullfsync(fd)` for every authoritative record.
//! - SQLite (`index.sqlite`, WAL) is a REBUILDABLE INDEX for queries only.
//!
//! All persistence goes through a SINGLE store-worker thread (SI-9 pattern);
//! callers never touch SQLite/JSONL directly.

pub mod db;
pub mod fsync;
pub mod journal;
pub mod ledger;
pub mod recover;
pub mod rows;
pub mod store;

pub use db::Db;
pub use fsync::{fullfsync, fullfsync_dir, fullfsync_file, DurableKind, FsError};
pub use journal::{Journal, JournalRecord, JournalSeq};
pub use ledger::{Ledger, LedgerHealth, LedgerRecord};
pub use recover::{has_blocking_recovery, JournalRecovery, RecoveredIntent};
pub use rows::*;
pub use store::{Store, StoreCmd, VERIFY_PENDING_META_KEY};
