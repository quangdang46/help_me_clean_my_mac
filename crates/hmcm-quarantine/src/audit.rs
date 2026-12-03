//! Durable-write abstraction for quarantine journal/ledger records.
//!
//! Production wiring uses `hmcm_store::Store` (single store-worker thread,
//! authoritative fullfsync semantics). Tests and embedded use can drive a
//! `Journal`/`Ledger` pair directly via [`DirectAudit`].
//!
//! Contract (spec §12.1/§8.1): every record appended through
//! [`QAudit::journal_authoritative`] / [`QAudit::ledger_authoritative`]
//! MUST be `F_FULLFSYNC`-durable or the call returns Err — callers abort
//! the op BEFORE any mutation.

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_store::journal::Journal;
use hmcm_store::ledger::Ledger;
use hmcm_store::store::Store;
use serde_json::{Map, Value};

/// Journal+ledger write port used by txn/restore/purge/recover.
pub trait QAudit: Send {
    /// Append an AUTHORITATIVE journal record (fullfsync required).
    /// Returns the assigned journal seq.
    fn journal_authoritative(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<u64, HmcmError>;

    /// Append an AUTHORITATIVE ledger record (fullfsync required).
    /// Returns the assigned ledger seq.
    fn ledger_authoritative(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<u64, HmcmError>;
}

impl QAudit for Store {
    fn journal_authoritative(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<u64, HmcmError> {
        Store::journal_authoritative(self, kind, payload).map(|s| s.0)
    }

    fn ledger_authoritative(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<u64, HmcmError> {
        Store::ledger_append(self, kind, payload, true)
    }
}

/// Direct journal+ledger handle — bypasses the store-worker thread.
///
/// Used by tests and by callers that already own the store files
/// exclusively. `journal`/`ledger` are borrowed mutably; `clock` stamps
/// records. Both appends are authoritative (fullfsync; ENOTSUP → Err).
pub struct DirectAudit<'a> {
    pub journal: &'a mut Journal,
    pub ledger: Option<&'a mut Ledger>,
    pub clock: &'a dyn Clock,
}

impl<'a> QAudit for DirectAudit<'a> {
    fn journal_authoritative(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<u64, HmcmError> {
        self.journal
            .append(kind, payload, self.clock, true)
            .map(|s| s.0)
    }

    fn ledger_authoritative(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
    ) -> Result<u64, HmcmError> {
        match self.ledger.as_deref_mut() {
            Some(l) => l.append(kind, payload, self.clock, true),
            // No ledger wired — journal record is still authoritative;
            // ledger absence is a caller configuration choice, not an
            // error here (index is rebuildable anyway).
            None => Ok(0),
        }
    }
}
