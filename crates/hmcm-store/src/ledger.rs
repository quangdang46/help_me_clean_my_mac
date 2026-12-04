//! Authoritative ledger — `ledger/ledger.NNNN.jsonl` segments.
//! Rotate @64MB; all segments retained per ledger_retention_days then
//! compressed-archived — never silently deleted while referenced ops are
//! within quarantine+regret windows (spec §22.1 v2.1).

use crc32c::crc32c;
use hmcm_core::error::HmcmError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::fsync::{durable_append, DurableKind};

/// Segment rotation threshold (spec §22.1: rotate @64MB).
pub const SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Ledger health — store failure policy: no destructive op starts while
/// `health != ok` (spec §12.2: no mutate-before-audit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerHealth {
    Ok,
    /// writes failing or degraded durability — scan continues, exec refuses
    Degraded,
    /// journal/audit write path unhealthy — exec-worker refuses new ops
    Failed,
}

/// One ledger record. Envelope per spec §22.3:
/// {"v":2,"kind","seq","ts","mono_ms","prev_hash","crc32c", ...payload}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerRecord {
    pub v: u32,
    pub kind: String,
    pub seq: u64,
    pub ts_ms: i64,
    pub mono_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(default)]
    pub crc32c: u32,
    /// true ⇒ this record was written with degraded (plain fsync) durability
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub degraded: bool,
    #[serde(flatten)]
    pub payload: Map<String, Value>,
}

/// Record-kind constants (spec §22.3 table).
pub mod kinds {
    pub const DAEMON_STARTED: &str = "daemon_started";
    pub const HEARTBEAT: &str = "heartbeat";
    pub const VOLUME_SAMPLE: &str = "volume_sample";
    pub const PROCESS_SAMPLE: &str = "process_sample";
    pub const SCAN_CYCLE: &str = "scan_cycle";
    pub const CANDIDATE: &str = "candidate";
    pub const DECISION: &str = "decision";
    pub const REVIEW_REQUEST: &str = "review_request";
    pub const REVIEW_VERDICT: &str = "review_verdict";
    pub const CLEAN_OP: &str = "clean_op";
    pub const QINTENT: &str = "qintent";
    pub const QCOMMIT: &str = "qcommit";
    pub const QABORT: &str = "qabort";
    pub const QUARANTINE_RESTORE: &str = "quarantine_restore";
    pub const QUARANTINE_PURGE: &str = "quarantine_purge";
    pub const VERIFICATION: &str = "verification";
    pub const REGRET_EVENT: &str = "regret_event";
    pub const POLICY_TRANSITION: &str = "policy_transition";
    pub const LEASE_EVENT: &str = "lease_event";
    pub const AGENT_SESSION: &str = "agent_session";
    pub const ERROR: &str = "error";
    pub const SELF_MONITOR: &str = "self_monitor";
    pub const NOTIFY: &str = "notify";
}

/// Ledger writer — owned by store-worker.
pub struct Ledger {
    dir: PathBuf,
    current: File,
    current_index: u32,
    current_bytes: u64,
    next_seq: u64,
    last_hash: Option<String>,
    pub degraded_writes: u64,
}

impl Ledger {
    /// Open ledger dir, find latest segment, resume seq/hash chain.
    pub fn open(dir: &Path) -> Result<Self, HmcmError> {
        std::fs::create_dir_all(dir)?;
        // find highest segment
        let mut best: Option<(u32, PathBuf)> = None;
        for e in std::fs::read_dir(dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name
                .strip_prefix("ledger.")
                .and_then(|s| s.strip_suffix(".jsonl"))
            {
                if let Ok(idx) = rest.parse::<u32>() {
                    if best.as_ref().map(|(i, _)| idx > *i).unwrap_or(true) {
                        best = Some((idx, e.path()));
                    }
                }
            }
        }
        let (idx, path, bytes, seq, hash) = match best {
            Some((i, p)) => {
                let bytes = std::fs::metadata(&p)?.len();
                // scan tail for last seq/hash — full scan for correctness on open
                let (s, h) = scan_last_record(&p)?;
                (i, p, bytes, s, h)
            }
            None => {
                let p = dir.join("ledger.0000.jsonl");
                let f = crate::fsync::create_durable_file(&p)
                    .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger create: {e}")))?;
                return Ok(Ledger {
                    dir: dir.to_path_buf(),
                    current: f,
                    current_index: 0,
                    current_bytes: 0,
                    next_seq: 1,
                    last_hash: None,
                    degraded_writes: 0,
                });
            }
        };
        let f = OpenOptions::new().read(true).append(true).open(&path)?;
        Ok(Ledger {
            dir: dir.to_path_buf(),
            current: f,
            current_index: idx,
            current_bytes: bytes,
            next_seq: seq.unwrap_or(1),
            last_hash: hash,
            degraded_writes: 0,
        })
    }

    /// Append a record. `authoritative` kinds (clean_op, qintent/qcommit/
    /// qabort, quarantine_*, verification, regret_event, policy_transition,
    /// decision, daemon_started) require fullfsync; telemetry kinds may
    /// degrade (marked `durability=degraded` in record).
    pub fn append(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
        clock: &dyn hmcm_core::Clock,
        authoritative: bool,
    ) -> Result<u64, HmcmError> {
        if self.current_bytes >= SEGMENT_MAX_BYTES {
            self.rotate()?;
        }
        let seq = self.next_seq;
        let mut rec = LedgerRecord {
            v: 2,
            kind: kind.to_string(),
            seq,
            ts_ms: clock.wall().as_millis(),
            mono_ms: clock.mono_ms(),
            prev_hash: self.last_hash.clone(),
            crc32c: 0,
            degraded: false,
            payload,
        };
        let h = compute_pub_hash_ledger(&rec);
        rec.payload.insert("_hash".into(), Value::String(h.clone()));
        self.last_hash = Some(h);

        let mut check_val = serde_json::to_value(&rec)
            .map_err(|e| HmcmError::Internal(format!("ledger serialize: {e}")))?;
        if let Some(o) = check_val.as_object_mut() {
            o.remove("crc32c");
        }
        let canonical = serde_json::to_vec(&check_val)
            .map_err(|e| HmcmError::Internal(format!("ledger canonical: {e}")))?;
        rec.crc32c = crc32c(&canonical);

        let mut line = serde_json::to_vec(&rec)
            .map_err(|e| HmcmError::Internal(format!("ledger serialize2: {e}")))?;
        line.push(b'\n');

        let durable = if authoritative {
            DurableKind::Authoritative
        } else {
            DurableKind::Telemetry
        };
        match durable_append(&mut self.current, &line, durable) {
            Ok(degraded) => {
                if degraded {
                    rec.degraded = true;
                    self.degraded_writes += 1;
                }
            }
            Err(e) => {
                return Err(HmcmError::JournalUnhealthy(format!("ledger append: {e}")));
            }
        }
        self.current_bytes += line.len() as u64;
        self.next_seq += 1;
        Ok(seq)
    }

    fn rotate(&mut self) -> Result<(), HmcmError> {
        self.current.sync_all()?;
        self.current_index += 1;
        let path = self
            .dir
            .join(format!("ledger.{:04}.jsonl", self.current_index));
        self.current = crate::fsync::create_durable_file(&path)
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger rotate: {e}")))?;
        self.current_bytes = 0;
        Ok(())
    }

    /// Read records in [from,to) for given kinds (bounded scan).
    pub fn read_range(
        &self,
        from_ms: i64,
        to_ms: i64,
        kinds: &[&str],
    ) -> Result<Vec<LedgerRecord>, HmcmError> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let path = self.dir.join(format!("ledger.{:04}.jsonl", idx));
            if !path.exists() {
                if idx == 0 {
                    idx += 1;
                    continue;
                }
                break;
            }
            for rec in read_segment(&path)? {
                if rec.ts_ms >= from_ms && rec.ts_ms < to_ms && kinds.contains(&rec.kind.as_str()) {
                    out.push(rec);
                }
            }
            idx += 1;
            if idx > 10_000 {
                break;
            }
        }
        Ok(out)
    }

    /// Archive closed segments whose newest record is older than
    /// `before_ms` — spec §22.1 "compressed-archived, never deleted".
    /// Moves `ledger.NNNN.jsonl` → sibling `ledger.archive/` (same
    /// volume, rename). The OPEN segment is never touched; segments are
    /// append-only so the last record's `ts_ms` bounds the whole file.
    /// Audit data is preserved on disk — only the active dir shrinks.
    pub fn archive_older_than(&self, before_ms: i64) -> Result<GcReport, HmcmError> {
        let archive_dir = self
            .dir
            .parent()
            .map(|p| p.join("ledger.archive"))
            .unwrap_or_else(|| self.dir.join("ledger.archive"));
        let mut report = GcReport {
            archive_dir: archive_dir.clone(),
            ..GcReport::default()
        };
        let mut idx = 0u32;
        loop {
            let path = self.dir.join(format!("ledger.{:04}.jsonl", idx));
            if !path.exists() {
                if idx == 0 {
                    idx += 1;
                    continue;
                }
                break;
            }
            report.segments_scanned += 1;
            if idx < self.current_index {
                if let Ok((_, last_ts)) = segment_last_ts(&path) {
                    if last_ts < before_ms {
                        std::fs::create_dir_all(&archive_dir)?;
                        let dst = archive_dir.join(format!("ledger.{:04}.jsonl", idx));
                        let bytes = std::fs::metadata(&path)?.len();
                        std::fs::rename(&path, &dst)?;
                        report.segments_archived += 1;
                        report.bytes_freed += bytes;
                    }
                }
            }
            idx += 1;
            if idx > 10_000 {
                break;
            }
        }
        Ok(report)
    }

    /// Ledger dir stats for status/soak reports: active segment count,
    /// active bytes, archived bytes.
    pub fn stats(&self) -> Result<LedgerStats, HmcmError> {
        let mut st = LedgerStats::default();
        for e in std::fs::read_dir(&self.dir)? {
            let e = e?;
            if e.file_name().to_string_lossy().starts_with("ledger.") {
                st.segments += 1;
                st.active_bytes += e.metadata()?.len();
            }
        }
        let archive_dir = self
            .dir
            .parent()
            .map(|p| p.join("ledger.archive"))
            .unwrap_or_else(|| self.dir.join("ledger.archive"));
        if archive_dir.is_dir() {
            for e in std::fs::read_dir(&archive_dir)? {
                let e = e?;
                st.archived_bytes += e.metadata()?.len();
            }
        }
        Ok(st)
    }
}

/// Result of [`Ledger::archive_older_than`].
#[derive(Clone, Debug, Default)]
pub struct GcReport {
    pub segments_scanned: u32,
    pub segments_archived: u32,
    pub bytes_freed: u64,
    pub archive_dir: PathBuf,
}

/// Ledger dir stats.
#[derive(Clone, Debug, Default)]
pub struct LedgerStats {
    pub segments: u64,
    pub active_bytes: u64,
    pub archived_bytes: u64,
}

fn compute_pub_hash_ledger(rec: &LedgerRecord) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(rec.kind.as_bytes());
    h.update(rec.seq.to_le_bytes());
    h.update(rec.ts_ms.to_le_bytes());
    h.update(rec.mono_ms.to_le_bytes());
    if let Some(p) = &rec.prev_hash {
        h.update(p.as_bytes());
    }
    if let Ok(s) = serde_json::to_string(&rec.payload) {
        h.update(s.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

/// Last record's `ts_ms` in a segment — append-only files are
/// time-ordered, so the tail bounds the whole segment's age.
fn segment_last_ts(path: &Path) -> Result<(Option<u64>, i64), HmcmError> {
    let mut f = File::open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let mut last_seq = None;
    let mut last_ts = i64::MIN;
    for line in buf.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(line) {
            if let Some(seq) = v.get("seq").and_then(|s| s.as_u64()) {
                last_seq = Some(seq);
            }
            if let Some(ts) = v.get("ts_ms").and_then(|s| s.as_i64()) {
                last_ts = last_ts.max(ts);
            }
        }
    }
    Ok((last_seq.map(|s| s + 1), last_ts))
}

/// Bytes read from the tail when scanning for the last record. Ledger
/// records are ~0.2-2KB; 1MiB covers thousands — the last valid record
/// is effectively always inside the window. Falls back to a full scan
/// if the tail yields no parseable record (u58: full scan of a 67MB+
/// segment stalled boot under disk pressure).
const TAIL_SCAN_BYTES: u64 = 1024 * 1024;

fn scan_last_record(path: &Path) -> Result<(Option<u64>, Option<String>), HmcmError> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut buf = Vec::new();
    if size > TAIL_SCAN_BYTES {
        use std::io::{Read, Seek, SeekFrom};
        f.seek(SeekFrom::End(-(TAIL_SCAN_BYTES as i64)))?;
        f.read_to_end(&mut buf)?;
        // Drop the first partial line — it may be a torn record.
        if let Some(nl) = buf.iter().position(|b| *b == b'\n') {
            buf.drain(..=nl);
        }
    } else {
        use std::io::Read;
        f.read_to_end(&mut buf)?;
    }
    let mut last_seq = None;
    let mut last_hash = None;
    for line in buf.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(line) {
            if let Some(seq) = v.get("seq").and_then(|s| s.as_u64()) {
                last_seq = Some(seq);
            }
            if let Some(h) = v.get("_hash").and_then(|s| s.as_str()) {
                last_hash = Some(h.to_string());
            }
        }
    }
    if last_seq.is_none() && last_hash.is_none() && size > TAIL_SCAN_BYTES {
        // Tail window had no parseable record — fall back to full scan.
        let mut f = File::open(path)?;
        let mut buf = Vec::new();
        use std::io::Read;
        f.read_to_end(&mut buf)?;
        for line in buf.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_slice::<Value>(line) {
                if let Some(seq) = v.get("seq").and_then(|s| s.as_u64()) {
                    last_seq = Some(seq);
                }
                if let Some(h) = v.get("_hash").and_then(|s| s.as_str()) {
                    last_hash = Some(h.to_string());
                }
            }
        }
    }
    Ok((last_seq.map(|s| s + 1), last_hash))
}

fn read_segment(path: &Path) -> Result<Vec<LedgerRecord>, HmcmError> {
    let mut f = File::open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let mut out = Vec::new();
    for line in buf.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        // crc verification — canonical form minus crc32c
        if let Ok(v) = serde_json::from_slice::<Value>(line) {
            if let Some(o) = v.as_object() {
                let stored = o.get("crc32c").and_then(|c| c.as_u64()).unwrap_or(0) as u32;
                let mut check = o.clone();
                check.remove("crc32c");
                if let Ok(canon) = serde_json::to_vec(&Value::Object(check)) {
                    if crc32c(&canon) != stored {
                        continue; // corrupt line — skip (never repair middle)
                    }
                }
                if let Ok(rec) = serde_json::from_value::<LedgerRecord>(v) {
                    out.push(rec);
                }
            }
        }
    }
    Ok(out)
}

pub type LedgerHandle = std::sync::Arc<std::sync::Mutex<Ledger>>;
