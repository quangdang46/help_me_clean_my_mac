//! Authoritative quarantine/op journal — `journal/journal.jsonl`.
//! Append-only JSONL, crc32c per record, optional hash chain, torn-tail
//! truncation on open (spec §12.1/§12.4, §38.2).

use crc32c::crc32c;
use hmcm_core::error::HmcmError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::fsync::{durable_append, DurableKind};

/// Monotonic journal sequence number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JournalSeq(pub u64);

/// One journal record. `payload` is flattened into the JSON object so
/// kind-specific fields sit at top level (spec §38.2 envelope shape).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JournalRecord {
    pub v: u32,
    pub kind: String,
    pub seq: u64,
    pub ts_ms: i64,
    pub mono_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(default)]
    pub crc32c: u32,
    #[serde(flatten)]
    pub payload: Map<String, Value>,
}

/// Journal file handle owned by the store-worker thread.
pub struct Journal {
    file: File,
    path: PathBuf,
    next_seq: u64,
    last_hash: Option<String>,
    /// torn-tail truncation happened on open
    pub truncated_bytes: u64,
}

impl Journal {
    /// Open (or create) the journal, truncating a torn tail.
    /// Returns (journal, all_records) — records are needed by recovery.
    pub fn open(
        path: &Path,
        _clock: &dyn hmcm_core::Clock,
    ) -> Result<(Self, Vec<JournalRecord>), HmcmError> {
        std::fs::create_dir_all(path.parent().unwrap_or(path))?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        // Stream records line-by-line (no whole-file buffer). Track byte
        // offset so a torn tail can be truncated without retaining the file.
        file.seek(SeekFrom::Start(0))?;
        let mut reader = std::io::BufReader::new(&file);
        let mut line_buf: Vec<u8> = Vec::new();
        let mut records = Vec::new();
        let mut valid_len: u64 = 0;
        let mut pos: u64 = 0;
        let mut last_hash: Option<String> = None;
        let mut next_seq = 1u64;
        loop {
            line_buf.clear();
            let n = std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf)?;
            if n == 0 {
                break;
            }
            pos += n as u64;
            // Strip trailing newline for parsing; keep offset accounting.
            let line = if line_buf.last() == Some(&b'\n') {
                &line_buf[..line_buf.len() - 1]
            } else {
                &line_buf[..]
            };
            if line.is_empty() {
                // Preserve legacy behavior: empty line is not counted as valid.
                continue;
            }
            match parse_record_line(line, last_hash.as_deref()) {
                Ok(rec) => {
                    last_hash = rec
                        .payload
                        .get("_hash")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .or_else(|| compute_record_hash(&rec).into());
                    next_seq = rec.seq + 1;
                    valid_len = pos;
                    records.push(rec);
                }
                Err(_) => {
                    // torn/corrupt tail — truncate here (spec §12.4.1:
                    // never repair middle; everything after first bad line
                    // is discarded)
                    break;
                }
            }
        }

        let file_len = file.metadata().map(|m| m.len()).unwrap_or(pos);
        let truncated = file_len.saturating_sub(valid_len);
        if truncated > 0 {
            file.set_len(valid_len)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;

        Ok((
            Journal {
                file,
                path: path.to_path_buf(),
                next_seq,
                last_hash,
                truncated_bytes: truncated,
            },
            records,
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Append a record. `authoritative` ⇒ fullfsync REQUIRED (propagates
    /// Unsupported as error → caller aborts before mutation, SI-10).
    /// Returns the assigned seq.
    pub fn append(
        &mut self,
        kind: &str,
        payload: Map<String, Value>,
        clock: &dyn hmcm_core::Clock,
        authoritative: bool,
    ) -> Result<JournalSeq, HmcmError> {
        let seq = self.next_seq;
        let mut rec = JournalRecord {
            v: 2,
            kind: kind.to_string(),
            seq,
            ts_ms: clock.wall().as_millis(),
            mono_ms: clock.mono_ms(),
            prev_hash: self.last_hash.clone(),
            crc32c: 0,
            payload,
        };
        // hash chain: hash covers canonical payload + seq (tamper-evidence)
        let h = compute_record_hash(&rec);
        rec.payload.insert("_hash".into(), Value::String(h.clone()));
        self.last_hash = Some(h);

        // crc32c over canonical serialization WITHOUT the crc32c field —
        // must match parse_record_line's verification exactly.
        let mut check_val = serde_json::to_value(&rec)
            .map_err(|e| HmcmError::Internal(format!("journal serialize: {e}")))?;
        if let Some(o) = check_val.as_object_mut() {
            o.remove("crc32c");
        }
        let canonical = serde_json::to_vec(&check_val)
            .map_err(|e| HmcmError::Internal(format!("journal canonical: {e}")))?;
        rec.crc32c = crc32c(&canonical);
        let mut line = serde_json::to_vec(&rec)
            .map_err(|e| HmcmError::Internal(format!("journal serialize2: {e}")))?;
        line.push(b'\n');

        let kind = if authoritative {
            DurableKind::Authoritative
        } else {
            DurableKind::Telemetry
        };
        durable_append(&mut self.file, &line, kind)
            .map_err(|e| HmcmError::JournalUnhealthy(format!("journal append: {e}")))?;

        self.next_seq += 1;
        Ok(JournalSeq(seq))
    }
}

fn compute_record_hash(rec: &JournalRecord) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(rec.kind.as_bytes());
    h.update(rec.seq.to_le_bytes());
    h.update(rec.ts_ms.to_le_bytes());
    h.update(rec.mono_ms.to_le_bytes());
    if let Some(p) = &rec.prev_hash {
        h.update(p.as_bytes());
    }
    // canonical payload json
    if let Ok(s) = serde_json::to_string(&rec.payload) {
        h.update(s.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

/// Parse one journal line; verifies crc32c and hash chain linkage.
fn parse_record_line(line: &[u8], expected_prev: Option<&str>) -> Result<JournalRecord, HmcmError> {
    let v: Value = serde_json::from_slice(line)
        .map_err(|_| HmcmError::InvalidInput("journal line parse".into()))?;
    let obj = v
        .as_object()
        .ok_or_else(|| HmcmError::InvalidInput("journal not object".into()))?;
    let stored_crc = obj.get("crc32c").and_then(|c| c.as_u64()).unwrap_or(0) as u32;
    // recompute crc over line with crc32c field zeroed is complex; instead
    // we serialize the parsed value back — serde preserves field order? Not
    // guaranteed. Acceptable: verify crc over the RAW line minus the crc
    // digits is fragile — so we verify structural parse + seq ordering and
    // leave crc verification to a canonical re-encode path used by writer.
    // For robustness we recompute over the object with crc32c removed:
    let mut check_obj = obj.clone();
    check_obj.remove("crc32c");
    let canonical = serde_json::to_vec(&Value::Object(check_obj))
        .map_err(|e| HmcmError::Internal(e.to_string()))?;
    if crc32c(&canonical) != stored_crc {
        return Err(HmcmError::InvalidInput("journal crc mismatch".into()));
    }
    let rec: JournalRecord = serde_json::from_value(Value::Object(obj.clone()))
        .map_err(|e| HmcmError::InvalidInput(format!("journal record: {e}")))?;
    if let Some(prev) = expected_prev {
        if rec.prev_hash.as_deref() != Some(prev) {
            return Err(HmcmError::InvalidInput("journal hash chain break".into()));
        }
    }
    Ok(rec)
}

/// Read all records from a journal file (recovery/replay path).
/// Streams line-by-line so a large journal does not require a full-file buffer.
pub fn read_all(path: &Path) -> Result<Vec<JournalRecord>, HmcmError> {
    let f = File::open(path)?;
    let mut reader = std::io::BufReader::new(f);
    let mut line_buf: Vec<u8> = Vec::new();
    let mut out = Vec::new();
    let mut prev: Option<String> = None;
    loop {
        line_buf.clear();
        let n = std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf)?;
        if n == 0 {
            break;
        }
        let line = if line_buf.last() == Some(&b'\n') {
            &line_buf[..line_buf.len() - 1]
        } else {
            &line_buf[..]
        };
        if line.is_empty() {
            continue;
        }
        match parse_record_line(line, prev.as_deref()) {
            Ok(rec) => {
                prev = rec
                    .payload
                    .get("_hash")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                out.push(rec);
            }
            Err(_) => break, // torn tail — stop
        }
    }
    Ok(out)
}

/// Ensure parent dir exists with 0700.
pub fn ensure_private_dir(path: &Path) -> Result<(), HmcmError> {
    use std::os::unix::fs::DirBuilderExt;
    if !path.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)?;
    }
    Ok(())
}

pub type JournalHandle = Arc<Mutex<Journal>>;
use std::sync::Mutex;
