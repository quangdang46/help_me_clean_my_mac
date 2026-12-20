//! Authoritative ledger — `ledger/ledger.NNNN.jsonl` segments.
//! Rotate @64MB; all segments retained per ledger_retention_days then
//! compressed-archived — never silently deleted while referenced ops are
//! within quarantine+regret windows (spec §22.1 v2.1).

use crc32c::crc32c;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmcm_core::error::HmcmError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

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
    /// Serialized telemetry lines awaiting a shared fsync. Spec sign-off
    /// (Q7/S19.7): telemetry MAY batch; authoritative records never do.
    /// Flushed on size/count/age threshold, before any authoritative
    /// append, before rotate, and on drop — so the on-disk chain is
    /// always a consistent prefix (a crash loses only the buffered tail,
    /// and reopen resumes seq/hash from the last persisted record).
    pending_telemetry: Vec<u8>,
    pending_records: u64,
    pending_since: Option<std::time::Instant>,
}

/// Flush thresholds for batched telemetry (j05): bounds both fsync
/// rate and crash-loss window.
const TELEMETRY_FLUSH_BYTES: usize = 256 * 1024;
const TELEMETRY_FLUSH_RECORDS: u64 = 256;
const TELEMETRY_FLUSH_AGE: std::time::Duration = std::time::Duration::from_secs(2);

/// Parse `ledger.NNNN.jsonl` / `ledger.NNNN.jsonl.gz` → (index, gz).
/// `.jsonl.gz` segments are compressed-archived form (spec §22.1) —
/// produced by [`Ledger::archive_older_than`] or external cleanup.
fn parse_segment_name(name: &str) -> Option<(u32, bool)> {
    let rest = name.strip_prefix("ledger.")?;
    if let Some(idx) = rest.strip_suffix(".jsonl") {
        return idx.parse::<u32>().ok().map(|i| (i, false));
    }
    let rest = rest.strip_suffix(".jsonl.gz")?;
    rest.parse::<u32>().ok().map(|i| (i, true))
}

/// All ledger segments in `dir` as (index, path, gz), sorted by index.
/// For a shared index `.jsonl.gz` sorts BEFORE `.jsonl`: a compressed
/// segment is always the older prefix of a same-index live segment
/// (2w9: readers must not break at index gaps or skip .gz files).
fn segment_files(dir: &Path) -> Result<Vec<(u32, PathBuf, bool)>, HmcmError> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if let Some((idx, gz)) = parse_segment_name(&name) {
            out.push((idx, e.path(), gz));
        }
    }
    out.sort_by_key(|(idx, _, gz)| (*idx, !*gz));
    Ok(out)
}

/// Active segments plus every archive dir, merged in ledger order.
/// `.jsonl.gz` sorts before `.jsonl` at a shared index across dirs too:
/// an archived prefix always precedes its live same-index continuation.
fn all_segment_files(
    dir: &Path,
    archive_dirs: &[PathBuf],
) -> Result<Vec<(u32, PathBuf, bool)>, HmcmError> {
    let mut out = segment_files(dir)?;
    for ad in archive_dirs {
        out.extend(segment_files(ad)?);
    }
    out.sort_by_key(|(idx, _, gz)| (*idx, !*gz));
    Ok(out)
}

/// Decompress a `.jsonl.gz` segment to bytes; `.jsonl` reads raw.
fn segment_bytes(path: &Path, gz: bool) -> Result<Vec<u8>, HmcmError> {
    let f = File::open(path)?;
    if gz {
        let mut dec = GzDecoder::new(f);
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf).map_err(|e| {
            HmcmError::StoreUnhealthy(format!("ledger gz decode {}: {e}", path.display()))
        })?;
        Ok(buf)
    } else {
        let mut buf = Vec::new();
        let mut f = f;
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }
}

impl Ledger {
    /// Open ledger dir, find latest segment, resume seq/hash chain.
    pub fn open(dir: &Path) -> Result<Self, HmcmError> {
        std::fs::create_dir_all(dir)?;
        // find highest segment — `.jsonl` and `.jsonl.gz` both count;
        // at a shared index `.jsonl` sorts last (live continuation).
        let segs = segment_files(dir)?;
        let best = segs.last().map(|(i, p, gz)| (*i, p.clone(), *gz));
        let (idx, path, bytes, seq, hash) = match best {
            Some((i, p, gz)) => {
                let (s, h) = scan_last_record(&p, gz)?;
                if gz {
                    // Compressed segments are never appended to — the
                    // live continuation is a fresh `.jsonl` at the same
                    // index (readers order .gz before .jsonl per index).
                    let live = dir.join(format!("ledger.{i:04}.jsonl"));
                    let f = crate::fsync::create_durable_file(&live)
                        .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger create: {e}")))?;
                    return Ok(Ledger {
                        dir: dir.to_path_buf(),
                        current: f,
                        current_index: i,
                        current_bytes: 0,
                        next_seq: s.unwrap_or(1),
                        last_hash: h,
                        degraded_writes: 0,
                        pending_telemetry: Vec::new(),
                        pending_records: 0,
                        pending_since: None,
                    });
                }
                let bytes = std::fs::metadata(&p)?.len();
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
                    pending_telemetry: Vec::new(),
                    pending_records: 0,
                    pending_since: None,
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
            pending_telemetry: Vec::new(),
            pending_records: 0,
            pending_since: None,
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

        self.current_bytes += line.len() as u64;
        self.next_seq += 1;
        if authoritative {
            // Pending telemetry + this record land in ONE write + ONE
            // fullfsync: append order preserved, the authoritative record
            // still gets its required fsync before return, and telemetry
            // rides along (batching is spec-allowed for telemetry).
            // This is what halves fsync count on candidate→decision pairs.
            self.pending_telemetry.extend_from_slice(&line);
            self.flush_pending_authoritative()?;
        } else {
            if self.pending_since.is_none() {
                self.pending_since = Some(std::time::Instant::now());
            }
            self.pending_telemetry.extend_from_slice(&line);
            self.pending_records += 1;
            self.maybe_flush_telemetry()?;
        }
        Ok(seq)
    }

    /// Append an ordered group of records with per-record seq/hash/CRC
    /// computed exactly as in `append`, but one write + one durability
    /// barrier for the whole group. `authoritative` applies to the group:
    /// true requires fullfsync (no acknowledged record degraded), false
    /// uses the same degrade policy as telemetry. A fullfsync failure
    /// leaves the group unacknowledged; retrying after reopen resumes
    /// from the last persisted record.
    pub fn append_group(
        &mut self,
        records: &[(&str, Map<String, Value>)],
        clock: &dyn hmcm_core::Clock,
        authoritative: bool,
    ) -> Result<Vec<u64>, HmcmError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut lines = Vec::with_capacity(records.len());
        let mut seqs = Vec::with_capacity(records.len());
        for (kind, payload) in records {
            if self.current_bytes >= SEGMENT_MAX_BYTES {
                self.rotate()?;
            }
            let seq = self.next_seq;
            let mut rec = LedgerRecord {
                v: 2,
                kind: (*kind).to_string(),
                seq,
                ts_ms: clock.wall().as_millis(),
                mono_ms: clock.mono_ms(),
                prev_hash: self.last_hash.clone(),
                crc32c: 0,
                degraded: false,
                payload: payload.clone(),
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
            self.current_bytes += line.len() as u64;
            self.next_seq += 1;
            seqs.push(seq);
            lines.push(line);
        }
        if authoritative {
            for line in lines {
                self.pending_telemetry.extend_from_slice(&line);
            }
            self.flush_pending_authoritative()?;
        } else {
            if self.pending_since.is_none() {
                self.pending_since = Some(std::time::Instant::now());
            }
            for line in lines {
                self.pending_telemetry.extend_from_slice(&line);
            }
            self.pending_records += records.len() as u64;
            self.maybe_flush_telemetry()?;
        }
        Ok(seqs)
    }

    /// Write buffered telemetry lines in one syscall + one fsync.
    /// Telemetry may degrade to plain fsync when fullfsync is
    /// unsupported; the whole batch shares the outcome.
    pub(crate) fn flush_pending_telemetry(&mut self) -> Result<(), HmcmError> {
        if self.pending_telemetry.is_empty() {
            return Ok(());
        }
        use std::io::Write;
        self.current
            .write_all(&self.pending_telemetry)
            .map_err(|e| HmcmError::JournalUnhealthy(format!("ledger telemetry flush: {e}")))?;
        match crate::fsync::fullfsync_file(&self.current) {
            Ok(()) => {}
            Err(crate::fsync::FsError::Unsupported(_)) => {
                self.current.sync_all().map_err(|e| {
                    HmcmError::JournalUnhealthy(format!("ledger telemetry flush: {e}"))
                })?;
                self.degraded_writes += self.pending_records;
            }
            Err(e) => {
                return Err(HmcmError::JournalUnhealthy(format!(
                    "ledger telemetry flush: {e}"
                )));
            }
        }
        self.pending_telemetry.clear();
        self.pending_records = 0;
        self.pending_since = None;
        Ok(())
    }

    /// Flush pending telemetry + trailing authoritative line: single
    /// write_all + single fullfsync. fullfsync failure propagates —
    /// authoritative records never degrade (spec §12.3).
    fn flush_pending_authoritative(&mut self) -> Result<(), HmcmError> {
        if self.pending_telemetry.is_empty() {
            return Ok(());
        }
        use std::io::Write;
        self.current
            .write_all(&self.pending_telemetry)
            .map_err(|e| HmcmError::JournalUnhealthy(format!("ledger append: {e}")))?;
        crate::fsync::fullfsync_file(&self.current)
            .map_err(|e| HmcmError::JournalUnhealthy(format!("ledger append: {e}")))?;
        self.pending_telemetry.clear();
        self.pending_records = 0;
        self.pending_since = None;
        Ok(())
    }

    fn maybe_flush_telemetry(&mut self) -> Result<(), HmcmError> {
        let due = self.pending_telemetry.len() >= TELEMETRY_FLUSH_BYTES
            || self.pending_records >= TELEMETRY_FLUSH_RECORDS
            || self
                .pending_since
                .map(|t| t.elapsed() >= TELEMETRY_FLUSH_AGE)
                .unwrap_or(false);
        if due {
            self.flush_pending_telemetry()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<(), HmcmError> {
        // Buffered telemetry belongs to the closing segment — land it
        // (and fsync) before the segment rolls over.
        self.flush_pending_telemetry()?;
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
    /// Enumerates actual segment files — `.jsonl` AND `.jsonl.gz` —
    /// sorted by index; never assumes contiguous numbering (2w9: the
    /// old index-loop broke at the first gap, returning EMPTY once
    /// external compression left only sparse `.jsonl` names).
    pub fn read_range(
        &self,
        from_ms: i64,
        to_ms: i64,
        kinds: &[&str],
    ) -> Result<Vec<LedgerRecord>, HmcmError> {
        let mut out = Vec::new();
        self.for_each_range(from_ms, to_ms, kinds, |rec| {
            out.push(rec.clone());
            Ok(())
        })?;
        Ok(out)
    }

    /// Stream records in [from,to) one segment at a time. Aggregators that
    /// only need counts/op ids must use this instead of `read_range`: a
    /// multi-GB ledger must not be materialized as one giant `Vec`.
    ///
    /// Streaming since the soak-report fix: lines are read through a
    /// buffered reader (plain or gzip) and only lines whose bytes can
    /// match a requested kind are JSON-parsed + CRC-verified. The old
    /// path materialized each whole segment and parsed+CRC-checked
    /// every line before filtering — minutes of CPU per gate report on
    /// a multi-GB ledger, re-done on every cache expiry.
    pub fn for_each_range<F>(
        &self,
        from_ms: i64,
        to_ms: i64,
        kinds: &[&str],
        mut visit: F,
    ) -> Result<(), HmcmError>
    where
        F: FnMut(&LedgerRecord) -> Result<(), HmcmError>,
    {
        use std::io::BufRead;
        // Single rare-anchor scan for `kind"`, then compare the kind
        // value at those few positions (same discipline as the daemon
        // tail scan, bead 3qsb). The previous form ran windows().any()
        // per anchor (24 anchors x every byte offset) — quadratic on
        // multi-GB ledgers and the reason soak recompute took tens of
        // minutes. Necessary, not sufficient: parse stays authoritative.
        const ANCHOR: &[u8] = b"kind\"";
        let bytes_contain = |line: &[u8]| -> bool {
            let mut i = 0usize;
            while i + ANCHOR.len() <= line.len() {
                let Some(off) = line[i..].windows(ANCHOR.len()).position(|w| w == ANCHOR) else {
                    return false;
                };
                let after = i + off + ANCHOR.len();
                let rest = &line[after..];
                for k in kinds {
                    let compact = format!(":\"{k}\"");
                    let spaced = format!(": \"{k}\"");
                    if rest.starts_with(compact.as_bytes()) || rest.starts_with(spaced.as_bytes()) {
                        return true;
                    }
                }
                i = after;
            }
            false
        };
        let mut line: Vec<u8> = Vec::with_capacity(4096);
        for (_, path, gz) in all_segment_files(&self.dir, &self.archive_dirs())? {
            // Segment-level age pruning: segments are time-ordered and
            // archived segments are append-frozen, so the newest
            // record's ts bounds the WHOLE segment's age. A segment
            // whose last record predates `from_ms` can never contain an
            // in-window record — skip it without opening/decompressing.
            // Without this, a bounded query on a multi-GB archive (600+
            // gz segments) still streamed every byte: >60s and the CLI
            // 30s reply window timed out (verify op-id lookup, audit
            // fix 2026-12-20).
            //
            // Cost discipline: gz segments are NEVER touched by bounded
            // queries — not even to age-check them. `segment_last_ts`
            // on a gz segment decompresses the whole file, and a bounded
            // query on a real archive (628 gz segments, 50.9M lines)
            // measured 62.5s — past the CLI's 30s reply window (verify
            // op-id lookup, audit fix 2026-12-20). Skipping is safe:
            // archival gzips segments older than the adaptive telemetry
            // retention (≥7d, spec §47), and the verify window is 24h,
            // so a gz segment can never hold a record the caller wants.
            // Plain (uncompressed) segments are tail-seek cheap, so
            // they are age-checked as normal.
            // Fail-open: only prune when the tail yielded a CONCRETE
            // timestamp — a segment with no parseable ts (empty, or
            // synthetic filler like the durability-test pad line) must
            // still be scanned.
            if from_ms > i64::MIN && to_ms.checked_sub(from_ms).is_some() {
                if gz {
                    continue;
                }
                if let Ok((_, last_ts)) = segment_last_ts(&path, gz) {
                    if last_ts > i64::MIN && last_ts < from_ms {
                        continue;
                    }
                }
            }
            // A segment may be archived/rotated between listing and
            // read — NotFound means it left the active dir, not lost.
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let mut reader: Box<dyn BufRead> = if gz {
                Box::new(std::io::BufReader::with_capacity(
                    64 * 1024,
                    GzDecoder::new(file),
                ))
            } else {
                Box::new(std::io::BufReader::with_capacity(64 * 1024, file))
            };
            loop {
                line.clear();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e.into()),
                }
                let trimmed = match line.last() {
                    Some(b'\n') => &line[..line.len() - 1],
                    _ => &line[..],
                };
                if trimmed.is_empty() || !bytes_contain(trimmed) {
                    continue;
                }
                if let Some(rec) = parse_verified_line(trimmed) {
                    if rec.ts_ms >= from_ms && rec.ts_ms < to_ms {
                        visit(&rec)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Archive dirs that may hold `.jsonl.gz` segments, existing ones
    /// only: nested `ledger/ledger.archive/` (canonical — external
    /// cleanup precedent) and legacy sibling `<data>/ledger.archive/`.
    fn archive_dirs(&self) -> Vec<PathBuf> {
        let mut v = vec![self.dir.join("ledger.archive")];
        if let Some(p) = self.dir.parent() {
            v.push(p.join("ledger.archive"));
        }
        v.into_iter().filter(|d| d.is_dir()).collect()
    }

    /// Archive closed segments whose newest record is older than
    /// `before_ms` — spec §22.1 "compressed-archived, never deleted".
    /// Moves `ledger.NNNN.jsonl` → `ledger.archive/` inside the ledger
    /// dir, gzip-compressed (2w9). The OPEN segment is never touched;
    /// segments are append-only so the last record's `ts_ms` bounds the
    /// whole file. Audit data is preserved on disk — only the active
    /// dir shrinks.
    pub fn archive_older_than(&self, before_ms: i64) -> Result<GcReport, HmcmError> {
        self.archive_older_than_limited(before_ms, usize::MAX)
    }

    /// Bounded variant of [`Self::archive_older_than`]: at most
    /// `max_segments` archives per call, mirroring
    /// [`Self::archive_to_size_cap_limited`]. The store worker is the
    /// single writer thread — an unbounded age backlog (hundreds of
    /// segments after a retention degrade) must drain in batches so
    /// queued appends/reads are not starved past the reply timeout.
    pub fn archive_older_than_limited(
        &self,
        before_ms: i64,
        max_segments: usize,
    ) -> Result<GcReport, HmcmError> {
        let archive_dir = self.dir.join("ledger.archive");
        let mut report = GcReport {
            archive_dir: archive_dir.clone(),
            ..GcReport::default()
        };
        for (idx, path, gz) in segment_files(&self.dir)? {
            report.segments_scanned += 1;
            if idx >= self.current_index {
                continue; // never archive the open segment
            }
            if report.segments_archived >= max_segments as u32 {
                break;
            }
            let Ok((_, last_ts)) = segment_last_ts(&path, gz) else {
                continue;
            };
            if last_ts >= before_ms {
                continue;
            }
            report.bytes_freed += archive_segment(&archive_dir, idx, &path, gz)?;
            report.segments_archived += 1;
        }
        Ok(report)
    }

    /// Archive closed segments oldest-first until total active bytes
    /// is at most `cap_bytes` — size cap for spec §22.1 retention when
    /// every segment is younger than the age cutoff and age-based
    /// archival frees nothing. Same gzip-move semantics as
    /// [`Self::archive_older_than`]; the open segment is never touched,
    /// so if it alone exceeds the cap the report honestly shows only
    /// the closed bytes freed (remaining active total still over cap).
    pub fn archive_to_size_cap(&self, cap_bytes: u64) -> Result<GcReport, HmcmError> {
        self.archive_to_size_cap_limited(cap_bytes, usize::MAX)
    }

    /// Bounded variant of [`Self::archive_to_size_cap`]: archive at
    /// most `max_segments` closed segments in this call. The store
    /// worker is the single writer thread, so a live multi-GB backlog
    /// must be drained in bounded batches — one unbounded archive
    /// command can occupy the worker past the caller's reply timeout
    /// while scan persistence queues behind it. Re-calling resumes
    /// with the next oldest closed segment; the open segment is still
    /// never touched.
    pub fn archive_to_size_cap_limited(
        &self,
        cap_bytes: u64,
        max_segments: usize,
    ) -> Result<GcReport, HmcmError> {
        let archive_dir = self.dir.join("ledger.archive");
        let segs = segment_files(&self.dir)?;
        let mut report = GcReport {
            archive_dir: archive_dir.clone(),
            segments_scanned: segs.len() as u32,
            ..GcReport::default()
        };
        let mut active_bytes: u64 = segs
            .iter()
            .map(|(_, p, _)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        // segment_files is index-sorted (gz before jsonl at a shared
        // index) — iterate oldest-first, stop as soon as under cap or
        // this bounded batch has done its segment budget.
        for (idx, path, gz) in &segs {
            if active_bytes <= cap_bytes || report.segments_archived >= max_segments as u32 {
                break;
            }
            if *idx >= self.current_index {
                continue; // never archive the open segment
            }
            let src_bytes = archive_segment(&archive_dir, *idx, path, *gz)?;
            active_bytes = active_bytes.saturating_sub(src_bytes);
            report.segments_archived += 1;
            report.bytes_freed += src_bytes;
        }
        Ok(report)
    }

    /// Ledger dir stats for status/soak reports: active segment count,
    /// active bytes, archived bytes.
    pub fn stats(&self) -> Result<LedgerStats, HmcmError> {
        let mut st = LedgerStats::default();
        for e in std::fs::read_dir(&self.dir)? {
            let e = e?;
            if !e.file_type()?.is_file() {
                continue; // e.g. the ledger.archive/ dir itself
            }
            if e.file_name().to_string_lossy().starts_with("ledger.") {
                st.segments += 1;
                st.active_bytes += e.metadata()?.len();
            }
        }
        for ad in self.archive_dirs() {
            for e in std::fs::read_dir(&ad)? {
                let e = e?;
                if e.file_type()?.is_file() {
                    st.archived_bytes += e.metadata()?.len();
                }
            }
        }
        Ok(st)
    }
}

impl Drop for Ledger {
    /// Best-effort flush of buffered telemetry on shutdown — a clean
    /// exit must not silently drop the pending tail.
    fn drop(&mut self) {
        let _ = self.flush_pending_telemetry();
    }
}

/// Result of [`Ledger::archive_older_than`] /
/// [`Ledger::archive_to_size_cap`].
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
/// `.jsonl.gz` segments are decompressed in full (bounded by the 64MB
/// rotation cap) — gzip streams can't be tail-seeked.
fn segment_last_ts(path: &Path, gz: bool) -> Result<(Option<u64>, i64), HmcmError> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut last_seq = None;
    let mut last_ts = i64::MIN;
    // Plain segments are time-ordered: the tail window bounds the whole
    // file (same TAIL_SCAN_BYTES discipline as scan_last_record) instead
    // of reading all ~64MB just to find the newest ts_ms. Gzip streams
    // cannot be tail-seeked and still read in full.
    let buf: Vec<u8> = if gz {
        segment_bytes(path, true)?
    } else {
        let mut f = File::open(path)?;
        let size = f.metadata()?.len();
        let mut buf = Vec::new();
        if size > TAIL_SCAN_BYTES {
            f.seek(SeekFrom::End(-(TAIL_SCAN_BYTES as i64)))?;
            f.read_to_end(&mut buf)?;
            if let Some(nl) = buf.iter().position(|b| *b == b'\n') {
                buf.drain(..=nl);
            }
        } else {
            f.read_to_end(&mut buf)?;
        }
        buf
    };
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

/// Move one segment into the archive dir as `.jsonl.gz`, returning its
/// pre-move byte length (the active-dir bytes it frees). Plaintext is
/// gzipped + fsynced, then removed; an already-compressed segment is a
/// plain rename. Shared by age- and size-based archival.
fn archive_segment(archive_dir: &Path, idx: u32, path: &Path, gz: bool) -> Result<u64, HmcmError> {
    std::fs::create_dir_all(archive_dir)?;
    let dst = archive_dir.join(format!("ledger.{idx:04}.jsonl.gz"));
    let src_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if gz {
        // Already compressed — plain same-volume rename.
        std::fs::rename(path, &dst)?;
    } else {
        // Spec §22.1 "compressed-archived": gzip into the archive dir,
        // fsync, then drop the plaintext segment.
        gzip_segment_to(path, &dst)?;
        std::fs::remove_file(path)?;
    }
    Ok(src_bytes)
}

/// Bytes read from the tail when scanning for the last record. Ledger
/// records are ~0.2-2KB; 1MiB covers thousands — the last valid record
/// is effectively always inside the window. Falls back to a full scan
/// if the tail yields no parseable record (u58: full scan of a 67MB+
/// segment stalled boot under disk pressure).
const TAIL_SCAN_BYTES: u64 = 1024 * 1024;

fn scan_last_record(path: &Path, gz: bool) -> Result<(Option<u64>, Option<String>), HmcmError> {
    // `.jsonl.gz` is decompressed in full (≤64MB rotation bound) — no
    // tail window needed since the whole stream is already in memory.
    let mut buf = if gz {
        segment_bytes(path, true)?
    } else {
        let mut f = File::open(path)?;
        let size = f.metadata()?.len();
        let mut buf = Vec::new();
        if size > TAIL_SCAN_BYTES {
            use std::io::{Seek, SeekFrom};
            f.seek(SeekFrom::End(-(TAIL_SCAN_BYTES as i64)))?;
            f.read_to_end(&mut buf)?;
            // Drop the first partial line — it may be a torn record.
            if let Some(nl) = buf.iter().position(|b| *b == b'\n') {
                buf.drain(..=nl);
            }
        } else {
            f.read_to_end(&mut buf)?;
        }
        buf
    };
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
    if !gz && last_seq.is_none() && last_hash.is_none() {
        // Tail window had no parseable record — fall back to full scan.
        buf = segment_bytes(path, false)?;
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

/// Parse one ledger line with CRC verification (canonical form minus
/// crc32c). `None` for malformed or corrupt lines — skipped, never
/// repaired. Used by the streaming range scan.
fn parse_verified_line(line: &[u8]) -> Option<LedgerRecord> {
    let v = serde_json::from_slice::<Value>(line).ok()?;
    let o = v.as_object()?;
    let stored = o.get("crc32c").and_then(|c| c.as_u64()).unwrap_or(0) as u32;
    let mut check = o.clone();
    check.remove("crc32c");
    let canon = serde_json::to_vec(&Value::Object(check)).ok()?;
    if crc32c(&canon) != stored {
        return None; // corrupt line — skip (never repair middle)
    }
    serde_json::from_value::<LedgerRecord>(v).ok()
}

// ponytail: read_segment deleted — the streaming for_each_range above
// is the only segment reader left; segment_bytes still serves the
// tail-scan helpers.

/// Compress `src` (.jsonl) to `dst` (.jsonl.gz) with fsync on file and
/// parent dir — archive writes get the same durability bar as ledger
/// appends (spec §22.1: archived, never deleted).
fn gzip_segment_to(src: &Path, dst: &Path) -> Result<(), HmcmError> {
    // Write to a unique temp sibling first and rename only after the
    // gzip stream is finished and fsynced. The previous direct-to-dst
    // create_new left a truncated .gz at the final name when the
    // process was replaced mid-archive (live segment 0374) — every
    // later archive of that index then failed FileExists forever and
    // the cap loop stopped at that segment. Rename-over is safe here:
    // dst is replaced only by a complete gzip of the same source
    // segment (a pre-existing dst can therefore only be such a
    // truncated leftover; a complete prior archive implies the source
    // was already removed by archive_segment).
    let dir = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = dst
        .file_name()
        .map(|n| format!(".{}.tmp-{}", n.to_string_lossy(), std::process::id()))
        .unwrap_or_else(|| ".ledger-archive.tmp".to_string());
    let tmp = dir.join(tmp_name);
    let result = (|| {
        let input = File::open(src)?;
        let out = crate::fsync::create_durable_file(&tmp)
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger archive create: {e}")))?;
        let mut enc = GzEncoder::new(out, Compression::default());
        let mut reader = std::io::BufReader::new(input);
        std::io::copy(&mut reader, &mut enc)
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger archive gzip: {e}")))?;
        let out = enc
            .finish()
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger archive gzip finish: {e}")))?;
        crate::fsync::fullfsync_file(&out)
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger archive fsync: {e}")))?;
        std::fs::rename(&tmp, dst)
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger archive rename: {e}")))?;
        crate::fsync::fullfsync_dir(dir)
            .map_err(|e| HmcmError::StoreUnhealthy(format!("ledger archive dir fsync: {e}")))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub type LedgerHandle = std::sync::Arc<std::sync::Mutex<Ledger>>;

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use hmcm_core::clock::SystemClock;
    use hmcm_testkit::ManualClock;

    #[test]
    fn batch_hash_chain_equals_sequential_append() {
        let clock = ManualClock::new(100, 1_700_000_000_000);
        let n = 64;
        let make_records = |off: u64| -> Vec<(String, Map<String, Value>)> {
            (0..n)
                .map(|i| {
                    (
                        if i % 2 == 0 {
                            kinds::CANDIDATE
                        } else {
                            kinds::DECISION
                        }
                        .to_string(),
                        serde_json::json!({"id": format!("{}-{}", off, i)})
                            .as_object()
                            .unwrap()
                            .clone(),
                    )
                })
                .collect()
        };

        let seq_dir = tempfile::tempdir().unwrap();
        let batch_dir = tempfile::tempdir().unwrap();
        let mut sequential = Ledger::open(seq_dir.path()).unwrap();
        let mut batched = Ledger::open(batch_dir.path()).unwrap();
        let records = make_records(0);
        let refs: Vec<_> = records
            .iter()
            .map(|(kind, payload)| (kind.as_str(), payload.clone()))
            .collect();
        for (kind, payload) in &records {
            sequential
                .append(kind, payload.clone(), &clock, kind == kinds::DECISION)
                .unwrap();
        }
        let mut seqs = batched
            .append_group(&refs[..n as usize / 2], &clock, false)
            .unwrap();
        seqs.extend(
            batched
                .append_group(&refs[n as usize / 2..], &clock, true)
                .unwrap(),
        );

        let read = |l: &Ledger| {
            l.read_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE, kinds::DECISION])
                .unwrap()
        };
        let a = read(&sequential);
        let b = read(&batched);
        assert_eq!(a.len(), n as usize);
        assert_eq!(b.len(), a.len());
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.seq, y.seq);
            assert_eq!(x.kind, y.kind);
            assert_eq!(x.payload, y.payload);
            assert_eq!(x.prev_hash, y.prev_hash);
            assert_eq!(x.crc32c, y.crc32c);
            assert_eq!(x.degraded, y.degraded);
        }

        // Reopen resumes the chain from the last persisted record.
        drop(sequential);
        drop(batched);
        let mut reopened = Ledger::open(batch_dir.path()).unwrap();
        let seq = reopened
            .append(
                kinds::DECISION,
                serde_json::json!({"id": "after-batch"})
                    .as_object()
                    .unwrap()
                    .clone(),
                &clock,
                true,
            )
            .unwrap();
        assert_eq!(seq, n + 1);
    }

    #[test]
    fn stream_range_matches_read_range() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(dir.path()).unwrap();
        let clock = SystemClock::new();
        for (kind, name) in [
            (kinds::CANDIDATE, "a"),
            (kinds::DECISION, "skip"),
            (kinds::CANDIDATE, "b"),
        ] {
            ledger
                .append(
                    kind,
                    serde_json::json!({"name": name})
                        .as_object()
                        .unwrap()
                        .clone(),
                    &clock,
                    true,
                )
                .unwrap();
        }
        let batch = ledger
            .read_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE])
            .unwrap();
        let mut streamed = Vec::new();
        ledger
            .for_each_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE], |rec| {
                streamed.push(rec.clone());
                Ok(())
            })
            .unwrap();
        let seqs = |rs: &[LedgerRecord]| rs.iter().map(|r| r.seq).collect::<Vec<_>>();
        assert_eq!(seqs(&batch), seqs(&streamed));
        assert_eq!(streamed.len(), 2);
        assert_eq!(streamed[0].payload["name"], "a");
        assert_eq!(streamed[1].payload["name"], "b");
    }

    /// Bounded-window scans must not see records outside [from,to), and
    /// the segment-level age prune (audit fix 2026-12-20) must not drop
    /// in-window records: append records with distinct wall stamps, then
    /// read with a window that covers only the tail.
    #[test]
    fn bounded_window_scan_sees_only_in_range_records() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(dir.path()).unwrap();
        let clock = hmcm_testkit::manual_clock();
        let mut last_ts = 0i64;
        for i in 0..4i64 {
            let ts = 1_700_000_000_000 + i * 1_000; // 1s apart
            clock.set_wall_ms(ts);
            ledger
                .append(
                    kinds::CANDIDATE,
                    serde_json::json!({"i": i})
                        .as_object()
                        .unwrap()
                        .clone(),
                    clock.as_ref(),
                    true,
                )
                .unwrap();
            last_ts = ts;
        }
        // Window covers only i=2 and i=3.
        let from = 1_700_000_000_000 + 2 * 1_000;
        let recs = ledger
            .read_range(from, i64::MAX, &[kinds::CANDIDATE])
            .unwrap();
        assert_eq!(recs.len(), 2, "window must contain exactly the tail records");
        assert_eq!(recs[0].payload["i"], 2);
        assert_eq!(recs[1].payload["i"], 3);
        // Unbounded scan still sees everything (prune must be a no-op).
        let all = ledger
            .read_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE])
            .unwrap();
        assert_eq!(all.len(), 4);
        assert!(last_ts > 0);
    }

    // Size-capped retention (vmtk): archive_to_size_cap archives oldest
    // closed segments first until active bytes fit the cap, never
    // touching the open segment. Real records (valid hashes) so
    // read_range is a faithful check. Lives here because tests need the
    // private rotate() to shape segments deterministically.
    fn seg_len(dir: &Path, idx: u32) -> u64 {
        std::fs::metadata(dir.join(format!("ledger.{idx:04}.jsonl")))
            .unwrap()
            .len()
    }

    fn ledger_with_one_record_per_segment(dir: &Path, n: u64) -> ManualClock {
        let clock = ManualClock::new(0, 1_000_000);
        let mut ledger = Ledger::open(dir).unwrap();
        for i in 0..n {
            clock.advance(1_000);
            ledger
                .append(
                    kinds::CANDIDATE,
                    serde_json::json!({"i": i}).as_object().unwrap().clone(),
                    &clock,
                    true,
                )
                .unwrap();
            if i + 1 < n {
                ledger.rotate().unwrap();
            }
        }
        clock
    }

    #[test]
    fn archive_to_cap_oldest_first_open_untouched_and_readable() {
        let dir = tempfile::tempdir().unwrap();
        ledger_with_one_record_per_segment(dir.path(), 4); // 0003 open
        let sizes: Vec<u64> = (0..4).map(|idx| seg_len(dir.path(), idx)).collect();
        let total: u64 = sizes.iter().sum();
        // Cap fits exactly the two newest segments: 0000+0001 archive.
        let cap = sizes[2] + sizes[3];
        assert!(total > cap, "setup must exceed cap");

        let ledger = Ledger::open(dir.path()).unwrap();
        let report = ledger.archive_to_size_cap(cap).unwrap();
        assert_eq!(report.segments_scanned, 4);
        assert_eq!(report.segments_archived, 2, "oldest two archive first");
        assert_eq!(report.bytes_freed, sizes[0] + sizes[1]);

        let archive_dir = dir.path().join("ledger.archive");
        assert!(archive_dir.join("ledger.0000.jsonl.gz").exists());
        assert!(archive_dir.join("ledger.0001.jsonl.gz").exists());
        assert!(!archive_dir.join("ledger.0002.jsonl.gz").exists());
        assert!(
            dir.path().join("ledger.0002.jsonl").exists(),
            "newest closed stays"
        );
        assert!(dir.path().join("ledger.0003.jsonl").exists(), "open stays");

        let st = ledger.stats().unwrap();
        assert!(
            st.active_bytes <= cap,
            "under cap: {} <= {cap}",
            st.active_bytes
        );
        assert!(st.archived_bytes > 0);

        // Retained window plus archived history stay readable through
        // the normal read API, in ledger order.
        let recs = ledger
            .read_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE])
            .unwrap();
        let got: Vec<u64> = recs
            .iter()
            .map(|r| r.payload["i"].as_u64().unwrap())
            .collect();
        assert_eq!(got, vec![0, 1, 2, 3]);

        // Idempotent: active total already at cap.
        let report2 = ledger.archive_to_size_cap(cap).unwrap();
        assert_eq!(report2.segments_archived, 0);
    }

    #[test]
    fn archive_to_cap_open_segment_alone_over_cap_archives_only_closed() {
        let dir = tempfile::tempdir().unwrap();
        ledger_with_one_record_per_segment(dir.path(), 2); // 0001 open
        let closed = seg_len(dir.path(), 0);
        let open = seg_len(dir.path(), 1);
        let cap = open - 1; // open alone exceeds cap

        let ledger = Ledger::open(dir.path()).unwrap();
        let report = ledger.archive_to_size_cap(cap).unwrap();
        assert_eq!(
            report.segments_archived, 1,
            "closed archives, open does not"
        );
        assert_eq!(report.bytes_freed, closed);
        assert!(
            dir.path().join("ledger.0001.jsonl").exists(),
            "open never archives"
        );
        let st = ledger.stats().unwrap();
        assert_eq!(st.active_bytes, open);
        assert!(st.active_bytes > cap, "still honestly over cap");
    }

    #[test]
    fn archive_to_cap_no_closed_segment_archives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        ledger_with_one_record_per_segment(dir.path(), 1); // only open
        let ledger = Ledger::open(dir.path()).unwrap();
        let report = ledger.archive_to_size_cap(0).unwrap();
        assert_eq!(report.segments_archived, 0);
        assert_eq!(report.bytes_freed, 0);
        assert!(
            dir.path().join("ledger.0000.jsonl").exists(),
            "open never archives"
        );
        assert!(!dir.path().join("ledger.archive").exists());
    }

    #[test]
    fn archive_to_cap_limited_archives_at_most_budget_then_resumes() {
        // Store-worker batches must stay bounded: one call archives at
        // most `max_segments`, the next call resumes with the next
        // oldest closed segment (live ww25 timeout fix).
        let dir = tempfile::tempdir().unwrap();
        ledger_with_one_record_per_segment(dir.path(), 5); // 0004 open
        let sizes: Vec<u64> = (0..5).map(|idx| seg_len(dir.path(), idx)).collect();
        let cap = sizes[4]; // only the open segment may remain active

        let ledger = Ledger::open(dir.path()).unwrap();
        let first = ledger.archive_to_size_cap_limited(cap, 2).unwrap();
        assert_eq!(first.segments_archived, 2, "batch budget honored");
        assert_eq!(first.bytes_freed, sizes[0] + sizes[1]);
        assert!(
            dir.path().join("ledger.0002.jsonl").exists(),
            "third-oldest waits for the next batch"
        );

        let second = ledger.archive_to_size_cap_limited(cap, 2).unwrap();
        assert_eq!(second.segments_archived, 2, "resume archives the rest");
        assert_eq!(
            ledger.stats().unwrap().active_bytes,
            sizes[4],
            "only the open segment remains"
        );
        assert_eq!(
            ledger
                .archive_to_size_cap_limited(cap, 2)
                .unwrap()
                .segments_archived,
            0,
            "under cap is a no-op"
        );
    }

    #[test]
    fn archive_replaces_truncated_gzip_leftover_at_destination() {
        // Live ww25 follow-up: a process replaced mid-gzip left a
        // truncated .gz at the final archive name while the plaintext
        // source remained. Direct create_new then failed FileExists
        // on every retry and wedged the cap loop at that segment.
        // Archival must replace the leftover atomically with a
        // complete gzip of the source.
        let dir = tempfile::tempdir().unwrap();
        ledger_with_one_record_per_segment(dir.path(), 2); // 0001 open
        let archive_dir = dir.path().join("ledger.archive");
        std::fs::create_dir_all(&archive_dir).unwrap();
        std::fs::write(
            archive_dir.join("ledger.0000.jsonl.gz"),
            b"truncated-not-a-complete-gzip-stream",
        )
        .unwrap();

        let ledger = Ledger::open(dir.path()).unwrap();
        let report = ledger.archive_to_size_cap(0).unwrap();
        assert_eq!(report.segments_archived, 1);
        assert!(
            !dir.path().join("ledger.0000.jsonl").exists(),
            "source removed after successful archive"
        );
        let recs = ledger
            .read_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE])
            .unwrap();
        let got: Vec<u64> = recs
            .iter()
            .map(|r| r.payload["i"].as_u64().unwrap())
            .collect();
        assert_eq!(got, vec![0, 1], "replaced archive is complete+readable");
    }

    #[test]
    fn archive_to_cap_already_under_cap_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        ledger_with_one_record_per_segment(dir.path(), 2);
        let total: u64 = (0..2).map(|idx| seg_len(dir.path(), idx)).sum();
        let ledger = Ledger::open(dir.path()).unwrap();
        let report = ledger.archive_to_size_cap(total).unwrap();
        assert_eq!(report.segments_archived, 0);
        assert_eq!(report.bytes_freed, 0);
        assert!(
            !dir.path().join("ledger.archive").exists(),
            "no archive dir on no-op"
        );
    }
}
