//! Daemon process model (bead e4h, spec §25.1/S39–§47).
//!
//! Thread/topology map (single `hmcm daemon` process, launchd GUI agent):
//!
//! ```text
//! main (tokio multi_thread)
//! ├─ ipc::serve            — accept loop + per-conn dispatch (§25.2)
//! ├─ scheduler task        — tick loop: pressure sample → monitor →
//! │                          plan_tick → scan / reconcile-sweep /
//! │                          quarantine-purge actions
//! │   └─ scan worker       — tokio spawn_blocking, ONE scan at a time:
//! │                          scan_root → classify(+audit) → stowaway →
//! │                          evidence → decide → plan rows → enqueue reviews
//! ├─ review workers        — bounded std threads, block on a condvar queue;
//! │                          drain auto-review jobs off the scan thread
//! ├─ lease sweeper         — agent::sweeper tokio task
//! │                          (leases.sweep_interval_secs)
//! ├─ FSEvents callbacks    — mark DirtyRoots ONLY, never scan (§25.1)
//! └─ store worker          — inside hmcm_store::Store (single thread)
//! exec worker              — hmcm_exec::ExecWorker std::thread
//!                            (single thread, §24.1/SI-9)
//! ```
//!
//! Shutdown (§40 / scheduler::SHUTDOWN_ORDER): IPC `shutdown`/signal →
//! stop accept → drain exec ≤ `exec.shutdown_timeout_secs` (30s, inside
//! the worker's own 30s drain) → store flush+join → `launchctl bootout`
//! self (KeepAlive=true would respawn a plain exit(0)) → exit 0.
//!
//! Backpressure (§25.1): work is serialized through the scheduler's
//! one-scan-at-a-time gate + `request_manual_scan` cap; overflow maps to
//! E_BUSY and bumps `backpressure_events`.
//!
//! GAP register (honest limitations — do not lose):
//! - Descendant audit uses bounded `std::fs` enumeration (no fd-relative
//!   subtree API is exported for arbitrary candidates); `fs_flags` on
//!   audit entries are empty — L4 revalidation stays the authoritative
//!   gate. Stowaway uses the real `stowaway::walk_tree` fd-relative walk.
//! - `coverage.tcc.fda` is `Some(false)` only when a quiet TCC probe
//!   returns Denied; otherwise `None` (untested) ⇒ coverage ceiling is
//!   UNCERTAIN ⇒ SAFE is unreachable until a real FDA probe lands
//!   (doctor.rs notes FDA "requires stable signature"). Fail-closed by
//!   design; wiring a provable FDA check is a follow-up.
//! - `quarantine_move_safe` is `false` everywhere (the rename-probe +
//!   per-volume qroot fact pipeline is not assembled) ⇒ UNCERTAIN
//!   candidates stay preserve-only this cycle.
//! - `agent_sessions`, `replay`, `verify` stay E_CAP. `review_*` dispatch
//!   via the §23.8 CliDispatcher (bead 54y step 2): advisory-only,
//!   approval never mutates a Verdict (SI-8 ratchet); the plan
//!   consumption gate revalidates binding + TTL + fresh decide() before
//!   a review-required candidate may enter a plan.
//! - Exec `QuarantineTxn` port is `NoQuarantine` — QuarantineMove ops
//!   fail closed at dispatch until the exec↔quarantine adapter lands.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use hmcm_core::clock::SharedClock;
use hmcm_core::clock::Timestamp;
use hmcm_core::traits::{FsEvent, FsOps, Pal, ProcOps, ProcPathRef, VolumeOps};
use hmcm_core::verdict::ProcRelation as VerdictProcRelation;
use hmcm_core::volume::Trigger;
use hmcm_core::{
    Certainty, CleanOp, Coverage, DeletionUnit, EntryKind, Lease, LeaseKind, Mode, PartialPolicy,
    Plan, PlanItem, PressureLevel, ReviewLevel, SkipReason, SkippedItem, TccCoverage, Verdict,
};
use hmcm_exec::{
    never_cancel, never_fragment_hit, version_gate, ExecEngine, ExecLimits, ExecRequest,
    ExecWorker, L4Hooks, NoQuarantine, OpExecContext, SharedCancel, ToolPruneHooks,
    ToolPruneRegistry, ToolPruneRunner, VersionGate, VolumeView,
};
use hmcm_scan::adapters::AdapterSet;
use hmcm_scan::classify::{self, AuditEntry, AuditReport, ClassOutcome, Classifier, Provenance};
use hmcm_scan::decide::decide;
use hmcm_scan::evidence::{
    assemble_evidence, bundle_to_json, to_ledger_candidate, EvidenceInputs, ESTIMATE_NOTE,
};
use hmcm_scan::forecast::{ForecastConfig, ForecasterPool, HeadroomSample};
use hmcm_scan::pressure::PressureConfig as ScanPressureConfig;
use hmcm_scan::review::{
    self, aggregate_quorum, binding as review_binding, collect_requests, is_valid_reviewer,
    prompts_sha256, quorum_annotation, quorum_for, CliDispatcher, QuorumOutcome, ReviewPrompts,
};
use hmcm_scan::stowaway::{self, StowawayConfig};
use hmcm_scan::veto::{ClassAssessment, DecisionCtx, PathProbe, PolicyView, StowawayScan};
use hmcm_scan::walker::{scan_root_batched, scan_root_streaming, ProcSweep, StreamEvent};
use hmcm_scan::walkfd::WalkConfig;
use hmcm_store::recover::{has_blocking_recovery, reconcile_journal, FsProbe, JournalRecovery};
use hmcm_store::rows::{ReviewRequestRow, ReviewVerdictRow};

use crate::ipc::{self, codes, CommandHandler, EventBus, IpcError, Request};
use crate::monitor::{self, DegradationLevel, MonitorSample, MonitorState};
use crate::notify_dispatch::{Category, NotifyDispatcher};
use hmcm::agent::store::StoreLeaseStore;
use hmcm::agent::{
    LeaseConfig as AgentLeaseConfig, LeaseError, LeaseIpcHandlers, LeaseManager, ScanHint,
    ScanHintSink,
};
use hmcm::policy::regret_events::{self, RegretSignal};
use hmcm::policy::schema::{GuardianConfig, ReviewConfig};
use hmcm::policy::{self, CellKey, Policy, WatchOutcome};
use hmcm::scheduler::{
    self, Capability, CycleTracker, DirtyRoots, PauseScope, PauseSet, ScanKind, SchedulerConfig,
    SchedulerState, TickAction, TickInput,
};

// ---------------------------------------------------------------------------
// Shared mutable state — ONE mutex; critical sections are short (heavy work
// happens in spawn_blocking outside the lock).
// ---------------------------------------------------------------------------

/// Minimum mono-ms between ledger maintenance runs (TriggerDbGc /
/// DegradeTelemetryRetention). The ledger dir legitimately exceeds the
/// 400MB monitor threshold for hours during active scanning, and each run
/// blocks the single store worker on wal_checkpoint+VACUUM — without a
/// cooldown the monitor refires it every tick and starves the scheduler
/// (live stall on 58617, bead ilj).
const LEDGER_MAINTENANCE_COOLDOWN_MS: u64 = 60 * 60 * 1000;

/// Size-cap archive cooldown (bead ww25) — archive is gzip-move of
/// closed segments on the store worker's bulk class, much cheaper
/// than VACUUM, and it is the only path that frees disk when the
/// ledger blows past the cap during continuous pressure scans.
const LEDGER_CAP_COOLDOWN_MS: u64 = 5 * 60 * 1000;

/// Admission for VACUUM/age-archive maintenance (bead ww25): keeps
/// the `!busy` gate + 1h cooldown — never steal the I/O budget from
/// a running scan. The size-cap archive is on its own task
/// (boot step 16b), deliberately NOT busy-gated: pressure scans run
/// near-continuously while the disk is red, so gating the cap
/// starved the only disk-rescue path (live-lock at 0.3% free).
fn ledger_maintenance_due(now_mono: u64, scan_busy: bool, last_maintenance_mono: u64) -> bool {
    !scan_busy && now_mono.saturating_sub(last_maintenance_mono) >= LEDGER_MAINTENANCE_COOLDOWN_MS
}

/// Drift reconcile for the verify sweep (bead ngx6): even at
/// `verify:pending_count == 0` (`hmcm_store::VERIFY_PENDING_META_KEY`),
/// run one full verify scan per interval so a lost increment (crash
/// between the exec worker's ledger append and meta bump) can't strand
/// a verification forever. The scan decompresses every ledger segment —
/// on a multi-GB archive that is minutes of CPU per pass, so the
/// interval is hours, not minutes: pending verifications still resolve
/// on the 30s tick via the counter gate, and this pass is only the
/// counter-loss backstop.
const VERIFY_FULL_SCAN_INTERVAL_MS: u64 = 6 * 60 * 60 * 1000;

/// Active-ledger size cap (bead vmtk): maintenance archives the oldest
/// closed segments (gzip → `ledger.archive/`, never deleted, still
/// readable via `for_each_range`) until active bytes fit. Age-based
/// retention alone freed nothing when a few days of scan cycles
/// produced 27GB — the disk filled before segments aged past 7d.
/// 2GiB keeps a multi-cycle hot window readable without decompression
/// while bounding plaintext growth; archived bytes remain on disk per
/// spec §22.1 (a purge policy for archives is a separate bead).
const LEDGER_ACTIVE_CAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// A gate-report worker is in-process. A `running` marker belongs to a live
/// worker only while the owning daemon process is alive; an age ceiling would
/// spawn duplicate workers on multi-GB ledgers and never let one finish.
/// Chunk size for the backwards ledger-tail scan (bead 3qsb): memory stays
/// bounded by one chunk plus the longest single line, instead of the whole
/// 64MiB segment the old `read_to_string` path loaded before parsing a line.
const LEDGER_TAIL_CHUNK: u64 = 256 * 1024;

/// Chunk size for a kinds-filtered scan: a no-match query must walk all
/// history, so it reads 8 chunks per syscall (64 preads per segment
/// instead of 512); memory still stays bounded by one chunk.
const LEDGER_TAIL_FILTERED_CHUNK: u64 = 2 * 1024 * 1024;

/// Find `needle` in `haystack` (std-only memmem). Scans for the
/// anchor byte `needle[0]`, then compares the full needle. The anchor must
/// be rare in the target; a common anchor like `"` makes this O(n*m).
fn bytes_find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        match haystack[i..].iter().position(|&b| b == first) {
            None => return None,
            Some(off) => {
                let pos = i + off;
                if pos + needle.len() > haystack.len() {
                    return None;
                }
                if &haystack[pos..pos + needle.len()] == needle {
                    return Some(pos);
                }
                i = pos + 1;
            }
        }
    }
    None
}

/// Prefilter for a kinds-filtered tail: true when `line` may carry one of
/// `kinds`. Real writer lines are compact JSON with the envelope first
/// (`{"v":2,"kind":"...","seq":...`); the spaced variant is accepted for
/// hand-written fixtures. Necessary, not sufficient: parse + kind check
/// stays authoritative.
///
/// Hot path: 2.09GB / 2.86M lines with zero notify/review_request
/// records. The old form scanned for `"` (~150 hits/line x 4 needles) and
/// cost ~20s live. Here we scan once for the rare `kind"` anchor and only
/// compare the kind value at those few positions.
fn line_may_match_kind(line: &[u8], kinds: &[Value]) -> bool {
    const ANCHOR: &[u8] = b"kind\"";
    let mut i = 0;
    while i + ANCHOR.len() <= line.len() {
        let Some(off) = bytes_find(&line[i..], ANCHOR) else {
            return false;
        };
        let pos = i + off;
        // pos points at 'k' of `kind"` (possibly `\"kind\"` in JSON). Check
        // the suffix after the closing quote of `kind`.
        let after = pos + ANCHOR.len();
        for k in kinds {
            let Some(k) = k.as_str() else {
                continue;
            };
            let compact = format!(":\"{k}\"");
            let spaced = format!(": \"{k}\"");
            if line[after..].starts_with(compact.as_bytes())
                || line[after..].starts_with(spaced.as_bytes())
            {
                return true;
            }
        }
        i = pos + 1;
    }
    false
}

/// Newest-first scan of `segs` (ascending names) for up to `n` records whose
/// `kind` is in `kinds` (`None` = any kind), returned oldest-first.
/// Malformed and empty lines are skipped, exactly as the former whole-file
/// scan did. Each segment is read backwards in chunks and scanning stops
/// as soon as `n` matches are collected. With a kinds filter, lines that
/// cannot match are skipped by a byte prefilter instead of a full JSON
/// parse. A wall-clock budget caps the total scan: on expiry the partial
/// result is returned (possibly empty) rather than scanning all history —
/// a filtered no-match query must never pin an IPC worker for minutes.
const LEDGER_TAIL_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
fn ledger_tail_segs(segs: &[PathBuf], n: usize, kinds: Option<&Vec<Value>>) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    let deadline = std::time::Instant::now() + LEDGER_TAIL_BUDGET;
    let mut out: Vec<Value> = Vec::new();
    if n == 0 {
        return out;
    }
    let chunk_bytes = if kinds.is_some() {
        LEDGER_TAIL_FILTERED_CHUNK
    } else {
        LEDGER_TAIL_CHUNK
    };
    // For kinds-filtered scans, search the chunk buffer for kind tokens
    // and only parse the matching lines. This avoids per-line work over
    // 2GB+ of non-matching records (the common advise case: n=20 recent
    // notify/review_request records, or none at all).
    let kind_needles: Vec<Vec<u8>> = kinds
        .map(|ks| {
            ks.iter()
                .filter_map(|k| k.as_str())
                .flat_map(|k| {
                    [
                        format!("kind\":\"{k}\"").into_bytes(),
                        format!("kind\": \"{k}\"").into_bytes(),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();

    'outer: for seg in segs.iter().rev() {
        let Ok(mut f) = std::fs::File::open(seg) else {
            continue;
        };
        let Ok(size) = f.metadata().map(|m| m.len()) else {
            continue;
        };
        // `carry` holds the not-yet-complete line prefix from the previous
        // (later) chunk; its bytes precede everything already scanned.
        let mut carry: Vec<u8> = Vec::new();
        let mut buf: Vec<u8> = Vec::new();
        let mut end = size;
        while end > 0 {
            if std::time::Instant::now() >= deadline {
                break 'outer;
            }
            let start = end.saturating_sub(chunk_bytes);
            let len = (end - start) as usize;
            // Reuse allocation: [chunk bytes][carry bytes].
            buf.clear();
            buf.resize(len + carry.len(), 0);
            if f.seek(SeekFrom::Start(start)).is_err() {
                break;
            }
            if f.read_exact(&mut buf[..len]).is_err() {
                break;
            }
            if !carry.is_empty() {
                buf[len..].copy_from_slice(&carry);
            }
            let chunk = &buf[..];
            // First piece is the line prefix split across the chunk boundary
            // (or the first line itself at file start). When more data
            // precedes this chunk, that prefix is carried to the next
            // iteration and must not be processed now.
            let first_nl = chunk.iter().position(|b| *b == b'\n');
            let (processable_from, next_carry) = if start > 0 {
                match first_nl {
                    Some(p) => (p + 1, chunk[..p].to_vec()),
                    None => {
                        // Whole buffer is one incomplete line; keep carrying.
                        carry = chunk.to_vec();
                        end = start;
                        continue;
                    }
                }
            } else {
                (0usize, Vec::new())
            };

            if kinds.is_some() {
                // Chunk-level: find token hits, then parse only those lines.
                let mut hit_starts: Vec<usize> = Vec::new();
                for needle in &kind_needles {
                    let mut i = processable_from;
                    while i + needle.len() <= chunk.len() {
                        match bytes_find(&chunk[i..], needle) {
                            None => break,
                            Some(off) => {
                                let pos = i + off;
                                // Expand to containing line start.
                                let line_start = chunk[processable_from..pos]
                                    .iter()
                                    .rposition(|b| *b == b'\n')
                                    .map(|p| processable_from + p + 1)
                                    .unwrap_or(processable_from);
                                hit_starts.push(line_start);
                                i = pos + 1;
                            }
                        }
                    }
                }
                hit_starts.sort_unstable();
                hit_starts.dedup();
                for &line_start in hit_starts.iter().rev() {
                    let line_end_rel = chunk[line_start..]
                        .iter()
                        .position(|b| *b == b'\n')
                        .map(|p| line_start + p)
                        .unwrap_or(chunk.len());
                    let line = &chunk[line_start..line_end_rel];
                    if line.iter().all(|b| b.is_ascii_whitespace()) {
                        continue;
                    }
                    let Ok(v) = serde_json::from_slice::<Value>(line) else {
                        continue;
                    };
                    if let Some(kinds) = kinds {
                        let k = v.get("kind").and_then(Value::as_str).unwrap_or("");
                        if !kinds.iter().any(|x| x.as_str() == Some(k)) {
                            continue;
                        }
                    }
                    out.push(v);
                    if out.len() >= n {
                        break 'outer;
                    }
                }
            } else {
                // No filter: preserve original line-by-line newest-first scan.
                let pieces: Vec<&[u8]> = chunk[processable_from..].split(|b| *b == b'\n').collect();
                // split() yields a trailing empty piece when buffer ends with \n;
                // keep it — the whitespace check will skip it.
                for line in pieces.into_iter().rev() {
                    if line.iter().all(|b| b.is_ascii_whitespace()) {
                        continue;
                    }
                    let Ok(v) = serde_json::from_slice::<Value>(line) else {
                        continue;
                    };
                    out.push(v);
                    if out.len() >= n {
                        break 'outer;
                    }
                }
            }
            carry = next_carry;
            end = start;
        }
    }
    out.reverse();
    out
}

/// Pure consecutive-failure update for the exec circuit breaker:
/// Committed/NoEffect reset; Partial/Aborted/Unrecorded/Unknown (and
/// any recorded failure class) increment. Skipped/Refused with no
/// failure class are benign non-attempts: unchanged.
fn exec_consec_next(
    current: u32,
    terminal: hmcm_exec::taxonomy::TerminalState,
    failure: Option<hmcm_exec::taxonomy::FailureClass>,
) -> u32 {
    use hmcm_exec::taxonomy::TerminalState::*;
    match terminal {
        Committed | NoEffect if failure.is_none() => 0,
        // Benign non-attempts (L4/ratelimit skips via record_skip):
        // neither trip nor reset — a burst of correct skips must not
        // fire the breaker.
        Skipped | Refused if failure.is_none() => current,
        _ => current.saturating_add(1),
    }
}

/// A running marker with no heartbeat for this long belongs to a dead
/// or wedged worker — expire it so a fresh scan can start instead of
/// pinning the report at {running:true} forever.
const GATE_REPORT_STALE_MS: i64 = 120_000;

fn gate_report_running_for_owner(v: &Value, pid: u32) -> bool {
    v.get("status").and_then(Value::as_str) == Some("running")
        && v.get("owner_pid").and_then(Value::as_u64) == Some(pid as u64)
}

/// True when a running marker is ours but its heartbeat (falling back
/// to started_ms) is older than GATE_REPORT_STALE_MS.
fn gate_report_marker_stale(v: &Value, now_ms: i64) -> bool {
    let stamp = v
        .get("heartbeat_ms")
        .and_then(Value::as_i64)
        .or_else(|| v.get("started_ms").and_then(Value::as_i64));
    match stamp {
        Some(t) => now_ms.saturating_sub(t) > GATE_REPORT_STALE_MS,
        None => true,
    }
}

/// Completed gate reports are cached in store meta because the scan is
/// multi-GB — but a gate must reflect the ledger *now*. A cached result
/// older than this TTL is recomputed; legacy bare results carry no
/// `finished_ms` and are always treated as stale (bead 6yi7: the soak
/// report stayed pinned at its first computation, so coverage_span
/// could never reach the 7d requirement).
const GATE_REPORT_TTL_MS: i64 = 60 * 60 * 1000;

/// Fresh completed gate report from a cached meta value.
/// Stored shape: `{"finished_ms":…,"result":<report-or-error>}`.
/// Returns None for stale entries, legacy bare results, running
/// markers, and non-report shapes — the caller then recomputes.
fn fresh_gate_report_result(v: &Value, now_ms: i64) -> Option<Value> {
    let finished = v.get("finished_ms").and_then(Value::as_i64)?;
    if now_ms.saturating_sub(finished) >= GATE_REPORT_TTL_MS {
        return None;
    }
    v.get("result").cloned()
}

/// Does the ledger carry ANY `verification` record for `op_id` within
/// `[from_ms, now]`? Used by the `verify` IPC handler to fail closed on
/// unknown op ids instead of silently running a full sweep (audit fix
/// 2026-12-20).
///
/// Scan discipline: stream via `for_each_range` (never materialize the
/// multi-GB ledger) and stop at the first op-id match. The lookup runs
/// on the IPC handler thread, so it must not hold the socket past the
/// CLI's 30s reply window — an unbounded scan of a 3.6GB archive (600+
/// segments) took >60s and timed the CLI out. Hence the time bound:
/// verify points all fire within VERIFY_OFFSETS_MS (≤5min) of commit,
/// so a verification record older than a day cannot have a pending
/// verification to resolve; only the recent window is searched.
fn verify_op_exists(
    ledger_dir: &std::path::Path,
    op_id: &str,
    from_ms: i64,
) -> Result<bool, hmcm_core::error::HmcmError> {
    use hmcm_store::ledger::{kinds, Ledger};
    if !ledger_dir.is_dir() {
        return Ok(false);
    }
    let ledger = Ledger::open(ledger_dir)?;
    // Abort the scan via the closure's Err arm; the found flag below is
    // authoritative either way. for_each_range prunes segments whose
    // newest record predates from_ms, so this stays fast even on a
    // multi-GB archive.
    let mut found = false;
    let scan = ledger.for_each_range(from_ms, i64::MAX, &[kinds::VERIFICATION], |rec| {
        if rec.payload.get("op_id").and_then(Value::as_str) == Some(op_id) {
            found = true;
            return Err(hmcm_core::error::HmcmError::Io(std::io::Error::other(
                "__verify_op_found",
            )));
        }
        Ok(())
    });
    match scan {
        Ok(()) => {}
        Err(e) => {
            if !found {
                return Err(e);
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod verify_op_tests {
    use super::verify_op_exists;
    use hmcm_store::ledger::kinds;
    use hmcm_store::ledger::Ledger;
    use serde_json::{json, Map};

    fn write_verification(dir: &std::path::Path, op_id: &str) {
        let mut ledger = Ledger::open(dir).unwrap();
        let clk = hmcm_testkit::manual_clock();
        let pl: Map<String, serde_json::Value> =
            serde_json::from_value(json!({"op_id": op_id})).unwrap();
        ledger.append(kinds::VERIFICATION, pl, clk.as_ref(), true).unwrap();
    }

    #[test]
    fn verify_op_lookup_finds_existing_and_rejects_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ledger");
        assert!(
            !verify_op_exists(&dir, "op-1", 0).unwrap(),
            "missing ledger dir ⇒ false, not an error"
        );
        write_verification(&dir, "op-1");
        write_verification(&dir, "op-2");
        let now = hmcm_testkit::manual_clock().wall_ms();
        let from = now - 86_400_000;
        assert!(verify_op_exists(&dir, "op-1", from).unwrap());
        assert!(verify_op_exists(&dir, "op-2", from).unwrap());
        assert!(
            !verify_op_exists(&dir, "nope", from).unwrap(),
            "unknown op id must not match"
        );
        assert!(
            !verify_op_exists(&dir, "op-1", now + 60_000).unwrap(),
            "records outside the time window must not match"
        );
    }
}

#[cfg(test)]
mod gate_report_tests {
    use super::*;

    #[test]
    fn running_marker_is_stale_only_for_another_owner() {
        let mine = json!({"status":"running","owner_pid":std::process::id()});
        let other = json!({"status":"running","owner_pid":std::process::id() + 1});
        let legacy = json!({"status":"running","started_ms":0});
        assert!(gate_report_running_for_owner(&mine, std::process::id()));
        assert!(!gate_report_running_for_owner(&other, std::process::id()));
        assert!(!gate_report_running_for_owner(&legacy, std::process::id()));
        assert!(!gate_report_running_for_owner(
            &json!({"status":"ok","owner_pid":std::process::id()}),
            std::process::id()
        ));
    }

    #[test]
    fn stale_running_marker_expires_on_heartbeat_age() {
        let now = 10_000_000i64;
        let fresh =
            json!({"status":"running","owner_pid":1,"started_ms":now-1000,"heartbeat_ms":now-1000});
        assert!(!gate_report_marker_stale(&fresh, now));
        let stale_hb = json!({"status":"running","owner_pid":1,"started_ms":now-3_600_000,"heartbeat_ms":now-GATE_REPORT_STALE_MS-1});
        assert!(gate_report_marker_stale(&stale_hb, now));
        let legacy =
            json!({"status":"running","owner_pid":1,"started_ms":now-GATE_REPORT_STALE_MS-1});
        assert!(
            gate_report_marker_stale(&legacy, now),
            "no heartbeat: started_ms is the fallback stamp"
        );
        let no_stamp = json!({"status":"running","owner_pid":1});
        assert!(
            gate_report_marker_stale(&no_stamp, now),
            "unstamped marker is stale"
        );
    }

    #[test]
    fn exec_breaker_counts_consecutive_failures() {
        use hmcm_exec::taxonomy::{FailureClass, TerminalState::*};
        assert_eq!(exec_consec_next(0, Committed, None), 0);
        assert_eq!(exec_consec_next(2, NoEffect, None), 0, "success resets");
        assert_eq!(exec_consec_next(0, Partial, None), 1);
        assert_eq!(exec_consec_next(1, Unrecorded, None), 2);
        assert_eq!(
            exec_consec_next(2, Unknown, Some(FailureClass::JournalFailure)),
            3
        );
        // Benign non-attempts neither trip nor reset the streak.
        assert_eq!(exec_consec_next(2, Skipped, None), 2);
        assert_eq!(exec_consec_next(2, Refused, None), 2);
        assert_eq!(
            exec_consec_next(2, Skipped, Some(FailureClass::JournalFailure)),
            3,
            "a skip carrying a real failure class still counts"
        );
    }

    #[test]
    fn gate_report_cache_respects_ttl_and_legacy_shape() {
        let now = 1_000_000_000i64;
        // Fresh wrapped result → returned.
        let fresh = json!({"finished_ms": now - 1000, "result": {"pass": true}});
        assert_eq!(
            fresh_gate_report_result(&fresh, now),
            Some(json!({"pass": true}))
        );
        // Older than TTL → stale.
        let stale = json!({"finished_ms": now - GATE_REPORT_TTL_MS - 1, "result": {"pass": true}});
        assert_eq!(fresh_gate_report_result(&stale, now), None);
        // Exactly at TTL boundary → stale (>=).
        let edge = json!({"finished_ms": now - GATE_REPORT_TTL_MS, "result": {"pass": true}});
        assert_eq!(fresh_gate_report_result(&edge, now), None);
        // Legacy bare report (pre-6yi7 shape) → always recompute.
        assert_eq!(fresh_gate_report_result(&json!({"pass": true}), now), None);
        // Running marker / error shape without wrapper → recompute.
        assert_eq!(
            fresh_gate_report_result(&json!({"status":"running","owner_pid":1}), now),
            None
        );
        assert_eq!(
            fresh_gate_report_result(&json!({"status":"error","error":"x"}), now),
            None
        );
    }

    /// Bead 3qsb: the chunked backwards scan must return the same records
    /// as the former whole-file scan — kinds filter, malformed/empty
    /// lines skipped, matches collected across segments, and a match
    /// split across a chunk boundary still parsed whole.
    #[test]
    fn ledger_tail_scans_backwards_across_segments_and_chunks() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let kinds = vec![json!("notify")];
        let filler = |i: u32| json!({"kind":"scan_cycle","seq":i}).to_string();
        let hit = |seq: u32| json!({"kind":"notify","seq":seq}).to_string();

        // Old segment: one hit at the top, a malformed line, an empty line.
        // New segment: many non-matching lines so the hits at its top (and
        // the long line spanning a chunk boundary) are only reached by
        // reading backwards chunk by chunk. The filtered path reads in
        // LEDGER_TAIL_FILTERED_CHUNK chunks, so the filler below must
        // exceed that or the boundary case is never exercised.
        let old_seg = dir.path().join("ledger.0001.jsonl");
        let new_seg = dir.path().join("ledger.0002.jsonl");
        // Says "notify" in a payload field but kind is scan_cycle: no
        // `"kind":"notify"` token, so the prefilter rejects it (and the
        // parse kind check would too). seq 6 must never appear.
        let decoy =
            json!({"kind":"scan_cycle","seq":6,"note":"please notify the owner"}).to_string();
        let spaced_hit = "{\"kind\": \"notify\", \"seq\": 9}".to_string();
        let old = [
            hit(1),
            "not json".to_string(),
            String::new(),
            hit(2),
            decoy.clone(),
        ];
        std::fs::write(&old_seg, old.join("\n") + "\n").unwrap();

        let mut new = Vec::new();
        new.push(hit(3));
        // Long matching line: ~9000 filler records of ~33B put its start
        // well past the first chunk boundary from the file end.
        let long_hit = {
            let digits = format!("{}", 4);
            let pad = "x".repeat(1500);
            format!(r#"{{"kind":"notify","seq":{digits},"pad":"{pad}"}}"#)
        };
        new.push(long_hit);
        new.push(spaced_hit.clone());
        // >2MiB of filler so the long hit's start sits past the filtered
        // chunk boundary (9000 lines would only cross 256KiB).
        for i in 0..70_000u32 {
            new.push(filler(i));
        }
        new.push(hit(5));
        let mut f = std::fs::File::create(&new_seg).unwrap();
        writeln!(f, "{}", new.join("\n")).unwrap();
        assert!(
            new_seg.metadata().unwrap().len() > LEDGER_TAIL_FILTERED_CHUNK,
            "test fixture must exceed one filtered scan chunk"
        );

        let segs = vec![old_seg, new_seg];
        let got: Vec<u64> = ledger_tail_segs(&segs, 20, Some(&kinds))
            .iter()
            .filter_map(|v| v.get("seq").and_then(Value::as_u64))
            .collect();
        // seq 6 (the decoy) is absent, seq 9 (the spaced token) is present.
        assert_eq!(got, vec![1, 2, 3, 4, 9, 5]);

        // n caps the collection newest-first, then reverses. Newest two
        // matches are the spaced hit (9) and the trailing hit (5).
        let got: Vec<u64> = ledger_tail_segs(&segs, 2, Some(&kinds))
            .iter()
            .filter_map(|v| v.get("seq").and_then(Value::as_u64))
            .collect();
        assert_eq!(got, vec![9, 5]);

        // No kinds filter: plain tail, malformed/empty lines skipped.
        let all = ledger_tail_segs(&segs, 3, None);
        let seqs: Vec<Option<u64>> = all
            .iter()
            .map(|v| v.get("seq").and_then(Value::as_u64))
            .collect();
        assert_eq!(seqs, vec![Some(69998), Some(69999), Some(5)]);

        // Single short segment with no trailing newline: the first line
        // (a match at the very file start) must still be returned.
        let solo = dir.path().join("ledger.0003.jsonl");
        std::fs::write(&solo, format!("{}\n{}", hit(7), hit(8))).unwrap();
        let got: Vec<u64> = ledger_tail_segs(&[solo], 20, Some(&kinds))
            .iter()
            .filter_map(|v| v.get("seq").and_then(Value::as_u64))
            .collect();
        assert_eq!(got, vec![7, 8]);

        // Empty segment contributes nothing and never panics.
        let empty = dir.path().join("ledger.0004.jsonl");
        std::fs::write(&empty, "").unwrap();
        assert!(ledger_tail_segs(&[empty], 5, None).is_empty());

        // Prefilter contract: the token must be a kind value, not a
        // payload word. A bare "notify" with no `"kind":"notify"` token
        // can never be a match, so it is rejected before parsing.
        assert!(!line_may_match_kind(decoy.as_bytes(), &kinds));
        assert!(line_may_match_kind(spaced_hit.as_bytes(), &kinds));
        assert!(line_may_match_kind(hit(1).as_bytes(), &kinds));
        assert!(!line_may_match_kind(filler(1).as_bytes(), &kinds));
        assert_eq!(
            bytes_find(b"ab\"kind\":\"notify\"", b"\"kind\":\"notify\""),
            Some(2)
        );
        assert_eq!(bytes_find(b"short", b"\"kind\":\"notify\""), None);
    }
}

/// Bead a8i: bounded auto-review work queue. `push` never blocks on
/// reviewer CLIs — it does a short lock, then notifies one sleeping
/// worker. Workers block on the condvar (no polling sleeps).
struct ReviewQueue {
    inner: Mutex<ReviewQueueInner>,
    wake: Condvar,
}

struct ReviewQueueInner {
    jobs: VecDeque<ReviewJob>,
    bound: usize,
    stopping: bool,
    active: usize,
}

/// One queued batch: a scan snapshot of review-gated candidates.
struct ReviewJob {
    gathered: Vec<(String, hmcm_core::EvidenceBundle, Verdict)>,
    now: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReviewPush {
    Queued,
    Full,
    Stopping,
}

impl ReviewQueue {
    fn new(bound: usize) -> Self {
        Self {
            inner: Mutex::new(ReviewQueueInner {
                jobs: VecDeque::new(),
                bound: bound.max(1),
                stopping: false,
                active: 0,
            }),
            wake: Condvar::new(),
        }
    }

    /// Non-blocking enqueue. The bound caps queued (not running) jobs;
    /// full queues defer to a later cycle, with candidates still cached.
    fn push(&self, job: ReviewJob) -> ReviewPush {
        let mut q = self.inner.lock().unwrap();
        if q.stopping {
            return ReviewPush::Stopping;
        }
        if q.jobs.len() >= q.bound {
            return ReviewPush::Full;
        }
        q.jobs.push_back(job);
        self.wake.notify_one();
        ReviewPush::Queued
    }

    /// Block until a job arrives or shutdown begins. Returns None only
    /// when stopping and the queue is empty (remaining jobs are drained
    /// first, so shutdown defers newer cycles but finishes accepted work).
    fn pop(&self) -> Option<ReviewJob> {
        let mut q = self.inner.lock().unwrap();
        loop {
            if let Some(job) = q.jobs.pop_front() {
                q.active += 1;
                return Some(job);
            }
            if q.stopping {
                return None;
            }
            q = self.wake.wait(q).unwrap();
        }
    }

    fn finish(&self) {
        let mut q = self.inner.lock().unwrap();
        q.active = q.active.saturating_sub(1);
        self.wake.notify_all();
    }

    /// Reject new work; workers finish the accepted tail (bounded CLI
    /// latency) before shutdown joins them.
    fn stop(&self) {
        let mut q = self.inner.lock().unwrap();
        q.stopping = true;
        self.wake.notify_all();
    }
}

pub struct DaemonShared {
    pub scheduler: SchedulerState,
    pub cycles: CycleTracker,
    pub dirty: DirtyRoots,
    /// 2ih: FSEvents marks consumed ONLY by the reconcile sweep (scan
    /// cycles `take()` `dirty` for coverage and would erase sweep
    /// evidence). A root with no mark since its last sweep walk is
    /// provably unchanged and skips the walk entirely.
    pub sweep_dirty: DirtyRoots,
    /// 2ih: admitted roots with a live FSEvents stream. Steady-state
    /// sweep reuse requires coverage — a failed watch marks dirty but
    /// also must keep the root on the always-walk path.
    pub fsevents_watching: BTreeSet<PathBuf>,
    pub pause: PauseSet,
    pub policy: Policy,
    pub forecasters: ForecasterPool,
    /// Worst trigger across pools on the last pressure tick.
    pub last_trigger: Trigger,
    /// Serialized last forecast set (status IPC / events).
    pub pressure_snapshot: Option<Value>,
    /// Worst pressure level string ("green"|"yellow"|…) for change events.
    pub last_pressure_level: Option<String>,
    /// Degradation level from the self-monitor.
    pub degraded: DegradationLevel,
    pub monitor: MonitorState,
    /// Recent plans, newest last (bounded by SchedulerConfig::plan_history).
    pub plans: VecDeque<Plan>,
    /// plan_ids the operator rejected — approve refuses them.
    pub rejected_plans: HashSet<String>,
    /// candidate_id → serialized EvidenceBundle (bounded) for `show`.
    pub evidence: HashMap<String, Value>,
    /// candidate_id → (bundle, verdict) for review dispatch + the plan
    /// consumption gate (54y step 2). Bounded like `evidence` (4096-cap
    /// deque semantics in the scan publish step).
    pub review_bundles: HashMap<
        String,
        (
            hmcm_core::EvidenceBundle,
            Verdict,
            hmcm_scan::veto::ClassAssessment,
        ),
    >,
    /// Paths referenced by pending plan items (H-gate: plan_referenced).
    pub plan_referenced: HashSet<PathBuf>,
    /// candidate_id → cancel token for in-flight exec ops.
    pub cancels: HashMap<String, SharedCancel>,
    /// Recent cycle summaries (bounded).
    pub scan_history: VecDeque<Value>,
    /// Last completed scan summary (status IPC).
    pub last_scan: Option<Value>,
    /// Open-file index cache for L4 hooks + DecisionCtx (ProcPathRefs).
    pub open_files: Vec<ProcPathRef>,
    pub open_files_mono_ms: u64,
    /// Bead aij: true only when the cached index came from a COMPLETE
    /// process sweep (no denied pids, no per-pid errors, not truncated).
    /// An incomplete cache is never treated as "no process is using
    /// this" — `open_files_stale` reports true and refresh must succeed
    /// completely for L4 to proceed.
    pub open_files_complete: bool,
    /// try_send/queue overflow counter (§25.1 backpressure metric).
    pub backpressure_events: u64,
    /// Boot-time journal recovery report (§12.4) for status/doctor.
    pub recovery: Option<JournalRecovery>,
    /// Configured scan roots actually in use (canonicalized).
    pub admitted_roots: Vec<PathBuf>,
    /// Policy `exclude_roots` (canonicalized) — never walked (bead wse).
    pub exclude_roots: Vec<PathBuf>,
    /// Roots queued by the most recent `scan_now` (None → admitted).
    /// Drained FIFO alongside `pending_manual_scans`.
    pub manual_scan_roots: VecDeque<Option<Vec<PathBuf>>>,
    /// TCC probe outcome for this boot (quiet probes; refreshed per scan).
    pub tcc_fda: Option<bool>,
    pub tcc_folders_denied: Vec<PathBuf>,
    /// Adaptive telemetry retention for ledger archival (kx5):
    /// 30d default per spec §47, degraded to 7d when ledger >512MB.
    pub telemetry_retention_ms: i64,
    /// Mono-ms of last ledger maintenance run — cooldown gate so a
    /// persistently-over-threshold ledger can't refire VACUUM every
    /// monitor tick (58617 stall: >400MB active dir → VACUUM loop).
    pub last_ledger_maintenance_mono: u64,
    /// Mono-ms of last periodic WAL checkpoint attempt (fyo) — bounds
    /// the un-checkpointed tail so a crash can't leave a multi-GB WAL
    /// for the next boot's store_open replay.
    pub last_wal_checkpoint_mono: u64,
    /// UTC day (ms since epoch / 86400000) the review token counter
    /// belongs to; resets when the day rolls (bead 0p2).
    pub review_token_day: i64,
    /// CLI-reported tokens today (only dispatches whose envelope carried
    /// usage; unknown usage is never estimated — see GAP in
    /// `review_request`). Worker-side spend is recorded here at completion.
    pub review_tokens_today: u64,
    /// Count of manual `review_request` dispatches running right now —
    /// global bound alongside the per-request `max_concurrency` (0p2).
    /// Background workers have their own fixed slot count and never
    /// touch this counter.
    pub review_in_flight: u32,
    /// Mono-ms of the last heartbeat diagnostic (bead yrl) — the
    /// heartbeat fires at most once per `HEARTBEAT_INTERVAL_MS`.
    pub last_heartbeat_mono_ms: u64,
    /// Consecutive failed exec ops (Committed/NoEffect resets).
    /// Fed into the self-monitor circuit breaker — was hard-coded 0,
    /// so the breaker could never fire.
    pub exec_consec_failures: u32,
    /// Gate-report keys (`soak:N`/`phase2:N`) with a worker running in
    /// THIS process — single-flight without trusting store meta alone.
    pub gate_reports_in_flight: HashSet<String>,
}

// ---------------------------------------------------------------------------
// L4 hooks for the exec worker.
// ---------------------------------------------------------------------------

struct DaemonL4Hooks {
    shared: Arc<Mutex<DaemonShared>>,
    leases: Arc<Mutex<LeaseManager>>,
    vol: Arc<dyn VolumeOps>,
    proc: Arc<dyn hmcm_core::traits::ProcOps>,
    mounts_cache: Mutex<Vec<hmcm_core::traits::MountInfo>>,
    clock: SharedClock,
}

impl L4Hooks for DaemonL4Hooks {
    fn leases(&self) -> Vec<Lease> {
        self.leases
            .lock()
            .map(|m| {
                m.all_entries()
                    .into_iter()
                    .filter(|e| e.state != hmcm_core::LeaseState::Released)
                    .map(|e| e.lease)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn open_files(&self) -> Result<Vec<ProcPathRef>, hmcm_core::error::HmcmError> {
        Ok(self
            .shared
            .lock()
            .map(|s| s.open_files.clone())
            .unwrap_or_default())
    }

    fn open_files_stale(&self) -> bool {
        self.shared
            .lock()
            .map(|s| {
                // Bead aij: an incomplete sweep is stale by definition,
                // however recent — its emptiness proves nothing.
                !s.open_files_complete
                    || s.open_files_mono_ms == 0
                    || self.clock.mono_ms().saturating_sub(s.open_files_mono_ms) > 60_000
            })
            .unwrap_or(true)
    }

    fn refresh_open_files(&self) -> Result<(), hmcm_core::error::HmcmError> {
        // Bead hyi: real live sweep at L4 time — the scan-cycle cache can
        // be minutes old while a process starts using the tree NOW.
        // Bead aij: coverage honesty — a sweep with denied pids, per-pid
        // errors, or truncated results is INCOMPLETE evidence: it is
        // stored (better than nothing for diagnostics) but the stamp is
        // NOT freshened, complete=false, and Err is returned so L4
        // aborts (OpenScanIncomplete) instead of treating a partial
        // snapshot as proof of no concurrent use.
        let procs = self.proc.list_processes()?;
        let mut refs: Vec<hmcm_core::traits::ProcPathRef> = Vec::new();
        let mut denied = 0u64;
        let mut errors = 0u64;
        for p in &procs {
            if p.pid == 0 {
                continue;
            }
            if p.denied {
                denied += 1;
                continue;
            }
            match self.proc.proc_paths(p.pid) {
                Ok(paths) => refs.extend(paths),
                Err(_) => errors += 1,
            }
        }
        let truncated = refs.len() > 50_000;
        if truncated {
            refs.truncate(50_000);
        }
        let complete = denied == 0 && errors == 0 && !truncated;
        let now = self.clock.mono_ms();
        let mut s = self
            .shared
            .lock()
            .map_err(|_| hmcm_core::error::HmcmError::Internal("shared lock poisoned".into()))?;
        s.open_files = refs;
        s.open_files_complete = complete;
        if complete {
            s.open_files_mono_ms = now;
            Ok(())
        } else {
            Err(hmcm_core::error::HmcmError::Internal(format!(
                "process sweep incomplete (denied={denied} errors={errors} truncated={truncated}) — L4 must abort"
            )))
        }
    }

    fn policy_recheck(&self, op: &CleanOp) -> Result<(), hmcm_core::SkipReason> {
        let view = self.shared.lock().ok().map(|s| s.policy.policy_view());
        match view {
            Some(v) if v.op_allowed(op.kind_name()) => Ok(()),
            _ => Err(hmcm_core::SkipReason::PolicyChanged),
        }
    }

    fn volume_view(&self, path: &Path) -> Result<VolumeView, hmcm_core::error::HmcmError> {
        let mounts = {
            let mut c = self.mounts_cache.lock().unwrap();
            if c.is_empty() {
                *c = self.vol.mounts().unwrap_or_default();
            }
            c.clone()
        };
        let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let mount = mounts
            .iter()
            .filter(|m| canon.starts_with(&m.path))
            .max_by_key(|m| m.path.components().count())
            .ok_or_else(|| hmcm_core::error::HmcmError::NotFound("no mount".into()))?;
        let attrs = self.vol.volume_attrs(&mount.path).unwrap_or_default();
        let key = hmcm_core::VolumeKey {
            fstypename: if attrs.fstypename.is_empty() {
                mount.fstype.clone()
            } else {
                attrs.fstypename.clone()
            },
            mount_uuid: attrs.uuid.clone(),
            container_id: attrs.container_id.clone(),
            mount_point_display: Some(mount.path.clone()),
        };
        Ok(VolumeView {
            key,
            // Bead q90: real MNT_RDONLY from the volume attrs.
            read_only: attrs.read_only,
            caps: attrs.capabilities,
        })
    }

    fn quarantine_move_safe(&self, _path: &Path) -> Result<bool, hmcm_core::error::HmcmError> {
        // Same GAP as scan-side: fact pipeline not assembled → false.
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Scan-hint sink for §26.3 hook IPC (`lease_scan`): an accepted hint marks
// the root dirty AND queues one scoped manual scan (the handler already
// debounces ≥60s per scope|owner|session|root, so this can't storm).
// ---------------------------------------------------------------------------

struct DaemonScanSink {
    shared: Arc<Mutex<DaemonShared>>,
    wake: Arc<tokio::sync::Notify>,
    /// Manual-scan queue cap (same bound as `scan_now`).
    cap: usize,
}

impl ScanHintSink for DaemonScanSink {
    fn on_scan_hint(&self, hint: &ScanHint) {
        let wake = {
            let mut s = match self.shared.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            s.dirty.mark(hint.root.clone(), false);
            s.sweep_dirty.mark(hint.root.clone(), false);
            if s.scheduler.request_manual_scan(self.cap) {
                s.manual_scan_roots.push_back(Some(vec![hint.root.clone()]));
                true
            } else {
                s.backpressure_events += 1;
                false
            }
        };
        if wake {
            self.wake.notify_one();
        }
    }
}

// ---------------------------------------------------------------------------
// FsProbe for journal recovery (§12.4) — backed by PAL FsOps.
// ---------------------------------------------------------------------------

struct PalFsProbe {
    fs: Arc<dyn FsOps>,
}
impl FsProbe for PalFsProbe {
    fn exists(&self, path: &Path) -> bool {
        self.fs.exists_lstat(path).unwrap_or(false)
    }
    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        self.fs.canonicalize(path).ok()
    }
}

// ---------------------------------------------------------------------------
// Quarantine IPC service — opens the rebuildable index per call (WAL makes
// this cheap; rusqlite Connection is !Sync so we never share one).
// ---------------------------------------------------------------------------

struct QuarantineSvc {
    store: hmcm_store::Store,
    fs: Arc<dyn FsOps>,
    vol: Arc<dyn VolumeOps>,
    clock: SharedClock,
    db_path: PathBuf,
    journal_path: PathBuf,
    /// Serializes restore/purge (they mutate index + fs).
    op_lock: Mutex<()>,
    /// min_purge_interval enforcement across passes.
    tracker: hmcm_quarantine::revalidate::RevalidationTracker,
    /// Guardian-derived purge caps (was: spec defaults + cycle_bytes=0).
    purge_cfg: hmcm_quarantine::purge::PurgeConfig,
}

impl QuarantineSvc {
    fn new(
        store: hmcm_store::Store,
        fs: Arc<dyn FsOps>,
        vol: Arc<dyn VolumeOps>,
        clock: SharedClock,
        purge_cfg: hmcm_quarantine::purge::PurgeConfig,
    ) -> Self {
        QuarantineSvc {
            db_path: store.db_path().clone(),
            journal_path: store.journal_path().clone(),
            store,
            fs,
            vol,
            clock,
            op_lock: Mutex::new(()),
            tracker: hmcm_quarantine::revalidate::RevalidationTracker::new(),
            purge_cfg,
        }
    }

    fn resolver(&self) -> hmcm_quarantine::root::QuarantineRootResolver {
        hmcm_quarantine::root::QuarantineRootResolver::new(
            self.fs.clone(),
            self.vol.clone(),
            self.clock.clone(),
        )
    }

    fn open_db(&self) -> Result<hmcm_store::db::Db, IpcError> {
        hmcm_quarantine::index::open_index(&self.db_path)
            .map_err(|e| IpcError::protocol(codes::E_JOURNAL, format!("quarantine index: {e}")))
    }

    /// List entries. `state` filters on the indexed state column.
    ///
    /// Bead 2xk0: reads go through a read-only connection off the store
    /// worker (`open_readonly_index`) with a bounded busy timeout and
    /// map busy/locked to `E_BUSY`, instead of the checked `Db::open`
    /// (quick_check + schema writes) that stalled list/stats behind
    /// scan-persist write transactions for >25s.
    fn list(&self, state: Option<&str>) -> Result<Vec<Value>, IpcError> {
        let conn = hmcm_quarantine::index::open_readonly_index(&self.db_path).map_err(|e| {
            if hmcm_quarantine::index::is_busy(&e) {
                IpcError::protocol(codes::E_BUSY, format!("quarantine list busy: {e}"))
            } else {
                IpcError::protocol(codes::E_JOURNAL, format!("quarantine index: {e}"))
            }
        })?;
        hmcm_quarantine::index::list_entries_readonly(&conn, state).map_err(|e| {
            if hmcm_quarantine::index::is_busy(&e) {
                IpcError::protocol(codes::E_BUSY, format!("quarantine list busy: {e}"))
            } else {
                IpcError::protocol(codes::E_JOURNAL, format!("quarantine list: {e}"))
            }
        })
    }

    fn get_entry(&self, id: &str) -> Result<hmcm_core::quarantine::QuarantineEntry, IpcError> {
        // Bead zq1s: read-only existence check (same rationale as `list`
        // above) — the checked `open_db` quick_check/schema writes stalled
        // even missing-id restore/purge behind WAL writers. Mutating
        // phases in `restore`/`purge` still re-open checked under op_lock.
        let conn = hmcm_quarantine::index::open_readonly_index(&self.db_path).map_err(|e| {
            if hmcm_quarantine::index::is_busy(&e) {
                IpcError::protocol(codes::E_BUSY, format!("quarantine get busy: {e}"))
            } else {
                IpcError::protocol(codes::E_JOURNAL, format!("quarantine index: {e}"))
            }
        })?;
        hmcm_quarantine::index::get_entry(&conn, id)
            .map_err(|e| {
                if hmcm_quarantine::index::is_busy(&e) {
                    IpcError::protocol(codes::E_BUSY, format!("quarantine get busy: {e}"))
                } else {
                    IpcError::protocol(codes::E_JOURNAL, format!("quarantine get: {e}"))
                }
            })?
            .ok_or_else(|| {
                IpcError::protocol(
                    codes::E_NOTFOUND,
                    format!("quarantine entry {id} not found"),
                )
            })
    }

    /// Restore one entry (collision-safe, never overwrites) — full
    /// 7-point revalidation inside `restore_entry`.
    fn restore(&self, id: &str) -> Result<Value, IpcError> {
        let _g = self
            .op_lock
            .lock()
            .map_err(|_| IpcError::protocol(codes::E_BUSY, "quarantine op lock poisoned"))?;
        let entry = self.get_entry(id)?;
        let resolver = self.resolver();
        // ManuallyDrop — see ScanCtx.store note (Store::drop kills worker).
        let mut audit = std::mem::ManuallyDrop::new(self.store.clone());
        let mut db = self.open_db()?;
        let outcome = hmcm_quarantine::restore::restore_entry(
            &self.fs,
            &mut *audit,
            db.conn_mut(),
            &*self.clock,
            &resolver,
            &self.journal_path,
            None::<&dyn hmcm_core::traits::NotifyOps>,
            entry,
            || uuid::Uuid::now_v7().simple().to_string()[..6].to_string(),
        )
        .map_err(|e| IpcError::protocol(e.code(), e.to_string()))?;
        Ok(json!({
            "entry_id": id,
            "restored_path": outcome.restored_path,
            "collision_suffix": outcome.collision_suffix,
            "state": "restored",
        }))
    }

    /// Purge one entry through the §8.3 gate chain.
    #[allow(clippy::too_many_arguments)]
    fn purge(
        &self,
        id: &str,
        leases: Option<&dyn hmcm_quarantine::purge::LeaseCheck>,
        policy: Option<&dyn hmcm_quarantine::purge::PolicyCheck>,
        pressure: PressureLevel,
        cycle_bytes_so_far: u64,
    ) -> Result<Value, IpcError> {
        let _g = self
            .op_lock
            .lock()
            .map_err(|_| IpcError::protocol(codes::E_BUSY, "quarantine op lock poisoned"))?;
        let entry = self.get_entry(id)?;
        let resolver = self.resolver();
        // ManuallyDrop — see ScanCtx.store note (Store::drop kills worker).
        let mut audit = std::mem::ManuallyDrop::new(self.store.clone());
        let mut db = self.open_db()?;
        // Guardian-derived caps wired at construction (quarantine.*).
        let outcome = hmcm_quarantine::purge::purge_entry(
            &self.fs,
            &resolver,
            &mut *audit,
            db.conn_mut(),
            &*self.clock,
            &self.journal_path,
            &entry,
            &self.purge_cfg,
            &self.tracker,
            leases,
            policy,
            None, // VolumeSample — GAP: latest sample not retained
            pressure,
            cycle_bytes_so_far,
        )
        .map_err(|e| IpcError::protocol(e.code(), e.to_string()))?;
        Ok(match outcome {
            hmcm_quarantine::purge::PurgeOutcome::Purged {
                entries_deleted,
                bytes,
            } => json!({
                "entry_id": id, "result": "purged",
                "entries_deleted": entries_deleted, "bytes": bytes,
            }),
            hmcm_quarantine::purge::PurgeOutcome::Partial { entries_deleted } => json!({
                "entry_id": id, "result": "partial", "entries_deleted": entries_deleted,
            }),
            hmcm_quarantine::purge::PurgeOutcome::Deferred(gate) => json!({
                "entry_id": id, "result": "deferred", "gate": format!("{gate:?}"),
            }),
        })
    }
}

// ---------------------------------------------------------------------------
// Lease/policy ports for purge gates. Snapshot-based so the purge pass
// never holds the lease mutex across fs work.
// ---------------------------------------------------------------------------

/// Active (non-released) canonical lease paths snapshot.
struct LeaseCheckSnapshot {
    paths: Vec<PathBuf>,
}
impl hmcm_quarantine::purge::LeaseCheck for LeaseCheckSnapshot {
    fn lease_active(&self, _entry_id: &str, path: &Path) -> bool {
        let canon = hmcm::agent::manager::canon_path(path);
        self.paths
            .iter()
            .any(|lp| canon == *lp || canon.starts_with(lp))
    }
}

struct PolicyCheckAdapter {
    view: Arc<dyn PolicyView>,
}
impl hmcm_quarantine::purge::PolicyCheck for PolicyCheckAdapter {
    fn purge_permitted(&self, _entry: &hmcm_core::quarantine::QuarantineEntry) -> bool {
        // Purge is a mutating op kind — policy.op_allowed covers
        // mode.allows_mutation + disabled_ops.
        self.view.op_allowed("purge_quarantine_entry")
    }
}

// ---------------------------------------------------------------------------
// Scan context — everything the blocking scan cycle needs, all cloneable.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ScanCtx {
    shared: Arc<Mutex<DaemonShared>>,
    /// ManuallyDrop: `Store: Clone` shares the worker `Arc`, and
    /// `Store::drop` calls `shutdown()` — dropping this per-scan clone
    /// would kill the store worker for the whole daemon (observed in
    /// smoke: "store worker gone" after first scan). Leaking ~200B per
    /// scan until hmcm-store fixes Drop-on-Clone (GAP, cross-crate).
    store: std::mem::ManuallyDrop<hmcm_store::Store>,
    /// Bounded auto-review dispatch queue. Enqueue at the scan tail is
    /// a lock + `notify_one`; reviewer CLIs never run on this thread.
    reviews: Arc<ReviewQueue>,
    clock: SharedClock,
    fs: Arc<dyn FsOps>,
    vol: Arc<dyn VolumeOps>,
    proc: Arc<dyn ProcOps>,
    leases: Arc<Mutex<LeaseManager>>,
    adapters: AdapterSet,
    guardian: GuardianConfig,
    home: PathBuf,
    notify: Arc<NotifyDispatcher>,
    events: EventBus,
    cycle_id: u64,
    kind: ScanKind,
    roots: Vec<PathBuf>,
    full: bool,
}

// ---------------------------------------------------------------------------
// Daemon
// ---------------------------------------------------------------------------

pub struct Daemon {
    data_root: PathBuf,
    sock: PathBuf,
    store: hmcm_store::Store,
    clock: SharedClock,
    pal: Pal,
    notify: Arc<NotifyDispatcher>,
    shared: Arc<Mutex<DaemonShared>>,
    cfg: SchedulerConfig,
    guardian: GuardianConfig,
    adapters: AdapterSet,
    leases: Arc<Mutex<LeaseManager>>,
    /// §26.3 hook-shim lease IPC (lease_scan / lease_release_candidate).
    lease_ipc: LeaseIpcHandlers,
    exec: Mutex<Option<ExecWorker>>,
    qsvc: Arc<QuarantineSvc>,
    events: EventBus,
    shutdown: Arc<tokio::sync::Notify>,
    /// Bounded background review queue (one worker per configured slot).
    reviews: Arc<ReviewQueue>,
    /// Worker join handles, taken on shutdown to drain accepted jobs.
    review_workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// Wakes the scheduler loop early (scan_now IPC).
    wake: Arc<tokio::sync::Notify>,
    fsevents: Mutex<Vec<hmcm_core::traits::SharedEventStream>>,
    instance: crate::instance::InstanceLock,
    started: std::time::Instant,
    /// Previous (mono_ms, cpu_ms) for monitor cpu_pct.
    cpu_prev: Mutex<Option<(u64, u64)>>,
    /// gwv: shared TCC-denial cache — timed-out fs paths are skipped for
    /// `ttl` across scan cycles and reconcile sweeps instead of re-paying
    /// the 10s kernel pend + leaked helper thread per attempt.
    deny_cache: Arc<hmcm_macos::timeout_fs::DenialCache>,
    /// Mono-ms of the last UNGATED verify sweep (pending==0 reconcile).
    /// Atomic because the sweep runs on blocking threads (bead ngx6).
    verify_full_scan_mono: Arc<std::sync::atomic::AtomicU64>,
    verify_force_full_scan: Arc<std::sync::atomic::AtomicBool>,
    /// Single-flight guard: at most one verify pass (manual or
    /// periodic) runs at a time — concurrent passes double-scan the
    /// ledger and double-append resolutions.
    verify_in_flight: Arc<std::sync::atomic::AtomicBool>,
}

impl Daemon {
    /// Full startup sequence. Returns the process exit code.
    pub async fn run(data_root_override: Option<PathBuf>, config_override: Option<PathBuf>) -> i32 {
        // Bead yrl: every boot stage goes to unified log category
        // `diagnostics` as well as stderr (best-effort, never fatal).
        let boot_stage = |stage: &str| {
            eprintln!("hmcm boot: stage={stage}");
            hmcm_macos::notify::diag::boot_stage(stage);
        };
        boot_stage("dirs");
        // 1. dirs + single-instance flock.
        let root = data_root_override.unwrap_or_else(crate::paths::data_root);
        if let Err(e) = crate::paths::ensure_private_dir(&root) {
            eprintln!("hmcm daemon: data root {e}");
            return 1;
        }
        boot_stage("lock");
        let lock_path = root.join("daemon.lock");
        let instance = match crate::instance::InstanceLock::acquire(&lock_path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("hmcm daemon: {e}");
                return 1;
            }
        };
        boot_stage("policy");
        let clock = hmcm_core::system_clock();

        // 2. Policy load-or-fallback (§27.1/SI-12) BEFORE store so config
        //    data_root could inform layout (we keep the explicit root).
        let boot = Policy::load_or_fallback(config_override.as_deref(), None);
        for w in &boot.warnings {
            tracing::warn!("policy: {w}");
        }
        if let Some(e) = &boot.load_error {
            tracing::warn!("policy load: {e}");
        }
        let policy = boot.policy;
        let guardian = policy.config.clone();

        // 3. PAL (needed by the recovery probe below).
        let pal = hmcm_macos::pal::MacOsPal::new();

        // 4. Store open — journal torn-tail + quick_check inside;
        //    records feed §12.4 reconciliation.
        boot_stage("store_open");
        let store_timer = hmcm_macos::notify::diag::Timer::start();
        hmcm_macos::notify::diag::store_open("start", Duration::ZERO);
        let (store, _records) = match hmcm_store::Store::open(&root, clock.clone()) {
            Ok(v) => v,
            Err(e) => {
                hmcm_macos::notify::diag::store_open("error", store_timer.elapsed());
                eprintln!("hmcm daemon: store open: {e}");
                return 1;
            }
        };
        hmcm_macos::notify::diag::store_open("end", store_timer.elapsed());
        boot_stage("journal_reconcile");

        // 5. Journal recovery on boot (§12.4): classify unresolved
        //    intents against live fs state; report into daemon_started.
        //    GAP: auto-resolution writes are NOT performed — classification
        //    is reported; ambiguous states alert only.
        let recovery =
            reconcile_journal(store.journal_path(), &PalFsProbe { fs: pal.fs.clone() }).ok();
        let recovery_for_shared = recovery.clone();

        // 6. Notify dispatcher (store-backed ledger + throttle file).
        let notify = Arc::new(NotifyDispatcher::production(store.clone()));

        // 7. Adapters: configured dir when present, else builtins only.
        let adapters_dir = PathBuf::from(&guardian.adapters_dir);
        let adapters = if !adapters_dir.as_os_str().is_empty() && adapters_dir.is_dir() {
            match hmcm_scan::adapters::load_adapters(&[adapters_dir.clone()]) {
                Ok(s) => {
                    for w in &s.warnings {
                        tracing::warn!("adapters: {w}");
                    }
                    s
                }
                Err(e) => {
                    tracing::warn!("adapters load failed, builtins only: {e}");
                    hmcm_scan::adapters::builtin_adapters()
                }
            }
        } else {
            hmcm_scan::adapters::builtin_adapters()
        };

        boot_stage("adapters");
        let cfg = SchedulerConfig::from(&guardian);
        let forecasters = ForecasterPool::new(forecast_config(&guardian));
        // Bead a8i: one worker per configured concurrency slot, with a
        // bounded accepted backlog so a burst of scan cycles can't queue
        // unbounded CLI work. `max_concurrency` is schema-validated, but
        // clamp for fallback-loaded policies too.
        let review_concurrency = guardian.review.max_concurrency.max(1).min(8) as usize;
        let reviews = Arc::new(ReviewQueue::new(review_concurrency * 2));

        // 8. Admitted roots: resolved `roots:` — prefer the loader's
        //    expanded+canonicalized `paths.roots`. `guardian.roots` are
        //    RAW strings (`~`, `{tmpdir}`): PathBuf+is_dir drops every
        //    one of them, which silently collapsed all roots to the
        //    Caches fallback (bead etm). Existing dirs only, else
        //    ~/Library/Caches (v1 default — GAP: product default root
        //    set is not pinned in §44).
        let home = crate::paths::home_dir();
        let mut admitted_roots: Vec<PathBuf> = policy
            .loaded
            .as_ref()
            .map(|l| l.paths.roots.clone())
            .unwrap_or_default();
        if admitted_roots.is_empty() {
            admitted_roots = guardian
                .roots
                .iter()
                .map(|r| {
                    let p = PathBuf::from(r);
                    p.canonicalize().unwrap_or(p)
                })
                .collect();
        }
        admitted_roots.retain(|p| p.is_dir());
        admitted_roots.sort();
        admitted_roots.dedup();
        if admitted_roots.is_empty() {
            admitted_roots.push(home.join("Library").join("Caches"));
        }

        // exclude_roots — loader already expanded+canonicalized; the
        // walker consumes these via WalkConfig::exclude_paths (wse).
        let mut exclude_roots: Vec<PathBuf> = policy
            .loaded
            .as_ref()
            .map(|l| l.paths.exclude_roots.clone())
            .unwrap_or_default();
        exclude_roots.sort();
        exclude_roots.dedup();

        eprintln!("hmcm boot: stage=roots n={}", admitted_roots.len());
        boot_stage("roots");
        // 9. Boot-time quiet TCC probes on admitted roots (never prompts).
        //    Denied ⇒ fda=Some(false) + folders_denied; otherwise fda=None
        //    (untested — FDA can't be proven silently; see module GAPs).
        let (tcc_fda, tcc_folders_denied) = tcc_probe_roots(&admitted_roots);
        boot_stage("tcc_probe_done");

        let shared = Arc::new(Mutex::new(DaemonShared {
            scheduler: SchedulerState::new(clock.mono_ms()),
            cycles: CycleTracker::new(),
            dirty: DirtyRoots::new(4096),
            sweep_dirty: DirtyRoots::new(4096),
            fsevents_watching: BTreeSet::new(),
            pause: PauseSet::default(),
            policy,
            forecasters,
            last_trigger: Trigger::Clear,
            pressure_snapshot: None,
            last_pressure_level: None,
            degraded: DegradationLevel::Normal,
            monitor: {
                let sm = &guardian.self_monitor;
                // Degrade retention at configured max (default 512MB). Throttle
                // only when active backlog far exceeds the 2GiB cap target so
                // normal steady-state (~2GiB active, 32x64MB) is not pinned.
                let throttle = sm
                    .ledger_max_bytes
                    .saturating_mul(6)
                    .max(3 * 1024 * 1024 * 1024);
                MonitorState::new().with_ledger_thresholds(crate::monitor::LedgerThresholds {
                    gc_bytes: sm.ledger_max_bytes.saturating_mul(4) / 5, // 80% of configured max
                    degrade_bytes: sm.ledger_max_bytes,
                    throttle_bytes: throttle,
                    rss_warn_bytes: sm.max_rss_mb.saturating_mul(3) / 4 * 1024 * 1024,
                    rss_throttle_bytes: sm.max_rss_mb * 1024 * 1024,
                    rss_pause_bytes: (sm.max_rss_mb.saturating_mul(3) / 2).max(sm.max_rss_mb)
                        * 1024
                        * 1024,
                    rss_critical_bytes: sm.critical_rss_mb * 1024 * 1024,
                })
            },
            plans: VecDeque::new(),
            rejected_plans: HashSet::new(),
            evidence: HashMap::new(),
            review_bundles: HashMap::new(),
            plan_referenced: HashSet::new(),
            cancels: HashMap::new(),
            scan_history: VecDeque::new(),
            last_scan: None,
            open_files: Vec::new(),
            open_files_mono_ms: 0,
            open_files_complete: false,
            backpressure_events: 0,
            recovery: recovery_for_shared,
            admitted_roots: admitted_roots.clone(),
            exclude_roots,
            manual_scan_roots: VecDeque::new(),
            tcc_fda,
            tcc_folders_denied,
            telemetry_retention_ms: 30 * 24 * 3600 * 1000,
            last_ledger_maintenance_mono: 0,
            last_heartbeat_mono_ms: 0,
            exec_consec_failures: 0,
            gate_reports_in_flight: HashSet::new(),
            last_wal_checkpoint_mono: 0,
            review_token_day: -1,
            review_tokens_today: 0,
            review_in_flight: 0,
        }));

        // 10. Lease manager — persisted via StoreLeaseStore.
        let lease_cfg = agent_lease_config(&guardian);
        let leases = Arc::new(Mutex::new(LeaseManager::new(
            lease_cfg,
            clock.clone(),
            Arc::new(StoreLeaseStore::new(store.clone())),
            Arc::new(hmcm::agent::NoopProbe),
        )));
        let sweeper = hmcm::agent::sweeper::spawn(
            leases.clone(),
            Duration::from_secs(guardian.leases.sweep_interval_secs.max(1)),
        );

        // Wake handle is needed by both the scheduler loop and the
        // §26.3 scan-hint sink — create it before the IPC handler.
        let wake = Arc::new(tokio::sync::Notify::new());
        let lease_ipc = LeaseIpcHandlers::new(
            leases.clone(),
            Arc::new(DaemonScanSink {
                shared: shared.clone(),
                wake: wake.clone(),
                cap: cfg.queue_capacity.min(64),
            }),
            clock.clone(),
        );

        // 11. Exec worker — SINGLE thread (SI-9). Quarantine port is
        //     NoQuarantine until the exec↔quarantine adapter lands (GAP);
        //     QuarantineMove ops fail closed at dispatch.
        let exec_limits = ExecLimits {
            per_kind_hourly_cap: guardian.exec.per_kind_hourly_cap.clone(),
            max_bytes_per_cycle: guardian
                .exec
                .max_bytes_per_cycle_gb
                .saturating_mul(1_000_000_000),
            max_items_per_cycle: guardian.exec.max_items_per_cycle,
            volume_reserve_bytes: guardian.exec.volume_reserve_bytes,
        };
        let proc_ops: Arc<dyn ProcOps> = Arc::new(hmcm_macos::timeout_proc::TimeoutProcOps::new(
            pal.proc.clone(),
            Duration::from_secs(10),
        ));
        let hooks: Arc<dyn L4Hooks> = Arc::new(
            ToolPruneHooks::new(
                Arc::new(DaemonL4Hooks {
                    shared: shared.clone(),
                    leases: leases.clone(),
                    vol: pal.vol.clone(),
                    proc: proc_ops.clone(),
                    mounts_cache: Mutex::new(Vec::new()),
                    clock: clock.clone(),
                }),
                ToolPruneRegistry::builtin(),
                // Explicit home (launchd env may lack $HOME) so the scrubbed
                // child PATH includes ~/.local/bin etc. (bead 806 follow-up:
                // PruneToolCache ops must actually execute, fail-closed preflight).
                ToolPruneRunner::new(
                    Duration::from_secs(600),
                    hmcm_exec::default_path_env(Some(&crate::paths::home_dir().to_string_lossy())),
                ),
                pal.fs.clone(),
            )
            // Bead adj: thread the bounded ProcOps so typed
            // `no_running_procs:*` preconditions evaluate against the
            // real host process table (fail-closed when absent).
            .with_proc_ops(proc_ops),
        );
        let mut engine = ExecEngine::new(
            pal.fs.clone(),
            store.clone(),
            clock.clone(),
            hooks,
            Arc::new(NoQuarantine),
            exec_limits,
        );
        // §52.1 across restarts: unresolved recovery intents (partial /
        // unknown / neither-exists / moved-uncommitted) seed volume
        // blocks BEFORE the worker starts accepting ops — a restart
        // must never silently unblock a halted volume. Keys derive from
        // the intent paths via the same volume_view the runtime check
        // uses; intents without any path block conservatively by kind.
        if let Some(rep) = recovery.as_ref() {
            let mut blocks: Vec<(String, String)> = Vec::new();
            for u in &rep.unresolved {
                if !matches!(
                    u.resolution,
                    hmcm_store::recover::IntentResolution::Unknown
                        | hmcm_store::recover::IntentResolution::NeitherExists
                        | hmcm_store::recover::IntentResolution::MovedUncommitted
                ) {
                    continue;
                }
                let reason = format!(
                    "recovery:{}:{}",
                    u.resolution.name(),
                    u.op_id.as_deref().unwrap_or(&u.entry_id)
                );
                let mut seeded = false;
                for p in u.original.iter().chain(u.quarantine_path.iter()) {
                    blocks.push((engine.block_key_for_path(p), reason.clone()));
                    seeded = true;
                }
                if !seeded {
                    blocks.push((format!("kind:{}", u.kind), reason));
                }
            }
            if !blocks.is_empty() {
                let n = engine.seed_volume_blocks(&blocks);
                tracing::warn!(
                    blocks = blocks.len(),
                    newly_seeded = n,
                    "exec volume blocks seeded from journal recovery (§52.1)"
                );
            }
        }
        let exec = ExecWorker::spawn(engine);

        let purge_cfg = hmcm_quarantine::purge::PurgeConfig {
            max_bytes_per_cycle: guardian
                .quarantine
                .max_bytes_per_cycle_gb
                .saturating_mul(1_000_000_000),
            max_total_bytes_per_volume: guardian
                .quarantine
                .max_total_bytes_per_volume_gb
                .saturating_mul(1_000_000_000),
            min_purge_interval: Duration::from_secs(guardian.quarantine.min_purge_interval_secs),
            suspend_on_critical_pressure: guardian.quarantine.suspend_on_critical_pressure,
            ..hmcm_quarantine::purge::PurgeConfig::default()
        };
        let qsvc = Arc::new(QuarantineSvc::new(
            store.clone(),
            pal.fs.clone(),
            pal.vol.clone(),
            clock.clone(),
            purge_cfg,
        ));

        let verify_scan_seed_mono = clock.mono_ms();
        let daemon = Arc::new(Daemon {
            data_root: root.clone(),
            sock: root.join("hmcm.sock"),
            store: store.clone(),
            clock,
            pal,
            notify,
            shared: shared.clone(),
            cfg,
            guardian,
            adapters,
            leases,
            lease_ipc,
            exec: Mutex::new(Some(exec)),
            qsvc,
            events: EventBus::new(),
            shutdown: Arc::new(tokio::sync::Notify::new()),
            reviews: reviews.clone(),
            review_workers: Mutex::new(Vec::new()),
            wake,
            fsevents: Mutex::new(Vec::new()),
            instance,
            started: std::time::Instant::now(),
            cpu_prev: Mutex::new(None),
            deny_cache: Arc::new(hmcm_macos::timeout_fs::DenialCache::new(
                Duration::from_secs(3600),
            )),
            // Seed with boot mono: a 0 init makes the first VerifySweep
            // tick "reconcile due" and forces a full-ledger decompress
            // scan minutes after every restart (bead umi CPU/I/O load).
            verify_full_scan_mono: Arc::new(std::sync::atomic::AtomicU64::new(
                verify_scan_seed_mono,
            )),
            verify_force_full_scan: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            verify_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });

        // 12. daemon_started ledger record (authoritative).
        {
            let s = shared.lock().unwrap();
            let mut m = Map::new();
            m.insert("pid".into(), json!(std::process::id()));
            m.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
            m.insert("socket".into(), json!(daemon.sock));
            m.insert("mode".into(), json!(s.policy.mode().as_str()));
            m.insert("policy_source".into(), json!(format!("{:?}", boot.source)));
            m.insert("policy_version".into(), json!(s.policy.policy_version()));
            m.insert("adapters".into(), json!(daemon.adapters.documents.len()));
            m.insert(
                "recovery_report".into(),
                serde_json::to_value(&s.recovery).unwrap_or(Value::Null),
            );
            if s.recovery
                .as_ref()
                .map(has_blocking_recovery)
                .unwrap_or(false)
            {
                m.insert("recovery_blocking".into(), json!(true));
            }
            let _ = store.ledger_append("daemon_started", m, true);
        }
        boot_stage("ledger_started");

        // Alert on blocking recovery (§12.4 — ambiguous intents need eyes).
        if shared
            .lock()
            .unwrap()
            .recovery
            .as_ref()
            .map(has_blocking_recovery)
            .unwrap_or(false)
        {
            daemon.notify.dispatch(
                Category::SelfFault,
                "hmcm: journal recovery needs review",
                "Unresolved quarantine intents after restart — see journal_tail/doctor",
            );
        }

        // 13. FSEvents watches on admitted roots — callbacks ONLY mark
        //     dirty roots (never scan directly, §25.1). Runs on a
        //     dedicated thread: FSEventStreamCreate is a synchronous
        //     CoreServices call that can block indefinitely on
        //     TCC-protected roots under launchd (u58) — boot must
        //     never wait on it. Streams land in `fsevents` whenever
        //     each watch resolves; a permanently-pended watch just
        //     leaves fsevents coverage degraded for that root.
        {
            let d = daemon.clone();
            std::thread::spawn(move || d.start_fsevents());
        }
        boot_stage("fsevents_spawned");

        // 14. IPC socket + dispatcher.
        boot_stage("bind");
        let listener = match ipc::bind_socket(&daemon.sock) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("hmcm daemon: bind {}: {e}", daemon.sock.display());
                return 1;
            }
        };
        let dispatcher = DaemonDispatcher {
            daemon: daemon.clone(),
        };

        // 15. Review workers — block on the queue condvar; never poll.
        // Handles land in the daemon so shutdown_sequence can join them.
        {
            let mut handles = daemon.review_workers.lock().unwrap();
            for _ in 0..review_concurrency {
                let d = daemon.clone();
                handles.push(
                    std::thread::Builder::new()
                        .name("hmcm-review-worker".into())
                        .spawn(move || d.review_worker_loop())
                        .expect("spawn review worker"),
                );
            }
        }

        // 16. Scheduler loop task.
        let sched = daemon.clone();
        let sched_handle = tokio::spawn(async move {
            sched.scheduler_loop().await;
        });

        // 16b. Ledger cap-archive task (bead ww25 follow-up): the
        // scheduler tick awaits scans inline, so monitor_tick — and
        // any archive sharing its track — starves for the whole scan
        // (30-60min), exactly when a red disk needs the rescue path.
        // This independent task runs the size-cap archive on its own
        // cooldown in spawn_blocking (gzip I/O must not block the
        // async runtime); the store worker serializes it against
        // scan persists, so correctness does not depend on timing.
        let capd = daemon.clone();
        let cap_handle = tokio::spawn(async move {
            let mut iv =
                tokio::time::interval(std::time::Duration::from_millis(LEDGER_CAP_COOLDOWN_MS));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                iv.tick().await;
                let d = capd.clone();
                let _ = tokio::task::spawn_blocking(move || d.run_ledger_cap_archive()).await;
            }
        });

        // 17. Signal handling.
        {
            let n = daemon.shutdown.clone();
            tokio::spawn(async move {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("SIGTERM handler");
                tokio::select! {
                    _ = term.recv() => n.notify_one(),
                    _ = tokio::signal::ctrl_c() => n.notify_one(),
                }
            });
        }

        tracing::info!(socket = %daemon.sock.display(), "hmcm daemon listening");

        // 18. Serve until shutdown.
        let server = ipc::serve(listener, Arc::new(dispatcher), daemon.events.clone(), {
            let n = daemon.shutdown.clone();
            async move { n.notified().await }
        });
        let _ = server.await;
        sched_handle.abort();
        cap_handle.abort();
        sweeper.abort();

        // 19. Graceful drain per SHUTDOWN_ORDER.
        daemon.shutdown_sequence().await;
        0
    }

    // -- FSEvents ---------------------------------------------------------

    fn start_fsevents(&self) {
        let roots: Vec<PathBuf> = {
            let s = self.shared.lock().unwrap();
            s.admitted_roots.clone()
        };
        for root in roots {
            eprintln!("hmcm boot: fsevents_watch root={}", root.display());
            let shared = self.shared.clone();
            let cb: Box<dyn FnMut(FsEvent) + Send> = Box::new(move |ev: FsEvent| {
                let dropped = ev.has_drop_flags();
                if let Ok(mut s) = shared.lock() {
                    s.dirty.mark(ev.root.clone(), dropped);
                    s.sweep_dirty.mark(ev.root.clone(), dropped);
                }
            });
            match self.pal.events.watch(&root, 0, cb) {
                Ok(stream) => {
                    self.fsevents.lock().unwrap().push(stream);
                    if let Ok(mut s) = self.shared.lock() {
                        s.fsevents_watching.insert(root.clone());
                    }
                    tracing::info!(root = %root.display(), "fsevents watching");
                }
                Err(e) => {
                    // Coverage honesty: a failed watch means fsevents
                    // coverage is degraded → mark dropped NOW so the next
                    // cycle fails safe.
                    if let Ok(mut s) = self.shared.lock() {
                        s.dirty.mark(root.clone(), true);
                        s.sweep_dirty.mark(root.clone(), true);
                    }
                    tracing::warn!(root = %root.display(), "fsevents watch failed: {e}");
                }
            }
        }
    }

    // -- scheduler loop ----------------------------------------------------

    async fn scheduler_loop(&self) {
        let mut interval = tokio::time::interval(self.cfg.sample_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = self.wake.notified() => {}
            }
            self.tick().await;
        }
    }

    /// One scheduler tick: pressure sample → monitor → plan_tick →
    /// dispatch actions.
    async fn tick(&self) {
        let now_mono = self.clock.mono_ms();

        // ---- pressure/forecast sample (every tick) ----------------------
        let trigger = self.pressure_tick(now_mono);

        // ---- monitor sample ---------------------------------------------
        self.monitor_tick(now_mono);

        // ---- periodic idle WAL checkpoint (fyo) -------------------------
        self.wal_checkpoint_tick(now_mono);

        // ---- build TickInput --------------------------------------------
        let (dirty_count, scan_paused, exec_paused, mode) = {
            let s = self.shared.lock().unwrap();
            (
                s.dirty.len(),
                s.pause.scan_paused(now_mono),
                s.pause.exec_paused(now_mono),
                s.policy.mode(),
            )
        };
        let fsevents_dropped = {
            let s = self.shared.lock().unwrap();
            s.dirty.dropped
        };
        let input = TickInput {
            now_mono_ms: now_mono,
            trigger,
            fsevents_dropped,
            dirty_roots: dirty_count,
            scan_paused,
            exec_paused,
            mode,
            // Bead kyrd: dead store (ENOSPC persist) suppresses scan
            // emission — a scan cycle writes ~2 records/entry into it.
            store_unhealthy: matches!(self.store.health(), hmcm_store::LedgerHealth::Failed),
        };

        let actions = {
            let mut s = self.shared.lock().unwrap();
            s.scheduler.plan_tick(&self.cfg, &input)
        };

        // ponytail: a user-requested scan must not starve behind the
        // (potentially very long) boot reconcile sweep — run Scan first.
        let actions = {
            let mut scans: Vec<_> = actions
                .iter()
                .filter(|a| matches!(a, TickAction::Scan(_)))
                .copied()
                .collect();
            let mut rest: Vec<_> = actions
                .into_iter()
                .filter(|a| !matches!(a, TickAction::Scan(_)))
                .collect();
            scans.append(&mut rest);
            scans
        };

        for action in actions {
            match action {
                TickAction::Scan(kind) => {
                    // Pop the roots queue ONLY for manual scans — it is
                    // pushed in lockstep with request_manual_scan.
                    let roots = if matches!(kind, ScanKind::Manual) {
                        self.shared
                            .lock()
                            .unwrap()
                            .manual_scan_roots
                            .pop_front()
                            .flatten()
                    } else {
                        None
                    };
                    self.run_scan(kind, roots, false).await;
                }
                TickAction::ReconcileSweep => {
                    self.run_reconcile_sweep().await;
                }
                TickAction::QuarantinePurge => {
                    self.run_purge_pass().await;
                }
                TickAction::VerifySweep => {
                    self.run_verify_pass().await;
                }
                TickAction::MonitorSample => {
                    // Already sampled above every tick.
                }
            }
        }
    }

    /// Sample headroom per mount → ForecasterPool → worst Trigger.
    /// Publishes `pressure_change` events on level transitions.
    fn pressure_tick(&self, now_mono: u64) -> Trigger {
        let mounts = match self.pal.vol.mounts() {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!("pressure: mounts failed: {e}");
                return Trigger::Clear;
            }
        };
        let wall = self.clock.wall();
        let mut worst = Trigger::Clear;
        let mut worst_level: Option<String> = None;
        let mut snapshots = Vec::new();
        for m in mounts.iter().take(32) {
            // Only local filesystems carry meaningful APFS-pool headroom.
            if !matches!(m.fstype.as_str(), "apfs" | "apfsx" | "hfs") {
                continue;
            }
            let sample = match self.pal.fs.statfs(&m.path) {
                Ok(sf) => {
                    // Read-only mounts (sealed system volumes, installer
                    // DMGs like a Perch Terminal disk image) carry no
                    // cleanable data and no consumption signal — feeding
                    // them to the forecaster only manufactured pressure
                    // noise and kept the aggregate trigger pinned at
                    // EmergencyReclaim (audit fix 2026-12-20).
                    if sf.read_only() {
                        continue;
                    }
                    HeadroomSample {
                        ts: wall,
                        mono_ms: now_mono,
                        effective_headroom_bytes: sf.avail_bytes(),
                        container_total_bytes: sf.total_bytes(),
                        statfs_ok: true,
                        purgeable_est_bytes: None, // PAL returns Ok(None) — GAP in pal.rs
                    }
                }
                Err(_) => HeadroomSample {
                    ts: wall,
                    mono_ms: now_mono,
                    effective_headroom_bytes: 0,
                    container_total_bytes: 0,
                    statfs_ok: false,
                    purgeable_est_bytes: None,
                },
            };
            let pool_key = format!("{}|{}", m.fstype, m.path.display());
            let forecast = {
                let mut s = self.shared.lock().unwrap();
                s.forecasters.observe(&pool_key, &sample).clone()
            };
            snapshots.push(json!({
                "pool": pool_key,
                "level": pressure_level_name(forecast.level),
                "trigger": format!("{:?}", forecast.trigger),
                "avail_pct": forecast.avail_pct,
                "headroom_bytes": forecast.effective_headroom_bytes,
                "rate_bps": forecast.rate_bps,
                "tte_secs": forecast.time_to_floor_estimate.map(|d| d.as_secs()),
            }));
            if trigger_rank(forecast.trigger) > trigger_rank(worst) {
                worst = forecast.trigger;
            }
            if worst_level.is_none() {
                worst_level = Some(pressure_level_name(forecast.level).to_string());
            }
        }
        {
            let mut s = self.shared.lock().unwrap();
            s.last_trigger = worst;
            s.pressure_snapshot = Some(json!({
                "level": worst_level.clone().unwrap_or_else(|| "unknown".into()),
                "trigger": format!("{worst:?}"),
                "pools": snapshots,
            }));
            // §45 pressure_change on level transitions.
            if s.last_pressure_level != worst_level {
                let from = s.last_pressure_level.take();
                s.last_pressure_level = worst_level.clone();
                if let (Some(f), Some(t)) = (from, worst_level) {
                    if f != t {
                        let _ = self.events.publish(ipc::event(
                            2,
                            "pressure_change",
                            json!({"from": f, "to": t}),
                        ));
                    }
                }
            }
        }
        worst
    }

    /// Self-monitor sample → MonitorState::evaluate → apply actions
    /// (fallback_safe transition, pause flags, ledger record, notify).
    fn monitor_tick(&self, now_mono: u64) {
        // Bead yrl heartbeat: one diagnostics line per 5 min of tick
        // time. A gap in the unified log stream means the scheduler
        // loop wedged (vs. merely idle). Best-effort, numbers only.
        const HEARTBEAT_INTERVAL_MS: u64 = 5 * 60 * 1000;
        {
            let mut s = self.shared.lock().unwrap();
            let due = now_mono.saturating_sub(s.last_heartbeat_mono_ms) >= HEARTBEAT_INTERVAL_MS;
            if due {
                s.last_heartbeat_mono_ms = now_mono;
            }
            if due {
                let (dirty, in_flight) = (s.dirty.len(), s.scheduler.scan_in_flight);
                let uptime = now_mono.saturating_sub(s.scheduler.boot_mono_ms);
                drop(s);
                hmcm_macos::notify::diag::heartbeat(uptime, dirty, in_flight);
            }
        }
        // Real CPU% needs a previous sample — keep (mono,cpu) pair.
        let cpu_ms = monitor::process_cpu_ms().unwrap_or(0);
        let cpu_pct = {
            let mut prev = self.cpu_prev.lock().unwrap();
            let pct = match *prev {
                Some((pm, pc)) => monitor::cpu_pct_between(pm, pc, now_mono, cpu_ms),
                None => 0.0,
            };
            *prev = Some((now_mono, cpu_ms));
            pct
        };
        let exec_consec_failures = self
            .shared
            .lock()
            .map(|sh| sh.exec_consec_failures)
            .unwrap_or(0);
        let sample = MonitorSample {
            mono_ms: now_mono,
            rss_bytes: monitor::sample_rss_bytes().unwrap_or(0),
            cpu_pct,
            fd_used: monitor::sample_fd_count().unwrap_or(0),
            // Process fd budget — no rlimit helper exists; use the
            // walker's fd_budget as a conservative proxy ceiling.
            fd_budget: self.guardian.scan.fd_budget.max(1),
            ledger_bytes: ledger_active_bytes(&self.store),
            journal_fsync_p99_ms: 0.0, // GAP: p99 not instrumented yet
            disk_queue_depth: 0.0,     // GAP: no iostat source wired
            exec_consec_failures,
            journal_fault: matches!(self.store.health(), hmcm_store::LedgerHealth::Failed),
        };
        let (actions, level) = {
            let mut s = self.shared.lock().unwrap();
            s.monitor.evaluate(&sample)
        };
        {
            let mut s = self.shared.lock().unwrap();
            s.degraded = level;
        }
        for a in &actions {
            match a {
                monitor::MonitorAction::FallbackSafe => {
                    self.enter_fallback_safe(
                        policy::FallbackTrigger::SelfMonitor,
                        "self-monitor critical threshold",
                    );
                }
                monitor::MonitorAction::PauseScan => {
                    let mut s = self.shared.lock().unwrap();
                    s.pause.pause(PauseScope::Scan, 300, now_mono);
                }
                monitor::MonitorAction::HaltExec | monitor::MonitorAction::BreakerTrip => {
                    let cancels: Vec<SharedCancel> = {
                        let s = self.shared.lock().unwrap();
                        s.cancels.values().cloned().collect()
                    };
                    for c in cancels {
                        c.cancel();
                    }
                    if matches!(a, monitor::MonitorAction::BreakerTrip) {
                        self.enter_fallback_safe(
                            policy::FallbackTrigger::ExecFailures,
                            "exec circuit breaker tripped",
                        );
                    }
                }
                monitor::MonitorAction::Alert => {
                    self.notify.dispatch(
                        Category::SelfFault,
                        "hmcm self-monitor",
                        &format!("action={a:?} level={}", level.as_str()),
                    );
                }
                monitor::MonitorAction::TriggerDbGc
                | monitor::MonitorAction::DegradeTelemetryRetention => {
                    // Cooldown: ledger_bytes stays over threshold whenever
                    // the active dir legitimately exceeds 400MB (slim
                    // records still ~450MB/day at scan rates), and each run
                    // blocks the single store worker on VACUUM — refiring
                    // every tick starves the scheduler (ilj). Run at most
                    // once per LEDGER_MAINTENANCE_COOLDOWN_MS.
                    // Bead ww25 follow-up: the size-cap archive moved
                    // to its own task (boot step 16b) — this tick can
                    // starve behind an inline scan for tens of
                    // minutes, and the cap is the disk-rescue path.
                    // Here remains VACUUM/age-archive only, busy-gated.
                    let (degrade, due) = {
                        let mut s = self.shared.lock().unwrap();
                        let degrade =
                            matches!(a, monitor::MonitorAction::DegradeTelemetryRetention);
                        let busy = s.scheduler.scan_in_flight;
                        let due =
                            ledger_maintenance_due(now_mono, busy, s.last_ledger_maintenance_mono);
                        if due {
                            s.last_ledger_maintenance_mono = now_mono;
                        }
                        (degrade, due)
                    };
                    if due {
                        self.run_ledger_maintenance(degrade);
                    }
                }
                monitor::MonitorAction::Warn
                | monitor::MonitorAction::ThrottleScan
                | monitor::MonitorAction::ReduceParallelism
                | monitor::MonitorAction::HalveWalkerConcurrency
                | monitor::MonitorAction::SkipStowawayWalk
                | monitor::MonitorAction::BatchNoteRecords => {
                    self.notify.dispatch(
                        Category::Degraded,
                        "hmcm self-monitor",
                        &format!("action={a:?} level={}", level.as_str()),
                    );
                }
            }
        }
        // self_monitor ledger record every cycle (§47 observability).
        let payload = {
            let s = self.shared.lock().unwrap();
            s.monitor.ledger_payload(&sample, level, json!({}))
        };
        let _ = self.store.ledger_append("self_monitor", payload, false);
    }

    fn enter_fallback_safe(&self, trigger: policy::FallbackTrigger, note: &str) {
        let transitioned = {
            let mut s = self.shared.lock().unwrap();
            let t = s
                .policy
                .mode_machine
                .enter_fallback_safe(trigger, self.clock.wall(), note);
            (t.from, t.to)
        };
        let _ = self.store.ledger_append(
            "policy_transition",
            {
                let mut m = Map::new();
                m.insert("from".into(), json!(transitioned.0.as_str()));
                m.insert("to".into(), json!(transitioned.1.as_str()));
                m.insert("cause".into(), json!(format!("{trigger:?}")));
                m.insert("note".into(), json!(note));
                m.insert("source".into(), json!("self_monitor"));
                m
            },
            true,
        );
        self.notify
            .dispatch(Category::ModeChange, "hmcm: mode → fallback_safe", note);
    }

    /// fyo: periodic WAL checkpoint. `wal_autocheckpoint` runs PASSIVE
    /// on commit but never truncates, and a reader pin (db-check,
    /// sweep_snapshot) can stall it indefinitely — a crash then pays the
    /// full WAL replay at next boot (58617→28129: 1.4GB ≈ 3h in
    /// store_open). Every WAL_CHECKPOINT_INTERVAL_MS, run
    /// `wal_checkpoint(TRUNCATE)` off the async worker.
    ///
    /// umi (2026-12-05): the old `!scan_in_flight` gate starved this
    /// tick exactly when WAL churn peaked (full scans keep a scan in
    /// flight most of the time), and the 256MB MAX bound abandoned
    /// oversized WALs until shutdown — the 512MB WAL observed live.
    /// The tick fires at the head of every scheduler tick (between
    /// scans/sweeps — `run_scan` is awaited inline), so worst-case
    /// delay is one scan duration, not indefinite. The checkpoint
    /// rides the store-worker queue as a normal-class cmd (ilj
    /// interleaves bulk sweep chunks behind it); it stalls the
    /// worker — not the daemon loop — for a duration proportional
    /// to WAL size (bounded by the 30min stamp; if a multi-GB WAL
    /// ever bites, tier down to PASSIVE above a size threshold).
    /// No upper bound: a busy reader pins frames and we retry next
    /// interval — cost per retry is bounded by new churn, not size.
    fn wal_checkpoint_tick(&self, now_mono: u64) {
        const INTERVAL_MS: u64 = 30 * 60 * 1000;
        const MIN_WAL_BYTES: u64 = 8 << 20;
        // Stamp only the attempt; on busy the completion below backs
        // the stamp off by (INTERVAL - 60s) so the next retry lands in
        // ~60s instead of 30 minutes later (WAL keeps growing meanwhile).
        let due = {
            let mut s = self.shared.lock().unwrap();
            if now_mono.saturating_sub(s.last_wal_checkpoint_mono) < INTERVAL_MS {
                false
            } else {
                s.last_wal_checkpoint_mono = now_mono;
                true
            }
        };
        if !due {
            return;
        }
        let mut wal = self.store.db_path().clone().into_os_string();
        wal.push("-wal");
        let wal_size = std::fs::metadata(std::path::PathBuf::from(wal))
            .map(|m| m.len())
            .unwrap_or(0);
        if wal_size < MIN_WAL_BYTES {
            return;
        }
        let store = self.store.clone();
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || match store.wal_checkpoint() {
            Ok(r) => {
                if r.busy {
                    // Retry in ~60s, not 30min: back the stamp off.
                    if let Ok(mut sh) = shared.lock() {
                        sh.last_wal_checkpoint_mono =
                            now_mono.saturating_sub(INTERVAL_MS).saturating_add(60_000);
                    }
                    tracing::warn!(
                        log_frames = r.log_frames,
                        checkpointed = r.checkpointed_frames,
                        "wal checkpoint: busy (reader pinned), retry in ~60s"
                    );
                } else {
                    tracing::info!(
                        log_frames = r.log_frames,
                        checkpointed = r.checkpointed_frames,
                        "wal checkpoint: truncated"
                    );
                }
            }
            Err(e) => tracing::warn!("wal checkpoint: {e}"),
        });
    }

    /// kx5 db_gc (§47): `TriggerDbGc` (>400MB) runs SQLite VACUUM +
    /// archives ledger segments older than the adaptive telemetry
    /// retention; `DegradeTelemetryRetention` (>512MB) first drops the
    /// retention to 7d then archives. Audit data is MOVED to
    /// `ledger.archive/`, never deleted (spec §22.1).
    fn run_ledger_maintenance(&self, degrade_retention: bool) {
        let now_ms = self.clock.wall().as_millis();
        let before_ms = {
            let mut s = self.shared.lock().unwrap();
            if degrade_retention {
                s.telemetry_retention_ms = 7 * 24 * 3600 * 1000;
            }
            now_ms - s.telemetry_retention_ms
        };
        let db = self.store.db_gc();
        // Bounded batches (4 segments/command, 50ms yield between):
        // a retention-degrade backlog must drain without starving the
        // single store worker past reply timeouts — same discipline
        // as the size-cap archive loop.
        let arc = {
            let mut total = hmcm_store::ledger::GcReport::default();
            let mut last_err = None;
            for _ in 0..200 {
                match self.store.ledger_archive(before_ms, 4) {
                    Ok(r) => {
                        total.segments_scanned = r.segments_scanned;
                        total.segments_archived += r.segments_archived;
                        total.bytes_freed += r.bytes_freed;
                        if r.segments_archived == 0 {
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            match last_err {
                Some(e) => Err(e),
                None => Ok(total),
            }
        };
        // Bead ww25: the size-cap archive is NOT run here — VACUUM is
        // gated on !scan_in_flight, and pressure scans run near-
        // continuously while the disk is red, so the cap (the actual
        // disk-rescue path) must run on its own track:
        // `run_ledger_cap_archive`, called from monitor_tick without
        // the busy gate.
        let errors: Vec<String> = [db.as_ref().err(), arc.as_ref().err()]
            .into_iter()
            .flatten()
            .map(|e| e.to_string())
            .collect();
        let payload = json!({
            "degrade_retention": degrade_retention,
            "retention_ms": before_ms.abs_diff(now_ms),
            "db_gc": db.as_ref().ok().map(|r| json!({
                "freelist_before": r.freelist_before,
                "freelist_after": r.freelist_after,
                "bytes_reclaimed": r.bytes_reclaimed,
            })),
            "ledger_archive": arc.as_ref().ok().map(|r| json!({
                "segments_scanned": r.segments_scanned,
                "segments_archived": r.segments_archived,
                "bytes_freed": r.bytes_freed,
            })),
            "errors": errors,
        });
        let _ = self
            .store
            .ledger_append("db_gc", payload.as_object().unwrap().clone(), false);
        if degrade_retention {
            self.notify.dispatch(
                Category::Degraded,
                "hmcm self-monitor",
                "telemetry retention degraded to 7d; ledger maintenance ran",
            );
        }
    }

    /// Bead ww25: size-cap archive on its own track — runs even while
    /// a scan is in flight (gzip-move of closed segments only; the
    /// open segment and the scan's own appends are untouched because
    /// the store worker serializes them). No-op under the cap.
    ///
    /// A live backlog can be hundreds of segments: drain it in
    /// bounded store batches (4 segments per worker command) so no
    /// single command outlives the store reply budget or starves
    /// scan persistence queued behind the same worker. The loop stops
    /// as soon as a batch archives nothing (under cap, or only the
    /// open segment remains) or a batch fails.
    fn run_ledger_cap_archive(&self) {
        // 4 × ~64MiB gzip per batch stays comfortably inside the
        // store reply budget on a contended disk; the loop bound is
        // a fail-safe, not the expected path (399 segments ≈ 100
        // batches live).
        const CAP_BATCH_SEGMENTS: usize = 4;
        const CAP_MAX_BATCHES: usize = 200;
        let mut total_archived: u32 = 0;
        let mut total_freed: u64 = 0;
        let mut last_scanned: u32 = 0;
        for _ in 0..CAP_MAX_BATCHES {
            match self
                .store
                .ledger_archive_to_cap(LEDGER_ACTIVE_CAP_BYTES, CAP_BATCH_SEGMENTS)
            {
                Ok(r) => {
                    last_scanned = r.segments_scanned;
                    total_archived += r.segments_archived;
                    total_freed += r.bytes_freed;
                    if r.segments_archived == 0 {
                        break;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "ledger cap archive failed after {total_archived} segments: {e}"
                    );
                    return;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if total_archived > 0 {
            tracing::info!(
                segments_archived = total_archived,
                bytes_freed = total_freed,
                "ledger cap archive: active ledger bounded to cap"
            );
            let _ = self.store.ledger_append(
                "db_gc",
                json!({
                    "kind": "ledger_archive_cap",
                    "segments_scanned": last_scanned,
                    "segments_archived": total_archived,
                    "bytes_freed": total_freed,
                })
                .as_object()
                .unwrap()
                .clone(),
                false,
            );
        }
    }

    // -- scan pipeline -------------------------------------------------------

    /// Run one scan cycle: walk roots → classify → evidence → decide →
    /// plan. Serialized (one at a time) — the scheduler guarantees it.
    async fn run_scan(&self, kind: ScanKind, roots: Option<Vec<PathBuf>>, full: bool) {
        let cycle_id = {
            let mut s = self.shared.lock().unwrap();
            s.scheduler.scan_in_flight = true;
            s.cycles.issue()
        };
        let ctx = ScanCtx {
            shared: self.shared.clone(),
            store: std::mem::ManuallyDrop::new(self.store.clone()),
            reviews: self.reviews.clone(),
            clock: self.clock.clone(),
            // TimeoutFsOps: openat/getattrlist can block FOREVER on
            // TCC-protected dirs (launchd ctx) or dead mounts — bound
            // every read-only fs call so one bad path can't stall scan.
            fs: Arc::new(hmcm_macos::timeout_fs::TimeoutFsOps::with_denial_cache(
                self.pal.fs.clone(),
                Duration::from_secs(10),
                self.deny_cache.clone(),
            )),
            vol: self.pal.vol.clone(),
            // TimeoutProcOps: proc_pidinfo/proc_pidfdinfo resolve vnode
            // paths through the kernel and can pend forever on
            // TCC-protected paths or dead mounts — same stall class as
            // the fs openat hang, but OUTSIDE TimeoutFsOps coverage.
            proc: Arc::new(hmcm_macos::timeout_proc::TimeoutProcOps::new(
                self.pal.proc.clone(),
                Duration::from_secs(10),
            )),
            leases: self.leases.clone(),
            adapters: self.adapters.clone(),
            guardian: self.guardian.clone(),
            home: crate::paths::home_dir(),
            notify: self.notify.clone(),
            events: self.events.clone(),
            cycle_id,
            kind,
            roots: roots.unwrap_or_default(),
            full,
        };
        // Bead yrl diagnostics: cycle boundaries only (kind/result/
        // elapsed) — no roots, paths, or candidate data in os_log.
        let kind_str = kind.as_diag_str();
        hmcm_macos::notify::diag::scan_start(cycle_id, &kind_str);
        let scan_timer = hmcm_macos::notify::diag::Timer::start();
        let result = tokio::task::spawn_blocking(move || scan_cycle(ctx)).await;
        let ok = matches!(result, Ok(Ok(_)));
        let diag_result = match &result {
            Ok(Ok(_)) => "ok",
            Ok(Err(_)) => "error",
            Err(_) => "join_error",
        };
        hmcm_macos::notify::diag::scan_end(cycle_id, &kind_str, diag_result, scan_timer.elapsed());
        {
            let mut s = self.shared.lock().unwrap();
            // Bead kyrd: failures arm the exponential emission backoff.
            s.scheduler.scan_finished(ok, self.clock.mono_ms());
        }
        match result {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!("scan cycle {cycle_id} failed: {e}"),
            Err(e) => tracing::warn!("scan cycle {cycle_id} join error: {e}"),
        }
    }

    // -- reconcile sweep (§46) ----------------------------------------------

    /// §46 reconciliation sweep: walk admitted roots, update the sweep
    /// index, emit drift summary. Read-only — runs in every mode.
    ///
    /// 86p: on the boot pass only, roots with a warm non-empty index,
    /// matching fingerprint and NO FSEvents dirties reuse the index
    /// without a walk. Their verdicts are capped at REPORT_ONLY by
    /// `coverage.sweep_index_reused` until a real walk lands (fail-closed
    /// on stale derived state).
    ///
    /// 2ih: later passes reuse the same way for roots that are warm,
    /// clean under `sweep_dirty`, live-watched AND already walked this
    /// boot (`scheduler.sweep_validated`) — clean roots skip the ~2M-row
    /// walk entirely instead of re-fingerprinting every sweep.
    async fn run_reconcile_sweep(&self) {
        let sweep_started = std::time::Instant::now();
        let (roots, exclude_paths, store, clock, shared, boot_reuse) = {
            let mut s = self.shared.lock().unwrap();
            let boot_reuse = s.scheduler.sweep_reuse_attempted == 0;
            if boot_reuse {
                s.scheduler.sweep_reuse_attempted += 1;
            }
            (
                s.admitted_roots.clone(),
                s.exclude_roots.clone(),
                std::mem::ManuallyDrop::new(self.store.clone()),
                self.clock.clone(),
                self.shared.clone(),
                boot_reuse,
            )
        };
        let deny_cache = self.deny_cache.clone();
        let fs: Arc<dyn FsOps> = Arc::new(hmcm_macos::timeout_fs::TimeoutFsOps::with_denial_cache(
            self.pal.fs.clone(),
            Duration::from_secs(10),
            deny_cache,
        ));
        let res = tokio::task::spawn_blocking(move || {
            let mut report = json!({"roots": roots.len(), "rows": 0, "errors": 0});
            let sweep_roots: Vec<&PathBuf> = roots
                .iter()
                .filter(|r| !exclude_paths.iter().any(|x| r.starts_with(x)))
                .collect();
            // 2ih: consume pre-sweep dirty marks up front. Marks landing
            // mid-sweep stay live in `sweep_dirty`, so a change racing a
            // walk is re-swept next pass instead of being acked unseen.
            let (pre_entries, pre_dropped) = {
                let mut s = shared.lock().unwrap();
                s.sweep_dirty.take()
            };
            let pre_sweep_dirty: Vec<PathBuf> = pre_entries.clone();
            let pre_dirty = DirtyRoots::from_take(pre_entries, pre_dropped);
            // Steady-state reuse also needs a live fsevents watch and a
            // baseline walk this boot (snapshotted once; marks arriving
            // later only ever add walks, never remove them).
            let (validated, watched) = {
                let s = shared.lock().unwrap();
                (
                    s.scheduler.sweep_validated.clone(),
                    s.fsevents_watching.clone(),
                )
            };
            // One batched worker round trip replaces N serialized meta gets:
            // a slow read can no longer stall the scheduler per root (ilj).
            let keys: Vec<String> = sweep_roots
                .iter()
                .map(|r| format!("sweep_fp:{}", r.to_string_lossy()))
                .collect();
            let paths: Vec<PathBuf> = sweep_roots.iter().map(|r| (*r).clone()).collect();
            let warm = match store.meta_load_with_sweep_counts(&keys, &paths) {
                Ok(rep) => Some(sweep_reuse_decision_fn(
                    &paths,
                    &keys,
                    &rep.values,
                    &rep.counts,
                    &pre_dirty,
                )),
                Err(e) => {
                    tracing::warn!("sweep warm-index probe failed: {e} — walking all roots");
                    None
                }
            };
            let mut reused = BTreeSet::new();
            let mut clean_skipped = 0u64;
            let mut walked_ok: Vec<PathBuf> = Vec::new();
            let mut failed: Vec<PathBuf> = Vec::new();
            for (i, root) in sweep_roots.iter().enumerate() {
                let warm_hit = warm.as_ref().map(|w| w[i]).unwrap_or(false);
                if warm_hit {
                    // Live recheck catches marks that landed after the
                    // pre-sweep snapshot. The take() already consumed
                    // pre-sweep marks; mid-sweep marks stay live for the
                    // next pass and must also force a walk now.
                    let live_dirty = shared
                        .lock()
                        .map(|s| s.sweep_dirty.is_dirty(root))
                        .unwrap_or(true)
                        || pre_dropped
                        || pre_sweep_dirty
                            .iter()
                            .any(|d| d == *root || d.starts_with(root.as_path()));
                    if sweep_may_skip(live_dirty, boot_reuse, &validated, &watched, root) {
                        if boot_reuse {
                            reused.insert((*root).clone());
                        } else {
                            clean_skipped += 1;
                        }
                        continue;
                    }
                }
                // Streaming (sgv): rows are collected for the fingerprint
                // compare + sweep_replace_streaming below, which need the
                // whole row set; candidates themselves are never held.
                let mut rows: Vec<hmcm_store::rows::SweepIndexRow> = Vec::new();
                let wr = scan_root_batched(
                    fs.as_ref(),
                    None,
                    None, // no proc sweep for reconcile (cheaper; GAP: §46 wants proc evidence too)
                    root,
                    &WalkConfig {
                        collect_proc_refs: false,
                        exclude_paths: exclude_paths.clone(),
                        ..Default::default()
                    },
                    &*clock,
                    |c| {
                        let Some(fp) = c.walk.fingerprint.as_ref() else {
                            return;
                        };
                        let Some(id) = fp.identity else { return };
                        rows.push(hmcm_store::rows::SweepIndexRow {
                            root: (*root).clone(),
                            dev: id.dev,
                            ino: id.ino,
                            file_id: fp.link_id.unwrap_or(id.ino),
                            path: c.walk.canonical.to_path_buf(),
                            kind: format!("{:?}", c.walk.kind),
                            size_bytes: c.walk.size_bytes,
                            mtime_ns: fp.mtime_ns,
                            nlink: 0, // GAP: nlink not on CandidateWalk
                            fs_flags: c.walk.fs_flags.bits(),
                        });
                    },
                );
                match wr {
                    // 2ih fix: a budget-truncated walk must not earn
                    // validation — its skipped subtrees were never indexed,
                    // and an unchanged fingerprint would freeze the partial
                    // index forever. Treat stop/budget-skips as failure.
                    Ok(w) if walk_truncated(&w.stats) => {
                        report["errors"] = json!(report["errors"].as_u64().unwrap_or(0) + 1);
                        tracing::warn!(
                            root = %root.display(),
                            stop = ?w.stats.stop,
                            entries_seen = w.stats.entries_seen,
                            skipped_dirs = w.stats.budget_skipped_dirs,
                            dir_entry_capped = w.stats.dir_entry_capped,
                            scan_errors = w.stats.scan_errors,
                            fd_escapes = w.stats.fd_escapes,
                            "reconcile sweep incomplete; root not validated"
                        );
                        failed.push((*root).clone());
                    }
                    Ok(_w) => {
                        let n = rows.len() as u64;
                        // umi: skip the DELETE+INSERT rewrite when the row
                        // set is unchanged — sweep_index is derived state,
                        // and a full rewrite costs ~300-500MB of WAL +
                        // checkpoint writeback per root per sweep, enough
                        // to trip macOS's 2GB/day dirty-bytes kill.
                        let fp = sweep_rows_fingerprint(&rows);
                        let key = format!("sweep_fp:{}", root.to_string_lossy());
                        let unchanged =
                            store.meta_get(&key).ok().flatten().as_deref() == Some(fp.as_str());
                        if unchanged {
                            report["skipped_unchanged"] =
                                json!(report["skipped_unchanged"].as_u64().unwrap_or(0) + n);
                            walked_ok.push((*root).clone());
                        } else {
                            // Only record the fingerprint on success — a
                            // partial sweep_replace must not mark the row
                            // set as persisted.
                            if store.sweep_replace_streaming(root, rows).is_ok() {
                                let _ = store.meta_set(&key, &fp);
                                report["rows"] = json!(report["rows"].as_u64().unwrap_or(0) + n);
                                walked_ok.push((*root).clone());
                            } else {
                                report["errors"] =
                                    json!(report["errors"].as_u64().unwrap_or(0) + 1);
                                failed.push((*root).clone());
                            }
                        }
                    }
                    Err(e) => {
                        report["errors"] = json!(report["errors"].as_u64().unwrap_or(0) + 1);
                        tracing::warn!("sweep {} failed: {e}", root.display());
                        failed.push((*root).clone());
                    }
                }
            }
            // Fold outcomes back under one lock: walked roots earn
            // steady-state reuse; failed roots re-dirty (drop flags
            // preserved) so the next sweep retries the walk instead of
            // trusting a possibly-partial index.
            {
                let mut s = shared.lock().unwrap();
                for r in &walked_ok {
                    s.scheduler.sweep_validated.insert(r.clone());
                }
                for r in &failed {
                    s.scheduler.sweep_validated.remove(r);
                    s.sweep_dirty.mark(r.clone(), pre_dropped);
                }
            }
            report["index_reused_roots"] = json!(reused.len());
            report["reused_roots"] = serde_json::to_value(&reused).unwrap_or(Value::Null);
            report["clean_skipped_roots"] = json!(clean_skipped);
            report["elapsed_ms"] = json!(sweep_started.elapsed().as_millis() as u64);
            report
        })
        .await;
        match res {
            Ok(mut rep) => {
                // Publish reuse before ledger append so a scan tick on a
                // later loop iteration sees the fail-closed ceiling.
                if let Some(roots) = rep.as_object_mut().and_then(|o| o.remove("reused_roots")) {
                    if let Ok(set) = serde_json::from_value::<BTreeSet<PathBuf>>(roots) {
                        let mut s = self.shared.lock().unwrap();
                        s.scheduler.index_reused_roots = set;
                    }
                }
                let mut m = Map::new();
                m.insert("report".into(), rep);
                m.insert("ts".into(), json!(self.clock.wall().as_millis()));
                let _ = self.store.ledger_append("reconcile_sweep", m, false);
            }
            Err(e) => tracing::warn!("sweep task join: {e}"),
        }
    }

    // -- quarantine purge pass ------------------------------------------------

    /// Periodic purge maintenance: iterate quarantined entries, run the
    /// §8.3 gate chain per entry. Mode-gated (Purge capability).
    async fn run_purge_pass(&self) {
        let mode = self.shared.lock().unwrap().policy.mode();
        if !scheduler::mode_allows(mode, Capability::Purge) {
            return;
        }
        let qsvc = self.qsvc.clone();
        let leases = self.leases.clone();
        let shared = self.shared.clone();
        let pressure = pressure_level_from_snapshot(&shared);
        let _ = tokio::task::spawn_blocking(move || {
            // Snapshot active lease paths once — no mutex held across fs.
            let lease_snap = leases.lock().ok().map(|m| LeaseCheckSnapshot {
                paths: m
                    .all_entries()
                    .into_iter()
                    .filter(|e| {
                        e.state != hmcm_core::LeaseState::Released
                            && e.state != hmcm_core::LeaseState::Expired
                    })
                    .map(|e| e.lease.path)
                    .collect(),
            });
            let view = shared.lock().ok().map(|s| s.policy.policy_view());
            let pol_check = view.map(|v| PolicyCheckAdapter { view: v });

            let entries = match qsvc.list(Some("quarantined")) {
                Ok(v) => v,
                Err(_) => return,
            };
            let mut purged = 0u64;
            let mut deferred = 0u64;
            let mut cycle_bytes = 0u64;
            for e in entries.iter().take(64) {
                let id = e.get("id").and_then(Value::as_str).unwrap_or("");
                if id.is_empty() {
                    continue;
                }
                let bytes = e.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                match qsvc.purge(
                    id,
                    lease_snap
                        .as_ref()
                        .map(|l| l as &dyn hmcm_quarantine::purge::LeaseCheck),
                    pol_check
                        .as_ref()
                        .map(|p| p as &dyn hmcm_quarantine::purge::PolicyCheck),
                    pressure,
                    cycle_bytes,
                ) {
                    Ok(v) => {
                        // Only bytes actually purged count toward the
                        // per-cycle cap; deferred entries freed nothing.
                        if v.get("result").and_then(Value::as_str) == Some("purged") {
                            cycle_bytes = cycle_bytes.saturating_add(bytes);
                            purged += 1;
                        } else {
                            deferred += 1;
                        }
                    }
                    Err(_) => deferred += 1,
                }
            }
            let mut m = Map::new();
            m.insert("attempted".into(), json!(entries.len().min(64)));
            m.insert("purged".into(), json!(purged));
            m.insert("deferred".into(), json!(deferred));
            let _ = qsvc.store.ledger_append("quarantine_purge_sweep", m, false);
        })
        .await;
    }

    // -- post-op verification + regret (bead 4m5) -----------------------------

    /// Resolve due verification points (+30s/+60s/+5m), append resolved
    /// `verification` records, and feed outcomes into RegretTracker +
    /// `regret_event` ledger records. The O(ledger) scan runs lock-free;
    /// `shared` is held only for the in-memory tracker fold (bead ngx6 —
    /// the old code held it across the whole scan and stalled IPC +
    /// FSEvents for minutes on a multi-GB ledger).
    async fn run_verify_pass(&self) -> hmcm::verify_pass::VerifyPassReport {
        let fs = self.pal.fs.clone();
        let store = self.store.clone();
        let clock = self.clock.clone();
        let shared = self.shared.clone();
        let full_scan = self.verify_full_scan_mono.clone();
        let force = self.verify_force_full_scan.clone();
        let flight = self.verify_in_flight.clone();
        tokio::task::spawn_blocking(move || {
            verify_pass_blocking(
                &fs,
                &store,
                clock.as_ref(),
                &shared,
                full_scan.as_ref(),
                force.as_ref(),
                flight.as_ref(),
            )
        })
        .await
        .unwrap_or_default()
    }

    // -- background review workers -------------------------------------------

    /// Bead a8i: block on the review queue condvar, then run the exact
    /// same budget checks + batch dispatch as the IPC path — just off
    /// the scan blocking thread. One worker per configured slot gives
    /// the daemon-wide bound; each batch's per-request fanout is bounded
    /// again by `max_concurrency` inside `run_quorum_concurrent`. The
    /// daemon-wide `review_in_flight` counter is only touched by the IPC
    /// path, since workers cannot exceed their own slot count.
    fn review_worker_loop(&self) {
        while let Some(job) = self.reviews.pop() {
            self.run_auto_review_job(job);
            self.reviews.finish();
        }
    }

    fn run_auto_review_job(&self, job: ReviewJob) {
        let cfg = self.guardian.review.clone();
        if !cfg.enabled || job.gathered.is_empty() {
            return;
        }
        let now = job.now;
        let (day_start_ms, today) = {
            let ms = now.as_millis();
            (utc_day(ms) * 86_400_000, utc_day(ms))
        };
        // ponytail: the per-cycle 16-candidate ceiling stays at enqueue;
        // add batch coalescing if scans ever outpace the review workers.
        let max_cycles = cfg.max_cycles_per_day;
        if max_cycles == 0 {
            tracing::debug!("auto-review: cycle budget is 0 — deferred");
            return;
        }
        let used_cycles = match self
            .store
            .review_requests_count_since(day_start_ms, day_start_ms + 86_400_000)
        {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!("auto-review: budget check failed (deferred): {e}");
                return;
            }
        };
        let need = job.gathered.len() as u64;
        if used_cycles.saturating_add(need) > max_cycles {
            tracing::debug!(
                "auto-review: cycle budget exhausted ({used_cycles}+{need} > {max_cycles}) — deferred"
            );
            return;
        }
        let used_tokens = match review_tokens_today_load(&self.store, today) {
            Ok(n) => n,
            Err(e) => {
                // Bead 0ho: unreadable token ledger ⇒ fail closed (defer),
                // never assume 0 spent.
                tracing::warn!("auto-review: {e} — deferred");
                return;
            }
        };
        if cfg.max_tokens_per_day > 0 && used_tokens >= cfg.max_tokens_per_day {
            tracing::debug!("auto-review: token budget exhausted — deferred");
            return;
        }
        {
            let mut s = self.shared.lock().unwrap();
            if s.review_token_day != today {
                s.review_token_day = today;
                s.review_tokens_today = used_tokens;
            }
        }
        let policy_version = self.shared.lock().unwrap().policy.policy_version();
        match dispatch_review_batch(
            &self.store,
            &self.shared,
            &cfg,
            &job.gathered,
            &policy_version,
            now,
            used_tokens,
            today,
        ) {
            Ok(reports) => {
                tracing::info!("auto-review: dispatched {} review(s)", reports.len());
            }
            Err(e) => {
                tracing::warn!("auto-review: dispatch failed (deferred): {e}");
            }
        }
    }

    // -- shutdown ------------------------------------------------------------

    /// SHUTDOWN_ORDER: stop_accept (serve returned) → drain reviews →
    /// drain_exec → flush_ledger → bootout → exit.
    async fn shutdown_sequence(&self) {
        // Bead yrl: shutdown boundaries in unified log so a wedged
        // drain is visible after the process is gone.
        hmcm_macos::notify::diag::shutdown_phase("begin");
        hmcm_macos::notify::diag::shutdown_phase("stop_accept");
        // Bead a8i: refuse new queue entries; workers drain accepted jobs
        // (each CLI call is bounded) before the store worker shuts down.
        self.reviews.stop();
        let workers = std::mem::take(&mut *self.review_workers.lock().unwrap());
        for w in workers {
            let _ = tokio::task::spawn_blocking(move || w.join()).await;
        }
        hmcm_macos::notify::diag::shutdown_phase("drain_reviews");
        tracing::info!(
            "shutdown: draining exec worker (≤{}s)",
            self.cfg.shutdown_timeout.as_secs()
        );
        hmcm_macos::notify::diag::shutdown_phase("drain_exec");
        for s in self.fsevents.lock().unwrap().drain(..) {
            s.stop();
        }
        // Drain exec ≤ shutdown_timeout — ExecWorker::shutdown joins the
        // thread; the worker's own drain deadline is 30s (§24.1). Wrapped
        // in a timeout so a wedged op can't hold shutdown past ExitTimeOut.
        let exec = self.exec.lock().unwrap().take();
        if let Some(w) = exec {
            let timeout = self.cfg.shutdown_timeout;
            let _ =
                tokio::time::timeout(timeout, tokio::task::spawn_blocking(move || w.shutdown()))
                    .await;
        }
        hmcm_macos::notify::diag::shutdown_phase("flush_ledger");
        // Flush ledger + join store worker.
        self.store.shutdown();
        // Bootout self — KeepAlive=true would respawn a plain exit(0).
        let target = hmcm_macos::launchd::daemon_target();
        match hmcm_macos::launchd::bootout(&target) {
            Ok(out) if out.success() => tracing::info!("bootout {target} ok"),
            Ok(out) => {
                tracing::debug!(stderr = %out.stderr, "bootout nonzero (likely not launchd-managed)")
            }
            Err(e) => tracing::debug!("bootout: {e}"),
        }
        hmcm_macos::notify::diag::shutdown_phase("bootout");
        hmcm_macos::notify::diag::shutdown_phase("complete");
    }
}

// ---------------------------------------------------------------------------
// Scan cycle — the blocking half. Runs on spawn_blocking; touches shared
// state only for short locked sections (cycle accept + result publish).
// ---------------------------------------------------------------------------

/// Order-independent fingerprint of a sweep_index row set (umi).
/// Combines per-row hashes commutatively (sum + xor) plus the row count,
/// so walk order doesn't matter. Stored in `meta` per root; an unchanged
/// fingerprint lets reconcile sweeps skip the full DELETE+INSERT rewrite.
/// 86p/2ih: decide which roots can reuse the persisted sweep_index.
/// Pure over a batched `(fingerprint, row_count)` snapshot and the dirty
/// set — no store calls, no clock, no I/O. Reuse is denied when the index
/// is empty/never fingerprinted, or FSEvents reported ANY change/drop.
fn sweep_reuse_decision_fn(
    roots: &[PathBuf],
    keys: &[String],
    values: &[Option<String>],
    counts: &[u64],
    dirty: &DirtyRoots,
) -> Vec<bool> {
    roots
        .iter()
        .enumerate()
        .map(|(i, root)| {
            counts.get(i).copied().unwrap_or(0) > 0
                && values.get(i).and_then(|v| v.as_deref()).is_some()
                && keys.get(i).is_some()
                && !dirty.is_dirty(root)
        })
        .collect()
}

/// 2ih: may a warm root skip its walk entirely? The boot pass reuses
/// freely (its verdicts stay REPORT_ONLY-capped, 86p). Later passes
/// additionally require a live FSEvents watch AND a baseline walk this
/// boot — FSEvents starts "now", so a persisted index predating this
/// process is unproven until one real walk lands.
/// True when a sweep walk was budget-truncated: skipped subtrees were
/// never indexed, so the root must not earn `sweep_validated` (2ih fix).
fn walk_truncated(stats: &hmcm_scan::walkfd::WalkStats) -> bool {
    stats.stop.is_some()
        || stats.budget_skipped_dirs > 0
        || stats.dir_entry_capped > 0
        || stats.scan_errors > 0
        || stats.fd_escapes > 0
}

fn sweep_may_skip(
    live_dirty: bool,
    boot_pass: bool,
    validated: &BTreeSet<PathBuf>,
    watched: &BTreeSet<PathBuf>,
    root: &Path,
) -> bool {
    !live_dirty && (boot_pass || (validated.contains(root) && watched.contains(root)))
}

fn sweep_rows_fingerprint(rows: &[hmcm_store::rows::SweepIndexRow]) -> String {
    use std::collections::hash_map::DefaultHasher;
    let mut sum = 0u64;
    let mut xr = 0u64;
    for r in rows {
        let mut h = DefaultHasher::new();
        r.dev.hash(&mut h);
        r.ino.hash(&mut h);
        r.file_id.hash(&mut h);
        r.path.to_string_lossy().hash(&mut h);
        r.kind.hash(&mut h);
        r.size_bytes.hash(&mut h);
        // ponytail: mtime_ns deliberately excluded — a touched-but-
        // unchanged file (active logs/caches) must not force a full
        // root rewrite (~100s MB WAL, bead umi driver). The derived
        // index may carry a stale mtime until the next changed sweep;
        // identity/size/flags drift still rewrites.
        r.fs_flags.hash(&mut h);
        let v = h.finish();
        sum = sum.wrapping_add(v);
        xr ^= v;
    }
    format!("{}:{:016x}:{:016x}", rows.len(), sum, xr)
}

/// Build one root's scoped open-file views (DecisionCtx index + a
/// refs_touching sweep) from the cycle-wide deduped index. Extracted
/// for the streaming sink, which builds these lazily on the first
/// candidate of each root (after the meta hook folded this root's
/// sweep in). Semantics match the old inline block exactly.
fn build_root_scoped(
    all_open_files: &[ProcPathRef],
    root_canon: &Path,
    pids_seen: u32,
    pids_denied: u32,
    fd_completed: bool,
    region_completed: bool,
) -> (
    Vec<ProcPathRef>,
    Arc<hmcm_scan::veto::OpenFilesIndex>,
    ProcSweep,
) {
    let decision_open_files: Vec<ProcPathRef> = all_open_files
        .iter()
        .filter(|r| {
            let p = r.canonical.as_ref().unwrap_or(&r.path);
            p.starts_with(root_canon)
        })
        .cloned()
        .collect();
    let open_files_index = Arc::new(hmcm_scan::veto::OpenFilesIndex::from_refs(
        &decision_open_files,
    ));
    let mut root_proc = ProcSweep {
        refs: decision_open_files.clone(),
        index: HashMap::new(),
        pids_seen,
        pids_denied,
        fd_sweep_completed: fd_completed,
        region_sweep_completed: region_completed,
    };
    for (i, r) in root_proc.refs.iter().enumerate() {
        if r.dev != 0 || r.ino != 0 {
            root_proc
                .index
                .entry((r.dev, r.ino))
                .or_default()
                .push(i as u32);
        }
    }
    (decision_open_files, open_files_index, root_proc)
}

fn scan_cycle(ctx: ScanCtx) -> Result<Value, String> {
    let collected_at = ctx.clock.wall();
    let now_mono = ctx.clock.mono_ms();
    let guardian = &ctx.guardian;

    // Roots: explicit (scan_now) else admitted. Canonicalized, then
    // filtered against exclude_roots — a root nested under a never-touch
    // path is skipped entirely (bead wse).
    let (roots, exclude_paths) = {
        let mut s = ctx.shared.lock().unwrap();
        let base = if ctx.roots.is_empty() {
            s.admitted_roots.clone()
        } else {
            ctx.roots.clone()
        };
        let exclude_paths = s.exclude_roots.clone();
        // consume dirty set for coverage bookkeeping
        let (dirty, dropped) = s.dirty.take();
        let _ = dirty;
        let _ = dropped;
        let roots: Vec<PathBuf> = base
            .iter()
            .map(|r| r.canonicalize().unwrap_or_else(|_| r.clone()))
            .filter(|r| !exclude_paths.iter().any(|x| r.starts_with(x)))
            .collect();
        (roots, exclude_paths)
    };

    let classifier = ctx.adapters.classifier();
    let policy_snap = {
        let s = ctx.shared.lock().unwrap();
        s.policy.snapshot()
    };
    let policy_view: Arc<dyn PolicyView> = Arc::new(policy_snap.clone());
    let policy_version = policy_snap.policy_version.clone();
    let mode = policy_snap.mode;
    let suspended = policy_snap.suspended_categories.clone();
    let (tcc_fda, tcc_folders_denied) = {
        let s = ctx.shared.lock().unwrap();
        (s.tcc_fda, s.tcc_folders_denied.clone())
    };

    // Lease table snapshot (core Lease list) for DecisionCtx.
    let lease_index: Vec<Lease> = ctx
        .leases
        .lock()
        .map(|m| {
            m.all_entries()
                .into_iter()
                .filter(|e| e.state != hmcm_core::LeaseState::Released)
                .map(|e| e.lease)
                .collect()
        })
        .unwrap_or_default();

    // Open-file cache snapshot (refreshed below from this walk's proc
    // sweep when collect_proc_refs is on).
    let open_files_seed: Vec<ProcPathRef> = {
        let s = ctx.shared.lock().unwrap();
        s.open_files.clone()
    };
    let plan_refs: HashSet<PathBuf> = {
        let s = ctx.shared.lock().unwrap();
        s.plan_referenced.clone()
    };

    let walk_cfg = WalkConfig {
        max_depth: guardian.scan.max_depth.min(u32::MAX as u64) as u32,
        max_entries_per_dir: guardian.scan.max_entries_per_dir as usize,
        max_entries_total: guardian.scan.max_walk_entries_per_pass,
        fd_budget: guardian.scan.fd_budget as usize,
        collect_proc_refs: true,
        exclude_paths: exclude_paths.clone(),
        ..Default::default()
    };
    let stowaway_cfg = StowawayConfig {
        max_entries: guardian.scan.stowaway_budget_entries.max(1),
        max_depth: guardian.scan.stowaway_max_depth.min(u32::MAX as u64) as u32,
        ..Default::default()
    };

    let mut coverage = Coverage {
        fd_sweep_completed: true,
        region_sweep_completed: true,
        fsevents_dropped: false, // set below if dirty.take() reported drops
        tcc: TccCoverage {
            fda: tcc_fda,
            folders_denied: tcc_folders_denied,
        },
        scan_completed_at: collected_at,
        ..Default::default()
    };
    // Re-read drop flag: dirty.take() above consumed it — capture BEFORE
    // take next cycle. Simplification: read current flag state (take()
    // cleared it; the flag ALSO feeds sweep_due which already ran).
    coverage.fsevents_dropped = ctx.shared.lock().map(|s| s.dirty.dropped).unwrap_or(false);
    // Report-only /Volumes observation — counted for coverage honesty,
    // never added to `roots`. Unknown size is a gap, not a zero-byte drive.
    let vol_observed: Vec<PathBuf> = if ctx.guardian.scan.observe_external_volumes {
        ctx.vol
            .mounts()
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.path)
            .filter(|p| {
                p.parent() == Some(std::path::Path::new("/Volumes")) && !p.starts_with(&ctx.home)
            })
            .collect()
    } else {
        Vec::new()
    };
    coverage.external_volumes_observed = vol_observed.len() as u32;
    // 86p: fail-closed ceiling for roots whose boot sweep reused the
    // persisted index without walking. Cleared once a real walk lands.
    coverage.index_reused_roots = {
        let s = ctx.shared.lock().unwrap();
        s.scheduler
            .index_reused_roots
            .iter()
            .filter(|r| roots.iter().any(|root| root.starts_with(r)))
            .cloned()
            .collect()
    };

    // Dedupe proc refs across roots (the proc sweep is system-wide and
    // identical per scan_root call) and hard-cap — `open_files_intersect`
    // is O(refs) per candidate, so an unbounded system-wide index turns
    // decide() quadratic (observed: minutes on a 2-file smoke scan).
    let mut seen_refs: HashSet<(u32, PathBuf)> = HashSet::new();
    let mut all_open_files: Vec<ProcPathRef> = Vec::new();
    for r in open_files_seed {
        let key = (r.pid, r.canonical.clone().unwrap_or_else(|| r.path.clone()));
        if seen_refs.insert(key) {
            all_open_files.push(r);
        }
    }
    // Bead aij: remember whether the 50k cap dropped evidence.
    let open_files_truncated = all_open_files.len() > 50_000;
    all_open_files.truncate(50_000);
    // sgv: do NOT retain one EvidenceBundle+Verdict per candidate — a
    // 1.1M-entry root would pin >1GB until post-loop persistence. Ledger
    // payloads are built inline post-decide and flushed to the store in
    // bounded chunks (one store cmd / fsync / txn per chunk; fail closed
    // on error; staleness checked via read-only Cycles::accept); evidence
    // JSON goes to a 4096-capped deque
    // replicating the old s.evidence tail-batch semantics exactly.
    const PERSIST_CHUNK: usize = 8192;
    let mut pending_ledger: Vec<(
        Map<String, Value>,
        hmcm_store::rows::DecisionRow,
        Map<String, Value>,
    )> = Vec::with_capacity(PERSIST_CHUNK);
    // Fail closed: a failed chunk aborts the scan instead of silently
    // dropping records; the tail flush rechecks staleness first.
    let flush_pending = |pending: &mut Vec<(
        Map<String, Value>,
        hmcm_store::rows::DecisionRow,
        Map<String, Value>,
    )>|
     -> Result<(), String> {
        if pending.is_empty() {
            return Ok(());
        }
        let mut ledger = Vec::with_capacity(pending.len() * 2);
        let mut rows = Vec::with_capacity(pending.len());
        for (c, d, m) in pending.drain(..) {
            ledger.push(("candidate".to_string(), c, false));
            rows.push(d);
            ledger.push(("decision".to_string(), m, true));
        }
        ctx.store
            .scan_persist_chunk(ledger, rows)
            .map_err(|e| format!("scan persistence failed: {e}"))
    };
    let mut veto_hist: BTreeMap<String, u64> = BTreeMap::new();
    let mut candidates_total = 0u64;
    // Bead vmtk part 2: per-cycle aggregates over ALL candidates (written
    // into the `scan_cycle` record) so bulk skips no longer need
    // individual candidate/decision records. `decision_histogram` keys are
    // `"<tier>/<action>"` where action mirrors the DecisionRow action
    // ("plan" iff safe_eligible, else "skip") — the histogram total IS the
    // cycle's decision count, which the Phase-1 soak gate sums.
    let mut decision_hist: BTreeMap<String, u64> = BTreeMap::new();
    let mut skip_reason_hist: BTreeMap<String, u64> = BTreeMap::new();
    let mut skipped_bytes_total = 0u64;
    // Evidence-cache simulation: ev_len mirrors s.evidence.len() (prior
    // cycles included); ev_deque holds the post-last-clear tail batch.
    let evidence_len0 = ctx.shared.lock().map(|s| s.evidence.len()).unwrap_or(0);
    let mut ev_len = evidence_len0;
    let mut ev_cleared = false;
    let mut ev_deque: std::collections::VecDeque<(String, Value)> =
        std::collections::VecDeque::with_capacity(4096);
    // 54y step 2: (bundle, verdict) clones for review dispatch + the
    // plan consumption gate, published beside ev_deque under the same
    // 4096 cap. Zero cost when no class requires review (still cloned —
    // bounded, and only for candidates carrying a verdict).
    let mut rev_deque: std::collections::VecDeque<(
        String,
        hmcm_core::EvidenceBundle,
        Verdict,
        hmcm_scan::veto::ClassAssessment,
    )> = std::collections::VecDeque::with_capacity(4096);
    let mut skipped: Vec<SkippedItem> = Vec::new();
    let mut plan_items: Vec<PlanItem> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut proc_seen = 0u64;
    let mut entries_seen_total = 0u64;

    // The proc sweep is system-wide — identical for every root (bead
    // 2jd). Run it once per cycle on the first successfully scanned
    // root; later roots skip it and inherit its coverage flags (the
    // sweep DID complete this cycle — reporting false would fail SI-6
    // closed on a sweep that actually ran).
    // Bead 5vh: targeted region probes for the ProcessUsing veto. One
    // budget per cycle (shared clone = shared counter); the live-pid
    // list and the bounded ProcOps are filled by the first root's meta
    // hook (same sweep that feeds open_files) and shared by every
    // candidate ctx below. Until then probes stay off (fd evidence only).
    let region_budget_probe = hmcm_scan::veto::RegionCheckBudget::default();
    let mut region_proc_probe: Option<Arc<dyn ProcOps>> = None;
    let mut live_procs_probe: Vec<hmcm_core::traits::ProcInfo> = Vec::new();
    let mut sweep_once: Option<(bool, bool)> = None; // (fd_ok, region_ok)
                                                     // Streaming abort: set when a persist fails or the cycle goes stale
                                                     // mid-root; the sink then drains the rest of the tree without
                                                     // processing. Checked after each root's walk (and returned as Err).
    let mut abort_cycle: Option<String> = None;
    let mut root_walked: HashMap<PathBuf, bool> = HashMap::new();
    for root in &roots {
        let mut wcfg = walk_cfg.clone();
        if sweep_once.is_some() {
            wcfg.collect_proc_refs = false;
        }
        // Streaming (sgv): candidates arrive in bounded batches via the
        // sink below; the meta hook runs after this root's walk + proc
        // sweep but BEFORE the first candidate, folding coverage and the
        // open-file index first — the per-candidate evidence/decide code
        // reads both. `root_walked` is marked inside the hook; a hook that
        // never runs means the walk failed before any emission.
        let root_for_walk = root.clone();
        // The Meta event folds this root's coverage + open-file refs
        // before the first candidate (see the sink below); snapshot
        // vars are filled by the meta handler inside the sink closure.
        let mut root_canon_snap = PathBuf::new();
        let mut root_pids_seen = 0u32;
        let mut root_pids_denied = 0u32;
        let mut root_sched_fds = false;
        let mut root_sched_regions = false;
        let root_for_meta = (*root).clone();
        struct SinkState {
            stop: bool,
            first_for_root: bool,
        }
        let mut sink_state = SinkState {
            stop: false,
            first_for_root: true,
        };
        let mut scoped: Option<(
            Vec<ProcPathRef>,
            Arc<hmcm_scan::veto::OpenFilesIndex>,
            ProcSweep,
        )> = None;
        let handle_event = |ev: StreamEvent| {
            // Meta first: fold coverage + open-file refs, then abridge
            // the sweep (keep only the first root's full sweep), then
            // snapshot this root's scoped counters. Same order as the
            // old post-scan_root block: merge, inherit flags, scope.
            if let StreamEvent::Meta(meta) = ev {
                // Only a COMPLETE walk clears the reuse ceiling: a
                // budget-truncated walk leaves index_reused_roots armed
                // (fail-closed, mirroring the reconcile path).
                if !walk_truncated(&meta.stats) {
                    root_walked.insert(root_for_meta.clone(), true);
                }
                // Later roots ran with collect_proc_refs=false (empty
                // own sweep): old code overwrote wr flags with the first
                // sweep's BEFORE merging, so coverage folds inherited
                // flags and zero pids — replicate exactly.
                let (fold_fd, fold_region, fold_seen, fold_denied) = match sweep_once {
                    Some((fd_ok, region_ok)) => (fd_ok, region_ok, 0, 0),
                    None => (
                        meta.fd_sweep_completed,
                        meta.proc.region_sweep_completed,
                        meta.proc.pids_seen,
                        meta.proc.pids_denied,
                    ),
                };
                coverage.fd_sweep_completed &= fold_fd;
                coverage.region_sweep_completed &= fold_region;
                coverage.pids_seen = coverage.pids_seen.saturating_add(fold_seen);
                coverage.pids_denied = coverage.pids_denied.saturating_add(fold_denied);
                // Fold EVERY truncation signal (stop, dir-entry cap,
                // fd escapes) so clean_for_safe mirrors walk_truncated
                // on the scan path too — partial walks never certify SAFE.
                let trunc_extra = u64::from(meta.stats.stop.is_some())
                    + meta.stats.dir_entry_capped
                    + meta.stats.fd_escapes;
                coverage.subtrees_skipped_budget = coverage.subtrees_skipped_budget.saturating_add(
                    meta.stats
                        .budget_skipped_dirs
                        .saturating_add(trunc_extra)
                        .min(u32::MAX as u64) as u32,
                );
                coverage.subtrees_scan_error = coverage
                    .subtrees_scan_error
                    .saturating_add(meta.stats.scan_errors.min(u32::MAX as u64) as u32);
                if !meta.root_canonical.as_os_str().is_empty()
                    && !coverage
                        .roots_covered
                        .iter()
                        .any(|r| r.as_path() == meta.root_canonical.as_path())
                {
                    coverage.roots_covered.push(meta.root_canonical.clone());
                }
                entries_seen_total = entries_seen_total.saturating_add(meta.stats.entries_seen);
                proc_seen = proc_seen.saturating_add(meta.proc.refs.len() as u64);
                for r in meta.proc.refs.iter() {
                    // Break at the cap BEFORE inserting (old semantics:
                    // the 50k-th insert filled the vec, later refs were
                    // never seen) — check before the dedup insert.
                    if all_open_files.len() >= 50_000 {
                        break;
                    }
                    let key = (r.pid, r.canonical.clone().unwrap_or_else(|| r.path.clone()));
                    if seen_refs.insert(key) {
                        all_open_files.push(r.clone());
                    }
                }
                if sweep_once.is_none() {
                    sweep_once = Some((meta.fd_sweep_completed, meta.proc.region_sweep_completed));
                    // Bead 5vh: arm targeted region probes from this
                    // sweep — live pids are the distinct pids in the
                    // refs (denied/zombie rows never reach refs) plus
                    // the bounded ProcOps the walker used. One extra
                    // list_processes call per cycle documents the full
                    // live set so holders with NO fd/region refs at all
                    // are still probed.
                    region_proc_probe = Some(ctx.proc.clone());
                    let mut seen_pids: HashSet<u32> = HashSet::new();
                    live_procs_probe = meta
                        .proc
                        .refs
                        .iter()
                        .filter(|r| seen_pids.insert(r.pid))
                        .map(|r| hmcm_core::traits::ProcInfo {
                            pid: r.pid,
                            ppid: 0,
                            uid: 0,
                            comm: String::new(),
                            start_time_ns: 0,
                            boot_uuid: None,
                            denied: false,
                            zombie: false,
                        })
                        .collect();
                    if let Ok(rows) = ctx.proc.list_processes() {
                        let mut by_pid: HashMap<u32, hmcm_core::traits::ProcInfo> =
                            live_procs_probe
                                .iter()
                                .map(|p| (p.pid, p.clone()))
                                .collect();
                        for row in rows {
                            by_pid.entry(row.pid).or_insert(row);
                        }
                        live_procs_probe = by_pid.into_values().collect();
                    }
                }
                // Scope snapshot: for later roots the scoped sweep
                // carries the INHERITED flags and zero pids (old code
                // overwrote wr.proc flags before scoping).
                root_sched_fds = fold_fd;
                root_sched_regions = fold_region;
                root_pids_seen = fold_seen;
                root_pids_denied = fold_denied;
                root_canon_snap = meta.root_canonical.clone();
            } else {
                let cand = match ev {
                    StreamEvent::Candidate(c) => c,
                    StreamEvent::Meta(_) => unreachable!(),
                };
                if sink_state.stop {
                    return;
                }
                if sink_state.first_for_root {
                    sink_state.first_for_root = false;
                    scoped = Some(build_root_scoped(
                        &all_open_files,
                        &root_canon_snap,
                        root_pids_seen,
                        root_pids_denied,
                        root_sched_fds,
                        root_sched_regions,
                    ));
                }
                let (decision_open_files, open_files_index, root_proc) = scoped.as_ref().unwrap();
                // ---- classify (two-pass when descendant audit needed) -------
                let age_days = cand
                    .walk
                    .newest_file_mtime
                    .map(|t| collected_at.days_since(t).max(0.0));
                let mut classification =
                    classifier.classify(&cand.classify_input(&ctx.home, "macos", age_days, None));
                if classification.requires_descendant_audit() {
                    // GAP: bounded std::fs audit (no fd-relative subtree API
                    // exported yet); fs_flags unavailable → empty.
                    let report = audit_candidate_tree(
                        &cand.walk.canonical,
                        &classifier,
                        &ctx.home,
                        guardian.classify.descendant_audit_max_entries.max(1),
                    );
                    classification = classifier.classify(&cand.classify_input(
                        &ctx.home,
                        "macos",
                        age_days,
                        Some(report),
                    ));
                }

                // ---- stowaway scan (sacred markers inside the tree) ---------
                // Runs the real fd-relative walk; budgeted + fail-closed.
                // Only for dir candidates the classifier calls Candidate —
                // Protected/ReportOnly/Unknown never reach mutation paths.
                let stowaway = if classification.outcome == ClassOutcome::Candidate
                    && cand.walk.kind == EntryKind::Dir
                {
                    let prov = |e: &AuditEntry| {
                        audit_provenance(e, &cand.walk.canonical, &classifier, &ctx.home)
                    };
                    match stowaway::stowaway_scan(
                        ctx.fs.as_ref(),
                        &cand.walk.canonical,
                        &stowaway_cfg,
                        Some(&prov),
                    ) {
                        Ok(rep) => rep.scan,
                        Err(e) => {
                            warnings.push(format!(
                                "stowaway {} failed: {e}",
                                cand.walk.canonical.display()
                            ));
                            StowawayScan::BudgetExhausted // fail closed
                        }
                    }
                } else {
                    StowawayScan::NotRun
                };

                // ---- evidence bundle ---------------------------------------
                let leases_refs: Vec<hmcm_core::LeaseRef> = lease_index
                    .iter()
                    .filter(|l| {
                        let lp = &l.path;
                        cand.walk.canonical.as_ref() == lp.as_path()
                            || cand.walk.canonical.starts_with(lp)
                    })
                    .map(|l| hmcm_core::LeaseRef {
                        owner: l.owner.clone(),
                        session_id: l.session_id.clone(),
                        expires_at: l.expires_at,
                        state: "active".into(),
                    })
                    .collect();
                let processes: Vec<hmcm_core::ProcessRef> = root_proc
                    .refs_touching(
                        cand.walk
                            .fingerprint
                            .as_ref()
                            .and_then(|f| f.identity)
                            .map(|i| i.dev)
                            .unwrap_or(0),
                        cand.walk
                            .fingerprint
                            .as_ref()
                            .and_then(|f| f.identity)
                            .map(|i| i.ino)
                            .unwrap_or(0),
                        &cand.walk.canonical,
                    )
                    .into_iter()
                    .map(|r| hmcm_core::ProcessRef {
                        pid: r.pid,
                        start_time_ns: 0, // GAP: ProcPathRef lacks start_time
                        boot_uuid: None,
                        comm: String::new(),
                        relation: match r.relation {
                            hmcm_core::traits::ProcRelation::Cwd => VerdictProcRelation::CwdInside,
                            hmcm_core::traits::ProcRelation::Fd => {
                                VerdictProcRelation::OpenFdInside
                            }
                            hmcm_core::traits::ProcRelation::Mmap => {
                                VerdictProcRelation::MmapInside
                            }
                            hmcm_core::traits::ProcRelation::Executable => {
                                VerdictProcRelation::ExecutableInside
                            }
                            hmcm_core::traits::ProcRelation::Region => {
                                VerdictProcRelation::RegionInside
                            }
                        },
                    })
                    .collect();

                let bundle = assemble_evidence(EvidenceInputs {
                    walk: cand.walk,
                    classification: classification.clone(),
                    processes,
                    git: None, // GAP: worktree/git collector not wired (E7 bead)
                    leases: leases_refs,
                    coverage: coverage.clone(),
                    collected_at,
                });

                // ---- decide -----------------------------------------------
                let assessment = class_assessment(&classification);
                let ctx_d = DecisionCtx {
                    now: collected_at,
                    mode,
                    home: ctx.home.clone(),
                    admitted_roots: roots.clone(),
                    coverage: coverage.clone(),
                    suspended_categories: suspended.clone(),
                    // Roots the boot TCC probe found denied — the scoped
                    // "under TCC Files&Folders gating" set for the
                    // TccDenied veto (bead 186). Empty + fda=Some(false)
                    // still fail-closes all candidates (unknown scope).
                    tcc_gated_roots: coverage.tcc.folders_denied.clone(),
                    open_files: decision_open_files.clone(),
                    open_files_index: Some(open_files_index.clone()),
                    lease_index: lease_index.clone(),
                    stowaway,
                    worktree_state: None, // GAP: worktree collector (E7)
                    probe: PathProbe {
                        exists: Some(true),
                        identity_available: bundle.fingerprint.is_some(),
                        canonical_ok: true,
                        escapes_admitted_roots: hmcm_scan::veto::path_outside_admitted_roots(
                            &bundle.canonical,
                            &roots,
                        ),
                        no_symlink_components: true, // canonical is realpath-resolved
                        ancestor_has_protect_marker: false, // GAP: .hmcm-protect scan
                    },
                    policy: policy_view.clone(),
                    // GAP: move-safety fact pipeline (rename probe, qroot
                    // resolution, per-volume facts) not assembled — UNCERTAIN
                    // candidates stay preserve-only this cycle.
                    quarantine_move_safe: false,
                    volume_avail_bytes: last_headroom_bytes(&ctx.shared),
                    volume_reserve_bytes: guardian.exec.volume_reserve_bytes,
                    fs_idle_days: guardian.classify.fs_idle_days as f64,
                    plan_referenced: plan_refs.contains(&bundle.canonical),
                    class: assessment.clone(),
                    region_proc: region_proc_probe.clone(),
                    live_procs: live_procs_probe.clone(),
                    region_budget: Some(region_budget_probe.clone()),
                };
                let verdict = decide(&bundle, &ctx_d);

                // Bead xir: stable candidate identity derived from the
                // artifact's physical identity — the same tree across scans
                // keeps the same cid, so a stored review approval (bound to
                // cid + stable evidence hash) can be consumed by a later
                // scan's plan. A replaced artifact (new ino/link_id) gets a
                // new cid and the old approval cannot apply. Ledger records
                // remain append-only; uniqueness across cycles comes from
                // (cid, cycle) joins, not cid freshness.
                let cid = stable_candidate_id(&bundle);
                let bundle_json_res = bundle_to_json(&bundle);
                let bundle_json = bundle_json_res
                    .as_ref()
                    .map(|v| v.clone())
                    .unwrap_or(Value::Null);
                let evidence_hash = sha256_hex(bundle_json.to_string().as_bytes());
                // Fields needed after `bundle` moves into candidates_out.
                let bundle_canon = bundle.canonical.clone();
                let bundle_fp = bundle.fingerprint.clone();
                let bundle_bytes = bundle.allocated_bytes;

                // 54y step 2 consumption gate: a review-required candidate
                // enters a plan ONLY with a stored Approved outcome whose
                // binding matches a recomputation from THIS bundle+verdict,
                // inside both TTLs, and a fresh decide() re-pass yielding the
                // same tier/vetoes. Any failure → skip ReviewPartial. The
                // gate is read-only — approval never mutates the Verdict.
                let review_gate_failed = verdict.requires_review != ReviewLevel::None
                    && !review_approved_for(
                        &ctx.store,
                        &bundle,
                        &verdict,
                        &assessment,
                        &cid,
                        &policy_version,
                        &ctx.guardian.review,
                        collected_at,
                    );
                // Plan item ONLY for safe_eligible candidates with a
                // constructible op (fingerprint required).
                if verdict.tier == hmcm_core::Tier::Safe
                    && verdict.safe_eligible
                    && !review_gate_failed
                {
                    // Bead 806 (P0): a ToolPrune-classified candidate must
                    // NEVER become a generic DeleteTree — tool-native caches
                    // (pnpm store, npm cacache, bun cache) are only safe to
                    // prune through the tool itself. If no typed
                    // PruneToolCache op can be constructed, skip honestly.
                    let tool_prune = matches!(
                        classification.action,
                        Some(classify::AdapterAction::ToolPrune)
                    );
                    if tool_prune {
                        match build_tool_prune_op(
                            &classification,
                            &bundle_canon,
                            &bundle_fp.clone().expect("fp"),
                        ) {
                            Ok(op) => plan_items.push(PlanItem {
                                candidate_id: cid.clone(),
                                op,
                                tier: verdict.tier,
                                size_bytes: bundle_bytes,
                                evidence_hash: evidence_hash.clone(),
                                volume: Some(bundle.volume.clone()),
                            }),
                            Err((reason, detail)) => skipped.push(SkippedItem {
                                candidate_id: cid.clone(),
                                path: bundle_canon.clone(),
                                reason,
                                detail,
                            }),
                        }
                    } else if let Some(fp) = bundle_fp.clone() {
                        let op = CleanOp::DeleteTree {
                            path: bundle_canon.clone(),
                            fingerprint: fp,
                            deletion_unit: DeletionUnit::WholeTree,
                            partial_policy: PartialPolicy::AbortAll,
                            max_entries: guardian.scan.max_entries_per_dir.min(u32::MAX as u64)
                                as u32,
                            expected_min_bytes: 0,
                        };
                        plan_items.push(PlanItem {
                            candidate_id: cid.clone(),
                            op,
                            tier: verdict.tier,
                            size_bytes: bundle_bytes,
                            evidence_hash: evidence_hash.clone(),
                            // q90: scan-time volume identity from the bundle.
                            volume: Some(bundle.volume.clone()),
                        });
                    } else {
                        skipped.push(SkippedItem {
                            candidate_id: cid.clone(),
                            path: bundle_canon.clone(),
                            reason: hmcm_core::SkipReason::IdentityUnavailable,
                            detail: "no fingerprint — cannot build op".into(),
                        });
                    }
                } else {
                    let reason = if review_gate_failed {
                        SkipReason::ReviewPartial
                    } else {
                        verdict
                            .vetoes
                            .first()
                            .copied()
                            .unwrap_or(hmcm_core::SkipReason::ProtectedClass)
                    };
                    skipped.push(SkippedItem {
                    candidate_id: cid.clone(),
                    path: bundle_canon.clone(),
                    reason,
                    detail: if review_gate_failed {
                        "review approval missing, stale, or binding-mismatched — deferred (ReviewPartial); approval is advisory and never mutates the verdict"
                            .into()
                    } else {
                        verdict.basis.clone()
                    },
                });
                }

                // ---- sgv: stream ledger persistence ----------------------
                // Build the three payloads while bundle/verdict are alive,
                // buffer one chunk, flush staleness-checked. A superseded
                // cycle can leave <=PERSIST_CHUNK orphaned rows tagged with
                // its cycle_id (documented delta vs old all-or-nothing).
                //
                // Bead vmtk part 2: persist the full candidate+decision
                // pair (ledger + SQLite row) ONLY for actionable
                // candidates — plan items, review-required verdicts (a
                // stored approval binds to cid+evidence hash and may be
                // consumed by a later cycle, so history must exist), and
                // SAFE-eligible op-build failures (IdentityUnavailable /
                // ToolPrune) worth auditing individually. Every other
                // candidate (bulk PROTECTED/UNKNOWN/REPORT_ONLY skips,
                // review-gate failures that were never review-required)
                // contributes ONLY to the per-cycle aggregates folded into
                // the `scan_cycle` record below — individual forensic
                // records for those skips were multi-GB/cycle bulk with
                // no adjudication path.
                //
                // ponytail: the in-plan / op-build-failure checks push into
                // plan_items/skipped strictly before this block, so the
                // tails are the current candidate (Uphold: plan tails are
                // appended in walk order, one per candidate at most).
                candidates_total += 1;
                for veto in &verdict.vetoes {
                    *veto_hist.entry(veto.as_str().to_string()).or_insert(0) += 1;
                }
                let entered_plan = plan_items
                    .last()
                    .map(|p| p.candidate_id == cid.as_str())
                    .unwrap_or(false);
                let op_build_failed = skipped
                    .last()
                    .map(|s| {
                        s.candidate_id == cid.as_str()
                            && verdict.tier == hmcm_core::Tier::Safe
                            && verdict.safe_eligible
                            && matches!(
                                s.reason,
                                hmcm_core::SkipReason::IdentityUnavailable
                                    | hmcm_core::SkipReason::ToolNeverAllowed
                                    | hmcm_core::SkipReason::ToolVersionUnknown
                            )
                    })
                    .unwrap_or(false);
                let actionable =
                    entered_plan || verdict.requires_review != ReviewLevel::None || op_build_failed;
                // Aggregates cover ALL candidates, persisted or not. The
                // skip-reason key is the plan-skip reason when this
                // candidate was skipped (first veto / ReviewPartial /
                // op-build failure), else "none" for plan items.
                let action = if verdict.safe_eligible {
                    "plan"
                } else {
                    "skip"
                };
                *decision_hist
                    .entry(format!("{}/{action}", verdict.tier.as_str()))
                    .or_insert(0) += 1;
                let skip_key: &str = match skipped.last() {
                    Some(s) if s.candidate_id == cid.as_str() => s.reason.as_str(),
                    _ => "none",
                };
                *skip_reason_hist.entry(skip_key.to_string()).or_insert(0) += 1;
                if skip_key != "none" {
                    skipped_bytes_total = skipped_bytes_total.saturating_add(bundle_bytes);
                }
                if ev_len >= 4096 {
                    ev_len = 0;
                    ev_cleared = true;
                    ev_deque.clear();
                    rev_deque.clear();
                }
                if let Ok(j) = &bundle_json_res {
                    ev_deque.push_back((cid.clone(), j.clone()));
                    ev_len += 1;
                }
                rev_deque.push_back((
                    cid.clone(),
                    bundle.clone(),
                    verdict.clone(),
                    assessment.clone(),
                ));
                // Non-actionable candidates stop here: their evidence is
                // the aggregates above, not a candidate/decision pair.
                // (Building the maps below is skipped too — pure win.)
                if !actionable {
                    return;
                }
                let mut cv = to_ledger_candidate(&bundle, &verdict, &cid, "");
                if let Some(o) = cv.as_object_mut() {
                    o.insert("cycle_id".into(), json!(ctx.cycle_id));
                    o.insert("scan_kind".into(), json!(format!("{:?}", ctx.kind)));
                    o.insert("mode".into(), json!(mode.as_str()));
                    o.insert("policy_version".into(), json!(policy_version));
                }
                let cand_map = cv.as_object().cloned().unwrap_or_default();
                let dec_row = hmcm_store::rows::DecisionRow {
                    ts: collected_at,
                    cycle_id: ctx.cycle_id,
                    candidate_id: cid.clone(),
                    tier: verdict.tier,
                    action: if verdict.safe_eligible {
                        "plan"
                    } else {
                        "skip"
                    }
                    .into(),
                    op_kind: None,
                    policy_version: policy_version.clone(),
                    mode: mode.as_str().into(),
                    reason_codes: verdict
                        .vetoes
                        .iter()
                        .map(|v| v.as_str().to_string())
                        .collect(),
                };
                let mut dm = Map::new();
                dm.insert("candidate_id".into(), json!(cid));
                dm.insert("cycle_id".into(), json!(ctx.cycle_id));
                dm.insert("tier".into(), json!(verdict.tier.as_str()));
                dm.insert(
                    "action".into(),
                    json!(if verdict.safe_eligible {
                        "plan"
                    } else {
                        "skip"
                    }),
                );
                dm.insert("policy_version".into(), json!(policy_version));
                dm.insert("mode".into(), json!(mode.as_str()));
                dm.insert(
                    "reason_codes".into(),
                    json!(verdict
                        .vetoes
                        .iter()
                        .map(|v| v.as_str().to_string())
                        .collect::<Vec<_>>()),
                );
                pending_ledger.push((cand_map, dec_row, dm));
                if pending_ledger.len() >= PERSIST_CHUNK {
                    // Cycles::accept is &self — read-only staleness probe;
                    // a newer cycle issued mid-scan discards the rest. In
                    // streaming mode the sink cannot stop the walk, so set
                    // the abort flag and let the sink drain unprocessed.
                    let current = ctx
                        .shared
                        .lock()
                        .map(|s| s.cycles.accept(ctx.cycle_id))
                        .unwrap_or(false);
                    if !current {
                        abort_cycle = Some(format!(
                            "cycle {} superseded — result discarded",
                            ctx.cycle_id
                        ));
                        sink_state.stop = true;
                        return;
                    }
                    if let Err(e) = flush_pending(&mut pending_ledger) {
                        abort_cycle = Some(e);
                        sink_state.stop = true;
                    }
                }
            }
        };
        // This root drained (or aborted): run the streaming walk now.
        // `process_candidate` is the sink; `on_meta` folds coverage and
        // the open-file index before the first candidate is emitted.
        let walk_res = scan_root_streaming(
            ctx.fs.as_ref(),
            Some(ctx.vol.as_ref()),
            Some(ctx.proc.as_ref()),
            &root_for_walk,
            &wcfg,
            &*ctx.clock,
            handle_event,
        );
        if let Err(e) = walk_res {
            warnings.push(format!("scan_root {} failed: {e}", root.display()));
        }
        if let Some(e) = abort_cycle.take() {
            return Err(e);
        }
    }

    // ---- stale-cycle guard ----------------------------------------------
    let accepted = {
        let s = ctx.shared.lock().unwrap();
        // NOTE: dirty.dropped was consumed into coverage above via take()
        // in the roots block — the coverage flag read AFTER take sees the
        // NEXT cycle's flag; acceptable approximation documented in GAPs.
        s.cycles.accept(ctx.cycle_id)
    };
    if !accepted {
        return Err(format!(
            "cycle {} superseded — result discarded",
            ctx.cycle_id
        ));
    }

    // ---- build + store plan ---------------------------------------------
    let plan = if plan_items.is_empty() {
        None
    } else {
        let plan_id = format!("plan-{}", uuid::Uuid::now_v7().simple());
        let fingerprint = plan_fingerprint(&plan_items);
        Some(Plan {
            plan_id,
            created_at: collected_at,
            expires_at: collected_at.add(Duration::from_secs(24 * 3600)),
            policy_version: policy_version.clone(),
            mode,
            items: plan_items.clone(),
            skipped: skipped.clone(),
            warnings: warnings.clone(),
            fingerprint,
        })
    };

    // Persist: flush the remaining ledger chunk (staleness already
    // verified by the guard above), then the plan record. Candidate /
    // decision payloads were built inline during the scan (sgv).
    flush_pending(&mut pending_ledger)?;
    if let Some(p) = &plan {
        let mut m = Map::new();
        m.insert("plan_id".into(), json!(p.plan_id));
        m.insert("cycle_id".into(), json!(ctx.cycle_id));
        m.insert("item_count".into(), json!(p.item_count()));
        m.insert("total_bytes".into(), json!(p.total_bytes()));
        m.insert("fingerprint".into(), json!(p.fingerprint));
        m.insert("expires_at".into(), json!(p.expires_at.as_millis()));
        let _ = ctx.store.ledger_append("plan", m, true);
    }

    // Bead xir/a8i: snapshot this cycle's review-gated candidates BEFORE
    // the publish drain, for the background queue after publish.
    let auto_review_gathered: Vec<(String, hmcm_core::EvidenceBundle, Verdict)> =
        if guardian.review.enabled {
            rev_deque
                .iter()
                .filter(|(_, _, v, _)| v.requires_review != ReviewLevel::None)
                .take(AUTO_REVIEW_PER_CYCLE)
                .map(|(cid, b, v, _a)| (cid.clone(), b.clone(), v.clone()))
                .collect()
        } else {
            Vec::new()
        };

    // ---- publish results -----------------------------------------------
    let summary = {
        let mut s = ctx.shared.lock().unwrap();
        // sgv: ev_deque holds the simulated tail batch — apply the
        // recorded clear-then-insert outcome in one shot.
        if ev_cleared {
            s.evidence.clear();
        }
        for (cid, j) in ev_deque.drain(..) {
            s.evidence.insert(cid, j);
        }
        // 54y step 2: same tail-batch semantics as `evidence` above.
        for (cid, b, v, a) in rev_deque.drain(..) {
            s.review_bundles.insert(cid, (b, v, a));
        }
        if let Some(p) = &plan {
            s.plans.push_back(p.clone());
            while s.plans.len() > 16 {
                s.plans.pop_front();
            }
            s.plan_referenced = p
                .items
                .iter()
                .filter_map(|i| {
                    i.op.primary_path()
                        .map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()))
                })
                .collect();
        }
        // refresh open-file cache stamp + bound (bead aij: completeness
        // follows the cycle's real coverage — an incomplete proc sweep
        // must not stamp the cache fresh).
        s.open_files = all_open_files;
        s.open_files_complete =
            coverage.fd_sweep_completed && coverage.pids_denied == 0 && !open_files_truncated;
        s.open_files_mono_ms = now_mono;
        // A completed walk makes index-reuse degradation obsolete; a
        // failed walk leaves the previous ceiling in place (fail-closed).
        if roots
            .iter()
            .all(|root| root_walked.get(root).copied().unwrap_or(false))
        {
            s.scheduler.index_reused_roots.clear();
        }
        let summ = json!({
            "cycle_id": ctx.cycle_id,
            "kind": format!("{:?}", ctx.kind),
            "roots": roots.len(),
            "candidates": candidates_total,
            "proc_refs": proc_seen,
            "external_volumes_observed": vol_observed,
            "index_reused_roots": coverage.index_reused_roots.len(),
            "plan_items": plan.as_ref().map(|p| p.item_count()).unwrap_or(0),
            "plan_id": plan.as_ref().map(|p| p.plan_id.clone()),
            "skipped": skipped.len(),
            "mode": mode.as_str(),
            "pressure_trigger": format!("{:?}", s.last_trigger),
            "estimate_note": ESTIMATE_NOTE,
            "completed_at": collected_at.as_millis(),
        });
        s.last_scan = Some(summ.clone());
        s.scan_history.push_back(summ.clone());
        while s.scan_history.len() > 32 {
            s.scan_history.pop_front();
        }
        summ
    };

    // Bead xir/a8i: the scan tail only ENQUEUES review work — a lock +
    // notify, never a CLI call. The snapshot is capped at
    // AUTO_REVIEW_PER_CYCLE; full queue or budget refusal defers to a
    // later cycle (candidates stay in review_bundles; stable cids keep
    // approvals consumable later). Dispatch failure never fails the scan.
    if !auto_review_gathered.is_empty() {
        match ctx.reviews.push(ReviewJob {
            gathered: auto_review_gathered,
            now: collected_at,
        }) {
            ReviewPush::Queued => {}
            ReviewPush::Full => tracing::debug!("auto-review: queue full — deferred"),
            ReviewPush::Stopping => tracing::debug!("auto-review: shutting down — deferred"),
        }
    }

    if let Some(p) = &plan {
        ctx.notify.dispatch(
            Category::PlanReady,
            "hmcm: cleanup plan ready",
            &format!("{} ops, {} bytes", p.item_count(), p.total_bytes()),
        );
        let _ = ctx.events.publish(ipc::event(
            2,
            "plan_ready",
            json!({"plan_id": p.plan_id, "items": p.item_count()}),
        ));
    }

    // heartbeat ledger record (§38.6, compact, every cycle).
    let mut hb = Map::new();
    hb.insert("cycle_id".into(), json!(ctx.cycle_id));
    hb.insert("mode".into(), json!(mode.as_str()));
    hb.insert("candidates".into(), json!(candidates_total));
    hb.insert(
        "plan_items".into(),
        json!(plan.as_ref().map(|p| p.item_count()).unwrap_or(0)),
    );
    hb.insert(
        "pressure".into(),
        ctx.shared
            .lock()
            .ok()
            .and_then(|s| s.pressure_snapshot.clone())
            .unwrap_or(Value::Null),
    );
    let _ = ctx.store.ledger_append("heartbeat", hb, false);

    // §22.3 `scan_cycle` record — cycle_id/trigger/roots/entries_seen/
    // candidates/veto_histogram/coverage/wall_ms. This is the coverage
    // evidence the S52.3 Phase-1 soak gate counts (a heartbeat alone
    // proves nothing was scanned). Bead vmtk part 2 adds
    // decision_histogram (counts by "<tier>/<action>") + skip-reason
    // counts folded into that same map under "skip:<reason>" keys +
    // skipped_bytes — the aggregate evidence covering bulk skips that
    // no longer get individual candidate/decision records. The
    // histogram sums to `candidates` exactly (one entry per candidate).
    // Fail closed: even if a histogram ever failed to build, the record
    // still lands with `candidates` intact rather than dropping the
    // cycle's evidence entirely.
    let mut sc = Map::new();
    sc.insert("cycle_id".into(), json!(ctx.cycle_id));
    sc.insert("trigger".into(), json!(format!("{:?}", ctx.kind)));
    sc.insert("roots".into(), json!(roots.len()));
    sc.insert("entries_seen".into(), json!(entries_seen_total));
    // Report-only /Volumes observation: count + paths, never scan roots.
    sc.insert("external_volumes_observed".into(), json!(vol_observed));
    sc.insert("candidates".into(), json!(candidates_total));
    sc.insert("skipped".into(), json!(skipped.len()));
    sc.insert("skipped_bytes".into(), json!(skipped_bytes_total));
    sc.insert(
        "veto_histogram".into(),
        serde_json::to_value(&veto_hist).unwrap_or(Value::Null),
    );
    let mut decision_histogram = serde_json::to_value(&decision_hist).unwrap_or(Value::Null);
    if let Some(obj) = decision_histogram.as_object_mut() {
        for (reason, n) in &skip_reason_hist {
            obj.insert(format!("skip:{reason}"), json!(n));
        }
    }
    sc.insert("decision_histogram".into(), decision_histogram);
    sc.insert(
        "coverage".into(),
        serde_json::to_value(&coverage).unwrap_or(Value::Null),
    );
    sc.insert(
        "wall_ms".into(),
        json!(ctx.clock.wall().as_millis() - collected_at.as_millis()),
    );
    let _ = ctx.store.ledger_append("scan_cycle", sc, false);

    Ok(summary)
}

/// Bounded descendant audit (§23.3 v2.2) — std::fs enumeration,
/// NO symlink following, depth+entry caps.
fn audit_candidate_tree(
    root: &Path,
    classifier: &Classifier,
    home: &Path,
    max: u64,
) -> AuditReport {
    let mut entries: Vec<AuditEntry> = Vec::new();
    let mut stack: Vec<(PathBuf, PathBuf, u32)> = vec![(root.to_path_buf(), PathBuf::new(), 0)];
    while let Some((dir, rel, depth)) = stack.pop() {
        if entries.len() as u64 > max {
            break;
        }
        if depth > 32 {
            continue; // depth cap — unenumerated tail ⇒ audit incomplete
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            if entries.len() as u64 > max {
                break;
            }
            let p = e.path();
            let md = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let name = e.file_name();
            let rel_path = rel.join(&name);
            let ft = md.file_type();
            let kind = if ft.is_symlink() {
                EntryKind::Symlink
            } else if ft.is_dir() {
                EntryKind::Dir
            } else if ft.is_file() {
                EntryKind::File
            } else {
                EntryKind::Other
            };
            entries.push(AuditEntry {
                rel_path: rel_path.clone(),
                name: name.clone(),
                kind,
                fs_flags: hmcm_core::FsFlags::empty(), // GAP: std::fs can't read flags
                size_bytes: md.len(),
            });
            if ft.is_dir() {
                stack.push((p, rel_path, depth + 1));
            }
        }
    }
    classify::audit_tree(entries, max, |entry: &AuditEntry| {
        audit_provenance(entry, root, classifier, home)
    })
}

/// Provenance predicate shared by the descendant audit and the stowaway
/// scan: only classifier-identified Candidates count as tool output;
/// everything else is Unrecognized (fail closed).
fn audit_provenance(
    entry: &AuditEntry,
    root: &Path,
    classifier: &Classifier,
    home: &Path,
) -> Provenance {
    if entry.kind == EntryKind::Symlink {
        return Provenance::Unrecognized;
    }
    let abs = root.join(&entry.rel_path);
    let canon = abs.canonicalize().unwrap_or_else(|_| abs.clone());
    let input = classify::ClassifyInput {
        path: abs,
        canonical: canon,
        kind: entry.kind,
        is_dir: entry.kind == EntryKind::Dir,
        fs_flags: entry.fs_flags,
        dataless: false,
        sibling_names: Vec::new(),
        ancestor_names: Vec::new(),
        child_names: Vec::new(),
        structural: Default::default(),
        audit: None,
        age_days: None,
        allocated_bytes: entry.size_bytes,
        home: home.to_path_buf(),
        platform: "macos".into(),
    };
    match classifier.classify(&input).outcome {
        ClassOutcome::Candidate => Provenance::ToolOutput,
        _ => Provenance::Unrecognized,
    }
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

fn forecast_config(g: &GuardianConfig) -> ForecastConfig {
    ForecastConfig {
        pressure: ScanPressureConfig {
            thresholds: hmcm_core::forecast::PressureThresholds {
                green_min_free_pct: g.pressure.levels.green_min_free_pct as f64,
                yellow_min_free_pct: g.pressure.levels.yellow_min_free_pct as f64,
                orange_min_free_pct: g.pressure.levels.orange_min_free_pct as f64,
                red_min_free_pct: g.pressure.levels.red_min_free_pct as f64,
                critical_min_free_pct: g.pressure.levels.critical_min_free_pct as f64,
                min_free_bytes: g.pressure.levels.min_free_bytes,
            },
            up_ticks: g.pressure.hysteresis.up_ticks.min(u32::MAX as u64) as u32,
            down_ticks: g.pressure.hysteresis.down_ticks.min(u32::MAX as u64) as u32,
        },
        rate_window_samples: g.pressure.forecast.rate_window_samples as usize,
        min_rate_samples: g.pressure.forecast.min_rate_samples as usize,
        early_warn: Duration::from_secs(g.pressure.forecast.early_warn_hours * 3600),
        ..Default::default()
    }
}

fn agent_lease_config(g: &GuardianConfig) -> AgentLeaseConfig {
    AgentLeaseConfig {
        default_ttl: Duration::from_secs(g.leases.default_ttl_secs.max(60)),
        max_ttl: Duration::from_secs(g.leases.max_ttl_secs.max(3600)),
        heartbeat_debounce: Duration::from_secs(g.leases.heartbeat_debounce_secs.max(10)),
        sweep_interval: Duration::from_secs(g.leases.sweep_interval_secs.max(5)),
        grace_after_expiry: Duration::from_secs(
            g.worktrees.grace_after_lease_expiry_days.max(1) * 24 * 3600,
        ),
    }
}

/// Quiet TCC probes on admitted roots — never prompts. Any Denied ⇒
/// fda=Some(false) + folders_denied; otherwise fda=None (untested).
fn tcc_probe_roots(roots: &[PathBuf]) -> (Option<bool>, Vec<PathBuf>) {
    let mut denied = Vec::new();
    for r in roots {
        if hmcm_macos::tcc::tcc_probe_quiet(r) == hmcm_macos::tcc::TccStatus::Denied {
            denied.push(r.clone());
        }
    }
    if denied.is_empty() {
        (None, Vec::new())
    } else {
        (Some(false), denied)
    }
}

fn pressure_level_name(l: PressureLevel) -> &'static str {
    match l {
        PressureLevel::Unknown => "unknown",
        PressureLevel::Green => "green",
        PressureLevel::Yellow => "yellow",
        PressureLevel::Orange => "orange",
        PressureLevel::Red => "red",
        PressureLevel::Critical => "critical",
    }
}

fn trigger_rank(t: Trigger) -> u8 {
    match t {
        Trigger::Clear => 0,
        Trigger::EarlyWarning => 1,
        Trigger::DeepScan => 2,
        Trigger::PreemptiveCleanup => 3,
        Trigger::EmergencyReclaim => 4,
    }
}

fn pressure_level_from_snapshot(shared: &Arc<Mutex<DaemonShared>>) -> PressureLevel {
    shared
        .lock()
        .ok()
        .and_then(|s| {
            s.pressure_snapshot
                .as_ref()
                .and_then(|v| v.get("level").and_then(Value::as_str).map(str::to_string))
        })
        .and_then(|l| match l.as_str() {
            "green" => Some(PressureLevel::Green),
            "yellow" => Some(PressureLevel::Yellow),
            "orange" => Some(PressureLevel::Orange),
            "red" => Some(PressureLevel::Red),
            "critical" => Some(PressureLevel::Critical),
            _ => None,
        })
        .unwrap_or(PressureLevel::Unknown)
}

/// S52.3 canary scope: `mode: canary` mutates ONLY inside the
/// `canary.roots` allowlist — a separate explicit opt-in, NEVER a test
/// activity (tests use tempdirs/FakeFs only; see hmcm_testkit::guard).
/// Fail-closed: empty allowlist admits nothing, and an op without a
/// single primary path can't be proven in-scope ⇒ denied. Other modes
/// are unaffected (observe never reaches here — exec_admitted=false;
/// enforce uses the full admitted-roots set).
fn canary_scope_admits(mode: Mode, canary_roots: &[PathBuf], op: &CleanOp) -> bool {
    if mode != Mode::Canary {
        return true;
    }
    match op.primary_path() {
        Some(p) => policy::rollout::canary_scope_allows(canary_roots, p),
        None => false,
    }
}

fn plan_fingerprint(items: &[PlanItem]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for i in items {
        h.update(i.candidate_id.as_bytes());
        h.update(i.evidence_hash.as_bytes());
        h.update(i.size_bytes.to_le_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

/// Active ledger bytes (control plane): counts only top-level .jsonl
/// segments, excluding `ledger.archive/` audit data. Archive bytes are
/// preserved for audit and can exceed caps by design; throttling on them
/// would permanently degrade the daemon.
fn ledger_active_bytes(store: &hmcm_store::Store) -> u64 {
    std::fs::read_dir(store.ledger_dir())
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let md = e.metadata().ok()?;
                    if md.is_file() {
                        Some(md.len())
                    } else {
                        None
                    }
                })
                .sum()
        })
        .unwrap_or(0)
}

/// Total ledger footprint including `ledger.archive/` (reporting only).
fn ledger_total_bytes(store: &hmcm_store::Store) -> u64 {
    fn dir_bytes(dir: &Path) -> u64 {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut total = 0u64;
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                total = total.saturating_add(dir_bytes(&e.path()));
            } else {
                total = total.saturating_add(md.len());
            }
        }
        total
    }
    dir_bytes(store.ledger_dir())
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(&sha2::Sha256::digest(data)[..16])
}

/// Bead xir: `cand-<32 hex>` from canonical path + physical identity
/// (dev/ino, preferred link_id). No fingerprint identity (should not
/// happen for plan items) falls back to path-only — such candidates
/// cannot build ops anyway, but ledger rows still need a stable id.
fn stable_candidate_id(bundle: &hmcm_core::EvidenceBundle) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"hmcm-candidate-v1\x00");
    h.update(bundle.canonical.as_os_str().as_encoded_bytes());
    h.update(b"\x00");
    match &bundle.fingerprint {
        Some(fp) => {
            if let Some(id) = &fp.identity {
                h.update(id.dev.to_le_bytes());
                h.update(id.ino.to_le_bytes());
            }
            if let Some(link) = fp.link_id {
                h.update(link.to_le_bytes());
            }
        }
        None => h.update(b"noidentity"),
    }
    format!("cand-{}", hex::encode(&h.finalize()[..16]))
}

fn last_headroom_bytes(shared: &Arc<Mutex<DaemonShared>>) -> u64 {
    shared
        .lock()
        .ok()
        .and_then(|s| {
            s.pressure_snapshot.as_ref().and_then(|v| {
                v.get("pools")?.as_array().map(|pools| {
                    pools
                        .iter()
                        .filter_map(|p| p.get("headroom_bytes").and_then(Value::as_u64))
                        .max()
                        .unwrap_or(0)
                })
            })
        })
        .unwrap_or(0)
}

/// Bead 806 (P0): build a typed `PruneToolCache` op for a
/// ToolPrune-classified candidate, or explain why not. NEVER falls
/// back to DeleteTree — generic deletion of a tool-native cache
/// (pnpm store, npm cacache, bun cache) destroys referenced packages.
///
/// Mapping source: `Classification` carries no tool/argv (the adapter
/// loader drops `tool=`/`argv_template`), but `rule_id` is
/// `"adapter:<adapter_id>/<artifact_name>"` — a precise key into the
/// table below, which mirrors the builtin `[[tool_prune]]` argv
/// templates. Every candidate argv is then re-validated against the
/// exec registry's fixed table (same source the worker enforces:
/// NEVER-list, never-fragments, version gate), so a stale row here
/// fails closed to a skip instead of reaching exec.
fn build_tool_prune_op(
    c: &classify::Classification,
    target: &Path,
    fingerprint: &hmcm_core::fingerprint::PathFingerprint,
) -> Result<CleanOp, (hmcm_core::SkipReason, String)> {
    use hmcm_core::ToolKind;
    // (rule_id, ToolKind, argv) — argv[0] is the tool binary name.
    const TOOL_PRUNE_MAP: &[(&str, ToolKind, &[&str])] = &[
        (
            "adapter:node/.npm/_cacache",
            ToolKind::Npm,
            &["npm", "cache", "clean", "--force"],
        ),
        (
            "adapter:node/.pnpm-store",
            ToolKind::Pnpm,
            &["pnpm", "store", "prune"],
        ),
        (
            "adapter:node/.yarn/cache",
            ToolKind::YarnV1,
            &["yarn", "cache", "clean"],
        ),
        (
            "adapter:node/.bun/install/cache",
            ToolKind::Bun,
            &["bun", "pm", "cache", "prune"],
        ),
        (
            "adapter:python/pip",
            ToolKind::Pip,
            &["pip", "cache", "purge"],
        ),
        ("adapter:python/uv", ToolKind::Uv, &["uv", "cache", "prune"]),
        (
            "adapter:php/composer",
            ToolKind::Composer,
            &["composer", "clear-cache", "--gc"],
        ),
        // Bead 40s (Gate A): the following mappings were REMOVED because
        // their semantics/blast radius do not match the candidate they
        // prune — they now fall through to the no-mapping skip below
        // (report-only) until a per-command blast-radius contract is
        // proven:
        // - brew/Homebrew: `brew cleanup --prune=all` can remove
        //   installed Cellar versions; the floor protects Cellar/
        //   Caskroom from manual delete, this command reaches them.
        // - go/pkg/mod/cache: `go clean -cache` prunes the BUILD cache,
        //   not pkg/mod.
        // - android/caches: `gradle --stop` stops daemons; it cleans
        //   nothing.
        // - xcode/CoreSimulator/Caches: `simctl delete unavailable`
        //   deletes simulator DEVICES, wider than the cache candidate.
        // - playwright/ms-playwright: `playwright uninstall` is
        //   unscoped; needs exact browser-install targeting first.
    ];
    let rule_id = c.rule_id.as_deref().unwrap_or("");
    let Some(&(_, kind, argv_ref)) = TOOL_PRUNE_MAP.iter().find(|(r, _, _)| *r == rule_id) else {
        return Err((
            hmcm_core::SkipReason::ToolNeverAllowed,
            format!(
                "tool_prune candidate has no typed prune mapping for rule '{rule_id}' — \
                 generic delete refused (bead 806)"
            ),
        ));
    };
    let argv: Vec<String> = argv_ref.iter().map(|s| s.to_string()).collect();
    if hmcm_core::is_never_tool_name(&argv[0]) {
        return Err((
            hmcm_core::SkipReason::ToolNeverAllowed,
            format!("tool '{}' is on the NEVER-list", argv[0]),
        ));
    }
    // Fixed-table validation against the SAME registry exec enforces.
    // ponytail: builtin registry per ToolPrune candidate (a handful per
    // cycle) instead of threading the daemon's AdapterSet here; swap to
    // a shared registry if user adapters ever need custom prune tables.
    let registry = ToolPruneRegistry::builtin();
    let candidates = registry.resolve_candidates(kind, &argv).map_err(|e| {
        (
            hmcm_core::SkipReason::ToolNeverAllowed,
            format!("prune argv for rule '{rule_id}' rejected by fixed table: {e}"),
        )
    })?;
    if candidates.is_empty() {
        return Err((
            hmcm_core::SkipReason::ToolNeverAllowed,
            format!("prune argv for rule '{rule_id}' matches no fixed-table command"),
        ));
    }
    if let Some(frag) = never_fragment_hit(&argv, &candidates[0].never) {
        return Err((
            hmcm_core::SkipReason::ToolNeverAllowed,
            format!("prune argv contains never-fragment '{frag}'"),
        ));
    }
    // Version gate at plan time: exec treats an unknown version as
    // REPORT_ONLY (never runs), so detect `<tool> --version` now and
    // skip honestly when undetectable or out of the adapter's range.
    let version = detect_tool_version(&argv[0]).unwrap_or_default();
    let executes = candidates.iter().any(|cand| {
        version_gate(
            &version,
            cand.min_version.as_deref(),
            cand.max_version.as_deref(),
        ) == VersionGate::Execute
    });
    if !executes {
        return Err((
            hmcm_core::SkipReason::ToolVersionUnknown,
            format!(
                "tool '{}' version '{version}' unknown or outside adapter range for rule '{rule_id}'",
                argv[0]
            ),
        ));
    }
    // P0#1 execution contract: bind the prune to the candidate's
    // canonical target + fingerprint + (planner-side) volume. Without a
    // provable same-scope target, refuse — never run a tool command whose
    // blast radius is unbound.
    Ok(CleanOp::PruneToolCache {
        tool: kind,
        argv,
        cwd: None,
        tool_version_detected: version,
        target: Some(target.to_path_buf()),
        fingerprint: Some(fingerprint.clone()),
    })
}

/// Best-effort `<tool> --version` probe (stdout+stderr first line,
/// 5s cap). None ⇒ caller skips the prune — never guesses a version.
fn detect_tool_version(tool: &str) -> Option<String> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(tool);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    let text = if out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else {
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    text.lines()
        .next()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
}

/// q90 dispatch fallback: resolve a live `VolumeKey` for a legacy
/// plan item (no scan-time volume) via the longest mount prefix of
/// the op path. None + warn on any failure — never fabricates a uuid.
fn resolve_dispatch_volume(
    vol: &dyn VolumeOps,
    path: Option<&Path>,
) -> Option<hmcm_core::VolumeKey> {
    let probe = path.unwrap_or(Path::new("/"));
    let mounts = match vol.mounts() {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("dispatch volume resolve: mounts failed: {e}");
            return None;
        }
    };
    let canon = probe.canonicalize().unwrap_or_else(|_| probe.to_path_buf());
    let mount = mounts
        .iter()
        .filter(|m| canon.starts_with(&m.path))
        .max_by_key(|m| m.path.components().count());
    let Some(mount) = mount else {
        tracing::warn!("dispatch volume resolve: no mount for {}", probe.display());
        return None;
    };
    match vol.volume_attrs(&mount.path) {
        Ok(attrs) => Some(hmcm_core::VolumeKey {
            fstypename: if attrs.fstypename.is_empty() {
                mount.fstype.clone()
            } else {
                attrs.fstypename.clone()
            },
            mount_uuid: attrs.uuid.clone(),
            container_id: attrs.container_id.clone(),
            mount_point_display: Some(mount.path.clone()),
        }),
        Err(e) => {
            tracing::warn!(
                "dispatch volume resolve: attrs for {} failed: {e}",
                mount.path.display()
            );
            None
        }
    }
}

fn class_assessment(c: &classify::Classification) -> ClassAssessment {
    ClassAssessment {
        identified: c.outcome == ClassOutcome::Candidate,
        certainty: c.certainty,
        confidence: match c.certainty {
            Certainty::Definite => 1.0,
            Certainty::PolicySufficient => 0.8,
            Certainty::Likely => 0.6,
            Certainty::Unclear => 0.3,
        },
        deterministic: c.deterministic,
        class_name: c.adapter_class.map(|a| a.as_str().to_string()),
        adapter_id: c.rule_id.clone(),
        tool_native_prune: matches!(c.action, Some(classify::AdapterAction::ToolPrune)),
        descendant_audit_clean: c.audit_status == Some(classify::AuditStatus::Clean),
        descendant_audit_within_budget: !matches!(
            c.audit_status,
            Some(classify::AuditStatus::BudgetExceeded) | Some(classify::AuditStatus::NotAttempted)
        ),
        concurrent_use_tolerant: false, // GAP: per-class flag source
        // Bead tq8: no source proves locking against the exact target, so
        // generic DeleteTree cannot reach SAFE on a clean sweep alone.
        // Upgrade: derive this from an exact-target lock/atomicity probe.
        concurrency_exclusive_proven: false,
        tolerates_degraded_coverage: false,
    }
}

// ---------------------------------------------------------------------------
// Review dispatch + consumption gate (bead 54y step 2, spec §23.8 / SI-8)
// ---------------------------------------------------------------------------

/// UTC day number for a wall timestamp (ms / 86400000) — the budget
/// window for `review.max_cycles_per_day` / `max_tokens_per_day` (bead
/// 0p2). Local-timezone days would need a tz database; UTC is the
/// honest, dependency-free boundary.
fn utc_day(ms: i64) -> i64 {
    ms.div_euclid(86_400_000)
}

/// Meta key holding `<day>:<tokens>` for the token budget, so the count
/// survives a daemon restart (bead 0p2).
const REVIEW_TOKEN_META_KEY: &str = "review_tokens";

/// Load today's CLI-reported token total from the store meta KV
/// (0 when absent or stale-day). A store READ error is an `Err` —
/// callers must fail closed (bead 0ho): treating an unreadable store
/// as "0 tokens spent" would silently disable the daily token budget.
/// GAP: tokens are only known when a CLI envelope reports usage
/// (claude json does; codex -o does not), so this undercounts codex
/// dispatches even when it reads fine. Cycles (enforced from rows)
/// remain the HARD budget; the token cap is best-effort accounting
/// with a fail-closed store read — never fabricated (bead 0p2).
fn review_tokens_today_load(store: &hmcm_store::Store, today: i64) -> Result<u64, String> {
    let Some(raw) = store
        .meta_get(REVIEW_TOKEN_META_KEY)
        .map_err(|e| format!("review token budget read failed (fail closed): {e}"))?
    else {
        return Ok(0);
    };
    let Some((day, n)) = raw.split_once(':') else {
        return Ok(0);
    };
    if day.parse::<i64>().unwrap_or(i64::MIN) != today {
        return Ok(0);
    }
    Ok(n.parse::<u64>().unwrap_or(0))
}

/// Persist today's token total (`<day>:<n>`) to the store meta KV.
fn review_tokens_today_store(store: &hmcm_store::Store, today: i64, n: u64) {
    let _ = store.meta_set(REVIEW_TOKEN_META_KEY, &format!("{today}:{n}"));
}

/// Reviewer prompt pair from `review.prompts.<key>` (keys `forensic` /
/// `risk`, see policies/guardian.example.yaml). Missing prompts fall back
/// to empty text — the binding hash still pins whatever was dispatched,
/// and an empty prompt can only produce abstains downstream.
fn review_prompts_for(cfg: &ReviewConfig) -> ReviewPrompts {
    ReviewPrompts {
        forensic: cfg.prompts.get("forensic").cloned().unwrap_or_default(),
        risk: cfg.prompts.get("risk").cloned().unwrap_or_default(),
    }
}

/// Effective quorum rule (54y step 2 — ONE coherent rule): the per-class
/// Bead 0ho — `review.quorum` is the APPROVAL THRESHOLD (what the name
/// says), not a pool size. The class level (`classes.review.<class>` →
/// `verdict.requires_review`, folded by `decide()`) is a floor that
/// config can only raise: `want = clamp(max(quorum_for(level),
/// cfg.quorum), 1, pool.len())` — config can never silently lower the
/// bar below the class level, and the threshold can never exceed the
/// pool (the loader also enforces `quorum <= len(reviewers)`).
///
/// The returned pool is EVERY configured reviewer (deduped, filtered to
/// the `{claude, codex}` whitelist): reviewers beyond the threshold
/// still vote, so a reject from any of them blocks (fail-closed), and
/// `run_quorum_concurrent` dispatches concurrently up to
/// `max_concurrency`. Changing `review.quorum` changes the binding →
/// previously issued approvals stop matching the gate (intended).
fn effective_reviewers(cfg: &ReviewConfig, level: ReviewLevel) -> (Vec<String>, u32) {
    if level == ReviewLevel::None {
        return (Vec::new(), 0);
    }
    let mut pool: Vec<String> = Vec::new();
    let configured: &[String] = if cfg.reviewers.is_empty() {
        &["claude".to_string(), "codex".to_string()]
    } else {
        &cfg.reviewers
    };
    for r in configured {
        if !is_valid_reviewer(r) {
            tracing::warn!("review: dropping unknown reviewer id {r:?} (whitelist: claude, codex)");
            continue;
        }
        if !pool.iter().any(|p| p == r) {
            pool.push(r.clone());
        }
    }
    if pool.is_empty() {
        // Config named only unknown reviewers (loader rejects this
        // today, but stay fail-closed): no pool ⇒ no dispatch.
        return (pool, 0);
    }
    let want = cfg
        .quorum
        .max(quorum_for(level))
        .clamp(1, pool.len() as u32);
    (pool, want)
}

/// Recompute the review binding for a candidate exactly as dispatch
/// built it (54y step 1 `binding()`), from the CURRENT config. Used by
/// both the dispatcher (via `collect_requests`) and the consumption
/// gate, so the two can never drift apart.
fn recompute_binding(
    bundle: &hmcm_core::EvidenceBundle,
    verdict: &Verdict,
    candidate_id: &str,
    policy_version: &str,
    cfg: &ReviewConfig,
) -> Result<(String, Vec<String>, u32, String), String> {
    let prompts = review_prompts_for(cfg);
    let psha = prompts_sha256(&prompts);
    let (reviewers, quorum) = effective_reviewers(cfg, verdict.requires_review);
    let eh = review::evidence_hash(bundle, policy_version, &psha)
        .map_err(|e| format!("evidence hash: {e}"))?;
    // Proposed op kind must match the dispatcher's derivation — the
    // binding recomputation in the gate uses the same literal the
    // dispatch handler passes to collect_requests. ponytail: the
    // delete_tree default is the only op the scan plan builder emits;
    // derive from the op kind_for equivalent when worktree/tool-native
    // plan items land.
    let bind = review_binding(
        candidate_id,
        &eh,
        verdict,
        "delete_tree",
        policy_version,
        &psha,
        &reviewers,
        quorum,
    );
    Ok((bind, reviewers, quorum, psha))
}

/// §23.8 consumption gate (54y step 2): true iff a stored review outcome
/// APPROVED this exact binding, `now` is before
/// `min(expires_at, approved_at + approval_ttl_secs)`, and a fresh
/// `decide()` re-pass over the stored bundle yields the same tier and
/// vetoes. Approval NEVER mutates the Verdict (advisory ratchet, SI-8) —
/// this function is read-only on both.
/// Honest limit of the re-pass (bead xir): it runs on a minimal ctx
/// (bundle + real ClassAssessment + default probe/policy), not the full
/// scan-cycle ctx (no open-file/lease indexes). Compared against this
/// cycle's full-ctx verdict it can only REFUSE more — a fact the full
/// ctx saw but the minimal ctx cannot makes tier/vetoes differ and the
/// gate defers. Stable candidate_id (bead xir) makes the stored
/// approval discoverable by a later scan of the same artifact.
fn review_approved_for(
    store: &hmcm_store::Store,
    bundle: &hmcm_core::EvidenceBundle,
    verdict: &Verdict,
    class: &hmcm_scan::veto::ClassAssessment,
    candidate_id: &str,
    policy_version: &str,
    cfg: &ReviewConfig,
    now: Timestamp,
) -> bool {
    if verdict.requires_review == ReviewLevel::None {
        return true; // no review required — gate is not consulted
    }
    // Advisory ratchet floor: review can never plan PROTECTED/UNKNOWN or
    // vetoed candidates, whatever the reviewers said.
    if verdict.tier == hmcm_core::Tier::Protected
        || verdict.tier == hmcm_core::Tier::Unknown
        || !verdict.vetoes.is_empty()
    {
        return false;
    }
    let Ok((bind, _, _, _)) = recompute_binding(bundle, verdict, candidate_id, policy_version, cfg)
    else {
        return false;
    };
    let Ok(Some(row)) = store.review_request_get(&bind) else {
        return false;
    };
    if row.status != "approved" {
        return false;
    }
    let Some(approved_at) = row.approved_at else {
        return false;
    };
    // Stored binding column must match the recomputed binding (rows
    // written before the binding column existed fail closed).
    if row.binding.as_deref() != Some(bind.as_str()) {
        return false;
    }
    let approval_deadline = approved_at.add(Duration::from_secs(cfg.approval_ttl_secs.max(1)));
    let deadline = row.expires_at.min(approval_deadline);
    if now >= deadline {
        return false;
    }
    // Fresh decide() re-pass: same tier + same vetoes, or the world moved.
    // Bead xir: the re-pass uses the REAL ClassAssessment from this
    // cycle (deterministic/audit/tool-native facts), not a fabricated
    // minimal one that structurally demoted every SAFE to UNCERTAIN.
    // It is still compared against this cycle's full-ctx verdict, so a
    // minimal-ctx blind spot (no open-file/lease index) can only refuse
    // more: any veto the full ctx found makes the tiers/vetoes differ.
    let fresh = fresh_decide_for_gate(bundle, class);
    fresh.tier == verdict.tier && fresh.vetoes == verdict.vetoes
}

/// Minimal-context decide() re-pass for the consumption gate. The bundle
/// carries the scan-time facts and `class` is this cycle's real
/// ClassAssessment; probe/coverage defaults stay conservative (they can
/// only ADD vetoes relative to the full scan ctx — the caller compares
/// against the full-ctx verdict, so a blind spot refuses, never admits).
fn fresh_decide_for_gate(
    bundle: &hmcm_core::EvidenceBundle,
    class: &hmcm_scan::veto::ClassAssessment,
) -> Verdict {
    use hmcm_scan::veto::StaticPolicy;
    // SAFETY of the unwrap: none — decide() is total/pure.
    let ctx = DecisionCtx {
        now: bundle.collected_at,
        mode: Mode::Enforce,
        home: bundle
            .path
            .ancestors()
            .last()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/")),
        admitted_roots: vec![bundle
            .canonical
            .ancestors()
            .find(|p| p.is_dir())
            .map(PathBuf::from)
            .unwrap_or_else(|| bundle.canonical.clone())],
        coverage: bundle.coverage.clone(),
        suspended_categories: HashSet::new(),
        tcc_gated_roots: vec![],
        open_files: vec![],
        open_files_index: None,
        lease_index: vec![],
        stowaway: StowawayScan::NotRun,
        worktree_state: None,
        probe: PathProbe {
            exists: Some(true),
            identity_available: bundle.fingerprint.is_some(),
            canonical_ok: true,
            escapes_admitted_roots: false,
            no_symlink_components: true,
            ancestor_has_protect_marker: false,
        },
        policy: Arc::new(StaticPolicy::default()),
        quarantine_move_safe: false,
        volume_avail_bytes: u64::MAX,
        volume_reserve_bytes: 0,
        fs_idle_days: 0.0,
        plan_referenced: false,
        class: class.clone(),
        // Consumption-gate re-pass: no live region probes (minimal ctx
        // refuses MORE than the full ctx, never less — a region veto on
        // the full verdict already mismatches this re-pass).
        region_proc: None,
        live_procs: vec![],
        region_budget: None,
    };
    decide(bundle, &ctx)
}

/// Run one §23.8 quorum CONCURRENTLY under the configured
/// `max_concurrency` bound: forensic → reviewers[0], risk →
/// reviewers[1] (positional roles in CliDispatcher), spawned as scoped
/// threads in waves of at most `bound`. Aggregation is the pure
/// `aggregate_quorum` — concurrency changes nothing about the outcome.
/// ponytail: ceiling on scheduler-auto-dispatched reviews per scan
/// cycle. The daily cycle budget is the real bound; this only stops one
/// huge scan from queuing an unbounded batch. Add queue-level coalescing
/// if scans ever outpace the workers.
const AUTO_REVIEW_PER_CYCLE: usize = 16;

/// Shared review dispatch batch (bead xir): build requests, persist
/// pending, run quorums, persist verdicts/status, record token spend,
/// ledger-annotate. Used by the `review_request` IPC handler AND the
/// scheduler auto-trigger at the end of a scan cycle — one dispatch
/// semantics, two entry points. Budgets/inflight are the caller's job
/// (checked BEFORE calling). Returns one report JSON per request.
#[allow(clippy::too_many_arguments)]
fn dispatch_review_batch(
    store: &hmcm_store::Store,
    shared: &Arc<Mutex<DaemonShared>>,
    cfg: &ReviewConfig,
    gathered: &[(String, hmcm_core::EvidenceBundle, Verdict)],
    policy_version: &str,
    now: Timestamp,
    used_tokens: u64,
    today: i64,
) -> Result<Vec<Value>, String> {
    let prompts = review_prompts_for(cfg);
    let ttl = Duration::from_secs(cfg.request_ttl_secs.max(300));
    let dispatcher = CliDispatcher::production(prompts.clone());
    let logging = review::LoggingDispatcher { inner: dispatcher };
    let max_conc = cfg.max_concurrency.max(1) as usize;
    let mut reports = Vec::new();
    for (cid, bundle, verdict) in gathered {
        if verdict.requires_review == ReviewLevel::None {
            continue; // nothing to review; collect_requests would skip too
        }
        let (reviewers, want) = effective_reviewers(cfg, verdict.requires_review);
        if want == 0 || reviewers.is_empty() {
            // Fail closed: no usable reviewer pool (config named only
            // unknown ids) — never dispatch to a pool that cannot meet
            // the threshold. Loader rejects this config today; belt and
            // suspenders for the live path.
            tracing::warn!("auto-review: no valid reviewer pool for candidate {cid} — skipped");
            continue;
        }
        let rc = review::ReviewCandidate {
            id: cid.as_str(),
            bundle,
            verdict,
            proposed_op_kind: "delete_tree", // matches the plan builder's only op today
            quorum: want,
        };
        let reqs = collect_requests(
            std::slice::from_ref(&rc),
            &reviewers,
            now,
            ttl,
            policy_version,
            &prompts,
        )
        .map_err(|e| format!("review request build: {e}"))?;
        for rreq in reqs {
            // Persist pending BEFORE dispatch so a crash mid-quorum
            // leaves an auditable pending row, not a silent gap.
            let row = ReviewRequestRow {
                id: rreq.id.clone(),
                ts: rreq.ts,
                evidence_hash: rreq.evidence_hash.clone(),
                candidate_ids: rreq.candidate_ids.clone(),
                bundle_json: serde_json::to_string(&rreq.bundle).unwrap_or_else(|_| "{}".into()),
                status: "pending".into(),
                quorum_needed: rreq.quorum,
                expires_at: rreq.expires_at,
                policy_version: Some(rreq.policy_version.clone()),
                prompt_sha256: Some(rreq.prompt_sha256.clone()),
                binding: Some(rreq.id.clone()),
                reviewers_json: Some(serde_json::to_string(&rreq.reviewers).unwrap_or_default()),
                approved_at: None,
                assurance: "same_host".into(),
            };
            store
                .review_request_upsert(row)
                .map_err(|e| e.to_string())?;

            let report = run_quorum_concurrent(&logging, &rreq, now, max_conc);
            // Persist every response (first vote wins at the store).
            for resp in &report.responses {
                let _ = store.review_verdict_upsert(ReviewVerdictRow {
                    request_id: resp.request_id.clone(),
                    reviewer: resp.reviewer.clone(),
                    session_id: None,
                    model_label: Some(resp.reviewer.clone()),
                    decision: resp.vote.as_str().into(),
                    confidence: resp.confidence,
                    reasons: resp.reasons.clone(),
                    missing_evidence: resp.missing_evidence.clone(),
                    latency_ms: resp.latency_ms,
                    ts: resp.ts,
                    binding: Some(rreq.id.clone()),
                });
            }
            let status = match report.outcome {
                QuorumOutcome::Approved => "approved",
                QuorumOutcome::Rejected => "rejected",
                QuorumOutcome::Partial => "partial",
            };
            // approved_at is only stamped on approval (gate TTL base);
            // upsert the full row again so the stored row carries it.
            if report.outcome == QuorumOutcome::Approved {
                let done = ReviewRequestRow {
                    id: rreq.id.clone(),
                    ts: rreq.ts,
                    evidence_hash: rreq.evidence_hash.clone(),
                    candidate_ids: rreq.candidate_ids.clone(),
                    bundle_json: serde_json::to_string(&rreq.bundle)
                        .unwrap_or_else(|_| "{}".into()),
                    status: status.into(),
                    quorum_needed: rreq.quorum,
                    expires_at: rreq.expires_at,
                    policy_version: Some(rreq.policy_version.clone()),
                    prompt_sha256: Some(rreq.prompt_sha256.clone()),
                    binding: Some(rreq.id.clone()),
                    reviewers_json: Some(
                        serde_json::to_string(&rreq.reviewers).unwrap_or_default(),
                    ),
                    approved_at: Some(now),
                    assurance: "same_host".into(),
                };
                let _ = store.review_request_upsert(done);
            } else {
                let _ = store.review_request_set_status(&rreq.id, status);
            }
            // Bead 0p2: record CLI-reported tokens (when the
            // envelope carried usage) against today's budget.
            // Dispatches without usage data add 0 — never estimated.
            let spent: u64 = report.responses.iter().filter_map(|r| r.tokens_used).sum();
            if spent > 0 {
                let mut s = shared.lock().unwrap();
                if s.review_token_day != today {
                    s.review_token_day = today;
                    s.review_tokens_today = used_tokens;
                }
                s.review_tokens_today = s.review_tokens_today.saturating_add(spent);
                review_tokens_today_store(store, today, s.review_tokens_today);
            }
            // Ledger-append the quorum annotation (advisory ratchet
            // text included; request/binding ids for audit joins).
            let mut ann = quorum_annotation(&report)
                .as_object()
                .cloned()
                .unwrap_or_default();
            ann.insert("candidate_id".into(), json!(cid));
            ann.insert("binding".into(), json!(rreq.id));
            let _ = store.ledger_append("review_quorum", ann, true);
            reports.push(json!({
                "request_id": rreq.id,
                "candidate_id": cid,
                "evidence_hash": rreq.evidence_hash,
                "outcome": report.outcome.as_str(),
                "approve": report.approve,
                "reject": report.reject,
                "abstain": report.abstain,
                "timeouts": report.timeouts,
                "expires_at": rreq.expires_at.as_millis(),
                "advisory_only": true,
            }));
        }
    }
    Ok(reports)
}

fn run_quorum_concurrent<D>(
    dispatcher: &D,
    req: &review::ReviewRequest,
    now: Timestamp,
    max_concurrency: usize,
) -> review::QuorumReport
where
    D: review::ReviewDispatcher + Sync,
{
    use std::sync::mpsc;
    let bound = max_concurrency.max(1);
    let mut responses = Vec::with_capacity(req.reviewers.len());
    for wave in req.reviewers.chunks(bound) {
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|scope| {
            for reviewer in wave {
                let tx = tx.clone();
                let scoped = req.for_reviewer(reviewer);
                scope.spawn(move || {
                    let _ = tx.send(dispatcher.dispatch(&scoped));
                });
            }
        });
        // Scope joined all wave threads; their senders are dropped.
        for r in rx.iter() {
            responses.push(r);
        }
    }
    aggregate_quorum(req, &responses, now)
}

// ---------------------------------------------------------------------------
// IPC dispatcher
// ---------------------------------------------------------------------------

struct DaemonDispatcher {
    daemon: Arc<Daemon>,
}

impl DaemonDispatcher {
    fn status(&self) -> Value {
        let d = &self.daemon;
        let s = d.shared.lock().unwrap();
        let paused: Vec<Value> = s
            .pause
            .active_list(s.scheduler.boot_mono_ms)
            .iter()
            .map(|(scope, secs)| json!({"scope": scope.as_str(), "resume_in_secs": secs}))
            .collect();
        json!({
            "daemon": {
                "pid": std::process::id(),
                "uptime_secs": d.started.elapsed().as_secs(),
                "mode": s.policy.mode().as_str(),
                "policy_version": s.policy.policy_version(),
                "version": env!("CARGO_PKG_VERSION"),
            },
            "socket": d.sock,
            "pressure": s.pressure_snapshot.clone().unwrap_or(Value::Null),
            "last_scan": s.last_scan.clone(),
            "pending_plans": s.plans.iter().filter(|p| !p.is_expired(d.clock.wall())).count(),
            "pending_manual_scans": s.scheduler.pending_manual_scans.len(),
            "index_reused_roots": s.scheduler.index_reused_roots.len(),
            "leases_active": d.leases.lock().map(|m| m.active_leases().len()).unwrap_or(0),
            "degraded": s.degraded.as_str(),
            "paused": paused,
            "dirty_roots": s.dirty.len(),
            "fsevents_dropped": s.dirty.dropped,
            "backpressure_events": s.backpressure_events,
            "scan_in_flight": s.scheduler.scan_in_flight,
            "recovery_blocking": s.recovery.as_ref().map(has_blocking_recovery).unwrap_or(false),
            "ledger": { "health": format!("{:?}", d.store.health()) },
        })
    }
}

/// Shared verify-sweep body (scheduler `VerifySweep` tick + `verify`
/// IPC). Bead ngx6: the ledger scan is O(all segments) — on a multi-GB
/// ledger it used to run while holding `shared`, starving IPC handlers
/// and every FSEvents callback for minutes. Now: (1) a pending-counter
/// gate skips the scan entirely when no verification is outstanding
/// (observe mode ⇒ never any), with a periodic ungated reconcile for
/// drift; (2) the scan + point resolution + `verification` appends run
/// lock-free; (3) `shared` is held only for the in-memory tracker fold;
/// (4) `regret_event` appends happen after unlock.
fn verify_pass_blocking(
    fs: &Arc<dyn FsOps>,
    store: &hmcm_store::Store,
    clock: &dyn hmcm_core::clock::Clock,
    shared: &Arc<Mutex<DaemonShared>>,
    full_scan_mono: &std::sync::atomic::AtomicU64,
    force_full_scan: &std::sync::atomic::AtomicBool,
    in_flight: &std::sync::atomic::AtomicBool,
) -> hmcm::verify_pass::VerifyPassReport {
    use std::sync::atomic::Ordering;
    // Single-flight: a concurrent manual/periodic pass must not
    // double-scan the ledger (and double-append resolutions). The
    // force flag stays set, so the next tick still rescans.
    if in_flight.swap(true, Ordering::AcqRel) {
        return hmcm::verify_pass::VerifyPassReport::default();
    }
    struct InFlight<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for InFlight<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _flight = InFlight(in_flight);
    let now = clock.mono_ms();
    let pending = store
        .meta_get(hmcm_store::VERIFY_PENDING_META_KEY)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let forced = force_full_scan.swap(false, Ordering::Relaxed);
    let reconcile_due = forced
        || now.saturating_sub(full_scan_mono.load(Ordering::Relaxed))
            >= VERIFY_FULL_SCAN_INTERVAL_MS;
    if pending == 0 && !reconcile_due {
        return hmcm::verify_pass::VerifyPassReport::default();
    }
    if reconcile_due {
        full_scan_mono.store(now, Ordering::Relaxed);
    }
    let (rep, signals) = hmcm::verify_pass::run_verify_pass_collect(fs, store, clock);
    if rep.completed > 0 {
        // Each completed verdict resolves one pending record. Clamp at
        // 0: legacy/pre-counter records can drive it negative without
        // harm (the reconcile scan re-checks the ledger regardless).
        if let Ok(Some(cur)) = store.meta_get(hmcm_store::VERIFY_PENDING_META_KEY) {
            if let Ok(n) = cur.parse::<u64>() {
                let _ = store.meta_set(
                    hmcm_store::VERIFY_PENDING_META_KEY,
                    &n.saturating_sub(rep.completed as u64).to_string(),
                );
            }
        }
    }
    if signals.is_empty() {
        return rep;
    }
    let payloads = {
        let mut s = shared.lock().unwrap();
        signals
            .iter()
            .map(|sig| regret_events::outcome_payload(&mut s.policy.regret, clock, sig))
            .collect::<Vec<_>>()
    };
    for p in payloads {
        let _ = store.ledger_append(hmcm_store::ledger::kinds::REGRET_EVENT, p, true);
    }
    rep
}

impl CommandHandler for DaemonDispatcher {
    fn handle(&self, req: &Request) -> Result<Value, IpcError> {
        match req.cmd.as_str() {
            "status" => Ok(self.status()),
            "doctor" => {
                let deep = req
                    .args
                    .get("deep")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || req
                        .args
                        .get("fix")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                let mut report = crate::doctor::collect(deep);
                if deep {
                    report.checks.extend(crate::doctor::collect_deep_extras());
                }
                serde_json::to_value(&report)
                    .map_err(|e| IpcError::Frame(format!("doctor serialize: {e}")))
            }
            "scan_now" => self.scan_now(req),
            "plan" => self.plan(req),
            "approve" => self.approve(req),
            "reject" => self.reject(req),
            "cancel" => self.cancel(req),
            "list" => self.list(req),
            "show" => self.show(req),
            "pause" => self.pause(req),
            "resume" => self.resume(req),
            "mode" => self.mode(req),
            "restore" => self.quarantine_restore(req),
            "verify" => self.verify_cmd(req),
            "quarantine_list" => self.quarantine_list(req),
            "quarantine_restore" => self.quarantine_restore(req),
            "quarantine_purge_now" => self.quarantine_purge_now(req),
            "lease_acquire" => self.lease_acquire(req),
            "lease_release" => self.lease_release(req),
            "lease_heartbeat" => self.lease_heartbeat(req),
            "lease_list" | "leases" => self.lease_list(req),
            // §26.3 hook-shim commands owned by the agent subsystem.
            // HandlerError{code,message} maps 1:1 onto IpcError::protocol.
            "lease_scan" | "lease_release_candidate" => self
                .daemon
                .lease_ipc
                .handle(&req.cmd, &req.args)
                .map_err(|e| IpcError::protocol(&e.code, e.message)),
            "agent_sessions" => self.agent_sessions(),
            "review_request" => self.review_request(req),
            "review_status" => self.review_status(req),
            "regret_report" => self.regret_report(),
            "replay" => self.replay(req),
            "ledger_tail" => self.ledger_tail(req),
            "ledger_stats" => self.ledger_stats(),
            // S52.3 rollout gates — read-only reports over the ledger.
            "soak_report" => self.soak_report(req),
            "phase2_report" => self.phase2_report(req),
            "journal_tail" => self.journal_tail(req),
            "config_get" => self.config_get(req),
            "policy_get" => self.policy_get(),
            "policy_set_mode" => self.policy_set_mode(req),
            "shutdown" => {
                self.daemon.shutdown.notify_one();
                Ok(
                    json!({"draining": true, "timeout_secs": self.daemon.cfg.shutdown_timeout.as_secs()}),
                )
            }
            _ => Err(IpcError::protocol(
                codes::HMCMM_4001,
                format!("unknown command: {}", req.cmd),
            )),
        }
    }
}

impl DaemonDispatcher {
    // -- scan / plan ---------------------------------------------------------

    fn scan_now(&self, req: &Request) -> Result<Value, IpcError> {
        let d = &self.daemon;
        let roots: Option<Vec<PathBuf>> =
            req.args.get("roots").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(PathBuf::from))
                    .collect()
            });
        let full = req
            .args
            .get("full")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        {
            let mut s = d.shared.lock().unwrap();
            if !s
                .scheduler
                .request_manual_scan(d.cfg.queue_capacity.min(64))
            {
                s.backpressure_events += 1;
                return Err(IpcError::protocol(codes::E_BUSY, "scan queue full"));
            }
            // Roots ride in lockstep with the manual request (drained in
            // tick() when the Scan(Manual) action is emitted).
            s.manual_scan_roots.push_back(roots.clone());
        }
        d.wake.notify_one();
        Ok(json!({
            "queued": true,
            "kind": "manual",
            "roots": roots.map(|r| r.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()),
            "full": full,
        }))
    }

    fn plan(&self, req: &Request) -> Result<Value, IpcError> {
        let d = &self.daemon;
        let approve_safe = req
            .args
            .get("approve_safe")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (plan_json, plan) = {
            let s = d.shared.lock().unwrap();
            let now = d.clock.wall();
            let p = s
                .plans
                .iter()
                .rev()
                .find(|p| !p.is_expired(now) && !s.rejected_plans.contains(&p.plan_id))
                .cloned();
            match p {
                Some(p) => {
                    let j = serde_json::to_value(&p).map_err(|e| IpcError::Frame(e.to_string()))?;
                    (j, Some(p))
                }
                None => return Err(IpcError::protocol(codes::E_NOTFOUND, "no pending plan")),
            }
        };
        if !approve_safe {
            return Ok(plan_json);
        }
        // `approve_safe` — submit every safe-tier item through the same
        // admission path as `approve` (mode + policy gates).
        let Some(p) = plan else {
            return Ok(plan_json);
        };
        let submitted = self.dispatch_plan_items(&p, &HashSet::new(), false)?;
        let mut out = plan_json;
        if let Some(o) = out.as_object_mut() {
            o.insert("auto_approved".into(), json!(true));
            o.insert("submitted".into(), json!(submitted));
        }
        Ok(out)
    }

    /// Shared approve/auto-approve tail: admission-check each item and
    /// submit admitted ops to the exec worker. Returns submitted count.
    fn dispatch_plan_items(
        &self,
        plan: &Plan,
        only: &HashSet<String>,
        dry_run: bool,
    ) -> Result<usize, IpcError> {
        let d = &self.daemon;
        let (mode, view, admitted_roots, canary_roots) = {
            let s = d.shared.lock().unwrap();
            (
                s.policy.mode(),
                s.policy.policy_view(),
                s.admitted_roots.clone(),
                // S52.3: canary.roots allowlist (empty ⇒ canary mutates
                // nothing — fail-closed).
                s.policy
                    .loaded
                    .as_ref()
                    .map(|l| l.paths.canary_roots.clone())
                    .unwrap_or_default(),
            )
        };
        if !scheduler::mode_allows(mode, Capability::Exec) {
            return Err(IpcError::protocol(
                codes::E_MODE,
                format!("mode {} does not permit exec", mode.as_str()),
            ));
        }
        let mut admitted_ops = Vec::new();
        for item in &plan.items {
            if !only.is_empty() && !only.contains(&item.candidate_id) {
                continue;
            }
            if scheduler::exec_admitted(mode, item.op.kind_name(), view.as_ref())
                && canary_scope_admits(mode, &canary_roots, &item.op)
            {
                admitted_ops.push(item.clone());
            }
        }
        if dry_run {
            return Ok(admitted_ops.len());
        }
        let exec_guard = d.exec.lock().unwrap();
        let Some(worker) = exec_guard.as_ref() else {
            return Err(IpcError::protocol(codes::E_CAP, "exec worker not running"));
        };
        let mut submitted = 0usize;
        for item in &admitted_ops {
            let cancel = never_cancel();
            // §23.9 cell attribution (bead 4m5): artifact class comes
            // from the stored evidence bundle; skip_class stays None ⇒
            // "executed" (SAFE plan items carry no veto).
            let artifact_class = {
                let s = d.shared.lock().unwrap();
                s.evidence
                    .get(&item.candidate_id)
                    .and_then(|v| v.get("category"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            // q90: the scan-time volume key on the item is the expected
            // identity; legacy plans without one resolve live at
            // dispatch (volume_attrs on the op's mount) so revalidation
            // still compares against a real key. Failure ⇒ None + warn
            // (exec fails closed on mismatch until the parent's
            // revalidate fix lands).
            let expected_volume = item.volume.clone().or_else(|| {
                resolve_dispatch_volume(self.daemon.pal.vol.as_ref(), item.op.primary_path())
            });
            let ctx = OpExecContext {
                cycle_id: 0, // GAP: plan doesn't carry cycle_id
                candidate_id: item.candidate_id.clone(),
                tier: item.tier,
                policy_version: plan.policy_version.clone(),
                mode,
                admitted_roots: admitted_roots.clone(),
                home: crate::paths::home_dir(),
                expected_volume,
                est_bytes: item.size_bytes,
                artifact_class,
                skip_class: None,
            };
            let (req, _reply_rx) = ExecRequest::new(item.op.clone(), ctx, cancel.clone());
            match worker.submit(req) {
                Ok(rx) => {
                    {
                        let mut s = d.shared.lock().unwrap();
                        s.cancels.insert(item.candidate_id.clone(), cancel);
                    }
                    // Consume the result on a blocking thread → publish
                    // exec_result event + drop the cancel token.
                    let events = d.events.clone();
                    let shared = d.shared.clone();
                    let cid = item.candidate_id.clone();
                    std::thread::spawn(move || {
                        if let Ok(res) = rx.recv() {
                            let _ = events.publish(ipc::event(
                                2,
                                "exec_result",
                                json!({
                                    "candidate_id": cid,
                                    "op_kind": res.op_kind,
                                    "terminal": format!("{:?}", res.terminal),
                                    "bytes_freed_measured": res.bytes_freed_measured,
                                }),
                            ));
                            {
                                let mut sh = shared.lock().unwrap();
                                sh.cancels.remove(&cid);
                                let next = exec_consec_next(
                                    sh.exec_consec_failures,
                                    res.terminal,
                                    res.failure,
                                );
                                if next != sh.exec_consec_failures {
                                    tracing::info!(
                                        exec_consec_failures = next,
                                        terminal = ?res.terminal,
                                        "exec circuit-breaker counter updated"
                                    );
                                }
                                sh.exec_consec_failures = next;
                            }
                        }
                    });
                    submitted += 1;
                }
                Err(e) => {
                    tracing::warn!("exec submit {} failed: {e}", item.candidate_id);
                    let mut s = d.shared.lock().unwrap();
                    s.backpressure_events += 1;
                }
            }
        }
        Ok(submitted)
    }

    /// `review_request` (54y step 2): build §23.8 requests for candidates
    /// with `requires_review != None`, dispatch forensic→reviewers[0] +
    /// risk→reviewers[1] CONCURRENTLY (bounded by
    /// `review.max_concurrency`), persist request + verdicts via the
    /// existing store commands, set status, ledger-append the quorum
    /// annotation. Approval is ADVISORY ONLY (SI-8) — nothing here
    /// mutates a Verdict; the plan consumption gate is the only consumer.
    ///
    /// Blocking: dispatches run reviewer CLIs (≤120s each, bounded
    /// concurrency), so this handler blocks its connection task for the
    /// quorum duration — the reply IS the completed report. The IPC
    /// serve loop is per-connection spawned, so other clients are
    /// unaffected.
    fn review_request(&self, req: &Request) -> Result<Value, IpcError> {
        let d = &self.daemon;
        let candidate_ids: Vec<String> = req
            .args
            .get("candidate_ids")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if candidate_ids.is_empty() {
            return Err(IpcError::protocol(
                codes::E_ARG,
                "review_request requires candidate_ids",
            ));
        }
        let (cfg, policy_version) = {
            let s = d.shared.lock().unwrap();
            (s.policy.config.review.clone(), s.policy.policy_version())
        };
        if !cfg.enabled {
            return Err(IpcError::protocol(
                codes::E_CAP,
                "review disabled in policy (review.enabled=false)",
            ));
        }
        // Gather (bundle, verdict) from the bounded review cache.
        let gathered: Vec<(String, hmcm_core::EvidenceBundle, Verdict)> = {
            let s = d.shared.lock().unwrap();
            candidate_ids
                .iter()
                .filter_map(|id| {
                    s.review_bundles
                        .get(id)
                        .map(|(b, v, _a)| (id.clone(), b.clone(), v.clone()))
                })
                .collect()
        };
        if gathered.is_empty() {
            return Err(IpcError::protocol(
                codes::E_NOTFOUND,
                "none of the candidate_ids are known to this daemon cycle",
            ));
        }
        let now = d.clock.wall();
        // Bead 0p2 budgets — fail closed BEFORE any dispatch:
        // - cycles: distinct review_requests created today (UTC) vs
        //   `max_cycles_per_day`; a store read failure refuses dispatch.
        // - tokens: CLI-reported usage today vs `max_tokens_per_day`
        //   (best-effort; see GAP on `review_tokens_today_load`).
        // - global concurrency: refuse while other review_request calls
        //   hold the daemon-wide dispatch slots (`max_concurrency`).
        let (day_start_ms, today) = {
            let ms = now.as_millis();
            (utc_day(ms) * 86_400_000, utc_day(ms))
        };
        let max_cycles = cfg.max_cycles_per_day;
        if max_cycles == 0 {
            return Err(IpcError::protocol(
                codes::E_CAP,
                "review daily cycle budget is 0 (max_cycles_per_day=0)",
            ));
        }
        let used_cycles = d
            .store
            .review_requests_count_since(day_start_ms, day_start_ms + 86_400_000)
            .map_err(|e| {
                IpcError::protocol(
                    codes::E_CAP,
                    format!("review budget check failed (fail closed): {e}"),
                )
            })?;
        // Candidates that actually need review (level != None) each
        // create one request row; refuse upfront if the batch would
        // exceed the budget — partial dispatch would be worse.
        let need: u64 = gathered
            .iter()
            .filter(|(_, _, v)| v.requires_review != ReviewLevel::None)
            .count() as u64;
        if used_cycles.saturating_add(need) > max_cycles {
            return Err(IpcError::protocol(
                codes::E_CAP,
                format!(
                    "review daily cycle budget exhausted: {used_cycles} used + {need} requested > max_cycles_per_day={max_cycles}"
                ),
            ));
        }
        let used_tokens = review_tokens_today_load(&d.store, today)
            .map_err(|e| IpcError::protocol(codes::E_CAP, e))?;
        if cfg.max_tokens_per_day > 0 && used_tokens >= cfg.max_tokens_per_day {
            return Err(IpcError::protocol(
                codes::E_CAP,
                format!(
                    "review daily token budget exhausted: {used_tokens} used >= max_tokens_per_day={}",
                    cfg.max_tokens_per_day
                ),
            ));
        }
        {
            let mut s = d.shared.lock().unwrap();
            if s.review_token_day != today {
                s.review_token_day = today;
                s.review_tokens_today = used_tokens;
            }
            if (s.review_in_flight as u64) >= cfg.max_concurrency.max(1) {
                return Err(IpcError::protocol(
                    codes::E_CAP,
                    "review concurrency bound reached (daemon-wide)",
                ));
            }
            s.review_in_flight += 1;
        }
        // Released on every exit path below via the guard drop.
        struct ReviewInflightGuard<'a>(&'a Daemon);
        impl Drop for ReviewInflightGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut s) = self.0.shared.lock() {
                    s.review_in_flight = s.review_in_flight.saturating_sub(1);
                }
            }
        }
        let _inflight = ReviewInflightGuard(d);
        let psha = prompts_sha256(&review_prompts_for(&cfg));
        let reports = dispatch_review_batch(
            &d.store,
            &d.shared,
            &cfg,
            &gathered,
            &policy_version,
            now,
            used_tokens,
            today,
        )
        .map_err(|e| IpcError::Frame(format!("review dispatch: {e}")))?;
        Ok(json!({
            "reports": reports,
            "requested": gathered.len(),
            "prompt_sha256": psha,
            "policy_version": policy_version,
        }))
    }

    /// `review_status`: read back the stored request + verdicts (and the
    /// aggregated outcome) by request/binding id.
    fn review_status(&self, req: &Request) -> Result<Value, IpcError> {
        let d = &self.daemon;
        let rid = req
            .args
            .get("request_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rid.is_empty() {
            return Err(IpcError::protocol(
                codes::E_ARG,
                "review_status requires request_id",
            ));
        }
        let row = d
            .store
            .review_request_get(rid)
            .map_err(|e| IpcError::protocol(codes::E_JOURNAL, e.to_string()))?
            .ok_or_else(|| IpcError::protocol(codes::E_NOTFOUND, "review request not found"))?;
        let verdicts = d
            .store
            .review_verdicts_for_request(rid)
            .map_err(|e| IpcError::protocol(codes::E_JOURNAL, e.to_string()))?;
        Ok(json!({
            "request_id": row.id,
            "binding": row.binding,
            "status": row.status,
            "outcome": row.status,
            "evidence_hash": row.evidence_hash,
            "candidate_ids": row.candidate_ids,
            "quorum_needed": row.quorum_needed,
            "policy_version": row.policy_version,
            "prompt_sha256": row.prompt_sha256,
            "approved_at": row.approved_at.map(|t| t.as_millis()),
            "expires_at": row.expires_at.as_millis(),
            "assurance": row.assurance,
            "verdicts": verdicts.iter().map(|v| json!({
                "reviewer": v.reviewer,
                "decision": v.decision,
                "confidence": v.confidence,
                "reasons": v.reasons,
                "missing_evidence": v.missing_evidence,
                "latency_ms": v.latency_ms,
                "ts": v.ts.as_millis(),
                "binding": v.binding,
            })).collect::<Vec<_>>(),
        }))
    }

    fn approve(&self, req: &Request) -> Result<Value, IpcError> {
        let plan_id = req
            .args
            .get("plan_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let only: HashSet<String> = req
            .args
            .get("only")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let dry_run = req
            .args
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let plan = {
            let s = self.daemon.shared.lock().unwrap();
            if s.rejected_plans.contains(plan_id) {
                return Err(IpcError::protocol(codes::E_STALE, "plan was rejected"));
            }
            let p = s
                .plans
                .iter()
                .find(|p| p.plan_id == plan_id)
                .cloned()
                .ok_or_else(|| IpcError::protocol(codes::E_NOTFOUND, "plan not found"))?;
            if p.is_expired(self.daemon.clock.wall()) {
                return Err(IpcError::protocol(codes::E_STALE, "plan expired"));
            }
            // Re-verify fingerprint binding (§21.4): the approved item set
            // must hash to the recorded fingerprint.
            if plan_fingerprint(&p.items) != p.fingerprint {
                return Err(IpcError::protocol(
                    codes::E_STALE,
                    "plan fingerprint mismatch — items changed since plan",
                ));
            }
            p
        };

        // Admission preview for the reply.
        let (mode, view) = {
            let s = self.daemon.shared.lock().unwrap();
            (s.policy.mode(), s.policy.policy_view())
        };
        let mut admitted = 0usize;
        let mut denied = Vec::new();
        for item in &plan.items {
            if !only.is_empty() && !only.contains(&item.candidate_id) {
                continue;
            }
            if scheduler::exec_admitted(mode, item.op.kind_name(), view.as_ref()) {
                admitted += 1;
            } else {
                denied.push(
                    json!({"candidate_id": item.candidate_id, "reason": "policy/mode denied"}),
                );
            }
        }
        if dry_run {
            return Ok(json!({
                "plan_id": plan_id,
                "dry_run": true,
                "would_execute": admitted,
                "denied": denied,
            }));
        }
        let submitted = self.dispatch_plan_items(&plan, &only, false)?;
        Ok(json!({
            "plan_id": plan_id,
            "submitted": submitted,
            "denied": denied,
        }))
    }

    fn reject(&self, req: &Request) -> Result<Value, IpcError> {
        let plan_id = req
            .args
            .get("plan_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut s = self.daemon.shared.lock().unwrap();
        if !s.plans.iter().any(|p| p.plan_id == plan_id) {
            return Err(IpcError::protocol(codes::E_NOTFOUND, "plan not found"));
        }
        s.rejected_plans.insert(plan_id.to_string());
        Ok(json!({"plan_id": plan_id, "state": "rejected"}))
    }

    fn cancel(&self, req: &Request) -> Result<Value, IpcError> {
        let op_id = req
            .args
            .get("op_id")
            .or_else(|| req.args.get("candidate_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut s = self.daemon.shared.lock().unwrap();
        match s.cancels.get(op_id) {
            Some(c) => {
                c.cancel();
                s.cancels.remove(op_id);
                Ok(json!({"op_id": op_id, "cancelled": true}))
            }
            None => Err(IpcError::protocol(
                codes::E_NOTFOUND,
                "no in-flight op with that id",
            )),
        }
    }

    fn list(&self, req: &Request) -> Result<Value, IpcError> {
        let s = self.daemon.shared.lock().unwrap();
        let now = self.daemon.clock.wall();
        let filter_tier = req
            .args
            .get("filter")
            .and_then(|f| f.get("tier"))
            .and_then(Value::as_str);
        let filter_state = req
            .args
            .get("filter")
            .and_then(|f| f.get("state"))
            .and_then(Value::as_str);
        let limit = req.args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
        let mut items = Vec::new();
        for p in s.plans.iter().rev() {
            if p.is_expired(now) || s.rejected_plans.contains(&p.plan_id) {
                continue;
            }
            for i in &p.items {
                if let Some(t) = filter_tier {
                    if i.tier.as_str() != t {
                        continue;
                    }
                }
                items.push(json!({
                    "plan_id": p.plan_id,
                    "candidate_id": i.candidate_id,
                    "tier": i.tier.as_str(),
                    "size_bytes": i.size_bytes,
                    "state": filter_state.unwrap_or("planned"),
                    "op_kind": i.op.kind_name(),
                }));
                if items.len() >= limit {
                    break;
                }
            }
            if items.len() >= limit {
                break;
            }
        }
        Ok(json!(items))
    }

    fn show(&self, req: &Request) -> Result<Value, IpcError> {
        let op_id = req
            .args
            .get("op_id")
            .or_else(|| req.args.get("candidate_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let s = self.daemon.shared.lock().unwrap();
        if let Some(ev) = s.evidence.get(op_id) {
            return Ok(json!({"candidate_id": op_id, "evidence": ev}));
        }
        for p in s.plans.iter().rev() {
            if let Some(i) = p.items.iter().find(|i| i.candidate_id == op_id) {
                return Ok(json!({
                    "plan_id": p.plan_id,
                    "candidate_id": i.candidate_id,
                    "tier": i.tier.as_str(),
                    "size_bytes": i.size_bytes,
                    "evidence_hash": i.evidence_hash,
                    "op": i.op,
                }));
            }
        }
        Err(IpcError::protocol(
            codes::E_NOTFOUND,
            "op/candidate not found",
        ))
    }

    fn pause(&self, req: &Request) -> Result<Value, IpcError> {
        let scope_s = req
            .args
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("all");
        let secs = req.args.get("secs").and_then(Value::as_u64).unwrap_or(3600);
        let scope = PauseScope::parse(scope_s)
            .ok_or_else(|| IpcError::protocol(codes::E_ARG, "scope must be exec|scan|all"))?;
        let now = self.daemon.clock.mono_ms();
        self.daemon
            .shared
            .lock()
            .unwrap()
            .pause
            .pause(scope, secs, now);
        Ok(json!({"scope": scope_s, "paused_for_secs": secs}))
    }

    fn resume(&self, req: &Request) -> Result<Value, IpcError> {
        let scope_s = req
            .args
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("all");
        let scope = PauseScope::parse(scope_s)
            .ok_or_else(|| IpcError::protocol(codes::E_ARG, "scope must be exec|scan|all"))?;
        self.daemon.shared.lock().unwrap().pause.resume(scope);
        Ok(json!({"scope": scope_s, "resumed": true}))
    }

    // -- policy / config ------------------------------------------------------

    fn mode(&self, req: &Request) -> Result<Value, IpcError> {
        // `mode` = get when no `mode` arg, set when present (same surface
        // as policy_get/policy_set_mode for §39 ergonomics).
        match req.args.get("mode").and_then(Value::as_str) {
            Some(m) => {
                let mut r = Request {
                    v: req.v,
                    id: req.id.clone(),
                    cmd: "policy_set_mode".into(),
                    args: req.args.clone(),
                };
                r.args = json!({"mode": m});
                self.policy_set_mode(&r)
            }
            None => self.policy_get(),
        }
    }

    fn policy_get(&self) -> Result<Value, IpcError> {
        let s = self.daemon.shared.lock().unwrap();
        Ok(json!({
            "mode": s.policy.mode().as_str(),
            "policy_version": s.policy.policy_version(),
            "source": if s.policy.loaded.is_some() { "loaded" } else { "observe_only_bootstrap" },
            "transitions": s.policy.mode_machine.transition_count(),
            "allows_mutation": s.policy.mode().allows_mutation(),
            "suspended_categories": s.policy.suspended_categories().iter().collect::<Vec<_>>(),
        }))
    }

    fn policy_set_mode(&self, req: &Request) -> Result<Value, IpcError> {
        let mode_s = req.args.get("mode").and_then(Value::as_str).unwrap_or("");
        let target = Mode::parse(mode_s)
            .ok_or_else(|| IpcError::protocol(codes::E_ARG, format!("invalid mode '{mode_s}'")))?;
        let d = &self.daemon;
        let (from, transition) = {
            let mut s = d.shared.lock().unwrap();
            let now = d.clock.wall();
            // Conservative evidence: shadow/canary-cycle metrics aren't
            // tracked yet (GAP) — promotions requiring them are rejected
            // honestly by the state machine.
            let ev = policy::PromotionEvidence {
                shadow_days_met: false,
                shadow_clean: true,
                canary_cycles_met: false,
                regret_rate_ok: s.policy.regret.suspensions().next().is_none(),
                // Fail closed: no safety-incident ledger query / clean-
                // window tracker exists yet, so these are UNKNOWN, never
                // assumed-true. Canary->enforce and fallback_safe
                // recovery stay rejected until real sources land.
                zero_safety_incidents: false,
                clean_windows_met: false,
            };
            let req2 = policy::TransitionRequest {
                to: target,
                manual: true,
                evidence: ev,
            };
            let from = s.policy.mode_machine.mode();
            let modes_cfg = s.policy.config.modes.clone();
            match s.policy.mode_machine.try_transition(&modes_cfg, req2, now) {
                Ok(t) => (from, Some(t)),
                Err(policy::Reject::Noop) => (from, None),
                Err(policy::Reject::Guard(g)) => {
                    return Err(IpcError::protocol(
                        codes::E_MODE,
                        format!("transition {from:?}→{target:?} rejected: {g}"),
                    ))
                }
            }
        };
        if let Some(t) = &transition {
            let mut m = Map::new();
            m.insert("from".into(), json!(t.from.as_str()));
            m.insert("to".into(), json!(t.to.as_str()));
            m.insert("cause".into(), json!("manual"));
            m.insert("note".into(), json!(&t.note));
            m.insert("source".into(), json!("ipc"));
            let _ = d.store.ledger_append("policy_transition", m, true);
            d.notify.dispatch(
                Category::ModeChange,
                "hmcm: mode change",
                &format!("{} → {}", from.as_str(), target.as_str()),
            );
        }
        Ok(json!({"mode": mode_s, "from": from.as_str(), "transitioned": transition.is_some()}))
    }

    fn config_get(&self, req: &Request) -> Result<Value, IpcError> {
        let key = req.args.get("key").and_then(Value::as_str).unwrap_or("");
        let s = self.daemon.shared.lock().unwrap();
        // Serve the RESOLVED guardian config as YAML, pick `key` by
        // dotted path.
        let yaml = serde_yaml::to_value(&s.policy.config).unwrap_or(serde_yaml::Value::Null);
        let picked = key
            .split('.')
            .filter(|p| !p.is_empty())
            .fold(Some(&yaml), |cur, part| cur?.get(part))
            .cloned()
            .unwrap_or(serde_yaml::Value::Null);
        Ok(json!({
            "key": key,
            "value": serde_json::to_value(picked).unwrap_or(Value::Null),
            "policy_version": s.policy.policy_version(),
        }))
    }

    // -- quarantine -----------------------------------------------------------

    fn quarantine_list(&self, req: &Request) -> Result<Value, IpcError> {
        let state = req.args.get("state").and_then(Value::as_str);
        let stats = req
            .args
            .get("stats")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let entries = self.daemon.qsvc.list(state)?;
        if stats {
            let mut by_state: HashMap<String, u64> = HashMap::new();
            let mut bytes = 0u64;
            for e in &entries {
                let st = e.get("state").and_then(Value::as_str).unwrap_or("unknown");
                *by_state.entry(st.to_string()).or_default() += 1;
                bytes += e.get("bytes").and_then(Value::as_u64).unwrap_or(0);
            }
            return Ok(json!({"count": entries.len(), "bytes": bytes, "by_state": by_state}));
        }
        Ok(json!(entries))
    }

    fn quarantine_restore(&self, req: &Request) -> Result<Value, IpcError> {
        let mode = self
            .daemon
            .shared
            .lock()
            .map(|s| s.policy.mode())
            .unwrap_or(Mode::Observe);
        if !scheduler::mode_allows(mode, Capability::QuarantineRestore) {
            return Err(IpcError::protocol(
                codes::E_MODE,
                "mode does not permit restore",
            ));
        }
        let id = req
            .args
            .get("entry_id")
            .or_else(|| req.args.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if id.is_empty() {
            return Err(IpcError::protocol(codes::E_ARG, "entry_id required"));
        }
        // Blocking fs op — rare + user-initiated; runs inline (handler
        // contract prefers cheap handlers; restore latency is bounded by
        // entry size — GAP if large restores need a worker queue).
        // Snapshot the entry FIRST — a successful restore of something
        // hmcm cleaned IS the §23.9 regret signal (RecreatedInUse).
        let pre_entry = self.daemon.qsvc.get_entry(id).ok();
        let out = self.daemon.qsvc.restore(id)?;
        if let Some(entry) = pre_entry {
            let sig = RegretSignal {
                // GAP: QuarantineEntry doesn't persist artifact category
                // or the originating candidate — the cell degrades to
                // (tier_at_scan × "quarantine" × "unknown") until the
                // index schema carries them.
                cell: CellKey::new(entry.tier_at_scan.as_str(), "quarantine", "unknown"),
                outcome: WatchOutcome::RecreatedInUse,
                op_id: format!("qrestore:{}", entry.id),
                candidate_id: None,
                detected_via: "restore",
                detail: format!(
                    "entry {} restored to {}",
                    entry.id,
                    out.get("restored_path")
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                ),
            };
            if let Ok(mut s) = self.daemon.shared.lock() {
                let _ = regret_events::record_outcome(
                    &mut s.policy.regret,
                    &self.daemon.store,
                    self.daemon.clock.as_ref(),
                    &sig,
                );
            }
        }
        Ok(out)
    }

    /// `verify` IPC — run one post-op verification-resolution sweep
    /// on demand (same pass the scheduler's VerifySweep tick runs).
    /// Runs in a background thread so heavy stores don't block the IPC
    /// client; response acknowledges the request.
    ///
    /// Audit fix 2026-12-20: `args.op_id` is no longer silently
    /// discarded. The verify machinery resolves PENDING verification
    /// records — there is no per-op verify path — so an explicit
    /// op_id that matches nothing is rejected here (fail closed, the
    /// same contract `approve`/`reject` keep for unknown plan ids)
    /// instead of pretending to verify and running a full sweep.
    fn verify_cmd(&self, req: &Request) -> Result<Value, IpcError> {
        if let Some(op_id) = req.args.get("op_id").and_then(Value::as_str) {
            // Bound the lookup to the last day: verify points fire
            // within ≤5min of commit, so older records can have no
            // pending verification, and an unbounded ledger scan would
            // blow the CLI's 30s reply window on real (multi-GB) data.
            let now_ms = self.daemon.clock.wall().as_millis();
            let from_ms = now_ms - 86_400_000;
            match verify_op_exists(self.daemon.store.ledger_dir(), op_id, from_ms) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(IpcError::protocol(
                        codes::E_NOTFOUND,
                        format!("no verification record for op {op_id}"),
                    ));
                }
                Err(e) => {
                    return Err(IpcError::protocol(
                        codes::E_NOTFOUND,
                        format!("verify op lookup failed: {e}"),
                    ));
                }
            }
        }
        let d = &self.daemon;
        let fs = d.pal.fs.clone();
        let store = d.store.clone();
        let clock = d.clock.clone();
        let shared = d.shared.clone();
        let full_scan = d.verify_full_scan_mono.clone();
        // Manual verify is explicit intent — force the reconcile path so
        // the pass actually scans even when the pending counter is 0 and
        // the periodic reconcile isn't due yet. Signal via the shared
        // force flag (not by poisoning the timestamp to 0, which raced
        // concurrent verifies into double full scans).
        let force = d.verify_force_full_scan.clone();
        let flight = d.verify_in_flight.clone();
        force.store(true, std::sync::atomic::Ordering::Relaxed);
        std::thread::spawn(move || {
            let rep = verify_pass_blocking(
                &fs,
                &store,
                clock.as_ref(),
                &shared,
                full_scan.as_ref(),
                force.as_ref(),
                flight.as_ref(),
            );
            tracing::info!(
                progressed = rep.progressed,
                completed = rep.completed,
                malformed = rep.malformed,
                "verify pass (manual) complete"
            );
        });
        Ok(json!({
            "accepted": true,
            "running": true,
        }))
    }

    fn quarantine_purge_now(&self, req: &Request) -> Result<Value, IpcError> {
        let mode = self
            .daemon
            .shared
            .lock()
            .map(|s| s.policy.mode())
            .unwrap_or(Mode::Observe);
        if !scheduler::mode_allows(mode, Capability::Purge) {
            return Err(IpcError::protocol(
                codes::E_MODE,
                "mode does not permit purge",
            ));
        }
        let id = req
            .args
            .get("entry_id")
            .or_else(|| req.args.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if id.is_empty() {
            return Err(IpcError::protocol(codes::E_ARG, "entry_id required"));
        }
        let d = &self.daemon;
        // Snapshot lease paths (no mutex across fs work).
        let lease_snap = d.leases.lock().ok().map(|m| LeaseCheckSnapshot {
            paths: m
                .all_entries()
                .into_iter()
                .filter(|e| {
                    e.state != hmcm_core::LeaseState::Released
                        && e.state != hmcm_core::LeaseState::Expired
                })
                .map(|e| e.lease.path)
                .collect(),
        });
        let view = d.shared.lock().unwrap().policy.policy_view();
        let pol_check = PolicyCheckAdapter { view };
        let pressure = pressure_level_from_snapshot(&d.shared);
        d.qsvc.purge(
            id,
            lease_snap
                .as_ref()
                .map(|l| l as &dyn hmcm_quarantine::purge::LeaseCheck),
            Some(&pol_check),
            pressure,
            0, // manual single-op purge: no cycle accumulation
        )
    }

    // -- leases -----------------------------------------------------------------

    /// Parse + validate the optional wire `ttl_secs` against the lease
    /// manager's bounds (`[MIN_REQUESTED_TTL, LeaseConfig.max_ttl]`).
    /// Absent/null ⇒ `None` (manager grants `default_ttl`). Present but
    /// malformed or out of range ⇒ `E_ARG` — fail closed, never clamped
    /// (bead elx: a clamped TTL silently hides operator error).
    fn ttl_arg(&self, req: &Request) -> Result<Option<Duration>, IpcError> {
        let Some(raw) = req.args.get("ttl_secs") else {
            return Ok(None);
        };
        if raw.is_null() {
            return Ok(None);
        }
        let secs = raw.as_u64().ok_or_else(|| {
            IpcError::protocol(
                codes::E_ARG,
                "ttl_secs must be an unsigned integer (seconds)",
            )
        })?;
        let mgr = self.daemon.leases.lock().unwrap();
        match mgr.validate_requested_ttl(Some(Duration::from_secs(secs))) {
            Ok(_) => Ok(Some(Duration::from_secs(secs))),
            Err(LeaseError::InvalidTtl {
                requested_secs,
                min_secs,
                max_secs,
            }) => Err(IpcError::protocol(
                codes::E_ARG,
                format!("ttl_secs {requested_secs} out of range [{min_secs}, {max_secs}]"),
            )),
            Err(e) => Err(IpcError::protocol("HMCMM-L001", e.to_string())),
        }
    }

    fn lease_acquire(&self, req: &Request) -> Result<Value, IpcError> {
        let d = &self.daemon;
        let path = req
            .args
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| IpcError::protocol(codes::E_ARG, "path required"))?;
        let owner = req
            .args
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("cli")
            .to_string();
        let session_id = req
            .args
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        // Validate ttl_secs BEFORE locking for the acquire (fail closed
        // even if the path is locked / the lease would deduplicate).
        let ttl = self.ttl_arg(req)?;
        let mut mgr = d.leases.lock().unwrap();
        let areq = hmcm::agent::AcquireRequest {
            path,
            owner: owner.clone(),
            session_id: session_id.clone(),
            kind: LeaseKind::Manual,
            ttl,
            agent_meta: None,
        };
        match mgr.acquire(areq) {
            Ok(res) => Ok(json!({
                "lease_id": res.entry.lease_id,
                "path": res.entry.lease.path,
                "owner": res.entry.lease.owner,
                "session_id": res.entry.lease.session_id,
                "expires_at": res.entry.lease.expires_at.as_millis(),
                "ttl_secs": res.ttl.as_secs(),
                "deduplicated": res.deduplicated,
            })),
            Err(LeaseError::InvalidTtl {
                requested_secs,
                min_secs,
                max_secs,
            }) => Err(IpcError::protocol(
                codes::E_ARG,
                format!("ttl_secs {requested_secs} out of range [{min_secs}, {max_secs}]"),
            )),
            Err(e) => Err(IpcError::protocol("HMCMM-L001", e.to_string())),
        }
    }

    fn lease_release(&self, req: &Request) -> Result<Value, IpcError> {
        let path = req
            .args
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let owner = req
            .args
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("cli");
        let session_id = req.args.get("session_id").and_then(Value::as_str);
        let mut mgr = self.daemon.leases.lock().unwrap();
        let n = mgr.release(owner, session_id, path.as_deref());
        Ok(json!({"released": n}))
    }

    fn lease_heartbeat(&self, req: &Request) -> Result<Value, IpcError> {
        let path = req
            .args
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let owner = req
            .args
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("cli");
        let session_id = req.args.get("session_id").and_then(Value::as_str);
        // Same validated ttl_secs contract as lease_acquire (bead elx):
        // absent ⇒ default_ttl grant; out of range ⇒ E_ARG, fail closed.
        let ttl = self.ttl_arg(req)?;
        let mut mgr = self.daemon.leases.lock().unwrap();
        let outcomes = mgr.heartbeat(owner, session_id, path.as_deref(), ttl);
        Ok(json!({
            "outcomes": outcomes.iter().map(|o| format!("{o:?}")).collect::<Vec<_>>()
        }))
    }

    fn lease_list(&self, req: &Request) -> Result<Value, IpcError> {
        let mgr = self.daemon.leases.lock().unwrap();
        let path_filter = req
            .args
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let session_filter = req.args.get("session_id").and_then(Value::as_str);
        let entries: Vec<Value> = mgr
            .all_entries()
            .into_iter()
            .filter(|e| {
                path_filter
                    .as_ref()
                    .map(|p| e.lease.path == *p || e.lease.path.starts_with(p))
                    .unwrap_or(true)
                    && session_filter
                        .map(|s| e.lease.session_id.as_deref() == Some(s))
                        .unwrap_or(true)
            })
            .map(|e| {
                json!({
                    "lease_id": e.lease_id,
                    "path": e.lease.path,
                    "owner": e.lease.owner,
                    "session_id": e.lease.session_id,
                    "state": format!("{:?}", e.state),
                    "expires_at": e.lease.expires_at.as_millis(),
                })
            })
            .collect();
        Ok(json!(entries))
    }

    // -- misc --------------------------------------------------------------------

    fn agent_sessions(&self) -> Result<Value, IpcError> {
        // No live session poller wired (bead). Report honestly from
        // leases + config so the command is useful for dogfood/ops.
        let leases = self.daemon.store.lease_load_all().unwrap_or_default();
        let hook_agents_enabled = self
            .daemon
            .shared
            .lock()
            .map(|s| s.policy.config.agents.enabled.clone())
            .unwrap_or_default();
        Ok(json!({
            "wired": false,
            "status": "session poller not wired (agent session-poller bead pending)",
            "active_leases": leases.len(),
            "hook_agents_enabled": hook_agents_enabled,
        }))
    }

    fn replay(&self, req: &Request) -> Result<Value, IpcError> {
        let from = req
            .args
            .get("from")
            .and_then(Value::as_i64)
            .unwrap_or(i64::MIN);
        let to = req
            .args
            .get("to")
            .and_then(Value::as_i64)
            .unwrap_or(i64::MAX);
        let limit = req
            .args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(200)
            .min(1000) as usize;
        let dir = self.daemon.store.ledger_dir().clone();
        let rows = std::thread::spawn(move || {
            // Read newest segments first and stop once we have `limit`
            // matching rows. Full-ledger scans are too slow on real
            // machines (multi-GB ledgers).
            let mut files: Vec<_> = std::fs::read_dir(&dir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("ledger.") && n.ends_with(".jsonl"))
                        .unwrap_or(false)
                })
                .collect();
            files.sort();
            files.reverse();
            let mut candidates = 0u64;
            let mut decisions = 0u64;
            let mut items: Vec<Value> = Vec::new();
            'outer: for path in files {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let mut lines: Vec<&str> = text.lines().collect();
                lines.reverse();
                for line in lines {
                    let Ok(v) = serde_json::from_str::<Value>(line) else {
                        continue;
                    };
                    let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
                    if kind != "candidate" && kind != "decision" {
                        continue;
                    }
                    let ts = v.get("ts_ms").and_then(Value::as_i64).unwrap_or(0);
                    if ts < from || ts >= to {
                        continue;
                    }
                    if kind == "candidate" {
                        candidates += 1;
                    } else {
                        decisions += 1;
                    }
                    // Ledger records are FLAT JSONL rows (the `payload`
                    // shape exists only after `LedgerRecord` decode). Never
                    // fabricate a nested payload — return the raw record.
                    items.push(v);
                    if items.len() >= limit {
                        break 'outer;
                    }
                }
            }
            items.reverse(); // chronological
            Ok::<_, hmcm_core::error::HmcmError>((items, candidates, decisions))
        })
        .join()
        .map_err(|_| IpcError::protocol(codes::E_JOURNAL, "replay panicked".to_string()))?
        .map_err(|e| IpcError::protocol(codes::E_JOURNAL, format!("replay: {e}")))?;
        let (items, candidates, decisions) = rows;
        Ok(
            json!({"from": from, "to": to, "candidates": candidates, "decisions": decisions, "items": items, "bounded": true}),
        )
    }

    fn regret_report(&self) -> Result<Value, IpcError> {
        let s = self.daemon.shared.lock().unwrap();
        let suspensions: Vec<Value> = s
            .policy
            .regret
            .suspensions()
            .map(|s| {
                json!({
                    "cell": s.cell_key.as_str(),
                    "suspended_at": s.suspended_at.as_millis(),
                    "observed_n": s.observed_n,
                    "observed_regrets": s.observed_regrets,
                })
            })
            .collect();
        Ok(json!({
            "suspended_cells": suspensions,
            "suspended_categories": s.policy.suspended_categories().iter().collect::<Vec<_>>(),
            "config": {
                "watch_window_secs": s.policy.config.regret.watch_window_secs,
                "window_days": s.policy.config.regret.window_days,
                "min_samples": s.policy.config.regret.min_samples,
                "re_enable": s.policy.config.regret.re_enable,
            },
        }))
    }

    fn ledger_tail(&self, req: &Request) -> Result<Value, IpcError> {
        let n = req
            .args
            .get("n")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .min(1000);
        let ledger_dir = self.daemon.store.ledger_dir().clone();
        let mut segs: Vec<PathBuf> = std::fs::read_dir(&ledger_dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
                    .collect()
            })
            .unwrap_or_default();
        segs.sort();
        let kinds = req.args.get("kinds").and_then(Value::as_array);
        Ok(json!(ledger_tail_segs(&segs, n as usize, kinds)))
    }

    fn ledger_stats(&self) -> Result<Value, IpcError> {
        let dir = self.daemon.store.ledger_dir();
        let active_bytes = ledger_active_bytes(&self.daemon.store);
        let total_bytes = ledger_total_bytes(&self.daemon.store);
        let mut segments = 0u32;
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "jsonl").unwrap_or(false)
                    && e.metadata().map(|m| m.is_file()).unwrap_or(false)
                {
                    segments += 1;
                }
            }
        }
        Ok(json!({
            "bytes": total_bytes,
            "active_bytes": active_bytes,
            "archive_bytes": total_bytes.saturating_sub(active_bytes),
            "segments": segments,
            "health": format!("{:?}", self.daemon.store.health()),
        }))
    }

    /// Single-flight gate-report spawn (soak/phase2): in-process guard
    /// first, then cached-result checks, then exactly one worker.
    /// Store-meta errors never spawn — an unreachable store means the
    /// completion write would vanish too, so report running instead.
    fn gate_report_spawn<F>(&self, key: &str, meta_key: &str, compute: F) -> Result<Value, IpcError>
    where
        F: FnOnce() -> Result<Value, hmcm_core::error::HmcmError> + Send + 'static,
    {
        let pid = std::process::id();
        let now_ms = self.daemon.clock.wall().as_millis();
        {
            let sh = self.daemon.shared.lock().unwrap();
            if sh.gate_reports_in_flight.contains(key) {
                return Ok(json!({"accepted": true, "running": true, "key": key}));
            }
        }
        match self.daemon.store.meta_get(meta_key) {
            Ok(Some(raw)) => {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if gate_report_running_for_owner(&v, pid)
                        && !gate_report_marker_stale(&v, now_ms)
                    {
                        return Ok(json!({"accepted": true, "running": true, "key": key}));
                    }
                    if let Some(result) = fresh_gate_report_result(&v, now_ms) {
                        return Ok(result);
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!("gate report {key}: meta_get failed ({e}); not spawning");
                return Ok(json!({"accepted": true, "running": true, "key": key}));
            }
        }
        {
            let mut sh = self.daemon.shared.lock().unwrap();
            if !sh.gate_reports_in_flight.insert(key.to_string()) {
                return Ok(json!({"accepted": true, "running": true, "key": key}));
            }
        }
        if let Err(e) = self.daemon.store.meta_set(
            meta_key,
            &json!({"status":"running","key":key,"started_ms":now_ms,"heartbeat_ms":now_ms,"owner_pid":pid}).to_string(),
        ) {
            tracing::warn!("gate report {key}: running-marker write failed: {e}");
        }
        let store = self.daemon.store.clone();
        let clock = self.daemon.clock.clone();
        let shared = self.daemon.shared.clone();
        let mk = meta_key.to_string();
        let k2 = key.to_string();
        std::thread::spawn(move || {
            // Drop guard: the in-flight key is released on ANY exit
            // (panic included) — an explicit remove at the end would
            // leak the key forever if the thread panicked above it.
            struct FlightClear {
                shared: Arc<Mutex<DaemonShared>>,
                key: String,
            }
            impl Drop for FlightClear {
                fn drop(&mut self) {
                    if let Ok(mut sh) = self.shared.lock() {
                        sh.gate_reports_in_flight.remove(&self.key);
                    }
                }
            }
            let _flight = FlightClear {
                shared: shared.clone(),
                key: k2.clone(),
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(compute));
            let v = match result {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => json!({"status":"error","error": e.to_string()}),
                Err(_) => json!({"status":"error","error":"gate report worker panicked"}),
            };
            let finished_ms = clock.wall().as_millis();
            let wrapper = json!({"finished_ms": finished_ms, "result": v}).to_string();
            if let Err(e) = store.meta_set(&mk, &wrapper) {
                tracing::warn!("gate report {k2}: completion write failed ({e}); retrying once");
                if let Err(e2) = store.meta_set(&mk, &wrapper) {
                    tracing::error!("gate report {k2}: completion write retry failed: {e2}");
                }
            }
        });
        Ok(json!({"accepted": true, "running": true, "key": key}))
    }

    /// Phase-1 gate (E13): ≥`days` (default 7) of candidates+verdicts+
    /// coverage with ZERO mutating clean_ops. args.days overrides.
    /// Runs async because real ledgers can be multi-GB.
    fn soak_report(&self, req: &Request) -> Result<Value, IpcError> {
        let days = req
            .args
            .get("days")
            .and_then(Value::as_u64)
            .unwrap_or(policy::SOAK_REQUIRED_DAYS);
        let key = format!("soak:{days}");
        let meta_key = format!("hmcm.gate_report.{key}");
        let dir = self.daemon.store.ledger_dir().clone();
        self.gate_report_spawn(&key, &meta_key, move || {
            policy::rollout::soak_report(&dir, days)
                .and_then(|r| serde_json::to_value(&r).map_err(hmcm_core::error::HmcmError::Json))
        })
    }

    /// Phase-2 gate (E13): ≥50 verified ops, restore roundtrip, reclaim
    /// confirmed, regret=0 AND zero unexplained bad outcomes.
    fn phase2_report(&self, req: &Request) -> Result<Value, IpcError> {
        let mut criteria = policy::Phase2Criteria::default();
        if let Some(n) = req.args.get("min_verified_ops").and_then(Value::as_u64) {
            criteria.min_verified_ops = n;
        }
        let key = format!("phase2:{}", criteria.min_verified_ops);
        let meta_key = format!("hmcm.gate_report.{key}");
        let dir = self.daemon.store.ledger_dir().clone();
        self.gate_report_spawn(&key, &meta_key, move || {
            policy::rollout::phase2_exit_report(&dir, &criteria)
                .and_then(|r| serde_json::to_value(&r).map_err(hmcm_core::error::HmcmError::Json))
        })
    }

    fn journal_tail(&self, req: &Request) -> Result<Value, IpcError> {
        let n = req
            .args
            .get("n")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .min(1000);
        let path = self.daemon.store.journal_path().clone();
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut lines: Vec<Value> = text
            .lines()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(n as usize)
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        lines.reverse();
        Ok(json!(lines))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::clock::Clock as _;
    use hmcm_core::Tier;
    use hmcm_store::rows::SweepIndexRow;

    #[test]
    fn review_queue_bounds_backlog_and_drains_without_polling() {
        let q = ReviewQueue::new(2);
        let mk = |n: u32| ReviewJob {
            gathered: Vec::new(),
            now: Timestamp::from_millis(n as i64),
        };
        assert_eq!(q.push(mk(1)), ReviewPush::Queued);
        assert_eq!(q.push(mk(2)), ReviewPush::Queued);
        assert_eq!(q.push(mk(3)), ReviewPush::Full);
        assert_eq!(q.pop().unwrap().now.as_millis(), 1);
        assert_eq!(q.pop().unwrap().now.as_millis(), 2);
        q.finish();
        q.finish();
        q.push(mk(4)); // freed slot accepts new work
        assert_eq!(q.pop().unwrap().now.as_millis(), 4);
        q.finish();
        q.stop();
        assert_eq!(q.push(mk(5)), ReviewPush::Stopping);
        assert!(q.pop().is_none()); // no jobs left, stopping wakes blocked pop
    }

    /// DaemonDispatcher over a full test Daemon (tempdir store, in-memory
    /// leases on a ManualClock; AgentLeaseConfig defaults: default_ttl
    /// 900s, max_ttl 24h, debounce 60s). The tempdir is leaked into the
    /// returned Arc<Daemon> via its store handle — tests never touch the
    /// real data root.
    fn lease_dispatcher() -> (DaemonDispatcher, Arc<hmcm_testkit::ManualClock>) {
        use hmcm_scan::adapters::builtin_adapters;
        let dir = tempfile::tempdir().unwrap();
        // Leak the tempdir handle: Daemon owns paths under it and the
        // store keeps it open; the OS reclaims on process exit (test only).
        let root = dir.path().to_path_buf();
        std::mem::forget(dir);
        let clock = Arc::new(hmcm_testkit::ManualClock::new(1_000_000, 1_700_000_000_000));
        let shared_clock: SharedClock = clock.clone();
        let (store, _) = hmcm_store::Store::open(&root, shared_clock.clone()).unwrap();
        let shared = Arc::new(Mutex::new(DaemonShared {
            scheduler: SchedulerState::new(0),
            cycles: CycleTracker::new(),
            dirty: DirtyRoots::new(8),
            sweep_dirty: DirtyRoots::new(8),
            fsevents_watching: BTreeSet::new(),
            pause: PauseSet::default(),
            policy: Policy::load_or_fallback(None, None).policy,
            forecasters: ForecasterPool::new(ForecastConfig::default()),
            last_trigger: Trigger::Clear,
            pressure_snapshot: None,
            last_pressure_level: None,
            degraded: DegradationLevel::Normal,
            monitor: MonitorState::new(),
            plans: VecDeque::new(),
            rejected_plans: HashSet::new(),
            evidence: HashMap::new(),
            review_bundles: HashMap::new(),
            plan_referenced: HashSet::new(),
            cancels: HashMap::new(),
            scan_history: VecDeque::new(),
            last_scan: None,
            open_files: Vec::new(),
            open_files_mono_ms: 0,
            open_files_complete: false,
            backpressure_events: 0,
            recovery: None,
            admitted_roots: Vec::new(),
            exclude_roots: Vec::new(),
            manual_scan_roots: VecDeque::new(),
            tcc_fda: None,
            tcc_folders_denied: Vec::new(),
            telemetry_retention_ms: 30 * 24 * 3600 * 1000,
            last_ledger_maintenance_mono: 0,
            last_heartbeat_mono_ms: 0,
            exec_consec_failures: 0,
            gate_reports_in_flight: HashSet::new(),
            last_wal_checkpoint_mono: 0,
            review_token_day: -1,
            review_tokens_today: 0,
            review_in_flight: 0,
        }));
        let leases = Arc::new(Mutex::new(LeaseManager::in_memory(
            AgentLeaseConfig::default(),
            shared_clock.clone(),
        )));
        let lease_ipc = LeaseIpcHandlers::with_noop_sink(leases.clone(), shared_clock.clone());
        let daemon = Arc::new(Daemon {
            data_root: root.clone(),
            sock: root.join("hmcm.sock"),
            store: store.clone(),
            clock: shared_clock.clone(),
            pal: hmcm_macos::pal::MacOsPal::new(),
            notify: Arc::new(NotifyDispatcher::new(
                Box::new(crate::notify_dispatch::MemThrottleStore::default()),
                Box::new(crate::notify_dispatch::NullLedger),
            )),
            shared,
            cfg: SchedulerConfig::defaults(),
            guardian: GuardianConfig::default(),
            adapters: builtin_adapters(),
            leases,
            lease_ipc,
            exec: Mutex::new(None),
            qsvc: Arc::new(QuarantineSvc::new(
                store.clone(),
                Arc::new(hmcm_testkit::FakeFs::new()),
                Arc::new(hmcm_testkit::MockVolumeOps::new()),
                shared_clock.clone(),
                hmcm_quarantine::purge::PurgeConfig::default(),
            )),
            events: EventBus::new(),
            shutdown: Arc::new(tokio::sync::Notify::new()),
            reviews: Arc::new(ReviewQueue::new(4)),
            review_workers: Mutex::new(Vec::new()),
            wake: Arc::new(tokio::sync::Notify::new()),
            fsevents: Mutex::new(Vec::new()),
            instance: crate::instance::InstanceLock::acquire(&root.join("daemon.lock")).unwrap(),
            started: std::time::Instant::now(),
            cpu_prev: Mutex::new(None),
            deny_cache: Arc::new(hmcm_macos::timeout_fs::DenialCache::new(
                Duration::from_secs(3600),
            )),
            verify_full_scan_mono: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            verify_force_full_scan: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            verify_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        (DaemonDispatcher { daemon }, clock)
    }

    fn lease_req(cmd: &str, args: Value) -> Request {
        Request {
            v: 2,
            id: "t1".into(),
            cmd: cmd.into(),
            args,
        }
    }

    #[test]
    fn lease_acquire_ttl_secs_applied_and_reported() {
        let (d, clock) = lease_dispatcher();
        let wall0 = clock.wall_ms();
        let r = d
            .lease_acquire(&lease_req(
                "lease_acquire",
                json!({"path": "/tmp/hmcm-elx-a", "owner": "cli", "session_id": "s1", "ttl_secs": 3600}),
            ))
            .unwrap();
        assert_eq!(r["ttl_secs"], 3600);
        assert_eq!(r["expires_at"].as_i64().unwrap() - wall0, 3_600_000);
        assert_eq!(r["deduplicated"], false);
        assert!(r.get("note").is_none(), "stale GAP note must be gone: {r}");

        // Absent ttl_secs => default_ttl grant, reported as such.
        let r = d
            .lease_acquire(&lease_req(
                "lease_acquire",
                json!({"path": "/tmp/hmcm-elx-b", "owner": "cli", "session_id": "s2"}),
            ))
            .unwrap();
        assert_eq!(r["ttl_secs"], 900);
        assert_eq!(r["expires_at"].as_i64().unwrap() - wall0, 900_000);

        // Explicit null (CLI sends ttl_secs: null when flag omitted) => default.
        let r = d
            .lease_acquire(&lease_req(
                "lease_acquire",
                json!({"path": "/tmp/hmcm-elx-c", "owner": "cli", "session_id": "s3", "ttl_secs": null}),
            ))
            .unwrap();
        assert_eq!(r["ttl_secs"], 900);
    }

    #[test]
    fn lease_acquire_ttl_out_of_range_fails_closed() {
        let (d, _clock) = lease_dispatcher();
        for bad in [json!(0), json!(59), json!(86_401), json!("3600"), json!(-5)] {
            let err = d
                .lease_acquire(&lease_req(
                    "lease_acquire",
                    json!({"path": "/tmp/hmcm-elx-x", "owner": "cli", "session_id": "s1", "ttl_secs": bad}),
                ))
                .unwrap_err();
            let IpcError::Protocol { code, message, .. } = err else {
                panic!("expected protocol error, got {err:?}");
            };
            assert_eq!(code, codes::E_ARG, "bad={bad}");
            assert!(message.contains("ttl_secs"), "bad={bad}: {message}");
        }
        // Nothing was granted by any rejected call.
        let mgr = d.daemon.leases.lock().unwrap();
        assert!(mgr.all_entries().is_empty());
    }

    #[test]
    fn lease_heartbeat_ttl_secs_applied_and_validated() {
        let (d, clock) = lease_dispatcher();
        d.lease_acquire(&lease_req(
            "lease_acquire",
            json!({"path": "/tmp/hmcm-elx-hb", "owner": "cli", "session_id": "s1"}),
        ))
        .unwrap();
        clock.advance(61_000); // past the 60s debounce
        let r = d
            .lease_heartbeat(&lease_req(
                "lease_heartbeat",
                json!({"path": "/tmp/hmcm-elx-hb", "owner": "cli", "session_id": "s1", "ttl_secs": 3600}),
            ))
            .unwrap();
        let out = r["outcomes"][0].as_str().unwrap();
        assert!(
            out.contains("ttl_secs: 3600"),
            "effective TTL reported: {out}"
        );
        {
            let mgr = d.daemon.leases.lock().unwrap();
            assert_eq!(
                mgr.all_entries()[0].expires_mono_ms,
                clock.mono() + 3_600_000
            );
        }

        // Out-of-range heartbeat ttl fails closed (E_ARG), lease untouched.
        let err = d
            .lease_heartbeat(&lease_req(
                "lease_heartbeat",
                json!({"path": "/tmp/hmcm-elx-hb", "owner": "cli", "session_id": "s1", "ttl_secs": 30}),
            ))
            .unwrap_err();
        let IpcError::Protocol { code, .. } = err else {
            panic!("expected protocol error");
        };
        assert_eq!(code, codes::E_ARG);
        let mgr = d.daemon.leases.lock().unwrap();
        assert_eq!(
            mgr.all_entries()[0].expires_mono_ms,
            clock.mono() + 3_600_000
        );
    }

    #[test]
    fn ledger_cap_archive_is_not_busy_gated_but_vacuum_is() {
        // Bead ww25 live-lock regression: with a scan in flight the
        // VACUUM track stays gated, but the size-cap archive (disk
        // rescue) must still be due once its cooldown elapses. The
        // cap track itself now lives on an independent task (boot
        // step 16b) — this fn only admits VACUUM/age-archive.
        assert!(
            !ledger_maintenance_due(10_000_000, true, 0),
            "VACUUM waits for the scan to finish"
        );
        assert!(
            !ledger_maintenance_due(10_000_000, false, 10_000_000),
            "cooldown honored"
        );
        let t = 10_000_000 + LEDGER_MAINTENANCE_COOLDOWN_MS;
        assert!(ledger_maintenance_due(t, false, 10_000_000));
    }

    /// Bead zq1s: missing-id get must answer promptly (E_NOTFOUND) from
    /// the read-only connection even while a writer holds EXCLUSIVE —
    /// the old checked `Db::open` stalled restore/purge >120s here.
    #[test]
    fn quarantine_get_missing_id_prompt_under_writer_lock() {
        let (d, _clock) = lease_dispatcher();
        let db_path = d.daemon.qsvc.db_path.clone();
        // Schema is applied by the async store worker; on a contended
        // test host it can still be pending here, and the read-only
        // get would then fail "no such table" → E_JOURNAL instead of
        // E_NOTFOUND. Create it deterministically first.
        hmcm_quarantine::index::open_index(&db_path).unwrap();
        let writer = rusqlite::Connection::open(&db_path).unwrap();
        writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
        writer
            .execute(
                "INSERT INTO meta (key, value) VALUES ('probe', '1') \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [],
            )
            .unwrap();
        let started = std::time::Instant::now();
        let err = d.daemon.qsvc.get_entry("nope").unwrap_err();
        let elapsed = started.elapsed();
        writer.execute_batch("ROLLBACK").unwrap();
        assert!(
            elapsed < Duration::from_secs(10),
            "get_entry stalled behind the writer lock for {elapsed:?}"
        );
        let IpcError::Protocol { code, message, .. } = err else {
            panic!("expected protocol error, got {err:?}");
        };
        assert_eq!(code, codes::E_NOTFOUND);
        assert_eq!(message, "quarantine entry nope not found");
    }

    /// Bead ngx6: the verify sweep gates its O(ledger) scan on the
    /// pending counter (observe mode ⇒ never any), skips cleanly when
    /// nothing is due, and — when a verification IS pending — resolves
    /// it lock-free, folds the outcome under a brief `shared` hold, and
    /// decrements the counter.
    #[test]
    fn verify_pass_blocking_gates_and_resolves() {
        let (d, clock) = lease_dispatcher();
        let store = d.daemon.store.clone();
        let shared = d.daemon.shared.clone();
        let fs = d.daemon.pal.fs.clone();
        let key = hmcm_store::VERIFY_PENDING_META_KEY;

        // pending=0 + reconcile not due → skip without stamping the
        // reconcile atomic.
        let not_due = Arc::new(std::sync::atomic::AtomicU64::new(clock.mono_ms()));
        let no_force = std::sync::atomic::AtomicBool::new(false);
        let rep = verify_pass_blocking(
            &fs,
            &store,
            clock.as_ref(),
            &shared,
            not_due.as_ref(),
            &no_force,
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert_eq!(rep.completed, 0);
        assert_eq!(
            not_due.load(std::sync::atomic::Ordering::Relaxed),
            clock.mono_ms()
        );

        // Seed one unresolved verification (all points already due on
        // the manual clock) + pending counter = 1.
        let v = hmcm_exec::verify::VerificationRecord {
            op_id: "op-v1".into(),
            op_kind: "delete".into(),
            before_avail_bytes: 0,
            after_avail_bytes: 0,
            signed_delta_bytes: 0,
            expected_reclaim_bytes: 0,
            scheduled_offsets_ms: [30_000, 60_000, 300_000],
            points: hmcm_exec::verify::schedule_points(0),
            verdict: None,
            confounded: false,
            confounders: hmcm_exec::verify::Confounders::default(),
            candidate_id: None,
            tier: Some("safe".into()),
            artifact_class: Some("test".into()),
            skip_class: Some("executed".into()),
            target_path: None,
        };
        let payload = serde_json::to_value(&v).unwrap();
        store
            .ledger_append("verification", payload.as_object().unwrap().clone(), true)
            .unwrap();
        store.meta_set(key, "1").unwrap();

        // Reconcile-due atomic (0) forces the scan regardless.
        let due = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let rep = verify_pass_blocking(
            &fs,
            &store,
            clock.as_ref(),
            &shared,
            due.as_ref(),
            &no_force,
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert_eq!(rep.completed, 1, "due verification must finalize");
        assert_eq!(
            store.meta_get(key).unwrap().as_deref(),
            Some("0"),
            "pending counter decremented per finalized verdict"
        );
        // A follow-up pass with nothing pending skips the scan again.
        let rep = verify_pass_blocking(
            &fs,
            &store,
            clock.as_ref(),
            &shared,
            due.as_ref(),
            &no_force,
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert_eq!(rep.completed, 0);
    }

    #[test]
    fn review_queue_stop_wakes_a_blocked_worker() {
        let q = Arc::new(ReviewQueue::new(1));
        let w = q.clone();
        let worker = std::thread::spawn(move || w.pop().map(|j| j.now));
        // The worker may not have reached `wait` yet; stop() sets the
        // flag and notify_all, so either path returns None promptly.
        q.stop();
        assert!(worker.join().unwrap().is_none());
    }

    #[test]
    fn boot_sweep_reuses_only_warm_clean_roots() {
        let mut dirty = DirtyRoots::new(8);
        dirty.mark(PathBuf::from("/sample/dirty/nested"), false);
        let roots = vec![
            PathBuf::from("/sample/warm"),
            PathBuf::from("/sample/cold"),
            PathBuf::from("/sample/dirty"),
        ];
        let keys: Vec<String> = roots
            .iter()
            .map(|r| format!("sweep_fp:{}", r.to_string_lossy()))
            .collect();
        let values = vec![Some("fp".into()), None, Some("fp".into())];
        let counts = vec![500, 0, 500];

        let reuse = sweep_reuse_decision_fn(&roots, &keys, &values, &counts, &dirty);
        assert_eq!(reuse, vec![true, false, false]);

        // No real user data: verdict ceiling is tested on the coverage
        // flag alone — any reused root forces REPORT_ONLY.
        let mut cov = Coverage::default();
        cov.fd_sweep_completed = true;
        cov.tcc.fda = Some(true);
        assert_eq!(cov.tier_ceiling(), Tier::Safe);
        cov.index_reused_roots = vec![PathBuf::from("/sample/warm")];
        assert!(!cov.clean_for_safe());
        assert_eq!(cov.tier_ceiling(), Tier::ReportOnly);
    }

    #[test]
    fn steady_sweep_skips_only_validated_watched_clean_roots() {
        let root = PathBuf::from("/sample/warm");
        let mut validated = BTreeSet::new();
        let mut watched = BTreeSet::new();
        // Cold start: no baseline walk this boot → must walk once.
        assert!(!sweep_may_skip(false, false, &validated, &watched, &root));
        // Baseline walked but no live fsevents watch → still walks.
        validated.insert(root.clone());
        assert!(!sweep_may_skip(false, false, &validated, &watched, &root));
        // Watched + validated + clean → skips the walk entirely.
        watched.insert(root.clone());
        assert!(sweep_may_skip(false, false, &validated, &watched, &root));
        // Any fsevents mark (or drop flag) forces a re-fingerprint.
        assert!(!sweep_may_skip(true, false, &validated, &watched, &root));
        // Boot pass keeps the 86p reuse (REPORT_ONLY-capped downstream).
        assert!(sweep_may_skip(
            false,
            true,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &root
        ));
        assert!(!sweep_may_skip(
            true,
            true,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &root
        ));

        // sweep_dirty survives scan-style take() only via from_take:
        // pre-sweep marks replay for decisions while live marks persist.
        let mut live = DirtyRoots::new(8);
        live.mark(PathBuf::from("/sample/warm"), false);
        let (entries, dropped) = live.take();
        assert!(entries.contains(&root) && !dropped);
        assert!(live.is_empty(), "take consumed the pre-sweep marks");
        let pre = DirtyRoots::from_take(entries, dropped);
        assert!(pre.is_dirty(&root));
        // A mark landing mid-sweep stays live → next pass re-walks.
        live.mark(PathBuf::from("/sample/warm"), false);
        assert!(live.is_dirty(&root));
    }

    /// A budget-truncated walk must never earn validation (2ih fix):
    /// its skipped subtrees were never indexed, so `sweep_validated`
    /// must not contain the root and it must be re-dirtied for retry.
    #[test]
    fn truncated_walk_does_not_validate() {
        use hmcm_scan::walkfd::{BudgetKind, WalkStats};
        let mut st = WalkStats::default();
        assert!(!walk_truncated(&st), "complete walk validates");
        st.stop = Some(BudgetKind::MaxEntriesTotal);
        assert!(walk_truncated(&st), "entry-budget stop must not validate");
        let mut st = WalkStats::default();
        st.budget_skipped_dirs = 3;
        assert!(walk_truncated(&st), "budget-skipped dirs must not validate");
        let mut st = WalkStats::default();
        st.dir_entry_capped = 1;
        assert!(walk_truncated(&st), "per-dir entry cap must not validate");
        let mut st = WalkStats::default();
        st.scan_errors = 2;
        assert!(walk_truncated(&st), "scan errors must not validate");
        let mut st = WalkStats::default();
        st.fd_escapes = 1;
        assert!(walk_truncated(&st), "fd escapes must not validate");
    }

    fn row(dev: u64, ino: u64, path: &str, mtime: i64) -> SweepIndexRow {
        SweepIndexRow {
            root: PathBuf::from("/r"),
            dev,
            ino,
            file_id: ino,
            path: PathBuf::from(path),
            kind: "File".into(),
            size_bytes: 10,
            mtime_ns: mtime,
            nlink: 1,
            fs_flags: 0,
        }
    }

    #[test]
    fn sweep_fingerprint_order_independent() {
        let a = vec![row(1, 1, "/r/a", 1), row(1, 2, "/r/b", 2)];
        let b = vec![row(1, 2, "/r/b", 2), row(1, 1, "/r/a", 1)];
        assert_eq!(sweep_rows_fingerprint(&a), sweep_rows_fingerprint(&b));
    }

    // ---- 54y step 2: review quorum rule + binding determinism -----------

    fn review_cfg() -> ReviewConfig {
        ReviewConfig {
            prompts: [
                ("forensic".to_string(), "FORENSIC".to_string()),
                ("risk".to_string(), "RISK".to_string()),
            ]
            .into_iter()
            .collect(),
            ..ReviewConfig::default()
        }
    }

    fn gated_verdict(level: ReviewLevel) -> Verdict {
        Verdict {
            tier: hmcm_core::Tier::Safe,
            certainty: Certainty::Definite,
            confidence: 0.9,
            basis: "SAFE: test basis, vetoes=0, never auto-managed claims".into(),
            alternatives: vec![],
            factors: vec![],
            vetoes: vec![],
            requires_review: level,
            safe_eligible: true,
            quarantine_eligible: false,
            policy_rule_id: None,
        }
    }

    fn gated_bundle() -> hmcm_core::EvidenceBundle {
        hmcm_core::EvidenceBundle {
            path: PathBuf::from("/tmp/hmcm-test/target"),
            canonical: PathBuf::from("/tmp/hmcm-test/target"),
            category: hmcm_core::ArtifactCategory::new("rust_target"),
            collected_at: Timestamp::from_millis(1_000),
            ..Default::default()
        }
    }

    fn fp(path: &str, ino: u64) -> hmcm_core::fingerprint::PathFingerprint {
        hmcm_core::fingerprint::PathFingerprint {
            canonical_path: PathBuf::from(path),
            identity: Some(hmcm_core::types::FsIdentity {
                dev: 1,
                ino,
                kind: hmcm_core::types::EntryKind::Dir,
            }),
            size_bytes: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            link_id: None,
            computed_at: Timestamp::from_millis(0),
        }
    }

    #[test]
    fn effective_quorum_is_threshold_with_level_floor() {
        // Bead 0ho: cfg.quorum is the approval THRESHOLD; the class
        // level is a floor config can raise but never lower. The pool
        // is every valid reviewer (deduped) — extra reviewers still
        // vote, so any reject blocks.
        let cfg = review_cfg(); // quorum=2, reviewers=[claude, codex]
        let (pool, want) = effective_reviewers(&cfg, ReviewLevel::Dual);
        assert_eq!(want, 2); // max(quorum_for(Dual)=2, cfg=2)
        assert_eq!(pool, vec!["claude".to_string(), "codex".to_string()]);
        let (pool, want) = effective_reviewers(&cfg, ReviewLevel::Single);
        assert_eq!(want, 2, "cfg threshold 2 wins over the Single floor of 1");
        assert_eq!(pool.len(), 2, "Single still dispatches to the full pool");
        // Config quorum ABOVE the level raises the bar, clamped to the
        // pool size (here 2 reviewers ⇒ threshold 2, never 3).
        let mut big = review_cfg();
        big.quorum = 3;
        let (_, want) = effective_reviewers(&big, ReviewLevel::Dual);
        assert_eq!(want, 2, "threshold clamped to pool size");
        // Config quorum BELOW the level cannot lower the class floor.
        let mut low = review_cfg();
        low.quorum = 1;
        let (_, want) = effective_reviewers(&low, ReviewLevel::Dual);
        assert_eq!(want, 2, "class floor wins over a lower config quorum");
        let (_, want) = effective_reviewers(&low, ReviewLevel::Single);
        assert_eq!(want, 1);
        // None ⇒ nothing dispatched.
        assert_eq!(effective_reviewers(&cfg, ReviewLevel::None), (vec![], 0));
    }

    #[test]
    fn effective_reviewers_dedups_and_filters_unknown() {
        let mut cfg = review_cfg();
        cfg.reviewers = vec![
            "claude".into(),
            "claude".into(),
            "gpt-9".into(),
            "codex".into(),
        ];
        let (pool, want) = effective_reviewers(&cfg, ReviewLevel::Dual);
        assert_eq!(pool, vec!["claude".to_string(), "codex".to_string()]);
        assert_eq!(want, 2);
        // Only unknown ids ⇒ empty pool and zero threshold (fail closed
        // at dispatch: no pool that could meet the threshold).
        cfg.reviewers = vec!["gpt-9".into()];
        assert_eq!(effective_reviewers(&cfg, ReviewLevel::Dual), (vec![], 0));
    }

    #[test]
    fn recomputed_binding_is_stable_and_level_sensitive() {
        let cfg = review_cfg();
        let b = gated_bundle();
        let v = gated_verdict(ReviewLevel::Dual);
        let (bind1, _, _, psha1) = recompute_binding(&b, &v, "cand-1", "pol-v1", &cfg).unwrap();
        let (bind2, _, _, _) = recompute_binding(&b, &v, "cand-1", "pol-v1", &cfg).unwrap();
        assert_eq!(bind1, bind2);
        assert_eq!(bind1.len(), 64);
        assert_eq!(psha1.len(), 64);
        let v_single = gated_verdict(ReviewLevel::Single);
        let (bind3, _, _, _) = recompute_binding(&b, &v_single, "cand-1", "pol-v1", &cfg).unwrap();
        assert_ne!(bind1, bind3, "review level is part of the binding");
    }

    // ---- bead 806: ToolPrune candidates never become DeleteTree --------

    fn tool_prune_classification(rule_id: &str) -> classify::Classification {
        classify::Classification {
            outcome: ClassOutcome::Candidate,
            step: classify::ClassifyStep::Adapter,
            category: hmcm_core::ArtifactCategory::new("node"),
            adapter_class: Some(hmcm_core::AdapterClass::Regenerable),
            certainty: Certainty::Definite,
            deterministic: true,
            action: Some(classify::AdapterAction::ToolPrune),
            v1_uncertain_only: false,
            tree_audit_required: false,
            min_idle_days: None,
            active_process_names: vec![],
            factors: vec![],
            vetoes: vec![],
            rule_id: Some(rule_id.into()),
            audit_status: None,
            basis: "test".into(),
            allocated_bytes: 0,
        }
    }

    // PATH is process-global: the two tests that mutate it must not
    // interleave (libtest runs them in parallel by default).
    static PATH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn stable_candidate_id_tracks_physical_identity() {
        // Bead xir: same artifact across scans -> same cid (approval
        // reusable); replaced artifact (new ino) -> new cid (old
        // approval cannot apply).
        use hmcm_core::{FsIdentity, PathFingerprint};
        let mk = |ino: u64| {
            let mut b = hmcm_core::EvidenceBundle::default();
            b.canonical = PathBuf::from("/proj/target");
            b.fingerprint = Some(PathFingerprint {
                canonical_path: b.canonical.clone(),
                identity: Some(FsIdentity {
                    dev: 1,
                    ino,
                    kind: hmcm_core::EntryKind::Dir,
                }),
                size_bytes: 10,
                mtime_ns: 0,
                ctime_ns: 0,
                link_id: None,
                computed_at: hmcm_core::Timestamp::from_millis(0),
            });
            b
        };
        assert_eq!(stable_candidate_id(&mk(42)), stable_candidate_id(&mk(42)));
        assert_ne!(stable_candidate_id(&mk(42)), stable_candidate_id(&mk(43)));
    }

    #[test]
    fn tool_prune_pnpm_yields_prune_op_never_delete_tree() {
        let _guard = PATH_LOCK.lock().unwrap();
        // Stub `pnpm` on PATH so plan-time version detection succeeds
        // without depending on a real installation.
        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("pnpm");
        std::fs::write(&stub, "#!/bin/sh\necho 9.0.0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let old_path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{}", dir.path().display(), old_path));

        let cls = tool_prune_classification("adapter:node/.pnpm-store");
        let op = build_tool_prune_op(
            &cls,
            Path::new("/tmp/hmcm-test-target"),
            &fp("/tmp/hmcm-test-target", 1),
        )
        .expect("pnpm tool_prune must construct a typed op");
        std::env::set_var("PATH", &old_path);

        match &op {
            CleanOp::PruneToolCache {
                tool,
                argv,
                tool_version_detected,
                target,
                fingerprint,
                ..
            } => {
                assert_eq!(*tool, hmcm_core::ToolKind::Pnpm);
                assert_eq!(
                    argv,
                    &vec!["pnpm".to_string(), "store".to_string(), "prune".to_string()]
                );
                assert_eq!(tool_version_detected, "9.0.0");
                assert_eq!(target.as_deref(), Some(Path::new("/tmp/hmcm-test-target")));
                assert_eq!(
                    fingerprint.as_ref().unwrap().canonical_path,
                    PathBuf::from("/tmp/hmcm-test-target")
                );
            }
            other => panic!("expected PruneToolCache, got {}", other.kind_name()),
        }
        assert_ne!(op.kind_name(), "delete_tree");
    }

    #[test]
    fn demoted_prune_mappings_yield_skip_never_op() {
        // Bead 40s: wrong-semantics mappings (brew --prune=all reaching
        // Cellar, go clean -cache for pkg/mod, gradle --stop, simctl
        // delete, playwright uninstall) must produce NO typed op.
        for rule in [
            "adapter:brew/Homebrew",
            "adapter:go/pkg/mod/cache",
            "adapter:android/caches",
            "adapter:xcode/CoreSimulator/Caches",
            "adapter:playwright/ms-playwright",
        ] {
            let cls = tool_prune_classification(rule);
            let r = build_tool_prune_op(
                &cls,
                Path::new("/tmp/hmcm-test-target"),
                &fp("/tmp/hmcm-test-target", 1),
            );
            assert!(r.is_err(), "{rule} must not construct a prune op");
            assert_eq!(r.unwrap_err().0, hmcm_core::SkipReason::ToolNeverAllowed);
        }
    }

    #[test]
    fn tool_prune_unknown_rule_yields_skip_not_delete_tree() {
        let cls = tool_prune_classification("adapter:bogus/unknown");
        let (reason, detail) = build_tool_prune_op(
            &cls,
            Path::new("/tmp/hmcm-test-target"),
            &fp("/tmp/hmcm-test-target", 1),
        )
        .unwrap_err();
        assert_eq!(reason, hmcm_core::SkipReason::ToolNeverAllowed);
        assert!(detail.contains("adapter:bogus/unknown"), "{detail}");
    }

    #[test]
    fn tool_prune_missing_binary_yields_skip_not_delete_tree() {
        let _guard = PATH_LOCK.lock().unwrap();
        // A mapped rule whose binary cannot be version-probed must skip
        // (ToolVersionUnknown), never fall back to generic deletion.
        // Empty PATH ⇒ no `pnpm` resolves, regardless of the host.
        let old_path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", "");
        let cls = tool_prune_classification("adapter:node/.pnpm-store");
        let err = build_tool_prune_op(
            &cls,
            Path::new("/tmp/hmcm-test-target"),
            &fp("/tmp/hmcm-test-target", 1),
        )
        .unwrap_err();
        std::env::set_var("PATH", &old_path);
        assert_eq!(err.0, hmcm_core::SkipReason::ToolVersionUnknown);
    }

    #[test]
    fn sweep_fingerprint_detects_changes() {
        let base = vec![row(1, 1, "/r/a", 1), row(1, 2, "/r/b", 2)];
        let fp = sweep_rows_fingerprint(&base);
        // mtime-only change: deliberately IGNORED (touched-but-unchanged
        // files must not force root rewrites — bead umi).
        let mut m = base.clone();
        m[0].mtime_ns = 99;
        assert_eq!(fp, sweep_rows_fingerprint(&m));
        // size change still detected
        let mut s = base.clone();
        s[0].size_bytes += 1;
        assert_ne!(fp, sweep_rows_fingerprint(&s));
        // path change
        let mut p = base.clone();
        p[0].path = PathBuf::from("/r/renamed");
        assert_ne!(fp, sweep_rows_fingerprint(&p));
        // row removed
        assert_ne!(fp, sweep_rows_fingerprint(&base[..1]));
        // row added
        let mut add = base.clone();
        add.push(row(1, 3, "/r/c", 3));
        assert_ne!(fp, sweep_rows_fingerprint(&add));
    }
    // ---- bead sgv (production wiring): streaming scan_cycle --------------
    //
    // Drives the REAL scan_cycle over a FakeFs tree larger than the
    // persist chunk (8192). Proves every walk entry is processed exactly
    // once, and — bead vmtk part 2 — only actionable candidates persist
    // full candidate+decision records (see below), the scan_cycle
    // aggregates account for every candidate, and observe mode persists
    // no plan.
    #[test]
    fn scan_cycle_streams_candidates_in_bounded_chunks() {
        use hmcm_scan::adapters::builtin_adapters;
        use hmcm_testkit::fakeclock::ManualClock;
        use hmcm_testkit::fakefs::FakeFs;
        use hmcm_testkit::mocks::{MockProcOps, MockVolumeOps};

        const FILES: usize = 9000;
        let fs = FakeFs::new();
        fs.insert_dir("/scan");
        fs.insert_dir("/scan/proj");
        fs.insert_dir("/scan/proj/target");
        for i in 0..FILES {
            fs.insert_file(format!("/scan/proj/target/f{i}"), b"x");
        }
        fs.insert_dir("/scan/cache");
        fs.insert_file("/scan/cache/a--1.0.bottle.tar.gz", b"x");
        let total_entries = FILES + 5;
        // Bead vmtk part 2: /scan/proj/target matches the builtin rust
        // adapter. decide() keys review lookup on the adapter class name
        // ("regenerable") before the rule id, so mark that class
        // review-required (single) — its verdict then persists under the
        // new rule (requires_review != None). Everything else in this
        // tree is a bulk skip in observe mode (ModeObserve veto, no plan
        // items) and must NOT produce candidate/decision records.
        let mut review_classes = hmcm::policy::ClassesConfig::default();
        review_classes
            .review
            .insert("regenerable".into(), "single".into());

        let dir = tempfile::tempdir().unwrap();
        let clock: SharedClock = Arc::new(ManualClock::new(1_000, 1_700_000_000_000));
        let (store, _) = hmcm_store::Store::open(dir.path(), clock.clone()).unwrap();

        let mut boot_policy = Policy::observe_only();
        boot_policy.classes = review_classes;
        let shared = Arc::new(Mutex::new(DaemonShared {
            scheduler: SchedulerState::new(0),
            cycles: CycleTracker::new(),
            dirty: DirtyRoots::new(8),
            sweep_dirty: DirtyRoots::new(8),
            fsevents_watching: BTreeSet::new(),
            pause: PauseSet::default(),
            policy: boot_policy,
            forecasters: ForecasterPool::new(ForecastConfig::default()),
            last_trigger: Trigger::Clear,
            pressure_snapshot: None,
            last_pressure_level: None,
            degraded: DegradationLevel::Normal,
            monitor: MonitorState::new(),
            plans: VecDeque::new(),
            rejected_plans: HashSet::new(),
            evidence: HashMap::new(),
            review_bundles: HashMap::new(),
            plan_referenced: HashSet::new(),
            cancels: HashMap::new(),
            scan_history: VecDeque::new(),
            last_scan: None,
            open_files: Vec::new(),
            open_files_mono_ms: 0,
            open_files_complete: false,
            backpressure_events: 0,
            recovery: None,
            admitted_roots: vec![PathBuf::from("/scan")],
            exclude_roots: Vec::new(),
            manual_scan_roots: VecDeque::new(),
            tcc_fda: Some(false),
            tcc_folders_denied: Vec::new(),
            telemetry_retention_ms: 30 * 24 * 3600 * 1000,
            last_ledger_maintenance_mono: 0,
            last_heartbeat_mono_ms: 0,
            exec_consec_failures: 0,
            gate_reports_in_flight: HashSet::new(),
            last_wal_checkpoint_mono: 0,
            review_token_day: -1,
            review_tokens_today: 0,
            review_in_flight: 0,
        }));
        let cycle_id = shared.lock().unwrap().cycles.issue();
        let leases = Arc::new(Mutex::new(LeaseManager::in_memory(
            AgentLeaseConfig {
                default_ttl: Duration::from_secs(3600),
                max_ttl: Duration::from_secs(86400),
                heartbeat_debounce: Duration::from_secs(10),
                sweep_interval: Duration::from_secs(60),
                grace_after_expiry: Duration::from_secs(86400),
            },
            clock.clone(),
        )));
        let mut guardian = GuardianConfig::default();
        guardian.scan.max_walk_entries_per_pass = FILES as u64 + 100;
        let ctx = ScanCtx {
            shared: shared.clone(),
            store: std::mem::ManuallyDrop::new(store.clone()),
            reviews: Arc::new(ReviewQueue::new(4)),
            clock: clock.clone(),
            fs: Arc::new(fs.clone()),
            vol: Arc::new(MockVolumeOps::new()),
            proc: Arc::new(MockProcOps::new()),
            leases,
            adapters: builtin_adapters(),
            guardian,
            home: PathBuf::from("/home/test-user"),
            notify: Arc::new(NotifyDispatcher::new(
                Box::new(crate::notify_dispatch::MemThrottleStore::default()),
                Box::new(crate::notify_dispatch::NullLedger),
            )),
            events: EventBus::new(),
            cycle_id,
            kind: ScanKind::Manual,
            roots: vec![PathBuf::from("/scan")],
            full: true,
        };

        // Reference order from the materializing scan_root on the same tree.
        let reference: Vec<PathBuf> = {
            let vol = MockVolumeOps::new();
            let proc = MockProcOps::new();
            let res = hmcm_scan::walker::scan_root(
                &fs,
                Some(&vol),
                Some(&proc),
                Path::new("/scan"),
                &WalkConfig::default(),
                &ManualClock::default(),
            )
            .expect("reference scan");
            assert_eq!(res.candidates.len(), total_entries);
            res.candidates
                .iter()
                .map(|c| c.walk.canonical.to_path_buf())
                .collect()
        };

        let join = std::thread::spawn(move || scan_cycle(ctx));
        let summary = join.join().unwrap().expect("scan_cycle");
        assert_eq!(
            summary["candidates"].as_u64().unwrap(),
            total_entries as u64
        );
        assert_eq!(summary["roots"].as_u64().unwrap(), 1);

        let ledger = hmcm_store::ledger::Ledger::open(&dir.path().join("ledger")).unwrap();
        let wall = clock.wall().as_millis();
        let recs = ledger
            .read_range(wall - 60_000, wall + 60_000, &["candidate", "decision"])
            .expect("ledger read");
        let cand_recs: Vec<&hmcm_store::ledger::LedgerRecord> =
            recs.iter().filter(|r| r.kind == "candidate").collect();
        let dec_recs: Vec<&hmcm_store::ledger::LedgerRecord> =
            recs.iter().filter(|r| r.kind == "decision").collect();
        // Bead vmtk part 2: in observe mode nothing enters a plan and no
        // SAFE op-build happens, so the ONLY actionable candidate is the
        // review-required /scan/proj/target (rust_target → single). All
        // other walked entries are bulk skips: no records, aggregates only.
        let persisted_paths: Vec<PathBuf> = cand_recs
            .iter()
            .map(|r| PathBuf::from(r.payload.get("path").and_then(Value::as_str).unwrap()))
            .collect();
        assert_eq!(
            persisted_paths,
            vec![PathBuf::from("/scan/proj/target")],
            "only the review-required candidate persists a full record"
        );
        assert_eq!(dec_recs.len(), 1, "decision records");
        assert_eq!(recs.len(), 2);
        // Per-kind order must match: the persisted decision follows its candidate.
        let dec_ids: Vec<Option<&str>> = dec_recs
            .iter()
            .map(|r| r.payload.get("candidate_id").and_then(Value::as_str))
            .collect();
        let cand_ids: Vec<Option<&str>> = cand_recs
            .iter()
            .map(|r| r.payload.get("id").and_then(Value::as_str))
            .collect();
        assert_eq!(
            dec_ids, cand_ids,
            "decision order must match candidate order"
        );
        // NOTE: scan_persist_ledger partitions each chunk into
        // telemetry (candidates) then authoritative (decisions), so the
        // merged stream is NOT strictly pairwise — per-kind order is the
        // invariant (asserted above via dec_ids == cand_ids).
        // The persisted path is a subsequence of the walk order, and the
        // reference walk still covers every entry exactly once.
        assert!(reference.contains(&PathBuf::from("/scan/proj/target")));
        assert!(cand_recs
            .iter()
            .all(|r| r.payload.get("cycle_id").and_then(Value::as_u64) == Some(cycle_id)));

        assert!(shared.lock().unwrap().plans.is_empty());
        let plans = ledger
            .read_range(wall - 60_000, wall + 60_000, &["plan"])
            .expect("plan read");
        assert!(plans.is_empty(), "observe mode must not persist plans");

        // Aggregates: the scan_cycle record accounts for EVERY candidate.
        // scan_cycle/heartbeat are telemetry (buffered in the ledger
        // writer), so shut the store down first — the worker flushes its
        // buffered tail on exit (Ledger::drop) — then scan the segment
        // files directly (read_range is ts-filtered and this test's fixed
        // clock never advances past collected_at).
        store.shutdown();
        let mut cycles: Vec<Map<String, Value>> = Vec::new();
        for entry in std::fs::read_dir(dir.path().join("ledger"))
            .unwrap()
            .flatten()
        {
            let path = entry.path();
            if path.extension().map(|e| e == "jsonl").unwrap_or(false) {
                let text = std::fs::read_to_string(&path).unwrap();
                for line in text.lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(line) {
                        if v.get("kind").and_then(Value::as_str) == Some("scan_cycle") {
                            // Flat JSONL row: payload fields sit at top level.
                            cycles.push(v.as_object().cloned().unwrap_or_default());
                        }
                    }
                }
            }
        }
        assert_eq!(cycles.len(), 1, "one scan_cycle record after flush");
        let sc = &cycles[0];
        assert_eq!(
            sc.get("candidates").and_then(Value::as_u64),
            Some(total_entries as u64)
        );
        assert_eq!(
            sc.get("skipped").and_then(Value::as_u64),
            Some(total_entries as u64)
        );
        assert!(sc.get("skipped_bytes").and_then(Value::as_u64).is_some());
        let hist = sc
            .get("decision_histogram")
            .and_then(Value::as_object)
            .expect("decision_histogram object");
        let hist_total: u64 = hist
            .iter()
            .filter(|(k, _)| !k.starts_with("skip:"))
            .map(|(_, v)| v.as_u64().unwrap_or(0))
            .sum();
        assert_eq!(hist_total, total_entries as u64, "decision histogram total");
        let skip_total: u64 = hist
            .iter()
            .filter(|(k, _)| k.starts_with("skip:"))
            .map(|(_, v)| v.as_u64().unwrap_or(0))
            .sum();
        assert_eq!(
            skip_total, total_entries as u64,
            "every candidate was skipped (observe mode)"
        );
        assert!(hist.contains_key("skip:mode_observe"));
    }
}
