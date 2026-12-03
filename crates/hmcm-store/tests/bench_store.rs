//! Bench: ledger growth + F_FULLFSYNC journal cost (bead kj5.1,
//! measurements 3 & 4; spec S32 "ledger growth / F_FULLFSYNC cost on
//! journal under load", S36 "Ledger growth <500MB / Journal fsync ≤5ms/op",
//! S47 "Journal: fsync p99>50ms sustained → batch NOTE records, alert",
//! §22.1 64MB segment rotation + ledger_retention_days=365).
//!
//! GATED: `#[ignore]` + `HMCM_BENCH=1`. NEVER runs in default CI —
//! fsync latency is device/SSD dependent. Run:
//!
//! ```sh
//! HMCM_BENCH=1 cargo test -p hmcm-store --test bench_store -- --ignored --nocapture
//! ```
//!
//! HARD RULE: all writes go to `tempfile::tempdir()` — synthetic only.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;

use hmcm_core::clock::SystemClock;
use hmcm_store::fsync::{durable_append, DurableKind};
use hmcm_store::journal::Journal;
use hmcm_store::ledger::{kinds, Ledger, SEGMENT_MAX_BYTES};
use hmcm_testkit::benchutil::{
    bench_enabled, env_u64, gzip_ratio, project_ledger_growth, BenchReport, BenchTimer,
    LatencyCollector, PROJ_RETENTION_DAYS,
};
use serde_json::{json, Map, Value};

fn clock() -> Arc<dyn hmcm_core::Clock> {
    Arc::new(SystemClock::new())
}

fn payload(fields: usize, tag: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("bench".into(), json!(tag));
    for i in 0..fields {
        m.insert(
            format!("f{i:03}"),
            json!(format!("value-{tag}-{i}-{}", "x".repeat(8))),
        );
    }
    m
}

// ---------------------------------------------------------------------------
// Measurement 3 — ledger growth: bytes/op, bytes/cycle, rotation, retention
// ---------------------------------------------------------------------------

/// One "scan cycle" of ledger traffic, modeled on §22.3 kinds + §28 exec
/// caps. Sizes are measured, not assumed — we append the real mix to a
/// throwaway Ledger and read the file size delta.
const CYCLE_MIX: &[(&str, usize, bool)] = &[
    // (kind, payload_fields, authoritative)
    (kinds::SCAN_CYCLE, 12, true),
    (kinds::CANDIDATE, 20, false),
    (kinds::CANDIDATE, 20, false),
    (kinds::DECISION, 14, true),
    (kinds::VOLUME_SAMPLE, 8, false),
    (kinds::HEARTBEAT, 4, false),
    (kinds::SELF_MONITOR, 10, false),
];
/// Candidate fan-out per cycle (dominant term). 200 ≈ a modest scan.
const CANDIDATES_PER_CYCLE: usize = 200;
/// Scheduler cadence: 60s (§36 daemon tick) ⇒ 1440 cycles/day.
const CYCLES_PER_DAY: f64 = 1440.0;

#[test]
#[ignore = "bench: device-dependent, run with HMCM_BENCH=1"]
fn ledger_growth_and_rotation() {
    if !bench_enabled() {
        eprintln!("bench_store: set HMCM_BENCH=1 to run (skipping)");
        return;
    }
    let mut report = BenchReport::new("ledger-growth");
    report.meta.env_notes = vec![
        format!("candidates_per_cycle={CANDIDATES_PER_CYCLE}"),
        format!("cycles_per_day={CYCLES_PER_DAY}"),
        format!("retention_days={PROJ_RETENTION_DAYS}"),
        format!("segment_max_bytes={SEGMENT_MAX_BYTES}"),
    ];
    let c = clock();
    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("ledger");

    // ---- measure bytes/record for the cycle mix --------------------------
    let mut ledger = Ledger::open(&ledger_dir).unwrap();
    let seg0 = ledger_dir.join("ledger.0000.jsonl");
    let before = fs::metadata(&seg0).map(|m| m.len()).unwrap_or(0);

    let mut records = 0u64;
    let mix_timer = BenchTimer::start();
    // Base mix once + candidate fan-out.
    for (kind, fields, auth) in CYCLE_MIX {
        ledger
            .append(kind, payload(*fields, kind), &*c, *auth)
            .unwrap();
        records += 1;
    }
    for i in 0..CANDIDATES_PER_CYCLE {
        let mut p = payload(20, kinds::CANDIDATE);
        p.insert("candidate_id".into(), json!(format!("cand-{i}")));
        ledger.append(kinds::CANDIDATE, p, &*c, false).unwrap();
        let mut d = payload(14, kinds::DECISION);
        d.insert("candidate_id".into(), json!(format!("cand-{i}")));
        ledger.append(kinds::DECISION, d, &*c, true).unwrap();
        records += 2;
    }
    let after = fs::metadata(&seg0).unwrap().len();
    let cycle_bytes = after - before;
    let mix_elapsed = mix_timer.elapsed();

    let bytes_per_cycle = cycle_bytes as f64;
    let bytes_per_day = bytes_per_cycle * CYCLES_PER_DAY;
    let records_per_cycle = records as f64;
    let records_per_day = records_per_cycle * CYCLES_PER_DAY;
    let bytes_per_record = bytes_per_cycle / records_per_cycle;

    report.metric("bytes_per_cycle", bytes_per_cycle, "bytes");
    report.metric("records_per_cycle", records_per_cycle, "records");
    report.metric("bytes_per_record", bytes_per_record, "bytes");
    report.metric("bytes_per_day", bytes_per_day, "bytes");
    report.metric("records_per_day", records_per_day, "records");
    report.metric(
        "mix_append_elapsed_ms",
        mix_elapsed.as_millis() as f64,
        "ms",
    );
    report.metric(
        "ledger_telemetry_health",
        ledger.degraded_writes as f64,
        "degraded_writes",
    );

    // ---- compression sample on the real segment ---------------------------
    let ratio = gzip_ratio(&seg0);
    if let Some(r) = ratio {
        report.metric("gzip_ratio", r, "ratio");
    } else {
        report.note("gzip unavailable — archived-size estimate is raw (conservative)");
    }

    // ---- projection vs retention + rotation -------------------------------
    let proj = project_ledger_growth(
        bytes_per_record,
        records_per_day,
        PROJ_RETENTION_DAYS,
        ratio,
    );
    report.metric("projected_raw_bytes_365d", proj.raw_bytes_total, "bytes");
    report.metric(
        "projected_segments_365d",
        proj.segment_count as f64,
        "segments",
    );
    report.metric("segments_per_day", proj.segments_per_day, "segments/day");
    report.metric("est_archived_bytes_365d", proj.est_archived_bytes, "bytes");
    report.metric_json("growth_projection", serde_json::to_value(&proj).unwrap());

    // Rotation math: segments/day must be ≥1 for this traffic level and
    // segment_count must equal ceil(raw/64MB) — assert the arithmetic the
    // Ledger::rotate() boundary relies on.
    let expected_segments = (proj.raw_bytes_total / SEGMENT_MAX_BYTES as f64).ceil() as u64;
    report.bound(
        "rotation_segment_count_math",
        proj.segment_count as f64,
        Some(expected_segments as f64),
        Some(expected_segments as f64),
    );
    // Bounded archive: compressed estimate must be < raw (JSONL compresses);
    // if gzip missing the estimate equals raw — flag, don't fail.
    if let Some(r) = ratio {
        report.bound("archive_compression_bounded", r, Some(0.0), Some(0.95));
    }

    // ---- live rotation check (cheap pad trick, same as durability.rs) -----
    // Pad segment 0 past 64MB with a syntactically-valid filler line, then
    // verify the next append rotates to ledger.0001.
    let pad_len = (SEGMENT_MAX_BYTES + 4096) as usize;
    let filler = format!(
        "{{\"v\":2,\"kind\":\"pad\",\"seq\":900000,\"ts_ms\":0,\"mono_ms\":0,\"_hash\":\"pad\",\"pad\":\"{}\"}}\n",
        "x".repeat(pad_len)
    );
    {
        let mut f = OpenOptions::new().append(true).open(&seg0).unwrap();
        f.write_all(filler.as_bytes()).unwrap();
    }
    let mut ledger2 = Ledger::open(&ledger_dir).unwrap();
    ledger2
        .append(kinds::HEARTBEAT, Map::new(), &*c, false)
        .unwrap();
    let rotated = ledger_dir.join("ledger.0001.jsonl").exists();
    report.metric(
        "segment_rotated_64mb",
        if rotated { 1.0 } else { 0.0 },
        "bool",
    );
    report.bound(
        "rotation_creates_next_segment",
        if rotated { 1.0 } else { 0.0 },
        Some(1.0),
        Some(1.0),
    );
    drop(ledger2);
    drop(ledger);

    let path = report.write_default().expect("bench report write");
    eprintln!("bench_store ledger report: {}", path.display());
    eprintln!(
        "ledger: {:.0} B/cycle × {} cycles/day = {:.1} MB/day → {:.1} GB raw / {} segments over {}d (est archived {:.1} MB)",
        bytes_per_cycle,
        CYCLES_PER_DAY as u64,
        bytes_per_day / 1_048_576.0,
        proj.raw_bytes_total / 1_073_741_824.0,
        proj.segment_count,
        PROJ_RETENTION_DAYS,
        proj.est_archived_bytes / 1_048_576.0,
    );
    assert!(report.bounds_pass(), "ledger growth bound failed");
}

// ---------------------------------------------------------------------------
// Measurement 4 — F_FULLFSYNC journal cost under load
// ---------------------------------------------------------------------------

/// S47 journal threshold: fsync p99 >50ms sustained → batch NOTE + alert.
/// S36 target: ≤5ms/op. Defaults are LOOSE regression guards; override via
/// `HMCM_BENCH_FSYNC_P99_MS`.
const S47_JOURNAL_P99_MS: f64 = 50.0;

#[test]
#[ignore = "bench: device-dependent, run with HMCM_BENCH=1"]
fn journal_fullfsync_cost_under_load() {
    if !bench_enabled() {
        eprintln!("bench_store: set HMCM_BENCH=1 to run (skipping)");
        return;
    }
    let records = env_u64("HMCM_BENCH_FSYNC_RECORDS", 400);
    let note_batch = env_u64("HMCM_BENCH_NOTE_BATCH", 32) as usize;
    let p99_bound = std::env::var("HMCM_BENCH_FSYNC_P99_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(S47_JOURNAL_P99_MS);

    let mut report = BenchReport::new("journal-fullfsync");
    report.meta.env_notes = vec![
        format!("records={records}"),
        format!("note_batch={note_batch}"),
        format!("p99_bound_ms={p99_bound}"),
        "authoritative=INTENT/COMMIT (never batched); note=telemetry (batchable)".into(),
    ];
    let c = clock();
    let dir = tempfile::tempdir().unwrap();
    let jp = dir.path().join("journal.jsonl");
    let (mut journal, _) = Journal::open(&jp, &*c).unwrap();

    // ---- Phase A: authoritative INTENT/COMMIT records — never batched ----
    let mut auth = LatencyCollector::new();
    for i in 0..records {
        let kind = if i % 2 == 0 { "qintent" } else { "qcommit" };
        let mut p = payload(6, kind);
        p.insert("entry_id".into(), json!(format!("e{i}")));
        p.insert("op_id".into(), json!(format!("op-{i}")));
        let t = std::time::Instant::now();
        journal.append(kind, p, &*c, true).expect("auth append");
        auth.record(t.elapsed());
    }

    // ---- Phase B: NOTE telemetry records, per-record (unbatched) ---------
    let mut note = LatencyCollector::new();
    for i in 0..records {
        let mut p = payload(3, "note");
        p.insert("msg".into(), json!(format!("telemetry note {i}")));
        let t = std::time::Instant::now();
        journal.append("note", p, &*c, false).expect("note append");
        note.record(t.elapsed());
    }

    // ---- Phase C: batched NOTE flush — one durable_append per batch ------
    // Simulates the S47 mitigation: buffer K NOTE records, single
    // write+fullfsync per batch. Records here are journal-shaped JSONL
    // lines (~same size as Journal::append output); the fsync primitive is
    // what we're measuring.
    let batch_path = dir.path().join("notes-batched.jsonl");
    let mut batch_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&batch_path)
        .unwrap();
    let mut batch = LatencyCollector::new(); // per-FLUSH latency
    let mut batch_amortized = LatencyCollector::new(); // per-record
    let mut buf: Vec<u8> = Vec::new();
    for i in 0..records {
        let line = serde_json::to_vec(&json!({
            "v": 2, "kind": "note", "seq": i, "ts_ms": 0, "mono_ms": i,
            "payload": {"msg": format!("telemetry note {i}")}
        }))
        .unwrap();
        buf.extend_from_slice(&line);
        buf.push(b'\n');
        if (i + 1) as usize % note_batch == 0 {
            let bytes = std::mem::take(&mut buf);
            let t = std::time::Instant::now();
            durable_append(&mut batch_file, &bytes, DurableKind::Telemetry).expect("batch flush");
            let d = t.elapsed();
            batch.record(d);
            batch_amortized.record_ms(d.as_secs_f64() * 1000.0 / note_batch as f64);
        }
    }
    if !buf.is_empty() {
        let t = std::time::Instant::now();
        durable_append(&mut batch_file, &buf, DurableKind::Telemetry).unwrap();
        batch.record(t.elapsed());
    }

    // ---- summaries ---------------------------------------------------------
    let a = auth.summary();
    let n = note.summary();
    let b = batch.summary();
    let ba = batch_amortized.summary();

    report.metric_json(
        "authoritative_per_record",
        serde_json::to_value(&a).unwrap(),
    );
    report.metric_json(
        "note_unbatched_per_record",
        serde_json::to_value(&n).unwrap(),
    );
    report.metric_json("note_batched_per_flush", serde_json::to_value(&b).unwrap());
    report.metric_json(
        "note_batched_amortized_per_record",
        serde_json::to_value(&ba).unwrap(),
    );
    report.metric(
        "journal_file_bytes",
        fs::metadata(&jp).unwrap().len() as f64,
        "bytes",
    );

    // Executor-rate context: S9.4 per-kind hourly caps sum ≈ 2020 ops/hr
    // ⇒ ~0.56 ops/s × ~3 journal records/op ≈ 1.7 authoritative records/s
    // sustained, plus telemetry. Report the model for comparison with the
    // measured append latency.
    report.metric_json(
        "executor_rate_model",
        json!({
            "per_kind_hourly_cap_sum": 2020,
            "ops_per_sec_sustained": 2020.0 / 3600.0,
            "assumed_records_per_op": 3,
            "required_authoritative_records_per_sec": 2020.0 / 3600.0 * 3.0,
        }),
    );

    // ---- bounds ------------------------------------------------------------
    // S47: p99 >50ms SUSTAINED triggers NOTE batching. Assert the
    // authoritative (never-batched) path's p99 stays under the alert
    // threshold on the reference SSD — loose bound, env-overridable.
    let ok_auth = report.bound(
        "authoritative_fsync_p99_under_s47",
        a.p99_ms,
        None,
        Some(p99_bound),
    );
    // Batching must not make things worse: batched flush p99 should be
    // comparable to a single fsync (same primitive, bigger write).
    let ok_batch = report.bound(
        "batched_flush_p99_under_s47",
        b.p99_ms,
        None,
        Some(p99_bound),
    );
    // Amortized per-record cost of batching should beat unbatched.
    report.metric(
        "batching_win_ratio",
        if ba.mean_ms > 0.0 {
            n.mean_ms / ba.mean_ms
        } else {
            0.0
        },
        "x",
    );

    let path = report.write_default().expect("bench report write");
    eprintln!("bench_store fsync report: {}", path.display());
    eprintln!(
        "fsync: auth p50={:.2}ms p99={:.2}ms max={:.2}ms | note unbatched p99={:.2}ms | \
         batched flush p99={:.2}ms ({} notes/flush, amortized {:.3}ms/rec)",
        a.p50_ms, a.p99_ms, a.max_ms, n.p99_ms, b.p99_ms, note_batch, ba.mean_ms,
    );
    assert!(
        ok_auth,
        "authoritative fsync p99 {:.2}ms exceeds bound {}ms",
        a.p99_ms, p99_bound
    );
    assert!(
        ok_batch,
        "batched flush p99 {:.2}ms exceeds bound {}ms",
        b.p99_ms, p99_bound
    );
    assert!(report.bounds_pass());
}
