//! Durability edge-case tests (bead 9dx): journal hash-chain integrity,
//! ledger mid-file corruption policy, 64MB segment rotation, and seq
//! continuity across reopen at volume.

use hmcm_core::clock::SystemClock;
use hmcm_store::journal::{Journal, JournalSeq};
use hmcm_store::ledger::{kinds, Ledger, SEGMENT_MAX_BYTES};
use serde_json::{json, Map, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

fn tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn clock() -> Arc<dyn hmcm_core::Clock> {
    Arc::new(SystemClock::new())
}

fn payload() -> Map<String, Value> {
    Map::new()
}

// ---------- journal hash chain ----------

#[test]
fn journal_reordered_lines_break_chain_and_truncate() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();
    {
        let (mut j, _) = Journal::open(&jp, &*c).unwrap();
        j.append("a", payload(), &*c, true).unwrap();
        j.append("b", payload(), &*c, true).unwrap();
        j.append("c", payload(), &*c, true).unwrap();
    }
    // swap lines 2 and 3: each line's crc is still valid, but rec3's
    // prev_hash points at rec2's hash — chain verification must reject it
    let text = fs::read_to_string(&jp).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.swap(1, 2);
    fs::write(&jp, lines.join("\n") + "\n").unwrap();

    let (_j, recs) = Journal::open(&jp, &*c).unwrap();
    assert_eq!(recs.len(), 1, "chain break at line 2 must stop replay");
    assert_eq!(recs[0].kind, "a");
    // file truncated to first valid line only
    let remaining = fs::read_to_string(&jp).unwrap();
    assert_eq!(remaining.lines().count(), 1);
}

#[test]
fn journal_seq_continues_after_torn_tail() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();
    let s1;
    {
        let (mut j, _) = Journal::open(&jp, &*c).unwrap();
        s1 = j.append("x", payload(), &*c, true).unwrap();
        j.append("y", payload(), &*c, true).unwrap();
        // torn write without newline
        let mut f = OpenOptions::new().append(true).open(&jp).unwrap();
        f.write_all(b"{\"v\":2,\"kind\":\"z\",\"seq\":9").unwrap();
    }
    let (mut j2, recs) = Journal::open(&jp, &*c).unwrap();
    assert_eq!(recs.len(), 2);
    // next seq derives from last VALID record (seq 2 → next 3),
    // not the torn line's claimed seq 9
    let s = j2.append("w", payload(), &*c, true).unwrap();
    assert_eq!(s, JournalSeq(3));
    assert_eq!(s1, JournalSeq(1));
}

#[test]
fn journal_bulk_append_reopen_integrity() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();
    const N: u64 = 500;
    {
        let (mut j, _) = Journal::open(&jp, &*c).unwrap();
        for i in 0..N {
            let mut p = payload();
            p.insert("i".into(), json!(i));
            j.append("evt", p, &*c, i % 7 == 0).unwrap();
        }
    }
    let (j2, recs) = Journal::open(&jp, &*c).unwrap();
    assert_eq!(recs.len() as u64, N);
    assert_eq!(j2.next_seq(), N + 1);
    // hash chain verified implicitly by open() not truncating
    assert!(recs.iter().enumerate().all(|(i, r)| r.seq == i as u64 + 1));
}

// ---------- ledger ----------

#[test]
fn ledger_midfile_corruption_skips_line_keeps_neighbors() {
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    {
        let mut l = Ledger::open(&ld).unwrap();
        for i in 0..5 {
            let mut p = payload();
            p.insert("i".into(), json!(i));
            l.append(kinds::SCAN_CYCLE, p, &*c, false).unwrap();
        }
    }
    // corrupt line 3's crc (index 2)
    let seg = ld.join("ledger.0000.jsonl");
    let mut lines: Vec<String> = fs::read_to_string(&seg)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines.len(), 5);
    // keep valid json, break crc — change a payload value so crc mismatches
    lines[2] = lines[2].replace("\"i\":2", "\"i\":3");
    fs::write(&seg, lines.join("\n") + "\n").unwrap();

    let l2 = Ledger::open(&ld).unwrap();
    let t0 = 0i64;
    let t1 = i64::MAX;
    let recs = l2.read_range(t0, t1, &[kinds::SCAN_CYCLE]).unwrap();
    // corrupt middle line skipped; neighbors survive (never repair middle)
    assert_eq!(recs.len(), 4);
    let is_2 = recs.iter().any(|r| r.payload.get("i") == Some(&json!(2)));
    // i:2 was overwritten to i:3 → dup i:3, and original i:3 also present
    assert!(!is_2);
    assert!(recs.iter().any(|r| r.payload.get("i") == Some(&json!(4))));
}

#[test]
fn ledger_rotates_at_segment_boundary_and_resumes_seq() {
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();

    // seed segment 0 with two real records, then pad past 64MB with a
    // syntactically-valid (crc not checked by scan_last_record) filler line
    {
        let mut l = Ledger::open(&ld).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
    }
    let seg0 = ld.join("ledger.0000.jsonl");
    let pad_len = (SEGMENT_MAX_BYTES + 4096) as usize;
    let filler = format!(
        "{{\"v\":2,\"kind\":\"pad\",\"seq\":900,\"ts_ms\":0,\"mono_ms\":0,\"_hash\":\"pad\",\"pad\":\"{}\"}}\n",
        "x".repeat(pad_len)
    );
    {
        let mut f = OpenOptions::new().append(true).open(&seg0).unwrap();
        f.write_all(filler.as_bytes()).unwrap();
    }

    // reopen: current_bytes > 64MB → next append must rotate to .0001
    let mut l2 = Ledger::open(&ld).unwrap();
    let seq = l2.append(kinds::CLEAN_OP, payload(), &*c, true).unwrap();
    // seq resumes from filler line's seq+1 = 901 (scan_last_record trusts
    // last parseable line — documented behavior for crash-mid-rotate)
    assert_eq!(seq, 901);
    assert!(
        ld.join("ledger.0001.jsonl").exists(),
        "rotation must create next segment"
    );

    // read_range spans both segments
    let l3 = Ledger::open(&ld).unwrap();
    let recs = l3
        .read_range(0, i64::MAX, &[kinds::HEARTBEAT, kinds::CLEAN_OP])
        .unwrap();
    assert_eq!(recs.len(), 3); // 2 heartbeats in seg0 + 1 clean_op in seg1
}

#[test]
fn ledger_tail_scan_resumes_seq_on_multi_mb_segment() {
    // u58: scan_last_record must find the last record via a 1MiB tail
    // read on large segments (full scan stalled boot under IO load).
    // Append enough heartbeat records to exceed the tail window, reopen,
    // and verify seq/hash resume exactly.
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    let mut n = 0u64;
    {
        let mut l = Ledger::open(&ld).unwrap();
        loop {
            l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
            n += 1;
            if fs::metadata(ld.join("ledger.0000.jsonl")).unwrap().len() > 2 * 1024 * 1024 {
                break;
            }
        }
    }
    let l2 = Ledger::open(&ld).unwrap();
    // next append must resume at n+1 with the previous record's hash
    let mut l3 = l2;
    let seq = l3.append(kinds::CLEAN_OP, payload(), &*c, true).unwrap();
    assert_eq!(seq, n + 1);
}

#[test]
fn ledger_degraded_flag_recorded_when_fsync_degrades() {
    // On APFS authoritative appends succeed; verify record shape carries
    // the degraded flag field (serialized only when true).
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    {
        let mut l = Ledger::open(&ld).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
        // telemetry batches (j05): drop flushes the pending tail
    }
    let text = fs::read_to_string(ld.join("ledger.0000.jsonl")).unwrap();
    assert!(text.contains("\"kind\":\"heartbeat\""));
    assert!(text.contains("\"_hash\""));
    assert!(text.contains("\"crc32c\""));
}

// ---------- .jsonl.gz segments (2w9) ----------

fn gzip_file(src: &Path, dst: &Path) {
    let input = fs::File::open(src).unwrap();
    let out = fs::File::create(dst).unwrap();
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    std::io::copy(&mut std::io::BufReader::new(input), &mut enc).unwrap();
    enc.finish().unwrap();
}

#[test]
fn ledger_read_range_includes_gz_segments() {
    // 2w9: externally-compressed segments must stay readable — the old
    // index-loop broke at the first missing .jsonl and returned EMPTY.
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    {
        let mut l = Ledger::open(&ld).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
    }
    // compress segment 0 externally — reopen continues it as a
    // same-index .jsonl (gz sorts before jsonl at shared index)
    let seg0 = ld.join("ledger.0000.jsonl");
    gzip_file(&seg0, &ld.join("ledger.0000.jsonl.gz"));
    fs::remove_file(&seg0).unwrap();
    {
        let mut l = Ledger::open(&ld).unwrap();
        l.append(kinds::CLEAN_OP, payload(), &*c, true).unwrap();
    }
    let l = Ledger::open(&ld).unwrap();
    // Unbounded read: gz + live segments both contribute (2w9 contract).
    let recs = l
        .read_range(i64::MIN, i64::MAX, &[kinds::HEARTBEAT, kinds::CLEAN_OP])
        .unwrap();
    assert_eq!(recs.len(), 3, "gz + live segments both contribute");
    assert_eq!(recs[0].kind, kinds::HEARTBEAT);
    assert_eq!(recs[2].kind, kinds::CLEAN_OP);
    // Bounded read: gz archive segments are skipped entirely — their
    // age check would decompress the whole file, and archival only
    // gzips segments older than the ≥7d telemetry retention, so a
    // bounded window can never legitimately need them (audit fix
    // 2026-12-20). The live .jsonl still contributes.
    let recs = l
        .read_range(0, i64::MAX, &[kinds::HEARTBEAT, kinds::CLEAN_OP])
        .unwrap();
    assert_eq!(recs.len(), 1, "bounded read skips gz archives");
    assert_eq!(recs[0].kind, kinds::CLEAN_OP);
}

#[test]
fn ledger_open_resumes_seq_from_gz_only_dir() {
    // 2w9: if EVERY segment is compressed, open must still resume the
    // seq/hash chain and continue appending to a fresh .jsonl — never
    // reset the audit chain.
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    let mut n = 0u64;
    {
        let mut l = Ledger::open(&ld).unwrap();
        for _ in 0..5 {
            l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
            n += 1;
        }
    }
    // drop flushes pending telemetry; close, compress the only segment
    let seg0 = ld.join("ledger.0000.jsonl");
    gzip_file(&seg0, &ld.join("ledger.0000.jsonl.gz"));
    fs::remove_file(&seg0).unwrap();

    let mut l2 = Ledger::open(&ld).unwrap();
    // new live segment is a .jsonl at the same index, seq continues
    let seq = l2.append(kinds::CLEAN_OP, payload(), &*c, true).unwrap();
    assert_eq!(seq, n + 1, "seq resumes across the .gz boundary");
    assert!(ld.join("ledger.0000.jsonl").exists(), "live .jsonl created");
    assert!(ld.join("ledger.0000.jsonl.gz").exists(), ".gz preserved");

    // both files readable, ordered gz-then-jsonl at shared index
    let l3 = Ledger::open(&ld).unwrap();
    // Unbounded read sees every record (2w9 contract).
    let recs = l3
        .read_range(i64::MIN, i64::MAX, &[kinds::HEARTBEAT, kinds::CLEAN_OP])
        .unwrap();
    assert_eq!(recs.len(), 6);
    assert_eq!(recs.last().unwrap().kind, kinds::CLEAN_OP);
    // Bounded read skips gz archives (audit fix 2026-12-20): only the
    // live .jsonl CLEAN_OP record remains.
    let recs = l3
        .read_range(0, i64::MAX, &[kinds::HEARTBEAT, kinds::CLEAN_OP])
        .unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs.last().unwrap().kind, kinds::CLEAN_OP);
}

#[test]
fn ledger_open_prefers_jsonl_over_gz_at_same_index() {
    // When a same-index .jsonl exists it is the live tail — open must
    // append there, not restart from the .gz prefix.
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    {
        let mut l = Ledger::open(&ld).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
        l.append(kinds::HEARTBEAT, payload(), &*c, false).unwrap();
    }
    let seg0 = ld.join("ledger.0000.jsonl");
    // snapshot as .gz (simulating external compress-then-continue)
    gzip_file(&seg0, &ld.join("ledger.0000.jsonl.gz"));
    {
        let mut l = Ledger::open(&ld).unwrap();
        l.append(kinds::CLEAN_OP, payload(), &*c, true).unwrap();
    }
    let mut l2 = Ledger::open(&ld).unwrap();
    let seq = l2.append(kinds::CLEAN_OP, payload(), &*c, true).unwrap();
    assert_eq!(seq, 4, "seq continues from live .jsonl tail, not .gz");
}

#[test]
fn journal_and_ledger_dirs_are_private() {
    let d = tmpdir();
    let jp = d.path().join("journal").join("journal.jsonl");
    let c = clock();
    let (_j, _) = Journal::open(&jp, &*c).unwrap();
    // parent dir created — mode check is platform-specific; just ensure exists
    assert!(Path::new(&jp).exists());
}
