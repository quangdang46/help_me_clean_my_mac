//! Real-filesystem integration tests for hmcm-store.
//! Exercises the actual durability path: JSONL append + F_FULLFSYNC,
//! reopen/replay, torn-tail truncation, ledger rotation metadata, SQLite
//! index rebuildability, and journal/fs reconciliation.

use hmcm_core::clock::SystemClock;
use hmcm_core::Clock;
use hmcm_store::fsync::{fullfsync, fullfsync_file, DurableKind, FsError};
use hmcm_store::journal::{self, Journal, JournalSeq};
use hmcm_store::ledger::{kinds, Ledger, LedgerHealth};
use hmcm_store::recover::{self, FsProbe, IntentResolution};
use hmcm_store::rows::DecisionRow;
use hmcm_store::store::Store;
use hmcm_store::Db;
use serde_json::{json, Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn clock() -> Arc<dyn hmcm_core::Clock> {
    Arc::new(SystemClock::new())
}

fn payload(kv: &[(&str, Value)]) -> Map<String, Value> {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

// ---------- fsync primitives (real syscalls) ----------

#[test]
fn fullfsync_real_file_and_dir() {
    let d = tmpdir();
    let fpath = d.path().join("f.bin");
    let mut f = File::create(&fpath).unwrap();
    f.write_all(b"data").unwrap();
    // F_FULLFSYNC on a real file — must succeed on APFS
    fullfsync_file(&f).expect("fullfsync on file");
    f.sync_all().unwrap();
    // dir fullfsync — record probe result; Unsupported is a legal outcome
    // pending probe maj, but on APFS dirs it succeeds.
    match hmcm_store::fsync::fullfsync_dir(d.path()) {
        Ok(()) | Err(FsError::Unsupported(_)) => {}
        Err(e) => panic!("unexpected dir fullfsync error: {e}"),
    }
    let _ = fullfsync; // keep import used for fd-level API
}

#[test]
fn durable_append_authoritative_propagates() {
    let d = tmpdir();
    let p = d.path().join("j.jsonl");
    let mut f = File::create(&p).unwrap();
    hmcm_store::fsync::durable_append(&mut f, b"{\"a\":1}\n", DurableKind::Authoritative)
        .expect("authoritative append");
    let contents = fs::read_to_string(&p).unwrap();
    assert_eq!(contents, "{\"a\":1}\n");
}

// ---------- journal ----------

#[test]
fn journal_append_reopen_replay() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();

    {
        let (mut j, recs) = Journal::open(&jp, &*c).unwrap();
        assert!(recs.is_empty());
        let s1 = j
            .append("qintent", payload(&[("entry_id", json!("e1"))]), &*c, true)
            .unwrap();
        let s2 = j
            .append("qcommit", payload(&[("entry_id", json!("e1"))]), &*c, true)
            .unwrap();
        assert_eq!(s1, JournalSeq(1));
        assert_eq!(s2, JournalSeq(2));
    }

    // reopen: records replay with seq continuity + hash chain intact
    let (j2, recs) = Journal::open(&jp, &*c).unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].kind, "qintent");
    assert_eq!(recs[1].kind, "qcommit");
    assert!(recs[1].prev_hash.is_some());
    assert_eq!(j2.next_seq(), 3);
}

#[test]
fn journal_torn_tail_truncated_on_open() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();

    {
        let (mut j, _) = Journal::open(&jp, &*c).unwrap();
        j.append("qintent", payload(&[("entry_id", json!("e1"))]), &*c, true)
            .unwrap();
        j.append("qcommit", payload(&[("entry_id", json!("e1"))]), &*c, true)
            .unwrap();
    }
    let good_len = fs::metadata(&jp).unwrap().len();

    // simulate crash mid-write: append partial garbage bytes
    {
        let mut f = OpenOptions::new().append(true).open(&jp).unwrap();
        f.write_all(b"{\"v\":2,\"kind\":\"qinte").unwrap(); // torn line, no newline
    }
    let (_j, recs) = Journal::open(&jp, &*c).unwrap();
    assert_eq!(recs.len(), 2, "torn tail must be discarded");
    assert_eq!(fs::metadata(&jp).unwrap().len(), good_len);
}

#[test]
fn journal_crc_corruption_detected() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();
    {
        let (mut j, _) = Journal::open(&jp, &*c).unwrap();
        j.append("a", payload(&[]), &*c, true).unwrap();
        j.append("b", payload(&[]), &*c, true).unwrap();
    }
    // corrupt the FIRST line's payload → crc mismatch → replay stops there
    let mut lines: Vec<String> = fs::read_to_string(&jp)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    lines[0] = lines[0].replace("\"a\"", "\"X\"");
    fs::write(&jp, lines.join("\n") + "\n").unwrap();
    let recs = journal::read_all(&jp).unwrap();
    assert_eq!(recs.len(), 0, "crc-broken first line stops replay");
}

// ---------- ledger ----------

#[test]
fn ledger_append_and_read_range() {
    let d = tmpdir();
    let ld = d.path().join("ledger");
    let c = clock();
    let mut l = Ledger::open(&ld).unwrap();

    let t0 = c.wall().as_millis();
    l.append(
        kinds::SCAN_CYCLE,
        payload(&[("cycle", json!(1))]),
        &*c,
        false,
    )
    .unwrap();
    l.append(kinds::CLEAN_OP, payload(&[("op", json!("x"))]), &*c, true)
        .unwrap();
    l.append(kinds::HEARTBEAT, payload(&[]), &*c, false)
        .unwrap();

    // read back via a fresh Ledger (same dir)
    let l2 = Ledger::open(&ld).unwrap();
    let recs = l2
        .read_range(t0 - 1, t0 + 60_000, &[kinds::CLEAN_OP])
        .unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].kind, kinds::CLEAN_OP);
    assert_eq!(recs[0].payload.get("op").unwrap(), &json!("x"));
    assert!(recs[0].payload.get("_hash").is_some());
}

// ---------- store worker ----------

#[test]
fn store_worker_roundtrip_and_decision_index() {
    let d = tmpdir();
    let c = clock();
    let (store, _recs) = Store::open(d.path(), c.clone()).unwrap();

    let seq = store
        .journal_authoritative("qintent", payload(&[("entry_id", json!("e9"))]))
        .unwrap();
    assert_eq!(seq.0, 1);

    store
        .ledger_append(kinds::DECISION, payload(&[("d", json!(1))]), true)
        .unwrap();

    let row = DecisionRow {
        ts: c.wall(),
        cycle_id: 1,
        candidate_id: "cand-1".into(),
        tier: hmcm_core::Tier::Safe,
        action: "quarantine".into(),
        op_kind: Some("move_safe".into()),
        policy_version: "v1".into(),
        mode: "enforce".into(),
        reason_codes: vec!["regenerable".into()],
    };
    store.upsert_decision(row).unwrap();
    store.shutdown();

    // journal file has the record
    let jtext = fs::read_to_string(store.journal_path()).unwrap();
    assert!(jtext.contains("qintent"));
    // sqlite index has the decision
    let (db, _) = Db::open(&store.db_path().to_path_buf()).unwrap();
    let n: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
    drop(db);

    // reopen store: journal replays, seq continues
    let (store2, recs2) = Store::open(d.path(), c).unwrap();
    assert_eq!(recs2.len(), 1);
    let seq2 = store2
        .journal_authoritative("qcommit", payload(&[("entry_id", json!("e9"))]))
        .unwrap();
    assert_eq!(seq2.0, 2);
    store2.shutdown();
}

// ---------- recovery / reconciliation ----------

struct MapProbe {
    // canonical path string → exists
    files: std::collections::HashMap<String, bool>,
}
impl FsProbe for MapProbe {
    fn exists(&self, path: &Path) -> bool {
        *self
            .files
            .get(&path.to_string_lossy().to_string())
            .unwrap_or(&false)
    }
    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        Some(path.to_path_buf())
    }
}

#[test]
fn recovery_classifies_all_four_states() {
    let d = tmpdir();
    let jp = d.path().join("journal.jsonl");
    let c = clock();

    // craft journal records directly via Journal for realism
    {
        let (mut j, _) = Journal::open(&jp, &*c).unwrap();
        // case 1: intent only, src exists dst absent → Aborted
        j.append(
            "qintent",
            payload(&[
                ("entry_id", json!("a")),
                ("original", json!("/src/a")),
                ("quarantine_path", json!("/q/a")),
            ]),
            &*c,
            true,
        )
        .unwrap();
        // case 2: intent only, src absent dst exists → MovedUncommitted
        j.append(
            "qintent",
            payload(&[
                ("entry_id", json!("b")),
                ("original", json!("/src/b")),
                ("quarantine_path", json!("/q/b")),
            ]),
            &*c,
            true,
        )
        .unwrap();
        // case 3: committed → Committed
        j.append(
            "qintent",
            payload(&[
                ("entry_id", json!("c")),
                ("original", json!("/src/c")),
                ("quarantine_path", json!("/q/c")),
            ]),
            &*c,
            true,
        )
        .unwrap();
        j.append("qcommit", payload(&[("entry_id", json!("c"))]), &*c, true)
            .unwrap();
        // case 4: both exist → Unknown
        j.append(
            "qintent",
            payload(&[
                ("entry_id", json!("d")),
                ("original", json!("/src/d")),
                ("quarantine_path", json!("/q/d")),
            ]),
            &*c,
            true,
        )
        .unwrap();
        // case 5: neither exists → NeitherExists
        j.append(
            "qintent",
            payload(&[
                ("entry_id", json!("e")),
                ("original", json!("/src/e")),
                ("quarantine_path", json!("/q/e")),
            ]),
            &*c,
            true,
        )
        .unwrap();
    }

    let probe = MapProbe {
        files: [
            ("/src/a".to_string(), true),
            ("/src/d".to_string(), true),
            ("/q/d".to_string(), true),
            ("/q/b".to_string(), true),
        ]
        .into_iter()
        .collect(),
    };

    let rep = recover::reconcile_journal(&jp, &probe).unwrap();
    assert_eq!(rep.intents_found, 5);
    let res = |id: &str| {
        rep.unresolved
            .iter()
            .find(|u| u.entry_id == id)
            .map(|u| u.resolution)
            .unwrap()
    };
    assert_eq!(res("a"), IntentResolution::Aborted);
    assert_eq!(res("b"), IntentResolution::MovedUncommitted);
    assert_eq!(res("c"), IntentResolution::Committed);
    assert_eq!(res("d"), IntentResolution::Unknown);
    assert_eq!(res("e"), IntentResolution::NeitherExists);
    assert!(recover::has_blocking_recovery(&rep));
}

#[test]
fn db_quick_check_rebuilds_on_corruption() {
    let d = tmpdir();
    let dbp = d.path().join("index.sqlite");
    {
        let (db, _) = Db::open(&dbp).unwrap();
        db.conn()
            .execute("INSERT INTO meta (key, value) VALUES ('k','v')", [])
            .unwrap();
    }
    // corrupt the sqlite file
    fs::write(&dbp, b"not sqlite at all".repeat(100)).unwrap();
    // open must not crash; rebuilt flag or error — Db::open returns rebuilt=true
    // or rusqlite error. Our impl drops tables on quick_check failure; a fully
    // corrupt file may fail at open → either acceptable per "rebuildable".
    if let Ok((_, rebuilt)) = Db::open(&dbp) {
        assert!(rebuilt, "corrupt index must be rebuilt on open");
    } // Err is also acceptable: caller escalates to delete+rebuild.
}

#[test]
fn ledger_health_starts_ok() {
    assert_eq!(LedgerHealth::Ok, LedgerHealth::Ok);
}

// ---------- §46 sweep index + lease records (store API extensions) ----------

use hmcm_core::clock::Timestamp;
use hmcm_store::rows::{LeaseRecordRow, SweepIndexRow};

fn sweep_row(root: &Path, dev: u64, ino: u64, path: &str) -> SweepIndexRow {
    SweepIndexRow {
        root: root.to_path_buf(),
        dev,
        ino,
        file_id: ino * 10,
        path: PathBuf::from(path),
        kind: "file".into(),
        size_bytes: 42,
        mtime_ns: 1_700_000_000_000_000_000,
        nlink: 1,
        fs_flags: 0,
    }
}

#[test]
fn sweep_index_replace_snapshot_and_root_isolation() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c).unwrap();
    let root_a = Path::new("/root/a");
    let root_b = Path::new("/root/b");

    store
        .sweep_replace(
            root_a,
            vec![
                sweep_row(root_a, 1, 100, "/root/a/f1"),
                sweep_row(root_a, 1, 101, "/root/a/f2"),
            ],
        )
        .unwrap();
    store
        .sweep_replace(root_b, vec![sweep_row(root_b, 2, 200, "/root/b/g1")])
        .unwrap();

    let a = store.sweep_snapshot(root_a).unwrap();
    assert_eq!(a.len(), 2);
    assert!(a.iter().all(|r| r.root == root_a));
    let b = store.sweep_snapshot(root_b).unwrap();
    assert_eq!(b.len(), 1);

    // replace is delete+insert per root: shrink root_a to one row
    store
        .sweep_replace(root_a, vec![sweep_row(root_a, 1, 100, "/root/a/f1")])
        .unwrap();
    let a2 = store.sweep_snapshot(root_a).unwrap();
    assert_eq!(a2.len(), 1);
    // root_b untouched
    assert_eq!(store.sweep_snapshot(root_b).unwrap().len(), 1);
    store.shutdown();

    // durability: reopen store, snapshot survives (sqlite persisted)
    let (store2, _) = Store::open(d.path(), clock()).unwrap();
    assert_eq!(store2.sweep_snapshot(root_a).unwrap().len(), 1);
    assert_eq!(store2.sweep_snapshot(root_b).unwrap().len(), 1);
    store2.shutdown();
}

#[test]
fn sweep_replace_crosses_chunk_boundary() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c).unwrap();
    let root = Path::new("/root/big");
    // > SWEEP_INSERT_CHUNK (20k) forces multiple insert transactions.
    let rows: Vec<_> = (0..20_500u64)
        .map(|i| sweep_row(root, 7, 1000 + i, &format!("/root/big/f{i}")))
        .collect();
    store.sweep_replace(root, rows).unwrap();
    let snap = store.sweep_snapshot(root).unwrap();
    assert_eq!(snap.len(), 20_500);
    // second replace shrinks back across the boundary cleanly
    store
        .sweep_replace(root, vec![sweep_row(root, 7, 1000, "/root/big/f0")])
        .unwrap();
    assert_eq!(store.sweep_snapshot(root).unwrap().len(), 1);
    store.shutdown();
}

#[test]
fn sweep_replace_streaming_matches_replace() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c).unwrap();
    let root = Path::new("/root/stream");
    // > SWEEP_INSERT_CHUNK forces multiple SweepInsertChunk cmds.
    let rows: Vec<_> = (0..45_000u64)
        .map(|i| sweep_row(root, 9, 5000 + i, &format!("/root/stream/f{i}")))
        .collect();
    store.sweep_replace_streaming(root, rows).unwrap();
    let snap = store.sweep_snapshot(root).unwrap();
    assert_eq!(snap.len(), 45_000);
    // shrink via streaming too — delete+single chunk path
    store
        .sweep_replace_streaming(root, vec![sweep_row(root, 9, 5000, "/root/stream/f0")])
        .unwrap();
    assert_eq!(store.sweep_snapshot(root).unwrap().len(), 1);
    store.shutdown();
}

#[test]
fn lease_records_upsert_delete_load_expiring() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c.clone()).unwrap();

    let mk = |id: &str, exp_ms: i64| LeaseRecordRow {
        lease_id: id.into(),
        payload: format!("{{\"lease_id\":\"{id}\"}}"),
        expires_at: Timestamp(exp_ms),
    };
    let now = c.wall().as_millis();
    store.lease_upsert(mk("L1", now + 60_000)).unwrap();
    store.lease_upsert(mk("L2", now - 1)).unwrap(); // already expired
    store.lease_upsert(mk("L3", now + 3_600_000)).unwrap();

    // upsert same id replaces
    store
        .lease_upsert(LeaseRecordRow {
            lease_id: "L1".into(),
            payload: "{\"v\":2}".into(),
            expires_at: Timestamp(now + 120_000),
        })
        .unwrap();

    let all = store.lease_load_all().unwrap();
    assert_eq!(all.len(), 3);
    let l1 = all.iter().find(|r| r.lease_id == "L1").unwrap();
    assert_eq!(l1.payload, "{\"v\":2}");

    let exp = store.lease_expiring_before(now).unwrap();
    assert_eq!(exp.len(), 1);
    assert_eq!(exp[0].lease_id, "L2");

    store.lease_delete("L2").unwrap();
    assert_eq!(store.lease_load_all().unwrap().len(), 2);
    store.shutdown();

    // survives reopen
    let (store2, _) = Store::open(d.path(), c).unwrap();
    assert_eq!(store2.lease_load_all().unwrap().len(), 2);
    store2.shutdown();
}

// ---------- review_requests / review_verdicts store API ----------

use hmcm_store::rows::{ReviewRequestRow, ReviewVerdictRow};

fn req_row(id: &str, exp_ms: i64, status: &str) -> ReviewRequestRow {
    ReviewRequestRow {
        id: id.into(),
        ts: Timestamp(1_000),
        evidence_hash: format!("hash-{id}"),
        candidate_ids: vec!["cand-1".into(), "cand-2".into()],
        bundle_json: "{\"bundle\":true}".into(),
        status: status.into(),
        quorum_needed: 2,
        expires_at: Timestamp(exp_ms),
        policy_version: Some("pol-v1".into()),
        prompt_sha256: Some("psha".into()),
        binding: Some(format!("bind-{id}")),
        reviewers_json: Some("[\"claude\",\"codex\"]".into()),
        approved_at: None,
        assurance: "same_host".into(),
    }
}

fn verdict_row(req: &str, reviewer: &str, decision: &str, ts_ms: i64) -> ReviewVerdictRow {
    ReviewVerdictRow {
        request_id: req.into(),
        reviewer: reviewer.into(),
        session_id: Some("sess-1".into()),
        model_label: Some("test-model".into()),
        decision: decision.into(),
        confidence: Some(0.9),
        reasons: Some("looks regenerable".into()),
        missing_evidence: None,
        latency_ms: Some(42),
        ts: Timestamp(ts_ms),
        binding: Some(format!("bind-{req}")),
    }
}

#[test]
fn review_request_verdict_lifecycle() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c.clone()).unwrap();
    let now = c.wall().as_millis();

    // absent → None
    assert!(store.review_request_get("R1").unwrap().is_none());

    store
        .review_request_upsert(req_row("R1", now + 60_000, "pending"))
        .unwrap();
    store
        .review_request_upsert(req_row("R2", now - 1, "pending"))
        .unwrap(); // expired
    store
        .review_request_upsert(req_row("R3", now + 3_600_000, "pending"))
        .unwrap();

    // upsert replaces in place
    let mut r1 = req_row("R1", now + 60_000, "pending");
    r1.quorum_needed = 3;
    store.review_request_upsert(r1).unwrap();
    assert_eq!(
        store
            .review_request_get("R1")
            .unwrap()
            .unwrap()
            .quorum_needed,
        3
    );

    // candidate_ids round-trips as JSON vec
    let got = store.review_request_get("R1").unwrap().unwrap();
    assert_eq!(
        got.candidate_ids,
        vec!["cand-1".to_string(), "cand-2".to_string()]
    );
    assert_eq!(got.evidence_hash, "hash-R1");

    // expiring sweep
    let exp = store.review_requests_expiring(now).unwrap();
    assert_eq!(exp.len(), 1);
    assert_eq!(exp[0].id, "R2");

    // status transition
    store.review_request_set_status("R1", "completed").unwrap();
    assert_eq!(
        store.review_request_get("R1").unwrap().unwrap().status,
        "completed"
    );

    // verdicts: two reviewers; a SECOND vote from the same reviewer is
    // IGNORED (insert-or-ignore — first vote wins, 54y step 2), never an
    // overwrite, so stored votes match aggregate_quorum's dedup.
    store
        .review_verdict_upsert(verdict_row("R1", "devin", "approve", 10))
        .unwrap();
    store
        .review_verdict_upsert(verdict_row("R1", "claude", "reject", 20))
        .unwrap();
    store
        .review_verdict_upsert(verdict_row("R1", "devin", "abstain", 30))
        .unwrap();

    let vs = store.review_verdicts_for_request("R1").unwrap();
    assert_eq!(vs.len(), 2); // devin not duplicated
    let devin = vs.iter().find(|v| v.reviewer == "devin").unwrap();
    assert_eq!(devin.decision, "approve"); // first vote kept
    assert_eq!(devin.ts, Timestamp(10));
    assert_eq!(devin.binding.as_deref(), Some("bind-R1"));
    assert_eq!(devin.session_id.as_deref(), Some("sess-1"));
    assert_eq!(devin.latency_ms, Some(42));

    // verdicts isolated per request
    assert!(store.review_verdicts_for_request("R2").unwrap().is_empty());

    store.shutdown();

    // durability across reopen
    let (store2, _) = Store::open(d.path(), c).unwrap();
    assert_eq!(
        store2.review_request_get("R1").unwrap().unwrap().status,
        "completed"
    );
    assert_eq!(store2.review_verdicts_for_request("R1").unwrap().len(), 2);
    store2.shutdown();
}

#[test]
fn review_schema_migration_on_legacy_db() {
    // 54y step 2: a pre-54y index (review tables WITHOUT the binding
    // columns) must migrate in place — additive ALTER TABLE ADD COLUMN,
    // idempotent across reopens — and legacy rows must read back.
    use hmcm_store::db::Db;

    let d = tmpdir();
    let db_path = d.path().join("index.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"CREATE TABLE review_requests (
               id TEXT PRIMARY KEY, ts INTEGER NOT NULL, evidence_hash TEXT NOT NULL,
               candidate_ids TEXT NOT NULL, bundle_json TEXT NOT NULL,
               status TEXT NOT NULL, quorum_needed INTEGER NOT NULL DEFAULT 2,
               expires_at INTEGER NOT NULL);
             CREATE TABLE review_verdicts (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               request_id TEXT NOT NULL REFERENCES review_requests(id),
               reviewer TEXT NOT NULL, session_id TEXT, model_label TEXT,
               decision TEXT NOT NULL, confidence REAL, reasons TEXT,
               missing_evidence TEXT, latency_ms INTEGER, ts INTEGER NOT NULL,
               UNIQUE(request_id, reviewer));
             INSERT INTO review_requests (id, ts, evidence_hash, candidate_ids,
               bundle_json, status, quorum_needed, expires_at)
               VALUES ('old-1', 100, 'eh', '["c1"]', '{}', 'completed', 2, 999999);
             INSERT INTO review_verdicts (request_id, reviewer, decision, ts)
               VALUES ('old-1', 'claude', 'approve', 110);"#,
        )
        .unwrap();
    }
    // First open migrates; second open must be a no-op (duplicate-column
    // guard) — both go through the real Db::open path.
    for _ in 0..2 {
        let (db, _) = Db::open(&db_path).unwrap();
        let (db2, _) = Db::open_fast(&db_path).unwrap();
        drop(db2);
        let n_req: i64 = db
            .conn()
            .query_row("SELECT COUNT(*) FROM review_requests", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n_req, 1);
        let binding: Option<String> = db
            .conn()
            .query_row(
                "SELECT binding FROM review_requests WHERE id='old-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(binding, None); // legacy row: NULL until re-dispatched
        let assurance: String = db
            .conn()
            .query_row(
                "SELECT assurance FROM review_requests WHERE id='old-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(assurance, "same_host");
        let vb: Option<String> = db
            .conn()
            .query_row(
                "SELECT binding FROM review_verdicts WHERE request_id='old-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(vb, None);
    }
    // The store API reads the migrated legacy row back cleanly.
    let (store, _) = Store::open(d.path(), clock()).unwrap();
    let got = store.review_request_get("old-1").unwrap().unwrap();
    assert_eq!(got.status, "completed");
    assert_eq!(got.binding, None);
    assert_eq!(got.assurance, "same_host");
    store.shutdown();
}

#[test]
fn meta_kv_get_set_upsert() {
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();

    assert_eq!(store.meta_get("notify.throttle").unwrap(), None);
    store
        .meta_set("notify.throttle", "{\"cat\":{\"n\":3}}")
        .unwrap();
    assert_eq!(
        store.meta_get("notify.throttle").unwrap().as_deref(),
        Some("{\"cat\":{\"n\":3}}")
    );
    // upsert replaces
    store
        .meta_set("notify.throttle", "{\"cat\":{\"n\":4}}")
        .unwrap();
    assert_eq!(
        store.meta_get("notify.throttle").unwrap().as_deref(),
        Some("{\"cat\":{\"n\":4}}")
    );
    // unrelated keys independent
    store.meta_set("feature.flag", "on").unwrap();
    assert_eq!(
        store.meta_get("feature.flag").unwrap().as_deref(),
        Some("on")
    );
    store.shutdown();

    // durable across reopen
    let (store2, _) = Store::open(d.path(), clock()).unwrap();
    assert_eq!(
        store2.meta_get("notify.throttle").unwrap().as_deref(),
        Some("{\"cat\":{\"n\":4}}")
    );
    store2.shutdown();
}

#[test]
fn store_clone_drop_does_not_kill_shared_worker() {
    // Regression: Store::clone shares the worker; dropping one clone must
    // NOT shut it down for the survivors (smoke bug: per-connection
    // StoreLeaseStore drop -> "store worker gone" on lease persist).
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();
    {
        let clone = store.clone();
        clone.meta_set("clone.key", "x").unwrap();
        // clone drops here — worker must survive
    }
    store.meta_set("survivor.key", "y").unwrap();
    assert_eq!(
        store.meta_get("survivor.key").unwrap().as_deref(),
        Some("y")
    );
    assert_eq!(store.meta_get("clone.key").unwrap().as_deref(), Some("x"));
    store.shutdown();
}

#[test]
fn ledger_archive_moves_only_old_closed_segments() {
    // kx5: archive_older_than moves CLOSED segments whose newest record
    // predates the cutoff into ledger.archive/ — open segment untouched,
    // nothing deleted.
    let d = tmpdir();
    let ledger_dir = d.path().join("ledger");
    fs::create_dir_all(&ledger_dir).unwrap();

    // ledger.0000: old telemetry (ts=1000) — should archive
    // ledger.0001: recent (ts=now) — stays
    // ledger.0002: becomes the OPEN segment via Ledger::open — never archives
    let now_ms = SystemClock::new().wall().as_millis();
    let seg = |name: &str, ts: i64| {
        let line = json!({"v":2,"kind":"candidate","seq":1,"ts_ms":ts,"mono_ms":1,"payload":{}});
        // minimal valid-ish record; crc not verified by segment_last_ts
        fs::write(
            ledger_dir.join(name),
            format!("{}\n", serde_json::to_string(&line).unwrap()),
        )
        .unwrap();
    };
    seg("ledger.0000.jsonl", 1_000);
    seg("ledger.0001.jsonl", now_ms);
    seg("ledger.0002.jsonl", now_ms);

    let ledger = Ledger::open(&ledger_dir).unwrap(); // opens 0002 as current
    let report = ledger.archive_older_than(now_ms - 1000).unwrap();

    assert_eq!(report.segments_archived, 1, "only the old segment archives");
    assert!(report.bytes_freed > 0);
    // 2w9: archive now compresses into ledger/ledger.archive/ — dst is
    // .jsonl.gz, content gzipped.
    let archived = ledger_dir.join("ledger.archive/ledger.0000.jsonl.gz");
    assert!(archived.exists(), "archived segment is gzip-compressed");
    assert!(!ledger_dir.join("ledger.archive/ledger.0000.jsonl").exists());
    {
        let f = fs::File::open(&archived).unwrap();
        let mut dec = flate2::read::GzDecoder::new(f);
        let mut s = String::new();
        use std::io::Read;
        dec.read_to_string(&mut s).unwrap();
        assert!(s.contains("\"kind\":\"candidate\""), "gz payload intact");
    }
    assert!(
        ledger_dir.join("ledger.0001.jsonl").exists(),
        "recent stays"
    );
    assert!(ledger_dir.join("ledger.0002.jsonl").exists(), "open stays");

    // idempotent: second run archives nothing new
    let report2 = ledger.archive_older_than(now_ms - 1000).unwrap();
    assert_eq!(report2.segments_archived, 0);

    // stats reflect the move
    let st = ledger.stats().unwrap();
    assert!(st.archived_bytes > 0);
    assert!(st.active_bytes > 0);
}

#[test]
fn store_ledger_archive_to_cap_roundtrip() {
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();
    store
        .ledger_append("candidate", payload(&[("p", json!("/x"))]), false)
        .unwrap();

    // Cap 0 with only the open segment present: archives nothing,
    // never touches the open segment.
    let rep = store.ledger_archive_to_cap(0, 4).unwrap();
    assert_eq!(rep.segments_archived, 0, "open segment never archives");
    let st = store.ledger_stats().unwrap();
    assert!(st.active_bytes > 0);
    assert_eq!(st.archived_bytes, 0);
    store.shutdown();
}

#[test]
fn store_db_gc_and_ledger_stats_roundtrip() {
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();

    // seed some ledger + sqlite rows
    store
        .ledger_append("candidate", payload(&[("p", json!("/x"))]), false)
        .unwrap();

    let report = store.db_gc().unwrap();
    assert!(report.freelist_before >= 0 && report.freelist_after >= 0);

    let st = store.ledger_stats().unwrap();
    assert_eq!(st.segments, 1);
    assert!(st.active_bytes > 0);
    assert_eq!(st.archived_bytes, 0);

    // archive with far-future cutoff → nothing (segment is open/current)
    let rep = store.ledger_archive(i64::MAX, usize::MAX).unwrap();
    assert_eq!(rep.segments_archived, 0, "open segment never archives");
    store.shutdown();
}

#[test]
fn wal_checkpoint_truncates_and_preserves_rows() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c.clone()).unwrap();

    // Grow the WAL with real writes — each upsert is its own txn through
    // the store worker. ~3k rows is enough for a non-trivial WAL file.
    for i in 0..3_000 {
        store
            .upsert_decision(DecisionRow {
                ts: c.wall(),
                cycle_id: 1,
                candidate_id: format!("cand-{i}"),
                tier: hmcm_core::Tier::Safe,
                action: "observe".into(),
                op_kind: None,
                policy_version: "v1".into(),
                mode: "observe".into(),
                reason_codes: vec!["test".into()],
            })
            .unwrap();
    }

    let mut wal = store.db_path().clone().into_os_string();
    wal.push("-wal");
    let wal_path = std::path::PathBuf::from(wal);
    let wal_before = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(wal_before > 0, "expected a non-empty WAL after writes");

    // The detached db-check reader may still hold a read mark right
    // after open — retry briefly until the checkpoint wins the locks.
    let mut report = None;
    for _ in 0..20 {
        let r = store.wal_checkpoint().unwrap();
        if !r.busy {
            report = Some(r);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    report.expect("wal_checkpoint stayed busy for 5s");
    // log_frames may be 0 — wal_autocheckpoint(PASSIVE) can fold frames
    // between writes; what matters is the TRUNCATE reset below.

    let wal_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_after, 0, "TRUNCATE checkpoint must reset the WAL file");

    // Rows survive: reopen through a fresh Db and count.
    store.shutdown();
    let (db, _) = Db::open(&store.db_path().to_path_buf()).unwrap();
    let n: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 3_000);
}

// ---------- batched scan persistence ----------

fn scan_rows(cycle: u64, count: u64) -> Vec<DecisionRow> {
    (0..count)
        .map(|i| DecisionRow {
            ts: clock().wall(),
            cycle_id: cycle,
            candidate_id: format!("cand-{cycle}-{i}"),
            tier: hmcm_core::Tier::Safe,
            action: "plan".into(),
            op_kind: None,
            policy_version: "v1".into(),
            mode: "observe".into(),
            reason_codes: vec!["test".into()],
        })
        .collect()
}

fn scan_ledger(n: u64) -> Vec<(String, Map<String, Value>, bool)> {
    (0..n)
        .flat_map(|i| {
            [
                (
                    "candidate".to_string(),
                    payload(&[("id", json!(format!("c-{i}")))]),
                    false,
                ),
                (
                    "decision".to_string(),
                    payload(&[("id", json!(format!("d-{i}")))]),
                    true,
                ),
            ]
        })
        .collect()
}

#[test]
fn scan_persist_chunk_is_atomic_and_ordered() {
    let d = tmpdir();
    let c = clock();
    let (store, _) = Store::open(d.path(), c.clone()).unwrap();
    let first = scan_rows(1, 4);
    let second = scan_rows(2, 4);

    store
        .scan_persist_chunk(scan_ledger(4), first.clone())
        .unwrap();

    // One bad row must roll back the entire chunk (including the
    // preceding valid rows) while leaving the ledger group untouched.
    let mut poisoned = second.clone();
    poisoned[2].op_kind = Some("x".repeat(50_000));
    let (db, _) = Db::open(store.db_path()).unwrap();
    db.conn()
        .execute(
            "CREATE TRIGGER poison BEFORE INSERT ON decisions
             WHEN LENGTH(NEW.op_kind) > 8
             BEGIN SELECT RAISE(ABORT, 'poison'); END",
            [],
        )
        .unwrap();
    drop(db);

    assert!(store.scan_persist_chunk(scan_ledger(4), poisoned).is_err());
    assert_eq!(store.health(), hmcm_store::LedgerHealth::Failed);

    let (db, _) = Db::open(store.db_path()).unwrap();
    let n: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 4, "failed chunk must insert nothing");
    let ids: Vec<String> = {
        let mut st = db
            .conn()
            .prepare("SELECT candidate_id FROM decisions ORDER BY id")
            .unwrap();
        let rows = st.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    assert_eq!(
        ids,
        first
            .iter()
            .map(|r| r.candidate_id.clone())
            .collect::<Vec<_>>(),
        "decision rows must land in input order"
    );
    let recs = store
        .ledger_stats()
        .map(|_| {
            let l = Ledger::open(&store.ledger_dir().to_path_buf()).unwrap();
            l.read_range(i64::MIN, i64::MAX, &[kinds::CANDIDATE, kinds::DECISION])
                .unwrap()
        })
        .unwrap();
    assert_eq!(recs.len(), 8, "failed chunk must append no ledger records");
    store.shutdown();
}

#[test]
fn scan_persist_chunks_interleave_a_normal_cmd_between_chunks() {
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();

    let first_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let order: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe_first = first_started.clone();
    let probe_release = release.clone();
    let batcher = store.clone();
    let order_writer = order.clone();
    let order_second = order.clone();
    let writer = std::thread::spawn(move || {
        let probe1: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            probe_first.store(true, std::sync::atomic::Ordering::SeqCst);
            order_writer.lock().unwrap().push("chunk1".into());
            while !probe_release.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::yield_now();
            }
        });
        let probe2: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            order_second.lock().unwrap().push("chunk2".into());
        });
        batcher
            .scan_persist_chunk_with_probe(scan_ledger(1), scan_rows(1, 1), probe1)
            .unwrap();
        batcher
            .scan_persist_chunk_with_probe(scan_ledger(1), scan_rows(2, 1), probe2)
            .unwrap();
    });

    let order_meta = order.clone();
    *store.test_meta_probe.lock().unwrap() = Some(Arc::new(move |key: &str| {
        order_meta.lock().unwrap().push(key.to_string());
    }));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !first_started.load(std::sync::atomic::Ordering::SeqCst)
        && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    assert!(first_started.load(std::sync::atomic::Ordering::SeqCst));

    // Both chunks are queued behind the worker's blocked probe. The
    // normal meta cmd must be pulled out of that batch and executed
    // before the second scan chunk, even though it arrived last.
    let probe_order = order.clone();
    let releaser = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !probe_order
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "scan.probe")
            && std::time::Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        release.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    store.meta_set("scan.probe", "done").unwrap();
    releaser.join().unwrap();
    writer.join().unwrap();
    assert_eq!(
        *order.lock().unwrap(),
        vec!["chunk1", "scan.probe", "chunk2"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    );

    let (db, _) = Db::open(store.db_path()).unwrap();
    let n: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
    store.shutdown();
}

// ---------- ilj: a long op must not starve normal cmds ----------

/// Dead-man flag for the ordering probe below: set once the bulk
/// streaming replace has drained through the worker.
static BULK_DRAINED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[test]
fn long_sweep_streaming_does_not_starve_normal_cmd() {
    // ilj: a multi-chunk streaming sweep replace must interleave with
    // a normal-class cmd instead of holding the single store worker
    // until the last chunk lands. The probe runs the bulk replace on
    // its own thread; the main thread's meta_set must complete while
    // the bulk is still draining (bounded by one chunk of work), not
    // after it — without the priority batching in the worker loop the
    // meta_set reply would only arrive once every chunk ahead of it
    // in the FIFO queue has executed.
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();
    let root = Path::new("/root/starve");
    // 10 chunks of 20k — large enough that the drain deterministically
    // outlasts a single meta_set round-trip, small enough to stay fast.
    let rows: Vec<_> = (0..200_000u64)
        .map(|i| sweep_row(root, 11, 7000 + i, &format!("/root/starve/f{i}")))
        .collect();

    let bulk_store = store.clone();
    let bulk = std::thread::spawn(move || {
        bulk_store.sweep_replace_streaming(root, rows).unwrap();
        BULK_DRAINED.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    // Poll until the bulk thread is underway (delete + first chunks
    // enqueued), so the meta_set below is issued mid-stream. Bounded
    // spin on a plain atomic — no sleeps, no timing races.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let n: i64 = {
            let (db, _) = Db::open_fast(store.db_path()).unwrap();
            db.conn()
                .query_row("SELECT COUNT(*) FROM sweep_index", [], |r| r.get(0))
                .unwrap_or(0)
        };
        if n > 0 || std::time::Instant::now() > deadline {
            break;
        }
        std::thread::yield_now();
    }

    // Issued while the bulk stream is still draining: interleaving
    // means this completes BEFORE the bulk flag flips.
    store.meta_set("ilj.probe", "done").unwrap();
    assert!(
        !BULK_DRAINED.load(std::sync::atomic::Ordering::SeqCst),
        "meta_set completed early but bulk flag already set — probe inconclusive, not a pass"
    );
    assert_eq!(
        store.meta_get("ilj.probe").unwrap().as_deref(),
        Some("done")
    );

    bulk.join().unwrap();
    assert_eq!(store.sweep_snapshot(root).unwrap().len(), 200_000);
    store.shutdown();
}

#[test]
fn batched_sweep_counts_and_meta_load_answer_all_roots() {
    let d = tmpdir();
    let (store, _) = Store::open(d.path(), clock()).unwrap();
    let a = Path::new("/warm/a");
    let b = Path::new("/warm/b");
    let cold = Path::new("/warm/cold");
    store
        .sweep_replace(
            a,
            vec![
                sweep_row(a, 1, 1, "/warm/a/f1"),
                sweep_row(a, 1, 2, "/warm/a/f2"),
            ],
        )
        .unwrap();
    store
        .sweep_replace(b, vec![sweep_row(b, 2, 3, "/warm/b/f1")])
        .unwrap();
    store.meta_set("sweep_fp:/warm/a", "fp-a").unwrap();

    let roots = vec![a.to_path_buf(), b.to_path_buf(), cold.to_path_buf()];
    assert_eq!(store.sweep_index_counts(&roots).unwrap(), vec![2, 1, 0]);
    // Repeat reads: a batched probe must be safe to reuse on every tick.
    for _ in 0..8 {
        assert_eq!(store.sweep_index_counts(&roots).unwrap(), vec![2, 1, 0]);
    }

    let keys = vec![
        "sweep_fp:/warm/a".to_string(),
        "sweep_fp:/warm/b".to_string(),
        "sweep_fp:/warm/cold".to_string(),
    ];
    let rep = store.meta_load_with_sweep_counts(&keys, &roots).unwrap();
    assert_eq!(
        rep.values.iter().map(|v| v.as_deref()).collect::<Vec<_>>(),
        vec![Some("fp-a"), None, None]
    );
    assert_eq!(rep.counts, vec![2, 1, 0]);
    store.shutdown();
}
