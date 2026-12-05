// Fixture mirrors the production wiring; a few ports stay unused in some cases.
#![allow(dead_code)]

//! Quarantine integration tests (bead 46m; spec S17/S32 'quarantine-txn').
//!
//! Covers on a REAL filesystem (tempdir on APFS):
//! - full INTENT/MOVE/COMMIT txn via MacOsPal + Journal + SQLite index
//! - restore roundtrip hash-equality (E6.6 trust property)
//! - restore collision → suffix, never overwrite
//! - crash-recovery matrix (all four fs states) via reconcile_quarantine
//! - purge chain: TTL + gates + fd-relative delete
//! - EEXIST abort → src preserved
//!
//! NOTE on kill -9 injection: true process-kill tests belong to the
//! daemon-level harness; here we exercise every crash *state* the matrix
//! can produce (the journal/fs combinations a kill at any phase boundary
//! leaves behind) plus the live EEXIST abort path.

use std::path::{Path, PathBuf};

use hmcm_core::clock::{Clock, Timestamp};
use hmcm_core::quarantine::{EntryManifest, QState};
use hmcm_core::traits::{FsOps, Pal, VolumeOps};
use hmcm_core::volume::{PressureLevel, VolumeKey};
use hmcm_quarantine::audit::DirectAudit;
use hmcm_quarantine::entry;
use hmcm_quarantine::index;
use hmcm_quarantine::purge::{self, PurgeConfig, PurgeGate, PurgeOutcome};
use hmcm_quarantine::recover::{self, MatrixResolution, SysFsProbe};
use hmcm_quarantine::restore;
use hmcm_quarantine::revalidate::{self, RevalidationTracker};
use hmcm_quarantine::root::QuarantineRootResolver;
use hmcm_quarantine::txn::{self, QuarantineMove};
use hmcm_quarantine::QError;
use hmcm_store::db::Db;
use hmcm_store::journal::Journal;
use hmcm_store::ledger::Ledger;
use hmcm_testkit::manual_clock;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,  // fake "mount point" = tempdir
    qroot: PathBuf, // <root>/Users/test/Library/Application Support/hmcm/quarantine
    src_dir: PathBuf,
    pal: Pal,
    fs: std::sync::Arc<dyn FsOps>,
    vol: std::sync::Arc<dyn VolumeOps>,
    clock: hmcm_testkit::SharedManualClock,
    journal_path: PathBuf,
    db_path: PathBuf,
    journal: Journal,
    ledger: Ledger,
    db: Db,
    resolver: QuarantineRootResolver,
}

/// Field-level borrow of journal+ledger only — leaves fs/db/clock/resolver
/// usable in the same expression (a `&mut Fx` helper would borrow it all).
macro_rules! audit {
    ($fx:expr) => {
        DirectAudit {
            journal: &mut $fx.journal,
            ledger: Some(&mut $fx.ledger),
            clock: $fx.clock.as_ref() as &dyn hmcm_core::clock::Clock,
        }
    };
}

fn clock_of(c: &hmcm_testkit::SharedManualClock) -> &dyn Clock {
    c.as_ref() as &dyn Clock
}

fn sha256_file(p: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(p).unwrap()))
}

fn setup() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    // canonicalize: /var→/private/var symlink would trip
    // O_NOFOLLOW_ANY in open_dir_pinned
    let root = tmp.path().canonicalize().unwrap();

    // fake volume layout: <root>/Users/test/... + <root>/Users/Shared/...
    let qroot = root.join("Users/test/Library/Application Support/hmcm/quarantine");
    std::fs::create_dir_all(&qroot).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&qroot, std::fs::Permissions::from_mode(0o700)).unwrap();
    let shared = root.join("Users/Shared/hmcm-quarantine");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();

    let src_dir = root.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let pal = hmcm_macos::pal::MacOsPal::new();
    let fs = pal.fs.clone();
    let vol = pal.vol.clone();
    let clock = manual_clock();

    let journal_dir = root.join("store/journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    let journal_path = journal_dir.join("journal.jsonl");
    let (journal, _recs) = Journal::open(&journal_path, clock_of(&clock)).unwrap();

    let ledger_dir = root.join("store/ledger");
    std::fs::create_dir_all(&ledger_dir).unwrap();
    let ledger = Ledger::open(&ledger_dir).unwrap();

    let db_path = root.join("store/index.sqlite");
    let (mut db, _rebuilt) = Db::open(&db_path).unwrap();
    index::ensure_v2_columns(db.conn_mut()).unwrap();

    let resolver = QuarantineRootResolver::new(fs.clone(), vol.clone(), clock.clone());

    Fx {
        _tmp: tmp,
        root,
        qroot,
        src_dir,
        pal,
        fs,
        vol,
        clock,
        journal_path,
        db_path,
        journal,
        ledger,
        db,
        resolver,
    }
}

fn clock_of_clock(c: &hmcm_testkit::SharedManualClock) -> &dyn Clock {
    c.as_ref() as &dyn Clock
}

fn volume_for(fx: &Fx) -> VolumeKey {
    VolumeKey {
        fstypename: "apfs".into(),
        mount_uuid: None,
        container_id: None,
        mount_point_display: Some(fx.root.clone()),
    }
}

fn move_req(fx: &Fx, src: &Path, seq: u32) -> QuarantineMove {
    let meta = std::fs::symlink_metadata(src).unwrap();
    let bytes = if meta.is_dir() { 4096 } else { meta.len() };
    QuarantineMove {
        plan_id: "20261203-a1b2c3".into(),
        seq,
        src_path: src.to_path_buf(),
        bytes,
        reason: "test-quarantine".into(),
        tier_at_scan: hmcm_core::verdict::Tier::Uncertain,
        evidence_hash: "evidence-hash".into(),
        manifest: EntryManifest {
            file_count: 1,
            dir_count: 0,
            allocated_bytes: bytes,
            private_bytes_est: None,
            newest_mtime_ns: 0,
            oldest_mtime_ns: 0,
            root_fingerprint: entry::empty_root_fingerprint(),
            entries_merkle: None,
            sampled: false,
        },
        volume: volume_for(fx),
        expires_at: Timestamp(fx.clock.wall().as_millis() + 7 * 86_400_000),
        mount_hint: Some(fx.root.clone()),
        entry_id: Some(format!("q-test-{seq}")),
    }
}

/// Run a quarantine move; returns the outcome entry.
fn do_move(fx: &mut Fx, src: &Path, seq: u32) -> hmcm_quarantine::txn::QuarantineOutcome {
    let req = move_req(fx, src, seq);
    let mut a = audit!(fx);
    txn::quarantine_move(
        &fx.fs,
        &fx.vol,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        req,
    )
    .unwrap()
}

/// Patch a moved entry's manifest to match on-disk reality so the
/// point-6 spot check passes (fixture manifests are stubs).
fn fix_manifest(fx: &mut Fx, e: &mut hmcm_core::quarantine::QuarantineEntry) {
    if let Ok(Some(meta)) = fx.fs.stat_path(&e.quarantine_path) {
        e.manifest.allocated_bytes = meta.allocated_bytes.max(meta.logical_data_bytes);
        e.manifest.file_count = if meta.kind == hmcm_core::types::EntryKind::Dir {
            2
        } else {
            1
        };
        e.manifest.oldest_mtime_ns = 0;
        e.manifest.newest_mtime_ns = i64::MAX;
    }
    index::upsert_entry(fx.db.conn_mut(), e).unwrap();
}

// ---------------------------------------------------------------------------
// o52 — root resolver on the fake volume tree
// ---------------------------------------------------------------------------

#[test]
fn resolver_finds_user_quarantine_root() {
    let fx = setup();
    let vol = volume_for(&fx);
    let root = fx.resolver.resolve(&vol, Some(&fx.root)).unwrap();
    assert_eq!(
        root.path,
        fx.root
            .join("Users/test/Library/Application Support/hmcm/quarantine")
    );
    assert_eq!(root.verified_mode, 0o700);
}

#[test]
fn resolver_rejects_group_writable_root() {
    let fx = setup();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fx.qroot, std::fs::Permissions::from_mode(0o770)).unwrap();
    let vol = volume_for(&fx);
    let root = fx.resolver.resolve(&vol, Some(&fx.root)).unwrap();
    assert!(root.path.ends_with("hmcm-quarantine"));
    assert!(root.path.to_string_lossy().contains("Shared"));
}

#[test]
fn resolver_unavailable_when_no_safe_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let pal = hmcm_macos::pal::MacOsPal::new();
    let clock = manual_clock();
    let resolver = QuarantineRootResolver::new(pal.fs.clone(), pal.vol.clone(), clock);
    let vol = VolumeKey {
        fstypename: "apfs".into(),
        mount_uuid: None,
        container_id: None,
        mount_point_display: Some(root),
    };
    let r = resolver.resolve(&vol, None);
    assert!(matches!(r, Err(QError::RootUnavailable(..))));
}

// ---------------------------------------------------------------------------
// p52 — 3-phase txn on real fs
// ---------------------------------------------------------------------------

#[test]
fn quarantine_move_commits_and_indexes() {
    let mut fx = setup();
    let src = fx.src_dir.join("junk file.txt");
    std::fs::write(&src, b"regenerable junk").unwrap();
    let before = sha256_file(&src);

    let out = do_move(&mut fx, &src, 1);

    assert!(!src.exists(), "src must be moved");
    assert!(out.quarantine_path.exists(), "dst must exist");
    assert_eq!(out.entry.state, QState::Quarantined);
    assert_eq!(sha256_file(&out.quarantine_path), before);
    assert_eq!(
        index::get_state(fx.db.conn(), &out.entry.id)
            .unwrap()
            .as_deref(),
        Some("quarantined")
    );
    let recs = hmcm_store::journal::read_all(&fx.journal_path).unwrap();
    let kinds: Vec<&str> = recs.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(kinds, vec!["qintent", "qcommit"]);
}

#[test]
fn quarantine_move_eexist_aborts_and_preserves_src() {
    let mut fx = setup();
    let src = fx.src_dir.join("clash.txt");
    std::fs::write(&src, b"keep me").unwrap();

    // pre-create the destination entry name → RENAME_EXCL must fail EEXIST
    let plan_dir = fx.qroot.join("20261203-a1b2c3");
    std::fs::create_dir_all(&plan_dir).unwrap();
    let dst = plan_dir.join("001-clash.txt");
    std::fs::write(&dst, b"occupant").unwrap();

    let req = move_req(&fx, &src, 1);
    let mut a = audit!(fx);
    let r = txn::quarantine_move(
        &fx.fs,
        &fx.vol,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        req,
    );
    assert!(matches!(r, Err(QError::Aborted(_))), "got {r:?}");
    assert_eq!(std::fs::read(&src).unwrap(), b"keep me");
    assert_eq!(std::fs::read(&dst).unwrap(), b"occupant");
    let recs = hmcm_store::journal::read_all(&fx.journal_path).unwrap();
    assert!(recs.iter().any(|r| r.kind == "qabort"));
}

// ---------------------------------------------------------------------------
// xm1 — restore: roundtrip hash equality + collision suffix
// ---------------------------------------------------------------------------

#[test]
fn restore_roundtrip_hash_equal() {
    let mut fx = setup();
    let src = fx.src_dir.join("roundtrip.bin");
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &payload).unwrap();
    let before = sha256_file(&src);

    let out = do_move(&mut fx, &src, 1);

    let mut a = audit!(fx);
    let res = restore::restore_entry(
        &fx.fs,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.resolver,
        &fx.journal_path,
        None,
        out.entry.clone(),
        || "r3nd0m".to_string(),
    )
    .unwrap();

    assert!(!res.collision_suffix);
    assert_eq!(res.restored_path, src);
    assert!(src.exists());
    assert_eq!(sha256_file(&src), before, "roundtrip hash-equality");
    assert_eq!(
        index::get_state(fx.db.conn(), &out.entry.id)
            .unwrap()
            .as_deref(),
        Some("restored")
    );
}

#[test]
fn restore_collision_never_overwrites() {
    let mut fx = setup();
    let src = fx.src_dir.join("occupied.txt");
    std::fs::write(&src, b"original-content").unwrap();

    let out = do_move(&mut fx, &src, 1);

    // someone re-occupies the original path
    std::fs::write(&src, b"new-occupant").unwrap();

    let mut a = audit!(fx);
    let res = restore::restore_entry(
        &fx.fs,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.resolver,
        &fx.journal_path,
        None,
        out.entry.clone(),
        || "fix3d".to_string(),
    )
    .unwrap();

    assert!(res.collision_suffix);
    assert_eq!(std::fs::read(&src).unwrap(), b"new-occupant");
    assert!(res
        .restored_path
        .to_string_lossy()
        .contains(".hmcm-restored-fix3d"));
    assert_eq!(
        std::fs::read(&res.restored_path).unwrap(),
        b"original-content"
    );
}

// ---------------------------------------------------------------------------
// adz — check_in_quarantine fixtures (each failure → retain)
// ---------------------------------------------------------------------------

fn reval_ctx<'a>(fx: &'a Fx, db: &'a rusqlite::Connection) -> revalidate::RevalidationCtx<'a> {
    revalidate::RevalidationCtx {
        fs: fx.fs.as_ref(),
        journal_path: &fx.journal_path,
        db,
        resolver: &fx.resolver,
    }
}

#[test]
fn revalidation_passes_for_committed_entry() {
    let mut fx = setup();
    let src = fx.src_dir.join("ok.txt");
    std::fs::write(&src, b"data").unwrap();
    let out = do_move(&mut fx, &src, 1);
    let mut e = out.entry.clone();
    fix_manifest(&mut fx, &mut e);

    let ctx = reval_ctx(&fx, fx.db.conn());
    let r = revalidate::check_in_quarantine(&e, &ctx);
    assert!(r.is_ok(), "failures: {:?}", r.err());
}

#[test]
fn revalidation_flags_protect_marker_and_journal() {
    let mut fx = setup();
    let src = fx.src_dir.join("guard.txt");
    std::fs::write(&src, b"data").unwrap();
    let out = do_move(&mut fx, &src, 1);
    let mut e = out.entry.clone();
    fix_manifest(&mut fx, &mut e);

    // --- point 7: protect marker inside the quarantine entry ---
    // entry is a file → marker must sit at original_path/.hmcm-protect
    // only meaningful for dirs; instead place marker as sibling dir test:
    // simplest in-entry marker: quarantine_path is a file, so create a
    // marker NEXT to it inside the plan dir? Spec says "inside the
    // quarantine entry" — for a file entry the entry IS the file, so the
    // marker path is <original>/.hmcm-protect (original was a file → the
    // marker would be a sibling named <name>/.hmcm-protect — impossible).
    // Use a DIRECTORY entry for the marker test instead (below).
    let _ = &e;

    // --- point 4: journal disagrees — append qabort after qcommit ---
    {
        let mut j = Journal::open(&fx.journal_path, clock_of(&fx.clock))
            .unwrap()
            .0;
        let mut p = Map::new();
        p.insert("entry_id".into(), Value::String(e.id.clone()));
        j.append("qabort", p, clock_of(&fx.clock), true).unwrap();
    }
    let ctx = reval_ctx(&fx, fx.db.conn());
    let r = revalidate::check_in_quarantine(&e, &ctx).unwrap_err();
    assert!(
        r.iter()
            .any(|f| matches!(f, revalidate::CheckFailure::JournalDisagrees(_))),
        "{r:?}"
    );
}

#[test]
fn revalidation_protect_marker_on_dir_entry() {
    let mut fx = setup();
    let dir = fx.src_dir.join("watchme");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), b"x").unwrap();

    // real manifest for point-6
    let canon = fx.fs.canonicalize(&dir).unwrap();
    let fd = fx.fs.open_dir_pinned(&canon).unwrap();
    let manifest = entry::compute_manifest_fd(fx.fs.as_ref(), &fd).unwrap();
    let mut req = move_req(&fx, &dir, 1);
    req.manifest = manifest;
    req.bytes = 8192;

    let mut a = audit!(fx);
    let out = txn::quarantine_move(
        &fx.fs,
        &fx.vol,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        req,
    )
    .unwrap();
    let mut e = out.entry.clone();
    fix_manifest(&mut fx, &mut e);

    // sanity: passes before marker
    {
        let ctx = reval_ctx(&fx, fx.db.conn());
        // journal last record is qcommit → ok; state quarantined; layout ok
        let r = revalidate::check_in_quarantine(&e, &ctx);
        assert!(r.is_ok(), "pre-marker failures: {:?}", r.err());
    }

    // drop the marker INSIDE the quarantine entry
    std::fs::write(e.quarantine_path.join(".hmcm-protect"), b"").unwrap();
    let ctx = reval_ctx(&fx, fx.db.conn());
    let r = revalidate::check_in_quarantine(&e, &ctx).unwrap_err();
    assert!(
        r.iter()
            .any(|f| matches!(f, revalidate::CheckFailure::ProtectMarker(_))),
        "{r:?}"
    );
}

#[test]
fn revalidation_rejects_path_outside_qroot() {
    let mut fx = setup();
    let src = fx.src_dir.join("escape.txt");
    std::fs::write(&src, b"x").unwrap();
    let out = do_move(&mut fx, &src, 1);
    let mut e = out.entry.clone();
    e.quarantine_path = fx.src_dir.join("not-in-qroot");
    std::fs::write(&e.quarantine_path, b"x").unwrap();

    let ctx = reval_ctx(&fx, fx.db.conn());
    let r = revalidate::check_in_quarantine(&e, &ctx).unwrap_err();
    assert!(
        r.iter().any(|f| matches!(
            f,
            revalidate::CheckFailure::OutsideQroot
                | revalidate::CheckFailure::BadLayout
                | revalidate::CheckFailure::Missing
        )),
        "{r:?}"
    );
}

// ---------------------------------------------------------------------------
// recover — §8.1 crash matrix on real fs states
// ---------------------------------------------------------------------------

fn write_intent(journal_path: &Path, entry_id: &str, src: &Path, dst: &Path) {
    let clock = hmcm_core::clock::SystemClock::new();
    let mut j = Journal::open(journal_path, &clock).unwrap().0;
    let mut p = Map::new();
    p.insert("entry_id".into(), Value::String(entry_id.into()));
    p.insert("plan_id".into(), Value::String("20261203-a1b2c3".into()));
    p.insert("seq".into(), Value::from(1u64));
    p.insert(
        "original".into(),
        Value::String(src.to_string_lossy().into_owned()),
    );
    p.insert(
        "quarantine_path".into(),
        Value::String(dst.to_string_lossy().into_owned()),
    );
    p.insert("bytes".into(), Value::from(10u64));
    p.insert("reason".into(), Value::String("crash-test".into()));
    p.insert("tier_at_scan".into(), Value::String("uncertain".into()));
    p.insert("evidence_hash".into(), Value::String("h".into()));
    p.insert(
        "manifest".into(),
        serde_json::to_value(EntryManifest {
            file_count: 1,
            dir_count: 0,
            allocated_bytes: 10,
            private_bytes_est: None,
            newest_mtime_ns: 0,
            oldest_mtime_ns: 0,
            root_fingerprint: entry::empty_root_fingerprint(),
            entries_merkle: None,
            sampled: false,
        })
        .unwrap(),
    );
    p.insert("expires_at".into(), Value::from(9_999_999_999_999i64));
    p.insert(
        "volume".into(),
        serde_json::to_value(VolumeKey {
            fstypename: "apfs".into(),
            mount_uuid: None,
            container_id: None,
            mount_point_display: None,
        })
        .unwrap(),
    );
    j.append("qintent", p, &clock, true).unwrap();
}

#[test]
fn recovery_matrix_all_four_states() {
    for (case, src_exists, dst_exists, expected) in [
        ("src-only", true, false, MatrixResolution::Aborted),
        ("dst-only", false, true, MatrixResolution::MovedUncommitted),
        ("both", true, true, MatrixResolution::Ambiguous),
        ("neither", false, false, MatrixResolution::NeitherExists),
    ] {
        let mut fx = setup();
        let eid = format!("q-crash-{case}");
        let src = fx.src_dir.join(format!("{case}-src.txt"));
        let dst = fx
            .qroot
            .join("20261203-a1b2c3")
            .join(format!("001-{case}.txt"));
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        if src_exists {
            std::fs::write(&src, b"s").unwrap();
        }
        if dst_exists {
            std::fs::write(&dst, b"d").unwrap();
        }
        write_intent(&fx.journal_path, &eid, &src, &dst);

        // fresh journal/ledger handles for reconcile (main ones still open)
        let clock = manual_clock();
        let mut j2 = Journal::open(&fx.journal_path, clock.as_ref() as &dyn Clock)
            .unwrap()
            .0;
        let mut l2 = Ledger::open(&fx.root.join("store/ledger")).unwrap();
        let mut a = DirectAudit {
            journal: &mut j2,
            ledger: Some(&mut l2),
            clock: clock.as_ref() as &dyn Clock,
        };

        let actions = recover::reconcile_quarantine(
            &fx.journal_path,
            &SysFsProbe,
            &mut a,
            fx.db.conn_mut(),
            clock.as_ref() as &dyn Clock,
            None,
        )
        .unwrap();
        assert_eq!(actions.len(), 1, "case {case}");
        assert_eq!(actions[0].resolution, expected, "case {case}");

        match expected {
            MatrixResolution::Aborted => {
                assert!(src.exists());
                assert!(!dst.exists());
            }
            MatrixResolution::MovedUncommitted => {
                let recs = hmcm_store::journal::read_all(&fx.journal_path).unwrap();
                assert!(recs.iter().any(|r| r.kind == "qcommit"), "case {case}");
            }
            MatrixResolution::Ambiguous | MatrixResolution::NeitherExists => {
                assert_eq!(src.exists(), src_exists, "case {case}");
                assert_eq!(dst.exists(), dst_exists, "case {case}");
            }
            _ => unreachable!(),
        }
    }
}

// ---------------------------------------------------------------------------
// 76f — purge chain
// ---------------------------------------------------------------------------

#[test]
fn purge_deletes_eligible_expired_entry() {
    let mut fx = setup();
    let src = fx.src_dir.join("expire-me.txt");
    std::fs::write(&src, b"old junk").unwrap();
    let out = do_move(&mut fx, &src, 1);

    fx.clock.advance(8 * 86_400_000);
    let mut e = out.entry.clone();
    e.expires_at = Timestamp(fx.clock.wall().as_millis() - 1000);
    fix_manifest(&mut fx, &mut e);

    let cfg = PurgeConfig::default();
    let tracker = RevalidationTracker::new();
    let mut a = audit!(fx);
    let res = purge::purge_entry(
        &fx.fs,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.journal_path,
        &e,
        &cfg,
        &tracker,
        None,
        None,
        None,
        PressureLevel::Green,
        0,
    )
    .unwrap();

    match res {
        PurgeOutcome::Purged { .. } => {}
        other => panic!("expected purge, got {other:?}"),
    }
    assert!(!e.quarantine_path.exists());
    assert_eq!(
        index::get_state(fx.db.conn(), &e.id).unwrap().as_deref(),
        Some("purged")
    );
}

#[test]
fn purge_defers_when_ttl_not_expired() {
    let mut fx = setup();
    let src = fx.src_dir.join("fresh.txt");
    std::fs::write(&src, b"new").unwrap();
    let out = do_move(&mut fx, &src, 1);

    let cfg = PurgeConfig::default();
    let tracker = RevalidationTracker::new();
    let mut a = audit!(fx);
    let res = purge::purge_entry(
        &fx.fs,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.journal_path,
        &out.entry,
        &cfg,
        &tracker,
        None,
        None,
        None,
        PressureLevel::Green,
        0,
    )
    .unwrap();
    assert!(matches!(
        res,
        PurgeOutcome::Deferred(PurgeGate::TtlNotExpired)
    ));
    assert!(out.quarantine_path.exists(), "retained");
}

#[test]
fn purge_defers_on_protect_marker_dir_entry() {
    let mut fx = setup();
    let dir = fx.src_dir.join("protected-tree");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/f.txt"), b"x").unwrap();

    let canon = fx.fs.canonicalize(&dir).unwrap();
    let fd = fx.fs.open_dir_pinned(&canon).unwrap();
    let manifest = entry::compute_manifest_fd(fx.fs.as_ref(), &fd).unwrap();
    let mut req = move_req(&fx, &dir, 1);
    req.manifest = manifest;
    req.bytes = 8192;

    let mut a = audit!(fx);
    let out = txn::quarantine_move(
        &fx.fs,
        &fx.vol,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        req,
    )
    .unwrap();
    fx.clock.advance(8 * 86_400_000);
    let mut e = out.entry.clone();
    e.expires_at = Timestamp(fx.clock.wall().as_millis() - 1000);
    fix_manifest(&mut fx, &mut e);

    // marker appears INSIDE the quarantine entry post-move
    std::fs::write(e.quarantine_path.join(".hmcm-protect"), b"").unwrap();

    let cfg = PurgeConfig::default();
    let tracker = RevalidationTracker::new();
    let mut a = audit!(fx);
    let res = purge::purge_entry(
        &fx.fs,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.journal_path,
        &e,
        &cfg,
        &tracker,
        None,
        None,
        None,
        PressureLevel::Green,
        0,
    )
    .unwrap();
    assert!(
        matches!(res, PurgeOutcome::Deferred(PurgeGate::Revalidation)),
        "got {res:?}"
    );
    assert!(e.quarantine_path.exists(), "entry retained");
}

#[test]
fn purge_defers_under_critical_pressure() {
    let mut fx = setup();
    let src = fx.src_dir.join("p.txt");
    std::fs::write(&src, b"x").unwrap();
    let out = do_move(&mut fx, &src, 1);
    fx.clock.advance(8 * 86_400_000);
    let mut e = out.entry.clone();
    e.expires_at = Timestamp(fx.clock.wall().as_millis() - 1000);
    fix_manifest(&mut fx, &mut e);

    let cfg = PurgeConfig::default();
    let tracker = RevalidationTracker::new();
    let mut a = audit!(fx);
    let res = purge::purge_entry(
        &fx.fs,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.journal_path,
        &e,
        &cfg,
        &tracker,
        None,
        None,
        None,
        PressureLevel::Critical,
        0,
    )
    .unwrap();
    assert!(matches!(
        res,
        PurgeOutcome::Deferred(PurgeGate::PressureSuspend)
    ));
    assert!(e.quarantine_path.exists());
}

// ---------------------------------------------------------------------------
// directory roundtrip — manifest merkle equality (E1.7 trust property)
// ---------------------------------------------------------------------------

#[test]
fn dir_quarantine_restore_merkle_roundtrip() {
    let mut fx = setup();
    let dir = fx.src_dir.join("tree");
    std::fs::create_dir_all(dir.join("sub/deep")).unwrap();
    std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
    std::fs::write(dir.join("sub/b.txt"), b"beta").unwrap();
    std::fs::write(dir.join("sub/deep/c.txt"), b"gamma").unwrap();

    let canon = fx.fs.canonicalize(&dir).unwrap();
    let fd = fx.fs.open_dir_pinned(&canon).unwrap();
    let manifest = entry::compute_manifest_fd(fx.fs.as_ref(), &fd).unwrap();
    assert_eq!(manifest.file_count, 3);
    assert!(manifest.entries_merkle.is_some());

    let mut req = move_req(&fx, &dir, 1);
    req.manifest = manifest.clone();
    req.bytes = manifest.allocated_bytes;

    let mut a = audit!(fx);
    let out = txn::quarantine_move(
        &fx.fs,
        &fx.vol,
        &fx.resolver,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        req,
    )
    .unwrap();
    assert!(!dir.exists());

    // rename preserves (dev,ino) → merkle must be IDENTICAL
    let qcanon = fx.fs.canonicalize(&out.quarantine_path).unwrap();
    let qfd = fx.fs.open_dir_pinned(&qcanon).unwrap();
    let manifest2 = entry::compute_manifest_fd(fx.fs.as_ref(), &qfd).unwrap();
    assert_eq!(
        manifest.entries_merkle, manifest2.entries_merkle,
        "quarantine must preserve the manifest merkle (rename, not copy)"
    );

    let mut a = audit!(fx);
    let res = restore::restore_entry(
        &fx.fs,
        &mut a,
        fx.db.conn_mut(),
        clock_of(&fx.clock),
        &fx.resolver,
        &fx.journal_path,
        None,
        out.entry.clone(),
        || "d1r3".to_string(),
    )
    .unwrap();
    let rcanon = fx.fs.canonicalize(&res.restored_path).unwrap();
    let rfd = fx.fs.open_dir_pinned(&rcanon).unwrap();
    let manifest3 = entry::compute_manifest_fd(fx.fs.as_ref(), &rfd).unwrap();
    assert_eq!(
        manifest.entries_merkle, manifest3.entries_merkle,
        "restore roundtrip merkle equality"
    );
    assert_eq!(std::fs::read(dir.join("sub/deep/c.txt")).unwrap(), b"gamma");
}
