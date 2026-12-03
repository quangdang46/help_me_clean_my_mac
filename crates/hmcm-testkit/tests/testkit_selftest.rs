//! Testkit self-tests — prove the fakes behave like the real PAL surface
//! well enough for downstream crates' suites (bead gyn acceptance).

use hmcm_core::traits::{
    Fd, FsOps, NotifyOps, OpenFlags, ProcOps, RenameFlags, UnlinkFlags, VolumeOps,
};
use hmcm_core::types::{EntryKind, FsFlags, HARD_VETO_FLAGS};
use hmcm_testkit::fakeclock::ManualClock;
use hmcm_testkit::fakefs::{FailPoint, FakeFs};
use hmcm_testkit::mockgit::GitFixture;
use hmcm_testkit::mockreview::{MockReviewOutcome, MockReviewer};
use hmcm_testkit::mocks::MockProcOps;
use hmcm_testkit::mocks::{MockPal, MockVolumeOps};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn fs_with_tree() -> FakeFs {
    let fs = FakeFs::new();
    fs.insert_dir("/root");
    fs.insert_file("/root/a.txt", b"hello");
    fs.insert_file("/root/b.bin", &[0u8; 4096]);
    fs.insert_dir("/root/sub");
    fs.insert_file("/root/sub/c.log", b"log");
    fs.insert_symlink("/root/link", "/root/sub");
    fs.insert_hardlink("/root/a.txt", "/root/a-hard.txt")
        .unwrap();
    fs
}

#[test]
fn fakefs_bulk_entries_and_stat() {
    let fs = fs_with_tree();
    let dir = fs.open_dir_pinned(Path::new("/root")).unwrap();
    let entries = fs.bulk_entries(&*dir, 100).unwrap();
    let names: Vec<_> = entries
        .iter()
        .map(|e| e.name.to_string_lossy().to_string())
        .collect();
    assert!(names.contains(&"a.txt".to_string()));
    assert!(names.contains(&"link".to_string()));
    assert!(names.contains(&"sub".to_string()));
    // symlink reported as symlink, not followed
    let link = entries.iter().find(|e| e.name == "link").unwrap();
    assert!(link.is_symlink);
    assert_eq!(link.kind_hint, EntryKind::Symlink);

    let meta = fs.stat_path(Path::new("/root/a.txt")).unwrap().unwrap();
    assert_eq!(meta.logical_data_bytes, 5);
    // hardlink shares file_id, nlink=2
    let hard = fs
        .stat_path(Path::new("/root/a-hard.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(hard.file_id, meta.file_id);
    assert_eq!(hard.nlink, 2);
}

#[test]
fn fakefs_nofollow_any_rejects_symlink_components() {
    let fs = fs_with_tree();
    // through symlink dir → ELOOP-ish error
    let r = fs.open_file_at(
        None,
        Path::new("/root/link/c.log"),
        OpenFlags {
            nofollow_any: true,
            ..OpenFlags::READ_FILE
        },
    );
    assert!(r.is_err());
    // without flag → allowed (lexical resolve in the fake)
    let ok = fs.open_file_at(
        None,
        Path::new("/root/link/c.log"),
        OpenFlags {
            nofollow_any: false,
            ..OpenFlags::READ_FILE
        },
    );
    assert!(ok.is_ok());
}

#[test]
fn fakefs_unlink_and_rename_excl() {
    let fs = fs_with_tree();
    let root = fs.open_dir_pinned(Path::new("/root")).unwrap();
    // rename file into subdir
    fs.rename_atx(
        &*root,
        OsStr::new("a.txt"),
        &*root,
        OsStr::new("sub/a-moved.txt"),
        RenameFlags::NO_REPLACE_ANY,
    )
    .unwrap();
    assert!(fs
        .stat_path(Path::new("/root/sub/a-moved.txt"))
        .unwrap()
        .is_some());
    assert!(fs.stat_path(Path::new("/root/a.txt")).unwrap().is_none());
    // EXCL refuses overwrite
    let r = fs.rename_atx(
        &*root,
        OsStr::new("b.bin"),
        &*root,
        OsStr::new("sub/a-moved.txt"),
        RenameFlags::NO_REPLACE_ANY,
    );
    assert!(r.is_err());
    // unlink file
    fs.unlink_at(
        &*root,
        OsStr::new("b.bin"),
        UnlinkFlags {
            removedir: false,
            nofollow_any: true,
        },
    )
    .unwrap();
    assert!(fs.stat_path(Path::new("/root/b.bin")).unwrap().is_none());
    // non-empty dir unlink refused
    let r = fs.unlink_at(
        &*root,
        OsStr::new("sub"),
        UnlinkFlags {
            removedir: true,
            nofollow_any: true,
        },
    );
    assert!(r.is_err());
}

#[test]
fn fakefs_failpoint_and_dataless() {
    let fs = FakeFs::new();
    fs.insert_file("/x.bin", b"data");
    fs.fail_next(FailPoint::Stat);
    assert!(fs.stat_path(Path::new("/x.bin")).is_err());
    // flag injection → HARD_VETO detection path
    fs.set_flags("/x.bin", FsFlags::SF_DATALESS);
    let meta = fs.stat_path(Path::new("/x.bin")).unwrap().unwrap();
    assert!(meta.dataless);
    assert!(meta.has_hard_veto());
    assert!(HARD_VETO_FLAGS.contains(FsFlags::SF_DATALESS));
}

#[test]
fn fakefs_mutate_injector_mid_op() {
    let fs = FakeFs::new();
    fs.insert_dir("/d");
    fs.insert_file("/d/f", b"x");
    // simulate a rename racing between stat and unlink
    fs.mutate(|inner| {
        let node = inner.nodes.remove(Path::new("/d/f")).unwrap();
        inner.nodes.insert(PathBuf::from("/d/f-moved"), node);
    });
    assert!(fs.stat_path(Path::new("/d/f")).unwrap().is_none());
    assert!(fs.stat_path(Path::new("/d/f-moved")).unwrap().is_some());
}

#[test]
fn manual_clock_ttl_determinism() {
    let c = ManualClock::default();
    let t0 = c.wall_ms();
    assert_eq!(c.mono(), 0);
    c.advance(30_000);
    assert_eq!(c.mono(), 30_000);
    // wall jump does NOT move mono (NTP simulation)
    c.set_wall_ms(t0 + 86_400_000);
    assert_eq!(c.mono(), 30_000);
}

#[test]
fn mockproc_eperm_injection_and_coverage() {
    let proc = MockProcOps::new()
        .with_process(hmcm_core::ProcInfo {
            pid: 1,
            ppid: 0,
            uid: 0,
            comm: "launchd".into(),
            start_time_ns: 0,
            boot_uuid: None,
            denied: false,
            zombie: false,
        })
        .with_process(hmcm_core::ProcInfo {
            pid: 2,
            ppid: 1,
            uid: 501,
            comm: "myagent".into(),
            start_time_ns: 0,
            boot_uuid: None,
            denied: false,
            zombie: false,
        })
        .deny(1);
    let procs = proc.list_processes().unwrap();
    assert_eq!(procs.len(), 2);
    // pid 1 denied → PermissionDenied (coverage accounting input)
    assert!(proc.proc_paths(1).is_err());
    // pid 2 allowed, empty path set
    assert!(proc.proc_paths(2).unwrap().is_empty());
}

#[test]
fn mockgit_real_repo_and_worktree() {
    let fx = GitFixture::new().unwrap();
    fx.commit_file("src/main.rs", "fn main() {}", "add main")
        .unwrap();
    let wt = fx.add_worktree("wt-feature", Some("feature-x")).unwrap();
    assert!(wt.exists());
    let list = fx.worktree_list().unwrap();
    assert!(list.contains("wt-feature"));
    assert!(!fx.status().unwrap().contains("??"));
}

#[test]
fn mockreview_outcomes() {
    let mut r = MockReviewer::new("r1")
        .then(MockReviewOutcome::Approve {
            confidence: 0.9,
            reasons: "ok".into(),
        })
        .then(MockReviewOutcome::Garbage("not json".into()));
    assert!(matches!(r.next(), MockReviewOutcome::Approve { .. }));
    assert!(matches!(r.next(), MockReviewOutcome::Garbage(_)));
    // exhausted → default abstain
    assert!(matches!(r.next(), MockReviewOutcome::Abstain { .. }));
}

#[test]
fn mockpal_bundle_wires_all_traits() {
    let (pal, bundle) = MockPal::new();
    // fs through the bundle
    pal.fs.insert_file("/data/x", b"123");
    let meta = bundle.fs.stat_path(Path::new("/data/x")).unwrap().unwrap();
    assert_eq!(meta.logical_data_bytes, 3);
    // vol + proc + events + notify + launchd all present
    assert_eq!(bundle.vol.mounts().unwrap().len(), 1);
    bundle.proc.list_processes().unwrap();
    bundle.notify.log("test", "info", "hello");
    assert_eq!(pal.notify.log_entries.lock().unwrap().len(), 1);
}
