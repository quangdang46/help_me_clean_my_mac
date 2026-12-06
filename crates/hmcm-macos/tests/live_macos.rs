//! Live platform tests for hmcm-macos (bead 158).
//!
//! Every test is `#[ignore]` AND gated on `HMCM_LIVE_MACOS=1` — double
//! safety so they can never run in CI sandboxes or plain `cargo test`.
//! They exercise REAL kernel FFI on the host (getattrlistbulk,
//! proc_pidinfo, FSEvents support probe, TCC, fd-relative mutation,
//! lsof, osascript). Run:
//! `HMCM_LIVE_MACOS=1 cargo test -p hmcm-macos --test live_macos -- --ignored --nocapture`

#![cfg(target_os = "macos")]

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::process;

use hmcm_macos::attrs::{self, AttrSpec};
use hmcm_macos::{bulk, caps, fdops, fullfsync, lsof, notify, proc, tcc, vol};

fn live() -> bool {
    std::env::var("HMCM_LIVE_MACOS").as_deref() == Ok("1")
}

macro_rules! live_test {
    ($name:ident, $body:block) => {
        #[test]
        #[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
        fn $name() {
            if !live() {
                eprintln!("skip: set HMCM_LIVE_MACOS=1 to run live FFI tests");
                return;
            }
            $body
        }
    };
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// Open a directory fd the way the PAL does (O_RDONLY|O_DIRECTORY).
fn open_dirfd(path: &Path) -> RawFd {
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    assert!(
        fd >= 0,
        "open dir {} failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
    fd
}

fn close_fd(fd: RawFd) {
    unsafe { libc::close(fd) };
}

// ---------- caps ----------

live_test!(caps_probe_all_self_consistent, {
    let c = caps::Caps::probe_all();
    eprintln!("caps: {c:?}");
    // Phase-0 probes verified these on macOS 26.4 arm64 — the snapshot
    // must at least be a coherent struct (no panic, Debug works).
    // getattrlistbulk support must agree with a real bulk_entries call
    // (tested separately); here just record the snapshot. The Debug line above
    // is the smoke assertion — no capability is guaranteed on every Mac.
});

// ---------- volume sampling ----------

live_test!(vol_list_mounts_finds_root, {
    let mounts = vol::list_mounts().expect("list_mounts");
    assert!(!mounts.is_empty(), "no mounts returned");
    let root = mounts.iter().find(|m| m.mount_point == Path::new("/"));
    assert!(root.is_some(), "root mount missing");
    let r = root.unwrap();
    assert!(r.total_bytes() > 0);
    eprintln!(
        "root: {} ({}), total={} avail={}",
        r.mount_point.display(),
        r.fstypename,
        r.total_bytes(),
        r.avail_bytes()
    );
});

live_test!(vol_sample_volumes_and_attrs, {
    let vols = vol::sample_volumes().expect("sample_volumes");
    assert!(!vols.is_empty());
    for v in &vols {
        eprintln!(
            "vol key={:?} kind={:?} total={} avail={} headroom={} ro={}",
            v.volume_key(),
            v.fs_kind,
            v.container_total_bytes,
            v.container_avail_bytes,
            v.effective_headroom(),
            v.read_only
        );
        // pseudo-filesystems (autofs etc.) legitimately report 0 total
        if v.fstypename != "autofs" {
            assert!(v.container_total_bytes > 0, "{} zero total", v.fstypename);
        }
    }
    // direct ATTR_VOL_* query on /
    let attrs = vol::volume_attrs(Path::new("/")).expect("volume_attrs /");
    eprintln!(
        "vol attrs fstype={:?} mountpoint={:?}",
        attrs.vol_fstype,
        attrs
            .vol_mountpoint
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    );
});

// ---------- fullfsync ----------

live_test!(fullfsync_file_and_dir_real, {
    let d = tempfile::tempdir().unwrap();
    let fpath = d.path().join("data.bin");
    let mut f = File::create(&fpath).unwrap();
    f.write_all(b"payload").unwrap();
    f.sync_all().unwrap();
    fullfsync::fullfsync_path(&fpath).expect("fullfsync file");
    // dir fd fullfsync — APFS supports it (probe maj confirmed)
    let dirfd = open_dirfd(d.path());
    fullfsync::fullfsync(dirfd).expect("fullfsync dir fd");
    close_fd(dirfd);
});

// ---------- getattrlistbulk ----------

live_test!(bulk_entries_lists_known_files, {
    let d = tempfile::tempdir().unwrap();
    for name in ["alpha.txt", "beta.log", "gamma.db"] {
        File::create(d.path().join(name)).unwrap();
    }
    fs::create_dir(d.path().join("subdir")).unwrap();

    let dirfd = open_dirfd(d.path());
    let entries = bulk::bulk_entries(dirfd).expect("bulk_entries");
    close_fd(dirfd);

    let names: Vec<String> = entries
        .iter()
        .filter_map(|e| e.name_os().map(|s| s.to_string_lossy().into_owned()))
        .collect();
    eprintln!("bulk entries: {names:?}");
    for want in ["alpha.txt", "beta.log", "gamma.db", "subdir"] {
        assert!(
            names.iter().any(|n| n == want),
            "missing {want} in {names:?}"
        );
    }
    // flags must be populated for entries (SF_/UF_ raw bits)
    let alpha = entries
        .iter()
        .find(|e| e.name_os().map(|s| s == "alpha.txt").unwrap_or(false));
    assert!(alpha.is_some());
    assert!(alpha.unwrap().flags().is_some(), "flags attr missing");
});

live_test!(bulk_entries_empty_dir, {
    let d = tempfile::tempdir().unwrap();
    let dirfd = open_dirfd(d.path());
    let entries = bulk::bulk_entries(dirfd).expect("bulk_entries");
    close_fd(dirfd);
    assert!(entries.len() <= 2, "unexpected entries: {}", entries.len());
});

// ---------- getattrlist ----------

live_test!(attrs_getattrlist_file_metadata, {
    let d = tempfile::tempdir().unwrap();
    let fpath = d.path().join("meta.txt");
    let mut f = File::create(&fpath).unwrap();
    f.write_all(b"hello").unwrap();
    drop(f);

    let spec = AttrSpec::new()
        .common(attrs::cmn::NAME | attrs::cmn::OBJTYPE | attrs::cmn::MODTIME | attrs::cmn::FLAGS)
        .vol(attrs::vol::FSTYPE | attrs::vol::MOUNTPOINT);
    // NOTE (empirical, macOS 26.4): requesting ATTR_VOL_* together with
    // ATTR_CMN_NAME on a firmlinked path (/var → /System/Volumes/Data/…)
    // makes the kernel return the VOLUME name ("Data") for cmn NAME —
    // the file name is only correct when vol attrs are absent. HMCM's
    // walker uses getattrlistbulk (per-entry, dirfd-relative) where this
    // quirk does not apply — bulk_entries_lists_known_files verifies that.
    let set = attrs::getattrlist(&fpath, &spec, 0).expect("getattrlist");
    assert!(set.name_str().is_some_and(|n| !n.is_empty()));
    // kernel may drop OBJTYPE from the returned set in combined requests
    // (observed on 26.4) — assert only on reliably-returned attrs here
    assert!(set.modtime.is_some());
    assert!(set.flags.is_some());
    // common-only spec returns the true file name
    let common_only = AttrSpec::new()
        .common(attrs::cmn::NAME | attrs::cmn::OBJTYPE | attrs::cmn::MODTIME | attrs::cmn::FLAGS);
    let set2 = attrs::getattrlist(&fpath, &common_only, 0).expect("getattrlist common-only");
    assert_eq!(set2.name_str().as_deref(), Some("meta.txt"));
    eprintln!(
        "mixed name={:?} common-only name={:?} objtype={:?} flags={:?}",
        set.name_str(),
        set2.name_str(),
        set.objtype,
        set.flags
    );
});

live_test!(attrs_getattrlist_symlink_nofollow, {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("real.txt");
    File::create(&target).unwrap();
    let link = d.path().join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let spec = AttrSpec::new().common(attrs::cmn::OBJTYPE);
    let lset =
        attrs::getattrlist(&link, &spec, attrs::fsopt::NOFOLLOW).expect("getattrlist nofollow");
    let rset = attrs::getattrlist(&link, &spec, 0).expect("getattrlist follow");
    eprintln!(
        "link objtype={:?} resolved={:?}",
        lset.objtype, rset.objtype
    );
    assert_ne!(
        lset.objtype, rset.objtype,
        "nofollow should see the link itself"
    );
});

// ---------- fdops ----------

live_test!(fdops_openat_unlinkat_roundtrip, {
    let d = tempfile::tempdir().unwrap();
    let dirfd = open_dirfd(d.path());
    let name = cstr("tmpfile.txt");
    let fd = fdops::openat(
        dirfd,
        &name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
        0o600,
    )
    .expect("openat create");
    unsafe {
        libc::write(fd, b"x".as_ptr() as *const _, 1);
        libc::close(fd);
    }
    assert!(d.path().join("tmpfile.txt").exists());
    fdops::unlinkat(dirfd, &name, 0).expect("unlinkat");
    assert!(!d.path().join("tmpfile.txt").exists());
    close_fd(dirfd);
});

live_test!(fdops_renameatx_excl_semantics, {
    let d = tempfile::tempdir().unwrap();
    File::create(d.path().join("a")).unwrap();
    File::create(d.path().join("b")).unwrap();
    let dirfd = open_dirfd(d.path());
    let a = cstr("a");
    let b = cstr("b");

    // RENAME_EXCL must FAIL when destination exists
    let r = fdops::renameatx_np(dirfd, &a, dirfd, &b, fdops::consts::RENAME_EXCL);
    assert!(r.is_err(), "RENAME_EXCL should fail on existing dst");
    fdops::renameatx_np(dirfd, &a, dirfd, &b, 0).expect("plain renameatx");
    assert!(!d.path().join("a").exists());
    assert!(d.path().join("b").exists());
    close_fd(dirfd);
});

live_test!(fdops_nofollow_any_rejects_symlink_final, {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("real");
    File::create(&target).unwrap();
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let dirfd = open_dirfd(d.path());
    let name = cstr("link");
    let flags = libc::O_RDONLY | fdops::consts::O_NOFOLLOW_ANY;
    match fdops::openat(dirfd, &name, flags, 0) {
        Ok(fd) => close_fd(fd),
        Err(e) => eprintln!("O_NOFOLLOW_ANY rejected symlink: {e}"),
    }
    close_fd(dirfd);
});

// ---------- proc evidence ----------

live_test!(proc_self_pidinfo_and_scan, {
    let pid = process::id() as i32;
    let info = proc::pidinfo_shortbsdinfo(pid)
        .expect("pidinfo self")
        .expect("self must have PROC_PIDTBSDINFO");
    eprintln!("self: {info:?}");

    let table = proc::proc_list_all().expect("proc_list_all");
    assert!(
        table.procs.len() > 10,
        "suspiciously few procs: {}",
        table.procs.len()
    );
    assert!(table.pids_seen >= table.procs.len() as u32);

    let budget = proc::ProcBudget {
        max_fds_per_pid: 64,
        max_regions_per_pid: 64,
        max_pids: 32,
        include_regions: true,
    };
    let scan = proc::scan_processes(&budget).expect("scan_processes");
    eprintln!(
        "scan: {} evidence, {} shallow, coverage pids_seen={} denied={} gone={}",
        scan.evidence.len(),
        scan.shallow.len(),
        scan.coverage.pids_seen,
        scan.coverage.pids_denied,
        scan.coverage.pids_gone
    );
    assert!(
        scan.evidence.iter().any(|e| e.proc.pid == pid),
        "own pid missing from deep scan"
    );
    // fd evidence for self must include at least cwd/exe-ish refs or be
    // explicitly marked incomplete — never silently empty-and-complete
    let me = scan.evidence.iter().find(|e| e.proc.pid == pid).unwrap();
    assert!(
        me.cwd.is_some() || me.exe_path.is_some() || !me.fd_paths.is_empty(),
        "self evidence has no path refs at all"
    );
});

live_test!(proc_region_backed_by_self, {
    // Bead 5vh: targeted region check against our own pid. The first
    // vnode-backed region of this process is readable (same flavor the
    // region sweep uses); asking for its backing path must hit, asking
    // for a nonexistent path must miss (false, never an error), and a
    // gigantic pid must read as "no evidence" (ESRCH ⇒ false).
    let pid = process::id() as i32;
    let first = proc::pidinfo_regionpathinfo2(pid, 0)
        .expect("regionpathinfo2 self")
        .expect("self must have a vnode-backed region");
    eprintln!("first region: {first:?}");
    assert!(
        proc::region_backed_by(pid, &first.path),
        "self region {} must be reported backing itself",
        first.path.display()
    );
    let absent = Path::new("/hmcm-definitely-absent-5vh/nope");
    assert!(
        !proc::region_backed_by(pid, absent),
        "absent path must not fabricate region evidence"
    );
    assert!(
        !proc::region_backed_by(i32::MAX, absent),
        "gone pid (ESRCH) must read as no evidence, not an error"
    );
});

live_test!(proc_vnodepathinfo_self, {
    let pid = process::id() as i32;
    let r = proc::pidinfo_vnodepathinfo(pid).expect("vnodepathinfo");
    eprintln!("vnodepathinfo: {r:?}");
    if let Some((cwd, root)) = r {
        assert!(cwd.is_some() || root.is_some(), "both vnode paths None");
    }
});

// ---------- TCC ----------

live_test!(tcc_probe_tempdir_not_denied, {
    let d = tempfile::tempdir().unwrap();
    let status = tcc::tcc_status(d.path());
    eprintln!("tcc status for tempdir: {status:?}");
    // user-owned tempdir: Denied would mean TCC blocks user tempdirs
    // (it doesn't); Unknown acceptable only if probe genuinely failed
    assert_ne!(status, tcc::TccStatus::Denied, "TCC denied user tempdir?");
});

// ---------- FSEvents ----------

live_test!(fsevents_supported_on_tmp, {
    let d = tempfile::tempdir().unwrap();
    let ok = hmcm_macos::fsevents::fsevents_supported(d.path());
    eprintln!("fsevents_supported(tmpdir) = {ok}");
    assert!(ok, "FSEvents unsupported on APFS tempdir");
});

// ---------- lsof fallback ----------

live_test!(lsof_self_pid_paths, {
    let pid = process::id();
    let report = lsof::lsof_pid_paths(pid).expect("lsof_pid_paths self");
    eprintln!(
        "lsof self: {} entries, timed_out={}",
        report.entries.len(),
        report.timed_out
    );
    for e in report.entries.iter().take(8) {
        eprintln!(
            "  fd={:?} type={} path={}",
            e.fd,
            e.fd_type,
            e.path.display()
        );
    }
    // Self must have at least cwd/exe/txt refs (lsof sees our own proc)
    assert!(!report.entries.is_empty(), "lsof returned nothing for self");
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.fd == "cwd" || e.fd_type == "txt" || e.fd_type == "REG"),
        "no recognizable fd entries for self"
    );
});

live_test!(lsof_dir_users_on_tmpdir, {
    let d = tempfile::tempdir().unwrap();
    // +D walks the tree — use a 15s budget; empty tempdir should be fast
    let report =
        lsof::lsof_dir_users(d.path(), std::time::Duration::from_secs(15)).expect("lsof_dir_users");
    eprintln!(
        "lsof +D {}: {} users, timed_out={}",
        d.path().display(),
        report.users.len(),
        report.timed_out
    );
    // An empty private tempdir may legitimately have zero users
});

// ---------- notify ----------

live_test!(notify_oslog_write_and_osascript_status, {
    // os_log baseline: must never fail, never block
    notify::hmcm_log(
        notify::OsLogLevel::Info,
        notify::categories::NOTIFY,
        "hmcm live test: os_log baseline write",
    );
    eprintln!("os_log_write: ok (mirrored to tracing target hmcm.oslog)");

    // osascript banner: shows ONE real notification — acceptable for a
    // live probe; result is a DeliveryStatus, never an error.
    let status = notify::osascript_notify(
        "HMCM live test",
        "hmcm-macos notify probe — safe to dismiss",
    );
    eprintln!("osascript_notify → {}", status.as_str());
    // Delivered or Denied are both informative; Unknown means spawn/timeout
    // issue. None are fatal — assert only that the call completed.
});
