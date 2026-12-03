//! Regression tests for the getmntinfo double-free bug found by live
//! testing (bead 158): on macOS 26.4 `getmntinfo` returns a cached
//! internal buffer — the same pointer on repeat calls — so freeing it
//! twice aborts the process (`_xzm_free_abort`). `vol::list_mounts`
//! therefore uses `getfsstat` with a caller-allocated buffer.
//!
//! `raw_getmntinfo_twice` is intentionally NOT a passing test — it
//! reproduces the kernel/libsystem behavior and crashes by design, so it
//! lives here only as documentation in comments.
#![cfg(target_os = "macos")]

/// `vol::list_mounts` must be safely callable any number of times in one
/// process (this is what crashed before the getfsstat fix).
#[test]
fn list_mounts_repeatable() {
    for i in 0..5 {
        let m = hmcm_macos::vol::list_mounts().unwrap();
        assert!(!m.is_empty(), "iter {i}: no mounts");
        assert!(m.iter().any(|e| e.mount_point == std::path::Path::new("/")));
    }
    // and the full sampler, which calls list_mounts internally
    let v = hmcm_macos::vol::sample_volumes().unwrap();
    assert!(!v.is_empty());
}

/// `getfsstat` probe+fill+free cycle is repeatable (the mechanism
/// list_mounts now relies on).
#[test]
fn getfsstat_cycle_repeatable() {
    for _ in 0..3 {
        let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, 0) };
        assert!(n > 0);
        let sz = std::mem::size_of::<libc::statfs>();
        let buf = unsafe { libc::malloc((n as usize) * sz) } as *mut libc::statfs;
        assert!(!buf.is_null());
        let filled = unsafe { libc::getfsstat(buf, ((n as usize) * sz) as libc::c_int, 0) };
        assert_eq!(filled, n);
        unsafe { libc::free(buf as *mut libc::c_void) };
    }
}
