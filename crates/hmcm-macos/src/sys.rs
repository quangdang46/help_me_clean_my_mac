//! Raw syscall helpers shared by non-macos crates (spec §37: `libc`
//! direct FFI lives ONLY inside hmcm-macos). Every function here is a
//! thin, documented wrapper — callers never see `libc` types.
//!
//! Errno constants are re-exported as plain `i32` for `raw_os_error()`
//! comparisons; values are the stable XNU errno numbers.

use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;

/// XNU errno values used across the workspace for `io::Error::
/// raw_os_error()` classification. Stable ABI — do not renumber.
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const ESRCH: i32 = 3;
    pub const EWOULDBLOCK: i32 = 35;
    pub const EEXIST: i32 = 17;
    pub const ENOTDIR: i32 = 20;
    pub const EINVAL: i32 = 22;
    pub const ENOTTY: i32 = 25;
    pub const ENOTSUP: i32 = 45;
}

/// `fcntl` command for full-drive flush (macOS-specific, not in POSIX).
pub const F_FULLFSYNC: i32 = 51;

/// `open(2)` flags — re-exported as plain `i32` so callers can pass them
/// to `OpenOptionsExt::custom_flags` without depending on libc.
pub const O_DIRECTORY: i32 = 0x100000;
pub const O_CLOEXEC: i32 = 0x1000000;

/// `SIGKILL` for callers that only ever need it.
pub const SIGKILL: i32 = 9;

/// `kill(2)` — used by the exec worker's unreaped-child SIGKILL path.
/// Returns the raw errno (0 on success) so callers keep existing
/// error semantics.
pub fn kill_pid(pid: i32, sig: i32) -> i32 {
    // SAFETY: thin syscall wrapper; pid/sig are plain integers.
    unsafe { libc::kill(pid, sig) }
}

/// `kill(-pid, SIGKILL)` — signal the whole process group of `pid`.
/// Used for reviewer-CLI children spawned with `process_group(0)`.
/// Return value ignored, matching the previous call site.
pub fn kill_process_group(pid: i32) {
    // SAFETY: thin syscall wrapper; pid is a plain integer.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

/// Return freed libmalloc pages to the OS (macOS
/// `malloc_zone_pressure_relief` on the default zone; no-op elsewhere).
/// Called periodically by the scanner while consuming the entry
/// forest so resident memory tracks live allocations.
pub fn malloc_pressure_relief() {
    #[cfg(target_os = "macos")]
    unsafe {
        // Not exposed by the libc crate; exported by libsystem_malloc.
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut libc::malloc_zone_t, goal: usize) -> usize;
        }
        malloc_zone_pressure_relief(libc::malloc_default_zone(), 0);
    }
}

/// Effective uid of the current process (`geteuid(2)`).
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Real uid/gid of the current process (`getuid(2)`/`getegid(2)`).
pub fn our_ids() -> (u32, u32) {
    // SAFETY: getuid/getegid have no preconditions.
    unsafe { (libc::getuid(), libc::getegid()) }
}

/// `access(2)` W_OK probe as euid — true when the path is writable.
/// Used by quarantine root validation (P0.6).
pub fn access_w_ok(path: &Path) -> bool {
    let c = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return false,
    };
    // SAFETY: c is NUL-terminated; access(2) is a read-only probe.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// `getpeereid(2)` on an accepted unix socket — MUST be called before
/// any payload is read (IPC auth, §25.2). Returns (uid, gid).
pub fn peer_credentials(fd: RawFd) -> io::Result<(u32, u32)> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: fd is a valid connected socket; uid/gid are valid out-ptrs.
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((uid, gid))
}

/// `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` — best-effort audit field.
pub fn local_peer_pid(fd: RawFd) -> Option<u32> {
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: fd valid socket; pid/len valid out-params.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut libc::pid_t as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 && len as usize >= std::mem::size_of::<libc::pid_t>() {
        Some(pid as u32)
    } else {
        None
    }
}

/// `proc_pid_rusage(RUSAGE_INFO_V4)` resident size for `pid` — used by
/// testkit/bench RSS sampling. Returns `ri_resident_size` on success.
pub fn proc_pid_rusage_v4_resident(pid: i32) -> Option<u64> {
    let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: ri is a valid out-buffer of the correct flavor/size.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            &mut ri as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
        )
    };
    if rc == 0 {
        Some(ri.ri_resident_size)
    } else {
        None
    }
}

/// `getrusage(RUSAGE_SELF)` total CPU (user+system) in milliseconds —
/// pairs with the daemon's cpu_pct sampling.
pub fn self_cpu_ms() -> Option<u64> {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills ru for RUSAGE_SELF.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let ru = unsafe { ru.assume_init() };
    let to_ms =
        |tv: libc::timeval| -> u64 { (tv.tv_sec as u64) * 1000 + (tv.tv_usec as u64) / 1000 };
    Some(to_ms(ru.ru_utime) + to_ms(ru.ru_stime))
}

/// `fcntl(fd, F_FULLFSYNC)` — flush file AND drive cache. Returns the
/// raw errno via `io::Error::raw_os_error` so callers can classify
/// ENOTSUP/EINVAL/ENOTTY (unsupported volume) themselves.
pub fn fullfsync(fd: RawFd) -> io::Result<()> {
    // SAFETY: fd valid; F_FULLFSYNC is a query/command, no retained state.
    let ret = unsafe { libc::fcntl(fd, F_FULLFSYNC) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `flock(2)` exclusive non-blocking acquire.
/// `Ok(())` = acquired; `Err(e)` carries the io error (EWOULDBLOCK when
/// held by another process).
pub fn flock_exclusive_nb(fd: RawFd) -> io::Result<()> {
    // SAFETY: fd is a valid open file description; flock does not retain it.
    let ret = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `flock(2)` unlock — explicit release for clarity; kernel release on
/// close/death is the authoritative mechanism either way.
pub fn flock_unlock(fd: RawFd) {
    // SAFETY: fd valid; LOCK_UN is always safe.
    unsafe { libc::flock(fd, libc::LOCK_UN) };
}

/// Ensure `FD_CLOEXEC` is set on `fd` (idempotent). Rust's OpenOptions
/// sets it by default; this guards against future raw-open refactors
/// regressing the single-instance lock edge case.
pub fn ensure_cloexec(fd: RawFd) {
    // SAFETY: fd valid; F_SETFD only touches descriptor flags.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}
