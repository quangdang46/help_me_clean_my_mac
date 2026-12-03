//! `fcntl(fd, F_FULLFSYNC)` for durable writes (spec §12.3, §52.2 P0.2,
//! §52.4 probe checklist).
//!
//! `sync_all()`/`fsync(2)` is **not** a substitute: `F_FULLFSYNC` issues
//! a drive-cache flush that `fsync` does not guarantee on macOS
//! (corrections #16). The journal/transaction paths REQUIRE this call —
//! spec §12.3 marks `fullfsync(fd)` as "REQUIRED, no fallback" for
//! ledger appends and quarantine transactions.
//!
//! ## Degrade policy (spec-mandated)
//!
//! When the underlying filesystem returns `ENOTSUP`, this module surfaces
//! [`MacOsError::Unsupported`]. The *caller* decides policy: spec allows
//! degrade-to-`sync_all` **only for telemetry** appends (§12.3 "ledger
//! append (telemetry)"); every journal/quarantine/directory-metadata
//! sync is STRICT — an `ENOTSUP` there aborts the op BEFORE mutation.
//! This module never silently degrades.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;

use crate::error::{last_errno, MacOsError, Result};

/// `fcntl(fd, F_FULLFSYNC, 0)` — flush file *and* drive caches.
///
/// Works on both regular-file fds and **directory fds** (spec §12.3
/// requires fullfsync on every directory fd whose entries changed —
/// "syncing only the top parent does NOT prove inner dir metadata
/// durable", §52.2 P0.4 STRICT ONLY).
///
/// # Errors
/// - `MacOsError::Unsupported("F_FULLFSYNC")` when the filesystem does
///   not support it (`ENOTSUP`) — caller applies the degrade policy.
/// - `MacOsError::Syscall` for any other `fcntl` failure.
pub fn fullfsync(fd: RawFd) -> Result<()> {
    // SAFETY: F_FULLFSYNC takes no pointer argument; passing 0 is the
    // documented usage. `fd` validity is the caller's contract — an
    // invalid fd yields EBADF, not UB.
    let ret = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC, 0) };
    if ret == 0 {
        return Ok(());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno == libc::ENOTSUP {
        // Filesystem cannot flush drive cache (e.g. some network/
        // pseudo filesystems). Spec: degrade ONLY telemetry; journal
        // paths treat this as fatal — surfaced, never swallowed.
        return Err(MacOsError::Unsupported(
            "F_FULLFSYNC (ENOTSUP from filesystem)",
        ));
    }
    Err(last_errno("fcntl(F_FULLFSYNC)"))
}

/// Convenience: open `path` read-only and `F_FULLFSYNC` it.
///
/// Opens with `O_RDONLY | O_CLOEXEC`. On macOS directories can be opened
/// `O_RDONLY`, so this works for both files and directories — but for
/// hot paths prefer keeping a pinned dirfd and calling [`fullfsync`]
/// directly (avoids a path lookup per sync, per spec §24.4 fd-relative
/// discipline).
///
/// # Errors
/// Same as [`fullfsync`], plus `Syscall` if `open` fails.
pub fn fullfsync_path(path: &Path) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: c_path is NUL-terminated; flags are valid; returned fd is
    // closed on all paths below.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_errno("open for F_FULLFSYNC"));
    }
    let result = fullfsync(fd);
    // SAFETY: fd was opened above and is closed exactly once here.
    unsafe { libc::close(fd) };
    result
}
