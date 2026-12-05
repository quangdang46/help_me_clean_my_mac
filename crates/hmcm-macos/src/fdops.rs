//! fd-relative mutation primitives (spec §6.2 FFI list, §24.4 DeleteTree,
//! §52.2 P0.3 / §52.4 atomic no-replace rule).
//!
//! These are thin *safe* wrappers over `openat`/`unlinkat`/`renameatx_np`/
//! `fstatat`. All flag values pass through raw — the caller composes them
//! from [`consts`] and the runtime [`crate::caps::Caps`] probe results.
//!
//! ## Safety contract (documented invariants)
//!
//! - `dirfd`/`old_dirfd`/`new_dirfd` must be valid open file descriptors
//!   (typically pinned directory fds). An invalid fd surfaces as `EBADF`
//!   via [`crate::error::check`] — no UB, but the caller owns fd lifetime.
//! - `name`/`old_name`/`new_name` are [`CStr`]s, so interior NUL is
//!   impossible by construction.
//! - `flags` are raw kernel flags; unknown bits are the *kernel's* problem
//!   (some are silently ignored on older kernels — that is exactly why
//!   [`crate::caps`] probes exist).
//!
//! ## Atomic no-replace rename (spec §52.2 P0.3, §52.4)
//!
//! `renameatx_np` with `RENAME_EXCL | RENAME_NOFOLLOW_ANY` on **pinned
//! parent dirfds** is the ONLY atomic no-replace rename this crate exposes.
//! There is deliberately **no `rename(2)` fallback**: a non-atomic
//! check-then-rename reintroduces the TOCTOU the fd-relative design
//! exists to eliminate. If the probe reports the flags unsupported, the
//! caller must abort the op — never degrade to `rename(2)`.

use std::ffi::CStr;
use std::os::unix::io::RawFd;

use crate::error::{check, Result};

/// Flag/constant namespace. Values verified against the macOS SDK
/// (`sys/fcntl.h`, `sys/stdio.h`) and XNU `bsd/sys/fcntl.h`.
///
/// Constants missing from the pinned `libc` crate are declared manually
/// per spec §6.2 ("declare missing constants manually"). libc-provided
/// ones are re-exported so callers have a single import site.
pub mod consts {
    use libc::{c_int, c_uint};

    // ---- open(2)/openat(2) flags -------------------------------------
    /// No symlinks allowed anywhere in the path (macOS 11+).
    /// libc provides this; re-exported for a single import site.
    pub use libc::O_NOFOLLOW_ANY;
    /// Only for `open(2)`/`openat(2)`: resolution must stay beneath the
    /// dirfd's subtree (macOS 26+). **Missing from libc — declared
    /// manually.** Value `0x00001000` (same bit as `FMARK`, open-only).
    pub const O_RESOLVE_BENEATH: c_int = 0x0000_1000;
    /// Set `FD_CLOEXEC` on the returned fd.
    pub use libc::O_CLOEXEC;
    /// Open must name a directory.
    pub use libc::O_DIRECTORY;

    // ---- *at(2) flags ---------------------------------------------------
    /// `unlinkat`/`fstatat`: path refers to a directory.
    pub use libc::AT_REMOVEDIR;
    /// `fstatat`: do not follow the final symlink.
    /// (libc name for AT_SYMLINK_NOFOLLOW.)
    pub use libc::AT_SYMLINK_NOFOLLOW;
    /// `unlinkat`/`fstatat`/`*at`: path must not contain *any* symlinks
    /// (macOS 26+). **Missing from libc — declared manually.** `0x0800`.
    pub const AT_SYMLINK_NOFOLLOW_ANY: c_int = 0x0800;
    /// `*at` syscalls: resolution must stay beneath the dirfd's subtree
    /// (macOS 26+). **Missing from libc — declared manually.** `0x2000`.
    pub const AT_RESOLVE_BENEATH: c_int = 0x2000;

    // ---- renameatx_np(2) flags ------------------------------------------
    /// Fail with `EEXIST` if the destination exists (no replace).
    pub use libc::RENAME_EXCL;
    /// Atomically exchange two paths.
    pub use libc::RENAME_SWAP;
    /// Rename must not traverse symlinks in either path (macOS 26+).
    /// **Missing from libc — declared manually.** `0x00000010`.
    pub const RENAME_NOFOLLOW_ANY: c_uint = 0x0000_0010;
    /// Both paths must resolve beneath their respective dirfds
    /// (macOS 26+). **Missing from libc — declared manually.** `0x00000020`.
    pub const RENAME_RESOLVE_BENEATH: c_uint = 0x0000_0020;

    // ---- errno -----------------------------------------------------------
    /// "Operation not capable" — returned by RESOLVE_BENEATH/NOFOLLOW_ANY
    /// paths that escape their allowed subtree. `107` on macOS.
    /// libc exports this; we keep our own copy so the value is pinned
    /// regardless of libc version drift.
    pub const ENOTCAPABLE: c_int = 107;
}

// ---------------------------------------------------------------------------
// Compile-time flag-value pins (bead baz.2, spec §37 / S52.4)
// ---------------------------------------------------------------------------
//
// These asserts pin the *bit values* of every version-gated flag against
// the SDK/XNU definitions verified by the probe harnesses
// (docs/probes/o-flags.md on macOS 26.4; docs/probes/fsflags-getattrlistbulk.md).
// A mismatch means the constant drifted from the kernel ABI — a hard
// compile error, not a runtime surprise.
//
// IMPORTANT: this pins VALUES only, never AVAILABILITY. The probe docs
// are explicit that these flags exist in SDK headers before kernels
// enforce them (O_RESOLVE_BENEATH/RENAME_RESOLVE_BENEATH are 26.x;
// enforcement on 15.x is unverified). Availability is decided at RUNTIME
// by `caps::probe()` — never by `sw_vers`, SDK version, or compile-time
// `cfg` gates. Do not "fix" a caps probe failure by adding a compile-time
// version check.
const _: () = {
    // O_NOFOLLOW_ANY — macOS 11+ (libc-provided; assert the ABI value).
    assert!(consts::O_NOFOLLOW_ANY == 0x2000_0000);
    // O_RESOLVE_BENEATH — open(2)/openat(2) only; same bit as FMARK.
    assert!(consts::O_RESOLVE_BENEATH == 0x0000_1000);
    // AT_SYMLINK_NOFOLLOW_ANY — *at(2) flags arg.
    assert!(consts::AT_SYMLINK_NOFOLLOW_ANY == 0x0000_0800);
    // AT_RESOLVE_BENEATH — *at(2) flags arg; collides with O_UNIQUE, must
    // never be OR-ed into an oflag (probe o-flags §3).
    assert!(consts::AT_RESOLVE_BENEATH == 0x0000_2000);
    // renameatx_np(2) flags.
    assert!(consts::RENAME_NOFOLLOW_ANY == 0x0000_0010);
    assert!(consts::RENAME_RESOLVE_BENEATH == 0x0000_0020);
    // errno: ENOTCAPABLE = 107 on macOS (declared manually in probe).
    assert!(consts::ENOTCAPABLE == 107);
};

fn is_eintr() -> bool {
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
}

/// `openat(dirfd, name, flags, mode)`.
///
/// `flags`/`mode` pass through raw — compose with [`consts`] plus
/// `libc::O_*` access-mode bits. `mode` is only used when `flags`
/// contains `O_CREAT` or `O_TMPFILE`; pass `0o666` otherwise is fine.
///
/// Returns the new fd on success. Caller owns the fd (wrap in
/// `OwnedFd`/`File` or close explicitly).
pub fn openat(dirfd: RawFd, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> Result<RawFd> {
    // SAFETY: `name` is NUL-terminated by CStr; `dirfd` validity is the
    // caller's contract (documented above); variadic `mode` is always
    // supplied as `c_int` (C default argument promotion of `mode_t`),
    // which openat ignores unless O_CREAT/O_TMPFILE is set.
    loop {
        let ret = unsafe { libc::openat(dirfd, name.as_ptr(), flags, mode as libc::c_int) };
        if ret >= 0 || !is_eintr() {
            return check(ret, "openat").map(|fd| fd as RawFd);
        }
    }
}

/// `unlinkat(dirfd, name, flags)`.
///
/// Removes `name` relative to `dirfd`. Pass `flags = 0` for files and
/// symlinks (the link itself is removed — the target is never followed);
/// pass [`consts::AT_REMOVEDIR`] to remove an empty directory, optionally
/// OR'd with [`consts::AT_SYMLINK_NOFOLLOW_ANY`] /
/// [`consts::AT_RESOLVE_BENEATH`] when the probe confirms support.
///
/// `ENOTEMPTY`/`EEXIST` on `AT_REMOVEDIR` is the *safe abort* signal for
/// the DeleteTree walker (spec §9.1/§24.4) — propagate it, never force.
pub fn unlinkat(dirfd: RawFd, name: &CStr, flags: libc::c_int) -> Result<()> {
    // SAFETY: `name` NUL-terminated via CStr; `dirfd` per caller contract.
    let ret = unsafe { libc::unlinkat(dirfd, name.as_ptr(), flags) };
    check(ret, "unlinkat").map(|_| ())
}

/// `renameatx_np(old_dirfd, old_name, new_dirfd, new_name, flags)`.
///
/// fd-relative rename. `flags` is a bitmask of [`consts::RENAME_*`]
/// values. The supported atomic no-replace combination is
/// `RENAME_EXCL | RENAME_NOFOLLOW_ANY` on pinned parent dirfds — see the
/// module docs; there is no `rename(2)` fallback by design.
///
/// Kernel flag validation (XNU `renameatx_np`) returns `EINVAL` for
/// unknown bits and for the illegal `RENAME_EXCL | RENAME_SWAP`
/// combination — callers should treat `EINVAL` as "probe said no / bad
/// flags", not as a retryable path.
pub fn renameatx_np(
    old_dirfd: RawFd,
    old_name: &CStr,
    new_dirfd: RawFd,
    new_name: &CStr,
    flags: libc::c_uint,
) -> Result<()> {
    // SAFETY: both names NUL-terminated via CStr; dirfds per caller
    // contract. renameatx_np never blocks on flag semantics — all safety
    // properties come from the fd-pinning + flag combination chosen by
    // the caller.
    let ret = unsafe {
        libc::renameatx_np(
            old_dirfd,
            old_name.as_ptr(),
            new_dirfd,
            new_name.as_ptr(),
            flags,
        )
    };
    check(ret, "renameatx_np").map(|_| ())
}

/// `fstatat(dirfd, name, stat, flags)`.
///
/// `lstat`-equivalent relative to `dirfd`. `flags` accepts the
/// [`consts::AT_*`] bits (`AT_REMOVEDIR` is meaningless here but
/// harmless; `AT_SYMLINK_NOFOLLOW*` / `AT_RESOLVE_BENEATH` control
/// traversal). On success `stat` is filled; on failure it is unspecified.
pub fn fstatat(dirfd: RawFd, name: &CStr, stat: &mut libc::stat, flags: libc::c_int) -> Result<()> {
    // SAFETY: `name` NUL-terminated via CStr; `stat` is a valid out
    // pointer for the duration of the call; `dirfd` per caller contract.
    loop {
        let ret = unsafe { libc::fstatat(dirfd, name.as_ptr(), stat, flags) };
        if ret >= 0 || !is_eintr() {
            return check(ret, "fstatat").map(|_| ());
        }
    }
}
