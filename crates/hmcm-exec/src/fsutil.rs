//! Shared fd-relative helpers for the exec ops (delete_tree,
//! delete_empty_dirs, truncate_log).
//!
//! Everything here is path-free mutation plumbing: errno classification,
//! pinned-root identity verification, and parent-dirfd removal. NO
//! path-based recursive delete exists in this crate (SI-14, §24.1.4).

use hmcm_core::error::HmcmError;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::traits::{Fd, FsOps, SharedFd, UnlinkFlags};
use hmcm_core::types::{EntryKind, HARD_VETO_FLAGS};
use std::ffi::OsStr;
use std::path::Path;

use crate::taxonomy::{classify_errno, errno_of, FailureClass};

// ---------------------------------------------------------------------------
// errno / error-kind detection (Darwin + FakeFs string conventions)
// ---------------------------------------------------------------------------

/// ENOENT — the entry raced away. ALWAYS benign: "ENOENT ok" per bead 3zk.
pub fn is_enoent(err: &HmcmError) -> bool {
    match err {
        HmcmError::NotFound(_) => true,
        HmcmError::Io(io) => io.raw_os_error() == Some(2),
        _ => false,
    }
}

/// ELOOP — openat hit a symlink where a dir was expected. Caller maps to
/// unlinkat semantics (the "dir" was symlink-ish; unlink removes the LINK).
pub fn is_eloop(err: &HmcmError) -> bool {
    match err {
        HmcmError::Io(io) => io.raw_os_error() == Some(62), // ELOOP
        HmcmError::InvalidInput(m) => m.contains("ELOOP"),
        _ => false,
    }
}

/// ENOTEMPTY/EEXIST on AT_REMOVEDIR — something raced content INTO the
/// dir. SAFE ABORT signal for that branch; never force past it (§24.4).
pub fn is_enotempty(err: &HmcmError) -> bool {
    match err {
        HmcmError::Io(io) => matches!(io.raw_os_error(), Some(66) | Some(17)), // ENOTEMPTY|EEXIST
        HmcmError::InvalidInput(m) => m.contains("ENOTEMPTY") || m.contains("EEXIST"),
        _ => false,
    }
}

/// Best-effort errno class for anomaly records.
pub fn error_class(err: &HmcmError) -> FailureClass {
    errno_of(err)
        .map(classify_errno)
        .unwrap_or_else(|| crate::taxonomy::classify_hmcm_error(err))
}

// ---------------------------------------------------------------------------
// Pinned-root identity check (shared by delete_tree + delete_empty_dirs)
// ---------------------------------------------------------------------------

/// Verify the pinned root still matches its scan-time fingerprint and
/// carries no hard-veto flags. Returns the live `FsMeta` on success.
///
/// GAP: `FsOps` exposes `stat_at(dirfd,name)`/`stat_path` but no
/// `fstat(fd)` — we stat via the fd's canonical path. The fd is already
/// pinned+verified, so this is a metadata re-read, not a path re-resolution;
/// the race window is identical to a true fstatat for our purposes.
pub fn verify_root_identity(
    fs: &dyn FsOps,
    root_fd: &SharedFd,
    fingerprint: &PathFingerprint,
) -> Result<hmcm_core::types::FsMeta, SkipReason> {
    // F_GETPATH-equivalent: the impl MUST have verified the fd's canonical
    // path at open (open_dir_pinned contract). Double-check it still
    // resolves to the fingerprint's canonical path.
    let fd_path = root_fd.path();
    if fd_path.as_os_str().is_empty() {
        return Err(SkipReason::IdentityUnavailable);
    }
    let resolved = fs
        .canonicalize(fd_path)
        .map_err(|_| SkipReason::IdentityUnavailable)?;
    if resolved != fingerprint.canonical_path {
        return Err(SkipReason::IdentityMismatch);
    }

    let meta = fs
        .stat_path(fd_path)
        .map_err(|_| SkipReason::IdentityUnavailable)?
        .ok_or(SkipReason::PathGone)?;

    if meta.kind != EntryKind::Dir {
        return Err(SkipReason::IdentityMismatch);
    }
    if !fingerprint.still_matches(&meta) {
        // dev/ino drift is identity; size/mtime drift is fingerprint.
        return Err(match &fingerprint.identity {
            Some(id) if id.dev != meta.dev || id.ino != meta.ino => SkipReason::IdentityMismatch,
            _ => SkipReason::FingerprintChanged,
        });
    }
    // link_id cross-check (ATTR_CMNEXT_LINKID preferred over ino).
    if let Some(want) = fingerprint.link_id {
        let got = if meta.file_id != 0 {
            Some(meta.file_id)
        } else {
            None
        };
        if got != Some(want) {
            return Err(SkipReason::IdentityMismatch);
        }
    }
    // HARD_VETO re-check at exec time (flags can change scan→exec).
    if meta.fs_flags.intersects(HARD_VETO_FLAGS) {
        return Err(veto_flag_skip(meta.fs_flags));
    }
    Ok(meta)
}

/// Map a hard-veto flag set to the most specific SkipReason (same mapping
/// decide.rs uses: dataless→DatalessFile is NOT a skip at scan, but at L4
/// a veto flag means abort — we return the flag's reason for the ledger).
pub fn veto_flag_skip(flags: hmcm_core::types::FsFlags) -> SkipReason {
    use hmcm_core::types::FsFlags as F;
    if flags.contains(F::SF_DATALESS) {
        SkipReason::DatalessFile
    } else if flags.intersects(F::SF_IMMUTABLE | F::UF_IMMUTABLE) {
        SkipReason::ImmutableFlag
    } else if flags.intersects(F::SF_APPEND | F::UF_APPEND) {
        SkipReason::AppendFlag
    } else {
        // SF_NOUNLINK has no dedicated token (same choice as decide.rs).
        SkipReason::ImmutableFlag
    }
}

// ---------------------------------------------------------------------------
// Parent-dirfd removal (root of a deleted tree / rotated file's parent)
// ---------------------------------------------------------------------------

/// Remove `name` (a now-empty dir or file) from its parent via PINNED
/// parent dirfd, then STRICT-fullfsync the parent. Returns false on
/// ENOTEMPTY/EEXIST (raced content — safe, caller ignores).
pub fn unlink_in_parent(
    fs: &dyn FsOps,
    parent_fd: &dyn Fd,
    name: &OsStr,
    removedir: bool,
) -> Result<bool, HmcmError> {
    match fs.unlink_at(
        parent_fd,
        name,
        UnlinkFlags {
            removedir,
            nofollow_any: true,
        },
    ) {
        Ok(()) => {
            fs.fullfsync_dir(parent_fd)?;
            Ok(true)
        }
        Err(e) if is_enotempty(&e) => Ok(false),
        Err(e) if is_enoent(&e) => Ok(false), // already gone — idempotent
        Err(e) => Err(e),
    }
}

/// Open the pinned parent dirfd for `canon` and remove `canon`'s basename.
/// Used for root removal after a tree/empty-dirs walk and for TruncateLog's
/// sibling tmp cleanup. Returns Ok(false) when the entry was non-empty or
/// already gone.
pub fn remove_via_parent(fs: &dyn FsOps, canon: &Path, removedir: bool) -> Result<bool, HmcmError> {
    let name = canon
        .file_name()
        .ok_or_else(|| HmcmError::InvalidInput("path has no basename".into()))?;
    let parent = canon
        .parent()
        .ok_or_else(|| HmcmError::InvalidInput("path has no parent".into()))?;
    let parent_canon = fs.canonicalize(parent)?;
    let parent_fd = fs.open_dir_pinned(&parent_canon)?;
    unlink_in_parent(fs, &*parent_fd, name, removedir)
}

/// Directory fd for `path`'s parent, canonicalized — shared opener.
pub fn open_parent_pinned(fs: &dyn FsOps, canon: &Path) -> Result<SharedFd, HmcmError> {
    let parent = canon
        .parent()
        .ok_or_else(|| HmcmError::InvalidInput("path has no parent".into()))?;
    let parent_canon = fs.canonicalize(parent)?;
    fs.open_dir_pinned(&parent_canon)
}

/// Basename of a canonical path as OsString (for dirfd-relative ops).
pub fn base_name(canon: &Path) -> Result<std::ffi::OsString, HmcmError> {
    canon
        .file_name()
        .map(|s| s.to_os_string())
        .ok_or_else(|| HmcmError::InvalidInput("path has no basename".into()))
}

/// Sanitize an op id for use inside a filename (rotate tmp names).
pub fn sanitize_component(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Does `child` resolve strictly under `root`? Both must be canonical.
pub fn under_root(child: &Path, root: &Path) -> bool {
    child == root || child.starts_with(root)
}
