//! `getattrlistbulk` directory enumeration — one syscall per batch of
//! entries (spec §6.1 "Dir enumeration" row, §7.3 fd-relative walker).
//!
//! # Semantics (verified empirically on macOS 26.4 / arm64)
//!
//! `getattrlistbulk(dirfd, attrList, buf, bufSize, options)` returns the
//! **number of directory entries** written (0 = end of directory), NOT a
//! byte count. Each entry in `buf` is self-delimiting:
//!
//! ```text
//! [u32 entry_len][attribute_set bitmaps: 5×u32][attribute_data]
//! ```
//!
//! `entry_len` includes its own u32 field. The bitmaps are the *returned*
//! attribute set for that entry — attributes the filesystem couldn't
//! provide are simply absent (their `Option` fields stay `None`).
//!
//! Repeated calls on the same `dirfd` continue the directory offset, so
//! [`bulk_entries`] loops until the syscall reports 0.
//!
//! # Oversized / spanning entries — deviation note
//!
//! The spec (§6.1, §6.2) mentions `getattrlistbulkattr` for entries whose
//! attributes span a buffer boundary. **That symbol does not exist on
//! macOS** — it is not exported by libSystem and has no syscall number in
//! this SDK (verified: link fails, `syscall.h` has no entry). Instead the
//! kernel omits attributes that don't fit and clears their returned-bitmap
//! bits. [`BulkEntry::attrs`] exposes the returned bitmaps so callers can
//! detect missing attributes (e.g. `name == None`) and fall back to
//! `attrs::getattrlistat(dirfd, name, …)` per entry.
//!
//! # Buffer sizing
//!
//! The caller controls buffer size via [`bulk_entries_with`]; the default
//! [`bulk_entries`] uses 256 KiB (spec suggests 64 KiB–1 MiB). Bigger
//! buffers = fewer syscalls per directory; entries are never split across
//! calls — a too-small buffer just yields fewer entries per call.
//!
//! # Safety
//!
//! All `unsafe` lives in `attrs::getattrlistbulk`; buffers are parsed via
//! bounds-checked cursors only.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::io::RawFd;

use crate::attrs::{self, AttrSet, AttrSpec, GroupBits, Timespec};
use crate::error::Result;

/// Default bulk buffer size — 256 KiB (within the spec's 64 KiB–1 MiB band).
pub const DEFAULT_BULK_BUF_SIZE: usize = 256 * 1024;

/// The attribute set used by [`bulk_entries`] — the spec §6.1/§7.3 walker
/// set: identity + flags + sizes + timestamps, clone/dataless metadata.
pub const WALKER_ATTR_SPEC: AttrSpec = AttrSpec::new()
    .common(
        attrs::cmn::NAME
            | attrs::cmn::FLAGS
            | attrs::cmn::OBJID
            | attrs::cmn::OBJTYPE
            | attrs::cmn::MODTIME
            | attrs::cmn::CHGTIME
            | attrs::cmn::CRTIME
            | attrs::cmn::RETURNED_ATTRS,
    )
    .file(
        attrs::file::LINKCOUNT
            | attrs::file::TOTALSIZE
            | attrs::file::ALLOCSIZE
            | attrs::file::DATALENGTH
            | attrs::file::DATAALLOCSIZE,
    )
    .fork(
        attrs::cmnext::PRIVATESIZE
            | attrs::cmnext::LINKID
            | attrs::cmnext::CLONEID
            | attrs::cmnext::EXT_FLAGS
            | attrs::cmnext::CLONE_REFCNT,
    );

/// One directory entry from `getattrlistbulk`.
///
/// `attrs` is the full parsed attribute set — every spec-relevant field is
/// reachable through it (`attrs.name`, `attrs.flags`, `attrs.linkid`, …).
/// The named accessors below are conveniences for the walker hot path.
#[derive(Clone, Debug)]
pub struct BulkEntry {
    /// Full parsed attribute set (returned bitmaps in `attrs.returned`).
    pub attrs: AttrSet,
}

impl BulkEntry {
    /// Name bytes with the kernel's trailing NUL stripped — relative to
    /// the enumerated directory (immune to path races; combine with the
    /// dirfd for `getattrlistat`).
    pub fn name_bytes(&self) -> Option<&[u8]> {
        self.attrs.name_bytes_trimmed()
    }
    /// Name as an `OsString` (may be non-UTF8), NUL terminator stripped.
    pub fn name_os(&self) -> Option<OsString> {
        self.attrs
            .name_bytes_trimmed()
            .map(|b| OsString::from_vec(b.to_vec()))
    }
    /// Raw `st_flags` word (SF_*/UF_* interpretation is core's job).
    pub fn flags(&self) -> Option<u32> {
        self.attrs.flags
    }
    /// `ATTR_CMN_OBJID`.
    pub fn objid(&self) -> Option<u64> {
        self.attrs.objid
    }
    /// `ATTR_CMNEXT_LINKID` — preferred dedup key over inode numbers.
    pub fn linkid(&self) -> Option<u64> {
        self.attrs.linkid
    }
    /// `ATTR_FILE_ALLOCSIZE` — allocated bytes (upper bound).
    pub fn alloc_size(&self) -> Option<u64> {
        self.attrs.file_allocsize
    }
    /// `ATTR_FILE_DATALENGTH` — logical data-fork bytes.
    pub fn data_length(&self) -> Option<u64> {
        self.attrs.file_datalength
    }
    /// `ATTR_FILE_TOTALSIZE` — all forks.
    pub fn total_size(&self) -> Option<u64> {
        self.attrs.file_totalsize
    }
    /// Modification time.
    pub fn mtime(&self) -> Option<Timespec> {
        self.attrs.modtime
    }
    /// `ATTR_CMNEXT_PRIVATESIZE` — clone/snapshot-aware estimate.
    pub fn privatesize(&self) -> Option<u64> {
        self.attrs.privatesize
    }
    /// `ATTR_CMNEXT_EXT_FLAGS` — EF_* flags.
    pub fn ext_flags(&self) -> Option<u64> {
        self.attrs.ext_flags
    }
    /// `ATTR_CMNEXT_CLONEID`.
    pub fn cloneid(&self) -> Option<u64> {
        self.attrs.cloneid
    }
    /// Returned attribute bitmaps for this entry — check for missing
    /// attributes before deciding on a per-entry `getattrlistat` fallback.
    pub fn returned(&self) -> Option<GroupBits> {
        self.attrs.returned
    }
}

/// Enumerate `dirfd` with the walker attribute set ([`WALKER_ATTR_SPEC`]).
///
/// # Errors
/// - `MacOsError::Unsupported` — filesystem/kernel lacks getattrlistbulk
///   support (caller should fall back to per-entry `getattrlist`/`readdir`).
/// - `MacOsError::Parse` — kernel buffer contract violation.
/// - `MacOsError::Syscall` — other errno (EACCES, EBADF, …).
pub fn bulk_entries(dirfd: RawFd) -> Result<Vec<BulkEntry>> {
    bulk_entries_with(dirfd, &WALKER_ATTR_SPEC, 0, DEFAULT_BULK_BUF_SIZE)
}

/// [`bulk_entries`] with caller-controlled attribute set, FSOPT options,
/// and buffer size.
///
/// `spec` MUST include `attrs::BULK_REQUIRED`
/// (`ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS`) — the kernel rejects the
/// call with EINVAL otherwise (which we surface as `Unsupported`).
///
/// `options` accepts the `attrs::fsopt::*` flags (e.g. `FSOPT_NOFOLLOW_ANY`
/// where supported — probe at runtime per spec §6.2).
pub fn bulk_entries_with(
    dirfd: RawFd,
    spec: &AttrSpec,
    options: u64,
    buf_size: usize,
) -> Result<Vec<BulkEntry>> {
    if buf_size < 4096 {
        // Degenerate buffers can't hold even one maximal entry; refuse
        // rather than silently returning zero entries forever.
        return Err(crate::error::MacOsError::Parse(
            "getattrlistbulk",
            format!("buffer too small: {} < 4096", buf_size),
        ));
    }
    let mut buf = vec![0u8; buf_size];
    let mut out = Vec::new();
    loop {
        let count = attrs::getattrlistbulk(dirfd, spec, &mut buf, options)?;
        if count == 0 {
            break; // end of directory
        }
        if count < 0 {
            // attrs::getattrlistbulk already maps errors; unreachable.
            break;
        }
        for set in attrs::parse_bulk_entries(&buf, count)? {
            out.push(BulkEntry { attrs: set });
        }
        // If the buffer was completely consumed the next call continues
        // from the directory offset — no explicit resume needed.
    }
    Ok(out)
}
