//! PAL adapter — implements ALL SIX `hmcm-core::traits` platform traits
//! for macOS on top of the syscall wrappers in this crate
//! (`caps`/`vol`/`bulk`/`attrs`/`fdops`/`fullfsync`/`proc`/`fsevents`/
//! `notify`/`launchd`/`lsof`).
//!
//! # Design notes (deviations documented inline)
//!
//! - [`PinnedFd`] is the concrete [`Fd`]: it owns a `RawFd`, stores the
//!   kernel-reported canonical path (`fcntl(F_GETPATH)`), and closes on
//!   `Drop`. Opens always pass `O_NOFOLLOW_ANY` when the caller asks;
//!   `O_RESOLVE_BENEATH` is added only for dirfd-relative opens (an
//!   absolute path would resolve "beneath" the cwd and always fail).
//! - Requested-but-unprobed hardening flags are HARD ERRORS
//!   ([`HmcmError::Unsupported`]), never silently dropped — a silently
//!   ignored `O_NOFOLLOW_ANY`/`O_RESOLVE_BENEATH`/`RENAME_*` bit is the
//!   exact TOCTOU the fd-relative design exists to kill.
//! - `bulk_entries(dir, max)` honors `max` via a per-dirfd pending
//!   queue: `getattrlistbulk` consumes the kernel directory offset in
//!   batches, so entries fetched beyond `max` are buffered and returned
//!   by the NEXT call on the same dirfd. **Caveat:** the queue is keyed
//!   by raw fd number — callers must drain a dirfd before closing it
//!   (fd reuse could otherwise surface stale entries). Walkers consume
//!   to exhaustion, so this is safe in practice.
//! - `dev`/`ino` in [`BulkEntry`] come from `ATTR_CMN_DEVID`/`OBJID`
//!   (added to the bulk attr spec beyond `bulk::WALKER_ATTR_SPEC`) —
//!   single-syscall, no per-entry `fstatat` fallback needed.
//! - `volume_id` in [`FsMeta`] is resolved by longest-prefix match
//!   against a short-TTL cached mount table + cached `ATTR_VOL_UUID`
//!   lookup (spec §21.2: uuid is identity, mount point is display).
//! - `purgeable_estimate` returns `Ok(None)` — the real estimator needs
//!   Foundation `NSURL` which this libc-only crate deliberately does
//!   not link (see `vol::PurgeableEstimator` for the injection point).
//!   `coverage.purgeable_known` stays false per the trait contract.
//! - `ProcPathRef.dev/ino/canonical` are left zero/`None`: the proc
//!   helpers discard the vnode stat after extracting the path; adding
//!   per-path `stat` calls here would double the syscall cost. Callers
//!   that need identity should `stat_at` lazily.
//! - `install_plist` writes the §40/§13.4 key set that is derivable
//!   from `(plist_path, program_args)` alone: `Label` (from the plist
//!   file stem), `ProgramArguments`, `RunAtLoad`, `KeepAlive`,
//!   `ThrottleInterval`, `ExitTimeOut`, `Nice`, `LowPriorityIO`,
//!   `ProcessType`. Log paths / `EnvironmentVariables` /
//!   `SoftResourceLimits` are install-context data the trait signature
//!   cannot carry — the binary installer layer extends this plist.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{
    BulkEntry as CoreBulkEntry, DeliveryStatus as CoreDelivery, Fd, FsEvent, FsEventOps,
    FsEventStream, FsOps, LaunchdOps, LaunchdStatus, MountInfo, NotifyOps, OpenFlags, Pal,
    ProcInfo as CoreProcInfo, ProcOps, ProcPathRef, ProcRelation, RenameFlags, SharedEventStream,
    SharedFd, StatFs, UnlinkFlags, VolumeAttrs, VolumeOps,
};
use hmcm_core::types::{EntryKind, FsFlags, FsMeta};
use hmcm_core::volume::{FsCaps, VolumeId};

use crate::attrs::{self, AttrSet, AttrSpec, Timespec, VolCapabilities};
use crate::bulk;
use crate::error::MacOsError;
use crate::fdops::consts;
use crate::fsevents;

// ---------------------------------------------------------------------------
// Error mapping: MacOsError -> HmcmError
// ---------------------------------------------------------------------------

/// errno values we classify structurally; everything else becomes
/// `HmcmError::Io` carrying the raw os error (callers match `code()`).
fn to_hmcm(e: MacOsError) -> HmcmError {
    match e {
        MacOsError::Syscall { errno, msg, .. } => match errno {
            libc::EPERM | libc::EACCES => HmcmError::PermissionDenied(msg),
            libc::ENOENT => HmcmError::NotFound(msg),
            libc::ENOTDIR | libc::EINVAL => HmcmError::InvalidInput(msg),
            libc::ENOTSUP | consts::ENOTCAPABLE => HmcmError::Unsupported(msg),
            _ => HmcmError::Io(std::io::Error::from_raw_os_error(errno)),
        },
        MacOsError::Process { source, .. } => HmcmError::Io(source),
        MacOsError::Unsupported(s) => HmcmError::Unsupported(s.to_string()),
        MacOsError::Parse(ctx, msg) => HmcmError::Internal(format!("{ctx}: {msg}")),
        MacOsError::Nul(_) => HmcmError::InvalidInput("interior NUL byte".into()),
    }
}

/// True when `e` is a Syscall error with one of `errnos`.
fn errno_is(e: &MacOsError, errnos: &[i32]) -> bool {
    matches!(e, MacOsError::Syscall { errno, .. } if errnos.contains(errno))
}

fn cstr_path(p: &Path) -> Result<CString, MacOsError> {
    CString::new(p.as_os_str().as_bytes()).map_err(MacOsError::Nul)
}

fn cstr_name(n: &OsStr) -> Result<CString, MacOsError> {
    CString::new(n.as_bytes()).map_err(MacOsError::Nul)
}

// ---------------------------------------------------------------------------
// PinnedFd — concrete Fd implementation
// ---------------------------------------------------------------------------

/// Owned, pinned descriptor. `path` is the kernel-reported canonical
/// path from `fcntl(F_GETPATH)` (empty only if the query itself failed,
/// e.g. an fd with no vnode). Closes exactly once on `Drop`.
pub struct PinnedFd {
    fd: RawFd,
    path: PathBuf,
}

impl PinnedFd {
    fn new(fd: RawFd, path: PathBuf) -> Self {
        Self { fd, path }
    }
}

impl Fd for PinnedFd {
    fn raw(&self) -> i32 {
        self.fd
    }
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PinnedFd {
    fn drop(&mut self) {
        // SAFETY: fd was opened by us and is closed exactly once here.
        unsafe { libc::close(self.fd) };
    }
}

/// `fcntl(fd, F_GETPATH)` -> canonical path of the vnode backing `fd`.
/// Buffer is 4×MAXPATHLEN so firmlink-resolved paths always fit.
fn fgetpath(fd: RawFd) -> Result<PathBuf, MacOsError> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: buf is writable for the call; F_GETPATH writes a
    // NUL-terminated path or fails. `fd` validity is the caller's
    // contract (EBADF surfaces as an error, never UB).
    let ret = loop {
        let r = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr() as *mut libc::c_void) };
        if r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break r;
        }
    };
    if ret != 0 {
        return Err(crate::error::last_errno("fcntl(F_GETPATH)"));
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(PathBuf::from(OsStr::from_bytes(&buf[..end])))
}

/// Verification layer (spec §7.3): the path the kernel pins the fd to
/// MUST equal the expected canonical path. Returns the kernel path on
/// success so callers store the authoritative value.
fn verify_fd_path(fd: RawFd, expected_canon: &Path) -> Result<PathBuf, MacOsError> {
    let kernel_path = fgetpath(fd)?;
    if kernel_path == expected_canon {
        return Ok(kernel_path);
    }
    // Tolerate callers that passed a merely-lexically-canonical path:
    // re-canonicalize the expectation once (resolves firmlinks) and
    // compare again before declaring mismatch.
    if std::fs::canonicalize(expected_canon)
        .map(|c| c == kernel_path)
        .unwrap_or(false)
    {
        return Ok(kernel_path);
    }
    Err(MacOsError::Parse(
        "F_GETPATH verify",
        format!(
            "fd pinned to {:?} but expected {:?}",
            kernel_path, expected_canon
        ),
    ))
}

/// openat flag composition for file/dir opens. `resolve_beneath` is
/// only meaningful for dirfd-relative opens — callers pass
/// `dirfd_relative = false` for absolute paths.
fn open_flags(
    flags: &OpenFlags,
    caps: &crate::caps::Caps,
    dirfd_relative: bool,
) -> Result<libc::c_int, HmcmError> {
    let mut f = 0 as libc::c_int;
    // Access mode: write-ish flags require a writable fd.
    let wants_write = flags.write || flags.create || flags.truncate || flags.append;
    f |= if flags.read && wants_write {
        libc::O_RDWR
    } else if wants_write {
        libc::O_WRONLY
    } else {
        libc::O_RDONLY
    };
    if flags.create {
        f |= libc::O_CREAT;
    }
    if flags.truncate {
        f |= libc::O_TRUNC;
    }
    if flags.append {
        f |= libc::O_APPEND;
    }
    if flags.directory {
        f |= libc::O_DIRECTORY;
    }
    if flags.cloexec {
        f |= libc::O_CLOEXEC;
    }
    if flags.nofollow_any {
        // Hard error rather than silent ignore: an unprobed
        // O_NOFOLLOW_ANY bit is silently dropped by older kernels.
        if !caps.o_nofollow_any {
            return Err(HmcmError::Unsupported(
                "O_NOFOLLOW_ANY requested but not probed on this system".into(),
            ));
        }
        f |= consts::O_NOFOLLOW_ANY;
    }
    if flags.resolve_beneath {
        if !dirfd_relative {
            return Err(HmcmError::InvalidInput(
                "O_RESOLVE_BENEATH requires a dirfd-relative open".into(),
            ));
        }
        if !caps.o_resolve_beneath {
            return Err(HmcmError::Unsupported(
                "O_RESOLVE_BENEATH requested but not probed on this system".into(),
            ));
        }
        f |= consts::O_RESOLVE_BENEATH;
    }
    Ok(f)
}

// ---------------------------------------------------------------------------
// Attribute-set -> core type conversions (pure, unit-tested)
// ---------------------------------------------------------------------------

/// `fsobj_type_t`/`vtype` values (sys/vnode.h enum vtype):
/// VNON=0, VREG=1, VDIR=2, VBLK=3, VCHR=4, VLNK=5, VSOCK=6, VFIFO=7.
/// Verified empirically: regular file=1, dir=2, symlink(NOFOLLOW)=5,
/// /dev/null=4, fifo=7.
fn entry_kind(objtype: Option<u32>) -> EntryKind {
    match objtype {
        Some(1) => EntryKind::File,
        Some(2) => EntryKind::Dir,
        Some(5) => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

/// Timespec -> i64 nanoseconds, saturating at both ends.
fn ts_to_ns(t: Option<Timespec>) -> i64 {
    match t {
        Some(ts) => {
            let v = ts.to_nanos_i128();
            i64::try_from(v).unwrap_or(if v < 0 { i64::MIN } else { i64::MAX })
        }
        None => 0,
    }
}

fn osstr_from_bytes(b: Option<&[u8]>) -> Option<OsString> {
    b.map(|bytes| {
        // Names are NUL-free within the vended length but may contain
        // a trailing NUL from the kernel; strip it.
        let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
        OsString::from_vec(bytes[..end].to_vec())
    })
}

/// AttrSpec for stat_at/stat_path — full walker-grade attribute set
/// plus DEVID/FSID/FILEID so `dev`/`ino`/`file_id` are single-syscall.
fn stat_attr_spec() -> AttrSpec {
    AttrSpec {
        common: attrs::cmn::NAME
            | attrs::cmn::DEVID
            | attrs::cmn::FSID
            | attrs::cmn::OBJTYPE
            | attrs::cmn::OBJID
            | attrs::cmn::FILEID
            | attrs::cmn::FLAGS
            | attrs::cmn::MODTIME
            | attrs::cmn::CHGTIME
            | attrs::cmn::CRTIME,
        dir: attrs::dir::LINKCOUNT | attrs::dir::DATALENGTH,
        file: attrs::file::LINKCOUNT
            | attrs::file::TOTALSIZE
            | attrs::file::ALLOCSIZE
            | attrs::file::DATALENGTH
            | attrs::file::DATAALLOCSIZE,
        fork: attrs::cmnext::PRIVATESIZE
            | attrs::cmnext::LINKID
            | attrs::cmnext::CLONEID
            | attrs::cmnext::EXT_FLAGS
            | attrs::cmnext::CLONE_REFCNT,
        ..AttrSpec::new()
    }
}

/// AttrSpec for bulk enumeration: `bulk::WALKER_ATTR_SPEC` plus
/// DEVID/FSID/FILEID (dev + stronger file_id) and DIR::LINKCOUNT so
/// directory `nlink` is populated too.
fn bulk_attr_spec() -> AttrSpec {
    AttrSpec {
        common: bulk::WALKER_ATTR_SPEC.common
            | attrs::cmn::DEVID
            | attrs::cmn::FSID
            | attrs::cmn::FILEID,
        dir: attrs::dir::LINKCOUNT,
        ..bulk::WALKER_ATTR_SPEC
    }
}

use std::os::unix::ffi::OsStringExt;

/// `bulk::BulkEntry.attrs` (AttrSet) -> core `BulkEntry`.
///
/// Kind/is_symlink/is_dir derive from `ATTR_CMN_OBJTYPE` (kernel `vtype`)
/// — getattrlistbulk carries no DT_* hint, and objtype is authoritative:
/// entries are reported without following symlinks. `dev` comes from
/// `ATTR_CMN_DEVID` (added to our spec); `ino` prefers `ATTR_CMN_OBJID`
/// (fsobj id — closest single-syscall inode equivalent; `ATTR_CMN_FILEID`
/// is the fallback). `file_id` prefers `ATTR_CMNEXT_LINKID`.
fn bulk_entry_to_core(set: &AttrSet) -> Option<CoreBulkEntry> {
    let name = osstr_from_bytes(set.name.as_deref())?;
    let kind = entry_kind(set.objtype);
    let flags = FsFlags::from_bits_truncate(set.flags.unwrap_or(0));
    let ino = set.objid.or(set.fileid).unwrap_or(0);
    Some(CoreBulkEntry {
        name,
        kind_hint: kind,
        is_symlink: kind == EntryKind::Symlink,
        is_dir: kind == EntryKind::Dir,
        logical_data_bytes: set.file_datalength.or(set.dir_datalength).unwrap_or(0),
        // ATTR_FILE_ALLOCSIZE is the spec'd upper bound; DATAALLOCSIZE
        // is the data-fork-only fallback for filesystems that vend it
        // instead.
        allocated_bytes: set.file_allocsize.or(set.file_dataallocsize).unwrap_or(0),
        fs_flags: flags,
        ext_flags: set.ext_flags,
        mtime_ns: ts_to_ns(set.modtime),
        ctime_ns: ts_to_ns(set.chgtime),
        ino,
        dev: set.devid.map(u64::from).unwrap_or(0),
        nlink: set.file_linkcount.or(set.dir_linkcount).unwrap_or(0),
        file_id: set.linkid.or(set.fileid).unwrap_or(ino),
    })
}

/// AttrSet -> FsMeta. `name_fallback`/`path_hint` cover entries whose
/// NAME attr was not vended; `volume_id` is resolved by the caller
/// (mount-table lookup — kept out of this pure function for tests).
fn meta_from_attrs(set: &AttrSet, name_fallback: &OsStr, volume_id: VolumeId) -> FsMeta {
    let kind = entry_kind(set.objtype);
    let flags = FsFlags::from_bits_truncate(set.flags.unwrap_or(0));
    let ino = set.objid.or(set.fileid).unwrap_or(0);
    let name =
        osstr_from_bytes(set.name.as_deref()).unwrap_or_else(|| name_fallback.to_os_string());
    FsMeta {
        name,
        kind,
        logical_data_bytes: set.file_datalength.or(set.dir_datalength).unwrap_or(0),
        logical_allfork_bytes: set.file_totalsize.unwrap_or(0),
        allocated_bytes: set.file_allocsize.or(set.file_dataallocsize).unwrap_or(0),
        private_bytes_est: set.privatesize,
        fs_flags: flags,
        ext_flags: set.ext_flags,
        clone_id: set.cloneid,
        clone_refcnt: set.clone_refcnt,
        dataless: flags.contains(FsFlags::SF_DATALESS),
        mtime_ns: ts_to_ns(set.modtime),
        ctime_ns: ts_to_ns(set.chgtime),
        ino,
        dev: set.devid.map(u64::from).unwrap_or(0),
        nlink: set.file_linkcount.or(set.dir_linkcount).unwrap_or(0),
        volume_id,
        file_id: set.linkid.or(set.fileid).unwrap_or(ino),
    }
}

// ---------------------------------------------------------------------------
// VolCapabilities -> FsCaps (pure, unit-tested)
// ---------------------------------------------------------------------------

/// Map `ATTR_VOL_CAPABILITIES` onto core `FsCaps`. Kernel-probed bits
/// (NOFOLLOW_ANY/RESOLVE_BENEATH/rename flags) are OR-ed in by the
/// caller from `caps::Caps` — this fn covers only volume-vended caps.
fn fscaps_from_volcaps(v: Option<&VolCapabilities>) -> FsCaps {
    let mut f = FsCaps::empty();
    if let Some(v) = v {
        if v.case_sensitive() {
            f |= FsCaps::CASE_SENSITIVE;
        }
        if v.case_preserving() {
            f |= FsCaps::CASE_PRESERVING;
        }
        if v.clone() {
            f |= FsCaps::CLONE;
        }
        if v.snapshot() {
            f |= FsCaps::SNAPSHOT;
        }
        if v.sparse_files() {
            f |= FsCaps::SPARSE_FILES;
        }
        if v.rename_swap() {
            f |= FsCaps::RENAME_SWAP;
        }
        if v.rename_excl() {
            f |= FsCaps::RENAME_EXCL;
        }
        if v.copyfile() {
            f |= FsCaps::COPYFILE;
        }
        if v.punchhole() {
            f |= FsCaps::PUNCHHOLE;
        }
        if v.extended_attr() {
            f |= FsCaps::XATTR;
        }
    }
    f
}

/// Full `FsOps::caps()` composition: probed kernel flags + boot-volume
/// `ATTR_VOL_CAPABILITIES`.
fn build_fscaps(c: &crate::caps::Caps, vol: Option<&VolCapabilities>) -> FsCaps {
    let mut f = fscaps_from_volcaps(vol);
    if c.o_nofollow_any {
        f |= FsCaps::NOFOLLOW_ANY;
    }
    if c.o_resolve_beneath || c.at_resolve_beneath || c.rename_resolve_beneath {
        f |= FsCaps::RESOLVE_BENEATH;
    }
    if c.rename_swap {
        f |= FsCaps::RENAME_SWAP;
    }
    if c.rename_excl {
        f |= FsCaps::RENAME_EXCL;
    }
    f
}

/// Boot-volume capabilities, probed once (ATTR_VOL_* on "/").
fn boot_vol_capabilities() -> Option<VolCapabilities> {
    static CACHE: OnceLock<Option<VolCapabilities>> = OnceLock::new();
    *CACHE.get_or_init(|| {
        crate::vol::volume_attrs(Path::new("/"))
            .ok()
            .and_then(|a| a.vol_capabilities)
    })
}

// ---------------------------------------------------------------------------
// unlinkat / renameatx_np flag mapping (pure, unit-tested)
// ---------------------------------------------------------------------------

/// UnlinkFlags -> unlinkat(2) flag word.
/// `nofollow_any` degrades to `AT_SYMLINK_NOFOLLOW` (final-component
/// only) when `AT_SYMLINK_NOFOLLOW_ANY` is unprobed — documented weaker
/// guarantee; intermediate symlink components may still be traversed.
fn unlink_flag_bits(flags: &UnlinkFlags, caps: &crate::caps::Caps) -> libc::c_int {
    let mut f = 0 as libc::c_int;
    if flags.removedir {
        f |= consts::AT_REMOVEDIR;
    }
    if flags.nofollow_any {
        f |= if caps.at_symlink_nofollow_any {
            consts::AT_SYMLINK_NOFOLLOW_ANY
        } else {
            consts::AT_SYMLINK_NOFOLLOW
        };
    }
    f
}

/// RenameFlags -> renameatx_np flag word. Every requested flag bit is
/// verified against the runtime probe — an unprobed bit is a hard
/// `Unsupported` error (kernel would silently ignore it otherwise).
/// `seclude` has no probed constant in this SDK -> always Unsupported.
fn rename_flag_bits(
    flags: &RenameFlags,
    caps: &crate::caps::Caps,
) -> Result<libc::c_uint, HmcmError> {
    let mut f = 0 as libc::c_uint;
    if flags.swap {
        if !caps.rename_swap {
            return Err(HmcmError::Unsupported("RENAME_SWAP not probed".into()));
        }
        f |= consts::RENAME_SWAP;
    }
    if flags.excl {
        if !caps.rename_excl {
            return Err(HmcmError::Unsupported("RENAME_EXCL not probed".into()));
        }
        f |= consts::RENAME_EXCL;
    }
    if flags.nofollow_any {
        if !caps.rename_nofollow_any {
            return Err(HmcmError::Unsupported(
                "RENAME_NOFOLLOW_ANY not probed".into(),
            ));
        }
        f |= consts::RENAME_NOFOLLOW_ANY;
    }
    if flags.resolve_beneath {
        if !caps.rename_resolve_beneath {
            return Err(HmcmError::Unsupported(
                "RENAME_RESOLVE_BENEATH not probed".into(),
            ));
        }
        f |= consts::RENAME_RESOLVE_BENEATH;
    }
    if flags.seclude {
        // RENAME_SECLUDE is undocumented and absent from libc/this SDK;
        // spec §19.2 says avoid unless needed — refuse honestly.
        return Err(HmcmError::Unsupported("RENAME_SECLUDE unsupported".into()));
    }
    Ok(f)
}

// ---------------------------------------------------------------------------
// launchd plist generation + `launchctl print` parsing (pure, tested)
// ---------------------------------------------------------------------------

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// §40/§13.4 plist — the subset derivable from (label, program_args).
/// `Label` comes from the plist file stem (e.g. `ai.hmcm.daemon.plist`
/// -> `ai.hmcm.daemon`). Log paths / env / resource limits are
/// install-context data the trait signature cannot carry — the binary
/// installer extends the plist after this write.
fn build_launchd_plist(label: &str, program_args: &[String]) -> String {
    let mut xml = String::with_capacity(1024 + program_args.len() * 32);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    xml.push_str("<plist version=\"1.0\"><dict>\n");
    xml.push_str(&format!(
        "  <key>Label</key><string>{}</string>\n",
        xml_escape(label)
    ));
    xml.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for a in program_args {
        xml.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }
    xml.push_str("  </array>\n");
    xml.push_str("  <key>RunAtLoad</key><true/>\n");
    // KeepAlive=true (always-on) — daemon MUST bootout on shutdown or
    // it respawns (spec §13.4/§40).
    xml.push_str("  <key>KeepAlive</key><true/>\n");
    xml.push_str("  <key>ThrottleInterval</key><integer>10</integer>\n");
    // > shutdown_timeout_secs(30) per §13.4.
    xml.push_str("  <key>ExitTimeOut</key><integer>35</integer>\n");
    xml.push_str("  <key>Nice</key><integer>10</integer>\n");
    xml.push_str("  <key>LowPriorityIO</key><true/>\n");
    xml.push_str("  <key>ProcessType</key><string>Background</string>\n");
    xml.push_str("</dict></plist>\n");
    xml
}

/// Parse `launchctl print <target>` stdout into [`LaunchdStatus`].
/// Recognized lines: `state = X`, `pid = N`, `last exit code = N`.
fn parse_launchctl_print(stdout: &str) -> LaunchdStatus {
    let mut st = LaunchdStatus {
        loaded: true,
        pid: None,
        last_exit_code: None,
        state: "unknown".to_string(),
    };
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("state =") {
            st.state = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("pid =") {
            st.pid = v.trim().parse::<u32>().ok();
        } else if let Some(v) = line.strip_prefix("last exit code =") {
            st.last_exit_code = v.trim().parse::<i32>().ok();
        }
    }
    st
}

// ---------------------------------------------------------------------------
// Misc pure mappers (unit-tested)
// ---------------------------------------------------------------------------

fn os_log_level(level: &str) -> crate::notify::OsLogLevel {
    match level.to_ascii_lowercase().as_str() {
        "debug" => crate::notify::OsLogLevel::Debug,
        "info" => crate::notify::OsLogLevel::Info,
        "error" => crate::notify::OsLogLevel::Error,
        "fault" => crate::notify::OsLogLevel::Fault,
        _ => crate::notify::OsLogLevel::Default,
    }
}

fn notify_delivery(d: crate::notify::DeliveryStatus) -> CoreDelivery {
    match d {
        crate::notify::DeliveryStatus::Delivered => CoreDelivery::Delivered,
        crate::notify::DeliveryStatus::Denied => CoreDelivery::Denied,
        crate::notify::DeliveryStatus::Unknown => CoreDelivery::Unknown,
    }
}

/// lsof `-F f` fd descriptor -> ProcRelation. `cwd` is the working dir;
/// `txt`/`mem` are mmap'd regions (spec risk #29 — not just REG);
/// everything else (numeric fds, pipes shown with paths) is Fd.
fn lsof_relation(fd_field: &str) -> ProcRelation {
    match fd_field {
        "cwd" => ProcRelation::Cwd,
        "txt" | "mem" => ProcRelation::Mmap,
        _ => ProcRelation::Fd,
    }
}

/// kern.bootsessionuuid via sysctlbyname — cached for the process
/// lifetime (the boot uuid cannot change without a reboot, which
/// restarts us anyway).
fn boot_uuid() -> Option<String> {
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let name = CString::new("kern.bootsessionuuid").ok()?;
            let mut buf = [0u8; 64];
            let mut len = buf.len();
            // SAFETY: name is NUL-terminated; buf/len describe a valid
            // writable region; oldp=NULL.
            let ret = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if ret != 0 || len == 0 {
                return None;
            }
            // sysctlbyname string results are NUL-terminated.
            let c = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) };
            Some(c.to_string_lossy().into_owned())
        })
        .clone()
}

fn our_euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

// ---------------------------------------------------------------------------
// MacOsPal
// ---------------------------------------------------------------------------

/// The real PAL: one struct implementing all six platform traits.
/// `MacOsPal::new()` returns the [`Pal`] bundle for injection into
/// scan/exec/store.
pub struct MacOsPal {
    /// Buffered bulk entries per dirfd — see module docs. Keyed by raw
    /// fd; entries are drained before new `getattrlistbulk` calls.
    bulk_pending: Mutex<HashMap<RawFd, VecDeque<CoreBulkEntry>>>,
    /// Mount table cache (getmntinfo is a syscall; scans call
    /// volume_for_path per stat). TTL keeps it fresh enough for mount/
    /// unmount races to self-correct within seconds.
    mounts_cache: Mutex<Option<(Instant, Vec<crate::vol::MountEntry>)>>,
    /// volume_id strings per mount point (ATTR_VOL_UUID lookup).
    volid_cache: Mutex<HashMap<PathBuf, (Instant, VolumeId)>>,
}

impl Default for MacOsPal {
    fn default() -> Self {
        Self {
            bulk_pending: Mutex::new(HashMap::new()),
            mounts_cache: Mutex::new(None),
            volid_cache: Mutex::new(HashMap::new()),
        }
    }
}

const MOUNTS_CACHE_TTL: Duration = Duration::from_secs(5);
const VOLID_CACHE_TTL: Duration = Duration::from_secs(60);

impl MacOsPal {
    /// Build the injectable [`Pal`] bundle backed by real syscalls.
    /// Also triggers the runtime capability probe (`caps::caps()`)
    /// lazily on first use — call [`caps::Caps::probe_all`] eagerly at
    /// startup if you want probe cost off the hot path.
    // This constructor intentionally returns the assembled trait bundle, not Self.
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Pal {
        let shared = Arc::new(MacOsPal::default());
        Pal::new(
            shared.clone(),
            shared.clone(),
            shared.clone(),
            shared.clone(),
            shared.clone(),
            shared,
        )
    }

    /// Mount table with a short TTL cache.
    fn mounts_snapshot(&self) -> Result<Vec<crate::vol::MountEntry>, MacOsError> {
        let mut g = self.mounts_cache.lock().unwrap();
        if let Some((at, entries)) = g.as_ref() {
            if at.elapsed() < MOUNTS_CACHE_TTL {
                return Ok(entries.clone());
            }
        }
        let entries = crate::vol::list_mounts()?;
        *g = Some((Instant::now(), entries.clone()));
        Ok(entries)
    }

    /// `VolumeId` for the mount containing `path`: ATTR_VOL_UUID when
    /// available (stable identity), else `fstypename@mountpoint`
    /// (weakest fallback, still better than bare st_dev which is shared
    /// across APFS volume groups — spec §21.2).
    fn volume_id_for(&self, path: &Path) -> VolumeId {
        let mounts = match self.mounts_snapshot() {
            Ok(m) => m,
            Err(_) => return "unknown".to_string(),
        };
        // Longest mount-point prefix wins ("/" matches everything).
        let best = mounts
            .iter()
            .filter(|m| path.starts_with(&m.mount_point))
            .max_by_key(|m| m.mount_point.as_os_str().len());
        let Some(m) = best else {
            return "unknown".to_string();
        };
        // Cached per mount point.
        {
            let g = self.volid_cache.lock().unwrap();
            if let Some((at, id)) = g.get(&m.mount_point) {
                if at.elapsed() < VOLID_CACHE_TTL {
                    return id.clone();
                }
            }
        }
        let id = match crate::vol::volume_attrs(&m.mount_point) {
            Ok(attrs) => attrs
                .vol_uuid
                .map(|u| crate::vol::format_uuid(&u))
                .unwrap_or_else(|| format!("{}@{}", m.fstypename, m.mount_point.display())),
            Err(_) => format!("{}@{}", m.fstypename, m.mount_point.display()),
        };
        self.volid_cache
            .lock()
            .unwrap()
            .insert(m.mount_point.clone(), (Instant::now(), id.clone()));
        id
    }

    /// Shared stat -> FsMeta path for stat_at/stat_path.
    fn stat_attrset_to_meta(
        &self,
        set: &AttrSet,
        name_fallback: &OsStr,
        path_hint: &Path,
    ) -> FsMeta {
        let volume_id = self.volume_id_for(path_hint);
        meta_from_attrs(set, name_fallback, volume_id)
    }
}

// ---------------------------------------------------------------------------
// FsOps
// ---------------------------------------------------------------------------

impl FsOps for MacOsPal {
    fn open_dir_pinned(&self, canon: &Path) -> Result<SharedFd, HmcmError> {
        let caps = crate::caps::caps();
        let c = cstr_path(canon).map_err(to_hmcm)?;
        // Absolute path: O_RESOLVE_BENEATH is meaningless here (it would
        // resolve beneath the cwd and always fail) — intentionally not
        // added even when probed.
        let flags = libc::O_RDONLY | consts::O_DIRECTORY | libc::O_CLOEXEC | consts::O_NOFOLLOW_ANY;
        if !caps.o_nofollow_any {
            return Err(HmcmError::Unsupported(
                "O_NOFOLLOW_ANY required for pinned dir open but not probed".into(),
            ));
        }
        let fd = crate::fdops::openat(libc::AT_FDCWD, &c, flags, 0).map_err(to_hmcm)?;
        // F_GETPATH verification layer (spec §7.3): the fd MUST be
        // pinned to the canonical path we asked for.
        match verify_fd_path(fd, canon) {
            Ok(kpath) => Ok(Arc::new(PinnedFd::new(fd, kpath))),
            Err(e) => {
                // SAFETY: fd opened above; closed exactly once.
                unsafe { libc::close(fd) };
                Err(to_hmcm(e))
            }
        }
    }

    fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError> {
        let caps = crate::caps::caps();
        let c = cstr_name(name).map_err(to_hmcm)?;
        let mut flags = libc::O_RDONLY | consts::O_DIRECTORY | libc::O_CLOEXEC;
        // Degrade note: on pre-11 kernels O_NOFOLLOW_ANY is unprobed and
        // we open without it — caps() reports NOFOLLOW_ANY=false so
        // callers see the weaker guarantee (open_dir_pinned is stricter).
        if caps.o_nofollow_any {
            flags |= consts::O_NOFOLLOW_ANY;
        }
        if caps.o_resolve_beneath {
            flags |= consts::O_RESOLVE_BENEATH;
        }
        let fd = crate::fdops::openat(dir.raw(), &c, flags, 0).map_err(to_hmcm)?;
        // Verify: expected canonical path = dir.path()/name re-canonicalized
        // (name may contain separators; O_NOFOLLOW_ANY guarantees no
        // symlink traversal when probed).
        let expected = dir.path().join(name);
        match std::fs::canonicalize(&expected)
            .ok()
            .and_then(|canon| verify_fd_path(fd, &canon).ok())
        {
            Some(kpath) => Ok(Arc::new(PinnedFd::new(fd, kpath))),
            None => {
                // Verification is best-effort here (the fd-relative open
                // itself is already hardened); store the F_GETPATH result
                // when available so path() stays truthful.
                let path = fgetpath(fd).unwrap_or_default();
                Ok(Arc::new(PinnedFd::new(fd, path)))
            }
        }
    }

    fn open_file_at(
        &self,
        dir: Option<&dyn Fd>,
        path: &Path,
        flags: OpenFlags,
    ) -> Result<SharedFd, HmcmError> {
        let caps = crate::caps::caps();
        let dirfd_relative = dir.is_some();
        let oflags = open_flags(&flags, caps, dirfd_relative)?;
        let c = cstr_path(path).map_err(to_hmcm)?;
        let dirfd = dir.map(|d| d.raw()).unwrap_or(libc::AT_FDCWD);
        let mode: libc::mode_t = if flags.create { 0o666 } else { 0 };
        let fd = crate::fdops::openat(dirfd, &c, oflags, mode).map_err(to_hmcm)?;
        // Files have no canonical-path contract; store F_GETPATH when
        // available (empty for non-vnode fds).
        let kpath = fgetpath(fd).unwrap_or_default();
        Ok(Arc::new(PinnedFd::new(fd, kpath)))
    }

    fn bulk_entries(&self, dir: &dyn Fd, max: usize) -> Result<Vec<CoreBulkEntry>, HmcmError> {
        if max == 0 {
            return Ok(Vec::new());
        }
        let key = dir.raw();
        let spec = bulk_attr_spec();
        let mut out: Vec<CoreBulkEntry> = Vec::with_capacity(max.min(4096));
        loop {
            // 1. Drain pending entries buffered by a previous over-fetch.
            {
                let mut g = self.bulk_pending.lock().unwrap();
                if let Some(q) = g.get_mut(&key) {
                    while out.len() < max {
                        match q.pop_front() {
                            Some(e) => out.push(e),
                            None => break,
                        }
                    }
                    if q.is_empty() {
                        g.remove(&key);
                    }
                }
            }
            if out.len() >= max {
                break;
            }
            // 2. One getattrlistbulk batch. Buffer sized to roughly hold
            //    `max` average entries, clamped to [64KiB, 256KiB].
            let buf_size =
                (max.saturating_mul(2048)).clamp(64 * 1024, crate::bulk::DEFAULT_BULK_BUF_SIZE);
            let mut buf = vec![0u8; buf_size];
            let count = attrs::getattrlistbulk(key, &spec, &mut buf, 0).map_err(to_hmcm)?;
            if count == 0 {
                break; // end of directory
            }
            let sets = attrs::parse_bulk_entries(&buf, count).map_err(to_hmcm)?;
            let mut fresh: VecDeque<CoreBulkEntry> = VecDeque::with_capacity(sets.len());
            for set in &sets {
                if let Some(e) = bulk_entry_to_core(set) {
                    fresh.push_back(e);
                }
            }
            while out.len() < max {
                match fresh.pop_front() {
                    Some(e) => out.push(e),
                    None => break,
                }
            }
            if !fresh.is_empty() {
                self.bulk_pending.lock().unwrap().insert(key, fresh);
            }
            // count>0 guarantees forward progress on the dir offset.
        }
        Ok(out)
    }

    fn stat_at(&self, dir: Option<&dyn Fd>, name: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
        let spec = stat_attr_spec();
        let dirfd = dir.map(|d| d.raw()).unwrap_or(libc::AT_FDCWD);
        let res = attrs::getattrlistat(
            dirfd,
            name,
            &spec,
            attrs::fsopt::NOFOLLOW | attrs::fsopt::ATTR_CMN_EXTENDED,
        );
        match res {
            Ok(set) => {
                let hint = match dir {
                    Some(d) => d.path().join(name),
                    None => PathBuf::from(name),
                };
                Ok(Some(self.stat_attrset_to_meta(&set, name, &hint)))
            }
            Err(e) if errno_is(&e, &[libc::ENOENT, libc::ENOTDIR]) => Ok(None),
            Err(e) => Err(to_hmcm(e)),
        }
    }

    fn stat_path(&self, path: &Path) -> Result<Option<FsMeta>, HmcmError> {
        let spec = stat_attr_spec();
        match attrs::getattrlist(
            path,
            &spec,
            attrs::fsopt::NOFOLLOW | attrs::fsopt::ATTR_CMN_EXTENDED,
        ) {
            Ok(set) => Ok(Some(self.stat_attrset_to_meta(
                &set,
                path.as_os_str(),
                path,
            ))),
            Err(e) if errno_is(&e, &[libc::ENOENT, libc::ENOTDIR]) => Ok(None),
            Err(e) => Err(to_hmcm(e)),
        }
    }

    fn unlink_at(&self, dir: &dyn Fd, name: &OsStr, flags: UnlinkFlags) -> Result<(), HmcmError> {
        let caps = crate::caps::caps();
        let c = cstr_name(name).map_err(to_hmcm)?;
        let bits = unlink_flag_bits(&flags, caps);
        crate::fdops::unlinkat(dir.raw(), &c, bits).map_err(to_hmcm)
    }

    fn rename_atx(
        &self,
        src_dir: &dyn Fd,
        src_name: &OsStr,
        dst_dir: &dyn Fd,
        dst_name: &OsStr,
        flags: RenameFlags,
    ) -> Result<(), HmcmError> {
        let caps = crate::caps::caps();
        let bits = rename_flag_bits(&flags, caps)?;
        let s = cstr_name(src_name).map_err(to_hmcm)?;
        let d = cstr_name(dst_name).map_err(to_hmcm)?;
        // NOTE: callers MUST pass RenameFlags::NO_REPLACE_ANY (or
        // stricter) for quarantine/move — there is deliberately no
        // rename(2) fallback (fdops module contract, spec §52.2/§52.4).
        crate::fdops::renameatx_np(src_dir.raw(), &s, dst_dir.raw(), &d, bits).map_err(to_hmcm)
    }

    fn fullfsync_file(&self, file: &dyn Fd) -> Result<(), HmcmError> {
        crate::fullfsync::fullfsync(file.raw()).map_err(to_hmcm)
    }

    fn fullfsync_dir(&self, dir: &dyn Fd) -> Result<(), HmcmError> {
        crate::fullfsync::fullfsync(dir.raw()).map_err(to_hmcm)
    }

    fn write_at(&self, file: &dyn Fd, buf: &[u8]) -> Result<usize, HmcmError> {
        let fd = file.raw();
        let mut off = 0usize;
        while off < buf.len() {
            // SAFETY: buf[off..] is valid for the call; fd is borrowed
            // but outlives the call (caller holds the SharedFd).
            let n = unsafe {
                libc::write(
                    fd,
                    buf[off..].as_ptr() as *const libc::c_void,
                    buf.len() - off,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(HmcmError::Io(e));
            }
            if n == 0 {
                return Err(HmcmError::Internal("write returned 0".into()));
            }
            off += n as usize;
        }
        Ok(off)
    }

    fn read_at(&self, file: &dyn Fd, buf: &mut [u8]) -> Result<usize, HmcmError> {
        let fd = file.raw();
        let mut off = 0usize;
        while off < buf.len() {
            // SAFETY: buf[off..] is valid writable memory for the call.
            let n = unsafe {
                libc::read(
                    fd,
                    buf[off..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - off,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(HmcmError::Io(e));
            }
            if n == 0 {
                break; // EOF
            }
            off += n as usize;
        }
        Ok(off)
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, HmcmError> {
        loop {
            match std::fs::canonicalize(path) {
                Ok(p) => return Ok(p),
                Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                Err(e) => return Err(HmcmError::Io(e)),
            }
        }
    }

    fn statfs(&self, path: &Path) -> Result<StatFs, HmcmError> {
        let c = cstr_path(path).map_err(to_hmcm)?;
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: c NUL-terminated; st is a valid out-pointer.
        let ret = loop {
            let r = unsafe { libc::statfs(c.as_ptr(), &mut st) };
            if r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break r;
            }
        };
        if ret != 0 {
            return Err(to_hmcm(crate::error::last_errno("statfs")));
        }
        // f_fstypename is [c_char;16], NUL-terminated within.
        // SAFETY: statfs fills the fixed array with a C string.
        let fstypename = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Ok(StatFs {
            f_bsize: st.f_bsize as u64,
            f_blocks: st.f_blocks,
            f_bfree: st.f_bfree,
            f_bavail: st.f_bavail,
            flags: st.f_flags,
            fstypename,
        })
    }

    fn exists_lstat(&self, path: &Path) -> Result<bool, HmcmError> {
        let spec = AttrSpec::new().common(attrs::cmn::OBJTYPE);
        match attrs::getattrlist(
            path,
            &spec,
            attrs::fsopt::NOFOLLOW | attrs::fsopt::ATTR_CMN_EXTENDED,
        ) {
            Ok(_) => Ok(true),
            Err(e) if errno_is(&e, &[libc::ENOENT, libc::ENOTDIR]) => Ok(false),
            Err(e) => Err(to_hmcm(e)),
        }
    }

    fn caps(&self) -> FsCaps {
        build_fscaps(crate::caps::caps(), boot_vol_capabilities().as_ref())
    }

    fn probe_caps(&self) -> Result<FsCaps, HmcmError> {
        // Fresh probe (not the OnceLock cache) — used by doctor --deep.
        let c = crate::caps::Caps::probe_all();
        Ok(build_fscaps(&c, boot_vol_capabilities().as_ref()))
    }
}

// ---------------------------------------------------------------------------
// VolumeOps
// ---------------------------------------------------------------------------

impl VolumeOps for MacOsPal {
    fn mounts(&self) -> Result<Vec<MountInfo>, HmcmError> {
        let mounts = self.mounts_snapshot().map_err(to_hmcm)?;
        Ok(mounts
            .into_iter()
            .map(|m| MountInfo {
                path: m.mount_point,
                fstype: m.fstypename,
                // GAP: getmntinfo/statfs expose f_fsid but vol::MountEntry
                // does not carry it; no stable numeric fsid is vended
                // without an extra statfs per mount. None = caller dedupes
                // by (fstype, uuid) via volume_attrs instead.
                fsid: None,
            })
            .collect())
    }

    fn volume_attrs(&self, mount: &Path) -> Result<VolumeAttrs, HmcmError> {
        let set = crate::vol::volume_attrs(mount).map_err(to_hmcm)?;
        let cstr_bytes = |b: Option<&[u8]>| -> Option<String> {
            b.map(|raw| {
                let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                String::from_utf8_lossy(&raw[..end]).into_owned()
            })
        };
        Ok(VolumeAttrs {
            uuid: set.vol_uuid.map(|u| crate::vol::format_uuid(&u)),
            space_used: set.vol_spaceused,
            quota_size: set.vol_quota_size,
            reserved_size: set.vol_reserved_size,
            capabilities: fscaps_from_volcaps(set.vol_capabilities.as_ref()),
            fstypename: cstr_bytes(set.vol_fstypename.as_deref()).unwrap_or_default(),
            // Bead q90: real read-only flag — ATTR_VOL_MOUNTFLAGS when
            // vended, else the statfs flags of this mount from the
            // mount table.
            read_only: match set.vol_mountflags {
                Some(f) => f & (libc::MNT_RDONLY as u32) != 0,
                None => crate::vol::list_mounts()
                    .ok()
                    .and_then(|ms| {
                        ms.iter()
                            .find(|m| m.mount_point == mount)
                            .map(|m| m.read_only())
                    })
                    .unwrap_or(false),
            },
            // GAP: no getattrlist/statfs API exposes the APFS container
            // UUID (see vol.rs module docs); container pooling uses the
            // shared (total,free) statfs triple instead.
            container_id: None,
        })
    }

    fn purgeable_estimate(&self, _mount: &Path) -> Result<Option<u64>, HmcmError> {
        // GAP: real estimate needs Foundation NSURL
        // (NSURLVolumeAvailableCapacityForImportantUsage) which this
        // libc-only crate does not link. vol::PurgeableEstimator is the
        // injection point for a binary-layer implementation. None =>
        // coverage.purgeable_known = false per the trait contract.
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// ProcOps
// ---------------------------------------------------------------------------

impl ProcOps for MacOsPal {
    fn list_processes(&self) -> Result<Vec<CoreProcInfo>, HmcmError> {
        let table = crate::proc::proc_list_all().map_err(to_hmcm)?;
        let boot = boot_uuid();
        let our = our_euid();
        let mut out = Vec::with_capacity(table.procs.len());
        for p in &table.procs {
            // Zombies (SZOMB) and pid<=0 are already excluded by
            // proc_list_all; pidinfo_shortbsdinfo does not vend the
            // stat field, so `zombie` stays false here (documented).
            let mut info = CoreProcInfo {
                pid: p.pid as u32,
                ppid: p.ppid as u32,
                uid: p.uid,
                comm: p.comm.clone(),
                start_time_ns: 0,
                boot_uuid: boot.clone(),
                denied: false,
                zombie: false,
            };
            if p.uid != our {
                // Identity-only row: deeper flavors would EPERM — mark
                // denied (coverage loss) rather than erroring.
                info.denied = true;
                out.push(info);
                continue;
            }
            match crate::proc::pidinfo_bsdinfo_start(p.pid) {
                Ok(Some((sec, usec))) => {
                    let ns = (sec as i128)
                        .saturating_mul(1_000_000_000)
                        .saturating_add((usec as i128).saturating_mul(1_000));
                    info.start_time_ns = i64::try_from(ns).unwrap_or(i64::MAX);
                }
                // Gone between table read and query — skip (TOCTOU).
                Ok(None) => continue,
                Err(e) if crate::proc::is_process_gone(&e) => continue,
                Err(e) if crate::proc::is_permission_denied(&e) => {
                    info.denied = true;
                }
                Err(e) => return Err(to_hmcm(e)),
            }
            out.push(info);
        }
        Ok(out)
    }

    fn proc_paths(&self, pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        // include_regions=false: region evidence is region_paths' job —
        // keeps this call to the cheap fd/cwd/exe flavors.
        let budget = crate::proc::ProcBudget {
            include_regions: false,
            ..Default::default()
        };
        let ev = match crate::proc::scan_process(pid as i32, &budget).map_err(to_hmcm)? {
            Some(ev) => ev,
            // Process gone — empty evidence, not an error.
            None => return Ok(Vec::new()),
        };
        // Trait contract: other-uid => PermissionDenied (caller counts
        // it in pids_denied). Same-uid SIP/hardened denials return the
        // partial evidence we did get.
        if ev.proc.uid != our_euid() {
            return Err(HmcmError::PermissionDenied(format!(
                "pid {pid} owned by uid {}",
                ev.proc.uid
            )));
        }
        let mut out = Vec::new();
        let mk = |path: PathBuf, relation: ProcRelation| ProcPathRef {
            pid,
            path,
            canonical: None,
            dev: 0,
            ino: 0,
            relation,
        };
        if let Some(cwd) = ev.cwd {
            out.push(mk(cwd, ProcRelation::Cwd));
        }
        // GAP: ev.root_dir has no matching ProcRelation variant (it is
        // the process root, not cwd) — omitted; exe+cwd+fds cover the
        // spec's containment evidence.
        if let Some(exe) = ev.exe_path {
            out.push(mk(exe, ProcRelation::Executable));
        }
        for f in ev.fd_paths {
            out.push(mk(f.path, ProcRelation::Fd));
        }
        // mapped_regions empty here (include_regions=false).
        Ok(out)
    }

    fn region_paths(&self, pid: u32, budget: usize) -> Result<Vec<ProcPathRef>, HmcmError> {
        // Bounded PROC_PIDREGIONPATHINFO2 walk — same algorithm as
        // proc::scan_regions but returning ProcPathRefs directly.
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut addr = 0u64;
        for _ in 0..budget.max(1) {
            match crate::proc::pidinfo_regionpathinfo2(pid as i32, addr) {
                Ok(Some(r)) => {
                    let end = r.addr.saturating_add(r.size).max(addr.saturating_add(1));
                    if seen.insert(r.path.clone()) {
                        out.push(ProcPathRef {
                            pid,
                            path: r.path,
                            canonical: None,
                            dev: 0,
                            ino: 0,
                            relation: ProcRelation::Mmap,
                        });
                    }
                    if end <= addr {
                        break;
                    }
                    addr = end;
                }
                Ok(None) => break,
                Err(e) if crate::proc::is_process_gone(&e) => break,
                Err(e) if crate::proc::is_permission_denied(&e) => {
                    return Err(HmcmError::PermissionDenied(format!(
                        "pid {pid} region info denied"
                    )))
                }
                Err(e) => return Err(to_hmcm(e)),
            }
        }
        Ok(out)
    }

    fn region_backed_by(&self, pid: u32, path: &Path) -> bool {
        // Targeted early-exit walk (bounded); gone/denied pids yield
        // false inside `proc::region_backed_by` — no evidence.
        crate::proc::region_backed_by(pid as i32, path)
    }

    fn lsof_paths(&self, pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        let report = crate::lsof::lsof_pid_paths(pid).map_err(to_hmcm)?;
        Ok(report
            .entries
            .into_iter()
            .map(|e| ProcPathRef {
                pid,
                path: e.path,
                canonical: None,
                dev: 0,
                ino: 0,
                relation: lsof_relation(&e.fd),
            })
            .collect())
    }
}

// ---------------------------------------------------------------------------
// FsEventOps
// ---------------------------------------------------------------------------

/// Adapter over `fsevents::FseStream` implementing `FsEventStream`.
/// The inner stream's `stop(&mut self)` is reached through the Mutex;
/// Drop of the Mutex contents performs the Apple-mandated teardown.
struct PalEventStream {
    inner: Mutex<fsevents::FseStream>,
    dropped: Arc<AtomicBool>,
}

impl FsEventStream for PalEventStream {
    fn last_event_id(&self) -> u64 {
        self.inner.lock().unwrap().last_event_id()
    }
    fn dropped(&self) -> bool {
        self.dropped.load(Ordering::Relaxed)
    }
    fn stop(&self) {
        self.inner.lock().unwrap().stop();
    }
}

/// FSEvents flag bits that core's `FsEvent::has_drop_flags` treats as
/// coverage loss: MustScanSubDirs|UserDropped|KernelDropped|
/// EventIdsWrapped|HistoryDone|RootChanged = 0x3F. The FseEventFlags
/// constants use the same bit positions (verified: real Darwin values).
const FSEVENTS_CORE_DROP_MASK: u32 = 0x3f;

impl FsEventOps for MacOsPal {
    fn watch(
        &self,
        root: &Path,
        since_event_id: u64,
        cb: Box<dyn FnMut(FsEvent) + Send>,
    ) -> Result<SharedEventStream, HmcmError> {
        // Trait contract: 0 = "now"; FSEvents wants kFSEventStreamEventIdSinceNow.
        let since = if since_event_id == 0 {
            fsevents::FSEVENT_ID_SINCE_NOW
        } else {
            since_event_id
        };
        let latency = fsevents::DEFAULT_LATENCY;
        let latency_secs = latency.as_secs_f64();
        let root_pb = root.to_path_buf();
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_cb = Arc::clone(&dropped);
        let mut cb = cb;
        let stream = fsevents::FseStream::start(
            root,
            since,
            latency,
            Box::new(move |batch| {
                for ev in batch.events {
                    // Map flags verbatim — FseEventFlags bit positions
                    // equal the Darwin kFSEventStreamEventFlag* values
                    // core's DROP_MASK expects.
                    if ev.flags.0 & FSEVENTS_CORE_DROP_MASK != 0 {
                        dropped_cb.store(true, Ordering::Relaxed);
                    }
                    cb(FsEvent {
                        root: root_pb.clone(),
                        paths: vec![ev.path],
                        flags: u64::from(ev.flags.0),
                        event_id: ev.event_id,
                        latency_secs,
                    });
                }
            }),
        )
        .map_err(to_hmcm)?;
        Ok(Box::new(PalEventStream {
            inner: Mutex::new(stream),
            dropped,
        }))
    }
}

// ---------------------------------------------------------------------------
// NotifyOps
// ---------------------------------------------------------------------------

impl NotifyOps for MacOsPal {
    fn log(&self, category: &str, level: &str, msg: &str) {
        crate::notify::hmcm_log(os_log_level(level), category, msg);
    }

    fn notify(&self, title: &str, body: &str) -> Result<CoreDelivery, HmcmError> {
        // osascript_notify never fails the caller — delivery outcome is
        // data for the ledger, mapped 1:1 onto core's DeliveryStatus.
        Ok(notify_delivery(crate::notify::osascript_notify(
            title, body,
        )))
    }
}

// ---------------------------------------------------------------------------
// LaunchdOps
// ---------------------------------------------------------------------------

impl LaunchdOps for MacOsPal {
    fn install_plist(&self, plist_path: &Path, program_args: &[String]) -> Result<(), HmcmError> {
        let label = plist_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HmcmError::InvalidInput(format!(
                    "cannot derive launchd Label from {}",
                    plist_path.display()
                ))
            })?
            .to_string();
        if program_args.is_empty() {
            return Err(HmcmError::InvalidInput(
                "ProgramArguments must not be empty".into(),
            ));
        }
        let xml = build_launchd_plist(&label, program_args);
        if let Some(parent) = plist_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(plist_path, xml)?;
        Ok(())
    }

    fn bootstrap(&self, plist_path: &Path) -> Result<(), HmcmError> {
        let out = crate::launchd::bootstrap(plist_path).map_err(to_hmcm)?;
        if out.success() {
            Ok(())
        } else {
            Err(HmcmError::Internal(format!(
                "launchctl bootstrap {} failed (exit {:?}): {}",
                plist_path.display(),
                out.code,
                out.stderr.trim()
            )))
        }
    }

    fn bootout(&self, label: &str) -> Result<(), HmcmError> {
        let target = crate::launchd::service_target(label);
        let out = crate::launchd::bootout(&target).map_err(to_hmcm)?;
        if out.success() {
            return Ok(());
        }
        // Idempotent uninstall: "not loaded" is success for bootout.
        let err = out.stderr.to_lowercase();
        if err.contains("could not find")
            || err.contains("no such process")
            || err.contains("not loaded")
        {
            return Ok(());
        }
        Err(HmcmError::Internal(format!(
            "launchctl bootout {target} failed (exit {:?}): {}",
            out.code,
            out.stderr.trim()
        )))
    }

    fn print_status(&self, label: &str) -> Result<LaunchdStatus, HmcmError> {
        let target = crate::launchd::service_target(label);
        let out = crate::launchd::print(&target).map_err(to_hmcm)?;
        if !out.success() {
            // `launchctl print` exits nonzero for unloaded/unknown
            // services — that IS the not-loaded signal.
            return Ok(LaunchdStatus {
                loaded: false,
                pid: None,
                last_exit_code: None,
                state: "not loaded".to_string(),
            });
        }
        Ok(parse_launchctl_print(&out.stdout))
    }
}

// ---------------------------------------------------------------------------
// Tests — pure mapping logic only (no syscalls required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_kind_maps_vtype() {
        assert_eq!(entry_kind(Some(1)), EntryKind::File);
        assert_eq!(entry_kind(Some(2)), EntryKind::Dir);
        assert_eq!(entry_kind(Some(5)), EntryKind::Symlink);
        assert_eq!(entry_kind(Some(4)), EntryKind::Other); // VCHR
        assert_eq!(entry_kind(Some(7)), EntryKind::Other); // VFIFO
        assert_eq!(entry_kind(None), EntryKind::Other);
    }

    #[test]
    fn unlink_flags_map() {
        let caps = crate::caps::Caps {
            at_symlink_nofollow_any: true,
            ..Default::default()
        };
        let f = unlink_flag_bits(
            &UnlinkFlags {
                removedir: true,
                nofollow_any: true,
            },
            &caps,
        );
        assert_eq!(f, consts::AT_REMOVEDIR | consts::AT_SYMLINK_NOFOLLOW_ANY);
        // Unprobed AT_SYMLINK_NOFOLLOW_ANY degrades to final-component only.
        let caps2 = crate::caps::Caps::default();
        let f2 = unlink_flag_bits(
            &UnlinkFlags {
                removedir: false,
                nofollow_any: true,
            },
            &caps2,
        );
        assert_eq!(f2, consts::AT_SYMLINK_NOFOLLOW);
    }

    #[test]
    fn rename_flags_require_probes() {
        let caps = crate::caps::Caps {
            rename_excl: true,
            rename_swap: true,
            rename_nofollow_any: true,
            rename_resolve_beneath: true,
            ..Default::default()
        };
        let bits = rename_flag_bits(
            &RenameFlags {
                excl: true,
                nofollow_any: true,
                resolve_beneath: true,
                swap: false,
                seclude: false,
            },
            &caps,
        )
        .unwrap();
        assert_eq!(
            bits,
            consts::RENAME_EXCL | consts::RENAME_NOFOLLOW_ANY | consts::RENAME_RESOLVE_BENEATH
        );
        // Unprobed bit => hard error, never silent.
        let none = crate::caps::Caps::default();
        assert!(rename_flag_bits(&RenameFlags::NO_REPLACE_ANY, &none).is_err());
        // seclude always refused.
        let mut rf = RenameFlags::NO_REPLACE_ANY;
        rf.seclude = true;
        assert!(rename_flag_bits(&rf, &caps).is_err());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn bulk_entry_conversion() {
        let mut set = AttrSet::default();
        set.name = Some(b"foo.txt\0".to_vec());
        set.objtype = Some(1);
        set.flags = Some(0x0000_0020); // UF_COMPRESSED
        set.file_datalength = Some(1234);
        set.file_allocsize = Some(4096);
        set.file_linkcount = Some(2);
        set.objid = Some(42);
        set.devid = Some(7);
        set.linkid = Some(99);
        set.ext_flags = Some(0x4);
        set.modtime = Some(Timespec {
            sec: 1_700_000_000,
            nsec: 500_000_000,
        });
        set.chgtime = Some(Timespec {
            sec: 1_700_000_100,
            nsec: 0,
        });
        let e = bulk_entry_to_core(&set).expect("name present");
        assert_eq!(e.name, OsString::from("foo.txt"));
        assert_eq!(e.kind_hint, EntryKind::File);
        assert!(!e.is_symlink && !e.is_dir);
        assert_eq!(e.logical_data_bytes, 1234);
        assert_eq!(e.allocated_bytes, 4096);
        assert_eq!(e.mtime_ns, 1_700_000_000_500_000_000);
        assert_eq!(e.ctime_ns, 1_700_000_100_000_000_000);
        assert_eq!(e.ino, 42);
        assert_eq!(e.dev, 7);
        assert_eq!(e.nlink, 2);
        assert_eq!(e.file_id, 99); // linkid preferred
                                   // Missing name => skipped (NAME is BULK_REQUIRED).
        assert!(bulk_entry_to_core(&AttrSet::default()).is_none());
    }

    #[test]
    fn volcaps_mapping() {
        let mut v = VolCapabilities::default();
        v.capabilities[0] = 0x0000_0100 | 0x0000_0040; // CASE_SENSITIVE|SPARSE
        v.valid[0] = 0x0000_0100 | 0x0000_0040;
        v.capabilities[1] = 0x0004_0000; // RENAME_SWAP
        v.valid[1] = 0x0004_0000;
        let f = fscaps_from_volcaps(Some(&v));
        assert!(f.contains(FsCaps::CASE_SENSITIVE));
        assert!(f.contains(FsCaps::SPARSE_FILES));
        assert!(f.contains(FsCaps::RENAME_SWAP));
        assert!(!f.contains(FsCaps::CASE_PRESERVING));
        assert!(!f.contains(FsCaps::CLONE));
        assert!(fscaps_from_volcaps(None).is_empty());
    }

    #[test]
    fn plist_generation() {
        let xml = build_launchd_plist(
            "ai.hmcm.daemon",
            &["/Users/x/.local/bin/hmcm".into(), "daemon".into()],
        );
        assert!(xml.contains("<key>Label</key><string>ai.hmcm.daemon</string>"));
        assert!(xml.contains("<key>ProgramArguments</key>"));
        assert!(xml.contains("<string>/Users/x/.local/bin/hmcm</string>"));
        assert!(xml.contains("<string>daemon</string>"));
        assert!(xml.contains("<key>KeepAlive</key><true/>"));
        assert!(xml.contains("<key>RunAtLoad</key><true/>"));
        assert!(xml.contains("<key>ExitTimeOut</key><integer>35</integer>"));
        // XML escaping.
        let xml2 = build_launchd_plist("l<&>", &["a\"b".into()]);
        assert!(xml2.contains("l&lt;&amp;&gt;"));
        assert!(xml2.contains("a&quot;b"));
    }

    #[test]
    fn launchctl_print_parse() {
        let out =
            "gui/501/ai.hmcm.daemon = {\n\tstate = running\n\tpid = 4242\n\tlast exit code = 0\n}";
        let st = parse_launchctl_print(out);
        assert!(st.loaded);
        assert_eq!(st.state, "running");
        assert_eq!(st.pid, Some(4242));
        assert_eq!(st.last_exit_code, Some(0));
    }

    #[test]
    fn misc_mappers() {
        assert_eq!(os_log_level("FAULT"), crate::notify::OsLogLevel::Fault);
        assert_eq!(os_log_level("bogus"), crate::notify::OsLogLevel::Default);
        assert_eq!(
            notify_delivery(crate::notify::DeliveryStatus::Denied),
            CoreDelivery::Denied
        );
        assert_eq!(lsof_relation("cwd"), ProcRelation::Cwd);
        assert_eq!(lsof_relation("txt"), ProcRelation::Mmap);
        assert_eq!(lsof_relation("mem"), ProcRelation::Mmap);
        assert_eq!(lsof_relation("3"), ProcRelation::Fd);
    }
}
