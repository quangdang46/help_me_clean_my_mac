//! Platform-abstraction traits — the contract between pure logic
//! (core/scan/exec/store) and the OS. `hmcm-macos` is the only crate that
//! implements these against real syscalls; `hmcm-testkit` implements them
//! against FakeFs/mocks. Everything is object-safe (`dyn`-compatible) and
//! Send+Sync so workers can share `Arc<dyn …>`.
//!
//! Design rules baked in here:
//! - All mutation-capable calls are FD-RELATIVE (dirfd + name). No API takes
//!   a bare path for delete/move — that is SI-14.
//! - `Fd` is an opaque pinned handle; `Fd::path()` is the canonical path the
//!   fd was opened on (F_GETPATH verification layer, spec §7.3).
//! - Capability flags (`FsCaps`) are PROBED at runtime, never assumed from
//!   OS version — unknown flags are silently ignored on older kernels.

use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::HmcmError;
use crate::types::{EntryKind, FsFlags, FsMeta};
use crate::volume::FsCaps;

// ---------------------------------------------------------------------------
// Fd — opaque pinned descriptor
// ---------------------------------------------------------------------------

/// An owned, pinned file descriptor (directory or file).
/// Implementations MUST close on drop; `path()` returns the canonical path
/// the fd is pinned to (may be empty for anonymous fds).
pub trait Fd: Send + Sync {
    /// Raw OS fd where one exists (testkit fakes may return -1).
    fn raw(&self) -> i32;
    /// Canonical path this fd is pinned to, if known.
    fn path(&self) -> &Path;
}

pub type SharedFd = Arc<dyn Fd>;

// ---------------------------------------------------------------------------
// Bulk directory entries (getattrlistbulk equivalent)
// ---------------------------------------------------------------------------

/// One directory entry as returned by a bulk enumeration — relative name +
/// attributes in ONE call (spec §7.3/§23.2). `name` is relative to the dirfd,
/// immune to path races.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BulkEntry {
    pub name: OsString,
    /// DT_* hint from enumeration; authoritative kind still comes from attrs
    pub kind_hint: EntryKind,
    /// true when the entry is a symlink (never followed by walkers/deleters)
    pub is_symlink: bool,
    pub is_dir: bool,
    // ---- attributes (subset of FsMeta; volume_id/file_id filled by caller)
    pub logical_data_bytes: u64,
    pub allocated_bytes: u64,
    pub fs_flags: FsFlags,
    pub ext_flags: Option<u64>,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub nlink: u32,
    pub file_id: u64,
}

impl BulkEntry {
    /// Entry carries a hard-veto flag → never open/read/delete blindly.
    pub fn has_hard_veto(&self) -> bool {
        self.fs_flags.intersects(crate::types::HARD_VETO_FLAGS)
    }
}

// ---------------------------------------------------------------------------
// statfs / mount / volume attributes
// ---------------------------------------------------------------------------

/// Raw statfs fields we consume (spec §7.1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatFs {
    pub f_bsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    /// MNT_RDONLY etc (mount flags)
    pub flags: u32,
    /// filesystem type name ("apfs", "hfs", "smbfs", ...)
    pub fstypename: String,
}

impl StatFs {
    pub fn total_bytes(&self) -> u64 {
        self.f_blocks.saturating_mul(self.f_bsize)
    }
    pub fn free_bytes(&self) -> u64 {
        self.f_bfree.saturating_mul(self.f_bsize)
    }
    /// THE headroom metric (non-privileged avail).
    pub fn avail_bytes(&self) -> u64 {
        self.f_bavail.saturating_mul(self.f_bsize)
    }
    pub fn read_only(&self) -> bool {
        // MNT_RDONLY = 0x1 on Darwin
        self.flags & 0x1 != 0
    }
}

/// One mount point from getmntinfo/statfs enumeration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MountInfo {
    pub path: PathBuf,
    pub fstype: String,
    /// stable fsid where available
    pub fsid: Option<u64>,
}

/// ATTR_VOL_* attribute bundle for a mount (spec §6.1/§7.1).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VolumeAttrs {
    pub uuid: Option<String>,
    pub space_used: Option<u64>,
    pub quota_size: Option<u64>,
    pub reserved_size: Option<u64>,
    pub capabilities: FsCaps,
    pub fstypename: String,
    /// APFS container id/reference when known
    pub container_id: Option<String>,
    /// Mount is read-only (MNT_RDONLY from mount flags / statfs).
    /// Bead q90: L4 volume checks need the real flag, never an
    /// optimistic assumption. Defaults false for old payloads.
    #[serde(default)]
    pub read_only: bool,
}

// ---------------------------------------------------------------------------
// Process evidence
// ---------------------------------------------------------------------------

/// One process row. `denied` marks EPERM cases — coverage accounting, not
/// an error (spec §5.1: pids_denied ⇒ tier ceiling UNCERTAIN).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    /// process start time (PID-reuse safety) — ns since boot or epoch
    pub start_time_ns: i64,
    /// kern.bootsessionuuid for this boot
    pub boot_uuid: Option<String>,
    /// true ⇒ same-uid but deeper inspection denied
    pub denied: bool,
    /// zombie/defunct — excluded from "using" evidence
    pub zombie: bool,
}

/// A path a process holds: cwd, fd target, mmap region, or executable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcPathRef {
    pub pid: u32,
    pub path: PathBuf,
    pub canonical: Option<PathBuf>,
    pub dev: u64,
    pub ino: u64,
    pub relation: ProcRelation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcRelation {
    Cwd,
    Fd,
    Mmap,
    Executable,
    Region,
}

// ---------------------------------------------------------------------------
// FsOps — fd-relative filesystem operations (SI-14)
// ---------------------------------------------------------------------------

/// Open flags for file opens (subset we actually use).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    /// O_NOFOLLOW_ANY — fail on ANY symlink component (macOS 11+; probed)
    pub nofollow_any: bool,
    /// O_RESOLVE_BENEATH — escape attempts fail ENOTCAPABLE (macOS 26+; probed)
    pub resolve_beneath: bool,
    /// O_DIRECTORY
    pub directory: bool,
    pub cloexec: bool,
}

impl OpenFlags {
    pub const DIR_PINNED: OpenFlags = OpenFlags {
        read: true,
        write: false,
        create: false,
        truncate: false,
        append: false,
        nofollow_any: true,
        resolve_beneath: false, // set by impl when caps allow
        directory: true,
        cloexec: true,
    };
    pub const READ_FILE: OpenFlags = OpenFlags {
        read: true,
        write: false,
        create: false,
        truncate: false,
        append: false,
        nofollow_any: true,
        resolve_beneath: false,
        directory: false,
        cloexec: true,
    };
}

/// renameatx_np flags (spec §8.1: RENAME_EXCL|RENAME_NOFOLLOW_ANY ONLY for
/// quarantine; plain rename(2) fallback is FORBIDDEN — it can replace dst).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenameFlags {
    pub excl: bool,
    pub nofollow_any: bool,
    pub resolve_beneath: bool,
    pub swap: bool,
    /// RENAME_SECLUDE — undocumented; avoid unless needed (spec §19.2)
    pub seclude: bool,
}

impl RenameFlags {
    /// The ONLY permitted quarantine/move flag set (spec v2.2 P0.3).
    pub const NO_REPLACE_ANY: RenameFlags = RenameFlags {
        excl: true,
        nofollow_any: true,
        resolve_beneath: false, // impl adds when caps allow
        swap: false,
        seclude: false,
    };
}

/// unlinkat flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlinkFlags {
    /// AT_REMOVEDIR — required for directories
    pub removedir: bool,
    /// AT_SYMLINK_NOFOLLOW_ANY — never follow final-component symlinks
    pub nofollow_any: bool,
}

/// The fd-relative filesystem contract (SI-14). Implemented by hmcm-macos
/// (real syscalls) and hmcm-testkit (FakeFs).
pub trait FsOps: Send + Sync {
    /// Open a directory pinned at `canon` (already canonicalized).
    /// MUST use O_NOFOLLOW_ANY-equivalent + F_GETPATH verification; failure
    /// ⇒ error, never a best-effort path fd.
    fn open_dir_pinned(&self, canon: &Path) -> Result<SharedFd, HmcmError>;

    /// openat(dir, name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC).
    /// ELOOP on a symlink is an error the caller maps to unlink semantics.
    fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError>;

    /// Open a file relative to dirfd (or absolute when dir=None).
    fn open_file_at(
        &self,
        dir: Option<&dyn Fd>,
        path: &Path,
        flags: OpenFlags,
    ) -> Result<SharedFd, HmcmError>;

    /// Bulk dir enumeration (getattrlistbulk). `max` caps entries returned;
    /// caller loops for more. Names are RELATIVE — race-immune.
    fn bulk_entries(&self, dir: &dyn Fd, max: usize) -> Result<Vec<BulkEntry>, HmcmError>;

    /// lstat-equivalent for dirfd+name (no follow). `None` dir ⇒ absolute path
    /// (still no-follow on final component).
    fn stat_at(&self, dir: Option<&dyn Fd>, name: &OsStr) -> Result<Option<FsMeta>, HmcmError>;

    /// stat for an absolute path (scan-side convenience; NOT a mutation path).
    fn stat_path(&self, path: &Path) -> Result<Option<FsMeta>, HmcmError>;

    /// unlinkat — removes the LINK itself for symlinks, never the target.
    /// `removedir` requires empty dir (ENOTEMPTY = safe abort signal).
    fn unlink_at(&self, dir: &dyn Fd, name: &OsStr, flags: UnlinkFlags) -> Result<(), HmcmError>;

    /// renameatx_np with caller-supplied flags. Quarantine path MUST pass
    /// `RenameFlags::NO_REPLACE_ANY` (or stricter); implementations must NOT
    /// silently fall back to rename(2).
    fn rename_atx(
        &self,
        src_dir: &dyn Fd,
        src_name: &OsStr,
        dst_dir: &dyn Fd,
        dst_name: &OsStr,
        flags: RenameFlags,
    ) -> Result<(), HmcmError>;

    /// fcntl(F_FULLFSYNC) on a file fd — REQUIRED for journal/txn records.
    /// ENOTSUP/EINVAL must surface as Err (caller aborts authoritative writes).
    fn fullfsync_file(&self, file: &dyn Fd) -> Result<(), HmcmError>;

    /// fcntl(F_FULLFSYNC) on a directory fd — STRICT dir durability (§12.3).
    fn fullfsync_dir(&self, dir: &dyn Fd) -> Result<(), HmcmError>;

    /// write_all + positioned write for journal/ledger appends on an fd
    /// opened via open_file_at. Returns bytes written.
    fn write_at(&self, file: &dyn Fd, buf: &[u8]) -> Result<usize, HmcmError>;

    /// read for journal replay/verify (bounded by caller).
    fn read_at(&self, file: &dyn Fd, buf: &mut [u8]) -> Result<usize, HmcmError>;

    /// Canonicalize (realpath — resolves symlinks AND firmlinks).
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, HmcmError>;

    /// statfs on a path/mount.
    fn statfs(&self, path: &Path) -> Result<StatFs, HmcmError>;

    /// lstat-based existence+kind probe used by planners (never follows).
    fn exists_lstat(&self, path: &Path) -> Result<bool, HmcmError>;

    /// Runtime capability report — PROBED, not version-guessed.
    /// `probe()` must have been called at startup; default = conservative
    /// (all optional flags off).
    fn caps(&self) -> FsCaps;

    /// Re-probe capabilities (doctor --deep, post-OS-update).
    fn probe_caps(&self) -> Result<FsCaps, HmcmError>;
}

// ---------------------------------------------------------------------------
// VolumeOps — mount enumeration + ATTR_VOL_* sampling
// ---------------------------------------------------------------------------

pub trait VolumeOps: Send + Sync {
    /// All mounts (getmntinfo), deduped by fsid where possible.
    fn mounts(&self) -> Result<Vec<MountInfo>, HmcmError>;
    /// Volume attributes for a mount path.
    fn volume_attrs(&self, mount: &Path) -> Result<VolumeAttrs, HmcmError>;
    /// Purgeable estimate via NSURL volume keys (cached by impl, ~300s).
    /// None ⇒ unknown (coverage.purgeable_known=false).
    fn purgeable_estimate(&self, mount: &Path) -> Result<Option<u64>, HmcmError>;
}

// ---------------------------------------------------------------------------
// ProcOps — process & open-file evidence (same-uid reality documented)
// ---------------------------------------------------------------------------

pub trait ProcOps: Send + Sync {
    /// Full process table (sysctl KERN_PROC_ALL). Other-uid rows are
    /// identity-only (pid/ppid/uid/comm); `denied` set when deeper info
    /// (PROC_PIDT_SHORTBSDINFO etc.) is unavailable.
    fn list_processes(&self) -> Result<Vec<ProcInfo>, HmcmError>;

    /// Same-uid deep inspection for one pid: fds + vnode paths + cwd.
    /// Returns Err(PermissionDenied) for other-uid — NOT an error for the
    /// sweep; caller counts it in pids_denied.
    fn proc_paths(&self, pid: u32) -> Result<Vec<ProcPathRef>, HmcmError>;

    /// Region/mmap paths — EXPENSIVE; callers bound via budget.
    /// Default impl returns empty (coverage.region_sweep_completed stays
    /// false ⇒ conservative tier ceiling until implemented).
    fn region_paths(&self, _pid: u32, _budget: usize) -> Result<Vec<ProcPathRef>, HmcmError> {
        Ok(vec![])
    }

    /// Targeted region check: is any memory region of `pid` backed by a
    /// file inside `path` (the path itself or a descendant)? This is the
    /// mmap evidence a pid can hold WITHOUT an fd — the file is mapped
    /// but not open via `proc_paths`.
    ///
    /// Default impl returns `false` (no evidence) so existing
    /// implementations and mocks compile unchanged. Real impls MUST treat
    /// a gone pid (ESRCH) and other kernel errors as `false` — "no
    /// evidence", never an error — and MUST bound the region walk.
    /// Callers are responsible for capping how many (pid, path) checks
    /// they issue per scan; this method itself only bounds one walk.
    fn region_backed_by(&self, _pid: u32, _path: &Path) -> bool {
        false
    }

    /// lsof fallback for one pid (subprocess). Used when proc_pidinfo
    /// flavors are unavailable for a same-uid process.
    fn lsof_paths(&self, _pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        Ok(vec![])
    }
}

// ---------------------------------------------------------------------------
// FSEvents — per-root stream with drop detection + resume
// ---------------------------------------------------------------------------

/// One FSEvents callback batch.
#[derive(Clone, Debug)]
pub struct FsEvent {
    pub root: PathBuf,
    pub paths: Vec<PathBuf>,
    /// FSEventStreamEventFlags bitfield (mustscansubdirs/kerneldropped/…)
    pub flags: u64,
    /// FSEventStreamEventId — resume point
    pub event_id: u64,
    /// latency secs (informational)
    pub latency_secs: f64,
}

impl FsEvent {
    /// Any drop-ish flag ⇒ coverage.fsevents_dropped = true.
    /// kFSEventStreamEventFlagMustScanSubDirs = 1<<0,
    /// KernelDropped = 1<<1, UserDropped = 1<<2, RootChanged = 1<<3,
    /// Mount = 1<<4, Unmount = 1<<5 (Darwin values).
    pub fn has_drop_flags(&self) -> bool {
        const DROP_MASK: u64 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5);
        self.flags & DROP_MASK != 0
    }
}

/// Handle for a live FSEvents stream. Drop/stopp semantics owned by impl.
pub trait FsEventStream: Send {
    /// Last event id seen (for resume after restart).
    fn last_event_id(&self) -> u64;
    /// Whether the stream observed drop flags since start.
    fn dropped(&self) -> bool;
    fn stop(&self);
}

pub type SharedEventStream = Box<dyn FsEventStream>;

pub trait FsEventOps: Send + Sync {
    /// Start watching `root`. `since_event_id` = resume point (0 = now).
    /// Callback runs on the impl's thread — MUST be cheap (mark dirty roots,
    /// never scan on event alone, spec §25.1).
    fn watch(
        &self,
        root: &Path,
        since_event_id: u64,
        cb: Box<dyn FnMut(FsEvent) + Send>,
    ) -> Result<SharedEventStream, HmcmError>;
}

// ---------------------------------------------------------------------------
// NotifyOps — os_log + osascript (+ optional terminal-notifier)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotifyChannel {
    OsLog,
    Osascript,
    TerminalNotifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    Delivered,
    Denied,
    Unknown,
}

pub trait NotifyOps: Send + Sync {
    /// os_log write — always available, never fails the caller.
    fn log(&self, category: &str, level: &str, msg: &str);
    /// Best-effort user banner (osascript display notification / terminal-
    /// notifier). Silent-fail possible → returns DeliveryStatus for ledger.
    fn notify(&self, title: &str, body: &str) -> Result<DeliveryStatus, HmcmError>;
}

// ---------------------------------------------------------------------------
// LaunchdOps — service lifecycle (gui domain)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdStatus {
    pub loaded: bool,
    pub pid: Option<u32>,
    pub last_exit_code: Option<i32>,
    pub state: String,
}

pub trait LaunchdOps: Send + Sync {
    /// Write plist (absolute paths — launchd does NOT expand ~, spec §40).
    fn install_plist(&self, plist_path: &Path, program_args: &[String]) -> Result<(), HmcmError>;
    fn bootstrap(&self, plist_path: &Path) -> Result<(), HmcmError>;
    /// bootout gui/<uid>/<label> — mandatory on shutdown (KeepAlive=true).
    fn bootout(&self, label: &str) -> Result<(), HmcmError>;
    fn print_status(&self, label: &str) -> Result<LaunchdStatus, HmcmError>;
}

// ---------------------------------------------------------------------------
// PAL bundle — one struct carrying all platform ops for injection
// ---------------------------------------------------------------------------

/// Everything scan/exec/daemon need from the platform, injectable for tests.
pub struct Pal {
    pub fs: Arc<dyn FsOps>,
    pub vol: Arc<dyn VolumeOps>,
    pub proc: Arc<dyn ProcOps>,
    pub events: Arc<dyn FsEventOps>,
    pub notify: Arc<dyn NotifyOps>,
    pub launchd: Arc<dyn LaunchdOps>,
}

impl Pal {
    pub fn new(
        fs: Arc<dyn FsOps>,
        vol: Arc<dyn VolumeOps>,
        proc: Arc<dyn ProcOps>,
        events: Arc<dyn FsEventOps>,
        notify: Arc<dyn NotifyOps>,
        launchd: Arc<dyn LaunchdOps>,
    ) -> Self {
        Pal {
            fs,
            vol,
            proc,
            events,
            notify,
            launchd,
        }
    }
}
