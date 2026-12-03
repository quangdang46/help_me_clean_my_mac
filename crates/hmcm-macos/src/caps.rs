//! Runtime feature probes — the "Bun pattern" (spec §6.2).
//!
//! Several hardening flags (`O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`,
//! `AT_RESOLVE_BENEATH`, `AT_SYMLINK_NOFOLLOW_ANY`, `RENAME_NOFOLLOW_ANY`,
//! `RENAME_RESOLVE_BENEATH`) exist only in recent kernels **and unknown
//! flag bits are silently ignored on older kernels** — so OS-version
//! checks are worthless. Every capability here is established by
//! *actually attempting the syscall* and inspecting the errno.
//!
//! All probes are read-only / non-destructive:
//!
//! | Probe | Method | Supported iff |
//! |---|---|---|
//! | `O_NOFOLLOW_ANY` | `openat("/", "tmp", O_RDONLY\|O_DIRECTORY\|O_NOFOLLOW_ANY)` — `/tmp` is a symlink | `ELOOP` |
//! | `O_RESOLVE_BENEATH` | `openat(dirfd, "..", O_RDONLY\|O_RESOLVE_BENEATH)` on a subdir fd | fails `ENOTCAPABLE`/`EACCES` |
//! | `AT_RESOLVE_BENEATH` | `fstatat(dirfd, "..", …, AT_RESOLVE_BENEATH)` | fails `ENOTCAPABLE`/`EACCES` |
//! | `AT_SYMLINK_NOFOLLOW_ANY` | `fstatat(dirfd, <nonexistent>, …, flag)` | `ENOENT` (not `EINVAL`) |
//! | `RENAME_*` flags | `renameatx_np(AT_FDCWD, <nonexistent>, AT_FDCWD, <nonexistent>, flag)` | errno ≠ `EINVAL` |
//! | `getattrlistbulk` | real call on `/` with common attrs | ret ≥ 0 |
//! | `F_FULLFSYNC` file/dir | `fcntl` on a real temp file / temp dir fd | ret == 0 |
//! | `ATTR_VOL_*` | `getattrlist("/", volattr=…)` | ret == 0 |
//!
//! Results are cached process-wide in a [`OnceLock`] via [`caps`].
//! Individual `probe_*` functions are `pub` so tests can re-run them.

use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::sync::OnceLock;

use tracing::{debug, info};

use crate::fdops::consts;

/// Process-wide capability snapshot. Plain Rust types only — a later
/// adapter maps these onto `hmcm-core` types (which do not exist yet).
#[derive(Debug, Clone, Copy, Default)]
pub struct Caps {
    /// `O_NOFOLLOW_ANY` honored by `openat` (macOS 11+).
    pub o_nofollow_any: bool,
    /// `O_RESOLVE_BENEATH` honored by `openat`/`open` (macOS 26+).
    pub o_resolve_beneath: bool,
    /// `AT_RESOLVE_BENEATH` accepted and enforced by `*at` syscalls
    /// (probed via `fstatat`; macOS 26+).
    pub at_resolve_beneath: bool,
    /// `AT_SYMLINK_NOFOLLOW_ANY` accepted by `*at` flag validation
    /// (probed via `fstatat`; macOS 26+).
    pub at_symlink_nofollow_any: bool,
    /// `renameatx_np` accepts `RENAME_SWAP`.
    pub rename_swap: bool,
    /// `renameatx_np` accepts `RENAME_EXCL` (atomic no-replace half).
    pub rename_excl: bool,
    /// `renameatx_np` accepts `RENAME_NOFOLLOW_ANY` (atomic no-replace
    /// other half; macOS 26+).
    pub rename_nofollow_any: bool,
    /// `renameatx_np` accepts `RENAME_RESOLVE_BENEATH` (macOS 26+).
    pub rename_resolve_beneath: bool,
    /// `getattrlistbulk` returns entries for the requested attribute set.
    pub getattrlistbulk: bool,
    /// `fcntl(F_FULLFSYNC)` succeeds on a regular-file fd (this fs).
    pub fullfsync_file: bool,
    /// `fcntl(F_FULLFSYNC)` succeeds on a directory fd (this fs).
    pub fullfsync_dir: bool,
    /// `getattrlist` returns the `ATTR_VOL_*` groups we request
    /// (`FSTYPE|UUID|SPACEUSED|CAPABILITIES|MOUNTPOINT`).
    pub vol_attrs: bool,
}

impl Caps {
    /// Run every probe and assemble the snapshot. Called once via
    /// [`caps`]; also usable directly in tests.
    pub fn probe_all() -> Self {
        let caps = Caps {
            o_nofollow_any: probe_o_nofollow_any(),
            o_resolve_beneath: probe_o_resolve_beneath(),
            at_resolve_beneath: probe_at_resolve_beneath(),
            at_symlink_nofollow_any: probe_at_symlink_nofollow_any(),
            rename_swap: probe_rename_flag(consts::RENAME_SWAP),
            rename_excl: probe_rename_flag(consts::RENAME_EXCL),
            rename_nofollow_any: probe_rename_flag(consts::RENAME_NOFOLLOW_ANY),
            rename_resolve_beneath: probe_rename_flag(consts::RENAME_RESOLVE_BENEATH),
            getattrlistbulk: probe_getattrlistbulk(),
            fullfsync_file: probe_fullfsync_file(),
            fullfsync_dir: probe_fullfsync_dir(),
            vol_attrs: probe_vol_attrs(),
        };
        info!(?caps, "hmcm-macos runtime capability probe complete");
        caps
    }
}

static CAPS: OnceLock<Caps> = OnceLock::new();

/// The process-wide capability snapshot (probed once, cached).
pub fn caps() -> &'static Caps {
    CAPS.get_or_init(Caps::probe_all)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// RAII close-guard so probe early-returns never leak fds.
struct FdGuard(RawFd);
impl FdGuard {
    fn new(fd: RawFd) -> Option<Self> {
        (fd >= 0).then_some(Self(fd))
    }
}
impl Drop for FdGuard {
    fn drop(&mut self) {
        // SAFETY: fd was opened by us and is closed exactly once here.
        unsafe { libc::close(self.0) };
    }
}

/// Open `path` as a directory fd (`O_RDONLY|O_DIRECTORY|O_CLOEXEC`).
fn open_dir(path: &CStr) -> Option<FdGuard> {
    // SAFETY: path is NUL-terminated via CStr; flags are valid.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    FdGuard::new(fd)
}

/// errno of the last failed syscall.
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

// ---------------------------------------------------------------------------
// open(2) flag probes
// ---------------------------------------------------------------------------

/// `O_NOFOLLOW_ANY`: open a path whose *final* component is a symlink.
/// `/tmp` → `private/tmp` on every macOS install. If the flag is honored
/// the open fails `ELOOP`; if the kernel silently ignores the unknown
/// bit the open succeeds and we report unsupported.
pub fn probe_o_nofollow_any() -> bool {
    let Some(root) = open_dir(c"/") else {
        debug!("caps: cannot open / for O_NOFOLLOW_ANY probe");
        return false;
    };
    // SAFETY: root is a valid dirfd; "tmp" is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            root.0,
            c"tmp".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | consts::O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            0,
        )
    };
    if fd >= 0 {
        // Flag ignored → open succeeded through the symlink.
        // SAFETY: fd opened above.
        unsafe { libc::close(fd) };
        return false;
    }
    let e = errno();
    match e {
        libc::ELOOP | consts::ENOTCAPABLE => true,
        other => {
            debug!(
                errno = other,
                "caps: unexpected errno probing O_NOFOLLOW_ANY"
            );
            false
        }
    }
}

/// `O_RESOLVE_BENEATH`: `..` from a subdirectory fd must be refused.
/// We open `/private/tmp` (a real dir — `/tmp` itself is a symlink) and
/// try to open `..` with the flag. Escape attempt → `ENOTCAPABLE`;
/// honored-flag-missing → open succeeds.
pub fn probe_o_resolve_beneath() -> bool {
    let Some(dir) = open_dir(c"/private/tmp") else {
        debug!("caps: cannot open /private/tmp for O_RESOLVE_BENEATH probe");
        return false;
    };
    // SAFETY: dir is a valid dirfd; ".." NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.0,
            c"..".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | consts::O_RESOLVE_BENEATH | libc::O_CLOEXEC,
            0,
        )
    };
    if fd >= 0 {
        // SAFETY: fd opened above.
        unsafe { libc::close(fd) };
        return false;
    }
    matches!(errno(), consts::ENOTCAPABLE | libc::EACCES)
}

// ---------------------------------------------------------------------------
// *at(2) flag probes (via fstatat — flag validation is syscall-entry)
// ---------------------------------------------------------------------------

/// `AT_RESOLVE_BENEATH` via `fstatat(dirfd, "..", …)`. XNU validates the
/// flag mask before lookup (`EINVAL` on unknown bits) and enforces
/// resolve-beneath during namei (`ENOTCAPABLE` on escape) — so the errno
/// cleanly distinguishes supported / unsupported / ignored.
pub fn probe_at_resolve_beneath() -> bool {
    let Some(dir) = open_dir(c"/private/tmp") else {
        return false;
    };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir valid; ".." NUL-terminated; st is a valid out-pointer.
    let ret = unsafe {
        libc::fstatat(
            dir.0,
            c"..".as_ptr(),
            st.as_mut_ptr(),
            consts::AT_RESOLVE_BENEATH,
        )
    };
    if ret == 0 {
        return false; // ".." resolved — flag ignored or unenforced.
    }
    matches!(errno(), consts::ENOTCAPABLE | libc::EACCES)
}

/// `AT_SYMLINK_NOFOLLOW_ANY` via `fstatat` on a guaranteed-nonexistent
/// name: flag recognized → lookup proceeds → `ENOENT`; flag unknown →
/// `EINVAL` at syscall entry.
pub fn probe_at_symlink_nofollow_any() -> bool {
    let Some(dir) = open_dir(c"/private/tmp") else {
        return false;
    };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: as above; name cannot exist.
    let ret = unsafe {
        libc::fstatat(
            dir.0,
            c"hmcm-caps-probe-nonexistent".as_ptr(),
            st.as_mut_ptr(),
            consts::AT_SYMLINK_NOFOLLOW_ANY,
        )
    };
    ret != 0 && errno() == libc::ENOENT
}

// ---------------------------------------------------------------------------
// renameatx_np flag probes
// ---------------------------------------------------------------------------

/// Probe one `RENAME_*` flag: `renameatx_np` validates the flag mask at
/// syscall entry and returns `EINVAL` for unknown bits (XNU
/// `renameatx_np`). With nonexistent source/dest names a *recognized*
/// flag yields `ENOENT`/`ENOTCAPABLE` — anything but `EINVAL` means the
/// kernel parsed the flag.
fn probe_rename_flag(flag: libc::c_uint) -> bool {
    // SAFETY: both names NUL-terminated; AT_FDCWD resolves relative to
    // cwd; no file can be created/renamed because src does not exist.
    let ret = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            c"hmcm-caps-probe-src-does-not-exist".as_ptr(),
            libc::AT_FDCWD,
            c"hmcm-caps-probe-dst-does-not-exist".as_ptr(),
            flag,
        )
    };
    ret != 0 && errno() != libc::EINVAL
}

// ---------------------------------------------------------------------------
// getattrlist / getattrlistbulk / F_FULLFSYNC probes
// ---------------------------------------------------------------------------

fn attrlist(commonattr: libc::attrgroup_t, volattr: libc::attrgroup_t) -> libc::attrlist {
    libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr,
        volattr,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    }
}

/// `getattrlistbulk` on `/` requesting `ATTR_CMN_NAME | ATTR_CMN_FLAGS |
/// ATTR_CMN_RETURNED_ATTRS`. A real enumeration proves the syscall
/// *and* the attribute set work.
///
/// `ATTR_CMN_RETURNED_ATTRS` is mandatory: `ATTR_BULK_REQUIRED` in
/// `<sys/attr.h>` requires it for `getattrlistbulk` (it is always the
/// first attribute in each returned entry) — omitting it yields EINVAL.
pub fn probe_getattrlistbulk() -> bool {
    let Some(root) = open_dir(c"/") else {
        return false;
    };
    let mut al = attrlist(
        libc::ATTR_CMN_NAME | libc::ATTR_CMN_FLAGS | libc::ATTR_CMN_RETURNED_ATTRS,
        0,
    );
    let mut buf = vec![0u8; 64 * 1024];
    // SAFETY: root valid dirfd; al/buf valid for the call; options=0.
    let ret = unsafe {
        libc::getattrlistbulk(
            root.0,
            &mut al as *mut _ as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
        )
    };
    ret >= 0
}

/// `getattrlist` requesting the `ATTR_VOL_*` groups the volume layer
/// needs (`FSTYPE|UUID|SPACEUSED|CAPABILITIES|MOUNTPOINT`).
pub fn probe_vol_attrs() -> bool {
    let c_path = CString::new("/").expect("static path has no NUL");
    let mut al = attrlist(
        0,
        libc::ATTR_VOL_FSTYPE
            | libc::ATTR_VOL_UUID
            | libc::ATTR_VOL_SPACEUSED
            | libc::ATTR_VOL_CAPABILITIES
            | libc::ATTR_VOL_MOUNTPOINT,
    );
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: all pointers valid for the call duration.
    let ret = unsafe {
        libc::getattrlist(
            c_path.as_ptr(),
            &mut al as *mut _ as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
        )
    };
    ret == 0
}

/// `F_FULLFSYNC` on a regular-file fd — uses a real temp file on the
/// boot volume's temp dir so the probe exercises an actual filesystem.
fn probe_fullfsync_file() -> bool {
    let dir = std::env::temp_dir().join(format!("hmcm-caps-{}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let file_path = dir.join("probe");
    let _ = std::fs::write(&file_path, b"hmcm");
    let c_path = match CString::new(file_path.as_os_str().as_bytes()) {
        Ok(p) => p,
        Err(_) => return false,
    };
    // SAFETY: c_path valid; fd closed by guard.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    let Some(g) = FdGuard::new(fd) else {
        let _ = std::fs::remove_dir_all(&dir);
        return false;
    };
    // SAFETY: g.0 valid fd; F_FULLFSYNC arg unused.
    let ok = unsafe { libc::fcntl(g.0, libc::F_FULLFSYNC, 0) } == 0;
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

/// `F_FULLFSYNC` on a directory fd — same temp dir, opened O_RDONLY.
fn probe_fullfsync_dir() -> bool {
    let dir = std::env::temp_dir().join(format!("hmcm-caps-{}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let c_path = match CString::new(dir.as_os_str().as_bytes()) {
        Ok(p) => p,
        Err(_) => return false,
    };
    // SAFETY: c_path valid; fd closed by guard.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    let Some(g) = FdGuard::new(fd) else {
        let _ = std::fs::remove_dir_all(&dir);
        return false;
    };
    // SAFETY: g.0 valid fd.
    let ok = unsafe { libc::fcntl(g.0, libc::F_FULLFSYNC, 0) } == 0;
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
    ok
}
