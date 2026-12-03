//! TCC Files & Folders probe (spec §6.1 row "TCC probe", §25.4 doctor
//! needs → `fda_missing`/`folders_denied` flags).
//!
//! Mechanism: an *attempt-read* test per protected root — we try to
//! open the directory and read one directory entry, which is exactly
//! the access TCC gates for Files & Folders. The result is cached per
//! root for the process lifetime (TCC grants don't change under us;
//! `tccutil reset` mid-run is out of scope).
//!
//! ## Prompting contract — READ THIS
//!
//! Library scan paths must NEVER trigger a TCC prompt. Therefore:
//!
//! - [`tcc_probe_quiet`] performs **only** an `open(2)` with
//!   `O_EVTONLY` (event-watch-only). `O_EVTONLY` acquires the vnode
//!   without requesting data access, so TCC does not prompt; an
//!   `EPERM`/`EACCES` here means "definitely not authorized for even
//!   vnode-level watch" → reported as [`TccStatus::Denied`], while a
//!   successful open is inconclusive for *data* access →
//!   [`TccStatus::NotDetermined`].
//! - [`tcc_status`] additionally attempts `opendir`/`readdir`, which
//!   DOES request data access and may surface the system prompt once.
//!   **Call this only from doctor / explicit TCC-probe contexts**,
//!   never from the scan/executor hot path.
//!
//! ## FDA note
//!
//! Full Disk Access cannot be probed per-folder; it requires a stable
//! code signature on the responsible binary. This module reports
//! per-root folder status only; the binary layer documents the FDA
//! requirement (ad-hoc signatures make TCC grants non-sticky).

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::error::MacOsError;

/// Result of a TCC Files & Folders probe for one root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TccStatus {
    /// Data access verified (full probe only — a real `readdir`
    /// succeeded, possibly after the user granted via prompt).
    Authorized,
    /// Access neither proven nor denied — typical for the quiet
    /// (`O_EVTONLY`-only) probe on a healthy system.
    NotDetermined,
    /// Access denied by TCC (or the root is unreadable for
    /// permission reasons).
    Denied,
    /// Probe inconclusive: root missing, not a directory, or an
    /// unexpected OS error.
    Unknown,
}

impl TccStatus {
    /// Doctor-facing flag per spec §25.4.
    pub fn folders_denied(&self) -> bool {
        matches!(self, TccStatus::Denied)
    }
}

type CacheKey = (PathBuf, bool /* quiet */);

fn cache() -> &'static Mutex<HashMap<CacheKey, TccStatus>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, TccStatus>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached(key: CacheKey, probe: impl FnOnce() -> TccStatus) -> TccStatus {
    if let Some(v) = cache().lock().ok().and_then(|m| m.get(&key).copied()) {
        return v;
    }
    let v = probe();
    if let Ok(mut m) = cache().lock() {
        m.insert(key, v);
    }
    v
}

fn path_cstring(path: &Path) -> Result<CString, MacOsError> {
    CString::new(path.as_os_str().as_bytes()).map_err(Into::into)
}

/// Map a failed `open(2)`/`opendir` errno to a TCC status.
fn status_from_errno(errno: i32) -> TccStatus {
    match errno {
        libc::EPERM | libc::EACCES => TccStatus::Denied,
        libc::ENOENT | libc::ENOTDIR => TccStatus::Unknown,
        _ => TccStatus::Unknown,
    }
}

/// Quiet probe: `open(O_EVTONLY)` only — never prompts, never reads
/// data. See module docs for the status mapping.
pub fn tcc_probe_quiet(root: &Path) -> TccStatus {
    tcc_status_cached(root, true)
}

/// Full probe: quiet check + one `readdir` attempt. MAY trigger the
/// TCC prompt — doctor / explicit-probe contexts only.
pub fn tcc_status(root: &Path) -> TccStatus {
    tcc_status_cached(root, false)
}

fn tcc_status_cached(root: &Path, quiet: bool) -> TccStatus {
    let key = (root.to_path_buf(), quiet);
    cached(key, || probe_bounded(root, quiet))
}

/// Bound for one probe. `open(2)`/`opendir` can pend FOREVER on
/// TCC-protected dirs under launchd — the kernel consent evaluation
/// can't complete for the launchd-responsible unsigned binary (same
/// stall class as the walker's openat hang, fixed by TimeoutFsOps).
/// These probes run at daemon boot OUTSIDE the scan's TimeoutFsOps
/// wrapper, so they need their own bound.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run `probe` on a helper thread; on timeout report `Unknown`
/// (conservative — unproven is not denied). A timed-out thread stays
/// parked inside the kernel call; bounded by the small per-boot probe
/// count, same trade-off as TimeoutFsOps.
fn probe_bounded(root: &Path, quiet: bool) -> TccStatus {
    let root = root.to_path_buf();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(probe(&root, quiet));
    });
    rx.recv_timeout(PROBE_TIMEOUT).unwrap_or(TccStatus::Unknown)
}

fn probe(root: &Path, quiet: bool) -> TccStatus {
    // Sanity: must exist and be a directory-ish root.
    match fs::metadata(root) {
        Ok(md) if md.is_dir() => {}
        _ => return TccStatus::Unknown,
    }

    let c_path = match path_cstring(root) {
        Ok(c) => c,
        Err(_) => return TccStatus::Unknown,
    };

    // Step 1 — O_EVTONLY open. Acquires vnode watch permission without
    // requesting data access: TCC does not prompt for this.
    // NOTE: deliberately NO O_NOFOLLOW — protected roots may be
    // reached through symlinks (e.g. /tmp -> /private/tmp) and TCC
    // evaluates the resolved target anyway.
    // SAFETY: plain syscall wrapper; fd closed on all paths below.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        // EPERM/EACCES at vnode level → definitely not authorized.
        return status_from_errno(errno);
    }
    unsafe { libc::close(fd) };

    if quiet {
        // Vnode access OK but data access unproven → NotDetermined.
        return TccStatus::NotDetermined;
    }

    // Step 2 (full probe only) — request data access with a single
    // directory read. This is the access TCC actually gates and may
    // surface the one-time system prompt.
    match fs::read_dir(root) {
        Ok(mut it) => {
            // Pull at most one entry — enough to force the permission
            // check without enumerating large trees.
            match it.next() {
                Some(Ok(_)) | None => TccStatus::Authorized,
                Some(Err(e)) => status_from_errno(e.raw_os_error().unwrap_or(0)),
            }
        }
        Err(e) => status_from_errno(e.raw_os_error().unwrap_or(0)),
    }
}

/// Probe a batch of protected roots; returns per-root status.
/// Quiet variant never prompts — suitable for scan-adjacent checks.
pub fn tcc_probe_many_quiet(roots: &[PathBuf]) -> Vec<(PathBuf, TccStatus)> {
    roots
        .iter()
        .map(|r| (r.clone(), tcc_probe_quiet(r)))
        .collect()
}

/// Full probe over roots — doctor context only (may prompt).
pub fn tcc_probe_many(roots: &[PathBuf]) -> Vec<(PathBuf, TccStatus)> {
    roots.iter().map(|r| (r.clone(), tcc_status(r))).collect()
}

/// Full Disk Access probe — binary-level capability, NOT per-root TCC.
///
/// FDA is granted to the *responsible binary*, not per folder, so there is
/// no status API: we attempt a data read on locations that require FDA
/// (`~/Library/Mail`, `~/Library/Safari`, `~/Library/Messages`).
///
/// Returns:
/// - `Some(true)`  — a protected root was readable (FDA proven).
/// - `Some(false)` — every existing candidate was denied (FDA missing).
/// - `None`        — inconclusive (no candidate exists, or only
///   `NotDetermined`/`Unknown` results). Callers MUST treat `None` as
///   unproven — `Coverage::clean_for_safe` fails closed on it.
///
/// Uses the FULL probe semantics (may surface the TCC prompt once) —
/// call at daemon startup / doctor, never per-scan.
pub fn fda_probe(home: &Path) -> Option<bool> {
    const CANDIDATES: &[&str] = &[
        "Library/Mail",
        "Library/Safari",
        "Library/Messages",
        "Library/Application Support/com.apple.TCC",
    ];
    let mut saw_root = false;
    let mut all_denied = true;
    for rel in CANDIDATES {
        let p = home.join(rel);
        if !p.is_dir() {
            continue;
        }
        saw_root = true;
        match tcc_status(&p) {
            TccStatus::Authorized => return Some(true),
            TccStatus::Denied => {}
            // NotDetermined (quiet-only path can't happen here) / Unknown
            // → inconclusive for this root; keep probing others.
            _ => all_denied = false,
        }
    }
    if !saw_root {
        return None;
    }
    if all_denied {
        Some(false)
    } else {
        None
    }
}
