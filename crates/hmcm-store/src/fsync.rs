//! `fcntl(fd, F_FULLFSYNC)` + durable write patterns (spec §12.3, bead wxw).
//!
//! Rust `File::sync_all()` calls plain `fsync()` — it does NOT issue
//! `fcntl(F_FULLFSYNC)` (research correction #16). Journal INTENT/COMMIT and
//! every quarantine-txn record REQUIRE fullfsync success; ENOTSUP/EINVAL
//! aborts the op before mutation. Degraded plain-fsync is permitted ONLY for
//! non-authoritative telemetry records.

use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Why a durability operation is being performed — drives degrade policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurableKind {
    /// Journal INTENT/COMMIT, quarantine txn, ledger authoritative records —
    /// fullfsync REQUIRED, no fallback.
    Authoritative,
    /// Non-authoritative telemetry (heartbeats, pressure samples) — plain
    /// fsync acceptable, marked `durability=degraded` when ENOTSUP.
    Telemetry,
}

/// Store-layer fs error preserving errno for taxonomy mapping.
#[derive(Debug)]
pub enum FsError {
    Io(io::Error),
    /// F_FULLFSYNC unsupported on this volume (ENOTSUP/EINVAL/ENOTTY).
    Unsupported(String),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsError::Io(e) => write!(f, "io: {e}"),
            FsError::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}
impl std::error::Error for FsError {}
impl From<io::Error> for FsError {
    fn from(e: io::Error) -> Self {
        FsError::Io(e)
    }
}

/// `fcntl(fd, F_FULLFSYNC)` on any fd (file or directory).
/// ENOTSUP/EINVAL/ENOTTY → `FsError::Unsupported`.
pub fn fullfsync(fd: std::os::fd::RawFd) -> Result<(), FsError> {
    match hmcm_macos::sys::fullfsync(fd) {
        Ok(()) => Ok(()),
        Err(e) => match e.raw_os_error() {
            Some(hmcm_macos::sys::errno::ENOTSUP)
            | Some(hmcm_macos::sys::errno::EINVAL)
            | Some(hmcm_macos::sys::errno::ENOTTY) => Err(FsError::Unsupported(format!(
                "F_FULLFSYNC errno {:?}",
                e.raw_os_error()
            ))),
            _ => Err(FsError::Io(e)),
        },
    }
}

/// fullfsync on an open File (authoritative path — errors propagate).
pub fn fullfsync_file(f: &File) -> Result<(), FsError> {
    fullfsync(f.as_raw_fd())
}

/// fullfsync on a directory path — opens O_RDONLY|O_DIRECTORY|O_CLOEXEC.
/// macOS F_FULLFSYNC on dirs is under Phase-0 probe (maj); behavior may
/// differ from files — callers treat Unsupported per DurableKind.
pub fn fullfsync_dir(path: &Path) -> Result<(), FsError> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(hmcm_macos::sys::O_DIRECTORY | hmcm_macos::sys::O_CLOEXEC)
        .open(path)?;
    fullfsync(f.as_raw_fd())
}

/// fsync(2) fallback — used ONLY for telemetry (DurableKind::Telemetry).
pub fn plain_fsync_file(f: &File) -> Result<(), FsError> {
    f.sync_all()?;
    Ok(())
}

/// Durable append primitive: write_all then sync per `kind`.
/// - Authoritative → fullfsync_file REQUIRED (Err on Unsupported).
/// - Telemetry → try fullfsync, on Unsupported degrade to sync_all and
///   report `degraded=true` in the return.
pub fn durable_append(f: &mut File, bytes: &[u8], kind: DurableKind) -> Result<bool, FsError> {
    use std::io::{Seek, SeekFrom, Write};
    f.seek(SeekFrom::End(0))?;
    f.write_all(bytes)?;
    match kind {
        DurableKind::Authoritative => {
            fullfsync_file(f)?;
            Ok(false)
        }
        DurableKind::Telemetry => match fullfsync_file(f) {
            Ok(()) => Ok(false),
            Err(FsError::Unsupported(_)) => {
                f.sync_all()?;
                Ok(true) // degraded
            }
            Err(e) => Err(e),
        },
    }
}

/// Create a new file 0600 and fullfsync it + its parent dir
/// (spec §12.3 "new segment" pattern).
pub fn create_durable_file(path: &Path) -> Result<File, FsError> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    fullfsync_file(&f)?;
    if let Some(parent) = path.parent() {
        let _ = fullfsync_dir(parent); // best-effort; dir fsync under probe
    }
    Ok(f)
}

/// Atomic JSON write pattern (spec §12.3):
/// tmp=dir/.name.tmp-PID-SEQ → write → fullfsync(file) → rename → fullfsync(dir)
pub fn atomic_write_json<T: serde::Serialize>(
    dir: &Path,
    name: &str,
    value: &T,
) -> Result<(), FsError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let seq = std::process::id();
    let tmp = dir.join(format!(".{name}.tmp-{seq}"));
    let final_path = dir.join(name);
    let data = serde_json::to_vec_pretty(value)
        .map_err(|e| FsError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&data)?;
        fullfsync_file(&f)?;
    }
    std::fs::rename(&tmp, &final_path)?;
    let _ = fullfsync_dir(dir);
    Ok(())
}
