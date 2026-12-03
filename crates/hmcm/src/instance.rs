//! Single-instance lock (spec §13.3, bead l6d).
//!
//! `flock(LOCK_EX|LOCK_NB)` on `<data_root>/daemon.lock` (mode 0600),
//! held for the process lifetime. The fd is opened `O_CLOEXEC` so a
//! forked child does NOT inherit the held lock (edge case #89 — without
//! CLOEXEC a surviving child would keep the lock held after the parent
//! dies, mimicking a stale lock even though flock auto-releases on
//! process death).
//!
//! The PID is written inside the file for diagnostics ONLY — liveness
//! is the kernel's release-on-death semantics, never pid-file checks.
//! A second `hmcm daemon` must fail fast with a clear error (edge #62).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Error acquiring the single-instance lock.
#[derive(Debug)]
pub enum InstanceError {
    /// Another live instance holds the lock. Carries the diagnostic pid
    /// recorded in the lock file (may be `None`/stale — flock, not the
    /// pid, is authoritative).
    AlreadyRunning {
        pid: Option<u32>,
    },
    Io(io::Error),
}

impl std::fmt::Display for InstanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstanceError::AlreadyRunning { pid } => match pid {
                Some(p) => write!(
                    f,
                    "hmcm daemon is already running (lock held, recorded pid {p}); \
                     refusing second instance"
                ),
                None => write!(
                    f,
                    "hmcm daemon is already running (lock held); refusing second instance"
                ),
            },
            InstanceError::Io(e) => write!(f, "daemon.lock: {e}"),
        }
    }
}

impl std::error::Error for InstanceError {}

impl From<io::Error> for InstanceError {
    fn from(e: io::Error) -> Self {
        InstanceError::Io(e)
    }
}

/// RAII guard: holds the flock until dropped (process exit releases it
/// regardless — flock is released by the kernel on last-fd close/death).
#[derive(Debug)]
pub struct InstanceLock {
    file: File,
    path: PathBuf,
}

impl InstanceLock {
    /// Acquire the single-instance lock at `path` (typically
    /// `<data_root>/daemon.lock`). Creates the file 0600 if absent.
    ///
    /// # Errors
    /// `AlreadyRunning` if another instance holds the lock;
    /// `Io` on filesystem/syscall failure.
    pub fn acquire(path: &Path) -> Result<Self, InstanceError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        // Mode 0600 on create (spec §13.3). Best-effort on pre-existing
        // files owned by us; ignore chmod failure — flock is the guard.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        // O_CLOEXEC: Rust's OpenOptions sets FD_CLOEXEC by default on
        // every fd it creates, so forked children never inherit the
        // lock. Assert it defensively — this is the edge-#89 guard.
        ensure_cloexec(file.as_raw_fd());

        // SAFETY: file.as_raw_fd() is a valid open fd for 'file' which
        // outlives this call; flock does not retain the fd.
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret != 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EWOULDBLOCK) => {
                    return Err(InstanceError::AlreadyRunning {
                        pid: read_recorded_pid(path),
                    })
                }
                _ => return Err(InstanceError::Io(e)),
            }
        }

        // Diagnostic pid write (truncate+write, then flush). Failure is
        // non-fatal — the lock itself is already held.
        let _ = write_recorded_pid(&mut file, std::process::id());

        Ok(InstanceLock {
            file,
            path: path.to_path_buf(),
        })
    }

    /// Non-destructive probe: `true` iff the lock is currently held by
    /// SOME process (flock NB probe on a separate fd). Used by doctor /
    /// `hmcm daemon status` — does NOT report *which* pid authoritatively.
    pub fn is_held(path: &Path) -> bool {
        let Ok(f) = OpenOptions::new().read(true).write(true).open(path) else {
            return false; // no lock file ⇒ no instance
        };
        // SAFETY: valid fd, lock probe only.
        let ret = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret == 0 {
            // We acquired it — release immediately so we don't hold it.
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
            false
        } else {
            true
        }
    }

    /// PID recorded in the lock file (diagnostics only — may be stale).
    pub fn recorded_pid(&self) -> Option<u32> {
        read_recorded_pid(&self.path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // Explicit unlock for clarity; kernel release on close/death is
        // the authoritative mechanism either way.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Belt-and-braces CLOEXEC check: `fcntl(F_SETFD, FD_CLOEXEC)` is
/// idempotent. Rust already sets it; we set it again so a future refactor
/// that swaps in a raw `libc::open` cannot silently regress edge #89.
fn ensure_cloexec(fd: i32) {
    // SAFETY: fd valid; F_SETFD only touches the descriptor flags.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn write_recorded_pid(file: &mut File, pid: u32) -> io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(format!("{pid}\n").as_bytes())?;
    file.flush()?;
    Ok(())
}

fn read_recorded_pid(path: &Path) -> Option<u32> {
    let s = std::fs::read_to_string(path).ok()?;
    s.trim().parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn second_acquire_fails_and_reports_pid() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("daemon.lock");
        let first = InstanceLock::acquire(&lock_path).unwrap();
        assert!(InstanceLock::is_held(&lock_path));
        match InstanceLock::acquire(&lock_path) {
            Err(InstanceError::AlreadyRunning { pid }) => {
                assert_eq!(pid, Some(std::process::id()));
            }
            other => panic!("expected AlreadyRunning, got {other:?}"),
        }
        drop(first);
        // After drop the lock is free again.
        assert!(!InstanceLock::is_held(&lock_path));
        let _second = InstanceLock::acquire(&lock_path).unwrap();
    }

    #[test]
    fn lock_file_mode_is_0600() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("daemon.lock");
        let _l = InstanceLock::acquire(&lock_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn missing_lock_file_is_not_held() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!InstanceLock::is_held(&dir.path().join("nope.lock")));
    }
}
