//! `TimeoutFsOps` — `FsOps` decorator bounding blocking filesystem calls.
//!
//! macOS can block *indefinitely* inside `openat(2)`/`getattrlist*` for
//! paths the kernel routes through a pending evaluation — observed live:
//! `~/Library/Caches/com.apple.Music` (app-data/TCC protection) hangs
//! `openat` forever for launchd-context processes, and dead network mounts
//! (e.g. a stale NFS mount) hang the same way. A scan walker that calls
//! these synchronously stalls the whole daemon at 0% CPU.
//!
//! This decorator runs the read-only, potentially-blocking `FsOps` methods
//! on a helper thread and bounds the wait with `recv_timeout`. On timeout
//! the caller gets `HmcmError::Io(TimedOut)` — the walker records a
//! `DirOpenFailed`-class event and moves on; the stuck kernel call is left
//! on the leaked helper thread (bounded by the number of genuinely
//! blocking paths, typically zero).
//!
//! Deliberately NOT wrapped (mutating/journal ops): `unlink_at`,
//! `rename_atx`, `fullfsync_*`, `write_at`, `read_at`. A timed-out
//! mutation could still complete later on the leaked thread — returning
//! success/failure to the caller would be a lie. Those must block or
//! fail honestly.
//!
//! `bulk_entries` is delegated unwrapped: it is called once per
//! directory page (hot path) and the `MacOsPal` pending-buffer is keyed
//! by the *caller's* fd — dup'ing per call would break pagination. The
//! observed blocking primitive is `openat`; dirs that open successfully
//! enumerate fine.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{
    BulkEntry, Fd, FsOps, OpenFlags, RenameFlags, SharedFd, StatFs, UnlinkFlags,
};
use hmcm_core::types::FsMeta;
use hmcm_core::volume::FsCaps;

/// `fcntl(fd, F_DUPFD_CLOEXEC, 0)` — duplicate `fd` so a helper thread can
/// use it after the caller's `Fd` object is gone, without fd-number reuse
/// hazards. Caller owns the returned fd.
fn dup_cloexec(fd: i32) -> Result<i32, HmcmError> {
    // SAFETY: fcntl on a valid fd; F_DUPFD_CLOEXEC is standard on macOS.
    let ret = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if ret < 0 {
        return Err(HmcmError::Io(io::Error::last_os_error()));
    }
    Ok(ret)
}

/// Owned stand-in for `&dyn Fd` inside the helper thread: carries the dup'd
/// fd (closed on drop) plus the pinned path for `Fd::path()`.
struct DupFd {
    fd: i32,
    path: PathBuf,
}

impl Fd for DupFd {
    fn raw(&self) -> i32 {
        self.fd
    }
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DupFd {
    fn drop(&mut self) {
        // SAFETY: fd was dup'd above and is owned solely by this value.
        unsafe { libc::close(self.fd) };
    }
}

fn as_dyn_fd(d: &DupFd) -> &dyn Fd {
    d
}

/// Run `f` on a fresh thread; `Err(TimedOut)` if it exceeds `timeout`.
/// The thread is detached — a still-blocked kernel call simply leaks
/// until the process ends (bounded by the number of pathological paths).
fn run_bounded<T, F>(timeout: Duration, f: F) -> Result<T, HmcmError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, HmcmError> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(timeout) {
        Ok(r) => r,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(HmcmError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "hmcm fs op exceeded timeout (blocked kernel call?)",
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(HmcmError::Internal(
            "hmcm fs worker panicked".into(),
        )),
    }
}

/// `FsOps` wrapper adding a per-call timeout to blocking-capable
/// read-only operations. See module docs for scope.
pub struct TimeoutFsOps {
    inner: Arc<dyn FsOps>,
    timeout: Duration,
}

impl TimeoutFsOps {
    pub fn new(inner: Arc<dyn FsOps>, timeout: Duration) -> Self {
        Self { inner, timeout }
    }

    /// Dup `dir` for use on a helper thread. `None` ⇒ `None`.
    fn dup_opt(&self, dir: Option<&dyn Fd>) -> Result<Option<DupFd>, HmcmError> {
        dir.map(|d| {
            Ok(DupFd {
                fd: dup_cloexec(d.raw())?,
                path: d.path().to_path_buf(),
            })
        })
        .transpose()
    }
}

impl FsOps for TimeoutFsOps {
    fn open_dir_pinned(&self, canon: &Path) -> Result<SharedFd, HmcmError> {
        let inner = self.inner.clone();
        let path = canon.to_path_buf();
        run_bounded(self.timeout, move || inner.open_dir_pinned(&path))
    }

    fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError> {
        let dup = DupFd {
            fd: dup_cloexec(dir.raw())?,
            path: dir.path().to_path_buf(),
        };
        let inner = self.inner.clone();
        let name: OsString = name.to_os_string();
        run_bounded(self.timeout, move || inner.open_dir_at(&dup, &name))
    }

    fn open_file_at(
        &self,
        dir: Option<&dyn Fd>,
        path: &Path,
        flags: OpenFlags,
    ) -> Result<SharedFd, HmcmError> {
        let dup = self.dup_opt(dir)?;
        let inner = self.inner.clone();
        let path = path.to_path_buf();
        run_bounded(self.timeout, move || {
            inner.open_file_at(dup.as_ref().map(as_dyn_fd), &path, flags)
        })
    }

    fn bulk_entries(&self, dir: &dyn Fd, max: usize) -> Result<Vec<BulkEntry>, HmcmError> {
        // Unwrapped — see module docs (pending-buffer keyed by caller fd).
        self.inner.bulk_entries(dir, max)
    }

    fn stat_at(&self, dir: Option<&dyn Fd>, name: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
        let dup = self.dup_opt(dir)?;
        let inner = self.inner.clone();
        let name: OsString = name.to_os_string();
        run_bounded(self.timeout, move || {
            inner.stat_at(dup.as_ref().map(as_dyn_fd), &name)
        })
    }

    fn stat_path(&self, path: &Path) -> Result<Option<FsMeta>, HmcmError> {
        let inner = self.inner.clone();
        let path = path.to_path_buf();
        run_bounded(self.timeout, move || inner.stat_path(&path))
    }

    fn unlink_at(&self, dir: &dyn Fd, name: &OsStr, flags: UnlinkFlags) -> Result<(), HmcmError> {
        self.inner.unlink_at(dir, name, flags)
    }

    fn rename_atx(
        &self,
        src_dir: &dyn Fd,
        src_name: &OsStr,
        dst_dir: &dyn Fd,
        dst_name: &OsStr,
        flags: RenameFlags,
    ) -> Result<(), HmcmError> {
        self.inner
            .rename_atx(src_dir, src_name, dst_dir, dst_name, flags)
    }

    fn fullfsync_file(&self, file: &dyn Fd) -> Result<(), HmcmError> {
        self.inner.fullfsync_file(file)
    }

    fn fullfsync_dir(&self, dir: &dyn Fd) -> Result<(), HmcmError> {
        self.inner.fullfsync_dir(dir)
    }

    fn write_at(&self, file: &dyn Fd, buf: &[u8]) -> Result<usize, HmcmError> {
        self.inner.write_at(file, buf)
    }

    fn read_at(&self, file: &dyn Fd, buf: &mut [u8]) -> Result<usize, HmcmError> {
        self.inner.read_at(file, buf)
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, HmcmError> {
        let inner = self.inner.clone();
        let path = path.to_path_buf();
        run_bounded(self.timeout, move || inner.canonicalize(&path))
    }

    fn statfs(&self, path: &Path) -> Result<StatFs, HmcmError> {
        let inner = self.inner.clone();
        let path = path.to_path_buf();
        run_bounded(self.timeout, move || inner.statfs(&path))
    }

    fn exists_lstat(&self, path: &Path) -> Result<bool, HmcmError> {
        let inner = self.inner.clone();
        let path = path.to_path_buf();
        run_bounded(self.timeout, move || inner.exists_lstat(&path))
    }

    fn caps(&self) -> FsCaps {
        self.inner.caps()
    }

    fn probe_caps(&self) -> Result<FsCaps, HmcmError> {
        self.inner.probe_caps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DummyFd;
    impl Fd for DummyFd {
        fn raw(&self) -> i32 {
            -1
        }
        fn path(&self) -> &Path {
            Path::new("/dummy")
        }
    }

    /// Minimal FsOps: only the methods under test are real; the rest panic
    /// if ever called (TimeoutFsOps delegates them straight through).
    struct StubFs {
        block: Arc<AtomicBool>,
    }

    impl FsOps for StubFs {
        fn open_dir_pinned(&self, _canon: &Path) -> Result<SharedFd, HmcmError> {
            if self.block.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(3600));
            }
            Ok(Arc::new(DummyFd))
        }
        fn open_dir_at(&self, _d: &dyn Fd, _n: &OsStr) -> Result<SharedFd, HmcmError> {
            unimplemented!()
        }
        fn open_file_at(
            &self,
            _d: Option<&dyn Fd>,
            _p: &Path,
            _f: OpenFlags,
        ) -> Result<SharedFd, HmcmError> {
            unimplemented!()
        }
        fn bulk_entries(&self, _d: &dyn Fd, _m: usize) -> Result<Vec<BulkEntry>, HmcmError> {
            unimplemented!()
        }
        fn stat_at(
            &self,
            _d: Option<&dyn Fd>,
            _n: &OsStr,
        ) -> Result<Option<FsMeta>, HmcmError> {
            unimplemented!()
        }
        fn stat_path(&self, _p: &Path) -> Result<Option<FsMeta>, HmcmError> {
            unimplemented!()
        }
        fn unlink_at(&self, _d: &dyn Fd, _n: &OsStr, _f: UnlinkFlags) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn rename_atx(
            &self,
            _s: &dyn Fd,
            _sn: &OsStr,
            _d: &dyn Fd,
            _dn: &OsStr,
            _f: RenameFlags,
        ) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn fullfsync_file(&self, _f: &dyn Fd) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn fullfsync_dir(&self, _d: &dyn Fd) -> Result<(), HmcmError> {
            unimplemented!()
        }
        fn write_at(&self, _f: &dyn Fd, _b: &[u8]) -> Result<usize, HmcmError> {
            unimplemented!()
        }
        fn read_at(&self, _f: &dyn Fd, _b: &mut [u8]) -> Result<usize, HmcmError> {
            unimplemented!()
        }
        fn canonicalize(&self, p: &Path) -> Result<PathBuf, HmcmError> {
            Ok(p.to_path_buf())
        }
        fn statfs(&self, _p: &Path) -> Result<StatFs, HmcmError> {
            unimplemented!()
        }
        fn exists_lstat(&self, _p: &Path) -> Result<bool, HmcmError> {
            unimplemented!()
        }
        fn caps(&self) -> FsCaps {
            FsCaps::empty()
        }
        fn probe_caps(&self) -> Result<FsCaps, HmcmError> {
            Ok(FsCaps::empty())
        }
    }

    #[test]
    fn blocking_open_times_out() {
        let block = Arc::new(AtomicBool::new(true));
        let fs: Arc<dyn FsOps> = Arc::new(StubFs {
            block: block.clone(),
        });
        let t = TimeoutFsOps::new(fs, Duration::from_millis(100));
        let start = std::time::Instant::now();
        let err = match t.open_dir_pinned(Path::new("/blocked")) {
            Ok(_) => panic!("expected timeout error"),
            Err(e) => e,
        };
        assert!(start.elapsed() < Duration::from_secs(5));
        match err {
            HmcmError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut io error, got {other}"),
        }
    }

    #[test]
    fn fast_open_passes_through() {
        let fs: Arc<dyn FsOps> = Arc::new(StubFs {
            block: Arc::new(AtomicBool::new(false)),
        });
        let t = TimeoutFsOps::new(fs, Duration::from_secs(5));
        t.open_dir_pinned(Path::new("/ok")).expect("should succeed");
    }
}
