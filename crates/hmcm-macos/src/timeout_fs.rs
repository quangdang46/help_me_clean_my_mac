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

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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
    let ret = loop {
        let r = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if r >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break r;
        }
    };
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
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(HmcmError::Internal("hmcm fs worker panicked".into()))
        }
    }
}

/// Negative cache for paths whose fs op timed out (gwv). TCC-protected
/// dirs pend forever under launchd; without a cache every scan cycle and
/// every reconcile sweep re-pays the full per-dir timeout AND leaks a
/// helper thread per attempt. Entries expire after `ttl` so a later TCC
/// grant is picked up without a restart.
pub struct DenialCache {
    inner: Mutex<HashMap<PathBuf, Instant>>,
    ttl: Duration,
}

impl DenialCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    fn fresh(&self, path: &Path) -> bool {
        let now = Instant::now();
        match self.inner.lock() {
            Ok(m) => m
                .get(path)
                .map(|t| now.duration_since(*t) < self.ttl)
                .unwrap_or(false),
            Err(_) => false,
        }
    }

    fn record(&self, path: &Path) {
        if let Ok(mut m) = self.inner.lock() {
            // Bound memory: a pathological tree could deny millions of
            // paths; clear-all is fine — worst case is one re-probe wave.
            if m.len() >= 8192 {
                m.clear();
            }
            m.insert(path.to_path_buf(), Instant::now());
        }
    }
}

fn is_timeout(e: &HmcmError) -> bool {
    matches!(e, HmcmError::Io(io) if io.kind() == io::ErrorKind::TimedOut)
}

fn timed_out_err() -> HmcmError {
    HmcmError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "hmcm fs op exceeded timeout (blocked kernel call?)",
    ))
}

/// `FsOps` wrapper adding a per-call timeout to blocking-capable
/// read-only operations. See module docs for scope.
pub struct TimeoutFsOps {
    inner: Arc<dyn FsOps>,
    timeout: Duration,
    deny: Option<Arc<DenialCache>>,
}

impl TimeoutFsOps {
    pub fn new(inner: Arc<dyn FsOps>, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            deny: None,
        }
    }

    /// Enable the shared denial cache (gwv): timed-out paths are skipped
    /// for `ttl` instead of re-pending the kernel call.
    pub fn with_denial_cache(
        inner: Arc<dyn FsOps>,
        timeout: Duration,
        deny: Arc<DenialCache>,
    ) -> Self {
        Self {
            inner,
            timeout,
            deny: Some(deny),
        }
    }

    /// Run `f` bounded; on timeout record `key` in the denial cache.
    fn bounded_keyed<T, F>(&self, key: &Path, f: F) -> Result<T, HmcmError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, HmcmError> + Send + 'static,
    {
        if let Some(d) = &self.deny {
            if d.fresh(key) {
                return Err(timed_out_err());
            }
        }
        match run_bounded(self.timeout, f) {
            Err(e) if is_timeout(&e) => {
                if let Some(d) = &self.deny {
                    d.record(key);
                }
                Err(e)
            }
            r => r,
        }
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
        self.bounded_keyed(canon, move || inner.open_dir_pinned(&path))
    }

    fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError> {
        let dup = DupFd {
            fd: dup_cloexec(dir.raw())?,
            path: dir.path().to_path_buf(),
        };
        let inner = self.inner.clone();
        let name: OsString = name.to_os_string();
        let key = dir.path().join(name.as_os_str());
        self.bounded_keyed(&key, move || inner.open_dir_at(&dup, &name))
    }

    fn open_file_at(
        &self,
        dir: Option<&dyn Fd>,
        path: &Path,
        flags: OpenFlags,
    ) -> Result<SharedFd, HmcmError> {
        let dup = self.dup_opt(dir)?;
        let inner = self.inner.clone();
        let key = dir
            .map(|d| d.path().join(path))
            .unwrap_or_else(|| path.to_path_buf());
        let path = path.to_path_buf();
        self.bounded_keyed(&key, move || {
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
        let key = dir
            .map(|d| d.path().join(name.as_os_str()))
            .unwrap_or_else(|| PathBuf::from(name.as_os_str()));
        self.bounded_keyed(&key, move || {
            inner.stat_at(dup.as_ref().map(as_dyn_fd), &name)
        })
    }

    fn stat_path(&self, path: &Path) -> Result<Option<FsMeta>, HmcmError> {
        let inner = self.inner.clone();
        let key = path.to_path_buf();
        let path = path.to_path_buf();
        self.bounded_keyed(&key, move || inner.stat_path(&path))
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
        let key = path.to_path_buf();
        let path = path.to_path_buf();
        self.bounded_keyed(&key, move || inner.canonicalize(&path))
    }

    fn statfs(&self, path: &Path) -> Result<StatFs, HmcmError> {
        let inner = self.inner.clone();
        let key = path.to_path_buf();
        let path = path.to_path_buf();
        self.bounded_keyed(&key, move || inner.statfs(&path))
    }

    fn exists_lstat(&self, path: &Path) -> Result<bool, HmcmError> {
        let inner = self.inner.clone();
        let key = path.to_path_buf();
        let path = path.to_path_buf();
        self.bounded_keyed(&key, move || inner.exists_lstat(&path))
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
        fn stat_at(&self, _d: Option<&dyn Fd>, _n: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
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

    /// Counts open_dir_pinned calls; blocks while `block` is set.
    struct CountFs {
        block: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl FsOps for CountFs {
        fn open_dir_pinned(&self, _canon: &Path) -> Result<SharedFd, HmcmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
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
        fn stat_at(&self, _d: Option<&dyn Fd>, _n: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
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
    fn denial_cache_skips_reprobe() {
        let block = Arc::new(AtomicBool::new(true));
        let calls = Arc::new(AtomicUsize::new(0));
        let fs: Arc<dyn FsOps> = Arc::new(CountFs {
            block,
            calls: calls.clone(),
        });
        let deny = Arc::new(DenialCache::new(Duration::from_secs(60)));
        let t = TimeoutFsOps::with_denial_cache(fs, Duration::from_millis(50), deny);
        let p = Path::new("/tcc-protected");
        // First call pays the timeout and records the denial.
        assert!(t.open_dir_pinned(p).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // Second call must NOT reach the inner fs — instant TimedOut.
        let start = std::time::Instant::now();
        match t.open_dir_pinned(p) {
            Err(HmcmError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
            Err(_other) => panic!("expected cached TimedOut io error"),
            Ok(_) => panic!("expected cached TimedOut, got Ok"),
        }
        assert!(start.elapsed() < Duration::from_millis(50));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "inner must not be re-probed"
        );
        // A different path is unaffected.
        assert!(t.open_dir_pinned(Path::new("/other")).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn denial_cache_ttl_expires() {
        let block = Arc::new(AtomicBool::new(true));
        let calls = Arc::new(AtomicUsize::new(0));
        let fs: Arc<dyn FsOps> = Arc::new(CountFs {
            block,
            calls: calls.clone(),
        });
        let deny = Arc::new(DenialCache::new(Duration::from_millis(120)));
        let t = TimeoutFsOps::with_denial_cache(fs, Duration::from_millis(30), deny);
        let p = Path::new("/ttl-path");
        assert!(t.open_dir_pinned(p).is_err());
        assert!(t.open_dir_pinned(p).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        std::thread::sleep(Duration::from_millis(150));
        assert!(t.open_dir_pinned(p).is_err());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "expired entry must re-probe"
        );
    }
}
